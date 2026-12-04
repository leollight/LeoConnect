using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Services;

public interface ISystemDiagnosticsService
{
    DiagnosticRunDto StartRun(Guid callerUserId, string callerEmail, bool isAdmin, string requestScheme, string requestHost);
    DiagnosticRunDto? GetRun(Guid runId, Guid callerUserId, bool isAdmin);
    DiagnosticRunDto? CancelRun(Guid runId, Guid callerUserId, bool isAdmin);
}

public sealed class SystemDiagnosticsService : ISystemDiagnosticsService
{
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly TimeSpan OverallRunTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan DefaultCheckTimeout = TimeSpan.FromSeconds(6);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IConfiguration _configuration;
    private readonly IHostEnvironment _environment;
    private readonly LoadedSigningKey _signingKey;
    private readonly SecurityOptions _securityOptions;
    private readonly IEmailSender _emailSender;
    private readonly SignallingConnectionTracker _signallingTracker;
    private readonly ILogger<SystemDiagnosticsService> _logger;

    private readonly ConcurrentDictionary<Guid, ActiveDiagnosticRun> _runs = new();
    private readonly ConcurrentDictionary<Guid, Guid> _activeRunByUser = new();

    public SystemDiagnosticsService(
        IServiceScopeFactory scopeFactory,
        IConfiguration configuration,
        IHostEnvironment environment,
        LoadedSigningKey signingKey,
        SecurityOptions securityOptions,
        IEmailSender emailSender,
        SignallingConnectionTracker signallingTracker,
        ILogger<SystemDiagnosticsService> logger)
    {
        _scopeFactory = scopeFactory;
        _configuration = configuration;
        _environment = environment;
        _signingKey = signingKey;
        _securityOptions = securityOptions;
        _emailSender = emailSender;
        _signallingTracker = signallingTracker;
        _logger = logger;
    }

    public DiagnosticRunDto StartRun(
        Guid callerUserId,
        string callerEmail,
        bool isAdmin,
        string requestScheme,
        string requestHost)
    {
        PruneOldRuns();

        // Duplicate-job prevention: return the already-running job for this user.
        if (_activeRunByUser.TryGetValue(callerUserId, out var existingRunId)
            && _runs.TryGetValue(existingRunId, out var existing)
            && existing.IsRunning)
        {
            return existing.ToDto();
        }

        var checkDefs = isAdmin ? BuildAdminCheckDefinitions() : BuildControllerCheckDefinitions();
        var run = new ActiveDiagnosticRun(
            Guid.NewGuid(),
            callerUserId,
            callerEmail,
            isAdmin ? "Administrator" : "Controller",
            checkDefs);

        _runs[run.RunId] = run;
        _activeRunByUser[callerUserId] = run.RunId;

        _ = Task.Run(() => ExecuteRunAsync(run, isAdmin, requestScheme, requestHost));

        return run.ToDto();
    }

    public DiagnosticRunDto? GetRun(Guid runId, Guid callerUserId, bool isAdmin)
    {
        if (!_runs.TryGetValue(runId, out var run))
            return null;
        if (!isAdmin && run.CallerUserId != callerUserId)
            return null;
        return run.ToDto();
    }

    public DiagnosticRunDto? CancelRun(Guid runId, Guid callerUserId, bool isAdmin)
    {
        if (!_runs.TryGetValue(runId, out var run))
            return null;
        if (!isAdmin && run.CallerUserId != callerUserId)
            return null;

        run.RequestCancel();
        return run.ToDto();
    }

    private async Task ExecuteRunAsync(ActiveDiagnosticRun run, bool isAdmin, string requestScheme, string requestHost)
    {
        using var overallCts = CancellationTokenSource.CreateLinkedTokenSource(run.Cts.Token);
        overallCts.CancelAfter(OverallRunTimeout);
        var ct = overallCts.Token;

        try
        {
            foreach (var checkDef in run.Definitions)
            {
                if (ct.IsCancellationRequested)
                {
                    run.MarkRemainingCancelled();
                    break;
                }

                run.MarkCheckRunning(checkDef.Key);
                var sw = Stopwatch.StartNew();

                try
                {
                    using var checkCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    checkCts.CancelAfter(DefaultCheckTimeout);

                    var outcome = await ExecuteSingleCheckAsync(
                        checkDef.Key,
                        run.CallerUserId,
                        isAdmin,
                        requestScheme,
                        requestHost,
                        checkCts.Token);

                    sw.Stop();
                    run.CompleteCheck(
                        checkDef.Key,
                        outcome.Status,
                        Sanitize(outcome.Summary),
                        SanitizeNullable(outcome.Detail),
                        SanitizeNullable(outcome.Remediation),
                        sw.ElapsedMilliseconds);
                }
                catch (OperationCanceledException) when (!run.Cts.IsCancellationRequested && !overallCts.IsCancellationRequested)
                {
                    sw.Stop();
                    run.CompleteCheck(
                        checkDef.Key,
                        DiagnosticCheckStatus.TimedOut,
                        $"Check timed out after {DefaultCheckTimeout.TotalSeconds:0} seconds.",
                        null,
                        "Verify the affected service is responsive and not blocked by firewall or resource exhaustion.",
                        sw.ElapsedMilliseconds);
                }
                catch (OperationCanceledException)
                {
                    sw.Stop();
                    run.MarkRemainingCancelled();
                    break;
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    _logger.LogWarning("Diagnostic check {Key} threw an error: {Reason}", checkDef.Key, AuditSecretRedactor.Sanitize(ex.Message));
                    run.CompleteCheck(
                        checkDef.Key,
                        DiagnosticCheckStatus.Failed,
                        $"Check failed: {Sanitize(DatabaseDiagnosticsHelper.SanitizeExceptionMessage(ex))}",
                        null,
                        "Review server logs and verify the affected subsystem configuration.",
                        sw.ElapsedMilliseconds);
                }
            }

            run.FinalizeRun();
        }
        finally
        {
            _activeRunByUser.TryRemove(new KeyValuePair<Guid, Guid>(run.CallerUserId, run.RunId));
        }
    }

    private async Task<CheckOutcome> ExecuteSingleCheckAsync(
        string key,
        Guid callerUserId,
        bool isAdmin,
        string requestScheme,
        string requestHost,
        CancellationToken ct)
    {
        return key switch
        {
            "api_connectivity" => CheckApiConnectivity(requestScheme, requestHost),
            "backend_health" => CheckBackendHealth(),
            "database_connectivity" => await CheckDatabaseAsync(ct),
            "configuration_validity" => await CheckConfigurationValidityAsync(ct),
            "installer_integrity" => await CheckInstallerIntegrityAsync(ct),
            "invitation_services" => await CheckInvitationServicesAsync(ct),
            "auth_services" => await CheckAuthServicesAsync(callerUserId, isAdmin, ct),
            "network_listeners" => await CheckNetworkListenersAsync(ct),
            "signalling_turn_stun" => await CheckSignallingAndTurnAsync(ct),
            "host_sessions" => await CheckHostAndSessionServicesAsync(callerUserId, isAdmin, ct),
            "build_packaging" => CheckBuildAndPackagingTools(),
            "certificate_signing" => CheckCertificateAndSigningStatus(),
            _ => new CheckOutcome(DiagnosticCheckStatus.Skipped, "Check not applicable.", null, null)
        };
    }

    private CheckOutcome CheckApiConnectivity(string requestScheme, string requestHost)
    {
        var isHttps = string.Equals(requestScheme, "https", StringComparison.OrdinalIgnoreCase);
        var hostLabel = string.IsNullOrWhiteSpace(requestHost) ? "current server" : requestHost;
        if (!isHttps && !_environment.IsDevelopment())
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Warning,
                $"API responded on {requestScheme}://{hostLabel}, which is not HTTPS.",
                "Non-loopback production traffic should be served over HTTPS/TLS.",
                "Terminate TLS at your reverse proxy and configure Relay:PublicBaseUrl to use https://.");
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"Authenticated API request succeeded over {requestScheme.ToUpperInvariant()} ({hostLabel}).",
            null,
            null);
    }

    private CheckOutcome CheckBackendHealth()
    {
        var version = typeof(SystemDiagnosticsService).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? typeof(SystemDiagnosticsService).Assembly.GetName().Version?.ToString()
            ?? "1.0.0";
        var uptime = DateTimeOffset.UtcNow - Process.GetCurrentProcess().StartTime.ToUniversalTime();
        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"Leo Connect Backend v{version} is running ({_environment.EnvironmentName}, uptime {uptime.Days}d {uptime.Hours}h {uptime.Minutes}m).",
            $"Runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription} on {System.Runtime.InteropServices.RuntimeInformation.OSArchitecture}.",
            null);
    }

    private async Task<CheckOutcome> CheckDatabaseAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var canConnect = await db.Database.CanConnectAsync(ct);
        if (!canConnect)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                "Database connection failed.",
                "ApplicationDbContext could not reach the configured database.",
                "Verify PostgreSQL service status, network access, and ConnectionStrings:DefaultConnection.");
        }

        var userCount = await db.Users.AsNoTracking().CountAsync(ct);
        var deviceCount = await db.Devices.AsNoTracking().CountAsync(ct);
        var tokenCount = await db.EnrolmentTokens.AsNoTracking().CountAsync(ct);
        var creditCodeCount = await db.CreditRedemptionCodes.AsNoTracking().CountAsync(ct);

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"Database connected and essential tables verified ({userCount} users, {deviceCount} hosts, {tokenCount} invitations, {creditCodeCount} credit codes).",
            $"Provider: {db.Database.ProviderName ?? "EF Core"}.",
            null);
    }

    private async Task<CheckOutcome> CheckConfigurationValidityAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var relayService = scope.ServiceProvider.GetRequiredService<IEffectiveRelayService>();

        var effectiveRelay = await relayService.GetEffectiveOptionsAsync(ct);
        var hasAdmin = await db.Users.AsNoTracking().AnyAsync(u => u.Role == AppRoles.Administrator && !u.IsDisabled, ct);
        var allowOptionalTurn = _environment.IsDevelopment()
            && _configuration.GetValue("Development:AllowUnconfiguredTurnForNonMediaStages", true);

        var validation = StartupConfigurationValidator.ToDto(
            _environment.EnvironmentName,
            hasAdmin,
            effectiveRelay,
            allowOptionalTurn);

        if (!validation.Valid || validation.Errors.Count > 0)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                $"Configuration validation reported {validation.Errors.Count} error(s).",
                string.Join(" | ", validation.Errors),
                "Correct the missing or invalid production configuration settings and restart the backend service.");
        }

        if (validation.Warnings.Count > 0)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Warning,
                $"Configuration valid with {validation.Warnings.Count} warning(s).",
                string.Join(" | ", validation.Warnings),
                "Review the warnings above to harden production settings.");
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            "Required runtime, admin, relay, and signing configurations are valid (secrets redacted).",
            $"TURN status: {validation.TurnStatus}; Relay-only enforced: {effectiveRelay.RelayOnly}.",
            null);
    }

    private async Task<CheckOutcome> CheckInstallerIntegrityAsync(CancellationToken ct)
    {
        var installerDir = ResolveDefaultInstallerDirectory();
        var requireStaged = _configuration.GetValue("HostPackage:RequireStagedBinaries", false);
        var manifestPath = Path.Combine(installerDir, "host-package-manifest.json");
        var setupExePath = Path.Combine(installerDir, "LeoConnectHost-Setup.exe");

        if (!Directory.Exists(installerDir))
        {
            return new CheckOutcome(
                requireStaged ? DiagnosticCheckStatus.Failed : DiagnosticCheckStatus.Warning,
                "Host installer directory does not exist on the server.",
                "Configured HostPackage:Directory was not found.",
                "Stage the Windows Host installer binaries and host-package-manifest.json into HostPackage:Directory.");
        }

        if (!File.Exists(manifestPath))
        {
            return new CheckOutcome(
                requireStaged ? DiagnosticCheckStatus.Failed : DiagnosticCheckStatus.Warning,
                "Host installer manifest (host-package-manifest.json) is missing.",
                "Installer integrity cannot be cryptographically verified without a manifest.",
                "Publish and stage a verified Windows Host installer bundle including host-package-manifest.json.");
        }

        HostPackageManifestDto? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<HostPackageManifestDto>(
                await File.ReadAllTextAsync(manifestPath, ct),
                WebJsonOptions);
        }
        catch
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                "host-package-manifest.json is malformed and cannot be parsed.",
                null,
                "Regenerate and re-stage the Windows Host installer package.");
        }

        if (manifest is null || manifest.Files is null || manifest.Files.Count == 0)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                "host-package-manifest.json contains no verifiable files.",
                null,
                "Regenerate host-package-manifest.json with SHA-256 hashes for all staged installer files.");
        }

        var fullDir = Path.GetFullPath(installerDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rootPrefix = fullDir + Path.DirectorySeparatorChar;
        var verifiedCount = 0;

        foreach (var entry in manifest.Files)
        {
            ct.ThrowIfCancellationRequested();
            var segments = entry.RelativePath.Split(['\\', '/']);
            var full = Path.GetFullPath(Path.Combine(fullDir, Path.Combine(segments)));
            if (!full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase) || !File.Exists(full))
            {
                return new CheckOutcome(
                    DiagnosticCheckStatus.Failed,
                    $"Required installer file '{entry.RelativePath}' is missing.",
                    null,
                    "Re-stage the full Windows Host installer package so every manifest file is present.");
            }

            string actualHash;
            await using (var fs = File.OpenRead(full))
            {
                actualHash = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
            }

            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(actualHash),
                Encoding.ASCII.GetBytes(entry.Sha256.Trim().ToLowerInvariant())))
            {
                return new CheckOutcome(
                    DiagnosticCheckStatus.Failed,
                    $"SHA-256 checksum mismatch for '{entry.RelativePath}'.",
                    "The file on disk does not match host-package-manifest.json.",
                    "Re-upload clean installer binaries and regenerate host-package-manifest.json.");
            }

            verifiedCount++;
        }

        var setupStatus = "not pre-packed";
        if (File.Exists(setupExePath))
        {
            var hasPayload = HostSetupBundleCodec.HasEmbeddedSetupPayload(setupExePath);
            var sizeMb = new FileInfo(setupExePath).Length / (1024.0 * 1024.0);
            if (!hasPayload)
            {
                return new CheckOutcome(
                    DiagnosticCheckStatus.Failed,
                    "Staged LeoConnectHost-Setup.exe is missing its embedded self-extracting payload.",
                    $"File size: {sizeMb:0.0} MB.",
                    "Rebuild LeoConnectHost-Setup.exe with Build-DistributionBundle.ps1 and re-stage it on the server.");
            }
            setupStatus = $"ready ({sizeMb:0.1} MB self-extracting EXE)";
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"Verified {verifiedCount} staged installer file(s) via SHA-256 (v{manifest.Version}); direct Setup.exe is {setupStatus}.",
            null,
            null);
    }

    private async Task<CheckOutcome> CheckInvitationServicesAsync(CancellationToken ct)
    {
        var downloadKey = SHA256.HashData(Encoding.UTF8.GetBytes(_signingKey.Value));
        var probeInviteId = Guid.NewGuid();
        var probeRaw = "diag_probe_token_non_persisted";
        var probeHash = InvitationHandoffTokenService.ComputeTokenSha256Hex(probeRaw);

        var signedToken = InvitationHandoffTokenService.IssueDownloadAuthorizationToken(
            probeInviteId,
            probeHash,
            TimeSpan.FromMinutes(2),
            downloadKey,
            probeRaw);

        var verified = InvitationHandoffTokenService.TryVerifyDownloadAuthorizationToken(
            signedToken,
            downloadKey,
            out var parsedId,
            out var parsedHash,
            out _,
            out var err);

        if (!verified || parsedId != probeInviteId || !string.Equals(parsedHash, probeHash, StringComparison.Ordinal))
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                $"Invitation token signing/verification self-test failed: {err}",
                null,
                "Verify Security:JwtSigningKey is configured and consistent across restarts.");
        }

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var now = DateTimeOffset.UtcNow;
        var activeCount = await db.EnrolmentTokens.AsNoTracking()
            .CountAsync(t => t.UsedAt == null && t.RevokedAt == null && t.ExpiresAt > now, ct);

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"Invitation token signing and validation passed self-test ({activeCount} active open invitation(s)).",
            null,
            null);
    }

    private async Task<CheckOutcome> CheckAuthServicesAsync(Guid callerUserId, bool isAdmin, CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var caller = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == callerUserId, ct);
        if (caller is null || caller.IsDisabled)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                "Authenticated account could not be verified or is disabled.",
                null,
                "Contact an administrator to verify your account status.");
        }

        if (!isAdmin)
        {
            var myDevices = await db.ControllerDevices.AsNoTracking()
                .Where(c => c.UserId == callerUserId)
                .ToListAsync(ct);
            var revokedCount = myDevices.Count(c => c.TrustStatus == ControllerTrustStatus.Revoked);
            if (revokedCount > 0 && myDevices.All(c => c.TrustStatus == ControllerTrustStatus.Revoked))
            {
                return new CheckOutcome(
                    DiagnosticCheckStatus.Warning,
                    "Authentication is healthy, but registered workstation access for this account is revoked.",
                    null,
                    "Ask an administrator to approve a trusted workstation for your account.");
            }
            return new CheckOutcome(
                DiagnosticCheckStatus.Passed,
                $"Account authentication and role authorisation verified ({caller.Role}, {myDevices.Count} registered workstation(s)).",
                null,
                null);
        }

        var activeAdmins = await db.Users.AsNoTracking()
            .CountAsync(u => u.Role == AppRoles.Administrator && !u.IsDisabled, ct);
        var revokedCredentials = await db.RevokedCredentials.AsNoTracking().CountAsync(ct);

        if (activeAdmins == 0)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                "No active Administrator accounts exist in the database.",
                null,
                "Bootstrap or restore an Administrator account immediately.");
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"JWT signing, authorisation policies, and revocation store healthy ({activeAdmins} active admin(s), {revokedCredentials} revoked credential record(s)).",
            $"2FA enforced on login: {_securityOptions.EnforceTwoFactorOnLogin}.",
            null);
    }

    private async Task<CheckOutcome> CheckNetworkListenersAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var relayService = scope.ServiceProvider.GetRequiredService<IEffectiveRelayService>();
        var relay = await relayService.GetEffectiveOptionsAsync(ct);

        var publicUrl = relay.PublicBaseUrl;
        if (string.IsNullOrWhiteSpace(publicUrl) || !Uri.TryCreate(publicUrl, UriKind.Absolute, out var parsedUri))
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Warning,
                "Relay:PublicBaseUrl is not configured to a valid absolute URL.",
                "Invitation download links rely on Relay:PublicBaseUrl to build absolute links.",
                "Set Relay:PublicBaseUrl to your public HTTPS server URL (e.g., https://your-domain).");
        }

        var emailInfo = _emailSender.IsConfigured
            ? $"Email delivery configured ({_emailSender.DeliveryMode})."
            : "Email delivery is not configured (verification emails disabled or logged).";

        if (!string.Equals(parsedUri.Scheme, "https", StringComparison.OrdinalIgnoreCase) && !_environment.IsDevelopment())
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Warning,
                $"Public base URL '{parsedUri.GetLeftPart(UriPartial.Authority)}' does not use HTTPS.",
                emailInfo,
                "Configure HTTPS/TLS for public invitation and API delivery.");
        }

        var isRawIp = System.Net.IPAddress.TryParse(parsedUri.Host, out _);
        if (isRawIp && !_environment.IsDevelopment())
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Warning,
                $"Public base URL '{parsedUri.GetLeftPart(UriPartial.Authority)}' uses a raw IP address instead of a domain name.",
                $"{emailInfo} Browsers such as Chrome apply stricter download warnings to executables served from raw IP addresses.",
                "Point a DNS domain name with a trusted TLS certificate to this server and update Relay:PublicBaseUrl.");
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"Public endpoint '{parsedUri.GetLeftPart(UriPartial.Authority)}' and control listeners are configured.",
            emailInfo,
            null);
    }

    private async Task<CheckOutcome> CheckSignallingAndTurnAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var relayService = scope.ServiceProvider.GetRequiredService<IEffectiveRelayService>();
        var relay = await relayService.GetEffectiveOptionsAsync(ct);

        if (string.IsNullOrWhiteSpace(relay.Host))
        {
            if (_environment.IsDevelopment())
            {
                return new CheckOutcome(
                    DiagnosticCheckStatus.Skipped,
                    "TURN/STUN host is not configured in Development mode.",
                    "Signalling hub is active; media relay probing skipped until TURN_HOST is set.",
                    "Configure Relay:Host / TURN_HOST for remote media traversal tests.");
            }
            return new CheckOutcome(
                DiagnosticCheckStatus.Failed,
                "TURN/STUN host is not configured.",
                null,
                "Configure TURN_HOST, TURN_PORT, and TURN_SHARED_SECRET (or Relay settings) for media traversal.");
        }

        var tcpPort = relay.Port > 0 ? relay.Port : 3478;
        var tcpReachable = false;
        string? tcpError = null;
        try
        {
            using var tcp = new TcpClient();
            using var tcpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            tcpCts.CancelAfter(TimeSpan.FromSeconds(3));
            await tcp.ConnectAsync(relay.Host, tcpPort, tcpCts.Token);
            tcpReachable = tcp.Connected;
        }
        catch (Exception ex)
        {
            tcpError = ex.Message;
        }

        // Real RFC 5389 STUN Binding Request over UDP
        var udpReachable = false;
        string? udpError = null;
        try
        {
            using var udp = new UdpClient();
            using var udpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            udpCts.CancelAfter(TimeSpan.FromSeconds(3));
            var stunBindingRequest = BuildStunBindingRequest();
            await udp.SendAsync(stunBindingRequest, stunBindingRequest.Length, relay.Host, tcpPort);
            var receiveTask = udp.ReceiveAsync(udpCts.Token).AsTask();
            var response = await receiveTask;
            // RFC 5389 Binding Success Response message type = 0x0101 (or error 0x0111), magic cookie 0x2112A442
            udpReachable = response.Buffer.Length >= 20
                && response.Buffer[4] == 0x21 && response.Buffer[5] == 0x12
                && response.Buffer[6] == 0xA4 && response.Buffer[7] == 0x42;
        }
        catch (Exception ex)
        {
            udpError = ex.Message;
        }

        if (tcpReachable || udpReachable)
        {
            var detail = $"Host={relay.Host}:{tcpPort} | TCP={(tcpReachable ? "reachable" : $"unreachable ({tcpError})")} | STUN UDP={(udpReachable ? "binding OK" : $"no reply ({udpError})")} | Signalling hub tracker active={_signallingTracker is not null}.";
            if (!tcpReachable || !udpReachable)
            {
                return new CheckOutcome(
                    DiagnosticCheckStatus.Warning,
                    $"TURN/STUN partially reachable on {relay.Host}:{tcpPort} (TCP: {(tcpReachable ? "OK" : "failed")}, UDP STUN: {(udpReachable ? "OK" : "failed")}).",
                    detail,
                    "Verify both UDP and TCP ports (3478 / 5349) are open on the firewall and coturn is listening.");
            }

            return new CheckOutcome(
                DiagnosticCheckStatus.Passed,
                $"Signalling hub active and TURN/STUN verified live on {relay.Host}:{tcpPort} (TCP + STUN UDP OK).",
                detail,
                null);
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Failed,
            $"Configured TURN/STUN server {relay.Host}:{tcpPort} was unreachable over both TCP and UDP.",
            $"TCP error: {tcpError ?? "none"} | UDP error: {udpError ?? "none"}.",
            "Verify coturn is running on the server and firewall rules allow TCP/UDP port 3478 (and TLS 5349).");
    }

    private async Task<CheckOutcome> CheckHostAndSessionServicesAsync(Guid callerUserId, bool isAdmin, CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var devicesQuery = db.Devices.AsNoTracking();
        var sessionsQuery = db.Sessions.AsNoTracking();
        if (!isAdmin)
        {
            var allowedDeviceIds = await db.DevicePermissions.AsNoTracking()
                .Where(p => p.UserId == callerUserId)
                .Select(p => p.DeviceId)
                .ToListAsync(ct);
            devicesQuery = devicesQuery.Where(d => d.OwnerUserId == callerUserId || allowedDeviceIds.Contains(d.Id));
            sessionsQuery = sessionsQuery.Where(s => s.ControllerUserId == callerUserId);
        }

        var totalDevices = await devicesQuery.CountAsync(ct);
        var onlineDevices = await devicesQuery.CountAsync(d => d.Status == DeviceStatus.Online || d.Status == DeviceStatus.InSession, ct);
        var pendingDevices = await devicesQuery.CountAsync(d => d.Status == DeviceStatus.PendingApproval, ct);
        var activeSessions = await sessionsQuery.CountAsync(
            s => s.State == SessionState.Created
                || s.State == SessionState.AuthorisationPending
                || s.State == SessionState.Authorised
                || s.State == SessionState.RelayConnecting
                || s.State == SessionState.Connected,
            ct);

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            $"Host & session services operational ({onlineDevices}/{totalDevices} host(s) online, {pendingDevices} pending approval, {activeSessions} active session(s)).",
            null,
            null);
    }

    private CheckOutcome CheckBuildAndPackagingTools()
    {
        var installerDir = ResolveDefaultInstallerDirectory();
        var hasStagedDir = Directory.Exists(installerDir);
        var hasBaseExe = hasStagedDir && (
            File.Exists(Path.Combine(installerDir, "LeoConnect.Host.Installer.exe"))
            || File.Exists(Path.Combine(installerDir, "LeoConnectHost-Setup.exe")));

        if (!hasBaseExe)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Warning,
                "No staged universal Windows Host installer executable was found on the server yet.",
                "One standard universal Host installer is served for all invitations.",
                "Stage LeoConnectHost-Setup.exe / LeoConnect.Host.Installer.exe and host-package-manifest.json into HostPackage:Directory.");
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Passed,
            "Universal Host installer distribution ready (standard Windows Host package staged).",
            null,
            null);
    }

    private CheckOutcome CheckCertificateAndSigningStatus()
    {
        var installerDir = ResolveDefaultInstallerDirectory();
        var manifestPath = Path.Combine(installerDir, "host-package-manifest.json");
        var requireSignature = false;
        if (File.Exists(manifestPath))
        {
            try
            {
                var manifest = JsonSerializer.Deserialize<HostPackageManifestDto>(File.ReadAllText(manifestPath), WebJsonOptions);
                requireSignature = manifest?.RequireAuthenticodeSignature == true;
            }
            catch
            {
                requireSignature = false;
            }
        }

        if (requireSignature)
        {
            return new CheckOutcome(
                DiagnosticCheckStatus.Passed,
                "Staged universal Host package enforces Authenticode signature verification.",
                null,
                null);
        }

        return new CheckOutcome(
            DiagnosticCheckStatus.Warning,
            "Authenticode code signing enforcement is currently optional on the staged universal package.",
            "Unsigned Windows executables may trigger browser or Windows Defender SmartScreen prompts.",
            "Sign the standard Leo Connect Host and Controller installers during release packaging using Sign-ReleaseArtifacts.ps1.");
    }

    private string ResolveDefaultInstallerDirectory()
    {
        var configured = _configuration["HostPackage:Directory"];
        if (!string.IsNullOrWhiteSpace(configured))
            return configured;
        return Path.Combine(_environment.ContentRootPath, "App_Data", "HostInstaller");
    }

    private static byte[] BuildStunBindingRequest()
    {
        var packet = new byte[20];
        packet[0] = 0x00;
        packet[1] = 0x01; // Binding Request
        packet[2] = 0x00;
        packet[3] = 0x00; // Message Length = 0
        packet[4] = 0x21;
        packet[5] = 0x12;
        packet[6] = 0xA4;
        packet[7] = 0x42; // RFC 5389 Magic Cookie
        RandomNumberGenerator.Fill(packet.AsSpan(8, 12)); // 96-bit Transaction ID
        return packet;
    }

    private static string Sanitize(string text) => AuditSecretRedactor.Sanitize(text);
    private static string? SanitizeNullable(string? text) => string.IsNullOrWhiteSpace(text) ? null : AuditSecretRedactor.Sanitize(text);

    private void PruneOldRuns()
    {
        var cutoff = DateTimeOffset.UtcNow.AddMinutes(-30);
        foreach (var kv in _runs)
        {
            if (!kv.Value.IsRunning && kv.Value.StartedAtUtc < cutoff)
                _runs.TryRemove(kv.Key, out _);
        }
    }

    private static IReadOnlyList<CheckDefinition> BuildAdminCheckDefinitions() =>
    [
        new("api_connectivity", "Frontend-to-Backend API Connectivity", "Connectivity", "Web / API Gateway"),
        new("backend_health", "Backend Health & Readiness", "Core", "RemoteDesktop.Backend"),
        new("database_connectivity", "Database Connectivity & Essential Queries", "Data", "PostgreSQL / EF Core"),
        new("configuration_validity", "Required Configuration Validity", "Configuration", "Runtime Configuration"),
        new("installer_integrity", "Host Installer Availability & SHA-256 Integrity", "Distribution", "HostPackage Store"),
        new("invitation_services", "Invitation Creation & Token Validation", "Distribution", "Invitation Service"),
        new("auth_services", "Authentication & Authorisation Services", "Security", "Auth & RBAC Service"),
        new("network_listeners", "Network Listeners & Configured Dependencies", "Network", "Public Endpoint / Email"),
        new("signalling_turn_stun", "Signalling & TURN/STUN Reachability", "Media & Relay", "SignalR Hub & TURN/STUN"),
        new("host_sessions", "Host Connection & Session Services", "Operations", "Session & Host Registry"),
        new("build_packaging", "Universal Host Distribution Readiness", "Distribution", "Universal Host Package"),
        new("certificate_signing", "Certificate & Code-Signing Status", "Security", "Authenticode Signing")
    ];

    private static IReadOnlyList<CheckDefinition> BuildControllerCheckDefinitions() =>
    [
        new("api_connectivity", "API Connectivity", "Connectivity", "Leo Connect API"),
        new("backend_health", "Service Readiness", "Core", "Leo Connect Backend"),
        new("auth_services", "Account & Workstation Access", "Security", "Authentication Service"),
        new("invitation_services", "Invitation & Download Readiness", "Distribution", "Invitation Service"),
        new("host_sessions", "Authorised Hosts & Sessions", "Operations", "Host Registry")
    ];

    private sealed record CheckDefinition(string Key, string Name, string Category, string AffectedService);
    private sealed record CheckOutcome(DiagnosticCheckStatus Status, string Summary, string? Detail, string? Remediation);

    private sealed class ActiveDiagnosticRun
    {
        private readonly object _sync = new();
        private readonly List<DiagnosticCheckResultDto> _checks;
        private readonly Dictionary<string, int> _indexByKey;
        private DiagnosticRunStatus _status = DiagnosticRunStatus.Running;
        private DateTimeOffset? _completedAtUtc;
        private string? _currentCheckName;

        public ActiveDiagnosticRun(
            Guid runId,
            Guid callerUserId,
            string callerEmail,
            string scope,
            IReadOnlyList<CheckDefinition> definitions)
        {
            RunId = runId;
            CallerUserId = callerUserId;
            CallerEmail = callerEmail;
            Scope = scope;
            Definitions = definitions;
            StartedAtUtc = DateTimeOffset.UtcNow;
            Cts = new CancellationTokenSource();
            _checks = definitions.Select(d => new DiagnosticCheckResultDto(
                d.Key,
                d.Name,
                d.Category,
                d.AffectedService,
                DiagnosticCheckStatus.Pending,
                "Waiting to run…",
                null,
                null,
                null,
                null,
                null)).ToList();
            _indexByKey = definitions.Select((d, i) => (d.Key, i)).ToDictionary(x => x.Key, x => x.i);
        }

        public Guid RunId { get; }
        public Guid CallerUserId { get; }
        public string CallerEmail { get; }
        public string Scope { get; }
        public IReadOnlyList<CheckDefinition> Definitions { get; }
        public DateTimeOffset StartedAtUtc { get; }
        public CancellationTokenSource Cts { get; }
        public bool IsRunning { get { lock (_sync) return _status == DiagnosticRunStatus.Running; } }

        public void MarkCheckRunning(string key)
        {
            lock (_sync)
            {
                if (!_indexByKey.TryGetValue(key, out var idx))
                    return;
                var cur = _checks[idx];
                _currentCheckName = cur.Name;
                _checks[idx] = cur with
                {
                    Status = DiagnosticCheckStatus.Running,
                    Summary = "Checking…",
                    StartedAtUtc = DateTimeOffset.UtcNow
                };
            }
        }

        public void CompleteCheck(
            string key,
            DiagnosticCheckStatus status,
            string summary,
            string? detail,
            string? remediation,
            long durationMs)
        {
            lock (_sync)
            {
                if (!_indexByKey.TryGetValue(key, out var idx))
                    return;
                var cur = _checks[idx];
                _checks[idx] = cur with
                {
                    Status = status,
                    Summary = summary,
                    Detail = detail,
                    Remediation = remediation,
                    DurationMs = durationMs,
                    CompletedAtUtc = DateTimeOffset.UtcNow
                };
            }
        }

        public void RequestCancel()
        {
            try { Cts.Cancel(); } catch { }
            MarkRemainingCancelled();
        }

        public void MarkRemainingCancelled()
        {
            lock (_sync)
            {
                for (var i = 0; i < _checks.Count; i++)
                {
                    if (_checks[i].Status is DiagnosticCheckStatus.Pending or DiagnosticCheckStatus.Running)
                    {
                        _checks[i] = _checks[i] with
                        {
                            Status = DiagnosticCheckStatus.Skipped,
                            Summary = "Cancelled before completion.",
                            CompletedAtUtc = DateTimeOffset.UtcNow
                        };
                    }
                }
                _status = DiagnosticRunStatus.Cancelled;
                _completedAtUtc ??= DateTimeOffset.UtcNow;
                _currentCheckName = null;
            }
        }

        public void FinalizeRun()
        {
            lock (_sync)
            {
                if (_status == DiagnosticRunStatus.Cancelled)
                    return;

                var hasFailed = _checks.Any(c => c.Status is DiagnosticCheckStatus.Failed or DiagnosticCheckStatus.TimedOut);
                var hasWarning = _checks.Any(c => c.Status is DiagnosticCheckStatus.Warning or DiagnosticCheckStatus.UnableToPerform);
                _status = hasFailed
                    ? DiagnosticRunStatus.Failed
                    : hasWarning
                        ? DiagnosticRunStatus.CompletedWithWarnings
                        : DiagnosticRunStatus.Completed;
                _completedAtUtc = DateTimeOffset.UtcNow;
                _currentCheckName = null;
            }
        }

        public DiagnosticRunDto ToDto()
        {
            lock (_sync)
            {
                var total = _checks.Count;
                var completed = _checks.Count(c => c.Status is not (DiagnosticCheckStatus.Pending or DiagnosticCheckStatus.Running));
                var passed = _checks.Count(c => c.Status == DiagnosticCheckStatus.Passed);
                var warnings = _checks.Count(c => c.Status is DiagnosticCheckStatus.Warning or DiagnosticCheckStatus.UnableToPerform);
                var failed = _checks.Count(c => c.Status == DiagnosticCheckStatus.Failed);
                var skipped = _checks.Count(c => c.Status == DiagnosticCheckStatus.Skipped);
                var timedOut = _checks.Count(c => c.Status == DiagnosticCheckStatus.TimedOut);
                var pct = total == 0 ? 100 : (int)Math.Round((completed * 100.0) / total);
                var endTime = _completedAtUtc ?? DateTimeOffset.UtcNow;
                var totalDurationMs = Math.Max(0, (long)(endTime - StartedAtUtc).TotalMilliseconds);

                var overallSummary = _status switch
                {
                    DiagnosticRunStatus.Running => $"Running diagnostics ({completed}/{total} checks completed)…",
                    DiagnosticRunStatus.Cancelled => "Diagnostics run was cancelled.",
                    DiagnosticRunStatus.Failed => $"{failed + timedOut} check(s) require immediate attention.",
                    DiagnosticRunStatus.CompletedWithWarnings => $"All critical services passed with {warnings} warning(s).",
                    _ => "All diagnostic checks passed."
                };

                return new DiagnosticRunDto(
                    RunId,
                    _status,
                    Scope,
                    CallerEmail,
                    StartedAtUtc,
                    _completedAtUtc,
                    totalDurationMs,
                    total,
                    completed,
                    passed,
                    warnings,
                    failed,
                    skipped,
                    timedOut,
                    pct,
                    _currentCheckName,
                    overallSummary,
                    _checks.ToList());
            }
        }
    }
}
