using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class InMemoryTestEmailSender : IEmailSender
{
    private readonly object _sync = new();
    private readonly List<EmailMessage> _sent = new();

    public bool IsConfigured => true;
    public string DeliveryMode => "InMemoryTest";

    public IReadOnlyList<EmailMessage> SentMessages
    {
        get { lock (_sync) return _sent.ToList(); }
    }

    public Task<EmailSendResult> SendAsync(EmailMessage message, CancellationToken ct = default)
    {
        lock (_sync)
            _sent.Add(message);
        return Task.FromResult(new EmailSendResult(true, DeliveryMode));
    }

    public void Clear()
    {
        lock (_sync)
            _sent.Clear();
    }
}

public sealed class BackendTestFactory : WebApplicationFactory<Program>
{
    private readonly string _dbName = $"rdp-test-{Guid.NewGuid():N}";
    private readonly bool _turnConfigured;
    private readonly int _authRateLimitPermitCount;
    private readonly bool _relayOnly;
    private readonly bool _requireEmailVerification;
    private readonly bool _enforceTwoFactorOnLogin;
    private readonly int _cooldownSeconds;
    private readonly string? _publicBaseUrl;
    private readonly string _environmentName;

    public InMemoryTestEmailSender EmailCapture { get; } = new();

    public BackendTestFactory(
        bool turnConfigured = true,
        int authRateLimitPermitCount = 50,
        bool relayOnly = true,
        bool requireEmailVerification = false,
        bool enforceTwoFactorOnLogin = false,
        int cooldownSeconds = 0,
        string? publicBaseUrl = null,
        string environmentName = "Development")
    {
        _turnConfigured = turnConfigured;
        _authRateLimitPermitCount = authRateLimitPermitCount;
        _relayOnly = relayOnly;
        _requireEmailVerification = requireEmailVerification;
        _enforceTwoFactorOnLogin = enforceTwoFactorOnLogin;
        _cooldownSeconds = cooldownSeconds;
        _publicBaseUrl = publicBaseUrl;
        _environmentName = environmentName;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(_environmentName);
        builder.ConfigureAppConfiguration((_, cfg) =>
        {
            var dict = new Dictionary<string, string?>
            {
                ["Testing:UseInMemoryDatabase"] = "true",
                ["Security:SessionSecret"] = "test-signing-key-with-more-than-32-characters-0123456789",
                ["Security:AuthRateLimitPermitCount"] = _authRateLimitPermitCount.ToString(),
                ["Security:RequireEmailVerification"] = _requireEmailVerification.ToString(),
                ["Security:EnforceTwoFactorOnLogin"] = _enforceTwoFactorOnLogin.ToString(),
                ["Security:EmailResendCooldownSeconds"] = _cooldownSeconds.ToString(),
                ["Security:ForgotPasswordCooldownSeconds"] = _cooldownSeconds.ToString(),
                ["Relay:Host"] = _turnConfigured ? "turn.test.local" : string.Empty,
                ["Relay:Port"] = "3478",
                ["Relay:Transport"] = "udp",
                ["Relay:Realm"] = "turn.test.local",
                ["Relay:RelayOnly"] = _relayOnly.ToString(),
                ["Relay:SharedSecret"] = _turnConfigured ? "0123456789abcdef0123456789abcdef" : string.Empty,
                ["Development:AllowUnconfiguredTurnForNonMediaStages"] = "true"
            };
            if (!string.IsNullOrWhiteSpace(_publicBaseUrl))
            {
                dict["Relay:PublicBaseUrl"] = _publicBaseUrl;
            }
            cfg.AddInMemoryCollection(dict);
        });

        builder.ConfigureServices(services =>
        {
            services.AddDbContext<ApplicationDbContext>(opt => opt.UseInMemoryDatabase(_dbName));
            services.AddSingleton<IEmailSender>(EmailCapture);
        });
    }
}

public sealed class BackendIntegrationTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task ProtectedEndpoint_RejectsUnauthenticatedCaller()
    {
        await using var factory = new BackendTestFactory();
        using var client = factory.CreateClient();

        var res = await client.GetAsync("/api/config/runtime");
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task RefreshTokenRotation_AndLogoutRevocation_AndReuseDetection_Work()
    {
        await using var factory = new BackendTestFactory();
        using var client = factory.CreateClient();

        var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin@remotedesktop.local",
            "Primary Admin",
            "AdminPassphrase#2026"));
        var auth1 = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        Assert.NotNull(auth1?.RefreshToken);

        // Rotate refresh token
        var refreshRes = await client.PostAsJsonAsync("/api/auth/refresh", new RefreshTokenRequestDto(auth1!.RefreshToken!));
        Assert.Equal(HttpStatusCode.OK, refreshRes.StatusCode);
        var auth2 = await refreshRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        Assert.NotNull(auth2?.RefreshToken);
        Assert.NotEqual(auth1.RefreshToken, auth2!.RefreshToken);

        // Replaying old refresh token triggers reuse detection and invalidates chain
        var replayRes = await client.PostAsJsonAsync("/api/auth/refresh", new RefreshTokenRequestDto(auth1.RefreshToken!));
        Assert.Equal(HttpStatusCode.Unauthorized, replayRes.StatusCode);

        var chainRevokedRes = await client.PostAsJsonAsync("/api/auth/refresh", new RefreshTokenRequestDto(auth2.RefreshToken!));
        Assert.Equal(HttpStatusCode.Unauthorized, chainRevokedRes.StatusCode);

        // Logout revokes current JWT jti immediately
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth2.AccessToken);
        var logoutRes = await client.PostAsJsonAsync("/api/auth/logout", new LogoutRequestDto(null));
        Assert.Equal(HttpStatusCode.OK, logoutRes.StatusCode);

        var afterLogout = await client.GetAsync("/api/config/runtime");
        Assert.Equal(HttpStatusCode.Unauthorized, afterLogout.StatusCode);
    }

    [Fact]
    public async Task AdminSetup_EnrolmentApprovalChallengeReplayRevocation_AndSignallingIsolation_WorkEndToEnd()
    {
        await using var factory = new BackendTestFactory();
        using var client = factory.CreateClient();

        // 1. First-run administrator claim
        var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin@remotedesktop.local",
            "Primary Admin",
            "AdminPassphrase#2026"));
        Assert.Equal(HttpStatusCode.Created, setupRes.StatusCode);
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        Assert.NotNull(adminAuth);

        // Runtime config must never expose TURN_SHARED_SECRET
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);
        var runtimeConfig = await client.GetFromJsonAsync<RuntimeConfigurationDto>("/api/config/runtime");
        Assert.NotNull(runtimeConfig);
        Assert.True(runtimeConfig!.TurnConfigured);
        Assert.Equal("turn.test.local", runtimeConfig.Turn!.Host);

        // 2. Create an unauthorized second user (Controller) who will later try hijacking a sessionId
        var user2Res = await client.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
            "outsider@remotedesktop.local",
            "Outsider Controller",
            AppRoles.Controller,
            "OutsiderPass#2026"));
        Assert.Equal(HttpStatusCode.Created, user2Res.StatusCode);

        var user2LoginRes = await client.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            "outsider@remotedesktop.local",
            "OutsiderPass#2026",
            null));
        var outsiderAuth = await user2LoginRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        Assert.NotNull(outsiderAuth);

        // 3. Issue single-use enrolment token and reject unauthorised / reused / invalid-key attempts
        using var anonClient = factory.CreateClient();
        var noTokenRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "ROGUE-PC", "Windows 11", "1.0.0", Convert.ToBase64String(new byte[32]), "ENR-INVALID-TOKEN",
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false)));
        Assert.Equal(HttpStatusCode.BadRequest, noTokenRes.StatusCode);

        var identityService = new DeviceIdentityService();
        var (roguePub, _, _) = identityService.CreateDeviceKeyPair();
        var badTokenRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "ROGUE-PC", "Windows 11", "1.0.0", roguePub, "ENR-INVALID-TOKEN",
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false)));
        Assert.Equal(HttpStatusCode.Forbidden, badTokenRes.StatusCode);

        var tokenRes = await client.PostAsync("/api/devices/enrolment-token", null);
        Assert.Equal(HttpStatusCode.Created, tokenRes.StatusCode);
        var enrolmentToken = await tokenRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>();
        Assert.NotNull(enrolmentToken);

        var (pubKey, privKey, _) = identityService.CreateDeviceKeyPair();
        var enrolRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "WORKSTATION-01",
            "Windows 11 Pro",
            "1.0.0",
            pubKey,
            enrolmentToken!.Token,
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false),
            MachineHardwareId: "hw-01"));
        Assert.Equal(HttpStatusCode.Created, enrolRes.StatusCode);
        var enrolledDevice = await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.NotNull(enrolledDevice);
        Assert.Equal(DeviceStatus.PendingApproval, enrolledDevice!.Status);
        Assert.False(enrolledDevice.IsApproved);
        Assert.Equal(adminAuth.UserId, enrolledDevice.OwnerUserId);

        // Reusing same enrolment token MUST be rejected
        var (pubKey2, _, _) = identityService.CreateDeviceKeyPair();
        var reusedTokenRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "WORKSTATION-02", "Windows 11 Pro", "1.0.0", pubKey2, enrolmentToken.Token,
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false)));
        Assert.Equal(HttpStatusCode.Forbidden, reusedTokenRes.StatusCode);

        // PendingApproval device MUST be rejected during challenge-response authentication
        var pendingChallengeRes = await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(enrolledDevice.Id));
        var pendingChallenge = await pendingChallengeRes.Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var pendingSig = identityService.SignChallenge(privKey, Convert.FromBase64String(pendingChallenge!.NonceBase64));
        var pendingAuthRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(enrolledDevice.Id, pendingChallenge.NonceBase64, Convert.ToBase64String(pendingSig)));
        Assert.Equal(HttpStatusCode.Forbidden, pendingAuthRes.StatusCode);

        // 4. Approve device & authenticate via ECDSA challenge-response + verify challenge replay prevention
        var approveRes = await client.PostAsync($"/api/devices/{enrolledDevice.Id}/approve", null);
        Assert.Equal(HttpStatusCode.OK, approveRes.StatusCode);

        var challengeRes = await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(enrolledDevice.Id));
        var challenge = await challengeRes.Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var sig = identityService.SignChallenge(privKey, Convert.FromBase64String(challenge!.NonceBase64));
        var devAuthRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(enrolledDevice.Id, challenge.NonceBase64, Convert.ToBase64String(sig)));
        Assert.Equal(HttpStatusCode.OK, devAuthRes.StatusCode);
        var deviceAuth = await devAuthRes.Content.ReadFromJsonAsync<DeviceAuthResponseDto>();
        Assert.NotNull(deviceAuth);

        // Replaying the same consumed challenge nonce MUST fail
        var replayAuthRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(enrolledDevice.Id, challenge.NonceBase64, Convert.ToBase64String(sig)));
        Assert.Equal(HttpStatusCode.Unauthorized, replayAuthRes.StatusCode);

        // 5. Admin authorises session
        var sessRes = await client.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            enrolledDevice.Id,
            null,
            "CONTROLLER-PC",
            RequestUnattended: false));
        Assert.Equal(HttpStatusCode.Created, sessRes.StatusCode);
        var session = await sessRes.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);
        Assert.NotNull(session);

        // 6. Outsider who merely knows session.Id CANNOT read session, fetch TURN creds, or join SignalR channel
        using var outsiderClient = factory.CreateClient();
        outsiderClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", outsiderAuth!.AccessToken);
        var outsiderGetSession = await outsiderClient.GetAsync($"/api/sessions/{session!.Id}");
        Assert.Equal(HttpStatusCode.Forbidden, outsiderGetSession.StatusCode);
        var outsiderTurn = await outsiderClient.PostAsync($"/api/sessions/{session.Id}/turn-credentials", null);
        Assert.Equal(HttpStatusCode.Forbidden, outsiderTurn.StatusCode);

        var hubUri = new Uri(factory.Server.BaseAddress, "/hubs/signalling");
        await using var outsiderHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(outsiderAuth.AccessToken);
            })
            .Build();
        await outsiderHub.StartAsync();
        await Assert.ThrowsAsync<HubException>(() => outsiderHub.InvokeAsync("JoinSessionChannel", session.Id));

        // 7. Authorised controller CAN join SignalR and non-relay candidates/pairs are rejected
        await using var adminHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(adminAuth.AccessToken);
            })
            .Build();
        await adminHub.StartAsync();
        await adminHub.InvokeAsync("JoinSessionChannel", session.Id);

        await Assert.ThrowsAsync<HubException>(() => adminHub.InvokeAsync(
            "ForwardIceCandidate",
            new IceCandidateDto(session.Id, "candidate:1 1 UDP 2122252543 192.168.1.10 50000 typ host", "0", 0, "host")));

        var relayConnRes = await client.PostAsJsonAsync($"/api/sessions/{session.Id}/transition",
            new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "Start TURN"));
        Assert.Equal(HttpStatusCode.OK, relayConnRes.StatusCode);

        // Direct P2P selected candidate pair must fail Connected transition
        var badConnectRes = await client.PostAsJsonAsync($"/api/sessions/{session.Id}/transition",
            new TransitionSessionRequestDto(
                SessionState.Connected,
                new SelectedCandidatePairDto(session.Id, "srflx", "relay", "udp", "198.51.100.2:49152", "succeeded"),
                "Attempt direct"));
        Assert.Equal(HttpStatusCode.BadRequest, badConnectRes.StatusCode);

        // 8. Start a second session and verify device revocation terminates it & blocks re-auth and existing device JWT
        var sess2Res = await client.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            enrolledDevice.Id, null, "CONTROLLER-PC", false));
        var session2 = await sess2Res.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);

        var revokeRes = await client.PostAsync($"/api/devices/{enrolledDevice.Id}/revoke", null);
        Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);

        var sessionsAfter = await client.GetFromJsonAsync<List<SessionDto>>("/api/sessions", JsonOptions);
        Assert.Contains(sessionsAfter!, s => s.Id == session2!.Id && s.State == SessionState.Revoked);

        var revokedChallenge = await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(enrolledDevice.Id));
        Assert.Equal(HttpStatusCode.Forbidden, revokedChallenge.StatusCode);

        using var revokedDeviceClient = factory.CreateClient();
        revokedDeviceClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", deviceAuth!.AccessToken);
        var revokedJwtCall = await revokedDeviceClient.GetAsync("/api/config/runtime");
        Assert.Equal(HttpStatusCode.Unauthorized, revokedJwtCall.StatusCode);
    }

    [Fact]
    public async Task UnattendedEnrolmentPackage_RevocationExpiryAndAutoApproval_WorkCorrectly()
    {
        await using var factory = new BackendTestFactory();
        using var client = factory.CreateClient();

        var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "owner-admin@remotedesktop.local", "Owner Admin", "AdminPassphrase#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        // Create package A and revoke it before use
        var pkgARes = await client.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("PC-REVOKED", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        Assert.Equal(HttpStatusCode.Created, pkgARes.StatusCode);
        var pkgAJson = await pkgARes.Content.ReadFromJsonAsync<JsonElement>();
        var pkgAId = pkgAJson.GetProperty("package").GetProperty("id").GetGuid();
        var bootAToken = pkgAJson.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        var revokePkgRes = await client.PostAsync($"/api/devices/enrolment-packages/{pkgAId}/revoke", null);
        Assert.Equal(HttpStatusCode.OK, revokePkgRes.StatusCode);

        var identityService = new DeviceIdentityService();
        var (pubA, _, _) = identityService.CreateDeviceKeyPair();
        using var anonClient = factory.CreateClient();
        var enrolRevoked = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "PC-REVOKED", "Windows 11", "1.0.0", pubA, bootAToken,
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false)));
        Assert.Equal(HttpStatusCode.Forbidden, enrolRevoked.StatusCode);

        // Create package B, enrol device automatically, verify auto-approval, ownership, unattended session, and reconnection
        var pkgBRes = await client.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("UNATTENDED-HOST-01", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        Assert.Equal(HttpStatusCode.Created, pkgBRes.StatusCode);
        var pkgBJson = await pkgBRes.Content.ReadFromJsonAsync<JsonElement>();
        var bootstrapB = JsonSerializer.Deserialize<EnrolmentBootstrapDto>(
            pkgBJson.GetProperty("bootstrap").GetRawText(),
            new JsonSerializerOptions(JsonSerializerDefaults.Web))!;

        var (pubB, privB, _) = identityService.CreateDeviceKeyPair();
        var enrolBRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "UNATTENDED-HOST-01", "Windows 11 Pro", "1.0.0", pubB, bootstrapB.EnrolmentToken,
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false),
            MachineHardwareId: "hw-unattended-01"));
        Assert.Equal(HttpStatusCode.Created, enrolBRes.StatusCode);
        var deviceB = await enrolBRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.NotNull(deviceB);
        Assert.True(deviceB!.IsApproved);
        Assert.True(deviceB.UnattendedAccessEnabled);
        Assert.Equal(adminAuth.UserId, deviceB.OwnerUserId);
        Assert.Equal("UnattendedPackage", deviceB.EnrolmentMode);

        // Device authenticates automatically and becomes Online
        var ch1 = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(deviceB.Id))).Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var sig1 = identityService.SignChallenge(privB, Convert.FromBase64String(ch1!.NonceBase64));
        var auth1 = await (await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(deviceB.Id, ch1.NonceBase64, Convert.ToBase64String(sig1)))).Content.ReadFromJsonAsync<DeviceAuthResponseDto>();
        Assert.NotNull(auth1);

        // Admin initiates unattended session without client-side approval
        var sessRes = await client.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            deviceB.Id, null, "ADMIN-CONTROLLER", RequestUnattended: true));
        Assert.Equal(HttpStatusCode.Created, sessRes.StatusCode);

        // Simulate disconnect (Offline) and device reconnection
        using var devClient = factory.CreateClient();
        devClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth1!.AccessToken);
        var offlineRes = await devClient.PatchAsJsonAsync($"/api/devices/{deviceB.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Offline));
        Assert.Equal(HttpStatusCode.OK, offlineRes.StatusCode);

        var ch2 = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(deviceB.Id))).Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var sig2 = identityService.SignChallenge(privB, Convert.FromBase64String(ch2!.NonceBase64));
        var reAuth = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(deviceB.Id, ch2.NonceBase64, Convert.ToBase64String(sig2)));
        Assert.Equal(HttpStatusCode.OK, reAuth.StatusCode);

        var devicesAfterReconnect = await client.GetFromJsonAsync<List<DeviceDto>>("/api/devices", JsonOptions);
        Assert.Contains(devicesAfterReconnect!, d => d.Id == deviceB.Id && d.Status == DeviceStatus.Online);
    }

    [Fact]
    public async Task ExpiredEnrolmentToken_AndUnconfiguredTurn_ReturnExpectedErrors()
    {
        await using var factory = new BackendTestFactory(turnConfigured: false);
        using var client = factory.CreateClient();

        var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin@remotedesktop.local", "Primary Admin", "AdminPassphrase#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        // Seed an already-expired enrolment token directly to test expiry enforcement cleanly
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            db.EnrolmentTokens.Add(new EnrolmentTokenEntity
            {
                Id = Guid.NewGuid(),
                TokenHash = EntityMappers.HashToken("ENR-EXPIRED-TOKEN"),
                TokenPreview = "ENR-EXPI…",
                IssuedByUserId = adminAuth.UserId,
                IssuedByEmail = adminAuth.Email,
                CreatedAt = DateTimeOffset.UtcNow.AddHours(-2),
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5)
            });
            await db.SaveChangesAsync();
        }

        var identityService = new DeviceIdentityService();
        var (pub, _, _) = identityService.CreateDeviceKeyPair();
        using var anonClient = factory.CreateClient();
        var expiredEnrol = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "EXPIRED-PC", "Windows 11", "1.0.0", pub, "ENR-EXPIRED-TOKEN",
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false)));
        Assert.Equal(HttpStatusCode.Forbidden, expiredEnrol.StatusCode);

        // Config validation warning when TURN is not configured in Development
        var health = await client.GetFromJsonAsync<JsonElement>("/api/health");
        Assert.False(health.GetProperty("turnConfigured").GetBoolean());

        var validation = StartupConfigurationValidator.Validate(
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Testing:UseInMemoryDatabase"] = "false"
            }).Build(),
            factory.Services.GetRequiredService<IWebHostEnvironment>(),
            new RelayOptions());
        Assert.False(validation.IsValid);
        Assert.NotEmpty(validation.Errors);
    }

    [Fact]
    public async Task MfaEnrolmentVerificationEnforcement_AccountLockout_RateLimit_AuditRbac_AndProxySpoofProtection_Work()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 25);
        using var client = factory.CreateClient();

        // Concurrent setup claims: only one succeeds (201), second gets 409 Conflict
        var setupTask1 = client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin@remotedesktop.local", "Primary Admin", "AdminPassphrase#2026"));
        var setupTask2 = client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin2@remotedesktop.local", "Second Admin", "AdminPassphrase#2026"));
        var setupResults = await Task.WhenAll(setupTask1, setupTask2);
        Assert.Single(setupResults, r => r.StatusCode == HttpStatusCode.Created);
        Assert.Single(setupResults, r => r.StatusCode == HttpStatusCode.Conflict);

        var createdRes = setupResults.First(r => r.StatusCode == HttpStatusCode.Created);
        var adminAuth = await createdRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        Assert.NotNull(adminAuth);
        Assert.False(adminAuth!.MfaEnabled);

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth.AccessToken);

        // Enrol and verify TOTP MFA
        var enrolRes = await client.PostAsync("/api/auth/mfa/enrol", null);
        Assert.Equal(HttpStatusCode.OK, enrolRes.StatusCode);
        var mfaEnrol = await enrolRes.Content.ReadFromJsonAsync<MfaEnrolResponseDto>();
        Assert.NotNull(mfaEnrol);

        var totp = factory.Services.GetRequiredService<ITotpService>();
        var validCode = totp.ComputeCode(mfaEnrol!.Base32Secret);
        var verifyRes = await client.PostAsJsonAsync("/api/auth/mfa/verify", new MfaVerifyRequestDto(validCode));
        Assert.Equal(HttpStatusCode.OK, verifyRes.StatusCode);
        var verifyPayload = await verifyRes.Content.ReadFromJsonAsync<MfaVerifyResponseDto>();
        Assert.NotNull(verifyPayload);
        Assert.True(verifyPayload!.MfaEnabled);
        Assert.Equal(8, verifyPayload.RecoveryCodes.Count);

        // Calling /mfa/enrol while MFA is already enabled must be rejected (409 Conflict)
        var reEnrolConflict = await client.PostAsync("/api/auth/mfa/enrol", null);
        Assert.Equal(HttpStatusCode.Conflict, reEnrolConflict.StatusCode);

        // Default auth flow removes mandatory 2FA on login (email+password succeeds even if MFA rows exist);
        // verify optional EnforceTwoFactorOnLogin mode separately when explicitly configured.
        using var anon = factory.CreateClient();
        var passwordOnlyLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            adminAuth.Email, "AdminPassphrase#2026", null));
        Assert.Equal(HttpStatusCode.OK, passwordOnlyLogin.StatusCode);

        // When EnforceTwoFactorOnLogin is explicitly enabled, legacy TOTP & single-use recovery code integrity remains intact
        await using var mfaFactory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 50, enforceTwoFactorOnLogin: true);
        using var mfaAdmin = mfaFactory.CreateClient();
        var mfaSetupRes = await mfaAdmin.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "mfa-admin@remotedesktop.local", "MFA Admin", "AdminPassphrase#2026"));
        var mfaAdminAuth = (await mfaSetupRes.Content.ReadFromJsonAsync<LoginResponseDto>())!;
        mfaAdmin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", mfaAdminAuth.AccessToken);
        var mfaEnrol2 = (await (await mfaAdmin.PostAsync("/api/auth/mfa/enrol", null)).Content.ReadFromJsonAsync<MfaEnrolResponseDto>())!;
        var totp2 = mfaFactory.Services.GetRequiredService<ITotpService>();
        var verify2 = (await (await mfaAdmin.PostAsJsonAsync("/api/auth/mfa/verify", new MfaVerifyRequestDto(totp2.ComputeCode(mfaEnrol2.Base32Secret)))).Content.ReadFromJsonAsync<MfaVerifyResponseDto>())!;

        using var mfaAnon = mfaFactory.CreateClient();
        var missingMfaLogin = await mfaAnon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            mfaAdminAuth.Email, "AdminPassphrase#2026", null));
        Assert.Equal(HttpStatusCode.Unauthorized, missingMfaLogin.StatusCode);

        var validMfaLogin = await mfaAnon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            mfaAdminAuth.Email, "AdminPassphrase#2026", totp2.ComputeCode(mfaEnrol2.Base32Secret)));
        Assert.Equal(HttpStatusCode.OK, validMfaLogin.StatusCode);

        var recoveryLogin = await mfaAnon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            mfaAdminAuth.Email, "AdminPassphrase#2026", null, verify2.RecoveryCodes[0]));
        Assert.Equal(HttpStatusCode.OK, recoveryLogin.StatusCode);

        var replayedRecoveryLogin = await mfaAnon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            mfaAdminAuth.Email, "AdminPassphrase#2026", null, verify2.RecoveryCodes[0]));
        Assert.Equal(HttpStatusCode.Unauthorized, replayedRecoveryLogin.StatusCode);

        // Create Controller, verify non-admin cannot read /api/audit, verify spoofing X-Forwarded-For is ignored
        await client.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
            "operator@remotedesktop.local", "Controller User", AppRoles.Controller, "OperatorPass#2026"));

        using var spoofReq = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login")
        {
            Content = JsonContent.Create(new LoginRequestDto("operator@remotedesktop.local", "OperatorPass#2026", null))
        };
        spoofReq.Headers.TryAddWithoutValidation("X-Forwarded-For", "203.0.113.99");
        var opLoginRes = await anon.SendAsync(spoofReq);
        var opAuth = await opLoginRes.Content.ReadFromJsonAsync<LoginResponseDto>();

        var authEvents = await client.GetFromJsonAsync<List<AuthenticationEventDto>>("/api/auth/events");
        Assert.DoesNotContain(authEvents!, e => e.RemoteIp == "203.0.113.99");

        using var opClient = factory.CreateClient();
        opClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", opAuth!.AccessToken);
        var opAuditRes = await opClient.GetAsync("/api/audit");
        Assert.Equal(HttpStatusCode.Forbidden, opAuditRes.StatusCode);

        // Failed login lockout after 5 attempts + admin unlock
        for (var i = 0; i < 5; i++)
        {
            var badLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                "operator@remotedesktop.local", "WrongPassword!", null));
            Assert.Equal(HttpStatusCode.Unauthorized, badLogin.StatusCode);
        }

        var lockedAttempt = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            "operator@remotedesktop.local", "OperatorPass#2026", null));
        Assert.Equal(HttpStatusCode.TooManyRequests, lockedAttempt.StatusCode);

        var unlockRes = await client.PostAsync($"/api/users/{opAuth.UserId}/unlock", null);
        Assert.Equal(HttpStatusCode.OK, unlockRes.StatusCode);

        var unlockedLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            "operator@remotedesktop.local", "OperatorPass#2026", null));
        Assert.Equal(HttpStatusCode.OK, unlockedLogin.StatusCode);

        // Dedicated strict rate-limiter check (429 after exceeding permit count)
        await using var rlFactory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 2);
        using var rlClient = rlFactory.CreateClient();
        await rlClient.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("a@b.local", "Wrong1234", null));
        await rlClient.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("a@b.local", "Wrong1234", null));
        var throttled = await rlClient.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("a@b.local", "Wrong1234", null));
        Assert.Equal(HttpStatusCode.TooManyRequests, throttled.StatusCode);
    }

    [Fact]
    public async Task EmergencyAdminPasscode_CannotBypassMfa_CannotBePermanentBackdoor_AndIsAudited()
    {
        const string strongPasscode = "Emergency-Passcode-AtLeast-24-Chars!";
        try
        {
            await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 50, enforceTwoFactorOnLogin: true);
            using var client = factory.CreateClient();

            // Provision normal primary admin and enable MFA
            var setupRes = await client.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
                "admin@remotedesktop.local", "Primary Admin", "AdminPassphrase#2026"));
            Assert.Equal(HttpStatusCode.Created, setupRes.StatusCode);
            var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

            var enrol = await (await client.PostAsync("/api/auth/mfa/enrol", null)).Content.ReadFromJsonAsync<MfaEnrolResponseDto>();
            var totp = factory.Services.GetRequiredService<ITotpService>();
            await client.PostAsJsonAsync("/api/auth/mfa/verify", new MfaVerifyRequestDto(totp.ComputeCode(enrol!.Base32Secret)));

            // Set ADMIN_PASSCODE without ADMIN_EMERGENCY_LOGIN_ENABLED=true -> must be blocked after setup
            Environment.SetEnvironmentVariable("ADMIN_PASSCODE", strongPasscode);
            Environment.SetEnvironmentVariable("ADMIN_EMERGENCY_LOGIN_ENABLED", null);
            Environment.SetEnvironmentVariable("ADMIN_PASSCODE_EXPIRES_AT", null);

            using var anon = factory.CreateClient();
            var blockedRes = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                "admin@remotedesktop.local", strongPasscode, totp.ComputeCode(enrol.Base32Secret)));
            Assert.Equal(HttpStatusCode.Unauthorized, blockedRes.StatusCode);

            // Explicitly enable emergency mode -> still MUST NOT bypass MFA
            Environment.SetEnvironmentVariable("ADMIN_EMERGENCY_LOGIN_ENABLED", "true");
            var bypassAttempt = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                "admin@remotedesktop.local", strongPasscode, null));
            Assert.Equal(HttpStatusCode.Unauthorized, bypassAttempt.StatusCode);

            // With valid MFA code and explicit emergency mode, login succeeds and is audited
            var emergencyOk = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                "admin@remotedesktop.local", strongPasscode, totp.ComputeCode(enrol.Base32Secret)));
            Assert.Equal(HttpStatusCode.OK, emergencyOk.StatusCode);

            // Expired ADMIN_PASSCODE is rejected
            Environment.SetEnvironmentVariable("ADMIN_PASSCODE_EXPIRES_AT", DateTimeOffset.UtcNow.AddMinutes(-5).ToString("O"));
            var expiredRes = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
                "admin@remotedesktop.local", strongPasscode, totp.ComputeCode(enrol.Base32Secret)));
            Assert.Equal(HttpStatusCode.Unauthorized, expiredRes.StatusCode);

            var audits = await client.GetFromJsonAsync<List<RemoteDesktop.Contracts.Common.AuditEventDto>>("/api/audit");
            Assert.Contains(audits!, a => a.EventType == "EmergencyPasscodeBlocked");
            Assert.Contains(audits!, a => a.EventType == "EmergencyAdminPasscodeUsed");
            Assert.Contains(audits!, a => a.EventType == "EmergencyPasscodeRejected");
        }
        finally
        {
            Environment.SetEnvironmentVariable("ADMIN_PASSCODE", null);
            Environment.SetEnvironmentVariable("ADMIN_EMERGENCY_LOGIN_ENABLED", null);
            Environment.SetEnvironmentVariable("ADMIN_PASSCODE_EXPIRES_AT", null);
        }
    }

    [Fact]
    public async Task Stage2A_FrameDelivery_EnforcesHostOwnership_SizeLimits_PermissionRevocation_AndDeviceRevocation()
    {
        await using var factory = new BackendTestFactory();
        using var adminClient = factory.CreateClient();

        // 1. Setup primary Admin & non-admin Operator
        var setupRes = await adminClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin@remotedesktop.local", "Primary Admin", "AdminPassphrase#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        await adminClient.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
            "operator@remotedesktop.local", "Controller", AppRoles.Controller, "OperatorPass#2026"));
        var opLoginRes = await adminClient.PostAsJsonAsync("/api/auth/login", new LoginRequestDto(
            "operator@remotedesktop.local", "OperatorPass#2026", null));
        var opAuth = await opLoginRes.Content.ReadFromJsonAsync<LoginResponseDto>();

        // 2. Enrol, approve & authenticate Host Device
        var pkgRes = await adminClient.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("HOST-CAPTURE-01", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        var pkgJson = await pkgRes.Content.ReadFromJsonAsync<JsonElement>();
        var enrolmentToken = pkgJson.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        var idSvc = new DeviceIdentityService();
        var (pubKey, privKey, _) = idSvc.CreateDeviceKeyPair();
        using var anonClient = factory.CreateClient();
        var enrolRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "HOST-CAPTURE-01", "Windows 11", "1.0.0", pubKey, enrolmentToken,
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false),
            MachineHardwareId: "hw-capture-01"));
        var device = await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);

        var ch = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(device!.Id)))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var sig = idSvc.SignChallenge(privKey, Convert.FromBase64String(ch!.NonceBase64));
        var devAuth = await (await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(device.Id, ch.NonceBase64, Convert.ToBase64String(sig))))
            .Content.ReadFromJsonAsync<DeviceAuthResponseDto>();

        // 3. Authorise Admin session
        var sessRes = await adminClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            device.Id, null, "ADMIN-CTRL", RequestUnattended: true));
        Assert.Equal(HttpStatusCode.Created, sessRes.StatusCode);
        var session = await sessRes.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);

        var hubUri = new Uri(factory.Server.BaseAddress, "/hubs/signalling");
        await using var opHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(opAuth!.AccessToken);
            })
            .Build();
        await opHub.StartAsync();

        // Non-admin operator must NOT be permitted to subscribe to global admin control events or join Admin's session
        await Assert.ThrowsAsync<HubException>(() => opHub.InvokeAsync("SubscribeControlEvents"));
        await Assert.ThrowsAsync<HubException>(() => opHub.InvokeAsync("JoinSessionChannel", session!.Id));

        await using var adminHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(adminAuth.AccessToken);
            })
            .Build();
        var receivedFrame = new TaskCompletionSource<CaptureFramePreviewDto>(TaskCreationOptions.RunContinuationsAsynchronously);
        var receivedDiag = new TaskCompletionSource<CaptureDiagnosticsDto>(TaskCreationOptions.RunContinuationsAsynchronously);
        adminHub.On<CaptureFramePreviewDto>("ReceiveCapturedFrame", f => receivedFrame.TrySetResult(f));
        adminHub.On<CaptureDiagnosticsDto>("ReceiveCaptureDiagnostics", d => receivedDiag.TrySetResult(d));
        await adminHub.StartAsync();
        await adminHub.InvokeAsync("SubscribeControlEvents");
        await adminHub.InvokeAsync("JoinSessionChannel", session!.Id);

        await using var hostHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(devAuth!.AccessToken);
            })
            .Build();
        await hostHub.StartAsync();
        await hostHub.InvokeAsync("JoinSessionChannel", session.Id);

        // ControllerUser must NEVER be allowed to spoof/publish frames into the session
        var smallJpegB64 = Convert.ToBase64String(new byte[] { 0xFF, 0xD8, 0xFF, 0xD9 });
        await Assert.ThrowsAsync<HubException>(() => adminHub.InvokeAsync(
            "ForwardCapturedFrame",
            new CaptureFramePreviewDto(session.Id, 0, 1280, 720, "SpoofedController", 1, smallJpegB64, DateTimeOffset.UtcNow)));

        // Oversized frame preview (> 160,000 Base64 chars) must be rejected by SignallingHub
        var oversizedB64 = new string('A', 160_001);
        await Assert.ThrowsAsync<HubException>(() => hostHub.InvokeAsync(
            "ForwardCapturedFrame",
            new CaptureFramePreviewDto(session.Id, 0, 1280, 720, "WindowsGraphicsCapture", 1, oversizedB64, DateTimeOffset.UtcNow)));

        // Valid frame & diagnostics published by authenticated HostDevice are delivered to authorised Admin Controller
        await hostHub.InvokeAsync(
            "ForwardCapturedFrame",
            new CaptureFramePreviewDto(session.Id, 0, 1920, 1080, "WindowsGraphicsCapture", 1, smallJpegB64, DateTimeOffset.UtcNow));
        await hostHub.InvokeAsync(
            "ForwardCaptureDiagnostics",
            new CaptureDiagnosticsDto(session.Id, "WindowsGraphicsCapture", 0, 1920, 1080, 1, 10.0, "Capturing", null, false));

        var deliveredFrame = await receivedFrame.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var deliveredDiag = await receivedDiag.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(session.Id, deliveredFrame.SessionId);
        Assert.Equal(1920, deliveredFrame.Width);
        Assert.Equal(session.Id, deliveredDiag.SessionId);

        // Removing ViewScreen permission via PUT /api/permissions revokes the active session and blocks further frames
        var removePermRes = await adminClient.PutAsJsonAsync("/api/permissions",
            new UpsertPermissionDto(adminAuth.UserId, device.Id, DevicePermission.None, AllowUnattendedAccess: false));
        Assert.Equal(HttpStatusCode.OK, removePermRes.StatusCode);

        await Assert.ThrowsAsync<HubException>(() => hostHub.InvokeAsync(
            "ForwardCapturedFrame",
            new CaptureFramePreviewDto(session.Id, 0, 1920, 1080, "WindowsGraphicsCapture", 2, smallJpegB64, DateTimeOffset.UtcNow)));

        // Re-creating session while Admin explicitly holds DevicePermission.None on that device must be denied
        var deniedSessRes = await adminClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            device.Id, null, "ADMIN-CTRL", RequestUnattended: true));
        Assert.Equal(HttpStatusCode.Forbidden, deniedSessRes.StatusCode);
    }

    [Fact]
    public async Task TestHost_UsesEfCoreInMemory_AndNormalStartupWithoutPostgres_FailsValidation()
    {
        await using (var factory = new BackendTestFactory())
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            Assert.True(db.Database.IsInMemory());
            Assert.False(db.Database.IsRelational());
        }

        // Verify normal Production startup without PostgreSQL connection string still fails strictly
        await using var unconfiguredProdFactory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Production");
                builder.ConfigureAppConfiguration((_, cfg) =>
                {
                    cfg.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["ConnectionStrings:DefaultConnection"] = string.Empty,
                        ["Relay:Host"] = string.Empty,
                        ["Relay:SharedSecret"] = string.Empty
                    });
                });
            });

        var ex = Assert.Throws<InvalidOperationException>(() => unconfiguredProdFactory.CreateClient());
        Assert.Contains("Required server configuration validation failed", ex.Message);
    }

    [Fact]
    public async Task DeviceApproval_SetsOfflineAndPreservesNullLastOnline_UntilDeviceAuthenticates()
    {
        await using var factory = new BackendTestFactory();
        using var adminClient = factory.CreateClient();

        var setupRes = await adminClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "approve-admin@remotedesktop.local", "Primary Admin", "AdminPassphrase#2026"));
        Assert.Equal(HttpStatusCode.Created, setupRes.StatusCode);
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        var tokRes = await adminClient.PostAsync("/api/devices/enrolment-token", null);
        Assert.Equal(HttpStatusCode.Created, tokRes.StatusCode);
        var enrolToken = await tokRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>();

        var idSvc = new DeviceIdentityService();
        var (pubKey, privKey, _) = idSvc.CreateDeviceKeyPair();
        using var anonClient = factory.CreateClient();
        var enrolRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "APPROVE-CHECK-01", "Windows 11", "1.0.0", pubKey, enrolToken!.Token,
            new DeviceCapabilitiesDto(1, true, true, "Pending", false, false),
            MachineHardwareId: "hw-approve-01"));
        Assert.Equal(HttpStatusCode.Created, enrolRes.StatusCode);
        var enrolled = await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.NotNull(enrolled);
        Assert.Equal(DeviceStatus.PendingApproval, enrolled!.Status);
        Assert.False(enrolled.IsApproved);
        Assert.Null(enrolled.LastOnlineAt);

        // Admin approval must NOT mark an offline/unconnected device as Online or set LastOnlineAt.
        var approveRes = await adminClient.PostAsync($"/api/devices/{enrolled.Id}/approve", null);
        Assert.Equal(HttpStatusCode.OK, approveRes.StatusCode);
        var approved = await approveRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.NotNull(approved);
        Assert.True(approved!.IsApproved);
        Assert.Equal(DeviceStatus.Offline, approved.Status);
        Assert.Null(approved.LastOnlineAt);

        // Requesting a session before device connects must return Conflict (device is offline, not falsely online).
        var preConnectSessRes = await adminClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            enrolled.Id, null, "CONTROLLER-PC", RequestUnattended: false));
        Assert.Equal(HttpStatusCode.Conflict, preConnectSessRes.StatusCode);

        // Actual ECDSA challenge-response authentication establishes Online status and LastOnlineAt.
        var ch = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(enrolled.Id)))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var sig = idSvc.SignChallenge(privKey, Convert.FromBase64String(ch!.NonceBase64));
        var authRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(enrolled.Id, ch.NonceBase64, Convert.ToBase64String(sig)));
        Assert.Equal(HttpStatusCode.OK, authRes.StatusCode);

        var devices = await adminClient.GetFromJsonAsync<List<DeviceDto>>("/api/devices", JsonOptions);
        var connectedDevice = devices!.Single(d => d.Id == enrolled.Id);
        Assert.Equal(DeviceStatus.Online, connectedDevice.Status);
        Assert.NotNull(connectedDevice.LastOnlineAt);

        // Revoked devices must remain protected from /approve.
        var revokeRes = await adminClient.PostAsync($"/api/devices/{enrolled.Id}/revoke", null);
        Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);
        var reApproveRevoked = await adminClient.PostAsync($"/api/devices/{enrolled.Id}/approve", null);
        Assert.Equal(HttpStatusCode.Conflict, reApproveRevoked.StatusCode);
    }

    [Fact]
    public async Task DeviceReEnrolment_RevokesOldKeysAndTokens_TerminatesSessions_DisconnectsOldSignalR_AndUpdatesCapabilities()
    {
        await using var factory = new BackendTestFactory();
        using var adminClient = factory.CreateClient();

        var setupRes = await adminClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "reenrol-admin@remotedesktop.local", "Primary Admin", "AdminPassphrase#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>();
        adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        // 1. Enrol initial unattended device (K1), authenticate, and establish active SignalR session.
        var pkgRes = await adminClient.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("REENROL-HOST-01", null, 30, AutoApprove: true, EnableUnattendedAccess: true));
        Assert.Equal(HttpStatusCode.Created, pkgRes.StatusCode);
        var pkgJson = await pkgRes.Content.ReadFromJsonAsync<JsonElement>();
        var initialToken = pkgJson.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!;

        var idSvc = new DeviceIdentityService();
        var (pubK1, privK1, fpK1) = idSvc.CreateDeviceKeyPair();
        using var anonClient = factory.CreateClient();
        var enrol1Res = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REENROL-HOST-01",
            "Windows 10 Pro",
            "1.0.0",
            pubK1,
            initialToken,
            new DeviceCapabilitiesDto(1, false, true, "InitialStub", false, false),
            MachineHardwareId: "hw-reenrol-01"));
        Assert.Equal(HttpStatusCode.Created, enrol1Res.StatusCode);
        var dev1 = await enrol1Res.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.NotNull(dev1);

        var ch1 = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(dev1!.Id)))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var sig1 = idSvc.SignChallenge(privK1, Convert.FromBase64String(ch1!.NonceBase64));
        var auth1 = await (await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(dev1.Id, ch1.NonceBase64, Convert.ToBase64String(sig1))))
            .Content.ReadFromJsonAsync<DeviceAuthResponseDto>();
        Assert.NotNull(auth1);

        var sess1Res = await adminClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            dev1.Id, null, "ADMIN-CTRL", RequestUnattended: true));
        Assert.Equal(HttpStatusCode.Created, sess1Res.StatusCode);
        var session1 = await sess1Res.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);

        var hubUri = new Uri(factory.Server.BaseAddress, "/hubs/signalling");
        var revokedTcs = new TaskCompletionSource<SessionTerminationDto>(TaskCreationOptions.RunContinuationsAsynchronously);
        var closedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var oldHostHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(auth1!.AccessToken);
            })
            .Build();
        oldHostHub.On<SessionTerminationDto>("DeviceRevoked", dto => revokedTcs.TrySetResult(dto));
        oldHostHub.Closed += _ =>
        {
            closedTcs.TrySetResult(true);
            return Task.CompletedTask;
        };
        await oldHostHub.StartAsync();
        await oldHostHub.InvokeAsync("JoinSessionChannel", session1!.Id);

        // Confirm old connection works prior to re-enrolment.
        var tinyJpeg = Convert.ToBase64String(new byte[] { 0xFF, 0xD8, 0xFF, 0xD9 });
        await oldHostHub.InvokeAsync("ForwardCapturedFrame",
            new CaptureFramePreviewDto(session1.Id, 0, 1280, 720, "InitialStub", 1, tinyJpeg, DateTimeOffset.UtcNow));

        // Issue a pending challenge for old identity (must also become unusable after re-enrolment).
        var staleChallengeRes = await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(dev1.Id));
        var staleChallenge = await staleChallengeRes.Content.ReadFromJsonAsync<DeviceChallengeDto>();

        // 2. Admin issues re-enrolment token; host re-enrols with new ECDSA key K2 and updated platform/capabilities.
        var reTokRes = await adminClient.PostAsync($"/api/devices/{dev1.Id}/re-enrol-token", null);
        Assert.Equal(HttpStatusCode.Created, reTokRes.StatusCode);
        var reTok = await reTokRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>();

        var (pubK2, privK2, fpK2) = idSvc.CreateDeviceKeyPair();
        var reEnrolRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REENROL-HOST-01-RENAMED",
            "Windows 11 Pro 24H2",
            "2.1.0",
            pubK2,
            reTok!.Token,
            new DeviceCapabilitiesDto(3, true, true, "OpenH264", true, true),
            MachineHardwareId: null));
        Assert.Equal(HttpStatusCode.Created, reEnrolRes.StatusCode);
        var reEnrolled = await reEnrolRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.NotNull(reEnrolled);

        // Device ID, owner, hardware ID preservation + capability/platform update verification.
        Assert.Equal(dev1.Id, reEnrolled!.Id);
        Assert.Equal(dev1.OwnerUserId, reEnrolled.OwnerUserId);
        Assert.Equal(dev1.RegisteredAt, reEnrolled.RegisteredAt);
        Assert.Equal("hw-reenrol-01", reEnrolled.MachineHardwareId);
        Assert.Equal("REENROL-HOST-01-RENAMED", reEnrolled.DisplayName);
        Assert.Equal("Windows 11 Pro 24H2", reEnrolled.OperatingSystem);
        Assert.Equal("2.1.0", reEnrolled.AppVersion);
        Assert.Equal(fpK2, reEnrolled.PublicKeyFingerprint);
        Assert.Equal(3, reEnrolled.Capabilities.MonitorCount);
        Assert.True(reEnrolled.Capabilities.SupportsWindowsGraphicsCapture);
        Assert.Equal("OpenH264", reEnrolled.Capabilities.PreferredEncoder);
        Assert.True(reEnrolled.Capabilities.SupportsHardwareEncoding);
        Assert.True(reEnrolled.Capabilities.SupportsAudioCapture);
        Assert.False(reEnrolled.IsApproved);
        Assert.Equal(DeviceStatus.PendingApproval, reEnrolled.Status);

        // Obsolete SignalR connection must be actively disconnected and alerted immediately.
        var revokedNotice = await revokedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Contains("re-enrolled", revokedNotice.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.True(await closedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5)));

        // Database must reflect revoked old key, revoked JTI credential, terminated session, and audit entries.
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var oldKeyRow = await db.DeviceKeys.SingleAsync(k => k.DeviceId == dev1.Id && k.Fingerprint == fpK1);
            var newKeyRow = await db.DeviceKeys.SingleAsync(k => k.DeviceId == dev1.Id && k.Fingerprint == fpK2);
            Assert.NotNull(oldKeyRow.RevokedAt);
            Assert.Null(newKeyRow.RevokedAt);

            Assert.True(await db.RevokedCredentials.AnyAsync(r => r.DeviceId == dev1.Id));

            var termSess = await db.Sessions.SingleAsync(s => s.Id == session1.Id);
            Assert.Equal(SessionState.Revoked, termSess.State);
            Assert.NotNull(termSess.EndedAt);

            var audits = await db.AuditEvents.Where(a => a.TargetDeviceId == dev1.Id).Select(a => a.EventType).ToListAsync();
            Assert.Contains("DeviceKeysRevoked", audits);
            Assert.Contains("DeviceSessionsTerminated", audits);
            Assert.Contains("DeviceReEnrolled", audits);
        }

        // Old HTTP JWT must be rejected as 401.
        using var oldDeviceClient = factory.CreateClient();
        oldDeviceClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth1.AccessToken);
        var oldHttpRes = await oldDeviceClient.PatchAsJsonAsync($"/api/devices/{dev1.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Online));
        Assert.Equal(HttpStatusCode.Unauthorized, oldHttpRes.StatusCode);

        // Old SignalR token cannot reconnect.
        await using var staleReconnectHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(auth1.AccessToken);
            })
            .Build();
        await Assert.ThrowsAnyAsync<Exception>(() => staleReconnectHub.StartAsync());

        // 3. Re-approving device for K2 does NOT allow K1 key, stale challenge, or old JWT to regain access.
        var reApproveRes = await adminClient.PostAsync($"/api/devices/{dev1.Id}/approve", null);
        Assert.Equal(HttpStatusCode.OK, reApproveRes.StatusCode);
        var reApproved = await reApproveRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.Equal(DeviceStatus.Offline, reApproved!.Status);

        var staleSign = idSvc.SignChallenge(privK1, Convert.FromBase64String(staleChallenge!.NonceBase64));
        var staleAuthRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(dev1.Id, staleChallenge.NonceBase64, Convert.ToBase64String(staleSign)));
        Assert.Equal(HttpStatusCode.Unauthorized, staleAuthRes.StatusCode);

        var k1NewCh = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(dev1.Id)))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var k1NewSig = idSvc.SignChallenge(privK1, Convert.FromBase64String(k1NewCh!.NonceBase64));
        var k1AuthRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(dev1.Id, k1NewCh.NonceBase64, Convert.ToBase64String(k1NewSig)));
        Assert.Equal(HttpStatusCode.Unauthorized, k1AuthRes.StatusCode);

        // Old JWT still rejected even after device was re-approved!
        await using var oldTokenPostApprovalHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(auth1.AccessToken);
            })
            .Build();
        await Assert.ThrowsAnyAsync<Exception>(() => oldTokenPostApprovalHub.StartAsync());

        // 4. Newly enrolled and approved K2 identity authenticates and connects cleanly.
        var k2Ch = await (await anonClient.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(dev1.Id)))
            .Content.ReadFromJsonAsync<DeviceChallengeDto>();
        var k2Sig = idSvc.SignChallenge(privK2, Convert.FromBase64String(k2Ch!.NonceBase64));
        var k2AuthRes = await anonClient.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(dev1.Id, k2Ch.NonceBase64, Convert.ToBase64String(k2Sig)));
        Assert.Equal(HttpStatusCode.OK, k2AuthRes.StatusCode);
        var k2Auth = await k2AuthRes.Content.ReadFromJsonAsync<DeviceAuthResponseDto>();

        await using var newHostHub = new HubConnectionBuilder()
            .WithUrl(hubUri, opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(k2Auth!.AccessToken);
            })
            .Build();
        await newHostHub.StartAsync();

        var sess2Res = await adminClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            dev1.Id, null, "ADMIN-CTRL", RequestUnattended: false));
        Assert.Equal(HttpStatusCode.Created, sess2Res.StatusCode);
        var session2 = await sess2Res.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);
        await newHostHub.InvokeAsync("JoinSessionChannel", session2!.Id);
        await newHostHub.InvokeAsync("ForwardCapturedFrame",
            new CaptureFramePreviewDto(session2.Id, 0, 1920, 1080, "WindowsGraphicsCapture", 1, tinyJpeg, DateTimeOffset.UtcNow));

        // 5. Re-enrol a second time with empty optional OS/AppVersion & zero MonitorCount to confirm existing valid metadata is preserved.
        var reTok2Res = await adminClient.PostAsync($"/api/devices/{dev1.Id}/re-enrol-token", null);
        var reTok2 = await reTok2Res.Content.ReadFromJsonAsync<EnrolmentTokenDto>();
        var (pubK3, _, _) = idSvc.CreateDeviceKeyPair();
        var reEnrol2Res = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REENROL-HOST-01-RENAMED",
            string.Empty,
            string.Empty,
            pubK3,
            reTok2!.Token,
            new DeviceCapabilitiesDto(0, true, true, string.Empty, true, true),
            MachineHardwareId: null));
        Assert.Equal(HttpStatusCode.Created, reEnrol2Res.StatusCode);
        var preservedDto = await reEnrol2Res.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.Equal("Windows 11 Pro 24H2", preservedDto!.OperatingSystem);
        Assert.Equal("2.1.0", preservedDto.AppVersion);
        Assert.Equal(3, preservedDto.Capabilities.MonitorCount);
        Assert.Equal("OpenH264", preservedDto.Capabilities.PreferredEncoder);
        Assert.Equal("hw-reenrol-01", preservedDto.MachineHardwareId);
    }
}
