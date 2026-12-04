using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;
using RemoteDesktop.Infrastructure.Persistence;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class SystemDiagnosticsAndLiveStatusTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private const string TestJwtSecret = "unit-test-super-secret-jwt-key-do-not-leak-0123456789";

    private static WebApplicationFactory<Program> CreateFactory(
        string dbName,
        string? hostPackageDir = null,
        bool requireStagedBinaries = false)
    {
        var baseFactory = new BackendTestFactory(turnConfigured: false);
        return baseFactory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                var dict = new Dictionary<string, string?>
                {
                    ["Security:JwtSigningKey"] = TestJwtSecret,
                    ["Security:EnforceTwoFactorOnLogin"] = "false",
                    ["Security:RequireEmailVerification"] = "false",
                    ["Relay:PublicBaseUrl"] = "https://leoconnect.example.test",
                    ["HostPackage:RequireStagedBinaries"] = requireStagedBinaries ? "true" : "false"
                };
                if (!string.IsNullOrWhiteSpace(hostPackageDir))
                    dict["HostPackage:Directory"] = hostPackageDir;
                cfg.AddInMemoryCollection(dict);
            });
            builder.ConfigureServices(services =>
            {
                services.RemoveAll(typeof(DbContextOptions<ApplicationDbContext>));
                services.RemoveAll(typeof(ApplicationDbContext));
                services.AddDbContext<ApplicationDbContext>(opt => opt.UseInMemoryDatabase(dbName));
            });
        });
    }

    private static async Task<(HttpClient AdminClient, HttpClient ControllerClient, LoginResponseDto AdminLogin, LoginResponseDto ControllerLogin)>
        BootstrapAdminAndControllerAsync(WebApplicationFactory<Program> factory)
    {
        var admin = factory.CreateClient();
        var setupRes = await admin.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto("admin@leoconnect.test", "Platform Admin", "AdminPass!123"));
        setupRes.EnsureSuccessStatusCode();
        var adminLogin = (await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin.AccessToken);

        var keyRes = await admin.PostAsJsonAsync(
            "/api/activation-keys",
            new CreateActivationKeyRequestDto(AppRoles.Controller, 1, 24, 5, "controller@leoconnect.test", "Test Controller"),
            WebJson);
        keyRes.EnsureSuccessStatusCode();
        var createdKey = (await keyRes.Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;

        var controller = factory.CreateClient();
        var regRes = await controller.PostAsJsonAsync(
            "/api/auth/activate-controller",
            new
            {
                activationKey = createdKey.RawActivationKey,
                email = "controller@leoconnect.test",
                password = "CtrlPass!123",
                displayName = "Test Controller"
            },
            WebJson);
        regRes.EnsureSuccessStatusCode();

        var ctrlLoginRes = await controller.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto("controller@leoconnect.test", "CtrlPass!123"),
            WebJson);
        ctrlLoginRes.EnsureSuccessStatusCode();
        var ctrlLogin = (await ctrlLoginRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        controller.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ctrlLogin.AccessToken);

        return (admin, controller, adminLogin, ctrlLogin);
    }

    private static string CreateValidStagedHostPackageDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lc-diag-pkg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(Path.Combine(dir, "Payload"));

        var baseExePath = Path.Combine(dir, "LeoConnect.Host.Installer.exe");
        var fakePe = new byte[2048];
        fakePe[0] = (byte)'M';
        fakePe[1] = (byte)'Z';
        RandomNumberGenerator.Fill(fakePe.AsSpan(2));
        File.WriteAllBytes(baseExePath, fakePe);

        var payloadDll = Path.Combine(dir, "Payload", "LeoConnect.Host.Agent.exe");
        File.WriteAllBytes(payloadDll, Encoding.UTF8.GetBytes("MZ-agent-payload-content"));

        var setupExePath = Path.Combine(dir, "LeoConnectHost-Setup.exe");
        HostSetupBundleCodec.CreateSelfExtractingSetupExe(
            baseExePath,
            dir,
            setupExePath,
            excludeRootFileName: "LeoConnect.Host.Installer.exe");

        var baseHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(baseExePath))).ToLowerInvariant();
        var agentHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(payloadDll))).ToLowerInvariant();

        var manifest = new HostPackageManifestDto(
            Product: "Leo Connect Host",
            Version: "1.0.0-test",
            Runtime: "win-x64",
            RequireAuthenticodeSignature: false,
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            Files:
            [
                new HostPackageManifestEntryDto("LeoConnect.Host.Installer.exe", baseHash, new FileInfo(baseExePath).Length),
                new HostPackageManifestEntryDto("Payload/LeoConnect.Host.Agent.exe", agentHash, new FileInfo(payloadDll).Length)
            ],
            ExpectedSignerSubject: null,
            ExpectedSignerThumbprint: null,
            RequireTimestamp: false,
            IsDevelopmentUnsigned: true);

        File.WriteAllText(
            Path.Combine(dir, "host-package-manifest.json"),
            JsonSerializer.Serialize(manifest, WebJson));

        return dir;
    }

    private static async Task<DiagnosticRunDto> WaitForDiagnosticRunAsync(HttpClient client, Guid runId)
    {
        for (var i = 0; i < 60; i++)
        {
            var res = await client.GetAsync($"/api/diagnostics/runs/{runId:D}");
            res.EnsureSuccessStatusCode();
            var dto = (await res.Content.ReadFromJsonAsync<DiagnosticRunDto>(WebJson))!;
            if (dto.Status != DiagnosticRunStatus.Running)
                return dto;
            await Task.Delay(50);
        }
        throw new TimeoutException("Diagnostic run did not complete in time.");
    }

    [Fact]
    public async Task AdminDiagnostics_RunsAll12RealChecks_RedactsSecrets_AndReportsOptionalSigningAsWarning()
    {
        var pkgDir = CreateValidStagedHostPackageDir();
        try
        {
            using var factory = CreateFactory($"diag-healthy-{Guid.NewGuid():N}", pkgDir, requireStagedBinaries: true);
            var (admin, controller, _, _) = await BootstrapAdminAndControllerAsync(factory);

            var startRes = await admin.PostAsJsonAsync("/api/diagnostics/runs", new { });
            Assert.Equal(HttpStatusCode.Accepted, startRes.StatusCode);
            var started = (await startRes.Content.ReadFromJsonAsync<DiagnosticRunDto>(WebJson))!;
            Assert.Equal("Administrator", started.Scope);
            Assert.Equal(12, started.TotalChecks);

            var completed = await WaitForDiagnosticRunAsync(admin, started.RunId);
            Assert.Equal(100, completed.ProgressPercent);
            Assert.Equal(12, completed.CompletedChecks);
            Assert.Equal(0, completed.FailedCount);
            Assert.Equal(DiagnosticRunStatus.CompletedWithWarnings, completed.Status);

            // Real checks verified
            Assert.Equal(DiagnosticCheckStatus.Passed, completed.Checks.Single(c => c.Key == "database_connectivity").Status);
            Assert.Equal(DiagnosticCheckStatus.Passed, completed.Checks.Single(c => c.Key == "installer_integrity").Status);
            Assert.Equal(DiagnosticCheckStatus.Passed, completed.Checks.Single(c => c.Key == "invitation_services").Status);
            Assert.Equal(DiagnosticCheckStatus.Passed, completed.Checks.Single(c => c.Key == "auth_services").Status);
            Assert.Equal(DiagnosticCheckStatus.Passed, completed.Checks.Single(c => c.Key == "build_packaging").Status);

            // Optional code signing must be Warning, NOT Failed
            var signingCheck = completed.Checks.Single(c => c.Key == "certificate_signing");
            Assert.Equal(DiagnosticCheckStatus.Warning, signingCheck.Status);
            Assert.False(string.IsNullOrWhiteSpace(signingCheck.Remediation));

            // TURN unconfigured in Development must be Skipped, not faked as Passed
            var turnCheck = completed.Checks.Single(c => c.Key == "signalling_turn_stun");
            Assert.Equal(DiagnosticCheckStatus.Skipped, turnCheck.Status);

            // Secret redaction check: JWT signing key must NEVER appear anywhere in response
            var serialized = JsonSerializer.Serialize(completed, WebJson);
            Assert.DoesNotContain(TestJwtSecret, serialized, StringComparison.OrdinalIgnoreCase);

            // Non-admin Controller must NOT read an Admin diagnostic run
            var forbiddenPoll = await controller.GetAsync($"/api/diagnostics/runs/{started.RunId:D}");
            Assert.Equal(HttpStatusCode.NotFound, forbiddenPoll.StatusCode);

            // Non-admin Controller gets safe Controller-scoped diagnostics (5 checks, no infra internals)
            var ctrlStart = await controller.PostAsJsonAsync("/api/diagnostics/runs", new { });
            Assert.Equal(HttpStatusCode.Accepted, ctrlStart.StatusCode);
            var ctrlRun = (await ctrlStart.Content.ReadFromJsonAsync<DiagnosticRunDto>(WebJson))!;
            Assert.Equal("Controller", ctrlRun.Scope);
            Assert.Equal(5, ctrlRun.TotalChecks);
            var ctrlDone = await WaitForDiagnosticRunAsync(controller, ctrlRun.RunId);
            Assert.Equal(100, ctrlDone.ProgressPercent);
            Assert.DoesNotContain(ctrlDone.Checks, c => c.Key == "build_packaging" || c.Key == "database_connectivity");
        }
        finally
        {
            try { Directory.Delete(pkgDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task AdminDiagnostics_DetectsMissingOrTamperedInstallerBinariesAsRealFailure()
    {
        var emptyDir = Path.Combine(Path.GetTempPath(), $"lc-diag-empty-{Guid.NewGuid():N}");
        Directory.CreateDirectory(emptyDir);
        try
        {
            using var factory = CreateFactory($"diag-missing-{Guid.NewGuid():N}", emptyDir, requireStagedBinaries: true);
            var (admin, _, _, _) = await BootstrapAdminAndControllerAsync(factory);

            var startRes = await admin.PostAsJsonAsync("/api/diagnostics/runs", new { });
            startRes.EnsureSuccessStatusCode();
            var started = (await startRes.Content.ReadFromJsonAsync<DiagnosticRunDto>(WebJson))!;
            var completed = await WaitForDiagnosticRunAsync(admin, started.RunId);

            Assert.Equal(DiagnosticRunStatus.Failed, completed.Status);
            Assert.True(completed.FailedCount >= 1);
            var installerCheck = completed.Checks.Single(c => c.Key == "installer_integrity");
            Assert.Equal(DiagnosticCheckStatus.Failed, installerCheck.Status);
            Assert.False(string.IsNullOrWhiteSpace(installerCheck.Remediation));
        }
        finally
        {
            try { Directory.Delete(emptyDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LiveStatus_And_ControllerRegistration_DistinguishOwnershipConflictFromGenuineRevocation()
    {
        using var factory = CreateFactory($"live-trust-{Guid.NewGuid():N}");
        var (admin, controller, _, _) = await BootstrapAdminAndControllerAsync(factory);

        // 1. Admin registers workstation EMPERORR -> auto-trusted
        var sharedMachineId = Guid.NewGuid();
        var adminReg = await admin.PostAsJsonAsync(
            "/api/controller-devices/register",
            new RegisterControllerDeviceRequestDto(sharedMachineId, "EMPERORR", "Windows 11", "1.0.0", "fp-admin"),
            WebJson);
        adminReg.EnsureSuccessStatusCode();
        var adminDevice = (await adminReg.Content.ReadFromJsonAsync<ControllerDeviceDto>(WebJson))!;
        Assert.Equal(ControllerTrustStatus.Trusted, adminDevice.TrustStatus);

        // 2. Live status for Admin returns no-store + Healthy + Trusted
        var adminLiveRes = await admin.GetAsync($"/api/health/live-status?controllerDeviceId={sharedMachineId:D}");
        adminLiveRes.EnsureSuccessStatusCode();
        Assert.Contains("no-store", adminLiveRes.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        var adminLive = (await adminLiveRes.Content.ReadFromJsonAsync<LiveConnectionStatusDto>(WebJson))!;
        Assert.True(adminLive.DatabaseConnected);
        Assert.Equal("Trusted", adminLive.ControllerTrustStatus);
        Assert.False(adminLive.ControllerOwnershipConflict);

        // 3. Controller signing in on the SAME PC with Admin's legacy ID gets controller_owned_by_other_user (NOT controller_revoked!)
        var conflictReg = await controller.PostAsJsonAsync(
            "/api/controller-devices/register",
            new RegisterControllerDeviceRequestDto(sharedMachineId, "EMPERORR", "Windows 11", "1.0.0", "fp-ctrl"),
            WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, conflictReg.StatusCode);
        var conflictBody = await conflictReg.Content.ReadAsStringAsync();
        Assert.Contains("controller_owned_by_other_user", conflictBody, StringComparison.Ordinal);
        Assert.DoesNotContain("controller_revoked", conflictBody, StringComparison.Ordinal);

        // And live-status for Controller on that conflicting ID reports Unregistered + ControllerOwnershipConflict=true (NOT Revoked!)
        var conflictLive = (await controller.GetFromJsonAsync<LiveConnectionStatusDto>(
            $"/api/health/live-status?controllerDeviceId={sharedMachineId:D}", WebJson))!;
        Assert.Equal("Unregistered", conflictLive.ControllerTrustStatus);
        Assert.True(conflictLive.ControllerOwnershipConflict);

        // 4. Controller registers its own per-user device ID, then Admin genuinely revokes it -> revocation MUST stay enforced!
        var controllerOwnId = Guid.NewGuid();
        var ownReg = await controller.PostAsJsonAsync(
            "/api/controller-devices/register",
            new RegisterControllerDeviceRequestDto(controllerOwnId, "EMPERORR", "Windows 11", "1.0.0", "fp-ctrl"),
            WebJson);
        ownReg.EnsureSuccessStatusCode();

        var revokeRes = await admin.PostAsync($"/api/controller-devices/{controllerOwnId:D}/revoke", content: null);
        revokeRes.EnsureSuccessStatusCode();

        var revokedReg = await controller.PostAsJsonAsync(
            "/api/controller-devices/register",
            new RegisterControllerDeviceRequestDto(controllerOwnId, "EMPERORR", "Windows 11", "1.0.0", "fp-ctrl"),
            WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, revokedReg.StatusCode);
        var revokedBody = await revokedReg.Content.ReadAsStringAsync();
        Assert.Contains("controller_revoked", revokedBody, StringComparison.Ordinal);

        var revokedLive = (await controller.GetFromJsonAsync<LiveConnectionStatusDto>(
            $"/api/health/live-status?controllerDeviceId={controllerOwnId:D}", WebJson))!;
        Assert.Equal("Revoked", revokedLive.ControllerTrustStatus);
        Assert.False(revokedLive.ControllerOwnershipConflict);
    }

    [Fact]
    public async Task InvitationPage_IsSimplified_NoDecline_And_ExeDownloadDeliversValidPeWithExactSha256AndNoConsentConsumption()
    {
        var pkgDir = CreateValidStagedHostPackageDir();
        try
        {
            using var factory = CreateFactory($"invite-exe-{Guid.NewGuid():N}", pkgDir, requireStagedBinaries: true);
            var (admin, _, _, _) = await BootstrapAdminAndControllerAsync(factory);
            var anon = factory.CreateClient();

            var invRes = await admin.PostAsJsonAsync(
                "/api/invitations",
                new CreateInvitationRequestDto(TargetDeviceName: "CLIENT-PC"),
                WebJson);
            invRes.EnsureSuccessStatusCode();
            var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            // 1. Invitation HTML has Download + Download ZIP and NO Decline button
            var htmlRes = await anon.GetAsync($"/invite/{Uri.EscapeDataString(inv.RawToken)}");
            htmlRes.EnsureSuccessStatusCode();
            var html = await htmlRes.Content.ReadAsStringAsync();
            Assert.Contains(">Download<", html, StringComparison.Ordinal);
            Assert.Contains(">Download ZIP<", html, StringComparison.Ordinal);
            Assert.DoesNotContain("/api/invitations/decline", html, StringComparison.Ordinal);
            Assert.DoesNotContain("Accept &amp; Download", html, StringComparison.Ordinal);
            Assert.DoesNotContain("or Decline", html, StringComparison.OrdinalIgnoreCase);

            var tokenMatch = Regex.Match(html, @"name=""downloadToken""\s+value=""([^""]+)""");
            Assert.True(tokenMatch.Success);
            var dlToken = WebUtility.HtmlDecode(tokenMatch.Groups[1].Value);

            // 2. Direct EXE download delivers deterministic binary headers, MZ PE bytes, and matching X-Artifact-Sha256
            var exeRes = await anon.PostAsync(
                "/api/invitations/download",
                new FormUrlEncodedContent([new KeyValuePair<string, string>("downloadToken", dlToken)]));
            Assert.Equal(HttpStatusCode.OK, exeRes.StatusCode);
            Assert.Equal("application/octet-stream", exeRes.Content.Headers.ContentType?.MediaType);
            Assert.Equal("attachment", exeRes.Content.Headers.ContentDisposition?.DispositionType);
            Assert.EndsWith(".exe", exeRes.Content.Headers.ContentDisposition?.FileName?.Trim('"') ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.True(exeRes.Headers.TryGetValues("X-Artifact-Sha256", out var shaValues));
            var headerSha = shaValues.Single();

            var exeBytes = await exeRes.Content.ReadAsByteArrayAsync();
            Assert.True(exeBytes.Length >= 64);
            Assert.Equal((byte)'M', exeBytes[0]);
            Assert.Equal((byte)'Z', exeBytes[1]);
            var actualSha = Convert.ToHexString(SHA256.HashData(exeBytes)).ToLowerInvariant();
            Assert.Equal(headerSha, actualSha);

            // 3. ZIP download also succeeds cleanly with application/zip and valid ZIP archive
            var zipRes = await anon.PostAsync(
                "/api/invitations/download",
                new FormUrlEncodedContent(
                [
                    new KeyValuePair<string, string>("downloadToken", dlToken),
                    new KeyValuePair<string, string>("format", "zip")
                ]));
            Assert.Equal(HttpStatusCode.OK, zipRes.StatusCode);
            Assert.Equal("application/zip", zipRes.Content.Headers.ContentType?.MediaType);
            var zipBytes = await zipRes.Content.ReadAsByteArrayAsync();
            using (var ms = new MemoryStream(zipBytes))
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Read))
            {
                Assert.Contains(zip.Entries, e => e.FullName.Equals("host-invitation.rdinvite", StringComparison.OrdinalIgnoreCase));
            }

            // 4. Downloading NEVER consumes the invitation or grants implicit Host consent
            var listAfter = (await admin.GetFromJsonAsync<List<InvitationSummaryDto>>("/api/invitations", WebJson))!;
            var updatedInv = listAfter.Single(i => i.Id == inv.Invitation.Id);
            Assert.Null(updatedInv.UsedAt);
            Assert.Equal(InvitationLifecycleState.Downloaded, updatedInv.LifecycleState);
            Assert.Equal(2, updatedInv.DownloadCount);

            // 5. Revoking invitation immediately blocks subsequent downloads
            var revokeRes = await admin.PostAsync($"/api/invitations/{inv.Invitation.Id:D}/revoke", content: null);
            revokeRes.EnsureSuccessStatusCode();

            var afterRevokeDl = await anon.PostAsync(
                "/api/invitations/download",
                new FormUrlEncodedContent([new KeyValuePair<string, string>("downloadToken", dlToken)]));
            Assert.Equal(HttpStatusCode.Forbidden, afterRevokeDl.StatusCode);
        }
        finally
        {
            try { Directory.Delete(pkgDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ExeDownload_NeverSilentlyFallsBackToZip_WhenExeBinaryIsMissing()
    {
        var emptyDir = Path.Combine(Path.GetTempPath(), $"lc-no-exe-{Guid.NewGuid():N}");
        Directory.CreateDirectory(emptyDir);
        try
        {
            using var factory = CreateFactory($"no-fallback-{Guid.NewGuid():N}", emptyDir, requireStagedBinaries: false);
            var (admin, _, _, _) = await BootstrapAdminAndControllerAsync(factory);
            var anon = factory.CreateClient();

            var invRes = await admin.PostAsJsonAsync(
                "/api/invitations",
                new CreateInvitationRequestDto(TargetDeviceName: "NO-EXE-PC"),
                WebJson);
            invRes.EnsureSuccessStatusCode();
            var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            var html = await anon.GetStringAsync($"/invite/{Uri.EscapeDataString(inv.RawToken)}");
            var tokenMatch = Regex.Match(html, @"name=""downloadToken""\s+value=""([^""]+)""");
            Assert.True(tokenMatch.Success);
            var dlToken = WebUtility.HtmlDecode(tokenMatch.Groups[1].Value);

            // Requesting EXE when no EXE exists must return 503 with explicit ZIP fallback, NOT silently serve application/zip!
            var exeRes = await anon.PostAsync(
                "/api/invitations/download",
                new FormUrlEncodedContent([new KeyValuePair<string, string>("downloadToken", dlToken)]));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, exeRes.StatusCode);
            Assert.NotEqual("application/zip", exeRes.Content.Headers.ContentType?.MediaType);
            var body = await exeRes.Content.ReadAsStringAsync();
            Assert.Contains("Download ZIP", body, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(emptyDir, recursive: true); } catch { }
        }
    }
}
