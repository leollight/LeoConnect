using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class Stage2G12AcceptanceTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static async Task<LoginResponseDto> SetupAdminAsync(HttpClient client, string email)
    {
        var res = await client.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto(email, "Stage 2G.1.2 Acceptance Admin", "AcceptPass#2026!"),
            WebJson);
        res.EnsureSuccessStatusCode();
        var auth = (await res.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.AccessToken);
        return auth;
    }

    private static string ExtractDownloadTokenFromHtml(string html)
    {
        var m = Regex.Match(html, @"name=""downloadToken""\s+value=""([^""]+)""");
        Assert.True(m.Success, "Landing page HTML did not contain hidden downloadToken input.");
        return WebUtility.HtmlDecode(m.Groups[1].Value);
    }

    private static string StageTestInstallerDir(string rootDir, bool requireAuthenticodeSignature = false)
    {
        var installerDir = Path.Combine(rootDir, "HostInstaller");
        var payloadDir = Path.Combine(installerDir, "Payload");
        Directory.CreateDirectory(payloadDir);

        // Minimal non-signed stub executable bytes used only to test SHA-256 + WinVerifyTrust gating safely.
        File.WriteAllBytes(Path.Combine(installerDir, "RemoteDesktop.Host.Installer.exe"), "MZ-stub-installer"u8.ToArray());
        File.WriteAllBytes(Path.Combine(payloadDir, "RemoteDesktop.Host.Service.exe"), "MZ-stub-service"u8.ToArray());
        File.WriteAllBytes(Path.Combine(payloadDir, "RemoteDesktop.Host.Agent.exe"), "MZ-stub-agent"u8.ToArray());

        string Sha(string rel)
        {
            using var fs = File.OpenRead(Path.Combine(installerDir, rel.Replace('/', Path.DirectorySeparatorChar)));
            return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }

        long Len(string rel) => new FileInfo(Path.Combine(installerDir, rel.Replace('/', Path.DirectorySeparatorChar))).Length;

        var manifest = new HostPackageManifestDto(
            "RemoteDesktop.Host",
            "1.0.0-stage2g1.2",
            "win-x64",
            requireAuthenticodeSignature,
            DateTimeOffset.UtcNow,
            [
                new HostPackageManifestEntryDto("RemoteDesktop.Host.Installer.exe", Sha("RemoteDesktop.Host.Installer.exe"), Len("RemoteDesktop.Host.Installer.exe")),
                new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Service.exe", Sha("Payload/RemoteDesktop.Host.Service.exe"), Len("Payload/RemoteDesktop.Host.Service.exe")),
                new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Agent.exe", Sha("Payload/RemoteDesktop.Host.Agent.exe"), Len("Payload/RemoteDesktop.Host.Agent.exe"))
            ]);

        File.WriteAllText(Path.Combine(installerDir, "host-package-manifest.json"), JsonSerializer.Serialize(manifest, WebJson));
        return installerDir;
    }

    [Fact]
    [Trait("Category", "Stage2G12")]
    public async Task ControllerInvitations_UniqueTokensRepeatedLinksExpiryPermissionsRevocationAndAudits()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true);
        using var admin = factory.CreateClient();
        await SetupAdminAsync(admin, "ctrl-2g12@test.local");

        // Repeated invitations for the SAME computer must create completely distinct tokens & URLs.
        var r1 = await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
            TargetDeviceName: "REPEATED-HOST",
            ExpiresInMinutes: 15,
            AutoApprove: false,
            EnableUnattended: false,
            GrantedPermissions: DevicePermission.ViewScreen,
            ControllerDeviceName: "Desk A"), WebJson);
        var r2 = await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
            TargetDeviceName: "REPEATED-HOST",
            ExpiresInMinutes: 120,
            AutoApprove: false,
            EnableUnattended: true,
            GrantedPermissions: DevicePermissionBundles.StandardRemoteControl,
            ControllerDeviceName: "Desk A"), WebJson);

        Assert.Equal(HttpStatusCode.Created, r1.StatusCode);
        Assert.Equal(HttpStatusCode.Created, r2.StatusCode);

        var inv1 = (await r1.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var inv2 = (await r2.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

        Assert.NotEqual(inv1.RawToken, inv2.RawToken);
        Assert.NotEqual(inv1.InvitationUrl, inv2.InvitationUrl);
        Assert.NotEqual(inv1.Invitation.Id, inv2.Invitation.Id);
        Assert.True(inv2.Invitation.ExpiresAt - inv1.Invitation.ExpiresAt > TimeSpan.FromMinutes(90));
        Assert.Equal(DevicePermission.ViewScreen, inv1.Invitation.GrantedPermissions);
        Assert.Equal(DevicePermissionBundles.StandardRemoteControl, inv2.Invitation.GrantedPermissions);
        Assert.False(inv1.Invitation.EnableUnattended);
        Assert.True(inv2.Invitation.EnableUnattended);

        // Delivered + Revoke on inv1
        var deliv = await admin.PostAsync($"/api/invitations/{inv1.Invitation.Id}/delivered", null);
        deliv.EnsureSuccessStatusCode();
        Assert.Equal(InvitationLifecycleState.Delivered, (await deliv.Content.ReadFromJsonAsync<InvitationSummaryDto>(WebJson))!.LifecycleState);

        var rev = await admin.PostAsync($"/api/invitations/{inv1.Invitation.Id}/revoke", null);
        rev.EnsureSuccessStatusCode();
        var revDto = (await rev.Content.ReadFromJsonAsync<InvitationSummaryDto>(WebJson))!;
        Assert.Equal(InvitationLifecycleState.Revoked, revDto.LifecycleState);

        // Revoked invitation blocks landing page and enrolment, while inv2 remains untouched & usable
        using var anon = factory.CreateClient();
        var openRevoked = await anon.GetAsync($"/invite/{Uri.EscapeDataString(inv1.RawToken)}");
        Assert.Equal(HttpStatusCode.Gone, openRevoked.StatusCode);

        var openSecond = await anon.GetAsync($"/invite/{Uri.EscapeDataString(inv2.RawToken)}");
        Assert.Equal(HttpStatusCode.OK, openSecond.StatusCode);

        // Verify audit trail captured creation, delivery, revocation, and blocked access without leaking tokens
        var audits = await admin.GetFromJsonAsync<IReadOnlyList<AuditEventDto>>("/api/audit?limit=50", WebJson);
        Assert.NotNull(audits);
        Assert.Contains(audits!, a => a.EventType == "InvitationCreated");
        Assert.Contains(audits!, a => a.EventType == "InvitationDelivered");
        Assert.Contains(audits!, a => a.EventType == "InvitationRevoked");
        Assert.Contains(audits!, a => a.EventType == "InvitationOpenedAfterRevocation");
        Assert.Contains(audits!, a => a.EventType == "InvitationOpened");
        Assert.All(audits!, a =>
        {
            Assert.DoesNotContain(inv1.RawToken, a.Summary);
            Assert.DoesNotContain(inv2.RawToken, a.Summary);
            Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(a.Summary));
        });
    }

    [Fact]
    [Trait("Category", "Stage2G12")]
    public async Task BrowserAndDownload_ValidExpiredRevokedConsumedRetryIntegrityAndUnsignedSignatureRejection()
    {
        var tempUnsignedRoot = Path.Combine(Path.GetTempPath(), $"rd-2g12-pkg-{Guid.NewGuid():N}");
        var stagedUnsigned = StageTestInstallerDir(tempUnsignedRoot, requireAuthenticodeSignature: false);

        var tempAuthRoot = Path.Combine(Path.GetTempPath(), $"rd-2g12-authpkg-{Guid.NewGuid():N}");
        var stagedAuthRequired = StageTestInstallerDir(tempAuthRoot, requireAuthenticodeSignature: true);
        try
        {
            await using var baseFactory = new BackendTestFactory(turnConfigured: true);
            using var factory = baseFactory.WithWebHostBuilder(b =>
            {
                b.ConfigureAppConfiguration((_, cfg) =>
                {
                    cfg.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["HostPackage:Directory"] = stagedUnsigned,
                        ["HostPackage:RequireStagedBinaries"] = "true",
                        ["Branding:OrganisationName"] = "Acceptance Org"
                    });
                });
            });
            using var admin = factory.CreateClient();
            await SetupAdminAsync(admin, "browser-2g12@test.local");
            using var anon = factory.CreateClient();

            var created = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("HOST-DL"), WebJson))
                .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            // Opening landing page transitions state -> Opened without consuming
            var open1 = await anon.GetAsync($"/invite/{Uri.EscapeDataString(created.RawToken)}");
            Assert.Equal(HttpStatusCode.OK, open1.StatusCode);
            Assert.Contains("no-store", open1.Headers.CacheControl?.ToString() ?? string.Empty);
            Assert.True(open1.Headers.TryGetValues("Referrer-Policy", out var rp) && rp.Contains("no-referrer"));
            var html = await open1.Content.ReadAsStringAsync();
            var dlToken = ExtractDownloadTokenFromHtml(html);

            var afterOpen = Assert.Single((await admin.GetFromJsonAsync<IReadOnlyList<InvitationSummaryDto>>("/api/invitations", WebJson))!, x => x.Id == created.Invitation.Id);
            Assert.Equal(InvitationLifecycleState.Opened, afterOpen.LifecycleState);
            Assert.Null(afterOpen.UsedAt);

            // Two consecutive downloads succeed (retry safe, never consumes enrolment) and return self-extracting Setup.exe
            for (var i = 1; i <= 2; i++)
            {
                var dlRes = await anon.PostAsync("/api/invitations/download", new FormUrlEncodedContent(
                [
                    new KeyValuePair<string, string>("downloadToken", dlToken)
                ]));
                Assert.Equal(HttpStatusCode.OK, dlRes.StatusCode);
                Assert.Equal("application/octet-stream", dlRes.Content.Headers.ContentType?.MediaType);
                var setupBytes = await dlRes.Content.ReadAsByteArrayAsync();
                var dlWorkDir = Path.Combine(Path.GetTempPath(), $"rdp-dl-verify-{Guid.NewGuid():N}");
                var dlExePath = Path.Combine(dlWorkDir, $"dl-{i}.exe");
                var dlExtractDir = Path.Combine(dlWorkDir, $"dl-extract-{i}");
                try
                {
                    Directory.CreateDirectory(dlWorkDir);
                    await File.WriteAllBytesAsync(dlExePath, setupBytes);
                    Assert.True(HostSetupBundleCodec.TryExtractEmbeddedSections(dlExePath, dlExtractDir, out var hasBase, out var hasInv, out var exErr), exErr);
                    Assert.True(hasBase);
                    Assert.True(hasInv);
                    Assert.True(File.Exists(Path.Combine(dlExtractDir, "host-invitation.rdinvite")));
                    Assert.True(File.Exists(Path.Combine(dlExtractDir, "host-package-manifest.json")));
                    Assert.True(File.Exists(Path.Combine(dlExtractDir, "RemoteDesktop.Host.Installer.exe")));
                    Assert.True(File.Exists(Path.Combine(dlExtractDir, "Payload", "RemoteDesktop.Host.Service.exe")));
                }
                finally
                {
                    try { if (Directory.Exists(dlWorkDir)) Directory.Delete(dlWorkDir, recursive: true); } catch { }
                }
            }

            var afterRetry = Assert.Single((await admin.GetFromJsonAsync<IReadOnlyList<InvitationSummaryDto>>("/api/invitations", WebJson))!, x => x.Id == created.Invitation.Id);
            Assert.Equal(InvitationLifecycleState.Downloaded, afterRetry.LifecycleState);
            Assert.Equal(2, afterRetry.DownloadCount);
            Assert.Null(afterRetry.UsedAt);

            // Tampered package file fails SHA-256 verification before serving download
            await File.WriteAllBytesAsync(Path.Combine(stagedUnsigned, "Payload", "RemoteDesktop.Host.Service.exe"), "TAMPERED"u8.ToArray());
            var tamperedDl = await anon.PostAsync("/api/invitations/download", new FormUrlEncodedContent(
            [
                new KeyValuePair<string, string>("downloadToken", dlToken)
            ]));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, tamperedDl.StatusCode);

            // Expired invitation opens HTTP 410 Gone + download HTTP 410 Gone
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                var row = await db.EnrolmentTokens.SingleAsync(t => t.Id == created.Invitation.Id);
                row.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5);
                await db.SaveChangesAsync();
            }
            Assert.Equal(HttpStatusCode.Gone, (await anon.GetAsync($"/invite/{Uri.EscapeDataString(created.RawToken)}")).StatusCode);
            Assert.Equal(HttpStatusCode.Gone, (await anon.PostAsync("/api/invitations/download", new FormUrlEncodedContent([new KeyValuePair<string, string>("downloadToken", dlToken)]))).StatusCode);

            // Real Authenticode signature check:
            // (a) When requireAuthenticodeSignature=true on unsigned stubs, GET /invite disables Download and reports Authenticode error.
            // (b) If signature requirement is enabled between opening landing page and calling POST /api/invitations/download,
            //     download endpoint also blocks with 503 ServiceUnavailable + Authenticode error.
            await using var baseSignedFactory = new BackendTestFactory(turnConfigured: true);
            using var signedFactory = baseSignedFactory.WithWebHostBuilder(b =>
            {
                b.ConfigureAppConfiguration((_, cfg) =>
                {
                    cfg.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["HostPackage:Directory"] = stagedAuthRequired,
                        ["HostPackage:RequireStagedBinaries"] = "true"
                    });
                });
            });
            using var signedAdmin = signedFactory.CreateClient();
            await SetupAdminAsync(signedAdmin, "signedcheck-2g12@test.local");
            using var signedAnon = signedFactory.CreateClient();
            var sigInv = (await (await signedAdmin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("SIG-REQ-HOST"), WebJson))
                .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
            var sigHtml = await (await signedAnon.GetAsync($"/invite/{Uri.EscapeDataString(sigInv.RawToken)}")).Content.ReadAsStringAsync();

            Assert.Contains("Authenticode", sigHtml, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("name=\"downloadToken\"", sigHtml, StringComparison.OrdinalIgnoreCase);

            // Part (b): issue downloadToken while requireAuthenticodeSignature=false, then enable requireAuthenticodeSignature=true in manifest
            var swapRoot = Path.Combine(Path.GetTempPath(), $"rd-2g12-swap-{Guid.NewGuid():N}");
            var swapDir = StageTestInstallerDir(swapRoot, requireAuthenticodeSignature: false);
            try
            {
                await using var baseSwapFactory = new BackendTestFactory(turnConfigured: true);
                using var swapFactory = baseSwapFactory.WithWebHostBuilder(b =>
                {
                    b.ConfigureAppConfiguration((_, cfg) =>
                    {
                        cfg.AddInMemoryCollection(new Dictionary<string, string?>
                        {
                            ["HostPackage:Directory"] = swapDir,
                            ["HostPackage:RequireStagedBinaries"] = "true"
                        });
                    });
                });
                using var swapAdmin = swapFactory.CreateClient();
                await SetupAdminAsync(swapAdmin, "swap-2g12@test.local");
                using var swapAnon = swapFactory.CreateClient();
                var swapInv = (await (await swapAdmin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("SWAP-SIG-HOST"), WebJson))
                    .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
                var swapHtml = await (await swapAnon.GetAsync($"/invite/{Uri.EscapeDataString(swapInv.RawToken)}")).Content.ReadAsStringAsync();
                var swapDlToken = ExtractDownloadTokenFromHtml(swapHtml);

                // Flip manifest to RequireAuthenticodeSignature = true without re-opening landing page
                StageTestInstallerDir(swapRoot, requireAuthenticodeSignature: true);
                var unsignedRejected = await swapAnon.PostAsync("/api/invitations/download", new FormUrlEncodedContent(
                [
                    new KeyValuePair<string, string>("downloadToken", swapDlToken)
                ]));
                Assert.Equal(HttpStatusCode.ServiceUnavailable, unsignedRejected.StatusCode);
                var errBody = await unsignedRejected.Content.ReadAsStringAsync();
                Assert.Contains("Authenticode", errBody, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                if (Directory.Exists(swapRoot)) Directory.Delete(swapRoot, recursive: true);
            }
        }
        finally
        {
            if (Directory.Exists(tempUnsignedRoot)) Directory.Delete(tempUnsignedRoot, recursive: true);
            if (Directory.Exists(tempAuthRoot)) Directory.Delete(tempAuthRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G12")]
    public async Task Enrolment_AssociationPendingApprovalRejectionSingleUseConcurrencyExpiryAndRevocation()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true);
        using var admin = factory.CreateClient();
        await SetupAdminAsync(admin, "enrol-2g12@test.local");
        using var anon = factory.CreateClient();

        // 1. Enrolment requiring approval + pending rejection + single-use protection
        var invReject = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
            TargetDeviceName: "REJECT-ME-PC",
            ExpiresInMinutes: 60,
            AutoApprove: false,
            EnableUnattended: true,
            GrantedPermissions: DevicePermissionBundles.ViewAndAudio), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

        var identity = new DeviceIdentityService();
        var rejectKey = identity.CreateDeviceKeyPair();
        var enrolRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REJECT-ME-PC",
            "Windows 11 x64",
            "1.0.0-stage2g1.2",
            rejectKey.PublicKeyBase64,
            invReject.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true),
            "HW-REJECT-2G12"), WebJson);
        Assert.Equal(HttpStatusCode.Created, enrolRes.StatusCode);
        var pendingDev = (await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;
        Assert.Equal(DeviceStatus.PendingApproval, pendingDev.Status);

        // Single-use enforcement: replay against consumed token fails cleanly
        var dupKey = identity.CreateDeviceKeyPair();
        var replayRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "DUP-PC",
            "Windows 11 x64",
            "1.0.0-stage2g1.2",
            dupKey.PublicKeyBase64,
            invReject.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true),
            "HW-DUP-2G12"), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, replayRes.StatusCode);

        // Pending rejection marks device Revoked and invitation Failed
        var rejectAction = await admin.PostAsync($"/api/devices/{pendingDev.Id}/reject", null);
        Assert.Equal(HttpStatusCode.OK, rejectAction.StatusCode);
        var rejectedDev = (await rejectAction.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;
        Assert.True(rejectedDev.IsRevoked);
        Assert.Equal(DeviceStatus.Revoked, rejectedDev.Status);

        var invAfterReject = Assert.Single((await admin.GetFromJsonAsync<IReadOnlyList<InvitationSummaryDto>>("/api/invitations", WebJson))!, x => x.Id == invReject.Invitation.Id);
        Assert.Equal(InvitationLifecycleState.Failed, invAfterReject.LifecycleState);

        // 2. Concurrent enrolment protection on ONE invitation -> exactly 1 Created, rest 403 -> Approve -> Auth -> Online -> Active
        var invApprove = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
            TargetDeviceName: "APPROVE-HOST",
            ExpiresInMinutes: 60,
            AutoApprove: false,
            EnableUnattended: true,
            GrantedPermissions: DevicePermissionBundles.StandardRemoteControl), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

        var winners = new List<(DeviceDto Device, byte[] PrivKey)>();
        var raceResponses = await Task.WhenAll(Enumerable.Range(0, 6).Select(async i =>
        {
            var kp = identity.CreateDeviceKeyPair();
            var r = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
                $"RACE-APPROVE-{i}",
                "Windows 11 x64",
                "1.0.0-stage2g1.2",
                kp.PublicKeyBase64,
                invApprove.RawToken,
                new DeviceCapabilitiesDto(1, true, true, "VP8", false, true),
                $"HW-RACE-2G12-{i}"), WebJson);
            if (r.StatusCode == HttpStatusCode.Created)
            {
                var dev = (await r.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;
                lock (winners) { winners.Add((dev, kp.ProtectedPrivateKey)); }
            }
            return r.StatusCode;
        }));

        Assert.Equal(1, raceResponses.Count(s => s == HttpStatusCode.Created));
        Assert.Equal(5, raceResponses.Count(s => s == HttpStatusCode.Forbidden));
        var (approvedTarget, privKey) = Assert.Single(winners);

        // Approve -> ECDSA challenge-response -> mark Online -> Invitation becomes Active
        (await admin.PostAsync($"/api/devices/{approvedTarget.Id}/approve", null)).EnsureSuccessStatusCode();
        var chRes = await anon.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(approvedTarget.Id), WebJson);
        chRes.EnsureSuccessStatusCode();
        var ch = (await chRes.Content.ReadFromJsonAsync<DeviceChallengeDto>(WebJson))!;
        var sig = identity.SignChallenge(privKey, Convert.FromBase64String(ch.NonceBase64));
        var authRes = await anon.PostAsJsonAsync("/api/devices/authenticate", new DeviceChallengeResponseDto(approvedTarget.Id, ch.NonceBase64, Convert.ToBase64String(sig)), WebJson);
        authRes.EnsureSuccessStatusCode();
        var authDto = (await authRes.Content.ReadFromJsonAsync<DeviceAuthResponseDto>(WebJson))!;

        using var devClient = factory.CreateClient();
        devClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", authDto.AccessToken);
        (await devClient.PatchAsJsonAsync($"/api/devices/{approvedTarget.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Online), WebJson)).EnsureSuccessStatusCode();

        var finalInv = Assert.Single((await admin.GetFromJsonAsync<IReadOnlyList<InvitationSummaryDto>>("/api/invitations", WebJson))!, x => x.Id == invApprove.Invitation.Id);
        Assert.Equal(InvitationLifecycleState.Active, finalInv.LifecycleState);
        Assert.Equal(approvedTarget.Id, finalInv.EnrolledDeviceId);

        // 3. Revoked & expired invitations reject direct /api/devices/enrol attempts
        var invRev = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("REV-ENROL"), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        (await admin.PostAsync($"/api/invitations/{invRev.Invitation.Id}/revoke", null)).EnsureSuccessStatusCode();
        var rk = identity.CreateDeviceKeyPair();
        var revokedEnrol = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "REV-ENROL", "Windows 11", "1.0.0-stage2g1.2", rk.PublicKeyBase64, invRev.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "HW-REV-2G12"), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, revokedEnrol.StatusCode);

        var invExp = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("EXP-ENROL"), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var row = await db.EnrolmentTokens.SingleAsync(t => t.Id == invExp.Invitation.Id);
            row.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
            await db.SaveChangesAsync();
        }
        var ek = identity.CreateDeviceKeyPair();
        var expEnrol = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "EXP-ENROL", "Windows 11", "1.0.0-stage2g1.2", ek.PublicKeyBase64, invExp.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "HW-EXP-2G12"), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, expEnrol.StatusCode);
    }

    [PostgresFact]
    [Trait("Category", "Stage2G12")]
    public async Task RealPostgres_Stage2G12_FullOneLinkOnboardingAndApprovalLifecycle()
    {
        var adminBaseConn = Environment.GetEnvironmentVariable("REMOTEDESKTOP_TEST_PG")!;
        var dbName = $"rdp_2g12_{Guid.NewGuid():N}"[..24];
        var adminBuilder = new NpgsqlConnectionStringBuilder(adminBaseConn);
        var testDbConn = new NpgsqlConnectionStringBuilder(adminBaseConn) { Database = dbName }.ConnectionString;

        await using (var adminConn = new NpgsqlConnection(adminBuilder.ConnectionString))
        {
            await adminConn.OpenAsync();
            await using var createCmd = adminConn.CreateCommand();
            createCmd.CommandText = $"CREATE DATABASE \"{dbName}\";";
            await createCmd.ExecuteNonQueryAsync();
        }

        var tempRoot = Path.Combine(Path.GetTempPath(), $"rd-2g12-pg-{Guid.NewGuid():N}");
        var stagedDir = StageTestInstallerDir(tempRoot);
        try
        {
            Guid invId;
            Guid devId;
            string rawToken;

            await using (var basePgFactory = new RealPostgresBackendFactory(testDbConn))
            using (var factory = basePgFactory.WithWebHostBuilder(b =>
            {
                b.ConfigureAppConfiguration((_, cfg) =>
                {
                    cfg.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["HostPackage:Directory"] = stagedDir,
                        ["HostPackage:RequireStagedBinaries"] = "true",
                        ["Branding:OrganisationName"] = "PostgreSQL 55432 Acceptance Lab",
                        ["Security:InvitationRateLimitPermitCount"] = "500"
                    });
                });
            }))
            {
                using (var scope = factory.Services.CreateScope())
                {
                    await scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().Database.MigrateAsync();
                }

                using var admin = factory.CreateClient();
                await SetupAdminAsync(admin, "pg-2g12@test.local");
                using var anon = factory.CreateClient();

                var created = (await (await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
                    TargetDeviceName: "PG-55432-HOST",
                    ExpiresInMinutes: 60,
                    AutoApprove: false,
                    EnableUnattended: true,
                    GrantedPermissions: DevicePermissionBundles.StandardRemoteControl), WebJson))
                    .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
                invId = created.Invitation.Id;
                rawToken = created.RawToken;

                (await admin.PostAsync($"/api/invitations/{invId}/delivered", null)).EnsureSuccessStatusCode();
                var html = await (await anon.GetAsync($"/invite/{Uri.EscapeDataString(rawToken)}")).Content.ReadAsStringAsync();
                var dlToken = ExtractDownloadTokenFromHtml(html);

                for (var i = 0; i < 2; i++)
                {
                    var dl = await anon.PostAsync("/api/invitations/download", new FormUrlEncodedContent([new KeyValuePair<string, string>("downloadToken", dlToken)]));
                    Assert.Equal(HttpStatusCode.OK, dl.StatusCode);
                }

                (await anon.PostAsJsonAsync("/api/invitations/handoff/verify", new InvitationHandoffVerifyRequestDto(rawToken), WebJson)).EnsureSuccessStatusCode();
                (await anon.PostAsJsonAsync("/api/invitations/lifecycle", new InvitationLifecycleReportDto(rawToken, InvitationLifecycleState.AwaitingHostConsent), WebJson)).EnsureSuccessStatusCode();
                (await anon.PostAsJsonAsync("/api/invitations/lifecycle", new InvitationLifecycleReportDto(rawToken, InvitationLifecycleState.InstallationStarted), WebJson)).EnsureSuccessStatusCode();

                var idSvc = new DeviceIdentityService();
                var kp = idSvc.CreateDeviceKeyPair();
                var enrol = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
                    "PG-55432-HOST", "Windows 11 x64", "1.0.0-stage2g1.2", kp.PublicKeyBase64, rawToken,
                    new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "HW-PG-55432"), WebJson);
                Assert.Equal(HttpStatusCode.Created, enrol.StatusCode);
                devId = (await enrol.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!.Id;

                (await admin.PostAsync($"/api/devices/{devId}/approve", null)).EnsureSuccessStatusCode();
                var ch = (await (await anon.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(devId), WebJson)).Content.ReadFromJsonAsync<DeviceChallengeDto>(WebJson))!;
                var sig = idSvc.SignChallenge(kp.ProtectedPrivateKey, Convert.FromBase64String(ch.NonceBase64));
                var auth = (await (await anon.PostAsJsonAsync("/api/devices/authenticate", new DeviceChallengeResponseDto(devId, ch.NonceBase64, Convert.ToBase64String(sig)), WebJson)).Content.ReadFromJsonAsync<DeviceAuthResponseDto>(WebJson))!;

                using var devClient = factory.CreateClient();
                devClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.AccessToken);
                (await devClient.PatchAsJsonAsync($"/api/devices/{devId}/status", new UpdateDeviceStatusDto(DeviceStatus.Online), WebJson)).EnsureSuccessStatusCode();
            }

            // Simulate backend restart and verify PostgreSQL persistence of Active invitation + consumed link rejection
            await using var factory2 = new RealPostgresBackendFactory(testDbConn);
            using var anon2 = factory2.CreateClient();
            Assert.Equal(HttpStatusCode.Gone, (await anon2.GetAsync($"/invite/{Uri.EscapeDataString(rawToken)}")).StatusCode);

            var login2 = await anon2.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("pg-2g12@test.local", "AcceptPass#2026!", null), WebJson);
            login2.EnsureSuccessStatusCode();
            var jwt2 = (await login2.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!.AccessToken;

            using var admin2 = factory2.CreateClient();
            admin2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt2);
            var persistedInv = Assert.Single((await admin2.GetFromJsonAsync<IReadOnlyList<InvitationSummaryDto>>("/api/invitations", WebJson))!, x => x.Id == invId);
            Assert.Equal(InvitationLifecycleState.Active, persistedInv.LifecycleState);
            Assert.Equal(2, persistedInv.DownloadCount);
            Assert.Equal(devId, persistedInv.EnrolledDeviceId);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);

            await using var adminConn = new NpgsqlConnection(adminBuilder.ConnectionString);
            await adminConn.OpenAsync();
            await using var term = adminConn.CreateCommand();
            term.CommandText = $"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{dbName}' AND pid <> pg_backend_pid();";
            await term.ExecuteNonQueryAsync();
            await using var drop = adminConn.CreateCommand();
            drop.CommandText = $"DROP DATABASE IF EXISTS \"{dbName}\";";
            await drop.ExecuteNonQueryAsync();
        }
    }
}
