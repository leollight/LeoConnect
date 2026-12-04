using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class Stage2G14DistributionAndSecurityTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static async Task<LoginResponseDto> SetupAdminAsync(HttpClient client, string email = "admin-2g14@test.local")
    {
        var res = await client.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto(email, "Stage 2G.1.4 Admin", "AdminPass2G14#2026!"),
            WebJson);
        res.EnsureSuccessStatusCode();
        var auth = (await res.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.AccessToken);
        return auth;
    }

    private static string StageTestControllerPackageDir(string rootDir)
    {
        var dir = Path.Combine(rootDir, "ControllerPackage");
        var payload = Path.Combine(dir, "Payload");
        Directory.CreateDirectory(payload);
        File.WriteAllBytes(Path.Combine(dir, "RemoteDesktop.Controller.Installer.exe"), "MZ-ctrl-setup"u8.ToArray());
        File.WriteAllBytes(Path.Combine(payload, "RemoteDesktop.Controller.exe"), "MZ-ctrl-app"u8.ToArray());

        static string Sha(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();
        static long Len(string path) => new FileInfo(path).Length;

        var installerPath = Path.Combine(dir, "RemoteDesktop.Controller.Installer.exe");
        var appPath = Path.Combine(payload, "RemoteDesktop.Controller.exe");
        var manifest = new ControllerPackageManifestDto(
            Product: "RemoteDesktop.Controller",
            Version: "1.0.0-stage2g1.5",
            Runtime: "win-x64",
            MinimumOsBuild: "17763",
            RequireAuthenticodeSignature: false,
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            Files:
            [
                new HostPackageManifestEntryDto("RemoteDesktop.Controller.Installer.exe", Sha(installerPath), Len(installerPath)),
                new HostPackageManifestEntryDto("Payload/RemoteDesktop.Controller.exe", Sha(appPath), Len(appPath))
            ],
            IsDevelopmentUnsigned: true);
        File.WriteAllText(Path.Combine(dir, "controller-package-manifest.json"), JsonSerializer.Serialize(manifest, WebJson));
        return dir;
    }

    private static async Task<(DeviceDto Device, HttpClient DeviceClient)> EnrolAndAuthenticateHostAsync(
        HttpClient anon,
        HttpClient issuer,
        HttpClient admin,
        BackendTestFactory factory,
        string hostName,
        string reportedPrivateIp,
        bool autoApprove = false)
    {
        var invRes = await issuer.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
            TargetDeviceName: hostName,
            ExpiresInMinutes: 60,
            AutoApprove: autoApprove,
            EnableUnattended: true,
            GrantedPermissions: DevicePermissionBundles.StandardRemoteControl), WebJson);
        invRes.EnsureSuccessStatusCode();
        var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

        var identity = new DeviceIdentityService();
        var kp = identity.CreateDeviceKeyPair();
        var enrolRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            hostName,
            "Windows 11 Pro 26H2 (Build 26300.9974)",
            "1.0.0-stage2g1.4",
            kp.PublicKeyBase64,
            inv.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true),
            $"HW-{hostName}",
            reportedPrivateIp), WebJson);
        Assert.Equal(HttpStatusCode.Created, enrolRes.StatusCode);
        var dev = (await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;

        if (!dev.IsApproved)
        {
            (await admin.PostAsync($"/api/devices/{dev.Id}/approve", null)).EnsureSuccessStatusCode();
        }

        var chRes = await anon.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(dev.Id), WebJson);
        chRes.EnsureSuccessStatusCode();
        var ch = (await chRes.Content.ReadFromJsonAsync<DeviceChallengeDto>(WebJson))!;
        var sig = identity.SignChallenge(kp.ProtectedPrivateKey, Convert.FromBase64String(ch.NonceBase64));
        var authRes = await anon.PostAsJsonAsync("/api/devices/authenticate",
            new DeviceChallengeResponseDto(dev.Id, ch.NonceBase64, Convert.ToBase64String(sig)), WebJson);
        authRes.EnsureSuccessStatusCode();
        var authDto = (await authRes.Content.ReadFromJsonAsync<DeviceAuthResponseDto>(WebJson))!;

        var devClient = factory.CreateClient();
        devClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", authDto.AccessToken);
        (await devClient.PatchAsJsonAsync($"/api/devices/{dev.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Online, reportedPrivateIp), WebJson)).EnsureSuccessStatusCode();
        return (dev, devClient);
    }

    [Fact]
    [Trait("Category", "Stage2G14")]
    public async Task TwoLinkDistribution_ControllerDownloadContainsZeroHostSecretsAndIsSeparateFromHostInvitations()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"rd-2g14-ctrlpkg-{Guid.NewGuid():N}");
        var stagedDir = StageTestControllerPackageDir(tmp);
        try
        {
            await using var baseFactory = new BackendTestFactory();
            using var factory = baseFactory.WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ControllerPackage:Directory"] = stagedDir,
                    ["ControllerPackage:RequireStagedBinaries"] = "true"
                });
            }));

            using var admin = factory.CreateClient();
            await SetupAdminAsync(admin);
            using var anon = factory.CreateClient();

            // Create a Host invitation so we can prove Controller download NEVER embeds or leaks it.
            var invRes = await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("ISOLATED-HOST"), WebJson);
            invRes.EnsureSuccessStatusCode();
            var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            var htmlRes = await anon.GetAsync("/download/controller");
            Assert.Equal(HttpStatusCode.OK, htmlRes.StatusCode);
            var html = await htmlRes.Content.ReadAsStringAsync();
            Assert.Contains("Download RemoteDesktop Controller", html, StringComparison.Ordinal);
            Assert.DoesNotContain(inv.RawToken, html, StringComparison.Ordinal);
            Assert.DoesNotContain("rdinvite", html, StringComparison.OrdinalIgnoreCase);

            var manifestRes = await anon.GetAsync("/api/downloads/controller/manifest");
            Assert.Equal(HttpStatusCode.OK, manifestRes.StatusCode);
            var manifest = (await manifestRes.Content.ReadFromJsonAsync<ControllerPackageManifestDto>(WebJson))!;
            Assert.Equal("RemoteDesktop.Controller", manifest.Product);
            Assert.Equal("1.0.0-stage2g1.5", manifest.Version);
            Assert.True(manifest.IsDevelopmentUnsigned);
            Assert.False(manifest.RequireAuthenticodeSignature);
            Assert.Equal(2, manifest.Files.Count);

            var pkgRes = await anon.PostAsync("/api/downloads/controller/package", null);
            Assert.Equal(HttpStatusCode.OK, pkgRes.StatusCode);
            var zipBytes = await pkgRes.Content.ReadAsByteArrayAsync();
            using var ms = new MemoryStream(zipBytes);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            Assert.Null(zip.GetEntry("host-invitation.rdinvite"));
            Assert.Null(zip.GetEntry("host-package-manifest.json"));
            Assert.NotNull(zip.GetEntry("controller-package-manifest.json"));
            Assert.NotNull(zip.GetEntry("RemoteDesktop.Controller.Installer.exe"));
            Assert.NotNull(zip.GetEntry("Payload/RemoteDesktop.Controller.exe"));
            Assert.DoesNotContain(zip.Entries, e => e.Name.EndsWith(".rdinvite", StringComparison.OrdinalIgnoreCase)
                                                 || e.Name.EndsWith(".key", StringComparison.OrdinalIgnoreCase)
                                                 || e.Name.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (Directory.Exists(tmp)) Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Stage2G14")]
    public async Task ActivationKeysAndRoleBoundaries_EnforceHashStorageAtomicUsesNoAdminProvisioningAndQuotas()
    {
        await using var factory = new BackendTestFactory();
        using var admin = factory.CreateClient();
        await SetupAdminAsync(admin);
        using var anon = factory.CreateClient();

        // 1. Administrator / Admin / legacy roles cannot be provisioned via activation keys
        var badRoleRes = await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(TargetRole: AppRoles.Administrator), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, badRoleRes.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(TargetRole: "Admin"), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(TargetRole: "Operator"), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(TargetRole: "Viewer"), WebJson)).StatusCode);

        // 2. Issue valid Controller key (MaxUses = 2, MaxHostQuota = 1)
        var createdKeyRes = await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(
            TargetRole: AppRoles.Controller,
            ExpiresInMinutes: 60,
            MaxUses: 2,
            MaxHostQuota: 1,
            Note: "Support Team A"), WebJson);
        Assert.Equal(HttpStatusCode.Created, createdKeyRes.StatusCode);
        var createdKey = (await createdKeyRes.Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;
        Assert.StartsWith("ACT_", createdKey.RawActivationKey, StringComparison.Ordinal);

        // Verify raw key is hashed at rest & redacted from audit log
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var row = await db.ControllerActivationKeys.SingleAsync(k => k.Id == createdKey.Key.Id);
            Assert.NotEqual(createdKey.RawActivationKey, row.KeyHash);
            Assert.Equal(64, row.KeyHash.Length);
            var audits = await db.AuditEvents.Select(a => a.Summary).ToListAsync();
            Assert.All(audits, s => Assert.DoesNotContain(createdKey.RawActivationKey, s, StringComparison.Ordinal));
        }

        // 3. Passing activation key in query parameter MUST fail closed (400 BadRequest)
        var qpRes = await anon.PostAsJsonAsync(
            $"/api/auth/activate-controller?activationKey={Uri.EscapeDataString(createdKey.RawActivationKey)}",
            new ActivateControllerAccountRequestDto(createdKey.RawActivationKey, "qp-op@test.local", "QP", "StrongPass#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.BadRequest, qpRes.StatusCode);

        // 4. Atomic concurrency test: 5 parallel activations against MaxUses=2 -> exactly 2 succeed
        var raceResults = await Task.WhenAll(Enumerable.Range(0, 5).Select(async i =>
        {
            var r = await anon.PostAsJsonAsync("/api/auth/activate-controller", new ActivateControllerAccountRequestDto(
                createdKey.RawActivationKey,
                $"op-race-{i}@test.local",
                $"Race Operator {i}",
                "OpStrongPass#2026!"), WebJson);
            LoginResponseDto? dto = r.IsSuccessStatusCode ? await r.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson) : null;
            return (Status: r.StatusCode, Auth: dto);
        }));

        var winners = raceResults.Where(x => x.Status == HttpStatusCode.Created).ToList();
        Assert.Equal(2, winners.Count);
        Assert.Equal(3, raceResults.Count(x => x.Status is HttpStatusCode.Forbidden or HttpStatusCode.Conflict or HttpStatusCode.Gone));
        Assert.All(winners, w => Assert.Equal(AppRoles.Controller, w.Auth!.Role));

        using var op1 = factory.CreateClient();
        op1.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", winners[0].Auth!.AccessToken);
        using var op2 = factory.CreateClient();
        op2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", winners[1].Auth!.AccessToken);

        // 5. Activated Controller cannot access Admin-only endpoints (activation keys, users, audit, admin network)
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.GetAsync("/api/activation-keys")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.GetAsync("/api/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.GetAsync("/api/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.GetAsync("/api/network/admin/devices")).StatusCode);

        // 6. Controller can issue Host invitation within MaxHostQuota=1 (Host consent approves directly), then 2nd open invite fails 409 Conflict
        var opInv1Res = await op1.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("OP1-HOST-1"), WebJson);
        Assert.Equal(HttpStatusCode.Created, opInv1Res.StatusCode);
        var opInv1 = (await opInv1Res.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

        var opInv2Res = await op1.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("OP1-HOST-2"), WebJson);
        Assert.Equal(HttpStatusCode.Conflict, opInv2Res.StatusCode);

        // Controller isolation: op2 cannot see or revoke op1's invitation
        var op2List = (await op2.GetFromJsonAsync<IReadOnlyList<InvitationSummaryDto>>("/api/invitations", WebJson))!;
        Assert.DoesNotContain(op2List, x => x.Id == opInv1.Invitation.Id);
        Assert.Equal(HttpStatusCode.Forbidden, (await op2.PostAsync($"/api/invitations/{opInv1.Invitation.Id}/revoke", null)).StatusCode);
    }

    [Fact]
    [Trait("Category", "Stage2G14")]
    public async Task NetworkVisibility_ControllersScopedToSelfAndAuthorizedHosts_AdminAuditedFullHistoryAndTurnPreserved()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true);
        using var admin = factory.CreateClient();
        await SetupAdminAsync(admin, "net-admin@test.local");
        using var anon = factory.CreateClient();

        // Create two Controllers via activation key
        var key = (await (await admin.PostAsJsonAsync("/api/activation-keys",
            new CreateActivationKeyRequestDto(TargetRole: AppRoles.Controller, MaxUses: 2, MaxHostQuota: 5), WebJson))
            .Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;

        var op1Auth = (await (await anon.PostAsJsonAsync("/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(key.RawActivationKey, "net-op1@test.local", "Net Op 1", "Pass#2026!"), WebJson))
            .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        var op2Auth = (await (await anon.PostAsJsonAsync("/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(key.RawActivationKey, "net-op2@test.local", "Net Op 2", "Pass#2026!"), WebJson))
            .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;

        using var op1 = factory.CreateClient();
        op1.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", op1Auth.AccessToken);
        using var op2 = factory.CreateClient();
        op2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", op2Auth.AccessToken);

        // Register Controller devices for op1 and op2 with distinct reported private IPs
        var ctrlKeyService = new DeviceIdentityService();
        var op1CtrlId = Guid.NewGuid();
        var op2CtrlId = Guid.NewGuid();
        (await op1.PostAsJsonAsync("/api/controller-devices/register", new RegisterControllerDeviceRequestDto(
            op1CtrlId, "OP1-WORKSTATION", "Windows 11", "1.0.0-stage2g1.4",
            ctrlKeyService.CreateDeviceKeyPair().Fingerprint, "10.10.1.51"), WebJson)).EnsureSuccessStatusCode();
        (await op2.PostAsJsonAsync("/api/controller-devices/register", new RegisterControllerDeviceRequestDto(
            op2CtrlId, "OP2-WORKSTATION", "Windows 11", "1.0.0-stage2g1.4",
            ctrlKeyService.CreateDeviceKeyPair().Fingerprint, "10.20.2.52"), WebJson)).EnsureSuccessStatusCode();

        // Approve both controllers so sessions can start
        (await admin.PostAsync($"/api/controller-devices/{op1CtrlId}/approve", null)).EnsureSuccessStatusCode();

        // Enrol Host owned by op1 with private IP 192.168.50.10, and separate Admin-only Host with 172.16.0.99
        var (op1Host, op1HostClient) = await EnrolAndAuthenticateHostAsync(anon, op1, admin, factory, "OP1-HOST", "192.168.50.10");
        var (adminOnlyHost, adminHostClient) = await EnrolAndAuthenticateHostAsync(anon, admin, admin, factory, "CORP-HOST", "172.16.0.99", autoApprove: true);
        using var _1 = op1HostClient;
        using var _2 = adminHostClient;

        // Report IP change on op1Host to generate historical records
        (await op1HostClient.PatchAsJsonAsync($"/api/devices/{op1Host.Id}/status",
            new UpdateDeviceStatusDto(DeviceStatus.Online, "192.168.50.11"), WebJson)).EnsureSuccessStatusCode();

        // Non-Admin invitation has autoApprove=false so unattended stays disabled until Admin explicitly enables & grants it.
        var unattendedBlocked = await op1.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            op1Host.Id, op1CtrlId, "OP1-WORKSTATION", RequestUnattended: true), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, unattendedBlocked.StatusCode);

        (await admin.PatchAsJsonAsync($"/api/devices/{op1Host.Id}/unattended", new ToggleUnattendedDto(true), WebJson)).EnsureSuccessStatusCode();
        (await admin.PutAsJsonAsync("/api/permissions", new UpsertPermissionDto(
            op1Auth.UserId, op1Host.Id, DevicePermissionBundles.StandardRemoteControl, AllowUnattendedAccess: true), WebJson)).EnsureSuccessStatusCode();

        // Create session from op1 -> op1Host, accept, and transition via TURN relay
        var sessRes = await op1.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            op1Host.Id, op1CtrlId, "OP1-WORKSTATION", RequestUnattended: true), WebJson);
        Assert.True(sessRes.IsSuccessStatusCode, await sessRes.Content.ReadAsStringAsync());
        var sess = (await sessRes.Content.ReadFromJsonAsync<SessionDto>(WebJson))!;

        await op1HostClient.PostAsJsonAsync($"/api/sessions/{sess.Id}/transition",
            new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "Dialing"), WebJson);
        var transConnected = await op1HostClient.PostAsJsonAsync($"/api/sessions/{sess.Id}/transition",
            new TransitionSessionRequestDto(
                SessionState.Connected,
                new SelectedCandidatePairDto(sess.Id, "relay", "relay", "udp", "turn.corp.example:3478", "succeeded"),
                "TURN connected"), WebJson);
        transConnected.EnsureSuccessStatusCode();

        // 1. Controller (op1) sees own device & authorized Host connection status ONLY — ZERO IP addresses leaked
        var selfNetRaw = await (await op1.GetAsync("/api/network/controller/self")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("10.10.1.51", selfNetRaw, StringComparison.Ordinal);
        var selfNet = JsonSerializer.Deserialize<IReadOnlyList<ControllerSelfNetworkDto>>(selfNetRaw, WebJson)!;
        Assert.Single(selfNet);
        Assert.Equal(op1CtrlId, selfNet[0].ControllerDeviceId);
        Assert.Equal("Trusted", selfNet[0].TrustStatus);

        var op1HostNetRaw = await (await op1.GetAsync($"/api/network/controller/hosts/{op1Host.Id}")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("192.168.50.11", op1HostNetRaw, StringComparison.Ordinal);
        Assert.DoesNotContain("turn.corp.example", op1HostNetRaw, StringComparison.OrdinalIgnoreCase);
        var op1HostNet = JsonSerializer.Deserialize<ControllerHostNetworkDto>(op1HostNetRaw, WebJson)!;
        Assert.Equal(NetworkConnectionMode.TurnRelay, op1HostNet.ConnectionMode);
        Assert.True(op1HostNet.IsOnline);

        // Controller CANNOT access unauthorized Host OR other Controller IPs OR Admin network endpoints
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.GetAsync($"/api/network/controller/hosts/{adminOnlyHost.Id}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.GetAsync("/api/network/admin/devices")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.GetAsync("/api/network/admin/history")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await op1.PostAsJsonAsync("/api/network/admin/retention/purge", new NetworkRetentionPurgeRequestDto(1), WebJson)).StatusCode);

        // op2 cannot see op1Host either
        Assert.Equal(HttpStatusCode.Forbidden, (await op2.GetAsync($"/api/network/controller/hosts/{op1Host.Id}")).StatusCode);

        // 2. Non-Admin Overview must redact IP addresses from audit summaries
        var op1Overview = (await op1.GetFromJsonAsync<OverviewDto>("/api/overview", WebJson))!;
        Assert.All(op1Overview.AuditEvents, ev => Assert.DoesNotContain("192.168.", ev.Summary, StringComparison.Ordinal));

        // 3. Admin sees all Hosts + Controllers, full history, and TURN relay NEVER overwrites ObservedPublicIp
        var adminDevices = (await admin.GetFromJsonAsync<IReadOnlyList<AdminNetworkDeviceSummaryDto>>("/api/network/admin/devices", WebJson))!;
        var adminHostRow = Assert.Single(adminDevices, d => d.DeviceId == op1Host.Id && d.EntityKind == NetworkObservationKind.Host);
        Assert.Equal("192.168.50.11", adminHostRow.Current.ReportedPrivateIp);
        Assert.Equal("turn.corp.example:3478", adminHostRow.Current.TurnRelayAddress);
        Assert.Equal(NetworkConnectionMode.TurnRelay, adminHostRow.Current.ConnectionMode);
        Assert.NotEqual("turn.corp.example:3478", adminHostRow.Current.ObservedPublicIp);
        Assert.True(adminHostRow.HistoryCount >= 2);
        Assert.Contains(adminDevices, d => d.DeviceId == op2CtrlId && d.EntityKind == NetworkObservationKind.Controller);

        // Admin history endpoint & search
        var histRows = (await admin.GetFromJsonAsync<IReadOnlyList<NetworkHistoryEntryDto>>(
            $"/api/network/admin/history?deviceId={op1Host.Id}", WebJson))!;
        Assert.True(histRows.Count >= 2);

        // Verify Admin inspection generated audit events
        var auditEvents = (await admin.GetFromJsonAsync<IReadOnlyList<AuditEventDto>>("/api/audit?limit=100", WebJson))!;
        Assert.Contains(auditEvents, a => a.EventType == "AdminNetworkDiagnosticsViewed");
        Assert.Contains(auditEvents, a => a.EventType == "AdminNetworkHistoryViewed");

        // Age one history row and verify retention purge cleans it up cleanly
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var oldest = await db.NetworkObservations.OrderBy(o => o.LastObservedAt).FirstAsync();
            oldest.IsCurrent = false;
            oldest.LastObservedAt = DateTimeOffset.UtcNow.AddDays(-120);
            await db.SaveChangesAsync();
        }

        var purgeRes = await admin.PostAsJsonAsync("/api/network/admin/retention/purge", new NetworkRetentionPurgeRequestDto(30), WebJson);
        purgeRes.EnsureSuccessStatusCode();
        var purgeDto = (await purgeRes.Content.ReadFromJsonAsync<NetworkRetentionPurgeResultDto>(WebJson))!;
        Assert.True(purgeDto.PurgedRecords >= 1);

        // 4. Suspend Host blocks session creation until Admin Unsuspends
        (await admin.PostAsync($"/api/devices/{op1Host.Id}/suspend", null)).EnsureSuccessStatusCode();
        var blockedSessionRes = await op1.PostAsJsonAsync("/api/sessions", new SessionRequestDto(
            op1Host.Id, op1CtrlId, "OP1-WORKSTATION", RequestUnattended: true), WebJson);
        Assert.False(blockedSessionRes.IsSuccessStatusCode);

        var unsuspended = (await (await admin.PostAsync($"/api/devices/{op1Host.Id}/unsuspend", null))
            .Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;
        Assert.True(unsuspended.IsApproved);
    }
}
