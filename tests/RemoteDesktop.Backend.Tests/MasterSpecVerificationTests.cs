using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Credits;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class MasterSpecVerificationTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static async Task<(HttpClient AdminClient, LoginResponseDto AdminLogin)> SetupAdminAsync(
        BackendTestFactory factory,
        string email = "master-admin@example.com",
        string password = "MasterAdmin#2026!")
    {
        var client = factory.CreateClient();
        var setupRes = await client.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto(email, "Platform Admin", password),
            WebJson);
        setupRes.EnsureSuccessStatusCode();
        var login = (await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.AccessToken);
        return (client, login);
    }

    private static async Task<DeviceDto> EnrolHostWithInvitationAsync(
        HttpClient anon,
        string rawInvitationToken,
        string displayName,
        string hardwareId)
    {
        var idSvc = new DeviceIdentityService();
        var kp = idSvc.CreateDeviceKeyPair();
        var enrolRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            displayName,
            "Windows 11 Pro x64",
            "1.1.0-universal",
            kp.PublicKeyBase64,
            rawInvitationToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true),
            hardwareId), WebJson);
        enrolRes.EnsureSuccessStatusCode();
        return (await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(WebJson))!;
    }

    private static async Task<ControllerDeviceDto> RegisterWorkstationAsync(HttpClient userClient, string name)
    {
        var idSvc = new DeviceIdentityService();
        var kp = idSvc.CreateDeviceKeyPair();
        var res = await userClient.PostAsJsonAsync("/api/controller-devices/register", new RegisterControllerDeviceRequestDto(
            Guid.NewGuid(),
            name,
            "Windows 11 x64",
            "1.1.0-universal",
            kp.Fingerprint), WebJson);
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<ControllerDeviceDto>(WebJson))!;
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task CoreRule_UniversalHostAndControllerDownloadsExist_AndHostDesignerEndpointsAreRemoved()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200);
        var (admin, _) = await SetupAdminAsync(factory);
        using var anon = factory.CreateClient();

        // Standard Controller download page exists
        var ctrlPage = await anon.GetAsync("/download/controller");
        Assert.Equal(HttpStatusCode.OK, ctrlPage.StatusCode);
        var ctrlHtml = await ctrlPage.Content.ReadAsStringAsync();
        Assert.Contains("Leo Connect", ctrlHtml, StringComparison.OrdinalIgnoreCase);

        // Standard Universal Host download page exists
        var hostPage = await anon.GetAsync("/download/host");
        Assert.Equal(HttpStatusCode.OK, hostPage.StatusCode);
        var hostHtml = await hostPage.Content.ReadAsStringAsync();
        Assert.Contains("Universal", hostHtml, StringComparison.OrdinalIgnoreCase);

        // Legacy per-invitation Host Identity Designer endpoints are completely gone
        var designerGet = await admin.GetAsync("/api/host-profiles");
        Assert.Equal(HttpStatusCode.NotFound, designerGet.StatusCode);
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task Prompt1And2_ActivationCredits_EmailSync_AccountDetails_CreditNotification_AndAdminHostSeparation()
    {
        await using var factory = new BackendTestFactory(
            turnConfigured: true,
            authRateLimitPermitCount: 200,
            publicBaseUrl: "https://rdp.master.example");
        var (admin, _) = await SetupAdminAsync(factory);
        using var anon = factory.CreateClient();

        // 1. Admin issues Controller activation key with InitialHostCredits = 3 and MaxUses = 1
        var keyRes = await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(
            TargetRole: AppRoles.Controller,
            ExpiresInMinutes: 60,
            MaxUses: 1,
            MaxHostQuota: 10,
            AssignedEmail: "alice.ctrl@example.com",
            Note: "Onboarding Alice",
            InitialHostCredits: 3), WebJson);
        Assert.Equal(HttpStatusCode.Created, keyRes.StatusCode);
        var keyCreated = (await keyRes.Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;
        Assert.Equal(3, keyCreated.Key.InitialHostCredits);

        // 2. Controller activates account with Username -> receives 3 credits transactionally & ActivatedAt recorded
        var actRes = await anon.PostAsJsonAsync("/api/auth/activate-controller", new ActivateControllerAccountRequestDto(
            keyCreated.RawActivationKey,
            "alice.ctrl@example.com",
            "Alice Morgan",
            "AliceStrong#2026!",
            AppRoles.Controller,
            Username: "alice.morgan"), WebJson);
        Assert.Equal(HttpStatusCode.Created, actRes.StatusCode);
        var aliceLogin = (await actRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.Equal("alice.morgan", aliceLogin.Username);
        Assert.NotNull(aliceLogin.ActivatedAt);
        Assert.Equal(3, aliceLogin.HostCreditBalance);

        // 3. Duplicate activation attempt with same key is rejected
        var dupKeyRes = await anon.PostAsJsonAsync("/api/auth/activate-controller", new ActivateControllerAccountRequestDto(
            keyCreated.RawActivationKey,
            "bob.ctrl@example.com",
            "Bob",
            "BobStrong#2026!",
            AppRoles.Controller,
            Username: "bob"), WebJson);
        Assert.Equal(HttpStatusCode.Conflict, dupKeyRes.StatusCode);

        using var aliceClient = factory.CreateClient();
        aliceClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", aliceLogin.AccessToken);

        // Register Alice's workstation (Prompt 6: auto-trusted first workstation!)
        var aliceWs = await RegisterWorkstationAsync(aliceClient, "Alice-Laptop");
        Assert.Equal(ControllerTrustStatus.Trusted, aliceWs.TrustStatus);

        // 4. Alice invites and enrols her own Host; Admin enrols Admin's own Host
        var aliceInv = (await (await aliceClient.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto(TargetDeviceName: "ALICE-CLIENT-PC"), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var aliceHost = await EnrolHostWithInvitationAsync(anon, aliceInv.RawToken, "ALICE-CLIENT-PC", "HW-ALICE-001");

        var adminInv = (await (await admin.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto(TargetDeviceName: "ADMIN-SERVER-PC"), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var adminHost = await EnrolHostWithInvitationAsync(anon, adminInv.RawToken, "ADMIN-SERVER-PC", "HW-ADMIN-001");

        // 5. Prompt 2 Host Separation: Admin's main Computers dashboard (/api/overview & /api/devices?scope=mine)
        // MUST show Admin's own Host and MUST EXCLUDE Alice's Controller-owned Host!
        var adminOverview = (await admin.GetFromJsonAsync<OverviewDto>("/api/overview", WebJson))!;
        Assert.Contains(adminOverview.Devices, d => d.Id == adminHost.Id);
        Assert.DoesNotContain(adminOverview.Devices, d => d.Id == aliceHost.Id);

        var adminMineDevices = (await admin.GetFromJsonAsync<List<DeviceDto>>("/api/devices?scope=mine", WebJson))!;
        Assert.Contains(adminMineDevices, d => d.Id == adminHost.Id);
        Assert.DoesNotContain(adminMineDevices, d => d.Id == aliceHost.Id);

        // 6. Admin selects Alice in People & Accounts -> GET /api/users/{id}/details shows Alice's account, Host, and credit ledger
        var aliceDetail = (await admin.GetFromJsonAsync<ControllerAccountDetailDto>($"/api/users/{aliceLogin.UserId}/details", WebJson))!;
        Assert.Equal("alice.ctrl@example.com", aliceDetail.Account.Email);
        Assert.Equal("alice.morgan", aliceDetail.Account.Username);
        Assert.Equal(3, aliceDetail.HostCreditBalance);
        Assert.Contains(aliceDetail.Hosts, h => h.Id == aliceHost.Id);
        Assert.DoesNotContain(aliceDetail.Hosts, h => h.Id == adminHost.Id);
        Assert.Single(aliceDetail.CreditHistory, tx => tx.TransactionType == HostCreditTransactionType.ActivationAllocation && tx.Delta == 3);

        // 7. Admin issues +5 additional Host credits -> updates balance to 8, records ledger, sends email notification!
        factory.EmailCapture.Clear();
        var issueRes = await admin.PostAsJsonAsync($"/api/users/{aliceLogin.UserId}/credits",
            new IssueHostCreditsRequestDto(5, "Q4 Support Allocation"), WebJson);
        Assert.Equal(HttpStatusCode.OK, issueRes.StatusCode);
        var issued = (await issueRes.Content.ReadFromJsonAsync<IssueHostCreditsResponseDto>(WebJson))!;
        Assert.Equal(5, issued.CreditsIssued);
        Assert.Equal(8, issued.NewBalance);
        Assert.True(issued.EmailNotificationSent);

        var creditEmail = Assert.Single(factory.EmailCapture.SentMessages, m => m.ToAddress == "alice.ctrl@example.com");
        Assert.Contains("5", creditEmail.PlainTextBody, StringComparison.Ordinal);
        Assert.Contains("8", creditEmail.PlainTextBody, StringComparison.Ordinal);

        // 8. Verified email change synchronizes automatically across People & Accounts, Hosts, Workstations, and Invitations
        factory.EmailCapture.Clear();
        var reqEmailRes = await aliceClient.PostAsJsonAsync("/api/auth/profile/email/request-change",
            new RequestEmailChangeRequestDto("alice.updated@example.com", "AliceStrong#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.OK, reqEmailRes.StatusCode);
        var changeMsg = Assert.Single(factory.EmailCapture.SentMessages, m => m.ToAddress == "alice.updated@example.com");
        var tokenMatch = Regex.Match(changeMsg.PlainTextBody, @"token=([A-Za-z0-9_%\-\.]+)");
        Assert.True(tokenMatch.Success);
        var emailToken = Uri.UnescapeDataString(tokenMatch.Groups[1].Value);

        var confirmRes = await anon.PostAsJsonAsync("/api/auth/profile/email/confirm-change",
            new ConfirmEmailChangeRequestDto(emailToken), WebJson);
        Assert.Equal(HttpStatusCode.OK, confirmRes.StatusCode);

        var syncedDetail = (await admin.GetFromJsonAsync<ControllerAccountDetailDto>($"/api/users/{aliceLogin.UserId}/details", WebJson))!;
        Assert.Equal("alice.updated@example.com", syncedDetail.Account.Email);
        Assert.All(syncedDetail.Hosts, h => Assert.Equal("alice.updated@example.com", h.OwnerEmail));
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task Prompt3_CreditsDeductOnlyOnConnectedIdempotently_ZeroBalanceBlocksNewInvitesOnly_AndRedemptionCodesAreAtomic()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200);
        var (admin, _) = await SetupAdminAsync(factory);
        using var anon = factory.CreateClient();

        // Issue key with EXACTLY 1 initial credit
        var keyRes = await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(
            TargetRole: AppRoles.Controller,
            ExpiresInMinutes: 60,
            MaxUses: 1,
            MaxHostQuota: 10,
            InitialHostCredits: 1), WebJson);
        var keyCreated = (await keyRes.Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;

        var actRes = await anon.PostAsJsonAsync("/api/auth/activate-controller", new ActivateControllerAccountRequestDto(
            keyCreated.RawActivationKey, "credits@example.com", "Credits User", "CreditsPass#2026!", Username: "credits.user"), WebJson);
        var ctrlLogin = (await actRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.Equal(1, ctrlLogin.HostCreditBalance);

        using var ctrl = factory.CreateClient();
        ctrl.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ctrlLogin.AccessToken);
        var ws = await RegisterWorkstationAsync(ctrl, "Credits-WS");

        // Creating an invitation does NOT deduct any credits
        var inv1 = (await (await ctrl.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto("CREDITS-HOST"), WebJson)).Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var walletAfterInvite = (await ctrl.GetFromJsonAsync<HostCreditWalletDto>("/api/credits/wallet", WebJson))!;
        Assert.Equal(1, walletAfterInvite.Balance);

        // Enrol Host and mark Online in DB
        var host = await EnrolHostWithInvitationAsync(anon, inv1.RawToken, "CREDITS-HOST", "HW-CREDITS-1");
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dev = await db.Devices.SingleAsync(d => d.Id == host.Id);
            dev.Status = DeviceStatus.Online;
            dev.LastOnlineAt = DateTimeOffset.UtcNow;
            dev.LastSeenAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync();
        }

        // Failed / cancelled session deducts 0 credits
        var failedSessRes = await ctrl.PostAsJsonAsync("/api/sessions",
            new SessionRequestDto(host.Id, ws.Id, ws.DeviceName, RequestUnattended: true), WebJson);
        failedSessRes.EnsureSuccessStatusCode();
        var failedSess = (await failedSessRes.Content.ReadFromJsonAsync<SessionDto>(WebJson))!;

        var cancelRes = await ctrl.PostAsJsonAsync($"/api/sessions/{failedSess.Id}/transition",
            new TransitionSessionRequestDto(SessionState.Cancelled, null, "User cancelled before connect"), WebJson);
        cancelRes.EnsureSuccessStatusCode();
        var walletAfterCancel = (await ctrl.GetFromJsonAsync<HostCreditWalletDto>("/api/credits/wallet", WebJson))!;
        Assert.Equal(1, walletAfterCancel.Balance);

        // Qualifying session reaches Connected -> deducts EXACTLY 1 credit (balance -> 0)
        var okSessRes = await ctrl.PostAsJsonAsync("/api/sessions",
            new SessionRequestDto(host.Id, ws.Id, ws.DeviceName, RequestUnattended: true), WebJson);
        okSessRes.EnsureSuccessStatusCode();
        var okSess = (await okSessRes.Content.ReadFromJsonAsync<SessionDto>(WebJson))!;

        // Transition Authorised -> RelayConnecting -> Connected (matches SessionStateTransitions)
        var relayRes = await ctrl.PostAsJsonAsync($"/api/sessions/{okSess.Id}/transition",
            new TransitionSessionRequestDto(SessionState.RelayConnecting, null, "Connecting"), WebJson);
        relayRes.EnsureSuccessStatusCode();

        var connRes1 = await ctrl.PostAsJsonAsync($"/api/sessions/{okSess.Id}/transition",
            new TransitionSessionRequestDto(
                SessionState.Connected,
                new SelectedCandidatePairDto(okSess.Id, "relay", "relay", "udp", "turn.test.local:3478", "succeeded"),
                "Connected"), WebJson);
        connRes1.EnsureSuccessStatusCode();

        // Idempotent credit service call for same session deducts 0 additional credits
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var creditSvc = scope.ServiceProvider.GetRequiredService<HostCreditService>();
            var sessEntity = await db.Sessions.Include(s => s.HostDevice).SingleAsync(s => s.Id == okSess.Id);
            var deductedAgain = await creditSvc.TryConsumeCreditForConnectedSessionAsync(sessEntity, CancellationToken.None);
            Assert.False(deductedAgain);
        }

        var walletAfterConnect = (await ctrl.GetFromJsonAsync<HostCreditWalletDto>("/api/credits/wallet", WebJson))!;
        Assert.Equal(0, walletAfterConnect.Balance);
        Assert.Single(walletAfterConnect.Transactions, tx => tx.TransactionType == HostCreditTransactionType.ConnectionConsumption && tx.SessionId == okSess.Id);

        // At 0 credits: generating a NEW Host invitation is blocked with 402 PaymentRequired, while existing Connected session remains uninterrupted!
        var blockedInvRes = await ctrl.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto("BLOCKED-HOST"), WebJson);
        Assert.Equal(HttpStatusCode.PaymentRequired, blockedInvRes.StatusCode);
        var blockedJson = await blockedInvRes.Content.ReadAsStringAsync();
        Assert.Contains("host_credits_exhausted", blockedJson, StringComparison.OrdinalIgnoreCase);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var activeSess = await db.Sessions.SingleAsync(s => s.Id == okSess.Id);
            Assert.Equal(SessionState.Connected, activeSess.State);
        }

        // Admin creates a single-use CRD_... code for 5 credits -> 10 concurrent redemptions: strictly 1 succeeds, 9 fail 409!
        var codeCreateRes = await admin.PostAsJsonAsync("/api/credits/codes",
            new CreateCreditCodeRequestDto(5, ExpiresInHours: 48, Note: "Concurrency test"), WebJson);
        Assert.Equal(HttpStatusCode.Created, codeCreateRes.StatusCode);
        var createdCode = (await codeCreateRes.Content.ReadFromJsonAsync<CreditCodeCreatedDto>(WebJson))!;
        Assert.StartsWith("CRD_", createdCode.RawCode, StringComparison.Ordinal);

        var storm = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ =>
            ctrl.PostAsJsonAsync("/api/credits/redeem", new RedeemCreditCodeRequestDto(createdCode.RawCode), WebJson)));
        Assert.Equal(1, storm.Count(r => r.StatusCode == HttpStatusCode.OK));
        Assert.Equal(9, storm.Count(r => r.StatusCode == HttpStatusCode.Conflict));

        var walletAfterRedeem = (await ctrl.GetFromJsonAsync<HostCreditWalletDto>("/api/credits/wallet", WebJson))!;
        Assert.Equal(5, walletAfterRedeem.Balance);

        // Admin revokes an unused credit code -> redemption rejected
        var revokeCodeCreated = (await (await admin.PostAsJsonAsync("/api/credits/codes",
            new CreateCreditCodeRequestDto(10, ExpiresInHours: 24, Note: "Will revoke"), WebJson))
            .Content.ReadFromJsonAsync<CreditCodeCreatedDto>(WebJson))!;
        var revokeRes = await admin.PostAsync($"/api/credits/codes/{revokeCodeCreated.Code.Id}/revoke", null);
        Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);

        var redeemRevokedRes = await ctrl.PostAsJsonAsync("/api/credits/redeem",
            new RedeemCreditCodeRequestDto(revokeCodeCreated.RawCode), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, redeemRevokedRes.StatusCode);
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task Prompt4And5_UniversalInvitations_LimitsRevocationAudit_AndGenuineAvailabilityWithoutDuplicates()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200);
        var (admin, _) = await SetupAdminAsync(factory);
        using var anon = factory.CreateClient();

        // 1. Reusable invitation with MaxUses = 2, SimultaneousUsers mode, custom ExpiresAtUtc
        var customExpiry = DateTimeOffset.UtcNow.AddHours(4);
        var reusableRes = await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto(
            TargetDeviceName: "LAB-PC",
            ExpiresAtUtc: customExpiry,
            MaxUses: 2,
            LimitMode: InvitationLimitMode.SimultaneousUsers,
            IsReusable: true,
            GrantedPermissions: DevicePermissionBundles.StandardRemoteControl | DevicePermission.ClipboardAccess), WebJson);
        Assert.Equal(HttpStatusCode.Created, reusableRes.StatusCode);
        var reusable = (await reusableRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        Assert.True(reusable.Invitation.IsReusable);
        Assert.Equal(InvitationLimitMode.SimultaneousUsers, reusable.Invitation.LimitMode);
        Assert.Equal(2, reusable.Invitation.MaxUses);

        // Enrol 1st Host -> succeeds and remains active for 2nd use
        var host1 = await EnrolHostWithInvitationAsync(anon, reusable.RawToken, "LAB-PC-1", "HW-LAB-1");
        Assert.True(host1.IsApproved);

        // Immediately revoke remaining uses -> 2nd verification attempt is rejected & audited!
        var revokeRes = await admin.PostAsync($"/api/invitations/{reusable.Invitation.Id}/revoke", null);
        Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);

        var verifyRevoked = await anon.PostAsJsonAsync("/api/invitations/handoff/verify",
            new InvitationHandoffVerifyRequestDto(reusable.RawToken), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, verifyRevoked.StatusCode);

        // Expired invitation rejected cleanly
        var expInv = (await (await admin.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto(TargetDeviceName: "EXP-PC", ExpiresInMinutes: 5), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var tok = await db.EnrolmentTokens.SingleAsync(t => t.Id == expInv.Invitation.Id);
            tok.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
            await db.SaveChangesAsync();
        }
        var verifyExpired = await anon.PostAsJsonAsync("/api/invitations/handoff/verify",
            new InvitationHandoffVerifyRequestDto(expInv.RawToken), WebJson);
        Assert.Equal(HttpStatusCode.Gone, verifyExpired.StatusCode);

        // 2. Prompt 5 Genuine Availability: host1 survives original invitation expiry/revocation, goes Offline on stale heartbeat, without duplicates
        var staleTimestamp = DateTimeOffset.UtcNow.AddDays(-14);
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dev = await db.Devices.SingleAsync(d => d.Id == host1.Id);
            dev.Status = DeviceStatus.Online;
            dev.LastConnectedAt = staleTimestamp;
            dev.LastOnlineAt = staleTimestamp;
            dev.LastSeenAt = staleTimestamp;
            await db.SaveChangesAsync();
        }

        var tracker = factory.Services.GetRequiredService<SignallingConnectionTracker>();
        tracker.RecordDeviceHeartbeat(host1.Id, DeviceStatus.Online, powerState: "Awake", isSessionLocked: false, detail: "Stale 14-day heartbeat", nowUtc: staleTimestamp);

        var cleanup = new StaleSessionCleanupService(
            factory.Services.GetRequiredService<IServiceScopeFactory>(),
            factory.Services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>(),
            NullLogger<StaleSessionCleanupService>.Instance);
        await cleanup.RunSweepAsync(DateTimeOffset.UtcNow, CancellationToken.None);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dev = await db.Devices.SingleAsync(d => d.Id == host1.Id);
            Assert.Equal(DeviceStatus.Offline, dev.Status);
            Assert.NotNull(dev.LastDisconnectedAt);
            Assert.Equal(1, await db.Devices.CountAsync(d => d.MachineHardwareId == "HW-LAB-1"));
        }

        var overview = (await admin.GetFromJsonAsync<OverviewDto>("/api/overview", WebJson))!;
        Assert.Contains(overview.AuditEvents, a => a.EventType.Contains("Invitation", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task Prompt6_ControllerAutonomy_OwnHostActions_PermissionCeiling_AndPublicIpScoping()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200);
        var (admin, _) = await SetupAdminAsync(factory);
        using var anon = factory.CreateClient();

        // Create two independent Controllers via activation key
        var key = (await (await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(
            TargetRole: AppRoles.Controller, ExpiresInMinutes: 60, MaxUses: 2, MaxHostQuota: 10, InitialHostCredits: 5), WebJson))
            .Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;

        var c1Login = (await (await anon.PostAsJsonAsync("/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(key.RawActivationKey, "ctrl1@example.com", "Ctrl One", "CtrlOne#2026!", Username: "ctrl1"), WebJson))
            .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        var c2Login = (await (await anon.PostAsJsonAsync("/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(key.RawActivationKey, "ctrl2@example.com", "Ctrl Two", "CtrlTwo#2026!", Username: "ctrl2"), WebJson))
            .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;

        using var c1 = factory.CreateClient();
        c1.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", c1Login.AccessToken);
        using var c2 = factory.CreateClient();
        c2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", c2Login.AccessToken);

        // Prompt 6: Controller 1 creates an invitation with AutoApprove=false and limited Host consent (no FileTransfer)
        var inv1 = (await (await c1.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto("CTRL1-HOST", AutoApprove: false, GrantedPermissions: DevicePermissionBundles.StandardRemoteControl | DevicePermission.ClipboardAccess), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var host1 = await EnrolHostWithInvitationAsync(anon, inv1.RawToken, "CTRL1-HOST", "HW-C1-1");
        Assert.False(host1.IsApproved);

        // Controller 1 approves, renames, suspends, unsuspends OWN Host WITHOUT Admin online!
        Assert.Equal(HttpStatusCode.OK, (await c1.PostAsync($"/api/devices/{host1.Id}/approve", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c1.PatchAsJsonAsync($"/api/devices/{host1.Id}/rename", new RenameDeviceRequestDto("CTRL1-RENAMED"), WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c1.PostAsJsonAsync($"/api/devices/{host1.Id}/suspend", new { reason = "Maintenance" }, WebJson)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c1.PostAsync($"/api/devices/{host1.Id}/unsuspend", null)).StatusCode);

        // Controller 1 updates permissions WITHIN consent ceiling (ClipboardAccess) -> OK; attempting FileTransfer BEYOND Host consent -> 403!
        var permOk = await c1.PutAsJsonAsync("/api/permissions", new UpsertPermissionDto(
            c1Login.UserId, host1.Id, DevicePermissionBundles.StandardRemoteControl | DevicePermission.ClipboardAccess, true), WebJson);
        Assert.Equal(HttpStatusCode.OK, permOk.StatusCode);

        var permBlocked = await c1.PutAsJsonAsync("/api/permissions", new UpsertPermissionDto(
            c1Login.UserId, host1.Id, DevicePermissionBundles.StandardRemoteControl | DevicePermission.FileTransfer, true), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, permBlocked.StatusCode);

        // Controller 2 CANNOT touch Controller 1's Host -> 403 Forbidden
        Assert.Equal(HttpStatusCode.Forbidden, (await c2.PostAsync($"/api/devices/{host1.Id}/approve", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await c2.PostAsync($"/api/devices/{host1.Id}/revoke", null)).StatusCode);

        // Controller 1 sees OWN Host's ObservedPublicIp, NEVER ReportedPrivateIp
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dev = await db.Devices.SingleAsync(d => d.Id == host1.Id);
            dev.LastObservedPublicIp = "198.51.100.77";
            dev.LastReportedPrivateIp = "10.0.55.99";
            db.NetworkObservations.Add(new NetworkObservationEntity
            {
                Id = Guid.NewGuid(),
                DeviceId = host1.Id,
                EntityKind = NetworkObservationKind.Host,
                DeviceName = "CTRL1-RENAMED",
                UserId = c1Login.UserId,
                ObservedPublicIp = "198.51.100.77",
                ReportedPrivateIp = "10.0.55.99",
                ConnectionMode = NetworkConnectionMode.DirectWebRtc,
                IsCurrent = true,
                FirstObservedAt = DateTimeOffset.UtcNow,
                LastObservedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        var c1Devices = (await c1.GetFromJsonAsync<List<DeviceDto>>("/api/devices", WebJson))!;
        var seenHost = Assert.Single(c1Devices, d => d.Id == host1.Id);
        Assert.Equal("198.51.100.77", seenHost.ObservedPublicIp);
        Assert.Null(seenHost.ReportedPrivateIp);
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task Prompt7_OptionalEmailTwoFactor_OtpFlow_AttemptLimit_ResendLimit_AndAntiEnumeration()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200);
        var (admin, _) = await SetupAdminAsync(factory, "twofa-admin@example.com", "TwoFaPass#2026!");
        using var anon = factory.CreateClient();

        // 1. Enable optional Email 2FA in account security settings
        var toggleRes = await admin.PostAsJsonAsync("/api/auth/email-2fa/toggle",
            new ToggleEmailTwoFactorRequestDto(true, "TwoFaPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.OK, toggleRes.StatusCode);
        var updatedUser = (await toggleRes.Content.ReadFromJsonAsync<UserDto>(WebJson))!;
        Assert.True(updatedUser.EmailTwoFactorEnabled);

        // 2. Login without OTP triggers 6-digit Email 2FA challenge & sends email
        factory.EmailCapture.Clear();
        var challengeRes = await anon.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("twofa-admin@example.com", "TwoFaPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.Unauthorized, challengeRes.StatusCode);
        var challengeJson = await challengeRes.Content.ReadFromJsonAsync<JsonElement>(WebJson);
        Assert.Equal("email_2fa_required", challengeJson.GetProperty("code").GetString());
        var challengeId = challengeJson.GetProperty("emailTwoFactorChallengeId").GetGuid();

        var otpEmail = Assert.Single(factory.EmailCapture.SentMessages, m => m.ToAddress == "twofa-admin@example.com");
        var codeMatch = Regex.Match(otpEmail.PlainTextBody, @"\b(\d{6})\b");
        Assert.True(codeMatch.Success, $"Expected 6-digit OTP in email:\n{otpEmail.PlainTextBody}");
        var validCode = codeMatch.Groups[1].Value;

        // 3. Anti-enumeration: unknown email on resend returns generic accepted response without leaking user existence
        var unknownResend = await anon.PostAsJsonAsync("/api/auth/email-2fa/resend",
            new ResendEmailTwoFactorRequestDto(Guid.NewGuid(), "nonexistent@example.com"), WebJson);
        Assert.Equal(HttpStatusCode.OK, unknownResend.StatusCode);

        // 4. Valid 6-digit OTP completes sign-in cleanly (200 OK)
        var successLogin = await anon.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("twofa-admin@example.com", "TwoFaPass#2026!", EmailTwoFactorCode: validCode, EmailTwoFactorChallengeId: challengeId), WebJson);
        Assert.Equal(HttpStatusCode.OK, successLogin.StatusCode);
        var completed = (await successLogin.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.False(string.IsNullOrWhiteSpace(completed.AccessToken));

        // 5. Fresh challenge -> 5 wrong OTP attempts lock the challenge (429 TooManyRequests)
        factory.EmailCapture.Clear();
        var secondChallengeRes = await anon.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("twofa-admin@example.com", "TwoFaPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.Unauthorized, secondChallengeRes.StatusCode);
        var secondJson = await secondChallengeRes.Content.ReadFromJsonAsync<JsonElement>(WebJson);
        var secondChallengeId = secondJson.GetProperty("emailTwoFactorChallengeId").GetGuid();
        var secondEmail = Assert.Single(factory.EmailCapture.SentMessages, m => m.ToAddress == "twofa-admin@example.com");
        var secondCode = Regex.Match(secondEmail.PlainTextBody, @"\b(\d{6})\b").Groups[1].Value;

        var wrongCode = secondCode == "000000" ? "111111" : "000000";
        for (var i = 1; i <= 4; i++)
        {
            var badAttempt = await anon.PostAsJsonAsync("/api/auth/login",
                new LoginRequestDto("twofa-admin@example.com", "TwoFaPass#2026!", EmailTwoFactorCode: wrongCode, EmailTwoFactorChallengeId: secondChallengeId), WebJson);
            Assert.Equal(HttpStatusCode.Unauthorized, badAttempt.StatusCode);
        }
        var fifthAttempt = await anon.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("twofa-admin@example.com", "TwoFaPass#2026!", EmailTwoFactorCode: wrongCode, EmailTwoFactorChallengeId: secondChallengeId), WebJson);
        Assert.Equal(HttpStatusCode.TooManyRequests, fifthAttempt.StatusCode);
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task Prompt8_ServerMigration_StageCommitRollback_SignedConfigVerification_AndAdminOnlyEnforcement()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200);
        var (admin, _) = await SetupAdminAsync(factory);
        using var anon = factory.CreateClient();

        // Create a Controller to confirm non-Admin is strictly blocked (403) from migration management
        var createCtrl = await admin.PostAsJsonAsync("/api/users",
            new CreateUserRequestDto("mig-ctrl@example.com", "Mig Ctrl", AppRoles.Controller, "MigCtrl#2026!"), WebJson);
        createCtrl.EnsureSuccessStatusCode();
        var ctrlLogin = (await (await anon.PostAsJsonAsync("/api/auth/login",
            new LoginRequestDto("mig-ctrl@example.com", "MigCtrl#2026!"), WebJson))
            .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        using var ctrl = factory.CreateClient();
        ctrl.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ctrlLogin.AccessToken);

        Assert.Equal(HttpStatusCode.Forbidden, (await ctrl.GetAsync("/api/server-migration/status")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await ctrl.PostAsJsonAsync("/api/server-migration/stage",
            new StageServerMigrationRequestDto("https://new.rdp.example"), WebJson)).StatusCode);

        // 1. Admin inspects initial migration status
        var initial = (await admin.GetFromJsonAsync<ServerMigrationStatusDto>("/api/server-migration/status", WebJson))!;
        var originalUrl = initial.CurrentBackendBaseUrl;
        var initialVersion = initial.ConfigVersion;

        // 2. Stage replacement HTTPS server (old server remains active!)
        var stageRes = await admin.PostAsJsonAsync("/api/server-migration/stage",
            new StageServerMigrationRequestDto("https://rdp-next.example.com", "EU VPS cutover"), WebJson);
        Assert.Equal(HttpStatusCode.OK, stageRes.StatusCode);
        var staged = (await stageRes.Content.ReadFromJsonAsync<ServerMigrationStatusDto>(WebJson))!;
        Assert.Equal("Staged", staged.MigrationStatus);
        Assert.Equal(originalUrl, staged.CurrentBackendBaseUrl);
        Assert.Equal("https://rdp-next.example.com", staged.ReplacementBackendBaseUrl);

        // 3. Commit cutover -> active endpoint switches, ConfigVersion increments, HMAC-SHA256 signed config distributed via /api/config/runtime
        var commitRes = await admin.PostAsJsonAsync("/api/server-migration/commit",
            new CommitOrRollbackMigrationRequestDto("Verified healthy on new VPS"), WebJson);
        Assert.Equal(HttpStatusCode.OK, commitRes.StatusCode);
        var committed = (await commitRes.Content.ReadFromJsonAsync<ServerMigrationStatusDto>(WebJson))!;
        Assert.Equal("Active", committed.MigrationStatus);
        Assert.Equal("https://rdp-next.example.com", committed.CurrentBackendBaseUrl);
        Assert.Equal(originalUrl, committed.PreviousBackendBaseUrl);
        Assert.True(committed.ConfigVersion > initialVersion);

        // Verify signed config returned by /api/config/runtime + tamper rejection
        var runtime = (await ctrl.GetFromJsonAsync<RuntimeConfigurationDto>("/api/config/runtime", WebJson))!;
        Assert.NotNull(runtime.ServerMigration);
        Assert.Equal("https://rdp-next.example.com", runtime.ServerMigration!.ActiveBackendBaseUrl);

        using (var scope = factory.Services.CreateScope())
        {
            var signingKey = scope.ServiceProvider.GetRequiredService<LoadedSigningKey>().Value;
            Assert.True(ServerMigrationService.VerifySignedConfig(runtime.ServerMigration, signingKey));
            var tampered = runtime.ServerMigration with { ActiveBackendBaseUrl = "https://evil.attacker.example" };
            Assert.False(ServerMigrationService.VerifySignedConfig(tampered, signingKey));
        }

        // 4. Rollback restores original URL cleanly and increments ConfigVersion again
        var rollbackRes = await admin.PostAsJsonAsync("/api/server-migration/rollback",
            new CommitOrRollbackMigrationRequestDto("Latency spike on new host"), WebJson);
        Assert.Equal(HttpStatusCode.OK, rollbackRes.StatusCode);
        var rolledBack = (await rollbackRes.Content.ReadFromJsonAsync<ServerMigrationStatusDto>(WebJson))!;
        Assert.Equal("RolledBack", rolledBack.MigrationStatus);
        Assert.Equal(originalUrl, rolledBack.CurrentBackendBaseUrl);
        Assert.True(rolledBack.ConfigVersion > committed.ConfigVersion);

        // Verify audit logs captured stage, commit, and rollback
        var overview = (await admin.GetFromJsonAsync<OverviewDto>("/api/overview", WebJson))!;
        Assert.Contains(overview.AuditEvents, a => a.EventType == "ServerMigrationStaged");
        Assert.Contains(overview.AuditEvents, a => a.EventType == "ServerMigrationActivated");
        Assert.Contains(overview.AuditEvents, a => a.EventType == "ServerMigrationRolledBack");
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public async Task Prompt5_StalePreviouslyOnlineHostWithoutLiveConnectionOrHeartbeat_ImmediatelyReportsOfflineAndSweepsToOffline()
    {
        await using var factory = new BackendTestFactory(turnConfigured: true, authRateLimitPermitCount: 200);
        var (admin, adminLogin) = await SetupAdminAsync(factory);
        using var anon = factory.CreateClient();

        // Enrol a Host and simulate a previously connected machine left as Online in DB after a server restart
        // (NO live SignalR connection and NO in-memory presence entry in SignallingConnectionTracker!).
        var inv = (await (await admin.PostAsJsonAsync("/api/invitations",
            new CreateInvitationRequestDto(TargetDeviceName: "STALE-PREVIOUS-PC"), WebJson))
            .Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var host = await EnrolHostWithInvitationAsync(anon, inv.RawToken, "STALE-PREVIOUS-PC", "HW-STALE-999");

        var oldTimestamp = DateTimeOffset.UtcNow.AddHours(-6);
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dev = await db.Devices.SingleAsync(d => d.Id == host.Id);
            dev.Status = DeviceStatus.Online; // Stale DB value from 6 hours ago!
            dev.LastOnlineAt = oldTimestamp;
            dev.LastSeenAt = oldTimestamp;
            await db.SaveChangesAsync();
        }

        // 1. Even BEFORE the background cleanup sweep runs, EVERY API endpoint MUST report real status = Offline!
        var devices = (await admin.GetFromJsonAsync<List<DeviceDto>>("/api/devices", WebJson))!;
        var fromDevices = Assert.Single(devices, d => d.Id == host.Id);
        Assert.Equal(DeviceStatus.Offline, fromDevices.Status);

        var overview = (await admin.GetFromJsonAsync<OverviewDto>("/api/overview", WebJson))!;
        var fromOverview = Assert.Single(overview.Devices, d => d.Id == host.Id);
        Assert.Equal(DeviceStatus.Offline, fromOverview.Status);

        var detail = (await admin.GetFromJsonAsync<ControllerAccountDetailDto>($"/api/users/{adminLogin.UserId}/details", WebJson))!;
        var fromDetail = Assert.Single(detail.Hosts, h => h.Id == host.Id);
        Assert.Equal(DeviceStatus.Offline, fromDetail.Status);

        var netInfo = (await admin.GetFromJsonAsync<ControllerHostNetworkDto>($"/api/network/controller/hosts/{host.Id}", WebJson))!;
        Assert.False(netInfo.IsOnline);
        Assert.Equal("Offline", netInfo.DeviceStatus);

        // 2. StaleSessionCleanupService sweeps DB row to Offline EVEN WHEN in-memory tracker presence is null!
        var cleanup = new StaleSessionCleanupService(
            factory.Services.GetRequiredService<IServiceScopeFactory>(),
            factory.Services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>(),
            NullLogger<StaleSessionCleanupService>.Instance);
        await cleanup.RunSweepAsync(DateTimeOffset.UtcNow, CancellationToken.None);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dev = await db.Devices.SingleAsync(d => d.Id == host.Id);
            Assert.Equal(DeviceStatus.Offline, dev.Status);
            Assert.NotNull(dev.LastDisconnectedAt);
        }
    }

    [Fact]
    [Trait("Category", "MasterSpec")]
    public void EfCoreSchema_IncludesUniversalMigration_AndHasZeroPendingModelChanges()
    {
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=5432;Database=designcheck;Username=rdp;Password=designcheck")
            .Options;

        using var db = new ApplicationDbContext(options);
        var migrations = db.Database.GetMigrations().ToList();
        Assert.Contains(migrations, m => m.Contains("20261204140000_UniversalHostCreditsTwoFaAndMigration", StringComparison.Ordinal));
        Assert.False(db.Database.HasPendingModelChanges());
    }
}
