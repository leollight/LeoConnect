using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class Stage2DAdministrationBackendTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static DeviceCapabilitiesDto DefaultCaps() =>
        new(1, true, true, "VP8", false, true);

    [Fact]
    public async Task Invitations_WithBundle_AndDeviceRenameAndRevoke_PreserveHistoryAndTerminateSessions()
    {
        await using var factory = new BackendTestFactory();
        using var adminClient = factory.CreateClient();

        var setupRes = await adminClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin2d@remotedesktop.local",
            "Admin 2D",
            "AdminPassphrase#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions);
        Assert.NotNull(adminAuth);
        adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        // Create two Controller accounts
        var opRes = await adminClient.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
            "op2d@remotedesktop.local", "Controller 2D", AppRoles.Controller, "OperatorPass#2026"));
        opRes.EnsureSuccessStatusCode();
        var opUser = await opRes.Content.ReadFromJsonAsync<UserDto>(JsonOptions);
        Assert.NotNull(opUser);

        var viewerRes = await adminClient.PostAsJsonAsync("/api/users", new CreateUserRequestDto(
            "viewer2d@remotedesktop.local", "Secondary Controller 2D", AppRoles.Controller, "ViewerPass#2026"));
        viewerRes.EnsureSuccessStatusCode();

        // Issue invitation scoped to ViewAndAudio bundle + Unattended
        var inviteRes = await adminClient.PostAsJsonAsync("/api/devices/enrolment-token", new CreateEnrolmentTokenRequestDto(
            TargetDeviceName: "Finance-Laptop",
            OwnerUserId: opUser!.Id,
            ExpiresInMinutes: 30,
            AutoApprove: false,
            EnableUnattended: true,
            TargetDeviceId: null,
            GrantedPermissions: DevicePermissionBundles.ViewAndAudio));
        Assert.Equal(HttpStatusCode.Created, inviteRes.StatusCode);
        var invite = await inviteRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>(JsonOptions);
        Assert.NotNull(invite);
        Assert.Equal(DevicePermissionBundles.ViewAndAudio, invite!.GrantedPermissions);

        // Enrol host using invitation -> PendingApproval
        var hostIdentity = new DeviceIdentityService();
        var hostKey = hostIdentity.CreateDeviceKeyPair();
        using var anonClient = factory.CreateClient();
        var enrolRes = await anonClient.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "Finance-Laptop",
            "Windows 11",
            "1.0.0",
            hostKey.PublicKeyBase64,
            invite.Token,
            DefaultCaps(),
            MachineHardwareId: "HW-FINANCE-01"));
        Assert.Equal(HttpStatusCode.Created, enrolRes.StatusCode);
        var enrolled = await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.NotNull(enrolled);
        Assert.Equal(DeviceStatus.PendingApproval, enrolled!.Status);

        // Invitation list masks token secret & marks consumed
        var listedInvites = await adminClient.GetFromJsonAsync<List<EnrolmentTokenDto>>("/api/devices/enrolment-tokens", JsonOptions);
        Assert.NotNull(listedInvites);
        var listed = Assert.Single(listedInvites!, t => t.Id == invite.Id);
        Assert.True(listed.Used);
        Assert.DoesNotContain(invite.Token, listed.Token, StringComparison.Ordinal);

        // Approve & mark host Online & rename device
        var approveRes = await adminClient.PostAsync($"/api/devices/{enrolled.Id}/approve", null);
        approveRes.EnsureSuccessStatusCode();
        var unattendedRes = await adminClient.PatchAsJsonAsync($"/api/devices/{enrolled.Id}/unattended", new ToggleUnattendedDto(true));
        unattendedRes.EnsureSuccessStatusCode();
        var statusRes = await adminClient.PatchAsJsonAsync($"/api/devices/{enrolled.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Online));
        statusRes.EnsureSuccessStatusCode();

        var renameRes = await adminClient.PatchAsJsonAsync($"/api/devices/{enrolled.Id}/rename", new RenameDeviceRequestDto("Finance-Desk-01"));
        Assert.Equal(HttpStatusCode.OK, renameRes.StatusCode);
        var renamed = await renameRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.Equal("Finance-Desk-01", renamed!.DisplayName);

        // Operator starts a session (gets ViewAndAudio bundle, no ControlMouse)
        using var opClient = factory.CreateClient();
        var opLogin = await opClient.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("op2d@remotedesktop.local", "OperatorPass#2026", null));
        var opAuth = await opLogin.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions);
        opClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", opAuth!.AccessToken);

        var reqSessionRes = await opClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(enrolled.Id, null, "OP-PC", false));
        Assert.Equal(HttpStatusCode.Created, reqSessionRes.StatusCode);
        var sess = await reqSessionRes.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);
        Assert.NotNull(sess);
        Assert.Equal(DevicePermissionBundles.ViewAndAudio, sess!.GrantedPermissions);

        // Revoking host device immediately terminates active session & preserves device + audit history
        var revokeRes = await adminClient.PostAsync($"/api/devices/{enrolled.Id}/revoke", null);
        Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);
        var revokedDev = await revokeRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        Assert.Equal(DeviceStatus.Revoked, revokedDev!.Status);

        var sessionsAfter = await adminClient.GetFromJsonAsync<List<SessionDto>>("/api/sessions", JsonOptions);
        var terminated = Assert.Single(sessionsAfter!, s => s.Id == sess.Id);
        Assert.Equal(SessionState.Revoked, terminated.State);

        var devicesAfter = await adminClient.GetFromJsonAsync<List<DeviceDto>>("/api/devices", JsonOptions);
        Assert.Contains(devicesAfter!, d => d.Id == enrolled.Id && d.Status == DeviceStatus.Revoked && d.DisplayName == "Finance-Desk-01");

        // Viewer is denied admin actions
        using var viewerClient = factory.CreateClient();
        var viewerLogin = await viewerClient.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("viewer2d@remotedesktop.local", "ViewerPass#2026", null));
        var viewerAuth = await viewerLogin.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions);
        viewerClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", viewerAuth!.AccessToken);

        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.GetAsync("/api/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.GetAsync("/api/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.GetAsync("/api/devices/enrolment-tokens")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PatchAsJsonAsync($"/api/devices/{enrolled.Id}/rename", new RenameDeviceRequestDto("Blocked"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsJsonAsync("/api/controller-devices/" + Guid.NewGuid() + "/approve", new { })).StatusCode);
    }

    [Fact]
    public async Task ControllerTrust_Lifecycle_StepUpReauth_AndAuditFiltering_EnforceSecurityRules()
    {
        await using var factory = new BackendTestFactory();
        using var adminClient = factory.CreateClient();

        var setupRes = await adminClient.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(
            "admin-trust@remotedesktop.local",
            "Primary Admin",
            "AdminPassphrase#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions);
        adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth!.AccessToken);

        // First admin Controller auto-trusted
        var ctrl1Id = Guid.NewGuid();
        var reg1 = await adminClient.PostAsJsonAsync("/api/controller-devices/register", new RegisterControllerDeviceRequestDto(
            ctrl1Id, "ADMIN-WS-1", "Windows 11", "1.0.0", "FP-CTRL-1"));
        Assert.Equal(HttpStatusCode.Created, reg1.StatusCode);
        var ctrl1 = await reg1.Content.ReadFromJsonAsync<ControllerDeviceDto>(JsonOptions);
        Assert.Equal(ControllerTrustStatus.Trusted, ctrl1!.TrustStatus);

        // Second Controller for admin enters PendingApproval
        var ctrl2Id = Guid.NewGuid();
        var reg2 = await adminClient.PostAsJsonAsync("/api/controller-devices/register", new RegisterControllerDeviceRequestDto(
            ctrl2Id, "ADMIN-WS-2", "Windows 11", "1.0.0", "FP-CTRL-2"));
        Assert.Equal(HttpStatusCode.Created, reg2.StatusCode);
        var ctrl2 = await reg2.Content.ReadFromJsonAsync<ControllerDeviceDto>(JsonOptions);
        Assert.Equal(ControllerTrustStatus.PendingApproval, ctrl2!.TrustStatus);

        // Prepare online host device
        var inviteRes = await adminClient.PostAsJsonAsync("/api/devices/enrolment-token", new CreateEnrolmentTokenRequestDto(
            "HOST-TRUST-01", adminAuth.UserId, 30, AutoApprove: true, EnableUnattended: true));
        var invite = await inviteRes.Content.ReadFromJsonAsync<EnrolmentTokenDto>(JsonOptions);
        var hostKey = new DeviceIdentityService().CreateDeviceKeyPair();
        using var anon = factory.CreateClient();
        var enrolRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "HOST-TRUST-01", "Windows 11", "1.0.0", hostKey.PublicKeyBase64, invite!.Token, DefaultCaps()));
        var host = await enrolRes.Content.ReadFromJsonAsync<DeviceDto>(JsonOptions);
        await adminClient.PatchAsJsonAsync($"/api/devices/{host!.Id}/status", new UpdateDeviceStatusDto(DeviceStatus.Online));

        // Unapproved Controller is blocked (403) from starting sessions
        var deniedSess = await adminClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(host.Id, ctrl2Id, "ADMIN-WS-2", true));
        Assert.Equal(HttpStatusCode.Forbidden, deniedSess.StatusCode);

        // Approve ctrl2 -> allowed to start session
        var approveCtrl2 = await adminClient.PostAsync($"/api/controller-devices/{ctrl2Id}/approve", null);
        approveCtrl2.EnsureSuccessStatusCode();
        var approvedCtrl2 = await approveCtrl2.Content.ReadFromJsonAsync<ControllerDeviceDto>(JsonOptions);
        Assert.Equal(ControllerTrustStatus.Trusted, approvedCtrl2!.TrustStatus);

        var okSessRes = await adminClient.PostAsJsonAsync("/api/sessions", new SessionRequestDto(host.Id, ctrl2Id, "ADMIN-WS-2", true));
        Assert.Equal(HttpStatusCode.Created, okSessRes.StatusCode);
        var okSess = await okSessRes.Content.ReadFromJsonAsync<SessionDto>(JsonOptions);

        // Revoking ctrl2 immediately terminates its active session and blocks future registration & sessions
        var revokeCtrl2 = await adminClient.PostAsync($"/api/controller-devices/{ctrl2Id}/revoke", null);
        revokeCtrl2.EnsureSuccessStatusCode();
        var revokedCtrl2 = await revokeCtrl2.Content.ReadFromJsonAsync<ControllerDeviceDto>(JsonOptions);
        Assert.Equal(ControllerTrustStatus.Revoked, revokedCtrl2!.TrustStatus);

        var sessCheck = await adminClient.GetFromJsonAsync<SessionDto>($"/api/sessions/{okSess!.Id}", JsonOptions);
        Assert.Equal(SessionState.Revoked, sessCheck!.State);

        var reReg = await adminClient.PostAsJsonAsync("/api/controller-devices/register", new RegisterControllerDeviceRequestDto(
            ctrl2Id, "ADMIN-WS-2", "Windows 11", "1.0.0", "FP-CTRL-2"));
        Assert.Equal(HttpStatusCode.Forbidden, reReg.StatusCode);

        // Step-up reauthentication validation
        var badReauth = await adminClient.PostAsJsonAsync("/api/auth/reauthenticate", new ReauthenticateRequestDto("WrongPassword"));
        Assert.Equal(HttpStatusCode.Unauthorized, badReauth.StatusCode);

        var goodReauth = await adminClient.PostAsJsonAsync("/api/auth/reauthenticate", new ReauthenticateRequestDto("AdminPassphrase#2026"));
        Assert.Equal(HttpStatusCode.OK, goodReauth.StatusCode);
        var reauthDto = await goodReauth.Content.ReadFromJsonAsync<ReauthenticateResponseDto>(JsonOptions);
        Assert.True(reauthDto!.Verified);

        // Audit search + redaction
        var audits = await adminClient.GetFromJsonAsync<List<AuditEventDto>>("/api/audit?search=ControllerDeviceRevoked", JsonOptions);
        Assert.NotNull(audits);
        Assert.Contains(audits!, a => a.EventType == "ControllerDeviceRevoked");
        Assert.All(audits!, a => Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(a.Summary)));
    }
}
