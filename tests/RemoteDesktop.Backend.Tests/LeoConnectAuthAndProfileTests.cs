using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class LeoConnectAuthAndProfileTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static string ExtractTokenFromEmail(EmailMessage msg, string pathSegment)
    {
        var pattern = $@"https://[^\s""<>]+/{Regex.Escape(pathSegment)}\?token=([A-Za-z0-9_%\.\-]+)";
        var match = Regex.Match(msg.PlainTextBody, pattern);
        Assert.True(match.Success, $"Expected {pathSegment} link in email body:\n{msg.PlainTextBody}");
        return Uri.UnescapeDataString(match.Groups[1].Value);
    }

    [Fact]
    [Trait("Category", "LeoConnect")]
    public async Task PortalRoleSeparation_EnforcesExpectedRoleWithoutLeakingAccountExistence()
    {
        const string adminEmail = "leo-admin@example.com";
        const string adminPass = "LeoAdmin#2026!";
        const string ctrlEmail = "leo-controller@example.com";
        const string ctrlPass = "LeoCtrl#2026!";

        await using var factory = new BackendTestFactory(
            turnConfigured: true,
            authRateLimitPermitCount: 200,
            requireEmailVerification: false,
            enforceTwoFactorOnLogin: false,
            cooldownSeconds: 0,
            publicBaseUrl: "https://connect.example.test");

        using var anon = factory.CreateClient();

        var setupRes = await anon.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto(adminEmail, "Primary Admin", adminPass),
            WebJson);
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = (await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;

        using var adminHttp = factory.CreateClient();
        adminHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth.AccessToken);

        var createCtrlRes = await adminHttp.PostAsJsonAsync(
            "/api/users",
            new CreateUserRequestDto(ctrlEmail, "Controller One", AppRoles.Controller, ctrlPass),
            WebJson);
        createCtrlRes.EnsureSuccessStatusCode();

        // 1. Invalid password for existing Controller on Admin portal -> generic 401 (no role/existence leak)
        var badPassRes = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(ctrlEmail, "WrongPassword#123", ExpectedRole: AppRoles.Administrator),
            WebJson);
        Assert.Equal(HttpStatusCode.Unauthorized, badPassRes.StatusCode);
        var badPassBody = await badPassRes.Content.ReadAsStringAsync();
        Assert.Contains("invalid_credentials", badPassBody, StringComparison.Ordinal);

        // 2. Valid Controller credentials on Administrator portal -> 403 wrong_portal_role, NO token
        var ctrlOnAdminRes = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(ctrlEmail, ctrlPass, ExpectedRole: AppRoles.Administrator),
            WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, ctrlOnAdminRes.StatusCode);
        var ctrlOnAdminBody = await ctrlOnAdminRes.Content.ReadAsStringAsync();
        Assert.Contains("wrong_portal_role", ctrlOnAdminBody, StringComparison.Ordinal);
        Assert.DoesNotContain("accessToken", ctrlOnAdminBody, StringComparison.OrdinalIgnoreCase);

        // 3. Valid Administrator credentials on Controller portal -> 403 wrong_portal_role, NO token
        var adminOnCtrlRes = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(adminEmail, adminPass, ExpectedRole: AppRoles.Controller),
            WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, adminOnCtrlRes.StatusCode);
        var adminOnCtrlBody = await adminOnCtrlRes.Content.ReadAsStringAsync();
        Assert.Contains("wrong_portal_role", adminOnCtrlBody, StringComparison.Ordinal);

        // 4. Matching portals succeed
        var ctrlOk = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(ctrlEmail, ctrlPass, ExpectedRole: AppRoles.Controller),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, ctrlOk.StatusCode);
        var ctrlLogin = (await ctrlOk.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.Equal(AppRoles.Controller, ctrlLogin.Role);

        var adminOk = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(adminEmail, adminPass, ExpectedRole: AppRoles.Administrator),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, adminOk.StatusCode);

        // 5. Controller JWT is still strictly rejected from AdminOnly endpoints
        using var ctrlHttp = factory.CreateClient();
        ctrlHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ctrlLogin.AccessToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await ctrlHttp.GetAsync("/api/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await ctrlHttp.GetAsync("/api/auth/events")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await ctrlHttp.GetAsync("/api/network/admin/devices")).StatusCode);
    }

    [Fact]
    [Trait("Category", "LeoConnect")]
    public async Task ProfileSelfService_UpdatesDisplayName_ChangesPasswordWithSessionRevocation_AndVerifiesEmailChange()
    {
        const string trustedOrigin = "https://connect.example.test";
        const string initialEmail = "profile-ctrl@example.com";
        const string newEmail = "profile-ctrl-updated@example.com";
        const string pass1 = "InitialPass#2026!";
        const string pass2 = "UpdatedPass#2026!";

        await using var factory = new BackendTestFactory(
            turnConfigured: true,
            authRateLimitPermitCount: 200,
            requireEmailVerification: true,
            enforceTwoFactorOnLogin: false,
            cooldownSeconds: 0,
            publicBaseUrl: trustedOrigin);

        using var anon = factory.CreateClient();

        // Provision & verify primary admin
        var setupRes = await anon.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto("admin-profile@example.com", "Leo Admin", "AdminPass#2026!"),
            WebJson);
        setupRes.EnsureSuccessStatusCode();
        var adminVerifyMsg = Assert.Single(factory.EmailCapture.SentMessages, m => m.ToAddress == "admin-profile@example.com");
        var adminVerifyToken = ExtractTokenFromEmail(adminVerifyMsg, "verify-email");
        (await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(adminVerifyToken), WebJson)).EnsureSuccessStatusCode();

        var adminLogin = await (await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto("admin-profile@example.com", "AdminPass#2026!", ExpectedRole: AppRoles.Administrator),
            WebJson)).Content.ReadFromJsonAsync<LoginResponseDto>(WebJson);

        using var adminHttp = factory.CreateClient();
        adminHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin!.AccessToken);

        // Create & verify Controller account
        (await adminHttp.PostAsJsonAsync(
            "/api/users",
            new CreateUserRequestDto(initialEmail, "Old Name", AppRoles.Controller, pass1),
            WebJson)).EnsureSuccessStatusCode();
        var ctrlVerifyMsg = Assert.Single(factory.EmailCapture.SentMessages, m => m.ToAddress == initialEmail);
        var ctrlVerifyToken = ExtractTokenFromEmail(ctrlVerifyMsg, "verify-email");
        (await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(ctrlVerifyToken), WebJson)).EnsureSuccessStatusCode();

        // Sign in Controller
        var ctrlLogin = (await (await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(initialEmail, pass1, ExpectedRole: AppRoles.Controller),
            WebJson)).Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;

        using var ctrlHttp = factory.CreateClient();
        ctrlHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ctrlLogin.AccessToken);

        // 1. GET /api/auth/me returns authoritative identity & role
        var me = await ctrlHttp.GetFromJsonAsync<UserDto>("/api/auth/me", WebJson);
        Assert.NotNull(me);
        Assert.Equal("Old Name", me!.DisplayName);
        Assert.Equal(AppRoles.Controller, me.Role);

        // 2. PATCH /api/auth/profile updates DisplayName only (cannot escalate role)
        var patchRes = await ctrlHttp.PatchAsJsonAsync("/api/auth/profile", new UpdateProfileRequestDto("Alex Leo"), WebJson);
        patchRes.EnsureSuccessStatusCode();
        var updatedProfile = (await patchRes.Content.ReadFromJsonAsync<UserDto>(WebJson))!;
        Assert.Equal("Alex Leo", updatedProfile.DisplayName);
        Assert.Equal(AppRoles.Controller, updatedProfile.Role);

        // 3. POST /api/auth/change-password rejects wrong current password
        var wrongCurPw = await ctrlHttp.PostAsJsonAsync(
            "/api/auth/change-password",
            new ChangePasswordRequestDto("WrongCur#123", pass2, pass2),
            WebJson);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongCurPw.StatusCode);

        // 4. Valid password change rotates security stamp, revokes old JWT, issues new working JWT
        var oldToken = ctrlLogin.AccessToken;
        var changePwRes = await ctrlHttp.PostAsJsonAsync(
            "/api/auth/change-password",
            new ChangePasswordRequestDto(pass1, pass2, pass2),
            WebJson);
        changePwRes.EnsureSuccessStatusCode();
        var refreshedSession = (await changePwRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.False(string.IsNullOrWhiteSpace(refreshedSession.AccessToken));

        using (var staleProbe = factory.CreateClient())
        {
            staleProbe.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", oldToken);
            Assert.Equal(HttpStatusCode.Unauthorized, (await staleProbe.GetAsync("/api/auth/me")).StatusCode);
        }

        ctrlHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", refreshedSession.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await ctrlHttp.GetAsync("/api/auth/me")).StatusCode);

        // 5. Verified email address change flow
        var reqEmailRes = await ctrlHttp.PostAsJsonAsync(
            "/api/auth/profile/email/request-change",
            new RequestEmailChangeRequestDto(newEmail, pass2),
            WebJson);
        reqEmailRes.EnsureSuccessStatusCode();

        var changeMsg = Assert.Single(factory.EmailCapture.SentMessages, m => m.Category == "EmailChangeVerification");
        Assert.Equal(newEmail, changeMsg.ToAddress);
        Assert.Contains("Leo Connect", changeMsg.Subject, StringComparison.Ordinal);
        var rawChangeToken = ExtractTokenFromEmail(changeMsg, "verify-email-change");

        // EMC token must NOT be accepted by regular /api/auth/verify-email
        var wrongEndpointRes = await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(rawChangeToken), WebJson);
        Assert.Equal(HttpStatusCode.BadRequest, wrongEndpointRes.StatusCode);

        // GET /verify-email-change renders confirmation page without consuming token
        var getPageRes = await anon.GetAsync($"/verify-email-change?token={Uri.EscapeDataString(rawChangeToken)}");
        Assert.Equal(HttpStatusCode.OK, getPageRes.StatusCode);
        var getHtml = await getPageRes.Content.ReadAsStringAsync();
        Assert.Contains("Confirm Email Change", getHtml, StringComparison.Ordinal);

        // POST /api/auth/profile/email/confirm-change applies the change & revokes old sessions
        var confirmRes = await anon.PostAsJsonAsync(
            "/api/auth/profile/email/confirm-change",
            new ConfirmEmailChangeRequestDto(rawChangeToken),
            WebJson);
        confirmRes.EnsureSuccessStatusCode();
        var confirmDto = (await confirmRes.Content.ReadFromJsonAsync<VerifyEmailResponseDto>(WebJson))!;
        Assert.True(confirmDto.Verified);
        Assert.Equal(newEmail, confirmDto.Email);

        // Replay is blocked (409)
        var replayRes = await anon.PostAsJsonAsync(
            "/api/auth/profile/email/confirm-change",
            new ConfirmEmailChangeRequestDto(rawChangeToken),
            WebJson);
        Assert.Equal(HttpStatusCode.Conflict, replayRes.StatusCode);

        // Prior session token was revoked upon email change
        Assert.Equal(HttpStatusCode.Unauthorized, (await ctrlHttp.GetAsync("/api/auth/me")).StatusCode);

        // Signing in with new email & updated password succeeds
        var loginNewRes = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(newEmail, pass2, ExpectedRole: AppRoles.Controller),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, loginNewRes.StatusCode);
    }
}
