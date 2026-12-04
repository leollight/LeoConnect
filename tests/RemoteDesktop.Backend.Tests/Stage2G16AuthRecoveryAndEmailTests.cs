using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Backend.Tests;

public sealed class Stage2G16AuthRecoveryAndEmailTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private static string ExtractTokenFromEmail(EmailMessage msg, string pathSegment)
    {
        var pattern = $@"https://[^\s""<>]+/{Regex.Escape(pathSegment)}\?token=([A-Za-z0-9_%\-]+)";
        var match = Regex.Match(msg.PlainTextBody, pattern);
        Assert.True(match.Success, $"Expected {pathSegment} HTTPS link in email body:\n{msg.PlainTextBody}");
        return Uri.UnescapeDataString(match.Groups[1].Value);
    }

    private static string StageStubHostPackage(string root)
    {
        var dir = Path.Combine(root, "HostInstaller");
        var payload = Path.Combine(dir, "Payload");
        Directory.CreateDirectory(payload);
        File.WriteAllText(Path.Combine(dir, "RemoteDesktop.Host.Installer.exe"), "stub-host-installer");
        File.WriteAllText(Path.Combine(payload, "RemoteDesktop.Host.Service.exe"), "stub-host-service");
        File.WriteAllText(Path.Combine(payload, "RemoteDesktop.Host.Agent.exe"), "stub-host-agent");

        string Sha(string rel)
        {
            using var fs = File.OpenRead(Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar)));
            return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        long Len(string rel) => new FileInfo(Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar))).Length;

        var manifest = new HostPackageManifestDto(
            "RemoteDesktop.Host",
            "1.0.0-stage2g1.5",
            "win-x64",
            RequireAuthenticodeSignature: false,
            DateTimeOffset.UtcNow,
            [
                new HostPackageManifestEntryDto("RemoteDesktop.Host.Installer.exe", Sha("RemoteDesktop.Host.Installer.exe"), Len("RemoteDesktop.Host.Installer.exe")),
                new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Service.exe", Sha("Payload/RemoteDesktop.Host.Service.exe"), Len("Payload/RemoteDesktop.Host.Service.exe")),
                new HostPackageManifestEntryDto("Payload/RemoteDesktop.Host.Agent.exe", Sha("Payload/RemoteDesktop.Host.Agent.exe"), Len("Payload/RemoteDesktop.Host.Agent.exe"))
            ],
            IsDevelopmentUnsigned: true);
        File.WriteAllText(Path.Combine(dir, "host-package-manifest.json"), JsonSerializer.Serialize(manifest, WebJson));
        return dir;
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public void SecurityOptionsDefaults_RequireEmailVerification_AndDisableMandatoryTwoFactorOnLogin()
    {
        var opts = new SecurityOptions();
        Assert.True(opts.RequireEmailVerification);
        Assert.False(opts.EnforceTwoFactorOnLogin);
        Assert.False(opts.RequireMfaForSensitiveOperations);
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public async Task EmailVerification_BlocksUnverifiedAdminAndController_VerifiesViaTrustedHttpsLink_AndProtectsTokens()
    {
        const string trustedOrigin = "https://rdp.trusted.example";
        await using var factory = new BackendTestFactory(
            turnConfigured: true,
            authRateLimitPermitCount: 200,
            requireEmailVerification: true,
            enforceTwoFactorOnLogin: false,
            cooldownSeconds: 0,
            publicBaseUrl: trustedOrigin);

        using var anon = factory.CreateClient();

        // 1. Fresh atomic first-run admin setup -> strictly 1 succeeds, 9 fail 409, NO token issued until verified
        var storm = await Task.WhenAll(Enumerable.Range(0, 10).Select(async i =>
        {
            var r = await anon.PostAsJsonAsync(
                "/api/auth/setup",
                new AdminSetupRequestDto($"admin-{i}@example.com", $"Admin {i}", "AdminStrong#2026!"),
                WebJson);
            var dto = r.IsSuccessStatusCode ? await r.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson) : null;
            return (r.StatusCode, dto);
        }));

        var winner = Assert.Single(storm, x => x.StatusCode == HttpStatusCode.Created);
        Assert.Equal(9, storm.Count(x => x.StatusCode == HttpStatusCode.Conflict));
        Assert.True(winner.dto!.EmailVerificationRequired);
        Assert.False(winner.dto.EmailVerified);
        Assert.True(string.IsNullOrEmpty(winner.dto.AccessToken));
        Assert.Null(winner.dto.RefreshToken);

        // Repeated setup rejected
        var repeatSetup = await anon.PostAsJsonAsync(
            "/api/auth/setup",
            new AdminSetupRequestDto("second@example.com", "Second", "AdminStrong#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.Conflict, repeatSetup.StatusCode);

        // 2. Email sent with trusted HTTPS origin (never untrusted redirect), raw token NEVER stored in DB or audit logs
        var verifyEmailMsg = Assert.Single(factory.EmailCapture.SentMessages, m => m.Category == "EmailVerification");
        Assert.Equal(winner.dto.Email, verifyEmailMsg.ToAddress);
        Assert.Contains($"{trustedOrigin}/verify-email?token=VER_", verifyEmailMsg.PlainTextBody);
        var rawVerifyToken = ExtractTokenFromEmail(verifyEmailMsg, "verify-email");

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var dbUser = await db.Users.SingleAsync(u => u.Email == winner.dto.Email);
            Assert.False(dbUser.EmailVerified); // Never silently marked verified just because email was sent!

            var dbToken = await db.EmailVerificationTokens.SingleAsync(t => t.UserId == dbUser.Id);
            Assert.NotEqual(rawVerifyToken, dbToken.TokenHash);
            Assert.Equal(64, dbToken.TokenHash.Length);

            var audits = await db.AuditEvents.ToListAsync();
            Assert.All(audits, a => Assert.DoesNotContain(rawVerifyToken, a.Summary, StringComparison.Ordinal));
            Assert.All(audits, a => Assert.False(AuditSecretRedactor.ContainsSensitiveSecret(a.Summary)));
        }

        // 3. Unverified admin is blocked from signing in with clear email_not_verified + CanResendVerification=true
        var blockedLogin = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(winner.dto.Email, "AdminStrong#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, blockedLogin.StatusCode);
        var blockedErr = (await blockedLogin.Content.ReadFromJsonAsync<AuthErrorResponseDto>(WebJson))!;
        Assert.Equal("email_not_verified", blockedErr.Code);
        Assert.True(blockedErr.CanResendVerification);

        // 4. Even a manually minted JWT for an unverified user is rejected by JwtBearer middleware & SignalR!
        var tokenSvc = factory.Services.GetRequiredService<ITokenService>();
        string unverifiedStamp;
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            unverifiedStamp = (await db.Users.SingleAsync(u => u.Email == winner.dto.Email)).SecurityStamp;
        }
        var (prematureJwt, _, _) = tokenSvc.IssueUserToken(winner.dto.UserId, winner.dto.Email, AppRoles.Administrator, unverifiedStamp);
        using (var prematureClient = factory.CreateClient())
        {
            prematureClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", prematureJwt);
            var overviewRes = await prematureClient.GetAsync("/api/overview");
            Assert.Equal(HttpStatusCode.Unauthorized, overviewRes.StatusCode);
        }

        await using (var unverifiedHub = new HubConnectionBuilder()
            .WithUrl(new Uri(factory.Server.BaseAddress, "/hubs/signalling"), opt =>
            {
                opt.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opt.AccessTokenProvider = () => Task.FromResult<string?>(prematureJwt);
            })
            .Build())
        {
            await Assert.ThrowsAnyAsync<Exception>(() => unverifiedHub.StartAsync());
        }

        // 5. Invalid verification token rejected (400)
        var invalidRes = await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto("VER_invalid_does_not_exist"), WebJson);
        Assert.Equal(HttpStatusCode.BadRequest, invalidRes.StatusCode);

        // 6. Browser GET /verify-email?token=... does NOT consume token (protects against email link scanners), then POST confirms
        var getPageRes = await anon.GetAsync($"/verify-email?token={Uri.EscapeDataString(rawVerifyToken)}");
        Assert.Equal(HttpStatusCode.OK, getPageRes.StatusCode);
        var getHtml = await getPageRes.Content.ReadAsStringAsync();
        Assert.Contains("Verify Email Address", getHtml);

        var postPageRes = await anon.PostAsync("/verify-email", new FormUrlEncodedContent([new KeyValuePair<string, string>("token", rawVerifyToken)]));
        Assert.Equal(HttpStatusCode.OK, postPageRes.StatusCode);
        Assert.Contains("verified", await postPageRes.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);

        // 7. Reusing same verification token rejected (409 Conflict)
        var reuseRes = await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(rawVerifyToken), WebJson);
        Assert.Equal(HttpStatusCode.Conflict, reuseRes.StatusCode);

        // 8. Verified Admin now signs in with email + password ONLY (zero 2FA required)
        var loginRes = await anon.PostAsJsonAsync(
            "/api/auth/login",
            new LoginRequestDto(winner.dto.Email, "AdminStrong#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);
        var adminAuth = (await loginRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.True(adminAuth.EmailVerified);
        Assert.False(string.IsNullOrWhiteSpace(adminAuth.AccessToken));

        using var admin = factory.CreateClient();
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth.AccessToken);

        // 9. Controller activation also enforces email verification and blocks admin privilege escalation
        var keyRes = await admin.PostAsJsonAsync("/api/activation-keys", new CreateActivationKeyRequestDto(TargetRole: AppRoles.Controller, MaxUses: 2), WebJson);
        keyRes.EnsureSuccessStatusCode();
        var actKey = (await keyRes.Content.ReadFromJsonAsync<ActivationKeyCreatedDto>(WebJson))!;

        var escalateRes = await anon.PostAsJsonAsync(
            "/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(actKey.RawActivationKey, "ctrl-escalate@example.com", "Attacker", "CtrlPass#2026!", RequestedRole: AppRoles.Administrator),
            WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, escalateRes.StatusCode);

        var ctrlCreateRes = await anon.PostAsJsonAsync(
            "/api/auth/activate-controller",
            new ActivateControllerAccountRequestDto(actKey.RawActivationKey, "controller1@example.com", "Controller One", "CtrlPass#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.Created, ctrlCreateRes.StatusCode);
        var ctrlCreateDto = (await ctrlCreateRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        Assert.Equal(AppRoles.Controller, ctrlCreateDto.Role);
        Assert.True(ctrlCreateDto.EmailVerificationRequired);
        Assert.True(string.IsNullOrEmpty(ctrlCreateDto.AccessToken));

        // Controller blocked until verified
        var ctrlBlockedLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("controller1@example.com", "CtrlPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.Forbidden, ctrlBlockedLogin.StatusCode);

        // Test expired verification token -> 410 Gone
        var ctrlToken1 = ExtractTokenFromEmail(factory.EmailCapture.SentMessages.Last(m => m.ToAddress == "controller1@example.com"), "verify-email");
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var hash = tokenSvc.HashOpaqueToken(ctrlToken1);
            var rec = await db.EmailVerificationTokens.SingleAsync(t => t.TokenHash == hash);
            rec.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5);
            await db.SaveChangesAsync();
        }
        var expiredVerify = await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(ctrlToken1), WebJson);
        Assert.Equal(HttpStatusCode.Gone, expiredVerify.StatusCode);

        // Resend verification email -> issues fresh token, old invalidated, verifies cleanly
        var resendRes = await anon.PostAsJsonAsync("/api/auth/resend-verification", new ResendVerificationRequestDto("controller1@example.com"), WebJson);
        Assert.Equal(HttpStatusCode.OK, resendRes.StatusCode);
        var ctrlToken2 = ExtractTokenFromEmail(factory.EmailCapture.SentMessages.Last(m => m.ToAddress == "controller1@example.com"), "verify-email");
        Assert.NotEqual(ctrlToken1, ctrlToken2);

        var okVerify = await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(ctrlToken2), WebJson);
        Assert.Equal(HttpStatusCode.OK, okVerify.StatusCode);

        var ctrlOkLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("controller1@example.com", "CtrlPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.OK, ctrlOkLogin.StatusCode);
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public async Task ResendVerification_AndForgotPassword_EnforceCooldownRateLimiting_AndAntiEnumeration()
    {
        await using var factory = new BackendTestFactory(
            turnConfigured: true,
            authRateLimitPermitCount: 200,
            requireEmailVerification: true,
            cooldownSeconds: 60,
            publicBaseUrl: "https://rdp.trusted.example");

        using var anon = factory.CreateClient();

        // Unknown email gets generic 200 OK (no account enumeration)
        var unknownResend = await anon.PostAsJsonAsync("/api/auth/resend-verification", new ResendVerificationRequestDto("nobody@example.com"), WebJson);
        Assert.Equal(HttpStatusCode.OK, unknownResend.StatusCode);
        Assert.Empty(factory.EmailCapture.SentMessages);

        // Immediate second resend hits per-account cooldown -> 429 Too Many Requests
        var throttledResend = await anon.PostAsJsonAsync("/api/auth/resend-verification", new ResendVerificationRequestDto("nobody@example.com"), WebJson);
        Assert.Equal(HttpStatusCode.TooManyRequests, throttledResend.StatusCode);

        // Same for Forgot Password
        var unknownForgot = await anon.PostAsJsonAsync("/api/auth/forgot-password", new ForgotPasswordRequestDto("ghost@example.com"), WebJson);
        Assert.Equal(HttpStatusCode.OK, unknownForgot.StatusCode);
        var throttledForgot = await anon.PostAsJsonAsync("/api/auth/forgot-password", new ForgotPasswordRequestDto("ghost@example.com"), WebJson);
        Assert.Equal(HttpStatusCode.TooManyRequests, throttledForgot.StatusCode);
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public async Task ForgotPassword_EndToEnd_RevokesActiveJwtAndRefreshTokens_RejectsReuseAndExpiry_AndHandlesUnverifiedSafely()
    {
        const string trustedOrigin = "https://rdp.secure.example";
        await using var factory = new BackendTestFactory(
            turnConfigured: true,
            authRateLimitPermitCount: 200,
            requireEmailVerification: true,
            cooldownSeconds: 0,
            publicBaseUrl: trustedOrigin);

        using var anon = factory.CreateClient();

        // Provision admin & leave unverified first
        await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("owner@example.com", "Owner", "OldPass#2026!"), WebJson);
        var initialVerifyToken = ExtractTokenFromEmail(factory.EmailCapture.SentMessages.Last(), "verify-email");

        // Forgot password on UNVERIFIED account must NOT bypass email verification (sends verification reminder, no reset token!)
        factory.EmailCapture.Clear();
        var unverifiedForgot = await anon.PostAsJsonAsync("/api/auth/forgot-password", new ForgotPasswordRequestDto("owner@example.com"), WebJson);
        Assert.Equal(HttpStatusCode.OK, unverifiedForgot.StatusCode);
        var reminderEmail = Assert.Single(factory.EmailCapture.SentMessages);
        Assert.Equal("EmailVerificationReminder", reminderEmail.Category);
        Assert.DoesNotContain("/reset-password", reminderEmail.PlainTextBody);

        // Verify using fresh reminder token (initial token was invalidated!)
        var oldVerifyAttempt = await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(initialVerifyToken), WebJson);
        Assert.Equal(HttpStatusCode.Gone, oldVerifyAttempt.StatusCode);

        var freshVerifyToken = ExtractTokenFromEmail(reminderEmail, "verify-email");
        var verifiedRes = await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(freshVerifyToken), WebJson);
        Assert.Equal(HttpStatusCode.OK, verifiedRes.StatusCode);

        // Sign in and obtain active JWT + refresh token
        var login1 = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("owner@example.com", "OldPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.OK, login1.StatusCode);
        var session1 = (await login1.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;

        using var activeClient = factory.CreateClient();
        activeClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session1.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await activeClient.GetAsync("/api/config/runtime")).StatusCode);

        // Request Forgot Password with untrusted Host/Referer headers -> link MUST still use trusted server HTTPS origin!
        factory.EmailCapture.Clear();
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/auth/forgot-password")
        {
            Content = JsonContent.Create(new ForgotPasswordRequestDto("owner@example.com"), options: WebJson)
        })
        {
            req.Headers.TryAddWithoutValidation("Origin", "https://evil.attacker.invalid");
            var forgotRes = await anon.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, forgotRes.StatusCode);
        }

        var resetEmail = Assert.Single(factory.EmailCapture.SentMessages, m => m.Category == "PasswordReset");
        Assert.Contains($"{trustedOrigin}/reset-password?token=RST_", resetEmail.PlainTextBody);
        Assert.DoesNotContain("evil.attacker.invalid", resetEmail.PlainTextBody);
        var rawResetToken = ExtractTokenFromEmail(resetEmail, "reset-password");

        // Verify only SHA-256 hash stored in DB and no raw token in audit logs
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var resetRow = await db.PasswordResetTokens.SingleAsync();
            Assert.NotEqual(rawResetToken, resetRow.TokenHash);
            Assert.Equal(64, resetRow.TokenHash.Length);
            var audits = await db.AuditEvents.ToListAsync();
            Assert.All(audits, a => Assert.DoesNotContain(rawResetToken, a.Summary, StringComparison.Ordinal));
        }

        // Weak password and mismatched confirmation rejected cleanly
        var weakRes = await anon.PostAsJsonAsync("/api/auth/reset-password", new ResetPasswordRequestDto(rawResetToken, "short", "short"), WebJson);
        Assert.Equal(HttpStatusCode.BadRequest, weakRes.StatusCode);
        var mismatchRes = await anon.PostAsJsonAsync("/api/auth/reset-password", new ResetPasswordRequestDto(rawResetToken, "NewStrong#2026!", "Different#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.BadRequest, mismatchRes.StatusCode);

        // Browser GET /reset-password?token=... renders form safely
        var resetPageGet = await anon.GetAsync($"/reset-password?token={Uri.EscapeDataString(rawResetToken)}");
        Assert.Equal(HttpStatusCode.OK, resetPageGet.StatusCode);
        Assert.Contains("Save New Password", await resetPageGet.Content.ReadAsStringAsync());

        // Complete password reset via API
        var completeRes = await anon.PostAsJsonAsync(
            "/api/auth/reset-password",
            new ResetPasswordRequestDto(rawResetToken, "NewStrong#2026!", "NewStrong#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.OK, completeRes.StatusCode);

        // Reusing reset token rejected (409 Conflict)
        var reuseReset = await anon.PostAsJsonAsync(
            "/api/auth/reset-password",
            new ResetPasswordRequestDto(rawResetToken, "AnotherPass#2026!", "AnotherPass#2026!"),
            WebJson);
        Assert.Equal(HttpStatusCode.Conflict, reuseReset.StatusCode);

        // Active JWT and RefreshToken issued BEFORE reset are IMMEDIATELY revoked!
        var oldJwtCheck = await activeClient.GetAsync("/api/config/runtime");
        Assert.Equal(HttpStatusCode.Unauthorized, oldJwtCheck.StatusCode);

        var oldRefreshCheck = await anon.PostAsJsonAsync("/api/auth/refresh", new RefreshTokenRequestDto(session1.RefreshToken!), WebJson);
        Assert.Equal(HttpStatusCode.Unauthorized, oldRefreshCheck.StatusCode);
        var refreshErr = (await oldRefreshCheck.Content.ReadFromJsonAsync<AuthErrorResponseDto>(WebJson))!;
        Assert.Equal("session_expired", refreshErr.Code);

        // Old password fails; new password succeeds without 2FA!
        var oldPassLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("owner@example.com", "OldPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.Unauthorized, oldPassLogin.StatusCode);

        var newPassLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("owner@example.com", "NewStrong#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.OK, newPassLogin.StatusCode);
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public async Task OperatorAdminRecoveryCli_ResetsPasswordVerifyEmailAndReopensSetup_PreservingAllUnrelatedData()
    {
        await using var factory = new BackendTestFactory(
            turnConfigured: true,
            authRateLimitPermitCount: 200,
            requireEmailVerification: true,
            publicBaseUrl: "https://rdp.ops.example");

        using var anon = factory.CreateClient();

        // Provision initial admin & verify via operator CLI (also tests existing-account operator verification!)
        await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("forgotten-admin@example.com", "Original Admin", "OriginalPass#2026!"), WebJson);

        // Verify no public HTTP admin recovery endpoint exists
        Assert.Equal(HttpStatusCode.NotFound, (await anon.PostAsJsonAsync("/api/auth/admin-recovery", new { })).StatusCode);

        // Operator CLI without --confirm is rejected
        var noConfirmOut = new StringWriter();
        var noConfirmErr = new StringWriter();
        var rcNoConfirm = await AdminRecoveryCli.ExecuteAsync(
            factory.Services,
            ["--admin-recovery", "verify-email", "--email", "forgotten-admin@example.com"],
            new StringReader(string.Empty),
            noConfirmOut,
            noConfirmErr);
        Assert.NotEqual(0, rcNoConfirm);

        // Operator CLI explicitly verifies admin email
        var out1 = new StringWriter();
        var err1 = new StringWriter();
        var rcVerify = await AdminRecoveryCli.ExecuteAsync(
            factory.Services,
            ["--admin-recovery", "verify-email", "--email", "forgotten-admin@example.com", "--confirm"],
            new StringReader(string.Empty),
            out1,
            err1);
        Assert.Equal(0, rcVerify);

        // Sign in and create unrelated Controller user, Host device, and DeploymentSetting
        var loginRes = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("forgotten-admin@example.com", "OriginalPass#2026!"), WebJson);
        var adminSession = (await loginRes.Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
        using var admin = factory.CreateClient();
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminSession.AccessToken);

        var ctrlUserRes = await admin.PostAsJsonAsync("/api/users", new CreateUserRequestDto("keep-me@example.com", "Keep Controller", AppRoles.Controller, "KeepPass#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.Created, ctrlUserRes.StatusCode);

        var invRes = await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("KEEP-HOST-PC", AutoApprove: true), WebJson);
        var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;
        var hostKey = new DeviceIdentityService().CreateDeviceKeyPair();
        var enrolRes = await anon.PostAsJsonAsync("/api/devices/enrol", new DeviceRegistrationDto(
            "KEEP-HOST-PC", "Windows 11", "1.0.0-stage2g1.5", hostKey.PublicKeyBase64, inv.RawToken,
            new DeviceCapabilitiesDto(1, true, true, "VP8", false, true), "HW-KEEP-01"), WebJson);
        Assert.Equal(HttpStatusCode.Created, enrolRes.StatusCode);

        // Operator CLI resets forgotten admin password via stdin -> old JWT revoked, new password works, unrelated data intact!
        var resetOut = new StringWriter();
        var resetErr = new StringWriter();
        var rcReset = await AdminRecoveryCli.ExecuteAsync(
            factory.Services,
            ["--admin-recovery", "reset-password", "--email", "forgotten-admin@example.com", "--password-stdin", "--verify-email", "--confirm"],
            new StringReader("RecoveredAdmin#2026!\n"),
            resetOut,
            resetErr);
        Assert.Equal(0, rcReset);

        // Previous admin JWT & refresh token immediately invalidated
        Assert.Equal(HttpStatusCode.Unauthorized, (await admin.GetAsync("/api/overview")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.PostAsJsonAsync("/api/auth/refresh", new RefreshTokenRequestDto(adminSession.RefreshToken!), WebJson)).StatusCode);

        // Sign in with recovered password works cleanly
        var recoveredLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("forgotten-admin@example.com", "RecoveredAdmin#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.OK, recoveredLogin.StatusCode);

        // Operator CLI explicitly reopens first-run admin setup -> preserves unrelated Controller & Device, allows atomic new admin claim!
        var reopenOut = new StringWriter();
        var reopenErr = new StringWriter();
        var rcReopen = await AdminRecoveryCli.ExecuteAsync(
            factory.Services,
            ["--admin-recovery", "reopen-first-run-setup", "--archive-admin-email", "forgotten-admin@example.com", "--confirm-reopen-admin-setup"],
            new StringReader(string.Empty),
            reopenOut,
            reopenErr);
        Assert.Equal(0, rcReopen);

        var statusAfterReopen = (await anon.GetFromJsonAsync<AuthStatusDto>("/api/auth/status", WebJson))!;
        Assert.True(statusAfterReopen.NeedsSetup);

        var newAdminSetup = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("fresh-owner@example.com", "Fresh Owner", "FreshOwner#2026!"), WebJson);
        Assert.Equal(HttpStatusCode.Created, newAdminSetup.StatusCode);

        // Verify unrelated Controller user and Host device were completely preserved!
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            Assert.True(await db.Users.AnyAsync(u => u.Email == "keep-me@example.com" && u.Role == AppRoles.Controller && !u.IsDisabled));
            Assert.True(await db.Devices.AnyAsync(d => d.DisplayName == "KEEP-HOST-PC" && !d.IsRevoked));
            Assert.Equal(1, await db.Users.CountAsync(u => u.Role == AppRoles.Administrator));
        }
    }

    [Fact]
    [Trait("Category", "Stage2G16")]
    public async Task LoginErrorMessages_AndNoMandatoryTwoFactor_AndAuthenticatedHostZipDownload_WorkCleanly()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"rd-2g16-zip-{Guid.NewGuid():N}");
        var stagedDir = StageStubHostPackage(tmp);
        try
        {
            await using var baseFactory = new BackendTestFactory(
                turnConfigured: true,
                authRateLimitPermitCount: 200,
                requireEmailVerification: true,
                enforceTwoFactorOnLogin: false,
                publicBaseUrl: "https://rdp.zip.example");

            using var factory = baseFactory.WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["HostPackage:Directory"] = stagedDir,
                    ["HostPackage:RequireStagedBinaries"] = "true"
                });
            }));

            using var anon = factory.CreateClient();

            // Health endpoint reports ready & twoFactorEnforcedOnLogin: false
            var healthRaw = await anon.GetStringAsync("/api/health");
            Assert.Contains("\"twoFactorEnforcedOnLogin\":false", healthRaw);

            // Invalid email format -> 400 invalid_email
            var badFormat = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("not-an-email", "SomePass123"), WebJson);
            Assert.Equal(HttpStatusCode.BadRequest, badFormat.StatusCode);
            var badFormatErr = (await badFormat.Content.ReadFromJsonAsync<AuthErrorResponseDto>(WebJson))!;
            Assert.Equal("invalid_email", badFormatErr.Code);

            // Unknown account -> safe message
            var unknown = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("unknown@example.com", "SomePass123"), WebJson);
            Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
            var unknownErr = (await unknown.Content.ReadFromJsonAsync<AuthErrorResponseDto>(WebJson))!;
            Assert.Equal("invalid_credentials", unknownErr.Code);
            Assert.Contains("couldn't sign you in", unknownErr.Error, StringComparison.OrdinalIgnoreCase);

            // Create & verify admin, enable legacy MFA row, confirm login & step-up still succeed WITHOUT 2FA code!
            await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("admin-zip@example.com", "Zip Admin", "ZipAdmin#2026!"), WebJson);
            var verifyToken = ExtractTokenFromEmail(baseFactory.EmailCapture.SentMessages.Last(), "verify-email");
            await anon.PostAsJsonAsync("/api/auth/verify-email", new VerifyEmailRequestDto(verifyToken), WebJson);

            var login1 = (await (await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("admin-zip@example.com", "ZipAdmin#2026!"), WebJson))
                .Content.ReadFromJsonAsync<LoginResponseDto>(WebJson))!;
            using var admin = factory.CreateClient();
            admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login1.AccessToken);

            // Enrol legacy MFA row to simulate pre-existing 2FA-enabled user
            var enrol = (await (await admin.PostAsync("/api/auth/mfa/enrol", null)).Content.ReadFromJsonAsync<MfaEnrolResponseDto>(WebJson))!;
            var totp = factory.Services.GetRequiredService<ITotpService>();
            var verifyMfa = await admin.PostAsJsonAsync("/api/auth/mfa/verify", new MfaVerifyRequestDto(totp.ComputeCode(enrol.Base32Secret)), WebJson);
            Assert.Equal(HttpStatusCode.OK, verifyMfa.StatusCode);

            // Login & step-up reauth succeed WITHOUT 2FA code, and wrong password on step-up gives clear message
            var loginNo2fa = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("admin-zip@example.com", "ZipAdmin#2026!"), WebJson);
            Assert.Equal(HttpStatusCode.OK, loginNo2fa.StatusCode);
            var badStepUp = await admin.PostAsJsonAsync("/api/auth/reauthenticate", new ReauthenticateRequestDto("WrongPass!"), WebJson);
            Assert.Equal(HttpStatusCode.Unauthorized, badStepUp.StatusCode);
            Assert.Equal("incorrect_password", (await badStepUp.Content.ReadFromJsonAsync<AuthErrorResponseDto>(WebJson))!.Code);
            var okStepUp = await admin.PostAsJsonAsync("/api/auth/reauthenticate", new ReauthenticateRequestDto("ZipAdmin#2026!"), WebJson);
            Assert.Equal(HttpStatusCode.OK, okStepUp.StatusCode);

            // Disabled user gets account_disabled (403)
            var ctrlRes = await admin.PostAsJsonAsync("/api/users", new CreateUserRequestDto("disabled-ctrl@example.com", "Disabled Ctrl", AppRoles.Controller, "CtrlPass#2026!"), WebJson);
            var ctrlUser = (await ctrlRes.Content.ReadFromJsonAsync<UserDto>(WebJson))!;
            await admin.PatchAsJsonAsync($"/api/users/{ctrlUser.Id}/status", new UpdateUserStatusDto(true), WebJson);
            var disabledLogin = await anon.PostAsJsonAsync("/api/auth/login", new LoginRequestDto("disabled-ctrl@example.com", "CtrlPass#2026!"), WebJson);
            Assert.Equal(HttpStatusCode.Forbidden, disabledLogin.StatusCode);
            Assert.Equal("account_disabled", (await disabledLogin.Content.ReadFromJsonAsync<AuthErrorResponseDto>(WebJson))!.Code);

            // Create invitation & download ready-to-send RemoteDesktop-Host-Setup.zip via authenticated endpoint
            var invRes = await admin.PostAsJsonAsync("/api/invitations", new CreateInvitationRequestDto("FRIEND-LAPTOP"), WebJson);
            Assert.Equal(HttpStatusCode.Created, invRes.StatusCode);
            var inv = (await invRes.Content.ReadFromJsonAsync<InvitationCreatedDto>(WebJson))!;

            // Wrong raw token rejected (403)
            var wrongTokZip = await admin.PostAsJsonAsync($"/api/invitations/{inv.Invitation.Id}/package-zip", new DownloadInvitationPackageRequestDto("INV_wrong_token"), WebJson);
            Assert.Equal(HttpStatusCode.Forbidden, wrongTokZip.StatusCode);

            // Valid authenticated download returns ZIP with host-invitation.rdinvite + manifest + Payload/
            var zipRes = await admin.PostAsJsonAsync($"/api/invitations/{inv.Invitation.Id}/package-zip", new DownloadInvitationPackageRequestDto(inv.RawToken), WebJson);
            Assert.Equal(HttpStatusCode.OK, zipRes.StatusCode);
            var zipBytes = await zipRes.Content.ReadAsByteArrayAsync();
            using var zipStream = new MemoryStream(zipBytes);
            using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read);
            Assert.NotNull(archive.GetEntry("host-invitation.rdinvite"));
            Assert.NotNull(archive.GetEntry("README-START-HERE.txt"));
            Assert.NotNull(archive.GetEntry("host-package-manifest.json"));
            Assert.NotNull(archive.GetEntry("RemoteDesktop.Host.Installer.exe"));
            Assert.NotNull(archive.GetEntry("Payload/RemoteDesktop.Host.Service.exe"));
            Assert.NotNull(archive.GetEntry("Payload/RemoteDesktop.Host.Agent.exe"));
        }
        finally
        {
            if (Directory.Exists(tmp))
                Directory.Delete(tmp, recursive: true);
        }
    }
}
