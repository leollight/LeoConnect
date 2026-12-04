using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

/// <summary>
/// Browser-accessible, security-hardened account verification and password reset web pages.
/// Uses POST form confirmation so email link scanners cannot consume single-use tokens on GET.
/// </summary>
[ApiController]
public sealed class AccountPagesController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ITokenService _tokenService;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IConfiguration _configuration;
    private readonly ControlPlaneNotifier _notifier;
    private readonly LoadedSigningKey _signingKey;

    public AccountPagesController(
        ApplicationDbContext db,
        ITokenService tokenService,
        IPasswordHasher passwordHasher,
        IConfiguration configuration,
        ControlPlaneNotifier notifier,
        LoadedSigningKey signingKey)
    {
        _db = db;
        _tokenService = tokenService;
        _passwordHasher = passwordHasher;
        _configuration = configuration;
        _notifier = notifier;
        _signingKey = signingKey;
    }

    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    [HttpGet("/verify-email")]
    public async Task<IActionResult> VerifyEmailPage([FromQuery] string? token, CancellationToken ct)
    {
        ApplySensitiveHeaders(Response);
        var org = GetOrganisationName();

        if (string.IsNullOrWhiteSpace(token) || token.Trim().StartsWith("EMC.", StringComparison.Ordinal))
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid verification link",
                "This email verification link is missing or invalid. Request a new verification email from the Leo Connect sign-in screen.",
                isError: true,
                org: org);
        }

        var tokenHash = _tokenService.HashOpaqueToken(token);
        var record = await _db.EmailVerificationTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (record is null)
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid verification link",
                "This email verification link is not recognised. Request a fresh verification email from the RemoteDesktop sign-in screen.",
                isError: true,
                org: org);
        }

        if (record.ConsumedAt is not null)
        {
            var msg = record.User.EmailVerified
                ? "This verification link has already been used and your email address is already verified. You can return to RemoteDesktop and sign in."
                : "This verification link has already been used. Request a new verification email if you still need to verify your account.";
            return HtmlResult(StatusCodes.Status409Conflict, "Verification link already used", msg, isError: !record.User.EmailVerified, org: org);
        }

        if (record.InvalidatedAt is not null || record.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return HtmlResult(
                StatusCodes.Status410Gone,
                "Verification link expired",
                "This email verification link has expired or been replaced by a newer link. Open RemoteDesktop and click Resend Verification Email to receive a fresh link.",
                isError: true,
                org: org);
        }

        var encodedToken = WebUtility.HtmlEncode(token.Trim());
        var encodedEmail = WebUtility.HtmlEncode(record.User.Email);
        var formBody = $@"
<p>Click the button below to confirm <strong>{encodedEmail}</strong> for your {WebUtility.HtmlEncode(org)} account.</p>
<form method=""post"" action=""/verify-email"">
  <input type=""hidden"" name=""token"" value=""{encodedToken}""/>
  <button type=""submit"" class=""btn"">Verify Email Address</button>
</form>
<p class=""meta"">This single-use link expires at {record.ExpiresAt.UtcDateTime:yyyy-MM-dd HH:mm} UTC.</p>";

        return RawHtmlResult(StatusCodes.Status200OK, $"Verify Email — {org}", "Confirm your email address", formBody, isError: false, org: org);
    }

    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    [HttpPost("/verify-email")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> ConfirmVerifyEmailPage([FromForm] string? token, CancellationToken ct)
    {
        ApplySensitiveHeaders(Response);
        var org = GetOrganisationName();

        if (string.IsNullOrWhiteSpace(token) || token.Trim().StartsWith("EMC.", StringComparison.Ordinal))
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid verification link",
                "The verification token was missing or invalid. Request a new verification email from Leo Connect.",
                isError: true,
                org: org);
        }

        var tokenHash = _tokenService.HashOpaqueToken(token);
        var record = await _db.EmailVerificationTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (record is null)
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid verification link",
                "This verification link is invalid. Request a new verification email from RemoteDesktop.",
                isError: true,
                org: org);
        }

        if (record.ConsumedAt is not null)
        {
            var msg = record.User.EmailVerified
                ? "This verification link was already used and your email address is verified. You can sign in to RemoteDesktop now."
                : "This verification link has already been used.";
            return HtmlResult(StatusCodes.Status409Conflict, "Verification link already used", msg, isError: !record.User.EmailVerified, org: org);
        }

        var now = DateTimeOffset.UtcNow;
        if (record.InvalidatedAt is not null || record.ExpiresAt <= now)
        {
            return HtmlResult(
                StatusCodes.Status410Gone,
                "Verification link expired",
                "This email verification link has expired or been superseded. Request a new verification email from RemoteDesktop.",
                isError: true,
                org: org);
        }

        record.ConsumedAt = now;
        record.User.EmailVerified = true;
        record.User.EmailVerifiedAt ??= now;

        var otherOpen = await _db.EmailVerificationTokens
            .Where(t => t.UserId == record.UserId && t.Id != record.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(ct);
        foreach (var t in otherOpen)
            t.InvalidatedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EmailVerified",
            ActorUserId = record.UserId,
            ActorEmail = record.User.Email,
            Summary = $"User '{record.User.Email}' verified email address via single-use verification link.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        return HtmlResult(
            StatusCodes.Status200OK,
            "Email verified",
            $"Your email address ({record.User.Email}) is now verified. You can close this page and sign in to RemoteDesktop.",
            isError: false,
            org: org);
    }

    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    [HttpGet("/reset-password")]
    public async Task<IActionResult> ResetPasswordPage([FromQuery] string? token, CancellationToken ct)
    {
        ApplySensitiveHeaders(Response);
        var org = GetOrganisationName();

        if (string.IsNullOrWhiteSpace(token))
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid password reset link",
                "This password reset link is missing its security token. Use Forgot password on the sign-in screen to request a new link.",
                isError: true,
                org: org);
        }

        var tokenHash = _tokenService.HashOpaqueToken(token);
        var record = await _db.PasswordResetTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (record is null)
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid password reset link",
                "This password reset link is not valid. Use Forgot password on the sign-in screen to request a new link.",
                isError: true,
                org: org);
        }

        if (record.ConsumedAt is not null)
        {
            return HtmlResult(
                StatusCodes.Status409Conflict,
                "Password reset link already used",
                "This password reset link has already been used. If you still need to change your password, request a new link from Forgot password.",
                isError: true,
                org: org);
        }

        if (record.InvalidatedAt is not null || record.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return HtmlResult(
                StatusCodes.Status410Gone,
                "Password reset link expired",
                "This password reset link has expired. Return to RemoteDesktop and use Forgot password to request a new link.",
                isError: true,
                org: org);
        }

        if (record.User.IsDisabled || !record.User.EmailVerified)
        {
            return HtmlResult(
                StatusCodes.Status403Forbidden,
                "Password reset unavailable",
                "Password reset is unavailable for this account. Ensure your email address is verified or contact your Administrator.",
                isError: true,
                org: org);
        }

        return RenderResetForm(StatusCodes.Status200OK, token.Trim(), record.User.Email, record.ExpiresAt, errorMessage: null, org: org);
    }

    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    [HttpPost("/reset-password")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> SubmitResetPasswordPage(
        [FromForm] string? token,
        [FromForm] string? newPassword,
        [FromForm] string? confirmPassword,
        CancellationToken ct)
    {
        ApplySensitiveHeaders(Response);
        var org = GetOrganisationName();

        if (string.IsNullOrWhiteSpace(token))
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid password reset request",
                "The security token was missing. Request a new link from Forgot password.",
                isError: true,
                org: org);
        }

        var tokenHash = _tokenService.HashOpaqueToken(token);
        var record = await _db.PasswordResetTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (record is null)
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid password reset link",
                "This password reset link is not valid. Request a new link from Forgot password.",
                isError: true,
                org: org);
        }

        if (record.ConsumedAt is not null)
        {
            return HtmlResult(
                StatusCodes.Status409Conflict,
                "Password reset link already used",
                "This password reset link has already been used.",
                isError: true,
                org: org);
        }

        var now = DateTimeOffset.UtcNow;
        if (record.InvalidatedAt is not null || record.ExpiresAt <= now)
        {
            return HtmlResult(
                StatusCodes.Status410Gone,
                "Password reset link expired",
                "This password reset link has expired. Request a new link from Forgot password.",
                isError: true,
                org: org);
        }

        if (record.User.IsDisabled || !record.User.EmailVerified)
        {
            return HtmlResult(
                StatusCodes.Status403Forbidden,
                "Password reset unavailable",
                "Password reset is unavailable for this account. Ensure your email address is verified or contact your Administrator.",
                isError: true,
                org: org);
        }

        if (!PasswordPolicyValidator.TryValidate(newPassword, out var policyError))
        {
            return RenderResetForm(StatusCodes.Status400BadRequest, token.Trim(), record.User.Email, record.ExpiresAt, policyError, org);
        }

        if (!string.Equals(newPassword, confirmPassword, StringComparison.Ordinal))
        {
            return RenderResetForm(StatusCodes.Status400BadRequest, token.Trim(), record.User.Email, record.ExpiresAt, "The two passwords do not match. Please enter the same password twice.", org);
        }

        record.ConsumedAt = now;
        record.User.PasswordHash = _passwordHasher.HashPassword(newPassword!);
        record.User.LockoutEnd = null;
        record.User.FailedLoginCount = 0;
        record.User.SecurityStamp = Guid.NewGuid().ToString("N");

        var activeRefreshTokens = await _db.RefreshTokens
            .Where(t => t.UserId == record.UserId && t.RevokedAt == null)
            .ToListAsync(ct);
        foreach (var rt in activeRefreshTokens)
            rt.RevokedAt = now;

        var otherResets = await _db.PasswordResetTokens
            .Where(t => t.UserId == record.UserId && t.Id != record.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(ct);
        foreach (var other in otherResets)
            other.InvalidatedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "PasswordResetCompleted",
            ActorUserId = record.UserId,
            ActorEmail = record.User.Email,
            Summary = $"User '{record.User.Email}' completed password reset via web form; rotated security stamp and revoked {activeRefreshTokens.Count} active refresh token(s).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        return HtmlResult(
            StatusCodes.Status200OK,
            "Password updated",
            "Your password has been updated and all previous signed-in sessions have been revoked. Return to RemoteDesktop and sign in with your new password.",
            isError: false,
            org: org);
    }

    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    [HttpGet("/verify-email-change")]
    public async Task<IActionResult> VerifyEmailChangePage([FromQuery] string? token, CancellationToken ct)
    {
        ApplySensitiveHeaders(Response);
        var org = GetOrganisationName();

        if (!EmailChangeTokenHelper.TryValidateToken(_signingKey.Value, token, out var payload) || payload is null)
        {
            return HtmlResult(
                StatusCodes.Status400BadRequest,
                "Invalid email change link",
                "This email change confirmation link is invalid. Request a new email change from your Leo Connect Profile page.",
                isError: true,
                org: org);
        }

        var tokenHash = _tokenService.HashOpaqueToken(token!.Trim());
        var record = await _db.EmailVerificationTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.UserId == payload.UserId, ct);

        if (record is null)
        {
            return HtmlResult(StatusCodes.Status400BadRequest, "Invalid email change link", "This email change link is not recognised.", isError: true, org: org);
        }

        if (record.ConsumedAt is not null)
        {
            return HtmlResult(StatusCodes.Status409Conflict, "Link already used", "This email change confirmation link has already been used.", isError: false, org: org);
        }

        var now = DateTimeOffset.UtcNow;
        if (record.InvalidatedAt is not null || record.ExpiresAt <= now || DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAtUnixSeconds) <= now)
        {
            return HtmlResult(StatusCodes.Status410Gone, "Link expired", "This email change confirmation link has expired. Request a new email change from your Leo Connect Profile page.", isError: true, org: org);
        }

        if (record.User.IsDisabled || !string.Equals(record.User.SecurityStamp, payload.SecurityStamp, StringComparison.Ordinal))
        {
            return HtmlResult(StatusCodes.Status410Gone, "Link invalidated", "This email change link is no longer valid because your account state changed.", isError: true, org: org);
        }

        var encodedToken = WebUtility.HtmlEncode(token.Trim());
        var encodedNewEmail = WebUtility.HtmlEncode(payload.NewEmail);
        var formBody = $@"
<p>Click the button below to confirm changing your {WebUtility.HtmlEncode(org)} account email address to <strong>{encodedNewEmail}</strong>.</p>
<form method=""post"" action=""/verify-email-change"">
  <input type=""hidden"" name=""token"" value=""{encodedToken}""/>
  <button type=""submit"" class=""btn"">Confirm Email Change</button>
</form>
<p class=""meta"">This single-use link expires at {record.ExpiresAt.UtcDateTime:yyyy-MM-dd HH:mm} UTC. All active sessions will be signed out after confirmation.</p>";

        return RawHtmlResult(StatusCodes.Status200OK, $"Confirm Email Change — {org}", "Confirm your new email address", formBody, isError: false, org: org);
    }

    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    [HttpPost("/verify-email-change")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> ConfirmVerifyEmailChangePage([FromForm] string? token, CancellationToken ct)
    {
        ApplySensitiveHeaders(Response);
        var org = GetOrganisationName();

        if (!EmailChangeTokenHelper.TryValidateToken(_signingKey.Value, token, out var payload) || payload is null)
        {
            return HtmlResult(StatusCodes.Status400BadRequest, "Invalid email change link", "This email change confirmation link is invalid.", isError: true, org: org);
        }

        var tokenHash = _tokenService.HashOpaqueToken(token!.Trim());
        var record = await _db.EmailVerificationTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.UserId == payload.UserId, ct);

        if (record is null)
            return HtmlResult(StatusCodes.Status400BadRequest, "Invalid email change link", "This email change confirmation link is invalid.", isError: true, org: org);

        if (record.ConsumedAt is not null)
            return HtmlResult(StatusCodes.Status409Conflict, "Link already used", "This email change confirmation link has already been used.", isError: false, org: org);

        var now = DateTimeOffset.UtcNow;
        if (record.InvalidatedAt is not null || record.ExpiresAt <= now || DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAtUnixSeconds) <= now)
            return HtmlResult(StatusCodes.Status410Gone, "Link expired", "This email change link has expired. Request a new email change from Profile.", isError: true, org: org);

        if (record.User.IsDisabled || !string.Equals(record.User.SecurityStamp, payload.SecurityStamp, StringComparison.Ordinal))
            return HtmlResult(StatusCodes.Status410Gone, "Link invalidated", "This email change link is no longer valid.", isError: true, org: org);

        var normalizedNewEmail = payload.NewEmail.Trim().ToLowerInvariant();
        if (await _db.Users.AnyAsync(u => u.Email == normalizedNewEmail && u.Id != record.UserId, ct))
            return HtmlResult(StatusCodes.Status409Conflict, "Email already in use", "That email address is already used by another account.", isError: true, org: org);

        var previousEmail = record.User.Email;
        record.ConsumedAt = now;
        record.User.Email = normalizedNewEmail;
        record.User.EmailVerified = true;
        record.User.EmailVerifiedAt = now;
        record.User.SecurityStamp = Guid.NewGuid().ToString("N");

        var activeRefresh = await _db.RefreshTokens
            .Where(t => t.UserId == record.UserId && t.RevokedAt == null)
            .ToListAsync(ct);
        foreach (var rt in activeRefresh)
            rt.RevokedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EmailAddressChanged",
            ActorUserId = record.UserId,
            ActorEmail = normalizedNewEmail,
            Summary = $"User changed verified email address via web confirmation from '{previousEmail}' to '{normalizedNewEmail}'.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        return HtmlResult(
            StatusCodes.Status200OK,
            "Email address updated",
            $"Your email address has been changed to {normalizedNewEmail} and previous sessions have been revoked. Return to {org} and sign in with your new email address.",
            isError: false,
            org: org);
    }

    private string GetOrganisationName() =>
        _configuration["Branding:OrganisationName"]
        ?? Environment.GetEnvironmentVariable("ORGANISATION_NAME")
        ?? "Leo Connect";

    private ContentResult RenderResetForm(
        int statusCode,
        string rawToken,
        string email,
        DateTimeOffset expiresAtUtc,
        string? errorMessage,
        string org)
    {
        var errBlock = string.IsNullOrWhiteSpace(errorMessage)
            ? string.Empty
            : $@"<div class=""warn"">{WebUtility.HtmlEncode(errorMessage)}</div>";

        var body = $@"
<p>Choose a new password for <strong>{WebUtility.HtmlEncode(email)}</strong>. All existing signed-in sessions will be signed out automatically.</p>
{errBlock}
<form method=""post"" action=""/reset-password"" autocomplete=""off"">
  <input type=""hidden"" name=""token"" value=""{WebUtility.HtmlEncode(rawToken)}""/>
  <label for=""newPassword"">New password (at least 8 characters, including a letter and a number or symbol)</label>
  <input id=""newPassword"" name=""newPassword"" type=""password"" required minlength=""8"" maxlength=""256"" autocomplete=""new-password""/>
  <label for=""confirmPassword"">Confirm new password</label>
  <input id=""confirmPassword"" name=""confirmPassword"" type=""password"" required minlength=""8"" maxlength=""256"" autocomplete=""new-password""/>
  <button type=""submit"" class=""btn"">Save New Password</button>
</form>
<p class=""meta"">This single-use link expires at {expiresAtUtc.UtcDateTime:yyyy-MM-dd HH:mm} UTC.</p>";

        return RawHtmlResult(statusCode, $"Reset Password — {org}", "Reset your password", body, isError: false, org: org);
    }

    private static ContentResult HtmlResult(int statusCode, string heading, string message, bool isError, string org)
    {
        var body = $@"<p>{WebUtility.HtmlEncode(message)}</p>";
        return RawHtmlResult(statusCode, $"{heading} — {org}", heading, body, isError, org: org);
    }

    private static ContentResult RawHtmlResult(int statusCode, string pageTitle, string heading, string innerHtml, bool isError, string org = "Leo Connect")
    {
        var headingColor = isError ? "#b91c1c" : "#0b1b3b";
        var html = $@"<!DOCTYPE html>
<html lang=""en"">
<head>
<meta charset=""utf-8""/>
<meta name=""viewport"" content=""width=device-width, initial-scale=1""/>
<title>{WebUtility.HtmlEncode(pageTitle)}</title>
<style>
body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #f4f6fa; color: #0f172a; margin: 0; padding: 32px 16px; }}
.card {{ max-width: 520px; margin: 36px auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 12px 32px rgba(11,27,59,.08); }}
.brand-bar {{ background: linear-gradient(135deg, #0b1b3b 0%, #132b5e 100%); color: #fff; padding: 18px 28px; display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; letter-spacing: 0.3px; }}
.brand-dot {{ width: 10px; height: 10px; border-radius: 50%; background: #38bdf8; display: inline-block; }}
.card-body {{ padding: 28px; }}
h1 {{ margin: 0 0 12px; font-size: 22px; color: {headingColor}; }}
p {{ margin: 0 0 14px; line-height: 1.6; color: #334155; }}
label {{ display: block; font-size: 13px; font-weight: 600; color: #1e293b; margin: 12px 0 6px; }}
input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; }}
input[type=password]:focus {{ outline: 2px solid #1d63ed; border-color: #1d63ed; }}
.btn {{ display: inline-block; margin-top: 16px; background: #1d63ed; color: #fff; border: none; border-radius: 8px; padding: 12px 22px; font-size: 15px; font-weight: 600; cursor: pointer; }}
.btn:hover {{ background: #1652cc; }}
.warn {{ background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 12px; border-radius: 8px; margin: 12px 0; font-size: 13.5px; }}
.meta {{ font-size: 12.5px; color: #64748b; margin-top: 16px; }}
</style>
</head>
<body>
<div class=""card"">
  <div class=""brand-bar""><span class=""brand-dot""></span><span>{WebUtility.HtmlEncode(org)}</span></div>
  <div class=""card-body"">
    <h1>{WebUtility.HtmlEncode(heading)}</h1>
    {innerHtml}
  </div>
</div>
</body>
</html>";
        var res = new ContentResult
        {
            Content = html,
            ContentType = "text/html; charset=utf-8",
            StatusCode = statusCode
        };
        return res;
    }

    private static void ApplySensitiveHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        response.Headers.Pragma = "no-cache";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers["X-Frame-Options"] = "DENY";
        response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'";
    }
}
