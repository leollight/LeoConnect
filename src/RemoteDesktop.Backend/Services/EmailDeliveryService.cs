using System.Net;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Services;

public sealed record EmailMessage(
    string ToAddress,
    string Subject,
    string PlainTextBody,
    string HtmlBody,
    string Category);

public sealed record EmailSendResult(
    bool Sent,
    string Mode,
    string? ErrorMessage = null);

public interface IEmailSender
{
    bool IsConfigured { get; }
    string DeliveryMode { get; }
    Task<EmailSendResult> SendAsync(EmailMessage message, CancellationToken ct = default);
}

public sealed class ConfiguredEmailSender : IEmailSender
{
    private readonly EmailOptions _options;
    private readonly ILogger<ConfiguredEmailSender> _logger;

    public ConfiguredEmailSender(EmailOptions options, ILogger<ConfiguredEmailSender> logger)
    {
        _options = options;
        _logger = logger;
    }

    public string DeliveryMode => _options.ResolvedDeliveryMode;

    public bool IsConfigured => _options.IsConfigured;

    public async Task<EmailSendResult> SendAsync(EmailMessage message, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        var mode = _options.ResolvedDeliveryMode;

        if (string.Equals(mode, "FilePickup", StringComparison.OrdinalIgnoreCase))
        {
            return await WritePickupFileAsync(message, ct);
        }

        if (string.Equals(mode, "Smtp", StringComparison.OrdinalIgnoreCase))
        {
            return await SendViaSmtpAsync(message, ct);
        }

        _logger.LogWarning(
            "Email delivery skipped for category '{Category}' to recipient '{Recipient}': email delivery is not configured (set SMTP_HOST and SMTP_FROM_ADDRESS, or EMAIL_DELIVERY_MODE=FilePickup for local development).",
            message.Category,
            MaskEmailForLog(message.ToAddress));
        return new EmailSendResult(false, "Disabled", "Email delivery is not configured on this server.");
    }

    private async Task<EmailSendResult> WritePickupFileAsync(EmailMessage message, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_options.PickupDirectory))
            return new EmailSendResult(false, "FilePickup", "EMAIL_PICKUP_DIR is not configured.");

        Directory.CreateDirectory(_options.PickupDirectory);
        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssfffZ");
        var safeCat = SanitizeFileNameSegment(message.Category);
        var filePath = Path.Combine(_options.PickupDirectory, $"{stamp}-{safeCat}-{Guid.NewGuid():N}.json");

        var envelope = new
        {
            sentAtUtc = DateTimeOffset.UtcNow,
            from = $"{_options.FromName} <{_options.EffectiveFromAddress}>",
            to = message.ToAddress,
            subject = message.Subject,
            category = message.Category,
            plainTextBody = message.PlainTextBody,
            htmlBody = message.HtmlBody
        };
        var json = JsonSerializer.Serialize(envelope, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(filePath, json, Encoding.UTF8, ct);

        _logger.LogInformation(
            "Email ({Category}) written to local FilePickup directory for recipient '{Recipient}'.",
            message.Category,
            MaskEmailForLog(message.ToAddress));
        return new EmailSendResult(true, "FilePickup");
    }

    private async Task<EmailSendResult> SendViaSmtpAsync(EmailMessage message, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_options.SmtpHost) || string.IsNullOrWhiteSpace(_options.EffectiveFromAddress))
        {
            return new EmailSendResult(false, "Smtp", "SMTP_HOST and SMTP_FROM_ADDRESS must be configured.");
        }

        try
        {
            using var mail = new MailMessage
            {
                From = new MailAddress(_options.EffectiveFromAddress, string.IsNullOrWhiteSpace(_options.FromName) ? "Leo Connect" : _options.FromName),
                Subject = message.Subject,
                Body = message.PlainTextBody,
                IsBodyHtml = false,
                BodyEncoding = Encoding.UTF8,
                SubjectEncoding = Encoding.UTF8
            };
            mail.To.Add(new MailAddress(message.ToAddress));
            mail.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(message.HtmlBody, Encoding.UTF8, "text/html"));

            using var smtp = new SmtpClient(_options.SmtpHost.Trim(), _options.SmtpPort)
            {
                EnableSsl = _options.UseSsl,
                DeliveryMethod = SmtpDeliveryMethod.Network,
                Timeout = Math.Clamp(_options.TimeoutSeconds, 5, 120) * 1000
            };

            if (!string.IsNullOrWhiteSpace(_options.SmtpUsername))
            {
                smtp.UseDefaultCredentials = false;
                smtp.Credentials = new NetworkCredential(_options.SmtpUsername, _options.SmtpPassword ?? string.Empty);
            }

            await smtp.SendMailAsync(mail, ct);

            _logger.LogInformation(
                "Email ({Category}) dispatched via SMTP host '{SmtpHost}:{SmtpPort}' to recipient '{Recipient}'.",
                message.Category,
                _options.SmtpHost,
                _options.SmtpPort,
                MaskEmailForLog(message.ToAddress));
            return new EmailSendResult(true, "Smtp");
        }
        catch (Exception ex)
        {
            // Never log SMTP credentials or message body/tokens.
            var safeMessage = AuditSecretRedactor.Sanitize(ex.Message);
            _logger.LogError(
                "SMTP delivery failed for category '{Category}' via '{SmtpHost}:{SmtpPort}' to '{Recipient}': {Error}",
                message.Category,
                _options.SmtpHost,
                _options.SmtpPort,
                MaskEmailForLog(message.ToAddress),
                safeMessage);
            return new EmailSendResult(false, "Smtp", "Email delivery could not be completed due to an SMTP transport error.");
        }
    }

    private static string SanitizeFileNameSegment(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "email";
        var chars = value.Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_').ToArray();
        return chars.Length == 0 ? "email" : new string(chars);
    }

    private static string MaskEmailForLog(string email)
    {
        var at = email.IndexOf('@');
        if (at <= 1) return "***";
        return $"{email[0]}***{email[at..]}";
    }
}

public static class AccountEmailComposer
{
    public static async Task<string?> ResolveTrustedPublicBaseUrlAsync(
        ApplicationDbContext db,
        RelayOptions relayOptions,
        HttpRequest? request,
        bool isDevelopment,
        CancellationToken ct)
    {
        // Priority 1: Explicit server-configured Relay:PublicBaseUrl
        if (TryNormalizeTrustedOrigin(relayOptions.PublicBaseUrl, allowHttpLoopback: isDevelopment, out var configured))
            return configured;

        // Priority 2: Persisted DeploymentSettings.BackendBaseUrl (admin-managed server config)
        var settings = await db.DeploymentSettings.AsNoTracking().FirstOrDefaultAsync(ct);
        if (settings is not null && TryNormalizeTrustedOrigin(settings.BackendBaseUrl, allowHttpLoopback: isDevelopment, out var persisted))
            return persisted;

        // Priority 3: Request origin ONLY in Development/loopback test harnesses (never arbitrary external redirect params)
        if (isDevelopment && request is not null && request.Host.HasValue)
        {
            var candidate = $"{request.Scheme}://{request.Host.Value}";
            if (TryNormalizeTrustedOrigin(candidate, allowHttpLoopback: true, out var devOrigin))
                return devOrigin;
        }

        return null;
    }

    public static bool TryNormalizeTrustedOrigin(string? rawUrl, bool allowHttpLoopback, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(rawUrl))
            return false;

        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
            return false;

        if (uri.Scheme == Uri.UriSchemeHttps)
        {
            normalized = uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
            return true;
        }

        if (allowHttpLoopback && uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)
        {
            normalized = uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
            return true;
        }

        return false;
    }

    public static EmailMessage BuildEmailVerificationMessage(
        string toEmail,
        string displayName,
        string trustedBaseUrl,
        string rawVerificationToken,
        DateTimeOffset expiresAtUtc,
        string? organisationName = null)
    {
        var org = string.IsNullOrWhiteSpace(organisationName) ? "Leo Connect" : organisationName.Trim();
        var verifyUrl = $"{trustedBaseUrl.TrimEnd('/')}/verify-email?token={Uri.EscapeDataString(rawVerificationToken)}";
        var encodedName = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(displayName) ? toEmail : displayName);
        var encodedOrg = WebUtility.HtmlEncode(org);
        var encodedUrl = WebUtility.HtmlEncode(verifyUrl);
        var expiryText = $"{expiresAtUtc.UtcDateTime:yyyy-MM-dd HH:mm} UTC";

        var plain =
$@"Hello {displayName},

Please verify your email address for your {org} account before signing in.

Verification link (single-use, expires {expiryText}):
{verifyUrl}

If you did not create this account, you can safely ignore this email.
";

        var html =
$@"<!DOCTYPE html>
<html lang=""en"">
<body style=""font-family:'Segoe UI',system-ui,sans-serif;background:#f4f6fa;color:#0f172a;padding:24px;"">
  <div style=""max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;"">
    <div style=""background:#0b1b3b;color:#ffffff;padding:18px 28px;font-weight:700;font-size:16px;letter-spacing:0.4px;"">{encodedOrg}</div>
    <div style=""padding:28px;"">
      <h1 style=""margin:0 0 12px;font-size:20px;color:#0b1b3b;"">Verify your email address</h1>
      <p style=""margin:0 0 16px;line-height:1.6;color:#334155;"">Hello {encodedName},</p>
      <p style=""margin:0 0 20px;line-height:1.6;color:#334155;"">Confirm your email address to activate sign-in for your <strong>{encodedOrg}</strong> account.</p>
      <p style=""margin:0 0 20px;""><a href=""{encodedUrl}"" style=""display:inline-block;background:#1d63ed;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;"">Verify Email Address</a></p>
      <p style=""margin:0 0 12px;font-size:13px;color:#475569;"">Or copy and open this link in your browser:<br/><span style=""word-break:break-all;font-family:Consolas,monospace;"">{encodedUrl}</span></p>
      <p style=""margin:0;font-size:12px;color:#64748b;"">This single-use link expires at {WebUtility.HtmlEncode(expiryText)}. If you did not request this account, you can ignore this message.</p>
    </div>
  </div>
</body>
</html>";

        return new EmailMessage(
            toEmail,
            $"Verify your {org} email address",
            plain,
            html,
            "EmailVerification");
    }

    public static EmailMessage BuildEmailChangeVerificationMessage(
        string newEmail,
        string displayName,
        string trustedBaseUrl,
        string rawEmailChangeToken,
        DateTimeOffset expiresAtUtc,
        string? organisationName = null)
    {
        var org = string.IsNullOrWhiteSpace(organisationName) ? "Leo Connect" : organisationName.Trim();
        var confirmUrl = $"{trustedBaseUrl.TrimEnd('/')}/verify-email-change?token={Uri.EscapeDataString(rawEmailChangeToken)}";
        var encodedName = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(displayName) ? newEmail : displayName);
        var encodedOrg = WebUtility.HtmlEncode(org);
        var encodedUrl = WebUtility.HtmlEncode(confirmUrl);
        var encodedEmail = WebUtility.HtmlEncode(newEmail);
        var expiryText = $"{expiresAtUtc.UtcDateTime:yyyy-MM-dd HH:mm} UTC";

        var plain =
$@"Hello {displayName},

You requested to change the email address on your {org} account to {newEmail}.

Confirm this change using this single-use link (expires {expiryText}):
{confirmUrl}

After confirming, all existing sessions will be signed out and you will sign in with your new email address.
If you did not request this change, ignore this email and consider updating your password.
";

        var html =
$@"<!DOCTYPE html>
<html lang=""en"">
<body style=""font-family:'Segoe UI',system-ui,sans-serif;background:#f4f6fa;color:#0f172a;padding:24px;"">
  <div style=""max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;"">
    <div style=""background:#0b1b3b;color:#ffffff;padding:18px 28px;font-weight:700;font-size:16px;letter-spacing:0.4px;"">{encodedOrg}</div>
    <div style=""padding:28px;"">
      <h1 style=""margin:0 0 12px;font-size:20px;color:#0b1b3b;"">Confirm your new email address</h1>
      <p style=""margin:0 0 16px;line-height:1.6;color:#334155;"">Hello {encodedName},</p>
      <p style=""margin:0 0 20px;line-height:1.6;color:#334155;"">Click below to confirm changing your <strong>{encodedOrg}</strong> account email address to <strong>{encodedEmail}</strong>.</p>
      <p style=""margin:0 0 20px;""><a href=""{encodedUrl}"" style=""display:inline-block;background:#1d63ed;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;"">Confirm Email Change</a></p>
      <p style=""margin:0 0 12px;font-size:13px;color:#475569;"">Or copy and open this link in your browser:<br/><span style=""word-break:break-all;font-family:Consolas,monospace;"">{encodedUrl}</span></p>
      <p style=""margin:0;font-size:12px;color:#64748b;"">This single-use link expires at {WebUtility.HtmlEncode(expiryText)}. All active sessions will be signed out after confirmation.</p>
    </div>
  </div>
</body>
</html>";

        return new EmailMessage(
            newEmail,
            $"Confirm your new {org} email address",
            plain,
            html,
            "EmailChangeVerification");
    }

    public static EmailMessage BuildPasswordResetMessage(
        string toEmail,
        string displayName,
        string trustedBaseUrl,
        string rawResetToken,
        DateTimeOffset expiresAtUtc,
        string? organisationName = null)
    {
        var org = string.IsNullOrWhiteSpace(organisationName) ? "Leo Connect" : organisationName.Trim();
        var resetUrl = $"{trustedBaseUrl.TrimEnd('/')}/reset-password?token={Uri.EscapeDataString(rawResetToken)}";
        var encodedName = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(displayName) ? toEmail : displayName);
        var encodedOrg = WebUtility.HtmlEncode(org);
        var encodedUrl = WebUtility.HtmlEncode(resetUrl);
        var expiryText = $"{expiresAtUtc.UtcDateTime:yyyy-MM-dd HH:mm} UTC";

        var plain =
$@"Hello {displayName},

We received a request to reset the password for your {org} account.

Reset your password using this single-use link (expires {expiryText}):
{resetUrl}

After resetting your password, all existing signed-in sessions will be revoked automatically.

If you did not request a password reset, you can safely ignore this email — your password has not changed.
";

        var html =
$@"<!DOCTYPE html>
<html lang=""en"">
<body style=""font-family:'Segoe UI',system-ui,sans-serif;background:#f4f6fa;color:#0f172a;padding:24px;"">
  <div style=""max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;"">
    <div style=""background:#0b1b3b;color:#ffffff;padding:18px 28px;font-weight:700;font-size:16px;letter-spacing:0.4px;"">{encodedOrg}</div>
    <div style=""padding:28px;"">
      <h1 style=""margin:0 0 12px;font-size:20px;color:#0b1b3b;"">Reset your password</h1>
      <p style=""margin:0 0 16px;line-height:1.6;color:#334155;"">Hello {encodedName},</p>
      <p style=""margin:0 0 20px;line-height:1.6;color:#334155;"">Use the secure button below to choose a new password for your <strong>{encodedOrg}</strong> account. All existing sessions will be signed out once your password changes.</p>
      <p style=""margin:0 0 20px;""><a href=""{encodedUrl}"" style=""display:inline-block;background:#1d63ed;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;"">Reset Password</a></p>
      <p style=""margin:0 0 12px;font-size:13px;color:#475569;"">Or copy and open this link in your browser:<br/><span style=""word-break:break-all;font-family:Consolas,monospace;"">{encodedUrl}</span></p>
      <p style=""margin:0;font-size:12px;color:#64748b;"">This single-use link expires at {WebUtility.HtmlEncode(expiryText)}. If you did not request a password reset, ignore this email.</p>
    </div>
  </div>
</body>
</html>";

        return new EmailMessage(
            toEmail,
            $"Reset your {org} password",
            plain,
            html,
            "PasswordReset");
    }

    public static EmailMessage BuildUnverifiedResetReminderMessage(
        string toEmail,
        string displayName,
        string trustedBaseUrl,
        string rawVerificationToken,
        DateTimeOffset expiresAtUtc,
        string? organisationName = null)
    {
        var org = string.IsNullOrWhiteSpace(organisationName) ? "Leo Connect" : organisationName.Trim();
        var verifyUrl = $"{trustedBaseUrl.TrimEnd('/')}/verify-email?token={Uri.EscapeDataString(rawVerificationToken)}";
        var encodedName = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(displayName) ? toEmail : displayName);
        var encodedOrg = WebUtility.HtmlEncode(org);
        var encodedUrl = WebUtility.HtmlEncode(verifyUrl);
        var expiryText = $"{expiresAtUtc.UtcDateTime:yyyy-MM-dd HH:mm} UTC";

        var plain =
$@"Hello {displayName},

A password reset was requested for your {org} account, but this email address has not been verified yet.

For security, verify your email address first using this single-use link (expires {expiryText}):
{verifyUrl}

Once verified, you can sign in or request a password reset again.
";

        var html =
$@"<!DOCTYPE html>
<html lang=""en"">
<body style=""font-family:'Segoe UI',system-ui,sans-serif;background:#f4f6fa;color:#0f172a;padding:24px;"">
  <div style=""max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;"">
    <div style=""background:#0b1b3b;color:#ffffff;padding:18px 28px;font-weight:700;font-size:16px;letter-spacing:0.4px;"">{encodedOrg}</div>
    <div style=""padding:28px;"">
      <h1 style=""margin:0 0 12px;font-size:20px;color:#0b1b3b;"">Verify your email address first</h1>
      <p style=""margin:0 0 16px;line-height:1.6;color:#334155;"">Hello {encodedName},</p>
      <p style=""margin:0 0 20px;line-height:1.6;color:#334155;"">We received a password reset request for your <strong>{encodedOrg}</strong> account, but your email address has not been verified yet. Verify your email first using the link below, then sign in or request a password reset.</p>
      <p style=""margin:0 0 20px;""><a href=""{encodedUrl}"" style=""display:inline-block;background:#1d63ed;color:#ffffff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;"">Verify Email Address</a></p>
      <p style=""margin:0;font-size:12px;color:#64748b;"">This single-use link expires at {WebUtility.HtmlEncode(expiryText)}.</p>
    </div>
  </div>
</body>
</html>";

        return new EmailMessage(
            toEmail,
            $"Action required: verify your {org} email address",
            plain,
            html,
            "EmailVerificationReminder");
    }

    public static EmailMessage BuildHostCreditsIssuedMessage(
        string toEmail,
        string displayName,
        int creditsIssued,
        int newBalance,
        string reason,
        string issuedByEmail,
        string? organisationName = null)
    {
        var org = string.IsNullOrWhiteSpace(organisationName) ? "Leo Connect" : organisationName.Trim();
        var encodedName = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(displayName) ? toEmail : displayName);
        var encodedOrg = WebUtility.HtmlEncode(org);
        var encodedReason = WebUtility.HtmlEncode(reason);
        var encodedIssuer = WebUtility.HtmlEncode(issuedByEmail);

        var plain =
$@"Hello {displayName},

Your administrator ({issuedByEmail}) has issued {creditsIssued} additional Host credit(s) to your {org} Controller account.

Credits issued: +{creditsIssued}
New Host-credit balance: {newBalance}
Reason: {reason}

Your updated balance is available immediately in the Controller application.
";

        var html =
$@"<!DOCTYPE html>
<html lang=""en"">
<body style=""font-family:'Segoe UI',system-ui,sans-serif;background:#f4f6fa;color:#0f172a;padding:24px;"">
  <div style=""max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;"">
    <div style=""background:#0b1b3b;color:#ffffff;padding:18px 28px;font-weight:700;font-size:16px;"">{encodedOrg}</div>
    <div style=""padding:28px;"">
      <h1 style=""margin:0 0 12px;font-size:20px;color:#0b1b3b;"">Host Credits Issued (+{creditsIssued})</h1>
      <p style=""margin:0 0 14px;line-height:1.6;color:#334155;"">Hello {encodedName},</p>
      <p style=""margin:0 0 16px;line-height:1.6;color:#334155;"">Administrator <strong>{encodedIssuer}</strong> issued <strong>{creditsIssued}</strong> additional Host credit(s) to your account.</p>
      <div style=""background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin-bottom:16px;"">
        <div><strong>Credits Issued:</strong> +{creditsIssued}</div>
        <div><strong>New Balance:</strong> {newBalance}</div>
        <div><strong>Reason:</strong> {encodedReason}</div>
      </div>
      <p style=""margin:0;font-size:12px;color:#64748b;"">Your updated balance is immediately reflected in {encodedOrg}.</p>
    </div>
  </div>
</body>
</html>";

        return new EmailMessage(
            toEmail,
            $"{org}: {creditsIssued} Host credit(s) added (new balance: {newBalance})",
            plain,
            html,
            "HostCreditsIssued");
    }

    public static EmailMessage BuildEmailTwoFactorCodeMessage(
        string toEmail,
        string displayName,
        string oneTimeCode,
        DateTimeOffset expiresAtUtc,
        string? organisationName = null)
    {
        var org = string.IsNullOrWhiteSpace(organisationName) ? "Leo Connect" : organisationName.Trim();
        var encodedName = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(displayName) ? toEmail : displayName);
        var encodedOrg = WebUtility.HtmlEncode(org);
        var encodedCode = WebUtility.HtmlEncode(oneTimeCode);
        var expiryText = $"{expiresAtUtc.UtcDateTime:yyyy-MM-dd HH:mm} UTC";

        var plain =
$@"Hello {displayName},

Use the following one-time verification code to finish signing in to {org}:

Verification code: {oneTimeCode}

This code expires at {expiryText}. If you did not try to sign in, change your password immediately.
";

        var html =
$@"<!DOCTYPE html>
<html lang=""en"">
<body style=""font-family:'Segoe UI',system-ui,sans-serif;background:#f4f6fa;color:#0f172a;padding:24px;"">
  <div style=""max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;"">
    <div style=""background:#0b1b3b;color:#ffffff;padding:18px 28px;font-weight:700;font-size:16px;"">{encodedOrg}</div>
    <div style=""padding:28px;"">
      <h1 style=""margin:0 0 12px;font-size:20px;color:#0b1b3b;"">Your sign-in verification code</h1>
      <p style=""margin:0 0 14px;line-height:1.6;color:#334155;"">Hello {encodedName},</p>
      <p style=""margin:0 0 16px;line-height:1.6;color:#334155;"">Enter this single-use code to complete signing in:</p>
      <div style=""font-family:Consolas,monospace;font-size:28px;letter-spacing:6px;font-weight:700;background:#f1f5f9;border:1px solid #cbd5e1;border-radius:10px;padding:14px 20px;text-align:center;color:#0b1b3b;margin-bottom:16px;"">{encodedCode}</div>
      <p style=""margin:0;font-size:12px;color:#64748b;"">This code expires at {WebUtility.HtmlEncode(expiryText)}.</p>
    </div>
  </div>
</body>
</html>";

        return new EmailMessage(
            toEmail,
            $"Your {org} sign-in verification code: {oneTimeCode}",
            plain,
            html,
            "EmailTwoFactorCode");
    }
}
