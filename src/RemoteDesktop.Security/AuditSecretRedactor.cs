using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace RemoteDesktop.Security;

/// <summary>
/// Sanitizes audit log summaries, status banners, and clipboard confirmation messages so
/// passwords, JWTs, refresh tokens, enrolment/invitation secrets, download tokens, and TURN shared secrets are never exposed.
/// </summary>
public static partial class AuditSecretRedactor
{
    public static string Sanitize(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return string.Empty;

        var result = JwtRegex().Replace(text, "[REDACTED_JWT]");
        result = RawEnrolmentTokenRegex().Replace(result, "[REDACTED_TOKEN]");
        result = OpaqueInvitationTokenRegex().Replace(result, "[REDACTED_INVITE]");
        result = DownloadTokenRegex().Replace(result, "[REDACTED_DLT]");
        result = ActivationKeyRegex().Replace(result, "[REDACTED_ACTIVATION_KEY]");
        result = EmailVerificationTokenRegex().Replace(result, "[REDACTED_VERIFY_TOKEN]");
        result = PasswordResetTokenRegex().Replace(result, "[REDACTED_RESET_TOKEN]");
        result = BearerHeaderRegex().Replace(result, "Bearer [REDACTED]");
        result = KeyValueSecretRegex().Replace(result, "$1=[REDACTED]");
        result = UriTokenQueryRegex().Replace(result, "$1[REDACTED]");
        result = InvitePathTokenRegex().Replace(result, "$1[REDACTED]");
        return result;
    }

    public static string MaskTokenPreview(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            return "[redacted]";

        var trimmed = rawToken.Trim();
        if (trimmed.Length <= 8)
            return "[redacted]";

        return $"{trimmed[..8]}…";
    }

    public static string RedactIpAddresses(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return string.Empty;

        var redacted = Ipv4Regex().Replace(text, "[redacted-ip]");
        redacted = Ipv6CandidateRegex().Replace(redacted, match =>
            IsValidIpv6Token(match.Value) ? "[redacted-ip]" : match.Value);
        return redacted;
    }

    public static bool ContainsIpAddress(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;

        if (Ipv4Regex().IsMatch(text))
            return true;

        foreach (Match match in Ipv6CandidateRegex().Matches(text))
        {
            if (IsValidIpv6Token(match.Value))
                return true;
        }
        return false;
    }

    private static bool IsValidIpv6Token(string candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
            return false;

        var hasDoubleColon = candidate.Contains("::", StringComparison.Ordinal);
        if (!hasDoubleColon)
        {
            var colonCount = 0;
            foreach (var ch in candidate)
            {
                if (ch == ':') colonCount++;
            }
            // Reject HH:mm:ss timestamps (2 colons without '::')
            if (colonCount < 3)
                return false;
        }

        return IPAddress.TryParse(candidate, out var parsed)
            && parsed.AddressFamily == AddressFamily.InterNetworkV6;
    }

    public static bool ContainsSensitiveSecret(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;

        return JwtRegex().IsMatch(text)
            || RawEnrolmentTokenRegex().IsMatch(text)
            || OpaqueInvitationTokenRegex().IsMatch(text)
            || DownloadTokenRegex().IsMatch(text)
            || ActivationKeyRegex().IsMatch(text)
            || EmailVerificationTokenRegex().IsMatch(text)
            || PasswordResetTokenRegex().IsMatch(text)
            || BearerHeaderRegex().IsMatch(text)
            || KeyValueSecretRegex().IsMatch(text)
            || UriTokenQueryRegex().IsMatch(text)
            || InvitePathTokenRegex().IsMatch(text);
    }

    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"\b(?:ENR|RENR|PKG)-[A-Fa-f0-9]{8,}-[A-Fa-f0-9]{8,}\b")]
    private static partial Regex RawEnrolmentTokenRegex();

    [GeneratedRegex(@"\bINV_[A-Za-z0-9_-]{20,}\b")]
    private static partial Regex OpaqueInvitationTokenRegex();

    [GeneratedRegex(@"\bDLT_[A-Za-z0-9_.-]{16,}\b")]
    private static partial Regex DownloadTokenRegex();

    [GeneratedRegex(@"\bACT_[A-Za-z0-9_-]{16,}\b")]
    private static partial Regex ActivationKeyRegex();

    [GeneratedRegex(@"\bVER_[A-Za-z0-9_-]{16,}\b")]
    private static partial Regex EmailVerificationTokenRegex();

    [GeneratedRegex(@"\bRST_[A-Za-z0-9_-]{16,}\b")]
    private static partial Regex PasswordResetTokenRegex();

    [GeneratedRegex(@"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{12,}")]
    private static partial Regex BearerHeaderRegex();

    [GeneratedRegex(@"(?i)\b(password|smtp_?password|passcode|activation_?key|access_?token|refresh_?token|enrol(?:ment)?_?token|download_?token|verify_?token|reset_?token|turn_?shared_?secret|shared_?secret|service_?password|turn_?credential|signing_?key|client_?secret|recovery_?code)\s*[:=]\s*(?!\[REDACTED(?:_[A-Z_]+)?\])[^\s,;]+")]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(@"(?i)([?&]token=)(?!\[REDACTED(?:_[A-Z]+)?\])[^&\s]+")]
    private static partial Regex UriTokenQueryRegex();

    [GeneratedRegex(@"(?i)(/invite/)(?!\[REDACTED(?:_[A-Z]+)?\])[^\s""'?&#/]+")]
    private static partial Regex InvitePathTokenRegex();

    [GeneratedRegex(@"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"(?i)(?<![A-Za-z0-9:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f.]{0,15}(?![A-Za-z0-9:])")]
    private static partial Regex Ipv6CandidateRegex();
}
