using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RemoteDesktop.Backend.Services;

public sealed record EmailChangeTokenPayload(
    Guid UserId,
    string NewEmail,
    string SecurityStamp,
    long ExpiresAtUnixSeconds,
    string Nonce);

/// <summary>
/// Issues and verifies HMAC-SHA256 signed single-use email-change tokens backed by
/// EmailVerificationTokens persistence (no database schema migration required).
/// </summary>
public static class EmailChangeTokenHelper
{
    private const string Prefix = "EMC.";

    public static string IssueToken(
        string signingKey,
        Guid userId,
        string normalizedNewEmail,
        string securityStamp,
        DateTimeOffset expiresAtUtc)
    {
        var payload = new EmailChangeTokenPayload(
            userId,
            normalizedNewEmail,
            securityStamp,
            expiresAtUtc.ToUnixTimeSeconds(),
            Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant());

        var payloadJson = JsonSerializer.SerializeToUtf8Bytes(payload);
        var payloadPart = Base64UrlEncode(payloadJson);
        var sigBytes = ComputeSignature(signingKey, payloadPart);
        var sigPart = Base64UrlEncode(sigBytes);
        return $"{Prefix}{payloadPart}.{sigPart}";
    }

    public static bool TryValidateToken(
        string signingKey,
        string? rawToken,
        out EmailChangeTokenPayload? payload)
    {
        payload = null;
        if (string.IsNullOrWhiteSpace(rawToken))
            return false;

        var trimmed = rawToken.Trim();
        if (!trimmed.StartsWith(Prefix, StringComparison.Ordinal))
            return false;

        var remainder = trimmed[Prefix.Length..];
        var dot = remainder.IndexOf('.');
        if (dot <= 0 || dot >= remainder.Length - 1)
            return false;

        var payloadPart = remainder[..dot];
        var sigPart = remainder[(dot + 1)..];
        if (sigPart.Contains('.'))
            return false;

        byte[] suppliedSig;
        byte[] payloadBytes;
        try
        {
            suppliedSig = Base64UrlDecode(sigPart);
            payloadBytes = Base64UrlDecode(payloadPart);
        }
        catch
        {
            return false;
        }

        var expectedSig = ComputeSignature(signingKey, payloadPart);
        if (suppliedSig.Length != expectedSig.Length
            || !CryptographicOperations.FixedTimeEquals(suppliedSig, expectedSig))
        {
            return false;
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<EmailChangeTokenPayload>(payloadBytes);
            if (parsed is null || parsed.UserId == Guid.Empty || string.IsNullOrWhiteSpace(parsed.NewEmail))
                return false;
            payload = parsed;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static byte[] ComputeSignature(string signingKey, string payloadPart)
    {
        var keyBytes = SHA256.HashData(Encoding.UTF8.GetBytes($"leoconnect-email-change-v1:{signingKey}"));
        using var hmac = new HMACSHA256(keyBytes);
        return hmac.ComputeHash(Encoding.UTF8.GetBytes(payloadPart));
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string value)
    {
        var padded = value.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
