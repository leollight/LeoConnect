using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RemoteDesktop.Security;

public static class InvitationHandoffTokenService
{
    public const string InvitationTokenPrefix = "INV_";
    public const string DownloadTokenPrefix = "DLT_";

    private sealed record DownloadTokenPayload(
        Guid Iid,
        string Th,
        string? Rt,
        string Scope,
        long ExpUnix);

    public static string GenerateOpaqueInvitationToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32); // 256 bits of cryptographic entropy
        return InvitationTokenPrefix + Base64UrlEncode(bytes);
    }

    public static string ComputeTokenSha256Hex(string rawToken)
    {
        var bytes = Encoding.UTF8.GetBytes((rawToken ?? string.Empty).Trim());
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    public static bool VerifyTokenHashConstantTime(string? rawToken, string? expectedLowerHexSha256)
    {
        if (string.IsNullOrWhiteSpace(rawToken) || string.IsNullOrWhiteSpace(expectedLowerHexSha256))
            return false;

        var computed = ComputeTokenSha256Hex(rawToken);
        var expected = expectedLowerHexSha256.Trim().ToLowerInvariant();
        if (computed.Length != expected.Length)
            return false;

        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(computed),
            Encoding.ASCII.GetBytes(expected));
    }

    public static bool IsDownloadAuthorizationToken(string? rawToken) =>
        !string.IsNullOrWhiteSpace(rawToken)
        && rawToken.TrimStart().StartsWith(DownloadTokenPrefix, StringComparison.Ordinal);

    public static string IssueDownloadAuthorizationToken(
        Guid invitationId,
        string invitationTokenHash,
        TimeSpan lifetime,
        byte[] signingKey,
        string? rawInvitationToken = null)
    {
        if (signingKey is null || signingKey.Length < 16)
            throw new ArgumentException("Signing key must be at least 16 bytes.", nameof(signingKey));

        var effectiveLifetime = lifetime <= TimeSpan.Zero ? TimeSpan.FromMinutes(5) : lifetime;
        var payload = new DownloadTokenPayload(
            invitationId,
            invitationTokenHash,
            rawInvitationToken,
            "host_download",
            DateTimeOffset.UtcNow.Add(effectiveLifetime).ToUnixTimeSeconds());

        var plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload));
        var aesKey = DeriveDownloadKey(signingKey);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        using (var aesGcm = new AesGcm(aesKey, tagSizeInBytes: 16))
        {
            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, Encoding.ASCII.GetBytes("rd-host-dl-v1"));
        }

        return $"{DownloadTokenPrefix}{Base64UrlEncode(nonce)}.{Base64UrlEncode(ciphertext)}.{Base64UrlEncode(tag)}";
    }

    public static bool TryVerifyDownloadAuthorizationToken(
        string? downloadToken,
        byte[] signingKey,
        out Guid invitationId,
        out string invitationTokenHash,
        out string failureReason) =>
        TryVerifyDownloadAuthorizationToken(
            downloadToken,
            signingKey,
            out invitationId,
            out invitationTokenHash,
            out _,
            out failureReason);

    public static bool TryVerifyDownloadAuthorizationToken(
        string? downloadToken,
        byte[] signingKey,
        out Guid invitationId,
        out string invitationTokenHash,
        out string? rawInvitationToken,
        out string failureReason)
    {
        invitationId = Guid.Empty;
        invitationTokenHash = string.Empty;
        rawInvitationToken = null;

        if (string.IsNullOrWhiteSpace(downloadToken) || signingKey is null || signingKey.Length < 16)
        {
            failureReason = "Missing or malformed download authorization token.";
            return false;
        }

        var trimmed = downloadToken.Trim();
        if (!trimmed.StartsWith(DownloadTokenPrefix, StringComparison.Ordinal))
        {
            failureReason = "Invalid download authorization token format.";
            return false;
        }

        var parts = trimmed[DownloadTokenPrefix.Length..].Split('.');
        if (parts.Length != 3)
        {
            failureReason = "Invalid download authorization token structure.";
            return false;
        }

        byte[] nonce;
        byte[] ciphertext;
        byte[] tag;
        try
        {
            nonce = Base64UrlDecode(parts[0]);
            ciphertext = Base64UrlDecode(parts[1]);
            tag = Base64UrlDecode(parts[2]);
            if (nonce.Length != 12 || tag.Length != 16)
            {
                failureReason = "Download authorization token parameters are invalid.";
                return false;
            }
        }
        catch
        {
            failureReason = "Download authorization token is corrupted.";
            return false;
        }

        var aesKey = DeriveDownloadKey(signingKey);
        var plaintext = new byte[ciphertext.Length];
        try
        {
            using var aesGcm = new AesGcm(aesKey, tagSizeInBytes: 16);
            aesGcm.Decrypt(nonce, ciphertext, tag, plaintext, Encoding.ASCII.GetBytes("rd-host-dl-v1"));
        }
        catch (CryptographicException)
        {
            failureReason = "Download authorization signature check failed.";
            return false;
        }

        DownloadTokenPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<DownloadTokenPayload>(plaintext);
        }
        catch
        {
            failureReason = "Download authorization payload could not be parsed.";
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        if (payload is null
            || payload.Iid == Guid.Empty
            || string.IsNullOrWhiteSpace(payload.Th)
            || !string.Equals(payload.Scope, "host_download", StringComparison.Ordinal))
        {
            failureReason = "Download authorization scope is invalid.";
            return false;
        }

        if (DateTimeOffset.FromUnixTimeSeconds(payload.ExpUnix) <= DateTimeOffset.UtcNow)
        {
            failureReason = "This download authorization link has expired. Refresh the invitation page and try downloading again.";
            return false;
        }

        invitationId = payload.Iid;
        invitationTokenHash = payload.Th;
        rawInvitationToken = payload.Rt;
        failureReason = string.Empty;
        return true;
    }

    private static byte[] DeriveDownloadKey(byte[] signingKey)
    {
        var context = Encoding.UTF8.GetBytes("RemoteDesktop.HostDownloadTokenKey.v1");
        using var hmac = new HMACSHA256(signingKey);
        return hmac.ComputeHash(context);
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string value)
    {
        var padded = value.Replace('-', '+').Replace('_', '/');
        var mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        else if (mod == 1) throw new FormatException("Invalid base64url length.");
        return Convert.FromBase64String(padded);
    }
}
