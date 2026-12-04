using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace RemoteDesktop.Security;

public interface ITotpService
{
    string GenerateBase32Secret(int byteLength = 20);
    string BuildOtpAuthUri(string issuer, string accountEmail, string base32Secret);
    string ComputeCode(string base32Secret, DateTimeOffset? timestamp = null);
    bool VerifyCode(string base32Secret, string? code, DateTimeOffset? timestamp = null);
    string ProtectSecret(string base32Secret);
    string UnprotectSecret(string protectedPayload);
    IReadOnlyList<string> GenerateRecoveryCodes(int count = 8);
    string HashRecoveryCode(string recoveryCode);
    bool VerifyRecoveryCodeHash(string recoveryCode, string storedHash);
}

/// <summary>
/// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second step) with AES-256-GCM at-rest secret protection.
/// </summary>
public sealed class TotpService : ITotpService
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string RecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private const int TimeStepSeconds = 30;
    private const int Digits = 6;
    private readonly byte[] _encryptionKey;
    private readonly byte[] _recoveryPepperKey;

    public TotpService(string rawServerSecret)
    {
        if (string.IsNullOrWhiteSpace(rawServerSecret) || rawServerSecret.Length < 32)
            throw new InvalidOperationException("Server secret (>=32 chars) is required for TOTP secret protection.");

        _encryptionKey = SHA256.HashData(Encoding.UTF8.GetBytes($"RemoteDesktop.TotpEncryption.v1:{rawServerSecret}"));
        _recoveryPepperKey = SHA256.HashData(Encoding.UTF8.GetBytes($"RemoteDesktop.MfaRecoveryPepper.v1:{rawServerSecret}"));
    }

    public string GenerateBase32Secret(int byteLength = 20)
    {
        var bytes = RandomNumberGenerator.GetBytes(byteLength);
        return EncodeBase32(bytes);
    }

    public string BuildOtpAuthUri(string issuer, string accountEmail, string base32Secret)
    {
        var encodedIssuer = Uri.EscapeDataString(issuer);
        var encodedAccount = Uri.EscapeDataString(accountEmail);
        return $"otpauth://totp/{encodedIssuer}:{encodedAccount}?secret={base32Secret}&issuer={encodedIssuer}&algorithm=SHA1&digits={Digits}&period={TimeStepSeconds}";
    }

    public string ComputeCode(string base32Secret, DateTimeOffset? timestamp = null)
    {
        var secretBytes = DecodeBase32(base32Secret);
        var step = (timestamp ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() / TimeStepSeconds;
        return ComputeCodeForStep(secretBytes, step);
    }

    public bool VerifyCode(string base32Secret, string? code, DateTimeOffset? timestamp = null)
    {
        if (string.IsNullOrWhiteSpace(code))
            return false;

        var trimmed = code.Trim().Replace(" ", string.Empty);
        if (trimmed.Length != Digits || !trimmed.All(char.IsAsciiDigit))
            return false;

        byte[] secretBytes;
        try
        {
            secretBytes = DecodeBase32(base32Secret);
        }
        catch
        {
            return false;
        }

        var currentStep = (timestamp ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() / TimeStepSeconds;
        var suppliedBytes = Encoding.ASCII.GetBytes(trimmed);

        var matched = false;
        for (var offset = -1; offset <= 1; offset++)
        {
            var candidate = ComputeCodeForStep(secretBytes, currentStep + offset);
            var candidateBytes = Encoding.ASCII.GetBytes(candidate);
            if (CryptographicOperations.FixedTimeEquals(suppliedBytes, candidateBytes))
                matched = true;
        }

        return matched;
    }

    public string ProtectSecret(string base32Secret)
    {
        var plaintext = Encoding.UTF8.GetBytes(base32Secret);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];

        using var aes = new AesGcm(_encryptionKey, 16);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        CryptographicOperations.ZeroMemory(plaintext);

        return $"v1:{Convert.ToBase64String(nonce)}:{Convert.ToBase64String(tag)}:{Convert.ToBase64String(ciphertext)}";
    }

    public string UnprotectSecret(string protectedPayload)
    {
        var parts = protectedPayload.Split(':');
        if (parts.Length != 4 || parts[0] != "v1")
            throw new FormatException("Unsupported protected TOTP payload format.");

        var nonce = Convert.FromBase64String(parts[1]);
        var tag = Convert.FromBase64String(parts[2]);
        var ciphertext = Convert.FromBase64String(parts[3]);
        var plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(_encryptionKey, 16);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);
        try
        {
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public IReadOnlyList<string> GenerateRecoveryCodes(int count = 8)
    {
        var codes = new List<string>(count);
        Span<char> chars = stackalloc char[9];
        for (var i = 0; i < count; i++)
        {
            for (var c = 0; c < 9; c++)
            {
                if (c == 4)
                {
                    chars[c] = '-';
                }
                else
                {
                    chars[c] = RecoveryAlphabet[RandomNumberGenerator.GetInt32(RecoveryAlphabet.Length)];
                }
            }
            codes.Add(new string(chars));
        }
        return codes;
    }

    public string HashRecoveryCode(string recoveryCode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(recoveryCode);
        var normalized = NormalizeRecoveryCode(recoveryCode);
        var salt = RandomNumberGenerator.GetBytes(16);
        var digest = ComputeSaltedRecoveryHmac(normalized, salt);
        return $"v2${Convert.ToBase64String(salt)}${Convert.ToHexString(digest).ToLowerInvariant()}";
    }

    public bool VerifyRecoveryCodeHash(string recoveryCode, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(recoveryCode) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        var normalized = NormalizeRecoveryCode(recoveryCode);

        if (storedHash.StartsWith("v2$", StringComparison.Ordinal))
        {
            var parts = storedHash.Split('$');
            if (parts.Length != 3)
                return false;

            try
            {
                var salt = Convert.FromBase64String(parts[1]);
                var expected = Convert.FromHexString(parts[2]);
                var actual = ComputeSaltedRecoveryHmac(normalized, salt);
                return actual.Length == expected.Length && CryptographicOperations.FixedTimeEquals(actual, expected);
            }
            catch
            {
                return false;
            }
        }

        // Legacy unsalted domain-separated SHA-256 compatibility check
        try
        {
            var expectedLegacy = Convert.FromHexString(storedHash);
            var actualLegacy = SHA256.HashData(Encoding.UTF8.GetBytes($"RemoteDesktop.MfaRecovery.v1:{normalized}"));
            return actualLegacy.Length == expectedLegacy.Length && CryptographicOperations.FixedTimeEquals(actualLegacy, expectedLegacy);
        }
        catch
        {
            return false;
        }
    }

    private static string NormalizeRecoveryCode(string recoveryCode) =>
        recoveryCode.Trim().Replace("-", string.Empty).Replace(" ", string.Empty).ToUpperInvariant();

    private byte[] ComputeSaltedRecoveryHmac(string normalizedCode, byte[] salt)
    {
        var codeBytes = Encoding.UTF8.GetBytes(normalizedCode);
        var input = new byte[salt.Length + 1 + codeBytes.Length];
        Buffer.BlockCopy(salt, 0, input, 0, salt.Length);
        input[salt.Length] = (byte)':';
        Buffer.BlockCopy(codeBytes, 0, input, salt.Length + 1, codeBytes.Length);

        using var hmac = new HMACSHA256(_recoveryPepperKey);
        return hmac.ComputeHash(input);
    }

    private static string ComputeCodeForStep(byte[] secretBytes, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        using var hmac = new HMACSHA1(secretBytes);
        Span<byte> hash = stackalloc byte[20];
        hmac.TryComputeHash(counter, hash, out _);

        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24)
            | ((hash[offset + 1] & 0xFF) << 16)
            | ((hash[offset + 2] & 0xFF) << 8)
            | (hash[offset + 3] & 0xFF);

        var otp = binary % 1_000_000;
        return otp.ToString("D6");
    }

    private static string EncodeBase32(byte[] data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                sb.Append(Base32Alphabet[(buffer >> (bitsLeft - 5)) & 0x1F]);
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0)
            sb.Append(Base32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        return sb.ToString();
    }

    private static byte[] DecodeBase32(string base32)
    {
        var clean = base32.Trim().TrimEnd('=').ToUpperInvariant();
        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bitsLeft = 0;
        foreach (var ch in clean)
        {
            var val = Base32Alphabet.IndexOf(ch);
            if (val < 0) throw new FormatException("Invalid Base32 character.");
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        return output.ToArray();
    }
}
