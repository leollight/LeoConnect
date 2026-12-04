using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;

namespace RemoteDesktop.Security;

public sealed class SecurityOptions
{
    public string JwtIssuer { get; set; } = "RemoteDesktop.ControlPlane";
    public string JwtAudience { get; set; } = "RemoteDesktop.Clients";
    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromHours(1);
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(7);
    public TimeSpan DeviceTokenLifetime { get; set; } = TimeSpan.FromHours(1);
    public bool RequireDeviceApproval { get; set; } = true;
    public bool RequireMfaForSensitiveOperations { get; set; } = false;
    public bool EnforceTwoFactorOnLogin { get; set; } = false;
    public bool RequireEmailVerification { get; set; } = true;
    public int EmailVerificationTokenLifetimeMinutes { get; set; } = 60 * 24;
    public int PasswordResetTokenLifetimeMinutes { get; set; } = 30;
    public int EmailResendCooldownSeconds { get; set; } = 60;
    public int ForgotPasswordCooldownSeconds { get; set; } = 60;
}

public static class PasswordPolicyValidator
{
    public const int MinimumLength = 8;
    public const int MaximumLength = 256;

    public static bool TryValidate(string? password, out string error)
    {
        if (string.IsNullOrEmpty(password))
        {
            error = $"Password is required and must be at least {MinimumLength} characters long.";
            return false;
        }

        if (password.Length < MinimumLength)
        {
            error = $"Password must be at least {MinimumLength} characters long.";
            return false;
        }

        if (password.Length > MaximumLength)
        {
            error = $"Password must be {MaximumLength} characters or fewer.";
            return false;
        }

        var hasLetter = false;
        var hasDigitOrSymbol = false;
        foreach (var ch in password)
        {
            if (char.IsLetter(ch)) hasLetter = true;
            else if (char.IsDigit(ch) || !char.IsWhiteSpace(ch)) hasDigitOrSymbol = true;
        }

        if (!hasLetter || !hasDigitOrSymbol)
        {
            error = "Password must include at least one letter and at least one number or symbol.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    public static bool IsValidEmailFormat(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return false;

        var trimmed = email.Trim();
        if (trimmed.Length > 256 || trimmed.Any(char.IsWhiteSpace))
            return false;

        var at = trimmed.IndexOf('@');
        if (at <= 0 || at != trimmed.LastIndexOf('@') || at >= trimmed.Length - 2)
            return false;

        var domain = trimmed[(at + 1)..];
        var dot = domain.IndexOf('.');
        return dot > 0 && dot < domain.Length - 1;
    }
}

public interface IPasswordHasher
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string storedHash);
}

public sealed class Pbkdf2PasswordHasher : IPasswordHasher
{
    private const int Iterations = 210_000;
    private const int SaltSize = 16;
    private const int HashSize = 32;

    public string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashSize);
        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public bool VerifyPassword(string password, string storedHash)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        var parts = storedHash.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256")
            return false;

        if (!int.TryParse(parts[1], out var iterations) || iterations < 10_000)
            return false;

        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var expectedHash = Convert.FromBase64String(parts[3]);
            if (salt.Length < 16 || expectedHash.Length != HashSize)
                return false;

            var actualHash = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expectedHash.Length);
            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        catch
        {
            return false;
        }
    }
}

public interface ITokenService
{
    (string Token, DateTimeOffset ExpiresAt, string Jti) IssueUserToken(Guid userId, string email, string role, string? securityStamp = null);
    (string Token, DateTimeOffset ExpiresAt, string Jti) IssueDeviceToken(Guid deviceId, string displayName, string fingerprint);
    (string RawToken, string TokenHash, DateTimeOffset ExpiresAt) IssueRefreshToken();
    (string RawToken, string TokenHash) IssuePrefixedOpaqueToken(string prefix, int randomBytes = 32);
    string HashOpaqueToken(string rawToken);
    TokenValidationParameters CreateValidationParameters();
    ClaimsPrincipal ValidateToken(string token);
}

public sealed class JwtTokenService : ITokenService
{
    private readonly SecurityOptions _options;
    private readonly SymmetricSecurityKey _signingKey;

    public JwtTokenService(SecurityOptions options, string rawSigningKey)
    {
        if (string.IsNullOrWhiteSpace(rawSigningKey) || rawSigningKey.Length < 32)
            throw new InvalidOperationException("Server JWT signing key must be at least 32 characters.");

        _options = options;
        var keyBytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawSigningKey));
        _signingKey = new SymmetricSecurityKey(keyBytes);
    }

    public (string Token, DateTimeOffset ExpiresAt, string Jti) IssueUserToken(Guid userId, string email, string role, string? securityStamp = null)
    {
        if (!AppRoles.IsValidUserAccountRole(role))
            throw new ArgumentException($"Unsupported user role '{role}'. Only '{AppRoles.Administrator}' and '{AppRoles.Controller}' are allowed.", nameof(role));

        var canonicalRole = AppRoles.IsAdministrator(role) ? AppRoles.Administrator : AppRoles.Controller;
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.Add(_options.AccessTokenLifetime);
        var jti = Guid.NewGuid().ToString("N");

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, userId.ToString()),
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new(JwtRegisteredClaimNames.Email, email),
            new(ClaimTypes.Email, email),
            new(ClaimTypes.Role, canonicalRole),
            new("participant_type", "user"),
            new(JwtRegisteredClaimNames.Jti, jti)
        };

        if (!string.IsNullOrWhiteSpace(securityStamp))
        {
            claims.Add(new Claim("sec_stamp", securityStamp));
        }

        return WriteToken(claims, now, expiresAt, jti);
    }

    public (string Token, DateTimeOffset ExpiresAt, string Jti) IssueDeviceToken(Guid deviceId, string displayName, string fingerprint)
    {
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.Add(_options.DeviceTokenLifetime);
        var jti = Guid.NewGuid().ToString("N");

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, deviceId.ToString()),
            new("device_id", deviceId.ToString()),
            new("device_name", displayName),
            new("device_fingerprint", fingerprint),
            new(ClaimTypes.Role, AppRoles.Host),
            new("participant_type", "device"),
            new(JwtRegisteredClaimNames.Jti, jti)
        };

        return WriteToken(claims, now, expiresAt, jti);
    }

    public (string RawToken, string TokenHash, DateTimeOffset ExpiresAt) IssueRefreshToken()
    {
        var raw = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48))
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
        return (raw, HashOpaqueToken(raw), DateTimeOffset.UtcNow.Add(_options.RefreshTokenLifetime));
    }

    public (string RawToken, string TokenHash) IssuePrefixedOpaqueToken(string prefix, int randomBytes = 32)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        var randomPart = Convert.ToBase64String(RandomNumberGenerator.GetBytes(Math.Max(24, randomBytes)))
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
        var raw = $"{prefix}_{randomPart}";
        return (raw, HashOpaqueToken(raw));
    }

    public string HashOpaqueToken(string rawToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawToken);
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken.Trim()));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public TokenValidationParameters CreateValidationParameters() => new()
    {
        ValidateIssuer = true,
        ValidIssuer = _options.JwtIssuer,
        ValidateAudience = true,
        ValidAudience = _options.JwtAudience,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = _signingKey,
        ValidateLifetime = true,
        RequireExpirationTime = true,
        RequireSignedTokens = true,
        ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
        ClockSkew = TimeSpan.FromSeconds(30),
        RoleClaimType = ClaimTypes.Role,
        NameClaimType = ClaimTypes.NameIdentifier
    };

    public ClaimsPrincipal ValidateToken(string token)
    {
        var handler = new JwtSecurityTokenHandler();
        return handler.ValidateToken(token, CreateValidationParameters(), out _);
    }

    private (string Token, DateTimeOffset ExpiresAt, string Jti) WriteToken(
        IEnumerable<Claim> claims,
        DateTimeOffset now,
        DateTimeOffset expiresAt,
        string jti)
    {
        var notBefore = expiresAt <= now ? expiresAt.AddSeconds(-1) : now;
        var creds = new SigningCredentials(_signingKey, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            issuer: _options.JwtIssuer,
            audience: _options.JwtAudience,
            claims: claims,
            notBefore: notBefore.UtcDateTime,
            expires: expiresAt.UtcDateTime,
            signingCredentials: creds);

        return (new JwtSecurityTokenHandler().WriteToken(token), expiresAt, jti);
    }
}

public interface IDeviceIdentityService
{
    (string PublicKeyBase64, byte[] ProtectedPrivateKey, string Fingerprint) CreateDeviceKeyPair();
    byte[] SignChallenge(byte[] protectedPrivateKey, byte[] challengeNonce);
    bool VerifyChallengeSignature(string publicKeyBase64, byte[] challengeNonce, byte[] signature);
    string ComputeFingerprint(string publicKeyBase64);
    bool IsValidEcdsaPublicKey(string publicKeyBase64);
    void SecureDeleteProtectedKey(string filePath);
}

public sealed class DeviceIdentityService : IDeviceIdentityService
{
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("RemoteDesktop.DeviceIdentity.ECDSA.P256.v1");

    public (string PublicKeyBase64, byte[] ProtectedPrivateKey, string Fingerprint) CreateDeviceKeyPair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = ecdsa.ExportSubjectPublicKeyInfo();
        var privateKey = ecdsa.ExportPkcs8PrivateKey();

        var protectedKey = OperatingSystem.IsWindows()
            ? ProtectedData.Protect(privateKey, DpapiEntropy, DataProtectionScope.LocalMachine)
            : privateKey.ToArray();

        CryptographicOperations.ZeroMemory(privateKey);
        var publicBase64 = Convert.ToBase64String(publicKey);
        return (publicBase64, protectedKey, ComputeFingerprint(publicBase64));
    }

    public byte[] SignChallenge(byte[] protectedPrivateKey, byte[] challengeNonce)
    {
        byte[] privateKey;
        if (OperatingSystem.IsWindows())
        {
            try
            {
                privateKey = ProtectedData.Unprotect(protectedPrivateKey, DpapiEntropy, DataProtectionScope.LocalMachine);
            }
            catch (CryptographicException)
            {
                // Support migrating keys created before domain-separation entropy was introduced.
                privateKey = ProtectedData.Unprotect(protectedPrivateKey, null, DataProtectionScope.LocalMachine);
            }
        }
        else
        {
            privateKey = protectedPrivateKey.ToArray();
        }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(privateKey, out _);
            return ecdsa.SignData(challengeNonce, HashAlgorithmName.SHA256);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }

    public bool VerifyChallengeSignature(string publicKeyBase64, byte[] challengeNonce, byte[] signature)
    {
        if (challengeNonce.Length == 0 || signature.Length == 0)
            return false;

        try
        {
            var publicKeyBytes = Convert.FromBase64String(publicKeyBase64.Trim());
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(publicKeyBytes, out _);
            return ecdsa.VerifyData(challengeNonce, signature, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    public string ComputeFingerprint(string publicKeyBase64)
    {
        var bytes = Convert.FromBase64String(publicKeyBase64.Trim());
        if (!TryValidateEcdsaPublicKeyBytes(bytes))
            throw new FormatException("Public key must be a valid ECDSA P-256 SubjectPublicKeyInfo payload.");

        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash[..16]).ToLowerInvariant();
    }

    public bool IsValidEcdsaPublicKey(string publicKeyBase64)
    {
        if (string.IsNullOrWhiteSpace(publicKeyBase64))
            return false;

        try
        {
            var bytes = Convert.FromBase64String(publicKeyBase64.Trim());
            return TryValidateEcdsaPublicKeyBytes(bytes);
        }
        catch
        {
            return false;
        }
    }

    public void SecureDeleteProtectedKey(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return;

        var info = new FileInfo(filePath);
        if (info.Length > 0 && info.Length < 1_048_576)
        {
            var wipe = new byte[info.Length];
            RandomNumberGenerator.Fill(wipe);
            File.WriteAllBytes(filePath, wipe);
            CryptographicOperations.ZeroMemory(wipe);
        }

        File.Delete(filePath);
    }

    private static bool TryValidateEcdsaPublicKeyBytes(byte[] bytes)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(bytes, out var bytesRead);
            return bytesRead == bytes.Length && ecdsa.KeySize == 256;
        }
        catch
        {
            return false;
        }
    }
}

public interface ISessionAuthorisationService
{
    bool CanInitiateSession(
        bool deviceApproved,
        bool deviceRevoked,
        bool unattendedRequested,
        bool deviceUnattendedAllowed,
        bool userUnattendedAllowed,
        DevicePermission grantedPermissions,
        bool callerIsAdmin);

    DevicePermission ResolveEffectivePermissions(
        string userRole,
        DevicePermission grantedPermissions,
        bool isDeviceOwner,
        bool hasExplicitGrantRecord = false,
        DevicePermission? hostConsentedCeiling = null);
}

public sealed class SessionAuthorisationService : ISessionAuthorisationService
{
    public bool CanInitiateSession(
        bool deviceApproved,
        bool deviceRevoked,
        bool unattendedRequested,
        bool deviceUnattendedAllowed,
        bool userUnattendedAllowed,
        DevicePermission grantedPermissions,
        bool callerIsAdmin)
    {
        if (!deviceApproved || deviceRevoked)
            return false;

        if (!grantedPermissions.HasFlag(DevicePermission.ViewScreen))
            return false;

        if (unattendedRequested && (!deviceUnattendedAllowed || (!callerIsAdmin && !userUnattendedAllowed)))
            return false;

        return true;
    }

    public DevicePermission ResolveEffectivePermissions(
        string userRole,
        DevicePermission grantedPermissions,
        bool isDeviceOwner,
        bool hasExplicitGrantRecord = false,
        DevicePermission? hostConsentedCeiling = null)
    {
        DevicePermission resolved;
        if (AppRoles.IsAdministrator(userRole))
        {
            resolved = hasExplicitGrantRecord
                ? grantedPermissions
                : DevicePermissionBundles.StandardRemoteControl
                    | DevicePermission.DeviceManage
                    | DevicePermission.SessionManage;
        }
        else if (AppRoles.IsController(userRole))
        {
            if (isDeviceOwner && !hasExplicitGrantRecord && grantedPermissions == DevicePermission.None)
            {
                resolved = DevicePermissionBundles.StandardRemoteControl;
            }
            else
            {
                resolved = grantedPermissions;
            }
        }
        else
        {
            // Unknown or legacy unsupported roles never receive permissions.
            return DevicePermission.None;
        }

        // Enforce Host-consented permission ceiling: neither Controller nor Administrator may silently expand beyond Host consent.
        if (hostConsentedCeiling.HasValue)
        {
            resolved &= hostConsentedCeiling.Value;
        }

        return resolved;
    }
}

public interface ITurnCredentialProvider
{
    bool IsConfigured { get; }
    TurnCredentialsDto GenerateEphemeralCredentials(Guid sessionId, TimeSpan ttl);
}

public sealed class TurnCredentialProvider : ITurnCredentialProvider
{
    private readonly string _sharedSecret;
    private readonly IReadOnlyList<string> _turnUrls;
    private readonly bool _relayOnly;

    public TurnCredentialProvider(string sharedSecret, IReadOnlyList<string> turnUrls, bool relayOnly = true)
    {
        _sharedSecret = sharedSecret ?? string.Empty;
        _turnUrls = turnUrls;
        _relayOnly = relayOnly;
    }

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(_sharedSecret)
        && _sharedSecret.Length >= 32
        && _turnUrls.Count > 0
        && _turnUrls.All(u => u.StartsWith("turn:", StringComparison.OrdinalIgnoreCase) || u.StartsWith("turns:", StringComparison.OrdinalIgnoreCase));

    public RemoteDesktop.Contracts.Sessions.TurnCredentialsDto GenerateEphemeralCredentials(Guid sessionId, TimeSpan ttl)
    {
        if (!IsConfigured)
        {
            throw new InvalidOperationException(
                "TURN relay is not configured on the backend. Server-only TURN_SHARED_SECRET (>=32 chars) and relay URI are required before issuing relay credentials.");
        }

        var expiresAt = DateTimeOffset.UtcNow.Add(ttl);
        var unixExpiry = expiresAt.ToUnixTimeSeconds();
        var username = $"{unixExpiry}:{sessionId:N}";

        using var hmac = new HMACSHA1(Encoding.UTF8.GetBytes(_sharedSecret));
        var digest = hmac.ComputeHash(Encoding.UTF8.GetBytes(username));
        var credential = Convert.ToBase64String(digest);

        return new RemoteDesktop.Contracts.Sessions.TurnCredentialsDto(
            _turnUrls,
            username,
            credential,
            expiresAt,
            RelayOnly: _relayOnly,
            IceTransportPolicy: _relayOnly ? "relay" : "all");
    }

    public (bool IsValid, string Reason) ValidateEphemeralCredential(
        string? username,
        string? credential,
        DateTimeOffset? nowUtc = null) =>
        ValidateCoturnSharedSecretCredential(_sharedSecret, username, credential, nowUtc);

    public static (bool IsValid, string Reason) ValidateCoturnSharedSecretCredential(
        string? sharedSecret,
        string? username,
        string? credential,
        DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(sharedSecret) || sharedSecret.Length < 32)
            return (false, "TURN shared secret is not configured.");
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(credential))
            return (false, "TURN username and credential are required.");

        var colonIndex = username.IndexOf(':');
        if (colonIndex <= 0 || colonIndex >= username.Length - 1)
            return (false, "TURN username must follow '<unix-expiry>:<session-id>' format.");

        var expirySlice = username[..colonIndex];
        if (!long.TryParse(expirySlice, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var unixExpiry))
            return (false, "TURN username expiry timestamp is malformed.");

        var effectiveNow = (nowUtc ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        if (unixExpiry <= effectiveNow)
            return (false, "TURN ephemeral credential has expired.");

        using var hmac = new HMACSHA1(Encoding.UTF8.GetBytes(sharedSecret));
        var expectedDigest = hmac.ComputeHash(Encoding.UTF8.GetBytes(username));
        var expectedCredential = Convert.ToBase64String(expectedDigest);

        var actualBytes = Encoding.UTF8.GetBytes(credential.Trim());
        var expectedBytes = Encoding.UTF8.GetBytes(expectedCredential);
        if (actualBytes.Length != expectedBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
        {
            return (false, "TURN credential HMAC signature mismatch.");
        }

        return (true, "TURN ephemeral credential is valid.");
    }
}
