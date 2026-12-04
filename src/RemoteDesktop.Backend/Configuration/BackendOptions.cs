using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Npgsql;
using RemoteDesktop.Contracts.Configuration;

namespace RemoteDesktop.Backend.Configuration;

public sealed class RelayOptions
{
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 3478;
    public int? TlsPort { get; set; }
    public string Transport { get; set; } = "udp";
    public bool EnableTcpFallback { get; set; }
    public bool EnableTlsFallback { get; set; }
    public string Realm { get; set; } = "remotedesktop.local";
    public bool RelayOnly { get; set; } = false;
    public string SharedSecret { get; set; } = string.Empty;
    public string PublicBaseUrl { get; set; } = string.Empty;
    public string[] StunUrls { get; set; } = Array.Empty<string>();

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(Host)
        && Port is > 0 and < 65536
        && !string.IsNullOrWhiteSpace(Realm)
        && !string.IsNullOrWhiteSpace(SharedSecret)
        && SharedSecret.Length >= 32;

    public IReadOnlyList<string> BuildTurnUris()
    {
        if (string.IsNullOrWhiteSpace(Host) || Port is <= 0 or >= 65536)
            return Array.Empty<string>();

        var host = Host.Trim();
        var uris = new List<string>(3);
        var transport = (Transport ?? "udp").Trim().ToLowerInvariant();
        if (transport == "tls")
        {
            uris.Add($"turns:{host}:{Port}?transport=tcp");
        }
        else
        {
            var normalizedTransport = transport == "tcp" ? "tcp" : "udp";
            uris.Add($"turn:{host}:{Port}?transport={normalizedTransport}");

            if (EnableTcpFallback && normalizedTransport == "udp")
                uris.Add($"turn:{host}:{Port}?transport=tcp");
        }

        if (EnableTlsFallback || (TlsPort is > 0 and < 65536 && transport != "tls"))
        {
            var effectiveTlsPort = TlsPort is > 0 and < 65536 ? TlsPort.Value : 5349;
            uris.Add($"turns:{host}:{effectiveTlsPort}?transport=tcp");
        }

        return uris.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public IReadOnlyList<string> BuildStunUris()
    {
        var explicitStun = (StunUrls ?? Array.Empty<string>())
            .Where(u => !string.IsNullOrWhiteSpace(u))
            .Select(u => u.Trim())
            .Where(u => u.StartsWith("stun:", StringComparison.OrdinalIgnoreCase)
                || u.StartsWith("stuns:", StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        // When using adaptive direct+TURN mode with a configured Coturn server and no custom STUN list,
        // advertise the deployment's own Coturn STUN listener so international NAT discovery requires no third-party server.
        if (explicitStun.Count == 0 && !RelayOnly && !string.IsNullOrWhiteSpace(Host) && Port is > 0 and < 65536)
        {
            explicitStun.Add($"stun:{Host.Trim()}:{Port}");
        }

        return explicitStun;
    }
}

public sealed class EmailOptions
{
    public string DeliveryMode { get; set; } = string.Empty;
    public string SmtpHost { get; set; } = string.Empty;
    public int SmtpPort { get; set; } = 587;
    public string SmtpUsername { get; set; } = string.Empty;
    public string SmtpPassword { get; set; } = string.Empty;
    public bool UseSsl { get; set; } = true;
    public string FromAddress { get; set; } = string.Empty;
    public string FromName { get; set; } = "Leo Connect";
    public string PickupDirectory { get; set; } = string.Empty;
    public int TimeoutSeconds { get; set; } = 15;

    public string EffectiveFromAddress =>
        !string.IsNullOrWhiteSpace(FromAddress)
            ? FromAddress.Trim()
            : (!string.IsNullOrWhiteSpace(SmtpUsername) && SmtpUsername.Contains('@') ? SmtpUsername.Trim() : string.Empty);

    public string ResolvedDeliveryMode
    {
        get
        {
            var explicitMode = DeliveryMode?.Trim();
            if (!string.IsNullOrWhiteSpace(explicitMode))
                return explicitMode;
            if (!string.IsNullOrWhiteSpace(SmtpHost))
                return "Smtp";
            if (!string.IsNullOrWhiteSpace(PickupDirectory))
                return "FilePickup";
            return "Disabled";
        }
    }

    public bool IsConfigured =>
        (string.Equals(ResolvedDeliveryMode, "Smtp", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(SmtpHost)
            && SmtpPort is > 0 and < 65536
            && !string.IsNullOrWhiteSpace(EffectiveFromAddress))
        || (string.Equals(ResolvedDeliveryMode, "FilePickup", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(PickupDirectory));

    public static EmailOptions Load(IConfiguration configuration)
    {
        var opts = new EmailOptions();
        configuration.GetSection("Email").Bind(opts);

        var envMode = Environment.GetEnvironmentVariable("EMAIL_DELIVERY_MODE");
        if (!string.IsNullOrWhiteSpace(envMode)) opts.DeliveryMode = envMode.Trim();

        var envHost = Environment.GetEnvironmentVariable("SMTP_HOST");
        if (!string.IsNullOrWhiteSpace(envHost)) opts.SmtpHost = envHost.Trim();

        var envPort = Environment.GetEnvironmentVariable("SMTP_PORT");
        if (int.TryParse(envPort, out var parsedPort) && parsedPort is > 0 and < 65536)
            opts.SmtpPort = parsedPort;

        var envUser = Environment.GetEnvironmentVariable("SMTP_USERNAME");
        if (!string.IsNullOrWhiteSpace(envUser)) opts.SmtpUsername = envUser.Trim();

        var envPass = Environment.GetEnvironmentVariable("SMTP_PASSWORD");
        if (!string.IsNullOrWhiteSpace(envPass)) opts.SmtpPassword = envPass;

        var envSsl = Environment.GetEnvironmentVariable("SMTP_USE_SSL");
        if (bool.TryParse(envSsl, out var parsedSsl)) opts.UseSsl = parsedSsl;

        var envFrom = Environment.GetEnvironmentVariable("SMTP_FROM_ADDRESS");
        if (!string.IsNullOrWhiteSpace(envFrom)) opts.FromAddress = envFrom.Trim();

        var envFromName = Environment.GetEnvironmentVariable("SMTP_FROM_NAME");
        if (!string.IsNullOrWhiteSpace(envFromName)) opts.FromName = envFromName.Trim();

        var envPickup = Environment.GetEnvironmentVariable("EMAIL_PICKUP_DIR");
        if (!string.IsNullOrWhiteSpace(envPickup)) opts.PickupDirectory = envPickup.Trim();

        return opts;
    }
}

public sealed record LoadedSigningKey(string Value);

public sealed record StartupValidationResult(
    bool IsValid,
    bool TurnConfigured,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<string> Errors);

public static class ServerSecretProvisioner
{
    private static readonly byte[] SigningKeyEntropy = Encoding.UTF8.GetBytes("RemoteDesktop.Backend.SessionSigningKey.v1");

    public static string ResolveSigningKeyFilePath(IConfiguration configuration, string contentRootPath)
    {
        var configuredPath = configuration["Security:SessionSigningKeyPath"]
            ?? Environment.GetEnvironmentVariable("SESSION_SIGNING_KEY_PATH");

        if (!string.IsNullOrWhiteSpace(configuredPath))
            return Path.GetFullPath(configuredPath.Trim());

        return Path.Combine(contentRootPath, "App_Data", "session-signing.key");
    }

    public static string LoadOrProvisionSigningKey(IConfiguration configuration, string contentRootPath) =>
        LoadOrProvisionSigningKey(configuration, contentRootPath, allowDevelopmentAutoGeneration: true);

    public static string LoadOrProvisionSigningKey(
        IConfiguration configuration,
        string contentRootPath,
        bool allowDevelopmentAutoGeneration)
    {
        var rawConfigSecret = configuration["Security:SessionSecret"];
        var rawEnvSecret = Environment.GetEnvironmentVariable("SESSION_SECRET");
        var explicitSecret = rawConfigSecret ?? rawEnvSecret;

        if (explicitSecret is not null && !string.IsNullOrWhiteSpace(explicitSecret))
        {
            var trimmedSecret = explicitSecret.Trim();
            ValidateSigningKeyMaterial(trimmedSecret, "Configured SESSION_SECRET / Security:SessionSecret");
            return trimmedSecret;
        }

        var keyFile = ResolveSigningKeyFilePath(configuration, contentRootPath);
        if (File.Exists(keyFile))
        {
            return LoadAndValidateExistingKeyFile(keyFile);
        }

        if (!allowDevelopmentAutoGeneration)
        {
            throw new InvalidOperationException(
                "Session signing key is missing. In non-Development environments, supply SESSION_SECRET (Security:SessionSecret) or provision an existing session-signing.key file via Security:SessionSigningKeyPath; automatic key generation is disabled.");
        }

        var keyDir = Path.GetDirectoryName(keyFile);
        if (!string.IsNullOrWhiteSpace(keyDir))
            Directory.CreateDirectory(keyDir);

        var generated = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
        string payload;
        if (OperatingSystem.IsWindows())
        {
            var rawBytes = Encoding.UTF8.GetBytes(generated);
            try
            {
                var protectedBytes = ProtectedData.Protect(rawBytes, SigningKeyEntropy, DataProtectionScope.LocalMachine);
                payload = $"DPAPI:{Convert.ToBase64String(protectedBytes)}";
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rawBytes);
            }
        }
        else
        {
            payload = generated;
        }

        // FileMode.CreateNew guarantees an existing signing key file is never overwritten under concurrency.
        using (var fs = new FileStream(keyFile, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
        {
            writer.Write(payload);
        }

        return generated;
    }

    private static string LoadAndValidateExistingKeyFile(string keyFile)
    {
        string existing;
        try
        {
            existing = File.ReadAllText(keyFile).Trim();
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException("Unable to read existing session-signing.key. Refusing to overwrite existing key.", ex);
        }

        if (string.IsNullOrWhiteSpace(existing))
        {
            throw new InvalidOperationException("Existing session-signing.key is empty or invalid. Refusing to overwrite existing key.");
        }

        if (existing.StartsWith("DPAPI:", StringComparison.Ordinal))
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new InvalidOperationException("DPAPI-protected session-signing.key cannot be decrypted on this operating system. Refusing to overwrite existing key.");
            }

            byte[] protectedBytes;
            try
            {
                protectedBytes = Convert.FromBase64String(existing["DPAPI:".Length..]);
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException("Existing DPAPI-protected session-signing.key contains invalid Base64 data. Refusing to overwrite existing key.", ex);
            }

            byte[] unprotected;
            try
            {
                unprotected = ProtectedData.Unprotect(protectedBytes, SigningKeyEntropy, DataProtectionScope.LocalMachine);
            }
            catch (CryptographicException ex)
            {
                throw new InvalidOperationException("Existing DPAPI-protected session-signing.key could not be decrypted. Refusing to overwrite existing key.", ex);
            }

            try
            {
                var decoded = Encoding.UTF8.GetString(unprotected).Trim();
                ValidateSigningKeyMaterial(decoded, "Existing session-signing.key");
                return decoded;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(unprotected);
            }
        }

        ValidateSigningKeyMaterial(existing, "Existing session-signing.key");
        return existing;
    }

    private static void ValidateSigningKeyMaterial(string keyMaterial, string sourceDescription)
    {
        if (string.IsNullOrWhiteSpace(keyMaterial) || keyMaterial.Length < 32)
        {
            throw new InvalidOperationException($"{sourceDescription} format is invalid (must be at least 32 non-whitespace characters). Refusing to overwrite existing key.");
        }

        if (keyMaterial.Any(char.IsControl))
        {
            throw new InvalidOperationException($"{sourceDescription} contains invalid control characters. Refusing to overwrite existing key.");
        }

        if (keyMaterial.Contains("CHANGE_ME", StringComparison.OrdinalIgnoreCase)
            || keyMaterial.Contains("REPLACE_WITH", StringComparison.OrdinalIgnoreCase)
            || keyMaterial.Contains("GENERATED_DURING", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{sourceDescription} contains a placeholder value instead of cryptographic key material.");
        }
    }
}

public static class StartupConfigurationValidator
{
    public static StartupValidationResult Validate(
        IConfiguration configuration,
        IHostEnvironment environment,
        RelayOptions relayOptions)
    {
        var warnings = new List<string>();
        var errors = new List<string>();

        var connStr = DatabaseDiagnosticsHelper.ResolveConnectionString(configuration);

        var useInMemoryForTesting = configuration.GetValue("Testing:UseInMemoryDatabase", false);
        if (!useInMemoryForTesting && string.IsNullOrWhiteSpace(connStr))
        {
            errors.Add(
                "PostgreSQL connection string is missing. Configure ConnectionStrings:DefaultConnection in server appsettings or REMOTEDESKTOP_DB on the server host.");
        }

        var allowOptionalTurn = environment.IsDevelopment()
            && configuration.GetValue("Development:AllowUnconfiguredTurnForNonMediaStages", true);

        if (!relayOptions.IsConfigured)
        {
            var missing = new List<string>();
            if (string.IsNullOrWhiteSpace(relayOptions.Host)) missing.Add("Relay:Host");
            if (string.IsNullOrWhiteSpace(relayOptions.Realm)) missing.Add("Relay:Realm");
            if (string.IsNullOrWhiteSpace(relayOptions.SharedSecret) || relayOptions.SharedSecret.Length < 32)
                missing.Add("Relay:SharedSecret (server-only, >=32 chars)");

            var message =
                $"TURN media relay is not configured ({string.Join(", ", missing)} missing). Control-plane operations remain available, while relayed media sessions will reject connection attempts until TURN is installed and configured.";

            if (allowOptionalTurn)
                warnings.Add(message);
            else
                errors.Add(message);
        }

        return new StartupValidationResult(errors.Count == 0, relayOptions.IsConfigured, warnings, errors);
    }

    public static ConfigValidationDto ToDto(
        string environmentName,
        bool adminConfigured,
        RelayOptions effectiveRelay,
        bool allowOptionalTurn)
    {
        var warnings = new List<string>();
        var errors = new List<string>();

        if (!adminConfigured)
        {
            warnings.Add("Administrator account has not been claimed yet. Complete first-run setup.");
        }

        if (!effectiveRelay.IsConfigured)
        {
            var missing = new List<string>();
            if (string.IsNullOrWhiteSpace(effectiveRelay.Host)) missing.Add("Relay Host");
            if (string.IsNullOrWhiteSpace(effectiveRelay.Realm)) missing.Add("TURN Realm");
            if (string.IsNullOrWhiteSpace(effectiveRelay.SharedSecret) || effectiveRelay.SharedSecret.Length < 32)
                missing.Add("Server-only TURN Shared Secret");

            var msg = $"TURN media relay is not configured ({string.Join(", ", missing)} missing). Media relay connections are blocked until configured.";
            if (allowOptionalTurn)
                warnings.Add(msg);
            else
                errors.Add(msg);
        }

        return new ConfigValidationDto(
            Environment: environmentName,
            Valid: errors.Count == 0,
            AdminConfigured: adminConfigured,
            SessionSecretProvisioned: true,
            TurnConfigured: effectiveRelay.IsConfigured,
            TurnStatus: effectiveRelay.IsConfigured ? "Configured" : "NotConfigured",
            Warnings: warnings,
            Errors: errors);
    }
}

public static partial class DatabaseDiagnosticsHelper
{
    public static string? ResolveConnectionString(IConfiguration configuration)
    {
        var configured = configuration.GetConnectionString("DefaultConnection");
        if (!string.IsNullOrWhiteSpace(configured))
            return configured.Trim();

        var fromEnv = Environment.GetEnvironmentVariable("REMOTEDESKTOP_DB");
        return string.IsNullOrWhiteSpace(fromEnv) ? null : fromEnv.Trim();
    }

    public static bool IsDatabaseConnectivityException(Exception exception)
    {
        Exception? current = exception;
        var depth = 0;
        while (current is not null && depth++ < 16)
        {
            if (current is PostgresException pgEx)
            {
                // Treat connection (08*), auth/role (28*), invalid catalog (3D*), resource/connection limits (53*),
                // and server shutdown/recovery (57*) failures as database unavailability rather than constraint/domain errors.
                if (pgEx.SqlState.StartsWith("08", StringComparison.Ordinal)
                    || pgEx.SqlState.StartsWith("28", StringComparison.Ordinal)
                    || pgEx.SqlState.StartsWith("3D", StringComparison.Ordinal)
                    || pgEx.SqlState.StartsWith("53", StringComparison.Ordinal)
                    || pgEx.SqlState.StartsWith("57", StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (current is NpgsqlException or SocketException or TimeoutException)
            {
                return true;
            }

            current = current.InnerException;
        }

        return false;
    }

    public static string SanitizeExceptionMessage(Exception exception)
    {
        var parts = new List<string>();
        Exception? current = exception;
        var depth = 0;
        while (current is not null && depth++ < 5)
        {
            var scrubbed = ScrubSensitiveFragments(current.Message);
            parts.Add($"{current.GetType().Name}: {scrubbed}");
            current = current.InnerException;
        }

        return string.Join(" --> ", parts);
    }

    public static string ScrubSensitiveFragments(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return "Unknown database error.";

        var scrubbed = ConnectionStringSecretRegex().Replace(input, "$1[REDACTED]");
        scrubbed = ConnectionUriSecretRegex().Replace(scrubbed, "$1[REDACTED]@");
        return scrubbed;
    }

    [GeneratedRegex(@"(?i)\b((?:Password|Pwd|Pass|SharedSecret|SessionSecret|ApiKey|Secret|Token)\s*=\s*)([^;""'\r\n]+)", RegexOptions.CultureInvariant)]
    private static partial Regex ConnectionStringSecretRegex();

    [GeneratedRegex(@"(?i)((?:postgres|postgresql)://[^:/@\s]+:)([^@\s]+)@", RegexOptions.CultureInvariant)]
    private static partial Regex ConnectionUriSecretRegex();
}
