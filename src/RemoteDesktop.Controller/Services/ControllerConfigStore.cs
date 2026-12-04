using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Security;

namespace RemoteDesktop.Controller.Services;

public sealed class ControllerConfiguration
{
    public string BackendBaseUrl { get; set; } = string.Empty;
    public string? PreviousBackendBaseUrl { get; set; }
    public long LastAppliedConfigVersion { get; set; }
    public Guid ControllerDeviceId { get; set; } = Guid.Empty;
    public Dictionary<string, Guid> UserControllerDeviceIds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string ControllerDeviceName { get; set; } = Environment.MachineName;
    public string ControllerPublicKeyBase64 { get; set; } = string.Empty;
    public string ControllerKeyFingerprint { get; set; } = string.Empty;
    public string Theme { get; set; } = "Light";
    public bool FirstRunCompleted { get; set; } = false;
    public string UpdateManifestUrl { get; set; } = string.Empty;
    public string PreferredRole { get; set; } = "ControlOthers";
    public bool RememberMeEnabled { get; set; } = false;
    public string RememberedEmail { get; set; } = string.Empty;
}

public sealed record RememberedSessionRecord(
    string BackendBaseUrl,
    string Email,
    string RefreshToken,
    DateTimeOffset SavedAtUtc);

public sealed class ControllerConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly byte[] RememberMeEntropy = Encoding.UTF8.GetBytes("LeoConnect.Controller.RememberMe.v1");
    private readonly string? _configFilePathOverride;

    public ControllerConfigStore()
        : this(configFilePathOverride: null)
    {
    }

    public ControllerConfigStore(string? configFilePathOverride)
    {
        _configFilePathOverride = string.IsNullOrWhiteSpace(configFilePathOverride)
            ? null
            : Path.GetFullPath(configFilePathOverride);
    }

    public string ResolveConfigPath()
    {
        if (_configFilePathOverride is null)
            return GetConfigPath();

        var dir = Path.GetDirectoryName(_configFilePathOverride);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
        return _configFilePathOverride;
    }

    public string ResolveRememberedSessionPath() => ResolveConfigPath() + ".session.dat";

    public static string GetConfigPath()
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RemoteDesktop");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "controller-config.json");
    }

    public ControllerConfiguration Load()
    {
        var path = ResolveConfigPath();
        ControllerConfiguration config;
        var changed = false;

        if (!File.Exists(path))
        {
            config = new ControllerConfiguration
            {
                ControllerDeviceId = Guid.NewGuid(),
                ControllerDeviceName = Environment.MachineName
            };
            changed = true;
        }
        else
        {
            config = JsonSerializer.Deserialize<ControllerConfiguration>(File.ReadAllText(path))
                ?? new ControllerConfiguration();

            if (config.ControllerDeviceId == Guid.Empty)
            {
                config.ControllerDeviceId = Guid.NewGuid();
                changed = true;
            }

            if (string.IsNullOrWhiteSpace(config.ControllerDeviceName))
            {
                config.ControllerDeviceName = Environment.MachineName;
                changed = true;
            }
        }

        if (EnsureControllerIdentityInitialized(path, config))
            changed = true;

        if (changed)
            Save(config);

        return config;
    }

    /// <summary>
    /// Prompt 7: Stores a DPAPI-encrypted refresh token (ProtectedDataScope.CurrentUser) for Remember Me.
    /// Plaintext passwords are NEVER written to disk.
    /// </summary>
    public void SaveRememberedSession(string backendBaseUrl, string email, string refreshToken)
    {
        if (string.IsNullOrWhiteSpace(backendBaseUrl) || string.IsNullOrWhiteSpace(refreshToken))
            return;

        var record = new RememberedSessionRecord(
            backendBaseUrl.TrimEnd('/'),
            email.Trim(),
            refreshToken.Trim(),
            DateTimeOffset.UtcNow);
        var plainBytes = JsonSerializer.SerializeToUtf8Bytes(record, JsonOptions);
        try
        {
            var protectedBytes = OperatingSystem.IsWindows()
                ? ProtectedData.Protect(plainBytes, RememberMeEntropy, DataProtectionScope.CurrentUser)
                : plainBytes;
            File.WriteAllBytes(ResolveRememberedSessionPath(), protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }

        var cfg = Load();
        cfg.RememberMeEnabled = true;
        cfg.RememberedEmail = email.Trim();
        Save(cfg);
    }

    public RememberedSessionRecord? LoadRememberedSession()
    {
        var path = ResolveRememberedSessionPath();
        if (!File.Exists(path))
            return null;

        byte[]? plainBytes = null;
        try
        {
            var storedBytes = File.ReadAllBytes(path);
            plainBytes = OperatingSystem.IsWindows()
                ? ProtectedData.Unprotect(storedBytes, RememberMeEntropy, DataProtectionScope.CurrentUser)
                : storedBytes;
            var record = JsonSerializer.Deserialize<RememberedSessionRecord>(plainBytes, JsonOptions);
            if (record is null || string.IsNullOrWhiteSpace(record.RefreshToken) || string.IsNullOrWhiteSpace(record.BackendBaseUrl))
                return null;
            return record;
        }
        catch
        {
            ClearRememberedSession();
            return null;
        }
        finally
        {
            if (plainBytes is not null)
                CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public void ClearRememberedSession()
    {
        try
        {
            var path = ResolveRememberedSessionPath();
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Ignore cleanup failure.
        }

        try
        {
            var cfg = Load();
            if (cfg.RememberMeEnabled)
            {
                cfg.RememberMeEnabled = false;
                Save(cfg);
            }
        }
        catch
        {
            // Ignore config cleanup failure.
        }
    }

    private static bool EnsureControllerIdentityInitialized(string configFilePath, ControllerConfiguration config)
    {
        var keyFilePath = configFilePath + ".key.dat";
        if (!string.IsNullOrWhiteSpace(config.ControllerPublicKeyBase64)
            && !string.IsNullOrWhiteSpace(config.ControllerKeyFingerprint)
            && File.Exists(keyFilePath))
        {
            return false;
        }

        var identityService = new DeviceIdentityService();
        var (publicKeyBase64, protectedPrivateKey, fingerprint) = identityService.CreateDeviceKeyPair();
        try
        {
            File.WriteAllBytes(keyFilePath, protectedPrivateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedPrivateKey);
        }

        config.ControllerPublicKeyBase64 = publicKeyBase64;
        config.ControllerKeyFingerprint = fingerprint;
        return true;
    }

    public void Save(ControllerConfiguration config)
    {
        File.WriteAllText(ResolveConfigPath(), JsonSerializer.Serialize(config, JsonOptions));
    }

    public async Task<RuntimeConfigurationDto> DiscoverRuntimeConfigAsync(
        HttpClient httpClient,
        string backendBaseUrl,
        string accessToken,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(backendBaseUrl) || !Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
        {
            throw new InvalidOperationException("Enter a valid Backend Server URL in Controller settings before connecting.");
        }

        using var req = new HttpRequestMessage(HttpMethod.Get, $"{backendBaseUrl.TrimEnd('/')}/api/config/runtime");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var res = await httpClient.SendAsync(req, cancellationToken);
        res.EnsureSuccessStatusCode();

        var dto = await res.Content.ReadFromJsonAsync<RuntimeConfigurationDto>(cancellationToken: cancellationToken)
            ?? throw new InvalidOperationException("Backend returned an empty runtime configuration.");

        return dto;
    }
}
