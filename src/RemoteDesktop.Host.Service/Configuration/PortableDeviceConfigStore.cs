using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Host.Service.Configuration;

public sealed class DeviceConfiguration
{
    public string BackendBaseUrl { get; set; } = string.Empty;
    public string? PreviousBackendBaseUrl { get; set; }
    public long LastAppliedConfigVersion { get; set; }
    public Guid? DeviceId { get; set; }
    public string DeviceDisplayName { get; set; } = Environment.MachineName;
    public string PublicKeyFingerprint { get; set; } = string.Empty;
    public string IdentityFilePath { get; set; } = string.Empty;
    public bool RequireStrictAgentBinaryVerification { get; set; } = true;
}

public sealed class PortableDeviceConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string? _dataDirectoryOverride;
    private readonly bool _applyRestrictedWindowsAcl;

    public PortableDeviceConfigStore()
        : this(dataDirectoryOverride: null, applyRestrictedWindowsAcl: true)
    {
    }

    public PortableDeviceConfigStore(string? dataDirectoryOverride, bool applyRestrictedWindowsAcl = true)
    {
        _dataDirectoryOverride = string.IsNullOrWhiteSpace(dataDirectoryOverride)
            ? null
            : Path.GetFullPath(dataDirectoryOverride);
        _applyRestrictedWindowsAcl = applyRestrictedWindowsAcl;
    }

    public string ResolveMachineDataDirectory()
    {
        if (_dataDirectoryOverride is null)
            return GetMachineDataDirectory();

        Directory.CreateDirectory(_dataDirectoryOverride);
        return _dataDirectoryOverride;
    }

    public string ResolveSecretsDirectory()
    {
        if (_dataDirectoryOverride is null)
            return GetSecretsDirectory();

        var dir = Path.Combine(ResolveMachineDataDirectory(), "HostSecrets");
        if (OperatingSystem.IsWindows() && _applyRestrictedWindowsAcl)
            WindowsAclSecurity.EnsureMachineSecretsDirectory(dir);
        else
            Directory.CreateDirectory(dir);
        return dir;
    }

    public string ResolveIpcDirectory()
    {
        if (_dataDirectoryOverride is null)
            return GetIpcDirectory();

        var dir = Path.Combine(ResolveMachineDataDirectory(), "Ipc");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public string ResolveConfigFilePath() => Path.Combine(ResolveSecretsDirectory(), "device-config.json");

    public string ResolveIdentityKeyFilePath() => Path.Combine(ResolveSecretsDirectory(), "device-identity.dat");

    public string ResolveIpcSecretFilePath() => Path.Combine(ResolveIpcDirectory(), "agent-ipc.key");

    public void WriteProtectedIdentityKeyFile(string path, byte[] protectedPrivateKey)
    {
        if (OperatingSystem.IsWindows() && _applyRestrictedWindowsAcl)
        {
            WindowsAclSecurity.WriteMachineSecretFile(path, protectedPrivateKey);
        }
        else
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            File.WriteAllBytes(path, protectedPrivateKey);
        }
    }

    public static string GetMachineDataDirectory()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var appDir = Path.Combine(baseDir, "RemoteDesktop");
        Directory.CreateDirectory(appDir);
        return appDir;
    }

    public static string GetSecretsDirectory()
    {
        var dir = Path.Combine(GetMachineDataDirectory(), "HostSecrets");
        if (OperatingSystem.IsWindows())
            WindowsAclSecurity.EnsureMachineSecretsDirectory(dir);
        else
            Directory.CreateDirectory(dir);
        return dir;
    }

    public static string GetIpcDirectory()
    {
        var dir = Path.Combine(GetMachineDataDirectory(), "Ipc");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static string GetConfigFilePath() => Path.Combine(GetSecretsDirectory(), "device-config.json");

    public static string GetIdentityKeyFilePath() => Path.Combine(GetSecretsDirectory(), "device-identity.dat");

    public static string GetIpcSecretFilePath() => Path.Combine(GetIpcDirectory(), "agent-ipc.key");

    public static string GetOrCreateIpcSharedSecret(bool rotate = false, string? secretPathOverride = null, bool applyRestrictedWindowsAcl = true)
    {
        var secretPath = string.IsNullOrWhiteSpace(secretPathOverride)
            ? GetIpcSecretFilePath()
            : Path.GetFullPath(secretPathOverride);
        if (!rotate && File.Exists(secretPath))
        {
            var existing = File.ReadAllText(secretPath).Trim();
            if (existing.Length >= 32)
                return existing;
        }

        var generated = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        if (OperatingSystem.IsWindows() && applyRestrictedWindowsAcl)
        {
            WindowsAclSecurity.WriteInteractiveIpcSecretFile(secretPath, generated);
        }
        else
        {
            var dir = Path.GetDirectoryName(secretPath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(secretPath, generated);
        }
        return generated;
    }

    public static void WriteProtectedIdentityKey(string path, byte[] protectedPrivateKey)
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsAclSecurity.WriteMachineSecretFile(path, protectedPrivateKey);
        }
        else
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            File.WriteAllBytes(path, protectedPrivateKey);
        }
    }

    public DeviceConfiguration LoadOrCreate()
    {
        var path = ResolveConfigFilePath();
        if (!File.Exists(path))
        {
            var initial = new DeviceConfiguration
            {
                DeviceDisplayName = Environment.MachineName,
                IdentityFilePath = ResolveIdentityKeyFilePath()
            };
            Save(initial);
            return initial;
        }

        var loaded = JsonSerializer.Deserialize<DeviceConfiguration>(File.ReadAllText(path)) ?? new DeviceConfiguration();
        if (string.IsNullOrWhiteSpace(loaded.DeviceDisplayName))
            loaded.DeviceDisplayName = Environment.MachineName;
        if (string.IsNullOrWhiteSpace(loaded.IdentityFilePath))
            loaded.IdentityFilePath = ResolveIdentityKeyFilePath();
        return loaded;
    }

    public void Save(DeviceConfiguration config)
    {
        var path = ResolveConfigFilePath();
        File.WriteAllText(path, JsonSerializer.Serialize(config, JsonOptions));
        if (OperatingSystem.IsWindows() && _applyRestrictedWindowsAcl)
            WindowsAclSecurity.SetMachineOnlyFileAcl(path);
    }

    public void ValidateForServiceStartup(DeviceConfiguration config)
    {
        if (string.IsNullOrWhiteSpace(config.BackendBaseUrl) || !Uri.TryCreate(config.BackendBaseUrl, UriKind.Absolute, out _))
        {
            throw new InvalidOperationException(
                $"Host configuration is incomplete ({ResolveConfigFilePath()}). Run 'RemoteDesktop.Host.Service.exe enrol --server <backend-url> --token <enrolment-token>' or '--bootstrap <file>' to enrol this PC.");
        }

        if (config.DeviceId is null || config.DeviceId == Guid.Empty)
        {
            throw new InvalidOperationException(
                "DeviceId has not been assigned by the backend yet. Re-run explicit device enrolment with a valid enrolment token.");
        }

        if (!File.Exists(config.IdentityFilePath))
        {
            throw new InvalidOperationException(
                "Device cryptographic identity key file is missing. Run explicit device enrolment first.");
        }
    }

    public async Task<RuntimeConfigurationDto?> FetchRuntimeConfigAsync(
        HttpClient httpClient,
        DeviceConfiguration config,
        string accessToken,
        CancellationToken cancellationToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{config.BackendBaseUrl.TrimEnd('/')}/api/config/runtime");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var res = await httpClient.SendAsync(req, cancellationToken);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<RuntimeConfigurationDto>(cancellationToken: cancellationToken);
    }
}
