using System.Diagnostics;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.Logging.EventLog;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Host.Service;
using RemoteDesktop.Host.Service.Configuration;
using RemoteDesktop.Security;
using RemoteDesktop.Windows;

if (args.Length > 0 && args[0] is "--version" or "-v" or "/version")
{
    var ver = typeof(HostWorker).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(HostWorker).Assembly.GetName().Version?.ToString()
        ?? "1.0.0";
    Console.WriteLine($"RemoteDesktop.Host.Service {ver}");
    return 0;
}

var store = new PortableDeviceConfigStore();

if (args.Length > 0 && args[0].Equals("enrol", StringComparison.OrdinalIgnoreCase))
{
    string? serverUrl = null;
    string? token = null;
    string? bootstrapPath = null;
    string? customDisplayName = null;
    var deleteBootstrapAfterEnrol = false;

    for (var i = 1; i < args.Length; i++)
    {
        if (args[i] == "--server" && i + 1 < args.Length) serverUrl = args[++i];
        else if (args[i] == "--token" && i + 1 < args.Length) token = args[++i];
        else if (args[i] == "--bootstrap" && i + 1 < args.Length) bootstrapPath = args[++i];
        else if (args[i] == "--name" && i + 1 < args.Length) customDisplayName = args[++i];
        else if (args[i] == "--delete-bootstrap") deleteBootstrapAfterEnrol = true;
    }

    if (!string.IsNullOrWhiteSpace(bootstrapPath))
    {
        if (!File.Exists(bootstrapPath))
        {
            Console.Error.WriteLine($"Bootstrap file not found: {bootstrapPath}");
            return 1;
        }

        var bootstrap = JsonSerializer.Deserialize<EnrolmentBootstrapDto>(
            await File.ReadAllTextAsync(bootstrapPath),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

        if (bootstrap is null || string.IsNullOrWhiteSpace(bootstrap.BackendBaseUrl) || string.IsNullOrWhiteSpace(bootstrap.EnrolmentToken))
        {
            Console.Error.WriteLine("Bootstrap file is invalid or missing BackendBaseUrl / EnrolmentToken.");
            return 1;
        }

        serverUrl = bootstrap.BackendBaseUrl;
        token = bootstrap.EnrolmentToken;
        if (string.IsNullOrWhiteSpace(customDisplayName) && !string.IsNullOrWhiteSpace(bootstrap.IntendedDeviceName))
            customDisplayName = bootstrap.IntendedDeviceName;
    }

    if (string.IsNullOrWhiteSpace(serverUrl) || !Uri.TryCreate(serverUrl, UriKind.Absolute, out _) || string.IsNullOrWhiteSpace(token))
    {
        Console.Error.WriteLine("Usage: RemoteDesktop.Host.Service.exe enrol --server <https://backend-url> --token <enrolment-token>");
        Console.Error.WriteLine("   or: RemoteDesktop.Host.Service.exe enrol --bootstrap <enrolment-bootstrap.json> [--delete-bootstrap]");
        return 1;
    }

    try
    {
        var result = await HostEnrolmentClient.EnrolAsync(
            store,
            new DeviceIdentityService(),
            serverUrl,
            token,
            customDisplayName);

        if (deleteBootstrapAfterEnrol && !string.IsNullOrWhiteSpace(bootstrapPath) && File.Exists(bootstrapPath))
        {
            File.Delete(bootstrapPath);
        }

        Console.WriteLine($"Enrolment succeeded for {result.Configuration.DeviceDisplayName} (DeviceId={result.Configuration.DeviceId}, Fingerprint={result.PublicKeyFingerprint}, Approved={result.Device.IsApproved}, Unattended={result.Device.UnattendedAccessEnabled}).");
        return 0;
    }
    catch (HttpRequestException ex)
    {
        Console.Error.WriteLine(ex.Message);
        return 2;
    }
    catch (InvalidOperationException ex)
    {
        Console.Error.WriteLine(ex.Message);
        return ex.Message.Contains("compatibility", StringComparison.OrdinalIgnoreCase) ? 2 : 3;
    }
}

if (args.Length > 0 && args[0].Equals("reset-identity", StringComparison.OrdinalIgnoreCase))
{
    var identityService = new DeviceIdentityService();
    var config = store.LoadOrCreate();
    if (!string.IsNullOrWhiteSpace(config.IdentityFilePath))
        identityService.SecureDeleteProtectedKey(config.IdentityFilePath);

    var defaultKeyPath = PortableDeviceConfigStore.GetIdentityKeyFilePath();
    identityService.SecureDeleteProtectedKey(defaultKeyPath);

    config.DeviceId = null;
    config.PublicKeyFingerprint = string.Empty;
    store.Save(config);
    Console.WriteLine("Deleted local device private key and cleared DeviceId for clean re-enrolment.");
    return 0;
}

using var serviceMutex = new Mutex(initiallyOwned: true, name: @"Global\RemoteDesktop.Host.Service.SingleInstance", out var createdServiceMutex);
if (!createdServiceMutex)
{
    Console.Error.WriteLine("Another RemoteDesktop Host Service instance is already running on this machine.");
    return 1;
}

DeviceConfiguration deviceConfig;
try
{
    deviceConfig = store.LoadOrCreate();
    store.ValidateForServiceStartup(deviceConfig);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Host Service configuration validation failed: {ex.Message}");
    return 1;
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.Configure<HostOptions>(opt => opt.ShutdownTimeout = TimeSpan.FromSeconds(15));
builder.Services.AddWindowsService(options => options.ServiceName = "RemoteDesktopHostService");
if (OperatingSystem.IsWindows())
{
    HostCapabilityHelper.EnsureEventLogSourceDiagnostics("RemoteDesktopHostService", "Application");
    builder.Logging.AddEventLog(settings =>
    {
        settings.SourceName = "RemoteDesktopHostService";
        settings.LogName = "Application";
    });
}
builder.Services.AddSingleton(store);
builder.Services.AddSingleton(deviceConfig);
builder.Services.AddSingleton(new HostWorkerOptions
{
    RequireStrictAgentBinaryVerification = deviceConfig.RequireStrictAgentBinaryVerification
});
builder.Services.AddSingleton<IHostSessionSupervisor, WindowsSessionAgentSupervisor>();
builder.Services.AddSingleton<IHostPipeClientVerifier, WindowsPipeClientVerifier>();
builder.Services.AddSingleton<IDeviceIdentityService, DeviceIdentityService>();
builder.Services.AddHttpClient();
builder.Services.AddHostedService<HostWorker>();

var host = builder.Build();
var startupLogger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("RemoteDesktopHostService");
if (OperatingSystem.IsWindows() && !HostCapabilityHelper.IsEventLogSourceUsable("RemoteDesktopHostService", "Application", out var eventLogIssue))
{
    startupLogger.LogError("Windows Event Log readiness check failed: {Reason}", eventLogIssue);
}
try
{
    await host.RunAsync();
    return 0;
}
catch (Exception ex)
{
    startupLogger.LogCritical(ex, "RemoteDesktop Host Service terminated unexpectedly; Windows Service recovery will handle restart.");
    return 1;
}

internal static class HostCapabilityHelper
{
    public static DeviceCapabilitiesDto BuildDeviceCapabilities(
        WindowsPlatformAssessment assessment,
        int monitorCount = 1)
    {
        ArgumentNullException.ThrowIfNull(assessment);
        return new DeviceCapabilitiesDto(
            MonitorCount: Math.Max(1, monitorCount),
            SupportsWindowsGraphicsCapture: assessment.SupportsWindowsGraphicsCapture,
            SupportsDxgiDuplication: assessment.SupportsDxgiDesktopDuplication,
            PreferredEncoder: "PendingMediaEngineIntegration",
            SupportsHardwareEncoding: false,
            SupportsAudioCapture: false);
    }

    public static string BuildReportedOperatingSystemString(WindowsPlatformAssessment assessment)
    {
        ArgumentNullException.ThrowIfNull(assessment);
        return string.IsNullOrWhiteSpace(assessment.Snapshot.DisplayVersion)
            ? $"{assessment.NormalizedOsName} {assessment.EffectiveEdition} (Build {assessment.Snapshot.OsVersion.Build})"
            : $"{assessment.NormalizedOsName} {assessment.EffectiveEdition} {assessment.Snapshot.DisplayVersion} (Build {assessment.Snapshot.OsVersion.Build})";
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static void EnsureEventLogSourceDiagnostics(string sourceName, string logName)
    {
        try
        {
            if (!EventLog.SourceExists(sourceName))
            {
                EventLog.CreateEventSource(new EventSourceCreationData(sourceName, logName));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Warning: Unable to verify or register Windows Event Log source '{sourceName}' ({logName}): {ex.Message}");
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static bool IsEventLogSourceUsable(string sourceName, string logName, out string? issue)
    {
        try
        {
            if (!EventLog.SourceExists(sourceName))
            {
                issue = $"Event Log source '{sourceName}' does not exist and could not be created under the current service identity. Re-run elevated installer.";
                return false;
            }

            var actualLog = EventLog.LogNameFromSourceName(sourceName, ".");
            if (!string.Equals(actualLog, logName, StringComparison.OrdinalIgnoreCase))
            {
                issue = $"Event Log source '{sourceName}' is bound to '{actualLog}' instead of '{logName}'.";
                return false;
            }

            issue = null;
            return true;
        }
        catch (Exception ex)
        {
            issue = $"Unable to inspect Event Log source '{sourceName}': {ex.Message}";
            return false;
        }
    }
}
