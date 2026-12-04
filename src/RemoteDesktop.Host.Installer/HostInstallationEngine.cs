using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Host.Installer;

public interface IHostSystemExecutor
{
    bool IsElevatedAdministrator();
    bool IsRunningAsLocalSystem();
    bool ServiceExists(string serviceName);
    bool CanControlServiceWithoutElevation(string serviceName);
    bool HasWriteAccessToDirectory(string directoryPath);
    string GetProgramDataDirectory();
    string GetUpgradeBackupRootDirectory(bool isElevated);
    Task<(int ExitCode, string StdOut, string StdErr)> RunProcessAsync(
        string fileName,
        string arguments,
        string workingDirectory,
        IInstallLogger? log,
        CancellationToken ct);
    Task StopServiceIfRunningAsync(string serviceName, IInstallLogger log, CancellationToken ct);
    Task StartAndVerifyServiceAsync(string serviceName, IInstallLogger log, CancellationToken ct);
    void TerminateRunningProcesses(string processName, IInstallLogger log);
    void WriteUninstallRegistryEntry(string installDir, IInstallLogger log);
    void RemoveUninstallRegistryEntry(IInstallLogger log);
    void EnsureEventLogSource(string sourceName, string logName);
    void EnsureMachineSecretsDirectory(string secretsDir);
    void SetMachineOnlyFileAcl(string filePath);
    void CopyDirectoryRecursive(string sourceDir, string targetDir);
    void MoveDirectory(string sourceDir, string destinationDir);
    bool TryLaunchAgentInActiveConsoleSession(string agentExePath, out string diagnosticMessage);
    void ApplyHostBrandingAndShortcuts(string installDir, string payloadDir, IInstallLogger log) { }
    void RemoveHostBrandingShortcuts(string installDir, IInstallLogger log) { }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsHostSystemExecutor : IHostSystemExecutor
{
    public bool IsElevatedAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public bool IsRunningAsLocalSystem() => InteractiveSessionLauncher.IsRunningAsLocalSystem();

    public bool ServiceExists(string serviceName) =>
        ServiceController.GetServices().Any(s => s.ServiceName.Equals(serviceName, StringComparison.OrdinalIgnoreCase));

    public bool CanControlServiceWithoutElevation(string serviceName) =>
        ServiceExists(serviceName) && ServiceSecurityHelper.CanCurrentUserControlService(
            serviceName,
            ServiceSecurityHelper.ServiceStart | ServiceSecurityHelper.ServiceStop | ServiceSecurityHelper.ServiceQueryStatus,
            out _);

    public bool HasWriteAccessToDirectory(string directoryPath) =>
        ServiceSecurityHelper.HasWriteAccessToDirectory(directoryPath);

    public string GetProgramDataDirectory() => HostInstallationEngine.GetProgramDataDirectory();

    public string GetUpgradeBackupRootDirectory(bool isElevated) =>
        isElevated
            ? Path.Combine(GetProgramDataDirectory(), "Backup")
            : Path.Combine(Path.GetTempPath(), "RemoteDesktopBackup");

    public async Task<(int ExitCode, string StdOut, string StdErr)> RunProcessAsync(
        string fileName,
        string arguments,
        string workingDirectory,
        IInstallLogger? log,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo(fileName, arguments)
        {
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start '{fileName}'.");
        var stdOut = await proc.StandardOutput.ReadToEndAsync(ct);
        var stdErr = await proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        if (log is not null)
        {
            if (!string.IsNullOrWhiteSpace(stdOut)) log.Info(stdOut.Trim());
            if (!string.IsNullOrWhiteSpace(stdErr)) log.Warn(stdErr.Trim());
        }
        return (proc.ExitCode, stdOut, stdErr);
    }

    public async Task StopServiceIfRunningAsync(string serviceName, IInstallLogger log, CancellationToken ct)
    {
        var svc = ServiceController.GetServices().FirstOrDefault(s => s.ServiceName.Equals(serviceName, StringComparison.OrdinalIgnoreCase));
        if (svc is null) return;
        using (svc)
        {
            if (svc.Status is ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending)
            {
                svc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                return;
            }
            log.Info($"Stopping service '{serviceName}'...");
            svc.Stop();
            await Task.Run(() => svc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25)), ct);
        }
    }

    public async Task StartAndVerifyServiceAsync(string serviceName, IInstallLogger log, CancellationToken ct)
    {
        using var svc = new ServiceController(serviceName);
        if (svc.Status != ServiceControllerStatus.Running)
        {
            log.Info($"Starting service '{serviceName}'...");
            svc.Start();
            await Task.Run(() => svc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30)), ct);
        }
        log.Info($"Windows service '{serviceName}' is Running.");
    }

    public void TerminateRunningProcesses(string processName, IInstallLogger log)
    {
        foreach (var proc in Process.GetProcessesByName(processName))
        {
            try
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(5000);
                log.Info($"Stopped running process {processName} (PID={proc.Id}).");
            }
            catch
            {
                // Ignore if already exited.
            }
            finally
            {
                proc.Dispose();
            }
        }
    }

    public void WriteUninstallRegistryEntry(string installDir, IInstallLogger log)
    {
        using var baseKey = WindowsAclSecurity.OpenLocalMachineNativeKey();
        using var key = baseKey.CreateSubKey(HostInstallationEngine.UninstallRegistrySubKey);
        var values = BuildUninstallRegistryValues(installDir);
        key.SetValue("DisplayName", values.DisplayName);
        key.SetValue("Publisher", values.Publisher);
        key.SetValue("DisplayVersion", values.DisplayVersion);
        key.SetValue("InstallLocation", values.InstallLocation);
        key.SetValue("DisplayIcon", values.DisplayIcon);
        key.SetValue("UninstallString", values.UninstallString);
        key.SetValue("QuietUninstallString", values.QuietUninstallString);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        log.Info($"Registered Add/Remove Programs uninstall metadata (DisplayName='{values.DisplayName}', Publisher='{values.Publisher}').");
    }

    internal sealed record HostUninstallRegistryValues(
        string DisplayName,
        string Publisher,
        string DisplayVersion,
        string InstallLocation,
        string DisplayIcon,
        string UninstallString,
        string QuietUninstallString);

    internal static HostUninstallRegistryValues BuildUninstallRegistryValues(string installDir)
    {
        var installerExe = HostInstallationEngine.ResolveHostExePath(installDir, HostInstallationEngine.InstallerExecutableName, HostInstallationEngine.LegacyInstallerExecutableName);
        var agentExe = HostInstallationEngine.ResolveHostExePath(installDir, HostInstallationEngine.AgentExecutableName, HostInstallationEngine.LegacyAgentExecutableName);

        return new HostUninstallRegistryValues(
            DisplayName: "Leo Connect Host",
            Publisher: "DAVINCII",
            DisplayVersion: InstallerCli.GetVersionString(),
            InstallLocation: installDir,
            DisplayIcon: agentExe + ",0",
            UninstallString: $"\"{installerExe}\" --uninstall",
            QuietUninstallString: $"\"{installerExe}\" --uninstall --silent");
    }

    public void ApplyHostBrandingAndShortcuts(string installDir, string payloadDir, IInstallLogger log)
    {
        // One universal standard Host application — no per-invitation custom branding or custom shortcut generation.
        log.Info($"Standard universal Leo Connect Host installed in '{installDir}'.");
    }

    public void RemoveHostBrandingShortcuts(string installDir, IInstallLogger log)
    {
        // Standard universal Host uses standard installation paths without custom branding shortcuts.
    }

    public void RemoveUninstallRegistryEntry(IInstallLogger log)
    {
        using var baseKey = WindowsAclSecurity.OpenLocalMachineNativeKey();
        baseKey.DeleteSubKeyTree(HostInstallationEngine.UninstallRegistrySubKey, throwOnMissingSubKey: false);
        log.Info("Removed Add/Remove Programs uninstall metadata.");
    }

    public void EnsureEventLogSource(string sourceName, string logName)
    {
        try
        {
            if (EventLog.SourceExists(sourceName))
            {
                var existingLog = EventLog.LogNameFromSourceName(sourceName, ".");
                if (!string.Equals(existingLog, logName, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"Windows Event Log source '{sourceName}' is registered to '{existingLog}' instead of '{logName}'.");
                }
                return;
            }

            EventLog.CreateEventSource(new EventSourceCreationData(sourceName, logName));
            if (!EventLog.SourceExists(sourceName))
            {
                throw new InvalidOperationException(
                    $"Windows Event Log source '{sourceName}' could not be verified after registration.");
            }
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            throw new InvalidOperationException(
                $"Failed to register Windows Event Log source '{sourceName}' in '{logName}': {ex.Message}",
                ex);
        }
    }

    public void EnsureMachineSecretsDirectory(string secretsDir) =>
        WindowsAclSecurity.EnsureMachineSecretsDirectory(secretsDir);

    public void SetMachineOnlyFileAcl(string filePath) =>
        WindowsAclSecurity.SetMachineOnlyFileAcl(filePath);

    public void CopyDirectoryRecursive(string sourceDir, string targetDir) =>
        HostInstallationEngine.CopyDirectoryRecursive(sourceDir, targetDir);

    public void MoveDirectory(string sourceDir, string destinationDir) =>
        Directory.Move(sourceDir, destinationDir);

    public bool TryLaunchAgentInActiveConsoleSession(string agentExePath, out string diagnosticMessage) =>
        InteractiveSessionLauncher.TryLaunchAgentInActiveConsoleSession(agentExePath, out diagnosticMessage);
}

[SupportedOSPlatform("windows")]
public sealed class HostInstallationEngine : IHostInstallerActions
{
    public const string ServiceName = "RemoteDesktopHostService";
    public const string ServiceDisplayName = "RemoteDesktop Unattended Host Service";
    public const string ServiceDescription = "Maintains authenticated device identity, adaptive WebRTC/TURN control signalling, and interactive agent supervision for Leo Connect.";
    public const string ServiceExecutableName = "LeoConnect.Host.Service.exe";
    public const string LegacyServiceExecutableName = "RemoteDesktop.Host.Service.exe";
    public const string AgentExecutableName = "LeoConnect.Host.Agent.exe";
    public const string LegacyAgentExecutableName = "RemoteDesktop.Host.Agent.exe";
    public const string InstallerExecutableName = "LeoConnect.Host.Installer.exe";
    public const string LegacyInstallerExecutableName = "RemoteDesktop.Host.Installer.exe";

    internal static string ResolveHostExePath(string directory, string primaryName, string legacyName)
    {
        var primary = Path.Combine(directory, primaryName);
        if (File.Exists(primary))
            return primary;
        var legacy = Path.Combine(directory, legacyName);
        return File.Exists(legacy) ? legacy : primary;
    }

    private static bool ContainsEitherKey(IReadOnlyDictionary<string, BackupManifestFileEntry> map, string keyA, string keyB) =>
        map.ContainsKey(keyA) || map.ContainsKey(keyB);

    private static bool ContainsEitherKey(IReadOnlyDictionary<string, string> map, string keyA, string keyB) =>
        map.ContainsKey(keyA) || map.ContainsKey(keyB);
    public const string DefaultServiceAccount = "LocalSystem";
    public const string LocalServiceAccount = @"NT AUTHORITY\LocalService";
    public const string ServiceDependencies = "Tcpip";
    public const string FailureRecoveryActions = "restart/5000/restart/15000/restart/30000";
    public const int FailureResetPeriodSeconds = 86400;
    public const string ScheduledTaskName = "RemoteDesktopInteractiveAgent";
    public const string UninstallRegistrySubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RemoteDesktopHost";
    public const string InteractiveUsersGroupSid = "S-1-5-32-545";

    private static readonly int[] ExpectedRestartDelaysMs = [5000, 15000, 30000];
    private static readonly byte[] ManifestDpapiEntropy = Encoding.UTF8.GetBytes("RemoteDesktop.Host.Installer.BackupManifest.v1");
    private static readonly JsonSerializerOptions ManifestJsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly IHostSystemExecutor _executor;
    private readonly IBackupCryptoOperations _crypto;
    private readonly IWindowsPlatformProbe _platformProbe;

    public HostInstallationEngine() : this(new WindowsHostSystemExecutor()) { }

    public HostInstallationEngine(IHostSystemExecutor executor)
        : this(executor, DefaultBackupCryptoOperations.Instance, LiveWindowsPlatformProbe.Instance) { }

    internal HostInstallationEngine(IHostSystemExecutor executor, IWindowsPlatformProbe platformProbe)
        : this(executor, DefaultBackupCryptoOperations.Instance, platformProbe) { }

    internal HostInstallationEngine(IHostSystemExecutor executor, IBackupCryptoOperations crypto)
        : this(executor, crypto, LiveWindowsPlatformProbe.Instance) { }

    internal HostInstallationEngine(
        IHostSystemExecutor executor,
        IBackupCryptoOperations crypto,
        IWindowsPlatformProbe platformProbe)
    {
        _executor = executor ?? throw new ArgumentNullException(nameof(executor));
        _crypto = crypto ?? throw new ArgumentNullException(nameof(crypto));
        _platformProbe = platformProbe ?? throw new ArgumentNullException(nameof(platformProbe));
    }

    public static string GetDefaultInstallDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "LeoConnect", "Host");

    public static string GetProgramDataDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "RemoteDesktop");

    public static bool IsElevatedAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static string NormalizeServiceAccount(string? serviceAccount)
    {
        if (string.IsNullOrWhiteSpace(serviceAccount))
            return DefaultServiceAccount;

        var trimmed = serviceAccount.Trim();
        if (trimmed.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals(@"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase))
        {
            return DefaultServiceAccount;
        }

        if (trimmed.Equals("LocalService", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals(LocalServiceAccount, StringComparison.OrdinalIgnoreCase))
        {
            return LocalServiceAccount;
        }

        return trimmed;
    }

    public static bool IsSupportedServiceAccount(string? serviceAccount)
    {
        var normalized = NormalizeServiceAccount(serviceAccount);
        return normalized == DefaultServiceAccount || normalized == LocalServiceAccount;
    }

    public static bool RequiresLogonScheduledTask(string? serviceAccount) =>
        NormalizeServiceAccount(serviceAccount) != DefaultServiceAccount;

    public static void ValidateInstallOptions(InstallOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.InstallDirectory))
            throw new ArgumentException("InstallDirectory is required.", nameof(options));
        if (string.IsNullOrWhiteSpace(options.PayloadDirectory))
            throw new ArgumentException("PayloadDirectory is required.", nameof(options));
    }

    public static string BuildCreateServiceArguments(string serviceExePath, string? serviceAccount = null)
    {
        var fullExe = ValidateServiceBinaryPath(serviceExePath);
        var account = NormalizeServiceAccount(serviceAccount);
        return $"create {ServiceName} binPath= \"\\\"{fullExe}\\\"\" start= auto obj= \"{account}\" depend= {ServiceDependencies} DisplayName= \"{ServiceDisplayName}\"";
    }

    public static string BuildConfigServiceArguments(string serviceExePath, string? serviceAccount = null)
    {
        var fullExe = ValidateServiceBinaryPath(serviceExePath);
        var account = NormalizeServiceAccount(serviceAccount);
        return $"config {ServiceName} binPath= \"\\\"{fullExe}\\\"\" start= auto obj= \"{account}\" depend= {ServiceDependencies} DisplayName= \"{ServiceDisplayName}\"";
    }

    public static string BuildFailureRecoveryArguments() =>
        $"failure {ServiceName} reset= {FailureResetPeriodSeconds} actions= {FailureRecoveryActions}";

    public static bool VerifyFailureRecoveryOutput(
        string qfailureOutput,
        string qfailureFlagOutput,
        out string failureReason)
    {
        if (string.IsNullOrWhiteSpace(qfailureOutput))
        {
            failureReason = "sc.exe qfailure returned empty output.";
            return false;
        }

        if (!Regex.IsMatch(qfailureOutput, $@"\b{FailureResetPeriodSeconds}\b"))
        {
            failureReason = $"Service failure reset period {FailureResetPeriodSeconds}s was not present in sc.exe qfailure output.";
            return false;
        }

        var restartMatches = Regex.Matches(
            qfailureOutput,
            @"RESTART\b[^\r\n]*?\b(\d+)\b",
            RegexOptions.IgnoreCase);
        var parsedDelays = restartMatches
            .Select(m => int.TryParse(m.Groups[1].Value, out var ms) ? ms : -1)
            .ToArray();

        if (parsedDelays.Length < ExpectedRestartDelaysMs.Length
            || !ExpectedRestartDelaysMs.SequenceEqual(parsedDelays.Take(ExpectedRestartDelaysMs.Length)))
        {
            failureReason =
                $"Expected sequential RESTART recovery delays [{string.Join(", ", ExpectedRestartDelaysMs)}] ms, " +
                $"observed [{string.Join(", ", parsedDelays)}].";
            return false;
        }

        if (string.IsNullOrWhiteSpace(qfailureFlagOutput)
            || !Regex.IsMatch(qfailureFlagOutput, @":\s*(1|true)\b", RegexOptions.IgnoreCase))
        {
            failureReason = "Service non-crash failure actions flag (failureflag = 1) was not enabled in sc.exe qfailureflag output.";
            return false;
        }

        failureReason = string.Empty;
        return true;
    }

    public static string BuildInteractiveAgentTaskXml(string agentExePath)
    {
        var fullAgentPath = ValidateServiceBinaryPath(agentExePath);
        var agentDir = Path.GetDirectoryName(fullAgentPath) ?? GetDefaultInstallDirectory();
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

        var doc = new XDocument(
            new XDeclaration("1.0", "utf-16", null),
            new XElement(ns + "Task",
                new XAttribute("version", "1.2"),
                new XElement(ns + "RegistrationInfo",
                    new XElement(ns + "Description", "Launches RemoteDesktop Interactive Desktop Agent inside the logged-in user's desktop session at least privilege.")),
                new XElement(ns + "Triggers",
                    new XElement(ns + "LogonTrigger",
                        new XElement(ns + "Enabled", "true"))),
                new XElement(ns + "Principals",
                    new XElement(ns + "Principal",
                        new XAttribute("id", "Author"),
                        new XElement(ns + "GroupId", InteractiveUsersGroupSid),
                        new XElement(ns + "RunLevel", "LeastPrivilege"))),
                new XElement(ns + "Settings",
                    new XElement(ns + "MultipleInstancesPolicy", "IgnoreNew"),
                    new XElement(ns + "DisallowStartIfOnBatteries", "false"),
                    new XElement(ns + "StopIfGoingOnBatteries", "false"),
                    new XElement(ns + "AllowHardTerminate", "true"),
                    new XElement(ns + "StartWhenAvailable", "true"),
                    new XElement(ns + "RunOnlyIfNetworkAvailable", "false"),
                    new XElement(ns + "AllowStartOnDemand", "true"),
                    new XElement(ns + "Enabled", "true"),
                    new XElement(ns + "Hidden", "false"),
                    new XElement(ns + "ExecutionTimeLimit", "PT0S")),
                new XElement(ns + "Actions",
                    new XAttribute("Context", "Author"),
                    new XElement(ns + "Exec",
                        new XElement(ns + "Command", fullAgentPath),
                        new XElement(ns + "WorkingDirectory", agentDir)))));

        using var writer = new StringWriter();
        doc.Save(writer);
        return writer.ToString();
    }

    public static bool VerifyInteractiveAgentTaskXml(
        string taskXml,
        string expectedAgentExePath,
        out string failureReason)
    {
        if (string.IsNullOrWhiteSpace(taskXml))
        {
            failureReason = "Scheduled task XML query returned empty output.";
            return false;
        }

        XDocument doc;
        try
        {
            doc = XDocument.Parse(taskXml);
        }
        catch (Exception ex)
        {
            failureReason = $"Scheduled task XML could not be parsed: {ex.Message}";
            return false;
        }

        XElement? ElementByLocalName(XContainer parent, string localName) =>
            parent.Descendants().FirstOrDefault(e => string.Equals(e.Name.LocalName, localName, StringComparison.OrdinalIgnoreCase));

        var settings = ElementByLocalName(doc, "Settings");
        var taskEnabled = settings is null ? null : ElementByLocalName(settings, "Enabled")?.Value;
        if (string.Equals(taskEnabled?.Trim(), "false", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = "Scheduled task is disabled.";
            return false;
        }

        var logonTrigger = ElementByLocalName(doc, "LogonTrigger");
        if (logonTrigger is null)
        {
            failureReason = "Scheduled task does not define a LogonTrigger.";
            return false;
        }

        var triggerEnabled = ElementByLocalName(logonTrigger, "Enabled")?.Value;
        if (string.Equals(triggerEnabled?.Trim(), "false", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = "Scheduled task LogonTrigger is disabled.";
            return false;
        }

        var principal = ElementByLocalName(doc, "Principal");
        if (principal is null)
        {
            failureReason = "Scheduled task does not specify a security Principal.";
            return false;
        }

        var runLevel = ElementByLocalName(principal, "RunLevel")?.Value?.Trim();
        if (!string.IsNullOrWhiteSpace(runLevel) && !string.Equals(runLevel, "LeastPrivilege", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = $"Scheduled task RunLevel must be LeastPrivilege, observed '{runLevel}'.";
            return false;
        }

        var groupId = ElementByLocalName(principal, "GroupId")?.Value?.Trim();
        var userId = ElementByLocalName(principal, "UserId")?.Value?.Trim();
        var principalIdentity = !string.IsNullOrWhiteSpace(groupId) ? groupId : userId;
        if (string.IsNullOrWhiteSpace(principalIdentity))
        {
            failureReason = "Scheduled task principal must define an interactive execution identity.";
            return false;
        }

        if (principalIdentity.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase)
            || principalIdentity.Contains("SYSTEM", StringComparison.OrdinalIgnoreCase)
            || principalIdentity.Equals("S-1-5-19", StringComparison.OrdinalIgnoreCase)
            || principalIdentity.Contains("LocalService", StringComparison.OrdinalIgnoreCase)
            || principalIdentity.Equals("S-1-5-20", StringComparison.OrdinalIgnoreCase)
            || principalIdentity.Contains("NetworkService", StringComparison.OrdinalIgnoreCase)
            || principalIdentity.Equals("S-1-5-32-544", StringComparison.OrdinalIgnoreCase)
            || principalIdentity.Contains("Administrators", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = $"Scheduled task principal '{principalIdentity}' grants excessive service/admin privilege instead of an interactive user session.";
            return false;
        }

        if (!string.Equals(groupId, InteractiveUsersGroupSid, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(groupId, @"BUILTIN\Users", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = $"Scheduled task must run under interactive Users group ({InteractiveUsersGroupSid}), observed '{principalIdentity}'.";
            return false;
        }

        var exec = ElementByLocalName(doc, "Exec");
        var command = exec is null ? null : ElementByLocalName(exec, "Command")?.Value?.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(command))
        {
            failureReason = "Scheduled task Exec Command is missing.";
            return false;
        }

        var normalizedExpected = Path.GetFullPath(expectedAgentExePath);
        var normalizedCommand = Path.GetFullPath(command);
        if (!string.Equals(normalizedCommand, normalizedExpected, StringComparison.OrdinalIgnoreCase))
        {
            failureReason = $"Scheduled task Command '{normalizedCommand}' does not match expected agent '{normalizedExpected}'.";
            return false;
        }

        failureReason = string.Empty;
        return true;
    }

    public static bool AreEquivalentInstallDirectories(string pathA, string pathB)
    {
        var normalizedA = Path.TrimEndingDirectorySeparator(Path.GetFullPath(pathA));
        var normalizedB = Path.TrimEndingDirectorySeparator(Path.GetFullPath(pathB));
        return string.Equals(normalizedA, normalizedB, StringComparison.OrdinalIgnoreCase);
    }

    public static bool VerifyScheduledTaskXmlStructure(string taskXml, out string failureReason)
    {
        if (string.IsNullOrWhiteSpace(taskXml))
        {
            failureReason = "Scheduled task XML is empty.";
            return false;
        }

        XDocument doc;
        try
        {
            doc = XDocument.Parse(taskXml);
        }
        catch (Exception ex)
        {
            failureReason = $"Scheduled task XML is malformed: {ex.Message}";
            return false;
        }

        if (doc.Root is null || !string.Equals(doc.Root.Name.LocalName, "Task", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = "Scheduled task XML root element must be <Task>.";
            return false;
        }

        XElement? ElementByLocalName(XContainer parent, string localName) =>
            parent.Descendants().FirstOrDefault(e => string.Equals(e.Name.LocalName, localName, StringComparison.OrdinalIgnoreCase));

        if (ElementByLocalName(doc, "Triggers") is null)
        {
            failureReason = "Scheduled task XML is missing <Triggers>.";
            return false;
        }

        if (ElementByLocalName(doc, "Principals") is null)
        {
            failureReason = "Scheduled task XML is missing <Principals>.";
            return false;
        }

        var exec = ElementByLocalName(doc, "Exec");
        var command = exec is null ? null : ElementByLocalName(exec, "Command")?.Value?.Trim();
        if (string.IsNullOrWhiteSpace(command))
        {
            failureReason = "Scheduled task XML is missing an <Actions>/<Exec>/<Command> target.";
            return false;
        }

        failureReason = string.Empty;
        return true;
    }

    private enum ScheduledTaskQueryClassification
    {
        ExistsAndValid = 0,
        GenuineNotFound = 1,
        AccessDenied = 2,
        QueryFailedOrInvalid = 3
    }

    public static bool VerifyPreviousInstallationFilesExist(
        string previousServiceExePath,
        string previousInstallDir,
        out string failureReason)
    {
        if (string.IsNullOrWhiteSpace(previousInstallDir) || !Directory.Exists(previousInstallDir))
        {
            failureReason = $"Previous installation directory does not exist: '{previousInstallDir}'.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(previousServiceExePath) || !File.Exists(previousServiceExePath))
        {
            failureReason = $"Previous Windows Service executable from SCM is missing: '{previousServiceExePath}'.";
            return false;
        }

        var expectedServiceExe = ResolveHostExePath(previousInstallDir, ServiceExecutableName, LegacyServiceExecutableName);
        if (!File.Exists(expectedServiceExe))
        {
            failureReason = $"Previous Host Service executable is missing from '{previousInstallDir}': '{expectedServiceExe}'.";
            return false;
        }

        var expectedAgentExe = ResolveHostExePath(previousInstallDir, AgentExecutableName, LegacyAgentExecutableName);
        if (!File.Exists(expectedAgentExe))
        {
            failureReason = $"Previous Interactive Agent executable is missing from '{previousInstallDir}': '{expectedAgentExe}'.";
            return false;
        }

        failureReason = string.Empty;
        return true;
    }

    public static string GetManifestPathForBackup(string backupDir)
    {
        var trimmed = Path.TrimEndingDirectorySeparator(Path.GetFullPath(backupDir));
        return $"{trimmed}.manifest.json";
    }

    public static bool VerifyBackupDirectoryComplete(
        string sourceInstallDir,
        string backupDir,
        out string failureReason) =>
        string.IsNullOrWhiteSpace(sourceInstallDir)
            ? VerifyRecoveryBackupIntegrity(backupDir, expectedRecord: null, out failureReason)
            : VerifyBackupDirectoryAgainstSourceCore(sourceInstallDir, backupDir, out _, out failureReason);

    internal static bool VerifyRecoveryBackupIntegrity(
        string backupDir,
        VerifiedUpgradeBackupRecord? expectedRecord,
        out string failureReason)
    {
        if (expectedRecord is not null && expectedRecord.IsDisposed)
        {
            failureReason = "Recovery backup HMAC key lease has already been disposed.";
            return false;
        }

        return VerifyRecoveryBackupIntegrityCore(
            backupDir,
            expectedRecord?.ManifestPath,
            expectedRecord?.ExpectedPayloadSha256,
            expectedRecord?.BorrowHmacKey(),
            out failureReason);
    }

    private static bool VerifyRecoveryBackupIntegrityCore(
        string backupDir,
        string? manifestPathOverride,
        byte[]? expectedPayloadSha256,
        byte[]? inMemoryHmacKey,
        out string failureReason)
    {
        if (!TryValidateRequiredBackupBinaries(backupDir, out failureReason))
            return false;

        try
        {
            var fullBackupDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(backupDir));
            var backupRootWithSep = fullBackupDir.EndsWith(Path.DirectorySeparatorChar)
                ? fullBackupDir
                : fullBackupDir + Path.DirectorySeparatorChar;
            var expectedBackupId = Path.GetFileName(fullBackupDir);
            var manifestPath = manifestPathOverride ?? GetManifestPathForBackup(fullBackupDir);

            if (!File.Exists(manifestPath))
            {
                failureReason = $"Recovery backup manifest is missing: '{manifestPath}'.";
                return false;
            }

            string manifestText;
            using (var manifestStream = new FileStream(manifestPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var reader = new StreamReader(manifestStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
            {
                manifestText = reader.ReadToEnd();
            }

            var envelope = JsonSerializer.Deserialize<SealedBackupManifestEnvelope>(manifestText, ManifestJsonOptions);
            if (envelope is null
                || string.IsNullOrWhiteSpace(envelope.PayloadJson)
                || string.IsNullOrWhiteSpace(envelope.HmacSha256Hex)
                || string.IsNullOrWhiteSpace(envelope.ProtectedHmacKeyBase64)
                || string.IsNullOrWhiteSpace(envelope.ProtectionScope))
            {
                failureReason = "Recovery backup manifest envelope is missing required integrity fields.";
                return false;
            }

            DataProtectionScope scope;
            if (string.Equals(envelope.ProtectionScope, nameof(DataProtectionScope.LocalMachine), StringComparison.Ordinal))
                scope = DataProtectionScope.LocalMachine;
            else if (string.Equals(envelope.ProtectionScope, nameof(DataProtectionScope.CurrentUser), StringComparison.Ordinal))
                scope = DataProtectionScope.CurrentUser;
            else
            {
                failureReason = $"Recovery backup manifest uses unsupported DPAPI scope '{envelope.ProtectionScope}'.";
                return false;
            }

            var actualHmacBytes = Convert.FromHexString(envelope.HmacSha256Hex);
            if (actualHmacBytes.Length != SHA256.HashSizeInBytes)
            {
                failureReason = "Recovery backup manifest HMAC has an invalid length.";
                return false;
            }

            var payloadBytes = Encoding.UTF8.GetBytes(envelope.PayloadJson);
            var protectedKeyBytes = Convert.FromBase64String(envelope.ProtectedHmacKeyBase64);
            var unprotectedKey = ProtectedData.Unprotect(protectedKeyBytes, ManifestDpapiEntropy, scope);
            try
            {
                var expectedDpapiHmac = ComputeManifestHmac(unprotectedKey, payloadBytes);
                if (!CryptographicOperations.FixedTimeEquals(expectedDpapiHmac, actualHmacBytes))
                {
                    failureReason = "Recovery backup manifest cryptographic HMAC verification failed (manifest may have been modified).";
                    return false;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(unprotectedKey);
            }

            if (expectedPayloadSha256 is not null && inMemoryHmacKey is not null)
            {
                var actualPayloadSha256 = SHA256.HashData(payloadBytes);
                var expectedInMemoryHmac = ComputeManifestHmac(inMemoryHmacKey, payloadBytes);
                if (!CryptographicOperations.FixedTimeEquals(actualPayloadSha256, expectedPayloadSha256)
                    || !CryptographicOperations.FixedTimeEquals(expectedInMemoryHmac, actualHmacBytes))
                {
                    failureReason = "Recovery backup manifest does not match the pre-upgrade cryptographic snapshot (manifest was modified).";
                    return false;
                }
            }

            var payload = JsonSerializer.Deserialize<BackupManifestPayload>(envelope.PayloadJson, ManifestJsonOptions);
            if (payload is null || payload.Version != 1 || payload.Files is null || payload.Files.Count == 0)
            {
                failureReason = "Recovery backup manifest payload is malformed or empty.";
                return false;
            }

            if (!string.Equals(payload.BackupId, expectedBackupId, StringComparison.OrdinalIgnoreCase))
            {
                failureReason = $"Recovery backup manifest directory binding mismatch (expected '{expectedBackupId}', found '{payload.BackupId}').";
                return false;
            }

            var manifestEntries = new Dictionary<string, BackupManifestFileEntry>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in payload.Files)
            {
                if (string.IsNullOrWhiteSpace(entry.RelativePath) || Path.IsPathRooted(entry.RelativePath))
                {
                    failureReason = $"Recovery backup manifest contains invalid relative path '{entry.RelativePath}'.";
                    return false;
                }

                var candidateFullPath = Path.GetFullPath(Path.Combine(fullBackupDir, entry.RelativePath));
                if (!candidateFullPath.StartsWith(backupRootWithSep, StringComparison.OrdinalIgnoreCase))
                {
                    failureReason = $"Recovery backup manifest contains path traversal outside backup directory: '{entry.RelativePath}'.";
                    return false;
                }

                if (!manifestEntries.TryAdd(entry.RelativePath, entry))
                {
                    failureReason = $"Recovery backup manifest contains duplicate file entry '{entry.RelativePath}'.";
                    return false;
                }
            }

            if (!ContainsEitherKey(manifestEntries, ServiceExecutableName, LegacyServiceExecutableName)
                || !ContainsEitherKey(manifestEntries, AgentExecutableName, LegacyAgentExecutableName))
            {
                failureReason = "Recovery backup manifest is missing required Host executable entries.";
                return false;
            }

            var actualBackupFiles = EnumerateRelativeFiles(fullBackupDir);
            foreach (var extraRelPath in actualBackupFiles.Keys)
            {
                if (!manifestEntries.ContainsKey(extraRelPath))
                {
                    failureReason = $"Recovery backup contains unexpected file '{extraRelPath}' not present in verified manifest.";
                    return false;
                }
            }

            foreach (var entry in manifestEntries.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase).Select(k => k.Value))
            {
                if (!actualBackupFiles.TryGetValue(entry.RelativePath, out var backedUpFile) || !File.Exists(backedUpFile))
                {
                    failureReason = $"Recovery backup is incomplete; missing file '{entry.RelativePath}'.";
                    return false;
                }

                var dstLength = new FileInfo(backedUpFile).Length;
                if (dstLength != entry.Length)
                {
                    failureReason = $"Recovery backup length verification failed for '{entry.RelativePath}' (expected {entry.Length} bytes, found {dstLength} bytes).";
                    return false;
                }

                var expectedSha256 = Convert.FromHexString(entry.Sha256Hex);
                if (expectedSha256.Length != SHA256.HashSizeInBytes)
                {
                    failureReason = $"Recovery backup manifest contains invalid SHA-256 digest length for '{entry.RelativePath}'.";
                    return false;
                }

                var actualSha256 = ComputeFileSha256(backedUpFile);
                if (!CryptographicOperations.FixedTimeEquals(expectedSha256, actualSha256))
                {
                    failureReason = $"Recovery backup SHA-256 integrity verification failed for '{entry.RelativePath}' (expected {entry.Sha256Hex}, found {Convert.ToHexString(actualSha256)}).";
                    return false;
                }
            }

            failureReason = string.Empty;
            return true;
        }
        catch (Exception ex) when (
            ex is IOException
            or UnauthorizedAccessException
            or SecurityException
            or CryptographicException
            or JsonException
            or FormatException)
        {
            failureReason = $"Recovery backup integrity verification failed closed: {ex.Message}";
            return false;
        }
    }

    private static bool VerifyBackupDirectoryAgainstSourceCore(
        string sourceInstallDir,
        string backupDir,
        out List<BackupManifestFileEntry> verifiedEntries,
        out string failureReason)
    {
        verifiedEntries = [];

        if (string.IsNullOrWhiteSpace(sourceInstallDir) || !Directory.Exists(sourceInstallDir))
        {
            failureReason = $"Source installation directory does not exist: '{sourceInstallDir}'.";
            return false;
        }

        if (!TryValidateRequiredBackupBinaries(backupDir, out failureReason))
            return false;

        try
        {
            var sourceFiles = EnumerateRelativeFiles(sourceInstallDir);
            var backupFiles = EnumerateRelativeFiles(backupDir);

            if (!ContainsEitherKey(sourceFiles, ServiceExecutableName, LegacyServiceExecutableName)
                || !ContainsEitherKey(sourceFiles, AgentExecutableName, LegacyAgentExecutableName))
            {
                failureReason = $"Source installation directory '{sourceInstallDir}' is missing required Host executables.";
                return false;
            }

            foreach (var extraRelPath in backupFiles.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
            {
                if (!sourceFiles.ContainsKey(extraRelPath))
                {
                    failureReason = $"Backup contains unexpected file '{extraRelPath}' not present in source installation.";
                    return false;
                }
            }

            foreach (var (relPath, sourceFile) in sourceFiles.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            {
                if (!backupFiles.TryGetValue(relPath, out var backedUpFile) || !File.Exists(backedUpFile))
                {
                    failureReason = $"Backup is incomplete; missing file '{relPath}'.";
                    return false;
                }

                var srcLength = new FileInfo(sourceFile).Length;
                var dstLength = new FileInfo(backedUpFile).Length;
                if (srcLength != dstLength)
                {
                    failureReason = $"Backup verification failed for '{relPath}' (expected {srcLength} bytes, found {dstLength} bytes).";
                    return false;
                }

                var srcHash = ComputeFileSha256(sourceFile);
                var dstHash = ComputeFileSha256(backedUpFile);
                if (!CryptographicOperations.FixedTimeEquals(srcHash, dstHash))
                {
                    failureReason = $"Backup SHA-256 verification failed for '{relPath}' (expected {Convert.ToHexString(srcHash)}, found {Convert.ToHexString(dstHash)}).";
                    return false;
                }

                verifiedEntries.Add(new BackupManifestFileEntry(relPath, srcLength, Convert.ToHexString(dstHash)));
            }

            failureReason = string.Empty;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or CryptographicException)
        {
            verifiedEntries.Clear();
            failureReason = $"Backup verification failed closed on inaccessible or unreadable file: {ex.Message}";
            return false;
        }
    }

    private static bool TryValidateRequiredBackupBinaries(string backupDir, out string failureReason)
    {
        if (string.IsNullOrWhiteSpace(backupDir) || !Directory.Exists(backupDir))
        {
            failureReason = $"Backup directory does not exist: '{backupDir}'.";
            return false;
        }

        try
        {
            var requiredService = ResolveHostExePath(backupDir, ServiceExecutableName, LegacyServiceExecutableName);
            if (!File.Exists(requiredService) || new FileInfo(requiredService).Length == 0)
            {
                failureReason = $"Backup is missing or has empty required Host Service binary: '{requiredService}'.";
                return false;
            }

            var requiredAgent = ResolveHostExePath(backupDir, AgentExecutableName, LegacyAgentExecutableName);
            if (!File.Exists(requiredAgent) || new FileInfo(requiredAgent).Length == 0)
            {
                failureReason = $"Backup is missing or has empty required Interactive Agent binary: '{requiredAgent}'.";
                return false;
            }

            failureReason = string.Empty;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            failureReason = $"Backup validation failed closed: {ex.Message}";
            return false;
        }
    }

    private static Dictionary<string, string> EnumerateRelativeFiles(string rootDir)
    {
        var fullRoot = Path.GetFullPath(rootDir);
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var filePath in Directory.EnumerateFiles(fullRoot, "*", SearchOption.AllDirectories))
        {
            var relPath = Path.GetRelativePath(fullRoot, filePath);
            map.Add(relPath, filePath);
        }
        return map;
    }

    private static byte[] ComputeFileSha256(string filePath)
    {
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(stream);
    }

    private static byte[] ComputeManifestHmac(byte[] key, byte[] payloadBytes)
    {
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(payloadBytes);
    }

    internal interface IBackupCryptoOperations
    {
        OwnedBackupHmacKey CreateHmacKey();
        string SerializeManifestPayload(BackupManifestPayload payload);
        byte[] ProtectHmacKey(byte[] keyBytes, byte[] entropy, DataProtectionScope scope);
        string SerializeManifestEnvelope(SealedBackupManifestEnvelope envelope);
        void WriteManifestFile(string manifestPath, string content);
    }

    private sealed class DefaultBackupCryptoOperations : IBackupCryptoOperations
    {
        public static readonly DefaultBackupCryptoOperations Instance = new();

        public OwnedBackupHmacKey CreateHmacKey() => new(RandomNumberGenerator.GetBytes(32));

        public string SerializeManifestPayload(BackupManifestPayload payload) =>
            JsonSerializer.Serialize(payload, ManifestJsonOptions);

        public byte[] ProtectHmacKey(byte[] keyBytes, byte[] entropy, DataProtectionScope scope) =>
            ProtectedData.Protect(keyBytes, entropy, scope);

        public string SerializeManifestEnvelope(SealedBackupManifestEnvelope envelope) =>
            JsonSerializer.Serialize(envelope, ManifestJsonOptions);

        public void WriteManifestFile(string manifestPath, string content) =>
            File.WriteAllText(manifestPath, content, Encoding.UTF8);
    }

    internal sealed class OwnedBackupHmacKey : IDisposable
    {
        private byte[]? _keyBytes;
        private readonly Action? _onZeroed;
        private bool _transferred;
        private bool _disposed;

        public OwnedBackupHmacKey(byte[] keyBytes, Action? onZeroed = null)
        {
            ArgumentNullException.ThrowIfNull(keyBytes);
            _keyBytes = keyBytes;
            _onZeroed = onZeroed;
        }

        public bool IsTransferred => Volatile.Read(ref _transferred);
        public bool IsDisposed => Volatile.Read(ref _disposed);

        public byte[] BorrowKeyBytes()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_transferred || _keyBytes is null)
                throw new InvalidOperationException("HMAC key ownership has already been transferred.");
            return _keyBytes;
        }

        public OwnedBackupHmacKey TransferOwnership()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_transferred || _keyBytes is null)
                throw new InvalidOperationException("HMAC key ownership has already been transferred.");

            var moved = _keyBytes;
            _keyBytes = null;
            _transferred = true;
            return new OwnedBackupHmacKey(moved, _onZeroed);
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            if (_transferred || _keyBytes is null)
                return;

            CryptographicOperations.ZeroMemory(_keyBytes);
            _keyBytes = null;
            _onZeroed?.Invoke();
        }
    }

    internal sealed record BackupManifestFileEntry(string RelativePath, long Length, string Sha256Hex);

    internal sealed record BackupManifestPayload(
        int Version,
        string BackupId,
        DateTimeOffset CreatedAtUtc,
        IReadOnlyList<BackupManifestFileEntry> Files);

    internal sealed record SealedBackupManifestEnvelope(
        string PayloadJson,
        string HmacSha256Hex,
        string ProtectedHmacKeyBase64,
        string ProtectionScope);

    internal sealed class VerifiedUpgradeBackupRecord : IDisposable
    {
        private readonly OwnedBackupHmacKey _hmacKeyLease;

        private VerifiedUpgradeBackupRecord(
            string backupDirectory,
            string manifestPath,
            byte[] expectedPayloadSha256,
            OwnedBackupHmacKey hmacKeyLease)
        {
            BackupDirectory = backupDirectory;
            ManifestPath = manifestPath;
            ExpectedPayloadSha256 = expectedPayloadSha256;
            _hmacKeyLease = hmacKeyLease;
        }

        public string BackupDirectory { get; }
        public string ManifestPath { get; }
        public byte[] ExpectedPayloadSha256 { get; }
        public bool IsDisposed => _hmacKeyLease.IsDisposed;

        public static VerifiedUpgradeBackupRecord CreateWithOwnershipTransfer(
            string backupDirectory,
            string manifestPath,
            byte[] expectedPayloadSha256,
            OwnedBackupHmacKey sourceLease)
        {
            var movedLease = sourceLease.TransferOwnership();
            try
            {
                return new VerifiedUpgradeBackupRecord(backupDirectory, manifestPath, expectedPayloadSha256, movedLease);
            }
            catch
            {
                movedLease.Dispose();
                throw;
            }
        }

        public byte[] BorrowHmacKey() => _hmacKeyLease.BorrowKeyBytes();

        public void Dispose() => _hmacKeyLease.Dispose();
    }

    private sealed record PreUpgradeSnapshot(
        string PreviousServiceAccount,
        string PreviousServiceExePath,
        string PreviousInstallDir,
        bool PreviousTaskExisted,
        string? PreviousTaskXml);

    private static ScheduledTaskQueryClassification ClassifyScheduledTaskQueryResult(
        int exitCode,
        string stdOut,
        string stdErr,
        out string diagnostic)
    {
        if (exitCode == 0)
        {
            if (!VerifyScheduledTaskXmlStructure(stdOut, out var xmlError))
            {
                diagnostic = $"Existing scheduled task '{ScheduledTaskName}' returned invalid or empty XML: {xmlError}";
                return ScheduledTaskQueryClassification.QueryFailedOrInvalid;
            }

            diagnostic = string.Empty;
            return ScheduledTaskQueryClassification.ExistsAndValid;
        }

        var combined = $"{stdErr}\n{stdOut}".Trim();
        if (string.IsNullOrWhiteSpace(combined))
        {
            diagnostic = $"schtasks.exe /Query failed with exit code {exitCode} and no diagnostic output.";
            return ScheduledTaskQueryClassification.QueryFailedOrInvalid;
        }

        if (combined.Contains("access is denied", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("access denied", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("0x80070005", StringComparison.OrdinalIgnoreCase))
        {
            diagnostic = $"Access denied while querying scheduled task '{ScheduledTaskName}': {combined}";
            return ScheduledTaskQueryClassification.AccessDenied;
        }

        var isGenuineNotFound =
            combined.Contains("the system cannot find the file specified", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("the system cannot find the path specified", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
            || string.Equals(combined.Trim(), "Not found", StringComparison.OrdinalIgnoreCase);

        if (isGenuineNotFound)
        {
            diagnostic = string.Empty;
            return ScheduledTaskQueryClassification.GenuineNotFound;
        }

        diagnostic = $"Unexpected failure querying scheduled task '{ScheduledTaskName}' (exit code {exitCode}): {combined}";
        return ScheduledTaskQueryClassification.QueryFailedOrInvalid;
    }

    private static string? ParseServiceStartNameFromQc(string qcOutput)
    {
        if (string.IsNullOrWhiteSpace(qcOutput))
            return null;

        var match = Regex.Match(qcOutput, @"^\s*SERVICE_START_NAME\s*:\s*([^\r\n]+)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        if (!match.Success)
            return null;

        var raw = match.Groups[1].Value.Trim();
        return string.IsNullOrWhiteSpace(raw) ? null : NormalizeServiceAccount(raw);
    }

    private static string? ParseServiceBinaryPathFromQc(string qcOutput)
    {
        if (string.IsNullOrWhiteSpace(qcOutput))
            return null;

        var match = Regex.Match(qcOutput, @"^\s*BINARY_PATH_NAME\s*:\s*([^\r\n]+)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        if (!match.Success)
            return null;

        var raw = match.Groups[1].Value.Trim();
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        string candidateExe;
        if (raw.StartsWith('"'))
        {
            var closingQuote = raw.IndexOf('"', 1);
            if (closingQuote <= 1)
                return null;
            candidateExe = raw[1..closingQuote].Trim();
        }
        else
        {
            var exeIdx = raw.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx <= 0)
                return null;
            candidateExe = raw[..(exeIdx + 4)].Trim();
        }

        if (!candidateExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            || !Path.IsPathFullyQualified(candidateExe))
        {
            return null;
        }

        try
        {
            var fullExePath = Path.GetFullPath(candidateExe);
            var parentDir = Path.GetDirectoryName(fullExePath);
            return string.IsNullOrWhiteSpace(parentDir) ? null : fullExePath;
        }
        catch
        {
            return null;
        }
    }

    private static string ValidateServiceBinaryPath(string serviceExePath)
    {
        if (string.IsNullOrWhiteSpace(serviceExePath))
            throw new ArgumentException("Service executable path cannot be empty.", nameof(serviceExePath));

        return Path.GetFullPath(serviceExePath);
    }

    private static bool ServiceExists(string serviceName) =>
        ServiceController.GetServices().Any(s => s.ServiceName.Equals(serviceName, StringComparison.OrdinalIgnoreCase));

    public static bool CanControlServiceWithoutElevation() =>
        ServiceExists(ServiceName) && ServiceSecurityHelper.CanCurrentUserControlService(
            ServiceName,
            ServiceSecurityHelper.ServiceStart | ServiceSecurityHelper.ServiceStop | ServiceSecurityHelper.ServiceQueryStatus,
            out _);

    public static bool CanUpgradeWithoutElevation(InstallOptions? options)
    {
        if (options is null || !ServiceExists(ServiceName))
            return false;

        var installDir = Path.GetFullPath(options.InstallDirectory);
        var hasExplicitEnrolSource = !string.IsNullOrWhiteSpace(options.BootstrapFilePath)
            || (!string.IsNullOrWhiteSpace(options.ServerUrl) && !string.IsNullOrWhiteSpace(options.EnrolmentToken));
        if (hasExplicitEnrolSource
            || !string.IsNullOrWhiteSpace(options.ServiceAccount)
            || !string.IsNullOrEmpty(options.ServicePassword)
            || !string.IsNullOrWhiteSpace(options.ManagementAccount))
        {
            return false;
        }

        return ServiceSecurityHelper.HasWriteAccessToDirectory(installDir)
            && CanControlServiceWithoutElevation();
    }

    public static bool TryValidateInstallPreconditions(
        InstallOptions options,
        bool isElevated,
        out int failureExitCode,
        out string? failureMessage) =>
        TryValidateInstallPreconditionsInternal(
            options,
            isElevated,
            GetProgramDataDirectory(),
            ServiceExists(ServiceName),
            LiveWindowsPlatformProbe.Instance,
            out failureExitCode,
            out failureMessage);

    internal static bool TryValidateInstallPreconditions(
        InstallOptions options,
        bool isElevated,
        IWindowsPlatformProbe platformProbe,
        out int failureExitCode,
        out string? failureMessage) =>
        TryValidateInstallPreconditionsInternal(
            options,
            isElevated,
            GetProgramDataDirectory(),
            ServiceExists(ServiceName),
            platformProbe,
            out failureExitCode,
            out failureMessage);

    private static bool TryValidateInstallPreconditionsInternal(
        InstallOptions options,
        bool isElevated,
        string programDataDir,
        bool serviceExists,
        IWindowsPlatformProbe platformProbe,
        out int failureExitCode,
        out string? failureMessage)
    {
        ValidateInstallOptions(options);

        var assessment = WindowsPlatformCompatibility.Assess(platformProbe);
        if (!assessment.IsPackageCompatible)
        {
            failureExitCode = 2;
            failureMessage = assessment.BlockReason ?? $"Unsupported Windows platform: {assessment.SummaryLine}";
            return false;
        }

        if (!IsSupportedServiceAccount(options.ServiceAccount))
        {
            failureExitCode = 2;
            failureMessage =
                $"Unsupported service account '{options.ServiceAccount?.Trim()}'. Stage 2A.3 supports only '{DefaultServiceAccount}' (default) and '{LocalServiceAccount}' so upgrades and rollback never depend on stored service passwords.";
            return false;
        }

        var payloadDir = Path.GetFullPath(options.PayloadDirectory);

        if (!Directory.Exists(payloadDir))
        {
            failureExitCode = 2;
            failureMessage = $"Installer payload directory not found: {payloadDir}";
            return false;
        }

        var serviceExeSource = ResolveHostExePath(payloadDir, ServiceExecutableName, LegacyServiceExecutableName);
        var agentExeSource = ResolveHostExePath(payloadDir, AgentExecutableName, LegacyAgentExecutableName);
        if (!File.Exists(serviceExeSource) || !File.Exists(agentExeSource))
        {
            failureExitCode = 2;
            failureMessage = $"Payload directory '{payloadDir}' must contain {ServiceExecutableName} and {AgentExecutableName}.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(options.BootstrapFilePath) && !File.Exists(options.BootstrapFilePath))
        {
            failureExitCode = 2;
            failureMessage = $"Enrolment bootstrap file not found: '{options.BootstrapFilePath}'.";
            return false;
        }

        var existingConfigPath = Path.Combine(programDataDir, "HostSecrets", "device-config.json");
        var legacyConfigPathPre = Path.Combine(programDataDir, "device-config.json");
        var hasExplicitEnrolSource = !string.IsNullOrWhiteSpace(options.BootstrapFilePath)
            || (!string.IsNullOrWhiteSpace(options.ServerUrl) && !string.IsNullOrWhiteSpace(options.EnrolmentToken));

        var existingUpgradeWithoutReadableSecrets = !isElevated && serviceExists;
        if (!hasExplicitEnrolSource && !existingUpgradeWithoutReadableSecrets && !File.Exists(existingConfigPath) && !File.Exists(legacyConfigPathPre))
        {
            failureExitCode = 2;
            failureMessage = "No enrolment bootstrap file or --server/--token pair was supplied and no existing enrolled device configuration was found. " +
                "Generate a device package via Backend API (POST /api/devices/enrolment-packages) or Dashboard and re-run with --bootstrap <path> or --server <url> --token <token>. Run '--help' for examples.";
            return false;
        }

        failureExitCode = 0;
        failureMessage = null;
        return true;
    }

    public async Task<int> InstallAsync(InstallOptions options, IInstallLogger log, CancellationToken ct)
    {
        ValidateInstallOptions(options);
        var platformAssessment = WindowsPlatformCompatibility.Assess(_platformProbe);
        log.Info($"Platform assessment: {platformAssessment.SummaryLine}");
        foreach (var note in platformAssessment.UnavailableFeatures)
        {
            log.Warn($"Platform compatibility note: {note}");
        }

        var isElevated = _executor.IsElevatedAdministrator();
        var serviceAlreadyExists = _executor.ServiceExists(ServiceName);
        var programDataDir = _executor.GetProgramDataDirectory();
        var installDir = Path.GetFullPath(options.InstallDirectory);

        if (!TryValidateInstallPreconditionsInternal(options, isElevated, programDataDir, serviceAlreadyExists, _platformProbe, out var preconditionExit, out var preconditionError))
        {
            log.Error(preconditionError!);
            return preconditionExit;
        }

        var hasExplicitEnrolSource = !string.IsNullOrWhiteSpace(options.BootstrapFilePath)
            || (!string.IsNullOrWhiteSpace(options.ServerUrl) && !string.IsNullOrWhiteSpace(options.EnrolmentToken));
        var canUpgradeNonElevated = !isElevated
            && serviceAlreadyExists
            && !hasExplicitEnrolSource
            && string.IsNullOrWhiteSpace(options.ServiceAccount)
            && string.IsNullOrEmpty(options.ServicePassword)
            && string.IsNullOrWhiteSpace(options.ManagementAccount)
            && _executor.HasWriteAccessToDirectory(installDir)
            && _executor.CanControlServiceWithoutElevation(ServiceName);

        if (!isElevated && !canUpgradeNonElevated)
        {
            log.Error("Administrator privileges are required to install or upgrade the RemoteDesktop Host Windows Service.");
            return 5;
        }

        var payloadDir = Path.GetFullPath(options.PayloadDirectory);
        var serviceAccount = NormalizeServiceAccount(options.ServiceAccount);
        var previousServiceAccount = DefaultServiceAccount;
        var previousInstallDir = installDir;
        var previousTaskExisted = false;
        string? previousTaskXml = null;
        var configuredServiceOrDacl = false;
        var touchedScheduledTask = false;
        var wroteUninstallEntry = false;

        if (isElevated)
        {
            if (RequiresLogonScheduledTask(serviceAccount))
            {
                log.Info($"Using configured least-privilege service account '{serviceAccount}'. Mandatory interactive logon scheduled task verification is enabled.");
            }
            else
            {
                log.Info("Using LocalSystem service identity (Session 0 WTSQueryUserToken interactive agent launch; logon scheduled task is optional).");
            }
        }
        else
        {
            log.Info("Running delegated non-elevated application upgrade (preserving existing service configuration and machine secrets).");
        }

        var isUpgrade = serviceAlreadyExists;
        var resolvedServiceSourceName = Path.GetFileName(ResolveHostExePath(payloadDir, ServiceExecutableName, LegacyServiceExecutableName));
        var resolvedAgentSourceName = Path.GetFileName(ResolveHostExePath(payloadDir, AgentExecutableName, LegacyAgentExecutableName));
        var installedServiceExe = Path.Combine(installDir, resolvedServiceSourceName);
        var installedAgentExe = Path.Combine(installDir, resolvedAgentSourceName);
        var createdNewService = false;
        var createdInstallDir = !Directory.Exists(installDir);
        string? upgradeBackupDir = null;
        VerifiedUpgradeBackupRecord? upgradeBackupRecord = null;

        try
        {
            log.Info($"Starting {(isUpgrade ? "upgrade" : "fresh installation")} to '{installDir}'...");

            if (isUpgrade)
            {
                if (isElevated)
                {
                    var snapshot = await CapturePreUpgradeSnapshotAsync(log, ct);
                    if (snapshot is null)
                        return 2;

                    if (!AreEquivalentInstallDirectories(installDir, snapshot.PreviousInstallDir))
                    {
                        log.Error(
                            $"Changing the installation directory during an upgrade is not supported in Stage 2A.3 " +
                            $"(installed: '{snapshot.PreviousInstallDir}', requested: '{installDir}'). " +
                            "Re-run targeting the existing installation directory, or uninstall cleanly before installing to a new path. " +
                            "Aborted before making any changes.");
                        return 2;
                    }

                    if (!VerifyPreviousInstallationFilesExist(snapshot.PreviousServiceExePath, snapshot.PreviousInstallDir, out var filesError))
                    {
                        log.Error($"Pre-upgrade backup validation failed: {filesError} Aborted before stopping the running service or modifying installation files.");
                        return 2;
                    }

                    previousServiceAccount = snapshot.PreviousServiceAccount;
                    previousInstallDir = snapshot.PreviousInstallDir;
                    previousTaskExisted = snapshot.PreviousTaskExisted;
                    previousTaskXml = snapshot.PreviousTaskXml;
                }
                else
                {
                    var expectedServiceExe = ResolveHostExePath(installDir, ServiceExecutableName, LegacyServiceExecutableName);
                    if (!VerifyPreviousInstallationFilesExist(expectedServiceExe, installDir, out var filesError))
                    {
                        log.Error($"Pre-upgrade backup validation failed: {filesError} Aborted before stopping the running service or modifying installation files.");
                        return 2;
                    }
                }

                await _executor.StopServiceIfRunningAsync(ServiceName, log, ct);
                _executor.TerminateRunningProcesses("LeoConnect.Host.Agent", log);
                _executor.TerminateRunningProcesses("RemoteDesktop.Host.Agent", log);
                _executor.TerminateRunningProcesses("LeoConnect.Host.Service", log);
                _executor.TerminateRunningProcesses("RemoteDesktop.Host.Service", log);

                var backupRoot = _executor.GetUpgradeBackupRootDirectory(isElevated);
                var sourceToBackup = isElevated ? previousInstallDir : installDir;
                upgradeBackupRecord = CreateVerifiedUpgradeBackup(sourceToBackup, backupRoot, isElevated, log);
                upgradeBackupDir = upgradeBackupRecord.BackupDirectory;
            }

            Directory.CreateDirectory(installDir);
            CopyDirectoryRecursive(payloadDir, installDir);
            if (isUpgrade && upgradeBackupRecord is not null)
            {
                CleanupObsoletePayloadFilesOnUpgrade(payloadDir, installDir, log);
            }

            // Copy clean base installer executable (stripping any embedded Setup payload) so Control Panel uninstall works cleanly offline.
            var currentExe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(currentExe) && File.Exists(currentExe))
            {
                var currentName = Path.GetFileName(currentExe);
                var isSelfExtractingSetup = HostSetupBundleCodec.HasEmbeddedSetupPayload(currentExe)
                    || currentName.EndsWith("-Setup.exe", StringComparison.OrdinalIgnoreCase);
                var targetInstallerName = isSelfExtractingSetup
                    ? InstallerExecutableName
                    : currentName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        && !currentName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase)
                        && !currentName.Equals("testhost.exe", StringComparison.OrdinalIgnoreCase)
                        ? currentName
                        : InstallerExecutableName;
                var targetInstaller = Path.Combine(installDir, targetInstallerName);
                if (!string.Equals(Path.GetFullPath(currentExe), Path.GetFullPath(targetInstaller), StringComparison.OrdinalIgnoreCase))
                {
                    HostSetupBundleCodec.CopyCleanBaseExecutable(currentExe, targetInstaller);
                    var srcDir = Path.GetDirectoryName(currentExe)!;
                    var srcBase = Path.GetFileNameWithoutExtension(currentExe);
                    if (!isSelfExtractingSetup)
                    {
                        foreach (var ext in new[] { ".dll", ".deps.json", ".runtimeconfig.json" })
                        {
                            var comp = Path.Combine(srcDir, srcBase + ext);
                            if (File.Exists(comp))
                                File.Copy(comp, Path.Combine(installDir, srcBase + ext), overwrite: true);
                        }
                    }
                }
            }

            if (isElevated)
            {
                var secretsDir = Path.Combine(programDataDir, "HostSecrets");
                _executor.EnsureMachineSecretsDirectory(secretsDir);
                log.Info($"Verified restricted ACLs on '{secretsDir}'.");

                var bootstrapPath = options.BootstrapFilePath;
                if (!string.IsNullOrWhiteSpace(bootstrapPath))
                {
                    log.Info($"Performing automatic device enrolment using bootstrap '{bootstrapPath}'...");
                    var enrolResult = await _executor.RunProcessAsync(
                        installedServiceExe,
                        $"enrol --bootstrap \"{bootstrapPath}\" --delete-bootstrap",
                        installDir,
                        log,
                        ct);
                    if (enrolResult.ExitCode != 0)
                        throw new InvalidOperationException($"Automatic device enrolment failed with exit code {enrolResult.ExitCode}. Bootstrap file preserved at '{bootstrapPath}'.");
                }
                else if (!string.IsNullOrWhiteSpace(options.ServerUrl) && !string.IsNullOrWhiteSpace(options.EnrolmentToken))
                {
                    log.Info($"Performing automatic device enrolment against '{options.ServerUrl}'...");
                    var enrolResult = await _executor.RunProcessAsync(
                        installedServiceExe,
                        $"enrol --server \"{options.ServerUrl}\" --token \"{options.EnrolmentToken}\"",
                        installDir,
                        log,
                        ct);
                    if (enrolResult.ExitCode != 0)
                        throw new InvalidOperationException($"Device enrolment failed with exit code {enrolResult.ExitCode}.");
                }
                else
                {
                    var configPath = Path.Combine(secretsDir, "device-config.json");
                    var legacyConfigPath = Path.Combine(programDataDir, "device-config.json");
                    if (File.Exists(legacyConfigPath) && !File.Exists(configPath))
                    {
                        File.Move(legacyConfigPath, configPath);
                        _executor.SetMachineOnlyFileAcl(configPath);
                    }

                    if (!File.Exists(configPath))
                        throw new InvalidOperationException("No enrolment bootstrap or token supplied and no prior device configuration exists.");
                    log.Info("Preserving existing enrolled device identity for upgrade.");
                }

                if (!_executor.ServiceExists(ServiceName))
                {
                    configuredServiceOrDacl = true;
                    createdNewService = true;
                    await CreateAndConfigureServiceAsync(installedServiceExe, serviceAccount, options.ServicePassword, log, ct);
                }
                else
                {
                    configuredServiceOrDacl = true;
                    log.Info($"Existing Windows Service '{ServiceName}' detected; updating configuration idempotently.");
                    await ConfigureServiceAsync(installedServiceExe, serviceAccount, options.ServicePassword, log, ct);
                }

                await ConfigureServiceSecurityDescriptorAsync(options.ManagementAccount, log, ct);
                _executor.EnsureEventLogSource(ServiceName, "Application");
                log.Info($"Verified Windows Event Log source '{ServiceName}' in 'Application' log.");
                touchedScheduledTask = await ConfigureLogonScheduledTaskAsync(installedAgentExe, serviceAccount, log, ct);
                _executor.ApplyHostBrandingAndShortcuts(installDir, payloadDir, log);
                _executor.WriteUninstallRegistryEntry(installDir, log);
                wroteUninstallEntry = true;
            }
            else
            {
                _executor.ApplyHostBrandingAndShortcuts(installDir, payloadDir, log);
            }

            await _executor.StartAndVerifyServiceAsync(ServiceName, log, ct);

            if (serviceAccount == DefaultServiceAccount && _executor.IsRunningAsLocalSystem())
            {
                _executor.TryLaunchAgentInActiveConsoleSession(installedAgentExe, out var launchDiag);
                log.Info(launchDiag);
            }

            if (!string.IsNullOrWhiteSpace(upgradeBackupDir))
            {
                CleanupUpgradeBackupAndManifest(upgradeBackupDir, upgradeBackupRecord);
                log.Info("Removed upgrade backup after verifying new service startup.");
            }

            log.Info("RemoteDesktop Unattended Host installation completed successfully.");
            return 0;
        }
        catch (Exception ex)
        {
            log.Error($"Installation failed: {ex.Message}");
            if (isUpgrade && upgradeBackupRecord is not null && !string.IsNullOrWhiteSpace(upgradeBackupDir) && Directory.Exists(upgradeBackupDir))
            {
                log.Warn("Upgrade failed; restoring previous working Host installation...");
                await RestorePreviousUpgradeAsync(
                    installDir,
                    upgradeBackupDir,
                    upgradeBackupRecord,
                    previousInstallDir,
                    previousServiceAccount,
                    reconfigureService: isElevated && configuredServiceOrDacl,
                    restoreManagementAccount: options.ManagementAccount,
                    previousTaskExisted: previousTaskExisted,
                    previousTaskXml: previousTaskXml,
                    log: log);
            }
            else if (isUpgrade)
            {
                log.Warn("Upgrade failed before installation files were modified (no complete backup promoted); preserving existing installation untouched.");
                if (_executor.ServiceExists(ServiceName))
                {
                    try
                    {
                        await _executor.StartAndVerifyServiceAsync(ServiceName, log, CancellationToken.None);
                    }
                    catch (Exception restartEx)
                    {
                        log.Warn($"Existing untouched service could not be restarted automatically: {restartEx.Message}");
                    }
                }
            }
            else if (!isUpgrade)
            {
                log.Warn("Rolling back failed fresh installation...");
                await RollbackAsync(installDir, createdInstallDir, createdNewService, touchedScheduledTask, wroteUninstallEntry, log);
            }
            return 1;
        }
        finally
        {
            upgradeBackupRecord?.Dispose();
        }
    }

    public Task<int> UninstallAsync(bool purgeData, IInstallLogger log, CancellationToken ct) =>
        UninstallAsync(purgeData, installDirectoryOverride: null, log, ct);

    public async Task<int> UninstallAsync(bool purgeData, string? installDirectoryOverride, IInstallLogger log, CancellationToken ct)
    {
        if (!_executor.IsElevatedAdministrator())
        {
            log.Error("Administrator privileges are required to uninstall the RemoteDesktop Host service.");
            return 5;
        }

        try
        {
            log.Info("Stopping RemoteDesktop Host Service and Interactive Agent...");
            await _executor.StopServiceIfRunningAsync(ServiceName, log, ct);
            _executor.TerminateRunningProcesses("LeoConnect.Host.Agent", log);
            _executor.TerminateRunningProcesses("RemoteDesktop.Host.Agent", log);
            _executor.TerminateRunningProcesses("LeoConnect.Host.Service", log);
            _executor.TerminateRunningProcesses("RemoteDesktop.Host.Service", log);

            var installDir = ResolveInstalledDirectory(installDirectoryOverride);

            if (_executor.ServiceExists(ServiceName))
            {
                var delResult = await _executor.RunProcessAsync("sc.exe", $"delete {ServiceName}", Environment.SystemDirectory, log, ct);
                if (delResult.ExitCode != 0)
                    log.Warn($"sc.exe delete returned exit code {delResult.ExitCode}.");
                else
                    log.Info($"Deleted Windows service '{ServiceName}'.");
            }
            else
            {
                log.Info($"Windows service '{ServiceName}' is already absent.");
            }

            if (await ScheduledTaskExistsInternalAsync(ScheduledTaskName, ct))
            {
                var taskDel = await _executor.RunProcessAsync("schtasks.exe", $"/Delete /TN \"{ScheduledTaskName}\" /F", Environment.SystemDirectory, log, ct);
                if (taskDel.ExitCode != 0 && await ScheduledTaskExistsInternalAsync(ScheduledTaskName, ct))
                {
                    throw new InvalidOperationException($"Failed to remove interactive logon scheduled task '{ScheduledTaskName}' (exit code {taskDel.ExitCode}).");
                }
                log.Info($"Removed interactive logon task '{ScheduledTaskName}'.");
            }
            else
            {
                log.Info($"Interactive logon task '{ScheduledTaskName}' is already absent.");
            }
            _executor.RemoveUninstallRegistryEntry(log);

            if (!string.IsNullOrWhiteSpace(installDir) && Directory.Exists(installDir))
            {
                _executor.RemoveHostBrandingShortcuts(installDir, log);
                var hasHostPayload = File.Exists(Path.Combine(installDir, ServiceExecutableName))
                    || File.Exists(Path.Combine(installDir, LegacyServiceExecutableName))
                    || File.Exists(Path.Combine(installDir, InstallerExecutableName))
                    || File.Exists(Path.Combine(installDir, LegacyInstallerExecutableName));
                if (hasHostPayload)
                {
                    try
                    {
                        Directory.Delete(installDir, recursive: true);
                        log.Info($"Removed installation directory '{installDir}'.");
                    }
                    catch (Exception ex)
                    {
                        log.Warn($"Some files in '{installDir}' could not be removed immediately (may require reboot): {ex.Message}");
                    }
                }
                else
                {
                    log.Warn($"Skipped deleting '{installDir}' because expected RemoteDesktop Host binaries were not present.");
                }
            }

            if (purgeData)
            {
                var dataDir = _executor.GetProgramDataDirectory();
                if (Directory.Exists(dataDir))
                {
                    Directory.Delete(dataDir, recursive: true);
                    log.Info($"Purged machine data and cryptographic keys at '{dataDir}'.");
                }
            }
            else
            {
                try
                {
                    var prefsPath = Path.Combine(_executor.GetProgramDataDirectory(), "host-preferences.json");
                    if (File.Exists(prefsPath))
                        File.Delete(prefsPath);
                }
                catch
                {
                    // Best-effort preferences cleanup.
                }
                log.Info($"Preserved machine data directory '{_executor.GetProgramDataDirectory()}' (pass --purge to remove).");
            }

            log.Info("Uninstallation completed cleanly.");
            return 0;
        }
        catch (Exception ex)
        {
            log.Error($"Uninstallation encountered an error: {ex.Message}");
            return 1;
        }
    }

    public async Task<int> StartServiceCommandAsync(IInstallLogger log, CancellationToken ct)
    {
        if (!_executor.ServiceExists(ServiceName))
        {
            log.Error($"Windows service '{ServiceName}' is not installed.");
            return 2;
        }
        if (!_executor.IsElevatedAdministrator() && !_executor.CanControlServiceWithoutElevation(ServiceName))
        {
            log.Error("Administrator privileges or delegated SCM service-control permissions are required to start the Windows Service.");
            return 5;
        }
        await _executor.StartAndVerifyServiceAsync(ServiceName, log, ct);
        return 0;
    }

    public async Task<int> StopServiceCommandAsync(IInstallLogger log, CancellationToken ct)
    {
        if (!_executor.ServiceExists(ServiceName))
        {
            log.Error($"Windows service '{ServiceName}' is not installed.");
            return 2;
        }
        if (!_executor.IsElevatedAdministrator() && !_executor.CanControlServiceWithoutElevation(ServiceName))
        {
            log.Error("Administrator privileges or delegated SCM service-control permissions are required to stop the Windows Service.");
            return 5;
        }
        await _executor.StopServiceIfRunningAsync(ServiceName, log, ct);
        log.Info($"Windows service '{ServiceName}' stopped cleanly.");
        return 0;
    }

    public async Task<int> RestartServiceCommandAsync(IInstallLogger log, CancellationToken ct)
    {
        if (!_executor.ServiceExists(ServiceName))
        {
            log.Error($"Windows service '{ServiceName}' is not installed.");
            return 2;
        }
        if (!_executor.IsElevatedAdministrator() && !_executor.CanControlServiceWithoutElevation(ServiceName))
        {
            log.Error("Administrator privileges or delegated SCM service-control permissions are required to restart the Windows Service.");
            return 5;
        }
        await _executor.StopServiceIfRunningAsync(ServiceName, log, ct);
        await _executor.StartAndVerifyServiceAsync(ServiceName, log, ct);
        return 0;
    }

    public async Task<int> QueryStatusAsync(IInstallLogger log, CancellationToken ct)
    {
        if (!_executor.ServiceExists(ServiceName))
        {
            log.Warn($"Service '{ServiceName}' is not registered on this machine.");
            return 2;
        }

        using var svc = new ServiceController(ServiceName);
        log.Info($"Service={svc.ServiceName} | DisplayName={svc.DisplayName} | Status={svc.Status} | StartType={svc.StartType}");
        await _executor.RunProcessAsync("sc.exe", $"qc {ServiceName}", Environment.SystemDirectory, log, ct);
        await _executor.RunProcessAsync("sc.exe", $"qfailure {ServiceName}", Environment.SystemDirectory, log, ct);
        await _executor.RunProcessAsync("sc.exe", $"qfailureflag {ServiceName}", Environment.SystemDirectory, log, ct);

        var agents = Process.GetProcessesByName("LeoConnect.Host.Agent")
            .Concat(Process.GetProcessesByName("RemoteDesktop.Host.Agent"))
            .ToArray();
        try
        {
            log.Info($"Interactive Agent processes detected: {agents.Length}");
            foreach (var proc in agents)
            {
                log.Info($"  Agent PID={proc.Id}, SessionId={proc.SessionId}");
            }
        }
        finally
        {
            foreach (var proc in agents) proc.Dispose();
        }

        var pipePresent = NamedPipeSecurityHelper.PipeEndpointExists();
        log.Info($"Named pipe '{NamedPipeSecurityHelper.DefaultAgentPipeName}' available: {pipePresent}");
        return 0;
    }

    private static string ResolveInstalledDirectory(string? overrideDir)
    {
        if (!string.IsNullOrWhiteSpace(overrideDir))
            return Path.GetFullPath(overrideDir);

        try
        {
            using var baseKey = WindowsAclSecurity.OpenLocalMachineNativeKey();
            using var key = baseKey.OpenSubKey(UninstallRegistrySubKey);
            var regLocation = key?.GetValue("InstallLocation")?.ToString();
            if (!string.IsNullOrWhiteSpace(regLocation))
                return Path.GetFullPath(regLocation);
        }
        catch
        {
            // Fall back to default Program Files path.
        }

        return GetDefaultInstallDirectory();
    }

    private async Task CreateAndConfigureServiceAsync(
        string serviceExePath,
        string serviceAccount,
        string? servicePassword,
        IInstallLogger log,
        CancellationToken ct)
    {
        var createArgs = BuildCreateServiceArguments(serviceExePath, serviceAccount);
        if (!string.IsNullOrEmpty(servicePassword))
            createArgs += $" password= \"{servicePassword}\"";

        var createResult = await _executor.RunProcessAsync("sc.exe", createArgs, Environment.SystemDirectory, log, ct);
        if (createResult.ExitCode != 0)
            throw new InvalidOperationException($"sc.exe create failed with exit code {createResult.ExitCode}.");

        await ConfigureServiceAsync(serviceExePath, serviceAccount, servicePassword, log, ct);
    }

    private async Task ConfigureServiceAsync(
        string serviceExePath,
        string serviceAccount,
        string? servicePassword,
        IInstallLogger log,
        CancellationToken ct)
    {
        var configArgs = BuildConfigServiceArguments(serviceExePath, serviceAccount);
        if (!string.IsNullOrEmpty(servicePassword))
            configArgs += $" password= \"{servicePassword}\"";

        var cfgResult = await _executor.RunProcessAsync("sc.exe", configArgs, Environment.SystemDirectory, log, ct);
        if (cfgResult.ExitCode != 0)
            throw new InvalidOperationException($"sc.exe config failed with exit code {cfgResult.ExitCode}.");

        // Description is cosmetic metadata and intentionally non-fatal.
        var descResult = await _executor.RunProcessAsync("sc.exe", $"description {ServiceName} \"{ServiceDescription}\"", Environment.SystemDirectory, log, ct);
        if (descResult.ExitCode != 0)
            log.Warn($"sc.exe description returned exit code {descResult.ExitCode}.");

        var failureResult = await _executor.RunProcessAsync(
            "sc.exe",
            BuildFailureRecoveryArguments(),
            Environment.SystemDirectory,
            log,
            ct);
        if (failureResult.ExitCode != 0)
            throw new InvalidOperationException($"Essential Windows Service failure recovery configuration (sc.exe failure) failed with exit code {failureResult.ExitCode}.");

        var flagResult = await _executor.RunProcessAsync("sc.exe", $"failureflag {ServiceName} 1", Environment.SystemDirectory, log, ct);
        if (flagResult.ExitCode != 0)
            throw new InvalidOperationException($"Essential Windows Service non-crash failure flag configuration (sc.exe failureflag) failed with exit code {flagResult.ExitCode}.");

        var qFailure = await _executor.RunProcessAsync("sc.exe", $"qfailure {ServiceName}", Environment.SystemDirectory, null, ct);
        if (qFailure.ExitCode != 0)
            throw new InvalidOperationException($"Failed to verify Windows Service failure recovery configuration (sc.exe qfailure exited with {qFailure.ExitCode}).");

        var qFlag = await _executor.RunProcessAsync("sc.exe", $"qfailureflag {ServiceName}", Environment.SystemDirectory, null, ct);
        if (qFlag.ExitCode != 0)
            throw new InvalidOperationException($"Failed to verify Windows Service non-crash failure flag (sc.exe qfailureflag exited with {qFlag.ExitCode}).");

        if (!VerifyFailureRecoveryOutput(qFailure.StdOut, qFlag.StdOut, out var verifyError))
            throw new InvalidOperationException($"Windows Service essential recovery configuration verification failed: {verifyError}");

        log.Info($"Verified essential Windows Service failure recovery settings (reset={FailureResetPeriodSeconds}s, actions={FailureRecoveryActions}, failureflag=1).");
    }

    private async Task ConfigureServiceSecurityDescriptorAsync(
        string? managementAccount,
        IInstallLogger log,
        CancellationToken ct)
    {
        var resolvedSid = ServiceSecurityHelper.ResolveManagementSid(managementAccount);
        var sdShow = await _executor.RunProcessAsync("sc.exe", $"sdshow {ServiceName}", Environment.SystemDirectory, null, ct);
        if (sdShow.ExitCode != 0)
            throw new InvalidOperationException($"sc.exe sdshow failed with exit code {sdShow.ExitCode}: {sdShow.StdErr}");

        var currentSddl = sdShow.StdOut
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault(line => line.StartsWith("D:", StringComparison.OrdinalIgnoreCase) || line.StartsWith("O:", StringComparison.OrdinalIgnoreCase));

        var leastPrivilegeSddl = ServiceSecurityHelper.BuildLeastPrivilegeServiceSddl(currentSddl, resolvedSid);
        if (!ServiceSecurityHelper.VerifyServiceSddlIsLeastPrivilege(leastPrivilegeSddl, resolvedSid, out var preCheckError))
            throw new InvalidOperationException($"Constructed service SDDL failed least-privilege validation: {preCheckError}");

        var sdSet = await _executor.RunProcessAsync("sc.exe", $"sdset {ServiceName} {leastPrivilegeSddl}", Environment.SystemDirectory, log, ct);
        if (sdSet.ExitCode != 0)
            throw new InvalidOperationException($"sc.exe sdset failed with exit code {sdSet.ExitCode}.");

        var verifyShow = await _executor.RunProcessAsync("sc.exe", $"sdshow {ServiceName}", Environment.SystemDirectory, null, ct);
        var appliedSddl = verifyShow.StdOut
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault(line => line.StartsWith("D:", StringComparison.OrdinalIgnoreCase) || line.StartsWith("O:", StringComparison.OrdinalIgnoreCase));

        if (verifyShow.ExitCode != 0 || string.IsNullOrWhiteSpace(appliedSddl))
            throw new InvalidOperationException($"Applied service DACL could not be queried after sc.exe sdset (exit {verifyShow.ExitCode}).");

        if (!ServiceSecurityHelper.VerifyServiceSddlIsLeastPrivilege(appliedSddl, resolvedSid, out var verifyError))
            throw new InvalidOperationException($"Applied service DACL verification failed: {verifyError}");

        log.Info($"Configured least-privilege SCM DACL on '{ServiceName}' (SYSTEM + Administrators full control; delegated Start/Stop/Query only for management SID {resolvedSid.Value}).");
    }

    private async Task<bool> ConfigureLogonScheduledTaskAsync(
        string agentExePath,
        string serviceAccount,
        IInstallLogger log,
        CancellationToken ct)
    {
        var isMandatory = RequiresLogonScheduledTask(serviceAccount);
        var taskXml = BuildInteractiveAgentTaskXml(agentExePath);
        var tempXmlPath = Path.Combine(Path.GetTempPath(), $"rdp-agent-task-{Guid.NewGuid():N}.xml");

        try
        {
            await File.WriteAllTextAsync(tempXmlPath, taskXml, Encoding.Unicode, ct);
            var createResult = await _executor.RunProcessAsync(
                "schtasks.exe",
                $"/Create /F /TN \"{ScheduledTaskName}\" /XML \"{tempXmlPath}\"",
                Environment.SystemDirectory,
                log,
                ct);

            if (createResult.ExitCode != 0)
            {
                var msg = $"Interactive logon scheduled task registration failed (exit code {createResult.ExitCode}).";
                if (isMandatory)
                    throw new InvalidOperationException($"{msg} This task is mandatory when running under service account '{NormalizeServiceAccount(serviceAccount)}'.");

                log.Warn($"{msg} Continuing because '{DefaultServiceAccount}' launches the interactive Desktop Agent directly from Session 0.");
                return false;
            }

            var queryResult = await _executor.RunProcessAsync(
                "schtasks.exe",
                $"/Query /TN \"{ScheduledTaskName}\" /XML",
                Environment.SystemDirectory,
                null,
                ct);

            string verifyError = string.Empty;
            if (queryResult.ExitCode != 0
                || !VerifyInteractiveAgentTaskXml(queryResult.StdOut, agentExePath, out verifyError))
            {
                var reason = queryResult.ExitCode != 0
                    ? $"schtasks.exe /Query /XML failed with exit code {queryResult.ExitCode}"
                    : verifyError;
                if (isMandatory)
                    throw new InvalidOperationException($"Interactive logon scheduled task verification failed: {reason}");

                log.Warn($"Optional logon scheduled task verification warning ({reason}); LocalSystem Session 0 launcher remains active.");
                return true;
            }

            log.Info($"Registered and verified least-privilege interactive logon task '{ScheduledTaskName}' (Mandatory={isMandatory}).");
            return true;
        }
        finally
        {
            try
            {
                if (File.Exists(tempXmlPath))
                    File.Delete(tempXmlPath);
            }
            catch
            {
                // Best-effort cleanup of temp XML.
            }
        }
    }

    private async Task<PreUpgradeSnapshot?> CapturePreUpgradeSnapshotAsync(IInstallLogger log, CancellationToken ct)
    {
        var qc = await _executor.RunProcessAsync("sc.exe", $"qc {ServiceName}", Environment.SystemDirectory, null, ct);
        if (qc.ExitCode != 0)
        {
            log.Error(
                $"Pre-upgrade configuration snapshot failed: sc.exe qc {ServiceName} returned exit code {qc.ExitCode} ({qc.StdErr?.Trim()}). " +
                "Aborted before stopping the running service or modifying installation files.");
            return null;
        }

        var detectedAccount = ParseServiceStartNameFromQc(qc.StdOut);
        if (string.IsNullOrWhiteSpace(detectedAccount))
        {
            log.Error(
                $"Pre-upgrade configuration snapshot failed: SERVICE_START_NAME could not be parsed from sc.exe qc {ServiceName} output. " +
                "Aborted before stopping the running service or modifying installation files.");
            return null;
        }

        if (!IsSupportedServiceAccount(detectedAccount))
        {
            log.Error(
                $"Existing service '{ServiceName}' runs under unsupported custom account '{detectedAccount}'. " +
                $"Stage 2A.3 supports only '{DefaultServiceAccount}' and '{LocalServiceAccount}' so existing credentials are never lost or altered during upgrade/rollback. " +
                "Aborted before making any changes.");
            return null;
        }

        var prevServiceExeFromQc = ParseServiceBinaryPathFromQc(qc.StdOut);
        var prevDirFromQc = string.IsNullOrWhiteSpace(prevServiceExeFromQc) ? null : Path.GetDirectoryName(prevServiceExeFromQc);
        if (string.IsNullOrWhiteSpace(prevDirFromQc) || !Path.IsPathFullyQualified(prevDirFromQc))
        {
            log.Error(
                $"Pre-upgrade configuration snapshot failed: BINARY_PATH_NAME for service '{ServiceName}' is missing, malformed, or could not be resolved to an existing installation directory. " +
                "Aborted before stopping the running service or modifying installation files.");
            return null;
        }

        var resolvedPrevExe = Path.GetFullPath(prevServiceExeFromQc!);
        var resolvedPrevDir = Path.GetFullPath(prevDirFromQc);
        var prevTaskQuery = await _executor.RunProcessAsync(
            "schtasks.exe",
            $"/Query /TN \"{ScheduledTaskName}\" /XML",
            Environment.SystemDirectory,
            null,
            ct);

        var classification = ClassifyScheduledTaskQueryResult(
            prevTaskQuery.ExitCode,
            prevTaskQuery.StdOut,
            prevTaskQuery.StdErr,
            out var taskDiagnostic);

        return classification switch
        {
            ScheduledTaskQueryClassification.ExistsAndValid => new PreUpgradeSnapshot(
                detectedAccount,
                resolvedPrevExe,
                resolvedPrevDir,
                PreviousTaskExisted: true,
                PreviousTaskXml: prevTaskQuery.StdOut),

            ScheduledTaskQueryClassification.GenuineNotFound => new PreUpgradeSnapshot(
                detectedAccount,
                resolvedPrevExe,
                resolvedPrevDir,
                PreviousTaskExisted: false,
                PreviousTaskXml: null),

            _ => FailSnapshot(log, taskDiagnostic)
        };

        static PreUpgradeSnapshot? FailSnapshot(IInstallLogger logger, string message)
        {
            logger.Error($"Pre-upgrade configuration snapshot failed: {message} Aborted before modifying the running service or installation.");
            return null;
        }
    }

    private VerifiedUpgradeBackupRecord CreateVerifiedUpgradeBackup(
        string sourceInstallDir,
        string backupRoot,
        bool isElevated,
        IInstallLogger log)
    {
        Directory.CreateDirectory(backupRoot);
        var uniqueId = $"{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..23];
        var backupId = $"Host-{uniqueId}";
        var stagingDir = Path.Combine(backupRoot, $"{backupId}.staging");
        var finalBackupDir = Path.Combine(backupRoot, backupId);
        var manifestPath = GetManifestPathForBackup(finalBackupDir);

        try
        {
            _executor.CopyDirectoryRecursive(sourceInstallDir, stagingDir);

            if (!VerifyBackupDirectoryAgainstSourceCore(sourceInstallDir, stagingDir, out var verifiedEntries, out var stageVerifyErr))
            {
                throw new InvalidOperationException($"Staged upgrade backup verification failed: {stageVerifyErr}");
            }

            using var hmacKeyLease = _crypto.CreateHmacKey();
            var manifestPayload = new BackupManifestPayload(1, backupId, DateTimeOffset.UtcNow, verifiedEntries);
            var payloadJson = _crypto.SerializeManifestPayload(manifestPayload);
            var payloadBytes = Encoding.UTF8.GetBytes(payloadJson);
            var expectedPayloadSha256 = SHA256.HashData(payloadBytes);
            var hmacBytes = ComputeManifestHmac(hmacKeyLease.BorrowKeyBytes(), payloadBytes);
            var scope = isElevated ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser;
            var protectedKey = _crypto.ProtectHmacKey(hmacKeyLease.BorrowKeyBytes(), ManifestDpapiEntropy, scope);
            var envelope = new SealedBackupManifestEnvelope(
                payloadJson,
                Convert.ToHexString(hmacBytes),
                Convert.ToBase64String(protectedKey),
                scope.ToString());
            var envelopeJson = _crypto.SerializeManifestEnvelope(envelope);

            _executor.MoveDirectory(stagingDir, finalBackupDir);
            _crypto.WriteManifestFile(manifestPath, envelopeJson);

            if (!VerifyBackupDirectoryAgainstSourceCore(sourceInstallDir, finalBackupDir, out _, out var promotedVerifyErr))
            {
                throw new InvalidOperationException($"Promoted upgrade backup verification failed: {promotedVerifyErr}");
            }

            if (!VerifyRecoveryBackupIntegrityCore(
                finalBackupDir,
                manifestPath,
                expectedPayloadSha256,
                hmacKeyLease.BorrowKeyBytes(),
                out var manifestVerifyErr))
            {
                throw new InvalidOperationException($"Promoted upgrade backup manifest verification failed: {manifestVerifyErr}");
            }

            var record = VerifiedUpgradeBackupRecord.CreateWithOwnershipTransfer(
                finalBackupDir,
                manifestPath,
                expectedPayloadSha256,
                hmacKeyLease);
            log.Info($"Created, verified, and promoted upgrade backup at '{finalBackupDir}'.");
            return record;
        }
        catch
        {
            CleanupUpgradeBackupAndManifest(finalBackupDir);
            throw;
        }
        finally
        {
            try
            {
                if (Directory.Exists(stagingDir))
                    Directory.Delete(stagingDir, recursive: true);
            }
            catch
            {
                // Best-effort cleanup of incomplete staging directory.
            }
        }
    }

    private static void CleanupUpgradeBackupAndManifest(string backupDir, VerifiedUpgradeBackupRecord? backupRecord = null)
    {
        backupRecord?.Dispose();

        try
        {
            if (Directory.Exists(backupDir))
                Directory.Delete(backupDir, recursive: true);
        }
        catch
        {
            // Best-effort cleanup of backup directory.
        }

        try
        {
            var manifestPath = GetManifestPathForBackup(backupDir);
            if (File.Exists(manifestPath))
                File.Delete(manifestPath);
        }
        catch
        {
            // Best-effort cleanup of backup manifest.
        }
    }

    private async Task RestorePreviousUpgradeAsync(
        string installDir,
        string backupDir,
        VerifiedUpgradeBackupRecord backupRecord,
        string previousInstallDir,
        string previousServiceAccount,
        bool reconfigureService,
        string? restoreManagementAccount,
        bool previousTaskExisted,
        string? previousTaskXml,
        IInstallLogger log)
    {
        try
        {
            if (!IsSupportedServiceAccount(previousServiceAccount))
            {
                throw new InvalidOperationException(
                    $"Cannot safely restore unsupported custom service account '{previousServiceAccount}' without stored credentials.");
            }

            var previousServiceExePath = ResolveHostExePath(previousInstallDir, ServiceExecutableName, LegacyServiceExecutableName);
            var previousAgentExePath = ResolveHostExePath(previousInstallDir, AgentExecutableName, LegacyAgentExecutableName);

            if (!VerifyRecoveryBackupIntegrity(backupDir, backupRecord, out var restoreBackupErr))
            {
                throw new InvalidOperationException($"Recovery backup at '{backupDir}' failed integrity check and will not overwrite current installation: {restoreBackupErr}");
            }

            await _executor.StopServiceIfRunningAsync(ServiceName, log, CancellationToken.None);
            _executor.TerminateRunningProcesses("LeoConnect.Host.Agent", log);
            _executor.TerminateRunningProcesses("RemoteDesktop.Host.Agent", log);
            _executor.TerminateRunningProcesses("LeoConnect.Host.Service", log);
            _executor.TerminateRunningProcesses("RemoteDesktop.Host.Service", log);

            if (Directory.Exists(installDir))
                Directory.Delete(installDir, recursive: true);

            CopyDirectoryRecursive(backupDir, installDir);

            if (reconfigureService)
            {
                await ConfigureServiceAsync(previousServiceExePath, previousServiceAccount, null, log, CancellationToken.None);
                await ConfigureServiceSecurityDescriptorAsync(restoreManagementAccount, log, CancellationToken.None);

                if (previousTaskExisted)
                {
                    if (string.IsNullOrWhiteSpace(previousTaskXml))
                    {
                        throw new InvalidOperationException(
                            $"Previous scheduled task '{ScheduledTaskName}' existed, but backed-up XML is missing for verified restoration.");
                    }

                    var tempRestoreXml = Path.Combine(Path.GetTempPath(), $"rdp-restore-task-{Guid.NewGuid():N}.xml");
                    try
                    {
                        await File.WriteAllTextAsync(tempRestoreXml, previousTaskXml, Encoding.Unicode, CancellationToken.None);
                        var createResult = await _executor.RunProcessAsync(
                            "schtasks.exe",
                            $"/Create /F /TN \"{ScheduledTaskName}\" /XML \"{tempRestoreXml}\"",
                            Environment.SystemDirectory,
                            log,
                            CancellationToken.None);
                        if (createResult.ExitCode != 0)
                        {
                            throw new InvalidOperationException(
                                $"Failed to recreate scheduled task '{ScheduledTaskName}' from backup XML during rollback (exit code {createResult.ExitCode}).");
                        }
                    }
                    finally
                    {
                        if (File.Exists(tempRestoreXml))
                            File.Delete(tempRestoreXml);
                    }

                    var verifyQuery = await _executor.RunProcessAsync(
                        "schtasks.exe",
                        $"/Query /TN \"{ScheduledTaskName}\" /XML",
                        Environment.SystemDirectory,
                        null,
                        CancellationToken.None);
                    if (verifyQuery.ExitCode != 0)
                    {
                        throw new InvalidOperationException(
                            $"Restored scheduled task '{ScheduledTaskName}' could not be queried for verification (exit code {verifyQuery.ExitCode}).");
                    }

                    if (!VerifyInteractiveAgentTaskXml(verifyQuery.StdOut, previousAgentExePath, out var taskVerifyError))
                    {
                        throw new InvalidOperationException(
                            $"Restored scheduled task '{ScheduledTaskName}' failed verification against '{previousAgentExePath}': {taskVerifyError}");
                    }

                    log.Info($"Restored and verified interactive logon task '{ScheduledTaskName}' pointing to '{previousAgentExePath}'.");
                }
                else
                {
                    if (await ScheduledTaskExistsInternalAsync(ScheduledTaskName, CancellationToken.None))
                    {
                        var delResult = await _executor.RunProcessAsync(
                            "schtasks.exe",
                            $"/Delete /TN \"{ScheduledTaskName}\" /F",
                            Environment.SystemDirectory,
                            log,
                            CancellationToken.None);
                        if (delResult.ExitCode != 0)
                        {
                            throw new InvalidOperationException(
                                $"Failed to remove unexpected scheduled task '{ScheduledTaskName}' during upgrade rollback (exit code {delResult.ExitCode}).");
                        }
                    }

                    if (await ScheduledTaskExistsInternalAsync(ScheduledTaskName, CancellationToken.None))
                    {
                        throw new InvalidOperationException(
                            $"Unexpected scheduled task '{ScheduledTaskName}' is still present after upgrade rollback removal.");
                    }

                    log.Info($"Verified no unexpected interactive logon task '{ScheduledTaskName}' remains after rollback.");
                }
            }

            await _executor.StartAndVerifyServiceAsync(ServiceName, log, CancellationToken.None);
            CleanupUpgradeBackupAndManifest(backupDir, backupRecord);
            log.Info("Successfully restored and restarted the previous working Host installation.");
        }
        catch (Exception restoreEx)
        {
            log.Error($"Upgrade rollback FAILED; previous installation from '{backupDir}' could not be fully restored: {restoreEx.Message}");
        }
    }

    internal static Task<bool> ScheduledTaskExistsAsync(string taskName, CancellationToken ct) =>
        new WindowsHostSystemExecutor().RunProcessAsync("schtasks.exe", $"/Query /TN \"{taskName}\"", Environment.SystemDirectory, null, ct)
            .ContinueWith(t => t.IsCompletedSuccessfully && t.Result.ExitCode == 0, ct);

    private async Task<bool> ScheduledTaskExistsInternalAsync(string taskName, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(taskName))
            return false;

        try
        {
            var result = await _executor.RunProcessAsync("schtasks.exe", $"/Query /TN \"{taskName}\"", Environment.SystemDirectory, null, ct);
            return result.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private async Task RollbackAsync(
        string installDir,
        bool createdInstallDir,
        bool createdNewService,
        bool touchedScheduledTask,
        bool wroteUninstallEntry,
        IInstallLogger log)
    {
        try
        {
            if (createdNewService && _executor.ServiceExists(ServiceName))
            {
                await _executor.StopServiceIfRunningAsync(ServiceName, log, CancellationToken.None);
                await _executor.RunProcessAsync("sc.exe", $"delete {ServiceName}", Environment.SystemDirectory, log, CancellationToken.None);
            }
            if (touchedScheduledTask && await ScheduledTaskExistsInternalAsync(ScheduledTaskName, CancellationToken.None))
            {
                await _executor.RunProcessAsync("schtasks.exe", $"/Delete /TN \"{ScheduledTaskName}\" /F", Environment.SystemDirectory, log, CancellationToken.None);
            }
            if (wroteUninstallEntry)
            {
                _executor.RemoveUninstallRegistryEntry(log);
            }
            if (createdInstallDir && Directory.Exists(installDir))
            {
                Directory.Delete(installDir, recursive: true);
            }
        }
        catch (Exception rbEx)
        {
            log.Warn($"Rollback warning: {rbEx.Message}");
        }
    }

    public static void CopyDirectoryRecursive(string sourceDir, string targetDir)
    {
        Directory.CreateDirectory(targetDir);
        foreach (var file in Directory.EnumerateFiles(sourceDir))
        {
            var dest = Path.Combine(targetDir, Path.GetFileName(file));
            File.Copy(file, dest, overwrite: true);
        }
        foreach (var subDir in Directory.EnumerateDirectories(sourceDir))
        {
            var destSub = Path.Combine(targetDir, Path.GetFileName(subDir));
            CopyDirectoryRecursive(subDir, destSub);
        }
    }

    internal static void CleanupObsoletePayloadFilesOnUpgrade(string payloadDir, string installDir, IInstallLogger log)
    {
        if (!Directory.Exists(payloadDir) || !Directory.Exists(installDir))
            return;

        var payloadFullRoot = Path.GetFullPath(payloadDir);
        var installFullRoot = Path.GetFullPath(installDir);
        var expectedRelativeFiles = new HashSet<string>(
            Directory.EnumerateFiles(payloadFullRoot, "*", SearchOption.AllDirectories)
                .Select(f => Path.GetRelativePath(payloadFullRoot, f)),
            StringComparer.OrdinalIgnoreCase);

        expectedRelativeFiles.Add(InstallerExecutableName);
        expectedRelativeFiles.Add(LegacyInstallerExecutableName);

        foreach (var existingFile in Directory.EnumerateFiles(installFullRoot, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(installFullRoot, existingFile);
            if (expectedRelativeFiles.Contains(rel))
                continue;

            var fileName = Path.GetFileName(existingFile);
            // Never remove bootstrap, secret, key, or install log files if present alongside binaries.
            if (string.Equals(fileName, "enrolment-bootstrap.json", StringComparison.OrdinalIgnoreCase)
                || fileName.EndsWith(".key", StringComparison.OrdinalIgnoreCase)
                || fileName.EndsWith(".log", StringComparison.OrdinalIgnoreCase)
                || fileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
                    && fileName.Contains("device-config", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            File.Delete(existingFile);
            log.Info($"Removed obsolete file during upgrade: '{rel}'.");
        }

        var expectedRelativeDirs = new HashSet<string>(
            Directory.EnumerateDirectories(payloadFullRoot, "*", SearchOption.AllDirectories)
                .Select(d => Path.GetRelativePath(payloadFullRoot, d)),
            StringComparer.OrdinalIgnoreCase);

        foreach (var existingDir in Directory.EnumerateDirectories(installFullRoot, "*", SearchOption.AllDirectories)
                     .OrderByDescending(d => d.Length))
        {
            var relDir = Path.GetRelativePath(installFullRoot, existingDir);
            if (!expectedRelativeDirs.Contains(relDir)
                && !Directory.EnumerateFileSystemEntries(existingDir).Any())
            {
                Directory.Delete(existingDir, recursive: false);
            }
        }
    }
}

public sealed record InstallOptions(
    string InstallDirectory,
    string PayloadDirectory,
    string? BootstrapFilePath,
    string? ServerUrl,
    string? EnrolmentToken,
    bool Silent,
    string? ServiceAccount = null,
    string? ServicePassword = null,
    string? ManagementAccount = null);

public interface IInstallLogger
{
    void Info(string message);
    void Warn(string message);
    void Error(string message);
}
