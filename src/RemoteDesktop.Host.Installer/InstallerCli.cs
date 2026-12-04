using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;

using RemoteDesktop.Security;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Host.Installer;

public enum InstallerCliAction
{
    Install = 0,
    Uninstall = 1,
    Status = 2,
    Start = 3,
    Stop = 4,
    Restart = 5,
    ShowHelp = 6,
    Error = 7,
    Version = 8
}

public sealed record InstallerCliParseResult(
    InstallerCliAction Action,
    bool Silent,
    bool Purge,
    string InstallDirectory,
    string PayloadDirectory,
    string? CustomInstallDirectory,
    string? BootstrapPath,
    string? ServerUrl,
    string? EnrolmentToken,
    string? ServiceAccount,
    string? ServicePassword,
    string? ManagementAccount,
    bool ElevatedAttempt,
    string? ErrorMessage)
{
    public InstallOptions ToInstallOptions() => new(
        InstallDirectory,
        PayloadDirectory,
        BootstrapPath,
        ServerUrl,
        EnrolmentToken,
        Silent,
        ServiceAccount,
        ServicePassword,
        ManagementAccount);
}

public interface IHostInstallerActions
{
    Task<int> QueryStatusAsync(IInstallLogger log, CancellationToken ct);
    Task<int> StartServiceCommandAsync(IInstallLogger log, CancellationToken ct);
    Task<int> StopServiceCommandAsync(IInstallLogger log, CancellationToken ct);
    Task<int> RestartServiceCommandAsync(IInstallLogger log, CancellationToken ct);
    Task<int> UninstallAsync(bool purgeData, string? installDirectoryOverride, IInstallLogger log, CancellationToken ct);
    Task<int> InstallAsync(InstallOptions options, IInstallLogger log, CancellationToken ct);
}

public interface IServiceAccessProbe
{
    bool IsElevatedAdministrator();
    bool ServiceExists();
    bool CanControlServiceWithoutElevation();
    bool CanUpgradeWithoutElevation(InstallOptions options);
    string? GetCurrentUserSid();
    bool TryValidateInstallPreconditions(InstallOptions options, bool isElevated, out int failureExitCode, out string? failureMessage);
}

public interface IUacElevationLauncher
{
    int RelaunchElevated(string[] args, string? managementSid, TextWriter stdout, TextWriter stderr);
}

public enum ElevationOutcome
{
    RunDirectly = 0,
    ElevateRequired = 1,
    LoopDetected = 2,
    PreconditionFailed = 3
}

public sealed record ElevationDecision(ElevationOutcome Outcome, int ExitCode, string? Message);

public static class InstallerElevationPolicy
{
    public static ElevationDecision Evaluate(InstallerCliParseResult parsed, IServiceAccessProbe probe)
    {
        ArgumentNullException.ThrowIfNull(parsed);
        ArgumentNullException.ThrowIfNull(probe);

        if (parsed.Action is InstallerCliAction.ShowHelp or InstallerCliAction.Version or InstallerCliAction.Error or InstallerCliAction.Status)
            return new ElevationDecision(ElevationOutcome.RunDirectly, 0, null);

        var isElevated = probe.IsElevatedAdministrator();
        if (isElevated)
            return new ElevationDecision(ElevationOutcome.RunDirectly, 0, null);

        if (parsed.Action is InstallerCliAction.Start or InstallerCliAction.Stop or InstallerCliAction.Restart)
        {
            if (!probe.ServiceExists())
            {
                return new ElevationDecision(
                    ElevationOutcome.PreconditionFailed,
                    2,
                    $"Windows service '{HostInstallationEngine.ServiceName}' is not installed.");
            }

            if (probe.CanControlServiceWithoutElevation())
                return new ElevationDecision(ElevationOutcome.RunDirectly, 0, null);

            if (parsed.ElevatedAttempt)
            {
                return new ElevationDecision(
                    ElevationOutcome.LoopDetected,
                    5,
                    "Elevation loop prevented: installer restarted with --elevated-attempt but still lacks administrator privileges or delegated SCM permissions.");
            }

            return new ElevationDecision(
                ElevationOutcome.ElevateRequired,
                0,
                $"Administrator approval is required to {parsed.Action.ToString().ToLowerInvariant()} service '{HostInstallationEngine.ServiceName}' because this account does not hold delegated SCM control rights.");
        }

        if (parsed.Action == InstallerCliAction.Install)
        {
            var installOptions = parsed.ToInstallOptions();
            if (!probe.TryValidateInstallPreconditions(installOptions, isElevated: false, out var preExit, out var preMessage))
                return new ElevationDecision(ElevationOutcome.PreconditionFailed, preExit, preMessage);

            if (probe.CanUpgradeWithoutElevation(installOptions))
                return new ElevationDecision(ElevationOutcome.RunDirectly, 0, null);

            if (parsed.ElevatedAttempt)
            {
                return new ElevationDecision(
                    ElevationOutcome.LoopDetected,
                    5,
                    "Elevation loop prevented: installer restarted with --elevated-attempt without administrator privileges.");
            }

            return new ElevationDecision(
                ElevationOutcome.ElevateRequired,
                0,
                "Administrator approval is required to configure the Windows Service, protected machine secrets ACLs, or Program Files installation directory.");
        }

        if (parsed.Action == InstallerCliAction.Uninstall)
        {
            if (parsed.ElevatedAttempt)
            {
                return new ElevationDecision(
                    ElevationOutcome.LoopDetected,
                    5,
                    "Elevation loop prevented: uninstaller restarted with --elevated-attempt without administrator privileges.");
            }

            return new ElevationDecision(
                ElevationOutcome.ElevateRequired,
                0,
                "Administrator approval is required to remove the Windows Service, scheduled task, registry registration, or Program Files binaries.");
        }

        return new ElevationDecision(ElevationOutcome.RunDirectly, 0, null);
    }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsServiceAccessProbe : IServiceAccessProbe
{
    private readonly IWindowsPlatformProbe _platformProbe;

    public WindowsServiceAccessProbe() : this(LiveWindowsPlatformProbe.Instance) { }

    internal WindowsServiceAccessProbe(IWindowsPlatformProbe platformProbe)
    {
        _platformProbe = platformProbe ?? throw new ArgumentNullException(nameof(platformProbe));
    }

    public bool IsElevatedAdministrator() => HostInstallationEngine.IsElevatedAdministrator();

    public bool ServiceExists() => HostInstallationEngine.CanControlServiceWithoutElevation()
        || System.ServiceProcess.ServiceController.GetServices()
            .Any(s => s.ServiceName.Equals(HostInstallationEngine.ServiceName, StringComparison.OrdinalIgnoreCase));

    public bool CanControlServiceWithoutElevation() => HostInstallationEngine.CanControlServiceWithoutElevation();

    public bool CanUpgradeWithoutElevation(InstallOptions options) => HostInstallationEngine.CanUpgradeWithoutElevation(options);

    public string? GetCurrentUserSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value;
    }

    public bool TryValidateInstallPreconditions(
        InstallOptions options,
        bool isElevated,
        out int failureExitCode,
        out string? failureMessage) =>
        HostInstallationEngine.TryValidateInstallPreconditions(options, isElevated, _platformProbe, out failureExitCode, out failureMessage);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsUacElevationLauncher : IUacElevationLauncher
{
    public const int ErrorCancelled = 1223;

    public int RelaunchElevated(string[] args, string? managementSid, TextWriter stdout, TextWriter stderr)
    {
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            stderr.WriteLine("Error: Unable to resolve installer executable path for UAC self-elevation.");
            return 1;
        }

        var elevatedArgs = InstallerCli.BuildElevatedArguments(args, managementSid);
        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = InstallerCli.BuildQuotedCommandLine(elevatedArgs),
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = Environment.CurrentDirectory
        };

        try
        {
            stdout.WriteLine("Requesting Windows administrator approval (UAC)...");
            using var child = Process.Start(psi);
            if (child is null)
            {
                stderr.WriteLine("Error: Failed to start elevated installer process.");
                return 1;
            }

            child.WaitForExit();
            return child.ExitCode;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            stderr.WriteLine("Administrator approval (UAC) was cancelled by the user. No changes were made to the system.");
            return ErrorCancelled;
        }
    }
}

[SupportedOSPlatform("windows")]
public static class InstallerCli
{
    public static InstallerCliParseResult Parse(string[] args, string? baseDirectory = null)
    {
        var effectiveBaseDir = string.IsNullOrWhiteSpace(baseDirectory) ? AppContext.BaseDirectory : baseDirectory;
        var silent = false;
        var uninstall = false;
        var purge = false;
        var queryStatus = false;
        var startService = false;
        var stopService = false;
        var restartService = false;
        var showHelp = false;
        var showVersion = false;
        var elevatedAttempt = false;
        string? bootstrapPath = null;
        string? serverUrl = null;
        string? token = null;
        string? serviceAccount = null;
        string? servicePassword = null;
        string? managementAccount = null;
        string? customInstallDir = null;
        var installDir = HostInstallationEngine.GetDefaultInstallDirectory();
        var payloadDir = Path.Combine(effectiveBaseDir, "Payload");

        InstallerCliParseResult Error(string message) => new(
            InstallerCliAction.Error,
            silent,
            purge,
            installDir,
            payloadDir,
            customInstallDir,
            bootstrapPath,
            serverUrl,
            token,
            serviceAccount,
            servicePassword,
            managementAccount,
            elevatedAttempt,
            message);

        bool TryConsumeValue(string flag, ref int index, bool allowLeadingDash, out string? value, out string? err)
        {
            if (index + 1 >= args.Length)
            {
                value = null;
                err = $"Missing required value for '{flag}'.";
                return false;
            }

            var candidate = args[index + 1];
            if (string.IsNullOrWhiteSpace(candidate) || (!allowLeadingDash && candidate.StartsWith("--", StringComparison.Ordinal)))
            {
                value = null;
                err = $"Missing required value for '{flag}'.";
                return false;
            }

            index++;
            value = candidate;
            err = null;
            return true;
        }

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg is "--help" or "-h" or "/?" or "/help")
            {
                showHelp = true;
            }
            else if (arg is "--version" or "-v" or "/version")
            {
                showVersion = true;
            }
            else if (arg is "--silent" or "/quiet" or "/S")
            {
                silent = true;
            }
            else if (arg is "--uninstall" or "/uninstall")
            {
                uninstall = true;
            }
            else if (arg is "--purge")
            {
                purge = true;
            }
            else if (arg is "--status")
            {
                queryStatus = true;
            }
            else if (arg is "--start")
            {
                startService = true;
            }
            else if (arg is "--stop")
            {
                stopService = true;
            }
            else if (arg is "--restart")
            {
                restartService = true;
            }
            else if (arg is "--elevated-attempt")
            {
                elevatedAttempt = true;
            }
            else if (arg == "--bootstrap")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out bootstrapPath, out var err))
                    return Error(err!);
            }
            else if (arg == "--server")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out serverUrl, out var err))
                    return Error(err!);
            }
            else if (arg == "--token")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out token, out var err))
                    return Error(err!);
            }
            else if (arg == "--service-account")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out serviceAccount, out var err))
                    return Error(err!);
            }
            else if (arg == "--service-password")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: true, out servicePassword, out var err))
                    return Error(err!);
            }
            else if (arg == "--management-account")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out managementAccount, out var err))
                    return Error(err!);
            }
            else if (arg == "--install-dir")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out var val, out var err))
                    return Error(err!);
                installDir = val!;
                customInstallDir = val!;
            }
            else if (arg == "--payload-dir")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out var val, out var err))
                    return Error(err!);
                payloadDir = val!;
            }
            else if (arg == "--handoff")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out _, out var err))
                    return Error(err!);
            }
            else if (arg == "--package-root")
            {
                if (!TryConsumeValue(arg, ref i, allowLeadingDash: false, out var val, out var err))
                    return Error(err!);
                effectiveBaseDir = val!;
                if (payloadDir == Path.Combine(string.IsNullOrWhiteSpace(baseDirectory) ? AppContext.BaseDirectory : baseDirectory, "Payload"))
                    payloadDir = Path.Combine(effectiveBaseDir, "Payload");
            }
            else
            {
                return Error($"Unknown or unexpected argument: '{arg}'.");
            }
        }

        if (showHelp)
        {
            return new InstallerCliParseResult(
                InstallerCliAction.ShowHelp,
                silent,
                purge,
                installDir,
                payloadDir,
                customInstallDir,
                bootstrapPath,
                serverUrl,
                token,
                serviceAccount,
                servicePassword,
                managementAccount,
                elevatedAttempt,
                null);
        }

        if (showVersion)
        {
            return new InstallerCliParseResult(
                InstallerCliAction.Version,
                silent,
                purge,
                installDir,
                payloadDir,
                customInstallDir,
                bootstrapPath,
                serverUrl,
                token,
                serviceAccount,
                servicePassword,
                managementAccount,
                elevatedAttempt,
                null);
        }

        var modeCount = (uninstall ? 1 : 0)
            + (queryStatus ? 1 : 0)
            + (startService ? 1 : 0)
            + (stopService ? 1 : 0)
            + (restartService ? 1 : 0);
        if (modeCount > 1)
        {
            return Error("Specify only one lifecycle action (--uninstall, --status, --start, --stop, or --restart).");
        }

        if (!string.IsNullOrWhiteSpace(serverUrl) != !string.IsNullOrWhiteSpace(token))
        {
            return Error("Both --server <url> and --token <token> must be supplied together.");
        }

        if (uninstall)
        {
            return new InstallerCliParseResult(
                InstallerCliAction.Uninstall,
                silent,
                purge,
                installDir,
                payloadDir,
                customInstallDir,
                bootstrapPath,
                serverUrl,
                token,
                serviceAccount,
                servicePassword,
                managementAccount,
                elevatedAttempt,
                null);
        }

        if (queryStatus)
            return new InstallerCliParseResult(InstallerCliAction.Status, silent, purge, installDir, payloadDir, customInstallDir, bootstrapPath, serverUrl, token, serviceAccount, servicePassword, managementAccount, elevatedAttempt, null);
        if (startService)
            return new InstallerCliParseResult(InstallerCliAction.Start, silent, purge, installDir, payloadDir, customInstallDir, bootstrapPath, serverUrl, token, serviceAccount, servicePassword, managementAccount, elevatedAttempt, null);
        if (stopService)
            return new InstallerCliParseResult(InstallerCliAction.Stop, silent, purge, installDir, payloadDir, customInstallDir, bootstrapPath, serverUrl, token, serviceAccount, servicePassword, managementAccount, elevatedAttempt, null);
        if (restartService)
            return new InstallerCliParseResult(InstallerCliAction.Restart, silent, purge, installDir, payloadDir, customInstallDir, bootstrapPath, serverUrl, token, serviceAccount, servicePassword, managementAccount, elevatedAttempt, null);

        if (string.IsNullOrWhiteSpace(bootstrapPath))
        {
            var adjacentBootstrap = Path.Combine(effectiveBaseDir, "enrolment-bootstrap.json");
            if (File.Exists(adjacentBootstrap))
            {
                bootstrapPath = adjacentBootstrap;
            }
            else
            {
                var parentDir = Directory.GetParent(effectiveBaseDir)?.FullName;
                if (!string.IsNullOrWhiteSpace(parentDir))
                {
                    var parentBootstrap = Path.Combine(parentDir, "enrolment-bootstrap.json");
                    if (File.Exists(parentBootstrap))
                        bootstrapPath = parentBootstrap;
                }
            }
        }

        return new InstallerCliParseResult(
            InstallerCliAction.Install,
            silent,
            purge,
            installDir,
            payloadDir,
            customInstallDir,
            bootstrapPath,
            serverUrl,
            token,
            serviceAccount,
            servicePassword,
            managementAccount,
            elevatedAttempt,
            null);
    }

    public static string[] BuildElevatedArguments(string[] originalArgs, string? managementSid)
    {
        var result = new List<string>(originalArgs.Length + 3);
        var hasManagementAccount = false;
        var hasElevatedAttempt = false;

        for (var i = 0; i < originalArgs.Length; i++)
        {
            var arg = originalArgs[i];
            if (arg == "--management-account")
                hasManagementAccount = true;
            else if (arg == "--elevated-attempt")
                hasElevatedAttempt = true;

            result.Add(arg);
        }

        if (!hasManagementAccount && !string.IsNullOrWhiteSpace(managementSid))
        {
            result.Add("--management-account");
            result.Add(managementSid);
        }

        if (!hasElevatedAttempt)
            result.Add("--elevated-attempt");

        return result.ToArray();
    }

    public static string BuildQuotedCommandLine(IEnumerable<string> args) =>
        string.Join(' ', args.Select(QuoteWindowsArgument));

    public static string QuoteWindowsArgument(string arg)
    {
        if (string.IsNullOrEmpty(arg))
            return "\"\"";

        var needsQuotes = arg.Any(ch => char.IsWhiteSpace(ch) || ch == '"');
        if (!needsQuotes)
            return arg;

        var sb = new StringBuilder();
        sb.Append('"');
        var backslashes = 0;
        foreach (var ch in arg)
        {
            if (ch == '\\')
            {
                backslashes++;
            }
            else if (ch == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(ch);
            }
        }

        if (backslashes > 0)
            sb.Append('\\', backslashes * 2);

        sb.Append('"');
        return sb.ToString();
    }

    public static string SanitizeArgsForLogging(IReadOnlyList<string> args)
    {
        if (args.Count == 0)
            return "(none)";

        var sanitized = new List<string>(args.Count);
        for (var i = 0; i < args.Count; i++)
        {
            var current = args[i];
            if (current is "--token" or "--service-password")
            {
                sanitized.Add(current);
                if (i + 1 < args.Count)
                {
                    sanitized.Add("<redacted>");
                    i++;
                }
            }
            else if (current.StartsWith("--token=", StringComparison.Ordinal))
            {
                sanitized.Add("--token=<redacted>");
            }
            else if (current.StartsWith("--service-password=", StringComparison.Ordinal))
            {
                sanitized.Add("--service-password=<redacted>");
            }
            else
            {
                sanitized.Add(current);
            }
        }

        return string.Join(' ', sanitized);
    }

    public static string GetHelpText() =>
        """
        RemoteDesktop Host Installer
        Usage:
          RemoteDesktop.Host.Installer.exe [action] [options]

        Actions (asInvoker by default; UAC requested only when required):
          (default)                        Install or upgrade RemoteDesktopHostService
          --status                         Query current service, agent, and IPC status (no UAC)
          --start                          Start RemoteDesktopHostService (no UAC if delegated permissions exist)
          --stop                           Stop RemoteDesktopHostService (no UAC if delegated permissions exist)
          --restart                        Restart RemoteDesktopHostService (no UAC if delegated permissions exist)
          --uninstall                      Uninstall service and application binaries (UAC required)
          --version, -v                    Display installer version and exit cleanly (no UAC)
          --help, -h                       Display this help message and exit cleanly (no UAC)

        Install / Upgrade Options:
          --bootstrap <path>               Path to enrolment-bootstrap.json issued by Backend API / Dashboard
          --server <url>                   Backend base URL (must be paired with --token)
          --token <token>                  Single-use enrolment token (must be paired with --server)
          --install-dir <path>             Custom installation directory (default: %ProgramFiles%\RemoteDesktop\Host)
          --payload-dir <path>             Payload directory containing Host.Service & Host.Agent binaries
          --service-account <account>      Service identity (LocalSystem [default] or NT AUTHORITY\LocalService)
          --service-password <secret>      Password for a custom domain/local service account (if required)
          --management-account <acct|sid>  Account or SID granted non-admin Start/Stop/Query SCM rights (default: installing user)
          --silent, /quiet, /S             Suppress interactive console output

        Uninstall Options:
          --purge                          Also remove %ProgramData%\RemoteDesktop (keys, config, and logs)

        Examples:
          RemoteDesktop.Host.Installer.exe --help
          RemoteDesktop.Host.Installer.exe --status
          RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json
          RemoteDesktop.Host.Installer.exe --server https://rdp.your-domain.example --token ENR-XXXX-YYYY --silent
          RemoteDesktop.Host.Installer.exe --restart
          RemoteDesktop.Host.Installer.exe --uninstall --silent
        """;

    public static string GetVersionString() =>
        typeof(InstallerCli).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(InstallerCli).Assembly.GetName().Version?.ToString()
        ?? "1.0.0";

    public static Task<int> RunAsync(
        string[] args,
        IHostInstallerActions? actions = null,
        TextWriter? stdout = null,
        TextWriter? stderr = null,
        string? baseDirectory = null,
        CancellationToken ct = default) =>
        RunAsync(args, actions, accessProbe: null, elevationLauncher: null, stdout, stderr, baseDirectory, ct);

    public static async Task<int> RunAsync(
        string[] args,
        IHostInstallerActions? actions,
        IServiceAccessProbe? accessProbe,
        IUacElevationLauncher? elevationLauncher,
        TextWriter? stdout = null,
        TextWriter? stderr = null,
        string? baseDirectory = null,
        CancellationToken ct = default)
    {
        var outWriter = stdout ?? Console.Out;
        var errWriter = stderr ?? Console.Error;
        var parsed = Parse(args, baseDirectory);

        if (parsed.Action == InstallerCliAction.ShowHelp)
        {
            outWriter.WriteLine(GetHelpText());
            return 0;
        }

        if (parsed.Action == InstallerCliAction.Version)
        {
            outWriter.WriteLine($"RemoteDesktop.Host.Installer {GetVersionString()}");
            return 0;
        }

        if (parsed.Action == InstallerCliAction.Error)
        {
            errWriter.WriteLine($"Error: {parsed.ErrorMessage}");
            errWriter.WriteLine();
            errWriter.WriteLine(GetHelpText());
            return 2;
        }

        var probe = accessProbe ?? new WindowsServiceAccessProbe();
        var decision = InstallerElevationPolicy.Evaluate(parsed, probe);
        if (decision.Outcome == ElevationOutcome.PreconditionFailed)
        {
            errWriter.WriteLine($"Error: {decision.Message}");
            return decision.ExitCode;
        }

        if (decision.Outcome == ElevationOutcome.LoopDetected)
        {
            errWriter.WriteLine($"Error: {decision.Message}");
            return decision.ExitCode;
        }

        if (decision.Outcome == ElevationOutcome.ElevateRequired)
        {
            if (!parsed.Silent && !string.IsNullOrWhiteSpace(decision.Message))
                outWriter.WriteLine(decision.Message);

            var launcher = elevationLauncher ?? new WindowsUacElevationLauncher();
            var managementSid = string.IsNullOrWhiteSpace(parsed.ManagementAccount)
                ? probe.GetCurrentUserSid()
                : null;
            return launcher.RelaunchElevated(args, managementSid, outWriter, errWriter);
        }

        string? logFile = null;
        try
        {
            var logDir = Path.Combine(HostInstallationEngine.GetProgramDataDirectory(), "Logs");
            Directory.CreateDirectory(logDir);
            var verb = parsed.Action.ToString().ToLowerInvariant();
            logFile = Path.Combine(logDir, $"host-{verb}-{DateTime.UtcNow:yyyyMMddHHmmss}.log");
        }
        catch
        {
            logFile = parsed.Action == InstallerCliAction.Status
                ? null
                : Path.Combine(Path.GetTempPath(), $"remotedesktop-host-{DateTime.UtcNow:yyyyMMddHHmmss}.log");
        }

        using var logger = new InstallerStreamLogger(logFile, parsed.Silent, outWriter);
        logger.Info($"RemoteDesktop Host Installer started (Action={parsed.Action}, Silent={parsed.Silent}, Args=\"{SanitizeArgsForLogging(args)}\").");
        if (!string.IsNullOrWhiteSpace(logFile))
            logger.Info($"Log file: {logFile}");

        var engine = actions ?? new HostInstallationEngine();
        var exitCode = parsed.Action switch
        {
            InstallerCliAction.Status => await engine.QueryStatusAsync(logger, ct),
            InstallerCliAction.Start => await engine.StartServiceCommandAsync(logger, ct),
            InstallerCliAction.Stop => await engine.StopServiceCommandAsync(logger, ct),
            InstallerCliAction.Restart => await engine.RestartServiceCommandAsync(logger, ct),
            InstallerCliAction.Uninstall => await engine.UninstallAsync(parsed.Purge, parsed.CustomInstallDirectory, logger, ct),
            InstallerCliAction.Install => await engine.InstallAsync(parsed.ToInstallOptions(), logger, ct),
            _ => 2
        };

        if (!parsed.Silent)
        {
            outWriter.WriteLine(exitCode == 0
                ? "Completed successfully."
                : $"Operation failed with exit code {exitCode}.{(string.IsNullOrWhiteSpace(logFile) ? string.Empty : $" Review log: {logFile}")}");
        }

        return exitCode;
    }

    private sealed class InstallerStreamLogger : IInstallLogger, IDisposable
    {
        private readonly StreamWriter? _writer;
        private readonly bool _silent;
        private readonly TextWriter _consoleOut;

        public InstallerStreamLogger(string? filePath, bool silent, TextWriter consoleOut)
        {
            _consoleOut = consoleOut;
            _silent = silent;
            if (!string.IsNullOrWhiteSpace(filePath))
            {
                try
                {
                    _writer = new StreamWriter(filePath, append: true) { AutoFlush = true };
                }
                catch
                {
                    _writer = null;
                }
            }
        }

        public void Info(string message) => Write("INFO", message);
        public void Warn(string message) => Write("WARN", message);
        public void Error(string message) => Write("ERROR", message);

        private void Write(string level, string message)
        {
            var sanitized = AuditSecretRedactor.Sanitize(message);
            var line = $"[{DateTimeOffset.UtcNow:O}] [{level}] {sanitized}";
            _writer?.WriteLine(line);
            if (!_silent)
                _consoleOut.WriteLine(line);
        }

        public void Dispose() => _writer?.Dispose();
    }
}
