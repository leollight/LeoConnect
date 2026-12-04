using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Host.Installer;

// Developer / release packaging helper:
//   LeoConnect.Host.Installer.exe --pack-setup <stageDir> <outputSetupExe> [--base-exe <exePath>] [--exclude-root <fileName>]
if (args.Length > 0 && string.Equals(args[0], "--pack-setup", StringComparison.OrdinalIgnoreCase))
{
    if (args.Length < 3)
    {
        Console.Error.WriteLine("Usage: --pack-setup <stageDirectory> <outputSetupExe> [--base-exe <baseExePath>] [--exclude-root <fileName>]");
        return 2;
    }

    var stageDir = args[1];
    var outputSetupExe = args[2];
    var baseExe = Environment.ProcessPath;
    string? excludeRoot = null;

    for (var i = 3; i < args.Length - 1; i++)
    {
        if (string.Equals(args[i], "--base-exe", StringComparison.OrdinalIgnoreCase))
            baseExe = args[++i];
        else if (string.Equals(args[i], "--exclude-root", StringComparison.OrdinalIgnoreCase))
            excludeRoot = args[++i];
    }

    if (string.IsNullOrWhiteSpace(baseExe) || !File.Exists(baseExe))
    {
        Console.Error.WriteLine("Error: Base Host Installer executable could not be resolved.");
        return 2;
    }

    try
    {
        HostSetupBundleCodec.CreateSelfExtractingSetupExe(baseExe, stageDir, outputSetupExe, excludeRoot);
        var info = HostSetupBundleCodec.InspectFile(outputSetupExe);
        if (!info.IsValidPeHeader || info.BasePayloadSection is null || info.Error is not null)
        {
            Console.Error.WriteLine($"Error: Generated setup executable failed self-verification: {info.Error ?? "missing payload section"}");
            return 1;
        }
        Console.WriteLine($"Packed self-extracting Windows installer: {outputSetupExe} ({new FileInfo(outputSetupExe).Length:N0} bytes)");
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Error packing setup executable: {ex.Message}");
        return 1;
    }
}

var skipSelfExtract = args.Any(a =>
    a is "--help" or "-h" or "/?" or "/help"
      or "--version" or "-v" or "/version"
      or "--uninstall" or "/uninstall"
      or "--status" or "--start" or "--stop" or "--restart")
    || HasExistingDirectoryArg(args, "--package-root")
    || HasExistingDirectoryArg(args, "--payload-dir");

string? extractedSetupRoot = null;
var effectiveArgs = args;

try
{
    var processPath = Environment.ProcessPath;
    if (!skipSelfExtract
        && !string.IsNullOrWhiteSpace(processPath)
        && HostSetupBundleCodec.HasEmbeddedSetupPayload(processPath))
    {
        var tempExtractDir = Path.Combine(Path.GetTempPath(), $"LeoConnect-Setup-{Guid.NewGuid():N}");
        if (!HostSetupBundleCodec.TryExtractEmbeddedSections(
                processPath,
                tempExtractDir,
                out _,
                out _,
                out var extractErr))
        {
            var errMsg = $"Could not prepare installer files: {extractErr ?? "The setup executable appears incomplete or corrupted."}\n\nTip: Try downloading the ZIP Package option from your invitation page, extracting all files, and running the installer inside.";
            Console.Error.WriteLine(errMsg);
            if (Environment.UserInteractive && !Console.IsInputRedirected)
            {
                System.Windows.MessageBox.Show(errMsg, "Leo Connect Setup", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            }
            return 1;
        }

        extractedSetupRoot = tempExtractDir;
    }

    var launchGui = effectiveArgs.Any(a => string.Equals(a, "--gui", StringComparison.OrdinalIgnoreCase))
        || (effectiveArgs.Length == 0 && Environment.UserInteractive && !Console.IsInputRedirected);

    if (launchGui)
    {
        var filtered = effectiveArgs
            .Where(a => !string.Equals(a, "--gui", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (!string.IsNullOrWhiteSpace(extractedSetupRoot) && !HasFlag(filtered, "--package-root"))
        {
            filtered.Add("--package-root");
            filtered.Add(extractedSetupRoot);
        }
        return HostWizardLauncher.RunWizard(filtered.ToArray());
    }

    if (!string.IsNullOrWhiteSpace(extractedSetupRoot))
    {
        var cliArgs = effectiveArgs.ToList();
        if (!HasFlag(cliArgs, "--payload-dir"))
        {
            var extractedPayload = Path.Combine(extractedSetupRoot, "Payload");
            cliArgs.Add("--payload-dir");
            cliArgs.Add(Directory.Exists(extractedPayload) ? extractedPayload : extractedSetupRoot);
        }
        return await InstallerCli.RunAsync(cliArgs.ToArray(), baseDirectory: extractedSetupRoot);
    }

    return await InstallerCli.RunAsync(effectiveArgs);
}
finally
{
    if (!string.IsNullOrWhiteSpace(extractedSetupRoot) && Directory.Exists(extractedSetupRoot))
    {
        try
        {
            Directory.Delete(extractedSetupRoot, recursive: true);
        }
        catch
        {
            // Best-effort cleanup of temporary self-extraction directory.
        }
    }
}

static bool HasFlag(IEnumerable<string> input, string flag) =>
    input.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));

static bool HasExistingDirectoryArg(string[] input, string flag)
{
    for (var i = 0; i < input.Length - 1; i++)
    {
        if (string.Equals(input[i], flag, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(input[i + 1])
            && Directory.Exists(input[i + 1]))
        {
            return true;
        }
    }
    return false;
}
