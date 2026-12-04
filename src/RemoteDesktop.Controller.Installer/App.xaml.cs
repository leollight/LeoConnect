using System.Windows;

namespace RemoteDesktop.Controller.Installer;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var args = e.Args;
        if (args.Any(a => a is "--version" or "-v"))
        {
            Console.WriteLine($"LeoConnect.Controller.Installer {ControllerInstallationEngine.GetInstallerVersionString()}");
            Console.Out.Flush();
            Shutdown(0);
            return;
        }

        var installDir = ReadArgValue(args, "--install-dir") ?? ControllerInstallationEngine.GetDefaultInstallDirectory();
        var payloadDir = ReadArgValue(args, "--payload-dir") ?? ControllerInstallationEngine.ResolveDefaultPayloadDirectory();
        var isUninstall = args.Any(a => string.Equals(a, "--uninstall", StringComparison.OrdinalIgnoreCase));
        var isSilent = args.Any(a => string.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase)
                                  || string.Equals(a, "/S", StringComparison.OrdinalIgnoreCase));
        var purge = args.Any(a => string.Equals(a, "--purge", StringComparison.OrdinalIgnoreCase));
        var noDesktop = args.Any(a => string.Equals(a, "--no-desktop-shortcut", StringComparison.OrdinalIgnoreCase));
        var launch = args.Any(a => string.Equals(a, "--launch", StringComparison.OrdinalIgnoreCase));

        if (isSilent)
        {
            var engine = new ControllerInstallationEngine();
            ControllerInstallResult result;
            if (isUninstall)
            {
                result = await engine.UninstallAsync(
                    new ControllerUninstallOptions(installDir, purge, Silent: true),
                    progress: null,
                    CancellationToken.None);
            }
            else
            {
                result = await engine.InstallOrUpgradeAsync(
                    new ControllerInstallOptions(payloadDir, installDir, !noDesktop, launch, Silent: true),
                    progress: null,
                    CancellationToken.None);
            }

            Shutdown(result.Success ? 0 : 1);
            return;
        }

        var win = new MainWindow(installDir, payloadDir, isUninstall);
        MainWindow = win;
        win.Show();
    }

    private static string? ReadArgValue(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }
}
