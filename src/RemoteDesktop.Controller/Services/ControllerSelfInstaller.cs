using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;

namespace RemoteDesktop.Controller.Services;

public sealed record ControllerSelfInstallResult(
    bool Success,
    bool LaunchedExternalInstaller,
    string? InstallDirectory,
    string? InstalledExecutablePath,
    string Message);

/// <summary>
/// Allows LeoConnect.Controller.exe to detect when it was opened directly from an extracted/portable folder
/// instead of being installed into Windows, and offers a real 1-click system install (launching the bundled
/// LeoConnect.Controller.Installer.exe if present alongside it, or performing a clean per-user install with
/// Control Panel registration under "Leo Connect" / Publisher "DAVINCII" and Desktop + Start Menu shortcuts).
/// </summary>
[SupportedOSPlatform("windows")]
public static class ControllerSelfInstaller
{
    public const string ProductDisplayName = "Leo Connect";
    public const string PublisherName = "DAVINCII";
    public const string ControllerExecutableName = "LeoConnect.Controller.exe";
    public const string InstallerExecutableName = "LeoConnect.Controller.Installer.exe";
    public const string UninstallRegistrySubKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\LeoConnect";
    public const string LegacyUninstallRegistrySubKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\RemoteDesktopController";

    public static string GetDefaultInstallDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "Programs", "LeoConnect", "Controller");
    }

    public static bool IsRunningFromInstalledLocation()
    {
        try
        {
            var baseDir = NormalizeDir(AppContext.BaseDirectory);
            var defaultDir = NormalizeDir(GetDefaultInstallDirectory());
            if (string.Equals(baseDir, defaultDir, StringComparison.OrdinalIgnoreCase))
                return true;

            using var key = Registry.CurrentUser.OpenSubKey(UninstallRegistrySubKey);
            var registeredLoc = key?.GetValue("InstallLocation") as string;
            if (!string.IsNullOrWhiteSpace(registeredLoc)
                && string.Equals(baseDir, NormalizeDir(registeredLoc), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        catch
        {
            // Fall through to portable detection.
        }

        return false;
    }

    public static string? TryFindSiblingSetupInstaller()
    {
        try
        {
            var baseDir = NormalizeDir(AppContext.BaseDirectory);
            var parentDir = Directory.GetParent(baseDir)?.FullName;
            var candidates = new List<string>
            {
                Path.Combine(baseDir, InstallerExecutableName)
            };

            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                candidates.Add(Path.Combine(parentDir, "ControllerSetup", InstallerExecutableName));
                candidates.Add(Path.Combine(parentDir, InstallerExecutableName));
            }

            foreach (var candidate in candidates)
            {
                if (File.Exists(candidate))
                    return candidate;
            }
        }
        catch
        {
            // Ignore probe errors.
        }

        return null;
    }

    public static ControllerSelfInstallResult InstallOrLaunchSetup(
        string? sourceDirectoryOverride = null,
        string? installDirectoryOverride = null,
        bool preferExternalSetup = true,
        bool writeRegistryAndShortcuts = true)
    {
        if (preferExternalSetup && string.IsNullOrWhiteSpace(sourceDirectoryOverride))
        {
            var externalInstaller = TryFindSiblingSetupInstaller();
            if (!string.IsNullOrWhiteSpace(externalInstaller))
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = externalInstaller,
                        WorkingDirectory = Path.GetDirectoryName(externalInstaller) ?? AppContext.BaseDirectory,
                        UseShellExecute = true
                    });
                    return new ControllerSelfInstallResult(
                        Success: true,
                        LaunchedExternalInstaller: true,
                        InstallDirectory: GetDefaultInstallDirectory(),
                        InstalledExecutablePath: Path.Combine(GetDefaultInstallDirectory(), ControllerExecutableName),
                        Message: "Opened Leo Connect Setup wizard. Complete installation to register Leo Connect (DAVINCII) in Windows Control Panel and Start Menu.");
                }
                catch
                {
                    // Fall through to built-in per-user installer below.
                }
            }
        }

        var sourceDir = NormalizeDir(string.IsNullOrWhiteSpace(sourceDirectoryOverride)
            ? AppContext.BaseDirectory
            : sourceDirectoryOverride);
        var installDir = NormalizeDir(string.IsNullOrWhiteSpace(installDirectoryOverride)
            ? GetDefaultInstallDirectory()
            : installDirectoryOverride);

        if (!Directory.Exists(sourceDir))
        {
            return new ControllerSelfInstallResult(false, false, installDir, null, $"Source folder not found: {sourceDir}");
        }

        Directory.CreateDirectory(installDir);

        if (!string.Equals(sourceDir, installDir, StringComparison.OrdinalIgnoreCase))
        {
            CopyDirectoryRecursive(sourceDir, installDir);
        }

        var installedExe = Path.Combine(installDir, ControllerExecutableName);
        if (!File.Exists(installedExe))
        {
            var currentExe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(currentExe) && File.Exists(currentExe))
            {
                File.Copy(currentExe, installedExe, overwrite: true);
            }
        }

        if (!File.Exists(installedExe))
        {
            return new ControllerSelfInstallResult(false, false, installDir, null, $"Installed executable was not found at {installedExe}.");
        }

        if (writeRegistryAndShortcuts)
        {
            var version = typeof(ControllerSelfInstaller).Assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? typeof(ControllerSelfInstaller).Assembly.GetName().Version?.ToString(3)
                ?? "1.0.0";

            WriteUninstallRegistration(installDir, installedExe, version);
            CreateShortcuts(installedExe, installDir);
        }

        return new ControllerSelfInstallResult(
            Success: true,
            LaunchedExternalInstaller: false,
            InstallDirectory: installDir,
            InstalledExecutablePath: installedExe,
            Message: $"Leo Connect is now installed to {installDir} and registered in Windows Control Panel under Publisher '{PublisherName}'.");
    }

    public static void UninstallSelfAndScheduleCleanup(bool removeUserConfig = false)
    {
        var installDir = GetDefaultInstallDirectory();
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(UninstallRegistrySubKey);
            var registeredLoc = key?.GetValue("InstallLocation") as string;
            if (!string.IsNullOrWhiteSpace(registeredLoc))
                installDir = registeredLoc;
        }
        catch
        {
            // Keep default install dir.
        }

        RemoveShortcuts();

        try { Registry.CurrentUser.DeleteSubKeyTree(UninstallRegistrySubKey, throwOnMissingSubKey: false); } catch { }
        try { Registry.CurrentUser.DeleteSubKeyTree(LegacyUninstallRegistrySubKey, throwOnMissingSubKey: false); } catch { }

        if (removeUserConfig)
        {
            try
            {
                var cfgDir = Path.GetDirectoryName(ControllerConfigStore.GetConfigPath());
                if (!string.IsNullOrWhiteSpace(cfgDir) && Directory.Exists(cfgDir))
                    Directory.Delete(cfgDir, recursive: true);
            }
            catch
            {
                // Best-effort config cleanup.
            }
        }

        try
        {
            if (Directory.Exists(installDir))
            {
                var cmdScript = $"ping 127.0.0.1 -n 3 > nul & rmdir /s /q \"{installDir}\"";
                Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c {cmdScript}",
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
            }
        }
        catch
        {
            // Best-effort folder cleanup after process exit.
        }
    }

    private static void WriteUninstallRegistration(string installDir, string installedExe, string version)
    {
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(LegacyUninstallRegistrySubKey, throwOnMissingSubKey: false);
        }
        catch
        {
            // Ignore legacy cleanup failure.
        }

        using var key = Registry.CurrentUser.CreateSubKey(UninstallRegistrySubKey);
        if (key is null)
            return;

        key.SetValue("DisplayName", ProductDisplayName, RegistryValueKind.String);
        key.SetValue("Publisher", PublisherName, RegistryValueKind.String);
        key.SetValue("DisplayVersion", version, RegistryValueKind.String);
        key.SetValue("InstallLocation", installDir, RegistryValueKind.String);
        key.SetValue("DisplayIcon", $"{installedExe},0", RegistryValueKind.String);
        key.SetValue("UninstallString", $"\"{installedExe}\" --uninstall-self", RegistryValueKind.String);
        key.SetValue("QuietUninstallString", $"\"{installedExe}\" --uninstall-self --silent", RegistryValueKind.String);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
    }

    private static void CreateShortcuts(string targetExe, string workingDir)
    {
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var startMenu = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Programs),
            ProductDisplayName);

        // Clean up any legacy RemoteDesktop shortcuts.
        TryDeleteFile(Path.Combine(desktop, "RemoteDesktop.lnk"));
        var legacyStartDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "RemoteDesktop");
        try { if (Directory.Exists(legacyStartDir)) Directory.Delete(legacyStartDir, true); } catch { }

        Directory.CreateDirectory(startMenu);
        CreateShellLink(Path.Combine(desktop, $"{ProductDisplayName}.lnk"), targetExe, workingDir, $"{ProductDisplayName} by {PublisherName}");
        CreateShellLink(Path.Combine(startMenu, $"{ProductDisplayName}.lnk"), targetExe, workingDir, $"{ProductDisplayName} by {PublisherName}");
    }

    private static void RemoveShortcuts()
    {
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        TryDeleteFile(Path.Combine(desktop, $"{ProductDisplayName}.lnk"));
        TryDeleteFile(Path.Combine(desktop, "RemoteDesktop.lnk"));

        var startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), ProductDisplayName);
        try { if (Directory.Exists(startMenu)) Directory.Delete(startMenu, true); } catch { }

        var legacyStartDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "RemoteDesktop");
        try { if (Directory.Exists(legacyStartDir)) Directory.Delete(legacyStartDir, true); } catch { }
    }

    private static void CopyDirectoryRecursive(string sourceDir, string destinationDir)
    {
        Directory.CreateDirectory(destinationDir);
        foreach (var file in Directory.GetFiles(sourceDir))
        {
            var destFile = Path.Combine(destinationDir, Path.GetFileName(file));
            File.Copy(file, destFile, overwrite: true);
        }

        foreach (var dir in Directory.GetDirectories(sourceDir))
        {
            var name = Path.GetFileName(dir);
            if (string.Equals(name, "logs", StringComparison.OrdinalIgnoreCase))
                continue;
            CopyDirectoryRecursive(dir, Path.Combine(destinationDir, name));
        }
    }

    private static void CreateShellLink(string shortcutPath, string targetPath, string workingDirectory, string description)
    {
        var link = (IShellLinkW)(object)new ShellLinkCom();
        try
        {
            link.SetPath(targetPath);
            link.SetWorkingDirectory(workingDirectory);
            link.SetDescription(description);
            link.SetIconLocation(targetPath, 0);
            ((IPersistFileCom)link).Save(shortcutPath, false);
        }
        finally
        {
            Marshal.ReleaseComObject(link);
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Ignore cleanup errors.
        }
    }

    private static string NormalizeDir(string path) =>
        Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private sealed class ShellLinkCom
    {
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010B-0000-0000-C000-000000000046")]
    private interface IPersistFileCom
    {
        void GetClassID(out Guid pClassID);
        [PreserveSig]
        int IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }
}
