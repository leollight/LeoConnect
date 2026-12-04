using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace RemoteDesktop.Windows;

public enum WindowsSupportTier
{
    Unsupported = 0,
    BestEffort = 1,
    OfficiallySupported = 2
}

public enum WindowsProductKind
{
    Unknown = 0,
    WorkstationClient = 1,
    ServerDesktop = 2,
    ServerCore = 3,
    DomainController = 4
}

public sealed record WindowsPlatformSnapshot(
    bool IsWindows,
    Version OsVersion,
    byte ProductType,
    string EditionId,
    string ProductName,
    string InstallationType,
    string DisplayVersion,
    Architecture OsArchitecture,
    Architecture ProcessArchitecture,
    bool IsWow64Process);

public sealed record WindowsPlatformAssessment(
    WindowsPlatformSnapshot Snapshot,
    string NormalizedOsName,
    string EffectiveEdition,
    WindowsProductKind ProductKind,
    WindowsSupportTier SupportTier,
    bool IsOsSupported,
    bool IsArchitectureSupported,
    bool IsPackageCompatible,
    bool SupportsWindowsGraphicsCapture,
    bool SupportsCursorCaptureToggle,
    bool SupportsDxgiDesktopDuplication,
    bool SupportsInteractiveDesktopAgent,
    IReadOnlyList<string> UnavailableFeatures,
    string? BlockReason,
    string SummaryLine);

public interface IWindowsPlatformProbe
{
    WindowsPlatformSnapshot GetSnapshot();
}

public sealed class LiveWindowsPlatformProbe : IWindowsPlatformProbe
{
    public static readonly LiveWindowsPlatformProbe Instance = new();

    public WindowsPlatformSnapshot GetSnapshot()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WindowsPlatformSnapshot(
                IsWindows: false,
                OsVersion: Environment.OSVersion.Version,
                ProductType: 0,
                EditionId: string.Empty,
                ProductName: RuntimeInformation.OSDescription,
                InstallationType: string.Empty,
                DisplayVersion: string.Empty,
                OsArchitecture: RuntimeInformation.OSArchitecture,
                ProcessArchitecture: RuntimeInformation.ProcessArchitecture,
                IsWow64Process: false);
        }

        return ReadWindowsSnapshot();
    }

    [SupportedOSPlatform("windows")]
    private static WindowsPlatformSnapshot ReadWindowsSnapshot()
    {
        var (version, productType) = GetTrueWindowsVersion();
        var (editionId, productName, installationType, displayVersion) = ReadCurrentVersionRegistry();
        var isWow64 = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess;

        return new WindowsPlatformSnapshot(
            IsWindows: true,
            OsVersion: version,
            ProductType: productType,
            EditionId: editionId,
            ProductName: productName,
            InstallationType: installationType,
            DisplayVersion: displayVersion,
            OsArchitecture: RuntimeInformation.OSArchitecture,
            ProcessArchitecture: RuntimeInformation.ProcessArchitecture,
            IsWow64Process: isWow64);
    }

    [SupportedOSPlatform("windows")]
    private static (Version Version, byte ProductType) GetTrueWindowsVersion()
    {
        try
        {
            var info = new RTL_OSVERSIONINFOEXW
            {
                dwOSVersionInfoSize = (uint)Marshal.SizeOf<RTL_OSVERSIONINFOEXW>()
            };

            if (RtlGetVersion(ref info) == 0 && info.dwMajorVersion > 0)
            {
                return (
                    new Version((int)info.dwMajorVersion, (int)info.dwMinorVersion, (int)info.dwBuildNumber, 0),
                    info.wProductType);
            }
        }
        catch
        {
            // Fall back to Environment.OSVersion if ntdll probe fails in restricted hosts.
        }

        return (Environment.OSVersion.Version, 1);
    }

    [SupportedOSPlatform("windows")]
    private static (string EditionId, string ProductName, string InstallationType, string DisplayVersion) ReadCurrentVersionRegistry()
    {
        try
        {
            using var baseKey = WindowsAclSecurity.OpenLocalMachineNativeKey();
            using var key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key is null)
                return (string.Empty, string.Empty, string.Empty, string.Empty);

            var editionId = key.GetValue("EditionID")?.ToString()?.Trim() ?? string.Empty;
            var productName = key.GetValue("ProductName")?.ToString()?.Trim() ?? string.Empty;
            var installationType = key.GetValue("InstallationType")?.ToString()?.Trim() ?? string.Empty;
            var displayVersion = key.GetValue("DisplayVersion")?.ToString()?.Trim()
                ?? key.GetValue("ReleaseId")?.ToString()?.Trim()
                ?? string.Empty;

            return (editionId, productName, installationType, displayVersion);
        }
        catch
        {
            return (string.Empty, string.Empty, string.Empty, string.Empty);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RTL_OSVERSIONINFOEXW
    {
        public uint dwOSVersionInfoSize;
        public uint dwMajorVersion;
        public uint dwMinorVersion;
        public uint dwBuildNumber;
        public uint dwPlatformId;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string? szCSDVersion;
        public ushort wServicePackMajor;
        public ushort wServicePackMinor;
        public ushort wSuiteMask;
        public byte wProductType;
        public byte wReserved;
    }

    [DllImport("ntdll.dll", CharSet = CharSet.Unicode)]
    private static extern int RtlGetVersion(ref RTL_OSVERSIONINFOEXW versionInformation);
}

public static class WindowsPlatformCompatibility
{
    public const int MinimumSupportedWindows10Build = 17763;
    public const int MinimumWindowsGraphicsCaptureBuild = 19041;
    public const int Windows11FirstBuild = 22000;

    private const byte VerNtWorkstation = 1;
    private const byte VerNtDomainController = 2;
    private const byte VerNtServer = 3;

    public static WindowsPlatformAssessment Assess(
        IWindowsPlatformProbe? probe = null,
        Architecture packageArchitecture = Architecture.X64)
    {
        var snapshot = (probe ?? LiveWindowsPlatformProbe.Instance).GetSnapshot();
        return Evaluate(snapshot, packageArchitecture);
    }

    public static WindowsPlatformAssessment Evaluate(
        WindowsPlatformSnapshot snapshot,
        Architecture packageArchitecture = Architecture.X64)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var unavailable = new List<string>();
        var edition = !string.IsNullOrWhiteSpace(snapshot.EditionId)
            ? snapshot.EditionId.Trim()
            : (!string.IsNullOrWhiteSpace(snapshot.ProductName) ? snapshot.ProductName.Trim() : "Unknown");

        if (!snapshot.IsWindows)
        {
            unavailable.Add("All Windows Host, Service, Agent, Named Pipe, DPAPI, and Screen Capture components");
            return new WindowsPlatformAssessment(
                snapshot,
                snapshot.ProductName,
                edition,
                WindowsProductKind.Unknown,
                WindowsSupportTier.Unsupported,
                IsOsSupported: false,
                IsArchitectureSupported: false,
                IsPackageCompatible: false,
                SupportsWindowsGraphicsCapture: false,
                SupportsCursorCaptureToggle: false,
                SupportsDxgiDesktopDuplication: false,
                SupportsInteractiveDesktopAgent: false,
                unavailable,
                "RemoteDesktop Windows Host components require Microsoft Windows (64-bit Windows 10/11).",
                $"{snapshot.ProductName} ({snapshot.OsArchitecture}) — Unsupported non-Windows OS");
        }

        var productKind = ClassifyProductKind(snapshot);
        var normalizedOs = NormalizeOsDisplayName(snapshot, productKind);
        var (archSupported, archBlockReason) = EvaluateArchitecture(snapshot, packageArchitecture);

        var major = snapshot.OsVersion.Major;
        var minor = snapshot.OsVersion.Minor;
        var build = snapshot.OsVersion.Build;

        var isLegacyWindows = major < 10;
        var isPre17763Windows10 = major == 10 && build < MinimumSupportedWindows10Build;
        var isServerCore = productKind == WindowsProductKind.ServerCore;
        var isLtscEdition = IsLtscEdition(snapshot.EditionId, snapshot.ProductName);

        WindowsSupportTier supportTier;
        bool isOsSupported;
        string? osBlockReason = null;

        if (isLegacyWindows)
        {
            isOsSupported = false;
            supportTier = WindowsSupportTier.Unsupported;
            osBlockReason =
                $"Detected legacy Windows ({normalizedOs}, version {major}.{minor}.{build}). " +
                "Windows 7, Windows 8, and Windows 8.1 are out of scope and unsupported. " +
                "Supported targets start at Windows 10 Enterprise LTSC 2019 (build 17763) and supported Windows 10/11 releases.";
        }
        else if (isServerCore)
        {
            isOsSupported = false;
            supportTier = WindowsSupportTier.Unsupported;
            osBlockReason =
                $"Detected {normalizedOs} (Server Core installation). " +
                "Windows Server Core lacks Desktop Experience, DWM, and WPF desktop dependencies required by RemoteDesktop.Host.Agent.";
        }
        else if (isPre17763Windows10)
        {
            isOsSupported = false;
            supportTier = WindowsSupportTier.Unsupported;
            osBlockReason =
                $"Detected {normalizedOs} (build {build}). " +
                $"Minimum supported build is {MinimumSupportedWindows10Build} (Windows 10 Enterprise LTSC 2019).";
        }
        else if (productKind is WindowsProductKind.ServerDesktop or WindowsProductKind.DomainController)
        {
            // Server 2019/2022/2025 Desktop Experience can run console-session workflows conditionally,
            // while RDS multi-session capture and Server Core remain unsupported.
            isOsSupported = true;
            supportTier = WindowsSupportTier.BestEffort;
            unavailable.Add("Multi-session RDS user capture (Host supervises active console session only)");
        }
        else if (build >= Windows11FirstBuild)
        {
            isOsSupported = true;
            supportTier = WindowsSupportTier.OfficiallySupported;
        }
        else if (isLtscEdition && build is >= MinimumSupportedWindows10Build)
        {
            // Windows 10 Enterprise LTSC 2019 (17763), Enterprise LTSC 2021 (19044), IoT Enterprise LTSC
            isOsSupported = true;
            supportTier = WindowsSupportTier.OfficiallySupported;
        }
        else if (build >= MinimumWindowsGraphicsCaptureBuild)
        {
            // Windows 10 Home/Pro/Education/Enterprise 2004–22H2 (19041–19045): allowed on best-effort basis;
            // explicitly distinguished from officially supported .NET 10 LTSC / Windows 11 configurations.
            isOsSupported = true;
            supportTier = WindowsSupportTier.BestEffort;
            unavailable.Add("Non-LTSC Windows 10 servicing notice: supported on best-effort basis (not an official .NET 10 Home/Pro configuration without ESU)");
        }
        else
        {
            // Non-LTSC consumer/general Windows 10 builds 17763–19040 (EOL 1809/1903/1909)
            isOsSupported = false;
            supportTier = WindowsSupportTier.Unsupported;
            osBlockReason =
                $"Detected non-LTSC Windows 10 {edition} (build {build}). " +
                "End-of-life consumer Windows 10 builds below 19041 are unsupported; use Windows 10 Enterprise LTSC 2019+ (17763/19044), Windows 10 22H2 (19045, best-effort), or Windows 11.";
        }

        var supportsWgc = isOsSupported && !isServerCore && major == 10 && build >= MinimumWindowsGraphicsCaptureBuild;
        var supportsCursorToggle = supportsWgc;
        var supportsDxgi = isOsSupported && !isServerCore && (major > 6 || (major == 6 && minor >= 2));
        var supportsAgent = isOsSupported && !isServerCore;

        if (!isOsSupported)
        {
            unavailable.Add("Host Service installation and unattended desktop execution are disabled on this OS.");
        }
        else if (!supportsWgc)
        {
            unavailable.Add($"WindowsGraphicsCapture (requires Windows 10 build {MinimumWindowsGraphicsCaptureBuild}+; using DXGI Desktop Duplication fallback)");
            unavailable.Add($"Per-capture cursor visibility toggle (requires Windows 10 build {MinimumWindowsGraphicsCaptureBuild}+)");
        }

        if (isOsSupported && !archSupported)
        {
            unavailable.Add($"Host binaries ({packageArchitecture} package cannot natively support {snapshot.OsArchitecture})");
        }

        var finalSupported = isOsSupported && archSupported;
        var effectiveTier = finalSupported ? supportTier : WindowsSupportTier.Unsupported;
        var blockReason = CombineBlockReasons(osBlockReason, archBlockReason);
        var versionText = string.IsNullOrWhiteSpace(snapshot.DisplayVersion)
            ? $"build {build}"
            : $"{snapshot.DisplayVersion} build {build}";
        var summary =
            $"{normalizedOs} ({versionText}, Edition={edition}, OSArch={snapshot.OsArchitecture}, ProcessArch={snapshot.ProcessArchitecture}, Tier={effectiveTier})";

        return new WindowsPlatformAssessment(
            snapshot,
            normalizedOs,
            edition,
            productKind,
            effectiveTier,
            isOsSupported,
            archSupported,
            finalSupported,
            supportsWgc,
            supportsCursorToggle,
            supportsDxgi,
            supportsAgent,
            unavailable,
            blockReason,
            summary);
    }

    private static WindowsProductKind ClassifyProductKind(WindowsPlatformSnapshot snapshot)
    {
        if (snapshot.ProductType == VerNtWorkstation)
        {
            return snapshot.InstallationType.Equals("Server Core", StringComparison.OrdinalIgnoreCase)
                ? WindowsProductKind.ServerCore
                : WindowsProductKind.WorkstationClient;
        }

        if (snapshot.InstallationType.Equals("Server Core", StringComparison.OrdinalIgnoreCase)
            || snapshot.ProductName.Contains("Server Core", StringComparison.OrdinalIgnoreCase))
        {
            return WindowsProductKind.ServerCore;
        }

        return snapshot.ProductType == VerNtDomainController
            ? WindowsProductKind.DomainController
            : WindowsProductKind.ServerDesktop;
    }

    private static string NormalizeOsDisplayName(WindowsPlatformSnapshot snapshot, WindowsProductKind kind)
    {
        var major = snapshot.OsVersion.Major;
        var minor = snapshot.OsVersion.Minor;
        var build = snapshot.OsVersion.Build;

        if (major < 10)
        {
            return (major, minor) switch
            {
                (6, 1) => "Windows 7 / Server 2008 R2",
                (6, 2) => "Windows 8 / Server 2012",
                (6, 3) => "Windows 8.1 / Server 2012 R2",
                _ => $"Windows {major}.{minor}"
            };
        }

        if (kind is WindowsProductKind.ServerDesktop or WindowsProductKind.ServerCore or WindowsProductKind.DomainController)
        {
            return build switch
            {
                >= 26100 => "Windows Server 2025",
                >= 20348 => "Windows Server 2022",
                >= 17763 => "Windows Server 2019",
                >= 14393 => "Windows Server 2016",
                _ => !string.IsNullOrWhiteSpace(snapshot.ProductName) ? snapshot.ProductName : $"Windows Server (build {build})"
            };
        }

        if (build >= Windows11FirstBuild)
            return "Windows 11";

        if (IsLtscEdition(snapshot.EditionId, snapshot.ProductName))
        {
            return build switch
            {
                >= 19044 => "Windows 10 Enterprise LTSC 2021",
                17763 => "Windows 10 Enterprise LTSC 2019",
                _ => "Windows 10 Enterprise LTSC"
            };
        }

        return "Windows 10";
    }

    private static bool IsLtscEdition(string editionId, string productName) =>
        editionId.Equals("EnterpriseS", StringComparison.OrdinalIgnoreCase)
        || editionId.Equals("EnterpriseSN", StringComparison.OrdinalIgnoreCase)
        || editionId.Equals("IoTEnterpriseS", StringComparison.OrdinalIgnoreCase)
        || editionId.Equals("IoTEnterpriseSK", StringComparison.OrdinalIgnoreCase)
        || productName.Contains("LTSC", StringComparison.OrdinalIgnoreCase)
        || productName.Contains("LTSB", StringComparison.OrdinalIgnoreCase);

    private static (bool Supported, string? Reason) EvaluateArchitecture(
        WindowsPlatformSnapshot snapshot,
        Architecture packageArchitecture)
    {
        if (snapshot.OsArchitecture == Architecture.Arm64)
        {
            return (
                false,
                $"Detected Windows ARM64 OS (process architecture: {snapshot.ProcessArchitecture}). " +
                "Native win-arm64 Host packages and ARM64 runtime verification are not available in Stage 2A.3; x64 emulation is not advertised or supported for service installation.");
        }

        if (snapshot.OsArchitecture == Architecture.X86)
        {
            return (
                false,
                "Detected 32-bit Windows (x86). This RemoteDesktop Host package targets 64-bit Windows (x64) and cannot run on 32-bit operating systems.");
        }

        if (snapshot.OsArchitecture != Architecture.X64)
        {
            return (
                false,
                $"Unsupported Windows OS architecture '{snapshot.OsArchitecture}'. Only x64 is supported by this package.");
        }

        if (packageArchitecture != Architecture.X64 || snapshot.ProcessArchitecture != Architecture.X64 || snapshot.IsWow64Process)
        {
            return (
                false,
                $"Architecture mismatch: OS is {snapshot.OsArchitecture}, but process/package architecture is {snapshot.ProcessArchitecture} (package target: {packageArchitecture}). Install the native win-x64 package on x64 Windows.");
        }

        return (true, null);
    }

    private static string? CombineBlockReasons(string? first, string? second) =>
        (string.IsNullOrWhiteSpace(first), string.IsNullOrWhiteSpace(second)) switch
        {
            (true, true) => null,
            (false, true) => first,
            (true, false) => second,
            (false, false) => $"{first} {second}"
        };
}
