using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RemoteDesktop.Media.Windows;

public enum CaptureExclusionMode
{
    NotApplicable = 0,
    DisplayAffinityExcluded = 1,
    PreviewSuppressedFallback = 2
}

public sealed record CaptureExclusionResult(
    bool IsExcludedFromCapture,
    CaptureExclusionMode Mode,
    string DiagnosticMessage,
    int? Win32ErrorCode = null);

public interface IWindowDisplayAffinityAdapter
{
    int OsBuildNumber { get; }
    bool TrySetWindowDisplayAffinity(IntPtr hwnd, uint affinity, out int win32Error);
    bool TryGetWindowDisplayAffinity(IntPtr hwnd, out uint affinity, out int win32Error);
}

[SupportedOSPlatform("windows")]
public sealed class Win32WindowDisplayAffinityAdapter : IWindowDisplayAffinityAdapter
{
    public static Win32WindowDisplayAffinityAdapter Instance { get; } = new();

    private Win32WindowDisplayAffinityAdapter()
    {
    }

    public int OsBuildNumber => Environment.OSVersion.Version.Build;

    public bool TrySetWindowDisplayAffinity(IntPtr hwnd, uint affinity, out int win32Error)
    {
        var ok = SetWindowDisplayAffinity(hwnd, affinity);
        win32Error = ok ? 0 : Marshal.GetLastWin32Error();
        return ok;
    }

    public bool TryGetWindowDisplayAffinity(IntPtr hwnd, out uint affinity, out int win32Error)
    {
        var ok = GetWindowDisplayAffinity(hwnd, out affinity);
        win32Error = ok ? 0 : Marshal.GetLastWin32Error();
        return ok;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint pdwAffinity);
}

/// <summary>
/// Prevents recursive desktop capture mirroring ("infinite mirror" loop) when a Host preview window
/// is open on the captured monitor. On Windows 10 2004+ (Build 19041+) and Windows 11, both
/// Windows Graphics Capture (WGC) and DWM-composed DXGI Desktop Duplication exclude windows marked
/// with WDA_EXCLUDEFROMCAPTURE. On older builds or restricted drivers, falls back cleanly to
/// suppressing the local preview bitmap during active capture without flickering or hiding other apps.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WindowCaptureExclusionHelper
{
    public const uint WdaNone = 0x00000000;
    public const uint WdaExcludeFromCapture = 0x00000011;
    public const int MinimumExcludeFromCaptureOsBuild = 19041;

    public static CaptureExclusionResult TryExcludeWindowFromCapture(
        IntPtr hwnd,
        IWindowDisplayAffinityAdapter? adapter = null)
    {
        if (hwnd == IntPtr.Zero)
        {
            return new CaptureExclusionResult(
                IsExcludedFromCapture: false,
                Mode: CaptureExclusionMode.NotApplicable,
                DiagnosticMessage: "Window handle is not initialized yet; capture exclusion will be applied once the window handle exists.");
        }

        adapter ??= Win32WindowDisplayAffinityAdapter.Instance;

        if (adapter.OsBuildNumber < MinimumExcludeFromCaptureOsBuild)
        {
            return new CaptureExclusionResult(
                IsExcludedFromCapture: false,
                Mode: CaptureExclusionMode.PreviewSuppressedFallback,
                DiagnosticMessage: $"Windows build {adapter.OsBuildNumber} is earlier than build {MinimumExcludeFromCaptureOsBuild}; local preview pauses automatically during active capture to prevent mirroring.");
        }

        if (!adapter.TrySetWindowDisplayAffinity(hwnd, WdaExcludeFromCapture, out var setErr))
        {
            return new CaptureExclusionResult(
                IsExcludedFromCapture: false,
                Mode: CaptureExclusionMode.PreviewSuppressedFallback,
                DiagnosticMessage: $"Could not enable OS capture exclusion (Win32 {setErr}); local preview pauses automatically during active capture to prevent mirroring.",
                Win32ErrorCode: setErr);
        }

        if (adapter.TryGetWindowDisplayAffinity(hwnd, out var currentAffinity, out var getErr)
            && currentAffinity == WdaExcludeFromCapture)
        {
            return new CaptureExclusionResult(
                IsExcludedFromCapture: true,
                Mode: CaptureExclusionMode.DisplayAffinityExcluded,
                DiagnosticMessage: "Capture mirror protection active (OS excludes Host Agent window from WGC and DWM-composed DXGI capture).");
        }

        // Some builds allow SetWindowDisplayAffinity to succeed silently even if affinity didn't stick.
        return new CaptureExclusionResult(
            IsExcludedFromCapture: false,
            Mode: CaptureExclusionMode.PreviewSuppressedFallback,
            DiagnosticMessage: $"OS capture exclusion verification fell back (Win32 {getErr}); local preview pauses during active capture to prevent mirroring.",
            Win32ErrorCode: getErr);
    }

    public static bool ShouldRenderLocalPreview(CaptureExclusionResult exclusion, bool isCaptureActive)
    {
        ArgumentNullException.ThrowIfNull(exclusion);
        return !isCaptureActive || exclusion.IsExcludedFromCapture;
    }
}
