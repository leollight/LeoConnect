using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RemoteDesktop.Media.Windows;

[SupportedOSPlatform("windows")]
public static unsafe class Win32MonitorEnumerator
{
    private const uint MONITORINFOF_PRIMARY = 1;
    private const uint DESKTOP_READOBJECTS = 0x0001;
    private const uint DESKTOP_SWITCHDESKTOP = 0x0100;
    private static readonly IntPtr DpiAwarenessContextPerMonitorAwareV2 = new(-4);
    private static int _dpiInitAttempted;

    public static void EnsurePerMonitorDpiAwareness()
    {
        if (Interlocked.Exchange(ref _dpiInitAttempted, 1) != 0)
            return;

        try
        {
            SetProcessDpiAwarenessContext(DpiAwarenessContextPerMonitorAwareV2);
        }
        catch
        {
            // Ignore on older OS builds or when already locked by process manifest/host.
        }
    }

    public static IReadOnlyList<MonitorInfo> EnumerateMonitors()
    {
        EnsurePerMonitorDpiAwareness();
        var raw = new List<(string DeviceName, int Left, int Top, int Width, int Height, bool IsPrimary, long Handle)>();
        var gcHandle = GCHandle.Alloc(raw);
        try
        {
            EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, &MonitorEnumCallback, GCHandle.ToIntPtr(gcHandle));
        }
        finally
        {
            gcHandle.Free();
        }

        // Order primary monitor first so monitor index 0 consistently targets the primary display.
        var ordered = raw
            .OrderByDescending(m => m.IsPrimary)
            .ThenBy(m => m.Left)
            .ThenBy(m => m.Top)
            .Select((m, idx) => new MonitorInfo(idx, m.DeviceName, m.Left, m.Top, m.Width, m.Height, m.IsPrimary, m.Handle))
            .ToList();

        return ordered;
    }

    public static MonitorInfo ResolveMonitor(int monitorIndex)
    {
        var monitors = EnumerateMonitors();
        if (monitors.Count == 0)
            throw new CaptureSessionUnavailableException("No active display monitors were detected in this interactive session.");

        if (monitorIndex < 0 || monitorIndex >= monitors.Count)
            return monitors[0];

        return monitors[monitorIndex];
    }

    public static bool IsInputDesktopAvailable()
    {
        var hDesk = OpenInputDesktop(0, false, DESKTOP_READOBJECTS | DESKTOP_SWITCHDESKTOP);
        if (hDesk == IntPtr.Zero)
            return false;

        try
        {
            var nameBuf = new char[128];
            fixed (char* ptr = nameBuf)
            {
                if (!GetUserObjectInformationW(hDesk, 2 /* UOI_NAME */, ptr, (uint)(nameBuf.Length * sizeof(char)), out _))
                    return true;

                var desktopName = new string(ptr).TrimEnd('\0');
                return !string.Equals(desktopName, "Winlogon", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(desktopName, "Screen-saver", StringComparison.OrdinalIgnoreCase);
            }
        }
        finally
        {
            CloseDesktop(hDesk);
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvStdcall) })]
    private static int MonitorEnumCallback(IntPtr hMonitor, IntPtr hdcMonitor, RECT* lprcMonitor, IntPtr dwData)
    {
        var handle = GCHandle.FromIntPtr(dwData);
        if (handle.Target is List<(string, int, int, int, int, bool, long)> list)
        {
            var info = new MONITORINFOEXW { cbSize = (uint)sizeof(MONITORINFOEXW) };
            if (GetMonitorInfoW(hMonitor, &info))
            {
                var name = new string(info.szDevice).TrimEnd('\0');
                var width = info.rcMonitor.right - info.rcMonitor.left;
                var height = info.rcMonitor.bottom - info.rcMonitor.top;
                var isPrimary = (info.dwFlags & MONITORINFOF_PRIMARY) != 0;
                if (width > 0 && height > 0)
                {
                    list.Add((name, info.rcMonitor.left, info.rcMonitor.top, width, height, isPrimary, hMonitor.ToInt64()));
                }
            }
        }
        return 1;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int left;
        public int top;
        public int right;
        public int bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MONITORINFOEXW
    {
        public uint cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
        public fixed char szDevice[32];
    }

    [DllImport("user32.dll")]
    private static extern bool EnumDisplayMonitors(
        IntPtr hdc,
        IntPtr lprcClip,
        delegate* unmanaged[Stdcall]<IntPtr, IntPtr, RECT*, IntPtr, int> lpfnEnum,
        IntPtr dwData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetMonitorInfoW(IntPtr hMonitor, MONITORINFOEXW* lpmi);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, char* pvInfo, uint nLength, out uint lpnLengthNeeded);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr value);
}
