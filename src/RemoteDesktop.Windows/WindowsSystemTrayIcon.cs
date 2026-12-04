using System.Runtime.InteropServices;

namespace RemoteDesktop.Windows;

/// <summary>
/// Lightweight Win32 Shell_NotifyIcon helper for the standard Leo Connect Host Agent system tray icon.
/// </summary>
public sealed class WindowsSystemTrayIcon : IDisposable
{
    private const int NimAdd = 0x00000000;
    private const int NimModify = 0x00000001;
    private const int NimDelete = 0x00000002;
    private const int NifIcon = 0x00000002;
    private const int NifTip = 0x00000004;
    private const uint ImageIcon = 1;
    private const uint LrLoadFromFile = 0x00000010;
    private const uint LrDefaultSize = 0x00000040;
    private const int IdiApplication = 32512;

    private readonly IntPtr _hwnd;
    private readonly uint _iconId;
    private IntPtr _hIcon;
    private bool _ownsIconHandle;
    private bool _added;
    private bool _disposed;

    public WindowsSystemTrayIcon(IntPtr hwnd, string? iconPath, string tooltip)
    {
        _hwnd = hwnd;
        _iconId = 1001;
        if (!OperatingSystem.IsWindows() || _hwnd == IntPtr.Zero)
            return;

        if (!string.IsNullOrWhiteSpace(iconPath) && File.Exists(iconPath))
        {
            _hIcon = LoadImage(IntPtr.Zero, iconPath, ImageIcon, 16, 16, LrLoadFromFile);
            _ownsIconHandle = _hIcon != IntPtr.Zero;
        }

        if (_hIcon == IntPtr.Zero)
        {
            _hIcon = LoadIcon(IntPtr.Zero, (IntPtr)IdiApplication);
            _ownsIconHandle = false;
        }

        var data = BuildData(tooltip);
        _added = Shell_NotifyIcon(NimAdd, ref data);
    }

    public void UpdateTooltip(string tooltip)
    {
        if (_disposed || !_added || !OperatingSystem.IsWindows())
            return;
        var data = BuildData(tooltip);
        Shell_NotifyIcon(NimModify, ref data);
    }

    private NotifyIconData BuildData(string tooltip)
    {
        var safeTip = string.IsNullOrWhiteSpace(tooltip) ? "Leo Connect Host" : tooltip.Trim();
        if (safeTip.Length > 120) safeTip = safeTip[..120];
        return new NotifyIconData
        {
            cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
            hWnd = _hwnd,
            uID = _iconId,
            uFlags = NifIcon | NifTip,
            hIcon = _hIcon,
            szTip = safeTip
        };
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        if (_added && OperatingSystem.IsWindows())
        {
            var data = new NotifyIconData
            {
                cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
                hWnd = _hwnd,
                uID = _iconId
            };
            Shell_NotifyIcon(NimDelete, ref data);
            _added = false;
        }

        if (_ownsIconHandle && _hIcon != IntPtr.Zero)
        {
            DestroyIcon(_hIcon);
            _hIcon = IntPtr.Zero;
            _ownsIconHandle = false;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIcon(int dwMessage, ref NotifyIconData lpdata);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadImage(IntPtr hInst, string lpszName, uint uType, int cxDesired, int cyDesired, uint fuLoad);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr LoadIcon(IntPtr hInstance, IntPtr lpIconName);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
