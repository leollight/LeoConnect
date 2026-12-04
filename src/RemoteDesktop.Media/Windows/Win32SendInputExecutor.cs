using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Media.Input;

namespace RemoteDesktop.Media.Windows;

/// <summary>
/// Isolated Win32 SendInput executor running inside the interactive user desktop session.
/// Accurately detects Session 0 and locked/Winlogon/UAC desktops as inaccessible.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class Win32SendInputExecutor : IWin32InputExecutor
{
    private const uint INPUT_MOUSE = 0;
    private const uint INPUT_KEYBOARD = 1;

    private const uint MOUSEEVENTF_MOVE = 0x0001;
    private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    private const uint MOUSEEVENTF_LEFTUP = 0x0004;
    private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    private const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    private const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    private const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
    private const uint MOUSEEVENTF_XDOWN = 0x0080;
    private const uint MOUSEEVENTF_XUP = 0x0100;
    private const uint MOUSEEVENTF_WHEEL = 0x0800;
    private const uint MOUSEEVENTF_HWHEEL = 0x01000;
    private const uint MOUSEEVENTF_VIRTUALDESK = 0x4000;
    private const uint MOUSEEVENTF_ABSOLUTE = 0x8000;

    private const uint XBUTTON1 = 0x0001;
    private const uint XBUTTON2 = 0x0002;

    private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    private const uint KEYEVENTF_KEYUP = 0x0002;

    public bool IsInputDesktopAccessible(out string diagnosticReason)
    {
        if (!OperatingSystem.IsWindows())
        {
            diagnosticReason = "Win32 SendInput is only supported on Windows.";
            return false;
        }

        if (Process.GetCurrentProcess().SessionId == 0)
        {
            diagnosticReason = "Process is running in Windows Session 0; SendInput must run in the interactive desktop Agent.";
            return false;
        }

        if (!Win32MonitorEnumerator.IsInputDesktopAvailable())
        {
            diagnosticReason = "Interactive desktop is locked or switched to a secure desktop (Winlogon/UAC/Screen-saver).";
            return false;
        }

        diagnosticReason = string.Empty;
        return true;
    }

    public IReadOnlyList<MonitorInfo> GetMonitors() =>
        Win32MonitorEnumerator.EnumerateMonitors();

    public void SendKeyboard(ushort virtualKeyCode, ushort scanCode, bool isKeyUp, bool isExtendedKey)
    {
        uint flags = 0;
        if (isKeyUp)
            flags |= KEYEVENTF_KEYUP;
        if (isExtendedKey)
            flags |= KEYEVENTF_EXTENDEDKEY;

        var input = new INPUT
        {
            Type = INPUT_KEYBOARD,
            Union = new INPUTUNION
            {
                Keyboard = new KEYBDINPUT
                {
                    VirtualKey = virtualKeyCode,
                    ScanCode = scanCode,
                    Flags = flags
                }
            }
        };

        SendSingleInput(input);
    }

    public void SendMouseAbsolute(int sendInputNormalizedX, int sendInputNormalizedY)
    {
        var input = new INPUT
        {
            Type = INPUT_MOUSE,
            Union = new INPUTUNION
            {
                Mouse = new MOUSEINPUT
                {
                    X = Math.Clamp(sendInputNormalizedX, 0, 65535),
                    Y = Math.Clamp(sendInputNormalizedY, 0, 65535),
                    Flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
                }
            }
        };

        SendSingleInput(input);
    }

    public void SendMouseRelative(int deltaX, int deltaY)
    {
        var input = new INPUT
        {
            Type = INPUT_MOUSE,
            Union = new INPUTUNION
            {
                Mouse = new MOUSEINPUT
                {
                    X = deltaX,
                    Y = deltaY,
                    Flags = MOUSEEVENTF_MOVE
                }
            }
        };

        SendSingleInput(input);
    }

    public void SendMouseButton(RemoteMouseButton button, bool isButtonUp, int sendInputNormalizedX, int sendInputNormalizedY)
    {
        uint buttonFlag;
        uint mouseData = 0;

        switch (button)
        {
            case RemoteMouseButton.Left:
                buttonFlag = isButtonUp ? MOUSEEVENTF_LEFTUP : MOUSEEVENTF_LEFTDOWN;
                break;
            case RemoteMouseButton.Right:
                buttonFlag = isButtonUp ? MOUSEEVENTF_RIGHTUP : MOUSEEVENTF_RIGHTDOWN;
                break;
            case RemoteMouseButton.Middle:
                buttonFlag = isButtonUp ? MOUSEEVENTF_MIDDLEUP : MOUSEEVENTF_MIDDLEDOWN;
                break;
            case RemoteMouseButton.XButton1:
                buttonFlag = isButtonUp ? MOUSEEVENTF_XUP : MOUSEEVENTF_XDOWN;
                mouseData = XBUTTON1;
                break;
            case RemoteMouseButton.XButton2:
                buttonFlag = isButtonUp ? MOUSEEVENTF_XUP : MOUSEEVENTF_XDOWN;
                mouseData = XBUTTON2;
                break;
            default:
                return;
        }

        var input = new INPUT
        {
            Type = INPUT_MOUSE,
            Union = new INPUTUNION
            {
                Mouse = new MOUSEINPUT
                {
                    X = Math.Clamp(sendInputNormalizedX, 0, 65535),
                    Y = Math.Clamp(sendInputNormalizedY, 0, 65535),
                    MouseData = mouseData,
                    Flags = buttonFlag | MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
                }
            }
        };

        SendSingleInput(input);
    }

    public void SendMouseWheel(int wheelDelta, bool isHorizontal)
    {
        var input = new INPUT
        {
            Type = INPUT_MOUSE,
            Union = new INPUTUNION
            {
                Mouse = new MOUSEINPUT
                {
                    MouseData = unchecked((uint)wheelDelta),
                    Flags = isHorizontal ? MOUSEEVENTF_HWHEEL : MOUSEEVENTF_WHEEL
                }
            }
        };

        SendSingleInput(input);
    }

    private static void SendSingleInput(INPUT input)
    {
        INPUT[] inputs = [input];
        var sent = SendInput(1, inputs, Marshal.SizeOf<INPUT>());
        if (sent == 0)
        {
            var err = Marshal.GetLastWin32Error();
            throw new InvalidOperationException($"Win32 SendInput failed with error 0x{err:X8}.");
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint numberOfInputs, [In] INPUT[] inputs, int sizeOfInputStructure);

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT
    {
        public uint Type;
        public INPUTUNION Union;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct INPUTUNION
    {
        [FieldOffset(0)]
        public MOUSEINPUT Mouse;
        [FieldOffset(0)]
        public KEYBDINPUT Keyboard;
        [FieldOffset(0)]
        public HARDWAREINPUT Hardware;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {
        public int X;
        public int Y;
        public uint MouseData;
        public uint Flags;
        public uint Time;
        public UIntPtr ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort VirtualKey;
        public ushort ScanCode;
        public uint Flags;
        public uint Time;
        public UIntPtr ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HARDWAREINPUT
    {
        public uint Msg;
        public ushort ParamL;
        public ushort ParamH;
    }
}
