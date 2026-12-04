using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using RemoteDesktop.Contracts.Sessions;

namespace RemoteDesktop.Windows;

public enum LidCloseAction
{
    Unknown = -1,
    DoNothing = 0,
    Sleep = 1,
    Hibernate = 2,
    ShutDown = 3
}

public sealed record WindowsLidClosePolicyInfo(
    bool QuerySucceeded,
    LidCloseAction OnBatteryAction,
    LidCloseAction PluggedInAction,
    string Summary,
    string AdvisoryNote,
    string? RawError = null);

/// <summary>
/// Read-only inspection of Windows laptop lid-close power policy and Windows session-mode capabilities.
/// Never alters Windows power plans unless explicitly requested by the computer owner.
/// </summary>
public static class WindowsPowerPolicyHelper
{
    private static readonly Regex AcRegex = new(@"Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex DcRegex = new(@"Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static IReadOnlyList<SessionModeCapabilityDto> GetSupportedSessionModes()
    {
        return
        [
            new SessionModeCapabilityDto(
                Mode: RemoteSessionMode.SharedDesktopSupport,
                DisplayName: "Mode A — Shared Screen / Remote Support",
                IsSupported: true,
                Summary: "The computer owner and remote operator view and interact with the same interactive Windows desktop (winsta0\\default). Remote mouse cursor movements and opened pages are visible on the owner's screen, and the owner can stop access at any time."),
            new SessionModeCapabilityDto(
                Mode: RemoteSessionMode.SeparateIsolatedSession,
                DisplayName: "Mode B — Separate Isolated Remote Session",
                IsSupported: false,
                Summary: "Not supported on this Windows desktop architecture. LeoConnect mirrors the logged-in interactive desktop via DXGI / Windows Graphics Capture and injects input via Win32 SendInput.",
                LimitationOrRequirement: "Genuine independent multi-user Windows sessions require Windows Server Remote Desktop Services (RDS) or Azure Virtual Desktop multi-session with RDS CALs and separate user logons. Consumer Windows 10/11 editions enforce a single interactive console session and cannot run an invisible parallel desktop alongside the logged-in user.")
        ];
    }

    public static WindowsLidClosePolicyInfo ParsePowerCfgLidActionOutput(string output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return new WindowsLidClosePolicyInfo(
                QuerySucceeded: false,
                OnBatteryAction: LidCloseAction.Unknown,
                PluggedInAction: LidCloseAction.Unknown,
                Summary: "Lid-close power setting could not be inspected (desktop PC or restricted power policy).",
                AdvisoryNote: BuildLidCloseAdvisory(LidCloseAction.Unknown, LidCloseAction.Unknown));
        }

        var acMatch = AcRegex.Match(output);
        var dcMatch = DcRegex.Match(output);
        if (!acMatch.Success && !dcMatch.Success)
        {
            return new WindowsLidClosePolicyInfo(
                QuerySucceeded: false,
                OnBatteryAction: LidCloseAction.Unknown,
                PluggedInAction: LidCloseAction.Unknown,
                Summary: "This computer does not expose a laptop lid-close power action (or policy output was unavailable).",
                AdvisoryNote: BuildLidCloseAdvisory(LidCloseAction.Unknown, LidCloseAction.Unknown));
        }

        var ac = acMatch.Success ? ParseActionIndex(acMatch.Groups[1].Value) : LidCloseAction.Unknown;
        var dc = dcMatch.Success ? ParseActionIndex(dcMatch.Groups[1].Value) : LidCloseAction.Unknown;
        var summary = $"Current Windows lid-close policy: On battery = {FormatAction(dc)}, Plugged in = {FormatAction(ac)}.";
        return new WindowsLidClosePolicyInfo(
            QuerySucceeded: true,
            OnBatteryAction: dc,
            PluggedInAction: ac,
            Summary: summary,
            AdvisoryNote: BuildLidCloseAdvisory(dc, ac));
    }

    [SupportedOSPlatform("windows")]
    public static WindowsLidClosePolicyInfo InspectCurrentWindowsLidPolicy()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "powercfg.exe"),
                Arguments = "/query SCHEME_CURRENT SUB_BUTTONS LIDACTION",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc is null)
                return ParsePowerCfgLidActionOutput(string.Empty);

            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(4000);
            if (proc.ExitCode != 0)
            {
                return new WindowsLidClosePolicyInfo(
                    QuerySucceeded: false,
                    OnBatteryAction: LidCloseAction.Unknown,
                    PluggedInAction: LidCloseAction.Unknown,
                    Summary: "Unable to query Windows lid-close power setting.",
                    AdvisoryNote: BuildLidCloseAdvisory(LidCloseAction.Unknown, LidCloseAction.Unknown),
                    RawError: stderr.Trim());
            }

            return ParsePowerCfgLidActionOutput(stdout);
        }
        catch (Exception ex)
        {
            return new WindowsLidClosePolicyInfo(
                QuerySucceeded: false,
                OnBatteryAction: LidCloseAction.Unknown,
                PluggedInAction: LidCloseAction.Unknown,
                Summary: "Unable to query Windows lid-close power setting.",
                AdvisoryNote: BuildLidCloseAdvisory(LidCloseAction.Unknown, LidCloseAction.Unknown),
                RawError: ex.Message);
        }
    }

    public static string FormatAction(LidCloseAction action) => action switch
    {
        LidCloseAction.DoNothing => "Do nothing (stays awake)",
        LidCloseAction.Sleep => "Sleep",
        LidCloseAction.Hibernate => "Hibernate",
        LidCloseAction.ShutDown => "Shut down",
        _ => "Not configured / Desktop PC"
    };

    public static string BuildLidCloseAdvisory(LidCloseAction dc, LidCloseAction ac)
    {
        var sleepsWhenClosed = dc is LidCloseAction.Sleep or LidCloseAction.Hibernate or LidCloseAction.ShutDown
            || ac is LidCloseAction.Sleep or LidCloseAction.Hibernate or LidCloseAction.ShutDown;
        if (sleepsWhenClosed)
        {
            return "Closing the laptop lid currently puts Windows to sleep/hibernate, which pauses Wi-Fi and interrupts remote sessions until the laptop is opened and unlocked. LeoConnect automatically reconnects after wake/unlock. Only change Windows lid-close power settings (Control Panel -> Power Options -> Choose what closing the lid does) when plugged in and with adequate ventilation, as keeping a closed laptop awake increases heat, battery drain, and physical exposure.";
        }

        return "If the laptop is set to stay awake when plugged in, ensure adequate ventilation and keep Windows lock-screen protection enabled. Remote access is never available while a computer is asleep or powered off unless Wake-on-LAN is separately enabled in BIOS/UEFI, Ethernet NIC settings, and the local network router (Wi-Fi Wake-on-LAN is rarely supported across sleep states or remote subnets).";
    }

    private static LidCloseAction ParseActionIndex(string hex)
    {
        if (!int.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out var val))
            return LidCloseAction.Unknown;
        return val switch
        {
            0 => LidCloseAction.DoNothing,
            1 => LidCloseAction.Sleep,
            2 => LidCloseAction.Hibernate,
            3 => LidCloseAction.ShutDown,
            _ => LidCloseAction.Unknown
        };
    }
}

/// <summary>
/// Registers for native Win32 suspend/resume notifications via PowerRegisterSuspendResumeNotification
/// (DEVICE_NOTIFY_CALLBACK), which works reliably inside Session 0 Windows Services without a message loop.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsSuspendResumeWatcher : IDisposable
{
    private const uint DeviceNotifyCallback = 2;
    private const uint PbtApmSuspend = 0x0004;
    private const uint PbtApmResumeAutomatic = 0x0012;
    private const uint PbtApmResumeSuspend = 0x0007;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint DeviceNotifyCallbackRoutine(IntPtr context, uint type, IntPtr setting);

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceNotifySubscribeParameters
    {
        public DeviceNotifyCallbackRoutine Callback;
        public IntPtr Context;
    }

    [DllImport("powrprof.dll", SetLastError = false)]
    private static extern uint PowerRegisterSuspendResumeNotification(
        uint flags,
        ref DeviceNotifySubscribeParameters recipient,
        out IntPtr registrationHandle);

    [DllImport("powrprof.dll", SetLastError = false)]
    private static extern uint PowerUnregisterSuspendResumeNotification(IntPtr registrationHandle);

    private readonly Action<string> _onPowerEvent;
    private readonly DeviceNotifyCallbackRoutine _callbackDelegate;
    private IntPtr _handle;
    private int _disposed;

    public WindowsSuspendResumeWatcher(Action<string> onPowerEvent)
    {
        _onPowerEvent = onPowerEvent ?? throw new ArgumentNullException(nameof(onPowerEvent));
        _callbackDelegate = OnPowerCallback;

        var parameters = new DeviceNotifySubscribeParameters
        {
            Callback = _callbackDelegate,
            Context = IntPtr.Zero
        };

        try
        {
            var err = PowerRegisterSuspendResumeNotification(DeviceNotifyCallback, ref parameters, out var handle);
            if (err == 0)
                _handle = handle;
        }
        catch
        {
            _handle = IntPtr.Zero;
        }
    }

    public bool IsRegistered => _handle != IntPtr.Zero;

    private uint OnPowerCallback(IntPtr context, uint type, IntPtr setting)
    {
        try
        {
            if (type == PbtApmSuspend)
                _onPowerEvent("Suspend");
            else if (type is PbtApmResumeAutomatic or PbtApmResumeSuspend)
                _onPowerEvent("Resume");
        }
        catch
        {
            // Never throw across native Win32 callback boundary.
        }

        return 0;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        var h = Interlocked.Exchange(ref _handle, IntPtr.Zero);
        if (h != IntPtr.Zero)
        {
            try { PowerUnregisterSuspendResumeNotification(h); } catch { }
        }
    }
}
