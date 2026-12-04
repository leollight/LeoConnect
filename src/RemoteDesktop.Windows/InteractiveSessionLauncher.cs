using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace RemoteDesktop.Windows;

[SupportedOSPlatform("windows")]
public enum WindowsSessionConnectState
{
    Active = 0,
    Connected = 1,
    ConnectQuery = 2,
    Shadow = 3,
    Disconnected = 4,
    Idle = 5,
    Listen = 6,
    Reset = 7,
    Down = 8,
    Init = 9
}

[SupportedOSPlatform("windows")]
public sealed record WindowsSessionInfo(
    uint SessionId,
    string WindowStationName,
    WindowsSessionConnectState State,
    bool IsConsoleSession);

[SupportedOSPlatform("windows")]
public static class InteractiveSessionLauncher
{
    private const uint MAXIMUM_ALLOWED = 0x02000000;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint NORMAL_PRIORITY_CLASS = 0x00000020;

    public static bool IsRunningAsLocalSystem()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
    }

    public static string GetCurrentProcessIdentityName()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.Name;
    }

    public static IReadOnlyList<WindowsSessionInfo> EnumerateSessions()
    {
        var results = new List<WindowsSessionInfo>();
        var activeConsole = WTSGetActiveConsoleSessionId();
        var serverHandle = IntPtr.Zero; // WTS_CURRENT_SERVER_HANDLE
        if (!WTSEnumerateSessions(serverHandle, 0, 1, out var sessionInfoPtr, out var count))
            return results;

        try
        {
            var structSize = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (var i = 0; i < count; i++)
            {
                var itemPtr = IntPtr.Add(sessionInfoPtr, i * structSize);
                var info = Marshal.PtrToStructure<WTS_SESSION_INFO>(itemPtr);
                results.Add(new WindowsSessionInfo(
                    info.SessionID,
                    info.pWinStationName ?? string.Empty,
                    (WindowsSessionConnectState)info.State,
                    info.SessionID == activeConsole && activeConsole != 0xFFFFFFFF));
            }
        }
        finally
        {
            WTSFreeMemory(sessionInfoPtr);
        }

        return results;
    }

    public static WindowsSessionInfo? GetActiveConsoleSessionInfo()
    {
        var activeConsole = WTSGetActiveConsoleSessionId();
        if (activeConsole is 0 or 0xFFFFFFFF)
            return null;

        return EnumerateSessions().FirstOrDefault(s => s.SessionId == activeConsole);
    }

    public static bool TryLaunchAgentInActiveConsoleSession(string agentExecutablePath, out string diagnosticMessage)
    {
        if (!File.Exists(agentExecutablePath))
        {
            diagnosticMessage = $"Desktop agent executable not found at '{agentExecutablePath}'.";
            return false;
        }

        if (!IsRunningAsLocalSystem())
        {
            diagnosticMessage = "Host Service is not running under LocalSystem; skipping Session 0 cross-session CreateProcessAsUser launch.";
            return false;
        }

        var sessionId = WTSGetActiveConsoleSessionId();
        if (sessionId is 0 or 0xFFFFFFFF)
        {
            diagnosticMessage = "No active interactive console session is currently attached.";
            return false;
        }

        if (!WTSQueryUserToken(sessionId, out var userToken))
        {
            diagnosticMessage = $"WTSQueryUserToken failed for session {sessionId} (Win32={Marshal.GetLastWin32Error()}).";
            return false;
        }

        var primaryToken = IntPtr.Zero;
        var environmentBlock = IntPtr.Zero;

        try
        {
            if (!DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primaryToken))
            {
                diagnosticMessage = $"DuplicateTokenEx failed (Win32={Marshal.GetLastWin32Error()}).";
                return false;
            }

            if (!CreateEnvironmentBlock(out environmentBlock, primaryToken, false))
            {
                environmentBlock = IntPtr.Zero;
            }

            var startupInfo = new STARTUPINFO
            {
                cb = Marshal.SizeOf<STARTUPINFO>(),
                lpDesktop = @"winsta0\default"
            };

            var workingDirectory = Path.GetDirectoryName(agentExecutablePath);
            var commandLine = $"\"{agentExecutablePath}\"";
            var creationFlags = NORMAL_PRIORITY_CLASS | (environmentBlock != IntPtr.Zero ? CREATE_UNICODE_ENVIRONMENT : 0);

            if (!CreateProcessAsUser(
                primaryToken,
                agentExecutablePath,
                commandLine,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                creationFlags,
                environmentBlock,
                workingDirectory,
                ref startupInfo,
                out var processInfo))
            {
                diagnosticMessage = $"CreateProcessAsUser failed (Win32={Marshal.GetLastWin32Error()}).";
                return false;
            }

            CloseHandle(processInfo.hThread);
            CloseHandle(processInfo.hProcess);
            diagnosticMessage = $"Launched Desktop Agent (PID={processInfo.dwProcessId}) in console session {sessionId}.";
            return true;
        }
        finally
        {
            if (environmentBlock != IntPtr.Zero)
                DestroyEnvironmentBlock(environmentBlock);
            if (primaryToken != IntPtr.Zero)
                CloseHandle(primaryToken);
            CloseHandle(userToken);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WTS_SESSION_INFO
    {
        public uint SessionID;
        public string? pWinStationName;
        public int State;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSEnumerateSessions(
        IntPtr hServer,
        int Reserved,
        int Version,
        out IntPtr ppSessionInfo,
        out int pCount);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUser(
        IntPtr hToken,
        string? lpApplicationName,
        string lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
