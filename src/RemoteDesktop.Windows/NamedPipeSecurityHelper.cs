using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace RemoteDesktop.Windows;

[SupportedOSPlatform("windows")]
public static class NamedPipeSecurityHelper
{
    public const string DefaultAgentPipeName = "RemoteDesktop.Host.AgentIpc";

    public static PipeSecurity BuildRestrictedPipeSecurity()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        // Only local interactive desktop sessions can connect; deny network and anonymous logons explicitly.
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AnonymousSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        return security;
    }

    public static bool VerifyPipeSecurityRejectsNetworkAndEveryone(PipeSecurity security)
    {
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        var worldSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var anonymousSid = new SecurityIdentifier(WellKnownSidType.AnonymousSid, null);
        var authenticatedUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        var builtinUsersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var hasNetworkDeny = false;
        var hasAnonymousDeny = false;

        foreach (PipeAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Allow
                && (rule.IdentityReference.Equals(worldSid)
                    || rule.IdentityReference.Equals(authenticatedUsersSid)
                    || rule.IdentityReference.Equals(builtinUsersSid)
                    || rule.IdentityReference.Equals(networkSid)
                    || rule.IdentityReference.Equals(anonymousSid)))
            {
                return false;
            }

            if (rule.IdentityReference.Equals(networkSid) && rule.AccessControlType == AccessControlType.Deny)
                hasNetworkDeny = true;
            if (rule.IdentityReference.Equals(anonymousSid) && rule.AccessControlType == AccessControlType.Deny)
                hasAnonymousDeny = true;
        }

        return hasNetworkDeny && hasAnonymousDeny;
    }

    public static bool PipeEndpointExists(string pipeName = DefaultAgentPipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
            return false;

        return File.Exists($@"\\.\pipe\{pipeName}");
    }

    public static bool VerifyConnectedAgentProcess(
        NamedPipeServerStream pipe,
        string? expectedExecutablePath,
        bool requireExecutableMatch,
        out uint clientPid,
        out uint clientSessionId,
        out string actualExecutablePath,
        out string failureReason)
    {
        clientPid = 0;
        clientSessionId = 0;
        actualExecutablePath = string.Empty;

        var handle = pipe.SafePipeHandle.DangerousGetHandle();
        if (!GetNamedPipeClientProcessId(handle, out clientPid) || clientPid == 0)
        {
            failureReason = "Unable to resolve named-pipe client process ID.";
            return false;
        }

        if (!ProcessIdToSessionId(clientPid, out clientSessionId))
        {
            failureReason = $"Unable to resolve Windows session ID for PID {clientPid}.";
            return false;
        }

        var activeConsoleSession = WTSGetActiveConsoleSessionId();
        if (activeConsoleSession == 0xFFFFFFFF || clientSessionId == 0 || clientSessionId != activeConsoleSession)
        {
            failureReason = $"Pipe client PID {clientPid} is in session {clientSessionId}, expected active console session {activeConsoleSession}.";
            return false;
        }

        if (!TryGetProcessImagePath(clientPid, out actualExecutablePath))
        {
            failureReason = $"Unable to verify executable image path for PID {clientPid}.";
            return false;
        }

        if (requireExecutableMatch && !string.IsNullOrWhiteSpace(expectedExecutablePath))
        {
            var normalizedExpected = Path.GetFullPath(expectedExecutablePath);
            var normalizedActual = Path.GetFullPath(actualExecutablePath);
            if (!string.Equals(normalizedActual, normalizedExpected, StringComparison.OrdinalIgnoreCase))
            {
                failureReason = $"Pipe client executable '{normalizedActual}' does not match authorised agent binary '{normalizedExpected}'.";
                return false;
            }
        }

        failureReason = string.Empty;
        return true;
    }

    public static uint GetActiveConsoleSessionId() => WTSGetActiveConsoleSessionId();

    private static bool TryGetProcessImagePath(uint pid, out string path)
    {
        path = string.Empty;
        const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        var procHandle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (procHandle == IntPtr.Zero)
            return false;

        try
        {
            var capacity = 1024;
            var sb = new StringBuilder(capacity);
            if (!QueryFullProcessImageName(procHandle, 0, sb, ref capacity))
                return false;

            path = sb.ToString();
            return !string.IsNullOrWhiteSpace(path);
        }
        finally
        {
            CloseHandle(procHandle);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
