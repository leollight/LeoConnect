using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace RemoteDesktop.Windows;

[SupportedOSPlatform("windows")]
public static class WindowsAclSecurity
{
    public static void EnsureMachineSecretsDirectory(string directoryPath)
    {
        Directory.CreateDirectory(directoryPath);
        var dirInfo = new DirectoryInfo(directoryPath);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirInfo.SetAccessControl(security);
    }

    public static void WriteMachineSecretFile(string filePath, byte[] content)
    {
        var dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        File.WriteAllBytes(filePath, content);
        SetMachineOnlyFileAcl(filePath);

        if (!string.IsNullOrWhiteSpace(dir))
            EnsureMachineSecretsDirectory(dir);
    }

    public static void SetMachineOnlyFileAcl(string filePath)
    {
        var fileInfo = new FileInfo(filePath);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        fileInfo.SetAccessControl(security);
    }

    public static void WriteInteractiveIpcSecretFile(string filePath, string secret)
    {
        var dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        File.WriteAllText(filePath, secret);

        var fileInfo = new FileInfo(filePath);
        var fileSecurity = new FileSecurity();
        fileSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        fileSecurity.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        fileSecurity.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        fileSecurity.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            FileSystemRights.Read,
            AccessControlType.Allow));
        fileInfo.SetAccessControl(fileSecurity);

        if (!string.IsNullOrWhiteSpace(dir))
        {
            var dirInfo = new DirectoryInfo(dir);
            var dirSecurity = new DirectorySecurity();
            dirSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            dirSecurity.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirSecurity.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirSecurity.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(dirSecurity);
        }
    }

    public static bool VerifyFileDisallowsOrdinaryUsers(string filePath)
    {
        if (!File.Exists(filePath))
            return false;

        var security = new FileInfo(filePath).GetAccessControl();
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var worldSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow)
                continue;

            if (rule.IdentityReference.Equals(usersSid)
                || rule.IdentityReference.Equals(worldSid)
                || rule.IdentityReference.Equals(authUsersSid))
            {
                return false;
            }
        }

        return true;
    }

    public static RegistryKey OpenLocalMachineNativeKey() =>
        RegistryKey.OpenBaseKey(
            RegistryHive.LocalMachine,
            Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32);

    public static string GetHashedMachineHardwareId()
    {
        try
        {
            using var baseKey = OpenLocalMachineNativeKey();
            using var key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
            var machineGuid = key?.GetValue("MachineGuid")?.ToString();
            if (!string.IsNullOrWhiteSpace(machineGuid))
            {
                var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"RemoteDesktop.MachineId.v1:{machineGuid.Trim()}"));
                return Convert.ToHexString(hash).ToLowerInvariant();
            }
        }
        catch
        {
            // Fall back to machine name hash if registry is unavailable.
        }

        var fallback = SHA256.HashData(Encoding.UTF8.GetBytes($"RemoteDesktop.FallbackMachine.v1:{Environment.MachineName}"));
        return Convert.ToHexString(fallback).ToLowerInvariant();
    }
}
