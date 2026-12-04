using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace RemoteDesktop.Windows;

[SupportedOSPlatform("windows")]
public static class ServiceSecurityHelper
{
    public const int ServiceQueryConfig = 0x0001;
    public const int ServiceChangeConfig = 0x0002;
    public const int ServiceQueryStatus = 0x0004;
    public const int ServiceEnumerateDependents = 0x0008;
    public const int ServiceStart = 0x0010;
    public const int ServiceStop = 0x0020;
    public const int ServicePauseContinue = 0x0040;
    public const int ServiceInterrogate = 0x0080;
    public const int ServiceUserDefinedControl = 0x0100;
    public const int StandardDelete = 0x00010000;
    public const int StandardReadControl = 0x00020000;
    public const int StandardWriteDac = 0x00040000;
    public const int StandardWriteOwner = 0x00080000;

    public const int ServiceAllAccess = 0x000F01FF;

    public const int DelegatedControlMask =
        ServiceQueryConfig
        | ServiceQueryStatus
        | ServiceEnumerateDependents
        | ServiceStart
        | ServiceStop
        | ServiceInterrogate
        | ServiceUserDefinedControl
        | StandardReadControl;

    public const int PrivilegedAdminOnlyMask =
        ServiceChangeConfig
        | StandardDelete
        | StandardWriteDac
        | StandardWriteOwner;

    public const string DefaultBaseServiceSddl =
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    public static bool IsBroadLowPrivilegeSid(SecurityIdentifier sid)
    {
        return sid.IsWellKnown(WellKnownSidType.WorldSid)
            || sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid)
            || sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid)
            || sid.IsWellKnown(WellKnownSidType.AnonymousSid)
            || sid.IsWellKnown(WellKnownSidType.NetworkSid);
    }

    public static SecurityIdentifier ResolveManagementSid(string? explicitAccountOrSid)
    {
        if (!string.IsNullOrWhiteSpace(explicitAccountOrSid))
        {
            var trimmed = explicitAccountOrSid.Trim();
            if (trimmed.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            {
                var sid = new SecurityIdentifier(trimmed);
                if (IsBroadLowPrivilegeSid(sid))
                    throw new ArgumentException("Broad groups (Everyone, Users, Authenticated Users, Network, Anonymous) cannot be designated as the service management identity.", nameof(explicitAccountOrSid));
                return sid;
            }

            var account = new NTAccount(trimmed);
            var translated = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
            if (IsBroadLowPrivilegeSid(translated))
                throw new ArgumentException("Broad groups (Everyone, Users, Authenticated Users, Network, Anonymous) cannot be designated as the service management identity.", nameof(explicitAccountOrSid));
            return translated;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return identity.User
            ?? throw new InvalidOperationException("Unable to determine the current Windows user SID.");
    }

    public static string BuildLeastPrivilegeServiceSddl(string? existingSddl, SecurityIdentifier? managementSid)
    {
        var baseSddl = string.IsNullOrWhiteSpace(existingSddl) ? DefaultBaseServiceSddl : existingSddl.Trim();
        var descriptor = new CommonSecurityDescriptor(isContainer: false, isDS: false, baseSddl);
        var sourceDacl = descriptor.DiscretionaryAcl;
        var cleanDacl = new DiscretionaryAcl(isContainer: false, isDS: false, capacity: Math.Max(4, (sourceDacl?.Count ?? 0) + 2));

        var localSystemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        var hasSystem = false;
        var hasAdmins = false;
        if (sourceDacl is not null)
        {
            foreach (GenericAce raw in sourceDacl)
            {
                if (raw is not CommonAce ace || ace.SecurityIdentifier is not { } aceSid)
                    continue;
                if (IsBroadLowPrivilegeSid(aceSid))
                    continue;
                if (managementSid is not null
                    && aceSid.Equals(managementSid)
                    && !aceSid.Equals(localSystemSid)
                    && !aceSid.Equals(adminsSid))
                {
                    continue;
                }

                var accessType = ace.AceType == AceType.AccessDenied ? AccessControlType.Deny : AccessControlType.Allow;
                cleanDacl.AddAccess(accessType, aceSid, ace.AccessMask, InheritanceFlags.None, PropagationFlags.None);
                if (accessType == AccessControlType.Allow)
                {
                    if (aceSid.Equals(localSystemSid)) hasSystem = true;
                    if (aceSid.Equals(adminsSid)) hasAdmins = true;
                }
            }
        }

        if (!hasSystem)
        {
            cleanDacl.AddAccess(AccessControlType.Allow, localSystemSid, unchecked((int)0x000201FD), InheritanceFlags.None, PropagationFlags.None);
        }

        if (!hasAdmins)
        {
            cleanDacl.AddAccess(AccessControlType.Allow, adminsSid, ServiceAllAccess, InheritanceFlags.None, PropagationFlags.None);
        }

        // Grant ONLY operational start/stop/status rights (never ChangeConfig/Delete/WriteDac/WriteOwner)
        // to the specific authorised management identity if it is not already Administrators/SYSTEM.
        if (managementSid is not null
            && !managementSid.Equals(localSystemSid)
            && !managementSid.Equals(adminsSid))
        {
            if (IsBroadLowPrivilegeSid(managementSid))
                throw new InvalidOperationException("Refusing to grant service-control rights to broad Windows groups.");

            cleanDacl.AddAccess(
                AccessControlType.Allow,
                managementSid,
                DelegatedControlMask,
                InheritanceFlags.None,
                PropagationFlags.None);
        }

        descriptor.DiscretionaryAcl = cleanDacl;
        return descriptor.GetSddlForm(AccessControlSections.Access);
    }

    public static bool VerifyServiceSddlIsLeastPrivilege(
        string sddl,
        SecurityIdentifier? expectedManagementSid,
        out string failureReason)
    {
        if (string.IsNullOrWhiteSpace(sddl))
        {
            failureReason = "Service SDDL cannot be empty.";
            return false;
        }

        var descriptor = new CommonSecurityDescriptor(isContainer: false, isDS: false, sddl);
        var dacl = descriptor.DiscretionaryAcl;
        if (dacl is null)
        {
            failureReason = "Service security descriptor does not contain a DACL.";
            return false;
        }

        var localSystemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var interactiveSid = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        var serviceSid = new SecurityIdentifier(WellKnownSidType.ServiceSid, null);

        var managementGrantedOperational = false;

        foreach (GenericAce raw in dacl)
        {
            if (raw is not CommonAce ace || ace.AceType != AceType.AccessAllowed)
                continue;

            var sid = ace.SecurityIdentifier;
            var mask = ace.AccessMask;

            if (IsBroadLowPrivilegeSid(sid))
            {
                failureReason = $"Broad principal '{sid.Value}' must not hold service DACL access rights.";
                return false;
            }

            var isAdminOrSystem = sid.Equals(localSystemSid) || sid.Equals(adminsSid);
            if (!isAdminOrSystem && (mask & PrivilegedAdminOnlyMask) != 0)
            {
                failureReason = $"Non-administrator principal '{sid.Value}' holds privileged service rights (0x{mask:X}).";
                return false;
            }

            if ((sid.Equals(interactiveSid) || sid.Equals(serviceSid))
                && (mask & (ServiceStart | ServiceStop | ServiceChangeConfig | StandardDelete)) != 0)
            {
                failureReason = $"Interactive/Service group '{sid.Value}' must not hold start/stop/modify/delete service rights.";
                return false;
            }

            if (expectedManagementSid is not null && sid.Equals(expectedManagementSid))
            {
                var hasOperational = (mask & (ServiceStart | ServiceStop | ServiceQueryStatus)) == (ServiceStart | ServiceStop | ServiceQueryStatus);
                if (hasOperational)
                    managementGrantedOperational = true;
            }
        }

        if (expectedManagementSid is not null
            && !expectedManagementSid.Equals(localSystemSid)
            && !expectedManagementSid.Equals(adminsSid)
            && !managementGrantedOperational)
        {
            failureReason = $"Expected management SID '{expectedManagementSid.Value}' lacks start/stop/query rights.";
            return false;
        }

        failureReason = string.Empty;
        return true;
    }

    public static bool CanCurrentUserControlService(string serviceName, int desiredServiceAccess, out int win32Error)
    {
        win32Error = 0;
        var scManager = OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scManager == IntPtr.Zero)
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }

        try
        {
            var svcHandle = OpenService(scManager, serviceName, desiredServiceAccess);
            if (svcHandle == IntPtr.Zero)
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            CloseServiceHandle(svcHandle);
            return true;
        }
        finally
        {
            CloseServiceHandle(scManager);
        }
    }

    public static bool HasWriteAccessToDirectory(string directoryPath)
    {
        try
        {
            var full = Path.GetFullPath(directoryPath);
            if (Directory.Exists(full))
            {
                var probe = Path.Combine(full, $".rdp-write-probe-{Guid.NewGuid():N}.tmp");
                File.WriteAllBytes(probe, Array.Empty<byte>());
                File.Delete(probe);
                return true;
            }

            var parent = Directory.GetParent(full);
            while (parent is not null && !parent.Exists)
            {
                parent = parent.Parent;
            }

            if (parent is null)
                return false;

            var parentProbe = Path.Combine(parent.FullName, $".rdp-write-probe-{Guid.NewGuid():N}.tmp");
            File.WriteAllBytes(parentProbe, Array.Empty<byte>());
            File.Delete(parentProbe);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }

    private const int SC_MANAGER_CONNECT = 0x0001;

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, int desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr hSCManager, string serviceName, int desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);
}
