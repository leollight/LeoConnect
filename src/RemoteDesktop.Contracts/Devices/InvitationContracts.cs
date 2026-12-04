using System.Text.Json.Serialization;
using RemoteDesktop.Contracts.Permissions;

namespace RemoteDesktop.Contracts.Devices;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum InvitationLifecycleState
{
    Created = 0,
    Delivered = 1,
    Opened = 2,
    Downloaded = 3,
    AwaitingHostConsent = 4,
    InstallationStarted = 5,
    EnrolmentPending = 6,
    Approved = 7,
    Active = 8,
    Expired = 9,
    Revoked = 10,
    Consumed = 11,
    Failed = 12
}

public static class InvitationLifecycleTransitions
{
    public static bool IsEnrolablePreState(InvitationLifecycleState state) => state is
        InvitationLifecycleState.Created or
        InvitationLifecycleState.Delivered or
        InvitationLifecycleState.Opened or
        InvitationLifecycleState.Downloaded or
        InvitationLifecycleState.AwaitingHostConsent or
        InvitationLifecycleState.InstallationStarted;

    public static bool CanTransition(InvitationLifecycleState from, InvitationLifecycleState to)
    {
        if (from == to)
        {
            return from is
                InvitationLifecycleState.Opened or
                InvitationLifecycleState.Downloaded or
                InvitationLifecycleState.AwaitingHostConsent;
        }

        return (from, to) switch
        {
            // Pre-enrolment states
            (InvitationLifecycleState.Created, InvitationLifecycleState.Delivered) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.Opened) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.AwaitingHostConsent) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.InstallationStarted) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.EnrolmentPending) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.Consumed) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.Revoked) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.Expired) => true,
            (InvitationLifecycleState.Created, InvitationLifecycleState.Failed) => true,

            (InvitationLifecycleState.Delivered, InvitationLifecycleState.Opened) => true,
            (InvitationLifecycleState.Delivered, InvitationLifecycleState.AwaitingHostConsent) => true,
            (InvitationLifecycleState.Delivered, InvitationLifecycleState.InstallationStarted) => true,
            (InvitationLifecycleState.Delivered, InvitationLifecycleState.EnrolmentPending) => true,
            (InvitationLifecycleState.Delivered, InvitationLifecycleState.Consumed) => true,
            (InvitationLifecycleState.Delivered, InvitationLifecycleState.Revoked) => true,
            (InvitationLifecycleState.Delivered, InvitationLifecycleState.Expired) => true,
            (InvitationLifecycleState.Delivered, InvitationLifecycleState.Failed) => true,

            (InvitationLifecycleState.Opened, InvitationLifecycleState.Downloaded) => true,
            (InvitationLifecycleState.Opened, InvitationLifecycleState.AwaitingHostConsent) => true,
            (InvitationLifecycleState.Opened, InvitationLifecycleState.InstallationStarted) => true,
            (InvitationLifecycleState.Opened, InvitationLifecycleState.EnrolmentPending) => true,
            (InvitationLifecycleState.Opened, InvitationLifecycleState.Consumed) => true,
            (InvitationLifecycleState.Opened, InvitationLifecycleState.Revoked) => true,
            (InvitationLifecycleState.Opened, InvitationLifecycleState.Expired) => true,
            (InvitationLifecycleState.Opened, InvitationLifecycleState.Failed) => true,

            (InvitationLifecycleState.Downloaded, InvitationLifecycleState.AwaitingHostConsent) => true,
            (InvitationLifecycleState.Downloaded, InvitationLifecycleState.InstallationStarted) => true,
            (InvitationLifecycleState.Downloaded, InvitationLifecycleState.EnrolmentPending) => true,
            (InvitationLifecycleState.Downloaded, InvitationLifecycleState.Consumed) => true,
            (InvitationLifecycleState.Downloaded, InvitationLifecycleState.Revoked) => true,
            (InvitationLifecycleState.Downloaded, InvitationLifecycleState.Expired) => true,
            (InvitationLifecycleState.Downloaded, InvitationLifecycleState.Failed) => true,

            (InvitationLifecycleState.AwaitingHostConsent, InvitationLifecycleState.InstallationStarted) => true,
            (InvitationLifecycleState.AwaitingHostConsent, InvitationLifecycleState.EnrolmentPending) => true,
            (InvitationLifecycleState.AwaitingHostConsent, InvitationLifecycleState.Consumed) => true,
            (InvitationLifecycleState.AwaitingHostConsent, InvitationLifecycleState.Failed) => true,
            (InvitationLifecycleState.AwaitingHostConsent, InvitationLifecycleState.Revoked) => true,
            (InvitationLifecycleState.AwaitingHostConsent, InvitationLifecycleState.Expired) => true,

            (InvitationLifecycleState.InstallationStarted, InvitationLifecycleState.AwaitingHostConsent) => true,
            (InvitationLifecycleState.InstallationStarted, InvitationLifecycleState.EnrolmentPending) => true,
            (InvitationLifecycleState.InstallationStarted, InvitationLifecycleState.Consumed) => true,
            (InvitationLifecycleState.InstallationStarted, InvitationLifecycleState.Failed) => true,
            (InvitationLifecycleState.InstallationStarted, InvitationLifecycleState.Revoked) => true,
            (InvitationLifecycleState.InstallationStarted, InvitationLifecycleState.Expired) => true,

            // Post-enrolment progress (token already consumed; cannot be used for another enrolment)
            (InvitationLifecycleState.EnrolmentPending, InvitationLifecycleState.Approved) => true,
            (InvitationLifecycleState.EnrolmentPending, InvitationLifecycleState.Failed) => true,

            (InvitationLifecycleState.Consumed, InvitationLifecycleState.Approved) => true,
            (InvitationLifecycleState.Consumed, InvitationLifecycleState.Active) => true,

            (InvitationLifecycleState.Approved, InvitationLifecycleState.Active) => true,

            _ => false
        };
    }

    public static string FormatFriendlyState(InvitationLifecycleState state) => state switch
    {
        InvitationLifecycleState.Created => "Created (ready to send)",
        InvitationLifecycleState.Delivered => "Delivered (link copied)",
        InvitationLifecycleState.Opened => "Opened by Host",
        InvitationLifecycleState.Downloaded => "Installer downloaded",
        InvitationLifecycleState.AwaitingHostConsent => "Awaiting Host consent",
        InvitationLifecycleState.InstallationStarted => "Installation started",
        InvitationLifecycleState.EnrolmentPending => "Enrolment pending approval",
        InvitationLifecycleState.Approved => "Approved (connecting)",
        InvitationLifecycleState.Active => "Active (connected)",
        InvitationLifecycleState.Expired => "Expired",
        InvitationLifecycleState.Revoked => "Revoked",
        InvitationLifecycleState.Consumed => "Consumed (enrolled)",
        InvitationLifecycleState.Failed => "Failed / declined",
        _ => state.ToString()
    };
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum InvitationLimitMode
{
    TotalConnections = 0,
    SimultaneousUsers = 1
}

public sealed record CreateInvitationRequestDto(
    string? TargetDeviceName = null,
    Guid? OwnerUserId = null,
    int ExpiresInMinutes = 60,
    bool AutoApprove = true,
    bool EnableUnattended = true,
    DevicePermission GrantedPermissions = DevicePermissionBundles.StandardRemoteControl,
    Guid? ControllerDeviceId = null,
    string? ControllerDeviceName = null,
    string? OrganisationName = null,
    int MaxUses = 1,
    DateTimeOffset? ExpiresAtUtc = null,
    InvitationLimitMode LimitMode = InvitationLimitMode.TotalConnections,
    bool IsReusable = false,
    string? Notes = null);

public sealed record InvitationSummaryDto(
    Guid Id,
    string MaskedPreview,
    string IssuedByEmail,
    string? ControllerDeviceName,
    string? OrganisationName,
    string ConfiguredBackendUrl,
    string? TargetDeviceName,
    Guid? OwnerUserId,
    DevicePermission GrantedPermissions,
    bool AutoApprove,
    bool EnableUnattended,
    InvitationLifecycleState LifecycleState,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? DeliveredAt,
    DateTimeOffset? OpenedAt,
    DateTimeOffset? DownloadedAt,
    int DownloadCount,
    DateTimeOffset? ConsentPromptedAt,
    DateTimeOffset? InstallationStartedAt,
    DateTimeOffset? UsedAt,
    DateTimeOffset? RevokedAt,
    Guid? EnrolledDeviceId,
    DeviceStatus? EnrolledDeviceStatus,
    string? LastLifecycleError,
    int MaxUses = 1,
    int UsedCount = 0,
    string? IssuedByDisplayName = null,
    InvitationLimitMode LimitMode = InvitationLimitMode.TotalConnections,
    bool IsReusable = false,
    int ActiveSimultaneousSessions = 0,
    string? Notes = null);

public sealed record InvitationCreatedDto(
    InvitationSummaryDto Invitation,
    string RawToken,
    string InvitationUrl);

public sealed record InvitationHandoffVerifyRequestDto(string Token);

public sealed record DownloadInvitationPackageRequestDto(string RawToken);

public sealed record InvitationResolutionDto(
    Guid InvitationId,
    string OrganisationName,
    string ControllerIdentity,
    string? TargetDeviceName,
    DevicePermission GrantedPermissions,
    bool RequestUnattendedAccess,
    bool AutoApprove,
    InvitationLifecycleState LifecycleState,
    DateTimeOffset ExpiresAt,
    bool HostPackageAvailable,
    string? HostPackageVersion,
    string? HostPackageSha256,
    int MaxUses = 1,
    int UsedCount = 0,
    InvitationLimitMode LimitMode = InvitationLimitMode.TotalConnections,
    bool IsReusable = false);

public sealed record InvitationLifecycleReportDto(
    string Token,
    InvitationLifecycleState State,
    string? Reason = null);

public sealed record HostInvitationHandoffFileDto(
    Guid InvitationId,
    string BackendBaseUrl,
    string EnrolmentToken,
    string OrganisationName,
    string ControllerIdentity,
    string? TargetDeviceName,
    DevicePermission RequestedPermissions,
    bool RequestUnattendedAccess,
    DateTimeOffset InvitationExpiresAtUtc,
    DateTimeOffset HandoffIssuedAtUtc,
    DateTimeOffset HandoffExpiresAtUtc);

public sealed record HostPackageManifestEntryDto(
    string RelativePath,
    string Sha256,
    long SizeBytes);

public sealed record HostPackageManifestDto(
    string Product,
    string Version,
    string Runtime,
    bool RequireAuthenticodeSignature,
    DateTimeOffset GeneratedAtUtc,
    IReadOnlyList<HostPackageManifestEntryDto> Files,
    string? ExpectedSignerSubject = null,
    string? ExpectedSignerThumbprint = null,
    bool RequireTimestamp = false,
    bool IsDevelopmentUnsigned = false);

public sealed record ControllerPackageManifestDto(
    string Product,
    string Version,
    string Runtime,
    string MinimumOsBuild,
    bool RequireAuthenticodeSignature,
    DateTimeOffset GeneratedAtUtc,
    IReadOnlyList<HostPackageManifestEntryDto> Files,
    string? ExpectedSignerSubject = null,
    string? ExpectedSignerThumbprint = null,
    bool RequireTimestamp = false,
    bool IsDevelopmentUnsigned = false,
    string? PackageSha256 = null,
    long? PackageSizeBytes = null);
