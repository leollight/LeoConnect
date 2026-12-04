using System.Text.Json.Serialization;
using RemoteDesktop.Contracts.Permissions;

namespace RemoteDesktop.Contracts.Devices;

public sealed record DeviceDto(
    Guid Id,
    string DisplayName,
    string OperatingSystem,
    string AppVersion,
    string PublicKeyFingerprint,
    DeviceStatus Status,
    bool IsApproved,
    bool IsRevoked,
    bool UnattendedAccessEnabled,
    DateTimeOffset RegisteredAt,
    DateTimeOffset? LastOnlineAt,
    DeviceCapabilitiesDto Capabilities,
    Guid? OwnerUserId = null,
    string? OwnerEmail = null,
    string? MachineHardwareId = null,
    string EnrolmentMode = "Manual",
    string? ObservedPublicIp = null,
    string? ReportedPrivateIp = null,
    DevicePermission ConsentedPermissions = DevicePermissionBundles.StandardRemoteControl,
    bool ConsentedUnattendedAccess = false,
    DateTimeOffset? LastHeartbeatAt = null,
    string? AvailabilityDetail = null,
    bool IsInteractiveSessionLocked = false,
    DateTimeOffset? LastConnectedAt = null,
    DateTimeOffset? LastDisconnectedAt = null,
    DateTimeOffset? LastSeenAt = null,
    DateTimeOffset? ReconnectedAt = null);

public sealed record DeviceRegistrationDto(
    string DisplayName,
    string OperatingSystem,
    string AppVersion,
    string PublicKeyBase64,
    string EnrolmentToken,
    DeviceCapabilitiesDto Capabilities,
    string? MachineHardwareId = null,
    string? ReportedPrivateIp = null);

public sealed record EnrolmentTokenDto(
    Guid Id,
    string Token,
    string IssuedByEmail,
    DateTimeOffset ExpiresAt,
    bool Used,
    bool Revoked = false,
    string? TargetDeviceName = null,
    Guid? OwnerUserId = null,
    bool AutoApprove = false,
    bool EnableUnattended = false,
    Guid? TargetDeviceId = null,
    DevicePermission GrantedPermissions = DevicePermissionBundles.StandardRemoteControl);

public sealed record CreateEnrolmentTokenRequestDto(
    string? TargetDeviceName = null,
    Guid? OwnerUserId = null,
    int ExpiresInMinutes = 15,
    bool AutoApprove = false,
    bool EnableUnattended = false,
    Guid? TargetDeviceId = null,
    DevicePermission GrantedPermissions = DevicePermissionBundles.StandardRemoteControl);

public sealed record CreateEnrolmentPackageRequestDto(
    string TargetDeviceName,
    Guid? OwnerUserId = null,
    int ExpiresInMinutes = 60,
    bool AutoApprove = true,
    bool EnableUnattendedAccess = true);

public sealed record EnrolmentPackageDto(
    Guid Id,
    Guid TokenId,
    string TargetDeviceName,
    Guid OwnerUserId,
    string OwnerEmail,
    bool AutoApprove,
    bool EnableUnattendedAccess,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    bool Used,
    bool Revoked,
    Guid? EnrolledDeviceId,
    string? TokenPreview = null);

public sealed record EnrolmentBootstrapDto(
    Guid PackageId,
    string BackendBaseUrl,
    string EnrolmentToken,
    string IntendedDeviceName,
    DateTimeOffset ExpiresAt);

public sealed record RotateDeviceKeyRequestDto(string NewPublicKeyBase64);

public sealed record RotateDeviceKeyResponseDto(
    Guid DeviceId,
    string NewFingerprint,
    DateTimeOffset RotatedAt);

public sealed record ToggleUnattendedDto(bool Enabled);

public sealed record UpdateDeviceStatusDto(
    DeviceStatus Status,
    string? ReportedPrivateIp = null,
    string? PowerState = null,
    bool? IsSessionLocked = null,
    string? Reason = null);

public enum DeviceStatus
{
    PendingApproval = 0,
    Offline = 1,
    Online = 2,
    InSession = 3,
    Revoked = 4,
    Sleeping = 5,
    Unreachable = 6,
    Reconnecting = 7
}

public sealed record DeviceStatusDto(
    Guid DeviceId,
    DeviceStatus Status,
    DateTimeOffset ObservedAt);

public sealed record DeviceCapabilitiesDto(
    int MonitorCount,
    bool SupportsWindowsGraphicsCapture,
    bool SupportsDxgiDuplication,
    string PreferredEncoder,
    bool SupportsHardwareEncoding,
    bool SupportsAudioCapture);

public sealed record RenameDeviceRequestDto(string DisplayName);

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ControllerTrustStatus
{
    PendingApproval = 0,
    Trusted = 1,
    Revoked = 2
}

public sealed record RegisterControllerDeviceRequestDto(
    Guid ControllerDeviceId,
    string DeviceName,
    string OperatingSystem,
    string AppVersion,
    string PublicKeyFingerprint,
    string? ReportedPrivateIp = null);

public sealed record ControllerDeviceDto(
    Guid Id,
    Guid UserId,
    string UserEmail,
    string DeviceName,
    string OperatingSystem,
    string AppVersion,
    string PublicKeyFingerprint,
    ControllerTrustStatus TrustStatus,
    DateTimeOffset RegisteredAt,
    DateTimeOffset? LastSeenAt,
    DateTimeOffset? ApprovedAt,
    string? ApprovedByEmail,
    DateTimeOffset? RevokedAt,
    string? RevokedByEmail,
    string? RevocationReason);
