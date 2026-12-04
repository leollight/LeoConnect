namespace RemoteDesktop.Contracts.Network;

public static class NetworkObservationKind
{
    public const string Host = "Host";
    public const string Controller = "Controller";
}

public static class NetworkConnectionMode
{
    public const string Unknown = "Unknown";
    public const string ControlPlaneHttps = "ControlPlaneHttps";
    public const string DirectWebRtc = "DirectWebRtc";
    public const string TurnRelay = "TurnRelay";
}

public sealed record NetworkAddressSnapshotDto(
    string? ObservedPublicIp,
    string? ReportedPrivateIp,
    string? TurnRelayAddress,
    string? IntermediaryProxyAddress,
    string ConnectionMode,
    DateTimeOffset? FirstObservedAt,
    DateTimeOffset? LastObservedAt);

public sealed record NetworkHistoryEntryDto(
    Guid Id,
    Guid DeviceId,
    string EntityKind,
    string DeviceName,
    Guid? UserId,
    Guid? SessionId,
    string? ObservedPublicIp,
    string? ReportedPrivateIp,
    string? TurnRelayAddress,
    string? IntermediaryProxyAddress,
    string ConnectionMode,
    DateTimeOffset FirstObservedAt,
    DateTimeOffset LastObservedAt,
    bool IsCurrent);

public sealed record AdminNetworkDeviceSummaryDto(
    Guid DeviceId,
    string EntityKind,
    string DeviceName,
    Guid? UserId,
    string? OwnerEmail,
    string Status,
    NetworkAddressSnapshotDto Current,
    int HistoryCount,
    IReadOnlyList<NetworkHistoryEntryDto> History);

/// <summary>
/// Privacy-preserving Controller self-status view. Contains zero IP addresses or internal relay diagnostics;
/// IP visibility is strictly reserved for the Administrator.
/// </summary>
public sealed record ControllerSelfNetworkDto(
    Guid ControllerDeviceId,
    string DeviceName,
    string TrustStatus,
    bool IsOnline,
    DateTimeOffset? LastObservedAt);

/// <summary>
/// Authorised Host connection status view for Controllers.
/// Exposes online state, Direct vs TURN connection mode, session status, and the authorised Host's public IP when available;
/// other Controllers' IPs, private LAN IPs, proxy headers, and platform-wide network history remain strictly Administrator-only.
/// </summary>
public sealed record ControllerHostNetworkDto(
    Guid HostDeviceId,
    string HostDeviceName,
    string DeviceStatus,
    bool IsOnline,
    string ConnectionMode,
    bool HasActiveSession,
    string? ActiveSessionState,
    DateTimeOffset? LastOnlineAt,
    string? ObservedPublicIp = null);

public sealed record NetworkRetentionPurgeRequestDto(int? RetentionDays = null);

public sealed record NetworkRetentionPurgeResultDto(
    int PurgedRecords,
    int RetentionDaysUsed,
    DateTimeOffset CutoffUtc);
