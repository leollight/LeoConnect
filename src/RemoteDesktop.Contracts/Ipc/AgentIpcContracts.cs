using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Permissions;

namespace RemoteDesktop.Contracts.Ipc;

public enum AgentIpcMessageType
{
    AgentHello = 1,
    ServiceAck = 2,
    SessionAuthorisationGrant = 3,
    PermissionUpdate = 4,
    SessionRevocationCommand = 5,
    Heartbeat = 6,
    MediaStatusReport = 7,
    Error = 8,
    ServiceChallenge = 9,
    ConsoleSessionStatus = 10,
    CaptureFramePreview = 11,
    CaptureDiagnostics = 12,
    RemoteInputCommand = 13,
    RemoteInputStatus = 14,
    LocalSessionStopRequest = 15,
    PowerStateChanged = 16
}

public sealed record AgentIpcEnvelope(
    int ProtocolVersion,
    AgentIpcMessageType MessageType,
    string CorrelationId,
    DateTimeOffset TimestampUtc,
    string PayloadJson,
    long SequenceNumber = 0,
    string NonceBase64 = "",
    string HmacBase64 = "");

public sealed record ServiceChallengePayload(
    string ChallengeNonceBase64,
    Guid DeviceId,
    DateTimeOffset IssuedAtUtc);

public sealed record AgentHelloPayload(
    int ProcessId,
    int WindowsSessionId,
    string InteractiveUsername,
    string NonceProofHmac,
    bool CaptureSupported,
    bool InputInjectionSupported,
    bool WebRtcMediaSupported,
    string ChallengeNonceBase64 = "",
    string ExecutablePath = "");

public sealed record ServiceAckPayload(
    bool Accepted,
    Guid DeviceId,
    string Message);

public sealed record SessionGrantPayload(
    Guid SessionId,
    Guid ControllerUserId,
    DevicePermission GrantedPermissions,
    bool RelayOnlyEnforced,
    string? ControllerIdentity = null,
    string? ControllerRole = null);

public sealed record SessionRevokePayload(
    Guid SessionId,
    string Reason);

public sealed record AgentHeartbeatPayload(
    int WindowsSessionId,
    Guid? ActiveSessionId,
    DateTimeOffset SentAtUtc);

public sealed record ConsoleSessionStatusPayload(
    int WindowsSessionId,
    bool IsLocked,
    bool IsConsoleActive,
    DateTimeOffset ObservedAtUtc);

public sealed record MediaStatusPayload(
    Guid SessionId,
    bool CaptureImplemented,
    bool AudioImplemented,
    bool InputInjectionImplemented,
    bool WebRtcEngineImplemented,
    string Detail);

public sealed record CaptureFramePreviewPayload(
    Guid SessionId,
    int MonitorIndex,
    int Width,
    int Height,
    string ProviderName,
    long FrameNumber,
    string JpegBase64,
    DateTimeOffset CapturedAtUtc);

public sealed record CaptureDiagnosticsPayload(
    Guid SessionId,
    string ProviderName,
    int MonitorIndex,
    int Width,
    int Height,
    long CapturedFrames,
    double ActualFps,
    string Status,
    string? LastError,
    bool IsSessionUnavailable);

public sealed record RemoteInputCommandPayload(
    RemoteInputEventDto Event,
    DevicePermission EffectivePermissions);

public sealed record RemoteInputStatusPayload(
    RemoteInputDiagnosticsDto Diagnostics);

public sealed record LocalSessionStopPayload(
    Guid SessionId,
    string Reason);

public sealed record HostPowerEventPayload(
    string PowerEvent,
    DateTimeOffset OccurredAtUtc,
    string? Detail = null);
