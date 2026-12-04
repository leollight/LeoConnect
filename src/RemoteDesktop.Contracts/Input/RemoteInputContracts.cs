using RemoteDesktop.Contracts.Permissions;

namespace RemoteDesktop.Contracts.Input;

public enum RemoteInputEventKind
{
    KeyDown = 1,
    KeyUp = 2,
    MouseMoveAbsolute = 3,
    MouseMoveRelative = 4,
    MouseButtonDown = 5,
    MouseButtonUp = 6,
    MouseWheel = 7,
    MouseHorizontalWheel = 8,
    ReleaseAll = 9
}

public enum RemoteMouseButton
{
    None = 0,
    Left = 1,
    Right = 2,
    Middle = 3,
    XButton1 = 4,
    XButton2 = 5
}

[Flags]
public enum RemoteInputModifiers
{
    None = 0,
    Shift = 1 << 0,
    Control = 1 << 1,
    Alt = 1 << 2,
    Meta = 1 << 3
}

public enum AudioCaptureSourceKind
{
    SystemPlaybackLoopback = 0,
    Microphone = 1
}

public sealed record RemoteInputEventDto(
    Guid SessionId,
    long SequenceNumber,
    RemoteInputEventKind Kind,
    ushort VirtualKeyCode = 0,
    ushort ScanCode = 0,
    bool IsExtendedKey = false,
    double NormalizedX = 0,
    double NormalizedY = 0,
    int RelativeDeltaX = 0,
    int RelativeDeltaY = 0,
    RemoteMouseButton MouseButton = RemoteMouseButton.None,
    int WheelDelta = 0,
    RemoteInputModifiers Modifiers = RemoteInputModifiers.None,
    int MonitorIndex = 0,
    DateTimeOffset SentAtUtc = default);

public sealed record RemoteControlStateDto(
    Guid SessionId,
    bool ControlActive,
    bool AudioEnabled,
    DevicePermission RequestedCapabilities,
    DateTimeOffset UpdatedAtUtc);

public sealed record RemoteInputDiagnosticsDto(
    Guid SessionId,
    bool InputDesktopAccessible,
    bool IsSessionLocked,
    long InjectedEvents,
    long RejectedEvents,
    int HeldKeysCount,
    int HeldMouseButtonsCount,
    string Status,
    string? LastError,
    DateTimeOffset ReportedAtUtc);
