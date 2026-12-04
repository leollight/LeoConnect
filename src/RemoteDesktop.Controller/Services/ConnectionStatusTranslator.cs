using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Media.WebRtc;

namespace RemoteDesktop.Controller.Services;

public enum FriendlyConnectionState
{
    Idle = 0,
    Connecting = 1,
    WaitingForOtherComputer = 2,
    EstablishingSecureConnection = 3,
    Connected = 4,
    Reconnecting = 5,
    ConnectionFailed = 6,
    HostSleeping = 7,
    WaitingForWindowsResume = 8,
    WaitingForWindowsUnlock = 9,
    AccessRevoked = 10,
    SessionEnded = 11,
    RecoveryCancelled = 12
}

public sealed record FriendlyConnectionStatus(
    FriendlyConnectionState State,
    string Headline,
    string Detail);

public static class ConnectionStatusTranslator
{
    public static FriendlyConnectionStatus FromPhase(
        FriendlyConnectionState state,
        string? hostName = null,
        string? detailOverride = null)
    {
        var target = string.IsNullOrWhiteSpace(hostName) ? "the other computer" : hostName.Trim();
        return state switch
        {
            FriendlyConnectionState.Connecting => new FriendlyConnectionStatus(
                state,
                "Connecting",
                detailOverride ?? $"Starting a secure session with {target}..."),

            FriendlyConnectionState.WaitingForOtherComputer => new FriendlyConnectionStatus(
                state,
                "Waiting for the other computer",
                detailOverride ?? $"Waiting for {target} to answer and share its screen..."),

            FriendlyConnectionState.EstablishingSecureConnection => new FriendlyConnectionStatus(
                state,
                "Establishing secure connection",
                detailOverride ?? $"Securing the encrypted video and audio stream with {target}..."),

            FriendlyConnectionState.Connected => new FriendlyConnectionStatus(
                state,
                "Connected",
                detailOverride ?? $"Session active with {target}. Shared screen mode — everything is encrypted end-to-end."),

            FriendlyConnectionState.Reconnecting => new FriendlyConnectionStatus(
                state,
                "Reconnecting",
                detailOverride ?? $"Connection interrupted — automatically reconnecting to {target}..."),

            FriendlyConnectionState.HostSleeping => new FriendlyConnectionStatus(
                state,
                "Host Sleeping or Unreachable",
                detailOverride ?? $"{target} appears asleep, offline, or its lid is closed. Waiting to reconnect once it comes back online."),

            FriendlyConnectionState.WaitingForWindowsResume => new FriendlyConnectionStatus(
                state,
                "Waiting for Windows to Resume",
                detailOverride ?? $"{target} entered Windows sleep. LeoConnect will reconnect automatically once Windows wakes and restores networking."),

            FriendlyConnectionState.WaitingForWindowsUnlock => new FriendlyConnectionStatus(
                state,
                "Waiting for Windows Unlock",
                detailOverride ?? $"{target} is awake, but Windows is on the lock screen. Screen capture and input will resume as soon as Windows is unlocked."),

            FriendlyConnectionState.AccessRevoked => new FriendlyConnectionStatus(
                state,
                "Access Revoked",
                detailOverride ?? $"Remote access to {target} was revoked. Reconnection has been stopped."),

            FriendlyConnectionState.SessionEnded => new FriendlyConnectionStatus(
                state,
                "Session Ended",
                detailOverride ?? $"The session with {target} has ended."),

            FriendlyConnectionState.RecoveryCancelled => new FriendlyConnectionStatus(
                state,
                "Reconnection Cancelled",
                detailOverride ?? $"Automatic reconnection to {target} was cancelled. Click Retry Now or End Session."),

            FriendlyConnectionState.ConnectionFailed => new FriendlyConnectionStatus(
                state,
                "Connection failed",
                detailOverride ?? $"Could not stay connected to {target}. Check that both computers are awake and online, then try again."),

            _ => new FriendlyConnectionStatus(
                FriendlyConnectionState.Idle,
                "Ready to connect",
                detailOverride ?? "Choose an online computer from My Computers and click Connect.")
        };
    }

    public static FriendlyConnectionStatus FromRecoveryProgress(
        SessionRecoveryProgressDto progress,
        string? hostName = null)
    {
        ArgumentNullException.ThrowIfNull(progress);
        var state = progress.State switch
        {
            SessionRecoveryState.Connecting => FriendlyConnectionState.Connecting,
            SessionRecoveryState.SessionActive => FriendlyConnectionState.Connected,
            SessionRecoveryState.TemporarilyInterrupted or SessionRecoveryState.Reconnecting or SessionRecoveryState.HostProcessRestarting or SessionRecoveryState.BackendUnavailable => FriendlyConnectionState.Reconnecting,
            SessionRecoveryState.HostSleepingOrUnreachable => FriendlyConnectionState.HostSleeping,
            SessionRecoveryState.WaitingForWindowsResume => FriendlyConnectionState.WaitingForWindowsResume,
            SessionRecoveryState.WaitingForWindowsUnlock => FriendlyConnectionState.WaitingForWindowsUnlock,
            SessionRecoveryState.AccessRevoked => FriendlyConnectionState.AccessRevoked,
            SessionRecoveryState.SessionEnded => FriendlyConnectionState.SessionEnded,
            SessionRecoveryState.CancelledByUser => FriendlyConnectionState.RecoveryCancelled,
            SessionRecoveryState.ReconnectionFailed => FriendlyConnectionState.ConnectionFailed,
            _ => FriendlyConnectionState.Idle
        };

        var detail = progress.Detail;
        if (progress.AttemptNumber > 0 && progress.MaxAttempts > 0 && progress.CanCancel)
        {
            var graceSuffix = progress.GracePeriodExpiresAtUtc is DateTimeOffset grace
                ? $" (grace window until {grace.ToLocalTime():HH:mm:ss})"
                : string.Empty;
            detail = $"{progress.Detail} [Attempt {progress.AttemptNumber}/{progress.MaxAttempts}{graceSuffix}]";
        }

        return new FriendlyConnectionStatus(
            state,
            string.IsNullOrWhiteSpace(progress.Headline) ? FromPhase(state, hostName).Headline : progress.Headline,
            detail);
    }

    public static FriendlyConnectionStatus FromMediaDiagnostics(
        ControllerMediaDiagnosticsSnapshot snapshot,
        string? hostName = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        return FromConnectionTelemetry(
            snapshot.ConnectionState,
            snapshot.EndToEndMediaVerified || snapshot.FramesRendered > 0,
            snapshot.VideoWidth,
            snapshot.VideoHeight,
            snapshot.ReconnectAttemptCount,
            snapshot.LastError,
            hostName);
    }

    public static FriendlyConnectionStatus FromConnectionTelemetry(
        string? connectionState,
        bool hasRenderedFrames,
        int videoWidth,
        int videoHeight,
        int reconnectAttempts,
        string? lastError,
        string? hostName = null)
    {
        var stateText = connectionState ?? string.Empty;
        var target = string.IsNullOrWhiteSpace(hostName) ? "the other computer" : hostName.Trim();

        if (!string.IsNullOrWhiteSpace(lastError)
            && stateText.Contains("Failed", StringComparison.OrdinalIgnoreCase))
        {
            return FromPhase(
                FriendlyConnectionState.ConnectionFailed,
                target,
                UserFriendlyErrorMapper.ToFriendlyMessage(lastError));
        }

        if (stateText.Contains("Disconnected", StringComparison.OrdinalIgnoreCase)
            || stateText.Contains("Restarting", StringComparison.OrdinalIgnoreCase)
            || (reconnectAttempts > 0 && !hasRenderedFrames && !stateText.Contains("Connected", StringComparison.OrdinalIgnoreCase)))
        {
            return FromPhase(FriendlyConnectionState.Reconnecting, target);
        }

        if (hasRenderedFrames)
        {
            return FromPhase(
                FriendlyConnectionState.Connected,
                target,
                videoWidth > 0 && videoHeight > 0
                    ? $"Viewing {target} clearly at {videoWidth}×{videoHeight}."
                    : null);
        }

        if (stateText.Contains("Connected", StringComparison.OrdinalIgnoreCase)
            || stateText.Contains("Checking", StringComparison.OrdinalIgnoreCase)
            || stateText.Contains("Connecting", StringComparison.OrdinalIgnoreCase))
        {
            return FromPhase(FriendlyConnectionState.EstablishingSecureConnection, target);
        }

        if (stateText.Contains("New", StringComparison.OrdinalIgnoreCase)
            || stateText.Contains("Offer", StringComparison.OrdinalIgnoreCase)
            || stateText.Contains("Waiting", StringComparison.OrdinalIgnoreCase)
            || stateText.Contains("Authorising", StringComparison.OrdinalIgnoreCase))
        {
            return FromPhase(FriendlyConnectionState.WaitingForOtherComputer, target);
        }

        if (stateText.Contains("Closed", StringComparison.OrdinalIgnoreCase)
            || stateText.Contains("Ended", StringComparison.OrdinalIgnoreCase))
        {
            return FromPhase(FriendlyConnectionState.Idle, target);
        }

        return FromPhase(FriendlyConnectionState.Connecting, target);
    }
}
