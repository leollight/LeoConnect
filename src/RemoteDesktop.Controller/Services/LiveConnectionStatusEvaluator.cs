using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;

namespace RemoteDesktop.Controller.Services;

public sealed record LiveConnectionStatusSnapshot(
    LiveConnectionState State,
    string Label,
    string Detail,
    string BadgeBackgroundHex,
    string BadgeBorderHex,
    string BadgeForegroundHex,
    bool ShowOverviewBanner,
    string OverviewBannerTitle,
    string OverviewBannerMessage,
    bool IsActionableError);

public sealed record LiveConnectionEvaluationInput(
    bool IsSignedIn,
    bool IsNetworkAvailable,
    bool IsConnectingOrSigningIn,
    HubConnectionState HubState,
    bool HasCompletedInitialProbe,
    bool LastProbeSucceeded,
    bool LastProbeWasNetworkError,
    bool LastProbeDatabaseConnected,
    string? LastProbeError,
    DateTimeOffset? LastVerifiedHeartbeatUtc,
    DateTimeOffset NowUtc,
    ControllerTrustStatus ControllerTrustStatus,
    bool UserDisabled,
    string? RevocationReason = null,
    TimeSpan? StaleHeartbeatThreshold = null);

public static class LiveConnectionStatusEvaluator
{
    public static readonly TimeSpan DefaultStaleThreshold = TimeSpan.FromSeconds(40);

    public static LiveConnectionStatusSnapshot Evaluate(LiveConnectionEvaluationInput input)
    {
        if (!input.IsSignedIn)
        {
            return new LiveConnectionStatusSnapshot(
                State: LiveConnectionState.Disconnected,
                Label: "Disconnected",
                Detail: "Sign in to connect to the Leo Connect server.",
                BadgeBackgroundHex: "#F1F5F9",
                BadgeBorderHex: "#CBD5E1",
                BadgeForegroundHex: "#475569",
                ShowOverviewBanner: false,
                OverviewBannerTitle: string.Empty,
                OverviewBannerMessage: string.Empty,
                IsActionableError: false);
        }

        if (!input.IsNetworkAvailable || (!input.LastProbeSucceeded && input.LastProbeWasNetworkError))
        {
            return new LiveConnectionStatusSnapshot(
                State: LiveConnectionState.NetworkUnavailable,
                Label: "Network unavailable",
                Detail: "No active network connection detected. Waiting for connectivity to recover.",
                BadgeBackgroundHex: "#FEE2E2",
                BadgeBorderHex: "#FCA5A5",
                BadgeForegroundHex: "#991B1B",
                ShowOverviewBanner: true,
                OverviewBannerTitle: "Network unavailable",
                OverviewBannerMessage: "This computer cannot reach the network right now. Leo Connect will reconnect automatically when internet access returns.",
                IsActionableError: true);
        }

        if (input.ControllerTrustStatus == ControllerTrustStatus.Revoked || input.UserDisabled)
        {
            var reasonSuffix = string.IsNullOrWhiteSpace(input.RevocationReason)
                ? string.Empty
                : $" ({input.RevocationReason.Trim()})";
            return new LiveConnectionStatusSnapshot(
                State: LiveConnectionState.AccessRevoked,
                Label: "Access revoked",
                Detail: input.UserDisabled
                    ? "Your account has been disabled by an administrator."
                    : $"Remote control access for this workstation has been revoked{reasonSuffix}.",
                BadgeBackgroundHex: "#FEE2E2",
                BadgeBorderHex: "#DC2626",
                BadgeForegroundHex: "#991B1B",
                ShowOverviewBanner: true,
                OverviewBannerTitle: "Workstation access revoked",
                OverviewBannerMessage: input.UserDisabled
                    ? "This account is currently disabled. Contact your administrator to restore access."
                    : "Remote control access from this workstation has been revoked. Contact your administrator to review and restore access.",
                IsActionableError: true);
        }

        var staleThreshold = input.StaleHeartbeatThreshold ?? DefaultStaleThreshold;
        var heartbeatIsStale = input.LastVerifiedHeartbeatUtc.HasValue
            && (input.NowUtc - input.LastVerifiedHeartbeatUtc.Value) > staleThreshold;

        if (input.HasCompletedInitialProbe && (!input.LastProbeSucceeded || !input.LastProbeDatabaseConnected || heartbeatIsStale))
        {
            var reason = !input.LastProbeDatabaseConnected && input.LastProbeSucceeded
                ? "The Leo Connect server reported a database readiness issue."
                : heartbeatIsStale
                    ? "No recent server heartbeat has been confirmed."
                    : !string.IsNullOrWhiteSpace(input.LastProbeError)
                        ? input.LastProbeError!
                        : "Unable to reach the Leo Connect server.";

            return new LiveConnectionStatusSnapshot(
                State: LiveConnectionState.ServerUnavailable,
                Label: "Server unavailable",
                Detail: reason,
                BadgeBackgroundHex: "#FEE2E2",
                BadgeBorderHex: "#FCA5A5",
                BadgeForegroundHex: "#991B1B",
                ShowOverviewBanner: true,
                OverviewBannerTitle: "Server unavailable",
                OverviewBannerMessage: $"{reason} Check your connection or run Help & Diagnostics.",
                IsActionableError: true);
        }

        if (input.IsConnectingOrSigningIn
            || !input.HasCompletedInitialProbe
            || input.HubState is HubConnectionState.Connecting or HubConnectionState.Reconnecting)
        {
            return new LiveConnectionStatusSnapshot(
                State: LiveConnectionState.Connecting,
                Label: "Connecting…",
                Detail: "Verifying live connection with the Leo Connect server…",
                BadgeBackgroundHex: "#FEF3C7",
                BadgeBorderHex: "#F59E0B",
                BadgeForegroundHex: "#92400E",
                ShowOverviewBanner: false,
                OverviewBannerTitle: string.Empty,
                OverviewBannerMessage: string.Empty,
                IsActionableError: false);
        }

        if (input.LastProbeSucceeded && input.LastProbeDatabaseConnected && input.HubState == HubConnectionState.Connected)
        {
            return new LiveConnectionStatusSnapshot(
                State: LiveConnectionState.Connected,
                Label: "Connected",
                Detail: input.LastVerifiedHeartbeatUtc.HasValue
                    ? $"Verified server heartbeat at {input.LastVerifiedHeartbeatUtc.Value.ToLocalTime():HH:mm:ss}."
                    : "Connected to Leo Connect server.",
                BadgeBackgroundHex: "#DCFCE7",
                BadgeBorderHex: "#16A34A",
                BadgeForegroundHex: "#166534",
                ShowOverviewBanner: false,
                OverviewBannerTitle: string.Empty,
                OverviewBannerMessage: string.Empty,
                IsActionableError: false);
        }

        if (input.HubState == HubConnectionState.Disconnected)
        {
            return new LiveConnectionStatusSnapshot(
                State: LiveConnectionState.Disconnected,
                Label: "Disconnected",
                Detail: "Live updates channel is disconnected. Select Refresh to reconnect.",
                BadgeBackgroundHex: "#F1F5F9",
                BadgeBorderHex: "#94A3B8",
                BadgeForegroundHex: "#334155",
                ShowOverviewBanner: false,
                OverviewBannerTitle: string.Empty,
                OverviewBannerMessage: string.Empty,
                IsActionableError: false);
        }

        return new LiveConnectionStatusSnapshot(
            State: LiveConnectionState.Unknown,
            Label: "Status unknown",
            Detail: "Connection state could not be determined yet.",
            BadgeBackgroundHex: "#E2E8F0",
            BadgeBorderHex: "#94A3B8",
            BadgeForegroundHex: "#334155",
            ShowOverviewBanner: false,
            OverviewBannerTitle: string.Empty,
            OverviewBannerMessage: string.Empty,
            IsActionableError: false);
    }
}
