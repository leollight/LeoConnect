using System.Windows;
using System.Windows.Controls;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;
using RemoteDesktop.Controller;
using RemoteDesktop.Controller.Services;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

public sealed class LiveStatusAndMyComputersTests
{
    [Fact]
    public void LiveConnectionStatusEvaluator_TransitionsAcrossAllStatesAndRecoversAutomatically()
    {
        var now = DateTimeOffset.UtcNow;

        // 1. Signed out -> Disconnected (never green!)
        var signedOut = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: false,
            IsNetworkAvailable: true,
            IsConnectingOrSigningIn: false,
            HubState: HubConnectionState.Disconnected,
            HasCompletedInitialProbe: false,
            LastProbeSucceeded: false,
            LastProbeWasNetworkError: false,
            LastProbeDatabaseConnected: false,
            LastProbeError: null,
            LastVerifiedHeartbeatUtc: null,
            NowUtc: now,
            ControllerTrustStatus: ControllerTrustStatus.PendingApproval,
            UserDisabled: false));
        Assert.Equal(LiveConnectionState.Disconnected, signedOut.State);
        Assert.False(signedOut.ShowOverviewBanner);

        // 2. Signed in, initial probe pending -> Connecting
        var connecting = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: true,
            IsNetworkAvailable: true,
            IsConnectingOrSigningIn: true,
            HubState: HubConnectionState.Connecting,
            HasCompletedInitialProbe: false,
            LastProbeSucceeded: false,
            LastProbeWasNetworkError: false,
            LastProbeDatabaseConnected: false,
            LastProbeError: null,
            LastVerifiedHeartbeatUtc: null,
            NowUtc: now,
            ControllerTrustStatus: ControllerTrustStatus.Trusted,
            UserDisabled: false));
        Assert.Equal(LiveConnectionState.Connecting, connecting.State);
        Assert.False(connecting.ShowOverviewBanner);

        // 3. Healthy backend + fresh heartbeat + SignalR connected -> Connected (NO yellow diagnostic banner!)
        var connected = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: true,
            IsNetworkAvailable: true,
            IsConnectingOrSigningIn: false,
            HubState: HubConnectionState.Connected,
            HasCompletedInitialProbe: true,
            LastProbeSucceeded: true,
            LastProbeWasNetworkError: false,
            LastProbeDatabaseConnected: true,
            LastProbeError: null,
            LastVerifiedHeartbeatUtc: now.AddSeconds(-5),
            NowUtc: now,
            ControllerTrustStatus: ControllerTrustStatus.Trusted,
            UserDisabled: false));
        Assert.Equal(LiveConnectionState.Connected, connected.State);
        Assert.Equal("Connected", connected.Label);
        Assert.False(connected.ShowOverviewBanner);

        // 4. Stale heartbeat (>40s) -> ServerUnavailable (NEVER stays green on stale state!)
        var stale = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: true,
            IsNetworkAvailable: true,
            IsConnectingOrSigningIn: false,
            HubState: HubConnectionState.Connected,
            HasCompletedInitialProbe: true,
            LastProbeSucceeded: true,
            LastProbeWasNetworkError: false,
            LastProbeDatabaseConnected: true,
            LastProbeError: null,
            LastVerifiedHeartbeatUtc: now.AddSeconds(-65),
            NowUtc: now,
            ControllerTrustStatus: ControllerTrustStatus.Trusted,
            UserDisabled: false));
        Assert.Equal(LiveConnectionState.ServerUnavailable, stale.State);
        Assert.True(stale.ShowOverviewBanner);

        // 5. Network offline -> NetworkUnavailable
        var offline = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: true,
            IsNetworkAvailable: false,
            IsConnectingOrSigningIn: false,
            HubState: HubConnectionState.Disconnected,
            HasCompletedInitialProbe: true,
            LastProbeSucceeded: false,
            LastProbeWasNetworkError: true,
            LastProbeDatabaseConnected: false,
            LastProbeError: "Offline",
            LastVerifiedHeartbeatUtc: now.AddSeconds(-10),
            NowUtc: now,
            ControllerTrustStatus: ControllerTrustStatus.Trusted,
            UserDisabled: false));
        Assert.Equal(LiveConnectionState.NetworkUnavailable, offline.State);
        Assert.Equal("Network unavailable", offline.Label);
        Assert.True(offline.ShowOverviewBanner);

        // 6. Genuinely revoked workstation -> AccessRevoked (enforcement preserved!)
        var revoked = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: true,
            IsNetworkAvailable: true,
            IsConnectingOrSigningIn: false,
            HubState: HubConnectionState.Connected,
            HasCompletedInitialProbe: true,
            LastProbeSucceeded: true,
            LastProbeWasNetworkError: false,
            LastProbeDatabaseConnected: true,
            LastProbeError: null,
            LastVerifiedHeartbeatUtc: now.AddSeconds(-2),
            NowUtc: now,
            ControllerTrustStatus: ControllerTrustStatus.Revoked,
            UserDisabled: false,
            RevocationReason: "Admin policy"));
        Assert.Equal(LiveConnectionState.AccessRevoked, revoked.State);
        Assert.Equal("Access revoked", revoked.Label);
        Assert.True(revoked.ShowOverviewBanner);
        Assert.Contains("revoked", revoked.OverviewBannerMessage, StringComparison.OrdinalIgnoreCase);

        // 7. Recovery after server returns -> Connected again
        var recovered = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: true,
            IsNetworkAvailable: true,
            IsConnectingOrSigningIn: false,
            HubState: HubConnectionState.Connected,
            HasCompletedInitialProbe: true,
            LastProbeSucceeded: true,
            LastProbeWasNetworkError: false,
            LastProbeDatabaseConnected: true,
            LastProbeError: null,
            LastVerifiedHeartbeatUtc: now,
            NowUtc: now.AddSeconds(1),
            ControllerTrustStatus: ControllerTrustStatus.Trusted,
            UserDisabled: false));
        Assert.Equal(LiveConnectionState.Connected, recovered.State);
        Assert.False(recovered.ShowOverviewBanner);
    }

    [Fact]
    public void MyComputers_RemovesInviteSomeone_HidesPermanentBanner_AndDoesNotHardcodeLiveConnected()
    {
        Exception? threadEx = null;
        var thread = new Thread(() =>
        {
            try
            {
                var tempCfg = Path.Combine(Path.GetTempPath(), $"lc-wpf-test-{Guid.NewGuid():N}.json");
                try
                {
                    var store = new ControllerConfigStore(tempCfg);
                    var window = new MainWindow(null, store, null, null, null);

                    // Invite Someone button must be removed; Add Computer must remain
                    Assert.Null(window.FindName("HomeInviteSomeoneButton"));
                    var addBtn = Assert.IsType<Button>(window.FindName("HomeAddComputerButton"));
                    Assert.Equal("Add Computer", addBtn.Content?.ToString());

                    // Permanent yellow diagnostic banner must be collapsed by default
                    var banner = Assert.IsType<Border>(window.FindName("OverviewDisconnectedCard"));
                    Assert.Equal(Visibility.Collapsed, banner.Visibility);

                    // Live status pill must NEVER default to hardcoded green "Live Connected" when disconnected
                    var hubText = Assert.IsType<TextBlock>(window.FindName("HubBadgeText"));
                    Assert.Equal("Disconnected", hubText.Text);
                    Assert.DoesNotContain("Live Connected", hubText.Text, StringComparison.OrdinalIgnoreCase);

                    // Real diagnostics controls exist in Help & Diagnostics
                    var runDiagBtn = Assert.IsType<Button>(window.FindName("RunHelpDiagnosticsButton"));
                    Assert.Equal("Run Diagnostics", runDiagBtn.Content?.ToString());

                    window.Close();
                }
                finally
                {
                    try { if (File.Exists(tempCfg)) File.Delete(tempCfg); } catch { }
                    try { if (File.Exists(tempCfg + ".key.dat")) File.Delete(tempCfg + ".key.dat"); } catch { }
                }
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        Assert.Null(threadEx);
    }
}
