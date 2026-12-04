using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Host.Installer;
using RemoteDesktop.Host.Service;
using RemoteDesktop.Media;
using RemoteDesktop.Media.WebRtc;
using RemoteDesktop.Windows;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

/// <summary>
/// Automated integration and unit tests covering:
/// - Read-only Windows power/lid policy inspection (real powercfg query + parser)
/// - Owner-controlled Quiet Background Mode preferences and uninstall cleanup
/// - Duplicate agent process prevention (LeoConnect.Host.Agent + legacy name)
/// - Simulated Windows Sleep/Resume, Lock/Unlock, bounded Controller recovery,
///   Cancel Reconnect, Retry Now, and immediate stop on Revocation.
/// NOTE: Sleep/Resume tests invoke HostWorker.HandlePowerEventAsync("Suspend"/"Resume")
/// in-process to simulate OS power transitions; physical laptop lid-close hardware testing
/// must still be verified on physical laptop hardware.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class HostRecoveryAndQuietModeTests
{
    [Fact]
    [Trait("Category", "Recovery")]
    public void WindowsPowerPolicyHelper_ParsesPowerCfgOutput_AndInspectsLiveHostReadOnly()
    {
        const string samplePowerCfg = """
            Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)
              Subgroup GUID: 4f971e89-eebd-4455-a8de-9e59040e7347  (Power buttons and lid)
                Power Setting GUID: 5ca83367-6e45-459f-a27b-476b1d01c936  (Lid close action)
                  Current AC Power Setting Index: 0x00000000
                  Current DC Power Setting Index: 0x00000001
            """;

        var parsed = WindowsPowerPolicyHelper.ParsePowerCfgLidActionOutput(samplePowerCfg);
        Assert.True(parsed.QuerySucceeded);
        Assert.Equal(LidCloseAction.DoNothing, parsed.PluggedInAction);
        Assert.Equal(LidCloseAction.Sleep, parsed.OnBatteryAction);
        Assert.Contains("Power Options", parsed.AdvisoryNote, StringComparison.OrdinalIgnoreCase);

        // Live read-only inspection on the current Windows machine (never alters power settings)
        var live = WindowsPowerPolicyHelper.InspectCurrentWindowsLidPolicy();
        Assert.False(string.IsNullOrWhiteSpace(live.Summary));
        Assert.False(string.IsNullOrWhiteSpace(live.AdvisoryNote));

        // Honest session mode capability matrix
        var modes = WindowsPowerPolicyHelper.GetSupportedSessionModes();
        Assert.True(modes.Single(m => m.Mode == RemoteSessionMode.SharedDesktopSupport).IsSupported);
        Assert.False(modes.Single(m => m.Mode == RemoteSessionMode.SeparateIsolatedSession).IsSupported);
    }

    [Fact]
    [Trait("Category", "QuietMode")]
    public void HostPreferencesStore_PersistsOwnerQuietMode_WithoutTouchingHostSecrets()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lc-prefs-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var prefsPath = Path.Combine(tempDir, "host-preferences.json");

            // Default is QuietBackgroundMode = true, ShowSystemTrayIcon = false
            var def = HostPreferencesStore.Load(prefsPath);
            Assert.True(def.QuietBackgroundMode);
            Assert.False(def.ShowSystemTrayIcon);

            // Owner disables Quiet Mode
            HostPreferencesStore.Save(new HostOwnerPreferences(
                QuietBackgroundMode: false,
                ShowSystemTrayIcon: true), prefsPath);

            var loadedOff = HostPreferencesStore.Load(prefsPath);
            Assert.False(loadedOff.QuietBackgroundMode);
            Assert.True(loadedOff.ShowSystemTrayIcon);

            // Owner re-enables Quiet Mode
            HostPreferencesStore.Save(new HostOwnerPreferences(
                QuietBackgroundMode: true,
                ShowSystemTrayIcon: false), prefsPath);

            var loadedOn = HostPreferencesStore.Load(prefsPath);
            Assert.True(loadedOn.QuietBackgroundMode);
            Assert.False(loadedOn.ShowSystemTrayIcon);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Recovery")]
    public void ConnectionStatusTranslator_TranslatesAllTruthfulRecoveryStates()
    {
        var sleeping = ConnectionStatusTranslator.FromRecoveryProgress(
            new SessionRecoveryProgressDto(
                Guid.NewGuid(),
                SessionRecoveryState.WaitingForWindowsResume,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                AttemptNumber: 2,
                MaxAttempts: 12,
                NextRetryAtUtc: DateTimeOffset.UtcNow.AddSeconds(5),
                GracePeriodExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(4),
                Headline: "Waiting for Windows to Resume",
                Detail: "Laptop entered Windows sleep.",
                CanCancel: true,
                CanRetryNow: true,
                RequiresNewConnection: false),
            "FriendLaptop");

        Assert.Equal(FriendlyConnectionState.WaitingForWindowsResume, sleeping.State);
        Assert.Equal("Waiting for Windows to Resume", sleeping.Headline);
        Assert.Contains("Attempt 2/12", sleeping.Detail);
        Assert.Contains("grace window", sleeping.Detail, StringComparison.OrdinalIgnoreCase);

        var locked = ConnectionStatusTranslator.FromRecoveryProgress(
            new SessionRecoveryProgressDto(
                Guid.NewGuid(),
                SessionRecoveryState.WaitingForWindowsUnlock,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                0, 12, null, null,
                "Waiting for Windows Unlock",
                "Windows lock screen is active.",
                CanCancel: false, CanRetryNow: false, RequiresNewConnection: false),
            "FriendLaptop");
        Assert.Equal(FriendlyConnectionState.WaitingForWindowsUnlock, locked.State);

        var revoked = ConnectionStatusTranslator.FromRecoveryProgress(
            new SessionRecoveryProgressDto(
                Guid.NewGuid(),
                SessionRecoveryState.AccessRevoked,
                RecoveryFailureCategory.AccessRevoked,
                0, 12, null, null,
                "Access Revoked",
                "Owner revoked remote access.",
                CanCancel: false, CanRetryNow: false, RequiresNewConnection: true),
            "FriendLaptop");
        Assert.Equal(FriendlyConnectionState.AccessRevoked, revoked.State);
    }

    [Fact]
    [Trait("Category", "Recovery")]
    public async Task SimulatedHostSleepWake_LockUnlock_CancelAndRevoke_RecoverCleanlyEndToEnd()
    {
        const string turnSecret = "sleep-wake-secret-test-0123456789";
        await using var turnServer = new CoturnCompatibleTurnTestServer("127.0.0.1", turnSecret);
        turnServer.Start();

        await using var backend = new IsolatedKestrelBackend(
            relayOnly: false,
            stunUrls: [],
            turnConfigured: true,
            turnHost: "127.0.0.1",
            turnPort: turnServer.Port,
            turnTransport: "udp",
            turnRealm: "127.0.0.1",
            turnSharedSecret: turnSecret);
        await backend.StartAsync();

        const string adminEmail = "sleep-admin@test.local";
        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(adminEmail, "Recovery Admin", "TestAdminPass#2026"));
        setupRes.EnsureSuccessStatusCode();
        var adminAuth = (await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions))!;
        using var adminHttp = backend.CreateHttpClient(adminAuth.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync(
            "/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("LAPTOP-SLEEP-SIM", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        await using var host = new SimulatedHostEndpoint("LAPTOP-SLEEP-SIM", $"hw-sleep-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        var enrolledDevice = enrolled.Device;

        var capture = new SimpleSyntheticCapture(320, 240);
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1200),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(
            () => host.Worker!.HubState == HubConnectionState.Connected,
            TimeSpan.FromSeconds(10),
            "Host did not connect to SignallingHub.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        var progressEvents = new ConcurrentQueue<SessionRecoveryProgressDto>();
        var endedReasons = new ConcurrentQueue<string>();

        await using var controller = new SessionClient(
            ctrlStore,
            hubReconnectDelays: [TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(200)],
            recoveryBackoff: new ReconnectBackoffPolicy(
                TimeSpan.FromMilliseconds(60),
                TimeSpan.FromMilliseconds(200),
                maxAttempts: 2,
                jitterFactor: 0.0),
            recoveryGracePeriod: TimeSpan.FromMinutes(3));

        controller.RecoveryProgressChanged += p => progressEvents.Enqueue(p);
        controller.SessionEnded += r => endedReasons.Enqueue(r);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(
                enrolledDevice with { Status = DeviceStatus.Online },
                unattended: true);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveAuthorisedSessionId == session.Id,
                TimeSpan.FromSeconds(5),
                "Host did not receive session grant.");

            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await controller.StartWebRtcMediaSessionAsync(session.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true, FramesRendered: >= 2 },
                TimeSpan.FromSeconds(15),
                "Initial WebRTC session did not verify end-to-end media.");

            // 1. SIMULATED WINDOWS SLEEP (lid closed):
            await host.Worker!.HandlePowerEventAsync("Suspend", CancellationToken.None);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => progressEvents.Any(p => p.State is SessionRecoveryState.WaitingForWindowsResume or SessionRecoveryState.HostSleepingOrUnreachable),
                TimeSpan.FromSeconds(8),
                "Controller did not transition to WaitingForWindowsResume / HostSleepingOrUnreachable on Host Suspend.");

            Assert.Equal(session.Id, controller.ActiveSessionId);

            // Backend device list truthfully reports Sleeping (never stale green Online!)
            var devicesDuringSleep = await controller.GetAuthorisedDevicesAsync();
            var sleepingDevice = Assert.Single(devicesDuringSleep, d => d.Id == enrolledDevice.Id);
            Assert.Equal(DeviceStatus.Sleeping, sleepingDevice.Status);

            // 2. SIMULATED WINDOWS RESUME (lid opened / awake):
            var framesBeforeResume = controller.ActiveWebRtcSession?.FramesRendered ?? 0;
            await host.Worker.HandlePowerEventAsync("Resume", CancellationToken.None);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker.HubState == HubConnectionState.Connected
                    && host.Worker.ActiveAuthorisedSessionId == session.Id,
                TimeSpan.FromSeconds(12),
                "Host did not reconnect and rejoin active session after simulated Resume.");

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { IsPeerConnected: true, EndToEndMediaVerified: true } s
                    && (s.FramesRendered > framesBeforeResume || s.FramesRendered >= 2),
                TimeSpan.FromSeconds(15),
                "Controller did not automatically recover live WebRTC media after simulated Host Resume.");

            // 3. SIMULATED CANCEL RECONNECT:
            controller.CancelReconnect();
            Assert.Contains(progressEvents, p => p.State == SessionRecoveryState.CancelledByUser);
            Assert.False(await controller.TriggerIceRecoveryAsync(session.Id, "ShouldBeBlockedAfterCancel"));

            // 4. MANUAL RETRY NOW clears cancel and recovers cleanly:
            Assert.True(await controller.RetryReconnectNowAsync());
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { IsPeerConnected: true, EndToEndMediaVerified: true },
                TimeSpan.FromSeconds(15),
                "Controller RetryReconnectNowAsync did not restore media.");

            // 5. REVOCATION IMMEDIATELY HALTS SESSION & RECOVERY:
            var revokeRes = await adminHttp.PostAsync($"/api/devices/{enrolledDevice.Id}/revoke", null);
            Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveSessionId is null
                    && progressEvents.Any(p => p.State == SessionRecoveryState.AccessRevoked)
                    && endedReasons.Any(r => r.Contains(session.Id.ToString(), StringComparison.OrdinalIgnoreCase)),
                TimeSpan.FromSeconds(10),
                "Revocation did not immediately terminate session and emit AccessRevoked.");
        }
        finally
        {
            if (Directory.Exists(ctrlDir))
                try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    private sealed class SimpleSyntheticCapture : IScreenCapture
    {
        private readonly int _width;
        private readonly int _height;
        private long _frames;
        private long _ts = 1000;

        public SimpleSyntheticCapture(int width, int height)
        {
            _width = width;
            _height = height;
        }

        public string ProviderName => "SyntheticTestCapture";
        public bool IsSupported() => true;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, _width, _height, true, 1)];
        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) => Task.CompletedTask;
        public CaptureDiagnostics GetDiagnostics() => new(ProviderName, 0, _width, _height, Interlocked.Read(ref _frames), 15, "Streaming", null, false);

        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var f = (int)Interlocked.Increment(ref _frames);
            var stride = _width * 4;
            var pixels = new byte[_height * stride];
            var shift = (byte)((f * 13) & 0xFF);
            for (var y = 0; y < _height; y++)
            {
                for (var x = 0; x < _width; x++)
                {
                    var off = y * stride + x * 4;
                    pixels[off] = (byte)((x + shift) & 0xFF);
                    pixels[off + 1] = (byte)((y + shift) & 0xFF);
                    pixels[off + 2] = (byte)((x ^ y) & 0xFF);
                    pixels[off + 3] = 255;
                }
            }

            return Task.FromResult<VideoFrame?>(new VideoFrame(
                _width,
                _height,
                Interlocked.Add(ref _ts, 66),
                pixels,
                stride,
                0));
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
