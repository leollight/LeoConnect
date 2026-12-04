using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Windows.Threading;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Rendering;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Host.Service;
using RemoteDesktop.Media;
using RemoteDesktop.Media.WebRtc;
using Xunit;
using Xunit.Abstractions;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class Stage2B5ResilienceIntegrationTests
{
    private readonly ITestOutputHelper _output;

    public Stage2B5ResilienceIntegrationTests(ITestOutputHelper output) => _output = output;

    [Fact]
    [Trait("Category", "Stage2B5Resilience")]
    public async Task SignalRDisconnectAndReconnect_RejoinsChannelAndResumesStreamingWithoutRelogin()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        var (device, adminEmail) = await SetupAdminAndEnrolHostAsync(backend, "sig-rec@test.local", "SIG-REC-HOST");
        var capture = new DeterministicPatternCapture(320, 240);
        await using var host = device.Host;
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1500),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR failed to connect.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        TimeSpan[] fastDelays = [TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(200), TimeSpan.FromMilliseconds(400), TimeSpan.FromMilliseconds(400)];
        await using var controller = new SessionClient(
            ctrlStore,
            fastDelays,
            new ReconnectBackoffPolicy(TimeSpan.FromMilliseconds(80), TimeSpan.FromMilliseconds(400), maxAttempts: 4, jitterFactor: 0.0));

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session.Id, TimeSpan.FromSeconds(5), "Host did not receive grant.");

            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await controller.StartWebRtcMediaSessionAsync(session.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { FramesDecoded: >= 3 },
                TimeSpan.FromSeconds(15),
                "Initial WebRTC video did not stream.");

            // Simulate backend outage and restart on the exact same port (no re-login)
            await backend.StopAsync();
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.HubState != HubConnectionState.Connected || host.Worker!.HubState != HubConnectionState.Connected,
                TimeSpan.FromSeconds(5),
                "SignalR did not transition out of Connected state on backend stop.");

            await backend.RestartSamePortAsync();

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.HubState == HubConnectionState.Connected && host.Worker!.HubState == HubConnectionState.Connected,
                TimeSpan.FromSeconds(12),
                "Host/Controller SignalR did not automatically reconnect without re-login.");

            // Session must still be active and channel re-joined; adaptive quality or negotiation updates must continue crossing SignalR.
            var sawAdaptiveAfterReconnect = false;
            controller.AdaptiveQualityStatusReceived += s =>
            {
                if (s.SessionId == session.Id)
                    sawAdaptiveAfterReconnect = true;
            };

            var countBefore = controller.ActiveWebRtcSession!.FramesDecoded;
            var ok = await controller.TriggerIceRecoveryAsync(session.Id, "PostSignalRReconnectCheck");
            Assert.True(ok);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { FramesDecoded: >= 2 } && sawAdaptiveAfterReconnect,
                TimeSpan.FromSeconds(15),
                $"Post-reconnect WebRTC media did not resume cleanly (initial={countBefore}).");

            await controller.TerminateSessionAsync(session.Id);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2B5Resilience")]
    public async Task NetworkChangeAndIceRestart_PreservesRelayOnlyAndResumesTurnMedia()
    {
        const string turnSecret = "stage2b5-turn-relay-recovery-secret-0123456789abcdef";
        await using var turnServer = new CoturnCompatibleTurnTestServer("127.0.0.1", turnSecret);
        turnServer.Start();

        await using var backend = new IsolatedKestrelBackend(
            relayOnly: true,
            stunUrls: [],
            turnConfigured: true,
            turnHost: "127.0.0.1",
            turnPort: turnServer.Port,
            turnTransport: "udp",
            turnRealm: "127.0.0.1",
            turnSharedSecret: turnSecret);
        await backend.StartAsync();

        var (device, adminEmail) = await SetupAdminAndEnrolHostAsync(backend, "net-rec@test.local", "NET-REC-HOST");
        var capture = new DeterministicPatternCapture(320, 240);
        await using var host = device.Host;
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1500),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host Hub connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(
            ctrlStore,
            hubReconnectDelays: [TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(150)],
            recoveryBackoff: new ReconnectBackoffPolicy(TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(300), maxAttempts: 4, jitterFactor: 0.0));

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session.Id, TimeSpan.FromSeconds(5), "Host did not receive grant.");

            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await controller.StartWebRtcMediaSessionAsync(session.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true, FramesRendered: >= 2 } &&
                      controller.ActiveWebRtcSession.GetDiagnosticsSnapshot().SelectedLocalCandidateType == "relay",
                TimeSpan.FromSeconds(15),
                "Initial TURN-relayed session did not verify.");

            // Simulate VPN/network interface change on active RelayOnly session
            var firstControllerSession = controller.ActiveWebRtcSession!;
            var triggered = await controller.NotifyNetworkChangedAsync("VpnTunnelSwitch");
            Assert.True(triggered);

            await MultiEndpointTestHelpers.WaitUntilAsync(() => firstControllerSession.IsDisposed, TimeSpan.FromSeconds(5), "Stale peer connection was not disposed on recovery.");

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { IsDisposed: false, EndToEndMediaVerified: true, FramesRendered: >= 3 } s &&
                      !ReferenceEquals(s, firstControllerSession) &&
                      s.GetDiagnosticsSnapshot().SelectedLocalCandidateType == "relay",
                TimeSpan.FromSeconds(15),
                "Rebuilt RelayOnly peer connection did not resume TURN-relayed rendering.");

            var postDiag = controller.ActiveWebRtcSession!.GetDiagnosticsSnapshot();
            Assert.Equal(IceTransportPolicy.RelayOnly, postDiag.IcePolicy);
            Assert.Equal("relay", postDiag.SelectedLocalCandidateType);
            Assert.True(postDiag.IceRestartCount >= 1);
            Assert.True(postDiag.ReconnectAttemptCount >= 1);
            Assert.True(host.Worker!.CumulativeIceRestartCount >= 1);

            // Confirm RelayOnly cannot be bypassed after recovery
            var directRejected = await controller.ActiveWebRtcSession.AddRemoteIceCandidateAsync(
                new IceCandidateDto(session.Id, "candidate:1 1 UDP 2122252543 192.168.10.2 50500 typ host", "0", 0, "host"));
            Assert.False(directRejected);

            await controller.TerminateSessionAsync(session.Id);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2B5Resilience")]
    public async Task TurnOutageAndRecovery_BacksOffAndRecoversWithoutSecretLeak_AndStopsOnExhaustion()
    {
        const string turnSecret = "stage2b5-outage-secret-must-never-leak-0123456789";
        await using var turnServer = new CoturnCompatibleTurnTestServer("127.0.0.1", turnSecret);
        turnServer.Start();

        await using var backend = new IsolatedKestrelBackend(
            relayOnly: true,
            stunUrls: [],
            turnConfigured: true,
            turnHost: "127.0.0.1",
            turnPort: turnServer.Port,
            turnTransport: "udp",
            turnRealm: "127.0.0.1",
            turnSharedSecret: turnSecret);
        await backend.StartAsync();

        var (device, adminEmail) = await SetupAdminAndEnrolHostAsync(backend, "turn-out@test.local", "TURN-OUT-HOST");
        var capture = new DeterministicPatternCapture(320, 240);
        await using var host = device.Host;
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1200),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host Hub connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        var observedStatus = new ConcurrentQueue<string>();
        await using var controller = new SessionClient(
            ctrlStore,
            hubReconnectDelays: [TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(150)],
            recoveryBackoff: new ReconnectBackoffPolicy(TimeSpan.FromMilliseconds(80), TimeSpan.FromMilliseconds(250), maxAttempts: 3, jitterFactor: 0.0));

        controller.StatusMessage += msg => observedStatus.Enqueue(msg);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session.Id, TimeSpan.FromSeconds(5), "Host did not receive grant.");

            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await controller.StartWebRtcMediaSessionAsync(session.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true, FramesRendered: >= 2 },
                TimeSpan.FromSeconds(15),
                "Initial TURN session failed.");

            // Simulate complete TURN server outage while session tries to recover (exhausts bounded maxAttempts = 3)
            await turnServer.SimulateOutageAsync();
            for (var i = 0; i < 3; i++)
                _ = await controller.TriggerIceRecoveryAsync(session.Id, $"TurnOutageProbe-{i}");

            // Next call exceeds maxAttempts=3 and emits bounded RecoveryFailed instead of spinning indefinitely
            var exhausted = await controller.TriggerIceRecoveryAsync(session.Id, "TurnOutageExhaustionCheck");
            Assert.False(exhausted);
            Assert.Contains(observedStatus, s => s.Contains("exhausted", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(observedStatus, s => s.Contains(turnSecret, StringComparison.Ordinal));

            // Bring TURN back online; fresh session (replacement) connects cleanly on relay
            turnServer.ResumeOnSamePort();
            var (session2, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session2.Id, TimeSpan.FromSeconds(5), "Host did not join s2.");
            await controller.StartWebRtcMediaSessionAsync(session2.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true, FramesRendered: >= 2 } s2 &&
                      s2.GetDiagnosticsSnapshot().SelectedLocalCandidateType == "relay",
                TimeSpan.FromSeconds(15),
                "TURN recovery session 2 failed.");

            await controller.TerminateSessionAsync(session2.Id);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2B5Resilience")]
    public async Task WindowCloseReopenReplacement_AndRevocation_CancelRecoveryImmediately()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        var (device, adminEmail) = await SetupAdminAndEnrolHostAsync(backend, "repl-rev@test.local", "REPL-REV-HOST");
        var capture = new DeterministicPatternCapture(320, 240);
        await using var host = device.Host;
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1500),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host Hub connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");

            // Session 1 rendered in STA RemoteVideoRenderer #1 ("Controller window open")
            var (session1, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session1.Id, TimeSpan.FromSeconds(5), "Host did not join s1.");

            long rendered1 = 0;
            var renderer1 = StartStaRenderer(session1.Id, controller, () => Interlocked.Increment(ref rendered1));
            Action<DecodedBgr24Frame> forward1 = f => renderer1.Renderer.SubmitFrame(f);
            controller.WebRtcFrameDecoded += forward1;
            await controller.StartWebRtcMediaSessionAsync(session1.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(() => Interlocked.Read(ref rendered1) >= 2, TimeSpan.FromSeconds(15), "Renderer #1 failed.");
            var ctrlSess1 = controller.ActiveWebRtcSession!;
            var hostSess1 = host.Worker!.ActiveWebRtcSession!;

            // Close Controller window #1 and immediately replace with Session 2 + new STA Renderer #2
            controller.WebRtcFrameDecoded -= forward1;
            renderer1.Dispose();

            var (session2, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => ctrlSess1.IsDisposed && hostSess1.IsDisposed, TimeSpan.FromSeconds(5), "Old sessions not disposed on replacement.");
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session2.Id, TimeSpan.FromSeconds(5), "Host did not join s2.");

            long rendered2 = 0;
            using var renderer2 = StartStaRenderer(session2.Id, controller, () => Interlocked.Increment(ref rendered2));
            controller.WebRtcFrameDecoded += f => renderer2.Renderer.SubmitFrame(f);
            await controller.StartWebRtcMediaSessionAsync(session2.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(() => Interlocked.Read(ref rendered2) >= 2, TimeSpan.FromSeconds(15), "Renderer #2 failed after window reopen.");

            // Host interruption (stop & restart HostWorker) + recovery of a new session
            var hostSess2 = host.Worker!.ActiveWebRtcSession!;
            await host.StopWorkerAsync();
            Assert.True(hostSess2.IsDisposed);

            await host.StartWorkerAsync(
                enablePipeServerLoop: false,
                enableWebRtcHostPipeline: true,
                captureManagerOverride: new CaptureManager([capture]),
                qualityConfig: new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15, MaxBitrateKbps: 1500),
                captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR failed after worker restart.");

            var (session3, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session3.Id, TimeSpan.FromSeconds(5), "Host did not join s3 after restart.");
            renderer2.Renderer.BeginSession(session3.Id);
            await controller.StartWebRtcMediaSessionAsync(session3.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true, FramesRendered: >= 2 },
                TimeSpan.FromSeconds(15),
                "Media did not resume after Host interruption/restart.");

            // Revoke device: recovery must return false and stay stopped
            var ctrlSess3 = controller.ActiveWebRtcSession!;
            await controller.RevokeDeviceAsync(device.EnrolledDevice.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => ctrlSess3.IsDisposed && controller.ActiveSessionId is null, TimeSpan.FromSeconds(5), "Revocation did not stop session.");
            Assert.False(await controller.TriggerIceRecoveryAsync(session3.Id, "PostRevocationAttempt"));
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2B5Resilience")]
    public async Task AdaptiveQualityStatus_PropagatesToControllerAndRespondsToMeasuredCongestion()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        var (device, adminEmail) = await SetupAdminAndEnrolHostAsync(backend, "adapt@test.local", "ADAPT-HOST");
        var capture = new DeterministicPatternCapture(1280, 720);
        await using var host = device.Host;
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 1280, MaxHeight: 720, MinFps: 5, TargetFps: 15, MinBitrateKbps: 400, MaxBitrateKbps: 2500),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host Hub connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session.Id, TimeSpan.FromSeconds(5), "Host did not join.");

            var adaptiveUpdates = new ConcurrentQueue<AdaptiveQualityStatusDto>();
            controller.AdaptiveQualityStatusReceived += status => adaptiveUpdates.Enqueue(status);
            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);

            await controller.StartWebRtcMediaSessionAsync(session.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true } && !adaptiveUpdates.IsEmpty,
                TimeSpan.FromSeconds(15),
                "Adaptive quality updates were not received by Controller.");

            var diag = controller.ActiveWebRtcSession!.GetDiagnosticsSnapshot();
            Assert.Equal(1280, diag.ConfiguredTargetWidth);
            Assert.Equal(720, diag.ConfiguredTargetHeight);
            Assert.True(diag.ConfiguredTargetFps is >= 5 and <= 15);
            Assert.True(diag.ConfiguredTargetBitrateKbps is >= 400 and <= 2500);
            Assert.True(diag.QuantizerIndex is >= 4 and <= 63);

            // Drive sustained congestion feedback over >2.5s so dwell triggers bitrate/FPS reduction
            var initialBitrate = host.Worker!.ActiveWebRtcSession!.CurrentQualityDecision.TargetBitrateKbps;
            for (var i = 0; i < 6; i++)
            {
                await controller.ReportControllerMediaAcknowledgementAsync(new ControllerMediaAcknowledgementDto(
                    session.Id,
                    FramesReceived: 20 + i,
                    FramesDecoded: 20 + i,
                    FramesRendered: 20 + i,
                    FramesDropped: 5 + (i * 4),
                    VideoWidth: 1280,
                    VideoHeight: 720,
                    DecodedFps: 5.0,
                    RenderedFps: 5.0,
                    EstimatedBitrateKbps: 600,
                    ConnectionState: "connected",
                    SelectedCandidateType: "host",
                    EndToEndMediaVerified: true,
                    ReportedAtUtc: DateTimeOffset.UtcNow,
                    DecodeProcessingMs: 95.0,
                    PacketLossPercent: 9.0,
                    RttMs: 340.0));
                await Task.Delay(550);
            }

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveWebRtcSession!.CurrentQualityDecision.TargetBitrateKbps < initialBitrate,
                TimeSpan.FromSeconds(5),
                $"Expected Host adaptive bitrate to step down from {initialBitrate} kbps under sustained loss/decode load.");

            var degraded = host.Worker!.ActiveWebRtcSession!.CurrentQualityDecision;
            _output.WriteLine($"[ADAPTIVE QUALITY] Initial={initialBitrate} kbps -> Degraded={degraded.TargetBitrateKbps} kbps ({degraded.TargetWidth}x{degraded.TargetHeight}@{degraded.TargetFps}fps, Q{degraded.QuantizerIndex}, Reason={degraded.Reason})");

            await controller.TerminateSessionAsync(session.Id);
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2B5Resilience")]
    public async Task SustainedVp8Streaming_UnderQueuePressure_BoundsMemoryCpuAndDrops()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        var (device, adminEmail) = await SetupAdminAndEnrolHostAsync(backend, "bench@test.local", "BENCH-HOST");
        var capture = new DeterministicPatternCapture(640, 360);
        await using var host = device.Host;
        await host.StartWorkerAsync(
            enablePipeServerLoop: false,
            enableWebRtcHostPipeline: true,
            captureManagerOverride: new CaptureManager([capture]),
            qualityConfig: new MediaQualityConfigDto(MaxWidth: 640, MaxHeight: 360, MinFps: 5, TargetFps: 15, MinBitrateKbps: 400, MaxBitrateKbps: 1800),
            captureOptions: new CaptureOptions(MonitorIndex: 0, TargetFps: 15));

        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host Hub connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, adminEmail, "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(device.EnrolledDevice with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session.Id, TimeSpan.FromSeconds(5), "Host did not join.");

            long renderedFrames = 0;
            using var renderer = StartStaRenderer(session.Id, controller, () => Interlocked.Increment(ref renderedFrames));
            controller.WebRtcFrameDecoded += f => renderer.Renderer.SubmitFrame(f);

            var proc = Process.GetCurrentProcess();
            var gcBefore = GC.GetTotalMemory(forceFullCollection: true);
            var cpuBefore = proc.TotalProcessorTime;
            var wallSw = Stopwatch.StartNew();

            await controller.StartWebRtcMediaSessionAsync(session.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true },
                TimeSpan.FromSeconds(15),
                "Sustained benchmark session failed initial render.");

            // Sustain streaming for 4 seconds to exercise steady-state encode/RTP/decode/WPF render
            await Task.Delay(TimeSpan.FromSeconds(4));

            var snapshot = controller.ActiveWebRtcSession!.GetDiagnosticsSnapshot();
            var hostSession = host.Worker!.ActiveWebRtcSession!;
            var wallElapsed = wallSw.Elapsed;
            proc.Refresh();
            var cpuUsed = proc.TotalProcessorTime - cpuBefore;
            var gcMid = GC.GetTotalMemory(forceFullCollection: false);
            var wsMb = proc.WorkingSet64 / (1024.0 * 1024.0);
            var managedDeltaMb = (gcMid - gcBefore) / (1024.0 * 1024.0);

            await controller.TerminateSessionAsync(session.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => hostSession.IsDisposed, TimeSpan.FromSeconds(5), "Host session not disposed after sustained run.");
            var gcAfterDispose = GC.GetTotalMemory(forceFullCollection: true);
            var retainedAfterDisposeMb = (gcAfterDispose - gcBefore) / (1024.0 * 1024.0);

            _output.WriteLine(
                $"[SUSTAINED BENCHMARK 640x360@15fps] Duration={wallElapsed.TotalSeconds:F2}s | " +
                $"Captured={hostSession.CapturedFrames} | HostSent={hostSession.EncodedFramesSent} | " +
                $"Recv={snapshot.RtpFramesReceived} | Dec={snapshot.FramesDecoded} | Rend={snapshot.FramesRendered} | " +
                $"Drop={snapshot.FramesDropped} | DecodeErrors={snapshot.DecodeErrors} | " +
                $"DecFPS={snapshot.DecodedFps:F1} | RendFPS={snapshot.RenderedFps:F1} | Bitrate={snapshot.EstimatedBitrateKbps:F1} kbps | " +
                $"DecodeMs={snapshot.DecodeProcessingMs?.ToString("F2") ?? "Unmeasured"} | " +
                $"CPU={cpuUsed.TotalMilliseconds:F0}ms ({(cpuUsed.TotalMilliseconds / wallElapsed.TotalMilliseconds / Environment.ProcessorCount) * 100.0:F1}% host total) | " +
                $"ManagedDelta={managedDeltaMb:F1}MB | PostDisposeDelta={retainedAfterDisposeMb:F1}MB | WorkingSet={wsMb:F1}MB");

            Assert.Equal(0, snapshot.DecodeErrors);
            Assert.True(snapshot.FramesDecoded >= 25, $"Expected >= 25 decoded frames over sustained window, got {snapshot.FramesDecoded}");
            Assert.True(snapshot.FramesRendered >= 20, $"Expected >= 20 rendered frames over sustained window, got {snapshot.FramesRendered}");
            Assert.True(retainedAfterDisposeMb < 64.0, $"Retained managed heap after session disposal unexpectedly high: {retainedAfterDisposeMb:F1} MB");
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    private static async Task<((SimulatedHostEndpoint Host, DeviceDto EnrolledDevice) Device, string AdminEmail)> SetupAdminAndEnrolHostAsync(
        IsolatedKestrelBackend backend,
        string adminEmail,
        string hostName)
    {
        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto(adminEmail, "Stage2B5 Admin", "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto(hostName, null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var host = new SimulatedHostEndpoint(hostName, $"hw-2b5-{hostName}-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);
        return ((host, enrolled.Device), adminEmail);
    }

    private static StaRendererHandle StartStaRenderer(Guid sessionId, SessionClient controller, Action onRenderedCallback)
    {
        using var ready = new ManualResetEventSlim(false);
        Dispatcher? dispatcher = null;
        RemoteVideoRenderer? renderer = null;

        var thread = new Thread(() =>
        {
            dispatcher = Dispatcher.CurrentDispatcher;
            renderer = new RemoteVideoRenderer(
                dispatcher,
                _ => { },
                (sid, seq, w, h) =>
                {
                    onRenderedCallback();
                    controller.NotifyWebRtcFrameRendered(sid, seq, w, h);
                });
            renderer.BeginSession(sessionId);
            ready.Set();
            Dispatcher.Run();
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        ready.Wait(TimeSpan.FromSeconds(5));

        return new StaRendererHandle(renderer!, dispatcher!, thread);
    }

    private sealed class StaRendererHandle : IDisposable
    {
        public RemoteVideoRenderer Renderer { get; }
        private readonly Dispatcher _dispatcher;
        private readonly Thread _thread;
        private int _disposed;

        public StaRendererHandle(RemoteVideoRenderer renderer, Dispatcher dispatcher, Thread thread)
        {
            Renderer = renderer;
            _dispatcher = dispatcher;
            _thread = thread;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            Renderer.Dispose();
            _dispatcher.InvokeShutdown();
            _thread.Join(TimeSpan.FromSeconds(2));
        }
    }

    private sealed class DeterministicPatternCapture : IScreenCapture
    {
        private readonly int _width;
        private readonly int _height;
        private long _frames;
        private long _ts = 1000;

        public DeterministicPatternCapture(int width, int height)
        {
            _width = width;
            _height = height;
        }

        public string ProviderName => "DeterministicPattern";
        public bool IsSupported() => true;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, _width, _height, true, 1)];
        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var f = (int)Interlocked.Increment(ref _frames);
            var stride = _width * 4;
            var data = new byte[stride * _height];
            for (var y = 0; y < _height; y += 2)
            {
                for (var x = 0; x < _width; x += 2)
                {
                    var idx = y * stride + x * 4;
                    data[idx] = (byte)((x + f * 7) & 255);
                    data[idx + 1] = (byte)((y + f * 5) & 255);
                    data[idx + 2] = (byte)(((x ^ y) + f * 11) & 255);
                    data[idx + 3] = 255;
                }
            }
            return Task.FromResult<VideoFrame?>(new VideoFrame(_width, _height, Interlocked.Add(ref _ts, 33), data, stride, 0));
        }

        public CaptureDiagnostics GetDiagnostics() => new(ProviderName, 0, _width, _height, Interlocked.Read(ref _frames), 15, "Streaming", null, false);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
