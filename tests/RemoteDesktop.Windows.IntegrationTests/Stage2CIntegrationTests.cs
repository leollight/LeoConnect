using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Host.Agent;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Audio;
using RemoteDesktop.Media.Input;
using RemoteDesktop.Security;
using Xunit;

namespace RemoteDesktop.Windows.IntegrationTests;

[SupportedOSPlatform("windows")]
public sealed class Stage2CIntegrationTests
{
    [Fact]
    [Trait("Category", "Stage2CRemoteControlAudio")]
    public async Task EndToEndInput_SignalRAndSignedAgentIpc_EnforcesPermissionsStopsOnLocalRevokeAndAudits()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("admin2c@test.local", "Admin 2C", "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        // Create a restricted Controller account (ViewAndAudio only) to verify permission denial & audit logging
        var viewerRes = await adminHttp.PostAsJsonAsync("/api/users", new CreateUserRequestDto("viewer2c@test.local", "Restricted Controller 2C", AppRoles.Controller, "ViewerPass#2026"));
        viewerRes.EnsureSuccessStatusCode();
        var viewerDto = await viewerRes.Content.ReadFromJsonAsync<UserDto>(MultiEndpointTestHelpers.WebJsonOptions);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("INPUT-HOST-2C", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var fakeExecutor = new FakeIntegrationInputExecutor();
        await using var host = new SimulatedHostEndpoint("INPUT-HOST-2C", $"hw-2c-in-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);

        // Grant Viewer only ViewAndAudio (no Mouse/Keyboard control)
        await adminHttp.PutAsJsonAsync("/api/permissions", new UpsertPermissionDto(viewerDto!.Id, enrolled.Device.Id, DevicePermissionBundles.ViewAndAudio, AllowUnattendedAccess: true));

        await host.StartWorkerAsync(enablePipeServerLoop: true, enableWebRtcHostPipeline: false);
        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR failed.");

        // Start InteractiveSessionManager inside test process connected over HMAC-signed Named Pipe IPC
        await using var agent = new InteractiveSessionManager(
            fakeExecutor,
            new CaptureManager([]),
            pipeName: host.PipeName,
            ipcSecretFilePathOverride: host.ConfigStore.ResolveIpcSecretFilePath(),
            handshakeTimeout: TimeSpan.FromSeconds(5),
            readTimeout: TimeSpan.FromSeconds(15),
            heartbeatInterval: TimeSpan.FromSeconds(2),
            reconnectDelay: TimeSpan.FromMilliseconds(200));

        using var agentCts = new CancellationTokenSource();
        var agentLoop = agent.RunIpcClientLoopAsync(agentCts.Token);
        await MultiEndpointTestHelpers.WaitUntilAsync(() => agent.IsIpcConnected, TimeSpan.FromSeconds(10), "Agent failed IPC connect to HostWorker.");

        // 1. Admin Controller connects (unified StandardRemoteControl permissions) and injects keys + mouse over SignalR -> HostWorker -> Signed Agent IPC -> FakeWin32InputExecutor
        var ctrlStore1 = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir1);
        var ctrlStore2 = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir2);
        await using var adminController = new SessionClient(ctrlStore1);
        await using var viewerController = new SessionClient(ctrlStore2);

        try
        {
            await adminController.SignInAsync(backend.BaseUrl, "admin2c@test.local", "TestAdminPass#2026");
            var (session1, _) = await adminController.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            Assert.True(adminController.ActiveSessionPermissions.HasFlag(DevicePermission.ControlKeyboard));
            Assert.True(adminController.ActiveSessionPermissions.HasFlag(DevicePermission.ControlMouse));
            Assert.True(adminController.ActiveSessionPermissions.HasFlag(DevicePermission.AudioAccess));

            await MultiEndpointTestHelpers.WaitUntilAsync(() => agent.ActiveSessionId == session1.Id, TimeSpan.FromSeconds(5), "Agent did not receive session1 grant.");

            await adminController.ReportRemoteControlStateAsync(session1.Id, controlActive: true, audioEnabled: true);

            // Inject hold Ctrl key + Left Mouse + Wheel + KeyUp
            await adminController.SendRemoteInputAsync(new RemoteInputEventDto(session1.Id, adminController.AllocateNextInputSequence(), RemoteInputEventKind.KeyDown, VirtualKeyCode: 0xA2));
            await adminController.SendRemoteInputAsync(new RemoteInputEventDto(session1.Id, adminController.AllocateNextInputSequence(), RemoteInputEventKind.MouseMoveAbsolute, NormalizedX: 0.5, NormalizedY: 0.5));
            await adminController.SendRemoteInputAsync(new RemoteInputEventDto(session1.Id, adminController.AllocateNextInputSequence(), RemoteInputEventKind.MouseButtonDown, NormalizedX: 0.5, NormalizedY: 0.5, MouseButton: RemoteMouseButton.Left));
            await adminController.SendRemoteInputAsync(new RemoteInputEventDto(session1.Id, adminController.AllocateNextInputSequence(), RemoteInputEventKind.MouseWheel, WheelDelta: 120));

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => fakeExecutor.KeyboardCalls.Any(k => k.Vk == 0xA2 && !k.IsKeyUp)
                      && fakeExecutor.MouseButtonCalls.Any(b => b.Button == RemoteMouseButton.Left && !b.IsUp)
                      && fakeExecutor.MouseWheelCalls.Any(w => w.Delta == 120),
                TimeSpan.FromSeconds(5),
                "Input commands did not reach InteractiveSessionManager FakeWin32InputExecutor over SignalR -> Signed IPC.");

            // Replayed sequence number must be rejected by SignallingHub
            await Assert.ThrowsAsync<HubException>(() => adminController.SendRemoteInputAsync(
                new RemoteInputEventDto(session1.Id, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x41)));

            // Host Agent triggers immediate Local Stop & Revoke while Ctrl + LeftMouse are still held!
            var sessionEndedSignal = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            adminController.SessionEnded += reason => sessionEndedSignal.TrySetResult(reason);

            await agent.RequestLocalStopAndRevokeAsync("Local Host stop button pressed.");

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => fakeExecutor.KeyboardCalls.Any(k => k.Vk == 0xA2 && k.IsKeyUp)
                      && fakeExecutor.MouseButtonCalls.Any(b => b.Button == RemoteMouseButton.Left && b.IsUp)
                      && host.Worker!.ActiveAuthorisedSessionId is null,
                TimeSpan.FromSeconds(8),
                "Held keys/buttons were not released or Host session not stopped on local Host revoke.");

            var endedMsg = await sessionEndedSignal.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Contains("Local Host stop", endedMsg, StringComparison.OrdinalIgnoreCase);

            // Stale session input must be rejected after revocation
            await Assert.ThrowsAsync<HubException>(() => adminController.SendRemoteInputAsync(
                new RemoteInputEventDto(session1.Id, 100, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x42)));

            // 2. Viewer user (ViewAndAudio only) must be denied remote input and audited
            await viewerController.SignInAsync(backend.BaseUrl, "viewer2c@test.local", "ViewerPass#2026");
            await adminController.ApproveControllerDeviceAsync(viewerController.ControllerDeviceId);
            var (viewerSession, _) = await viewerController.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            Assert.False(viewerController.ActiveSessionPermissions.HasFlag(DevicePermission.ControlKeyboard));
            Assert.True(viewerController.ActiveSessionPermissions.HasFlag(DevicePermission.AudioAccess));

            await Assert.ThrowsAsync<HubException>(() => viewerController.SendRemoteInputAsync(
                new RemoteInputEventDto(viewerSession.Id, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x41)));

            var audits = await adminHttp.GetFromJsonAsync<List<AuditEventDto>>("/api/audit", MultiEndpointTestHelpers.WebJsonOptions);
            Assert.NotNull(audits);
            Assert.Contains(audits!, a => a.EventType == "ControlSessionStarted" && a.SessionId == session1.Id);
            Assert.Contains(audits!, a => a.EventType == "LocalHostRevokedSession" && a.SessionId == session1.Id);
            Assert.Contains(audits!, a => a.EventType == "InputPermissionDenied" && a.SessionId == viewerSession.Id);

            await viewerController.TerminateSessionAsync(viewerSession.Id);
        }
        finally
        {
            agentCts.Cancel();
            try { await agentLoop; } catch (OperationCanceledException) { }
            if (Directory.Exists(ctrlDir1)) try { Directory.Delete(ctrlDir1, recursive: true); } catch { }
            if (Directory.Exists(ctrlDir2)) try { Directory.Delete(ctrlDir2, recursive: true); } catch { }
        }
    }

    [Fact]
    [Trait("Category", "Stage2CRemoteControlAudio")]
    public async Task EndToEndWebRtcAudioAndVideo_OpusPlaybackMuteInterruptionAndDisposal_WorkOverLoopback()
    {
        await using var backend = new IsolatedKestrelBackend(relayOnly: false, turnConfigured: false);
        await backend.StartAsync();

        using var anon = backend.CreateHttpClient();
        var setupRes = await anon.PostAsJsonAsync("/api/auth/setup", new AdminSetupRequestDto("audio2c@test.local", "Audio 2C", "TestAdminPass#2026"));
        var adminAuth = await setupRes.Content.ReadFromJsonAsync<LoginResponseDto>(MultiEndpointTestHelpers.WebJsonOptions);
        using var adminHttp = backend.CreateHttpClient(adminAuth!.AccessToken);

        var pkg = await (await adminHttp.PostAsJsonAsync("/api/devices/enrolment-packages",
            new CreateEnrolmentPackageRequestDto("AUDIO-HOST-2C", null, 30, AutoApprove: true, EnableUnattendedAccess: true)))
            .Content.ReadFromJsonAsync<JsonElement>();

        var fakeLoopbackSource = new FakePlaybackLoopbackAudioSource();
        var fakePlaybackSink = new FakeAudioPlaybackSink();
        var videoCapture = new StaticPatternCapture(320, 240);

        await using var host = new SimulatedHostEndpoint("AUDIO-HOST-2C", $"hw-2c-aud-{Guid.NewGuid():N}");
        var enrolled = await host.EnrolAsync(backend.BaseUrl, pkg.GetProperty("bootstrap").GetProperty("enrolmentToken").GetString()!);

        // Configure SimulatedHostEndpoint with Worker options supporting fake loopback audio source
        await host.StartWorkerWithAudioAsync(videoCapture, fakeLoopbackSource);
        await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.HubState == HubConnectionState.Connected, TimeSpan.FromSeconds(10), "Host SignalR connect failed.");

        var ctrlStore = MultiEndpointTestHelpers.CreateIsolatedControllerConfigStore(out var ctrlDir);
        await using var controller = new SessionClient(ctrlStore, audioPlaybackSinkFactory: () => fakePlaybackSink);

        try
        {
            await controller.SignInAsync(backend.BaseUrl, "audio2c@test.local", "TestAdminPass#2026");
            var (session, _) = await controller.ConnectToDeviceAsync(enrolled.Device with { Status = DeviceStatus.Online }, unattended: true);
            await MultiEndpointTestHelpers.WaitUntilAsync(() => host.Worker!.ActiveAuthorisedSessionId == session.Id, TimeSpan.FromSeconds(5), "Host did not join session.");

            controller.WebRtcFrameDecoded += f => controller.NotifyWebRtcFrameRendered(f.SessionId, f.FrameSequence, f.Width, f.Height);
            await controller.StartWebRtcMediaSessionAsync(session.Id);

            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => controller.ActiveWebRtcSession is { EndToEndMediaVerified: true, AudioFramesPlayed: >= 3 }
                      && host.Worker!.ActiveWebRtcSession is { AudioFramesSent: >= 5 }
                      && fakePlaybackSink.PlayedFrames.Count >= 3,
                TimeSpan.FromSeconds(15),
                $"WebRTC VP8+Opus loopback did not deliver audio+video (AudioSent={host.Worker!.ActiveWebRtcSession?.AudioFramesSent}, Played={fakePlaybackSink.PlayedFrames.Count}).");

            // Non-silent audio samples received & decoded on Controller
            Assert.Contains(fakePlaybackSink.PlayedFrames, buf => buf.Max(Math.Abs) > 200);

            // Simulate audio interruption / device removal on Host and verify automatic recovery without breaking video
            fakeLoopbackSource.TriggerTemporaryInterruption();
            await Task.Delay(700);
            var playedBeforeResume = fakePlaybackSink.PlayedFrames.Count;
            fakeLoopbackSource.RestoreDevice();
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => fakePlaybackSink.PlayedFrames.Count > playedBeforeResume + 2 && controller.ActiveWebRtcSession!.IsPeerConnected,
                TimeSpan.FromSeconds(10),
                "Audio stream did not recover cleanly after temporary WASAPI device interruption.");

            // Mute/Unmute from Controller updates Host audio transmission
            await controller.SetRemoteAudioEnabledAsync(session.Id, enabled: false, controlActive: false);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveWebRtcSession!.AudioStatus.Contains("Muted", StringComparison.OrdinalIgnoreCase),
                TimeSpan.FromSeconds(5),
                "Host did not reflect Controller audio mute state.");

            await controller.SetRemoteAudioEnabledAsync(session.Id, enabled: true, controlActive: false);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => host.Worker!.ActiveWebRtcSession!.AudioStatus.Contains("Streaming", StringComparison.OrdinalIgnoreCase),
                TimeSpan.FromSeconds(5),
                "Host did not resume audio after unmute.");

            // Session termination must immediately dispose audio capture source & playback sink and leave zero audio files on disk
            await controller.TerminateSessionAsync(session.Id);
            await MultiEndpointTestHelpers.WaitUntilAsync(
                () => fakeLoopbackSource.Disposed && fakePlaybackSink.Disposed,
                TimeSpan.FromSeconds(5),
                "Audio capture source or playback sink was not disposed on session end.");

            var audioExts = new[] { ".wav", ".mp3", ".opus", ".ogg", ".pcm", ".aac" };
            var allHostFiles = Directory.GetFiles(host.DataDirectory, "*.*", SearchOption.AllDirectories);
            Assert.DoesNotContain(allHostFiles, f => audioExts.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase));
        }
        finally
        {
            if (Directory.Exists(ctrlDir)) try { Directory.Delete(ctrlDir, recursive: true); } catch { }
        }
    }

    private sealed class FakeIntegrationInputExecutor : IWin32InputExecutor
    {
        public List<(ushort Vk, ushort Scan, bool IsKeyUp, bool IsExtended)> KeyboardCalls { get; } = new();
        public List<(RemoteMouseButton Button, bool IsUp, int X, int Y)> MouseButtonCalls { get; } = new();
        public List<(int Delta, bool Horizontal)> MouseWheelCalls { get; } = new();

        public bool IsInputDesktopAccessible(out string diagnosticReason)
        {
            diagnosticReason = string.Empty;
            return true;
        }

        public IReadOnlyList<MonitorInfo> GetMonitors() => [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, 1920, 1080, true, 1)];
        public void SendKeyboard(ushort virtualKeyCode, ushort scanCode, bool isKeyUp, bool isExtendedKey) => KeyboardCalls.Add((virtualKeyCode, scanCode, isKeyUp, isExtendedKey));
        public void SendMouseAbsolute(int sendInputNormalizedX, int sendInputNormalizedY) { }
        public void SendMouseRelative(int deltaX, int deltaY) { }
        public void SendMouseButton(RemoteMouseButton button, bool isButtonUp, int sendInputNormalizedX, int sendInputNormalizedY) => MouseButtonCalls.Add((button, isButtonUp, sendInputNormalizedX, sendInputNormalizedY));
        public void SendMouseWheel(int wheelDelta, bool isHorizontal) => MouseWheelCalls.Add((wheelDelta, isHorizontal));
    }

    private sealed class FakePlaybackLoopbackAudioSource : IAudioCaptureSource
    {
        private volatile bool _available = true;
        private volatile bool _interruptRequested;
        private long _seq;
        public bool Disposed { get; private set; }
        public AudioCaptureSourceKind SourceKind => AudioCaptureSourceKind.SystemPlaybackLoopback;
        public bool IsSupported() => !Disposed && _available;

        public void TriggerTemporaryInterruption()
        {
            _available = false;
            _interruptRequested = true;
        }

        public void RestoreDevice()
        {
            _available = true;
        }

        public async Task StartAsync(Func<PcmAudioFrame, CancellationToken, Task> onFrame, Action<AudioDiagnostics>? onDiagnostics, CancellationToken ct)
        {
            _interruptRequested = false;
            var pcm = new short[AudioFormatSpec.SamplesPerFrame];
            for (var i = 0; i < pcm.Length; i++)
                pcm[i] = (short)(Math.Sin(2.0 * Math.PI * 440.0 * i / AudioFormatSpec.SampleRate) * 10_000);

            onDiagnostics?.Invoke(new AudioDiagnostics(true, true, SourceKind, "Opus", 48000, 1, 0, 0, 0, 0, "Capturing (FakeLoopback)", null));

            while (!ct.IsCancellationRequested && !Disposed)
            {
                if (_interruptRequested)
                    throw new IOException("Simulated WASAPI playback device removal.");

                var seq = Interlocked.Increment(ref _seq);
                await onFrame(new PcmAudioFrame(seq, seq * 20, AudioFormatSpec.SampleRate, AudioFormatSpec.Channels, pcm), ct).ConfigureAwait(false);
                await Task.Delay(20, ct).ConfigureAwait(false);
            }
        }

        public AudioDiagnostics GetDiagnostics() =>
            new(_available, !_interruptRequested && !Disposed, SourceKind, "Opus", 48000, 1, Interlocked.Read(ref _seq), Interlocked.Read(ref _seq), 0, 0, _available ? "Streaming" : "Unavailable", null);

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            _available = false;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeAudioPlaybackSink : IAudioPlaybackSink
    {
        public ConcurrentQueue<short[]> PlayedFrames { get; } = new();
        public bool Disposed { get; private set; }
        public bool IsSupported() => !Disposed;
        public Task InitializeAsync(int sampleRate, int channels, CancellationToken ct) => Task.CompletedTask;
        public void SubmitPcm16(ReadOnlySpan<short> pcm16Samples) => PlayedFrames.Enqueue(pcm16Samples.ToArray());
        public AudioDiagnostics GetDiagnostics() =>
            new(!Disposed, !Disposed, AudioCaptureSourceKind.SystemPlaybackLoopback, "Opus", 48000, 1, PlayedFrames.Count, PlayedFrames.Count, 0, 0, "Playing", null);
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }

    private sealed class StaticPatternCapture : IScreenCapture
    {
        private readonly int _w;
        private readonly int _h;
        private long _frames;
        private long _ts = 1000;
        public StaticPatternCapture(int w, int h) { _w = w; _h = h; }
        public string ProviderName => "PatternCapture2C";
        public bool IsSupported() => true;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, _w, _h, true, 1)];
        public Task InitializeAsync(int monitorIndex, CancellationToken ct) => Task.CompletedTask;
        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var f = (int)Interlocked.Increment(ref _frames);
            var data = new byte[_w * _h * 4];
            for (var i = 0; i < data.Length; i += 4)
            {
                data[i] = (byte)(f * 13);
                data[i + 1] = 80;
                data[i + 2] = 160;
                data[i + 3] = 255;
            }
            return Task.FromResult<VideoFrame?>(new VideoFrame(_w, _h, Interlocked.Add(ref _ts, 33), data, _w * 4, 0));
        }
        public CaptureDiagnostics GetDiagnostics() => new(ProviderName, 0, _w, _h, Interlocked.Read(ref _frames), 15, "Streaming", null, false);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
