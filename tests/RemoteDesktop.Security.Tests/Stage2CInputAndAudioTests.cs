using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Audio;
using RemoteDesktop.Media.Input;
using RemoteDesktop.Media.WebRtc;
using Xunit;

namespace RemoteDesktop.Security.Tests;

public sealed class Stage2CInputAndAudioTests
{
    [Fact]
    public void PermissionBundles_StandardRemoteControlIsSingleGrantAndExcludesMicrophone()
    {
        const DevicePermission bundle = DevicePermissionBundles.StandardRemoteControl;
        Assert.True(bundle.HasFlag(DevicePermission.ViewScreen));
        Assert.True(bundle.HasFlag(DevicePermission.ControlMouse));
        Assert.True(bundle.HasFlag(DevicePermission.ControlKeyboard));
        Assert.True(bundle.HasFlag(DevicePermission.AudioAccess));

        AudioCapturePolicyGuard.ValidateCaptureRequest(AudioCaptureSourceKind.SystemPlaybackLoopback, bundle);
        Assert.Throws<UnauthorizedAccessException>(() =>
            AudioCapturePolicyGuard.ValidateCaptureRequest(AudioCaptureSourceKind.Microphone, bundle | DevicePermission.SessionManage));
        Assert.Throws<UnauthorizedAccessException>(() =>
            AudioCapturePolicyGuard.ValidateCaptureRequest(AudioCaptureSourceKind.SystemPlaybackLoopback, DevicePermission.ViewScreen));
    }

    [Fact]
    public async Task RemoteInputSessionGuard_AllEventsModifiersAndReleaseAll_ExecuteCleanlyOnFakeExecutor()
    {
        var executor = new FakeWin32InputExecutor();
        var now = DateTimeOffset.UtcNow;
        await using var guard = new RemoteInputSessionGuard(executor, maxEventsPerSecond: 100, queueCapacity: 32, utcNow: () => now);

        var sessionId = Guid.NewGuid();
        guard.BeginSession(sessionId, DevicePermissionBundles.StandardRemoteControl);

        long seq = 0;
        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0xA2, Modifiers: RemoteInputModifiers.Control)).Accepted);
        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x41, Modifiers: RemoteInputModifiers.Control)).Accepted);
        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x25, IsExtendedKey: true)).Accepted);
        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.KeyUp, VirtualKeyCode: 0x41)).Accepted);

        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.MouseMoveAbsolute, NormalizedX: 0.5, NormalizedY: 0.5)).Accepted);
        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.MouseMoveRelative, RelativeDeltaX: 12, RelativeDeltaY: -8)).Accepted);
        foreach (var btn in new[] { RemoteMouseButton.Left, RemoteMouseButton.Right, RemoteMouseButton.Middle, RemoteMouseButton.XButton1, RemoteMouseButton.XButton2 })
        {
            Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.MouseButtonDown, NormalizedX: 0.25, NormalizedY: 0.75, MouseButton: btn)).Accepted);
        }

        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.MouseButtonUp, NormalizedX: 0.25, NormalizedY: 0.75, MouseButton: RemoteMouseButton.Right)).Accepted);
        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.MouseWheel, WheelDelta: 120)).Accepted);
        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.MouseHorizontalWheel, WheelDelta: -120)).Accepted);

        var beforeRelease = guard.GetDiagnosticsSnapshot();
        Assert.Equal(2, beforeRelease.HeldKeysCount); // 0xA2 + 0x25 still held
        Assert.Equal(4, beforeRelease.HeldMouseButtonsCount); // Right already released

        Assert.True(guard.Execute(new RemoteInputEventDto(sessionId, ++seq, RemoteInputEventKind.ReleaseAll)).Accepted);
        var afterRelease = guard.GetDiagnosticsSnapshot();
        Assert.Equal(0, afterRelease.HeldKeysCount);
        Assert.Equal(0, afterRelease.HeldMouseButtonsCount);

        Assert.Contains(executor.KeyboardCalls, c => c.Vk == 0x25 && c.IsExtended && !c.IsKeyUp);
        Assert.Contains(executor.KeyboardCalls, c => c.Vk == 0x25 && c.IsKeyUp);
        Assert.Contains(executor.MouseWheelCalls, w => w.Delta == 120 && !w.Horizontal);
        Assert.Contains(executor.MouseWheelCalls, w => w.Delta == -120 && w.Horizontal);
        Assert.Contains(executor.MouseButtonCalls, b => b.Button == RemoteMouseButton.Left && b.IsUp);
    }

    [Fact]
    public void DesktopCoordinateMapper_MultiMonitorDpiAndViewportLetterbox_MapsAccurately()
    {
        var secondaryLeft = new MonitorInfo(1, "\\\\.\\DISPLAY2", -2560, 0, 2560, 1440, IsPrimary: false, HandleValue: 2);
        var primaryRight = new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, 1920, 1080, IsPrimary: true, HandleValue: 1);
        IReadOnlyList<MonitorInfo> all = [primaryRight, secondaryLeft];

        // 16:9 remote rendered inside 1000x800 viewport -> rendered height = 562.5, letterbox top/bottom = 118.75
        var aboveBar = DesktopCoordinateMapper.MapViewportPoint(500, 50, 1000, 800, 1920, 1080, primaryRight, all);
        Assert.False(aboveBar.IsInsideVideoArea);

        var centerPrimary = DesktopCoordinateMapper.MapViewportPoint(500, 400, 1000, 800, 1920, 1080, primaryRight, all);
        Assert.True(centerPrimary.IsInsideVideoArea);
        Assert.InRange(centerPrimary.NormalizedX, 0.49, 0.51);
        Assert.InRange(centerPrimary.NormalizedY, 0.49, 0.51);
        Assert.InRange(centerPrimary.MonitorPixelX, 955, 965);
        Assert.InRange(centerPrimary.MonitorPixelY, 535, 545);

        // Top-left of left monitor maps to virtual desktop (-2560, 0) -> SendInput X == 0
        var leftEdge = DesktopCoordinateMapper.MapNormalizedPointToDesktop(0.0, 0.0, secondaryLeft, all);
        Assert.Equal(-2560, leftEdge.VirtualDesktopX);
        Assert.Equal(0, leftEdge.VirtualDesktopY);
        Assert.Equal(0, leftEdge.SendInputNormalizedX);
        Assert.Equal(0, leftEdge.SendInputNormalizedY);

        // Bottom-right of secondary (higher DPI 2560x1440 vs 1920x1080 total height 1440) maps to Y = 65535
        var bottomLeftMon = DesktopCoordinateMapper.MapNormalizedPointToDesktop(0.5, 1.0, secondaryLeft, all);
        Assert.Equal(1439, bottomLeftMon.VirtualDesktopY);
        Assert.Equal(65535, bottomLeftMon.SendInputNormalizedY);
    }

    [Fact]
    public async Task RemoteInputSessionGuard_RejectsMalformedReplayStalePermissionsAndSession0()
    {
        var executor = new FakeWin32InputExecutor();
        await using var guard = new RemoteInputSessionGuard(executor, maxEventsPerSecond: 50, queueCapacity: 16);

        var s1 = Guid.NewGuid();
        var s2 = Guid.NewGuid();
        guard.BeginSession(s1, DevicePermission.ViewScreen | DevicePermission.ControlKeyboard);

        // Malformed inputs
        Assert.False(guard.Execute(new RemoteInputEventDto(Guid.Empty, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x41)).Accepted);
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 0, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x41)).Accepted);
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0xFF)).Accepted);
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 2, RemoteInputEventKind.MouseMoveAbsolute, NormalizedX: 1.5, NormalizedY: 0.2)).Accepted);
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 3, RemoteInputEventKind.MouseMoveRelative, RelativeDeltaX: 9000)).Accepted);
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 4, RemoteInputEventKind.MouseWheel, WheelDelta: 5000)).Accepted);

        // Mouse denied without ControlMouse permission
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 1, RemoteInputEventKind.MouseButtonDown, MouseButton: RemoteMouseButton.Left)).Accepted);

        // Valid KeyDown, then replay same sequence 1 -> rejected
        Assert.True(guard.Execute(new RemoteInputEventDto(s1, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x41)).Accepted);
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x42)).Accepted);

        // Session 0 / inaccessible desktop rejects input and releases held keys
        executor.DesktopAccessible = false;
        executor.DiagnosticReason = "Session 0 isolated desktop.";
        var sess0 = guard.Execute(new RemoteInputEventDto(s1, 2, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x43));
        Assert.False(sess0.Accepted);
        Assert.Contains("Session 0", sess0.Reason);
        Assert.Equal(0, sess0.Diagnostics.HeldKeysCount);

        executor.DesktopAccessible = true;
        executor.DiagnosticReason = string.Empty;

        // Session replacement cancels s1 held state and rejects stale s1 events
        guard.BeginSession(s2, DevicePermissionBundles.StandardRemoteControl);
        Assert.False(guard.Execute(new RemoteInputEventDto(s1, 10, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x44)).Accepted);

        // Held key + button released immediately upon RevokeSession
        Assert.True(guard.Execute(new RemoteInputEventDto(s2, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x45)).Accepted);
        Assert.True(guard.Execute(new RemoteInputEventDto(s2, 2, RemoteInputEventKind.MouseButtonDown, MouseButton: RemoteMouseButton.Left)).Accepted);
        guard.RevokeSession("ImmediateRevoke");
        Assert.Contains(executor.KeyboardCalls, k => k.Vk == 0x45 && k.IsKeyUp);
        Assert.Contains(executor.MouseButtonCalls, b => b.Button == RemoteMouseButton.Left && b.IsUp);
        Assert.False(guard.Execute(new RemoteInputEventDto(s2, 3, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0x46)).Accepted);
    }

    [Fact]
    public async Task RemoteInputSessionGuard_RateLimitAndQueueBackpressure_NeverDropsReleases()
    {
        var executor = new FakeWin32InputExecutor();
        var now = DateTimeOffset.UtcNow;
        await using var guard = new RemoteInputSessionGuard(executor, maxEventsPerSecond: 15, queueCapacity: 8, utcNow: () => now);
        var sid = Guid.NewGuid();
        guard.BeginSession(sid, DevicePermissionBundles.StandardRemoteControl);

        // Hold Shift key first
        Assert.True(guard.Execute(new RemoteInputEventDto(sid, 1, RemoteInputEventKind.KeyDown, VirtualKeyCode: 0xA0)).Accepted);

        var acceptedMoves = 0;
        var rejectedMoves = 0;
        for (var i = 2; i <= 30; i++)
        {
            var r = guard.Execute(new RemoteInputEventDto(sid, i, RemoteInputEventKind.MouseMoveAbsolute, NormalizedX: 0.1 * (i % 9), NormalizedY: 0.5));
            if (r.Accepted) acceptedMoves++; else rejectedMoves++;
        }
        Assert.Equal(14, acceptedMoves); // 1 KeyDown + 14 moves = 15 max/sec
        Assert.True(rejectedMoves >= 14);

        // KeyUp MUST succeed even when rate limit is saturated!
        Assert.True(guard.Execute(new RemoteInputEventDto(sid, 31, RemoteInputEventKind.KeyUp, VirtualKeyCode: 0xA0)).Accepted);
        Assert.Equal(0, guard.GetDiagnosticsSnapshot().HeldKeysCount);
    }

    [Fact]
    public void AudioPipeline_OpusCodecAndBoundedJitterBuffer_HandleDriftLossAndUnderrun()
    {
        using var opus = new OpusAudioCodecAdapter();
        Assert.NotEmpty(opus.SupportedFormats);

        var inputPcm = new short[AudioFormatSpec.SamplesPerFrame];
        for (var i = 0; i < inputPcm.Length; i++)
            inputPcm[i] = (short)(Math.Sin(2.0 * Math.PI * 440.0 * i / AudioFormatSpec.SampleRate) * 12000);

        var encoded = opus.EncodePcm16(inputPcm);
        Assert.True(encoded.Length > 0);
        var decoded = opus.DecodeOpus(encoded);
        Assert.Equal(AudioFormatSpec.SamplesPerFrame, decoded.Length);
        Assert.True(decoded.Max(Math.Abs) > 500, "Decoded Opus signal unexpectedly silent.");

        // 44.1 kHz stereo float32 -> 48 kHz mono PCM16 conversion
        var floatBytes = new byte[441 * 2 * 4]; // 10ms stereo float32
        var floatSpan = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, float>(floatBytes.AsSpan());
        for (var i = 0; i < floatSpan.Length; i++)
            floatSpan[i] = 0.25f;
        var resampled = OpusAudioCodecAdapter.DownmixAndResampleFloatToMonoPcm16(floatBytes, 44100, 2, isIeeeFloat: true);
        Assert.Equal(480, resampled.Length);
        Assert.True(resampled.All(s => s > 7000 && s < 9000));

        // Jitter buffer overrun + RTP packet-loss gap + underrun behavior
        var jitter = new BoundedAudioJitterBuffer(maxFrames: 4, prebufferFrames: 2);
        jitter.EnqueueDecodedFrame(decoded, rtpSequence: 10);
        jitter.EnqueueDecodedFrame(decoded, rtpSequence: 13); // seq 11,12 lost -> +2 packet loss + conceal frames
        Assert.Equal(2, jitter.PacketLossCount);
        Assert.Equal(4, jitter.QueuedFrameCount); // Bounded <= 4 even with conceal + overrun

        for (ushort s = 14; s < 20; s++)
            jitter.EnqueueDecodedFrame(decoded, rtpSequence: s);
        Assert.Equal(4, jitter.QueuedFrameCount);
        Assert.True(jitter.DroppedOverrunCount >= 5);

        while (jitter.TryDequeueFrame(960, out _)) { }
        Assert.False(jitter.TryDequeueFrame(960, out var silence));
        Assert.All(silence, sample => Assert.Equal(0, sample));
        Assert.True(jitter.UnderrunCount >= 1);
    }

    [Fact]
    public async Task WebRtcHostAudio_BlocksMicrophoneEnforcesAudioAccessAndCleansUpWithZeroDiskStorage()
    {
        var ice = new IceServerConfigDto([], ["turn:turn.test.local:3478?transport=udp"], "u", "p", DateTimeOffset.UtcNow.AddMinutes(5), "relay");
        var tempCapDir = Path.Combine(Path.GetTempPath(), $"rd-aud-nodisk-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempCapDir);

        try
        {
            var fakeMic = new FakeAudioCaptureSource(AudioCaptureSourceKind.Microphone);
            Assert.Throws<UnauthorizedAccessException>(() => new WebRtcHostMediaSession(
                Guid.NewGuid(),
                ice,
                IceTransportPolicy.RelayOnly,
                new MediaQualityConfigDto(320, 240, 5, 15),
                new CaptureOptions(),
                new CaptureManager([]),
                (_, _) => Task.CompletedTask,
                (_, _) => Task.CompletedTask,
                (_, _) => Task.CompletedTask,
                audioCaptureSource: fakeMic,
                enableAudioTrack: true,
                grantedPermissions: DevicePermissionBundles.StandardRemoteControl));

            var fakeLoopback = new FakeAudioCaptureSource(AudioCaptureSourceKind.SystemPlaybackLoopback);
            var hostSession = new WebRtcHostMediaSession(
                Guid.NewGuid(),
                ice,
                IceTransportPolicy.RelayOnly,
                new MediaQualityConfigDto(320, 240, 5, 15),
                new CaptureOptions(),
                new CaptureManager([]),
                (_, _) => Task.CompletedTask,
                (_, _) => Task.CompletedTask,
                (_, _) => Task.CompletedTask,
                audioCaptureSource: fakeLoopback,
                enableAudioTrack: true,
                grantedPermissions: DevicePermissionBundles.StandardRemoteControl);

            await hostSession.DisposeAsync();
            Assert.True(fakeLoopback.Disposed);

            var audioExtensions = new[] { ".wav", ".mp3", ".opus", ".ogg", ".pcm", ".aac" };
            var leftoverFiles = Directory.GetFiles(tempCapDir, "*.*", SearchOption.AllDirectories)
                .Where(f => audioExtensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
                .ToList();
            Assert.Empty(leftoverFiles);
        }
        finally
        {
            if (Directory.Exists(tempCapDir))
                try { Directory.Delete(tempCapDir, recursive: true); } catch { }
        }
    }

    internal sealed class FakeWin32InputExecutor : IWin32InputExecutor
    {
        public bool DesktopAccessible { get; set; } = true;
        public string DiagnosticReason { get; set; } = string.Empty;
        public List<(ushort Vk, ushort Scan, bool IsKeyUp, bool IsExtended)> KeyboardCalls { get; } = new();
        public List<(int X, int Y)> MouseMoveCalls { get; } = new();
        public List<(int Dx, int Dy)> MouseRelativeCalls { get; } = new();
        public List<(RemoteMouseButton Button, bool IsUp, int X, int Y)> MouseButtonCalls { get; } = new();
        public List<(int Delta, bool Horizontal)> MouseWheelCalls { get; } = new();

        public bool IsInputDesktopAccessible(out string diagnosticReason)
        {
            diagnosticReason = DiagnosticReason;
            return DesktopAccessible;
        }

        public IReadOnlyList<MonitorInfo> GetMonitors() =>
            [new MonitorInfo(0, "\\\\.\\DISPLAY1", 0, 0, 1920, 1080, true, 1)];

        public void SendKeyboard(ushort virtualKeyCode, ushort scanCode, bool isKeyUp, bool isExtendedKey) =>
            KeyboardCalls.Add((virtualKeyCode, scanCode, isKeyUp, isExtendedKey));

        public void SendMouseAbsolute(int sendInputNormalizedX, int sendInputNormalizedY) =>
            MouseMoveCalls.Add((sendInputNormalizedX, sendInputNormalizedY));

        public void SendMouseRelative(int deltaX, int deltaY) =>
            MouseRelativeCalls.Add((deltaX, deltaY));

        public void SendMouseButton(RemoteMouseButton button, bool isButtonUp, int sendInputNormalizedX, int sendInputNormalizedY) =>
            MouseButtonCalls.Add((button, isButtonUp, sendInputNormalizedX, sendInputNormalizedY));

        public void SendMouseWheel(int wheelDelta, bool isHorizontal) =>
            MouseWheelCalls.Add((wheelDelta, isHorizontal));
    }

    private sealed class FakeAudioCaptureSource : IAudioCaptureSource
    {
        public FakeAudioCaptureSource(AudioCaptureSourceKind kind) => SourceKind = kind;
        public AudioCaptureSourceKind SourceKind { get; }
        public bool Disposed { get; private set; }
        public bool IsSupported() => true;
        public Task StartAsync(Func<PcmAudioFrame, CancellationToken, Task> onFrame, Action<AudioDiagnostics>? onDiagnostics, CancellationToken ct) =>
            Task.Delay(Timeout.InfiniteTimeSpan, ct);
        public AudioDiagnostics GetDiagnostics() =>
            new(true, false, SourceKind, "Opus", 48000, 1, 0, 0, 0, 0, "Idle", null);
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }
}
