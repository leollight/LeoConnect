using System.Diagnostics;
using System.Threading.Channels;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Media;
using RemoteDesktop.Media.WebRtc;
using SIPSorcery.Net;
using SIPSorceryMedia.Abstractions;
using Xunit;

namespace RemoteDesktop.Security.Tests;

public sealed class WebRtcMediaPipelineTests
{
    [Fact]
    public void ComputeScaledDimensions_EnforcesMacroblockAlignmentAndAspectRatio()
    {
        // Odd source dimensions round down cleanly to VP8 16-pixel macroblock boundaries >= 16 when alignment=16
        var oddScaled = VideoFrameConverter.ComputeScaledDimensions(1365, 767, 1920, 1080, alignment: 16);
        Assert.Equal((1360, 752), oddScaled);

        // Even I420 alignment (default alignment=2)
        var evenScaled = VideoFrameConverter.ComputeScaledDimensions(1365, 767, 1920, 1080);
        Assert.Equal((1364, 766), evenScaled);

        // Aspect-preserving downscale within 1920x1080 aligned to multiples of 16
        var downscaled = VideoFrameConverter.ComputeScaledDimensions(3840, 2160, 1920, 1080, alignment: 16);
        Assert.Equal((1920, 1072), downscaled);

        // Tall portrait bounds
        var portrait = VideoFrameConverter.ComputeScaledDimensions(1001, 2001, 640, 480, alignment: 16);
        Assert.True(portrait.Width <= 640 && portrait.Height <= 480);
        Assert.Equal(0, portrait.Width % 16);
        Assert.Equal(0, portrait.Height % 16);
    }

    [Fact]
    public void ConvertBgraToI420_HandlesPaddedStrideDownscalingAndKnownColours()
    {
        const int width = 4;
        const int height = 4;
        const int paddedStride = 24; // 16 bytes pixels + 8 bytes padding
        var bgra = new byte[paddedStride * height];

        // Fill active 4x4 region with pure green (B=0, G=255, R=0, A=255)
        for (var y = 0; y < height; y++)
        {
            for (var x = 0; x < width; x++)
            {
                var idx = y * paddedStride + x * 4;
                bgra[idx] = 0;
                bgra[idx + 1] = 255;
                bgra[idx + 2] = 0;
                bgra[idx + 3] = 255;
            }
        }

        var frame = new VideoFrame(width, height, 1000, bgra, paddedStride, MonitorIndex: 0);
        var i420 = VideoFrameConverter.ConvertBgraToI420(frame, maxWidth: 4, maxHeight: 4);

        Assert.Equal(VideoFrameConverter.GetI420BufferSize(width, height), i420.Length);

        // Pure green in BT.601 limited range: Y ~ 145, U ~ 54, V ~ 34
        Assert.InRange(i420[0], 140, 150);
        var yPlane = width * height;
        var uvPlane = (width / 2) * (height / 2);
        Assert.InRange(i420[yPlane], 48, 60);
        Assert.InRange(i420[yPlane + uvPlane], 28, 40);

        // Downscaling 8x6 -> 4x2 produces exact expected I420 byte count
        var bigBgra = new byte[8 * 6 * 4];
        for (var i = 0; i < bigBgra.Length; i += 4)
        {
            bigBgra[i] = 200;
            bigBgra[i + 1] = 100;
            bigBgra[i + 2] = 50;
            bigBgra[i + 3] = 255;
        }
        var bigFrame = new VideoFrame(8, 6, 1033, bigBgra, 8 * 4, MonitorIndex: 0);
        var scaledI420 = VideoFrameConverter.ConvertBgraToI420(bigFrame, maxWidth: 4, maxHeight: 2);
        Assert.Equal(VideoFrameConverter.GetI420BufferSize(2, 2), scaledI420.Length);
    }

    [Fact]
    public void ConvertBgraToI420_ThrowsOnInsufficientBufferOrStride()
    {
        var shortFrame = new VideoFrame(4, 4, 1, new byte[10], Stride: 16, MonitorIndex: 0);
        Assert.Throws<ArgumentException>(() => VideoFrameConverter.ConvertBgraToI420(shortFrame, 4, 4));

        var validFrame = new VideoFrame(4, 4, 1, new byte[4 * 4 * 4], Stride: 16, MonitorIndex: 0);
        var tinyOut = new byte[4];
        Assert.Throws<ArgumentException>(() => VideoFrameConverter.ConvertBgraToI420(validFrame, 4, 4, tinyOut));
    }

    [Fact]
    public void Vp8EncoderAndDecoder_RoundTripsRealVideoFrame_AndEnforcesDisposal()
    {
        using var encoder = new Vp8VideoEncoderAdapter();
        using var decoder = new Vp8VideoDecoderAdapter();

        Assert.Equal("VP8", encoder.CodecName);
        Assert.False(encoder.IsHardwareAccelerated);
        Assert.True(encoder.IsAvailable());
        Assert.NotEmpty(encoder.SupportedFormats);

        const int width = 160;
        const int height = 128;
        var bgra = BuildPatternBgra(width, height, seed: 1);
        var frame1 = new VideoFrame(width, height, 100, bgra, width * 4, MonitorIndex: 0);

        encoder.ForceKeyFrame();
        var encoded1 = encoder.EncodeFrame(frame1, targetBitrateKbps: 1500, maxWidth: 320, maxHeight: 240);
        Assert.NotEmpty(encoded1);

        var decodedI420 = decoder.DecodeFrame(encoded1, VideoPixelFormatsEnum.I420);
        Assert.NotEmpty(decodedI420);
        Assert.Equal(width, decodedI420[0].Width);
        Assert.Equal(height, decodedI420[0].Height);
        Assert.NotEmpty(decodedI420[0].PixelData);

        var decodedBgra = decoder.DecodeFrame(encoded1, VideoPixelFormatsEnum.Bgra);
        Assert.NotEmpty(decodedBgra);
        Assert.Equal(width, decodedBgra[0].Width);
        Assert.Equal(height, decodedBgra[0].Height);
        Assert.Equal(VideoPixelFormatsEnum.Bgr, decodedBgra[0].PixelFormat);
        Assert.Equal(width * height * 3, decodedBgra[0].PixelData.Length);

        // Verify BGR24 color channel fidelity on solid pure blue frame ([B=255, G=0, R=0])
        var blueBgra = new byte[width * height * 4];
        for (var i = 0; i < blueBgra.Length; i += 4)
        {
            blueBgra[i] = 255;
            blueBgra[i + 3] = 255;
        }
        encoder.ForceKeyFrame();
        var blueEncoded = encoder.EncodeFrame(new VideoFrame(width, height, 120, blueBgra, width * 4, 0), 2000, width, height);
        var blueDecoded = decoder.DecodeFrame(blueEncoded);
        Assert.NotEmpty(blueDecoded);
        var center = ((height / 2) * width + (width / 2)) * 3;
        Assert.True(blueDecoded[0].PixelData[center] > 200, "Expected B channel to dominate BGR24 output.");
        Assert.True(blueDecoded[0].PixelData[center + 2] < 40, "Expected R channel to remain low on pure blue input.");

        // Encode second delta frame from slightly shifted pattern
        var frame2 = new VideoFrame(width, height, 133, BuildPatternBgra(width, height, seed: 9), width * 4, MonitorIndex: 0);
        var encoded2 = encoder.EncodeFrame(frame2, targetBitrateKbps: 1500, maxWidth: 320, maxHeight: 240);
        Assert.NotEmpty(encoded2);
        var decoded2 = decoder.DecodeFrame(encoded2, VideoPixelFormatsEnum.I420);
        Assert.NotEmpty(decoded2);

        encoder.Dispose();
        decoder.Dispose();

        Assert.False(encoder.IsAvailable());
        Assert.Throws<ObjectDisposedException>(() => encoder.ForceKeyFrame());
        Assert.Throws<ObjectDisposedException>(() => encoder.EncodeFrame(frame1, 1000));
        Assert.Throws<ObjectDisposedException>(() => decoder.DecodeFrame(encoded1));
    }

    [Fact]
    public void RtpTimestampCalculator_ProducesPositiveBounded90kHzDurations()
    {
        Assert.Equal(3000u, RtpTimestampCalculator.ComputeRtpDurationUnits(null, 1000, fallbackFps: 30));
        Assert.Equal(2970u, RtpTimestampCalculator.ComputeRtpDurationUnits(1000, 1033, fallbackFps: 30));
        Assert.Equal(3000u, RtpTimestampCalculator.ComputeRtpDurationUnits(1000, 1000, fallbackFps: 30)); // non-advancing fallback
        Assert.Equal(90_000u, RtpTimestampCalculator.ComputeRtpDurationUnits(1000, 9000, fallbackFps: 30)); // clamped <= 1s
    }

    [Fact]
    public async Task WebRtcHostMediaSession_EnforcesIcePolicy_RejectsInvalidSdp_AndDisposesIdempotently()
    {
        var relayConfig = new IceServerConfigDto(
            StunUrls: ["stun:stun.example.local:3478"],
            TurnUrls: ["turn:turn.example.local:3478?transport=udp"],
            TurnUsername: "user1",
            TurnCredential: "cred1",
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(5),
            IceTransportPolicy: "relay");

        var rtcRelay = WebRtcHostMediaSession.BuildRtcConfiguration(relayConfig, IceTransportPolicy.RelayOnly);
        Assert.Equal(RTCIceTransportPolicy.relay, rtcRelay.iceTransportPolicy);
        Assert.Single(rtcRelay.iceServers); // STUN excluded under RelayOnly
        Assert.Equal("turn:turn.example.local:3478?transport=udp", rtcRelay.iceServers[0].urls);

        var rtcAll = WebRtcHostMediaSession.BuildRtcConfiguration(relayConfig, IceTransportPolicy.All);
        Assert.Equal(RTCIceTransportPolicy.all, rtcAll.iceTransportPolicy);
        Assert.Equal(2, rtcAll.iceServers.Count);

        var states = new List<WebRtcNegotiationStateDto>();
        await using var session = new WebRtcHostMediaSession(
            Guid.NewGuid(),
            relayConfig,
            IceTransportPolicy.RelayOnly,
            new MediaQualityConfigDto(MaxWidth: 320, MaxHeight: 240, MinFps: 5, TargetFps: 15),
            new CaptureOptions(MonitorIndex: 0, TargetFps: 15),
            new CaptureManager([new FailingCaptureStub()]),
            sendAnswerAsync: (_, _) => Task.CompletedTask,
            sendIceCandidateAsync: (_, _) => Task.CompletedTask,
            reportStateAsync: (s, _) => { lock (states) states.Add(s); return Task.CompletedTask; });

        // Reject malformed SDP
        await Assert.ThrowsAsync<ArgumentException>(() => session.ApplyRemoteOfferAndCreateAnswerAsync("bad-sdp"));

        // Reject host candidate under RelayOnly
        var hostAccepted = await session.AddRemoteIceCandidateAsync(new IceCandidateDto(
            session.SessionId,
            "candidate:1 1 UDP 2122252543 192.168.1.5 55000 typ host",
            "0",
            0,
            "host"));
        Assert.False(hostAccepted);
        Assert.Equal(1, session.RejectedRemoteCandidates);

        // Idempotent disposal without throwing
        await session.DisposeAsync();
        await session.DisposeAsync();
        Assert.True(session.IsDisposed);
        lock (states) Assert.Contains(states, s => s.Phase == "Failed");
    }

    [Fact]
    public async Task BoundedDropOldestChannel_DropsStaleFramesInsteadOfGrowingUnbounded()
    {
        var channel = Channel.CreateBounded<VideoFrame>(new BoundedChannelOptions(1)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });

        for (var i = 1; i <= 10; i++)
        {
            var frame = new VideoFrame(4, 4, i * 33L, new byte[4 * 4 * 4], 16, 0);
            Assert.True(channel.Writer.TryWrite(frame));
        }

        Assert.Equal(1, channel.Reader.Count);
        var latest = await channel.Reader.ReadAsync();
        Assert.Equal(330L, latest.TimestampMs);
    }

    [Fact]
    public void WebRtcIceDiagnostics_UnconnectedPeerConnection_ReturnsNullWithoutPolicyInference()
    {
        using var pc = new RTCPeerConnection(new RTCConfiguration { iceTransportPolicy = RTCIceTransportPolicy.relay });
        Assert.Null(WebRtcIceDiagnostics.TryObserveSelectedCandidatePair(pc));
        Assert.Null(WebRtcIceDiagnostics.TryObserveSelectedCandidatePair(null));
    }

    [Fact]
    public async Task WebRtcControllerMediaSession_EnforcesRelayOnly_RequiresRenderConfirmationAndDisposesIdempotently()
    {
        var relayConfig = new IceServerConfigDto(
            StunUrls: [],
            TurnUrls: ["turn:turn.example.local:3478?transport=udp"],
            TurnUsername: "u",
            TurnCredential: "p",
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(5),
            IceTransportPolicy: "relay");

        var sessionId = Guid.NewGuid();
        var acks = new List<ControllerMediaAcknowledgementDto>();
        await using var ctrlSession = new WebRtcControllerMediaSession(
            sessionId,
            relayConfig,
            IceTransportPolicy.RelayOnly,
            sendOfferAsync: (_, _) => Task.CompletedTask,
            sendIceCandidateAsync: (_, _) => Task.CompletedTask,
            reportControllerAckAsync: (ack, _) => { lock (acks) acks.Add(ack); return Task.CompletedTask; },
            reportStateAsync: (_, _) => Task.CompletedTask,
            onDecodedFrame: _ => { });

        var hostCandidateAccepted = await ctrlSession.AddRemoteIceCandidateAsync(new IceCandidateDto(
            sessionId,
            "candidate:1 1 UDP 2122252543 192.168.1.10 50000 typ host",
            "0",
            0,
            "host"));
        Assert.False(hostCandidateAccepted);

        // Ignoring wrong session ID must keep EndToEndMediaVerified false
        ctrlSession.NotifyFrameRendered(Guid.NewGuid(), 1, 320, 240);
        Assert.False(ctrlSession.EndToEndMediaVerified);

        var snap = ctrlSession.GetDiagnosticsSnapshot();
        Assert.Null(snap.SelectedLocalCandidateType);
        Assert.Null(snap.EndToEndLatencyMs);
        Assert.False(snap.EndToEndMediaVerified);

        await Assert.ThrowsAsync<ArgumentException>(() => ctrlSession.ApplyRemoteAnswerAsync("invalid-sdp"));

        await ctrlSession.DisposeAsync();
        await ctrlSession.DisposeAsync();
        Assert.True(ctrlSession.IsDisposed);
    }

    [Fact]
    public void Vp8PerformanceValidation_RepresentativeResolutions_CompletesWithinExpectedBounds()
    {
        foreach (var (w, h) in new[] { (640, 480), (1280, 720) })
        {
            using var encoder = new Vp8VideoEncoderAdapter();
            using var decoder = new Vp8VideoDecoderAdapter();

            var bgra = BuildPatternBgra(w, h, seed: 3);
            var encodedFrames = new byte[5][];
            encoder.ForceKeyFrame();
            for (var i = 0; i < encodedFrames.Length; i++)
                encodedFrames[i] = encoder.EncodeFrame(new VideoFrame(w, h, (i + 1) * 33L, bgra, w * 4, 0), 2500, w, h);

            var sw = Stopwatch.StartNew();
            var decodedCount = 0;
            foreach (var payload in encodedFrames)
            {
                var decoded = decoder.DecodeFrame(payload);
                Assert.NotEmpty(decoded);
                Assert.Equal(w, decoded[0].Width);
                Assert.Equal(h, decoded[0].Height);
                decodedCount += decoded.Count;
            }
            sw.Stop();

            Assert.Equal(encodedFrames.Length, decodedCount);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"VP8 decode at {w}x{h} unexpectedly slow: {sw.Elapsed.TotalMilliseconds:F1}ms");
        }
    }

    [Fact]
    public void RollingMediaMetricsWindow_HandlesStartupLowFpsBurstsAndIdlePeriods()
    {
        var window = new RollingMediaMetricsWindow(windowMs: 2000, minMeasurementWindowMs: 250);

        // Startup: 5 frames over first 500ms -> actual 10.0 FPS (not 5 / 2.0 = 2.5 FPS)
        for (long t = 0; t <= 400; t += 100)
            window.RecordFrame(t, byteCount: 1250);
        Assert.Equal(10.0, window.ComputeFps(nowMs: 500));
        Assert.Equal(100.0, window.ComputeBitrateKbps(nowMs: 500)); // 5*1250*8 / 500ms = 100 kbps

        // Idle period (> 2000ms past last frame) decays cleanly to zero and resets anchor
        Assert.Equal(0.0, window.ComputeFps(nowMs: 2500));
        Assert.Equal(0.0, window.ComputeBitrateKbps(nowMs: 2500));

        // Low FPS after idle (1 frame per second across [10000, 11000], evaluated at 12000)
        window.RecordFrame(10000, byteCount: 2500);
        window.RecordFrame(11000, byteCount: 2500);
        Assert.Equal(1.0, window.ComputeFps(nowMs: 12000));

        // Bursty frames bounded by minMeasurementWindowMs (no NaN/infinity)
        var burst = new RollingMediaMetricsWindow(windowMs: 2000, minMeasurementWindowMs: 250);
        for (var i = 0; i < 10; i++)
            burst.RecordFrame(5000 + i, byteCount: 500);
        Assert.Equal(40.0, burst.ComputeFps(nowMs: 5010));
        Assert.Equal(160.0, burst.ComputeBitrateKbps(nowMs: 5010));
    }

    [Fact]
    public void TurnCredentialProvider_ValidatesExpiryBoundariesTamperingAndRelayCandidates()
    {
        const string secret = "turn-unit-test-shared-secret-0123456789abcdef";
        var provider = new TurnCredentialProvider(secret, ["turn:turn.example.local:3478?transport=udp"]);
        var creds = provider.GenerateEphemeralCredentials(Guid.NewGuid(), TimeSpan.FromMinutes(10));

        // Valid before expiry (expiry - 1s)
        var beforeExpiry = creds.ExpiresAt.AddSeconds(-1);
        Assert.True(provider.ValidateEphemeralCredential(creds.Username, creds.Credential, beforeExpiry).IsValid);

        // Exact expiry boundary & past expiry rejected
        Assert.False(provider.ValidateEphemeralCredential(creds.Username, creds.Credential, creds.ExpiresAt).IsValid);
        Assert.False(provider.ValidateEphemeralCredential(creds.Username, creds.Credential, creds.ExpiresAt.AddSeconds(1)).IsValid);

        // Tampered username, credential, or malformed format rejected
        Assert.False(provider.ValidateEphemeralCredential($"{creds.ExpiresAt.ToUnixTimeSeconds() + 60}:tampered", creds.Credential, beforeExpiry).IsValid);
        Assert.False(provider.ValidateEphemeralCredential(creds.Username, "dGFtcGVyZWQ=", beforeExpiry).IsValid);
        Assert.False(provider.ValidateEphemeralCredential("no-colon-separator", creds.Credential, beforeExpiry).IsValid);

        // RelayOnly candidate policy checks
        Assert.True(TurnRelayConfiguration.IsCandidateAllowed("candidate:4 1 UDP 41885439 203.0.113.10 50000 typ relay raddr 192.0.2.1 rport 4000", IceTransportPolicy.RelayOnly));
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("candidate:1 1 UDP 2122252543 192.168.1.5 50000 typ host", IceTransportPolicy.RelayOnly));
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("candidate:2 1 UDP 1686052607 203.0.113.5 50000 typ srflx raddr 192.168.1.5 rport 50000", IceTransportPolicy.RelayOnly));
        Assert.False(TurnRelayConfiguration.IsCandidateAllowed("candidate:3 1 UDP 1853824767 203.0.113.9 50000 typ prflx raddr 192.168.1.5 rport 50000", IceTransportPolicy.RelayOnly));
    }

    [Fact]
    public void AdaptiveQualityController_ConservesDefaultEnforcesBoundsAndPreventsOscillation()
    {
        var now = new DateTimeOffset(2026, 11, 26, 12, 0, 0, TimeSpan.Zero);
        var config = new MediaQualityConfigDto(
            MaxWidth: 1920,
            MaxHeight: 1080,
            MinFps: 5,
            TargetFps: 30,
            MinBitrateKbps: 400,
            MaxBitrateKbps: 5000,
            EnableAdaptation: true);

        var controller = new AdaptiveQualityController(
            config,
            sourceWidth: 1920,
            sourceHeight: 1080,
            utcNow: () => now,
            downgradeDwell: TimeSpan.FromSeconds(2),
            upgradeDwell: TimeSpan.FromSeconds(4),
            resolutionDwell: TimeSpan.FromSeconds(5));

        var initial = controller.CurrentDecision;
        Assert.Equal(1280, initial.TargetWidth);
        Assert.Equal(720, initial.TargetHeight);
        Assert.Equal(15, initial.TargetFps);

        // Short-lived spike must NOT trigger immediate resolution/bitrate oscillation
        var spike = controller.Evaluate(new AdaptiveTelemetrySnapshot(90, 80, 350, 8.0, 6, 4, 2, IsConnected: true));
        Assert.False(spike.Changed);

        // Sustained overload past downgrade + resolution dwell steps down smoothly
        now = now.AddSeconds(3);
        var degrade1 = controller.Evaluate(new AdaptiveTelemetrySnapshot(95, 85, 360, 10.0, 5, 5, 2, IsConnected: true));
        Assert.True(degrade1.Changed);
        Assert.True(degrade1.TargetBitrateKbps < initial.TargetBitrateKbps);
        Assert.InRange(degrade1.TargetFps, config.MinFps, config.TargetFps);

        now = now.AddSeconds(3);
        var degrade2 = controller.Evaluate(new AdaptiveTelemetrySnapshot(95, 85, 380, 12.0, 5, 4, 2, IsConnected: true));
        Assert.InRange(degrade2.TargetBitrateKbps, config.MinBitrateKbps, initial.TargetBitrateKbps);
        Assert.InRange(degrade2.TargetFps, config.MinFps, config.TargetFps);
        Assert.True(degrade2.TargetWidth % 2 == 0 && degrade2.TargetHeight % 2 == 0);
        if (degrade2.ResolutionChanged)
        {
            Assert.True(degrade2.ForceKeyFrame);
            var aspectDiff = Math.Abs(((double)degrade2.TargetWidth / degrade2.TargetHeight) - (16.0 / 9.0));
            Assert.True(aspectDiff < 0.05, $"Aspect ratio drifted: {degrade2.TargetWidth}x{degrade2.TargetHeight}");
        }

        // Hysteresis deadband prevents toggling once smoothed telemetry settles into the moderate band
        for (var s = 0; s < 5; s++)
        {
            now = now.AddSeconds(1);
            degrade2 = controller.Evaluate(new AdaptiveTelemetrySnapshot(40, 35, 160, 1.5, Math.Max(config.MinFps, degrade2.TargetFps * 0.78), 0, 0, IsConnected: true));
        }

        now = now.AddSeconds(6);
        var deadband = controller.Evaluate(new AdaptiveTelemetrySnapshot(40, 35, 160, 1.5, Math.Max(config.MinFps, degrade2.TargetFps * 0.78), 0, 0, IsConnected: true));
        Assert.False(deadband.Changed);

        // Sustained healthy telemetry settles smoothed loss/RTT and recovers after upgrade dwell
        for (var h = 0; h < 3; h++)
        {
            now = now.AddSeconds(1);
            _ = controller.Evaluate(new AdaptiveTelemetrySnapshot(8, 6, 20, 0.0, deadband.TargetFps, 0, 0, IsConnected: true));
        }

        now = now.AddSeconds(5);
        var recovered = controller.Evaluate(new AdaptiveTelemetrySnapshot(8, 6, 20, 0.0, deadband.TargetFps, 0, 0, IsConnected: true));
        Assert.True(recovered.Changed);
        Assert.True(recovered.TargetBitrateKbps > deadband.TargetBitrateKbps);
        Assert.InRange(recovered.TargetBitrateKbps, config.MinBitrateKbps, config.MaxBitrateKbps);
        Assert.InRange(recovered.TargetFps, config.MinFps, config.TargetFps);
        Assert.InRange(recovered.TargetWidth, 320, config.MaxWidth);
        Assert.InRange(recovered.TargetHeight, 240, config.MaxHeight);
    }

    [Fact]
    public void AdaptiveQualityController_UnavailableMetricsRemainNull_DisabledAdaptationFixed_AndQuantizerScalesMonotonically()
    {
        var now = DateTimeOffset.UtcNow;
        var enabled = new AdaptiveQualityController(new MediaQualityConfigDto(), utcNow: () => now);
        var noTelemetry = enabled.Evaluate(new AdaptiveTelemetrySnapshot(null, null, null, null, null, 0, 0, IsConnected: true));
        Assert.Null(noTelemetry.SmoothedEncodeMs);
        Assert.Null(noTelemetry.SmoothedDecodeMs);
        Assert.Null(noTelemetry.SmoothedRttMs);
        Assert.Null(noTelemetry.SmoothedPacketLossPercent);
        Assert.False(noTelemetry.Changed);

        now = now.AddSeconds(20);
        var stillNoTelemetry = enabled.Evaluate(new AdaptiveTelemetrySnapshot(null, null, null, null, null, 0, 0, IsConnected: true));
        Assert.False(stillNoTelemetry.Changed);

        var fixedConfig = new MediaQualityConfigDto(MaxWidth: 1280, MaxHeight: 720, MinFps: 5, TargetFps: 15, MinBitrateKbps: 500, MaxBitrateKbps: 2500, EnableAdaptation: false);
        var disabled = new AdaptiveQualityController(fixedConfig, utcNow: () => now);
        disabled.RequestKeyFrameOnRecovery("TestRecovery");
        var fixedDecision = disabled.Evaluate(new AdaptiveTelemetrySnapshot(99, 99, 500, 20, 2, 10, 3, IsConnected: true));
        Assert.False(fixedDecision.Changed);
        Assert.True(fixedDecision.ForceKeyFrame);
        Assert.Equal("AdaptationDisabled", fixedDecision.Reason);
        Assert.Equal(1280, fixedDecision.TargetWidth);
        Assert.Equal(720, fixedDecision.TargetHeight);
        Assert.Equal(15, fixedDecision.TargetFps);

        var qLowBitrate = AdaptiveQualityController.ComputeQuantizerIndex(500, 500, 5000);
        var qMidBitrate = AdaptiveQualityController.ComputeQuantizerIndex(2500, 500, 5000);
        var qHighBitrate = AdaptiveQualityController.ComputeQuantizerIndex(5000, 500, 5000);
        Assert.True(qLowBitrate > qMidBitrate && qMidBitrate > qHighBitrate);

        using var encoder = new Vp8VideoEncoderAdapter();
        var frame = new VideoFrame(64, 64, 33, BuildPatternBgra(64, 64, 9), 64 * 4, 0);
        _ = encoder.EncodeFrame(frame, 500, 64, 64, qLowBitrate);
        Assert.Equal(qLowBitrate, encoder.CurrentQuantizerIndex);
        _ = encoder.EncodeFrame(frame, 5000, 64, 64, qHighBitrate);
        Assert.Equal(qHighBitrate, encoder.CurrentQuantizerIndex);
    }

    [Fact]
    public void ReconnectBackoffPolicy_EnforcesBoundsAttemptLimitAndRelayOnlyInvariant()
    {
        var policy = new ReconnectBackoffPolicy(
            initialDelay: TimeSpan.FromMilliseconds(200),
            maxDelay: TimeSpan.FromMilliseconds(1000),
            maxAttempts: 4,
            multiplier: 2.0,
            jitterFactor: 0.0);

        Assert.True(policy.TryGetNextDelay(0, out var d0));
        Assert.True(policy.TryGetNextDelay(1, out var d1));
        Assert.True(policy.TryGetNextDelay(2, out var d2));
        Assert.True(policy.TryGetNextDelay(3, out var d3));
        Assert.False(policy.TryGetNextDelay(4, out var exhausted));

        Assert.Equal(200, d0.TotalMilliseconds);
        Assert.Equal(400, d1.TotalMilliseconds);
        Assert.Equal(800, d2.TotalMilliseconds);
        Assert.Equal(1000, d3.TotalMilliseconds);
        Assert.Equal(TimeSpan.Zero, exhausted);
        Assert.Equal(IceTransportPolicy.RelayOnly, ReconnectBackoffPolicy.EnforcePolicyOnRecovery(IceTransportPolicy.RelayOnly));
        Assert.Equal(IceTransportPolicy.All, ReconnectBackoffPolicy.EnforcePolicyOnRecovery(IceTransportPolicy.All));
    }

    [Fact]
    public void WebRtcIceDiagnostics_ExtractRtcpMetrics_ExtractsRttAndLossSafely()
    {
        var empty = WebRtcIceDiagnostics.ExtractRtcpMetrics(null, DateTime.UtcNow);
        Assert.Null(empty.RttMs);
        Assert.Null(empty.PacketLossPercent);

        var arrivalUtc = new DateTime(2026, 11, 26, 12, 0, 10, DateTimeKind.Utc);
        var sentUtc = arrivalUtc.AddMilliseconds(-35);
        var sentNtp = RTCPSession.DateTimeToNtpTimestamp(sentUtc);
        var lsr = (uint)((sentNtp >> 16) & 0xFFFFFFFFUL);

        var rr = new RTCPReceiverReport(
            1234u,
            [
                new ReceptionReportSample(
                    5678u,
                    13,
                    3,
                    100u,
                    12u,
                    lsr,
                    0u)
            ]);
        var compound = new RTCPCompoundPacket(rr.GetBytes());

        var observed = WebRtcIceDiagnostics.ExtractRtcpMetrics(compound, arrivalUtc);
        Assert.NotNull(observed.RttMs);
        Assert.InRange(observed.RttMs!.Value, 30.0, 40.0);
        Assert.NotNull(observed.PacketLossPercent);
        Assert.InRange(observed.PacketLossPercent!.Value, 4.9, 5.2);

        var rrZeroLsr = new RTCPReceiverReport(
            1234u,
            [new ReceptionReportSample(5678u, 0, 0, 101u, 4u, 0u, 0u)]);
        var observedZeroLsr = WebRtcIceDiagnostics.ExtractRtcpMetrics(new RTCPCompoundPacket(rrZeroLsr.GetBytes()), arrivalUtc);
        Assert.Null(observedZeroLsr.RttMs);
        Assert.Equal(0.0, observedZeroLsr.PacketLossPercent);
    }

    private static byte[] BuildPatternBgra(int width, int height, int seed)
    {
        var bgra = new byte[width * height * 4];
        for (var y = 0; y < height; y++)
        {
            for (var x = 0; x < width; x++)
            {
                var idx = (y * width + x) * 4;
                bgra[idx] = (byte)((x * 3 + seed * 11) % 255);
                bgra[idx + 1] = (byte)((y * 5 + seed * 7) % 255);
                bgra[idx + 2] = (byte)((x + y + seed * 13) % 255);
                bgra[idx + 3] = 255;
            }
        }
        return bgra;
    }

    private sealed class FailingCaptureStub : IScreenCapture
    {
        public string ProviderName => "Stub";
        public bool IsSupported() => false;
        public IReadOnlyList<MonitorInfo> EnumerateMonitors() => [];
        public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) =>
            throw new CaptureSessionUnavailableException("Unavailable in unit test");
        public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken) =>
            Task.FromResult<VideoFrame?>(null);
        public CaptureDiagnostics GetDiagnostics() =>
            new(ProviderName, 0, 0, 0, 0, 0, "Idle", LastError: null, IsSessionUnavailable: false);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
