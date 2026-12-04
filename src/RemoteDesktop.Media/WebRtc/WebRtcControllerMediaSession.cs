using System.Diagnostics;
using System.Net;
using System.Threading.Channels;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Media.Audio;
using SIPSorcery.Net;
using SIPSorceryMedia.Abstractions;

namespace RemoteDesktop.Media.WebRtc;

public sealed record DecodedBgr24Frame(
    Guid SessionId,
    long FrameSequence,
    int Width,
    int Height,
    int Stride,
    byte[] Bgr24Pixels,
    long ReceivedTimestampMs,
    long DecodedTimestampMs);

public sealed record ControllerMediaDiagnosticsSnapshot(
    Guid SessionId,
    string ConnectionState,
    IceTransportPolicy IcePolicy,
    string? SelectedLocalCandidateType,
    string? SelectedRemoteCandidateType,
    string? SelectedTransportProtocol,
    int VideoWidth,
    int VideoHeight,
    long RtpFramesReceived,
    long FramesDecoded,
    long FramesRendered,
    long FramesDropped,
    long DecodeErrors,
    double DecodedFps,
    double RenderedFps,
    double EstimatedBitrateKbps,
    double? DecodeProcessingMs,
    double? EndToEndLatencyMs,
    bool EndToEndMediaVerified,
    string? LastError,
    DateTimeOffset UpdatedAtUtc,
    string? SelectedRelayServerAddress = null,
    double? MeasuredRttMs = null,
    double? MeasuredPacketLossPercent = null,
    int? ConfiguredTargetWidth = null,
    int? ConfiguredTargetHeight = null,
    int? ConfiguredTargetFps = null,
    int? ConfiguredTargetBitrateKbps = null,
    int? QuantizerIndex = null,
    string? AdaptationReason = null,
    int IceRestartCount = 0,
    int ReconnectAttemptCount = 0,
    bool? IsAdaptiveEnabled = null,
    string AudioStatus = "Disabled",
    long AudioFramesReceived = 0,
    long AudioFramesPlayed = 0,
    long AudioPacketsLost = 0,
    long AudioBufferDrops = 0,
    string AudioCodecName = "Opus");

/// <summary>
/// Manages one Controller-side WebRTC receive peer connection, bounded background VP8 decoding,
/// bounded Opus audio receive/playback, genuine ICE diagnostics, and authenticated post-render media verification.
/// </summary>
public sealed class WebRtcControllerMediaSession : IAsyncDisposable
{
    private sealed record EncodedVideoPacket(long Sequence, byte[] Payload, long ReceivedTimestampMs);
    private sealed record EncodedAudioPacket(ushort RtpSequence, byte[] Payload);

    private readonly Guid _sessionId;
    private readonly IceTransportPolicy _icePolicy;
    private readonly Func<OfferDto, CancellationToken, Task> _sendOfferAsync;
    private readonly Func<IceCandidateDto, CancellationToken, Task> _sendIceCandidateAsync;
    private readonly Func<ControllerMediaAcknowledgementDto, CancellationToken, Task> _reportControllerAckAsync;
    private readonly Func<WebRtcNegotiationStateDto, CancellationToken, Task> _reportStateAsync;
    private readonly Action<DecodedBgr24Frame> _onDecodedFrame;
    private readonly Action<ControllerMediaDiagnosticsSnapshot>? _onDiagnosticsUpdated;

    private readonly Vp8VideoDecoderAdapter _decoder = new();
    private readonly OpusAudioCodecAdapter? _audioCodec;
    private readonly IAudioPlaybackSink? _audioPlaybackSink;
    private readonly BoundedAudioJitterBuffer? _audioJitterBuffer;
    private readonly Channel<EncodedAudioPacket>? _encodedAudioChannel;
    private readonly bool _audioReceiveEnabled;
    private int _audioPlaybackEnabled = 1;
    private Task? _audioTask;
    private long _audioFramesReceived;
    private long _audioFramesPlayed;
    private string _audioStatus = "Disabled";

    private readonly RTCPeerConnection _peerConnection;
    private readonly Channel<EncodedVideoPacket> _encodedPacketChannel;
    private readonly CancellationTokenSource _sessionCts = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();

    private readonly object _candidateLock = new();
    private readonly List<IceCandidateDto> _pendingRemoteCandidates = new();
    private bool _remoteDescriptionApplied;

    private readonly RollingMediaMetricsWindow _bitrateWindow = new(windowMs: 2000, minMeasurementWindowMs: 250);
    private readonly RollingMediaMetricsWindow _decodedFpsWindow = new(windowMs: 2000, minMeasurementWindowMs: 250);
    private readonly RollingMediaMetricsWindow _renderedFpsWindow = new(windowMs: 2000, minMeasurementWindowMs: 250);

    private Task? _decodeTask;
    private Task? _diagnosticsTask;
    private int _pipelineStarted;
    private int _endToEndVerified;
    private int _disposed;
    private long _nextPacketSequence;
    private long _rtpFramesReceived;
    private long _framesDecoded;
    private long _framesRendered;
    private long _framesDropped;
    private long _decodeErrors;
    private long _lastAckSentMs = -10_000;
    private int _videoWidth;
    private int _videoHeight;
    private double _lastDecodeMs;
    private int _hasDecodeSample;
    private readonly object _telemetrySync = new();
    private double? _latestRttMs;
    private double? _latestLossPercent;
    private AdaptiveQualityStatusDto? _lastHostAdaptiveStatus;
    private int _iceRestartCount;
    private int _reconnectAttemptCount;
    private readonly SemaphoreSlim _offerLock = new(1, 1);
    private ObservedIceCandidatePair? _lastObservedPair;
    private string? _lastError;

    public event Action<string>? PeerConnectionStateChanged;
    public event Action<string>? IceConnectionStateChanged;

    public WebRtcControllerMediaSession(
        Guid sessionId,
        IceServerConfigDto iceConfig,
        IceTransportPolicy icePolicy,
        Func<OfferDto, CancellationToken, Task> sendOfferAsync,
        Func<IceCandidateDto, CancellationToken, Task> sendIceCandidateAsync,
        Func<ControllerMediaAcknowledgementDto, CancellationToken, Task> reportControllerAckAsync,
        Func<WebRtcNegotiationStateDto, CancellationToken, Task> reportStateAsync,
        Action<DecodedBgr24Frame> onDecodedFrame,
        Action<ControllerMediaDiagnosticsSnapshot>? onDiagnosticsUpdated = null,
        IAudioPlaybackSink? audioPlaybackSink = null,
        bool enableAudioReceive = false)
    {
        if (sessionId == Guid.Empty)
            throw new ArgumentException("SessionId cannot be empty.", nameof(sessionId));

        ArgumentNullException.ThrowIfNull(iceConfig);
        ArgumentNullException.ThrowIfNull(sendOfferAsync);
        ArgumentNullException.ThrowIfNull(sendIceCandidateAsync);
        ArgumentNullException.ThrowIfNull(reportControllerAckAsync);
        ArgumentNullException.ThrowIfNull(reportStateAsync);
        ArgumentNullException.ThrowIfNull(onDecodedFrame);

        _sessionId = sessionId;
        _icePolicy = icePolicy;
        _sendOfferAsync = sendOfferAsync;
        _sendIceCandidateAsync = sendIceCandidateAsync;
        _reportControllerAckAsync = reportControllerAckAsync;
        _reportStateAsync = reportStateAsync;
        _onDecodedFrame = onDecodedFrame;
        _onDiagnosticsUpdated = onDiagnosticsUpdated;
        _audioPlaybackSink = audioPlaybackSink;
        _audioReceiveEnabled = enableAudioReceive;

        _encodedPacketChannel = Channel.CreateBounded<EncodedVideoPacket>(
            new BoundedChannelOptions(2)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            },
            itemDropped: _ => Interlocked.Increment(ref _framesDropped));

        if (enableAudioReceive)
        {
            _audioCodec = new OpusAudioCodecAdapter();
            _audioJitterBuffer = new BoundedAudioJitterBuffer(maxFrames: 12, prebufferFrames: 2);
            _encodedAudioChannel = Channel.CreateBounded<EncodedAudioPacket>(
                new BoundedChannelOptions(16)
                {
                    FullMode = BoundedChannelFullMode.DropOldest,
                    SingleReader = true,
                    SingleWriter = false
                });
            _audioStatus = audioPlaybackSink is null ? "DecodingOnly (NoSink)" : "Ready";
        }

        var rtcConfig = WebRtcHostMediaSession.BuildRtcConfiguration(iceConfig, icePolicy);
        _peerConnection = new RTCPeerConnection(rtcConfig);
        _peerConnection.addTrack(new MediaStreamTrack([Vp8VideoEncoderAdapter.CanonicalVp8Format], MediaStreamStatusEnum.RecvOnly));

        if (enableAudioReceive && _audioCodec is not null)
        {
            var audioFormats = _audioCodec.SupportedFormats.ToList();
            if (audioFormats.Count == 0)
                audioFormats.Add(OpusAudioCodecAdapter.CanonicalOpusFormat);

            _peerConnection.addTrack(new MediaStreamTrack(audioFormats, MediaStreamStatusEnum.RecvOnly));
        }

        _peerConnection.onicecandidate += OnLocalIceCandidate;
        _peerConnection.oniceconnectionstatechange += OnIceConnectionStateChanged;
        _peerConnection.onconnectionstatechange += OnConnectionStateChanged;
        _peerConnection.OnVideoFrameReceived += OnRtpVideoFrameReceived;
        _peerConnection.OnRtpPacketReceived += OnRtpPacketReceived;
        _peerConnection.OnReceiveReport += OnRtcpReceiveReport;
    }

    public Guid SessionId => _sessionId;
    public IceTransportPolicy IcePolicy => _icePolicy;
    public long RtpFramesReceived => Interlocked.Read(ref _rtpFramesReceived);
    public long FramesDecoded => Interlocked.Read(ref _framesDecoded);
    public long FramesRendered => Interlocked.Read(ref _framesRendered);
    public long FramesDropped => Interlocked.Read(ref _framesDropped);
    public bool EndToEndMediaVerified => Volatile.Read(ref _endToEndVerified) != 0;
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;
    public long AudioFramesReceived => Interlocked.Read(ref _audioFramesReceived);
    public long AudioFramesPlayed => Interlocked.Read(ref _audioFramesPlayed);
    public bool IsPeerConnected => !IsDisposed && _peerConnection.connectionState == RTCPeerConnectionState.connected;

    public void SetAudioPlaybackEnabled(bool enabled)
    {
        Volatile.Write(ref _audioPlaybackEnabled, enabled ? 1 : 0);
        if (!enabled)
            _audioJitterBuffer?.Clear();

        if (_audioReceiveEnabled)
        {
            Volatile.Write(ref _audioStatus, enabled ? "Active (Opus)" : "Muted");
            EmitDiagnostics();
        }
    }
    public RTCPeerConnectionState ConnectionState => _peerConnection.connectionState;

    public async Task<string> StartAndSendOfferAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);

        await _offerLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureWorkersStarted();

            var offer = _peerConnection.createOffer(new RTCOfferOptions());
            if (offer is null || string.IsNullOrWhiteSpace(offer.sdp))
                throw new InvalidOperationException("Controller WebRTC peer connection failed to produce an SDP offer.");

            await _peerConnection.setLocalDescription(offer).ConfigureAwait(false);
            await _sendOfferAsync(new OfferDto(_sessionId, offer.sdp), ct).ConfigureAwait(false);
            EmitDiagnostics();
            return offer.sdp;
        }
        finally
        {
            _offerLock.Release();
        }
    }

    public async Task<string> RestartIceAndSendOfferAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);

        await _offerLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureWorkersStarted();
            _peerConnection.restartIce();
            Interlocked.Increment(ref _iceRestartCount);

            var offer = _peerConnection.createOffer(new RTCOfferOptions());
            if (offer is null || string.IsNullOrWhiteSpace(offer.sdp))
                throw new InvalidOperationException("Controller WebRTC peer connection failed to produce a restart SDP offer.");

            await _peerConnection.setLocalDescription(offer).ConfigureAwait(false);
            await _sendOfferAsync(new OfferDto(_sessionId, offer.sdp), ct).ConfigureAwait(false);
            EmitDiagnostics();
            return offer.sdp;
        }
        finally
        {
            _offerLock.Release();
        }
    }

    public void RecordHostAdaptiveQualityStatus(AdaptiveQualityStatusDto status)
    {
        ArgumentNullException.ThrowIfNull(status);
        if (IsDisposed || status.SessionId != _sessionId)
            return;

        Volatile.Write(ref _lastHostAdaptiveStatus, status);
        EmitDiagnostics();
    }

    public void SetRecoveryMetadata(int iceRestartCount, int reconnectAttemptCount)
    {
        if (iceRestartCount > Volatile.Read(ref _iceRestartCount))
            Volatile.Write(ref _iceRestartCount, iceRestartCount);

        Volatile.Write(ref _reconnectAttemptCount, Math.Max(0, reconnectAttemptCount));
        EmitDiagnostics();
    }

    public Task ApplyRemoteAnswerAsync(string remoteAnswerSdp, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(remoteAnswerSdp) || !remoteAnswerSdp.Contains("v=0", StringComparison.Ordinal))
        {
            Volatile.Write(ref _lastError, "Rejected malformed WebRTC SDP answer.");
            EmitDiagnostics();
            throw new ArgumentException("Remote SDP answer is empty or missing RFC 4566 v=0 header.", nameof(remoteAnswerSdp));
        }

        var result = _peerConnection.setRemoteDescription(new RTCSessionDescriptionInit
        {
            type = RTCSdpType.answer,
            sdp = remoteAnswerSdp
        });

        if (result != SetDescriptionResultEnum.OK)
        {
            var err = $"Failed to apply remote WebRTC SDP answer: {result}.";
            Volatile.Write(ref _lastError, err);
            EmitDiagnostics();
            throw new InvalidOperationException(err);
        }

        List<IceCandidateDto> buffered;
        lock (_candidateLock)
        {
            _remoteDescriptionApplied = true;
            buffered = [.. _pendingRemoteCandidates];
            _pendingRemoteCandidates.Clear();
        }

        foreach (var cand in buffered)
        {
            ApplyIceCandidateCore(cand);
        }

        EnsureWorkersStarted();
        EmitDiagnostics();
        return Task.CompletedTask;
    }

    public Task<bool> AddRemoteIceCandidateAsync(IceCandidateDto candidate, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        if (IsDisposed || ct.IsCancellationRequested)
            return Task.FromResult(false);

        var normalised = WebRtcIceDiagnostics.NormaliseCandidateLine(candidate.Candidate);
        if (!TurnRelayConfiguration.IsCandidateAllowed(normalised, _icePolicy))
            return Task.FromResult(false);

        var safeCand = candidate with { Candidate = normalised };
        lock (_candidateLock)
        {
            if (!_remoteDescriptionApplied)
            {
                _pendingRemoteCandidates.Add(safeCand);
                return Task.FromResult(true);
            }
        }

        ApplyIceCandidateCore(safeCand);
        return Task.FromResult(true);
    }

    public void RecordDroppedPreRenderFrame(Guid sessionId)
    {
        if (!IsDisposed && sessionId == _sessionId)
            Interlocked.Increment(ref _framesDropped);
    }

    public void NotifyFrameRendered(Guid sessionId, long frameSequence, int width, int height)
    {
        if (IsDisposed || sessionId != _sessionId || width <= 0 || height <= 0)
            return;

        var nowMs = _clock.ElapsedMilliseconds;
        var rendered = Interlocked.Increment(ref _framesRendered);
        _renderedFpsWindow.RecordFrame(nowMs);

        var isFirst = Interlocked.Read(ref _framesDecoded) > 0
            && Interlocked.CompareExchange(ref _endToEndVerified, 1, 0) == 0;

        var prevAck = Interlocked.Read(ref _lastAckSentMs);
        if (!isFirst && nowMs - prevAck < 1500)
            return;

        if (Interlocked.CompareExchange(ref _lastAckSentMs, nowMs, prevAck) != prevAck && !isFirst)
            return;

        var snapshot = GetDiagnosticsSnapshot();
        var ack = new ControllerMediaAcknowledgementDto(
            _sessionId,
            snapshot.RtpFramesReceived,
            snapshot.FramesDecoded,
            rendered,
            snapshot.FramesDropped,
            width,
            height,
            snapshot.DecodedFps,
            snapshot.RenderedFps,
            snapshot.EstimatedBitrateKbps,
            snapshot.ConnectionState,
            snapshot.SelectedLocalCandidateType,
            EndToEndMediaVerified: snapshot.EndToEndMediaVerified,
            ReportedAtUtc: DateTimeOffset.UtcNow,
            DecodeProcessingMs: snapshot.DecodeProcessingMs,
            PacketLossPercent: snapshot.MeasuredPacketLossPercent,
            RttMs: snapshot.MeasuredRttMs);

        _ = Task.Run(async () =>
        {
            try
            {
                if (IsDisposed || _sessionCts.IsCancellationRequested)
                    return;

                await _reportControllerAckAsync(ack, _sessionCts.Token).ConfigureAwait(false);
                if (isFirst)
                {
                    var policyLabel = _icePolicy == IceTransportPolicy.RelayOnly ? "relay" : "all";
                    await _reportStateAsync(
                        new WebRtcNegotiationStateDto(
                            _sessionId,
                            "MediaVerified",
                            policyLabel,
                            snapshot.SelectedLocalCandidateType,
                            MediaFramesVerified: true,
                            $"Controller decoded and rendered VP8 frame ({width}x{height}).",
                            DateTimeOffset.UtcNow),
                        _sessionCts.Token).ConfigureAwait(false);
                    EmitDiagnostics();
                }
            }
            catch (OperationCanceledException)
            {
                // Ignore cancellation during shutdown.
            }
            catch
            {
                // Diagnostics acknowledgement failures do not kill active rendering.
            }
        });
    }

    public ControllerMediaDiagnosticsSnapshot GetDiagnosticsSnapshot()
    {
        RefreshObservedCandidatePair();
        var observed = Volatile.Read(ref _lastObservedPair);

        var nowMs = _clock.ElapsedMilliseconds;
        var decodedFps = _decodedFpsWindow.ComputeFps(nowMs);
        var renderedFps = _renderedFpsWindow.ComputeFps(nowMs);
        var bitrateKbps = _bitrateWindow.ComputeBitrateKbps(nowMs);

        double? decodeMs = Volatile.Read(ref _hasDecodeSample) != 0
            ? Math.Round(Volatile.Read(ref _lastDecodeMs), 2)
            : null;

        double? rttMs;
        double? lossPct;
        lock (_telemetrySync)
        {
            rttMs = _latestRttMs;
            lossPct = _latestLossPercent;
        }

        var hostAdaptive = Volatile.Read(ref _lastHostAdaptiveStatus);
        var effectiveRttMs = rttMs ?? hostAdaptive?.MeasuredRttMs;
        var effectiveLossPct = lossPct ?? hostAdaptive?.MeasuredPacketLossPercent;
        var iceRestartCount = Math.Max(Volatile.Read(ref _iceRestartCount), hostAdaptive?.IceRestartCount ?? 0);

        return new ControllerMediaDiagnosticsSnapshot(
            SessionId: _sessionId,
            ConnectionState: IsDisposed ? "Closed" : _peerConnection.connectionState.ToString(),
            IcePolicy: _icePolicy,
            SelectedLocalCandidateType: observed?.LocalCandidateType,
            SelectedRemoteCandidateType: observed?.RemoteCandidateType,
            SelectedTransportProtocol: observed?.TransportProtocol,
            VideoWidth: Volatile.Read(ref _videoWidth),
            VideoHeight: Volatile.Read(ref _videoHeight),
            RtpFramesReceived: Interlocked.Read(ref _rtpFramesReceived),
            FramesDecoded: Interlocked.Read(ref _framesDecoded),
            FramesRendered: Interlocked.Read(ref _framesRendered),
            FramesDropped: Interlocked.Read(ref _framesDropped),
            DecodeErrors: Interlocked.Read(ref _decodeErrors),
            DecodedFps: decodedFps,
            RenderedFps: renderedFps,
            EstimatedBitrateKbps: bitrateKbps,
            DecodeProcessingMs: decodeMs,
            EndToEndLatencyMs: null, // Unmeasured without clock-synchronized timestamps across Host and Controller.
            EndToEndMediaVerified: Volatile.Read(ref _endToEndVerified) != 0,
            LastError: Volatile.Read(ref _lastError),
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            SelectedRelayServerAddress: observed?.RelayServerAddress,
            MeasuredRttMs: effectiveRttMs,
            MeasuredPacketLossPercent: effectiveLossPct,
            ConfiguredTargetWidth: hostAdaptive?.TargetWidth,
            ConfiguredTargetHeight: hostAdaptive?.TargetHeight,
            ConfiguredTargetFps: hostAdaptive?.TargetFps,
            ConfiguredTargetBitrateKbps: hostAdaptive?.TargetBitrateKbps,
            QuantizerIndex: hostAdaptive?.QuantizerIndex,
            AdaptationReason: hostAdaptive?.AdaptationReason,
            IceRestartCount: iceRestartCount,
            ReconnectAttemptCount: Volatile.Read(ref _reconnectAttemptCount),
            IsAdaptiveEnabled: hostAdaptive?.IsAdaptiveEnabled,
            AudioStatus: Volatile.Read(ref _audioStatus),
            AudioFramesReceived: Interlocked.Read(ref _audioFramesReceived),
            AudioFramesPlayed: Interlocked.Read(ref _audioFramesPlayed),
            AudioPacketsLost: _audioJitterBuffer?.PacketLossCount ?? 0,
            AudioBufferDrops: _audioJitterBuffer?.DroppedOverrunCount ?? 0,
            AudioCodecName: "Opus");
    }

    private void ApplyIceCandidateCore(IceCandidateDto candidate)
    {
        if (IsDisposed)
            return;

        _peerConnection.addIceCandidate(new RTCIceCandidateInit
        {
            candidate = candidate.Candidate,
            sdpMid = string.IsNullOrWhiteSpace(candidate.SdpMid) ? "0" : candidate.SdpMid,
            sdpMLineIndex = (ushort)Math.Max(0, candidate.SdpMLineIndex)
        });
    }

    private void EnsureWorkersStarted()
    {
        if (IsDisposed || Interlocked.CompareExchange(ref _pipelineStarted, 1, 0) != 0)
            return;

        _decodeTask = Task.Run(() => RunDecodeLoopAsync(_sessionCts.Token), CancellationToken.None);
        _diagnosticsTask = Task.Run(() => RunDiagnosticsPublishLoopAsync(_sessionCts.Token), CancellationToken.None);
        if (_audioReceiveEnabled && _encodedAudioChannel is not null)
        {
            _audioTask = Task.Run(() => RunAudioDecodeAndPlaybackLoopAsync(_sessionCts.Token), CancellationToken.None);
        }
    }

    private void OnRtpPacketReceived(IPEndPoint remoteEndPoint, SDPMediaTypesEnum mediaType, RTPPacket rtpPacket)
    {
        if (!_audioReceiveEnabled
            || mediaType != SDPMediaTypesEnum.audio
            || IsDisposed
            || _sessionCts.IsCancellationRequested
            || rtpPacket.Payload is not { Length: > 0 }
            || _encodedAudioChannel is null)
        {
            return;
        }

        Interlocked.Increment(ref _audioFramesReceived);
        _encodedAudioChannel.Writer.TryWrite(new EncodedAudioPacket(rtpPacket.Header.SequenceNumber, rtpPacket.Payload));
    }

    private async Task RunAudioDecodeAndPlaybackLoopAsync(CancellationToken ct)
    {
        if (_encodedAudioChannel is null || _audioCodec is null || _audioJitterBuffer is null)
            return;

        var sinkInitialized = false;
        if (_audioPlaybackSink is not null && _audioPlaybackSink.IsSupported())
        {
            try
            {
                await _audioPlaybackSink.InitializeAsync(AudioFormatSpec.SampleRate, AudioFormatSpec.Channels, ct).ConfigureAwait(false);
                sinkInitialized = true;
                Volatile.Write(ref _audioStatus, Volatile.Read(ref _audioPlaybackEnabled) != 0 ? "Streaming (Opus 48kHz)" : "Muted");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                Volatile.Write(ref _audioStatus, $"PlaybackUnavailable ({ex.Message})");
            }
        }
        else if (_audioPlaybackSink is not null && !_audioPlaybackSink.IsSupported())
        {
            Volatile.Write(ref _audioStatus, "Unavailable (NoOutputDevice)");
        }

        try
        {
            await foreach (var packet in _encodedAudioChannel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (ct.IsCancellationRequested || IsDisposed)
                    break;

                if (Volatile.Read(ref _audioPlaybackEnabled) == 0)
                    continue;

                short[] pcm;
                try
                {
                    pcm = _audioCodec.DecodeOpus(packet.Payload);
                }
                catch
                {
                    continue;
                }

                if (pcm.Length == 0)
                    continue;

                _audioJitterBuffer.EnqueueDecodedFrame(pcm, packet.RtpSequence);
                while (_audioJitterBuffer.TryDequeueFrame(AudioFormatSpec.SamplesPerFrame, out var playSamples))
                {
                    if (sinkInitialized && _audioPlaybackSink is not null)
                    {
                        _audioPlaybackSink.SubmitPcm16(playSamples);
                    }
                    Interlocked.Increment(ref _audioFramesPlayed);
                    Volatile.Write(ref _audioStatus, sinkInitialized ? "Playing (Opus 48kHz)" : "DecodedNoSink (Opus)");
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal teardown.
        }
    }

    private void OnRtpVideoFrameReceived(IPEndPoint remoteEndPoint, uint durationRtpUnits, byte[] sample, VideoFormat format)
    {
        if (IsDisposed || _sessionCts.IsCancellationRequested || sample is not { Length: > 0 })
            return;

        var nowMs = _clock.ElapsedMilliseconds;
        var seq = Interlocked.Increment(ref _nextPacketSequence);
        Interlocked.Increment(ref _rtpFramesReceived);
        _bitrateWindow.RecordFrame(nowMs, sample.Length);

        _encodedPacketChannel.Writer.TryWrite(new EncodedVideoPacket(seq, sample, nowMs));
    }

    private async Task RunDecodeLoopAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var packet in _encodedPacketChannel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (ct.IsCancellationRequested || IsDisposed)
                    break;

                IReadOnlyList<DecodedVideoFrame> decodedFrames;
                var decodeStartTick = Stopwatch.GetTimestamp();
                try
                {
                    decodedFrames = _decoder.DecodeFrame(packet.Payload, VideoPixelFormatsEnum.Bgr);
                }
                catch (ObjectDisposedException) when (IsDisposed || ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref _decodeErrors);
                    Volatile.Write(ref _lastError, ex.Message);
                    continue;
                }

                var elapsedMs = Stopwatch.GetElapsedTime(decodeStartTick).TotalMilliseconds;
                Volatile.Write(ref _lastDecodeMs, elapsedMs);
                Volatile.Write(ref _hasDecodeSample, 1);

                foreach (var frame in decodedFrames)
                {
                    if (ct.IsCancellationRequested || IsDisposed)
                        break;

                    var stride = frame.Width * 3;
                    if (frame.Width <= 0 || frame.Height <= 0 || frame.PixelData.Length < stride * frame.Height)
                        continue;

                    Volatile.Write(ref _videoWidth, frame.Width);
                    Volatile.Write(ref _videoHeight, frame.Height);
                    Volatile.Write(ref _lastError, null);

                    var decodedAtMs = _clock.ElapsedMilliseconds;
                    Interlocked.Increment(ref _framesDecoded);
                    _decodedFpsWindow.RecordFrame(decodedAtMs);

                    _onDecodedFrame(new DecodedBgr24Frame(
                        _sessionId,
                        packet.Sequence,
                        frame.Width,
                        frame.Height,
                        stride,
                        frame.PixelData,
                        packet.ReceivedTimestampMs,
                        decodedAtMs));
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal teardown.
        }
    }

    private async Task RunDiagnosticsPublishLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && !IsDisposed)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500), ct).ConfigureAwait(false);
                EmitDiagnostics();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal teardown.
        }
    }

    private void OnLocalIceCandidate(RTCIceCandidate candidate)
    {
        if (IsDisposed || _sessionCts.IsCancellationRequested)
            return;

        var line = WebRtcIceDiagnostics.NormaliseCandidateLine(
            !string.IsNullOrWhiteSpace(candidate.candidate) ? candidate.candidate : candidate.ToString());

        if (!TurnRelayConfiguration.IsCandidateAllowed(line, _icePolicy))
            return;

        var dto = new IceCandidateDto(
            _sessionId,
            line,
            string.IsNullOrWhiteSpace(candidate.sdpMid) ? "0" : candidate.sdpMid,
            candidate.sdpMLineIndex,
            candidate.type.ToString().ToLowerInvariant());

        _ = Task.Run(async () =>
        {
            try
            {
                if (!IsDisposed && !_sessionCts.IsCancellationRequested)
                    await _sendIceCandidateAsync(dto, _sessionCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Ignore cancellation during teardown.
            }
            catch
            {
                // Ignore transient trickle failures during disconnect.
            }
        });
    }

    private void OnIceConnectionStateChanged(RTCIceConnectionState state)
    {
        if (IsDisposed)
            return;

        RefreshObservedCandidatePair();
        EmitDiagnostics();
        IceConnectionStateChanged?.Invoke(state.ToString().ToLowerInvariant());
    }

    private void OnConnectionStateChanged(RTCPeerConnectionState state)
    {
        if (IsDisposed)
            return;

        RefreshObservedCandidatePair();
        EmitDiagnostics();
        PeerConnectionStateChanged?.Invoke(state.ToString().ToLowerInvariant());
    }

    private void OnRtcpReceiveReport(IPEndPoint _, SDPMediaTypesEnum mediaType, RTCPCompoundPacket packet)
    {
        if (IsDisposed || mediaType != SDPMediaTypesEnum.video)
            return;

        var observed = WebRtcIceDiagnostics.ExtractRtcpMetrics(packet, DateTime.UtcNow);
        if (observed.RttMs is null && observed.PacketLossPercent is null)
            return;

        lock (_telemetrySync)
        {
            if (observed.RttMs is double rttMs)
                _latestRttMs = rttMs;

            if (observed.PacketLossPercent is double lossPct)
                _latestLossPercent = lossPct;
        }
    }

    private bool RefreshObservedCandidatePair()
    {
        var pair = WebRtcIceDiagnostics.TryObserveSelectedCandidatePair(_peerConnection);
        if (pair is null)
            return false;

        var previous = Volatile.Read(ref _lastObservedPair);
        if (Equals(previous, pair))
            return false;

        Volatile.Write(ref _lastObservedPair, pair);
        return true;
    }

    private void EmitDiagnostics()
    {
        if (!IsDisposed)
            _onDiagnosticsUpdated?.Invoke(GetDiagnosticsSnapshot());
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        _peerConnection.onicecandidate -= OnLocalIceCandidate;
        _peerConnection.oniceconnectionstatechange -= OnIceConnectionStateChanged;
        _peerConnection.onconnectionstatechange -= OnConnectionStateChanged;
        _peerConnection.OnVideoFrameReceived -= OnRtpVideoFrameReceived;
        _peerConnection.OnRtpPacketReceived -= OnRtpPacketReceived;
        _peerConnection.OnReceiveReport -= OnRtcpReceiveReport;

        _encodedPacketChannel.Writer.TryComplete();
        _encodedAudioChannel?.Writer.TryComplete();
        _audioJitterBuffer?.Clear();
        await _sessionCts.CancelAsync().ConfigureAwait(false);

        var workers = new[] { _decodeTask, _diagnosticsTask, _audioTask }.Where(t => t is not null).Cast<Task>().ToArray();
        if (workers.Length > 0)
            await Task.WhenAny(Task.WhenAll(workers), Task.Delay(TimeSpan.FromSeconds(2))).ConfigureAwait(false);

        try
        {
            if (!_peerConnection.IsClosed)
                _peerConnection.Close("Controller session ended");
        }
        catch
        {
            // Ignore teardown close errors.
        }

        if (_audioPlaybackSink is not null)
        {
            try { await _audioPlaybackSink.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        _audioCodec?.Dispose();
        _peerConnection.Dispose();
        _decoder.Dispose();
        _sessionCts.Dispose();
    }
}
