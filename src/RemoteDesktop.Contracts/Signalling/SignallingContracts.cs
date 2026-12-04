namespace RemoteDesktop.Contracts.Signalling;

public sealed record OfferDto(Guid SessionId, string Sdp);

public sealed record AnswerDto(Guid SessionId, string Sdp);

public sealed record IceCandidateDto(
    Guid SessionId,
    string Candidate,
    string SdpMid,
    int SdpMLineIndex,
    string CandidateType);

public sealed record SelectedCandidatePairDto(
    Guid SessionId,
    string LocalCandidateType,
    string RemoteCandidateType,
    string TransportProtocol,
    string RelayServerAddress,
    string PairState);

public sealed record RelayVerificationResultDto(
    bool IsRelayVerified,
    string Reason);

public sealed record SignallingMessage(
    Guid SessionId,
    string MessageType,
    string Payload,
    DateTimeOffset SentAt);

public sealed record CaptureFramePreviewDto(
    Guid SessionId,
    int MonitorIndex,
    int Width,
    int Height,
    string ProviderName,
    long FrameNumber,
    string JpegBase64,
    DateTimeOffset CapturedAtUtc);

public sealed record CaptureDiagnosticsDto(
    Guid SessionId,
    string ProviderName,
    int MonitorIndex,
    int Width,
    int Height,
    long CapturedFrames,
    double ActualFps,
    string Status,
    string? LastError,
    bool IsSessionUnavailable);

public sealed record IceRestartRequestDto(
    Guid SessionId,
    string Reason,
    string? CorrelationId = null);

public sealed record WebRtcNegotiationStateDto(
    Guid SessionId,
    string Phase,
    string IceTransportPolicy,
    string? SelectedCandidateType,
    bool MediaFramesVerified,
    string? Detail,
    DateTimeOffset UpdatedAtUtc);

public sealed record MediaQualityConfigDto(
    int MaxWidth = 1920,
    int MaxHeight = 1080,
    int MinFps = 5,
    int TargetFps = 30,
    int MinBitrateKbps = 500,
    int MaxBitrateKbps = 6000,
    bool EnableAdaptation = true);

public sealed record IceServerConfigDto(
    IReadOnlyList<string> StunUrls,
    IReadOnlyList<string> TurnUrls,
    string? TurnUsername,
    string? TurnCredential,
    DateTimeOffset? ExpiresAt,
    string IceTransportPolicy);

public sealed record ControllerMediaAcknowledgementDto(
    Guid SessionId,
    long FramesReceived,
    long FramesDecoded,
    long FramesRendered,
    long FramesDropped,
    int VideoWidth,
    int VideoHeight,
    double DecodedFps,
    double RenderedFps,
    double EstimatedBitrateKbps,
    string ConnectionState,
    string? SelectedCandidateType,
    bool EndToEndMediaVerified,
    DateTimeOffset ReportedAtUtc,
    double? DecodeProcessingMs = null,
    double? PacketLossPercent = null,
    double? RttMs = null);

public sealed record AdaptiveQualityStatusDto(
    Guid SessionId,
    int TargetWidth,
    int TargetHeight,
    int TargetFps,
    int TargetBitrateKbps,
    int QuantizerIndex,
    string AdaptationReason,
    double? MeasuredEncodeMs,
    double? MeasuredDecodeMs,
    double? MeasuredRttMs,
    double? MeasuredPacketLossPercent,
    int KeyFramesRequested,
    int IceRestartCount,
    bool IsAdaptiveEnabled,
    DateTimeOffset UpdatedAtUtc);
