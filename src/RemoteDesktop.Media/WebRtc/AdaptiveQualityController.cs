using RemoteDesktop.Contracts.Signalling;

namespace RemoteDesktop.Media.WebRtc;

public sealed record AdaptiveTelemetrySnapshot(
    double? EncodeDurationMs,
    double? DecodeDurationMs,
    double? RttMs,
    double? PacketLossPercent,
    double? RenderedFps,
    long DroppedFramesDelta,
    int QueueDepth,
    bool IsConnected,
    string? SelectedCandidateType = null);

public sealed record AdaptiveQualityDecision(
    int TargetWidth,
    int TargetHeight,
    int TargetFps,
    int TargetBitrateKbps,
    int QuantizerIndex,
    bool Changed,
    bool ResolutionChanged,
    bool ForceKeyFrame,
    string Reason,
    double? SmoothedEncodeMs,
    double? SmoothedDecodeMs,
    double? SmoothedRttMs,
    double? SmoothedPacketLossPercent);

/// <summary>
/// Coordinated Host/Controller adaptive quality controller using smoothed real telemetry,
/// hysteresis deadbands, and minimum dwell times to adjust bitrate, FPS, VP8 quantizer,
/// and aspect-ratio-preserving even resolution without oscillation.
/// Missing/unavailable metrics are represented explicitly as null and never treated as zero
/// loss or unlimited bandwidth.
/// </summary>
public sealed class AdaptiveQualityController
{
    private const double EwmaAlpha = 0.35;
    private const int DefaultConservativeWidth = 1280;
    private const int DefaultConservativeHeight = 720;
    private const int DefaultConservativeFps = 15;
    private const int DefaultConservativeBitrateKbps = 1500;

    private readonly object _sync = new();
    private readonly MediaQualityConfigDto _config;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly TimeSpan _downgradeDwell;
    private readonly TimeSpan _upgradeDwell;
    private readonly TimeSpan _resolutionDwell;

    private readonly int _minWidth;
    private readonly int _maxWidth;
    private readonly int _minHeight;
    private readonly int _maxHeight;
    private readonly int _minFps;
    private readonly int _maxFps;
    private readonly int _minBitrateKbps;
    private readonly int _maxBitrateKbps;

    private readonly List<(int Width, int Height)> _resolutionLadder = [];
    private int _sourceWidth;
    private int _sourceHeight;
    private int _currentRungIndex;
    private int _currentFps;
    private int _currentBitrateKbps;
    private int _currentQuantizerIndex;
    private bool _pendingKeyFrame;
    private string _lastReason = "InitialConservativeProfile";

    private double? _smoothedEncodeMs;
    private double? _smoothedDecodeMs;
    private double? _smoothedRttMs;
    private double? _smoothedLossPct;

    private DateTimeOffset _lastAdjustmentUtc;
    private DateTimeOffset _lastResolutionChangeUtc;
    private DateTimeOffset? _degradeConditionSinceUtc;
    private DateTimeOffset? _upgradeConditionSinceUtc;

    public AdaptiveQualityController(
        MediaQualityConfigDto config,
        int sourceWidth = DefaultConservativeWidth,
        int sourceHeight = DefaultConservativeHeight,
        Func<DateTimeOffset>? utcNow = null,
        TimeSpan? downgradeDwell = null,
        TimeSpan? upgradeDwell = null,
        TimeSpan? resolutionDwell = null)
    {
        ArgumentNullException.ThrowIfNull(config);

        _config = config;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _downgradeDwell = downgradeDwell ?? TimeSpan.FromSeconds(2);
        _upgradeDwell = upgradeDwell ?? TimeSpan.FromSeconds(6);
        _resolutionDwell = resolutionDwell ?? TimeSpan.FromSeconds(8);

        _maxWidth = MakeEven(Math.Clamp(config.MaxWidth, 320, 7680));
        _maxHeight = MakeEven(Math.Clamp(config.MaxHeight, 240, 4320));
        _minWidth = MakeEven(Math.Min(_maxWidth, 320));
        _minHeight = MakeEven(Math.Min(_maxHeight, 240));
        _minFps = Math.Clamp(config.MinFps, 1, 60);
        _maxFps = Math.Clamp(config.TargetFps, _minFps, 60);
        _minBitrateKbps = Math.Clamp(config.MinBitrateKbps, 150, 20_000);
        _maxBitrateKbps = Math.Clamp(config.MaxBitrateKbps, _minBitrateKbps, 50_000);

        _sourceWidth = Math.Max(2, sourceWidth);
        _sourceHeight = Math.Max(2, sourceHeight);
        RebuildResolutionLadder(_sourceWidth, _sourceHeight, resetToDefaultRung: true);

        _currentFps = _maxFps <= DefaultConservativeFps
            ? _maxFps
            : Math.Clamp(DefaultConservativeFps, _minFps, _maxFps);

        _currentBitrateKbps = Math.Clamp(DefaultConservativeBitrateKbps, _minBitrateKbps, _maxBitrateKbps);
        _currentQuantizerIndex = ComputeQuantizerIndex(_currentBitrateKbps, _minBitrateKbps, _maxBitrateKbps);

        var now = _utcNow();
        _lastAdjustmentUtc = now;
        _lastResolutionChangeUtc = now;
    }

    public AdaptiveQualityDecision CurrentDecision
    {
        get
        {
            lock (_sync)
            {
                var dims = _resolutionLadder[_currentRungIndex];
                return new AdaptiveQualityDecision(
                    dims.Width,
                    dims.Height,
                    _currentFps,
                    _currentBitrateKbps,
                    _currentQuantizerIndex,
                    Changed: false,
                    ResolutionChanged: false,
                    ForceKeyFrame: _pendingKeyFrame,
                    Reason: _lastReason,
                    SmoothedEncodeMs: _smoothedEncodeMs,
                    SmoothedDecodeMs: _smoothedDecodeMs,
                    SmoothedRttMs: _smoothedRttMs,
                    SmoothedPacketLossPercent: _smoothedLossPct);
            }
        }
    }

    public void UpdateSourceDimensions(int sourceWidth, int sourceHeight)
    {
        if (sourceWidth <= 1 || sourceHeight <= 1)
            return;

        lock (_sync)
        {
            if (sourceWidth == _sourceWidth && sourceHeight == _sourceHeight)
                return;

            var currentFraction = _resolutionLadder.Count > 1
                ? (double)_currentRungIndex / (_resolutionLadder.Count - 1)
                : 1.0;

            _sourceWidth = sourceWidth;
            _sourceHeight = sourceHeight;
            RebuildResolutionLadder(sourceWidth, sourceHeight, resetToDefaultRung: false);

            var mappedIndex = (int)Math.Round(currentFraction * (_resolutionLadder.Count - 1));
            _currentRungIndex = Math.Clamp(mappedIndex, 0, _resolutionLadder.Count - 1);
            _pendingKeyFrame = true;
        }
    }

    public void RequestKeyFrameOnRecovery(string reason = "IceOrNetworkRecovery")
    {
        lock (_sync)
        {
            _pendingKeyFrame = true;
            _lastReason = string.IsNullOrWhiteSpace(reason) ? "RecoveryKeyframe" : reason;
        }
    }

    public AdaptiveQualityDecision Evaluate(AdaptiveTelemetrySnapshot telemetry)
    {
        ArgumentNullException.ThrowIfNull(telemetry);

        lock (_sync)
        {
            var now = _utcNow();
            UpdateSmoothedMetric(ref _smoothedEncodeMs, telemetry.EncodeDurationMs);
            UpdateSmoothedMetric(ref _smoothedDecodeMs, telemetry.DecodeDurationMs);
            UpdateSmoothedMetric(ref _smoothedRttMs, telemetry.RttMs);
            UpdateSmoothedMetric(ref _smoothedLossPct, telemetry.PacketLossPercent);

            var forceKeyFrame = _pendingKeyFrame;
            _pendingKeyFrame = false;

            if (!_config.EnableAdaptation)
            {
                var fixedDims = _resolutionLadder[_currentRungIndex];
                _lastReason = "AdaptationDisabled";
                return new AdaptiveQualityDecision(
                    fixedDims.Width,
                    fixedDims.Height,
                    _currentFps,
                    _currentBitrateKbps,
                    _currentQuantizerIndex,
                    Changed: false,
                    ResolutionChanged: false,
                    ForceKeyFrame: forceKeyFrame,
                    Reason: _lastReason,
                    SmoothedEncodeMs: _smoothedEncodeMs,
                    SmoothedDecodeMs: _smoothedDecodeMs,
                    SmoothedRttMs: _smoothedRttMs,
                    SmoothedPacketLossPercent: _smoothedLossPct);
            }

            if (!telemetry.IsConnected)
            {
                _degradeConditionSinceUtc = null;
                _upgradeConditionSinceUtc = null;
                var pausedDims = _resolutionLadder[_currentRungIndex];
                _lastReason = "AwaitingConnectedPeer";
                return new AdaptiveQualityDecision(
                    pausedDims.Width,
                    pausedDims.Height,
                    _currentFps,
                    _currentBitrateKbps,
                    _currentQuantizerIndex,
                    Changed: false,
                    ResolutionChanged: false,
                    ForceKeyFrame: forceKeyFrame,
                    Reason: _lastReason,
                    SmoothedEncodeMs: _smoothedEncodeMs,
                    SmoothedDecodeMs: _smoothedDecodeMs,
                    SmoothedRttMs: _smoothedRttMs,
                    SmoothedPacketLossPercent: _smoothedLossPct);
            }

            var frameBudgetMs = 1000.0 / Math.Max(1, _currentFps);
            var degradeReasons = CollectDegradeReasons(telemetry, frameBudgetMs);

            if (degradeReasons.Count > 0)
            {
                _upgradeConditionSinceUtc = null;
                _degradeConditionSinceUtc ??= now;

                if (now - _degradeConditionSinceUtc.Value >= _downgradeDwell
                    && now - _lastAdjustmentUtc >= _downgradeDwell)
                {
                    return ApplyDowngrade(now, string.Join("+", degradeReasons), forceKeyFrame);
                }

                var holdingDims = _resolutionLadder[_currentRungIndex];
                return new AdaptiveQualityDecision(
                    holdingDims.Width,
                    holdingDims.Height,
                    _currentFps,
                    _currentBitrateKbps,
                    _currentQuantizerIndex,
                    Changed: false,
                    ResolutionChanged: false,
                    ForceKeyFrame: forceKeyFrame,
                    Reason: $"HysteresisHoldDegrade({string.Join("+", degradeReasons)})",
                    SmoothedEncodeMs: _smoothedEncodeMs,
                    SmoothedDecodeMs: _smoothedDecodeMs,
                    SmoothedRttMs: _smoothedRttMs,
                    SmoothedPacketLossPercent: _smoothedLossPct);
            }

            _degradeConditionSinceUtc = null;

            if (IsHealthyForUpgrade(telemetry, frameBudgetMs) && CanUpgradeFurther())
            {
                _upgradeConditionSinceUtc ??= now;
                if (now - _upgradeConditionSinceUtc.Value >= _upgradeDwell
                    && now - _lastAdjustmentUtc >= _upgradeDwell)
                {
                    return ApplyUpgrade(now, forceKeyFrame);
                }
            }
            else
            {
                _upgradeConditionSinceUtc = null;
            }

            var dims = _resolutionLadder[_currentRungIndex];
            return new AdaptiveQualityDecision(
                dims.Width,
                dims.Height,
                _currentFps,
                _currentBitrateKbps,
                _currentQuantizerIndex,
                Changed: false,
                ResolutionChanged: false,
                ForceKeyFrame: forceKeyFrame,
                Reason: "SteadyState",
                SmoothedEncodeMs: _smoothedEncodeMs,
                SmoothedDecodeMs: _smoothedDecodeMs,
                SmoothedRttMs: _smoothedRttMs,
                SmoothedPacketLossPercent: _smoothedLossPct);
        }
    }

    private List<string> CollectDegradeReasons(AdaptiveTelemetrySnapshot telemetry, double frameBudgetMs)
    {
        var reasons = new List<string>(4);

        if (_smoothedEncodeMs is double encMs && encMs > frameBudgetMs * 0.85)
            reasons.Add($"HighEncodeMs({encMs:F1})");

        if (_smoothedDecodeMs is double decMs && decMs > frameBudgetMs * 0.85)
            reasons.Add($"HighDecodeMs({decMs:F1})");

        if (_smoothedLossPct is double lossPct && lossPct >= 3.0)
            reasons.Add($"PacketLoss({lossPct:F1}%)");

        if (_smoothedRttMs is double rttMs && rttMs >= 250.0)
            reasons.Add($"HighRtt({rttMs:F0}ms)");

        if (telemetry.DroppedFramesDelta >= 3)
            reasons.Add($"DroppedFrames({telemetry.DroppedFramesDelta})");

        if (telemetry.QueueDepth > 1)
            reasons.Add($"QueuePressure({telemetry.QueueDepth})");

        if (telemetry.RenderedFps is double rendFps
            && double.IsFinite(rendFps)
            && rendFps >= 0
            && rendFps < _currentFps * 0.55)
        {
            reasons.Add($"LowRenderedFps({rendFps:F1})");
        }

        return reasons;
    }

    private bool IsHealthyForUpgrade(AdaptiveTelemetrySnapshot telemetry, double frameBudgetMs)
    {
        if (telemetry.DroppedFramesDelta > 0 || telemetry.QueueDepth > 1)
            return false;

        if (_smoothedEncodeMs is double encMs && encMs > frameBudgetMs * 0.55)
            return false;

        if (_smoothedDecodeMs is double decMs && decMs > frameBudgetMs * 0.55)
            return false;

        if (_smoothedLossPct is double lossPct && lossPct >= 0.8)
            return false;

        if (_smoothedRttMs is double rttMs && rttMs >= 120.0)
            return false;

        if (telemetry.RenderedFps is double rendFps
            && double.IsFinite(rendFps)
            && rendFps > 0
            && rendFps < _currentFps * 0.85)
        {
            return false;
        }

        // Require at least one genuine active signal so absent telemetry is never treated as unlimited headroom.
        return _smoothedEncodeMs.HasValue
            || _smoothedDecodeMs.HasValue
            || _smoothedRttMs.HasValue
            || _smoothedLossPct.HasValue
            || telemetry.RenderedFps.HasValue;
    }

    private bool CanUpgradeFurther()
    {
        return _currentBitrateKbps < _maxBitrateKbps
            || _currentFps < _maxFps
            || _currentRungIndex < _resolutionLadder.Count - 1;
    }

    private AdaptiveQualityDecision ApplyDowngrade(DateTimeOffset now, string reason, bool forceKeyFrame)
    {
        var previousWidth = _resolutionLadder[_currentRungIndex].Width;
        var previousHeight = _resolutionLadder[_currentRungIndex].Height;
        var previousFps = _currentFps;
        var previousBitrate = _currentBitrateKbps;

        // 1. Reduce bitrate first in ~25% steps.
        if (_currentBitrateKbps > _minBitrateKbps)
        {
            var reduced = (int)Math.Round(_currentBitrateKbps * 0.75);
            _currentBitrateKbps = Math.Max(_minBitrateKbps, Math.Min(_currentBitrateKbps - 50, reduced));
        }

        // 2. Step down FPS when already below midpoint bitrate or under processing/drop pressure.
        var bitrateMidpoint = _minBitrateKbps + ((_maxBitrateKbps - _minBitrateKbps) / 2);
        if (_currentFps > _minFps && (_currentBitrateKbps <= bitrateMidpoint || _smoothedEncodeMs > 45 || _smoothedDecodeMs > 45))
        {
            _currentFps = Math.Max(_minFps, _currentFps - Math.Max(2, (_currentFps - _minFps + 2) / 3));
        }

        // 3. Step down resolution only after resolution dwell time has elapsed.
        var resolutionChanged = false;
        if (_currentRungIndex > 0
            && now - _lastResolutionChangeUtc >= _resolutionDwell
            && (_currentBitrateKbps <= _minBitrateKbps + ((_maxBitrateKbps - _minBitrateKbps) / 3)
                || _currentFps <= _minFps + 3))
        {
            _currentRungIndex--;
            _lastResolutionChangeUtc = now;
            resolutionChanged = true;
            forceKeyFrame = true;
        }

        _currentQuantizerIndex = ComputeQuantizerIndex(_currentBitrateKbps, _minBitrateKbps, _maxBitrateKbps);
        _lastAdjustmentUtc = now;
        _degradeConditionSinceUtc = now;

        var newDims = _resolutionLadder[_currentRungIndex];
        var changed = resolutionChanged
            || newDims.Width != previousWidth
            || newDims.Height != previousHeight
            || _currentFps != previousFps
            || _currentBitrateKbps != previousBitrate;

        _lastReason = changed ? $"Degrade:{reason}" : $"AtFloor:{reason}";

        return new AdaptiveQualityDecision(
            newDims.Width,
            newDims.Height,
            _currentFps,
            _currentBitrateKbps,
            _currentQuantizerIndex,
            Changed: changed,
            ResolutionChanged: resolutionChanged,
            ForceKeyFrame: forceKeyFrame,
            Reason: _lastReason,
            SmoothedEncodeMs: _smoothedEncodeMs,
            SmoothedDecodeMs: _smoothedDecodeMs,
            SmoothedRttMs: _smoothedRttMs,
            SmoothedPacketLossPercent: _smoothedLossPct);
    }

    private AdaptiveQualityDecision ApplyUpgrade(DateTimeOffset now, bool forceKeyFrame)
    {
        var previousFps = _currentFps;
        var previousBitrate = _currentBitrateKbps;
        var resolutionChanged = false;

        // Avoid upgrading resolution above conservative 1280x720 unless all transport signals that are present are healthy
        // AND we have already recovered bitrate and FPS.
        if (_currentRungIndex < _resolutionLadder.Count - 1
            && _currentBitrateKbps >= Math.Min(_maxBitrateKbps, DefaultConservativeBitrateKbps)
            && _currentFps >= Math.Min(_maxFps, DefaultConservativeFps)
            && now - _lastResolutionChangeUtc >= _resolutionDwell)
        {
            var nextDims = _resolutionLadder[_currentRungIndex + 1];
            var withinConservativeCeiling = nextDims.Width <= DefaultConservativeWidth && nextDims.Height <= DefaultConservativeHeight;
            var verifiedLossAndRttHealthy = (!_smoothedLossPct.HasValue || _smoothedLossPct.Value < 0.5)
                && (!_smoothedRttMs.HasValue || _smoothedRttMs.Value < 80.0);

            if (withinConservativeCeiling || (verifiedLossAndRttHealthy && _smoothedEncodeMs is < 25.0))
            {
                _currentRungIndex++;
                _lastResolutionChangeUtc = now;
                resolutionChanged = true;
                forceKeyFrame = true;
            }
        }

        if (_currentFps < _maxFps)
        {
            _currentFps = Math.Min(_maxFps, _currentFps + Math.Max(2, (_maxFps - _currentFps + 2) / 3));
        }

        if (_currentBitrateKbps < _maxBitrateKbps)
        {
            var increased = (int)Math.Round(_currentBitrateKbps * 1.20);
            _currentBitrateKbps = Math.Min(_maxBitrateKbps, Math.Max(_currentBitrateKbps + 100, increased));
        }

        _currentQuantizerIndex = ComputeQuantizerIndex(_currentBitrateKbps, _minBitrateKbps, _maxBitrateKbps);
        _lastAdjustmentUtc = now;
        _upgradeConditionSinceUtc = now;

        var newDims = _resolutionLadder[_currentRungIndex];
        var changed = resolutionChanged || _currentFps != previousFps || _currentBitrateKbps != previousBitrate;
        _lastReason = changed ? "Recover:HealthyTelemetry" : "AtCeiling:HealthyTelemetry";

        return new AdaptiveQualityDecision(
            newDims.Width,
            newDims.Height,
            _currentFps,
            _currentBitrateKbps,
            _currentQuantizerIndex,
            Changed: changed,
            ResolutionChanged: resolutionChanged,
            ForceKeyFrame: forceKeyFrame,
            Reason: _lastReason,
            SmoothedEncodeMs: _smoothedEncodeMs,
            SmoothedDecodeMs: _smoothedDecodeMs,
            SmoothedRttMs: _smoothedRttMs,
            SmoothedPacketLossPercent: _smoothedLossPct);
    }

    private void RebuildResolutionLadder(int sourceWidth, int sourceHeight, bool resetToDefaultRung)
    {
        _resolutionLadder.Clear();
        double[] scales = [0.50, 0.75, 1.00];

        var top = ComputeEvenScaledDimensions(sourceWidth, sourceHeight, _maxWidth, _maxHeight, _minWidth, _minHeight);
        foreach (var scale in scales)
        {
            var scaledMaxW = MakeEven(Math.Clamp((int)Math.Round(top.Width * scale), _minWidth, _maxWidth));
            var scaledMaxH = MakeEven(Math.Clamp((int)Math.Round(top.Height * scale), _minHeight, _maxHeight));
            var candidate = ComputeEvenScaledDimensions(sourceWidth, sourceHeight, scaledMaxW, scaledMaxH, _minWidth, _minHeight);
            if (_resolutionLadder.All(existing => existing.Width != candidate.Width || existing.Height != candidate.Height))
                _resolutionLadder.Add(candidate);
        }

        if (_maxWidth >= DefaultConservativeWidth && _maxHeight >= DefaultConservativeHeight)
        {
            var conservativeRung = ComputeEvenScaledDimensions(
                sourceWidth,
                sourceHeight,
                DefaultConservativeWidth,
                DefaultConservativeHeight,
                _minWidth,
                _minHeight);
            if (_resolutionLadder.All(existing => existing.Width != conservativeRung.Width || existing.Height != conservativeRung.Height))
                _resolutionLadder.Add(conservativeRung);
        }

        if (_resolutionLadder.Count == 0)
            _resolutionLadder.Add(top);

        _resolutionLadder.Sort((a, b) => (a.Width * a.Height).CompareTo(b.Width * b.Height));

        if (resetToDefaultRung)
        {
            var conservativeIndex = -1;
            for (var i = 0; i < _resolutionLadder.Count; i++)
            {
                if (_resolutionLadder[i].Width <= DefaultConservativeWidth && _resolutionLadder[i].Height <= DefaultConservativeHeight)
                    conservativeIndex = i;
            }

            _currentRungIndex = conservativeIndex >= 0 ? conservativeIndex : 0;
        }
        else
        {
            _currentRungIndex = Math.Clamp(_currentRungIndex, 0, _resolutionLadder.Count - 1);
        }
    }

    public static (int Width, int Height) ComputeEvenScaledDimensions(
        int sourceWidth,
        int sourceHeight,
        int maxWidth,
        int maxHeight,
        int minWidth = 320,
        int minHeight = 240)
    {
        var safeSrcW = Math.Max(2, sourceWidth);
        var safeSrcH = Math.Max(2, sourceHeight);
        var safeMaxW = MakeEven(Math.Max(2, maxWidth));
        var safeMaxH = MakeEven(Math.Max(2, maxHeight));
        var safeMinW = MakeEven(Math.Min(safeMaxW, Math.Max(2, minWidth)));
        var safeMinH = MakeEven(Math.Min(safeMaxH, Math.Max(2, minHeight)));

        var scale = Math.Min((double)safeMaxW / safeSrcW, (double)safeMaxH / safeSrcH);
        if (scale > 1.0)
            scale = 1.0;

        var width = MakeEven((int)Math.Round(safeSrcW * scale));
        var height = MakeEven((int)Math.Round(safeSrcH * scale));

        if (width < safeMinW || height < safeMinH)
        {
            var upScale = Math.Max((double)safeMinW / safeSrcW, (double)safeMinH / safeSrcH);
            upScale = Math.Min(upScale, Math.Min((double)safeMaxW / safeSrcW, (double)safeMaxH / safeSrcH));
            width = MakeEven(Math.Clamp((int)Math.Round(safeSrcW * upScale), safeMinW, safeMaxW));
            height = MakeEven(Math.Clamp((int)Math.Round(safeSrcH * upScale), safeMinH, safeMaxH));
        }

        return (Math.Clamp(width, 2, safeMaxW), Math.Clamp(height, 2, safeMaxH));
    }

    public static int ComputeQuantizerIndex(int targetBitrateKbps, int minBitrateKbps, int maxBitrateKbps)
    {
        if (maxBitrateKbps <= minBitrateKbps)
            return 28;

        var normalized = Math.Clamp((double)(targetBitrateKbps - minBitrateKbps) / (maxBitrateKbps - minBitrateKbps), 0.0, 1.0);
        // Higher bitrate => finer detail (lower VP8 quantizer); lower bitrate => coarser quantizer (up to 48).
        return Math.Clamp((int)Math.Round(48.0 - (normalized * 36.0)), 4, 63);
    }

    private static int MakeEven(int value)
    {
        var clamped = Math.Max(2, value);
        return clamped % 2 == 0 ? clamped : clamped - 1;
    }

    private static void UpdateSmoothedMetric(ref double? target, double? sample)
    {
        if (sample is not double value || !double.IsFinite(value) || value < 0)
            return;

        target = target is double existing
            ? (EwmaAlpha * value) + ((1.0 - EwmaAlpha) * existing)
            : value;
    }
}
