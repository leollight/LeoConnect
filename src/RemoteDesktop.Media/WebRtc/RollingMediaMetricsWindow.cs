namespace RemoteDesktop.Media.WebRtc;

/// <summary>
/// Bounded sliding-window calculator for frame rate (FPS) and bitrate (kbps) that uses the actual
/// elapsed active duration rather than a fixed window divisor, preventing startup under-reporting
/// and properly resetting across idle gaps.
/// </summary>
public sealed class RollingMediaMetricsWindow
{
    private readonly long _windowMs;
    private readonly long _minMeasurementWindowMs;
    private readonly Queue<(long TimestampMs, int Bytes)> _samples = new();
    private long _totalBytes;
    private long? _activeWindowAnchorMs;

    public RollingMediaMetricsWindow(long windowMs = 2000, long minMeasurementWindowMs = 250)
    {
        if (windowMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(windowMs), "Window duration must be positive.");
        if (minMeasurementWindowMs <= 0 || minMeasurementWindowMs > windowMs)
            throw new ArgumentOutOfRangeException(nameof(minMeasurementWindowMs), "Minimum measurement window must be within (0, windowMs].");

        _windowMs = windowMs;
        _minMeasurementWindowMs = minMeasurementWindowMs;
    }

    public int SampleCount
    {
        get
        {
            lock (_samples)
                return _samples.Count;
        }
    }

    public void RecordFrame(long timestampMs, int byteCount = 0)
    {
        if (byteCount < 0)
            throw new ArgumentOutOfRangeException(nameof(byteCount), "Byte count cannot be negative.");

        lock (_samples)
        {
            PruneLocked(timestampMs);
            _activeWindowAnchorMs ??= timestampMs;
            _samples.Enqueue((timestampMs, byteCount));
            _totalBytes += byteCount;
        }
    }

    public double ComputeFps(long nowMs)
    {
        lock (_samples)
        {
            PruneLocked(nowMs);
            if (_samples.Count == 0)
                return 0.0;

            var elapsedMs = ResolveElapsedMsLocked(nowMs);
            return Math.Round((_samples.Count * 1000.0) / elapsedMs, 1);
        }
    }

    public double ComputeBitrateKbps(long nowMs)
    {
        lock (_samples)
        {
            PruneLocked(nowMs);
            if (_samples.Count == 0 || _totalBytes <= 0)
                return 0.0;

            var elapsedMs = ResolveElapsedMsLocked(nowMs);
            // (bytes * 8 / 1000) / (elapsedMs / 1000) == (bytes * 8) / elapsedMs
            return Math.Round((_totalBytes * 8.0) / elapsedMs, 1);
        }
    }

    private long ResolveElapsedMsLocked(long nowMs)
    {
        var anchor = _activeWindowAnchorMs ?? nowMs;
        var windowStart = Math.Max(anchor, nowMs - _windowMs);
        var rawElapsed = Math.Max(0, nowMs - windowStart);
        return Math.Max(rawElapsed, _minMeasurementWindowMs);
    }

    private void PruneLocked(long nowMs)
    {
        var cutoff = nowMs - _windowMs;
        while (_samples.Count > 0 && _samples.Peek().TimestampMs < cutoff)
        {
            var expired = _samples.Dequeue();
            _totalBytes -= expired.Bytes;
        }

        if (_samples.Count == 0)
        {
            _totalBytes = 0;
            _activeWindowAnchorMs = null;
        }
    }
}
