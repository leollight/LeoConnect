using RemoteDesktop.Contracts.Signalling;

namespace RemoteDesktop.Media.WebRtc;

/// <summary>
/// Bounded exponential backoff policy with jitter for transient SignalR, ICE,
/// network-interface, and TURN recovery loops.
/// </summary>
public sealed class ReconnectBackoffPolicy
{
    private readonly Func<double> _jitterSample;

    public ReconnectBackoffPolicy(
        TimeSpan? initialDelay = null,
        TimeSpan? maxDelay = null,
        int maxAttempts = 5,
        double multiplier = 2.0,
        double jitterFactor = 0.2,
        Func<double>? jitterSample = null)
    {
        InitialDelay = initialDelay ?? TimeSpan.FromSeconds(1);
        MaxDelay = maxDelay ?? TimeSpan.FromSeconds(30);
        if (InitialDelay <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(initialDelay));
        if (MaxDelay < InitialDelay)
            throw new ArgumentOutOfRangeException(nameof(maxDelay));
        if (maxAttempts <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxAttempts));
        if (multiplier < 1.0)
            throw new ArgumentOutOfRangeException(nameof(multiplier));
        if (jitterFactor is < 0 or > 1.0)
            throw new ArgumentOutOfRangeException(nameof(jitterFactor));

        MaxAttempts = maxAttempts;
        Multiplier = multiplier;
        JitterFactor = jitterFactor;
        _jitterSample = jitterSample ?? (() => Random.Shared.NextDouble());
    }

    public TimeSpan InitialDelay { get; }
    public TimeSpan MaxDelay { get; }
    public int MaxAttempts { get; }
    public double Multiplier { get; }
    public double JitterFactor { get; }

    public bool TryGetNextDelay(int failedAttemptCount, out TimeSpan delay)
    {
        if (failedAttemptCount < 0)
            throw new ArgumentOutOfRangeException(nameof(failedAttemptCount));

        if (failedAttemptCount >= MaxAttempts)
        {
            delay = TimeSpan.Zero;
            return false;
        }

        var rawMs = InitialDelay.TotalMilliseconds * Math.Pow(Multiplier, failedAttemptCount);
        var boundedMs = Math.Min(MaxDelay.TotalMilliseconds, rawMs);
        var sample = Math.Clamp(_jitterSample(), 0.0, 1.0);
        var jitterMultiplier = 1.0 + (((sample * 2.0) - 1.0) * JitterFactor);
        var finalMs = Math.Clamp(boundedMs * jitterMultiplier, 1.0, MaxDelay.TotalMilliseconds);
        delay = TimeSpan.FromMilliseconds(finalMs);
        return true;
    }

    /// <summary>
    /// Ensures recovery never silently weakens a RelayOnly security policy to direct/host ICE candidates.
    /// </summary>
    public static IceTransportPolicy EnforcePolicyOnRecovery(IceTransportPolicy configuredPolicy) =>
        configuredPolicy;
}
