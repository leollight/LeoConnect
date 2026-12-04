using System.Diagnostics;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Signalling;

namespace RemoteDesktop.Media;

public enum IceTransportPolicy
{
    RelayOnly = 0,
    All = 1
}

public static class TurnRelayConfiguration
{
    public static bool IsCandidateAllowed(string candidateLine, IceTransportPolicy policy)
    {
        if (string.IsNullOrWhiteSpace(candidateLine))
            return false;

        var tokens = candidateLine.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (var i = 0; i < tokens.Length - 1; i++)
        {
            if (tokens[i].Equals("typ", StringComparison.OrdinalIgnoreCase))
            {
                var candidateType = tokens[i + 1].ToLowerInvariant();
                return policy switch
                {
                    IceTransportPolicy.RelayOnly => candidateType == "relay",
                    IceTransportPolicy.All => candidateType is "host" or "srflx" or "prflx" or "relay",
                    _ => false
                };
            }
        }

        return false;
    }

    public static RelayVerificationResultDto VerifySelectedCandidatePair(
        SelectedCandidatePairDto? pair,
        IceTransportPolicy policy)
    {
        if (pair is null)
            return new RelayVerificationResultDto(false, "Selected ICE candidate pair statistics were not provided.");

        if (!pair.PairState.Equals("succeeded", StringComparison.OrdinalIgnoreCase))
            return new RelayVerificationResultDto(false, $"Selected ICE candidate pair state '{pair.PairState}' is not succeeded.");

        var local = (pair.LocalCandidateType ?? string.Empty).Trim().ToLowerInvariant();
        var remote = (pair.RemoteCandidateType ?? string.Empty).Trim().ToLowerInvariant();

        if (policy == IceTransportPolicy.RelayOnly)
        {
            if (local != "relay" || remote != "relay")
            {
                return new RelayVerificationResultDto(
                    false,
                    $"Relay-only policy rejected selected pair (local='{pair.LocalCandidateType}', remote='{pair.RemoteCandidateType}').");
            }

            if (string.IsNullOrWhiteSpace(pair.RelayServerAddress))
                return new RelayVerificationResultDto(false, "Relay server address is missing from selected candidate pair report.");

            return new RelayVerificationResultDto(true, $"Verified relay-only candidate pair via {pair.RelayServerAddress} ({pair.TransportProtocol}).");
        }

        if (policy != IceTransportPolicy.All)
            return new RelayVerificationResultDto(false, "Unsupported ICE transport policy.");

        if (local is not ("host" or "srflx" or "prflx" or "relay")
            || remote is not ("host" or "srflx" or "prflx" or "relay"))
        {
            return new RelayVerificationResultDto(
                false,
                $"Unrecognised ICE candidate type in selected pair (local='{pair.LocalCandidateType}', remote='{pair.RemoteCandidateType}').");
        }

        if ((local == "relay" || remote == "relay") && string.IsNullOrWhiteSpace(pair.RelayServerAddress))
            return new RelayVerificationResultDto(false, "Relay server address is missing from TURN-relayed candidate pair report.");

        var transportKind = local == "relay" || remote == "relay"
            ? $"TURN relay ({pair.RelayServerAddress})"
            : local is "srflx" or "prflx" || remote is "srflx" or "prflx"
                ? "STUN/reflexive NAT traversal"
                : "direct peer-to-peer";

        return new RelayVerificationResultDto(true, $"Verified {transportKind} candidate pair (local='{local}', remote='{remote}', {pair.TransportProtocol}).");
    }
}

public sealed record MediaPipelineCapabilities(
    bool CaptureImplemented,
    bool AudioImplemented,
    bool InputInjectionImplemented,
    bool WebRtcMediaEngineImplemented,
    string StatusNote)
{
    public static MediaPipelineCapabilities Current { get; } = new(
#if WINDOWS10_0_19041_0_OR_GREATER
        CaptureImplemented: OperatingSystem.IsWindows(),
        AudioImplemented: OperatingSystem.IsWindows(),
        InputInjectionImplemented: OperatingSystem.IsWindows(),
#else
        CaptureImplemented: false,
        AudioImplemented: false,
        InputInjectionImplemented: false,
#endif
        WebRtcMediaEngineImplemented: true,
        StatusNote: "Windows Graphics Capture, DXGI Desktop Duplication, managed VP8/Opus WebRTC streaming, WASAPI playback audio loopback/render, Win32 SendInput executor, and WPF Controller UI are implemented; external Coturn and interactive hardware verification remain pending.");
}

public sealed record MonitorInfo(
    int Index,
    string DeviceName,
    int Left,
    int Top,
    int Width,
    int Height,
    bool IsPrimary,
    long HandleValue);

public sealed record CaptureOptions(
    int MonitorIndex = 0,
    int TargetFps = 15,
    bool IncludeCursor = true)
{
    public int NormalizedFps => Math.Clamp(TargetFps, 1, 60);
}

public sealed record CaptureDiagnostics(
    string ProviderName,
    int MonitorIndex,
    int Width,
    int Height,
    long CapturedFrames,
    double ActualFps,
    string Status,
    string? LastError,
    bool IsSessionUnavailable);

public sealed record VideoFrame(
    int Width,
    int Height,
    long TimestampMs,
    ReadOnlyMemory<byte> BgraData,
    int Stride = 0,
    int MonitorIndex = 0,
    bool ResolutionChanged = false)
{
    public int EffectiveStride => Stride > 0 ? Stride : Width * 4;
}

public sealed class CaptureSessionUnavailableException : Exception
{
    public CaptureSessionUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

public interface IScreenCapture : IAsyncDisposable
{
    string ProviderName { get; }
    bool IsSupported();
    IReadOnlyList<MonitorInfo> EnumerateMonitors();
    Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken);
    Task InitializeAsync(CaptureOptions options, CancellationToken cancellationToken) =>
        InitializeAsync(options.MonitorIndex, cancellationToken);
    Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken);
    CaptureDiagnostics GetDiagnostics();
}

public sealed class CaptureManager
{
    private readonly IReadOnlyList<IScreenCapture> _providers;

    public CaptureManager(IEnumerable<IScreenCapture> providers) =>
        _providers = providers?.ToList() ?? throw new ArgumentNullException(nameof(providers));

    public static IReadOnlyList<IScreenCapture> CreateDefaultWindowsProviders()
    {
#if WINDOWS10_0_19041_0_OR_GREATER
        if (OperatingSystem.IsWindows())
        {
            return new IScreenCapture[]
            {
                new Windows.WindowsGraphicsCaptureProvider(),
                new Windows.DxgiDesktopDuplicationProvider()
            };
        }
#endif
        return Array.Empty<IScreenCapture>();
    }

    public IReadOnlyList<MonitorInfo> EnumerateMonitors()
    {
        foreach (var provider in _providers)
        {
            if (!provider.IsSupported()) continue;
            var monitors = provider.EnumerateMonitors();
            if (monitors.Count > 0)
                return monitors;
        }
        return Array.Empty<MonitorInfo>();
    }

    public async Task<IScreenCapture> SelectCaptureProviderAsync(int monitorIndex, CancellationToken cancellationToken) =>
        await SelectCaptureProviderAsync(new CaptureOptions(monitorIndex), cancellationToken);

    public async Task<IScreenCapture> SelectCaptureProviderAsync(CaptureOptions options, CancellationToken cancellationToken)
    {
        var errors = new List<string>();
        CaptureSessionUnavailableException? sessionUnavailableEx = null;

        foreach (var provider in _providers)
        {
            if (!provider.IsSupported())
                continue;

            try
            {
                await provider.InitializeAsync(options, cancellationToken);
                return provider;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                await SafeDisposeProviderAsync(provider);
                throw;
            }
            catch (CaptureSessionUnavailableException ex)
            {
                await SafeDisposeProviderAsync(provider);
                sessionUnavailableEx ??= ex;
                errors.Add($"{provider.ProviderName}: {ex.Message}");
            }
            catch (Exception ex)
            {
                await SafeDisposeProviderAsync(provider);
                errors.Add($"{provider.ProviderName}: {ex.Message}");
            }
        }

        if (sessionUnavailableEx is not null)
        {
            throw new CaptureSessionUnavailableException(
                $"Interactive Windows desktop is locked or unavailable ({string.Join(" | ", errors)}).",
                sessionUnavailableEx);
        }

        var detail = errors.Count > 0 ? $" Details: {string.Join(" | ", errors)}" : string.Empty;
        throw new PlatformNotSupportedException($"No screen capture provider is currently available on this host.{detail}");
    }

    private static async Task SafeDisposeProviderAsync(IScreenCapture provider)
    {
        try
        {
            await provider.DisposeAsync();
        }
        catch
        {
            // Ignore cleanup errors on failed initialization.
        }
    }

    public async Task RunCaptureLoopAsync(
        CaptureOptions options,
        Func<VideoFrame, CaptureDiagnostics, CancellationToken, Task> onFrame,
        Action<CaptureDiagnostics>? onDiagnostics,
        CancellationToken cancellationToken)
    {
        var minIntervalMs = 1000.0 / options.NormalizedFps;
        var sw = Stopwatch.StartNew();
        long fpsWindowFrames = 0;
        var fpsWindowStart = sw.ElapsedMilliseconds;
        double measuredFps = 0;

        while (!cancellationToken.IsCancellationRequested)
        {
            IScreenCapture? active = null;
            try
            {
                active = await SelectCaptureProviderAsync(options, cancellationToken);
                onDiagnostics?.Invoke(active.GetDiagnostics());

                while (!cancellationToken.IsCancellationRequested)
                {
                    var frameStartMs = sw.ElapsedMilliseconds;
                    var frame = await active.CaptureNextFrameAsync(cancellationToken);

                    if (frame is not null)
                    {
                        fpsWindowFrames++;
                        var windowElapsed = sw.ElapsedMilliseconds - fpsWindowStart;
                        if (windowElapsed >= 1000)
                        {
                            measuredFps = fpsWindowFrames * 1000.0 / windowElapsed;
                            fpsWindowFrames = 0;
                            fpsWindowStart = sw.ElapsedMilliseconds;
                        }

                        var rawDiag = active.GetDiagnostics();
                        var diag = rawDiag with { ActualFps = Math.Round(measuredFps, 1) };
                        await onFrame(frame, diag, cancellationToken);
                        onDiagnostics?.Invoke(diag);
                    }

                    var elapsed = sw.ElapsedMilliseconds - frameStartMs;
                    var remaining = (int)(minIntervalMs - elapsed);
                    if (remaining > 1)
                    {
                        await Task.Delay(remaining, cancellationToken);
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (CaptureSessionUnavailableException ex)
            {
                onDiagnostics?.Invoke(new CaptureDiagnostics(
                    active?.ProviderName ?? "CaptureManager",
                    options.MonitorIndex,
                    0,
                    0,
                    0,
                    0,
                    "SessionUnavailable",
                    ex.Message,
                    IsSessionUnavailable: true));
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
            catch (Exception ex)
            {
                onDiagnostics?.Invoke(new CaptureDiagnostics(
                    active?.ProviderName ?? "CaptureManager",
                    options.MonitorIndex,
                    0,
                    0,
                    0,
                    0,
                    "Reinitializing",
                    ex.Message,
                    IsSessionUnavailable: false));
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
            finally
            {
                if (active is not null)
                {
                    await active.DisposeAsync();
                }
            }
        }
    }
}

public interface IVideoEncoder : IDisposable
{
    string CodecName { get; }
    bool IsHardwareAccelerated { get; }
    bool IsAvailable();
    ReadOnlyMemory<byte> EncodeFrame(VideoFrame frame, int targetBitrateKbps);
}

public interface IInputInjector
{
    bool IsImplemented { get; }
    void InjectMouseMoveOrClick(int x, int y, DevicePermission grantedPermissions);
    void InjectKeyEvent(ushort virtualKeyCode, bool isKeyUp, DevicePermission grantedPermissions);
}

public sealed class UnimplementedInputInjector : IInputInjector
{
    public bool IsImplemented => false;

    public void InjectMouseMoveOrClick(int x, int y, DevicePermission grantedPermissions)
    {
        if (!InputValidator.IsMouseInputAllowed(grantedPermissions))
            throw new UnauthorizedAccessException("ControlMouse permission is not granted for this session.");

        throw new NotSupportedException("Win32 SendInput mouse injection is not yet implemented in this build.");
    }

    public void InjectKeyEvent(ushort virtualKeyCode, bool isKeyUp, DevicePermission grantedPermissions)
    {
        if (!InputValidator.IsKeyboardInputAllowed(grantedPermissions))
            throw new UnauthorizedAccessException("ControlKeyboard permission is not granted for this session.");

        throw new NotSupportedException("Win32 SendInput keyboard injection is not yet implemented in this build.");
    }
}

public static class InputValidator
{
    public static bool IsMouseInputAllowed(DevicePermission permissions) =>
        permissions.HasFlag(DevicePermission.ControlMouse);

    public static bool IsKeyboardInputAllowed(DevicePermission permissions) =>
        permissions.HasFlag(DevicePermission.ControlKeyboard);
}
