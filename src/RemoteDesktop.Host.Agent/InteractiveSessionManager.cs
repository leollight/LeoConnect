using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Channels;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Input;
using RemoteDesktop.Media.Windows;
using RemoteDesktop.Security;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Host.Agent;

public sealed class InteractiveSessionManager : IAsyncDisposable
{
    public const int MaxPreviewJpegBytes = 120_000;

    private readonly IInputInjector _inputInjector;
    private readonly RemoteInputSessionGuard? _inputGuard;
    private readonly CaptureManager _captureManager;
    private readonly string _pipeName;
    private readonly string? _ipcSecretFilePathOverride;
    private readonly TimeSpan _handshakeTimeout;
    private readonly TimeSpan _readTimeout;
    private readonly TimeSpan _heartbeatInterval;
    private readonly TimeSpan _reconnectDelay;
    private readonly TimeSpan _writeTimeout;
    private readonly SemaphoreSlim _pipeWriteLock = new(1, 1);
    private readonly SemaphoreSlim _captureLifecycleLock = new(1, 1);

    private DevicePermission _activeSessionPermissions = DevicePermission.None;
    private Guid? _activeSessionId;
    private bool _isSessionLocked;
    private long _outboundSeq;
    private CancellationTokenSource? _captureLoopCts;
    private Task? _captureLoopTask;
    private NamedPipeClientStream? _activePipe;
    private string? _activeIpcSecret;
    private int _reconnectAttempts;
    private bool _isConnected;

    public InteractiveSessionManager()
        : this(new RemoteInputSessionGuard(new Win32SendInputExecutor()), new CaptureManager(CaptureManager.CreateDefaultWindowsProviders()))
    {
    }

    public InteractiveSessionManager(
        IWin32InputExecutor inputExecutor,
        CaptureManager captureManager,
        string? pipeName = null,
        string? ipcSecretFilePathOverride = null,
        TimeSpan? handshakeTimeout = null,
        TimeSpan? readTimeout = null,
        TimeSpan? heartbeatInterval = null,
        TimeSpan? reconnectDelay = null,
        TimeSpan? writeTimeout = null)
        : this(
            new RemoteInputSessionGuard(inputExecutor),
            captureManager,
            pipeName,
            ipcSecretFilePathOverride,
            handshakeTimeout,
            readTimeout,
            heartbeatInterval,
            reconnectDelay,
            writeTimeout)
    {
    }

    public InteractiveSessionManager(
        IInputInjector inputInjector,
        CaptureManager captureManager,
        string? pipeName = null,
        string? ipcSecretFilePathOverride = null,
        TimeSpan? handshakeTimeout = null,
        TimeSpan? readTimeout = null,
        TimeSpan? heartbeatInterval = null,
        TimeSpan? reconnectDelay = null,
        TimeSpan? writeTimeout = null)
    {
        _inputInjector = inputInjector;
        _inputGuard = inputInjector as RemoteInputSessionGuard;
        _captureManager = captureManager;
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? NamedPipeSecurityHelper.DefaultAgentPipeName : pipeName.Trim();
        _ipcSecretFilePathOverride = ipcSecretFilePathOverride;
        _handshakeTimeout = handshakeTimeout ?? TimeSpan.FromSeconds(10);
        _readTimeout = readTimeout ?? TimeSpan.FromSeconds(45);
        _heartbeatInterval = heartbeatInterval ?? TimeSpan.FromSeconds(10);
        _reconnectDelay = reconnectDelay ?? TimeSpan.FromSeconds(3);
        _writeTimeout = writeTimeout ?? TimeSpan.FromSeconds(5);
    }

    public bool IsIpcConnected => Volatile.Read(ref _isConnected);
    public int ReconnectAttempts => Volatile.Read(ref _reconnectAttempts);
    public RemoteInputSessionGuard? InputSessionGuard => _inputGuard;

    private string? _activeControllerIdentity;
    private string? _activeControllerRole;

    public event Action<string>? StatusChanged;
    public event Action<Guid?, DevicePermission>? ActiveSessionChanged;
    public event Action<VideoFrame, CaptureDiagnostics>? FrameCaptured;
    public event Action<CaptureDiagnostics>? DiagnosticsUpdated;

    public DevicePermission ActiveSessionPermissions => _activeSessionPermissions;
    public Guid? ActiveSessionId => _activeSessionId;
    public string? ActiveControllerIdentity => _activeControllerIdentity;
    public string? ActiveControllerRole => _activeControllerRole;
    public bool IsSessionLocked => _isSessionLocked;
    public int SelectedMonitorIndex { get; set; }
    public int TargetFps { get; set; } = 10;

    public IReadOnlyList<MonitorInfo> EnumerateMonitors() => _captureManager.EnumerateMonitors();

    public void ApplyAuthorisedPermissions(Guid sessionId, DevicePermission grantedPermissions)
    {
        _ = ApplyAuthorisedPermissionsAsync(sessionId, grantedPermissions, null, null);
    }

    public Task ApplyAuthorisedPermissionsAsync(Guid sessionId, DevicePermission grantedPermissions) =>
        ApplyAuthorisedPermissionsAsync(sessionId, grantedPermissions, null, null);

    public async Task ApplyAuthorisedPermissionsAsync(
        Guid sessionId,
        DevicePermission grantedPermissions,
        string? controllerIdentity,
        string? controllerRole)
    {
        _activeSessionId = sessionId;
        _activeSessionPermissions = grantedPermissions;
        _activeControllerIdentity = string.IsNullOrWhiteSpace(controllerIdentity) ? null : controllerIdentity.Trim();
        _activeControllerRole = string.IsNullOrWhiteSpace(controllerRole) ? null : controllerRole.Trim();
        _inputGuard?.BeginSession(sessionId, grantedPermissions);
        ActiveSessionChanged?.Invoke(sessionId, grantedPermissions);
        if (grantedPermissions.HasFlag(DevicePermission.ViewScreen))
        {
            await RestartCaptureSessionAsync(sessionId, new CaptureOptions(SelectedMonitorIndex, TargetFps, IncludeCursor: true));
        }
        else
        {
            await StopCaptureSessionAsync();
        }
    }

    public void RevokeActiveSession()
    {
        _ = RevokeActiveSessionAsync();
    }

    public async Task RevokeActiveSessionAsync()
    {
        _activeSessionId = null;
        _activeSessionPermissions = DevicePermission.None;
        _activeControllerIdentity = null;
        _activeControllerRole = null;
        _inputGuard?.RevokeSession("SessionRevoked");
        ActiveSessionChanged?.Invoke(null, DevicePermission.None);
        await StopCaptureSessionAsync();
    }

    public async Task RequestLocalStopAndRevokeAsync(string reason = "Stopped and revoked locally by Host desktop user.")
    {
        var sid = _activeSessionId ?? Guid.Empty;
        _inputGuard?.RevokeSession(reason);
        await TrySendIpcAsync(
            AgentIpcMessageType.LocalSessionStopRequest,
            new LocalSessionStopPayload(sid, reason),
            CancellationToken.None);
        await RevokeActiveSessionAsync();
        StatusChanged?.Invoke(reason);
    }

    public Task StartLocalDiagnosticCaptureAsync(int monitorIndex, int targetFps)
    {
        SelectedMonitorIndex = monitorIndex;
        TargetFps = Math.Clamp(targetFps, 1, 30);
        return RestartCaptureSessionAsync(Guid.Empty, new CaptureOptions(SelectedMonitorIndex, TargetFps, IncludeCursor: true));
    }

    public Task StopLocalDiagnosticCaptureAsync() => StopCaptureSessionAsync();

    public void DispatchMouseInput(int x, int y)
    {
        if (_isSessionLocked)
            throw new InvalidOperationException("Cannot inject input while the Windows interactive session is locked.");

        if (!InputValidator.IsMouseInputAllowed(_activeSessionPermissions))
            throw new UnauthorizedAccessException("ControlMouse permission is not granted.");

        _inputInjector.InjectMouseMoveOrClick(x, y, _activeSessionPermissions);
    }

    private async Task RestartCaptureSessionAsync(Guid sessionId, CaptureOptions options)
    {
        await _captureLifecycleLock.WaitAsync();
        try
        {
            await StopCaptureSessionUnlockedAsync();

            var cts = new CancellationTokenSource();
            _captureLoopCts = cts;
            var ct = cts.Token;

            var frameChannel = Channel.CreateBounded<CaptureFramePreviewPayload>(new BoundedChannelOptions(1)
            {
                SingleWriter = false,
                SingleReader = true,
                FullMode = BoundedChannelFullMode.DropOldest
            });

            var diagnosticsChannel = Channel.CreateBounded<CaptureDiagnosticsPayload>(new BoundedChannelOptions(1)
            {
                SingleWriter = false,
                SingleReader = true,
                FullMode = BoundedChannelFullMode.DropOldest
            });

            var publisherTask = sessionId != Guid.Empty
                ? RunIpcPublisherLoopAsync(frameChannel.Reader, diagnosticsChannel.Reader, ct)
                : Task.CompletedTask;

            var captureTask = Task.Run(async () =>
            {
                long frameNum = 0;
                long lastDiagSentMs = 0;
                string? lastDiagStatus = null;
                int lastDiagW = 0;
                int lastDiagH = 0;
                try
                {
                    await _captureManager.RunCaptureLoopAsync(
                        options,
                        (frame, diag, token) =>
                        {
                            token.ThrowIfCancellationRequested();
                            frameNum++;
                            FrameCaptured?.Invoke(frame, diag);

                            if (sessionId != Guid.Empty
                                && !_isSessionLocked
                                && _activeSessionId == sessionId
                                && _activeSessionPermissions.HasFlag(DevicePermission.ViewScreen)
                                && _activePipe?.IsConnected == true)
                            {
                                var jpegBytes = EncodeBoundedPreviewJpeg(frame, MaxPreviewJpegBytes);
                                if (jpegBytes.Length > 0 && jpegBytes.Length <= MaxPreviewJpegBytes)
                                {
                                    frameChannel.Writer.TryWrite(new CaptureFramePreviewPayload(
                                        sessionId,
                                        frame.MonitorIndex,
                                        frame.Width,
                                        frame.Height,
                                        diag.ProviderName,
                                        frameNum,
                                        Convert.ToBase64String(jpegBytes),
                                        DateTimeOffset.UtcNow));
                                }
                            }

                            return Task.CompletedTask;
                        },
                        diag =>
                        {
                            DiagnosticsUpdated?.Invoke(diag);
                            if (sessionId == Guid.Empty || _activeSessionId != sessionId || _activePipe?.IsConnected != true)
                                return;

                            var nowMs = Environment.TickCount64;
                            var stateChanged = !string.Equals(diag.Status, lastDiagStatus, StringComparison.Ordinal)
                                || diag.Width != lastDiagW
                                || diag.Height != lastDiagH;
                            if (stateChanged || nowMs - lastDiagSentMs >= 1000)
                            {
                                lastDiagSentMs = nowMs;
                                lastDiagStatus = diag.Status;
                                lastDiagW = diag.Width;
                                lastDiagH = diag.Height;
                                diagnosticsChannel.Writer.TryWrite(new CaptureDiagnosticsPayload(
                                    sessionId,
                                    diag.ProviderName,
                                    diag.MonitorIndex,
                                    diag.Width,
                                    diag.Height,
                                    diag.CapturedFrames,
                                    diag.ActualFps,
                                    diag.Status,
                                    diag.LastError,
                                    diag.IsSessionUnavailable));
                            }
                        },
                        ct);
                }
                finally
                {
                    frameChannel.Writer.TryComplete();
                    diagnosticsChannel.Writer.TryComplete();
                }
            }, CancellationToken.None);

            _captureLoopTask = Task.WhenAll(captureTask, publisherTask);
        }
        finally
        {
            _captureLifecycleLock.Release();
        }
    }

    private async Task RunIpcPublisherLoopAsync(
        ChannelReader<CaptureFramePreviewPayload> frameReader,
        ChannelReader<CaptureDiagnosticsPayload> diagnosticsReader,
        CancellationToken ct)
    {
        var framePump = Task.Run(async () =>
        {
            await foreach (var payload in frameReader.ReadAllAsync(ct))
            {
                if (_activeSessionId != payload.SessionId || _isSessionLocked)
                    continue;

                await TrySendIpcAsync(AgentIpcMessageType.CaptureFramePreview, payload, ct);
            }
        }, CancellationToken.None);

        var diagPump = Task.Run(async () =>
        {
            await foreach (var diag in diagnosticsReader.ReadAllAsync(ct))
            {
                if (_activeSessionId != diag.SessionId)
                    continue;

                await TrySendIpcAsync(AgentIpcMessageType.CaptureDiagnostics, diag, ct);
            }
        }, CancellationToken.None);

        await Task.WhenAll(framePump, diagPump)
            .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    private async Task StopCaptureSessionAsync()
    {
        await _captureLifecycleLock.WaitAsync();
        try
        {
            await StopCaptureSessionUnlockedAsync();
        }
        finally
        {
            _captureLifecycleLock.Release();
        }
    }

    private async Task StopCaptureSessionUnlockedAsync()
    {
        var cts = _captureLoopCts;
        var runningTask = _captureLoopTask;
        _captureLoopCts = null;
        _captureLoopTask = null;

        if (cts is not null)
        {
            try
            {
                await cts.CancelAsync();
            }
            catch
            {
                // Ignore if already cancelled.
            }

            if (runningTask is not null)
            {
                await runningTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }

            cts.Dispose();
        }
        else if (runningTask is not null)
        {
            await runningTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    internal static byte[] EncodeBoundedPreviewJpeg(VideoFrame frame, int maxBytes)
    {
        if (frame.Width <= 0 || frame.Height <= 0 || frame.BgraData.IsEmpty)
            return Array.Empty<byte>();

        var rawBytes = MemoryMarshal.TryGetArray(frame.BgraData, out var segment) && segment.Array is not null && segment.Offset == 0
            ? segment.Array
            : frame.BgraData.ToArray();
        var baseBitmap = BitmapSource.Create(
            frame.Width,
            frame.Height,
            96,
            96,
            PixelFormats.Bgra32,
            null,
            rawBytes,
            frame.EffectiveStride);
        baseBitmap.Freeze();

        ReadOnlySpan<(int MaxWidth, int Quality)> profiles =
        [
            (960, 58),
            (720, 48),
            (480, 38)
        ];

        foreach (var (maxWidth, quality) in profiles)
        {
            BitmapSource scaled = baseBitmap;
            if (frame.Width > maxWidth)
            {
                var scale = (double)maxWidth / frame.Width;
                scaled = new TransformedBitmap(baseBitmap, new ScaleTransform(scale, scale));
                scaled.Freeze();
            }

            var encoder = new JpegBitmapEncoder { QualityLevel = quality };
            encoder.Frames.Add(BitmapFrame.Create(scaled));
            using var ms = new MemoryStream();
            encoder.Save(ms);
            if (ms.Length <= maxBytes)
                return ms.ToArray();
        }

        return Array.Empty<byte>();
    }

    public async Task RunIpcClientLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeClientStream? client = null;
            SessionSwitchEventHandler? sessionSwitchHandler = null;
            SessionEndedEventHandler? sessionEndedHandler = null;
            PowerModeChangedEventHandler? powerModeHandler = null;
            try
            {
                client = new NamedPipeClientStream(
                    ".",
                    _pipeName,
                    PipeDirection.InOut,
                    PipeOptions.Asynchronous);

                await client.ConnectAsync(5000, cancellationToken);

                using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                handshakeCts.CancelAfter(_handshakeTimeout);

                var secret = LoadLocalIpcSecret();
                _activePipe = client;
                _activeIpcSecret = secret;
                Interlocked.Exchange(ref _outboundSeq, 0);

                var challengeEnvelope = await AgentIpcProtocol.ReadEnvelopeAsync(client, handshakeCts.Token);
                if (!AgentIpcProtocol.ValidateSignedEnvelope(challengeEnvelope, secret, 1, out var chErr)
                    || challengeEnvelope!.MessageType != AgentIpcMessageType.ServiceChallenge)
                {
                    throw new InvalidOperationException($"Host Service IPC challenge invalid: {chErr}");
                }

                var expectedInboundSeq = challengeEnvelope.SequenceNumber + 1;
                var challengePayload = JsonSerializer.Deserialize<ServiceChallengePayload>(challengeEnvelope.PayloadJson)
                    ?? throw new InvalidOperationException("Empty ServiceChallenge payload.");

                var process = Process.GetCurrentProcess();
                var sessionId = process.SessionId;
                var username = Environment.UserName;
                var proof = AgentIpcProtocol.ComputeHelloProof(
                    secret,
                    challengePayload.ChallengeNonceBase64,
                    process.Id,
                    sessionId,
                    username);

                var caps = MediaPipelineCapabilities.Current;
                var hello = new AgentHelloPayload(
                    process.Id,
                    sessionId,
                    username,
                    proof,
                    caps.CaptureImplemented,
                    caps.InputInjectionImplemented,
                    caps.WebRtcMediaEngineImplemented,
                    challengePayload.ChallengeNonceBase64,
                    Environment.ProcessPath ?? string.Empty);

                var helloSeq = Interlocked.Increment(ref _outboundSeq);
                await AgentIpcProtocol.WriteEnvelopeAsync(client, AgentIpcMessageType.AgentHello, hello, secret, helloSeq, handshakeCts.Token);

                var ackEnvelope = await AgentIpcProtocol.ReadEnvelopeAsync(client, handshakeCts.Token);
                if (!AgentIpcProtocol.ValidateSignedEnvelope(ackEnvelope, secret, expectedInboundSeq, out var ackErr)
                    || ackEnvelope!.MessageType != AgentIpcMessageType.ServiceAck)
                {
                    throw new InvalidOperationException($"Host Service rejected agent IPC handshake: {ackErr}");
                }

                expectedInboundSeq = ackEnvelope.SequenceNumber + 1;
                var ack = JsonSerializer.Deserialize<ServiceAckPayload>(ackEnvelope.PayloadJson);
                if (ack is null || !ack.Accepted)
                    throw new InvalidOperationException(ack?.Message ?? "Agent IPC handshake rejected.");

                Volatile.Write(ref _isConnected, true);
                StatusChanged?.Invoke($"Connected to Host Service (DeviceId={ack.DeviceId})");

                using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

                if (OperatingSystem.IsWindows())
                {
                    sessionSwitchHandler = (_, e) =>
                    {
                        _isSessionLocked = e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.ConsoleDisconnect or SessionSwitchReason.SessionLogoff;
                        _inputGuard?.SetSessionLocked(_isSessionLocked);
                        var isActive = e.Reason is SessionSwitchReason.SessionUnlock or SessionSwitchReason.ConsoleConnect or SessionSwitchReason.SessionLogon;
                        StatusChanged?.Invoke(_isSessionLocked
                            ? $"Windows session paused ({e.Reason}); awaiting unlock."
                            : $"Windows interactive session active ({e.Reason}).");

                        _ = TrySendIpcAsync(
                            AgentIpcMessageType.ConsoleSessionStatus,
                            new ConsoleSessionStatusPayload(sessionId, _isSessionLocked, isActive, DateTimeOffset.UtcNow),
                            sessionCts.Token);

                        if (!_isSessionLocked
                            && isActive
                            && _activeSessionId is Guid activeSid
                            && activeSid != Guid.Empty
                            && _activeSessionPermissions.HasFlag(DevicePermission.ViewScreen))
                        {
                            // Restart DXGI / WGC capture cleanly after unlock so stale black frames never persist.
                            _ = RestartCaptureSessionAsync(activeSid, new CaptureOptions(SelectedMonitorIndex, TargetFps, IncludeCursor: true));
                        }

                        if (e.Reason == SessionSwitchReason.SessionLogoff)
                        {
                            _ = RevokeActiveSessionAsync();
                            sessionCts.Cancel();
                        }
                    };
                    sessionEndedHandler = (_, _) =>
                    {
                        _isSessionLocked = true;
                        _ = RevokeActiveSessionAsync();
                        sessionCts.Cancel();
                    };
                    powerModeHandler = (_, e) =>
                    {
                        if (e.Mode == PowerModes.Suspend)
                        {
                            StatusChanged?.Invoke("Windows entering Sleep/Suspend; pausing remote session...");
                            _ = TrySendIpcAsync(
                                AgentIpcMessageType.PowerStateChanged,
                                new HostPowerEventPayload("Suspend", DateTimeOffset.UtcNow, "Interactive desktop received PowerModes.Suspend."),
                                CancellationToken.None);
                        }
                        else if (e.Mode == PowerModes.Resume)
                        {
                            StatusChanged?.Invoke("Windows resumed from Sleep; re-syncing session and capture...");
                            _ = TrySendIpcAsync(
                                AgentIpcMessageType.PowerStateChanged,
                                new HostPowerEventPayload("Resume", DateTimeOffset.UtcNow, "Interactive desktop received PowerModes.Resume."),
                                sessionCts.Token);
                            if (!_isSessionLocked
                                && _activeSessionId is Guid activeSid
                                && activeSid != Guid.Empty
                                && _activeSessionPermissions.HasFlag(DevicePermission.ViewScreen))
                            {
                                _ = RestartCaptureSessionAsync(activeSid, new CaptureOptions(SelectedMonitorIndex, TargetFps, IncludeCursor: true));
                            }
                        }
                    };
                    SystemEvents.SessionSwitch += sessionSwitchHandler;
                    SystemEvents.SessionEnded += sessionEndedHandler;
                    SystemEvents.PowerModeChanged += powerModeHandler;
                }

                var heartbeatTask = Task.Run(async () =>
                {
                    while (!sessionCts.IsCancellationRequested && client.IsConnected)
                    {
                        await TrySendIpcAsync(
                            AgentIpcMessageType.Heartbeat,
                            new AgentHeartbeatPayload(sessionId, _activeSessionId, DateTimeOffset.UtcNow),
                            sessionCts.Token);
                        await Task.Delay(_heartbeatInterval, sessionCts.Token);
                    }
                }, sessionCts.Token);

                while (client.IsConnected && !sessionCts.IsCancellationRequested)
                {
                    using var readCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
                    readCts.CancelAfter(_readTimeout);

                    AgentIpcEnvelope? envelope;
                    try
                    {
                        envelope = await AgentIpcProtocol.ReadEnvelopeAsync(client, readCts.Token);
                    }
                    catch (OperationCanceledException) when (!sessionCts.IsCancellationRequested)
                    {
                        StatusChanged?.Invoke("Host Service IPC read timed out; reconnecting.");
                        break;
                    }

                    if (envelope is null)
                        break;

                    if (!AgentIpcProtocol.ValidateSignedEnvelope(envelope, secret, expectedInboundSeq, out var envErr))
                    {
                        StatusChanged?.Invoke($"Rejected invalid Host Service IPC message: {envErr}");
                        break;
                    }

                    expectedInboundSeq = envelope.SequenceNumber + 1;

                    switch (envelope.MessageType)
                    {
                        case AgentIpcMessageType.Heartbeat:
                            break;

                        case AgentIpcMessageType.SessionAuthorisationGrant:
                            var grant = JsonSerializer.Deserialize<SessionGrantPayload>(envelope.PayloadJson);
                            if (grant is not null)
                            {
                                await ApplyAuthorisedPermissionsAsync(
                                    grant.SessionId,
                                    grant.GrantedPermissions,
                                    grant.ControllerIdentity,
                                    grant.ControllerRole);
                                StatusChanged?.Invoke($"Session {grant.SessionId} authorised ({grant.GrantedPermissions}).");
                                await TrySendIpcAsync(
                                    AgentIpcMessageType.MediaStatusReport,
                                    new MediaStatusPayload(
                                        grant.SessionId,
                                        caps.CaptureImplemented,
                                        caps.AudioImplemented,
                                        caps.InputInjectionImplemented,
                                        caps.WebRtcMediaEngineImplemented,
                                        caps.StatusNote),
                                    sessionCts.Token);
                            }
                            break;

                        case AgentIpcMessageType.SessionRevocationCommand:
                            var rev = JsonSerializer.Deserialize<SessionRevokePayload>(envelope.PayloadJson);
                            if (rev is null || rev.SessionId == Guid.Empty || rev.SessionId == _activeSessionId)
                            {
                                await RevokeActiveSessionAsync();
                                StatusChanged?.Invoke(string.IsNullOrWhiteSpace(rev?.Reason)
                                    ? "Session revoked immediately by Host Service."
                                    : rev.Reason);
                            }
                            break;

                        case AgentIpcMessageType.RemoteInputCommand:
                            var cmd = JsonSerializer.Deserialize<RemoteInputCommandPayload>(envelope.PayloadJson);
                            if (cmd is not null && _inputGuard is not null)
                            {
                                _inputGuard.UpdatePermissions(cmd.EffectivePermissions);
                                var exec = _inputGuard.Execute(cmd.Event);
                                if (!exec.Accepted || (exec.Diagnostics.InjectedEvents % 50 == 0))
                                {
                                    await TrySendIpcAsync(
                                        AgentIpcMessageType.RemoteInputStatus,
                                        new RemoteInputStatusPayload(exec.Diagnostics),
                                        sessionCts.Token);
                                }
                            }
                            break;
                    }
                }

                await sessionCts.CancelAsync();
                await heartbeatTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _reconnectAttempts);
                StatusChanged?.Invoke($"Awaiting Host Service IPC ({ex.Message})");
                await Task.Delay(_reconnectDelay, cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
            finally
            {
                Volatile.Write(ref _isConnected, false);
                _activePipe = null;
                _activeIpcSecret = null;
                if (_activeSessionId is Guid activeSid && activeSid != Guid.Empty)
                {
                    await RevokeActiveSessionAsync();
                }
                if (OperatingSystem.IsWindows())
                {
                    if (sessionSwitchHandler is not null)
                        SystemEvents.SessionSwitch -= sessionSwitchHandler;
                    if (sessionEndedHandler is not null)
                        SystemEvents.SessionEnded -= sessionEndedHandler;
                    if (powerModeHandler is not null)
                        SystemEvents.PowerModeChanged -= powerModeHandler;
                }
                if (client is not null)
                {
                    await client.DisposeAsync();
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_inputGuard is not null)
            await _inputGuard.DisposeAsync().ConfigureAwait(false);

        await StopCaptureSessionAsync();
        _pipeWriteLock.Dispose();
        _captureLifecycleLock.Dispose();
    }

    private async Task TrySendIpcAsync<T>(AgentIpcMessageType type, T payload, CancellationToken ct)
    {
        var pipe = _activePipe;
        var secret = _activeIpcSecret;
        if (pipe is null || !pipe.IsConnected || string.IsNullOrEmpty(secret))
            return;

        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        writeCts.CancelAfter(_writeTimeout);

        await _pipeWriteLock.WaitAsync(writeCts.Token);
        try
        {
            if (pipe.IsConnected)
            {
                var seq = Interlocked.Increment(ref _outboundSeq);
                await AgentIpcProtocol.WriteEnvelopeAsync(pipe, type, payload, secret, seq, writeCts.Token);
            }
        }
        catch
        {
            // Ignore transient pipe disconnects; loop will reconnect cleanly.
        }
        finally
        {
            _pipeWriteLock.Release();
        }
    }

    private string LoadLocalIpcSecret()
    {
        if (!string.IsNullOrWhiteSpace(_ipcSecretFilePathOverride))
        {
            if (!File.Exists(_ipcSecretFilePathOverride))
                throw new FileNotFoundException("Host Service IPC secret file not found.", _ipcSecretFilePathOverride);
            return File.ReadAllText(_ipcSecretFilePathOverride).Trim();
        }

        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var secretPath = Path.Combine(baseDir, "RemoteDesktop", "Ipc", "agent-ipc.key");
        if (!File.Exists(secretPath))
            throw new FileNotFoundException("Host Service IPC secret file not found; ensure Host Service is installed and running.", secretPath);
        return File.ReadAllText(secretPath).Trim();
    }
}
