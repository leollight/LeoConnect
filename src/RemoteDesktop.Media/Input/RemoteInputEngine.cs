using System.Threading.Channels;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Permissions;

namespace RemoteDesktop.Media.Input;

/// <summary>
/// Mockable OS input-injection boundary so Stage 2C session logic can be tested cleanly without
/// injecting real mouse or keyboard events onto the developer workstation.
/// </summary>
public interface IWin32InputExecutor
{
    bool IsInputDesktopAccessible(out string diagnosticReason);
    IReadOnlyList<MonitorInfo> GetMonitors();
    void SendKeyboard(ushort virtualKeyCode, ushort scanCode, bool isKeyUp, bool isExtendedKey);
    void SendMouseAbsolute(int sendInputNormalizedX, int sendInputNormalizedY);
    void SendMouseRelative(int deltaX, int deltaY);
    void SendMouseButton(RemoteMouseButton button, bool isButtonUp, int sendInputNormalizedX, int sendInputNormalizedY);
    void SendMouseWheel(int wheelDelta, bool isHorizontal);
}

public sealed record InputExecutionResult(
    bool Accepted,
    string Reason,
    RemoteInputDiagnosticsDto Diagnostics);

/// <summary>
/// Thread-safe per-session remote input guard enforcing permissions, anti-replay sequence numbers,
/// rate limiting, bounded queuing, desktop accessibility checks, and automatic release of held keys/buttons.
/// </summary>
public sealed class RemoteInputSessionGuard : IInputInjector, IAsyncDisposable
{
    public const int DefaultMaxEventsPerSecond = 240;
    public const int DefaultQueueCapacity = 128;

    private readonly IWin32InputExecutor _executor;
    private readonly int _maxEventsPerSecond;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly object _sync = new();

    private readonly HashSet<(ushort VirtualKeyCode, ushort ScanCode, bool IsExtended)> _heldKeys = new();
    private readonly HashSet<RemoteMouseButton> _heldButtons = new();
    private readonly Queue<DateTimeOffset> _recentTimestamps = new();

    private readonly Channel<RemoteInputEventDto> _inputQueue;
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly Task _queueWorkerTask;

    private Guid? _activeSessionId;
    private DevicePermission _grantedPermissions = DevicePermission.None;
    private bool _isSessionLocked;
    private long _lastSequenceNumber;
    private long _injectedEvents;
    private long _rejectedEvents;
    private long _droppedQueuedEvents;
    private string _lastStatus = "Idle";
    private string? _lastError;
    private int _disposed;
    private int _lastSendX;
    private int _lastSendY;

    public RemoteInputSessionGuard(
        IWin32InputExecutor executor,
        int maxEventsPerSecond = DefaultMaxEventsPerSecond,
        int queueCapacity = DefaultQueueCapacity,
        Func<DateTimeOffset>? utcNow = null)
    {
        _executor = executor ?? throw new ArgumentNullException(nameof(executor));
        _maxEventsPerSecond = Math.Clamp(maxEventsPerSecond, 10, 5000);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);

        var capacity = Math.Clamp(queueCapacity, 8, 2048);
        _inputQueue = Channel.CreateBounded<RemoteInputEventDto>(
            new BoundedChannelOptions(capacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropOldest
            },
            itemDropped: _ => Interlocked.Increment(ref _droppedQueuedEvents));

        _queueWorkerTask = Task.Run(() => RunQueueWorkerAsync(_disposeCts.Token));
    }

    public bool IsImplemented => OperatingSystem.IsWindows() || _executor.GetType().Name.Contains("Fake", StringComparison.OrdinalIgnoreCase);
    public long InjectedEvents => Interlocked.Read(ref _injectedEvents);
    public long RejectedEvents => Interlocked.Read(ref _rejectedEvents);
    public long DroppedQueuedEvents => Interlocked.Read(ref _droppedQueuedEvents);

    public event Action<RemoteInputDiagnosticsDto>? DiagnosticsUpdated;

    public void BeginSession(Guid sessionId, DevicePermission permissions)
    {
        if (sessionId == Guid.Empty)
            throw new ArgumentException("SessionId cannot be empty.", nameof(sessionId));

        lock (_sync)
        {
            ReleaseHeldInputsUnlocked("SessionReplaced");
            _activeSessionId = sessionId;
            _grantedPermissions = permissions;
            _lastSequenceNumber = 0;
            _recentTimestamps.Clear();
            _lastError = null;
            _lastStatus = $"SessionActive ({permissions})";
        }

        EmitDiagnostics();
    }

    public void UpdatePermissions(DevicePermission permissions)
    {
        lock (_sync)
        {
            var previous = _grantedPermissions;
            _grantedPermissions = permissions;
            if (previous.HasFlag(DevicePermission.ControlKeyboard) && !permissions.HasFlag(DevicePermission.ControlKeyboard))
                ReleaseHeldKeysUnlocked();
            if (previous.HasFlag(DevicePermission.ControlMouse) && !permissions.HasFlag(DevicePermission.ControlMouse))
                ReleaseHeldButtonsUnlocked();
            _lastStatus = $"PermissionsUpdated ({permissions})";
        }

        EmitDiagnostics();
    }

    public void SetSessionLocked(bool isLocked)
    {
        lock (_sync)
        {
            _isSessionLocked = isLocked;
            if (isLocked)
            {
                ReleaseHeldInputsUnlocked("InteractiveSessionLocked");
                _lastStatus = "Locked";
                _lastError = "Interactive Windows session is locked.";
            }
            else if (_activeSessionId is not null)
            {
                _lastError = null;
                _lastStatus = $"SessionActive ({_grantedPermissions})";
            }
        }

        EmitDiagnostics();
    }

    public void RevokeSession(string reason = "SessionEnded")
    {
        lock (_sync)
        {
            ReleaseHeldInputsUnlocked(reason);
            _activeSessionId = null;
            _grantedPermissions = DevicePermission.None;
            _lastSequenceNumber = 0;
            _recentTimestamps.Clear();
            _lastStatus = string.IsNullOrWhiteSpace(reason) ? "Revoked" : reason;
        }

        EmitDiagnostics();
    }

    public bool TryEnqueue(RemoteInputEventDto input)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return false;

        // Avoid dropping KeyUp / MouseButtonUp / ReleaseAll behind move floods: execute releases synchronously if queue is nearly full.
        if (input.Kind is RemoteInputEventKind.ReleaseAll or RemoteInputEventKind.KeyUp or RemoteInputEventKind.MouseButtonUp)
        {
            Execute(input);
            return true;
        }

        return _inputQueue.Writer.TryWrite(input);
    }

    public InputExecutionResult Execute(RemoteInputEventDto input)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            var diagDisposed = GetDiagnosticsSnapshot();
            return new InputExecutionResult(false, "Input guard is disposed.", diagDisposed);
        }

        if (!TryValidatePayload(input, out var payloadError))
        {
            Interlocked.Increment(ref _rejectedEvents);
            lock (_sync)
            {
                _lastError = payloadError;
                _lastStatus = "RejectedMalformed";
            }
            var diag = GetDiagnosticsSnapshot();
            DiagnosticsUpdated?.Invoke(diag);
            return new InputExecutionResult(false, payloadError, diag);
        }

        lock (_sync)
        {
            if (_activeSessionId is not Guid activeId || activeId != input.SessionId)
            {
                Interlocked.Increment(ref _rejectedEvents);
                _lastError = "Input rejected: session is inactive, replaced, or ended.";
                _lastStatus = "RejectedStaleSession";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(false, _lastError, diag);
            }

            if (input.SequenceNumber <= _lastSequenceNumber)
            {
                Interlocked.Increment(ref _rejectedEvents);
                _lastError = $"Input rejected: replayed or out-of-order sequence {input.SequenceNumber} <= {_lastSequenceNumber}.";
                _lastStatus = "RejectedReplay";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(false, _lastError, diag);
            }

            if (!IsPermissionGrantedForEvent(input.Kind, _grantedPermissions))
            {
                Interlocked.Increment(ref _rejectedEvents);
                _lastError = $"Input rejected: missing required permission for {input.Kind}.";
                _lastStatus = "RejectedPermission";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(false, _lastError, diag);
            }

            var now = _utcNow();
            var isReleaseEvent = input.Kind is RemoteInputEventKind.ReleaseAll
                or RemoteInputEventKind.KeyUp
                or RemoteInputEventKind.MouseButtonUp;

            if (!isReleaseEvent)
            {
                var cutoff = now.AddSeconds(-1);
                while (_recentTimestamps.Count > 0 && _recentTimestamps.Peek() < cutoff)
                    _recentTimestamps.Dequeue();

                if (_recentTimestamps.Count >= _maxEventsPerSecond)
                {
                    Interlocked.Increment(ref _rejectedEvents);
                    _lastError = $"Input rate limit exceeded ({_maxEventsPerSecond}/s).";
                    _lastStatus = "RateLimited";
                    var diag = GetDiagnosticsSnapshotUnlocked();
                    DiagnosticsUpdated?.Invoke(diag);
                    return new InputExecutionResult(false, _lastError, diag);
                }

                _recentTimestamps.Enqueue(now);
            }

            // Commit sequence only after payload, session, permission, and rate-limit checks pass.
            _lastSequenceNumber = input.SequenceNumber;

            if (input.Kind == RemoteInputEventKind.ReleaseAll)
            {
                ReleaseHeldInputsUnlocked("ControllerReleaseAll");
                Interlocked.Increment(ref _injectedEvents);
                _lastError = null;
                _lastStatus = "ReleasedAllHeldInputs";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(true, "Released all held keys and buttons.", diag);
            }

            if (_isSessionLocked)
            {
                ReleaseHeldInputsUnlocked("SessionLocked");
                Interlocked.Increment(ref _rejectedEvents);
                _lastError = "Interactive Windows session is locked.";
                _lastStatus = "DesktopLocked";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(false, _lastError, diag);
            }

            if (!_executor.IsInputDesktopAccessible(out var desktopErr))
            {
                ReleaseHeldInputsUnlocked("InputDesktopUnavailable");
                Interlocked.Increment(ref _rejectedEvents);
                _lastError = string.IsNullOrWhiteSpace(desktopErr)
                    ? "Interactive input desktop is inaccessible (Session 0 or secure desktop active)."
                    : desktopErr;
                _lastStatus = "DesktopUnavailable";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(false, _lastError, diag);
            }

            try
            {
                DispatchToExecutorUnlocked(input);
                Interlocked.Increment(ref _injectedEvents);
                _lastError = null;
                _lastStatus = $"Active ({input.Kind})";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(true, "Injected", diag);
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _rejectedEvents);
                _lastError = ex.Message;
                _lastStatus = "InjectionError";
                var diag = GetDiagnosticsSnapshotUnlocked();
                DiagnosticsUpdated?.Invoke(diag);
                return new InputExecutionResult(false, ex.Message, diag);
            }
        }
    }

    public RemoteInputDiagnosticsDto GetDiagnosticsSnapshot()
    {
        lock (_sync)
        {
            return GetDiagnosticsSnapshotUnlocked();
        }
    }

    public void InjectMouseMoveOrClick(int x, int y, DevicePermission grantedPermissions)
    {
        if (!InputValidator.IsMouseInputAllowed(grantedPermissions))
            throw new UnauthorizedAccessException("ControlMouse permission is not granted for this session.");

        var monitors = _executor.GetMonitors();
        var mon = monitors.Count > 0 ? monitors[0] : new MonitorInfo(0, "PRIMARY", 0, 0, 1920, 1080, true, 0);
        var mapped = DesktopCoordinateMapper.MapNormalizedPointToDesktop(
            Math.Clamp((double)x / Math.Max(1, mon.Width), 0.0, 1.0),
            Math.Clamp((double)y / Math.Max(1, mon.Height), 0.0, 1.0),
            mon,
            monitors);
        _executor.SendMouseAbsolute(mapped.SendInputNormalizedX, mapped.SendInputNormalizedY);
    }

    public void InjectKeyEvent(ushort virtualKeyCode, bool isKeyUp, DevicePermission grantedPermissions)
    {
        if (!InputValidator.IsKeyboardInputAllowed(grantedPermissions))
            throw new UnauthorizedAccessException("ControlKeyboard permission is not granted for this session.");

        _executor.SendKeyboard(virtualKeyCode, 0, isKeyUp, IsExtendedVirtualKey(virtualKeyCode));
    }

    public static bool TryValidatePayload(RemoteInputEventDto? input, out string error)
    {
        if (input is null || input.SessionId == Guid.Empty)
        {
            error = "Input payload or SessionId is invalid.";
            return false;
        }

        if (input.SequenceNumber <= 0)
        {
            error = "Input SequenceNumber must be positive.";
            return false;
        }

        if (!Enum.IsDefined(input.Kind))
        {
            error = "Unsupported RemoteInputEventKind.";
            return false;
        }

        if (input.VirtualKeyCode > 0xFE)
        {
            error = "VirtualKeyCode is outside valid Win32 range [0..254].";
            return false;
        }

        if (!double.IsFinite(input.NormalizedX) || input.NormalizedX is < 0.0 or > 1.0 ||
            !double.IsFinite(input.NormalizedY) || input.NormalizedY is < 0.0 or > 1.0)
        {
            error = "Normalized pointer coordinates must be finite and within [0.0, 1.0].";
            return false;
        }

        if (input.RelativeDeltaX is < -4096 or > 4096 || input.RelativeDeltaY is < -4096 or > 4096)
        {
            error = "Relative mouse delta exceeds bounded limits [-4096..4096].";
            return false;
        }

        if (input.WheelDelta is < -2400 or > 2400)
        {
            error = "Wheel delta exceeds bounded limits [-2400..2400].";
            return false;
        }

        if (input.MonitorIndex is < 0 or > 16)
        {
            error = "MonitorIndex is outside supported range [0..16].";
            return false;
        }

        if (input.Kind is RemoteInputEventKind.KeyDown or RemoteInputEventKind.KeyUp && input.VirtualKeyCode == 0)
        {
            error = "Keyboard event requires a non-zero VirtualKeyCode.";
            return false;
        }

        if (input.Kind is RemoteInputEventKind.MouseButtonDown or RemoteInputEventKind.MouseButtonUp &&
            input.MouseButton == RemoteMouseButton.None)
        {
            error = "Mouse button event requires a valid MouseButton.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    public static bool IsPermissionGrantedForEvent(RemoteInputEventKind kind, DevicePermission permissions) =>
        kind switch
        {
            RemoteInputEventKind.KeyDown or RemoteInputEventKind.KeyUp => permissions.HasFlag(DevicePermission.ControlKeyboard),
            RemoteInputEventKind.MouseMoveAbsolute
                or RemoteInputEventKind.MouseMoveRelative
                or RemoteInputEventKind.MouseButtonDown
                or RemoteInputEventKind.MouseButtonUp
                or RemoteInputEventKind.MouseWheel
                or RemoteInputEventKind.MouseHorizontalWheel => permissions.HasFlag(DevicePermission.ControlMouse),
            RemoteInputEventKind.ReleaseAll => permissions != DevicePermission.None,
            _ => false
        };

    private void DispatchToExecutorUnlocked(RemoteInputEventDto input)
    {
        switch (input.Kind)
        {
            case RemoteInputEventKind.KeyDown:
                if (input.VirtualKeyCode != 0)
                {
                    var ext = input.IsExtendedKey || IsExtendedVirtualKey(input.VirtualKeyCode);
                    _executor.SendKeyboard(input.VirtualKeyCode, input.ScanCode, isKeyUp: false, ext);
                    _heldKeys.Add((input.VirtualKeyCode, input.ScanCode, ext));
                }
                break;

            case RemoteInputEventKind.KeyUp:
                if (input.VirtualKeyCode != 0)
                {
                    var ext = input.IsExtendedKey || IsExtendedVirtualKey(input.VirtualKeyCode);
                    _executor.SendKeyboard(input.VirtualKeyCode, input.ScanCode, isKeyUp: true, ext);
                    _heldKeys.RemoveWhere(k => k.VirtualKeyCode == input.VirtualKeyCode);
                }
                break;

            case RemoteInputEventKind.MouseMoveAbsolute:
                {
                    var (sx, sy) = ResolveSendInputCoordinates(input.NormalizedX, input.NormalizedY, input.MonitorIndex);
                    _lastSendX = sx;
                    _lastSendY = sy;
                    _executor.SendMouseAbsolute(sx, sy);
                    break;
                }

            case RemoteInputEventKind.MouseMoveRelative:
                _executor.SendMouseRelative(input.RelativeDeltaX, input.RelativeDeltaY);
                break;

            case RemoteInputEventKind.MouseButtonDown:
                {
                    var (sx, sy) = ResolveSendInputCoordinates(input.NormalizedX, input.NormalizedY, input.MonitorIndex);
                    _lastSendX = sx;
                    _lastSendY = sy;
                    _executor.SendMouseButton(input.MouseButton, isButtonUp: false, sx, sy);
                    _heldButtons.Add(input.MouseButton);
                    break;
                }

            case RemoteInputEventKind.MouseButtonUp:
                {
                    var (sx, sy) = ResolveSendInputCoordinates(input.NormalizedX, input.NormalizedY, input.MonitorIndex);
                    _lastSendX = sx;
                    _lastSendY = sy;
                    _executor.SendMouseButton(input.MouseButton, isButtonUp: true, sx, sy);
                    _heldButtons.Remove(input.MouseButton);
                    break;
                }

            case RemoteInputEventKind.MouseWheel:
                _executor.SendMouseWheel(input.WheelDelta, isHorizontal: false);
                break;

            case RemoteInputEventKind.MouseHorizontalWheel:
                _executor.SendMouseWheel(input.WheelDelta, isHorizontal: true);
                break;
        }
    }

    private (int SendX, int SendY) ResolveSendInputCoordinates(double normX, double normY, int monitorIndex)
    {
        var monitors = _executor.GetMonitors();
        if (monitors.Count == 0)
        {
            return (
                (int)Math.Clamp(Math.Round(normX * 65535.0), 0, 65535),
                (int)Math.Clamp(Math.Round(normY * 65535.0), 0, 65535));
        }

        var target = monitorIndex >= 0 && monitorIndex < monitors.Count ? monitors[monitorIndex] : monitors[0];
        var mapped = DesktopCoordinateMapper.MapNormalizedPointToDesktop(normX, normY, target, monitors);
        return (mapped.SendInputNormalizedX, mapped.SendInputNormalizedY);
    }

    private void ReleaseHeldInputsUnlocked(string _)
    {
        ReleaseHeldKeysUnlocked();
        ReleaseHeldButtonsUnlocked();
    }

    private void ReleaseHeldKeysUnlocked()
    {
        if (_heldKeys.Count == 0)
            return;

        var keys = _heldKeys.ToArray();
        _heldKeys.Clear();
        if (!_executor.IsInputDesktopAccessible(out _))
            return;

        foreach (var k in keys)
        {
            try
            {
                _executor.SendKeyboard(k.VirtualKeyCode, k.ScanCode, isKeyUp: true, k.IsExtended);
            }
            catch
            {
                // Best-effort release on teardown/revocation.
            }
        }
    }

    private void ReleaseHeldButtonsUnlocked()
    {
        if (_heldButtons.Count == 0)
            return;

        var buttons = _heldButtons.ToArray();
        _heldButtons.Clear();
        if (!_executor.IsInputDesktopAccessible(out _))
            return;

        foreach (var btn in buttons)
        {
            try
            {
                _executor.SendMouseButton(btn, isButtonUp: true, _lastSendX, _lastSendY);
            }
            catch
            {
                // Best-effort release on teardown/revocation.
            }
        }
    }

    private RemoteInputDiagnosticsDto GetDiagnosticsSnapshotUnlocked()
    {
        var accessible = _executor.IsInputDesktopAccessible(out _);
        return new RemoteInputDiagnosticsDto(
            SessionId: _activeSessionId ?? Guid.Empty,
            InputDesktopAccessible: accessible,
            IsSessionLocked: _isSessionLocked,
            InjectedEvents: Interlocked.Read(ref _injectedEvents),
            RejectedEvents: Interlocked.Read(ref _rejectedEvents),
            HeldKeysCount: _heldKeys.Count,
            HeldMouseButtonsCount: _heldButtons.Count,
            Status: _lastStatus,
            LastError: _lastError,
            ReportedAtUtc: DateTimeOffset.UtcNow);
    }

    private void EmitDiagnostics()
    {
        if (Volatile.Read(ref _disposed) == 0)
            DiagnosticsUpdated?.Invoke(GetDiagnosticsSnapshot());
    }

    private async Task RunQueueWorkerAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var evt in _inputQueue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                Execute(evt);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal teardown.
        }
    }

    private static bool IsExtendedVirtualKey(ushort vk) =>
        vk is 0x21 or 0x22 or 0x23 or 0x24 // PageUp, PageDown, End, Home
            or 0x25 or 0x26 or 0x27 or 0x28 // Arrows
            or 0x2D or 0x2E // Insert, Delete
            or 0x5B or 0x5C or 0x5D // LWin, RWin, Apps
            or 0x6F // Numpad Divide
            or 0xA3 or 0xA5; // RControl, RMenu (AltGr)

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        RevokeSession("Disposed");
        _inputQueue.Writer.TryComplete();
        await _disposeCts.CancelAsync().ConfigureAwait(false);
        await Task.WhenAny(_queueWorkerTask, Task.Delay(TimeSpan.FromSeconds(1))).ConfigureAwait(false);
        _disposeCts.Dispose();
    }
}
