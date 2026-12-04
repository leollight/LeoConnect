using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Win32;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Host.Service.Configuration;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Audio;
using RemoteDesktop.Media.Input;
using RemoteDesktop.Media.WebRtc;
using RemoteDesktop.Security;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Host.Service;

public enum HostServiceRuntimeState
{
    Created = 0,
    Starting = 1,
    Running = 2,
    DegradedBackend = 3,
    Revoked = 4,
    Stopping = 5,
    Stopped = 6,
    Faulted = 7
}

public sealed class HostWorkerOptions
{
    public string PipeName { get; set; } = NamedPipeSecurityHelper.DefaultAgentPipeName;
    public string? IpcSecretFilePathOverride { get; set; }
    public bool ApplyRestrictedIpcFileAcl { get; set; } = true;
    public bool EnableBackendLoop { get; set; } = true;
    public bool EnablePipeServerLoop { get; set; } = true;
    public bool EnableConsoleAgentSupervision { get; set; } = true;
    public bool RequireStrictAgentBinaryVerification { get; set; } = true;
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);
    public TimeSpan PipeMessageReadTimeout { get; set; } = TimeSpan.FromSeconds(45);
    public TimeSpan PipeWriteTimeout { get; set; } = TimeSpan.FromSeconds(5);
    public TimeSpan ShutdownStatusTimeout { get; set; } = TimeSpan.FromSeconds(3);
    public TimeSpan BackendPollInterval { get; set; } = TimeSpan.FromSeconds(15);
    public TimeSpan AgentSupervisorPollInterval { get; set; } = TimeSpan.FromSeconds(10);
    public TimeSpan AgentInitialLaunchBackoff { get; set; } = TimeSpan.FromSeconds(3);
    public TimeSpan AgentMaxLaunchBackoff { get; set; } = TimeSpan.FromSeconds(30);
    public TimeSpan AuthFailureInitialBackoff { get; set; } = TimeSpan.FromSeconds(5);
    public TimeSpan AuthFailureMaxBackoff { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan[]? HubReconnectDelays { get; set; }
    public Func<CancellationToken, Task>? CustomWorkerLoopOverride { get; set; }
    public bool EnableWebRtcHostPipeline { get; set; } = true;
    public CaptureManager? WebRtcCaptureManagerOverride { get; set; }
    // Managed VP8 default balances CPU headroom and smooth frame rates across remote desktops until adaptive profiling in Stage 2B.5.
    public MediaQualityConfigDto WebRtcQualityConfig { get; set; } = new(MaxWidth: 1280, MaxHeight: 720, MinFps: 5, TargetFps: 15, MinBitrateKbps: 500, MaxBitrateKbps: 3000);
    public CaptureOptions WebRtcCaptureOptions { get; set; } = new();
    public bool EnableWebRtcAudio { get; set; } = OperatingSystem.IsWindows();
    public Func<IAudioCaptureSource>? WebRtcAudioCaptureSourceFactory { get; set; }
}

public interface IHostSessionSupervisor
{
    uint GetActiveConsoleSessionId();
    bool IsAgentRunningInSession(uint sessionId);
    bool TryLaunchAgentInSession(uint sessionId, string agentExecutablePath, out string diagnosticMessage);
}

public interface IHostPipeClientVerifier
{
    bool VerifyConnectedAgentProcess(
        NamedPipeServerStream pipe,
        string? expectedExecutablePath,
        bool requireExecutableMatch,
        out uint clientPid,
        out uint clientSessionId,
        out string actualExecutablePath,
        out string failureReason);
}

public sealed class WindowsSessionAgentSupervisor : IHostSessionSupervisor
{
    public uint GetActiveConsoleSessionId() =>
        OperatingSystem.IsWindows() ? NamedPipeSecurityHelper.GetActiveConsoleSessionId() : 0;

    public bool IsAgentRunningInSession(uint sessionId)
    {
        if (sessionId is 0 or 0xFFFFFFFF)
            return false;

        foreach (var procName in new[] { "LeoConnect.Host.Agent", "RemoteDesktop.Host.Agent" })
        {
            foreach (var proc in Process.GetProcessesByName(procName))
            {
                try
                {
                    if ((uint)proc.SessionId == sessionId)
                        return true;
                }
                catch
                {
                    // Process may have exited during enumeration.
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }

        return false;
    }

    public bool TryLaunchAgentInSession(uint sessionId, string agentExecutablePath, out string diagnosticMessage)
    {
        if (!OperatingSystem.IsWindows())
        {
            diagnosticMessage = "Windows session launch skipped on non-Windows host.";
            return false;
        }

        return InteractiveSessionLauncher.TryLaunchAgentInActiveConsoleSession(agentExecutablePath, out diagnosticMessage);
    }
}

public sealed class WindowsPipeClientVerifier : IHostPipeClientVerifier
{
    public bool VerifyConnectedAgentProcess(
        NamedPipeServerStream pipe,
        string? expectedExecutablePath,
        bool requireExecutableMatch,
        out uint clientPid,
        out uint clientSessionId,
        out string actualExecutablePath,
        out string failureReason)
    {
        if (!OperatingSystem.IsWindows())
        {
            clientPid = 0;
            clientSessionId = 0;
            actualExecutablePath = string.Empty;
            failureReason = "Named-pipe process verification requires Windows.";
            return false;
        }

        return NamedPipeSecurityHelper.VerifyConnectedAgentProcess(
            pipe,
            expectedExecutablePath,
            requireExecutableMatch,
            out clientPid,
            out clientSessionId,
            out actualExecutablePath,
            out failureReason);
    }
}

public sealed class HostWorker : BackgroundService
{
    private readonly ILogger<HostWorker> _logger;
    private readonly DeviceConfiguration _config;
    private readonly PortableDeviceConfigStore _configStore;
    private readonly IDeviceIdentityService _identityService;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly HostWorkerOptions _options;
    private readonly IHostSessionSupervisor _sessionSupervisor;
    private readonly IHostPipeClientVerifier _pipeVerifier;
    private readonly IHostApplicationLifetime? _lifetime;

    private string? _accessToken;
    private DateTimeOffset _tokenExpiresAt;
    private HubConnection? _hubConnection;
    private NamedPipeServerStream? _activeAgentPipe;
    private string _ipcSecret = string.Empty;
    private long _outboundSeq;
    private readonly SemaphoreSlim _pipeWriteLock = new(1, 1);
    private readonly SemaphoreSlim _webRtcSessionLock = new(1, 1);
    private readonly Channel<Func<Task>> _webRtcSignalQueue = Channel.CreateUnbounded<Func<Task>>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
    private readonly object _sessionStateLock = new();
    private readonly NetworkAddressChangedEventHandler _networkAddressChangedHandler;
    private readonly WindowsSuspendResumeWatcher? _powerWatcher;
    private CancellationTokenSource _controlLoopWakeCts = new();
    private readonly object _wakeLock = new();
    private WebRtcHostMediaSession? _activeWebRtcSession;
    private Guid? _activeAuthorisedSessionId;
    private Guid _activeAuthorisedControllerUserId;
    private string? _activeAuthorisedControllerIdentity;
    private string? _activeAuthorisedControllerRole;
    private Guid? _cumulativeRestartSessionId;
    private int _cumulativeIceRestartCount;
    private long _lastNetworkChangeTicks;
    private volatile bool _isSystemSuspended;
    private volatile bool _isInteractiveSessionLocked;
    private volatile bool _forceHubReconnectAfterResume;
    private DateTimeOffset? _lastSuspendedAtUtc;
    private DateTimeOffset? _lastResumedAtUtc;
    private DevicePermission _activeAuthorisedPermissions = DevicePermission.None;
    private bool _activeAuthorisedViewScreen;
    private bool _activeAuthorisedRelayOnly;
    private int _successfulAuthCount;
    private int _failedBackendAttempts;
    private int _agentLaunchAttempts;
    private int _rejectedIpcClients;
    private int _powerResumeCount;

    public event Action<OfferDto>? OfferReceived;
    public event Action<IceCandidateDto>? IceCandidateReceived;
    public event Action<IceRestartRequestDto>? IceRestartRequested;
    public event Action<WebRtcNegotiationStateDto>? WebRtcNegotiationStateReceived;
    public event Action<ControllerMediaAcknowledgementDto>? ControllerMediaAcknowledgementReceived;
    public event Action<AdaptiveQualityStatusDto>? AdaptiveQualityStatusUpdated;
    public event Action<RemoteInputEventDto>? RemoteInputReceived;

    public HostWorker(
        ILogger<HostWorker> logger,
        DeviceConfiguration config,
        PortableDeviceConfigStore configStore,
        IDeviceIdentityService identityService,
        IHttpClientFactory httpClientFactory)
        : this(
            logger,
            config,
            configStore,
            identityService,
            httpClientFactory,
            new HostWorkerOptions { RequireStrictAgentBinaryVerification = config.RequireStrictAgentBinaryVerification },
            new WindowsSessionAgentSupervisor(),
            new WindowsPipeClientVerifier(),
            lifetime: null)
    {
    }

    public HostWorker(
        ILogger<HostWorker> logger,
        DeviceConfiguration config,
        PortableDeviceConfigStore configStore,
        IDeviceIdentityService identityService,
        IHttpClientFactory httpClientFactory,
        HostWorkerOptions? options,
        IHostSessionSupervisor? sessionSupervisor = null,
        IHostPipeClientVerifier? pipeVerifier = null,
        IHostApplicationLifetime? lifetime = null)
    {
        _logger = logger;
        _config = config;
        _configStore = configStore;
        _identityService = identityService;
        _httpClientFactory = httpClientFactory;
        _options = options ?? new HostWorkerOptions();
        _sessionSupervisor = sessionSupervisor ?? new WindowsSessionAgentSupervisor();
        _pipeVerifier = pipeVerifier ?? new WindowsPipeClientVerifier();
        _lifetime = lifetime;
        _networkAddressChangedHandler = (_, _) => HandleOsNetworkAddressChanged();
        NetworkChange.NetworkAddressChanged += _networkAddressChangedHandler;
        if (OperatingSystem.IsWindows())
        {
            _powerWatcher = new WindowsSuspendResumeWatcher(evt =>
            {
                _ = HandlePowerEventAsync(evt, CancellationToken.None);
            });
        }
    }

    public int CumulativeIceRestartCount => Volatile.Read(ref _cumulativeIceRestartCount);
    public int PowerResumeCount => Volatile.Read(ref _powerResumeCount);
    public bool IsSystemSuspended => _isSystemSuspended;
    public bool IsInteractiveSessionLocked => _isInteractiveSessionLocked;

    public HostServiceRuntimeState State { get; private set; } = HostServiceRuntimeState.Created;
    public int SuccessfulAuthCount => Volatile.Read(ref _successfulAuthCount);
    public int FailedBackendAttempts => Volatile.Read(ref _failedBackendAttempts);
    public int AgentLaunchAttempts => Volatile.Read(ref _agentLaunchAttempts);
    public int RejectedIpcClients => Volatile.Read(ref _rejectedIpcClients);
    public bool IsIpcClientConnected => _activeAgentPipe?.IsConnected == true;
    internal HubConnectionState HubState => _hubConnection?.State ?? HubConnectionState.Disconnected;
    internal WebRtcHostMediaSession? ActiveWebRtcSession => Volatile.Read(ref _activeWebRtcSession);
    internal Guid? ActiveAuthorisedSessionId
    {
        get
        {
            lock (_sessionStateLock)
            {
                return _activeAuthorisedSessionId;
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        State = HostServiceRuntimeState.Starting;
        _logger.LogInformation(
            "RemoteDesktop Host Service starting for DeviceId={DeviceId}, Backend={Backend}, Pipe={PipeName}.",
            _config.DeviceId,
            _config.BackendBaseUrl,
            _options.PipeName);

        // Rotate ephemeral per-service-boot IPC key so stale secrets from prior runs are invalidated.
        _ipcSecret = PortableDeviceConfigStore.GetOrCreateIpcSharedSecret(
            rotate: true,
            secretPathOverride: _options.IpcSecretFilePathOverride,
            applyRestrictedWindowsAcl: _options.ApplyRestrictedIpcFileAcl);

        using var workerCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var tasks = new List<Task>();

        if (_options.EnablePipeServerLoop)
            tasks.Add(RunAgentIpcServerLoopAsync(workerCts.Token));
        if (_options.EnableBackendLoop)
        {
            tasks.Add(RunBackendAuthAndSignallingLoopAsync(workerCts.Token));
            tasks.Add(RunWebRtcSignallingWorkerLoopAsync(workerCts.Token));
        }
        if (_options.EnableConsoleAgentSupervision)
            tasks.Add(RunConsoleAgentSupervisorLoopAsync(workerCts.Token));
        if (_options.CustomWorkerLoopOverride is not null)
            tasks.Add(_options.CustomWorkerLoopOverride(workerCts.Token));

        if (tasks.Count == 0)
        {
            State = HostServiceRuntimeState.Running;
            await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            return;
        }

        State = HostServiceRuntimeState.Running;

        var firstCompleted = await Task.WhenAny(tasks);
        if (!stoppingToken.IsCancellationRequested)
        {
            State = HostServiceRuntimeState.Faulted;
            await workerCts.CancelAsync();
            await Task.WhenAny(Task.WhenAll(tasks), Task.Delay(TimeSpan.FromSeconds(5)));

            if (firstCompleted.IsFaulted && firstCompleted.Exception is not null)
            {
                var baseEx = firstCompleted.Exception.GetBaseException();
                _logger.LogCritical(
                    baseEx,
                    "Fatal Host Service worker loop error; initiating controlled exit for SCM recovery.");
                _lifetime?.StopApplication();
                throw baseEx;
            }

            _logger.LogCritical("A Host Service background worker loop exited unexpectedly while service was running.");
            _lifetime?.StopApplication();
            throw new InvalidOperationException("Host Service background worker terminated unexpectedly.");
        }

        await Task.WhenAll(tasks).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        NetworkChange.NetworkAddressChanged -= _networkAddressChangedHandler;
        _powerWatcher?.Dispose();
        State = HostServiceRuntimeState.Stopping;
        _logger.LogInformation("RemoteDesktop Host Service stopping gracefully...");

        using var boundedShutdownCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        boundedShutdownCts.CancelAfter(_options.ShutdownStatusTimeout);

        _webRtcSignalQueue.Writer.TryComplete();

        try
        {
            await DisposeActiveWebRtcSessionAsync(null);
        }
        catch
        {
            // Ignore WebRTC session teardown errors during service shutdown.
        }

        try
        {
            await BroadcastToAgentAsync(
                AgentIpcMessageType.SessionRevocationCommand,
                new SessionRevokePayload(Guid.Empty, "Host Service shutting down cleanly."),
                boundedShutdownCts.Token);
        }
        catch
        {
            // Best-effort shutdown notice to interactive agent.
        }

        try
        {
            await ReportDeviceStatusAsync(DeviceStatus.Offline, boundedShutdownCts.Token);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to report Offline status during graceful service shutdown.");
        }

        if (_hubConnection is not null)
        {
            try
            {
                await _hubConnection.DisposeAsync();
            }
            catch
            {
                // Ignore shutdown disposal errors.
            }
            _hubConnection = null;
        }

        await base.StopAsync(cancellationToken);

        var pipe = Interlocked.Exchange(ref _activeAgentPipe, null);
        if (pipe is not null)
        {
            try
            {
                await pipe.DisposeAsync();
            }
            catch
            {
                // Ignore pipe cleanup errors during shutdown.
            }
        }

        if (State != HostServiceRuntimeState.Faulted)
            State = HostServiceRuntimeState.Stopped;

        _logger.LogInformation("RemoteDesktop Host Service stopped cleanly (State={State}).", State);
    }

    public override void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= _networkAddressChangedHandler;
        _powerWatcher?.Dispose();
        lock (_wakeLock)
        {
            _controlLoopWakeCts.Dispose();
        }
        _pipeWriteLock.Dispose();
        _webRtcSessionLock.Dispose();
        base.Dispose();
    }

    private void SignalControlLoopWake()
    {
        lock (_wakeLock)
        {
            try
            {
                _controlLoopWakeCts.Cancel();
            }
            catch
            {
                // Ignore if already disposed.
            }
        }
    }

    private async Task WaitControlLoopDelayAsync(TimeSpan delay, CancellationToken stoppingToken)
    {
        CancellationToken wakeToken;
        lock (_wakeLock)
        {
            if (_controlLoopWakeCts.IsCancellationRequested)
            {
                _controlLoopWakeCts.Dispose();
                _controlLoopWakeCts = new CancellationTokenSource();
            }
            wakeToken = _controlLoopWakeCts.Token;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, wakeToken);
        try
        {
            await Task.Delay(delay, linked.Token);
        }
        catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
        {
            // Woken early due to OS resume or network recovery.
        }
    }

    internal async Task HandlePowerEventAsync(string powerEvent, CancellationToken ct)
    {
        if (State is HostServiceRuntimeState.Stopping or HostServiceRuntimeState.Stopped or HostServiceRuntimeState.Revoked)
            return;

        if (string.Equals(powerEvent, "Suspend", StringComparison.OrdinalIgnoreCase))
        {
            if (_isSystemSuspended)
                return;
            _isSystemSuspended = true;
            _lastSuspendedAtUtc = DateTimeOffset.UtcNow;
            _logger.LogInformation("Windows power suspend detected (lid close / sleep). Reporting Sleeping status before suspend.");

            try
            {
                if (ActiveAuthorisedSessionId is Guid activeSid && activeSid != Guid.Empty && _hubConnection is { State: HubConnectionState.Connected })
                {
                    await ReportWebRtcNegotiationStateAsync(
                        new WebRtcNegotiationStateDto(
                            activeSid,
                            "HostSleeping",
                            ActiveAuthorisedRelayOnly ? "relay" : "all",
                            _activeWebRtcSession?.ObservedCandidatePair?.LocalCandidateType,
                            false,
                            "Host laptop is entering Windows Sleep/Suspend (lid closed or power policy).",
                            DateTimeOffset.UtcNow),
                        ct);
                }
            }
            catch
            {
                // Best-effort notification before OS freezes network interfaces.
            }

            try
            {
                await ReportDeviceStatusAsync(
                    DeviceStatus.Sleeping,
                    ct,
                    powerState: "Suspend",
                    isSessionLocked: _isInteractiveSessionLocked,
                    reason: "Windows entered Sleep/Suspend mode.");
            }
            catch
            {
                // Best-effort before NIC powers down.
            }

            try
            {
                // Cleanly pause active WebRTC media while preserving ActiveAuthorisedSessionId for wake recovery.
                await DisposeActiveWebRtcSessionAsync(null);
            }
            catch
            {
                // Best-effort teardown before sleep.
            }
        }
        else if (string.Equals(powerEvent, "Resume", StringComparison.OrdinalIgnoreCase))
        {
            var wasSuspended = _isSystemSuspended;
            _isSystemSuspended = false;
            _lastResumedAtUtc = DateTimeOffset.UtcNow;
            _forceHubReconnectAfterResume = true;
            Interlocked.Increment(ref _powerResumeCount);
            _logger.LogInformation(
                "Windows power resume detected (WasSuspended={WasSuspended}, SuspendedAt={SuspendedAt}). Triggering immediate backend reauthentication and session recovery.",
                wasSuspended,
                _lastSuspendedAtUtc);

            // Force immediate re-auth & fresh SignalR connection instead of waiting on a half-open socket or long backoff!
            _tokenExpiresAt = DateTimeOffset.MinValue;
            SignalControlLoopWake();

            // Re-sync active grant to interactive Agent if it is still connected over IPC.
            await TryResendActiveSessionGrantToAgentAsync(ct);
        }
    }

    internal async Task RunSingleSupervisorIterationForTestAsync(CancellationToken ct)
    {
        uint prev = 0;
        DateTimeOffset nextLaunch = DateTimeOffset.MinValue;
        var failures = 0;
        await EvaluateConsoleAgentSupervisionStepAsync(
            () => prev,
            v => prev = v,
            () => nextLaunch,
            v => nextLaunch = v,
            () => failures,
            v => failures = v,
            ct);
    }

    private async Task RunBackendAuthAndSignallingLoopAsync(CancellationToken stoppingToken)
    {
        var backoff = _options.AuthFailureInitialBackoff;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (_forceHubReconnectAfterResume)
                {
                    _forceHubReconnectAfterResume = false;
                    if (_hubConnection is not null)
                    {
                        try { await _hubConnection.DisposeAsync(); } catch { }
                        _hubConnection = null;
                    }
                    // Force fresh challenge-response auth so expired or pre-sleep tokens are replaced cleanly.
                    _accessToken = null;
                    _tokenExpiresAt = DateTimeOffset.MinValue;
                }

                if (_accessToken is null || _tokenExpiresAt <= DateTimeOffset.UtcNow.AddMinutes(5))
                {
                    var authResult = await AuthenticateDeviceAsync(stoppingToken);
                    if (!authResult.Authenticated)
                    {
                        if (authResult.IsRevoked)
                        {
                            State = HostServiceRuntimeState.Revoked;
                            _logger.LogError("Device has been REVOKED by administrator. Halting session acceptance.");
                            await BroadcastToAgentAsync(
                                AgentIpcMessageType.SessionRevocationCommand,
                                new SessionRevokePayload(Guid.Empty, "Device revoked by administrator"),
                                stoppingToken);
                            await WaitControlLoopDelayAsync(TimeSpan.FromSeconds(30), stoppingToken);
                            continue;
                        }

                        State = HostServiceRuntimeState.DegradedBackend;
                        Interlocked.Increment(ref _failedBackendAttempts);
                        _logger.LogWarning("Device authentication deferred: {Reason}. Retrying in {Delay}s.", authResult.Reason, backoff.TotalSeconds);
                        await WaitControlLoopDelayAsync(backoff, stoppingToken);
                        backoff = NextBackoffWithJitter(backoff, _options.AuthFailureMaxBackoff);
                        continue;
                    }
                }

                if (_hubConnection is null || _hubConnection.State == HubConnectionState.Disconnected)
                {
                    await ConnectSignallingHubAsync(stoppingToken);
                    await ReportDeviceStatusAsync(
                        DeviceStatus.Online,
                        stoppingToken,
                        powerState: "Awake",
                        isSessionLocked: _isInteractiveSessionLocked);
                    await RejoinActiveSessionAfterHubConnectedAsync(isResume: _lastResumedAtUtc.HasValue && (DateTimeOffset.UtcNow - _lastResumedAtUtc.Value) < TimeSpan.FromMinutes(3), stoppingToken);
                }

                if (_hubConnection?.State == HubConnectionState.Connected)
                {
                    State = HostServiceRuntimeState.Running;
                    backoff = _options.AuthFailureInitialBackoff;

                    // Send periodic live heartbeat while awake so Backend always has truthful Host availability!
                    if (!_isSystemSuspended)
                    {
                        await ReportDeviceStatusAsync(
                            DeviceStatus.Online,
                            stoppingToken,
                            powerState: "Awake",
                            isSessionLocked: _isInteractiveSessionLocked);
                    }
                }
                else
                {
                    State = HostServiceRuntimeState.DegradedBackend;
                    Interlocked.Increment(ref _failedBackendAttempts);
                }

                await WaitControlLoopDelayAsync(_options.BackendPollInterval, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                State = HostServiceRuntimeState.DegradedBackend;
                Interlocked.Increment(ref _failedBackendAttempts);
                _logger.LogWarning(ex, "Backend connectivity unavailable in Host Service control loop; retrying in {Delay}s.", backoff.TotalSeconds);
                await WaitControlLoopDelayAsync(backoff, stoppingToken);
                backoff = NextBackoffWithJitter(backoff, _options.AuthFailureMaxBackoff);
            }
        }
    }

    private async Task<(bool Authenticated, bool IsRevoked, string Reason)> AuthenticateDeviceAsync(CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient();
        client.BaseAddress = new Uri(_config.BackendBaseUrl.TrimEnd('/'));
        var deviceId = _config.DeviceId!.Value;

        using var challengeRes = await client.PostAsJsonAsync("/api/devices/challenge", new DeviceChallengeRequestDto(deviceId), ct);
        if (challengeRes.StatusCode == HttpStatusCode.Forbidden)
        {
            return (false, IsRevoked: true, "Device rejected or revoked during challenge.");
        }
        challengeRes.EnsureSuccessStatusCode();

        var challenge = await challengeRes.Content.ReadFromJsonAsync<DeviceChallengeDto>(cancellationToken: ct)
            ?? throw new InvalidOperationException("Empty challenge payload from backend.");

        var protectedKey = await File.ReadAllBytesAsync(_config.IdentityFilePath, ct);
        var nonceBytes = Convert.FromBase64String(challenge.NonceBase64);
        var signature = _identityService.SignChallenge(protectedKey, nonceBytes);

        var authReq = new DeviceChallengeResponseDto(deviceId, challenge.NonceBase64, Convert.ToBase64String(signature));
        using var authRes = await client.PostAsJsonAsync("/api/devices/authenticate", authReq, ct);

        if (authRes.StatusCode == HttpStatusCode.Forbidden)
        {
            var body = await authRes.Content.ReadAsStringAsync(ct);
            var revoked = body.Contains("revoked", StringComparison.OrdinalIgnoreCase);
            return (false, revoked, body);
        }

        authRes.EnsureSuccessStatusCode();
        var authDto = await authRes.Content.ReadFromJsonAsync<DeviceAuthResponseDto>(cancellationToken: ct)
            ?? throw new InvalidOperationException("Empty authentication response from backend.");

        _accessToken = authDto.AccessToken;
        _tokenExpiresAt = authDto.ExpiresAt;

        var runtimeConfig = await _configStore.FetchRuntimeConfigAsync(client, _config, _accessToken, ct);
        await TryApplySignedServerMigrationAsync(runtimeConfig, ct);
        Interlocked.Increment(ref _successfulAuthCount);
        _logger.LogInformation("Device authenticated via ECDSA challenge-response (DeviceId={DeviceId}, TokenExpires={ExpiresAt}).",
            deviceId, _tokenExpiresAt);
        return (true, false, string.Empty);
    }

    internal async Task<bool> TryApplySignedServerMigrationAsync(
        RemoteDesktop.Contracts.Configuration.RuntimeConfigurationDto? runtimeConfig,
        CancellationToken ct)
    {
        var migration = runtimeConfig?.ServerMigration;
        if (migration is null
            || !string.Equals(migration.MigrationStatus, "Active", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(migration.ActiveBackendBaseUrl)
            || string.IsNullOrWhiteSpace(migration.SignatureBase64))
        {
            return false;
        }

        if (migration.ConfigVersion <= _config.LastAppliedConfigVersion)
            return false;

        var targetUrl = migration.ActiveBackendBaseUrl.Trim().TrimEnd('/');
        if (string.Equals(targetUrl, _config.BackendBaseUrl.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            _config.LastAppliedConfigVersion = migration.ConfigVersion;
            _configStore.Save(_config);
            return false;
        }

        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var targetUri)
            || (!string.Equals(targetUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                && !(string.Equals(targetUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && targetUri.IsLoopback)))
        {
            _logger.LogWarning("Rejected server migration target '{TargetUrl}': unsupported URL scheme.", targetUrl);
            return false;
        }

        try
        {
            var probeClient = _httpClientFactory.CreateClient();
            probeClient.Timeout = TimeSpan.FromSeconds(8);
            using var healthRes = await probeClient.GetAsync(new Uri(targetUri, "/api/health"), ct);
            if (!healthRes.IsSuccessStatusCode)
            {
                _logger.LogWarning("Server migration target '{TargetUrl}' failed health verification (HTTP {Status}); retaining current server '{Current}'.",
                    targetUrl, (int)healthRes.StatusCode, _config.BackendBaseUrl);
                return false;
            }

            _config.PreviousBackendBaseUrl = _config.BackendBaseUrl;
            _config.BackendBaseUrl = targetUrl;
            _config.LastAppliedConfigVersion = migration.ConfigVersion;
            _configStore.Save(_config);
            _forceHubReconnectAfterResume = true;
            _logger.LogInformation("Applied signed server configuration update v{Version}: migrated backend endpoint from '{Old}' to '{New}'.",
                migration.ConfigVersion, _config.PreviousBackendBaseUrl, _config.BackendBaseUrl);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not verify replacement server endpoint '{TargetUrl}'; retaining current server '{Current}'.",
                targetUrl, _config.BackendBaseUrl);
            return false;
        }
    }

    private async Task ReportDeviceStatusAsync(
        DeviceStatus status,
        CancellationToken ct,
        string? powerState = null,
        bool? isSessionLocked = null,
        string? reason = null)
    {
        if (string.IsNullOrWhiteSpace(_accessToken) || _config.DeviceId is null)
            return;

        var client = _httpClientFactory.CreateClient();
        client.BaseAddress = new Uri(_config.BackendBaseUrl.TrimEnd('/'));
        using var req = new HttpRequestMessage(HttpMethod.Patch, $"/api/devices/{_config.DeviceId}/status")
        {
            Content = JsonContent.Create(new UpdateDeviceStatusDto(status, ReportedPrivateIp: null, PowerState: powerState, IsSessionLocked: isSessionLocked, Reason: reason))
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _accessToken);
        using var res = await client.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            _logger.LogDebug("Device status update to {Status} returned HTTP {Code}.", status, (int)res.StatusCode);
        }
    }

    private async Task RejoinActiveSessionAfterHubConnectedAsync(bool isResume, CancellationToken ct)
    {
        if (ActiveAuthorisedSessionId is not Guid activeSessionId || activeSessionId == Guid.Empty)
            return;
        if (_hubConnection is not { State: HubConnectionState.Connected })
            return;

        try
        {
            await _hubConnection.InvokeAsync("JoinSessionChannel", activeSessionId, ct);
            var phase = isResume ? "HostResumed" : "HostChannelRejoined";
            var detail = isResume
                ? (_isInteractiveSessionLocked
                    ? "Host resumed from Windows Sleep and reconnected; waiting for Windows desktop unlock."
                    : "Host resumed from Windows Sleep and rejoined active session channel.")
                : "Host SignalR rejoined active session channel after reconnect.";
            await ReportWebRtcNegotiationStateAsync(
                new WebRtcNegotiationStateDto(
                    activeSessionId,
                    phase,
                    ActiveAuthorisedRelayOnly ? "relay" : "all",
                    _activeWebRtcSession?.ObservedCandidatePair?.LocalCandidateType,
                    _activeWebRtcSession?.ControllerMediaVerified ?? false,
                    detail,
                    DateTimeOffset.UtcNow),
                ct);
            if (isResume)
            {
                await ReportWebRtcNegotiationStateAsync(
                    new WebRtcNegotiationStateDto(
                        activeSessionId,
                        "HostChannelRejoined",
                        ActiveAuthorisedRelayOnly ? "relay" : "all",
                        _activeWebRtcSession?.ObservedCandidatePair?.LocalCandidateType,
                        false,
                        "Host ready to renegotiate WebRTC after Windows wake/reconnect.",
                        DateTimeOffset.UtcNow),
                    ct);
            }
            if (_options.EnableWebRtcHostPipeline
                && _activeWebRtcSession is { IsDisposed: false } session
                && session.SessionId == activeSessionId)
            {
                session.RequestRecoveryKeyFrame(isResume ? "HostPowerResume" : "SignallingReconnected");
            }
            await TryResendActiveSessionGrantToAgentAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to re-join session channel {SessionId} after SignalR connect/resume; checking if session ended or was revoked.", activeSessionId);
            if (ex.Message.Contains("denied", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("revoked", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("ended", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("terminal", StringComparison.OrdinalIgnoreCase))
            {
                ClearActiveAuthorisedSession(activeSessionId);
                await DisposeActiveWebRtcSessionAsync(activeSessionId);
                await BroadcastToAgentAsync(
                    AgentIpcMessageType.SessionRevocationCommand,
                    new SessionRevokePayload(activeSessionId, "Session is no longer active on backend after reconnect."),
                    CancellationToken.None);
            }
        }
    }

    private void ClearActiveAuthorisedSession(Guid? expectedSessionId)
    {
        lock (_sessionStateLock)
        {
            if (expectedSessionId is null || expectedSessionId == Guid.Empty || _activeAuthorisedSessionId == expectedSessionId)
            {
                _activeAuthorisedSessionId = null;
                _activeAuthorisedControllerUserId = Guid.Empty;
                _activeAuthorisedControllerIdentity = null;
                _activeAuthorisedControllerRole = null;
                _activeAuthorisedPermissions = DevicePermission.None;
                _activeAuthorisedViewScreen = false;
            }
        }
    }

    private async Task TryResendActiveSessionGrantToAgentAsync(CancellationToken ct)
    {
        SessionGrantPayload? grant = null;
        lock (_sessionStateLock)
        {
            if (_activeAuthorisedSessionId is Guid sid && sid != Guid.Empty)
            {
                grant = new SessionGrantPayload(
                    sid,
                    _activeAuthorisedControllerUserId,
                    _activeAuthorisedPermissions,
                    _activeAuthorisedRelayOnly,
                    _activeAuthorisedControllerIdentity,
                    _activeAuthorisedControllerRole);
            }
        }

        if (grant is not null && IsIpcClientConnected)
        {
            await BroadcastToAgentAsync(AgentIpcMessageType.SessionAuthorisationGrant, grant, ct);
        }
    }

    private async Task ConnectSignallingHubAsync(CancellationToken ct)
    {
        if (_hubConnection is not null)
        {
            await _hubConnection.DisposeAsync();
        }

        var hubUrl = $"{_config.BackendBaseUrl.TrimEnd('/')}/hubs/signalling";
        var hubBuilder = new HubConnectionBuilder()
            .WithUrl(hubUrl, options =>
            {
                options.AccessTokenProvider = async () =>
                {
                    try
                    {
                        if (_accessToken is null || _tokenExpiresAt <= DateTimeOffset.UtcNow.AddMinutes(2))
                        {
                            await AuthenticateDeviceAsync(CancellationToken.None);
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Token refresh during SignalR reconnect failed; retrying on next loop.");
                    }
                    return _accessToken;
                };
            })
            .AddJsonProtocol(opt => opt.PayloadSerializerOptions.Converters.Add(new JsonStringEnumConverter()));

        _hubConnection = _options.HubReconnectDelays is { Length: > 0 } delays
            ? hubBuilder.WithAutomaticReconnect(delays).Build()
            : hubBuilder.WithAutomaticReconnect().Build();

        _hubConnection.Reconnecting += ex =>
        {
            State = HostServiceRuntimeState.DegradedBackend;
            _logger.LogWarning(ex, "SignalR hub connection lost; attempting automatic reconnect.");
            return Task.CompletedTask;
        };

        _hubConnection.Closed += ex =>
        {
            if (State != HostServiceRuntimeState.Stopping && State != HostServiceRuntimeState.Revoked)
            {
                State = HostServiceRuntimeState.DegradedBackend;
                _logger.LogWarning(ex, "SignalR hub closed; control loop will recover connection.");
            }
            return Task.CompletedTask;
        };

        _hubConnection.Reconnected += async _ =>
        {
            State = HostServiceRuntimeState.Running;
            _logger.LogInformation("SignalR hub reconnected; rejoining active session channel and updating device status.");

            await RejoinActiveSessionAfterHubConnectedAsync(isResume: false, CancellationToken.None);

            try
            {
                await ReportDeviceStatusAsync(
                    ActiveAuthorisedSessionId is not null ? DeviceStatus.InSession : DeviceStatus.Online,
                    CancellationToken.None,
                    powerState: "Awake",
                    isSessionLocked: _isInteractiveSessionLocked);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to update device status after SignalR reconnect.");
            }
        };

        _hubConnection.On<SessionGrantPayload>("SessionAuthorised", async grant =>
        {
            _logger.LogInformation("Received SessionAuthorised for {SessionId} (RelayOnly={RelayOnly}, Perms={Perms}).",
                grant.SessionId, grant.RelayOnlyEnforced, grant.GrantedPermissions);

            Guid? previousSessionId;
            lock (_sessionStateLock)
            {
                previousSessionId = _activeAuthorisedSessionId;
                _activeAuthorisedSessionId = grant.SessionId;
                _activeAuthorisedControllerUserId = grant.ControllerUserId;
                _activeAuthorisedControllerIdentity = grant.ControllerIdentity;
                _activeAuthorisedControllerRole = grant.ControllerRole;
                _activeAuthorisedPermissions = grant.GrantedPermissions;
                _activeAuthorisedViewScreen = grant.GrantedPermissions.HasFlag(DevicePermission.ViewScreen);
                _activeAuthorisedRelayOnly = grant.RelayOnlyEnforced;
            }

            if (previousSessionId is Guid prevSession && prevSession != Guid.Empty && prevSession != grant.SessionId)
            {
                await DisposeActiveWebRtcSessionAsync(prevSession);
            }

            if (_hubConnection is not null && _hubConnection.State == HubConnectionState.Connected)
            {
                if (previousSessionId is Guid prevId && prevId != Guid.Empty && prevId != grant.SessionId)
                {
                    try
                    {
                        await _hubConnection.InvokeAsync("LeaveSessionChannel", prevId);
                    }
                    catch
                    {
                        // Best-effort cleanup of prior session group.
                    }
                }

                try
                {
                    await _hubConnection.InvokeAsync("JoinSessionChannel", grant.SessionId);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to join SignalR channel for session {SessionId}.", grant.SessionId);
                }
            }

            await BroadcastToAgentAsync(
                AgentIpcMessageType.SessionAuthorisationGrant,
                grant,
                CancellationToken.None);
        });

        _hubConnection.On<OfferDto>("ReceiveOffer", offer =>
        {
            if (!IsAuthorisedSession(offer.SessionId))
                return;

            OfferReceived?.Invoke(offer);
            if (_options.EnableWebRtcHostPipeline && IsAuthorisedFrameSession(offer.SessionId))
            {
                // Offload off SignalR receive dispatcher so outbound ForwardAnswer InvokeAsync does not deadlock the receive loop.
                _webRtcSignalQueue.Writer.TryWrite(() => HandleWebRtcOfferAsync(offer));
            }
        });

        _hubConnection.On<IceCandidateDto>("ReceiveIceCandidate", candidate =>
        {
            if (!IsAuthorisedSession(candidate.SessionId))
                return;

            IceCandidateReceived?.Invoke(candidate);
            if (_options.EnableWebRtcHostPipeline && IsAuthorisedFrameSession(candidate.SessionId))
            {
                _webRtcSignalQueue.Writer.TryWrite(() => HandleWebRtcIceCandidateAsync(candidate));
            }
        });

        _hubConnection.On<IceRestartRequestDto>("ReceiveIceRestart", restart =>
        {
            if (!IsAuthorisedSession(restart.SessionId))
                return;

            IceRestartRequested?.Invoke(restart);
            if (_options.EnableWebRtcHostPipeline && IsAuthorisedFrameSession(restart.SessionId))
            {
                _webRtcSignalQueue.Writer.TryWrite(() => HandleWebRtcIceRestartAsync(restart));
            }
        });

        _hubConnection.On<WebRtcNegotiationStateDto>("ReceiveWebRtcNegotiationState", state =>
        {
            if (IsAuthorisedSession(state.SessionId))
                WebRtcNegotiationStateReceived?.Invoke(state);
        });

        _hubConnection.On<ControllerMediaAcknowledgementDto>("ReceiveControllerMediaAcknowledgement", ack =>
        {
            if (!IsAuthorisedSession(ack.SessionId))
                return;

            ControllerMediaAcknowledgementReceived?.Invoke(ack);
            if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == ack.SessionId)
                session.RecordControllerAcknowledgement(ack);
        });

        _hubConnection.On<RemoteInputEventDto>("ReceiveRemoteInput", input =>
        {
            DevicePermission currentPerms;
            lock (_sessionStateLock)
            {
                if (input is null || input.SessionId == Guid.Empty || _activeAuthorisedSessionId != input.SessionId)
                    return;

                currentPerms = _activeAuthorisedPermissions;
            }

            if (!RemoteInputSessionGuard.TryValidatePayload(input, out _)
                || !RemoteInputSessionGuard.IsPermissionGrantedForEvent(input.Kind, currentPerms))
            {
                return;
            }

            RemoteInputReceived?.Invoke(input);
            // Forward input over HMAC-signed IPC to the interactive desktop Agent (never inject from Session 0).
            _webRtcSignalQueue.Writer.TryWrite(() => ForwardRemoteInputToAgentAsync(input, currentPerms));
        });

        _hubConnection.On<RemoteControlStateDto>("ReceiveRemoteControlState", state =>
        {
            if (state is null || !IsAuthorisedSession(state.SessionId))
                return;

            if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == state.SessionId)
            {
                var allowAudio = ActiveAuthorisedPermissions.HasFlag(DevicePermission.AudioAccess) && state.AudioEnabled;
                session.SetAudioEnabled(allowAudio);
            }
        });

        _hubConnection.On<SessionTerminationDto>("SessionRevoked", async termination =>
        {
            _logger.LogWarning("Received SessionRevoked for {SessionId}: {Reason}", termination.SessionId, termination.Reason);
            lock (_sessionStateLock)
            {
                if (termination.SessionId == Guid.Empty || _activeAuthorisedSessionId == termination.SessionId)
                {
                    _activeAuthorisedSessionId = null;
                    _activeAuthorisedPermissions = DevicePermission.None;
                    _activeAuthorisedViewScreen = false;
                }
            }

            await DisposeActiveWebRtcSessionAsync(termination.SessionId == Guid.Empty ? null : termination.SessionId);

            if (_hubConnection is not null && _hubConnection.State == HubConnectionState.Connected && termination.SessionId != Guid.Empty)
            {
                try
                {
                    await _hubConnection.InvokeAsync("LeaveSessionChannel", termination.SessionId);
                }
                catch
                {
                    // Best-effort group leave.
                }
            }

            await BroadcastToAgentAsync(
                AgentIpcMessageType.SessionRevocationCommand,
                new SessionRevokePayload(termination.SessionId, termination.Reason),
                CancellationToken.None);
        });

        _hubConnection.On<SessionTerminationDto>("DeviceRevoked", async termination =>
        {
            _logger.LogError("Received DeviceRevoked: {Reason}", termination.Reason);
            State = HostServiceRuntimeState.Revoked;
            lock (_sessionStateLock)
            {
                _activeAuthorisedSessionId = null;
                _activeAuthorisedPermissions = DevicePermission.None;
                _activeAuthorisedViewScreen = false;
            }
            _accessToken = null;
            _tokenExpiresAt = DateTimeOffset.MinValue;

            await DisposeActiveWebRtcSessionAsync(null);
            await BroadcastToAgentAsync(
                AgentIpcMessageType.SessionRevocationCommand,
                new SessionRevokePayload(Guid.Empty, termination.Reason),
                CancellationToken.None);

            if (_hubConnection is not null)
            {
                try
                {
                    await _hubConnection.StopAsync();
                }
                catch
                {
                    // Best-effort SignalR disconnect on device revocation.
                }
            }
        });

        await _hubConnection.StartAsync(ct);
        _logger.LogInformation("Host Service connected to SignalR hub.");
    }

    private async Task RunConsoleAgentSupervisorLoopAsync(CancellationToken stoppingToken)
    {
        uint previousObservedSession = 0;
        var nextAllowedLaunchUtc = DateTimeOffset.MinValue;
        var consecutiveLaunchFailures = 0;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await EvaluateConsoleAgentSupervisionStepAsync(
                    () => previousObservedSession,
                    v => previousObservedSession = v,
                    () => nextAllowedLaunchUtc,
                    v => nextAllowedLaunchUtc = v,
                    () => consecutiveLaunchFailures,
                    v => consecutiveLaunchFailures = v,
                    stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Console agent supervisor iteration failed.");
            }

            await Task.Delay(_options.AgentSupervisorPollInterval, stoppingToken);
        }
    }

    internal async Task EvaluateConsoleAgentSupervisionStepAsync(
        Func<uint> getPreviousSession,
        Action<uint> setPreviousSession,
        Func<DateTimeOffset> getNextAllowedLaunch,
        Action<DateTimeOffset> setNextAllowedLaunch,
        Func<int> getFailures,
        Action<int> setFailures,
        CancellationToken ct)
    {
        var activeSession = _sessionSupervisor.GetActiveConsoleSessionId();
        var prevSession = getPreviousSession();

        if (activeSession != prevSession)
        {
            _logger.LogInformation(
                "Active Windows console session changed from {PreviousSession} to {CurrentSession}.",
                prevSession,
                activeSession);
            setPreviousSession(activeSession);
            setFailures(0);
            setNextAllowedLaunch(DateTimeOffset.MinValue);

            if (prevSession is not 0 and not 0xFFFFFFFF && IsIpcClientConnected)
            {
                await BroadcastToAgentAsync(
                    AgentIpcMessageType.SessionRevocationCommand,
                    new SessionRevokePayload(Guid.Empty, "Interactive console session switched."),
                    ct);
            }
        }

        if (IsIpcClientConnected)
        {
            setFailures(0);
            setNextAllowedLaunch(DateTimeOffset.MinValue);
            return;
        }

        if (activeSession is 0 or 0xFFFFFFFF)
            return;

        if (_sessionSupervisor.IsAgentRunningInSession(activeSession))
            return;

        var now = DateTimeOffset.UtcNow;
        if (now < getNextAllowedLaunch())
            return;

        var expectedAgentPath = ResolveExpectedAgentExecutablePath();
        Interlocked.Increment(ref _agentLaunchAttempts);
        if (_sessionSupervisor.TryLaunchAgentInSession(activeSession, expectedAgentPath, out var msg))
        {
            _logger.LogInformation("Launched interactive Desktop Agent for session {SessionId}: {LaunchMessage}", activeSession, msg);
            var failures = getFailures();
            var delay = ScaleBackoff(_options.AgentInitialLaunchBackoff, _options.AgentMaxLaunchBackoff, failures);
            setFailures(Math.Min(failures + 1, 5));
            setNextAllowedLaunch(now.Add(delay));
        }
        else
        {
            var failures = getFailures();
            var delay = ScaleBackoff(_options.AgentInitialLaunchBackoff, _options.AgentMaxLaunchBackoff, failures);
            setFailures(Math.Min(failures + 1, 5));
            setNextAllowedLaunch(now.Add(delay));
            _logger.LogDebug("Console agent launch deferred for session {SessionId}: {Reason} (NextRetryIn={Delay}s)",
                activeSession, msg, delay.TotalSeconds);
        }
    }

    private async Task RunAgentIpcServerLoopAsync(CancellationToken stoppingToken)
    {
        var expectedAgentPath = ResolveExpectedAgentExecutablePath();
        var requireExeMatch = _options.RequireStrictAgentBinaryVerification && File.Exists(expectedAgentPath);

        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                if (!OperatingSystem.IsWindows())
                {
                    await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
                    continue;
                }

                var security = NamedPipeSecurityHelper.BuildRestrictedPipeSecurity();
                pipe = NamedPipeServerStreamAcl.Create(
                    _options.PipeName,
                    PipeDirection.InOut,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    16384,
                    16384,
                    security);

                await pipe.WaitForConnectionAsync(stoppingToken);

                if (!_pipeVerifier.VerifyConnectedAgentProcess(
                    pipe,
                    expectedAgentPath,
                    requireExeMatch,
                    out var clientPid,
                    out var clientSessionId,
                    out var actualExe,
                    out var failureReason))
                {
                    Interlocked.Increment(ref _rejectedIpcClients);
                    _logger.LogWarning("Rejected unauthorized pipe client connection: {Reason} (Exe={Exe}).", failureReason, actualExe);
                    await pipe.DisposeAsync();
                    continue;
                }

                Interlocked.Exchange(ref _activeAgentPipe, pipe);
                Interlocked.Exchange(ref _outboundSeq, 0);
                _logger.LogInformation("Verified pipe process connection (PID={Pid}, WindowsSession={Session}, Exe={Exe}).", clientPid, clientSessionId, actualExe);

                var authenticated = await HandleAgentPipeSessionAsync(pipe, (int)clientPid, (int)clientSessionId, stoppingToken);
                if (!authenticated)
                {
                    Interlocked.Increment(ref _rejectedIpcClients);
                    _logger.LogWarning("Agent pipe client (PID={Pid}) failed IPC challenge-response handshake.", clientPid);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                if (ex is InvalidDataException or JsonException)
                {
                    Interlocked.Increment(ref _rejectedIpcClients);
                }
                _logger.LogWarning(ex, "Interactive Agent Named Pipe connection ended; awaiting reconnect.");
            }
            finally
            {
                Interlocked.CompareExchange(ref _activeAgentPipe, null, pipe);
                if (pipe is not null)
                {
                    await pipe.DisposeAsync();
                }
            }

            if (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500), stoppingToken);
            }
        }
    }

    private async Task<bool> HandleAgentPipeSessionAsync(
        NamedPipeServerStream pipe,
        int osVerifiedPid,
        int osVerifiedSessionId,
        CancellationToken ct)
    {
        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        handshakeCts.CancelAfter(_options.HandshakeTimeout);

        var challengeNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var challengeSeq = Interlocked.Increment(ref _outboundSeq);
        await AgentIpcProtocol.WriteEnvelopeAsync(
            pipe,
            AgentIpcMessageType.ServiceChallenge,
            new ServiceChallengePayload(challengeNonce, _config.DeviceId ?? Guid.Empty, DateTimeOffset.UtcNow),
            _ipcSecret,
            challengeSeq,
            handshakeCts.Token);

        long expectedInboundSeq = 1;
        var firstMessage = await AgentIpcProtocol.ReadEnvelopeAsync(pipe, handshakeCts.Token);
        if (!AgentIpcProtocol.ValidateSignedEnvelope(firstMessage, _ipcSecret, expectedInboundSeq, out var envError)
            || firstMessage!.MessageType != AgentIpcMessageType.AgentHello)
        {
            _logger.LogWarning("Rejected AgentHello envelope: {Error}", envError);
            return false;
        }

        expectedInboundSeq = firstMessage.SequenceNumber + 1;
        var hello = JsonSerializer.Deserialize<AgentHelloPayload>(firstMessage.PayloadJson);
        if (hello is null
            || hello.ProcessId != osVerifiedPid
            || hello.WindowsSessionId != osVerifiedSessionId
            || !AgentIpcProtocol.VerifyHelloProof(_ipcSecret, challengeNonce, hello))
        {
            var ackSeq = Interlocked.Increment(ref _outboundSeq);
            await AgentIpcProtocol.WriteEnvelopeAsync(
                pipe,
                AgentIpcMessageType.ServiceAck,
                new ServiceAckPayload(false, _config.DeviceId ?? Guid.Empty, "Invalid IPC challenge-response proof or PID/Session mismatch."),
                _ipcSecret,
                ackSeq,
                handshakeCts.Token);
            return false;
        }

        var okSeq = Interlocked.Increment(ref _outboundSeq);
        await AgentIpcProtocol.WriteEnvelopeAsync(
            pipe,
            AgentIpcMessageType.ServiceAck,
            new ServiceAckPayload(true, _config.DeviceId ?? Guid.Empty, "Host Service IPC authenticated."),
            _ipcSecret,
            okSeq,
            handshakeCts.Token);

        // Immediately restore any active authorised session onto the newly connected/restarted interactive Agent
        // so wake, unlock, or transient Agent restart seamlessly resumes capture and remote input!
        await TryResendActiveSessionGrantToAgentAsync(ct);

        using var pipeSessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var outboundFrameChannel = Channel.CreateBounded<RemoteDesktop.Contracts.Signalling.CaptureFramePreviewDto>(
            new BoundedChannelOptions(1)
            {
                SingleReader = true,
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.DropOldest
            });

        var frameForwardTask = Task.Run(async () =>
        {
            await foreach (var dto in outboundFrameChannel.Reader.ReadAllAsync(pipeSessionCts.Token))
            {
                if (!IsAuthorisedFrameSession(dto.SessionId) || _hubConnection is not { State: HubConnectionState.Connected })
                    continue;

                try
                {
                    await _hubConnection.InvokeAsync("ForwardCapturedFrame", dto, pipeSessionCts.Token);
                }
                catch (OperationCanceledException) when (pipeSessionCts.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Unable to forward captured frame preview for session {SessionId}.", dto.SessionId);
                }
            }
        }, CancellationToken.None);

        try
        {
            while (pipe.IsConnected && !ct.IsCancellationRequested)
            {
                using var readTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readTimeoutCts.CancelAfter(_options.PipeMessageReadTimeout);

                AgentIpcEnvelope? msg;
                try
                {
                    msg = await AgentIpcProtocol.ReadEnvelopeAsync(pipe, readTimeoutCts.Token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    _logger.LogWarning("Agent IPC pipe read timed out after {TimeoutSeconds}s; disconnecting idle client.",
                        _options.PipeMessageReadTimeout.TotalSeconds);
                    break;
                }

                if (msg is null)
                    break;

                if (!AgentIpcProtocol.ValidateSignedEnvelope(msg, _ipcSecret, expectedInboundSeq, out var msgError))
                {
                    Interlocked.Increment(ref _rejectedIpcClients);
                    _logger.LogWarning("Dropped invalid/replayed IPC message from agent: {Error}", msgError);
                    break;
                }

                expectedInboundSeq = msg.SequenceNumber + 1;

                switch (msg.MessageType)
                {
                    case AgentIpcMessageType.Heartbeat:
                        var hb = JsonSerializer.Deserialize<AgentHeartbeatPayload>(msg.PayloadJson);
                        _logger.LogDebug("Agent heartbeat from Windows Session {SessionId}.", hb?.WindowsSessionId);
                        await BroadcastToAgentAsync(
                            AgentIpcMessageType.Heartbeat,
                            new AgentHeartbeatPayload(osVerifiedSessionId, _activeAuthorisedSessionId, DateTimeOffset.UtcNow),
                            ct);
                        break;
                    case AgentIpcMessageType.ConsoleSessionStatus:
                        var cs = JsonSerializer.Deserialize<ConsoleSessionStatusPayload>(msg.PayloadJson);
                        if (cs is not null)
                        {
                            _isInteractiveSessionLocked = cs.IsLocked;
                            _logger.LogInformation("Agent console session {SessionId} status: Locked={Locked}, Active={Active}.",
                                cs.WindowsSessionId, cs.IsLocked, cs.IsConsoleActive);

                            _ = Task.Run(async () =>
                            {
                                try
                                {
                                    await ReportDeviceStatusAsync(
                                        ActiveAuthorisedSessionId is not null ? DeviceStatus.InSession : DeviceStatus.Online,
                                        CancellationToken.None,
                                        powerState: _isSystemSuspended ? "Suspend" : "Awake",
                                        isSessionLocked: cs.IsLocked,
                                        reason: cs.IsLocked ? "Windows interactive session locked." : "Windows interactive session unlocked.");

                                    if (ActiveAuthorisedSessionId is Guid activeSid && activeSid != Guid.Empty && _hubConnection is { State: HubConnectionState.Connected })
                                    {
                                        await ReportWebRtcNegotiationStateAsync(
                                            new WebRtcNegotiationStateDto(
                                                activeSid,
                                                cs.IsLocked ? "HostLocked" : "HostUnlocked",
                                                ActiveAuthorisedRelayOnly ? "relay" : "all",
                                                _activeWebRtcSession?.ObservedCandidatePair?.LocalCandidateType,
                                                !cs.IsLocked && (_activeWebRtcSession?.ControllerMediaVerified ?? false),
                                                cs.IsLocked
                                                    ? "Host Windows desktop is locked; waiting for owner to unlock."
                                                    : "Host Windows desktop unlocked; resuming screen capture and input.",
                                                DateTimeOffset.UtcNow),
                                            CancellationToken.None);

                                        if (!cs.IsLocked && _activeWebRtcSession is { IsDisposed: false } s && s.SessionId == activeSid)
                                        {
                                            s.RequestRecoveryKeyFrame("WindowsSessionUnlocked");
                                        }
                                    }
                                }
                                catch
                                {
                                    // Best-effort status sync on lock/unlock.
                                }
                            });
                        }
                        break;
                    case AgentIpcMessageType.PowerStateChanged:
                        var pwr = JsonSerializer.Deserialize<HostPowerEventPayload>(msg.PayloadJson);
                        if (pwr is not null && !string.IsNullOrWhiteSpace(pwr.PowerEvent))
                        {
                            _ = Task.Run(() => HandlePowerEventAsync(pwr.PowerEvent, CancellationToken.None));
                        }
                        break;
                    case AgentIpcMessageType.MediaStatusReport:
                        var media = JsonSerializer.Deserialize<MediaStatusPayload>(msg.PayloadJson);
                        _logger.LogInformation("Agent media status for {SessionId}: {Detail}", media?.SessionId, media?.Detail);
                        break;
                    case AgentIpcMessageType.CaptureFramePreview:
                        var frame = JsonSerializer.Deserialize<CaptureFramePreviewPayload>(msg.PayloadJson);
                        if (frame is not null
                            && IsAuthorisedFrameSession(frame.SessionId)
                            && !string.IsNullOrWhiteSpace(frame.JpegBase64)
                            && frame.JpegBase64.Length <= 160_000
                            && frame.Width is > 0 and <= 16384
                            && frame.Height is > 0 and <= 16384
                            && _hubConnection is { State: HubConnectionState.Connected })
                        {
                            outboundFrameChannel.Writer.TryWrite(new RemoteDesktop.Contracts.Signalling.CaptureFramePreviewDto(
                                frame.SessionId,
                                frame.MonitorIndex,
                                frame.Width,
                                frame.Height,
                                frame.ProviderName,
                                frame.FrameNumber,
                                frame.JpegBase64,
                                frame.CapturedAtUtc));
                        }
                        break;
                    case AgentIpcMessageType.CaptureDiagnostics:
                        var diag = JsonSerializer.Deserialize<CaptureDiagnosticsPayload>(msg.PayloadJson);
                        if (diag is not null
                            && IsAuthorisedFrameSession(diag.SessionId)
                            && _hubConnection is { State: HubConnectionState.Connected })
                        {
                            try
                            {
                                await _hubConnection.InvokeAsync(
                                    "ForwardCaptureDiagnostics",
                                    new RemoteDesktop.Contracts.Signalling.CaptureDiagnosticsDto(
                                        diag.SessionId,
                                        diag.ProviderName,
                                        diag.MonitorIndex,
                                        diag.Width,
                                        diag.Height,
                                        diag.CapturedFrames,
                                        diag.ActualFps,
                                        diag.Status,
                                        diag.LastError,
                                        diag.IsSessionUnavailable),
                                    ct);
                            }
                            catch (Exception ex)
                            {
                                _logger.LogDebug(ex, "Unable to forward capture diagnostics for session {SessionId}.", diag.SessionId);
                            }
                        }
                        break;
                    case AgentIpcMessageType.RemoteInputStatus:
                        var inputStatus = JsonSerializer.Deserialize<RemoteInputStatusPayload>(msg.PayloadJson);
                        if (inputStatus?.Diagnostics is not null
                            && IsAuthorisedSession(inputStatus.Diagnostics.SessionId)
                            && _hubConnection is { State: HubConnectionState.Connected })
                        {
                            try
                            {
                                await _hubConnection.InvokeAsync("ReportRemoteInputDiagnostics", inputStatus.Diagnostics, ct);
                            }
                            catch (Exception ex)
                            {
                                _logger.LogDebug(ex, "Unable to forward remote input diagnostics for session {SessionId}.", inputStatus.Diagnostics.SessionId);
                            }
                        }
                        break;
                    case AgentIpcMessageType.LocalSessionStopRequest:
                        var stopReq = JsonSerializer.Deserialize<LocalSessionStopPayload>(msg.PayloadJson);
                        if (stopReq is not null)
                        {
                            var sidToRevoke = stopReq.SessionId != Guid.Empty
                                ? stopReq.SessionId
                                : (ActiveAuthorisedSessionId ?? Guid.Empty);
                            var reason = string.IsNullOrWhiteSpace(stopReq.Reason)
                                ? "Stopped and revoked locally by Host desktop user."
                                : stopReq.Reason;

                            _logger.LogWarning("Host Agent requested immediate local Stop & Revoke for session {SessionId}: {Reason}", sidToRevoke, reason);

                            if (sidToRevoke != Guid.Empty && _hubConnection is { State: HubConnectionState.Connected })
                            {
                                try
                                {
                                    await _hubConnection.InvokeAsync(
                                        "RequestLocalHostSessionRevoke",
                                        new SessionTerminationDto(sidToRevoke, reason),
                                        ct);
                                }
                                catch (Exception ex)
                                {
                                    _logger.LogWarning(ex, "Failed notifying Backend of local Host session revocation for {SessionId}.", sidToRevoke);
                                }
                            }

                            lock (_sessionStateLock)
                            {
                                if (sidToRevoke == Guid.Empty || _activeAuthorisedSessionId == sidToRevoke)
                                {
                                    _activeAuthorisedSessionId = null;
                                    _activeAuthorisedPermissions = DevicePermission.None;
                                    _activeAuthorisedViewScreen = false;
                                }
                            }

                            await DisposeActiveWebRtcSessionAsync(sidToRevoke == Guid.Empty ? null : sidToRevoke);
                            await BroadcastToAgentAsync(
                                AgentIpcMessageType.SessionRevocationCommand,
                                new SessionRevokePayload(sidToRevoke, reason),
                                CancellationToken.None);
                        }
                        break;
                }
            }
        }
        finally
        {
            outboundFrameChannel.Writer.TryComplete();
            await pipeSessionCts.CancelAsync();
            await frameForwardTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        return true;
    }

    private bool IsAuthorisedSession(Guid sessionId)
    {
        if (sessionId == Guid.Empty)
            return false;

        lock (_sessionStateLock)
        {
            return _activeAuthorisedSessionId == sessionId;
        }
    }

    private bool IsAuthorisedFrameSession(Guid sessionId)
    {
        if (sessionId == Guid.Empty)
            return false;

        lock (_sessionStateLock)
        {
            return _activeAuthorisedSessionId == sessionId && _activeAuthorisedViewScreen;
        }
    }

    public async Task SendWebRtcAnswerAsync(RemoteDesktop.Contracts.Signalling.AnswerDto answer, CancellationToken ct = default)
    {
        if (!IsAuthorisedSession(answer.SessionId))
            throw new InvalidOperationException("Cannot send WebRTC answer outside an authorised host session.");
        if (_hubConnection is not { State: HubConnectionState.Connected })
            throw new InvalidOperationException("SignalR hub connection is not active.");

        await _hubConnection.InvokeAsync("ForwardAnswer", answer, ct);
    }

    public async Task SendWebRtcIceCandidateAsync(RemoteDesktop.Contracts.Signalling.IceCandidateDto candidate, CancellationToken ct = default)
    {
        if (!IsAuthorisedSession(candidate.SessionId))
            throw new InvalidOperationException("Cannot send ICE candidate outside an authorised host session.");
        if (_hubConnection is not { State: HubConnectionState.Connected })
            throw new InvalidOperationException("SignalR hub connection is not active.");

        await _hubConnection.InvokeAsync("ForwardIceCandidate", candidate, ct);
    }

    public async Task ReportWebRtcNegotiationStateAsync(WebRtcNegotiationStateDto state, CancellationToken ct = default)
    {
        if (!IsAuthorisedSession(state.SessionId))
            throw new InvalidOperationException("Cannot report negotiation state outside an authorised host session.");
        if (_hubConnection is not null && _hubConnection.State == HubConnectionState.Connected)
        {
            await _hubConnection.InvokeAsync("ReportWebRtcNegotiationState", state, ct);
            return;
        }

        throw new InvalidOperationException("SignalR hub connection is not active.");
    }

    private async Task ReportAdaptiveQualityStatusAsync(AdaptiveQualityStatusDto status, CancellationToken ct)
    {
        var enriched = status with
        {
            IceRestartCount = Math.Max(status.IceRestartCount, Volatile.Read(ref _cumulativeIceRestartCount))
        };
        AdaptiveQualityStatusUpdated?.Invoke(enriched);

        if (_hubConnection is not null && _hubConnection.State == HubConnectionState.Connected)
        {
            await _hubConnection.InvokeAsync("ReportAdaptiveQualityStatus", enriched, ct);
        }
    }

    private void HandleOsNetworkAddressChanged()
    {
        if (!_options.EnableWebRtcHostPipeline || State is HostServiceRuntimeState.Stopping or HostServiceRuntimeState.Stopped or HostServiceRuntimeState.Revoked)
            return;

        // Wake the backend control loop immediately when a network interface comes back (e.g., Wi-Fi/Ethernet restored after sleep or disconnect)
        if (_hubConnection is null || _hubConnection.State != HubConnectionState.Connected)
        {
            SignalControlLoopWake();
        }

        if (ActiveAuthorisedSessionId is not Guid sessionId || sessionId == Guid.Empty)
            return;

        var nowTicks = Environment.TickCount64;
        var prevTicks = Volatile.Read(ref _lastNetworkChangeTicks);
        if (nowTicks - prevTicks < 500)
            return;

        Volatile.Write(ref _lastNetworkChangeTicks, nowTicks);
        _webRtcSignalQueue.Writer.TryWrite(async () =>
        {
            if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == sessionId)
            {
                session.RequestRecoveryKeyFrame("HostNetworkAddressChanged");
                await ReportWebRtcNegotiationStateAsync(
                    new WebRtcNegotiationStateDto(
                        sessionId,
                        "NetworkChanged",
                        ActiveAuthorisedRelayOnly ? "relay" : "all",
                        session.ObservedCandidatePair?.LocalCandidateType,
                        session.ControllerMediaVerified,
                        "Host observed network interface address change; requested keyframe and notified signalling.",
                        DateTimeOffset.UtcNow),
                    CancellationToken.None).ConfigureAwait(false);
            }
        });
    }

    private async Task RunWebRtcSignallingWorkerLoopAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var work in _webRtcSignalQueue.Reader.ReadAllAsync(stoppingToken))
            {
                try
                {
                    await work();
                }
                catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogWarning(ex, "Unhandled error processing queued WebRTC signalling task.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }

        // Wait cleanly until cancellation so ExecuteAsync does not treat queue completion before StopAsync finishes as unexpected exit.
        await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    private async Task<IceServerConfigDto> FetchSessionIceConfigAsync(Guid sessionId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_accessToken))
            throw new InvalidOperationException("Host device access token is unavailable for WebRTC ICE configuration.");

        var client = _httpClientFactory.CreateClient();
        client.BaseAddress = new Uri(_config.BackendBaseUrl.TrimEnd('/'));
        using var req = new HttpRequestMessage(HttpMethod.Post, $"/api/sessions/{sessionId}/ice-config");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _accessToken);

        using var res = await client.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            var body = await res.Content.ReadAsStringAsync(ct);
            throw new InvalidOperationException($"Failed to retrieve ICE configuration for session {sessionId} (HTTP {(int)res.StatusCode}): {body}");
        }

        var iceConfig = await res.Content.ReadFromJsonAsync<IceServerConfigDto>(
            new JsonSerializerOptions(JsonSerializerDefaults.Web),
            ct);
        return iceConfig ?? throw new InvalidOperationException("Backend returned empty ICE configuration payload.");
    }

    private async Task HandleWebRtcOfferAsync(OfferDto offer)
    {
        await _webRtcSessionLock.WaitAsync();
        try
        {
            if (!IsAuthorisedFrameSession(offer.SessionId))
            {
                _logger.LogWarning("Ignoring WebRTC offer for session {SessionId} because ViewScreen session is not active.", offer.SessionId);
                return;
            }

            if (_activeWebRtcSession is not null &&
                (_activeWebRtcSession.SessionId != offer.SessionId || _activeWebRtcSession.IsDisposed))
            {
                await _activeWebRtcSession.DisposeAsync();
                _activeWebRtcSession = null;
            }

            if (_activeWebRtcSession is null)
            {
                var iceConfig = await FetchSessionIceConfigAsync(offer.SessionId, CancellationToken.None);
                var policy = string.Equals(iceConfig.IceTransportPolicy, "relay", StringComparison.OrdinalIgnoreCase)
                             || ActiveAuthorisedRelayOnly
                    ? IceTransportPolicy.RelayOnly
                    : IceTransportPolicy.All;

                var captureManager = _options.WebRtcCaptureManagerOverride
                    ?? new CaptureManager(CaptureManager.CreateDefaultWindowsProviders());

                var perms = ActiveAuthorisedPermissions;
                var enableAudio = _options.EnableWebRtcAudio && perms.HasFlag(DevicePermission.AudioAccess);
                IAudioCaptureSource? audioSource = null;
                if (enableAudio)
                {
#if WINDOWS10_0_19041_0_OR_GREATER
                    audioSource = _options.WebRtcAudioCaptureSourceFactory?.Invoke()
                        ?? (OperatingSystem.IsWindows() ? new RemoteDesktop.Media.Windows.WasapiLoopbackCaptureSource() : null);
#else
                    audioSource = _options.WebRtcAudioCaptureSourceFactory?.Invoke();
#endif
                }

                _activeWebRtcSession = new WebRtcHostMediaSession(
                    offer.SessionId,
                    iceConfig,
                    policy,
                    _options.WebRtcQualityConfig,
                    _options.WebRtcCaptureOptions,
                    captureManager,
                    sendAnswerAsync: SendWebRtcAnswerAsync,
                    sendIceCandidateAsync: SendWebRtcIceCandidateAsync,
                    reportStateAsync: ReportWebRtcNegotiationStateAsync,
                    logInfo: msg => _logger.LogInformation("{WebRtcMessage}", msg),
                    logWarning: msg => _logger.LogWarning("{WebRtcMessage}", msg),
                    reportAdaptiveQualityAsync: ReportAdaptiveQualityStatusAsync,
                    audioCaptureSource: audioSource,
                    enableAudioTrack: enableAudio && audioSource is not null,
                    grantedPermissions: perms);
            }

            await _activeWebRtcSession.ApplyRemoteOfferAndCreateAnswerAsync(offer.Sdp, CancellationToken.None);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error handling WebRTC offer for session {SessionId}.", offer.SessionId);
        }
        finally
        {
            _webRtcSessionLock.Release();
        }
    }

    private async Task HandleWebRtcIceCandidateAsync(IceCandidateDto candidate)
    {
        await _webRtcSessionLock.WaitAsync();
        try
        {
            if (_activeWebRtcSession is { IsDisposed: false } session &&
                session.SessionId == candidate.SessionId &&
                IsAuthorisedFrameSession(candidate.SessionId))
            {
                await session.AddRemoteIceCandidateAsync(candidate, CancellationToken.None);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error applying remote ICE candidate for session {SessionId}.", candidate.SessionId);
        }
        finally
        {
            _webRtcSessionLock.Release();
        }
    }

    private async Task HandleWebRtcIceRestartAsync(IceRestartRequestDto restart)
    {
        await _webRtcSessionLock.WaitAsync();
        try
        {
            if (!IsAuthorisedFrameSession(restart.SessionId))
                return;

            lock (_sessionStateLock)
            {
                if (_cumulativeRestartSessionId != restart.SessionId)
                {
                    _cumulativeRestartSessionId = restart.SessionId;
                    _cumulativeIceRestartCount = 0;
                }
                _cumulativeIceRestartCount++;
            }

            if (restart.Reason.StartsWith("Rebuild:", StringComparison.OrdinalIgnoreCase))
            {
                if (_activeWebRtcSession is { SessionId: var existingSid } existing && existingSid == restart.SessionId)
                {
                    _activeWebRtcSession = null;
                    await existing.DisposeAsync();
                }

                await ReportWebRtcNegotiationStateAsync(
                    new WebRtcNegotiationStateDto(
                        restart.SessionId,
                        "IceRestarting",
                        ActiveAuthorisedRelayOnly ? "relay" : "all",
                        null,
                        false,
                        $"Host prepared fresh peer connection for coordinated recovery: {restart.Reason}",
                        DateTimeOffset.UtcNow),
                    CancellationToken.None);
                return;
            }

            if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == restart.SessionId)
            {
                await session.HandleIceRestartAsync(restart, CancellationToken.None);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error handling WebRTC ICE restart for session {SessionId}.", restart.SessionId);
        }
        finally
        {
            _webRtcSessionLock.Release();
        }
    }

    private async Task DisposeActiveWebRtcSessionAsync(Guid? expectedSessionId)
    {
        await _webRtcSessionLock.WaitAsync();
        try
        {
            if (_activeWebRtcSession is null)
                return;

            if (expectedSessionId is Guid targetId && _activeWebRtcSession.SessionId != targetId)
                return;

            var session = _activeWebRtcSession;
            _activeWebRtcSession = null;
            await session.DisposeAsync();
        }
        finally
        {
            _webRtcSessionLock.Release();
        }
    }

    internal DevicePermission ActiveAuthorisedPermissions
    {
        get
        {
            lock (_sessionStateLock)
            {
                return _activeAuthorisedPermissions;
            }
        }
    }

    private async Task ForwardRemoteInputToAgentAsync(RemoteInputEventDto input, DevicePermission grantedPermissions)
    {
        try
        {
            await BroadcastToAgentAsync(
                AgentIpcMessageType.RemoteInputCommand,
                new RemoteInputCommandPayload(input, grantedPermissions),
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to forward remote input command to Agent.");
        }
    }

    internal bool ActiveAuthorisedRelayOnly
    {
        get
        {
            lock (_sessionStateLock)
            {
                return _activeAuthorisedRelayOnly;
            }
        }
    }

    public Task SendToAgentForTestAsync<T>(AgentIpcMessageType type, T payload, CancellationToken ct) =>
        BroadcastToAgentAsync(type, payload, ct);

    private async Task BroadcastToAgentAsync<T>(AgentIpcMessageType type, T payload, CancellationToken ct)
    {
        var pipe = Volatile.Read(ref _activeAgentPipe);
        if (pipe is null || !pipe.IsConnected)
            return;

        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        writeCts.CancelAfter(_options.PipeWriteTimeout);

        await _pipeWriteLock.WaitAsync(writeCts.Token);
        try
        {
            if (pipe.IsConnected)
            {
                var seq = Interlocked.Increment(ref _outboundSeq);
                await AgentIpcProtocol.WriteEnvelopeAsync(pipe, type, payload, _ipcSecret, seq, writeCts.Token);
            }
        }
        finally
        {
            _pipeWriteLock.Release();
        }
    }

    private static TimeSpan NextBackoffWithJitter(TimeSpan current, TimeSpan max)
    {
        var maxMs = Math.Max(1.0, max.TotalMilliseconds);
        var minMs = Math.Min(Math.Max(1.0, current.TotalMilliseconds), maxMs);
        var doubledMs = Math.Min(current.TotalMilliseconds * 2.0, maxMs);
        var jitterFactor = 0.85 + (Random.Shared.NextDouble() * 0.30);
        return TimeSpan.FromMilliseconds(Math.Clamp(doubledMs * jitterFactor, minMs, maxMs));
    }

    private static TimeSpan ScaleBackoff(TimeSpan initial, TimeSpan max, int failures)
    {
        var multiplier = Math.Pow(2, Math.Clamp(failures, 0, 5));
        return TimeSpan.FromMilliseconds(Math.Min(initial.TotalMilliseconds * multiplier, max.TotalMilliseconds));
    }

    private static string ResolveExpectedAgentExecutablePath()
    {
        var baseDir = AppContext.BaseDirectory;
        foreach (var candidate in new[]
        {
            Path.Combine(baseDir, "LeoConnect.Host.Agent.exe"),
            Path.Combine(baseDir, "RemoteDesktop.Host.Agent.exe"),
            Path.Combine(baseDir, "Agent", "LeoConnect.Host.Agent.exe"),
            Path.Combine(baseDir, "Agent", "RemoteDesktop.Host.Agent.exe")
        })
        {
            if (File.Exists(candidate))
                return candidate;
        }

        return Path.Combine(baseDir, "LeoConnect.Host.Agent.exe");
    }
}
