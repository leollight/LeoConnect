using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Reflection;
using System.Threading.Channels;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.DependencyInjection;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Credits;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Audio;
using RemoteDesktop.Media.WebRtc;
using RemoteDesktop.Security;

namespace RemoteDesktop.Controller.Services;

public sealed record BackendConnectivityDiagnostics(
    bool Reachable,
    bool UsesTls,
    bool RequiresTlsWarning,
    int? StatusCode,
    string Category,
    string Message);

public sealed class AuthApiException : InvalidOperationException
{
    public AuthApiException(
        string message,
        int statusCode,
        string? errorCode = null,
        bool canResendVerification = false,
        string? email = null,
        bool emailTwoFactorRequired = false,
        Guid? emailTwoFactorChallengeId = null)
        : base(message)
    {
        StatusCode = statusCode;
        ErrorCode = errorCode ?? string.Empty;
        CanResendVerification = canResendVerification;
        Email = email;
        EmailTwoFactorRequired = emailTwoFactorRequired;
        EmailTwoFactorChallengeId = emailTwoFactorChallengeId;
    }

    public int StatusCode { get; }
    public string ErrorCode { get; }
    public bool CanResendVerification { get; }
    public string? Email { get; }
    public bool EmailTwoFactorRequired { get; }
    public Guid? EmailTwoFactorChallengeId { get; }
}

public sealed class SessionClient : IAsyncDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromSeconds(20) };
    private readonly ControllerConfigStore _configStore;
    private readonly TimeSpan[]? _hubReconnectDelays;
    private readonly ReconnectBackoffPolicy _recoveryBackoff;
    private readonly TimeSpan _recoveryGracePeriod;
    private readonly Func<IAudioPlaybackSink>? _audioPlaybackSinkFactory;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly SemaphoreSlim _webRtcSessionLock = new(1, 1);
    private readonly SemaphoreSlim _recoveryLock = new(1, 1);
    private readonly object _webRtcWorkerSync = new();
    private readonly object _recoveryStateSync = new();
    private readonly NetworkAddressChangedEventHandler _networkAddressChangedHandler;
    private Channel<Func<Task>>? _webRtcSignalQueue;
    private Task? _webRtcSignalWorkerTask;
    private CancellationTokenSource? _webRtcSignalWorkerCts;
    private CancellationTokenSource? _activeSessionRecoveryCts;
    private WebRtcControllerMediaSession? _activeWebRtcSession;
    private HubConnection? _hubConnection;
    private LoginResponseDto? _auth;
    private string _backendBaseUrl = string.Empty;
    private Guid _controllerDeviceId;
    private string _controllerDeviceName = Environment.MachineName;
    private string _controllerKeyFingerprint = string.Empty;
    private ControllerDeviceDto? _currentControllerDevice;
    private ControllerTrustStatus _currentControllerTrustStatus = ControllerTrustStatus.PendingApproval;
    private DateTimeOffset? _stepUpValidUntilUtc;
    private Guid? _activeSessionId;
    private Guid? _activeHostDeviceId;
    private string? _activeHostDisplayName;
    private DeviceStatus _lastKnownHostStatus = DeviceStatus.Offline;
    private DevicePermission _activeSessionPermissions = DevicePermission.None;
    private bool _remoteAudioEnabled = true;
    private IceTransportPolicy _activeSessionIcePolicy = IceTransportPolicy.All;
    private DateTimeOffset? _recoveryDeadlineUtc;
    private volatile bool _recoveryCancelledByUser;
    private volatile bool _intentionalDisconnectInProgress;
    private SessionRecoveryProgressDto? _lastRecoveryProgress;
    private long _lastFrameNumber;
    private long _inputSequence;
    private long _lastNetworkChangeTicks;
    private int _sessionIceRestartCount;
    private int _reconnectAttemptCount;
    private int _consecutiveRecoveryFailures;
    private int _disposed;

    public SessionClient()
        : this(configStore: null, hubReconnectDelays: null, recoveryBackoff: null, audioPlaybackSinkFactory: null, recoveryGracePeriod: null)
    {
    }

    public SessionClient(
        ControllerConfigStore? configStore,
        TimeSpan[]? hubReconnectDelays = null,
        ReconnectBackoffPolicy? recoveryBackoff = null,
        Func<IAudioPlaybackSink>? audioPlaybackSinkFactory = null,
        TimeSpan? recoveryGracePeriod = null)
    {
        _configStore = configStore ?? new ControllerConfigStore();
        _hubReconnectDelays = hubReconnectDelays;
        _audioPlaybackSinkFactory = audioPlaybackSinkFactory
            ?? (OperatingSystem.IsWindows() ? () => new RemoteDesktop.Media.Windows.WasapiAudioPlaybackSink() : null);
        _recoveryBackoff = recoveryBackoff ?? new ReconnectBackoffPolicy(
            initialDelay: TimeSpan.FromSeconds(2),
            maxDelay: TimeSpan.FromSeconds(30),
            maxAttempts: 12,
            multiplier: 1.8,
            jitterFactor: 0.2);
        _recoveryGracePeriod = recoveryGracePeriod is { } grace && grace > TimeSpan.Zero
            ? grace
            : TimeSpan.FromMinutes(5);

        var cfg = _configStore.Load();
        _controllerDeviceId = cfg.ControllerDeviceId;
        _controllerDeviceName = string.IsNullOrWhiteSpace(cfg.ControllerDeviceName)
            ? Environment.MachineName
            : cfg.ControllerDeviceName;
        _controllerKeyFingerprint = cfg.ControllerKeyFingerprint;

        _networkAddressChangedHandler = (_, _) => HandleOsNetworkAddressChanged();
        NetworkChange.NetworkAddressChanged += _networkAddressChangedHandler;
    }

    public event Action<DeviceDto>? DeviceUpdated;
    public event Action<SessionDto>? SessionUpdated;
    public event Action<PermissionDto>? PermissionUpdated;
    public event Action<AuditEventDto>? AuditCreated;
    public event Action<ControllerDeviceDto>? ControllerDeviceUpdated;
    public event Action<InvitationSummaryDto>? InvitationUpdated;
    public event Action<HubConnectionState>? HubStateChanged;
    public event Action<CaptureFramePreviewDto>? CapturedFrameReceived;
    public event Action<CaptureDiagnosticsDto>? CaptureDiagnosticsReceived;
    public event Action<OfferDto>? OfferReceived;
    public event Action<AnswerDto>? AnswerReceived;
    public event Action<IceCandidateDto>? IceCandidateReceived;
    public event Action<IceRestartRequestDto>? IceRestartRequested;
    public event Action<WebRtcNegotiationStateDto>? WebRtcNegotiationStateReceived;
    public event Action<AdaptiveQualityStatusDto>? AdaptiveQualityStatusReceived;
    public event Action<RemoteInputDiagnosticsDto>? RemoteInputDiagnosticsReceived;
    public event Action<DecodedBgr24Frame>? WebRtcFrameDecoded;
    public event Action<ControllerMediaDiagnosticsSnapshot>? WebRtcDiagnosticsUpdated;
    public event Action<SessionRecoveryProgressDto>? RecoveryProgressChanged;
    public event Action<string>? SessionEnded;
    public event Action<string>? StatusMessage;

    public bool IsSignedIn => _auth is not null;
    public Guid? SignedInUserId => _auth?.UserId;
    public string? SignedInEmail => _auth?.Email;
    public string? SignedInDisplayName => _auth?.DisplayName;
    public string? SignedInRole => _auth?.Role;
    public bool SignedInMfaEnabled => _auth?.MfaEnabled ?? false;
    public bool SignedInEmailTwoFactorEnabled => _auth?.EmailTwoFactorEnabled ?? false;
    public int SignedInHostCreditBalance => _auth?.HostCreditBalance ?? 0;
    public string? SignedInUsername => _auth?.Username;
    public DateTimeOffset? SignedInActivatedAt => _auth?.ActivatedAt;
    public string BackendBaseUrl => _backendBaseUrl;
    public Guid ControllerDeviceId => _controllerDeviceId;
    public string ControllerDeviceName => _controllerDeviceName;
    public string ControllerKeyFingerprint => _controllerKeyFingerprint;
    public ControllerDeviceDto? CurrentControllerDevice => _currentControllerDevice;
    public ControllerTrustStatus CurrentControllerTrustStatus => _currentControllerTrustStatus;
    public DateTimeOffset? StepUpValidUntilUtc => _stepUpValidUntilUtc;
    public Guid? ActiveSessionId => _activeSessionId;
    public Guid? ActiveHostDeviceId => _activeHostDeviceId;
    public DevicePermission ActiveSessionPermissions => _activeSessionPermissions;
    public bool RemoteAudioEnabled => _remoteAudioEnabled;
    public int IceRestartCount => Volatile.Read(ref _sessionIceRestartCount);
    public int ReconnectAttemptCount => Volatile.Read(ref _reconnectAttemptCount);
    public SessionRecoveryProgressDto? LatestRecoveryProgress => Volatile.Read(ref _lastRecoveryProgress);
    public bool IsRecovering => LatestRecoveryProgress is
    {
        State: SessionRecoveryState.Reconnecting
            or SessionRecoveryState.TemporarilyInterrupted
            or SessionRecoveryState.HostSleepingOrUnreachable
            or SessionRecoveryState.WaitingForWindowsResume
            or SessionRecoveryState.WaitingForWindowsUnlock
            or SessionRecoveryState.HostProcessRestarting
            or SessionRecoveryState.BackendUnavailable
    };
    public HubConnectionState HubState => _hubConnection?.State ?? HubConnectionState.Disconnected;
    public string? AccessToken => _auth?.AccessToken;
    internal WebRtcControllerMediaSession? ActiveWebRtcSession => Volatile.Read(ref _activeWebRtcSession);

    public static bool EvaluateEndpointTlsWarning(Uri uri) =>
        !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) && !uri.IsLoopback;

    public async Task<BackendConnectivityDiagnostics> CheckBackendConnectivityAsync(string backendBaseUrl, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(backendBaseUrl)
            || !Uri.TryCreate(backendBaseUrl.Trim(), UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return new BackendConnectivityDiagnostics(
                Reachable: false,
                UsesTls: false,
                RequiresTlsWarning: false,
                StatusCode: null,
                Category: "InvalidUrl",
                Message: "Enter an absolute http:// or https:// backend URL.");
        }

        var usesTls = uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var requiresTlsWarning = EvaluateEndpointTlsWarning(uri);
        var healthUri = new Uri($"{uri.GetLeftPart(UriPartial.Authority).TrimEnd('/')}/api/health");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));

        try
        {
            using var res = await _httpClient.GetAsync(healthUri, timeoutCts.Token);
            if (res.IsSuccessStatusCode)
            {
                var msg = requiresTlsWarning
                    ? $"Backend reachable at {uri.Authority}, but plaintext HTTP is used on a non-loopback endpoint; configure HTTPS/TLS for production, VPS, or VPN deployments."
                    : $"Backend healthy at {uri.Authority} ({(int)res.StatusCode}).";

                return new BackendConnectivityDiagnostics(true, usesTls, requiresTlsWarning, (int)res.StatusCode, "Healthy", msg);
            }

            return new BackendConnectivityDiagnostics(
                Reachable: false,
                UsesTls: usesTls,
                RequiresTlsWarning: requiresTlsWarning,
                StatusCode: (int)res.StatusCode,
                Category: "BackendUnavailable",
                Message: $"Backend returned HTTP {(int)res.StatusCode} ({res.ReasonPhrase}).");
        }
        catch (HttpRequestException ex)
        {
            var category = ClassifyHttpException(ex);
            return new BackendConnectivityDiagnostics(false, usesTls, requiresTlsWarning, null, category, ex.Message);
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException)
        {
            return new BackendConnectivityDiagnostics(
                Reachable: false,
                UsesTls: usesTls,
                RequiresTlsWarning: requiresTlsWarning,
                StatusCode: null,
                Category: "Timeout",
                Message: "Timed out probing backend /api/health; verify routing, VPN tunnel, and firewall rules.");
        }
    }

    public async Task<LoginResponseDto> SignInAsync(
        string backendBaseUrl,
        string email,
        string password,
        string? mfaCode = null,
        CancellationToken ct = default,
        string? expectedRole = null,
        string? emailTwoFactorCode = null,
        Guid? emailTwoFactorChallengeId = null,
        bool rememberMe = false)
    {
        if (!Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Enter a valid Backend Server URL.");

        _backendBaseUrl = backendBaseUrl.TrimEnd('/');
        var cfg = _configStore.Load();
        cfg.BackendBaseUrl = _backendBaseUrl;
        _configStore.Save(cfg);
        _controllerDeviceId = cfg.ControllerDeviceId;
        _controllerDeviceName = string.IsNullOrWhiteSpace(cfg.ControllerDeviceName)
            ? Environment.MachineName
            : cfg.ControllerDeviceName;
        _controllerKeyFingerprint = cfg.ControllerKeyFingerprint;

        using var res = await _httpClient.PostAsJsonAsync(
            $"{_backendBaseUrl}/api/auth/login",
            new LoginRequestDto(
                email,
                password,
                string.IsNullOrWhiteSpace(mfaCode) ? null : mfaCode.Trim(),
                RecoveryCode: null,
                ExpectedRole: string.IsNullOrWhiteSpace(expectedRole) ? null : expectedRole.Trim(),
                EmailTwoFactorCode: string.IsNullOrWhiteSpace(emailTwoFactorCode) ? null : emailTwoFactorCode.Trim(),
                EmailTwoFactorChallengeId: emailTwoFactorChallengeId,
                RememberMe: rememberMe),
            JsonOptions,
            ct);

        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Sign-in failed");
        }

        _auth = await res.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions, ct)
            ?? throw new InvalidOperationException("Empty login response.");

        if (rememberMe && !string.IsNullOrWhiteSpace(_auth.RefreshToken))
        {
            _configStore.SaveRememberedSession(_backendBaseUrl, _auth.Email, _auth.RefreshToken);
        }
        else if (!rememberMe)
        {
            _configStore.ClearRememberedSession();
        }

        // Resolve per-user workstation ControllerDeviceId (preserving legacy ID for its original owner)
        cfg.UserControllerDeviceIds ??= new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(_auth.Email)
            && cfg.UserControllerDeviceIds.TryGetValue(_auth.Email, out var savedUserDeviceId)
            && savedUserDeviceId != Guid.Empty)
        {
            _controllerDeviceId = savedUserDeviceId;
        }
        else
        {
            _controllerDeviceId = cfg.ControllerDeviceId;
        }
        _currentControllerTrustStatus = ControllerTrustStatus.PendingApproval;

        var runtimeCfg = await _configStore.DiscoverRuntimeConfigAsync(_httpClient, _backendBaseUrl, _auth.AccessToken, ct);
        await TryApplySignedServerMigrationAsync(runtimeCfg, ct);
        await EnsureControlHubConnectedAsync(ct);
        await RegisterCurrentControllerDeviceBestEffortAsync(ct);
        StatusMessage?.Invoke($"Signed in as {_auth.Email} ({_auth.Role}).");
        return _auth;
    }

    public async Task<LoginResponseDto?> TryRestoreRememberedSessionAsync(CancellationToken ct = default)
    {
        var remembered = _configStore.LoadRememberedSession();
        if (remembered is null)
            return null;

        _backendBaseUrl = remembered.BackendBaseUrl.TrimEnd('/');
        try
        {
            using var res = await _httpClient.PostAsJsonAsync(
                $"{_backendBaseUrl}/api/auth/refresh",
                new RefreshTokenRequestDto(remembered.RefreshToken),
                JsonOptions,
                ct);

            if (!res.IsSuccessStatusCode)
            {
                if ((int)res.StatusCode is 401 or 403)
                    _configStore.ClearRememberedSession();
                return null;
            }

            _auth = await res.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions, ct);
            if (_auth is null || string.IsNullOrWhiteSpace(_auth.AccessToken))
                return null;

            if (!string.IsNullOrWhiteSpace(_auth.RefreshToken))
                _configStore.SaveRememberedSession(_backendBaseUrl, _auth.Email, _auth.RefreshToken);

            var cfg = _configStore.Load();
            cfg.UserControllerDeviceIds ??= new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
            _controllerDeviceId = !string.IsNullOrWhiteSpace(_auth.Email)
                && cfg.UserControllerDeviceIds.TryGetValue(_auth.Email, out var savedDevId)
                && savedDevId != Guid.Empty
                    ? savedDevId
                    : cfg.ControllerDeviceId;

            var runtimeCfg = await _configStore.DiscoverRuntimeConfigAsync(_httpClient, _backendBaseUrl, _auth.AccessToken, ct);
            await TryApplySignedServerMigrationAsync(runtimeCfg, ct);
            await EnsureControlHubConnectedAsync(ct);
            await RegisterCurrentControllerDeviceBestEffortAsync(ct);
            StatusMessage?.Invoke($"Restored remembered session for {_auth.Email} ({_auth.Role}).");
            return _auth;
        }
        catch
        {
            return null;
        }
    }

    public async Task<bool> TryApplySignedServerMigrationAsync(RuntimeConfigurationDto? runtimeConfig, CancellationToken ct = default)
    {
        var migration = runtimeConfig?.ServerMigration;
        if (migration is null
            || !string.Equals(migration.MigrationStatus, "Active", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(migration.ActiveBackendBaseUrl)
            || string.IsNullOrWhiteSpace(migration.SignatureBase64))
        {
            return false;
        }

        var cfg = _configStore.Load();
        if (migration.ConfigVersion <= cfg.LastAppliedConfigVersion)
            return false;

        var targetUrl = migration.ActiveBackendBaseUrl.Trim().TrimEnd('/');
        if (string.Equals(targetUrl, _backendBaseUrl.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            cfg.LastAppliedConfigVersion = migration.ConfigVersion;
            _configStore.Save(cfg);
            return false;
        }

        var probe = await CheckBackendConnectivityAsync(targetUrl, ct);
        if (!probe.Reachable)
            return false;

        cfg.PreviousBackendBaseUrl = _backendBaseUrl;
        cfg.BackendBaseUrl = targetUrl;
        cfg.LastAppliedConfigVersion = migration.ConfigVersion;
        _configStore.Save(cfg);
        _backendBaseUrl = targetUrl;

        if (_auth is not null && !string.IsNullOrWhiteSpace(_auth.RefreshToken) && cfg.RememberMeEnabled)
            _configStore.SaveRememberedSession(_backendBaseUrl, _auth.Email, _auth.RefreshToken);

        StatusMessage?.Invoke($"Applied signed server migration v{migration.ConfigVersion}: switched backend endpoint to {_backendBaseUrl}.");
        return true;
    }

    public async Task<UserDto> ToggleEmailTwoFactorAsync(bool enabled, string currentPassword, CancellationToken ct = default)
    {
        var updated = await SendJsonAuthorizedAsync<UserDto>(
            HttpMethod.Post,
            "/api/auth/email-2fa/toggle",
            new ToggleEmailTwoFactorRequestDto(enabled, currentPassword),
            ct);
        if (_auth is not null)
            _auth = _auth with { EmailTwoFactorEnabled = updated.EmailTwoFactorEnabled };
        return updated;
    }

    public async Task<AuthActionMessageDto> ResendEmailTwoFactorCodeAsync(
        string backendBaseUrl,
        string email,
        Guid challengeId,
        CancellationToken ct = default)
    {
        var baseUrl = string.IsNullOrWhiteSpace(backendBaseUrl) ? _backendBaseUrl : backendBaseUrl.Trim().TrimEnd('/');
        using var res = await _httpClient.PostAsJsonAsync(
            $"{baseUrl}/api/auth/email-2fa/resend",
            new ResendEmailTwoFactorRequestDto(challengeId, email.Trim()),
            JsonOptions,
            ct);
        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Could not resend verification code");
        }
        return await res.Content.ReadFromJsonAsync<AuthActionMessageDto>(JsonOptions, ct)
            ?? new AuthActionMessageDto(true, "Verification code resent.");
    }

    public Task<UserDto> GetCurrentUserAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<UserDto>(HttpMethod.Get, "/api/auth/me", payload: null, ct);

    public async Task<UserDto> UpdateProfileAsync(string displayName, CancellationToken ct = default)
    {
        var payload = new UpdateProfileRequestDto((displayName ?? string.Empty).Trim());
        UserDto updated;
        try
        {
            updated = await SendJsonAuthorizedAsync<UserDto>(
                HttpMethod.Patch,
                "/api/auth/profile",
                payload,
                ct);
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("(405)", StringComparison.Ordinal)
                                                || ex.Message.Contains("(501)", StringComparison.Ordinal))
        {
            updated = await SendJsonAuthorizedAsync<UserDto>(
                HttpMethod.Post,
                "/api/auth/profile",
                payload,
                ct);
        }

        if (_auth is not null)
            _auth = _auth with { DisplayName = updated.DisplayName };
        return updated;
    }

    public async Task<LoginResponseDto> ChangePasswordAsync(
        string currentPassword,
        string newPassword,
        string confirmPassword,
        string? mfaCode = null,
        CancellationToken ct = default)
    {
        var updated = await SendJsonAuthorizedAsync<LoginResponseDto>(
            HttpMethod.Post,
            "/api/auth/change-password",
            new ChangePasswordRequestDto(
                currentPassword,
                newPassword,
                confirmPassword,
                string.IsNullOrWhiteSpace(mfaCode) ? null : mfaCode.Trim()),
            ct);
        _auth = updated;
        return updated;
    }

    public Task<AuthActionMessageDto> RequestEmailChangeAsync(
        string newEmail,
        string currentPassword,
        CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<AuthActionMessageDto>(
            HttpMethod.Post,
            "/api/auth/profile/email/request-change",
            new RequestEmailChangeRequestDto(newEmail.Trim(), currentPassword),
            ct);

    public async Task<LoginResponseDto> SetupInitialAdminAsync(
        string backendBaseUrl,
        AdminSetupRequestDto request,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Enter a valid Backend Server URL.");

        var normalizedBase = backendBaseUrl.TrimEnd('/');
        using var res = await _httpClient.PostAsJsonAsync(
            $"{normalizedBase}/api/auth/setup",
            request,
            JsonOptions,
            ct);

        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Administrator setup failed");
        }

        var setupDto = await res.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions, ct)
            ?? throw new InvalidOperationException("Empty setup response.");

        if (!setupDto.EmailVerificationRequired && !string.IsNullOrWhiteSpace(setupDto.AccessToken))
        {
            _backendBaseUrl = normalizedBase;
            var cfg = _configStore.Load();
            cfg.BackendBaseUrl = _backendBaseUrl;
            _configStore.Save(cfg);
            _auth = setupDto;
            await _configStore.DiscoverRuntimeConfigAsync(_httpClient, _backendBaseUrl, _auth.AccessToken, ct);
            await EnsureControlHubConnectedAsync(ct);
            await RegisterCurrentControllerDeviceBestEffortAsync(ct);
        }

        return setupDto;
    }

    public async Task<AuthActionMessageDto> RequestPasswordResetAsync(
        string backendBaseUrl,
        string email,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Enter a valid Backend Server URL.");

        var baseUrl = backendBaseUrl.TrimEnd('/');
        using var res = await _httpClient.PostAsJsonAsync(
            $"{baseUrl}/api/auth/forgot-password",
            new ForgotPasswordRequestDto(email.Trim()),
            JsonOptions,
            ct);

        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Password reset request failed");
        }

        return await res.Content.ReadFromJsonAsync<AuthActionMessageDto>(JsonOptions, ct)
            ?? new AuthActionMessageDto(true, "If an account exists for that email address, instructions have been sent.");
    }

    public async Task<AuthActionMessageDto> ResetPasswordAsync(
        string backendBaseUrl,
        string token,
        string newPassword,
        string confirmPassword,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Enter a valid Backend Server URL.");

        var baseUrl = backendBaseUrl.TrimEnd('/');
        using var res = await _httpClient.PostAsJsonAsync(
            $"{baseUrl}/api/auth/reset-password",
            new ResetPasswordRequestDto(token.Trim(), newPassword, confirmPassword),
            JsonOptions,
            ct);

        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Password reset failed");
        }

        return await res.Content.ReadFromJsonAsync<AuthActionMessageDto>(JsonOptions, ct)
            ?? new AuthActionMessageDto(true, "Your password has been updated. Please sign in with your new password.");
    }

    public async Task<AuthActionMessageDto> ResendVerificationEmailAsync(
        string backendBaseUrl,
        string email,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Enter a valid Backend Server URL.");

        var baseUrl = backendBaseUrl.TrimEnd('/');
        using var res = await _httpClient.PostAsJsonAsync(
            $"{baseUrl}/api/auth/resend-verification",
            new ResendVerificationRequestDto(email.Trim()),
            JsonOptions,
            ct);

        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Could not resend verification email");
        }

        return await res.Content.ReadFromJsonAsync<AuthActionMessageDto>(JsonOptions, ct)
            ?? new AuthActionMessageDto(true, "If an unverified account exists for that email address, a new verification email has been sent.");
    }

    public async Task<VerifyEmailResponseDto> VerifyEmailAsync(
        string backendBaseUrl,
        string token,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Enter a valid Backend Server URL.");

        var baseUrl = backendBaseUrl.TrimEnd('/');
        using var res = await _httpClient.PostAsJsonAsync(
            $"{baseUrl}/api/auth/verify-email",
            new VerifyEmailRequestDto(token.Trim()),
            JsonOptions,
            ct);

        var dto = await res.Content.ReadFromJsonAsync<VerifyEmailResponseDto>(JsonOptions, ct);
        if (res.IsSuccessStatusCode && dto is not null)
            return dto;

        throw new AuthApiException(
            dto?.Message ?? $"Email verification failed ({(int)res.StatusCode}).",
            (int)res.StatusCode,
            dto?.Status ?? "verification_failed",
            canResendVerification: true,
            email: dto?.Email);
    }

    public async Task<byte[]> DownloadInvitationPackageZipAsync(Guid invitationId, string rawToken, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/invitations/{invitationId}/package-zip")
        {
            Content = JsonContent.Create(new DownloadInvitationPackageRequestDto(rawToken.Trim()), options: JsonOptions)
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);
        using var res = await _httpClient.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Could not build Host setup ZIP");
        }

        return await res.Content.ReadAsByteArrayAsync(ct);
    }

    public async Task<byte[]> DownloadInvitationHandoffFileAsync(Guid invitationId, string rawToken, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/invitations/{invitationId}/handoff-file")
        {
            Content = JsonContent.Create(new DownloadInvitationPackageRequestDto(rawToken.Trim()), options: JsonOptions)
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);
        using var res = await _httpClient.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Could not download invitation hand-off file");
        }

        return await res.Content.ReadAsByteArrayAsync(ct);
    }

    private static AuthApiException CreateAuthException(int statusCode, string responseBody, string fallbackPrefix)
    {
        try
        {
            var parsed = JsonSerializer.Deserialize<AuthErrorResponseDto>(responseBody, JsonOptions);
            if (parsed is not null && !string.IsNullOrWhiteSpace(parsed.Error))
            {
                return new AuthApiException(
                    parsed.Error,
                    statusCode,
                    parsed.Code,
                    parsed.CanResendVerification,
                    parsed.Email);
            }
        }
        catch
        {
            // Fall through to generic JSON/raw error handling.
        }

        try
        {
            using var doc = JsonDocument.Parse(responseBody);
            if (doc.RootElement.TryGetProperty("error", out var errProp) && errProp.ValueKind == JsonValueKind.String)
            {
                var code = doc.RootElement.TryGetProperty("code", out var codeProp) && codeProp.ValueKind == JsonValueKind.String
                    ? codeProp.GetString()
                    : null;
                var email2FaReq = doc.RootElement.TryGetProperty("emailTwoFactorRequired", out var e2fProp) && e2fProp.ValueKind == JsonValueKind.True;
                Guid? challengeId = null;
                if (doc.RootElement.TryGetProperty("emailTwoFactorChallengeId", out var cidProp)
                    && cidProp.ValueKind == JsonValueKind.String
                    && Guid.TryParse(cidProp.GetString(), out var parsedCid))
                {
                    challengeId = parsedCid;
                }
                return new AuthApiException(errProp.GetString()!, statusCode, code, emailTwoFactorRequired: email2FaReq, emailTwoFactorChallengeId: challengeId);
            }
        }
        catch
        {
            // Raw text fallback.
        }

        return new AuthApiException($"{fallbackPrefix} ({statusCode}): {AuditSecretRedactor.Sanitize(responseBody)}", statusCode);
    }

    public async Task SignOutAsync(CancellationToken ct = default)
    {
        if (_auth is not null && !string.IsNullOrWhiteSpace(_backendBaseUrl))
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/auth/logout")
                {
                    Content = JsonContent.Create(new LogoutRequestDto(_auth.RefreshToken), options: JsonOptions)
                };
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth.AccessToken);
                await _httpClient.SendAsync(req, ct);
            }
            catch
            {
                // Best-effort sign-out notification.
            }
        }

        _intentionalDisconnectInProgress = true;
        _configStore.ClearRememberedSession();
        _auth = null;
        _activeSessionId = null;
        _activeHostDeviceId = null;
        _activeHostDisplayName = null;
        _activeSessionPermissions = DevicePermission.None;
        _currentControllerDevice = null;
        _currentControllerTrustStatus = ControllerTrustStatus.PendingApproval;
        _stepUpValidUntilUtc = null;
        _lastFrameNumber = 0;
        _recoveryDeadlineUtc = null;
        _recoveryCancelledByUser = false;
        Volatile.Write(ref _lastRecoveryProgress, null);
        CancelActiveRecovery();
        await StopWebRtcMediaSessionAsync();
        if (_hubConnection is not null)
        {
            await _hubConnection.DisposeAsync();
            _hubConnection = null;
            HubStateChanged?.Invoke(HubConnectionState.Disconnected);
        }
        _intentionalDisconnectInProgress = false;
        SessionEnded?.Invoke("Signed out.");
        StatusMessage?.Invoke("Signed out.");
    }

    public async Task<LoginResponseDto> RefreshSessionAsync(CancellationToken ct = default)
    {
        EnsureAuthenticated();
        var refreshToken = _auth!.RefreshToken;
        if (string.IsNullOrWhiteSpace(refreshToken))
            throw new InvalidOperationException("No refresh token is available for session renewal.");

        await _refreshLock.WaitAsync(ct);
        try
        {
            using var res = await _httpClient.PostAsJsonAsync(
                $"{_backendBaseUrl}/api/auth/refresh",
                new RefreshTokenRequestDto(refreshToken),
                JsonOptions,
                ct);

            if (!res.IsSuccessStatusCode)
            {
                var err = await res.Content.ReadAsStringAsync(ct);
                throw new InvalidOperationException($"Session refresh failed ({(int)res.StatusCode}): {err}");
            }

            _auth = await res.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions, ct)
                ?? throw new InvalidOperationException("Empty refresh response.");
            return _auth;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    public async Task<IReadOnlyList<DeviceDto>> GetAuthorisedDevicesAsync(CancellationToken ct = default)
    {
        EnsureAuthenticated();
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{_backendBaseUrl}/api/devices");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);
        using var res = await _httpClient.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<List<DeviceDto>>(JsonOptions, ct) ?? new List<DeviceDto>();
    }

    public Task<OverviewDto> GetOverviewAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<OverviewDto>(HttpMethod.Get, "/api/overview", payload: null, ct);

    public Task<EnrolmentTokenDto> CreateClientInvitationTokenAsync(
        string? targetDeviceName = null,
        int expiresInMinutes = 1440,
        bool autoApprove = false,
        bool enableUnattended = false,
        DevicePermission grantedPermissions = DevicePermissionBundles.StandardRemoteControl,
        Guid? ownerUserId = null,
        CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<EnrolmentTokenDto>(
            HttpMethod.Post,
            "/api/devices/enrolment-token",
            new CreateEnrolmentTokenRequestDto(
                TargetDeviceName: string.IsNullOrWhiteSpace(targetDeviceName) ? null : targetDeviceName.Trim(),
                OwnerUserId: ownerUserId,
                ExpiresInMinutes: expiresInMinutes,
                AutoApprove: autoApprove,
                EnableUnattended: enableUnattended,
                TargetDeviceId: null,
                GrantedPermissions: grantedPermissions),
            ct);

    public string BuildShareableInvitationLink(string rawToken)
    {
        if (string.IsNullOrWhiteSpace(_backendBaseUrl))
            throw new InvalidOperationException("Backend base URL is not configured; connect to your RemoteDesktop server before building an invitation link.");
        return $"{_backendBaseUrl.TrimEnd('/')}/invite/{Uri.EscapeDataString(rawToken)}";
    }

    public Task<InvitationCreatedDto> CreateOneLinkInvitationAsync(
        CreateInvitationRequestDto request,
        CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<InvitationCreatedDto>(
            HttpMethod.Post,
            "/api/invitations",
            request,
            ct);

    public Task<IReadOnlyList<InvitationSummaryDto>> ListInvitationsAsync(string? scope = null, CancellationToken ct = default)
    {
        var path = string.IsNullOrWhiteSpace(scope)
            ? "/api/invitations"
            : $"/api/invitations?scope={Uri.EscapeDataString(scope.Trim())}";
        return SendJsonAuthorizedAsync<IReadOnlyList<InvitationSummaryDto>>(
            HttpMethod.Get,
            path,
            payload: null,
            ct);
    }

    public Task<HostCreditWalletDto> GetCreditWalletAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<HostCreditWalletDto>(HttpMethod.Get, "/api/credits/wallet", payload: null, ct);

    public async Task<RedeemCreditCodeResponseDto> RedeemCreditCodeAsync(string code, CancellationToken ct = default)
    {
        var result = await SendJsonAuthorizedAsync<RedeemCreditCodeResponseDto>(
            HttpMethod.Post,
            "/api/credits/redeem",
            new RedeemCreditCodeRequestDto(code.Trim()),
            ct);
        if (_auth is not null)
            _auth = _auth with { HostCreditBalance = result.NewBalance };
        return result;
    }

    public Task<IReadOnlyList<CreditCodeSummaryDto>> ListCreditCodesAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<CreditCodeSummaryDto>>(HttpMethod.Get, "/api/credits/codes", payload: null, ct);

    public Task<CreditCodeCreatedDto> CreateCreditCodeAsync(CreateCreditCodeRequestDto request, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<CreditCodeCreatedDto>(HttpMethod.Post, "/api/credits/codes", request, ct);

    public Task<CreditCodeSummaryDto> RevokeCreditCodeAsync(Guid codeId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<CreditCodeSummaryDto>(HttpMethod.Post, $"/api/credits/codes/{codeId}/revoke", payload: null, ct);

    public Task<ControllerAccountDetailDto> GetControllerAccountDetailsAsync(Guid userId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ControllerAccountDetailDto>(HttpMethod.Get, $"/api/users/{userId}/details", payload: null, ct);

    public Task<IssueHostCreditsResponseDto> IssueHostCreditsAsync(Guid userId, int quantity, string reason, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IssueHostCreditsResponseDto>(
            HttpMethod.Post,
            $"/api/users/{userId}/credits",
            new IssueHostCreditsRequestDto(quantity, reason),
            ct);

    public Task<ServerMigrationStatusDto> GetServerMigrationStatusAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ServerMigrationStatusDto>(HttpMethod.Get, "/api/server-migration/status", payload: null, ct);

    public Task<TestServerEndpointResultDto> TestServerEndpointAsync(string targetBackendBaseUrl, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<TestServerEndpointResultDto>(
            HttpMethod.Post,
            "/api/server-migration/test",
            new TestServerEndpointRequestDto(targetBackendBaseUrl),
            ct);

    public Task<ServerMigrationStatusDto> StageServerMigrationAsync(string replacementBackendBaseUrl, string? reason = null, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ServerMigrationStatusDto>(
            HttpMethod.Post,
            "/api/server-migration/stage",
            new StageServerMigrationRequestDto(replacementBackendBaseUrl, reason),
            ct);

    public Task<ServerMigrationStatusDto> CommitServerMigrationAsync(string? reason = null, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ServerMigrationStatusDto>(
            HttpMethod.Post,
            "/api/server-migration/commit",
            new CommitOrRollbackMigrationRequestDto(reason),
            ct);

    public Task<ServerMigrationStatusDto> RollbackServerMigrationAsync(string? reason = null, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ServerMigrationStatusDto>(
            HttpMethod.Post,
            "/api/server-migration/rollback",
            new CommitOrRollbackMigrationRequestDto(reason),
            ct);

    public Task<InvitationSummaryDto> MarkInvitationDeliveredAsync(Guid invitationId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<InvitationSummaryDto>(
            HttpMethod.Post,
            $"/api/invitations/{invitationId}/delivered",
            payload: null,
            ct);

    public Task<InvitationSummaryDto> RevokeOneLinkInvitationAsync(Guid invitationId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<InvitationSummaryDto>(
            HttpMethod.Post,
            $"/api/invitations/{invitationId}/revoke",
            payload: null,
            ct);

    public Task<IReadOnlyList<EnrolmentTokenDto>> ListPendingEnrolmentTokensAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<EnrolmentTokenDto>>(
            HttpMethod.Get,
            "/api/devices/enrolment-tokens",
            payload: null,
            ct);

    public async Task RevokeEnrolmentTokenAsync(Guid tokenId, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/devices/enrolment-token/{tokenId}/revoke");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);
        using var res = await _httpClient.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw new InvalidOperationException($"Revoking enrolment token failed ({(int)res.StatusCode}): {err}");
        }
    }

    public Task<IReadOnlyList<EnrolmentPackageDto>> ListEnrolmentPackagesAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<EnrolmentPackageDto>>(HttpMethod.Get, "/api/devices/enrolment-packages", payload: null, ct);

    public async Task RevokeEnrolmentPackageAsync(Guid packageId, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/devices/enrolment-packages/{packageId}/revoke");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);
        using var res = await _httpClient.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw new InvalidOperationException($"Revoking enrolment package failed ({(int)res.StatusCode}): {err}");
        }
    }

    public Task<DeviceDto> ApproveDeviceAsync(Guid deviceId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DeviceDto>(HttpMethod.Post, $"/api/devices/{deviceId}/approve", payload: null, ct);

    public Task<DeviceDto> RejectDeviceAsync(Guid deviceId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DeviceDto>(HttpMethod.Post, $"/api/devices/{deviceId}/reject", payload: null, ct);

    public Task<DeviceDto> RevokeDeviceAsync(Guid deviceId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DeviceDto>(HttpMethod.Post, $"/api/devices/{deviceId}/revoke", payload: null, ct);

    public Task<DeviceDto> RenameDeviceAsync(Guid deviceId, string displayName, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DeviceDto>(HttpMethod.Patch, $"/api/devices/{deviceId}/rename", new RenameDeviceRequestDto(displayName), ct);

    public Task<DeviceDto> ToggleDeviceUnattendedAsync(Guid deviceId, bool enabled, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DeviceDto>(HttpMethod.Patch, $"/api/devices/{deviceId}/unattended", new ToggleUnattendedDto(enabled), ct);

    public Task<EnrolmentTokenDto> IssueReEnrolTokenAsync(Guid deviceId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<EnrolmentTokenDto>(HttpMethod.Post, $"/api/devices/{deviceId}/re-enrol-token", payload: null, ct);

    public Task<DeviceDto> SuspendDeviceAsync(Guid deviceId, string? reason = null, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DeviceDto>(HttpMethod.Post, $"/api/devices/{deviceId}/suspend", new { reason }, ct);

    public Task<DeviceDto> UnsuspendDeviceAsync(Guid deviceId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DeviceDto>(HttpMethod.Post, $"/api/devices/{deviceId}/unsuspend", payload: null, ct);

    public Task<IReadOnlyList<SessionDto>> GetSessionsAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<SessionDto>>(HttpMethod.Get, "/api/sessions", payload: null, ct);

    public Task<IReadOnlyList<UserDto>> GetUsersAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<UserDto>>(HttpMethod.Get, "/api/users", payload: null, ct);

    public Task<UserDto> CreateUserAsync(CreateUserRequestDto request, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<UserDto>(HttpMethod.Post, "/api/users", request, ct);

    public Task<UserDto> UpdateUserRoleAsync(Guid userId, string role, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<UserDto>(HttpMethod.Patch, $"/api/users/{userId}/role", new UpdateUserRoleDto(role), ct);

    public Task<UserDto> UpdateUserStatusAsync(Guid userId, bool isDisabled, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<UserDto>(HttpMethod.Patch, $"/api/users/{userId}/status", new UpdateUserStatusDto(isDisabled), ct);

    public Task<UserDto> UpdateUserQuotaAsync(Guid userId, int maxHostQuota, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<UserDto>(HttpMethod.Patch, $"/api/users/{userId}/quota", new UpdateUserQuotaDto(maxHostQuota), ct);

    public Task<UserDto> UnlockUserAsync(Guid userId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<UserDto>(HttpMethod.Post, $"/api/users/{userId}/unlock", payload: null, ct);

    public Task<IReadOnlyList<ActivationKeySummaryDto>> ListActivationKeysAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<ActivationKeySummaryDto>>(HttpMethod.Get, "/api/activation-keys", payload: null, ct);

    public Task<ActivationKeyCreatedDto> CreateActivationKeyAsync(CreateActivationKeyRequestDto request, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ActivationKeyCreatedDto>(HttpMethod.Post, "/api/activation-keys", request, ct);

    public Task<ActivationKeySummaryDto> RevokeActivationKeyAsync(Guid keyId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ActivationKeySummaryDto>(HttpMethod.Post, $"/api/activation-keys/{keyId}/revoke", payload: null, ct);

    public async Task<LoginResponseDto> ActivateControllerAccountAsync(
        ActivateControllerAccountRequestDto request,
        string? backendBaseUrl = null,
        CancellationToken ct = default)
    {
        var baseUrl = string.IsNullOrWhiteSpace(backendBaseUrl) ? _backendBaseUrl : backendBaseUrl.Trim().TrimEnd('/');
        if (string.IsNullOrWhiteSpace(baseUrl))
            throw new InvalidOperationException("Backend base URL is required to activate a Controller account.");

        using var res = await _httpClient.PostAsJsonAsync($"{baseUrl}/api/auth/activate-controller", request, JsonOptions, ct);
        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            throw CreateAuthException((int)res.StatusCode, err, "Controller activation failed");
        }

        return await res.Content.ReadFromJsonAsync<LoginResponseDto>(JsonOptions, ct)
            ?? throw new InvalidOperationException("Empty response from POST /api/auth/activate-controller.");
    }

    public async Task<LoginResponseDto> ActivateAndSignInControllerAsync(
        string backendBaseUrl,
        ActivateControllerAccountRequestDto request,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(backendBaseUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Enter a valid Backend Server URL.");

        var normalizedBaseUrl = backendBaseUrl.Trim().TrimEnd('/');
        var auth = await ActivateControllerAccountAsync(request, normalizedBaseUrl, ct);

        _backendBaseUrl = normalizedBaseUrl;
        var cfg = _configStore.Load();
        cfg.BackendBaseUrl = _backendBaseUrl;
        _configStore.Save(cfg);

        if (auth.EmailVerificationRequired || string.IsNullOrWhiteSpace(auth.AccessToken))
        {
            StatusMessage?.Invoke(auth.Message ?? "Controller account created. Verify your email address before signing in.");
            return auth;
        }

        _controllerDeviceId = cfg.ControllerDeviceId;
        _controllerDeviceName = string.IsNullOrWhiteSpace(cfg.ControllerDeviceName)
            ? Environment.MachineName
            : cfg.ControllerDeviceName;
        _controllerKeyFingerprint = cfg.ControllerKeyFingerprint;

        _auth = auth;
        await _configStore.DiscoverRuntimeConfigAsync(_httpClient, _backendBaseUrl, _auth.AccessToken, ct);
        await EnsureControlHubConnectedAsync(ct);
        await RegisterCurrentControllerDeviceBestEffortAsync(ct);
        StatusMessage?.Invoke($"Activated and signed in as {_auth.Email} ({_auth.Role}) — Controller trust: {_currentControllerTrustStatus}.");
        return _auth;
    }

    public Task<IReadOnlyList<AdminNetworkDeviceSummaryDto>> GetAdminNetworkDevicesAsync(string? search = null, CancellationToken ct = default)
    {
        var path = string.IsNullOrWhiteSpace(search)
            ? "/api/network/admin/devices"
            : $"/api/network/admin/devices?search={Uri.EscapeDataString(search.Trim())}";
        return SendJsonAuthorizedAsync<IReadOnlyList<AdminNetworkDeviceSummaryDto>>(HttpMethod.Get, path, payload: null, ct);
    }

    public Task<IReadOnlyList<NetworkHistoryEntryDto>> GetAdminNetworkHistoryAsync(
        Guid? hostDeviceId = null,
        Guid? controllerDeviceId = null,
        string? search = null,
        int limit = 200,
        CancellationToken ct = default)
    {
        var parts = new List<string> { $"limit={Math.Clamp(limit, 1, 500)}" };
        var effectiveDeviceId = hostDeviceId is Guid hid && hid != Guid.Empty ? hid : (controllerDeviceId is Guid cid && cid != Guid.Empty ? cid : (Guid?)null);
        if (effectiveDeviceId is Guid did) parts.Add($"deviceId={did}");
        if (!string.IsNullOrWhiteSpace(search)) parts.Add($"search={Uri.EscapeDataString(search.Trim())}");
        return SendJsonAuthorizedAsync<IReadOnlyList<NetworkHistoryEntryDto>>(HttpMethod.Get, $"/api/network/admin/history?{string.Join("&", parts)}", payload: null, ct);
    }

    public Task<NetworkRetentionPurgeResultDto> PurgeAdminNetworkHistoryAsync(int? retentionDays = null, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<NetworkRetentionPurgeResultDto>(HttpMethod.Post, "/api/network/admin/retention/purge", new NetworkRetentionPurgeRequestDto(retentionDays), ct);

    public Task<IReadOnlyList<ControllerSelfNetworkDto>> GetControllerSelfNetworkAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<ControllerSelfNetworkDto>>(HttpMethod.Get, "/api/network/controller/self", payload: null, ct);

    public Task<ControllerHostNetworkDto> GetControllerHostNetworkAsync(Guid deviceId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<ControllerHostNetworkDto>(HttpMethod.Get, $"/api/network/controller/hosts/{deviceId}", payload: null, ct);

    public Task<IReadOnlyList<PermissionDto>> GetPermissionsAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<PermissionDto>>(HttpMethod.Get, "/api/permissions", payload: null, ct);

    public Task<PermissionDto> UpsertPermissionAsync(UpsertPermissionDto request, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<PermissionDto>(HttpMethod.Put, "/api/permissions", request, ct);

    public Task<IReadOnlyList<AuditEventDto>> GetAuditEventsAsync(
        string? search = null,
        string? eventType = null,
        int limit = 250,
        CancellationToken ct = default)
    {
        var queryParts = new List<string> { $"limit={Math.Clamp(limit, 1, 500)}" };
        if (!string.IsNullOrWhiteSpace(search))
            queryParts.Add($"search={Uri.EscapeDataString(search.Trim())}");
        if (!string.IsNullOrWhiteSpace(eventType))
            queryParts.Add($"eventType={Uri.EscapeDataString(eventType.Trim())}");
        return SendJsonAuthorizedAsync<IReadOnlyList<AuditEventDto>>(
            HttpMethod.Get,
            $"/api/audit?{string.Join("&", queryParts)}",
            payload: null,
            ct);
    }

    public Task<IReadOnlyList<AuthenticationEventDto>> GetAuthEventsAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<AuthenticationEventDto>>(HttpMethod.Get, "/api/auth/events", payload: null, ct);

    public Task<IReadOnlyList<ControllerDeviceDto>> GetControllerDevicesAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<ControllerDeviceDto>>(HttpMethod.Get, "/api/controller-devices", payload: null, ct);

    public async Task<ControllerDeviceDto> RegisterCurrentControllerDeviceAsync(CancellationToken ct = default)
    {
        EnsureAuthenticated();
        var appVersion = typeof(SessionClient).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? Assembly.GetEntryAssembly()?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? Assembly.GetEntryAssembly()?.GetName().Version?.ToString(3)
            ?? "1.0.0";
        var fp = string.IsNullOrWhiteSpace(_controllerKeyFingerprint) ? "legacy" : _controllerKeyFingerprint;
        var dto = await SendJsonAuthorizedAsync<ControllerDeviceDto>(
            HttpMethod.Post,
            "/api/controller-devices/register",
            new RegisterControllerDeviceRequestDto(
                _controllerDeviceId,
                _controllerDeviceName,
                Environment.OSVersion.VersionString,
                appVersion,
                fp),
            ct);

        _currentControllerDevice = dto;
        _currentControllerTrustStatus = dto.TrustStatus;
        return dto;
    }

    private async Task RegisterCurrentControllerDeviceBestEffortAsync(CancellationToken ct)
    {
        try
        {
            var registered = await RegisterCurrentControllerDeviceAsync(ct);
            PersistUserControllerDeviceId(registered.Id);
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("(403)", StringComparison.Ordinal))
        {
            var msg = ex.Message;
            var isOwnershipConflict =
                msg.Contains("controller_owned_by_other_user", StringComparison.OrdinalIgnoreCase)
                || msg.Contains("belongs to another user", StringComparison.OrdinalIgnoreCase);

            if (isOwnershipConflict && !string.IsNullOrWhiteSpace(_auth?.Email))
            {
                // This workstation's legacy device ID belongs to a different account on this PC.
                // Assign a dedicated ControllerDeviceId for the signed-in user rather than misreporting revocation.
                var dedicatedId = Guid.NewGuid();
                _controllerDeviceId = dedicatedId;
                PersistUserControllerDeviceId(dedicatedId);
                try
                {
                    await RegisterCurrentControllerDeviceAsync(ct);
                    return;
                }
                catch (InvalidOperationException retryEx) when (retryEx.Message.Contains("(403)", StringComparison.Ordinal)
                    && (retryEx.Message.Contains("revoked", StringComparison.OrdinalIgnoreCase)
                        || retryEx.Message.Contains("controller_revoked", StringComparison.OrdinalIgnoreCase)))
                {
                    _currentControllerTrustStatus = ControllerTrustStatus.Revoked;
                    StatusMessage?.Invoke("Warning: this Controller device has been revoked by an administrator.");
                    return;
                }
                catch
                {
                    _currentControllerTrustStatus = ControllerTrustStatus.PendingApproval;
                    return;
                }
            }

            if (msg.Contains("revoked", StringComparison.OrdinalIgnoreCase)
                || msg.Contains("controller_revoked", StringComparison.OrdinalIgnoreCase))
            {
                _currentControllerTrustStatus = ControllerTrustStatus.Revoked;
                StatusMessage?.Invoke("Warning: this Controller device has been revoked by an administrator.");
            }
        }
        catch
        {
            // Older backend or transient issue; keep PendingApproval without blocking read-only diagnostics.
        }
    }

    private void PersistUserControllerDeviceId(Guid deviceId)
    {
        if (deviceId == Guid.Empty || string.IsNullOrWhiteSpace(_auth?.Email))
            return;
        try
        {
            var cfg = _configStore.Load();
            cfg.UserControllerDeviceIds ??= new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
            if (!cfg.UserControllerDeviceIds.TryGetValue(_auth.Email, out var existing) || existing != deviceId)
            {
                cfg.UserControllerDeviceIds[_auth.Email] = deviceId;
                _configStore.Save(cfg);
            }
        }
        catch
        {
            // Best-effort local persistence.
        }
    }

    public async Task<LiveConnectionStatusDto> GetLiveStatusAsync(CancellationToken ct = default)
    {
        EnsureAuthenticated();
        var path = _controllerDeviceId != Guid.Empty
            ? $"/api/health/live-status?controllerDeviceId={_controllerDeviceId:D}"
            : "/api/health/live-status";

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(8));

        var dto = await SendJsonAuthorizedAsync<LiveConnectionStatusDto>(HttpMethod.Get, path, payload: null, timeoutCts.Token);
        if (Enum.TryParse<ControllerTrustStatus>(dto.ControllerTrustStatus, ignoreCase: true, out var parsedTrust))
        {
            _currentControllerTrustStatus = parsedTrust;
        }
        return dto;
    }

    public Task<DiagnosticRunDto> StartDiagnosticsRunAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DiagnosticRunDto>(HttpMethod.Post, "/api/diagnostics/runs", payload: new { }, ct);

    public Task<DiagnosticRunDto> GetDiagnosticsRunAsync(Guid runId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DiagnosticRunDto>(HttpMethod.Get, $"/api/diagnostics/runs/{runId:D}", payload: null, ct);

    public Task<DiagnosticRunDto> CancelDiagnosticsRunAsync(Guid runId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<DiagnosticRunDto>(HttpMethod.Post, $"/api/diagnostics/runs/{runId:D}/cancel", payload: new { }, ct);

    public async Task<ControllerDeviceDto> ApproveControllerDeviceAsync(Guid controllerDeviceId, CancellationToken ct = default)
    {
        var dto = await SendJsonAuthorizedAsync<ControllerDeviceDto>(
            HttpMethod.Post,
            $"/api/controller-devices/{controllerDeviceId}/approve",
            payload: null,
            ct);
        if (dto.Id == _controllerDeviceId)
        {
            _currentControllerDevice = dto;
            _currentControllerTrustStatus = dto.TrustStatus;
        }
        return dto;
    }

    public async Task<ControllerDeviceDto> RevokeControllerDeviceAsync(Guid controllerDeviceId, CancellationToken ct = default)
    {
        var dto = await SendJsonAuthorizedAsync<ControllerDeviceDto>(
            HttpMethod.Post,
            $"/api/controller-devices/{controllerDeviceId}/revoke",
            payload: null,
            ct);
        if (dto.Id == _controllerDeviceId)
        {
            _currentControllerDevice = dto;
            _currentControllerTrustStatus = dto.TrustStatus;
            await StopWebRtcMediaSessionAsync();
            _activeSessionId = null;
            _activeSessionPermissions = DevicePermission.None;
            SessionEnded?.Invoke("Current Controller device revoked by administrator.");
        }
        return dto;
    }

    public async Task<ReauthenticateResponseDto> ReauthenticateStepUpAsync(
        string password,
        string? mfaCode = null,
        string? recoveryCode = null,
        CancellationToken ct = default)
    {
        var res = await SendJsonAuthorizedAsync<ReauthenticateResponseDto>(
            HttpMethod.Post,
            "/api/auth/reauthenticate",
            new ReauthenticateRequestDto(
                password,
                string.IsNullOrWhiteSpace(mfaCode) ? null : mfaCode.Trim(),
                string.IsNullOrWhiteSpace(recoveryCode) ? null : recoveryCode.Trim()),
            ct);
        if (res.Verified)
            _stepUpValidUntilUtc = res.ValidUntilUtc;
        return res;
    }

    public Task<MfaEnrolResponseDto> EnrolMfaAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<MfaEnrolResponseDto>(HttpMethod.Post, "/api/auth/mfa/enrol", payload: null, ct);

    public async Task<MfaVerifyResponseDto> VerifyMfaAsync(string code, CancellationToken ct = default)
    {
        var res = await SendJsonAuthorizedAsync<MfaVerifyResponseDto>(HttpMethod.Post, "/api/auth/mfa/verify", new MfaVerifyRequestDto(code), ct);
        if (res.MfaEnabled && _auth is not null)
            _auth = _auth with { MfaEnabled = true };
        return res;
    }

    public async Task DisableMfaAsync(string password, string? code = null, string? recoveryCode = null, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await SendJsonAuthorizedAsync<JsonElement>(
            HttpMethod.Post,
            "/api/auth/mfa/disable",
            new MfaDisableRequestDto(password, code, recoveryCode),
            ct);
        if (_auth is not null)
            _auth = _auth with { MfaEnabled = false };
    }

    public Task<MfaVerifyResponseDto> RegenerateRecoveryCodesAsync(string password, string code, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<MfaVerifyResponseDto>(
            HttpMethod.Post,
            "/api/auth/mfa/recovery-codes/regenerate",
            new MfaRecoveryRegenerateRequestDto(password, code),
            ct);

    public async Task<(SessionDto Session, string RelayDetail)> ConnectToDeviceAsync(
        DeviceDto device,
        bool unattended,
        CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        CancelActiveRecovery();
        await StopWebRtcMediaSessionAsync();

        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/sessions")
        {
            Content = JsonContent.Create(
                new SessionRequestDto(
                    device.Id,
                    _controllerDeviceId == Guid.Empty ? null : _controllerDeviceId,
                    _controllerDeviceName,
                    unattended),
                options: JsonOptions)
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);

        using var res = await _httpClient.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            var body = await res.Content.ReadAsStringAsync(ct);
            throw new InvalidOperationException($"Session request rejected ({(int)res.StatusCode}): {body}");
        }

        var session = await res.Content.ReadFromJsonAsync<SessionDto>(JsonOptions, ct)
            ?? throw new InvalidOperationException("Invalid session response.");

        _activeSessionId = session.Id;
        _activeHostDeviceId = device.Id;
        _activeHostDisplayName = device.DisplayName;
        _lastKnownHostStatus = device.Status;
        _activeSessionPermissions = session.GrantedPermissions;
        _remoteAudioEnabled = session.GrantedPermissions.HasFlag(DevicePermission.AudioAccess);
        Interlocked.Exchange(ref _inputSequence, 0);
        _lastFrameNumber = 0;
        ResetRecoveryStateForNewSession();
        EmitRecoveryProgress(new SessionRecoveryProgressDto(
            session.Id,
            SessionRecoveryState.Connecting,
            RecoveryFailureCategory.None,
            AttemptNumber: 0,
            MaxAttempts: _recoveryBackoff.MaxAttempts,
            NextRetryAtUtc: null,
            GracePeriodExpiresAtUtc: null,
            Headline: "Connecting",
            Detail: $"Authorised shared-screen session with {device.DisplayName}. Waiting for Host media stream...",
            CanCancel: false,
            CanRetryNow: false,
            RequiresNewConnection: false));
        try
        {
            await _hubConnection!.InvokeAsync("JoinSessionChannel", session.Id, ct);
        }
        catch
        {
            _activeSessionId = null;
            throw;
        }

        using var turnReq = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/sessions/{session.Id}/turn-credentials");
        turnReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth.AccessToken);
        using var turnRes = await _httpClient.SendAsync(turnReq, ct);

        string relayDetail;
        var isAdmin = AppRoles.IsAdministrator(_auth.Role);
        if (turnRes.IsSuccessStatusCode)
        {
            var creds = await turnRes.Content.ReadFromJsonAsync<TurnCredentialsDto>(JsonOptions, ct);
            if (creds is not null)
            {
                var modeText = creds.RelayOnly ? "TURN Relay-Only" : "Adaptive Direct WebRTC + TURN Fallback";
                relayDetail = isAdmin
                    ? $"Session {session.Id} authorised ({modeText}). Relay credentials issued ({string.Join(", ", creds.Urls)})."
                    : $"Session {session.Id} authorised ({modeText}). Ephemeral media transport credentials issued.";
            }
            else
            {
                relayDetail = "Session authorised; TURN response empty.";
            }
        }
        else
        {
            var turnErr = await turnRes.Content.ReadAsStringAsync(ct);
            var safeErr = isAdmin ? turnErr : AuditSecretRedactor.RedactIpAddresses(AuditSecretRedactor.Sanitize(turnErr));
            relayDetail = $"Session {session.Id} authorised and SignalR channel joined, but TURN relay unavailable ({(int)turnRes.StatusCode}): {safeErr}";
        }

        StatusMessage?.Invoke(relayDetail);
        return (session, relayDetail);
    }

    public Task TerminateSessionAsync(Guid sessionId, CancellationToken ct = default) =>
        TerminateSessionAsync(sessionId, currentState: null, reason: null, ct);

    public async Task<SessionDto> TerminateSessionAsync(
        Guid sessionId,
        SessionState? currentState,
        string? reason = null,
        CancellationToken ct = default)
    {
        EnsureAuthenticated();
        var isActiveLocal = _activeSessionId == sessionId;
        if (isActiveLocal)
        {
            _intentionalDisconnectInProgress = true;
            _activeSessionId = null;
            _activeHostDeviceId = null;
            _activeSessionPermissions = DevicePermission.None;
            _lastFrameNumber = 0;
            _recoveryDeadlineUtc = null;
            _recoveryCancelledByUser = false;
            CancelActiveRecovery();
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                sessionId,
                SessionRecoveryState.SessionEnded,
                RecoveryFailureCategory.UserTerminatedSession,
                0,
                _recoveryBackoff.MaxAttempts,
                null,
                null,
                "Session Ended",
                "You ended the remote session.",
                CanCancel: false,
                CanRetryNow: false,
                RequiresNewConnection: true));
            await StopWebRtcMediaSessionAsync();

            if (_hubConnection is not null && _hubConnection.State == HubConnectionState.Connected)
            {
                try
                {
                    await _hubConnection.InvokeAsync("LeaveSessionChannel", sessionId, ct);
                }
                catch
                {
                    // Best-effort channel leave before HTTP transition.
                }
            }
            _intentionalDisconnectInProgress = false;
        }

        var nextState = currentState == SessionState.Created ? SessionState.Cancelled : SessionState.Revoked;
        var cleanReason = string.IsNullOrWhiteSpace(reason) ? "Terminated by Windows Controller" : reason.Trim();

        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_backendBaseUrl}/api/sessions/{sessionId}/transition")
        {
            Content = JsonContent.Create(
                new TransitionSessionRequestDto(nextState, null, cleanReason),
                options: JsonOptions)
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);
        using var res = await _httpClient.SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
        {
            var body = await res.Content.ReadAsStringAsync(ct);
            throw new InvalidOperationException($"Terminating session {sessionId} failed ({(int)res.StatusCode}): {body}");
        }

        var updated = await res.Content.ReadFromJsonAsync<SessionDto>(JsonOptions, ct)
            ?? throw new InvalidOperationException($"Empty response terminating session {sessionId}.");
        SessionUpdated?.Invoke(updated);
        if (isActiveLocal)
            SessionEnded?.Invoke($"Session {sessionId} terminated.");
        StatusMessage?.Invoke($"Session {sessionId} terminated ({updated.State}).");
        return updated;
    }

    public bool ValidateSelectedCandidate(IceTransportPolicy policy, string selectedCandidateLine)
    {
        if (!TurnRelayConfiguration.IsCandidateAllowed(selectedCandidateLine, policy))
        {
            throw new InvalidOperationException("Session aborted: relay-only policy rejected non-relayed ICE candidate.");
        }
        return true;
    }

    public RelayVerificationResultDto VerifyCandidatePair(SelectedCandidatePairDto pair, IceTransportPolicy policy = IceTransportPolicy.RelayOnly)
    {
        var result = TurnRelayConfiguration.VerifySelectedCandidatePair(pair, policy);
        if (policy == IceTransportPolicy.RelayOnly && !result.IsRelayVerified)
        {
            throw new InvalidOperationException($"Session aborted: {result.Reason}");
        }
        return result;
    }

    public RelayVerificationResultDto VerifyActiveSessionCandidatePair(SelectedCandidatePairDto pair) =>
        VerifyCandidatePair(pair, _activeSessionIcePolicy);

    public bool CanRequestTransition(SessionState current, SessionState target) =>
        SessionStateTransitions.CanTransition(current, target);

    public Task<IceServerConfigDto> GetSessionIceConfigAsync(Guid sessionId, CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IceServerConfigDto>(HttpMethod.Post, $"/api/sessions/{sessionId}/ice-config", payload: null, ct);

    public async Task SendWebRtcOfferAsync(OfferDto offer, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        await _hubConnection!.InvokeAsync("ForwardOffer", offer, ct);
    }

    public async Task SendWebRtcIceCandidateAsync(IceCandidateDto candidate, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        await _hubConnection!.InvokeAsync("ForwardIceCandidate", candidate, ct);
    }

    public async Task RequestIceRestartAsync(IceRestartRequestDto request, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        await _hubConnection!.InvokeAsync("RequestIceRestart", request, ct);
    }

    public async Task ReportWebRtcNegotiationStateAsync(WebRtcNegotiationStateDto state, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        await _hubConnection!.InvokeAsync("ReportWebRtcNegotiationState", state, ct);
    }

    public async Task ReportControllerMediaAcknowledgementAsync(ControllerMediaAcknowledgementDto ack, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        await _hubConnection!.InvokeAsync("ReportControllerMediaAcknowledgement", ack, ct);
    }

    public long AllocateNextInputSequence() => Interlocked.Increment(ref _inputSequence);

    public async Task SendRemoteInputAsync(RemoteInputEventDto input, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        await _hubConnection!.InvokeAsync("ForwardRemoteInput", input, ct);
    }

    public async Task ReportRemoteControlStateAsync(Guid sessionId, bool controlActive, bool audioEnabled, CancellationToken ct = default)
    {
        EnsureAuthenticated();
        await EnsureControlHubConnectedAsync(ct);
        _remoteAudioEnabled = audioEnabled;
        ActiveWebRtcSession?.SetAudioPlaybackEnabled(audioEnabled);
        await _hubConnection!.InvokeAsync(
            "ReportRemoteControlState",
            new RemoteControlStateDto(sessionId, controlActive, audioEnabled, _activeSessionPermissions, DateTimeOffset.UtcNow),
            ct);
    }

    public Task SetRemoteAudioEnabledAsync(Guid sessionId, bool enabled, bool controlActive, CancellationToken ct = default) =>
        ReportRemoteControlStateAsync(sessionId, controlActive, enabled, ct);

    public Task StartWebRtcMediaSessionAsync(Guid sessionId, CancellationToken ct = default) =>
        StartWebRtcMediaSessionCoreAsync(sessionId, isRecovery: false, ct);

    public Task<IReadOnlyList<SessionModeCapabilityDto>> GetSessionModesAsync(CancellationToken ct = default) =>
        SendJsonAuthorizedAsync<IReadOnlyList<SessionModeCapabilityDto>>(HttpMethod.Get, "/api/sessions/modes", payload: null, ct);

    public void CancelReconnect()
    {
        var sid = _activeSessionId ?? Guid.Empty;
        _recoveryCancelledByUser = true;
        CancelActiveRecovery();

        EmitRecoveryProgress(new SessionRecoveryProgressDto(
            sid,
            SessionRecoveryState.CancelledByUser,
            RecoveryFailureCategory.UserTerminatedSession,
            Volatile.Read(ref _consecutiveRecoveryFailures),
            _recoveryBackoff.MaxAttempts,
            NextRetryAtUtc: null,
            GracePeriodExpiresAtUtc: _recoveryDeadlineUtc,
            Headline: "Reconnection Cancelled",
            Detail: "Automatic reconnection was cancelled. Click Retry Now to try again or End Session to close.",
            CanCancel: false,
            CanRetryNow: sid != Guid.Empty,
            RequiresNewConnection: false));
        StatusMessage?.Invoke("Automatic reconnection cancelled by Controller.");
    }

    public async Task<bool> RetryReconnectNowAsync(CancellationToken ct = default)
    {
        if (_activeSessionId is not Guid sid || sid == Guid.Empty)
            return false;

        lock (_recoveryStateSync)
        {
            _recoveryCancelledByUser = false;
            _recoveryDeadlineUtc = DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
            _activeSessionRecoveryCts?.Cancel();
            _activeSessionRecoveryCts?.Dispose();
            _activeSessionRecoveryCts = new CancellationTokenSource();
        }

        Interlocked.Exchange(ref _consecutiveRecoveryFailures, 0);
        return await TriggerIceRecoveryAsync(sid, "ManualRetryNow", ct).ConfigureAwait(false);
    }

    public async Task<bool> NotifyNetworkChangedAsync(string reason = "NetworkInterfaceChanged", CancellationToken ct = default)
    {
        if (_activeSessionId is not Guid sid || sid == Guid.Empty)
            return false;

        return await TriggerIceRecoveryAsync(sid, reason, ct).ConfigureAwait(false);
    }

    public async Task<bool> TriggerIceRecoveryAsync(Guid sessionId, string reason, CancellationToken ct = default)
    {
        if (sessionId == Guid.Empty || Volatile.Read(ref _disposed) != 0 || _recoveryCancelledByUser)
            return false;

        var sessionRecoveryToken = GetActiveRecoveryToken();
        if (sessionRecoveryToken.IsCancellationRequested)
            return false;

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, sessionRecoveryToken);
        var recoveryCt = linkedCts.Token;

        await _recoveryLock.WaitAsync(recoveryCt).ConfigureAwait(false);
        try
        {
            if (_recoveryCancelledByUser || _activeSessionId != sessionId)
                return false;

            _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);

            while (!recoveryCt.IsCancellationRequested && !_recoveryCancelledByUser && _activeSessionId == sessionId)
            {
                if (_recoveryDeadlineUtc is DateTimeOffset deadline && DateTimeOffset.UtcNow >= deadline)
                {
                    StatusMessage?.Invoke($"WebRTC recovery grace window exhausted ({reason}).");
                    EmitRecoveryProgress(new SessionRecoveryProgressDto(
                        sessionId,
                        SessionRecoveryState.ReconnectionFailed,
                        ClassifyRecoveryCategory(reason),
                        Volatile.Read(ref _consecutiveRecoveryFailures),
                        _recoveryBackoff.MaxAttempts,
                        NextRetryAtUtc: null,
                        GracePeriodExpiresAtUtc: deadline,
                        Headline: "Reconnection Failed",
                        Detail: $"The recovery grace window expired while trying to reach {_activeHostDisplayName ?? "the Host"}. Click Retry Now or start a new session once the Host is awake.",
                        CanCancel: false,
                        CanRetryNow: true,
                        RequiresNewConnection: true));
                    await TryReportRecoveryStateSafeAsync(
                        sessionId,
                        "RecoveryFailed",
                        $"Recovery grace window expired for {reason}.").ConfigureAwait(false);
                    return false;
                }

                var attemptIndex = Volatile.Read(ref _consecutiveRecoveryFailures);
                if (!_recoveryBackoff.TryGetNextDelay(attemptIndex, out var backoffDelay))
                {
                    var isHostSleep = _lastKnownHostStatus is DeviceStatus.Sleeping or DeviceStatus.Unreachable;
                    StatusMessage?.Invoke($"WebRTC recovery exhausted after {attemptIndex} attempts ({reason}).");
                    EmitRecoveryProgress(new SessionRecoveryProgressDto(
                        sessionId,
                        isHostSleep ? SessionRecoveryState.HostSleepingOrUnreachable : SessionRecoveryState.ReconnectionFailed,
                        isHostSleep ? RecoveryFailureCategory.HostSleepingOrUnreachable : ClassifyRecoveryCategory(reason),
                        attemptIndex,
                        _recoveryBackoff.MaxAttempts,
                        NextRetryAtUtc: null,
                        GracePeriodExpiresAtUtc: _recoveryDeadlineUtc,
                        Headline: isHostSleep ? "Host Sleeping or Unreachable" : "Reconnection Failed",
                        Detail: isHostSleep
                            ? $"{_activeHostDisplayName ?? "The Host"} is still sleeping or unreachable after {attemptIndex} retry attempts. LeoConnect will resume automatically if the Host wakes within the grace window, or click Retry Now."
                            : $"Automatic recovery stopped after {attemptIndex} attempts. Click Retry Now or End Session.",
                        CanCancel: false,
                        CanRetryNow: true,
                        RequiresNewConnection: !isHostSleep));
                    await TryReportRecoveryStateSafeAsync(
                        sessionId,
                        "RecoveryFailed",
                        $"Exhausted bounded ICE/reconnect backoff ({attemptIndex} attempts) for {reason}.").ConfigureAwait(false);
                    return false;
                }

                var nextRetryUtc = attemptIndex > 0 ? DateTimeOffset.UtcNow.Add(backoffDelay) : DateTimeOffset.UtcNow;
                EmitRecoveryProgress(new SessionRecoveryProgressDto(
                    sessionId,
                    SessionRecoveryState.Reconnecting,
                    ClassifyRecoveryCategory(reason),
                    attemptIndex + 1,
                    _recoveryBackoff.MaxAttempts,
                    nextRetryUtc,
                    _recoveryDeadlineUtc,
                    Headline: "Reconnecting",
                    Detail: $"Reconnecting to {_activeHostDisplayName ?? "the Host"} ({DescribeRecoveryReason(reason)})...",
                    CanCancel: true,
                    CanRetryNow: true,
                    RequiresNewConnection: false));

                if (attemptIndex > 0)
                {
                    StatusMessage?.Invoke($"WebRTC recovery backoff attempt {attemptIndex + 1}/{_recoveryBackoff.MaxAttempts} in {backoffDelay.TotalMilliseconds:F0} ms ({reason})...");
                    await Task.Delay(backoffDelay, recoveryCt).ConfigureAwait(false);
                }

                if (recoveryCt.IsCancellationRequested || _recoveryCancelledByUser || _activeSessionId != sessionId)
                    return false;

                Interlocked.Increment(ref _reconnectAttemptCount);
                Interlocked.Increment(ref _sessionIceRestartCount);
                Volatile.Write(ref _consecutiveRecoveryFailures, attemptIndex + 1);
                ActiveWebRtcSession?.SetRecoveryMetadata(_sessionIceRestartCount, _reconnectAttemptCount);

                try
                {
                    await EnsureControlHubConnectedAsync(recoveryCt).ConfigureAwait(false);
                    if (_hubConnection is not null && _hubConnection.State == HubConnectionState.Connected)
                    {
                        await _hubConnection.InvokeAsync("JoinSessionChannel", sessionId, recoveryCt).ConfigureAwait(false);
                    }

                    await TryReportRecoveryStateSafeAsync(
                        sessionId,
                        "IceRestarting",
                        $"Rebuilding WebRTC peer connection and fetching fresh ICE/TURN config ({reason}, attempt {attemptIndex + 1}).").ConfigureAwait(false);

                    await RequestIceRestartAsync(
                        new IceRestartRequestDto(sessionId, $"Rebuild:{reason}", Guid.NewGuid().ToString("N")),
                        recoveryCt).ConfigureAwait(false);

                    await StartWebRtcMediaSessionCoreAsync(sessionId, isRecovery: true, recoveryCt).ConfigureAwait(false);
                    StatusMessage?.Invoke($"WebRTC recovery offer sent (attempt {attemptIndex + 1}, {reason}).");
                    return true;
                }
                catch (OperationCanceledException)
                {
                    return false;
                }
                catch (Exception ex)
                {
                    var sanitized = AuditSecretRedactor.Sanitize(ex.Message);
                    StatusMessage?.Invoke($"WebRTC recovery attempt {attemptIndex + 1} failed ({sanitized}); retrying...");
                }
            }

            return false;
        }
        finally
        {
            _recoveryLock.Release();
        }
    }

    private void EmitRecoveryProgress(SessionRecoveryProgressDto progress)
    {
        Volatile.Write(ref _lastRecoveryProgress, progress);
        RecoveryProgressChanged?.Invoke(progress);
    }

    private static RecoveryFailureCategory ClassifyRecoveryCategory(string reason)
    {
        if (reason.Contains("Sleep", StringComparison.OrdinalIgnoreCase)
            || reason.Contains("Unreachable", StringComparison.OrdinalIgnoreCase)
            || reason.Contains("Resume", StringComparison.OrdinalIgnoreCase))
            return RecoveryFailureCategory.HostSleepingOrUnreachable;
        if (reason.Contains("SignalR", StringComparison.OrdinalIgnoreCase)
            || reason.Contains("Backend", StringComparison.OrdinalIgnoreCase))
            return RecoveryFailureCategory.BackendOutage;
        if (reason.Contains("Revok", StringComparison.OrdinalIgnoreCase))
            return RecoveryFailureCategory.AccessRevoked;
        return RecoveryFailureCategory.TemporaryNetworkInterruption;
    }

    private static string DescribeRecoveryReason(string reason) => reason switch
    {
        "HostChannelRejoined" or "HostResumed" => "Host woke and reconnected",
        "HostUnlocked" => "Windows unlocked on Host",
        "HostBackOnline" => "Host returned online",
        "SignalRReconnected" or "SignalRClosed" => "Signalling connection restored",
        "NetworkAddressChanged" or "NetworkInterfaceChanged" => "Network changed",
        "ManualRetryNow" => "Manual retry requested",
        _ => "Connection interrupted"
    };

    private async Task StartWebRtcMediaSessionCoreAsync(Guid sessionId, bool isRecovery, CancellationToken ct)
    {
        EnsureAuthenticated();
        if (sessionId == Guid.Empty || _activeSessionId != sessionId)
            throw new InvalidOperationException("Cannot start WebRTC media pipeline outside an active authorised session.");

        await EnsureControlHubConnectedAsync(ct);
        await StopWebRtcMediaSessionAsync();

        var iceConfig = await GetSessionIceConfigAsync(sessionId, ct);
        var serverPolicy = string.Equals(iceConfig.IceTransportPolicy, "relay", StringComparison.OrdinalIgnoreCase)
            ? IceTransportPolicy.RelayOnly
            : IceTransportPolicy.All;

        var requestedPolicy = isRecovery
            ? (_activeSessionIcePolicy == IceTransportPolicy.RelayOnly || serverPolicy == IceTransportPolicy.RelayOnly
                ? IceTransportPolicy.RelayOnly
                : IceTransportPolicy.All)
            : serverPolicy;

        var icePolicy = ReconnectBackoffPolicy.EnforcePolicyOnRecovery(requestedPolicy);
        if (!isRecovery)
            _activeSessionIcePolicy = icePolicy;

        var enableAudio = _activeSessionPermissions.HasFlag(DevicePermission.AudioAccess);
        var audioSink = enableAudio ? _audioPlaybackSinkFactory?.Invoke() : null;

        var session = new WebRtcControllerMediaSession(
            sessionId,
            iceConfig,
            icePolicy,
            sendOfferAsync: SendWebRtcOfferAsync,
            sendIceCandidateAsync: SendWebRtcIceCandidateAsync,
            reportControllerAckAsync: ReportControllerMediaAcknowledgementAsync,
            reportStateAsync: ReportWebRtcNegotiationStateAsync,
            onDecodedFrame: frame => WebRtcFrameDecoded?.Invoke(frame),
            onDiagnosticsUpdated: diag => WebRtcDiagnosticsUpdated?.Invoke(diag),
            audioPlaybackSink: audioSink,
            enableAudioReceive: enableAudio);
        if (enableAudio)
            session.SetAudioPlaybackEnabled(_remoteAudioEnabled);

        session.SetRecoveryMetadata(_sessionIceRestartCount, _reconnectAttemptCount);
        session.PeerConnectionStateChanged += state => OnControllerPeerConnectionStateChanged(sessionId, session, state);

        await _webRtcSessionLock.WaitAsync(ct);
        try
        {
            if (_activeSessionId != sessionId)
            {
                await session.DisposeAsync();
                throw new InvalidOperationException("Session ended or changed before WebRTC media pipeline could start.");
            }

            Volatile.Write(ref _activeWebRtcSession, session);
            EnsureWebRtcSignalWorkerStarted();
        }
        finally
        {
            _webRtcSessionLock.Release();
        }

        await session.StartAndSendOfferAsync(ct);
    }

    private void OnControllerPeerConnectionStateChanged(
        Guid sessionId,
        WebRtcControllerMediaSession session,
        string state)
    {
        if (Volatile.Read(ref _disposed) != 0 || _activeSessionId != sessionId || session.IsDisposed)
            return;

        if (string.Equals(state, "connected", StringComparison.OrdinalIgnoreCase))
        {
            Volatile.Write(ref _consecutiveRecoveryFailures, 0);
            _recoveryDeadlineUtc = null;
            _recoveryCancelledByUser = false;
            session.SetRecoveryMetadata(_sessionIceRestartCount, _reconnectAttemptCount);
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                sessionId,
                SessionRecoveryState.SessionActive,
                RecoveryFailureCategory.None,
                AttemptNumber: 0,
                MaxAttempts: _recoveryBackoff.MaxAttempts,
                NextRetryAtUtc: null,
                GracePeriodExpiresAtUtc: null,
                Headline: "Session Active",
                Detail: $"Connected to {_activeHostDisplayName ?? "the Host"}. Shared screen mode is active.",
                CanCancel: false,
                CanRetryNow: false,
                RequiresNewConnection: false));
            return;
        }

        if (string.Equals(state, "disconnected", StringComparison.OrdinalIgnoreCase)
            || string.Equals(state, "failed", StringComparison.OrdinalIgnoreCase))
        {
            if (_recoveryCancelledByUser)
                return;

            _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
            EnqueueWebRtcSignal(async () =>
            {
                await Task.Delay(TimeSpan.FromMilliseconds(200)).ConfigureAwait(false);
                if (Volatile.Read(ref _disposed) != 0
                    || _recoveryCancelledByUser
                    || _activeSessionId != sessionId
                    || !ReferenceEquals(ActiveWebRtcSession, session)
                    || session.IsDisposed
                    || session.IsPeerConnected)
                {
                    return;
                }

                await TriggerIceRecoveryAsync(sessionId, $"PeerConnection_{state}").ConfigureAwait(false);
            });
        }
    }

    private void HandleOsNetworkAddressChanged()
    {
        if (Volatile.Read(ref _disposed) != 0 || _activeSessionId is not Guid sid || sid == Guid.Empty)
            return;

        var nowTicks = Environment.TickCount64;
        var prevTicks = Volatile.Read(ref _lastNetworkChangeTicks);
        if (nowTicks - prevTicks < 500)
            return;

        Volatile.Write(ref _lastNetworkChangeTicks, nowTicks);
        EnqueueWebRtcSignal(() => TriggerIceRecoveryAsync(sid, "NetworkAddressChanged"));
    }

    private async Task TryReportRecoveryStateSafeAsync(Guid sessionId, string phase, string detail)
    {
        if (_hubConnection is null || _hubConnection.State != HubConnectionState.Connected)
            return;

        try
        {
            var policyLabel = _activeSessionIcePolicy == IceTransportPolicy.RelayOnly ? "relay" : "all";
            await _hubConnection.InvokeAsync(
                "ReportWebRtcNegotiationState",
                new WebRtcNegotiationStateDto(
                    sessionId,
                    phase,
                    policyLabel,
                    ActiveWebRtcSession?.GetDiagnosticsSnapshot().SelectedLocalCandidateType,
                    ActiveWebRtcSession?.EndToEndMediaVerified ?? false,
                    detail,
                    DateTimeOffset.UtcNow)).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort diagnostics during recovery.
        }
    }

    private void ResetRecoveryStateForNewSession()
    {
        lock (_recoveryStateSync)
        {
            _activeSessionRecoveryCts?.Cancel();
            _activeSessionRecoveryCts?.Dispose();
            _activeSessionRecoveryCts = new CancellationTokenSource();
            _recoveryDeadlineUtc = null;
            _recoveryCancelledByUser = false;
        }

        Interlocked.Exchange(ref _sessionIceRestartCount, 0);
        Interlocked.Exchange(ref _reconnectAttemptCount, 0);
        Interlocked.Exchange(ref _consecutiveRecoveryFailures, 0);
    }

    private void CancelActiveRecovery()
    {
        lock (_recoveryStateSync)
        {
            if (_activeSessionRecoveryCts is not null)
            {
                _activeSessionRecoveryCts.Cancel();
                _activeSessionRecoveryCts.Dispose();
                _activeSessionRecoveryCts = null;
            }
        }
    }

    private CancellationToken GetActiveRecoveryToken()
    {
        lock (_recoveryStateSync)
        {
            return _activeSessionRecoveryCts?.Token ?? new CancellationToken(canceled: true);
        }
    }

    public void NotifyWebRtcFrameRendered(Guid sessionId, long frameSequence, int width, int height)
    {
        if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == sessionId)
            session.NotifyFrameRendered(sessionId, frameSequence, width, height);
    }

    public void RecordWebRtcPreRenderDrop(Guid sessionId)
    {
        if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == sessionId)
            session.RecordDroppedPreRenderFrame(sessionId);
    }

    public async Task StopWebRtcMediaSessionAsync()
    {
        WebRtcControllerMediaSession? sessionToDispose;
        await _webRtcSessionLock.WaitAsync();
        try
        {
            sessionToDispose = Interlocked.Exchange(ref _activeWebRtcSession, null);
        }
        finally
        {
            _webRtcSessionLock.Release();
        }

        if (sessionToDispose is not null)
            await sessionToDispose.DisposeAsync();
    }

    private void EnsureWebRtcSignalWorkerStarted()
    {
        lock (_webRtcWorkerSync)
        {
            if (_webRtcSignalWorkerTask is { IsCompleted: false })
                return;

            _webRtcSignalWorkerCts?.Dispose();
            _webRtcSignalWorkerCts = new CancellationTokenSource();
            var ct = _webRtcSignalWorkerCts.Token;
            var queue = Channel.CreateUnbounded<Func<Task>>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
            _webRtcSignalQueue = queue;
            _webRtcSignalWorkerTask = Task.Run(async () =>
            {
                try
                {
                    await foreach (var work in queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
                    {
                        try
                        {
                            await work().ConfigureAwait(false);
                        }
                        catch
                        {
                            // Ignore transient signalling race on teardown.
                        }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    // Normal shutdown.
                }
            }, CancellationToken.None);
        }
    }

    private void EnqueueWebRtcSignal(Func<Task> work)
    {
        Channel<Func<Task>>? queue;
        lock (_webRtcWorkerSync)
        {
            if (_webRtcSignalQueue is null || _webRtcSignalWorkerTask is null || _webRtcSignalWorkerTask.IsCompleted)
                EnsureWebRtcSignalWorkerStarted();
            queue = _webRtcSignalQueue;
        }
        queue?.Writer.TryWrite(work);
    }

    private async Task HandleIncomingAnswerAsync(AnswerDto answer)
    {
        await _webRtcSessionLock.WaitAsync();
        try
        {
            if (_activeWebRtcSession is { IsDisposed: false } session &&
                session.SessionId == answer.SessionId &&
                _activeSessionId == answer.SessionId)
            {
                await session.ApplyRemoteAnswerAsync(answer.Sdp, CancellationToken.None);
            }
        }
        finally
        {
            _webRtcSessionLock.Release();
        }
    }

    private async Task HandleIncomingIceCandidateAsync(IceCandidateDto candidate)
    {
        await _webRtcSessionLock.WaitAsync();
        try
        {
            if (_activeWebRtcSession is { IsDisposed: false } session &&
                session.SessionId == candidate.SessionId &&
                _activeSessionId == candidate.SessionId)
            {
                await session.AddRemoteIceCandidateAsync(candidate, CancellationToken.None);
            }
        }
        finally
        {
            _webRtcSessionLock.Release();
        }
    }

    private async Task EnsureControlHubConnectedAsync(CancellationToken ct)
    {
        if (_hubConnection is not null && _hubConnection.State == HubConnectionState.Connected)
            return;

        if (_hubConnection is not null)
            await _hubConnection.DisposeAsync();

        var hubBuilder = new HubConnectionBuilder()
            .WithUrl($"{_backendBaseUrl}/hubs/signalling", opt =>
            {
                opt.AccessTokenProvider = async () =>
                {
                    if (_auth is not null
                        && !string.IsNullOrWhiteSpace(_auth.RefreshToken)
                        && _auth.ExpiresAt <= DateTimeOffset.UtcNow.AddMinutes(2))
                    {
                        try
                        {
                            await RefreshSessionAsync(CancellationToken.None);
                        }
                        catch
                        {
                            // Fallback to current token; reconnection loop will surface expiry if refresh failed.
                        }
                    }

                    return _auth?.AccessToken;
                };
            })
            .AddJsonProtocol(opt => opt.PayloadSerializerOptions.Converters.Add(new JsonStringEnumConverter()));

        _hubConnection = _hubReconnectDelays is { Length: > 0 } delays
            ? hubBuilder.WithAutomaticReconnect(delays).Build()
            : hubBuilder.WithAutomaticReconnect().Build();

        _hubConnection.On<DeviceDto>("DeviceUpdated", dev =>
        {
            DeviceUpdated?.Invoke(dev);
            HandleActiveHostDeviceUpdate(dev);
        });
        _hubConnection.On<SessionDto>("SessionUpdated", sess =>
        {
            SessionUpdated?.Invoke(sess);
            HandleActiveSessionUpdate(sess);
        });
        _hubConnection.On<PermissionDto>("PermissionUpdated", perm => PermissionUpdated?.Invoke(perm));
        _hubConnection.On<AuditEventDto>("AuditCreated", audit => AuditCreated?.Invoke(audit));
        _hubConnection.On<InvitationSummaryDto>("InvitationUpdated", inv => InvitationUpdated?.Invoke(inv));
        _hubConnection.On<ControllerDeviceDto>("ControllerDeviceUpdated", ctrl =>
        {
            if (ctrl.Id == _controllerDeviceId)
            {
                _currentControllerDevice = ctrl;
                _currentControllerTrustStatus = ctrl.TrustStatus;
                if (ctrl.TrustStatus == ControllerTrustStatus.Revoked && _activeSessionId is not null)
                {
                    _activeSessionId = null;
                    _activeSessionPermissions = DevicePermission.None;
                    CancelActiveRecovery();
                    _ = Task.Run(() => StopWebRtcMediaSessionAsync());
                    SessionEnded?.Invoke("Current Controller device revoked by administrator.");
                }
            }
            ControllerDeviceUpdated?.Invoke(ctrl);
        });
        _hubConnection.On<CaptureFramePreviewDto>("ReceiveCapturedFrame", frame =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || frame.SessionId != activeId)
                return;
            if (frame.FrameNumber <= Interlocked.Read(ref _lastFrameNumber))
                return;
            Interlocked.Exchange(ref _lastFrameNumber, frame.FrameNumber);
            CapturedFrameReceived?.Invoke(frame);
        });
        _hubConnection.On<CaptureDiagnosticsDto>("ReceiveCaptureDiagnostics", diag =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || diag.SessionId != activeId)
                return;
            CaptureDiagnosticsReceived?.Invoke(diag);
        });
        _hubConnection.On<OfferDto>("ReceiveOffer", offer =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || offer.SessionId != activeId)
                return;
            OfferReceived?.Invoke(offer);
        });
        _hubConnection.On<AnswerDto>("ReceiveAnswer", answer =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || answer.SessionId != activeId)
                return;
            AnswerReceived?.Invoke(answer);
            if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == answer.SessionId)
                EnqueueWebRtcSignal(() => HandleIncomingAnswerAsync(answer));
        });
        _hubConnection.On<IceCandidateDto>("ReceiveIceCandidate", candidate =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || candidate.SessionId != activeId)
                return;
            IceCandidateReceived?.Invoke(candidate);
            if (_activeWebRtcSession is { IsDisposed: false } session && session.SessionId == candidate.SessionId)
                EnqueueWebRtcSignal(() => HandleIncomingIceCandidateAsync(candidate));
        });
        _hubConnection.On<IceRestartRequestDto>("ReceiveIceRestart", restart =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || restart.SessionId != activeId)
                return;
            IceRestartRequested?.Invoke(restart);
        });
        _hubConnection.On<WebRtcNegotiationStateDto>("ReceiveWebRtcNegotiationState", state =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || state.SessionId != activeId)
                return;
            WebRtcNegotiationStateReceived?.Invoke(state);
            HandleNegotiationRecoverySignal(activeId, state);
        });
        _hubConnection.On<AdaptiveQualityStatusDto>("ReceiveAdaptiveQualityStatus", status =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || status.SessionId != activeId)
                return;
            AdaptiveQualityStatusReceived?.Invoke(status);
            _activeWebRtcSession?.RecordHostAdaptiveQualityStatus(status);
        });
        _hubConnection.On<RemoteInputDiagnosticsDto>("ReceiveRemoteInputDiagnostics", diag =>
        {
            if (_activeSessionId is not Guid activeId || activeId == Guid.Empty || diag.SessionId != activeId)
                return;
            RemoteInputDiagnosticsReceived?.Invoke(diag);
        });
        _hubConnection.On<SessionTerminationDto>("SessionRevoked", term =>
        {
            if (_activeSessionId is Guid activeId && (term.SessionId == activeId || term.SessionId == Guid.Empty))
            {
                _activeSessionId = null;
                _activeHostDeviceId = null;
                _activeSessionPermissions = DevicePermission.None;
                _lastFrameNumber = 0;
                _recoveryDeadlineUtc = null;
                _recoveryCancelledByUser = false;
                CancelActiveRecovery();
                EmitRecoveryProgress(new SessionRecoveryProgressDto(
                    activeId,
                    SessionRecoveryState.AccessRevoked,
                    RecoveryFailureCategory.AccessRevoked,
                    0,
                    _recoveryBackoff.MaxAttempts,
                    null,
                    null,
                    "Access Revoked",
                    $"Remote access was revoked: {term.Reason}",
                    CanCancel: false,
                    CanRetryNow: false,
                    RequiresNewConnection: true));
                _ = Task.Run(() => StopWebRtcMediaSessionAsync());
                SessionEnded?.Invoke($"Session {term.SessionId} revoked: {term.Reason}");
            }
            StatusMessage?.Invoke($"Session {term.SessionId} revoked: {term.Reason}");
        });
        _hubConnection.Reconnecting += ex =>
        {
            HubStateChanged?.Invoke(HubConnectionState.Reconnecting);
            if (_activeSessionId is Guid activeId && activeId != Guid.Empty && !_recoveryCancelledByUser)
            {
                _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
                EmitRecoveryProgress(new SessionRecoveryProgressDto(
                    activeId,
                    SessionRecoveryState.BackendUnavailable,
                    RecoveryFailureCategory.BackendOutage,
                    Volatile.Read(ref _consecutiveRecoveryFailures),
                    _recoveryBackoff.MaxAttempts,
                    DateTimeOffset.UtcNow.AddSeconds(2),
                    _recoveryDeadlineUtc,
                    "Reconnecting",
                    "Control connection interrupted — automatically reconnecting to the LeoConnect server...",
                    CanCancel: true,
                    CanRetryNow: true,
                    RequiresNewConnection: false));
            }
            StatusMessage?.Invoke(ex is null
                ? "SignalR control connection lost; attempting automatic reconnect..."
                : $"SignalR control connection lost ({AuditSecretRedactor.Sanitize(ex.Message)}); attempting automatic reconnect...");
            return Task.CompletedTask;
        };
        _hubConnection.Reconnected += async _ =>
        {
            HubStateChanged?.Invoke(HubConnectionState.Connected);
            StatusMessage?.Invoke("SignalR control connection reconnected.");
            if (AppRoles.IsAdministrator(_auth?.Role))
            {
                try
                {
                    await _hubConnection.InvokeAsync("SubscribeControlEvents");
                }
                catch
                {
                    // Best-effort control event re-subscription.
                }
            }

            if (_activeSessionId is Guid activeId && activeId != Guid.Empty)
            {
                try
                {
                    await _hubConnection.InvokeAsync("JoinSessionChannel", activeId);
                }
                catch
                {
                    // Will be retried on next recovery if needed.
                }

                if (!_recoveryCancelledByUser)
                {
                    Volatile.Write(ref _consecutiveRecoveryFailures, 0);
                    EnqueueWebRtcSignal(async () =>
                    {
                        if (_activeSessionId != activeId || _recoveryCancelledByUser)
                            return;

                        var current = ActiveWebRtcSession;
                        if (current is null || current.IsDisposed || !current.IsPeerConnected)
                        {
                            await TriggerIceRecoveryAsync(activeId, "SignalRReconnected").ConfigureAwait(false);
                        }
                    });
                }
            }
        };
        _hubConnection.Closed += _closedEx =>
        {
            HubStateChanged?.Invoke(HubConnectionState.Disconnected);
            if (_intentionalDisconnectInProgress || Volatile.Read(ref _disposed) != 0)
                return Task.CompletedTask;

            if (_activeSessionId is Guid activeId && activeId != Guid.Empty)
            {
                if (_recoveryCancelledByUser || (_recoveryDeadlineUtc is DateTimeOffset dl && DateTimeOffset.UtcNow >= dl))
                {
                    _activeSessionId = null;
                    _activeHostDeviceId = null;
                    _lastFrameNumber = 0;
                    CancelActiveRecovery();
                    _ = Task.Run(() => StopWebRtcMediaSessionAsync());
                    SessionEnded?.Invoke("SignalR control connection closed.");
                }
                else
                {
                    _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
                    EmitRecoveryProgress(new SessionRecoveryProgressDto(
                        activeId,
                        SessionRecoveryState.BackendUnavailable,
                        RecoveryFailureCategory.BackendOutage,
                        Volatile.Read(ref _consecutiveRecoveryFailures),
                        _recoveryBackoff.MaxAttempts,
                        DateTimeOffset.UtcNow.AddSeconds(2),
                        _recoveryDeadlineUtc,
                        "Reconnecting",
                        "Control connection closed unexpectedly — retrying within the session grace window...",
                        CanCancel: true,
                        CanRetryNow: true,
                        RequiresNewConnection: false));
                    EnqueueWebRtcSignal(() => TriggerIceRecoveryAsync(activeId, "SignalRClosed"));
                }
            }
            return Task.CompletedTask;
        };

        await _hubConnection.StartAsync(ct);
        HubStateChanged?.Invoke(_hubConnection.State);
        if (AppRoles.IsAdministrator(_auth?.Role))
        {
            await _hubConnection.InvokeAsync("SubscribeControlEvents", ct);
        }
    }

    internal void HandleActiveHostDeviceUpdate(DeviceDto dev)
    {
        if (_activeHostDeviceId is not Guid hostId || dev.Id != hostId)
            return;

        var previousStatus = _lastKnownHostStatus;
        _lastKnownHostStatus = dev.Status;
        if (_activeSessionId is not Guid activeId || activeId == Guid.Empty)
            return;

        if (dev.IsRevoked || dev.Status == DeviceStatus.Revoked)
        {
            _activeSessionId = null;
            _activeHostDeviceId = null;
            _activeSessionPermissions = DevicePermission.None;
            _lastFrameNumber = 0;
            _recoveryDeadlineUtc = null;
            _recoveryCancelledByUser = false;
            CancelActiveRecovery();
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                SessionRecoveryState.AccessRevoked,
                RecoveryFailureCategory.AccessRevoked,
                0,
                _recoveryBackoff.MaxAttempts,
                null,
                null,
                "Access Revoked",
                $"Host {dev.DisplayName} access was revoked. Reconnection stopped.",
                CanCancel: false,
                CanRetryNow: false,
                RequiresNewConnection: true));
            _ = Task.Run(() => StopWebRtcMediaSessionAsync());
            SessionEnded?.Invoke($"Session {activeId} ended because Host {dev.DisplayName} was revoked.");
            return;
        }

        if (dev.Status == DeviceStatus.Sleeping)
        {
            _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                SessionRecoveryState.WaitingForWindowsResume,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                Volatile.Read(ref _consecutiveRecoveryFailures),
                _recoveryBackoff.MaxAttempts,
                NextRetryAtUtc: null,
                GracePeriodExpiresAtUtc: _recoveryDeadlineUtc,
                Headline: "Waiting for Windows to Resume",
                Detail: dev.AvailabilityDetail ?? $"{dev.DisplayName} entered Windows sleep. LeoConnect will reconnect automatically once it wakes.",
                CanCancel: !_recoveryCancelledByUser,
                CanRetryNow: true,
                RequiresNewConnection: false));
            return;
        }

        if (dev.Status == DeviceStatus.Unreachable)
        {
            _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                SessionRecoveryState.HostSleepingOrUnreachable,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                Volatile.Read(ref _consecutiveRecoveryFailures),
                _recoveryBackoff.MaxAttempts,
                NextRetryAtUtc: null,
                GracePeriodExpiresAtUtc: _recoveryDeadlineUtc,
                Headline: "Host Sleeping or Unreachable",
                Detail: dev.AvailabilityDetail ?? $"{dev.DisplayName} lost network contact or entered sleep. Waiting to reconnect within the grace window.",
                CanCancel: !_recoveryCancelledByUser,
                CanRetryNow: true,
                RequiresNewConnection: false));
            return;
        }

        if (dev.Status is DeviceStatus.Online or DeviceStatus.InSession
            && !_recoveryCancelledByUser
            && (_recoveryDeadlineUtc is null || DateTimeOffset.UtcNow < _recoveryDeadlineUtc))
        {
            if (dev.IsInteractiveSessionLocked == true)
            {
                EmitRecoveryProgress(new SessionRecoveryProgressDto(
                    activeId,
                    SessionRecoveryState.WaitingForWindowsUnlock,
                    RecoveryFailureCategory.HostSleepingOrUnreachable,
                    0,
                    _recoveryBackoff.MaxAttempts,
                    null,
                    _recoveryDeadlineUtc,
                    "Waiting for Windows Unlock",
                    $"{dev.DisplayName} is online, but Windows is locked. Screen capture and input will resume once unlocked.",
                    CanCancel: true,
                    CanRetryNow: true,
                    RequiresNewConnection: false));
            }

            var wasHostUnavailable = previousStatus is DeviceStatus.Sleeping or DeviceStatus.Unreachable or DeviceStatus.Offline or DeviceStatus.Reconnecting;
            var current = ActiveWebRtcSession;
            if (wasHostUnavailable && (current is null || current.IsDisposed || !current.IsPeerConnected))
            {
                // Host woke up and re-registered — reset exhausted retry counter so wake recovery always runs cleanly!
                Volatile.Write(ref _consecutiveRecoveryFailures, 0);
                EnqueueWebRtcSignal(async () =>
                {
                    if (_activeSessionId != activeId || _recoveryCancelledByUser)
                        return;
                    var s = ActiveWebRtcSession;
                    if (s is null || s.IsDisposed || !s.IsPeerConnected)
                    {
                        await TriggerIceRecoveryAsync(activeId, "HostBackOnline").ConfigureAwait(false);
                    }
                });
            }
        }
    }

    internal void HandleActiveSessionUpdate(SessionDto sess)
    {
        if (_activeSessionId is not Guid activeId || sess.Id != activeId)
            return;

        if (sess.State == SessionState.Disconnected)
        {
            _recoveryDeadlineUtc = sess.RecoveryDeadlineUtc ?? _recoveryDeadlineUtc ?? DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
            var isSleep = sess.InterruptionReason?.Contains("sleep", StringComparison.OrdinalIgnoreCase) == true;
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                isSleep ? SessionRecoveryState.WaitingForWindowsResume : SessionRecoveryState.HostSleepingOrUnreachable,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                Volatile.Read(ref _consecutiveRecoveryFailures),
                _recoveryBackoff.MaxAttempts,
                null,
                _recoveryDeadlineUtc,
                Headline: isSleep ? "Waiting for Windows to Resume" : "Host Sleeping or Unreachable",
                Detail: sess.InterruptionReason ?? "Host connection interrupted — holding session open during grace period for automatic reconnection.",
                CanCancel: !_recoveryCancelledByUser,
                CanRetryNow: true,
                RequiresNewConnection: false));
            return;
        }

        if (SessionStateTransitions.IsTerminal(sess.State))
        {
            _activeSessionId = null;
            _activeHostDeviceId = null;
            _activeSessionPermissions = DevicePermission.None;
            _lastFrameNumber = 0;
            _recoveryDeadlineUtc = null;
            _recoveryCancelledByUser = false;
            CancelActiveRecovery();
            var isRevoked = sess.State == SessionState.Revoked;
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                isRevoked ? SessionRecoveryState.AccessRevoked : SessionRecoveryState.SessionEnded,
                isRevoked ? RecoveryFailureCategory.AccessRevoked : RecoveryFailureCategory.SessionNotRecoverable,
                0,
                _recoveryBackoff.MaxAttempts,
                null,
                null,
                Headline: isRevoked ? "Access Revoked" : "Session Ended",
                Detail: sess.EndReason ?? $"Session ended ({sess.State}).",
                CanCancel: false,
                CanRetryNow: false,
                RequiresNewConnection: true));
            _ = Task.Run(() => StopWebRtcMediaSessionAsync());
            SessionEnded?.Invoke($"Session {activeId} ended ({sess.State}): {sess.EndReason ?? "Closed"}");
        }
    }

    internal void HandleNegotiationRecoverySignal(Guid activeId, WebRtcNegotiationStateDto state)
    {
        if (string.Equals(state.Phase, "HostSleeping", StringComparison.OrdinalIgnoreCase))
        {
            _lastKnownHostStatus = DeviceStatus.Sleeping;
            _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                SessionRecoveryState.WaitingForWindowsResume,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                Volatile.Read(ref _consecutiveRecoveryFailures),
                _recoveryBackoff.MaxAttempts,
                null,
                _recoveryDeadlineUtc,
                Headline: "Waiting for Windows to Resume",
                Detail: state.Detail ?? "Host computer entered Windows sleep. Waiting for wake to reconnect automatically.",
                CanCancel: !_recoveryCancelledByUser,
                CanRetryNow: true,
                RequiresNewConnection: false));
            return;
        }

        if (string.Equals(state.Phase, "HostUnreachable", StringComparison.OrdinalIgnoreCase))
        {
            _lastKnownHostStatus = DeviceStatus.Unreachable;
            _recoveryDeadlineUtc ??= DateTimeOffset.UtcNow.Add(_recoveryGracePeriod);
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                SessionRecoveryState.HostSleepingOrUnreachable,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                Volatile.Read(ref _consecutiveRecoveryFailures),
                _recoveryBackoff.MaxAttempts,
                null,
                _recoveryDeadlineUtc,
                Headline: "Host Sleeping or Unreachable",
                Detail: state.Detail ?? "Host computer is unreachable or sleeping. Waiting for it to come back online.",
                CanCancel: !_recoveryCancelledByUser,
                CanRetryNow: true,
                RequiresNewConnection: false));
            return;
        }

        if (string.Equals(state.Phase, "HostLocked", StringComparison.OrdinalIgnoreCase))
        {
            EmitRecoveryProgress(new SessionRecoveryProgressDto(
                activeId,
                SessionRecoveryState.WaitingForWindowsUnlock,
                RecoveryFailureCategory.HostSleepingOrUnreachable,
                0,
                _recoveryBackoff.MaxAttempts,
                null,
                _recoveryDeadlineUtc,
                Headline: "Waiting for Windows Unlock",
                Detail: state.Detail ?? "Windows is locked on the Host computer. Screen capture and input will resume when unlocked.",
                CanCancel: false,
                CanRetryNow: false,
                RequiresNewConnection: false));
            return;
        }

        if (string.Equals(state.Phase, "HostChannelRejoined", StringComparison.OrdinalIgnoreCase)
            || string.Equals(state.Phase, "HostResumed", StringComparison.OrdinalIgnoreCase)
            || string.Equals(state.Phase, "HostUnlocked", StringComparison.OrdinalIgnoreCase))
        {
            _lastKnownHostStatus = DeviceStatus.InSession;
            if (_recoveryCancelledByUser)
                return;

            // Reset backoff counter on Host resume/rejoin/unlock so recovery succeeds even if backoff had exhausted while laptop slept!
            Volatile.Write(ref _consecutiveRecoveryFailures, 0);
            var triggerReason = state.Phase;
            EnqueueWebRtcSignal(async () =>
            {
                if (_activeSessionId != activeId || _recoveryCancelledByUser)
                    return;

                var current = ActiveWebRtcSession;
                if (current is null || current.IsDisposed || !current.IsPeerConnected)
                {
                    await TriggerIceRecoveryAsync(activeId, triggerReason).ConfigureAwait(false);
                }
                else if (string.Equals(triggerReason, "HostUnlocked", StringComparison.OrdinalIgnoreCase))
                {
                    EmitRecoveryProgress(new SessionRecoveryProgressDto(
                        activeId,
                        SessionRecoveryState.SessionActive,
                        RecoveryFailureCategory.None,
                        0,
                        _recoveryBackoff.MaxAttempts,
                        null,
                        null,
                        "Session Active",
                        "Windows unlocked on Host — remote viewing and control resumed.",
                        CanCancel: false,
                        CanRetryNow: false,
                        RequiresNewConnection: false));
                }
            });
        }
    }

    private async Task<TResponse> SendJsonAuthorizedAsync<TResponse>(
        HttpMethod method,
        string relativePath,
        object? payload,
        CancellationToken ct,
        bool allowRefreshRetry = true)
    {
        EnsureAuthenticated();
        using var req = new HttpRequestMessage(method, $"{_backendBaseUrl}{relativePath}");
        if (payload is not null)
        {
            var json = JsonSerializer.Serialize(payload, JsonOptions);
            req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _auth!.AccessToken);
        using var res = await _httpClient.SendAsync(req, ct);

        if (res.StatusCode == System.Net.HttpStatusCode.Unauthorized
            && allowRefreshRetry
            && !string.IsNullOrWhiteSpace(_auth.RefreshToken))
        {
            try
            {
                await RefreshSessionAsync(ct);
                return await SendJsonAuthorizedAsync<TResponse>(method, relativePath, payload, ct, allowRefreshRetry: false);
            }
            catch
            {
                // Fall through and report original 401 cleanly.
            }
        }

        if (!res.IsSuccessStatusCode)
        {
            var err = await res.Content.ReadAsStringAsync(ct);
            var statusCode = (int)res.StatusCode;
            var structured = TryExtractErrorMessage(err);

            if (statusCode == 403)
            {
                var forbiddenDetail = !string.IsNullOrWhiteSpace(structured) ? structured : "Access denied for this operation.";
                throw new UnauthorizedAccessException($"{method} {relativePath} failed (403): {forbiddenDetail}");
            }

            if (statusCode == 404
                && string.IsNullOrWhiteSpace(structured)
                && (relativePath.StartsWith("/api/auth/profile", StringComparison.OrdinalIgnoreCase)
                    || relativePath.StartsWith("/api/credits", StringComparison.OrdinalIgnoreCase)
                    || relativePath.StartsWith("/api/server-migration", StringComparison.OrdinalIgnoreCase)
                    || relativePath.StartsWith("/api/auth/email-2fa", StringComparison.OrdinalIgnoreCase)
                    || (relativePath.StartsWith("/api/users/", StringComparison.OrdinalIgnoreCase)
                        && (relativePath.EndsWith("/credits", StringComparison.OrdinalIgnoreCase)
                            || relativePath.EndsWith("/details", StringComparison.OrdinalIgnoreCase)))))
            {
                throw new InvalidOperationException(
                    $"{method} {relativePath} failed (404): Endpoint not found on {_backendBaseUrl}. " +
                    "The connected backend server is still running an older build that has not yet been updated to Leo Connect 1.1.0-universal. Deploy the new BackendDeployment package and apply EF migrations on the server.");
            }

            var detail = !string.IsNullOrWhiteSpace(structured) ? structured : err;
            throw new InvalidOperationException($"{method} {relativePath} failed ({statusCode}): {detail}");
        }

        return await res.Content.ReadFromJsonAsync<TResponse>(JsonOptions, ct)
            ?? throw new InvalidOperationException($"Empty response from {method} {relativePath}.");
    }

    private static string? TryExtractErrorMessage(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (doc.RootElement.TryGetProperty("error", out var errProp) && errProp.ValueKind == JsonValueKind.String)
                    return errProp.GetString();
                if (doc.RootElement.TryGetProperty("message", out var msgProp) && msgProp.ValueKind == JsonValueKind.String)
                    return msgProp.GetString();
                if (doc.RootElement.TryGetProperty("title", out var titleProp) && titleProp.ValueKind == JsonValueKind.String
                    && !string.Equals(titleProp.GetString(), "Not Found", StringComparison.OrdinalIgnoreCase))
                    return titleProp.GetString();
            }
        }
        catch
        {
            // Ignore non-JSON body.
        }

        return null;
    }

    private static string ClassifyHttpException(HttpRequestException ex)
    {
        Exception? cur = ex;
        while (cur is not null)
        {
            if (cur is AuthenticationException)
                return "TlsCertificateError";

            if (cur is SocketException sock)
            {
                return sock.SocketErrorCode switch
                {
                    SocketError.HostNotFound or SocketError.TryAgain => "DnsResolutionFailed",
                    SocketError.ConnectionRefused
                        or SocketError.NetworkUnreachable
                        or SocketError.HostUnreachable
                        or SocketError.TimedOut => "ConnectionRefusedOrFirewallBlocked",
                    _ => "ConnectionFailed"
                };
            }

            cur = cur.InnerException;
        }

        return "ConnectionFailed";
    }

    private void EnsureAuthenticated()
    {
        if (_auth is null || string.IsNullOrWhiteSpace(_backendBaseUrl))
            throw new InvalidOperationException("Sign in first before performing device or session operations.");
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        NetworkChange.NetworkAddressChanged -= _networkAddressChangedHandler;
        CancelActiveRecovery();
        await StopWebRtcMediaSessionAsync();

        Channel<Func<Task>>? queue;
        CancellationTokenSource? workerCts;
        Task? workerTask;
        lock (_webRtcWorkerSync)
        {
            queue = _webRtcSignalQueue;
            workerCts = _webRtcSignalWorkerCts;
            workerTask = _webRtcSignalWorkerTask;
            _webRtcSignalQueue = null;
            _webRtcSignalWorkerCts = null;
            _webRtcSignalWorkerTask = null;
        }

        queue?.Writer.TryComplete();
        if (workerCts is not null)
        {
            await workerCts.CancelAsync();
            if (workerTask is not null)
                await Task.WhenAny(workerTask, Task.Delay(TimeSpan.FromSeconds(2)));
            workerCts.Dispose();
        }

        if (_hubConnection is not null)
            await _hubConnection.DisposeAsync();
        _httpClient.Dispose();
        _refreshLock.Dispose();
        _webRtcSessionLock.Dispose();
        _recoveryLock.Dispose();
    }
}
