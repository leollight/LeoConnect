using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Credits;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Media.WebRtc;
using RemoteDesktop.Security;

namespace RemoteDesktop.Controller.ViewModels;

public enum AdminNavSection
{
    Overview = 0,
    RemoteDesktop = 1,
    Devices = 2,
    Invitations = 3,
    Sessions = 4,
    Users = 5,
    Permissions = 6,
    Audit = 7,
    Settings = 8,
    Help = 9,
    Network = 10,
    Profile = 11
}

public sealed record InvitationViewItem(
    Guid Id,
    string MaskedPreview,
    string IssuedByEmail,
    string TargetDeviceName,
    string BundleSummary,
    DevicePermission GrantedPermissions,
    bool EnableUnattended,
    bool AutoApprove,
    DateTimeOffset ExpiresAt,
    string Status,
    bool CanRevoke,
    InvitationLifecycleState LifecycleState = InvitationLifecycleState.Created,
    string LifecycleStatusText = "Created (ready to send)",
    int DownloadCount = 0,
    string DownloadStatusText = "Not downloaded yet",
    string HostStatusText = "Waiting for Host",
    string ConnectionAvailabilityText = "Not connected",
    string IssuedByDisplayName = "Leo Connect Support",
    string UsageLimitText = "Single-use (0/1)");

public sealed record SessionViewItem(
    Guid Id,
    Guid HostDeviceId,
    string HostDeviceName,
    Guid ControllerUserId,
    string ControllerUserEmail,
    Guid ControllerDeviceId,
    string ControllerDeviceName,
    SessionState State,
    string MediaPathSummary,
    bool RequestUnattended,
    DevicePermission GrantedPermissions,
    string GrantedPermissionsSummary,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ConnectedAt,
    DateTimeOffset? EndedAt,
    string? EndReason,
    bool IsActive,
    bool RelayOnlyEnforced = false)
{
    public SessionDto ToSessionDto() => new(
        Id,
        HostDeviceId,
        ControllerUserId,
        ControllerDeviceId,
        ControllerDeviceName,
        State,
        RelayOnlyEnforced: RelayOnlyEnforced,
        MediaPathSummary,
        RequestUnattended,
        CreatedAt,
        ConnectedAt,
        EndedAt,
        EndReason,
        GrantedPermissions);
}

public sealed record PermissionViewItem(
    Guid Id,
    Guid UserId,
    string UserEmail,
    Guid DeviceId,
    string DeviceName,
    DevicePermission Permissions,
    string PermissionSummary,
    bool AllowUnattendedAccess,
    DateTimeOffset GrantedAt);

public sealed record AuditTimelineEntry(
    DateTimeOffset OccurredAt,
    string Category,
    string EventType,
    string Actor,
    string Summary,
    Guid? TargetDeviceId,
    Guid? SessionId,
    string SourceKind);

public sealed class ControllerAdminViewModel : INotifyPropertyChanged
{
    public const string PermissionsExplanationText =
        "Screen Viewing (ViewScreen): Shows Host display video only (read-only). " +
        "Keyboard & Mouse Control (ControlMouse | ControlKeyboard): Allows sending remote input to an unlocked interactive desktop (immediately stoppable on both ends). " +
        "System Audio (AudioAccess): Streams Host playback audio via WASAPI loopback only; microphone capture remains blocked without separate consent.";

    private readonly SessionClient _sessionClient;
    private readonly IClipboardService _clipboard;
    private readonly IConfirmationService _confirm;
    private readonly IStepUpAuthPrompt _stepUpPrompt;
    private readonly Action<Action> _dispatchUi;
    private readonly object _collectionSync = new();

    private readonly List<DeviceDto> _allDevices = new();
    private readonly List<EnrolmentTokenDto> _allTokens = new();
    private readonly List<InvitationSummaryDto> _allInvitationSummaries = new();
    private readonly List<SessionDto> _allSessions = new();
    private readonly List<UserDto> _allUsers = new();
    private readonly List<PermissionDto> _allPermissions = new();
    private readonly List<AuditEventDto> _allAuditEvents = new();
    private readonly List<AuthenticationEventDto> _allAuthEvents = new();
    private readonly List<ControllerDeviceDto> _allControllerDevices = new();
    private readonly List<ActivationKeySummaryDto> _allActivationKeys = new();
    private readonly List<AdminNetworkDeviceSummaryDto> _allNetworkDevices = new();
    private readonly List<NetworkHistoryEntryDto> _allNetworkHistory = new();
    private readonly List<HostCreditTransactionDto> _creditTransactions = new();
    private readonly List<CreditCodeSummaryDto> _creditCodes = new();

    private int _hostCreditBalance;
    private ControllerAccountDetailDto? _selectedAccountDetail;
    private ServerMigrationStatusDto? _serverMigrationStatus;
    private string _latestCreditCode = string.Empty;

    public ObservableCollection<HostCreditTransactionDto> CreditTransactions { get; } = new();
    public ObservableCollection<CreditCodeSummaryDto> CreditCodes { get; } = new();
    public ObservableCollection<DeviceDto> SelectedAccountHosts { get; } = new();
    public ObservableCollection<HostCreditTransactionDto> SelectedAccountCreditHistory { get; } = new();

    public int HostCreditBalance
    {
        get => _hostCreditBalance;
        private set
        {
            if (SetField(ref _hostCreditBalance, value))
            {
                OnPropertyChanged(nameof(HostCreditBalanceSummary));
                OnPropertyChanged(nameof(HasExhaustedHostCredits));
            }
        }
    }

    public string HostCreditBalanceSummary => IsAdmin ? "Unlimited (Admin)" : $"{HostCreditBalance} Host Credit(s)";
    public bool HasExhaustedHostCredits => IsSignedIn && !IsAdmin && HostCreditBalance <= 0;
    public ControllerAccountDetailDto? SelectedAccountDetail { get => _selectedAccountDetail; private set => SetField(ref _selectedAccountDetail, value); }
    public ServerMigrationStatusDto? ServerMigrationStatus { get => _serverMigrationStatus; private set => SetField(ref _serverMigrationStatus, value); }
    public string LatestCreditCode { get => _latestCreditCode; private set => SetField(ref _latestCreditCode, value); }

    private AdminNavSection _currentSection = AdminNavSection.Overview;
    private bool _isLoading;
    private bool _hasError;
    private string _errorMessage = string.Empty;
    private string _statusBannerText = string.Empty;
    private bool _isDisconnected = true;
    private string _hubStatusText = "Disconnected";
    private string _backendHealthSummary = "Not queried";
    private bool _hasBackendWarning;
    private bool _hasCompletedInitialLiveProbe;
    private bool _lastLiveProbeSucceeded;
    private bool _lastLiveProbeWasNetworkError;
    private bool _lastLiveProbeDbConnected;
    private string? _lastLiveProbeError;
    private DateTimeOffset? _lastVerifiedHeartbeatUtc;
    private bool _liveUserDisabled;
    private string? _liveRevocationReason;
    private LiveConnectionStatusSnapshot _liveStatusSnapshot = LiveConnectionStatusEvaluator.Evaluate(
        new LiveConnectionEvaluationInput(
            IsSignedIn: false,
            IsNetworkAvailable: true,
            IsConnectingOrSigningIn: false,
            HubState: HubConnectionState.Disconnected,
            HasCompletedInitialProbe: false,
            LastProbeSucceeded: false,
            LastProbeWasNetworkError: false,
            LastProbeDatabaseConnected: false,
            LastProbeError: null,
            LastVerifiedHeartbeatUtc: null,
            NowUtc: DateTimeOffset.UtcNow,
            ControllerTrustStatus: ControllerTrustStatus.PendingApproval,
            UserDisabled: false));

    private string _deviceSearchText = string.Empty;
    private string _deviceStatusFilter = "All";
    private string _deviceSortBy = "Name";
    private string _invitationStatusFilter = "All";
    private string _sessionFilter = "ActiveOnly";
    private string _sessionSearchText = string.Empty;
    private string _userSearchText = string.Empty;
    private string _userRoleFilter = "All";
    private string _auditSearchText = string.Empty;
    private string _auditCategoryFilter = "All";
    private string _networkSearchText = string.Empty;
    private string _latestActivationKey = string.Empty;

    private Guid? _latestInvitationId;
    private string _latestInvitationCode = string.Empty;
    private string _latestInvitationLink = string.Empty;
    private string _latestInvitationMaskedPreview = string.Empty;
    private DateTimeOffset? _latestInvitationExpiresAt;

    public ControllerAdminViewModel(
        SessionClient sessionClient,
        IClipboardService clipboard,
        IConfirmationService confirm,
        IStepUpAuthPrompt stepUpPrompt,
        Action<Action>? dispatchUi = null)
    {
        _sessionClient = sessionClient;
        _clipboard = clipboard;
        _confirm = confirm;
        _stepUpPrompt = stepUpPrompt;
        _dispatchUi = dispatchUi is not null
            ? (action => dispatchUi(() => { lock (_collectionSync) action(); }))
            : (action => { lock (_collectionSync) action(); });

        _sessionClient.DeviceUpdated += d => _dispatchUi(() => UpsertDevice(d));
        _sessionClient.SessionUpdated += s => _dispatchUi(() => UpsertSession(s));
        _sessionClient.PermissionUpdated += p => _dispatchUi(() => UpsertPermission(p));
        _sessionClient.AuditCreated += a => _dispatchUi(() => PrependAudit(a));
        _sessionClient.ControllerDeviceUpdated += c => _dispatchUi(() => UpsertControllerDevice(c));
        _sessionClient.InvitationUpdated += inv => _dispatchUi(() => UpsertInvitationSummary(inv));
        _sessionClient.HubStateChanged += st => _dispatchUi(() =>
        {
            HubStatusText = st.ToString();
            IsDisconnected = !_sessionClient.IsSignedIn || st != HubConnectionState.Connected;
            OnPropertyChanged(nameof(TrustStatusBadgeText));
            ReevaluateLiveStatus();
        });
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ObservableCollection<DeviceDto> FilteredDevices { get; } = new();
    public ObservableCollection<DeviceDto> PendingApprovalDevices { get; } = new();
    public ObservableCollection<DeviceDto> OnlineDevices { get; } = new();
    public ObservableCollection<InvitationViewItem> FilteredInvitations { get; } = new();
    public ObservableCollection<SessionViewItem> FilteredSessions { get; } = new();
    public ObservableCollection<UserDto> FilteredUsers { get; } = new();
    public ObservableCollection<UserDto> AllUsers { get; } = new();
    public ObservableCollection<DeviceDto> AllDevices { get; } = new();
    public ObservableCollection<PermissionViewItem> PermissionViews { get; } = new();
    public ObservableCollection<AuditTimelineEntry> FilteredAuditEntries { get; } = new();
    public ObservableCollection<ControllerDeviceDto> ControllerDevices { get; } = new();
    public ObservableCollection<ActivationKeySummaryDto> ActivationKeys { get; } = new();
    public ObservableCollection<AdminNetworkDeviceSummaryDto> FilteredNetworkDevices { get; } = new();
    public ObservableCollection<NetworkHistoryEntryDto> FilteredNetworkHistory { get; } = new();

    public SessionClient SessionClient => _sessionClient;

    public bool IsSignedIn => _sessionClient.IsSignedIn;
    public bool IsAdmin => AppRoles.IsAdministrator(_sessionClient.SignedInRole);
    public bool IsController => AppRoles.IsController(_sessionClient.SignedInRole);
    public bool CanAccessAdminSections => IsSignedIn && IsAdmin;
    public bool CanManageInvitations => IsSignedIn && (IsAdmin || IsController);
    public bool CanInitiateControl => IsSignedIn && (IsAdmin || IsController);

    public string SignedInSummary => IsSignedIn
        ? $"{_sessionClient.SignedInEmail} ({_sessionClient.SignedInRole}{( _sessionClient.SignedInMfaEnabled ? ", MFA" : ", No MFA")})"
        : "Not signed in";

    public ControllerTrustStatus CurrentControllerTrustStatus => _sessionClient.CurrentControllerTrustStatus;
    public string TrustStatusBadgeText => IsSignedIn
        ? _sessionClient.CurrentControllerTrustStatus switch
        {
            ControllerTrustStatus.Trusted => $"{_sessionClient.ControllerDeviceName} • Approved Workstation",
            ControllerTrustStatus.PendingApproval => $"{_sessionClient.ControllerDeviceName} • Awaiting Administrator Approval",
            ControllerTrustStatus.Revoked => $"{_sessionClient.ControllerDeviceName} • Access Revoked — Contact Administrator",
            _ => $"{_sessionClient.ControllerDeviceName}"
        }
        : "Not signed in";

    public AdminNavSection CurrentSection
    {
        get => _currentSection;
        set
        {
            if (value == AdminNavSection.Invitations && !CanManageInvitations)
                return;
            if (value is AdminNavSection.Users or AdminNavSection.Audit or AdminNavSection.Network && !IsAdmin)
                return;
            if (SetField(ref _currentSection, value))
                OnPropertyChanged(nameof(CurrentSectionTitle));
        }
    }

    public string CurrentSectionTitle => _currentSection switch
    {
        AdminNavSection.Overview => "Administration Overview",
        AdminNavSection.RemoteDesktop => "Remote Desktop Viewport & Telemetry",
        AdminNavSection.Devices => "Device Management",
        AdminNavSection.Invitations => "Invitations & Pending Enrolments",
        AdminNavSection.Sessions => "Active & Recent Sessions",
        AdminNavSection.Users => "User Administration",
        AdminNavSection.Permissions => "Permissions & Unattended Grants",
        AdminNavSection.Audit => "Security & Connectivity Audit Log",
        AdminNavSection.Network => "Network Diagnostics & IP Audit",
        AdminNavSection.Settings => "Controller Security & Trust",
        AdminNavSection.Help => "Help, Troubleshooting & Support",
        _ => "RemoteDesktop Controller"
    };

    public bool HasPendingApprovals => PendingDevicesCount > 0;
    public DeviceDto? FirstPendingDevice => PendingApprovalDevices.FirstOrDefault();
    public string PendingApprovalBannerText => PendingDevicesCount switch
    {
        <= 0 => string.Empty,
        1 => "A new computer is waiting for approval.",
        _ => $"{PendingDevicesCount} new computers are waiting for approval."
    };

    public bool IsLoading { get => _isLoading; private set => SetField(ref _isLoading, value); }
    public bool HasError { get => _hasError; private set => SetField(ref _hasError, value); }
    public string ErrorMessage { get => _errorMessage; private set => SetField(ref _errorMessage, value); }
    public string StatusBannerText { get => _statusBannerText; set => SetField(ref _statusBannerText, AuditSecretRedactor.Sanitize(value)); }
    public bool IsDisconnected { get => _isDisconnected; private set => SetField(ref _isDisconnected, value); }
    public string HubStatusText { get => _hubStatusText; private set => SetField(ref _hubStatusText, value); }
    public string BackendHealthSummary { get => _backendHealthSummary; private set => SetField(ref _backendHealthSummary, value); }
    public bool HasBackendWarning { get => _hasBackendWarning; private set => SetField(ref _hasBackendWarning, value); }
    public LiveConnectionStatusSnapshot LiveStatusSnapshot { get => _liveStatusSnapshot; private set => SetField(ref _liveStatusSnapshot, value); }
    public DateTimeOffset? LastVerifiedHeartbeatUtc => _lastVerifiedHeartbeatUtc;

    public void ReevaluateLiveStatus(DateTimeOffset? nowUtc = null)
    {
        var isNetAvailable = true;
        try
        {
            isNetAvailable = NetworkInterface.GetIsNetworkAvailable();
        }
        catch
        {
            isNetAvailable = true;
        }

        LiveStatusSnapshot = LiveConnectionStatusEvaluator.Evaluate(new LiveConnectionEvaluationInput(
            IsSignedIn: _sessionClient.IsSignedIn,
            IsNetworkAvailable: isNetAvailable,
            IsConnectingOrSigningIn: IsLoading && !_hasCompletedInitialLiveProbe,
            HubState: _sessionClient.HubState,
            HasCompletedInitialProbe: _hasCompletedInitialLiveProbe,
            LastProbeSucceeded: _lastLiveProbeSucceeded,
            LastProbeWasNetworkError: _lastLiveProbeWasNetworkError,
            LastProbeDatabaseConnected: _lastLiveProbeDbConnected,
            LastProbeError: _lastLiveProbeError,
            LastVerifiedHeartbeatUtc: _lastVerifiedHeartbeatUtc,
            NowUtc: nowUtc ?? DateTimeOffset.UtcNow,
            ControllerTrustStatus: _sessionClient.CurrentControllerTrustStatus,
            UserDisabled: _liveUserDisabled,
            RevocationReason: _liveRevocationReason));
    }

    public async Task RefreshLiveStatusAsync(CancellationToken ct = default)
    {
        if (!_sessionClient.IsSignedIn)
        {
            _hasCompletedInitialLiveProbe = false;
            _lastLiveProbeSucceeded = false;
            _lastLiveProbeWasNetworkError = false;
            _lastLiveProbeDbConnected = false;
            _lastLiveProbeError = null;
            _lastVerifiedHeartbeatUtc = null;
            _liveUserDisabled = false;
            _liveRevocationReason = null;
            ReevaluateLiveStatus();
            return;
        }

        if (!NetworkInterface.GetIsNetworkAvailable())
        {
            _hasCompletedInitialLiveProbe = true;
            _lastLiveProbeSucceeded = false;
            _lastLiveProbeWasNetworkError = true;
            _lastLiveProbeError = "No active network interface detected.";
            ReevaluateLiveStatus();
            return;
        }

        try
        {
            var live = await _sessionClient.GetLiveStatusAsync(ct);
            _hasCompletedInitialLiveProbe = true;
            _lastLiveProbeSucceeded = true;
            _lastLiveProbeWasNetworkError = false;
            _lastLiveProbeDbConnected = live.DatabaseConnected;
            _lastLiveProbeError = live.DatabaseConnected ? null : "Server database is unavailable.";
            _lastVerifiedHeartbeatUtc = DateTimeOffset.UtcNow;
            _liveUserDisabled = live.UserDisabled;
            _liveRevocationReason = live.RevocationReason;
            OnPropertyChanged(nameof(CurrentControllerTrustStatus));
            OnPropertyChanged(nameof(TrustStatusBadgeText));
        }
        catch (HttpRequestException ex)
        {
            _hasCompletedInitialLiveProbe = true;
            _lastLiveProbeSucceeded = false;
            _lastLiveProbeWasNetworkError = ex.InnerException is SocketException se
                && se.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.NetworkDown or SocketError.HostNotFound;
            _lastLiveProbeError = _lastLiveProbeWasNetworkError
                ? "Network connectivity appears unavailable."
                : "Could not reach the Leo Connect server.";
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException)
        {
            _hasCompletedInitialLiveProbe = true;
            _lastLiveProbeSucceeded = false;
            _lastLiveProbeWasNetworkError = false;
            _lastLiveProbeError = "Server health check timed out.";
        }
        catch (Exception ex)
        {
            _hasCompletedInitialLiveProbe = true;
            _lastLiveProbeSucceeded = false;
            _lastLiveProbeWasNetworkError = false;
            _lastLiveProbeError = AuditSecretRedactor.Sanitize(ex.Message);
        }

        ReevaluateLiveStatus();
    }

    public int TotalDevicesCount => _allDevices.Count;
    public int OnlineDevicesCount => _allDevices.Count(d => d.Status is DeviceStatus.Online or DeviceStatus.InSession);
    public int OfflineDevicesCount => _allDevices.Count(d => d.Status is DeviceStatus.Offline or DeviceStatus.Sleeping or DeviceStatus.Unreachable);
    public int SleepingOrUnreachableDevicesCount => _allDevices.Count(d => d.Status is DeviceStatus.Sleeping or DeviceStatus.Unreachable);
    public int PendingDevicesCount => _allDevices.Count(d => d.Status == DeviceStatus.PendingApproval);
    public int RevokedDevicesCount => _allDevices.Count(d => d.Status == DeviceStatus.Revoked || d.IsRevoked);
    public int ActiveSessionsCount => _allSessions.Count(s => !SessionStateTransitions.IsTerminal(s.State));
    public int ActiveInvitationsCount => _allTokens.Count(t => !t.Used && !t.Revoked && t.ExpiresAt > DateTimeOffset.UtcNow);
    public int TrustedControllersCount => _allControllerDevices.Count(c => c.TrustStatus == ControllerTrustStatus.Trusted);
    public int PendingControllersCount => _allControllerDevices.Count(c => c.TrustStatus == ControllerTrustStatus.PendingApproval);

    public string DevicesEmptyMessage => IsSignedIn
        ? (FilteredDevices.Count == 0 ? "No devices match the active search/filter criteria." : string.Empty)
        : "Sign in to view registered devices.";

    public string InvitationsEmptyMessage => FilteredInvitations.Count == 0
        ? "No invitations found. Generate an invitation to enrol a Windows Host."
        : string.Empty;

    public string SessionsEmptyMessage => FilteredSessions.Count == 0
        ? "No sessions match the selected filter."
        : string.Empty;

    public string AuditEmptyMessage => FilteredAuditEntries.Count == 0
        ? "No audit events match the search or category filter."
        : string.Empty;

    public string DeviceSearchText
    {
        get => _deviceSearchText;
        set { if (SetField(ref _deviceSearchText, value)) ApplyDeviceFilters(); }
    }

    public string DeviceStatusFilter
    {
        get => _deviceStatusFilter;
        set { if (SetField(ref _deviceStatusFilter, value)) ApplyDeviceFilters(); }
    }

    public string DeviceSortBy
    {
        get => _deviceSortBy;
        set { if (SetField(ref _deviceSortBy, value)) ApplyDeviceFilters(); }
    }

    public string InvitationStatusFilter
    {
        get => _invitationStatusFilter;
        set { if (SetField(ref _invitationStatusFilter, value)) ApplyInvitationFilters(); }
    }

    public string SessionFilter
    {
        get => _sessionFilter;
        set { if (SetField(ref _sessionFilter, value)) ApplySessionFilters(); }
    }

    public string SessionSearchText
    {
        get => _sessionSearchText;
        set { if (SetField(ref _sessionSearchText, value)) ApplySessionFilters(); }
    }

    public string UserSearchText
    {
        get => _userSearchText;
        set { if (SetField(ref _userSearchText, value)) ApplyUserFilters(); }
    }

    public string UserRoleFilter
    {
        get => _userRoleFilter;
        set { if (SetField(ref _userRoleFilter, value)) ApplyUserFilters(); }
    }

    public string AuditSearchText
    {
        get => _auditSearchText;
        set { if (SetField(ref _auditSearchText, value)) ApplyAuditFilters(); }
    }

    public string AuditCategoryFilter
    {
        get => _auditCategoryFilter;
        set { if (SetField(ref _auditCategoryFilter, value)) ApplyAuditFilters(); }
    }

    public string LatestInvitationCode { get => _latestInvitationCode; private set => SetField(ref _latestInvitationCode, value); }
    public string LatestInvitationLink { get => _latestInvitationLink; private set => SetField(ref _latestInvitationLink, value); }
    public string LatestInvitationMaskedPreview { get => _latestInvitationMaskedPreview; private set => SetField(ref _latestInvitationMaskedPreview, value); }
    public DateTimeOffset? LatestInvitationExpiresAt { get => _latestInvitationExpiresAt; private set => SetField(ref _latestInvitationExpiresAt, value); }
    public string LatestActivationKey { get => _latestActivationKey; private set => SetField(ref _latestActivationKey, value); }
    public string NetworkSearchText
    {
        get => _networkSearchText;
        set { if (SetField(ref _networkSearchText, value)) ApplyNetworkFilters(); }
    }

    public void NotifyAuthChanged()
    {
        OnPropertyChanged(nameof(IsSignedIn));
        OnPropertyChanged(nameof(IsAdmin));
        OnPropertyChanged(nameof(IsController));
        OnPropertyChanged(nameof(CanAccessAdminSections));
        OnPropertyChanged(nameof(CanManageInvitations));
        OnPropertyChanged(nameof(CanInitiateControl));
        OnPropertyChanged(nameof(SignedInSummary));
        OnPropertyChanged(nameof(CurrentControllerTrustStatus));
        OnPropertyChanged(nameof(TrustStatusBadgeText));
        IsDisconnected = !_sessionClient.IsSignedIn || _sessionClient.HubState != HubConnectionState.Connected;
        HubStatusText = _sessionClient.HubState.ToString();

        if (CurrentSection == AdminNavSection.Invitations && !CanManageInvitations)
            CurrentSection = AdminNavSection.Overview;
        else if (!IsAdmin && CurrentSection is AdminNavSection.Users or AdminNavSection.Audit or AdminNavSection.Network)
            CurrentSection = AdminNavSection.Overview;

        if (!IsSignedIn)
            ClearAllState();
        else
            ReevaluateLiveStatus();
    }

    public void DismissError()
    {
        HasError = false;
        ErrorMessage = string.Empty;
    }

    public void ClearAllState()
    {
        _allDevices.Clear();
        _allTokens.Clear();
        _allInvitationSummaries.Clear();
        _allSessions.Clear();
        _allUsers.Clear();
        _allPermissions.Clear();
        _allAuditEvents.Clear();
        _allAuthEvents.Clear();
        _allControllerDevices.Clear();
        _allActivationKeys.Clear();
        _allNetworkDevices.Clear();
        _allNetworkHistory.Clear();
        LatestInvitationCode = string.Empty;
        LatestInvitationLink = string.Empty;
        LatestInvitationMaskedPreview = string.Empty;
        LatestInvitationExpiresAt = null;
        LatestActivationKey = string.Empty;
        BackendHealthSummary = "Signed out";
        HasBackendWarning = false;
        _hasCompletedInitialLiveProbe = false;
        _lastLiveProbeSucceeded = false;
        _lastLiveProbeWasNetworkError = false;
        _lastLiveProbeDbConnected = false;
        _lastLiveProbeError = null;
        _lastVerifiedHeartbeatUtc = null;
        _liveUserDisabled = false;
        _liveRevocationReason = null;
        ReevaluateLiveStatus();
        DismissError();
        RebuildAllViews();
    }

    public async Task RefreshAllAsync(CancellationToken ct = default)
    {
        if (!_sessionClient.IsSignedIn)
        {
            IsDisconnected = true;
            ClearAllState();
            return;
        }

        IsLoading = true;
        DismissError();
        try
        {
            var overview = await _sessionClient.GetOverviewAsync(ct);

            List<EnrolmentTokenDto>? fullTokens = null;
            List<InvitationSummaryDto>? fullInvitations = null;
            List<AuthenticationEventDto>? authEvents = null;
            List<ActivationKeySummaryDto>? activationKeys = null;
            if (IsAdmin)
            {
                try
                {
                    fullTokens = (await _sessionClient.ListPendingEnrolmentTokensAsync(ct)).ToList();
                }
                catch
                {
                    fullTokens = overview.EnrolmentTokens.ToList();
                }

                try
                {
                    fullInvitations = (await _sessionClient.ListInvitationsAsync(scope: "mine", ct: ct)).ToList();
                }
                catch
                {
                    fullInvitations = new List<InvitationSummaryDto>();
                }

                try
                {
                    authEvents = (await _sessionClient.GetAuthEventsAsync(ct)).ToList();
                }
                catch
                {
                    authEvents = new List<AuthenticationEventDto>();
                }

                try
                {
                    activationKeys = (await _sessionClient.ListActivationKeysAsync(ct)).ToList();
                }
                catch
                {
                    activationKeys = new List<ActivationKeySummaryDto>();
                }

                try
                {
                    var codes = await _sessionClient.ListCreditCodesAsync(ct);
                    lock (_collectionSync)
                    {
                        _creditCodes.Clear();
                        _creditCodes.AddRange(codes);
                    }
                    _dispatchUi(() =>
                    {
                        CreditCodes.Clear();
                        foreach (var c in codes) CreditCodes.Add(c);
                    });
                }
                catch { }

                try
                {
                    ServerMigrationStatus = await _sessionClient.GetServerMigrationStatusAsync(ct);
                }
                catch { }
            }
            else if (CanManageInvitations)
            {
                try
                {
                    fullInvitations = (await _sessionClient.ListInvitationsAsync(ct: ct)).ToList();
                }
                catch
                {
                    fullInvitations = new List<InvitationSummaryDto>();
                }
            }

            ApplyOverviewData(overview, fullTokens, authEvents, fullInvitations, activationKeys);

            try
            {
                var wallet = await _sessionClient.GetCreditWalletAsync(ct);
                HostCreditBalance = wallet.Balance;
                lock (_collectionSync)
                {
                    _creditTransactions.Clear();
                    _creditTransactions.AddRange(wallet.Transactions);
                }
                _dispatchUi(() =>
                {
                    CreditTransactions.Clear();
                    foreach (var tx in wallet.Transactions)
                        CreditTransactions.Add(tx);
                });
            }
            catch { }

            IsDisconnected = false;
            HubStatusText = _sessionClient.HubState.ToString();
            await RefreshLiveStatusAsync(ct);
            StatusBannerText = $"Refreshed {TotalDevicesCount} device(s), {ActiveSessionsCount} active session(s), {PendingDevicesCount} pending device(s).";
        }
        catch (Exception ex)
        {
            SetError($"Failed to load administration overview: {ex.Message}", isConnectivityFailure: ex is HttpRequestException || ex.Message.Contains("Connection", StringComparison.OrdinalIgnoreCase));
            await RefreshLiveStatusAsync(ct);
        }
        finally
        {
            IsLoading = false;
        }
    }

    public async Task<EnrolmentTokenDto> CreateInvitationAsync(
        string? targetDeviceName,
        DevicePermission grantedPermissions,
        int expiresInMinutes,
        bool enableUnattended,
        bool autoApprove,
        CancellationToken ct = default,
        int maxUses = 1,
        InvitationLimitMode limitMode = InvitationLimitMode.TotalConnections,
        bool isReusable = false,
        DateTimeOffset? expiresAtUtc = null,
        string? notes = null)
    {
        EnsureCanInviteRole();
        IsLoading = true;
        DismissError();
        try
        {
            var created = await _sessionClient.CreateOneLinkInvitationAsync(
                new CreateInvitationRequestDto(
                    TargetDeviceName: string.IsNullOrWhiteSpace(targetDeviceName) ? null : targetDeviceName.Trim(),
                    OwnerUserId: null,
                    ExpiresInMinutes: Math.Clamp(expiresInMinutes, 1, 525600),
                    AutoApprove: autoApprove,
                    EnableUnattended: enableUnattended,
                    GrantedPermissions: grantedPermissions,
                    ControllerDeviceId: _sessionClient.ControllerDeviceId,
                    ControllerDeviceName: _sessionClient.ControllerDeviceName,
                    OrganisationName: null,
                    MaxUses: Math.Clamp(maxUses, 1, 500),
                    ExpiresAtUtc: expiresAtUtc,
                    LimitMode: limitMode,
                    IsReusable: isReusable || maxUses > 1,
                    Notes: string.IsNullOrWhiteSpace(notes) ? null : notes.Trim()),
                ct);

            var inv = created.Invitation;
            _latestInvitationId = inv.Id;
            LatestInvitationCode = created.RawToken;
            LatestInvitationLink = created.InvitationUrl;
            LatestInvitationMaskedPreview = inv.MaskedPreview;
            LatestInvitationExpiresAt = inv.ExpiresAt;

            var maskedRecord = new EnrolmentTokenDto(
                inv.Id,
                inv.MaskedPreview,
                inv.IssuedByEmail,
                inv.ExpiresAt,
                Used: inv.UsedAt is not null,
                Revoked: inv.RevokedAt is not null,
                inv.TargetDeviceName,
                inv.OwnerUserId,
                inv.AutoApprove,
                inv.EnableUnattended,
                null,
                inv.GrantedPermissions);

            lock (_collectionSync)
            {
                _allInvitationSummaries.RemoveAll(i => i.Id == inv.Id);
                _allInvitationSummaries.Insert(0, inv);
                _allTokens.RemoveAll(t => t.Id == inv.Id);
                _allTokens.Insert(0, maskedRecord);
                ApplyInvitationFilters();
                RaiseDashboardCountProperties();
            }

            StatusBannerText = $"Invitation created ({inv.MaskedPreview}) for {inv.TargetDeviceName ?? "new computer"} — expires {inv.ExpiresAt.LocalDateTime:g}. Copy and send the link!";
            return maskedRecord with { Token = created.RawToken };
        }
        catch (Exception ex)
        {
            SetError($"Failed creating invitation: {ex.Message}");
            throw;
        }
        finally
        {
            IsLoading = false;
        }
    }

    public string CopyLatestInvitationCode()
    {
        if (string.IsNullOrWhiteSpace(LatestInvitationCode))
            throw new InvalidOperationException("Generate an invitation first.");

        var msg = SafeClipboardHelper.CopySecretWithRedactedStatus(
            _clipboard,
            LatestInvitationCode,
            "invitation code",
            LatestInvitationMaskedPreview);
        StatusBannerText = msg;
        return msg;
    }

    public string CopyLatestInvitationLink()
    {
        if (string.IsNullOrWhiteSpace(LatestInvitationLink))
            throw new InvalidOperationException("Generate an invitation first.");

        var msg = SafeClipboardHelper.CopySecretWithRedactedStatus(
            _clipboard,
            LatestInvitationLink,
            "invitation link",
            LatestInvitationMaskedPreview);

        if (_latestInvitationId is Guid invId)
        {
            _ = MarkDeliveredBestEffortAsync(invId);
        }

        StatusBannerText = $"Invitation link copied ({LatestInvitationMaskedPreview}). Send this single link — no codes or server settings needed.";
        return msg;
    }

    public Guid? LatestInvitationId => _latestInvitationId;

    public async Task<byte[]> DownloadLatestInvitationPackageZipAsync(CancellationToken ct = default)
    {
        if (_latestInvitationId is not Guid invId || string.IsNullOrWhiteSpace(LatestInvitationCode))
            throw new InvalidOperationException("Create an invitation first before downloading a universal Host setup ZIP.");

        var bytes = await _sessionClient.DownloadInvitationPackageZipAsync(invId, LatestInvitationCode, ct);
        StatusBannerText = $"Prepared universal LeoConnectHost-Setup.zip for invitation {LatestInvitationMaskedPreview}.";
        return bytes;
    }

    public async Task<byte[]> DownloadLatestInvitationHandoffFileAsync(CancellationToken ct = default)
    {
        if (_latestInvitationId is not Guid invId || string.IsNullOrWhiteSpace(LatestInvitationCode))
            throw new InvalidOperationException("Create an invitation first before saving an invitation hand-off file.");

        var bytes = await _sessionClient.DownloadInvitationHandoffFileAsync(invId, LatestInvitationCode, ct);
        StatusBannerText = $"Prepared host-invitation.rdinvite for invitation {LatestInvitationMaskedPreview}.";
        return bytes;
    }

    public async Task<bool> RequestSignOutWithConfirmationAsync(Func<Task>? onConfirmedSignOut = null, CancellationToken ct = default)
    {
        if (!IsSignedIn)
            return false;

        var confirmed = _confirm.Confirm(
            "Sign Out of RemoteDesktop",
            "Are you sure you want to sign out of RemoteDesktop?\n\nAny active remote session will disconnect and you will need to sign in again to reconnect.",
            isDestructive: false);

        if (!confirmed)
        {
            StatusBannerText = "Sign-out cancelled. You remain signed in.";
            return false;
        }

        if (onConfirmedSignOut is not null)
        {
            await onConfirmedSignOut();
        }
        else
        {
            await _sessionClient.SignOutAsync(ct);
            NotifyAuthChanged();
        }

        return true;
    }

    private async Task MarkDeliveredBestEffortAsync(Guid invitationId)
    {
        try
        {
            var updated = await _sessionClient.MarkInvitationDeliveredAsync(invitationId);
            _dispatchUi(() => UpsertInvitationSummary(updated));
        }
        catch
        {
            // Non-blocking best-effort status transition.
        }
    }

    public async Task RevokeInvitationAsync(Guid tokenId, CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        var updated = await _sessionClient.RevokeOneLinkInvitationAsync(tokenId, ct);
        lock (_collectionSync)
        {
            for (var i = 0; i < _allTokens.Count; i++)
            {
                if (_allTokens[i].Id == tokenId)
                {
                    _allTokens[i] = _allTokens[i] with { Revoked = true };
                    break;
                }
            }
            var idx = _allInvitationSummaries.FindIndex(x => x.Id == tokenId);
            if (idx >= 0) _allInvitationSummaries[idx] = updated;
            else _allInvitationSummaries.Insert(0, updated);
            ApplyInvitationFilters();
            RaiseDashboardCountProperties();
        }
        StatusBannerText = "Invitation cancelled cleanly. It can no longer be opened or used.";
    }

    public async Task<DeviceDto> ApproveDeviceAsync(Guid deviceId, CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        var updated = await _sessionClient.ApproveDeviceAsync(deviceId, ct);
        UpsertDevice(updated);
        StatusBannerText = $"Approved device '{updated.DisplayName}'.";
        return updated;
    }

    public async Task<DeviceDto> RejectDeviceAsync(Guid deviceId, CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        if (!_confirm.Confirm(
            "Reject Pending Device",
            "Reject this pending device and revoke its enrolment credentials?",
            isDestructive: true))
        {
            throw new OperationCanceledException("Device rejection cancelled.");
        }

        var updated = await _sessionClient.RejectDeviceAsync(deviceId, ct);
        UpsertDevice(updated);
        StatusBannerText = $"Rejected pending device '{updated.DisplayName}'.";
        return updated;
    }

    public async Task<DeviceDto> RenameDeviceAsync(Guid deviceId, string newDisplayName, CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        var updated = await _sessionClient.RenameDeviceAsync(deviceId, newDisplayName, ct);
        UpsertDevice(updated);
        StatusBannerText = $"Renamed device to '{updated.DisplayName}'.";
        return updated;
    }

    public async Task<DeviceDto> ToggleDeviceUnattendedAsync(Guid deviceId, bool enabled, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var updated = await _sessionClient.ToggleDeviceUnattendedAsync(deviceId, enabled, ct);
        UpsertDevice(updated);
        StatusBannerText = $"Updated unattended access on '{updated.DisplayName}' to {updated.UnattendedAccessEnabled}.";
        return updated;
    }

    public async Task<DeviceDto> RevokeDeviceAsync(Guid deviceId, CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        var target = _allDevices.FirstOrDefault(d => d.Id == deviceId);
        var label = target?.DisplayName ?? deviceId.ToString();

        if (!_confirm.Confirm(
            "Confirm Device Revocation",
            $"Revoke device '{label}'?\n\nThis preserves audit records, permanently revokes the device's keys, and immediately terminates all active sessions and media streams on it.",
            isDestructive: true))
        {
            throw new OperationCanceledException("Device revocation cancelled.");
        }

        if (IsAdmin)
            await EnsureStepUpVerifiedAsync("Revoke Device", $"Revoke device '{label}' and terminate active sessions.", ct);
        var updated = await _sessionClient.RevokeDeviceAsync(deviceId, ct);
        UpsertDevice(updated);
        await RefreshAllAsync(ct);
        StatusBannerText = $"Revoked device '{updated.DisplayName}' and terminated its active sessions.";
        return updated;
    }

    public async Task<UserDto> CreateUserAsync(string email, string displayName, string role, string password, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var created = await _sessionClient.CreateUserAsync(new CreateUserRequestDto(email, displayName, role, password), ct);
        UpsertUser(created);
        StatusBannerText = $"Created {created.Role} account '{created.Email}'.";
        return created;
    }

    public async Task<UserDto> ChangeUserRoleAsync(Guid userId, string role, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var updated = await _sessionClient.UpdateUserRoleAsync(userId, role, ct);
        UpsertUser(updated);
        StatusBannerText = $"Updated role for '{updated.Email}' to {updated.Role}.";
        return updated;
    }

    public async Task<UserDto> SetUserDisabledAsync(Guid userId, bool isDisabled, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var target = _allUsers.FirstOrDefault(u => u.Id == userId);
        if (isDisabled)
        {
            if (!_confirm.Confirm(
                "Disable User Account",
                $"Disable account '{target?.Email ?? userId.ToString()}' and revoke its refresh tokens?",
                isDestructive: true))
            {
                throw new OperationCanceledException("User disable cancelled.");
            }
            await EnsureStepUpVerifiedAsync("Disable User", $"Disable user account '{target?.Email ?? userId.ToString()}'.", ct);
        }

        var updated = await _sessionClient.UpdateUserStatusAsync(userId, isDisabled, ct);
        UpsertUser(updated);
        StatusBannerText = $"{(isDisabled ? "Disabled" : "Enabled")} account '{updated.Email}'.";
        return updated;
    }

    public async Task<UserDto> UnlockUserAsync(Guid userId, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var updated = await _sessionClient.UnlockUserAsync(userId, ct);
        UpsertUser(updated);
        StatusBannerText = $"Unlocked account '{updated.Email}'.";
        return updated;
    }

    public async Task<UserDto> UpdateUserQuotaAsync(Guid userId, int maxHostQuota, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var updated = await _sessionClient.UpdateUserQuotaAsync(userId, Math.Clamp(maxHostQuota, 0, 1000), ct);
        UpsertUser(updated);
        StatusBannerText = $"Updated host quota for '{updated.Email}' to {updated.MaxHostQuota}.";
        return updated;
    }

    public async Task<DeviceDto> SuspendDeviceAsync(Guid deviceId, string? reason = null, CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        var updated = await _sessionClient.SuspendDeviceAsync(deviceId, reason, ct);
        UpsertDevice(updated);
        StatusBannerText = $"Suspended computer '{updated.DisplayName}'.";
        return updated;
    }

    public async Task<DeviceDto> UnsuspendDeviceAsync(Guid deviceId, CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        var updated = await _sessionClient.UnsuspendDeviceAsync(deviceId, ct);
        UpsertDevice(updated);
        StatusBannerText = $"Restored suspended computer '{updated.DisplayName}'.";
        return updated;
    }

    public async Task<ActivationKeyCreatedDto> CreateActivationKeyAsync(
        string assignedRole,
        string? note,
        int expiresInHours,
        int maxUses,
        int? hostQuotaOverride,
        int initialHostCredits = 5,
        CancellationToken ct = default)
    {
        EnsureAdminRole();
        IsLoading = true;
        DismissError();
        try
        {
            var created = await _sessionClient.CreateActivationKeyAsync(
                new CreateActivationKeyRequestDto(
                    TargetRole: assignedRole,
                    ExpiresInMinutes: Math.Clamp(expiresInHours, 1, 720) * 60,
                    MaxUses: Math.Clamp(maxUses, 1, 500),
                    MaxHostQuota: Math.Clamp(hostQuotaOverride ?? 10, 0, 1000),
                    AssignedEmail: null,
                    Note: string.IsNullOrWhiteSpace(note) ? null : note.Trim(),
                    InitialHostCredits: Math.Clamp(initialHostCredits, 0, 100000)),
                ct);
            LatestActivationKey = created.RawActivationKey;
            lock (_collectionSync)
            {
                _allActivationKeys.RemoveAll(k => k.Id == created.Key.Id);
                _allActivationKeys.Insert(0, created.Key);
                ApplyActivationKeyViews();
            }
            StatusBannerText = $"Created Controller activation key ({created.Key.KeyPreview}) with {created.Key.InitialHostCredits} initial Host credit(s).";
            return created;
        }
        finally
        {
            IsLoading = false;
        }
    }

    public async Task<ControllerAccountDetailDto> LoadControllerAccountDetailsAsync(Guid userId, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var detail = await _sessionClient.GetControllerAccountDetailsAsync(userId, ct);
        SelectedAccountDetail = detail;
        _dispatchUi(() =>
        {
            SelectedAccountHosts.Clear();
            foreach (var h in detail.Hosts) SelectedAccountHosts.Add(h);
            SelectedAccountCreditHistory.Clear();
            foreach (var tx in detail.CreditHistory) SelectedAccountCreditHistory.Add(tx);
        });
        return detail;
    }

    public async Task<IssueHostCreditsResponseDto> IssueHostCreditsAsync(Guid userId, int quantity, string reason, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var result = await _sessionClient.IssueHostCreditsAsync(userId, quantity, reason, ct);
        await LoadControllerAccountDetailsAsync(userId, ct);
        await RefreshAllAsync(ct);
        StatusBannerText = $"Issued +{quantity} Host credit(s) (new balance: {result.NewBalance}, email notification sent: {result.EmailNotificationSent}).";
        return result;
    }

    public async Task<RedeemCreditCodeResponseDto> RedeemCreditCodeAsync(string code, CancellationToken ct = default)
    {
        var result = await _sessionClient.RedeemCreditCodeAsync(code, ct);
        HostCreditBalance = result.NewBalance;
        try
        {
            var wallet = await _sessionClient.GetCreditWalletAsync(ct);
            _dispatchUi(() =>
            {
                CreditTransactions.Clear();
                foreach (var tx in wallet.Transactions) CreditTransactions.Add(tx);
            });
        }
        catch { }
        StatusBannerText = $"Redeemed +{result.CreditsAdded} Host credit(s). New balance: {result.NewBalance}.";
        return result;
    }

    public async Task<CreditCodeCreatedDto> CreateCreditCodeAsync(int credits, int expiresInDays, string? note, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var expiresInHours = Math.Clamp(expiresInDays * 24, 1, 24 * 365);
        var created = await _sessionClient.CreateCreditCodeAsync(
            new CreateCreditCodeRequestDto(credits, expiresInHours, string.IsNullOrWhiteSpace(note) ? null : note.Trim()),
            ct);
        LatestCreditCode = created.RawCode;
        var codes = await _sessionClient.ListCreditCodesAsync(ct);
        _dispatchUi(() =>
        {
            CreditCodes.Clear();
            foreach (var c in codes) CreditCodes.Add(c);
        });
        StatusBannerText = $"Created single-use credit redemption code {created.Code.CodePreview} ({created.Code.Credits} credit(s)).";
        return created;
    }

    public async Task RevokeCreditCodeAsync(Guid codeId, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var updated = await _sessionClient.RevokeCreditCodeAsync(codeId, ct);
        var codes = await _sessionClient.ListCreditCodesAsync(ct);
        _dispatchUi(() =>
        {
            CreditCodes.Clear();
            foreach (var c in codes) CreditCodes.Add(c);
        });
        StatusBannerText = $"Revoked unused credit redemption code {updated.CodePreview}.";
    }

    public async Task<TestServerEndpointResultDto> TestServerEndpointAsync(string targetUrl, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var result = await _sessionClient.TestServerEndpointAsync(targetUrl, ct);
        StatusBannerText = result.Message;
        return result;
    }

    public async Task<ServerMigrationStatusDto> StageServerMigrationAsync(string replacementUrl, string? reason, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var status = await _sessionClient.StageServerMigrationAsync(replacementUrl, reason, ct);
        ServerMigrationStatus = status;
        StatusBannerText = $"Staged server migration to {status.ReplacementBackendBaseUrl} (v{status.ConfigVersion}). Current server remains active until committed.";
        return status;
    }

    public async Task<ServerMigrationStatusDto> CommitServerMigrationAsync(string? reason, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var status = await _sessionClient.CommitServerMigrationAsync(reason, ct);
        ServerMigrationStatus = status;
        StatusBannerText = $"Activated signed server migration v{status.ConfigVersion} -> {status.CurrentBackendBaseUrl}.";
        return status;
    }

    public async Task<ServerMigrationStatusDto> RollbackServerMigrationAsync(string? reason, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var status = await _sessionClient.RollbackServerMigrationAsync(reason, ct);
        ServerMigrationStatus = status;
        StatusBannerText = $"Rolled back server configuration to {status.CurrentBackendBaseUrl} (v{status.ConfigVersion}).";
        return status;
    }

    public async Task RevokeActivationKeyAsync(Guid keyId, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var updated = await _sessionClient.RevokeActivationKeyAsync(keyId, ct);
        lock (_collectionSync)
        {
            var idx = _allActivationKeys.FindIndex(k => k.Id == updated.Id);
            if (idx >= 0) _allActivationKeys[idx] = updated;
            else _allActivationKeys.Insert(0, updated);
            ApplyActivationKeyViews();
        }
        StatusBannerText = $"Revoked activation key {updated.KeyPreview}.";
    }

    public async Task RefreshNetworkDiagnosticsAsync(CancellationToken ct = default)
    {
        EnsureAdminRole();
        IsLoading = true;
        DismissError();
        try
        {
            var devices = await _sessionClient.GetAdminNetworkDevicesAsync(null, ct);
            var history = await _sessionClient.GetAdminNetworkHistoryAsync(null, null, null, 250, ct);
            lock (_collectionSync)
            {
                _allNetworkDevices.Clear();
                _allNetworkDevices.AddRange(devices);
                _allNetworkHistory.Clear();
                _allNetworkHistory.AddRange(history);
                ApplyNetworkFilters();
            }
            StatusBannerText = $"Loaded {devices.Count} network device record(s) and {history.Count} IP observation(s).";
        }
        catch (Exception ex)
        {
            SetError($"Failed loading network diagnostics: {ex.Message}");
            throw;
        }
        finally
        {
            IsLoading = false;
        }
    }

    public async Task<NetworkRetentionPurgeResultDto> PurgeNetworkHistoryAsync(int? retentionDays = null, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var result = await _sessionClient.PurgeAdminNetworkHistoryAsync(retentionDays, ct);
        await RefreshNetworkDiagnosticsAsync(ct);
        StatusBannerText = $"Purged {result.PurgedRecords} expired IP observation(s) older than {result.CutoffUtc:u}.";
        return result;
    }

    public async Task<PermissionDto> SavePermissionAsync(
        Guid userId,
        Guid deviceId,
        DevicePermission permissions,
        bool allowUnattended,
        CancellationToken ct = default)
    {
        EnsureCanInviteRole();
        var saved = await _sessionClient.UpsertPermissionAsync(new UpsertPermissionDto(userId, deviceId, permissions, allowUnattended), ct);
        UpsertPermission(saved);
        StatusBannerText = $"Updated permissions ({FormatPermissionsShort(saved.Permissions)}, Unattended={saved.AllowUnattendedAccess}).";
        return saved;
    }

    public async Task<SessionDto> TerminateSessionAsync(SessionViewItem sessionItem, string? reason = null, CancellationToken ct = default)
    {
        if (!_confirm.Confirm(
            "Confirm Session Termination",
            $"Terminate session {sessionItem.Id} on host '{sessionItem.HostDeviceName}'?",
            isDestructive: true))
        {
            throw new OperationCanceledException("Session termination cancelled.");
        }

        var updated = await _sessionClient.TerminateSessionAsync(sessionItem.Id, sessionItem.State, reason, ct);
        UpsertSession(updated);
        StatusBannerText = $"Session {updated.Id} transitioned to {updated.State}.";
        return updated;
    }

    public async Task<ControllerDeviceDto> ApproveControllerDeviceAsync(Guid controllerId, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var updated = await _sessionClient.ApproveControllerDeviceAsync(controllerId, ct);
        UpsertControllerDevice(updated);
        OnPropertyChanged(nameof(CurrentControllerTrustStatus));
        OnPropertyChanged(nameof(TrustStatusBadgeText));
        StatusBannerText = $"Approved Controller device '{updated.DeviceName}'.";
        return updated;
    }

    public async Task<ControllerDeviceDto> RevokeControllerDeviceAsync(Guid controllerId, CancellationToken ct = default)
    {
        EnsureAdminRole();
        var target = _allControllerDevices.FirstOrDefault(c => c.Id == controllerId);
        var label = target?.DeviceName ?? controllerId.ToString();
        if (!_confirm.Confirm(
            "Revoke Trusted Controller Device",
            $"Revoke Controller device '{label}'?\n\nIts active sessions will terminate immediately and it will be blocked from initiating new sessions.",
            isDestructive: true))
        {
            throw new OperationCanceledException("Controller revocation cancelled.");
        }

        await EnsureStepUpVerifiedAsync("Revoke Controller Device", $"Revoke Controller '{label}'.", ct);
        var updated = await _sessionClient.RevokeControllerDeviceAsync(controllerId, ct);
        UpsertControllerDevice(updated);
        await RefreshAllAsync(ct);
        OnPropertyChanged(nameof(CurrentControllerTrustStatus));
        OnPropertyChanged(nameof(TrustStatusBadgeText));
        StatusBannerText = $"Revoked Controller device '{updated.DeviceName}'.";
        return updated;
    }

    public async Task RefreshAuditAsync(CancellationToken ct = default)
    {
        EnsureAdminRole();
        var audits = await _sessionClient.GetAuditEventsAsync(AuditSearchText, eventType: null, limit: 250, ct);
        var auths = await _sessionClient.GetAuthEventsAsync(ct);
        _dispatchUi(() =>
        {
            _allAuditEvents.Clear();
            _allAuditEvents.AddRange(audits);
            _allAuthEvents.Clear();
            _allAuthEvents.AddRange(auths);
            ApplyAuditFilters();
            StatusBannerText = $"Loaded {FilteredAuditEntries.Count} audit timeline entries.";
        });
    }

    public async Task<bool> EnsureStepUpVerifiedAsync(string actionTitle, string actionDetail, CancellationToken ct = default)
    {
        if (_sessionClient.StepUpValidUntilUtc is DateTimeOffset validUntil && validUntil > DateTimeOffset.UtcNow.AddSeconds(15))
            return true;

        var promptResult = await _stepUpPrompt.PromptAsync(actionTitle, actionDetail, _sessionClient.SignedInMfaEnabled);
        if (!promptResult.Confirmed)
            throw new OperationCanceledException("Step-up reauthentication cancelled.");

        var res = await _sessionClient.ReauthenticateStepUpAsync(
            promptResult.Password,
            promptResult.MfaCode,
            promptResult.RecoveryCode,
            ct);
        if (!res.Verified)
            throw new UnauthorizedAccessException("Step-up reauthentication failed.");

        StatusBannerText = $"Step-up identity verified until {res.ValidUntilUtc:T} UTC.";
        return true;
    }

    private void ApplyOverviewData(
        OverviewDto overview,
        List<EnrolmentTokenDto>? fullTokens,
        List<AuthenticationEventDto>? authEvents,
        List<InvitationSummaryDto>? fullInvitations = null,
        List<ActivationKeySummaryDto>? activationKeys = null)
    {
        lock (_collectionSync)
        {
            _allDevices.Clear();
            _allDevices.AddRange(overview.Devices);

            _allTokens.Clear();
            _allTokens.AddRange(fullTokens ?? overview.EnrolmentTokens);

            if (fullInvitations is not null)
            {
                _allInvitationSummaries.Clear();
                _allInvitationSummaries.AddRange(fullInvitations);
            }

            if (activationKeys is not null)
            {
                _allActivationKeys.Clear();
                _allActivationKeys.AddRange(activationKeys);
            }

            _allSessions.Clear();
            _allSessions.AddRange(overview.Sessions);

            _allUsers.Clear();
            _allUsers.AddRange(overview.Users);

            _allPermissions.Clear();
            _allPermissions.AddRange(overview.Permissions);

            _allAuditEvents.Clear();
            _allAuditEvents.AddRange(overview.AuditEvents);

            if (authEvents is not null)
            {
                _allAuthEvents.Clear();
                _allAuthEvents.AddRange(authEvents);
            }

            _allControllerDevices.Clear();
            if (overview.ControllerDevices is not null)
                _allControllerDevices.AddRange(overview.ControllerDevices);

            var val = overview.ConfigValidation;
            BackendHealthSummary = val.Valid
                ? "Service connected and ready"
                : IsAdmin
                    ? "Configuration requires administrator review (see Diagnostics)"
                    : "Service connected with limited transport availability";
            HasBackendWarning = val.Warnings.Count > 0 || val.Errors.Count > 0;

            RebuildAllViews();
        }
    }

    private void RebuildAllViews()
    {
        AllUsers.Clear();
        foreach (var u in _allUsers.OrderBy(u => u.Email, StringComparer.OrdinalIgnoreCase))
            AllUsers.Add(u);

        AllDevices.Clear();
        foreach (var d in _allDevices.OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase))
            AllDevices.Add(d);

        ApplyDeviceFilters();
        ApplyInvitationFilters();
        ApplySessionFilters();
        ApplyUserFilters();
        ApplyPermissionViews();
        ApplyAuditFilters();
        ApplyControllerDeviceViews();
        ApplyActivationKeyViews();
        ApplyNetworkFilters();
        RaiseDashboardCountProperties();
    }

    private void UpsertDevice(DeviceDto device)
    {
        lock (_collectionSync)
        {
            var idx = _allDevices.FindIndex(d => d.Id == device.Id);
            if (idx >= 0) _allDevices[idx] = device;
            else _allDevices.Insert(0, device);
            AllDevices.Clear();
            foreach (var d in _allDevices.OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase))
                AllDevices.Add(d);
            ApplyDeviceFilters();
            ApplySessionFilters();
            ApplyPermissionViews();
            RaiseDashboardCountProperties();
        }
    }

    private void UpsertSession(SessionDto session)
    {
        lock (_collectionSync)
        {
            var idx = _allSessions.FindIndex(s => s.Id == session.Id);
            if (idx >= 0) _allSessions[idx] = session;
            else _allSessions.Insert(0, session);
            ApplySessionFilters();
            RaiseDashboardCountProperties();
        }
    }

    private void UpsertUser(UserDto user)
    {
        lock (_collectionSync)
        {
            var idx = _allUsers.FindIndex(u => u.Id == user.Id);
            if (idx >= 0) _allUsers[idx] = user;
            else _allUsers.Add(user);
            AllUsers.Clear();
            foreach (var u in _allUsers.OrderBy(u => u.Email, StringComparer.OrdinalIgnoreCase))
                AllUsers.Add(u);
            ApplyUserFilters();
            ApplyPermissionViews();
        }
    }

    private void UpsertPermission(PermissionDto perm)
    {
        lock (_collectionSync)
        {
            var idx = _allPermissions.FindIndex(p => p.Id == perm.Id || (p.UserId == perm.UserId && p.DeviceId == perm.DeviceId));
            if (idx >= 0) _allPermissions[idx] = perm;
            else _allPermissions.Insert(0, perm);
            ApplyPermissionViews();
        }
    }

    private void PrependAudit(AuditEventDto evt)
    {
        lock (_collectionSync)
        {
            _allAuditEvents.Insert(0, evt);
            ApplyAuditFilters();
        }
    }

    private void UpsertControllerDevice(ControllerDeviceDto ctrl)
    {
        lock (_collectionSync)
        {
            var idx = _allControllerDevices.FindIndex(c => c.Id == ctrl.Id);
            if (idx >= 0) _allControllerDevices[idx] = ctrl;
            else _allControllerDevices.Insert(0, ctrl);
            ApplyControllerDeviceViews();
            RaiseDashboardCountProperties();
        }
    }

    private void UpsertInvitationSummary(InvitationSummaryDto inv)
    {
        lock (_collectionSync)
        {
            var idx = _allInvitationSummaries.FindIndex(x => x.Id == inv.Id);
            if (idx >= 0) _allInvitationSummaries[idx] = inv;
            else _allInvitationSummaries.Insert(0, inv);

            var tokIdx = _allTokens.FindIndex(t => t.Id == inv.Id);
            var tokenDto = new EnrolmentTokenDto(
                inv.Id,
                inv.MaskedPreview,
                inv.IssuedByEmail,
                inv.ExpiresAt,
                Used: inv.UsedAt is not null,
                Revoked: inv.RevokedAt is not null,
                inv.TargetDeviceName,
                inv.OwnerUserId,
                inv.AutoApprove,
                inv.EnableUnattended,
                inv.EnrolledDeviceId,
                inv.GrantedPermissions);
            if (tokIdx >= 0) _allTokens[tokIdx] = tokenDto;
            else _allTokens.Insert(0, tokenDto);

            ApplyInvitationFilters();
            RaiseDashboardCountProperties();
        }
    }

    private void ApplyDeviceFilters()
    {
        IEnumerable<DeviceDto> query = _allDevices;

        if (!string.IsNullOrWhiteSpace(DeviceStatusFilter) && !string.Equals(DeviceStatusFilter, "All", StringComparison.OrdinalIgnoreCase))
        {
            query = DeviceStatusFilter switch
            {
                "Online" => query.Where(d => d.Status == DeviceStatus.Online),
                "Sleeping" => query.Where(d => d.Status == DeviceStatus.Sleeping),
                "Unreachable" => query.Where(d => d.Status == DeviceStatus.Unreachable),
                "Reconnecting" => query.Where(d => d.Status == DeviceStatus.Reconnecting),
                "Offline" => query.Where(d => d.Status == DeviceStatus.Offline),
                "PendingApproval" => query.Where(d => d.Status == DeviceStatus.PendingApproval),
                "InSession" => query.Where(d => d.Status == DeviceStatus.InSession),
                "Revoked" => query.Where(d => d.Status == DeviceStatus.Revoked || d.IsRevoked),
                _ => query
            };
        }

        if (!string.IsNullOrWhiteSpace(DeviceSearchText))
        {
            var term = DeviceSearchText.Trim();
            query = query.Where(d =>
                d.DisplayName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || d.OperatingSystem.Contains(term, StringComparison.OrdinalIgnoreCase)
                || (d.OwnerEmail?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || d.PublicKeyFingerprint.Contains(term, StringComparison.OrdinalIgnoreCase)
                || d.Id.ToString().Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        query = DeviceSortBy switch
        {
            "Status" => query.OrderBy(d => d.Status).ThenBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase),
            "LastSeen" => query.OrderByDescending(d => d.LastOnlineAt ?? DateTimeOffset.MinValue),
            "Registered" => query.OrderByDescending(d => d.RegisteredAt),
            _ => query.OrderBy(d => d.DisplayName, StringComparer.OrdinalIgnoreCase)
        };

        FilteredDevices.Clear();
        foreach (var d in query)
            FilteredDevices.Add(d);

        PendingApprovalDevices.Clear();
        foreach (var d in _allDevices.Where(d => d.Status == DeviceStatus.PendingApproval && !d.IsRevoked).OrderByDescending(d => d.RegisteredAt))
            PendingApprovalDevices.Add(d);

        OnlineDevices.Clear();
        foreach (var d in _allDevices.Where(d => (d.Status == DeviceStatus.Online || d.Status == DeviceStatus.InSession) && !d.IsRevoked && d.IsApproved))
            OnlineDevices.Add(d);

        OnPropertyChanged(nameof(DevicesEmptyMessage));
    }

    private void ApplyInvitationFilters()
    {
        var now = DateTimeOffset.UtcNow;
        var summaryById = _allInvitationSummaries.ToDictionary(s => s.Id);
        var mapped = _allTokens.Select(t =>
        {
            summaryById.TryGetValue(t.Id, out var summary);
            var isRevoked = t.Revoked || summary?.RevokedAt is not null || summary?.LifecycleState == InvitationLifecycleState.Revoked;
            var isUsed = t.Used || summary?.UsedAt is not null;
            var isExpired = t.ExpiresAt <= now || summary?.LifecycleState == InvitationLifecycleState.Expired;

            var status = isRevoked
                ? "Revoked"
                : isUsed
                    ? "Consumed"
                    : isExpired
                        ? "Expired"
                        : "Active";

            var lifecycle = summary?.LifecycleState ?? (isRevoked
                ? InvitationLifecycleState.Revoked
                : isUsed
                    ? InvitationLifecycleState.Consumed
                    : isExpired
                        ? InvitationLifecycleState.Expired
                        : InvitationLifecycleState.Created);

            var downloadCount = summary?.DownloadCount ?? 0;
            var downloadText = downloadCount > 0
                ? $"Downloaded ({downloadCount}x)"
                : (summary?.OpenedAt is not null ? "Opened (not downloaded)" : "Not opened yet");

            var hostStatusText = summary?.EnrolledDeviceStatus switch
            {
                DeviceStatus.PendingApproval => "Enrolled (awaiting approval)",
                DeviceStatus.Online => "Online (ready)",
                DeviceStatus.InSession => "Connected in session",
                DeviceStatus.Sleeping => "Sleeping (lid closed / standby)",
                DeviceStatus.Unreachable => "Unreachable / disconnected",
                DeviceStatus.Reconnecting => "Reconnecting...",
                DeviceStatus.Offline => summary?.LifecycleState == InvitationLifecycleState.Approved ? "Approved (offline)" : "Offline",
                DeviceStatus.Revoked => "Revoked",
                _ => InvitationLifecycleTransitions.FormatFriendlyState(lifecycle)
            };

            var connectionText = summary?.EnrolledDeviceStatus switch
            {
                DeviceStatus.Online or DeviceStatus.InSession => "Ready to connect",
                DeviceStatus.Sleeping => "Host sleeping — waiting for wake",
                DeviceStatus.Unreachable => "Host unreachable — waiting for network",
                DeviceStatus.Reconnecting => "Host reconnecting...",
                DeviceStatus.Offline when summary.LifecycleState == InvitationLifecycleState.Approved => "Approved — Waiting to come online",
                DeviceStatus.PendingApproval => "Needs Approve click",
                _ => isRevoked || isExpired || lifecycle == InvitationLifecycleState.Failed ? "Unavailable" : "Pending setup"
            };

            var inviterDisplay = !string.IsNullOrWhiteSpace(summary?.IssuedByDisplayName) && !summary.IssuedByDisplayName.Contains('@')
                ? summary.IssuedByDisplayName
                : (!string.IsNullOrWhiteSpace(_sessionClient.SignedInDisplayName) && !_sessionClient.SignedInDisplayName.Contains('@')
                    ? _sessionClient.SignedInDisplayName
                    : "Leo Connect Support");

            var usageLimitText = summary is not null
                ? (summary.LimitMode == InvitationLimitMode.SimultaneousUsers
                    ? $"Simultaneous ({summary.ActiveSimultaneousSessions}/{Math.Max(1, summary.MaxUses)})"
                    : (summary.IsReusable ? $"Reusable ({summary.UsedCount}/{Math.Max(1, summary.MaxUses)})" : $"Single-use ({summary.UsedCount}/1)"))
                : "Single-use";

            return new InvitationViewItem(
                t.Id,
                AuditSecretRedactor.MaskTokenPreview(t.Token),
                t.IssuedByEmail,
                string.IsNullOrWhiteSpace(t.TargetDeviceName) ? "(Any Windows PC)" : t.TargetDeviceName!,
                FormatPermissionsShort(t.GrantedPermissions),
                t.GrantedPermissions,
                t.EnableUnattended,
                t.AutoApprove,
                t.ExpiresAt,
                status,
                CanRevoke: status == "Active",
                lifecycle,
                InvitationLifecycleTransitions.FormatFriendlyState(lifecycle),
                downloadCount,
                downloadText,
                hostStatusText,
                connectionText,
                inviterDisplay,
                usageLimitText);
        });

        if (!string.IsNullOrWhiteSpace(InvitationStatusFilter) && !string.Equals(InvitationStatusFilter, "All", StringComparison.OrdinalIgnoreCase))
            mapped = mapped.Where(i => string.Equals(i.Status, InvitationStatusFilter, StringComparison.OrdinalIgnoreCase));

        FilteredInvitations.Clear();
        foreach (var item in mapped)
            FilteredInvitations.Add(item);

        OnPropertyChanged(nameof(InvitationsEmptyMessage));
    }

    private void ApplySessionFilters()
    {
        var devicesById = _allDevices.ToDictionary(d => d.Id, d => d.DisplayName);
        var usersById = _allUsers.ToDictionary(u => u.Id, u => u.Email);

        IEnumerable<SessionViewItem> mapped = _allSessions.Select(s =>
        {
            var hostName = devicesById.TryGetValue(s.HostDeviceId, out var dn) ? dn : s.HostDeviceId.ToString()[..8];
            var userEmail = usersById.TryGetValue(s.ControllerUserId, out var ue) ? ue : s.ControllerUserId.ToString()[..8];
            var isActive = !SessionStateTransitions.IsTerminal(s.State);
            var mediaSummary = string.IsNullOrWhiteSpace(s.SelectedCandidateType)
                ? (s.RelayOnlyEnforced ? "relay-only (negotiating/none)" : "adaptive (negotiating/none)")
                : $"{s.SelectedCandidateType} ({(s.RelayOnlyEnforced ? "RelayOnly" : "All")})";

            return new SessionViewItem(
                s.Id,
                s.HostDeviceId,
                hostName,
                s.ControllerUserId,
                userEmail,
                s.ControllerDeviceId,
                s.ControllerDeviceName,
                s.State,
                mediaSummary,
                s.RequestUnattended,
                s.GrantedPermissions,
                FormatPermissionsShort(s.GrantedPermissions),
                s.CreatedAt,
                s.ConnectedAt,
                s.EndedAt,
                s.EndReason,
                isActive,
                s.RelayOnlyEnforced);
        });

        if (string.Equals(SessionFilter, "ActiveOnly", StringComparison.OrdinalIgnoreCase))
            mapped = mapped.Where(s => s.IsActive);

        if (!string.IsNullOrWhiteSpace(SessionSearchText))
        {
            var term = SessionSearchText.Trim();
            mapped = mapped.Where(s =>
                s.HostDeviceName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || s.ControllerUserEmail.Contains(term, StringComparison.OrdinalIgnoreCase)
                || s.ControllerDeviceName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || s.State.ToString().Contains(term, StringComparison.OrdinalIgnoreCase)
                || s.Id.ToString().Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        FilteredSessions.Clear();
        foreach (var s in mapped)
            FilteredSessions.Add(s);

        OnPropertyChanged(nameof(SessionsEmptyMessage));
    }

    private void ApplyUserFilters()
    {
        IEnumerable<UserDto> query = _allUsers;
        if (!string.IsNullOrWhiteSpace(UserRoleFilter) && !string.Equals(UserRoleFilter, "All", StringComparison.OrdinalIgnoreCase))
            query = query.Where(u => string.Equals(u.Role, UserRoleFilter, StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(UserSearchText))
        {
            var term = UserSearchText.Trim();
            query = query.Where(u =>
                u.Email.Contains(term, StringComparison.OrdinalIgnoreCase)
                || u.DisplayName.Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        FilteredUsers.Clear();
        foreach (var u in query)
            FilteredUsers.Add(u);
    }

    private void ApplyPermissionViews()
    {
        var usersById = _allUsers.ToDictionary(u => u.Id, u => u.Email);
        var devicesById = _allDevices.ToDictionary(d => d.Id, d => d.DisplayName);

        PermissionViews.Clear();
        foreach (var p in _allPermissions)
        {
            PermissionViews.Add(new PermissionViewItem(
                p.Id,
                p.UserId,
                usersById.TryGetValue(p.UserId, out var email) ? email : p.UserId.ToString(),
                p.DeviceId,
                devicesById.TryGetValue(p.DeviceId, out var devName) ? devName : p.DeviceId.ToString(),
                p.Permissions,
                FormatPermissionsShort(p.Permissions),
                p.AllowUnattendedAccess,
                p.GrantedAt));
        }
    }

    private void ApplyAuditFilters()
    {
        var combined = new List<AuditTimelineEntry>(_allAuditEvents.Count + _allAuthEvents.Count);
        foreach (var e in _allAuditEvents)
        {
            combined.Add(new AuditTimelineEntry(
                e.OccurredAt,
                CategorizeAuditEvent(e.EventType),
                e.EventType,
                e.ActorEmail,
                AuditSecretRedactor.Sanitize(e.Summary),
                e.TargetDeviceId,
                e.SessionId,
                "Audit"));
        }

        foreach (var a in _allAuthEvents)
        {
            var summary = a.Succeeded
                ? $"{a.SubjectType} authentication succeeded from {a.RemoteIp}."
                : $"{a.SubjectType} authentication failed from {a.RemoteIp}: {AuditSecretRedactor.Sanitize(a.FailureReason)}";
            combined.Add(new AuditTimelineEntry(
                a.OccurredAt,
                "Auth & MFA",
                a.Succeeded ? "AuthEventSuccess" : "AuthEventFailure",
                a.SubjectIdentifier,
                summary,
                null,
                null,
                "Auth"));
        }

        IEnumerable<AuditTimelineEntry> query = combined.OrderByDescending(x => x.OccurredAt);
        if (!string.IsNullOrWhiteSpace(AuditCategoryFilter) && !string.Equals(AuditCategoryFilter, "All", StringComparison.OrdinalIgnoreCase))
            query = query.Where(x => string.Equals(x.Category, AuditCategoryFilter, StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(AuditSearchText))
        {
            var term = AuditSearchText.Trim();
            query = query.Where(x =>
                x.EventType.Contains(term, StringComparison.OrdinalIgnoreCase)
                || x.Actor.Contains(term, StringComparison.OrdinalIgnoreCase)
                || x.Summary.Contains(term, StringComparison.OrdinalIgnoreCase)
                || x.Category.Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        FilteredAuditEntries.Clear();
        foreach (var item in query.Take(350))
            FilteredAuditEntries.Add(item);

        OnPropertyChanged(nameof(AuditEmptyMessage));
    }

    private void ApplyControllerDeviceViews()
    {
        ControllerDevices.Clear();
        foreach (var c in _allControllerDevices.OrderByDescending(x => x.RegisteredAt))
            ControllerDevices.Add(c);
    }

    private void ApplyActivationKeyViews()
    {
        ActivationKeys.Clear();
        foreach (var k in _allActivationKeys.OrderByDescending(x => x.CreatedAt))
            ActivationKeys.Add(k);
    }

    private void ApplyNetworkFilters()
    {
        IEnumerable<AdminNetworkDeviceSummaryDto> devicesQuery = _allNetworkDevices;
        IEnumerable<NetworkHistoryEntryDto> historyQuery = _allNetworkHistory;

        if (!string.IsNullOrWhiteSpace(NetworkSearchText))
        {
            var term = NetworkSearchText.Trim();
            devicesQuery = devicesQuery.Where(d =>
                d.DeviceName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || d.EntityKind.Contains(term, StringComparison.OrdinalIgnoreCase)
                || (d.OwnerEmail?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (d.Current.ObservedPublicIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (d.Current.ReportedPrivateIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (d.Current.TurnRelayAddress?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (d.Current.IntermediaryProxyAddress?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || d.DeviceId.ToString().Contains(term, StringComparison.OrdinalIgnoreCase));

            historyQuery = historyQuery.Where(h =>
                h.DeviceName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || h.EntityKind.Contains(term, StringComparison.OrdinalIgnoreCase)
                || (h.ObservedPublicIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (h.ReportedPrivateIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (h.TurnRelayAddress?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (h.IntermediaryProxyAddress?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || h.DeviceId.ToString().Contains(term, StringComparison.OrdinalIgnoreCase)
                || (h.SessionId?.ToString().Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        FilteredNetworkDevices.Clear();
        foreach (var d in devicesQuery)
            FilteredNetworkDevices.Add(d);

        FilteredNetworkHistory.Clear();
        foreach (var h in historyQuery.Take(250))
            FilteredNetworkHistory.Add(h);
    }

    private void RaiseDashboardCountProperties()
    {
        OnPropertyChanged(nameof(TotalDevicesCount));
        OnPropertyChanged(nameof(OnlineDevicesCount));
        OnPropertyChanged(nameof(OfflineDevicesCount));
        OnPropertyChanged(nameof(PendingDevicesCount));
        OnPropertyChanged(nameof(RevokedDevicesCount));
        OnPropertyChanged(nameof(ActiveSessionsCount));
        OnPropertyChanged(nameof(ActiveInvitationsCount));
        OnPropertyChanged(nameof(TrustedControllersCount));
        OnPropertyChanged(nameof(PendingControllersCount));
        OnPropertyChanged(nameof(HasPendingApprovals));
        OnPropertyChanged(nameof(FirstPendingDevice));
        OnPropertyChanged(nameof(PendingApprovalBannerText));
    }

    public string BuildRedactedDiagnosticsReport(string appVersion)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("=== Leo Connect — RemoteDesktop Diagnostics Report ===");
        sb.AppendLine($"Generated UTC        : {DateTimeOffset.UtcNow:u}");
        sb.AppendLine($"Application Version  : {appVersion}");
        sb.AppendLine($"OS Version           : {Environment.OSVersion.VersionString} (Build {Environment.OSVersion.Version.Build})");
        sb.AppendLine($"Workstation Name     : {_sessionClient.ControllerDeviceName}");
        sb.AppendLine($"Controller Device ID : {_sessionClient.ControllerDeviceId}");
        sb.AppendLine($"Key Fingerprint      : {(string.IsNullOrWhiteSpace(_sessionClient.ControllerKeyFingerprint) ? "(uninitialized)" : _sessionClient.ControllerKeyFingerprint)}");
        sb.AppendLine($"Signed In            : {IsSignedIn}");
        sb.AppendLine($"Trust Status         : {(IsSignedIn ? CurrentControllerTrustStatus.ToString() : "SignedOut")}");
        sb.AppendLine($"Live Connection      : {HubStatusText}");
        sb.AppendLine($"Server Health        : {AuditSecretRedactor.Sanitize(BackendHealthSummary)}");
        sb.AppendLine($"Known Computers      : {TotalDevicesCount} total ({OnlineDevicesCount} online, {OfflineDevicesCount} offline, {PendingDevicesCount} waiting for approval)");
        sb.AppendLine($"Active Sessions      : {ActiveSessionsCount}");
        sb.AppendLine($"Media Capabilities   : {RemoteDesktop.Media.MediaPipelineCapabilities.Current.StatusNote}");
        if (!string.IsNullOrWhiteSpace(ErrorMessage))
        {
            sb.AppendLine($"Latest Notice        : {AuditSecretRedactor.Sanitize(ErrorMessage)}");
        }
        sb.AppendLine("Security Note        : Tokens, passwords, and private keys are automatically redacted from this report.");
        return AuditSecretRedactor.Sanitize(sb.ToString());
    }

    private void SetError(string message, bool isConnectivityFailure = false)
    {
        HasError = true;
        ErrorMessage = UserFriendlyErrorMapper.ToFriendlyMessage(message);
        if (isConnectivityFailure)
            IsDisconnected = true;
        StatusBannerText = ErrorMessage;
    }

    private void EnsureAdminRole()
    {
        if (!IsSignedIn || !IsAdmin)
            throw new UnauthorizedAccessException("Administrator role is required for this operation.");
    }

    private void EnsureCanInviteRole()
    {
        if (!CanManageInvitations)
            throw new UnauthorizedAccessException("Authorised Controller or Administrator role is required to create invitations.");
    }

    public static string FormatTransportCandidateSummary(ControllerMediaDiagnosticsSnapshot snapshot, bool includeRelayAddress)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (string.IsNullOrWhiteSpace(snapshot.SelectedLocalCandidateType))
            return "Negotiating";

        var isRelay = string.Equals(snapshot.SelectedLocalCandidateType, "relay", StringComparison.OrdinalIgnoreCase)
            || string.Equals(snapshot.SelectedRemoteCandidateType, "relay", StringComparison.OrdinalIgnoreCase);
        var modeLabel = isRelay ? "TURN Relay" : "Direct WebRTC";

        if (includeRelayAddress)
        {
            var relaySuffix = string.IsNullOrWhiteSpace(snapshot.SelectedRelayServerAddress)
                ? string.Empty
                : $" via {snapshot.SelectedRelayServerAddress}";
            return $"{modeLabel} [{snapshot.SelectedLocalCandidateType}->{snapshot.SelectedRemoteCandidateType ?? "?"} ({snapshot.SelectedTransportProtocol ?? "?"}){relaySuffix}]";
        }

        // Strict IP privacy for non-Admin Controllers: never display relay server addresses or peer IPs.
        var proto = string.IsNullOrWhiteSpace(snapshot.SelectedTransportProtocol)
            ? string.Empty
            : $" ({snapshot.SelectedTransportProtocol})";
        return $"{modeLabel}{proto}";
    }

    public static string CategorizeAuditEvent(string eventType)
    {
        if (eventType.Contains("Invitation", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("EnrolmentToken", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("EnrolmentPackage", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("ReEnrolmentToken", StringComparison.OrdinalIgnoreCase))
        {
            return "Invitations";
        }

        if (eventType.Contains("ControlSession", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("Input", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("LocalHostRevokedSession", StringComparison.OrdinalIgnoreCase))
        {
            return "Remote Control";
        }

        if (eventType.Contains("Auth", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("Mfa", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("Passcode", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("RefreshToken", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("Lockout", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("StepUpReauth", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("User", StringComparison.OrdinalIgnoreCase))
        {
            return "Auth & MFA";
        }

        if (eventType.Contains("Permission", StringComparison.OrdinalIgnoreCase))
            return "Permissions";

        if (eventType.Contains("Device", StringComparison.OrdinalIgnoreCase)
            || eventType.Contains("Enrol", StringComparison.OrdinalIgnoreCase))
        {
            return "Devices & Enrolment";
        }

        if (eventType.Contains("Session", StringComparison.OrdinalIgnoreCase))
            return "Sessions";

        return "Security & Connectivity";
    }

    public static string FormatPermissionsShort(DevicePermission perms)
    {
        if (perms == DevicePermission.None)
            return "None";
        if (perms == DevicePermissionBundles.StandardRemoteControl)
            return "StandardRemoteControl (Screen, Mouse, Keys, Audio)";
        if (perms == DevicePermissionBundles.ViewAndAudio)
            return "ViewAndAudio (Screen, Audio)";
        return perms.ToString();
    }

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
            return false;
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
