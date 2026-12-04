using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.AspNetCore.SignalR.Client;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Credits;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using RemoteDesktop.Contracts.Updates;
using RemoteDesktop.Controller.Dialogs;
using RemoteDesktop.Controller.Rendering;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;
using RemoteDesktop.Media;
using RemoteDesktop.Media.Input;
using RemoteDesktop.Media.WebRtc;
using RemoteDesktop.Security;

namespace RemoteDesktop.Controller;

public partial class MainWindow : Window
{
    private readonly ControllerConfigStore _configStore;
    private readonly SessionClient _sessionClient;
    private readonly IClipboardService _clipboardService;
    private readonly IConfirmationService _confirmationService;
    private readonly IStepUpAuthPrompt _stepUpPrompt;
    private readonly ControllerAdminViewModel _adminVm;
    private readonly RemoteVideoRenderer _videoRenderer;

    private Guid? _activeSessionId;
    private bool _hasRenderedWebRtcFrame;
    private bool _hudVisible;
    private bool _remoteControlActive;
    private bool _remoteAudioEnabled = true;
    private int _remoteVideoWidth = 1280;
    private int _remoteVideoHeight = 720;
    private string _activeHostDisplayName = "Remote computer";
    private AppThemeMode _currentTheme = AppThemeMode.Light;
    private ReleaseManifestDto? _pendingUpdateManifest;
    private long _lastMouseMoveSentTicks;
    private RemoteInputDiagnosticsDto? _lastInputDiag;
    private bool _isClosing;
    private string _selectedAuthPortal = AppRoles.Controller;
    private bool _isPasswordVisible;
    private bool _mfaChallengeActive;
    private bool _emailTwoFactorChallengeActive;
    private Guid? _emailTwoFactorChallengeId;
    private DispatcherTimer? _activityToastTimer;
    private DispatcherTimer? _globalErrorToastTimer;
    private DispatcherTimer? _profileStatusToastTimer;
    private DispatcherTimer? _liveStatusTimer;
    private CancellationTokenSource? _diagnosticsPollCts;
    private Guid? _activeDiagnosticsRunId;
    private DiagnosticRunDto? _latestDiagnosticsRun;
    private string? _lastActivityToastText;
    private string? _lastGlobalErrorToastText;

    internal TimeSpan SuccessToastDuration { get; set; } = TimeSpan.FromSeconds(4);
    internal TimeSpan ErrorToastDuration { get; set; } = TimeSpan.FromSeconds(6);

    public MainWindow()
        : this(
            sessionClient: null,
            configStore: null,
            clipboardService: null,
            confirmationService: null,
            stepUpAuthPrompt: null)
    {
    }

    internal MainWindow(
        SessionClient? sessionClient,
        ControllerConfigStore? configStore,
        IClipboardService? clipboardService,
        IConfirmationService? confirmationService,
        IStepUpAuthPrompt? stepUpAuthPrompt)
    {
        InitializeComponent();

        _configStore = configStore ?? new ControllerConfigStore();
        _sessionClient = sessionClient ?? new SessionClient(_configStore);
        _clipboardService = clipboardService ?? new WpfClipboardService();
        _confirmationService = confirmationService ?? new WpfConfirmationService();
        _stepUpPrompt = stepUpAuthPrompt ?? new WpfStepUpAuthPrompt(() => this);
        _adminVm = new ControllerAdminViewModel(_sessionClient, _clipboardService, _confirmationService, _stepUpPrompt, BeginUi);

        _videoRenderer = new RemoteVideoRenderer(
            RemoteVideoImage,
            onFrameRendered: (sessionId, frameSequence, width, height) =>
            {
                _hasRenderedWebRtcFrame = true;
                _sessionClient.NotifyWebRtcFrameRendered(sessionId, frameSequence, width, height);
            },
            onFrameDropped: sessionId => _sessionClient.RecordWebRtcPreRenderDrop(sessionId));

        InitializeUiBindings();
        WireSessionClientEvents();
        Loaded += async (_, _) => await TryAutoRestoreRememberedSessionAsync();

        Deactivated += (_, _) => _ = StopRemoteControlAsync(sendReleaseAll: true, "Controller window deactivated");
        Closing += async (_, _) =>
        {
            _isClosing = true;
            _liveStatusTimer?.Stop();
            _diagnosticsPollCts?.Cancel();
            await StopRemoteControlAsync(sendReleaseAll: true, "Controller window closing");
            _videoRenderer.Dispose();
            await _sessionClient.DisposeAsync();
        };

        _liveStatusTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
        {
            Interval = TimeSpan.FromSeconds(15)
        };
        _liveStatusTimer.Tick += async (_, _) =>
        {
            if (_isClosing || !_sessionClient.IsSignedIn)
                return;
            try
            {
                await _adminVm.RefreshLiveStatusAsync();
            }
            catch
            {
                // Evaluator already captures probe errors cleanly.
            }
        };
        _liveStatusTimer.Start();
    }

    internal ControllerAdminViewModel AdminViewModel => _adminVm;

    private void InitializeUiBindings()
    {
        var cfg = _configStore.Load();
        BackendUrlBox.Text = cfg.BackendBaseUrl ?? string.Empty;
        if (RememberMeCheckBox is not null)
            RememberMeCheckBox.IsChecked = cfg.RememberMeEnabled;
        if (!string.IsNullOrWhiteSpace(cfg.RememberedEmail) && string.IsNullOrWhiteSpace(EmailBox.Text))
            EmailBox.Text = cfg.RememberedEmail;
        ConfigStatusText.Text = string.IsNullOrWhiteSpace(cfg.BackendBaseUrl)
            ? $"Not connected to a server yet — run Setup Wizard or enter your HTTPS server address (config: {ControllerConfigStore.GetConfigPath()})"
            : $"Server: {cfg.BackendBaseUrl}";

        _currentTheme = ThemeManager.ParseTheme(cfg.Theme);
        ThemeManager.ApplyTheme(_currentTheme, Resources);
        ThemeToggleButton.Content = _currentTheme == AppThemeMode.Dark ? "Light Theme" : "Dark Theme";

        var currentVer = GetCurrentAppVersion();
        UpdateCurrentVersionText.Text = $"Installed version: {currentVer}";
        UpdateFeedUrlBox.Text = cfg.UpdateManifestUrl;

        PermissionsGuideText.Text = ControllerAdminViewModel.PermissionsExplanationText;

        DiagnosticsHudPanel.Visibility = Visibility.Collapsed;
        ToggleHudButton.Content = "Advanced Diagnostics: Off";
        UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.Idle));
        HelpDiagnosticsOutputBox.Text = _adminVm.BuildRedactedDiagnosticsReport(currentVer);

        DevicesList.ItemsSource = _adminVm.FilteredDevices;
        OverviewOnlineDevicesList.ItemsSource = _adminVm.OnlineDevices;
        OverviewPendingList.ItemsSource = _adminVm.PendingApprovalDevices;
        OverviewSessionsList.ItemsSource = _adminVm.FilteredSessions;
        InvitationsList.ItemsSource = _adminVm.FilteredInvitations;
        PendingDevicesQueueList.ItemsSource = _adminVm.PendingApprovalDevices;
        SessionsList.ItemsSource = _adminVm.FilteredSessions;
        UsersList.ItemsSource = _adminVm.FilteredUsers;
        PermissionsList.ItemsSource = _adminVm.PermissionViews;
        PermissionUserCombo.ItemsSource = _adminVm.AllUsers;
        PermissionDeviceCombo.ItemsSource = _adminVm.AllDevices;
        AuditList.ItemsSource = _adminVm.FilteredAuditEntries;
        ControllerDevicesList.ItemsSource = _adminVm.ControllerDevices;
        ActivationKeysList.ItemsSource = _adminVm.ActivationKeys;
        NetworkDevicesList.ItemsSource = _adminVm.FilteredNetworkDevices;
        NetworkHistoryList.ItemsSource = _adminVm.FilteredNetworkHistory;
        OverviewInvitationsList.ItemsSource = _adminVm.FilteredInvitations;
        SelectedUserHostsList.ItemsSource = _adminVm.SelectedAccountHosts;
        SelectedUserCreditHistoryList.ItemsSource = _adminVm.SelectedAccountCreditHistory;
        CreditCodesList.ItemsSource = _adminVm.CreditCodes;
        ProfileCreditHistoryList.ItemsSource = _adminVm.CreditTransactions;

        EvaluatePortableInstallPrompt();

        _adminVm.PropertyChanged += (_, _) => BeginUi(SyncChromeFromViewModel);
        SyncChromeFromViewModel();
        NavigateToSection(AdminNavSection.Overview);
    }

    private void WireSessionClientEvents()
    {
        _sessionClient.StatusMessage += msg => BeginUi(() => SetActivityStatus(AuditSecretRedactor.Sanitize(msg)));
        _sessionClient.WebRtcFrameDecoded += frame => _videoRenderer.SubmitFrame(frame);
        _sessionClient.WebRtcDiagnosticsUpdated += snapshot => BeginUi(() => UpdateDiagnosticsHud(snapshot));
        _sessionClient.RemoteInputDiagnosticsReceived += diag => BeginUi(() =>
        {
            _lastInputDiag = diag;
            RefreshPermissionAudioStatusBar();
        });

        _sessionClient.RecoveryProgressChanged += progress => BeginUi(() =>
        {
            if (_activeSessionId is Guid activeId && progress.SessionId != Guid.Empty && progress.SessionId != activeId)
                return;

            var translated = ConnectionStatusTranslator.FromRecoveryProgress(progress, _activeHostDisplayName);
            UpdateFriendlyConnectionBanner(translated);
            CancelReconnectButton.Visibility = progress.CanCancel ? Visibility.Visible : Visibility.Collapsed;
            CancelReconnectButton.IsEnabled = progress.CanCancel;
            if (_activeSessionId is not null)
            {
                IceRestartButton.IsEnabled = progress.CanRetryNow || progress.State == SessionRecoveryState.SessionActive;
                IceRestartButton.Content = progress.CanRetryNow ? "Retry Now" : "Reconnect";
            }
        });

        _sessionClient.SessionEnded += reason => BeginUi(() =>
        {
            _remoteControlActive = false;
            _activeSessionId = null;
            _hasRenderedWebRtcFrame = false;
            _lastInputDiag = null;
            _videoRenderer.ClearSession();
            CancelReconnectButton.Visibility = Visibility.Collapsed;
            UpdateSessionControlButtons(isConnected: false, DevicePermission.None);
            var isRevoked = reason.Contains("revoked", StringComparison.OrdinalIgnoreCase);
            UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromPhase(
                isRevoked ? FriendlyConnectionState.AccessRevoked : FriendlyConnectionState.SessionEnded,
                _activeHostDisplayName,
                UserFriendlyErrorMapper.ToFriendlyMessage(reason)));
            ResetDiagnosticsHud($"Session ended ({reason})");
            PreviewMetaText.Text = $"Session ended ({reason}).";
            SyncChromeFromViewModel();
        });

        _sessionClient.CaptureDiagnosticsReceived += diag => BeginUi(() =>
        {
            if (_hasRenderedWebRtcFrame)
                return;
            if (_sessionClient.ActiveSessionId is not Guid activeId || diag.SessionId != activeId || diag.SessionId != _activeSessionId)
                return;
            PreviewMetaText.Text = $"Host Capture ({diag.ProviderName}) | Monitor {diag.MonitorIndex} | {diag.Width}x{diag.Height} | Frames={diag.CapturedFrames} | FPS={diag.ActualFps} | {diag.Status} {(string.IsNullOrWhiteSpace(diag.LastError) ? string.Empty : $"— {diag.LastError}")}";
        });

        _sessionClient.CapturedFrameReceived += frame => BeginUi(() =>
        {
            if (_hasRenderedWebRtcFrame)
                return;
            if (_sessionClient.ActiveSessionId is not Guid activeId || frame.SessionId != activeId || frame.SessionId != _activeSessionId)
                return;
            try
            {
                var bytes = Convert.FromBase64String(frame.JpegBase64);
                using var ms = new MemoryStream(bytes);
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.StreamSource = ms;
                bmp.EndInit();
                bmp.Freeze();
                RemoteVideoImage.Source = bmp;
                PreviewMetaText.Text = $"Preview Fallback #{frame.FrameNumber} ({frame.ProviderName}) | Monitor {frame.MonitorIndex} | {frame.Width}x{frame.Height}";
            }
            catch
            {
                // Ignore malformed preview payloads.
            }
        });
    }

    internal void NavigateToSection(AdminNavSection section)
    {
        if (section == AdminNavSection.Invitations && !_adminVm.CanManageInvitations)
            section = AdminNavSection.Overview;
        else if (section is AdminNavSection.Users or AdminNavSection.Audit or AdminNavSection.Network && !_adminVm.IsAdmin)
            section = AdminNavSection.Overview;

        _adminVm.CurrentSection = section;

        OverviewView.Visibility = section == AdminNavSection.Overview ? Visibility.Visible : Visibility.Collapsed;
        RemoteDesktopView.Visibility = section == AdminNavSection.RemoteDesktop ? Visibility.Visible : Visibility.Collapsed;
        DevicesView.Visibility = section == AdminNavSection.Devices ? Visibility.Visible : Visibility.Collapsed;
        InvitationsView.Visibility = section == AdminNavSection.Invitations ? Visibility.Visible : Visibility.Collapsed;
        SessionsView.Visibility = section == AdminNavSection.Sessions ? Visibility.Visible : Visibility.Collapsed;
        UsersView.Visibility = section == AdminNavSection.Users ? Visibility.Visible : Visibility.Collapsed;
        PermissionsView.Visibility = section == AdminNavSection.Permissions ? Visibility.Visible : Visibility.Collapsed;
        AuditView.Visibility = section == AdminNavSection.Audit ? Visibility.Visible : Visibility.Collapsed;
        NetworkView.Visibility = section == AdminNavSection.Network ? Visibility.Visible : Visibility.Collapsed;
        SettingsView.Visibility = section == AdminNavSection.Settings ? Visibility.Visible : Visibility.Collapsed;
        HelpView.Visibility = section == AdminNavSection.Help ? Visibility.Visible : Visibility.Collapsed;
        ProfileView.Visibility = section == AdminNavSection.Profile ? Visibility.Visible : Visibility.Collapsed;

        HighlightNavButton(NavOverviewButton, section == AdminNavSection.Overview);
        HighlightNavButton(NavRemoteDesktopButton, section == AdminNavSection.RemoteDesktop);
        HighlightNavButton(NavDevicesButton, section == AdminNavSection.Devices);
        HighlightNavButton(NavInvitationsButton, section == AdminNavSection.Invitations);
        HighlightNavButton(NavSessionsButton, section == AdminNavSection.Sessions);
        HighlightNavButton(NavUsersButton, section == AdminNavSection.Users);
        HighlightNavButton(NavPermissionsButton, section == AdminNavSection.Permissions);
        HighlightNavButton(NavAuditButton, section == AdminNavSection.Audit);
        HighlightNavButton(NavNetworkButton, section == AdminNavSection.Network);
        HighlightNavButton(NavSettingsButton, section == AdminNavSection.Settings);
        HighlightNavButton(NavHelpButton, section == AdminNavSection.Help);
        HighlightNavButton(NavProfileButton, section == AdminNavSection.Profile);

        if (section == AdminNavSection.Help)
            HelpDiagnosticsOutputBox.Text = _adminVm.BuildRedactedDiagnosticsReport(GetCurrentAppVersion());
        else if (section == AdminNavSection.Network && _adminVm.IsAdmin)
            _ = _adminVm.RefreshNetworkDiagnosticsAsync();
        else if (section == AdminNavSection.Profile)
            SyncProfileFields();
    }

    private static void HighlightNavButton(Button button, bool active)
    {
        button.Background = active ? new SolidColorBrush((Color)ColorConverter.ConvertFromString("#1D63ED")) : Brushes.Transparent;
        button.Foreground = active ? Brushes.White : new SolidColorBrush((Color)ColorConverter.ConvertFromString("#CBD5E1"));
    }

    private void SetActivityStatus(string? text)
    {
        var clean = text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(clean))
        {
            _activityToastTimer?.Stop();
            _lastActivityToastText = null;
            ActivityStatusText.Text = string.Empty;
            ActivityFooterBorder.Visibility = Visibility.Collapsed;
            return;
        }

        if (ActivityFooterBorder.Visibility == Visibility.Visible
            && string.Equals(_lastActivityToastText, clean, StringComparison.Ordinal))
        {
            return;
        }

        _lastActivityToastText = clean;
        ActivityStatusText.Text = clean;
        ActivityFooterBorder.Visibility = Visibility.Visible;

        _activityToastTimer ??= new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
        _activityToastTimer.Stop();
        _activityToastTimer.Interval = SuccessToastDuration;
        _activityToastTimer.Tick -= OnActivityToastTimerTick;
        _activityToastTimer.Tick += OnActivityToastTimerTick;
        _activityToastTimer.Start();
    }

    private void OnActivityToastTimerTick(object? sender, EventArgs e)
    {
        _activityToastTimer?.Stop();
        _lastActivityToastText = null;
        ActivityStatusText.Text = string.Empty;
        ActivityFooterBorder.Visibility = Visibility.Collapsed;
    }

    internal void ShowTemporaryGlobalError(string? message)
    {
        var clean = message?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(clean))
        {
            _globalErrorToastTimer?.Stop();
            _lastGlobalErrorToastText = null;
            GlobalErrorText.Text = string.Empty;
            GlobalErrorBanner.Visibility = Visibility.Collapsed;
            return;
        }

        if (GlobalErrorBanner.Visibility == Visibility.Visible
            && string.Equals(_lastGlobalErrorToastText, clean, StringComparison.Ordinal))
        {
            return;
        }

        _lastGlobalErrorToastText = clean;
        GlobalErrorText.Text = clean;
        GlobalErrorBanner.Visibility = Visibility.Visible;

        _globalErrorToastTimer ??= new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
        _globalErrorToastTimer.Stop();
        _globalErrorToastTimer.Interval = ErrorToastDuration;
        _globalErrorToastTimer.Tick -= OnGlobalErrorToastTimerTick;
        _globalErrorToastTimer.Tick += OnGlobalErrorToastTimerTick;
        _globalErrorToastTimer.Start();
    }

    private void OnGlobalErrorToastTimerTick(object? sender, EventArgs e)
    {
        _globalErrorToastTimer?.Stop();
        _lastGlobalErrorToastText = null;
        GlobalErrorText.Text = string.Empty;
        GlobalErrorBanner.Visibility = Visibility.Collapsed;
        _adminVm.DismissError();
    }

    private void ShowTemporaryProfileStatus(string message)
    {
        ProfileActionStatusText.Text = message;
        _profileStatusToastTimer ??= new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
        _profileStatusToastTimer.Stop();
        _profileStatusToastTimer.Interval = SuccessToastDuration;
        _profileStatusToastTimer.Tick -= OnProfileStatusToastTimerTick;
        _profileStatusToastTimer.Tick += OnProfileStatusToastTimerTick;
        _profileStatusToastTimer.Start();
    }

    private void OnProfileStatusToastTimerTick(object? sender, EventArgs e)
    {
        _profileStatusToastTimer?.Stop();
        ProfileActionStatusText.Text = string.Empty;
    }

    private void SyncProfileFields()
    {
        var displayName = _sessionClient.SignedInDisplayName ?? string.Empty;
        var email = _sessionClient.SignedInEmail ?? string.Empty;
        var role = _sessionClient.SignedInRole ?? string.Empty;
        ProfileSummaryNameText.Text = string.IsNullOrWhiteSpace(displayName) ? "—" : displayName;
        ProfileSummaryEmailText.Text = string.IsNullOrWhiteSpace(email) ? "—" : email;
        ProfileSummaryRoleText.Text = string.IsNullOrWhiteSpace(role) ? "Signed Out" : $"Role: {role}";
        ProfileRoleReadOnlyBox.Text = role;
        if (string.IsNullOrWhiteSpace(ProfileDisplayNameBox.Text) || ProfileDisplayNameBox.Text != displayName)
            ProfileDisplayNameBox.Text = displayName;

        var email2Fa = _sessionClient.SignedInEmailTwoFactorEnabled;
        EmailTwoFactorStatusText.Text = email2Fa
            ? "Email 2FA is ENABLED. Each sign-in requires a short-lived 6-digit verification code sent to your email address."
            : "Email 2FA is currently disabled. Enable it to require a short-lived 6-digit email verification code during sign-in.";
        ToggleEmailTwoFactorButton.Content = email2Fa ? "Disable Email 2FA" : "Enable Email 2FA";
    }

    private void SyncChromeFromViewModel()
    {
        var isAdmin = _adminVm.IsAdmin;
        var canInvite = _adminVm.CanManageInvitations;
        var isSignedIn = _adminVm.IsSignedIn;

        AuthShellGrid.Visibility = isSignedIn ? Visibility.Collapsed : Visibility.Visible;
        AuthenticatedShellGrid.Visibility = isSignedIn ? Visibility.Visible : Visibility.Collapsed;

        Title = isSignedIn
            ? (isAdmin ? "Leo Connect — Administrator Console" : "Leo Connect — Controller Workspace")
            : "Leo Connect";

        RoleWorkspaceBadgeText.Text = isAdmin ? "Administrator Console" : "Controller Workspace";
        RoleWorkspaceBadgeBorder.Background = isAdmin
            ? new SolidColorBrush((Color)ColorConverter.ConvertFromString("#0B1B3B"))
            : new SolidColorBrush((Color)ColorConverter.ConvertFromString("#EFF6FF"));
        RoleWorkspaceBadgeBorder.BorderBrush = isAdmin
            ? new SolidColorBrush((Color)ColorConverter.ConvertFromString("#1D63ED"))
            : new SolidColorBrush((Color)ColorConverter.ConvertFromString("#BFDBFE"));
        RoleWorkspaceBadgeText.Foreground = isAdmin
            ? Brushes.White
            : new SolidColorBrush((Color)ColorConverter.ConvertFromString("#1E3A8A"));

        SidebarSectionLabel.Text = isAdmin ? "ADMINISTRATION" : "WORKSPACE";
        NavOverviewLabel.Text = isAdmin ? "Admin Overview" : "My Computers";
        NavDevicesLabel.Text = isAdmin ? "Host Devices" : "All Computers";
        OverviewTitleText.Text = isAdmin ? "Administrator Overview" : "My Computers";
        OverviewSubtitleText.Text = isAdmin
            ? "Monitor enrolled Windows hosts, review pending approvals, and manage platform connections."
            : "View your online computers, approve new requests, or connect in one click.";
        TopProfileButton.Content = string.IsNullOrWhiteSpace(_sessionClient.SignedInDisplayName)
            ? "My Profile"
            : _sessionClient.SignedInDisplayName;

        NavInvitationsButton.Visibility = canInvite ? Visibility.Visible : Visibility.Collapsed;
        NavUsersButton.Visibility = isAdmin ? Visibility.Visible : Visibility.Collapsed;
        NavAuditButton.Visibility = isAdmin ? Visibility.Visible : Visibility.Collapsed;
        NavNetworkButton.Visibility = isAdmin ? Visibility.Visible : Visibility.Collapsed;
        ServerMigrationCard.Visibility = isAdmin ? Visibility.Visible : Visibility.Collapsed;
        if (isAdmin && _adminVm.ServerMigrationStatus is { } mig)
        {
            MigrationCurrentStatusText.Text =
                $"Active Endpoint : {mig.CurrentBackendBaseUrl}\n" +
                $"Status          : {mig.MigrationStatus} (Config Version v{mig.ConfigVersion})\n" +
                $"Replacement URL : {mig.ReplacementBackendBaseUrl ?? "(none staged)"}\n" +
                $"Previous URL    : {mig.PreviousBackendBaseUrl ?? "(none)"}";
        }

        // Controller Host-Credit Wallet visibility & zero-credit banner (Prompt 3)
        var showControllerCredits = isSignedIn && !isAdmin;
        HostCreditBadgeBorder.Visibility = showControllerCredits ? Visibility.Visible : Visibility.Collapsed;
        HostCreditBadgeText.Text = _adminVm.HostCreditBalanceSummary;
        ControllerCreditWalletCard.Visibility = showControllerCredits ? Visibility.Visible : Visibility.Collapsed;
        ControllerWalletBalanceText.Text = $"Host Credits Remaining: {_adminVm.HostCreditBalance}";
        ControllerWalletHintText.Text = _adminVm.HasExhaustedHostCredits
            ? "Your Host credits are exhausted. Redeem a credit code on the right or contact your Administrator to add credits."
            : "1 Host credit is deducted only after a qualifying connection is genuinely established.";
        InviteZeroCreditBanner.Visibility = _adminVm.HasExhaustedHostCredits ? Visibility.Visible : Visibility.Collapsed;
        GenerateInvitationButton.IsEnabled = canInvite && !_adminVm.HasExhaustedHostCredits;
        if (InviteAutoApproveCheck is not null)
        {
            InviteAutoApproveCheck.IsEnabled = canInvite;
        }

        SetActivityStatus(_adminVm.StatusBannerText);

        GlobalLoadingBar.Visibility = _adminVm.IsLoading ? Visibility.Visible : Visibility.Collapsed;
        if (_adminVm.HasError)
            ShowTemporaryGlobalError(_adminVm.ErrorMessage);
        else
            ShowTemporaryGlobalError(null);

        KpiTotalDevicesText.Text = _adminVm.TotalDevicesCount.ToString();
        KpiOnlineDevicesText.Text = _adminVm.OnlineDevicesCount.ToString();
        KpiOfflineDevicesText.Text = _adminVm.OfflineDevicesCount.ToString();
        KpiPendingDevicesText.Text = _adminVm.PendingDevicesCount.ToString();
        KpiActiveSessionsText.Text = _adminVm.ActiveSessionsCount.ToString();
        KpiActiveInvitationsText.Text = _adminVm.ActiveInvitationsCount.ToString();

        var liveStatus = _adminVm.LiveStatusSnapshot;
        if (liveStatus.ShowOverviewBanner)
        {
            OverviewDisconnectedCard.Visibility = Visibility.Visible;
            OverviewStatusTitleText.Text = liveStatus.OverviewBannerTitle;
            OverviewHealthSummaryText.Text = liveStatus.OverviewBannerMessage;
            OverviewDisconnectedCard.Background = liveStatus.State == LiveConnectionState.AccessRevoked
                ? new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FEF2F2"))
                : (Brush)FindResource("WarningBgBrush");
            OverviewDisconnectedCard.BorderBrush = liveStatus.State == LiveConnectionState.AccessRevoked
                ? new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FECACA"))
                : (Brush)FindResource("WarningBorderBrush");
        }
        else
        {
            OverviewDisconnectedCard.Visibility = Visibility.Collapsed;
            OverviewStatusTitleText.Text = string.Empty;
            OverviewHealthSummaryText.Text = string.Empty;
        }

        var hasPending = _adminVm.HasPendingApprovals;
        PendingApprovalBanner.Visibility = hasPending ? Visibility.Visible : Visibility.Collapsed;
        PendingApprovalBannerText.Text = hasPending ? _adminVm.PendingApprovalBannerText : string.Empty;
        PendingApprovalDeviceNameText.Text = _adminVm.FirstPendingDevice is { } pendingDev
            ? $"({pendingDev.DisplayName} — {pendingDev.OperatingSystem})"
            : string.Empty;
        BannerApprovePendingButton.IsEnabled = canInvite && hasPending;
        BannerRejectPendingButton.IsEnabled = canInvite && hasPending;

        DevicesEmptyText.Text = _adminVm.DevicesEmptyMessage;
        SessionsEmptyText.Text = _adminVm.SessionsEmptyMessage;
        AuditEmptyText.Text = _adminVm.AuditEmptyMessage;

        var trustStatus = _sessionClient.CurrentControllerTrustStatus;
        TrustBadgeText.Text = isSignedIn ? $"Trust: {trustStatus}" : "Trust: Signed Out";
        if (!isSignedIn)
        {
            TrustBadgeBorder.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#E2E8F0"));
            TrustBadgeBorder.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#94A3B8"));
            TrustBadgeText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#334155"));
        }
        else if (trustStatus == ControllerTrustStatus.Trusted)
        {
            TrustBadgeBorder.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#DCFCE7"));
            TrustBadgeBorder.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#16A34A"));
            TrustBadgeText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#166534"));
        }
        else if (trustStatus == ControllerTrustStatus.Revoked)
        {
            TrustBadgeBorder.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FEE2E2"));
            TrustBadgeBorder.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#DC2626"));
            TrustBadgeText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#991B1B"));
        }
        else
        {
            TrustBadgeBorder.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FEF3C7"));
            TrustBadgeBorder.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#F59E0B"));
            TrustBadgeText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#92400E"));
        }

        HubBadgeText.Text = liveStatus.Label;
        HubBadgeBorder.ToolTip = liveStatus.Detail;
        HubBadgeBorder.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString(liveStatus.BadgeBackgroundHex));
        HubBadgeBorder.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(liveStatus.BadgeBorderHex));
        HubBadgeText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString(liveStatus.BadgeForegroundHex));

        RenameDeviceButton.IsEnabled = canInvite;
        ApproveDeviceButton.IsEnabled = canInvite;
        RejectDeviceButton.IsEnabled = canInvite;
        SuspendDeviceButton.IsEnabled = canInvite;
        UnsuspendDeviceButton.IsEnabled = canInvite;
        ToggleDeviceUnattendedButton.IsEnabled = isAdmin;
        IssueReEnrolButton.IsEnabled = isAdmin;
        RevokeDeviceButton.IsEnabled = canInvite;
        ApproveControllerButton.IsEnabled = isAdmin;
        RevokeControllerButton.IsEnabled = isAdmin;

        PermissionAdminNoticeText.Visibility = Visibility.Collapsed;
        SavePermissionButton.IsEnabled = canInvite;
        BundleStandardButton.IsEnabled = canInvite;
        BundleViewAudioButton.IsEnabled = canInvite;
        BundleViewOnlyButton.IsEnabled = canInvite;

        CurrentControllerIdentityText.Text =
            $"Controller Device ID : {_sessionClient.ControllerDeviceId}\n" +
            $"Workstation Name     : {_sessionClient.ControllerDeviceName}\n" +
            $"Key Fingerprint      : {(string.IsNullOrWhiteSpace(_sessionClient.ControllerKeyFingerprint) ? "(uninitialized)" : _sessionClient.ControllerKeyFingerprint)}\n" +
            $"Trust State          : {(isSignedIn ? trustStatus.ToString() : "Signed out")}\n" +
            $"Step-Up Verified     : {(_sessionClient.StepUpValidUntilUtc is DateTimeOffset vu && vu > DateTimeOffset.UtcNow ? $"Valid until {vu:T} UTC" : "Not verified")}";

        AccountSecurityStatusText.Text = !isSignedIn
            ? "Not signed in. Enter your email and password above or open the Setup Wizard."
            : $"Signed in as {_sessionClient.SignedInEmail} ({_sessionClient.SignedInRole}). Email verification: verified.";
        SettingsSignOutButton.IsEnabled = isSignedIn;

        GeneratedInviteCodeBox.Text = _adminVm.LatestInvitationCode;
        GeneratedInviteLinkBox.Text = _adminVm.LatestInvitationLink;
        GeneratedInviteMetaText.Text = _adminVm.LatestInvitationExpiresAt is DateTimeOffset exp
            ? $"Preview: {_adminVm.LatestInvitationMaskedPreview} | Expires: {exp:u}"
            : string.Empty;
    }

    private string? _pendingVerificationEmail;

    private void BeginUi(Action action)
    {
        if (_isClosing || Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
            return;

        if (Dispatcher.CheckAccess())
        {
            action();
            return;
        }

        try
        {
            Dispatcher.BeginInvoke(DispatcherPriority.Normal, action);
        }
        catch
        {
            // Ignore shutdown dispatch races.
        }
    }

    private void NavButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.Tag is string tag && Enum.TryParse<AdminNavSection>(tag, out var section))
        {
            NavigateToSection(section);
        }
    }

    private void DismissErrorButton_Click(object sender, RoutedEventArgs e)
    {
        _pendingVerificationEmail = null;
        ResendVerificationBannerButton.Visibility = Visibility.Collapsed;
        GlobalErrorBanner.Visibility = Visibility.Collapsed;
        _adminVm.DismissError();
    }

    private void ForgotPasswordButton_Click(object sender, RoutedEventArgs e)
    {
        var serverUrl = BackendUrlBox.Text.Trim();
        var email = !string.IsNullOrWhiteSpace(EmailBox.Text) ? EmailBox.Text.Trim() : _sessionClient.SignedInEmail;
        var dlg = new ForgotPasswordDialog(_sessionClient, serverUrl, email)
        {
            Owner = IsLoaded ? this : null
        };
        ThemeManager.ApplyTheme(_currentTheme, dlg.Resources);
        dlg.ShowDialog();
        if (dlg.PasswordWasReset)
        {
            ActivityStatusText.Text = "Your password has been updated. Sign in with your new password.";
        }
    }

    private async void ResendVerificationBannerButton_Click(object sender, RoutedEventArgs e)
    {
        var email = _pendingVerificationEmail ?? EmailBox.Text.Trim();
        var serverUrl = BackendUrlBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(serverUrl))
            return;

        ResendVerificationBannerButton.IsEnabled = false;
        try
        {
            var res = await _sessionClient.ResendVerificationEmailAsync(serverUrl, email);
            ActivityStatusText.Text = res.Message;
            GlobalErrorText.Text = res.Message;
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            ResendVerificationBannerButton.IsEnabled = true;
        }
    }

    private void PortalControllerButton_Click(object sender, RoutedEventArgs e) => SetAuthPortal(AppRoles.Controller);

    private void PortalAdminButton_Click(object sender, RoutedEventArgs e) => SetAuthPortal(AppRoles.Administrator);

    private void SetAuthPortal(string portalRole)
    {
        _selectedAuthPortal = AppRoles.IsAdministrator(portalRole) ? AppRoles.Administrator : AppRoles.Controller;
        var isAdminPortal = AppRoles.IsAdministrator(_selectedAuthPortal);
        PortalControllerButton.Style = (Style)FindResource(isAdminPortal ? "SecondaryButtonStyle" : "PrimaryButtonStyle");
        PortalAdminButton.Style = (Style)FindResource(isAdminPortal ? "PrimaryButtonStyle" : "SecondaryButtonStyle");
        AuthPortalHeadingText.Text = isAdminPortal ? "Administrator Sign-In" : "Controller Sign-In";
        AuthPortalSubtitleText.Text = isAdminPortal
            ? "Sign in with the platform Administrator account to govern hosts, controllers, and settings."
            : "Sign in with your verified Controller email and password.";
        SignInButton.Content = isAdminPortal ? "Sign In as Administrator" : "Sign In as Controller";
        ToggleRegisterPanelButton.Visibility = isAdminPortal ? Visibility.Collapsed : Visibility.Visible;
        if (isAdminPortal)
            AuthActivationPanel.Visibility = Visibility.Collapsed;
        _mfaChallengeActive = false;
        TwoFactorChallengePanel.Visibility = Visibility.Collapsed;
        TwoFactorChallengeBox.Clear();
    }

    private void TogglePasswordVisibilityButton_Click(object sender, RoutedEventArgs e)
    {
        _isPasswordVisible = !_isPasswordVisible;
        if (_isPasswordVisible)
        {
            VisiblePasswordBox.Text = PasswordBox.Password;
            PasswordBox.Visibility = Visibility.Collapsed;
            VisiblePasswordBox.Visibility = Visibility.Visible;
            TogglePasswordVisibilityButton.Content = "Hide";
        }
        else
        {
            PasswordBox.Password = VisiblePasswordBox.Text;
            VisiblePasswordBox.Visibility = Visibility.Collapsed;
            PasswordBox.Visibility = Visibility.Visible;
            TogglePasswordVisibilityButton.Content = "Show";
        }
    }

    private void ToggleRegisterPanelButton_Click(object sender, RoutedEventArgs e)
    {
        AuthActivationPanel.Visibility = AuthActivationPanel.Visibility == Visibility.Visible
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    private async void AuthRegSubmitButton_Click(object sender, RoutedEventArgs e)
    {
        var serverUrl = BackendUrlBox.Text.Trim();
        var key = AuthRegKeyBox.Text.Trim();
        var username = AuthRegUsernameBox.Text.Trim();
        var name = AuthRegNameBox.Text.Trim();
        var email = AuthRegEmailBox.Text.Trim();
        var password = AuthRegPasswordBox.Password;

        if (string.IsNullOrWhiteSpace(serverUrl) || string.IsNullOrWhiteSpace(key)
            || string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
        {
            ShowTemporaryGlobalError("Enter server address, activation key, display name, email address, and password.");
            return;
        }

        AuthRegSubmitButton.IsEnabled = false;
        ShowTemporaryGlobalError(null);
        AuthRegStatusText.Visibility = Visibility.Collapsed;
        try
        {
            var res = await _sessionClient.ActivateAndSignInControllerAsync(
                serverUrl,
                new ActivateControllerAccountRequestDto(key, email, name, password, AppRoles.Controller, string.IsNullOrWhiteSpace(username) ? null : username));
            AuthRegPasswordBox.Clear();
            if (res.EmailVerificationRequired || string.IsNullOrWhiteSpace(res.AccessToken))
            {
                AuthRegStatusText.Text = res.Message ?? "Controller account created. Verify your email address before signing in.";
                AuthRegStatusText.Visibility = Visibility.Visible;
                EmailBox.Text = email;
                return;
            }

            SettingsSignOutButton.IsEnabled = true;
            RefreshAllButton.IsEnabled = true;
            ConnectUnattendedButton.IsEnabled = true;
            ConfigStatusText.Text = $"Connected to {serverUrl} as {_sessionClient.SignedInEmail}";
            AuthActivationPanel.Visibility = Visibility.Collapsed;
            _adminVm.NotifyAuthChanged();
            await _adminVm.RefreshAllAsync();
            SyncProfileFields();
            SyncChromeFromViewModel();
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            AuthRegSubmitButton.IsEnabled = true;
        }
    }

    private async Task TryAutoRestoreRememberedSessionAsync()
    {
        if (_sessionClient.IsSignedIn)
            return;
        var cfg = _configStore.Load();
        if (!cfg.RememberMeEnabled)
            return;

        try
        {
            var restored = await _sessionClient.TryRestoreRememberedSessionAsync();
            if (restored is not null)
            {
                BackendUrlBox.Text = _sessionClient.BackendBaseUrl;
                EmailBox.Text = restored.Email;
                SettingsSignOutButton.IsEnabled = true;
                RefreshAllButton.IsEnabled = true;
                ConnectUnattendedButton.IsEnabled = true;
                ConfigStatusText.Text = $"Connected to {_sessionClient.BackendBaseUrl} as {_sessionClient.SignedInEmail}";
                _adminVm.NotifyAuthChanged();
                await _adminVm.RefreshAllAsync();
                SyncProfileFields();
                SyncChromeFromViewModel();
            }
        }
        catch
        {
            // Fall back to sign-in screen cleanly if server is unreachable or token expired.
        }
    }

    private async void SignInButton_Click(object sender, RoutedEventArgs e)
    {
        var password = _isPasswordVisible ? VisiblePasswordBox.Text : PasswordBox.Password;
        var mfaCode = _mfaChallengeActive ? TwoFactorChallengeBox.Text.Trim() : null;
        var email2FaCode = _emailTwoFactorChallengeActive ? TwoFactorChallengeBox.Text.Trim() : null;
        var rememberMe = RememberMeCheckBox?.IsChecked == true;
        await SignInProgrammaticallyAsync(
            BackendUrlBox.Text.Trim(),
            EmailBox.Text.Trim(),
            password,
            mfaCode,
            _selectedAuthPortal,
            email2FaCode,
            _emailTwoFactorChallengeId,
            rememberMe);
    }

    private async void ResendEmailTwoFactorButton_Click(object sender, RoutedEventArgs e)
    {
        if (_emailTwoFactorChallengeId is not Guid cid || cid == Guid.Empty)
            return;
        ResendEmailTwoFactorButton.IsEnabled = false;
        try
        {
            var res = await _sessionClient.ResendEmailTwoFactorCodeAsync(BackendUrlBox.Text.Trim(), EmailBox.Text.Trim(), cid);
            SetActivityStatus(res.Message);
            TwoFactorInstructionText.Text = "A fresh 6-digit verification code has been sent to your email address.";
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            ResendEmailTwoFactorButton.IsEnabled = true;
        }
    }

    internal async Task SignInProgrammaticallyAsync(
        string backendUrl,
        string email,
        string password,
        string? mfaCode = null,
        string? expectedRole = null,
        string? emailTwoFactorCode = null,
        Guid? emailTwoFactorChallengeId = null,
        bool rememberMe = false)
    {
        try
        {
            SignInButton.IsEnabled = false;
            _pendingVerificationEmail = null;
            ResendVerificationBannerButton.Visibility = Visibility.Collapsed;
            ShowTemporaryGlobalError(null);
            BackendUrlBox.Text = backendUrl;
            await _sessionClient.SignInAsync(
                backendUrl,
                email,
                password,
                mfaCode,
                expectedRole: expectedRole,
                emailTwoFactorCode: emailTwoFactorCode,
                emailTwoFactorChallengeId: emailTwoFactorChallengeId,
                rememberMe: rememberMe);
            PasswordBox.Clear();
            VisiblePasswordBox.Clear();
            TwoFactorChallengeBox.Clear();
            _mfaChallengeActive = false;
            _emailTwoFactorChallengeActive = false;
            _emailTwoFactorChallengeId = null;
            TwoFactorChallengePanel.Visibility = Visibility.Collapsed;
            ResendEmailTwoFactorButton.Visibility = Visibility.Collapsed;
            SettingsSignOutButton.IsEnabled = true;
            RefreshAllButton.IsEnabled = true;
            ConnectUnattendedButton.IsEnabled = true;
            ConfigStatusText.Text = $"Connected to {backendUrl} as {_sessionClient.SignedInEmail}";
            _adminVm.NotifyAuthChanged();
            await _adminVm.RefreshAllAsync();
            SyncProfileFields();
            SyncChromeFromViewModel();
        }
        catch (AuthApiException authEx)
        {
            var friendly = UserFriendlyErrorMapper.ToFriendlyMessage(authEx);
            SetActivityStatus(friendly);
            ShowTemporaryGlobalError(friendly);
            if (authEx.EmailTwoFactorRequired || string.Equals(authEx.ErrorCode, "email_2fa_required", StringComparison.OrdinalIgnoreCase))
            {
                _emailTwoFactorChallengeActive = true;
                _mfaChallengeActive = false;
                if (authEx.EmailTwoFactorChallengeId is Guid cid)
                    _emailTwoFactorChallengeId = cid;
                TwoFactorTitleText.Text = "Email Verification Code Required";
                TwoFactorInstructionText.Text = "Enter the 6-digit verification code sent to your email address.";
                ResendEmailTwoFactorButton.Visibility = Visibility.Visible;
                TwoFactorChallengePanel.Visibility = Visibility.Visible;
                TwoFactorChallengeBox.Focus();
            }
            else if (string.Equals(authEx.ErrorCode, "mfa_required", StringComparison.OrdinalIgnoreCase))
            {
                _mfaChallengeActive = true;
                _emailTwoFactorChallengeActive = false;
                TwoFactorTitleText.Text = "Authenticator App Verification Required";
                TwoFactorInstructionText.Text = "Enter the 6-digit code from your authenticator app.";
                ResendEmailTwoFactorButton.Visibility = Visibility.Collapsed;
                TwoFactorChallengePanel.Visibility = Visibility.Visible;
                TwoFactorChallengeBox.Focus();
            }
            if (authEx.CanResendVerification)
            {
                _pendingVerificationEmail = authEx.Email ?? email;
                ResendVerificationBannerButton.Visibility = Visibility.Visible;
            }
            SignInButton.IsEnabled = true;
        }
        catch (Exception ex)
        {
            var friendly = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
            SetActivityStatus(friendly);
            ShowTemporaryGlobalError(friendly);
            SignInButton.IsEnabled = true;
        }
    }

    private async void ProfileSaveNameButton_Click(object sender, RoutedEventArgs e)
    {
        var nextName = ProfileDisplayNameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(nextName))
        {
            ShowTemporaryGlobalError("Display name cannot be empty.");
            return;
        }
        ProfileSaveNameButton.IsEnabled = false;
        ProfileActionStatusText.Text = string.Empty;
        try
        {
            await _sessionClient.UpdateProfileAsync(nextName);
            SyncProfileFields();
            SyncChromeFromViewModel();
            ShowTemporaryProfileStatus("Display name updated.");
            SetActivityStatus("Display name updated.");
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            ProfileSaveNameButton.IsEnabled = true;
        }
    }

    private async void ProfileRequestEmailChangeButton_Click(object sender, RoutedEventArgs e)
    {
        var newEmail = ProfileNewEmailBox.Text.Trim();
        var currentPassword = ProfileEmailPasswordBox.Password;
        if (string.IsNullOrWhiteSpace(newEmail) || string.IsNullOrWhiteSpace(currentPassword))
        {
            ShowTemporaryGlobalError("Enter your new email address and current password.");
            return;
        }
        ProfileRequestEmailChangeButton.IsEnabled = false;
        ProfileActionStatusText.Text = string.Empty;
        try
        {
            var res = await _sessionClient.RequestEmailChangeAsync(newEmail, currentPassword);
            ProfileEmailPasswordBox.Clear();
            ProfileNewEmailBox.Clear();
            ShowTemporaryProfileStatus(res.Message);
            SetActivityStatus(res.Message);
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            ProfileRequestEmailChangeButton.IsEnabled = true;
        }
    }

    private async void ProfileChangePasswordButton_Click(object sender, RoutedEventArgs e)
    {
        var curr = ProfileCurrentPasswordBox.Password;
        var next = ProfileNewPasswordBox.Password;
        var confirm = ProfileConfirmPasswordBox.Password;
        if (string.IsNullOrEmpty(curr) || string.IsNullOrEmpty(next) || string.IsNullOrEmpty(confirm))
        {
            ShowTemporaryGlobalError("Fill in current password, new password, and confirmation.");
            return;
        }
        ProfileChangePasswordButton.IsEnabled = false;
        ProfileActionStatusText.Text = string.Empty;
        try
        {
            var res = await _sessionClient.ChangePasswordAsync(curr, next, confirm);
            ProfileCurrentPasswordBox.Clear();
            ProfileNewPasswordBox.Clear();
            ProfileConfirmPasswordBox.Clear();
            ShowTemporaryProfileStatus(res.Message ?? "Password updated successfully.");
            SetActivityStatus("Password updated successfully.");
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            ProfileChangePasswordButton.IsEnabled = true;
        }
    }

    internal static string GetCurrentAppVersion() =>
        typeof(MainWindow).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(MainWindow).Assembly.GetName().Version?.ToString()
        ?? "1.0.0-stage2g";

    internal void OpenFirstRunWizardIfNeeded()
    {
        var wizard = new FirstRunWizardWindow(_configStore, _sessionClient)
        {
            Owner = IsLoaded ? this : null
        };
        ThemeManager.ApplyTheme(_currentTheme, wizard.Resources);
        wizard.ShowDialog();

        var updatedCfg = _configStore.Load();
        if (!string.IsNullOrWhiteSpace(updatedCfg.BackendBaseUrl))
        {
            BackendUrlBox.Text = updatedCfg.BackendBaseUrl;
            ConfigStatusText.Text = $"Server: {updatedCfg.BackendBaseUrl}";
        }

        if (_sessionClient.IsSignedIn)
        {
            SignInButton.IsEnabled = true;
            SettingsSignOutButton.IsEnabled = true;
            RefreshAllButton.IsEnabled = true;
            ConnectUnattendedButton.IsEnabled = true;
            _adminVm.NotifyAuthChanged();
            _ = _adminVm.RefreshAllAsync();
        }

        SyncChromeFromViewModel();
    }

    internal void ToggleTheme(AppThemeMode? explicitMode = null)
    {
        _currentTheme = explicitMode ?? (_currentTheme == AppThemeMode.Light ? AppThemeMode.Dark : AppThemeMode.Light);
        ThemeManager.ApplyTheme(_currentTheme);
        ThemeManager.ApplyTheme(_currentTheme, Resources);
        ThemeToggleButton.Content = _currentTheme == AppThemeMode.Dark ? "Light Theme" : "Dark Theme";

        var cfg = _configStore.Load();
        cfg.Theme = ThemeManager.ToConfigString(_currentTheme);
        _configStore.Save(cfg);
    }

    private void ThemeToggleButton_Click(object sender, RoutedEventArgs e) => ToggleTheme();

    private void LaunchSetupWizardButton_Click(object sender, RoutedEventArgs e) => OpenFirstRunWizardIfNeeded();

    private void QuickInviteButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_adminVm.IsSignedIn)
        {
            ActivityStatusText.Text = "Please sign in or run the Setup Wizard first before inviting a computer.";
            return;
        }

        if (!_adminVm.CanManageInvitations)
        {
            ActivityStatusText.Text = "An authorised Controller or Administrator account is required to create computer invitations.";
            return;
        }

        var dlg = new QuickInviteDialog(_adminVm) { Owner = this };
        ThemeManager.ApplyTheme(_currentTheme, dlg.Resources);
        dlg.ShowDialog();
    }

    private void HomeAddComputerButton_Click(object sender, RoutedEventArgs e) => QuickInviteButton_Click(sender, e);

    private void HomeHelpButton_Click(object sender, RoutedEventArgs e) => NavigateToSection(AdminNavSection.Help);

    private async void BannerApprovePendingButton_Click(object sender, RoutedEventArgs e)
    {
        if (_adminVm.FirstPendingDevice is not { } pending)
            return;

        try
        {
            await _adminVm.ApproveDeviceAsync(pending.Id);
            SyncChromeFromViewModel();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
    }

    private async void BannerRejectPendingButton_Click(object sender, RoutedEventArgs e)
    {
        if (_adminVm.FirstPendingDevice is not { } pending)
            return;

        try
        {
            await _adminVm.RejectDeviceAsync(pending.Id);
            SyncChromeFromViewModel();
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "Computer rejection cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
    }

    private async void RunHelpDiagnosticsButton_Click(object sender, RoutedEventArgs e)
    {
        if (_activeDiagnosticsRunId.HasValue)
            return;

        if (!_sessionClient.IsSignedIn)
        {
            HelpDiagnosticsProgressText.Text = "Sign in to run full server diagnostics.";
            HelpDiagnosticsOutputBox.Text = _adminVm.BuildRedactedDiagnosticsReport(GetCurrentAppVersion());
            return;
        }

        RunHelpDiagnosticsButton.IsEnabled = false;
        CancelHelpDiagnosticsButton.Visibility = Visibility.Visible;
        HelpDiagnosticsProgressBar.Visibility = Visibility.Visible;
        HelpDiagnosticsProgressBar.IsIndeterminate = false;
        HelpDiagnosticsProgressBar.Value = 5;
        HelpDiagnosticsProgressText.Text = "Starting live multi-stage backend diagnostics…";

        _diagnosticsPollCts?.Cancel();
        _diagnosticsPollCts = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        var ct = _diagnosticsPollCts.Token;

        try
        {
            var started = await _sessionClient.StartDiagnosticsRunAsync(ct);
            _activeDiagnosticsRunId = started.RunId;
            _latestDiagnosticsRun = started;
            RenderDiagnosticsRunToHelpUi(started);

            while (started.Status == DiagnosticRunStatus.Running && !ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(450), ct);
                started = await _sessionClient.GetDiagnosticsRunAsync(started.RunId, ct);
                _latestDiagnosticsRun = started;
                RenderDiagnosticsRunToHelpUi(started);
            }

            await _adminVm.RefreshLiveStatusAsync(CancellationToken.None);
            SetActivityStatus($"Diagnostics {started.Status}: {started.PassedCount} passed, {started.WarningCount} warnings, {started.FailedCount} failed.");
        }
        catch (OperationCanceledException)
        {
            HelpDiagnosticsProgressText.Text = "Diagnostics run was cancelled or timed out.";
            SetActivityStatus("Diagnostics run stopped.");
        }
        catch (Exception ex)
        {
            var friendly = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
            HelpDiagnosticsProgressText.Text = $"Diagnostics could not run: {friendly}";
            HelpDiagnosticsOutputBox.Text =
                $"Backend diagnostics probe failed: {AuditSecretRedactor.Sanitize(ex.Message)}\n\n" +
                _adminVm.BuildRedactedDiagnosticsReport(GetCurrentAppVersion());
            SetActivityStatus(friendly);
        }
        finally
        {
            _activeDiagnosticsRunId = null;
            CancelHelpDiagnosticsButton.Visibility = Visibility.Collapsed;
            RunHelpDiagnosticsButton.IsEnabled = true;
            if (HelpDiagnosticsProgressBar.Value < 100 && _latestDiagnosticsRun?.Status != DiagnosticRunStatus.Running)
                HelpDiagnosticsProgressBar.Visibility = Visibility.Collapsed;
        }
    }

    private async void CancelHelpDiagnosticsButton_Click(object sender, RoutedEventArgs e)
    {
        var runId = _activeDiagnosticsRunId;
        _diagnosticsPollCts?.Cancel();
        if (runId.HasValue && _sessionClient.IsSignedIn)
        {
            try
            {
                var cancelled = await _sessionClient.CancelDiagnosticsRunAsync(runId.Value);
                _latestDiagnosticsRun = cancelled;
                RenderDiagnosticsRunToHelpUi(cancelled);
            }
            catch
            {
                // Best-effort server cancel.
            }
        }
    }

    private void RenderDiagnosticsRunToHelpUi(DiagnosticRunDto run)
    {
        HelpDiagnosticsProgressBar.Visibility = Visibility.Visible;
        HelpDiagnosticsProgressBar.Value = Math.Clamp(run.ProgressPercent, 0, 100);
        HelpDiagnosticsProgressText.Text = run.Status == DiagnosticRunStatus.Running
            ? $"Running ({run.CompletedChecks}/{run.TotalChecks}): {run.CurrentCheckName ?? "Checking services…"} ({run.ProgressPercent}%)"
            : $"{run.OverallSummary} — {run.PassedCount} passed, {run.WarningCount} warnings, {run.FailedCount} failed, {run.SkippedCount} skipped ({run.TotalDurationMs} ms)";

        var sb = new StringBuilder();
        sb.AppendLine($"Leo Connect System Diagnostics ({run.Scope} Scope)");
        sb.AppendLine($"Run ID      : {run.RunId}");
        sb.AppendLine($"Status      : {run.Status}");
        sb.AppendLine($"Started UTC : {run.StartedAtUtc:u}");
        if (run.CompletedAtUtc.HasValue)
            sb.AppendLine($"Completed   : {run.CompletedAtUtc.Value:u} ({run.TotalDurationMs} ms)");
        sb.AppendLine($"Summary     : {run.OverallSummary}");
        sb.AppendLine(new string('-', 72));
        foreach (var c in run.Checks)
        {
            var dur = c.DurationMs.HasValue ? $"{c.DurationMs} ms" : "pending";
            sb.AppendLine($"[{c.Status.ToString().ToUpperInvariant()}] {c.Name} ({c.AffectedService}) — {dur}");
            sb.AppendLine($"  {c.Summary}");
            if (!string.IsNullOrWhiteSpace(c.Detail))
                sb.AppendLine($"  Detail: {AuditSecretRedactor.Sanitize(c.Detail)}");
            if (!string.IsNullOrWhiteSpace(c.Remediation))
                sb.AppendLine($"  Action: {c.Remediation}");
        }
        sb.AppendLine(new string('-', 72));
        sb.AppendLine(_adminVm.BuildRedactedDiagnosticsReport(GetCurrentAppVersion()));

        HelpDiagnosticsOutputBox.Text = AuditSecretRedactor.Sanitize(sb.ToString());
    }

    private void CopyHelpDiagnosticsButton_Click(object sender, RoutedEventArgs e)
    {
        var report = !string.IsNullOrWhiteSpace(HelpDiagnosticsOutputBox.Text)
            ? AuditSecretRedactor.Sanitize(HelpDiagnosticsOutputBox.Text)
            : _adminVm.BuildRedactedDiagnosticsReport(GetCurrentAppVersion());
        HelpDiagnosticsOutputBox.Text = report;
        _clipboardService.SetText(report);
        SetActivityStatus("Redacted diagnostics report copied to your clipboard.");
    }

    private async void CheckUpdatesButton_Click(object sender, RoutedEventArgs e)
    {
        var url = UpdateFeedUrlBox.Text.Trim();
        var cfg = _configStore.Load();
        cfg.UpdateManifestUrl = url;
        _configStore.Save(cfg);

        CheckUpdatesButton.IsEnabled = false;
        ApplyUpdateButton.IsEnabled = false;
        UpdateProgressBar.Value = 15;
        UpdateStatusText.Text = "Checking for updates...";
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            var service = new ReleaseUpdateService(http);
            var check = await service.CheckForUpdateAsync(url, GetCurrentAppVersion(), CancellationToken.None);
            _pendingUpdateManifest = check.UpdateAvailable ? check.Manifest : null;
            ApplyUpdateButton.IsEnabled = _pendingUpdateManifest is not null;
            UpdateProgressBar.Value = _pendingUpdateManifest is not null ? 100 : 0;
            UpdateStatusText.Text = check.UserMessage;
        }
        catch (Exception ex)
        {
            UpdateProgressBar.Value = 0;
            UpdateStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            CheckUpdatesButton.IsEnabled = true;
        }
    }

    private async void ApplyUpdateButton_Click(object sender, RoutedEventArgs e)
    {
        if (_pendingUpdateManifest is null)
            return;

        CheckUpdatesButton.IsEnabled = false;
        ApplyUpdateButton.IsEnabled = false;
        UpdateProgressBar.Value = 5;
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
            var service = new ReleaseUpdateService(http);
            var progress = new Progress<UpdateProgressInfo>(p =>
            {
                UpdateProgressBar.Value = p.PercentComplete;
                UpdateStatusText.Text = p.PlainEnglishMessage;
            });

            var targetDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var result = await service.DownloadAndApplyUpdateAsync(
                _pendingUpdateManifest,
                targetDir,
                "LeoConnect.Controller.exe",
                progress,
                CancellationToken.None);

            UpdateStatusText.Text = result.UserMessage;
            if (result.Success && result.RestartRequired)
            {
                ActivityStatusText.Text = result.UserMessage;
            }
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            CheckUpdatesButton.IsEnabled = true;
        }
    }

    private async void SettingsSignOutButton_Click(object sender, RoutedEventArgs e)
    {
        await RequestSignOutWithConfirmationAsync();
    }

    internal async Task<bool> RequestSignOutWithConfirmationAsync()
    {
        return await _adminVm.RequestSignOutWithConfirmationAsync(SignOutProgrammaticallyAsync);
    }

    internal async Task SignOutProgrammaticallyAsync()
    {
        await StopRemoteControlAsync(sendReleaseAll: true, "Signing out");
        _activeSessionId = null;
        _remoteControlActive = false;
        _hasRenderedWebRtcFrame = false;
        _lastInputDiag = null;
        _videoRenderer.ClearSession();
        await _sessionClient.SignOutAsync();
        _adminVm.NotifyAuthChanged();
        _mfaChallengeActive = false;
        TwoFactorChallengePanel.Visibility = Visibility.Collapsed;
        TwoFactorChallengeBox.Clear();
        PasswordBox.Clear();
        VisiblePasswordBox.Clear();
        ProfileDisplayNameBox.Text = string.Empty;
        ProfileActionStatusText.Text = string.Empty;
        SignInButton.IsEnabled = true;
        SettingsSignOutButton.IsEnabled = false;
        RefreshAllButton.IsEnabled = false;
        ConnectUnattendedButton.IsEnabled = false;
        UpdateSessionControlButtons(isConnected: false, DevicePermission.None);
        ResetDiagnosticsHud("Signed out");
        NavigateToSection(AdminNavSection.Overview);
        SyncChromeFromViewModel();
        SetActivityStatus(string.Empty);
    }

    private async void RefreshAllButton_Click(object sender, RoutedEventArgs e)
    {
        await _adminVm.RefreshAllAsync();
    }

    private async void OverviewConnectButton_Click(object sender, RoutedEventArgs e)
    {
        if (OverviewOnlineDevicesList.SelectedItem is not DeviceDto selected)
        {
            ActivityStatusText.Text = "Select an online device in Overview first.";
            return;
        }

        await StartRemoteSessionAsync(selected);
    }

    private void DeviceSearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_adminVm is not null)
            _adminVm.DeviceSearchText = DeviceSearchBox.Text;
    }

    private void DeviceFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_adminVm is null)
            return;
        if (DeviceStatusFilterCombo?.SelectedItem is ComboBoxItem st && st.Content is string stText)
            _adminVm.DeviceStatusFilter = stText;
        if (DeviceSortCombo?.SelectedItem is ComboBoxItem sort && sort.Content is string sortText)
            _adminVm.DeviceSortBy = sortText;
    }

    private void DevicesList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
        {
            SelectedDeviceDetailsText.Text = "Select a device to inspect identity, last-seen status, permissions, and lifecycle actions.";
            RenameDeviceBox.Text = string.Empty;
            return;
        }

        RenameDeviceBox.Text = d.DisplayName;
        var grants = _adminVm.PermissionViews.Where(p => p.DeviceId == d.Id).ToList();
        var grantSummary = grants.Count == 0
            ? "No explicit per-user grants loaded"
            : string.Join("; ", grants.Select(g => $"{g.UserEmail}: {g.PermissionSummary} (Unattended={g.AllowUnattendedAccess})"));

        SelectedDeviceDetailsText.Text =
            $"Display Name      : {d.DisplayName}\n" +
            $"Device ID         : {d.Id}\n" +
            $"Availability      : {d.Status} (Approved={d.IsApproved}, Revoked={d.IsRevoked})\n" +
            $"Public IP         : {d.ObservedPublicIp ?? "(unavailable)"}\n" +
            $"Host Consent      : {ControllerAdminViewModel.FormatPermissionsShort(d.ConsentedPermissions)}\n" +
            $"Operating System  : {d.OperatingSystem} (App v{d.AppVersion})\n" +
            $"Owner             : {d.OwnerEmail ?? "(unassigned)"}\n" +
            $"Registered UTC    : {d.RegisteredAt:u}\n" +
            $"Last Connected    : {(d.LastConnectedAt?.ToString("u") ?? "Never")}\n" +
            $"Last Disconnected : {(d.LastDisconnectedAt?.ToString("u") ?? "Never")}\n" +
            $"Last Seen UTC     : {((d.LastSeenAt ?? d.LastOnlineAt)?.ToString("u") ?? "Never")}\n" +
            $"Fingerprint       : {d.PublicKeyFingerprint}\n" +
            $"Grants            : {grantSummary}";
    }

    private async void DeviceConnectButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto selected)
        {
            ActivityStatusText.Text = "Select an authorised online device first.";
            return;
        }

        await StartRemoteSessionAsync(selected);
    }

    private async void RenameDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            await _adminVm.RenameDeviceAsync(d.Id, RenameDeviceBox.Text);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void ApproveDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            await _adminVm.ApproveDeviceAsync(d.Id);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void RejectDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            await _adminVm.RejectDeviceAsync(d.Id);
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "Device rejection cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void SuspendDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            await _adminVm.SuspendDeviceAsync(d.Id, "Suspended from Administrator Console");
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void UnsuspendDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            await _adminVm.UnsuspendDeviceAsync(d.Id);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void ToggleDeviceUnattendedButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            await _adminVm.ToggleDeviceUnattendedAsync(d.Id, !d.UnattendedAccessEnabled);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void IssueReEnrolButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            var token = await _sessionClient.IssueReEnrolTokenAsync(d.Id);
            var preview = AuditSecretRedactor.MaskTokenPreview(token.Token);
            var msg = SafeClipboardHelper.CopySecretWithRedactedStatus(_clipboardService, token.Token, "re-enrolment token", preview);
            ActivityStatusText.Text = $"{msg} Expires {token.ExpiresAt:u}.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void RevokeDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (DevicesList.SelectedItem is not DeviceDto d)
            return;

        try
        {
            await _adminVm.RevokeDeviceAsync(d.Id);
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "Device revocation cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void InviteBundleCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (InvitePermViewScreenCheck is null)
            return;
        var tag = (InviteBundleCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "StandardRemoteControl";
        var perms = tag switch
        {
            "ViewAndAudio" => DevicePermissionBundles.ViewAndAudio,
            "ViewScreen" => DevicePermission.ViewScreen,
            _ => DevicePermissionBundles.StandardRemoteControl | DevicePermission.ClipboardAccess
        };
        InvitePermViewScreenCheck.IsChecked = perms.HasFlag(DevicePermission.ViewScreen);
        InvitePermMouseCheck.IsChecked = perms.HasFlag(DevicePermission.ControlMouse);
        InvitePermKeyboardCheck.IsChecked = perms.HasFlag(DevicePermission.ControlKeyboard);
        InvitePermClipboardCheck.IsChecked = perms.HasFlag(DevicePermission.ClipboardAccess);
        InvitePermFileTransferCheck.IsChecked = perms.HasFlag(DevicePermission.FileTransfer);
        InvitePermAudioCheck.IsChecked = perms.HasFlag(DevicePermission.AudioAccess);
    }

    private async void GenerateInvitationButton_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(InviteExpiryMinutesBox.Text, out var minutes))
            minutes = 60;
        if (!int.TryParse(InviteMaxUsesBox.Text, out var maxUses))
            maxUses = 1;

        var limitTag = (InviteLimitModeCombo?.SelectedItem as ComboBoxItem)?.Tag as string ?? "TotalConnections";
        var limitMode = string.Equals(limitTag, "SimultaneousUsers", StringComparison.OrdinalIgnoreCase)
            ? InvitationLimitMode.SimultaneousUsers
            : InvitationLimitMode.TotalConnections;
        var isReusable = InviteReusableCheck?.IsChecked == true || maxUses > 1;

        var perms = DevicePermission.None;
        if (InvitePermViewScreenCheck.IsChecked == true) perms |= DevicePermission.ViewScreen;
        if (InvitePermMouseCheck.IsChecked == true) perms |= DevicePermission.ControlMouse;
        if (InvitePermKeyboardCheck.IsChecked == true) perms |= DevicePermission.ControlKeyboard;
        if (InvitePermClipboardCheck.IsChecked == true) perms |= DevicePermission.ClipboardAccess;
        if (InvitePermFileTransferCheck.IsChecked == true) perms |= DevicePermission.FileTransfer;
        if (InvitePermAudioCheck.IsChecked == true) perms |= DevicePermission.AudioAccess;
        if (perms == DevicePermission.None)
            perms = DevicePermission.ViewScreen;

        try
        {
            await _adminVm.CreateInvitationAsync(
                InviteDeviceNameBox.Text,
                perms,
                minutes,
                InviteUnattendedCheck.IsChecked == true,
                InviteAutoApproveCheck.IsChecked == true,
                maxUses: Math.Clamp(maxUses, 1, 500),
                limitMode: limitMode,
                isReusable: isReusable);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void CopyInvitationCodeButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _adminVm.CopyLatestInvitationCode();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void CopyInvitationLinkButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _adminVm.CopyLatestInvitationLink();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void SaveInvitationZipButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var save = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Save Ready-to-Send Host Setup ZIP",
                FileName = "LeoConnect-Host-Setup.zip",
                Filter = "ZIP Archive (*.zip)|*.zip"
            };
            if (save.ShowDialog(this) != true)
                return;

            SaveInvitationZipButton.IsEnabled = false;
            ActivityStatusText.Text = "Building invitation-bound LeoConnect-Host-Setup.zip...";
            var bytes = await _adminVm.DownloadLatestInvitationPackageZipAsync();
            await File.WriteAllBytesAsync(save.FileName, bytes);
            ActivityStatusText.Text = $"Saved ready-to-send Host setup ZIP to {Path.GetFileName(save.FileName)} (includes host-invitation.rdinvite).";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            SaveInvitationZipButton.IsEnabled = true;
        }
    }

    private async void SaveInvitationHandoffButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var save = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Save Host Invitation File (.rdinvite)",
                FileName = "host-invitation.rdinvite",
                Filter = "RemoteDesktop Invitation (*.rdinvite)|*.rdinvite"
            };
            if (save.ShowDialog(this) != true)
                return;

            SaveInvitationHandoffButton.IsEnabled = false;
            var bytes = await _adminVm.DownloadLatestInvitationHandoffFileAsync();
            await File.WriteAllBytesAsync(save.FileName, bytes);
            ActivityStatusText.Text = $"Saved invitation file to {Path.GetFileName(save.FileName)}. Place it next to LeoConnect.Host.Installer.exe or choose it in the Host installer.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            SaveInvitationHandoffButton.IsEnabled = true;
        }
    }

    private void InvitationFilterCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_adminVm is not null && InvitationFilterCombo?.SelectedItem is ComboBoxItem item && item.Content is string text)
            _adminVm.InvitationStatusFilter = text;
    }

    private async void RevokeInvitationButton_Click(object sender, RoutedEventArgs e)
    {
        if (InvitationsList.SelectedItem is not InvitationViewItem inv)
            return;

        try
        {
            await _adminVm.RevokeInvitationAsync(inv.Id);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void OverviewRevokeInviteButton_Click(object sender, RoutedEventArgs e)
    {
        if (OverviewInvitationsList.SelectedItem is not InvitationViewItem inv)
            return;

        try
        {
            await _adminVm.RevokeInvitationAsync(inv.Id);
            SetActivityStatus($"Revoked invitation for '{inv.TargetDeviceName}'.");
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(AuditSecretRedactor.Sanitize(ex.Message));
        }
    }

    private async void ApprovePendingQueueButton_Click(object sender, RoutedEventArgs e)
    {
        if (PendingDevicesQueueList.SelectedItem is not DeviceDto pending)
            return;

        try
        {
            await _adminVm.ApproveDeviceAsync(pending.Id);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void RejectPendingQueueButton_Click(object sender, RoutedEventArgs e)
    {
        if (PendingDevicesQueueList.SelectedItem is not DeviceDto pending)
            return;

        try
        {
            await _adminVm.RejectDeviceAsync(pending.Id);
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "Device rejection cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void SessionFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_adminVm is not null && SessionFilterCombo?.SelectedItem is ComboBoxItem item && item.Content is string text)
            _adminVm.SessionFilter = text;
    }

    private void SessionSearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_adminVm is not null)
            _adminVm.SessionSearchText = SessionSearchBox.Text;
    }

    private void SessionsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SessionsList.SelectedItem is not SessionViewItem s)
        {
            SelectedSessionDetailsText.Text = "Select a session to inspect endpoints, permissions, media state, or terminate it.";
            return;
        }

        SelectedSessionDetailsText.Text =
            $"Session ID       : {s.Id}\n" +
            $"State            : {s.State} (Active={s.IsActive})\n" +
            $"Host Device      : {s.HostDeviceName} ({s.HostDeviceId})\n" +
            $"Controller User  : {s.ControllerUserEmail} ({s.ControllerUserId})\n" +
            $"Controller Box   : {s.ControllerDeviceName} ({s.ControllerDeviceId})\n" +
            $"Media / Policy   : {s.MediaPathSummary}\n" +
            $"Permissions      : {s.GrantedPermissionsSummary}\n" +
            $"Unattended Req   : {s.RequestUnattended}\n" +
            $"Created UTC      : {s.CreatedAt:u}\n" +
            $"Connected UTC    : {(s.ConnectedAt?.ToString("u") ?? "—")}\n" +
            $"Ended UTC        : {(s.EndedAt?.ToString("u") ?? "—")}\n" +
            $"End Reason       : {s.EndReason ?? "—"}";
    }

    private async void TerminateSelectedSessionButton_Click(object sender, RoutedEventArgs e)
    {
        if (SessionsList.SelectedItem is not SessionViewItem s)
            return;

        try
        {
            if (_activeSessionId == s.Id)
                await StopRemoteControlAsync(sendReleaseAll: true, "Session terminated from Sessions console");
            await _adminVm.TerminateSessionAsync(s, "Terminated from Controller Administration Console");
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "Session termination cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void OpenActiveViewportButton_Click(object sender, RoutedEventArgs e)
    {
        NavigateToSection(AdminNavSection.RemoteDesktop);
    }

    private void UserSearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_adminVm is not null)
            _adminVm.UserSearchText = UserSearchBox.Text;
    }

    private void UserFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_adminVm is not null && UserRoleFilterCombo?.SelectedItem is ComboBoxItem item && item.Content is string text)
            _adminVm.UserRoleFilter = text;
    }

    private async void UsersList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (UsersList.SelectedItem is not UserDto u)
        {
            SelectedUserDetailsText.Text = "Select a Controller account row to view full details, registered Hosts, and credit history.";
            _adminVm.SelectedAccountHosts.Clear();
            _adminVm.SelectedAccountCreditHistory.Clear();
            return;
        }

        SelectedUserDetailsText.Text =
            $"Email          : {u.Email}\n" +
            $"Username       : {u.Username ?? "—"} ({u.DisplayName})\n" +
            $"Role           : {u.Role} | Host Credits: {u.HostCreditBalance}\n" +
            $"Activated UTC  : {(u.ActivatedAt ?? u.CreatedAt):u}\n" +
            $"Email Verified : {u.EmailVerified} ({u.EmailVerifiedAt?.ToString("u") ?? "pending"})\n" +
            $"Security / 2FA : App 2FA={u.MfaEnabled} | Email 2FA={u.EmailTwoFactorEnabled}\n" +
            $"Account Status : {(u.IsDisabled ? "Disabled" : "Active")} | Lockout={(u.LockoutEnd?.ToString("u") ?? "None")}";

        try
        {
            var detail = await _adminVm.LoadControllerAccountDetailsAsync(u.Id);
            var acct = detail.Account;
            SelectedUserDetailsText.Text =
                $"Email          : {acct.Email}\n" +
                $"Username       : {acct.Username ?? "—"} ({acct.DisplayName})\n" +
                $"Role           : {acct.Role} | Host Credits: {acct.HostCreditBalance} | Quota: {acct.MaxHostQuota}\n" +
                $"Activated UTC  : {(acct.ActivatedAt ?? acct.CreatedAt):u} (Key: {detail.ActivatedViaKeyPreview ?? "Direct"})\n" +
                $"Email Verified : {acct.EmailVerified} ({acct.EmailVerifiedAt?.ToString("u") ?? "pending"})\n" +
                $"Security / 2FA : App 2FA={acct.MfaEnabled} | Email 2FA={acct.EmailTwoFactorEnabled}\n" +
                $"Account Status : {(acct.IsDisabled ? "Disabled" : "Active")} | Lockout={(acct.LockoutEnd?.ToString("u") ?? "None")}\n" +
                $"Registered Hosts: {detail.Hosts.Count}";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void CreateUserButton_Click(object sender, RoutedEventArgs e)
    {
        var role = (NewUserRoleCombo.SelectedItem as ComboBoxItem)?.Content as string ?? AppRoles.Controller;
        try
        {
            await _adminVm.CreateUserAsync(NewUserEmailBox.Text.Trim(), NewUserDisplayNameBox.Text.Trim(), role, NewUserPasswordBox.Password);
            NewUserEmailBox.Clear();
            NewUserDisplayNameBox.Clear();
            NewUserPasswordBox.Clear();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void UpdateUserRoleButton_Click(object sender, RoutedEventArgs e)
    {
        if (UsersList.SelectedItem is not UserDto u)
            return;
        var role = (EditUserRoleCombo.SelectedItem as ComboBoxItem)?.Content as string ?? AppRoles.Controller;
        try
        {
            await _adminVm.ChangeUserRoleAsync(u.Id, role);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void ToggleUserDisableButton_Click(object sender, RoutedEventArgs e)
    {
        if (UsersList.SelectedItem is not UserDto u)
            return;

        try
        {
            await _adminVm.SetUserDisabledAsync(u.Id, !u.IsDisabled);
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "User status update cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void UnlockUserButton_Click(object sender, RoutedEventArgs e)
    {
        if (UsersList.SelectedItem is not UserDto u)
            return;

        try
        {
            await _adminVm.UnlockUserAsync(u.Id);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void UpdateUserQuotaButton_Click(object sender, RoutedEventArgs e)
    {
        if (UsersList.SelectedItem is not UserDto u)
            return;
        if (!int.TryParse(EditUserQuotaBox.Text, out var quota) || quota < 0)
        {
            ActivityStatusText.Text = "Enter a valid non-negative integer quota.";
            return;
        }
        try
        {
            await _adminVm.UpdateUserQuotaAsync(u.Id, quota);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void CreateActivationKeyButton_Click(object sender, RoutedEventArgs e)
    {
        var role = (ActivationKeyRoleCombo.SelectedItem as ComboBoxItem)?.Content as string ?? AppRoles.Controller;
        if (!int.TryParse(ActivationKeyHoursBox.Text, out var hours)) hours = 24;
        if (!int.TryParse(ActivationKeyMaxUsesBox.Text, out var maxUses)) maxUses = 1;
        if (!int.TryParse(ActivationKeyInitialCreditsBox?.Text, out var initialCredits) || initialCredits < 0) initialCredits = 5;
        try
        {
            await _adminVm.CreateActivationKeyAsync(role, ActivationKeyNoteBox.Text, hours, maxUses, null, initialCredits);
            ActivationKeyNoteBox.Clear();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void CopyActivationKeyButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_adminVm.LatestActivationKey))
        {
            ActivityStatusText.Text = "Issue an activation key first.";
            return;
        }
        ActivityStatusText.Text = SafeClipboardHelper.CopySecretWithRedactedStatus(
            _clipboardService,
            _adminVm.LatestActivationKey,
            "activation key",
            "ACT_****");
    }

    private async void RevokeActivationKeyButton_Click(object sender, RoutedEventArgs e)
    {
        if (ActivationKeysList.SelectedItem is not ActivationKeySummaryDto key)
            return;
        try
        {
            await _adminVm.RevokeActivationKeyAsync(key.Id);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void RefreshNetworkButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await _adminVm.RefreshNetworkDiagnosticsAsync();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void PurgeNetworkHistoryButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await _adminVm.PurgeNetworkHistoryAsync();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void NetworkSearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_adminVm is not null)
            _adminVm.NetworkSearchText = NetworkSearchBox.Text;
    }

    private void PermissionsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (PermissionsList.SelectedItem is not PermissionViewItem p)
            return;

        PermissionUserCombo.SelectedItem = _adminVm.AllUsers.FirstOrDefault(u => u.Id == p.UserId);
        PermissionDeviceCombo.SelectedItem = _adminVm.AllDevices.FirstOrDefault(d => d.Id == p.DeviceId);
        ApplyPermissionCheckboxes(p.Permissions);
        PermUnattendedCheck.IsChecked = p.AllowUnattendedAccess;
    }

    private void ApplyPermissionCheckboxes(DevicePermission perms)
    {
        PermViewScreenCheck.IsChecked = perms.HasFlag(DevicePermission.ViewScreen);
        PermControlMouseCheck.IsChecked = perms.HasFlag(DevicePermission.ControlMouse);
        PermControlKeyboardCheck.IsChecked = perms.HasFlag(DevicePermission.ControlKeyboard);
        PermClipboardAccessCheck.IsChecked = perms.HasFlag(DevicePermission.ClipboardAccess);
        PermFileTransferCheck.IsChecked = perms.HasFlag(DevicePermission.FileTransfer);
        PermAudioAccessCheck.IsChecked = perms.HasFlag(DevicePermission.AudioAccess);
        PermDeviceManageCheck.IsChecked = perms.HasFlag(DevicePermission.DeviceManage);
        PermSessionManageCheck.IsChecked = perms.HasFlag(DevicePermission.SessionManage);
    }

    private void BundleStandardButton_Click(object sender, RoutedEventArgs e) =>
        ApplyPermissionCheckboxes(DevicePermissionBundles.StandardRemoteControl);

    private void BundleViewAudioButton_Click(object sender, RoutedEventArgs e) =>
        ApplyPermissionCheckboxes(DevicePermissionBundles.ViewAndAudio);

    private void BundleViewOnlyButton_Click(object sender, RoutedEventArgs e) =>
        ApplyPermissionCheckboxes(DevicePermission.ViewScreen);

    private async void SavePermissionButton_Click(object sender, RoutedEventArgs e)
    {
        if (PermissionUserCombo.SelectedItem is not UserDto user || PermissionDeviceCombo.SelectedItem is not DeviceDto device)
        {
            ActivityStatusText.Text = "Select both a User and a Device before saving permissions.";
            return;
        }

        var perms = DevicePermission.None;
        if (PermViewScreenCheck.IsChecked == true) perms |= DevicePermission.ViewScreen;
        if (PermControlMouseCheck.IsChecked == true) perms |= DevicePermission.ControlMouse;
        if (PermControlKeyboardCheck.IsChecked == true) perms |= DevicePermission.ControlKeyboard;
        if (PermClipboardAccessCheck.IsChecked == true) perms |= DevicePermission.ClipboardAccess;
        if (PermFileTransferCheck.IsChecked == true) perms |= DevicePermission.FileTransfer;
        if (PermAudioAccessCheck.IsChecked == true) perms |= DevicePermission.AudioAccess;
        if (PermDeviceManageCheck.IsChecked == true) perms |= DevicePermission.DeviceManage;
        if (PermSessionManageCheck.IsChecked == true) perms |= DevicePermission.SessionManage;

        try
        {
            await _adminVm.SavePermissionAsync(user.Id, device.Id, perms, PermUnattendedCheck.IsChecked == true);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void AuditSearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_adminVm is not null)
            _adminVm.AuditSearchText = AuditSearchBox.Text;
    }

    private void AuditFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_adminVm is not null && AuditCategoryCombo?.SelectedItem is ComboBoxItem item && item.Content is string text)
            _adminVm.AuditCategoryFilter = text;
    }

    private async void RefreshAuditButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await _adminVm.RefreshAuditAsync();
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private void AuditList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (AuditList.SelectedItem is not AuditTimelineEntry entry)
            return;

        SelectedAuditDetailsText.Text =
            $"Timestamp (UTC) : {entry.OccurredAt:u} | Source: {entry.SourceKind} | Category: {entry.Category}\n" +
            $"Event Type      : {entry.EventType} | Actor: {entry.Actor}\n" +
            $"Device / Sess   : Device={entry.TargetDeviceId?.ToString() ?? "—"} | Session={entry.SessionId?.ToString() ?? "—"}\n" +
            $"Summary         : {AuditSecretRedactor.Sanitize(entry.Summary)}";
    }

    private async void TestConnectivityButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var diag = await _sessionClient.CheckBackendConnectivityAsync(BackendUrlBox.Text.Trim());
            ConnectivityResultText.Text = $"[{diag.Category}] Reachable={diag.Reachable}, TLS={diag.UsesTls} — {diag.Message}";
        }
        catch (Exception ex)
        {
            ConnectivityResultText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void StepUpAuthTestButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await _adminVm.EnsureStepUpVerifiedAsync("Verify Controller Identity", "Confirm your password to unlock sensitive administrative actions.");
            SyncChromeFromViewModel();
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "Step-up verification cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
    }

    private async void ApproveControllerButton_Click(object sender, RoutedEventArgs e)
    {
        if (ControllerDevicesList.SelectedItem is not ControllerDeviceDto ctrl)
            return;

        try
        {
            await _adminVm.ApproveControllerDeviceAsync(ctrl.Id);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void RevokeControllerButton_Click(object sender, RoutedEventArgs e)
    {
        if (ControllerDevicesList.SelectedItem is not ControllerDeviceDto ctrl)
            return;

        try
        {
            await _adminVm.RevokeControllerDeviceAsync(ctrl.Id);
        }
        catch (OperationCanceledException)
        {
            ActivityStatusText.Text = "Controller revocation cancelled.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void ConnectUnattendedButton_Click(object sender, RoutedEventArgs e)
    {
        var selected = DevicesList.SelectedItem as DeviceDto ?? OverviewOnlineDevicesList.SelectedItem as DeviceDto;
        if (selected is null)
        {
            ActivityStatusText.Text = "Select an authorised online device from Devices or Overview first.";
            return;
        }

        await StartRemoteSessionAsync(selected);
    }

    private async Task StartRemoteSessionAsync(DeviceDto selected)
    {
        try
        {
            _activeHostDisplayName = selected.DisplayName;
            NavigateToSection(AdminNavSection.RemoteDesktop);
            _hasRenderedWebRtcFrame = false;
            _videoRenderer.ClearSession();
            UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.Connecting, _activeHostDisplayName));
            ResetDiagnosticsHud("Authorising session...");

            var (session, detail) = await _sessionClient.ConnectToDeviceAsync(selected, unattended: selected.UnattendedAccessEnabled);
            _activeSessionId = session.Id;
            _remoteControlActive = false;
            _remoteAudioEnabled = _sessionClient.ActiveSessionPermissions.HasFlag(DevicePermission.AudioAccess);
            _lastInputDiag = null;
            _videoRenderer.BeginSession(session.Id);
            UpdateSessionControlButtons(isConnected: true, _sessionClient.ActiveSessionPermissions);
            UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.WaitingForOtherComputer, _activeHostDisplayName));
            ActivityStatusText.Text = detail;

            await _sessionClient.StartWebRtcMediaSessionAsync(session.Id);
        }
        catch (Exception ex)
        {
            var friendly = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
            ActivityStatusText.Text = friendly;
            UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.ConnectionFailed, _activeHostDisplayName, friendly));
            UpdateSessionControlButtons(isConnected: false, DevicePermission.None);
            ResetDiagnosticsHud("WebRTC startup failed");
        }
    }

    private void UpdateFriendlyConnectionBanner(FriendlyConnectionStatus status)
    {
        ConnectionStatusHeadlineText.Text = status.Headline;
        ConnectionStatusDetailText.Text = status.Detail;
    }

    private void UpdateDiagnosticsHud(ControllerMediaDiagnosticsSnapshot snapshot)
    {
        if (_sessionClient.ActiveSessionId is not Guid activeId || snapshot.SessionId != activeId || snapshot.SessionId != _activeSessionId)
            return;

        if (!_sessionClient.IsRecovering)
        {
            UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromMediaDiagnostics(snapshot, _activeHostDisplayName));
        }

        var verifiedLabel = snapshot.EndToEndMediaVerified ? "Verified (Rendered)" : "Awaiting Rendered Frame";
        HudHeaderText.Text = $"WebRTC {snapshot.ConnectionState} | End-to-End Media: {verifiedLabel}";

        var isAdmin = _adminVm.IsAdmin;
        var candDisplay = ControllerAdminViewModel.FormatTransportCandidateSummary(snapshot, includeRelayAddress: isAdmin);
        HudTransportText.Text = $"Connection Mode: {candDisplay} | Policy: {snapshot.IcePolicy}";

        var resText = snapshot.VideoWidth > 0 && snapshot.VideoHeight > 0
            ? $"{snapshot.VideoWidth}x{snapshot.VideoHeight}"
            : "Unmeasured";
        if (snapshot.VideoWidth > 0 && snapshot.VideoHeight > 0)
        {
            _remoteVideoWidth = snapshot.VideoWidth;
            _remoteVideoHeight = snapshot.VideoHeight;
        }
        HudVideoText.Text =
            $"Resolution: {resText} | Dec FPS: {snapshot.DecodedFps:F1} | Rend FPS: {snapshot.RenderedFps:F1} | Bitrate: {snapshot.EstimatedBitrateKbps:F1} kbps";

        var decodeMsText = snapshot.DecodeProcessingMs is double ms ? $"{ms:F1} ms" : "Unmeasured";
        var latencyText = snapshot.EndToEndLatencyMs is double e2e ? $"{e2e:F1} ms" : "Unmeasured (no synced clock)";
        var lossText = snapshot.MeasuredPacketLossPercent is double loss ? $"{loss:F1}%" : "Unavailable";
        HudFrameCountersText.Text =
            $"Frames (Recv/Dec/Rend/LocalDrops): {snapshot.RtpFramesReceived} / {snapshot.FramesDecoded} / {snapshot.FramesRendered} / {snapshot.FramesDropped} | Decode: {decodeMsText} | Net Loss: {lossText} | E2E: {latencyText}";

        var targetProfile = snapshot.ConfiguredTargetWidth is int tw && snapshot.ConfiguredTargetHeight is int th
            ? $"Configured Target {tw}x{th}@{snapshot.ConfiguredTargetFps ?? 15}fps ({snapshot.ConfiguredTargetBitrateKbps ?? 0} kbps, Q{snapshot.QuantizerIndex ?? 0})"
            : "Adaptive Target: Unreported";
        var rttText = snapshot.MeasuredRttMs is double rtt ? $"{rtt:F1} ms" : "Unavailable";
        var reasonText = string.IsNullOrWhiteSpace(snapshot.AdaptationReason) ? "Initial" : snapshot.AdaptationReason;
        HudAdaptationText.Text =
            $"{targetProfile} | Measured RTT: {rttText} | Restarts/Reconnects: {snapshot.IceRestartCount}/{snapshot.ReconnectAttemptCount} | {reasonText}";

        var deskState = _lastInputDiag is { } d
            ? (d.InputDesktopAccessible && !d.IsSessionLocked ? $"Ready (Inj={d.InjectedEvents}, Rej={d.RejectedEvents})" : $"Blocked ({d.LastError ?? d.Status})")
            : "Unchecked";
        HudAudioControlText.Text =
            $"Audio ({snapshot.AudioCodecName}): {snapshot.AudioStatus} (Recv={snapshot.AudioFramesReceived}/Play={snapshot.AudioFramesPlayed}/Lost={snapshot.AudioPacketsLost}) | Control: {(_remoteControlActive ? "ACTIVE" : "Stopped")} | Desktop Input: {deskState}";

        var safeLastError = string.IsNullOrWhiteSpace(snapshot.LastError)
            ? null
            : (isAdmin ? snapshot.LastError : AuditSecretRedactor.RedactIpAddresses(AuditSecretRedactor.Sanitize(snapshot.LastError)));
        PreviewMetaText.Text = string.IsNullOrWhiteSpace(safeLastError)
            ? $"WebRTC VP8/Opus | {resText} | Rendered {snapshot.FramesRendered} frames | Path: {candDisplay}"
            : $"WebRTC Warning: {safeLastError}";
        RefreshPermissionAudioStatusBar(snapshot.AudioStatus);
    }

    private void ResetDiagnosticsHud(string status)
    {
        HudHeaderText.Text = $"WebRTC Diagnostics HUD — {status}";
        HudTransportText.Text = "ICE Candidate: Unknown (not connected) | Policy: —";
        HudVideoText.Text = "Resolution: — | Dec FPS: 0.0 | Rend FPS: 0.0 | Bitrate: 0 kbps";
        HudFrameCountersText.Text = "Frames (Recv/Dec/Rend/Drop): 0 / 0 / 0 / 0 | Decode: Unmeasured | E2E Latency: Unmeasured";
        HudAdaptationText.Text = "Adaptive Target: Unavailable | Measured RTT: Unavailable | Loss: Unavailable | Restarts/Reconnects: 0/0";
        HudAudioControlText.Text = "Audio (Opus): Disabled (0/0) | Control: Off | Desktop Input: Unchecked";
        RefreshPermissionAudioStatusBar(status);
    }

    private async void IceRestartButton_Click(object sender, RoutedEventArgs e)
    {
        if (_activeSessionId is not Guid sid)
            return;

        try
        {
            IceRestartButton.IsEnabled = false;
            CancelReconnectButton.Visibility = Visibility.Visible;
            CancelReconnectButton.IsEnabled = true;
            UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.Reconnecting, _activeHostDisplayName));
            ActivityStatusText.Text = "Reconnecting cleanly...";
            var recovered = await _sessionClient.RetryReconnectNowAsync();
            ActivityStatusText.Text = recovered
                ? "Reconnect signal sent."
                : "Reconnect stopped or session ended.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
        finally
        {
            if (!_isClosing && _activeSessionId == sid)
                IceRestartButton.IsEnabled = true;
        }
    }

    private void CancelReconnectButton_Click(object sender, RoutedEventArgs e)
    {
        _sessionClient.CancelReconnect();
        CancelReconnectButton.Visibility = Visibility.Collapsed;
        ActivityStatusText.Text = "Automatic reconnection cancelled.";
    }

    private void ToggleHudButton_Click(object sender, RoutedEventArgs e)
    {
        _hudVisible = !_hudVisible;
        DiagnosticsHudPanel.Visibility = _hudVisible ? Visibility.Visible : Visibility.Collapsed;
        ToggleHudButton.Content = _hudVisible ? "Advanced Diagnostics: On" : "Advanced Diagnostics: Off";
    }

    private async void DisconnectSessionButton_Click(object sender, RoutedEventArgs e)
    {
        if (_activeSessionId is not Guid sid)
            return;

        try
        {
            await StopRemoteControlAsync(sendReleaseAll: true, "Session disconnecting");
            _activeSessionId = null;
            _hasRenderedWebRtcFrame = false;
            _lastInputDiag = null;
            _videoRenderer.ClearSession();
            UpdateSessionControlButtons(isConnected: false, DevicePermission.None);
            await _sessionClient.TerminateSessionAsync(sid);
            UpdateFriendlyConnectionBanner(ConnectionStatusTranslator.FromPhase(FriendlyConnectionState.Idle));
            ResetDiagnosticsHud("Disconnected");
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async void ToggleControlButton_Click(object sender, RoutedEventArgs e)
    {
        if (_activeSessionId is not Guid sid)
            return;

        if (_remoteControlActive)
        {
            await StopRemoteControlAsync(sendReleaseAll: true, "Stopped by Controller toggle");
            return;
        }

        var perms = _sessionClient.ActiveSessionPermissions;
        if (!perms.HasFlag(DevicePermission.ControlMouse) && !perms.HasFlag(DevicePermission.ControlKeyboard))
        {
            ActivityStatusText.Text = "Remote control unavailable: ControlMouse / ControlKeyboard permission not granted.";
            return;
        }

        _remoteControlActive = true;
        UpdateSessionControlButtons(isConnected: true, perms);
        ViewportBorder.Focus();
        try
        {
            await _sessionClient.ReportRemoteControlStateAsync(sid, controlActive: true, _remoteAudioEnabled);
            ActivityStatusText.Text = "Remote control ACTIVE. Press Ctrl+Alt+Pause or click STOP CONTROL to release.";
        }
        catch (Exception ex)
        {
            _remoteControlActive = false;
            UpdateSessionControlButtons(isConnected: true, perms);
            ActivityStatusText.Text = $"Failed starting remote control: {AuditSecretRedactor.Sanitize(ex.Message)}";
        }
    }

    private async void StopControlNowButton_Click(object sender, RoutedEventArgs e) =>
        await StopRemoteControlAsync(sendReleaseAll: true, "Immediate STOP CONTROL activated");

    private async void ToggleAudioButton_Click(object sender, RoutedEventArgs e)
    {
        if (_activeSessionId is not Guid sid)
            return;

        var perms = _sessionClient.ActiveSessionPermissions;
        if (!perms.HasFlag(DevicePermission.AudioAccess))
        {
            ActivityStatusText.Text = "Remote audio unavailable: AudioAccess permission not granted.";
            return;
        }

        var next = !_remoteAudioEnabled;
        _remoteAudioEnabled = next;
        UpdateSessionControlButtons(isConnected: true, perms);
        try
        {
            await _sessionClient.SetRemoteAudioEnabledAsync(sid, next, _remoteControlActive);
            ActivityStatusText.Text = next ? "Remote system audio enabled." : "Remote system audio muted.";
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
        }
    }

    private async Task StopRemoteControlAsync(bool sendReleaseAll, string reason)
    {
        var wasActive = _remoteControlActive;
        _remoteControlActive = false;
        UpdateSessionControlButtons(_activeSessionId is not null, _sessionClient.ActiveSessionPermissions);

        if (_activeSessionId is not Guid sid)
            return;

        if (wasActive && sendReleaseAll)
        {
            try
            {
                await _sessionClient.SendRemoteInputAsync(new RemoteInputEventDto(
                    sid,
                    _sessionClient.AllocateNextInputSequence(),
                    RemoteInputEventKind.ReleaseAll,
                    SentAtUtc: DateTimeOffset.UtcNow));
            }
            catch
            {
                // Best-effort ReleaseAll when disconnecting/losing focus.
            }
        }

        if (wasActive)
        {
            try
            {
                await _sessionClient.ReportRemoteControlStateAsync(sid, controlActive: false, _remoteAudioEnabled);
            }
            catch
            {
                // Ignore best-effort state report errors on teardown.
            }
            ActivityStatusText.Text = $"Remote control released ({reason}).";
        }
    }

    private void UpdateSessionControlButtons(bool isConnected, DevicePermission perms)
    {
        DisconnectSessionButton.IsEnabled = isConnected;
        IceRestartButton.IsEnabled = isConnected;

        var canControl = isConnected && (perms.HasFlag(DevicePermission.ControlMouse) || perms.HasFlag(DevicePermission.ControlKeyboard));
        var canAudio = isConnected && perms.HasFlag(DevicePermission.AudioAccess);

        ToggleControlButton.IsEnabled = canControl;
        ToggleControlButton.Content = _remoteControlActive ? "Stop Control" : "Start Control";
        StopControlNowButton.IsEnabled = _remoteControlActive;
        ToggleAudioButton.IsEnabled = canAudio;
        ToggleAudioButton.Content = !canAudio ? "Audio: Blocked" : (_remoteAudioEnabled ? "Audio: On" : "Audio: Off");
        RemoteControlWarningBanner.Visibility = _remoteControlActive ? Visibility.Visible : Visibility.Collapsed;

        RefreshPermissionAudioStatusBar();
    }

    private void RefreshPermissionAudioStatusBar(string? audioStateOverride = null)
    {
        var perms = _sessionClient.ActiveSessionPermissions;
        var audioText = !perms.HasFlag(DevicePermission.AudioAccess)
            ? "Denied (No AudioAccess)"
            : audioStateOverride ?? (_remoteAudioEnabled ? "Enabled" : "Muted");
        var ctrlText = _remoteControlActive
            ? "ACTIVE (Mouse/Keys forwarded)"
            : (perms.HasFlag(DevicePermission.ControlMouse) || perms.HasFlag(DevicePermission.ControlKeyboard) ? "Ready (Stopped)" : "Denied");

        PermissionAudioStateText.Text =
            $"Permissions: {(perms == DevicePermission.None ? "None" : perms)} | Control: {ctrlText} | System Audio: {audioText}";
    }

    private void ViewportBorder_LostKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
    {
        if (_remoteControlActive)
            _ = StopRemoteControlAsync(sendReleaseAll: true, "Viewport lost keyboard focus");
    }

    private async void ViewportBorder_MouseMove(object sender, System.Windows.Input.MouseEventArgs e)
    {
        if (!_remoteControlActive || _activeSessionId is not Guid sid || !_sessionClient.ActiveSessionPermissions.HasFlag(DevicePermission.ControlMouse))
            return;

        var now = Environment.TickCount64;
        if (now - _lastMouseMoveSentTicks < 16)
            return;
        _lastMouseMoveSentTicks = now;

        var pos = e.GetPosition(ViewportBorder);
        var mapped = MapViewportToNormalized(pos);
        if (!mapped.IsInsideVideoArea)
            return;

        await DispatchInputSafeAsync(new RemoteInputEventDto(
            sid,
            _sessionClient.AllocateNextInputSequence(),
            RemoteInputEventKind.MouseMoveAbsolute,
            NormalizedX: mapped.NormalizedX,
            NormalizedY: mapped.NormalizedY,
            Modifiers: ReadCurrentModifiers(),
            SentAtUtc: DateTimeOffset.UtcNow));
    }

    private async void ViewportBorder_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (!_remoteControlActive || _activeSessionId is not Guid sid || !_sessionClient.ActiveSessionPermissions.HasFlag(DevicePermission.ControlMouse))
            return;

        ViewportBorder.Focus();
        var btn = MapWpfMouseButton(e.ChangedButton);
        if (btn == RemoteMouseButton.None)
            return;

        var mapped = MapViewportToNormalized(e.GetPosition(ViewportBorder));
        e.Handled = true;
        await DispatchInputSafeAsync(new RemoteInputEventDto(
            sid,
            _sessionClient.AllocateNextInputSequence(),
            RemoteInputEventKind.MouseButtonDown,
            NormalizedX: mapped.NormalizedX,
            NormalizedY: mapped.NormalizedY,
            MouseButton: btn,
            Modifiers: ReadCurrentModifiers(),
            SentAtUtc: DateTimeOffset.UtcNow));
    }

    private async void ViewportBorder_MouseUp(object sender, MouseButtonEventArgs e)
    {
        if (!_remoteControlActive || _activeSessionId is not Guid sid || !_sessionClient.ActiveSessionPermissions.HasFlag(DevicePermission.ControlMouse))
            return;

        var btn = MapWpfMouseButton(e.ChangedButton);
        if (btn == RemoteMouseButton.None)
            return;

        var mapped = MapViewportToNormalized(e.GetPosition(ViewportBorder));
        e.Handled = true;
        await DispatchInputSafeAsync(new RemoteInputEventDto(
            sid,
            _sessionClient.AllocateNextInputSequence(),
            RemoteInputEventKind.MouseButtonUp,
            NormalizedX: mapped.NormalizedX,
            NormalizedY: mapped.NormalizedY,
            MouseButton: btn,
            Modifiers: ReadCurrentModifiers(),
            SentAtUtc: DateTimeOffset.UtcNow));
    }

    private async void ViewportBorder_MouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (!_remoteControlActive || _activeSessionId is not Guid sid || !_sessionClient.ActiveSessionPermissions.HasFlag(DevicePermission.ControlMouse))
            return;

        e.Handled = true;
        await DispatchInputSafeAsync(new RemoteInputEventDto(
            sid,
            _sessionClient.AllocateNextInputSequence(),
            RemoteInputEventKind.MouseWheel,
            WheelDelta: e.Delta,
            Modifiers: ReadCurrentModifiers(),
            SentAtUtc: DateTimeOffset.UtcNow));
    }

    private async void ViewportBorder_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (!_remoteControlActive || _activeSessionId is not Guid sid || !_sessionClient.ActiveSessionPermissions.HasFlag(DevicePermission.ControlKeyboard))
            return;

        var actualKey = e.Key == Key.System ? e.SystemKey : e.Key;
        if (actualKey == Key.Pause
            && Keyboard.Modifiers.HasFlag(ModifierKeys.Control)
            && Keyboard.Modifiers.HasFlag(ModifierKeys.Alt))
        {
            e.Handled = true;
            await StopRemoteControlAsync(sendReleaseAll: true, "Escape hotkey Ctrl+Alt+Pause");
            return;
        }

        var vk = (ushort)Math.Clamp(KeyInterop.VirtualKeyFromKey(actualKey), 0, 0xFE);
        if (vk == 0)
            return;

        e.Handled = true;
        await DispatchInputSafeAsync(new RemoteInputEventDto(
            sid,
            _sessionClient.AllocateNextInputSequence(),
            RemoteInputEventKind.KeyDown,
            VirtualKeyCode: vk,
            Modifiers: ReadCurrentModifiers(),
            SentAtUtc: DateTimeOffset.UtcNow));
    }

    private async void ViewportBorder_PreviewKeyUp(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (!_remoteControlActive || _activeSessionId is not Guid sid || !_sessionClient.ActiveSessionPermissions.HasFlag(DevicePermission.ControlKeyboard))
            return;

        var actualKey = e.Key == Key.System ? e.SystemKey : e.Key;
        var vk = (ushort)Math.Clamp(KeyInterop.VirtualKeyFromKey(actualKey), 0, 0xFE);
        if (vk == 0)
            return;

        e.Handled = true;
        await DispatchInputSafeAsync(new RemoteInputEventDto(
            sid,
            _sessionClient.AllocateNextInputSequence(),
            RemoteInputEventKind.KeyUp,
            VirtualKeyCode: vk,
            Modifiers: ReadCurrentModifiers(),
            SentAtUtc: DateTimeOffset.UtcNow));
    }

    private ViewportPointMappingResult MapViewportToNormalized(Point pos)
    {
        var mon = new MonitorInfo(0, "REMOTE", 0, 0, Math.Max(1, _remoteVideoWidth), Math.Max(1, _remoteVideoHeight), true, 0);
        return DesktopCoordinateMapper.MapViewportPoint(
            pos.X,
            pos.Y,
            ViewportBorder.ActualWidth,
            ViewportBorder.ActualHeight,
            _remoteVideoWidth,
            _remoteVideoHeight,
            mon);
    }

    private async Task DispatchInputSafeAsync(RemoteInputEventDto evt)
    {
        try
        {
            await _sessionClient.SendRemoteInputAsync(evt);
        }
        catch (Exception ex)
        {
            ActivityStatusText.Text = AuditSecretRedactor.Sanitize(ex.Message);
            if (ex.Message.Contains("denied", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("revoked", StringComparison.OrdinalIgnoreCase))
            {
                await StopRemoteControlAsync(sendReleaseAll: false, ex.Message);
            }
        }
    }

    private static RemoteMouseButton MapWpfMouseButton(MouseButton button) =>
        button switch
        {
            MouseButton.Left => RemoteMouseButton.Left,
            MouseButton.Right => RemoteMouseButton.Right,
            MouseButton.Middle => RemoteMouseButton.Middle,
            MouseButton.XButton1 => RemoteMouseButton.XButton1,
            MouseButton.XButton2 => RemoteMouseButton.XButton2,
            _ => RemoteMouseButton.None
        };

    private async void ToggleEmailTwoFactorButton_Click(object sender, RoutedEventArgs e)
    {
        var currentPwd = EmailTwoFactorPasswordBox.Password;
        if (string.IsNullOrWhiteSpace(currentPwd))
        {
            ShowTemporaryGlobalError("Enter your current password to enable or disable Email 2FA.");
            return;
        }
        ToggleEmailTwoFactorButton.IsEnabled = false;
        try
        {
            var nextState = !_sessionClient.SignedInEmailTwoFactorEnabled;
            await _sessionClient.ToggleEmailTwoFactorAsync(nextState, currentPwd);
            EmailTwoFactorPasswordBox.Clear();
            SyncProfileFields();
            ShowTemporaryProfileStatus(nextState ? "Optional Email 2FA enabled." : "Optional Email 2FA disabled.");
            SetActivityStatus(nextState ? "Email 2FA enabled for this account." : "Email 2FA disabled for this account.");
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            ToggleEmailTwoFactorButton.IsEnabled = true;
        }
    }

    private async void RedeemCreditCodeButton_Click(object sender, RoutedEventArgs e)
    {
        var code = RedeemCreditCodeBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(code))
        {
            ShowTemporaryGlobalError("Enter a credit redemption code first.");
            return;
        }
        RedeemCreditCodeButton.IsEnabled = false;
        try
        {
            var res = await _adminVm.RedeemCreditCodeAsync(code);
            RedeemCreditCodeBox.Clear();
            SyncChromeFromViewModel();
            SetActivityStatus($"Redeemed +{res.CreditsAdded} Host credit(s). New balance: {res.NewBalance}.");
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            RedeemCreditCodeButton.IsEnabled = true;
        }
    }

    private async void AdminConnectControllerHostButton_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedUserHostsList.SelectedItem is not DeviceDto host)
            return;
        await StartRemoteSessionAsync(host);
    }

    private async void AdminSuspendControllerHostButton_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedUserHostsList.SelectedItem is not DeviceDto host)
            return;
        try
        {
            await _adminVm.SuspendDeviceAsync(host.Id, "Suspended by Administrator from People & Accounts.");
            if (UsersList.SelectedItem is UserDto u)
                await _adminVm.LoadControllerAccountDetailsAsync(u.Id);
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
    }

    private async void AdminRevokeControllerHostButton_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedUserHostsList.SelectedItem is not DeviceDto host)
            return;
        try
        {
            await _adminVm.RevokeDeviceAsync(host.Id);
            if (UsersList.SelectedItem is UserDto u)
                await _adminVm.LoadControllerAccountDetailsAsync(u.Id);
        }
        catch (OperationCanceledException)
        {
            SetActivityStatus("Host revocation cancelled.");
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
    }

    private async void IssueCreditsButton_Click(object sender, RoutedEventArgs e)
    {
        if (UsersList.SelectedItem is not UserDto u)
        {
            ShowTemporaryGlobalError("Select a Controller account first.");
            return;
        }
        if (!int.TryParse(IssueCreditsQtyBox.Text.Trim(), out var qty) || qty <= 0)
        {
            ShowTemporaryGlobalError("Enter a positive credit quantity to issue.");
            return;
        }
        var reason = string.IsNullOrWhiteSpace(IssueCreditsReasonBox.Text) ? "Administrator credit allocation" : IssueCreditsReasonBox.Text.Trim();
        IssueCreditsButton.IsEnabled = false;
        try
        {
            await _adminVm.IssueHostCreditsAsync(u.Id, qty, reason);
            SyncChromeFromViewModel();
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            IssueCreditsButton.IsEnabled = true;
        }
    }

    private async void CreateCreditCodeButton_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(CreditCodeAmountBox.Text.Trim(), out var credits) || credits <= 0)
            credits = 5;
        if (!int.TryParse(CreditCodeExpiryDaysBox.Text.Trim(), out var days) || days <= 0)
            days = 30;
        CreateCreditCodeButton.IsEnabled = false;
        try
        {
            await _adminVm.CreateCreditCodeAsync(credits, days, CreditCodeNoteBox.Text);
            CreditCodeNoteBox.Clear();
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            CreateCreditCodeButton.IsEnabled = true;
        }
    }

    private void CopyLatestCreditCodeButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_adminVm.LatestCreditCode))
        {
            SetActivityStatus("Generate a credit code first.");
            return;
        }
        SetActivityStatus(SafeClipboardHelper.CopySecretWithRedactedStatus(
            _clipboardService,
            _adminVm.LatestCreditCode,
            "credit code",
            "CRD_****"));
    }

    private async void RevokeCreditCodeButton_Click(object sender, RoutedEventArgs e)
    {
        if (CreditCodesList.SelectedItem is not CreditCodeSummaryDto code)
            return;
        try
        {
            await _adminVm.RevokeCreditCodeAsync(code.Id);
        }
        catch (Exception ex)
        {
            ShowTemporaryGlobalError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
    }

    private async void MigrationTestButton_Click(object sender, RoutedEventArgs e)
    {
        var url = MigrationTargetUrlBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(url))
        {
            MigrationResultText.Text = "Enter a replacement HTTPS server URL first.";
            return;
        }
        MigrationTestButton.IsEnabled = false;
        try
        {
            var res = await _adminVm.TestServerEndpointAsync(url);
            MigrationResultText.Text = $"Reachable={res.Reachable}, Health={res.HealthOk}, AuthStatus={res.AuthStatusOk}, Version={res.RemoteVersion ?? "—"} — {res.Message}";
        }
        catch (Exception ex)
        {
            MigrationResultText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            MigrationTestButton.IsEnabled = true;
        }
    }

    private async void MigrationStageButton_Click(object sender, RoutedEventArgs e)
    {
        var url = MigrationTargetUrlBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(url))
        {
            MigrationResultText.Text = "Enter a replacement HTTPS server URL before staging.";
            return;
        }
        MigrationStageButton.IsEnabled = false;
        try
        {
            var status = await _adminVm.StageServerMigrationAsync(url, MigrationReasonBox.Text.Trim());
            MigrationResultText.Text = $"Staged migration to {status.ReplacementBackendBaseUrl} (v{status.ConfigVersion}). Existing server stays active until you click Activate Signed Cutover.";
            SyncChromeFromViewModel();
        }
        catch (Exception ex)
        {
            MigrationResultText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            MigrationStageButton.IsEnabled = true;
        }
    }

    private async void MigrationCommitButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_confirmationService.Confirm(
            "Activate Signed Server Migration",
            "Activate the staged replacement server endpoint? Signed configuration updates will be distributed automatically to connected Controllers and Hosts.",
            isDestructive: false))
        {
            return;
        }
        MigrationCommitButton.IsEnabled = false;
        try
        {
            var status = await _adminVm.CommitServerMigrationAsync(MigrationReasonBox.Text.Trim());
            MigrationResultText.Text = $"Active endpoint switched to {status.CurrentBackendBaseUrl} (signed config v{status.ConfigVersion}).";
            SyncChromeFromViewModel();
        }
        catch (Exception ex)
        {
            MigrationResultText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            MigrationCommitButton.IsEnabled = true;
        }
    }

    private async void MigrationRollbackButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_confirmationService.Confirm(
            "Rollback Server Migration",
            "Roll back server configuration to the previous endpoint? Signed rollback updates will be issued to Controllers and Hosts.",
            isDestructive: true))
        {
            return;
        }
        MigrationRollbackButton.IsEnabled = false;
        try
        {
            var status = await _adminVm.RollbackServerMigrationAsync(MigrationReasonBox.Text.Trim());
            MigrationResultText.Text = $"Rolled back to {status.CurrentBackendBaseUrl} (v{status.ConfigVersion}, Status={status.MigrationStatus}).";
            SyncChromeFromViewModel();
        }
        catch (Exception ex)
        {
            MigrationResultText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
        }
        finally
        {
            MigrationRollbackButton.IsEnabled = true;
        }
    }

    private void EvaluatePortableInstallPrompt()
    {
        try
        {
            var installed = ControllerSelfInstaller.IsRunningFromInstalledLocation();
            var visibility = installed ? Visibility.Collapsed : Visibility.Visible;
            InstallToSystemCard.Visibility = visibility;
            SettingsInstallToSystemButton.Visibility = visibility;
        }
        catch
        {
            InstallToSystemCard.Visibility = Visibility.Collapsed;
            SettingsInstallToSystemButton.Visibility = Visibility.Collapsed;
        }
    }

    private void InstallToSystemButton_Click(object sender, RoutedEventArgs e)
    {
        InstallToSystemButton.IsEnabled = false;
        SettingsInstallToSystemButton.IsEnabled = false;
        try
        {
            var result = ControllerSelfInstaller.InstallOrLaunchSetup();
            InstallToSystemStatusText.Text = result.Message;
            SetActivityStatus(result.Message);
            if (result.Success && !result.LaunchedExternalInstaller)
            {
                InstallToSystemCard.Visibility = Visibility.Collapsed;
                SettingsInstallToSystemButton.Visibility = Visibility.Collapsed;
            }
        }
        catch (Exception ex)
        {
            var friendly = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
            InstallToSystemStatusText.Text = friendly;
            ShowTemporaryGlobalError(friendly);
        }
        finally
        {
            InstallToSystemButton.IsEnabled = true;
            SettingsInstallToSystemButton.IsEnabled = true;
        }
    }

    private static RemoteInputModifiers ReadCurrentModifiers()
    {
        var mods = RemoteInputModifiers.None;
        if (Keyboard.Modifiers.HasFlag(ModifierKeys.Shift)) mods |= RemoteInputModifiers.Shift;
        if (Keyboard.Modifiers.HasFlag(ModifierKeys.Control)) mods |= RemoteInputModifiers.Control;
        if (Keyboard.Modifiers.HasFlag(ModifierKeys.Alt)) mods |= RemoteInputModifiers.Alt;
        if (Keyboard.Modifiers.HasFlag(ModifierKeys.Windows)) mods |= RemoteInputModifiers.Meta;
        return mods;
    }
}
