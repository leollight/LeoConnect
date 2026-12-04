using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Security;
using RemoteDesktop.Windows;

namespace RemoteDesktop.Host.Installer;

public partial class HostSetupWizardWindow : Window
{
    private string? _handoffFileOverride;
    private readonly string? _inviteLinkOverride;
    private readonly string? _packageRootOverride;
    private readonly HttpClient? _httpOverride;
    private readonly IHostInstallerActions? _installerActionsOverride;
    private readonly IServiceAccessProbe? _accessProbeOverride;
    private readonly IUacElevationLauncher? _elevationLauncherOverride;
    private readonly IAuthenticodeVerifier? _authenticodeVerifierOverride;
    private readonly bool? _requireManifestOverride;
    private readonly HostConsentDecisionController _consentController;
    private HostInvitationHandoffFileDto? _verifiedHandoff;
    private bool _completed;

    public HostSetupWizardWindow(string[]? initialArgs = null)
        : this(handoffFilePath: null, packageRootDirectory: null, httpClient: null, initialArgs: initialArgs)
    {
    }

    internal HostSetupWizardWindow(
        string? handoffFilePath,
        string? packageRootDirectory,
        HttpClient? httpClient,
        string[]? initialArgs = null,
        IHostInstallerActions? installerActionsOverride = null,
        IServiceAccessProbe? accessProbeOverride = null,
        IUacElevationLauncher? elevationLauncherOverride = null,
        IAuthenticodeVerifier? authenticodeVerifierOverride = null,
        bool? requireManifestOverride = null)
    {
        InitializeComponent();
        _handoffFileOverride = handoffFilePath ?? ReadArg(initialArgs, "--handoff");
        _inviteLinkOverride = ReadArg(initialArgs, "--invite-link");
        _packageRootOverride = packageRootDirectory ?? ReadArg(initialArgs, "--package-root");
        _httpOverride = httpClient;
        _installerActionsOverride = installerActionsOverride;
        _accessProbeOverride = accessProbeOverride;
        _elevationLauncherOverride = elevationLauncherOverride;
        _authenticodeVerifierOverride = authenticodeVerifierOverride;
        _requireManifestOverride = requireManifestOverride;
        _consentController = new HostConsentDecisionController(ReportLifecycleSafeAsync);

        VersionText.Text = $"Version {InstallerCli.GetVersionString()}";
        ApplyStandardWindowIcon();
        Loaded += async (_, _) => await InitializeOnboardingAsync();
    }

    public int ExitCode { get; private set; }

    internal HostConsentDecisionController ConsentController => _consentController;

    private void ApplyStandardWindowIcon()
    {
        try
        {
            var asmName = typeof(HostSetupWizardWindow).Assembly.GetName().Name ?? "LeoConnect.Host.Installer";
            var uri = new Uri($"pack://application:,,,/{asmName};component/Assets/leo-connect.ico", UriKind.Absolute);
            Icon = BitmapFrame.Create(uri);
        }
        catch
        {
            // Keep default window icon if pack URI cannot be decoded.
        }
    }

    internal Task InitializeOnboardingAsync() => InitializeOnboardingCoreAsync();

    private async Task InitializeOnboardingCoreAsync()
    {
        if (!Environment.Is64BitOperatingSystem || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
        {
            ShowMissingOrInvalid("This installer requires 64-bit Windows 10 (build 17763+) or Windows 11.", showRecoveryActions: false);
            return;
        }

        if (!string.IsNullOrWhiteSpace(_inviteLinkOverride))
        {
            await LoadInvitationFromUrlAsync(_inviteLinkOverride);
            return;
        }

        var packageRoot = _packageRootOverride ?? AppContext.BaseDirectory;
        var handoffPath = _handoffFileOverride ?? HostInvitationHandoffClient.TryDiscoverHandoffFile(packageRoot);
        if (string.IsNullOrWhiteSpace(handoffPath))
        {
            ShowMissingOrInvalid(
                "This is the universal Leo Connect Host installer.\n\n" +
                "To connect this computer to an Administrator or Controller, paste the invitation link they sent you or select a downloaded .rdinvite invitation file below.");
            return;
        }

        await LoadInvitationFromFileAsync(handoffPath);
    }

    internal async Task LoadInvitationFromFileAsync(string handoffPath)
    {
        var packageRoot = _packageRootOverride ?? AppContext.BaseDirectory;
        var ownsClient = _httpOverride is null;
        var http = _httpOverride ?? new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        try
        {
            StatusBannerText.Text = "Verifying invitation file and installer integrity...";
            var requireManifest = _requireManifestOverride
                ?? (Directory.Exists(Path.Combine(packageRoot, "Payload"))
                    || File.Exists(Path.Combine(packageRoot, "host-package-manifest.json")));
            var result = await HostInvitationHandoffClient.LoadAndVerifyAsync(
                handoffPath,
                packageRoot,
                http,
                authenticodeVerifier: _authenticodeVerifierOverride ?? WindowsAuthenticodeVerifier.Instance,
                allowLoopbackHttp: true,
                requireManifest: requireManifest,
                CancellationToken.None);

            if (result.IsValid)
            {
                _handoffFileOverride = handoffPath;
            }
            ApplyVerificationResult(result);
        }
        finally
        {
            if (ownsClient)
                http.Dispose();
        }
    }

    internal async Task LoadInvitationFromUrlAsync(string invitationUrl)
    {
        var packageRoot = _packageRootOverride ?? AppContext.BaseDirectory;
        var ownsClient = _httpOverride is null;
        var http = _httpOverride ?? new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        try
        {
            StatusBannerText.Text = "Verifying invitation link with Leo Connect server...";
            var requireManifest = _requireManifestOverride
                ?? (Directory.Exists(Path.Combine(packageRoot, "Payload"))
                    || File.Exists(Path.Combine(packageRoot, "host-package-manifest.json")));
            var result = await HostInvitationHandoffClient.VerifyFromInvitationUrlAsync(
                invitationUrl,
                packageRoot,
                http,
                authenticodeVerifier: _authenticodeVerifierOverride ?? WindowsAuthenticodeVerifier.Instance,
                allowLoopbackHttp: true,
                requireManifest: requireManifest,
                CancellationToken.None);

            ApplyVerificationResult(result);
        }
        finally
        {
            if (ownsClient)
                http.Dispose();
        }
    }

    private void ApplyVerificationResult(HostHandoffValidationResult result)
    {
        if (!result.IsValid || result.Handoff is null)
        {
            ShowMissingOrInvalid(result.PlainEnglishError);
            return;
        }

        _verifiedHandoff = result.Handoff;
        _consentController.IsHandoffVerified = true;

        var summary = HostConsentSummaryBuilder.Build(result.Handoff, result.ServerResolution);
        WizardHeadlineText.Text = summary.Headline;
        WizardSubtitleText.Text = "Review the requested access permissions below and choose whether to install Leo Connect Host.";
        InvitedByText.Text = summary.InvitedBySummary;
        WhatInstalledText.Text = summary.WhatWillBeInstalled;
        CapabilitiesSummaryText.Text = string.Join(Environment.NewLine, summary.Capabilities.Select(c => $"• {c}"));
        ControlAndUninstallText.Text = summary.HowToStopAndUninstall;
        StatusBannerText.Text = "Invitation verified automatically. Please read the summary below and tick the agreement box to install.";

        ConsentAgreeCheckBox.Visibility = Visibility.Visible;
        ConsentAgreeCheckBox.IsChecked = false;
        _consentController.IsAgreementChecked = false;
        DeclineOrCancelButton.Content = "Decline & Exit";

        PopulatePowerPolicyGuidance();
        InstallHostButton.IsEnabled = _consentController.CanProceedToInstall;

        MissingHandoffPanel.Visibility = Visibility.Collapsed;
        ConsentPanel.Visibility = Visibility.Visible;
    }

    private void PopulatePowerPolicyGuidance()
    {
        try
        {
            var prefs = HostPreferencesStore.Load();
            QuietBackgroundModeCheckBox.IsChecked = prefs.QuietBackgroundMode;
        }
        catch
        {
            QuietBackgroundModeCheckBox.IsChecked = true;
        }

        try
        {
            var lidPolicy = WindowsPowerPolicyHelper.InspectCurrentWindowsLidPolicy();
            PowerPolicySummaryText.Text = $"{lidPolicy.Summary} {lidPolicy.AdvisoryNote}";
        }
        catch
        {
            PowerPolicySummaryText.Text =
                "Closing a laptop lid while Windows is set to Sleep pauses Wi-Fi and disconnects remote sessions until Windows wakes and unlocks. Leo Connect never changes your Windows power plan automatically.";
        }
    }

    private async void PasteInvitationLinkButton_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new PasteInvitationLinkDialog { Owner = IsLoaded ? this : null };
        if (dlg.ShowDialog() == true && !string.IsNullOrWhiteSpace(dlg.EnteredInvitationLink))
        {
            PasteInvitationLinkButton.IsEnabled = false;
            ChooseHandoffFileButton.IsEnabled = false;
            try
            {
                await LoadInvitationFromUrlAsync(dlg.EnteredInvitationLink);
            }
            finally
            {
                PasteInvitationLinkButton.IsEnabled = true;
                ChooseHandoffFileButton.IsEnabled = true;
            }
        }
    }

    private async void ChooseHandoffFileButton_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select Leo Connect Invitation File (.rdinvite)",
            Filter = "Leo Connect Invitation (*.rdinvite)|*.rdinvite|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) == true && !string.IsNullOrWhiteSpace(dlg.FileName))
        {
            PasteInvitationLinkButton.IsEnabled = false;
            ChooseHandoffFileButton.IsEnabled = false;
            try
            {
                await LoadInvitationFromFileAsync(dlg.FileName);
            }
            finally
            {
                PasteInvitationLinkButton.IsEnabled = true;
                ChooseHandoffFileButton.IsEnabled = true;
            }
        }
    }

    private void ShowMissingOrInvalid(string message, bool showRecoveryActions = true)
    {
        ConsentPanel.Visibility = Visibility.Collapsed;
        MissingHandoffPanel.Visibility = Visibility.Visible;
        HandoffRecoveryActionsPanel.Visibility = showRecoveryActions ? Visibility.Visible : Visibility.Collapsed;
        StatusBannerText.Text = "Invitation required before installation can continue.";
        MissingHandoffMessageText.Text = message;
        InstallHostButton.IsEnabled = false;
        DeclineOrCancelButton.Content = "Close";
    }

    private void ConsentAgreeCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        _consentController.IsAgreementChecked = ConsentAgreeCheckBox.IsChecked == true;
        InstallHostButton.IsEnabled = _consentController.CanProceedToInstall;
    }

    private async void InstallHostButton_Click(object sender, RoutedEventArgs e)
    {
        await ExecuteInstallAsync();
    }

    internal async Task ExecuteInstallAsync()
    {
        if (_completed)
        {
            Close();
            return;
        }

        if (_verifiedHandoff is null || !_consentController.CanProceedToInstall)
        {
            WizardErrorText.Text = "Please tick the agreement checkbox before installing.";
            WizardErrorText.Visibility = Visibility.Visible;
            return;
        }

        WizardErrorText.Visibility = Visibility.Collapsed;
        _consentController.IsBusy = true;
        _consentController.SystemChangesPerformed = true;

        ConsentPanel.Visibility = Visibility.Collapsed;
        InstallProgressPanel.Visibility = Visibility.Visible;
        PostInstallSummaryCard.Visibility = Visibility.Collapsed;
        ProgressHeadlineText.Text = "Installing Leo Connect Host...";
        InstallHostButton.IsEnabled = false;
        DeclineOrCancelButton.IsEnabled = false;
        InstallLogBox.Clear();

        await ReportLifecycleSafeAsync(InvitationLifecycleState.InstallationStarted, null, CancellationToken.None);

        var tempBootstrap = Path.Combine(Path.GetTempPath(), $"rd-bootstrap-{Guid.NewGuid():N}.json");
        try
        {
            try
            {
                var quietMode = QuietBackgroundModeCheckBox.IsChecked == true;
                HostPreferencesStore.Save(new HostOwnerPreferences(
                    QuietBackgroundMode: quietMode,
                    ShowSystemTrayIcon: !quietMode,
                    UpdatedAtUtc: DateTimeOffset.UtcNow));
            }
            catch
            {
                // Non-fatal if running in restricted non-admin test context before elevation.
            }

            var packageRoot = _packageRootOverride ?? AppContext.BaseDirectory;
            var payloadDir = Path.Combine(packageRoot, "Payload");

            var bootstrap = new EnrolmentBootstrapDto(
                _verifiedHandoff.InvitationId,
                _verifiedHandoff.BackendBaseUrl,
                _verifiedHandoff.EnrolmentToken,
                string.IsNullOrWhiteSpace(_verifiedHandoff.TargetDeviceName)
                    ? Environment.MachineName
                    : _verifiedHandoff.TargetDeviceName,
                _verifiedHandoff.InvitationExpiresAtUtc);
            await File.WriteAllTextAsync(tempBootstrap, JsonSerializer.Serialize(bootstrap));

            using var stdoutWriter = new StringWriter();
            using var stderrWriter = new StringWriter();
            var cliArgList = new List<string> { "--bootstrap", tempBootstrap, "--silent" };
            if (Directory.Exists(payloadDir))
            {
                cliArgList.Add("--payload-dir");
                cliArgList.Add(payloadDir);
            }
            var args = cliArgList.ToArray();
            var actionsOverride = _installerActionsOverride;
            var accessProbeOverride = _accessProbeOverride;
            var elevationLauncherOverride = _elevationLauncherOverride;
            var code = await Task.Run(() => InstallerCli.RunAsync(
                args,
                actions: actionsOverride,
                accessProbe: accessProbeOverride,
                elevationLauncher: elevationLauncherOverride,
                stdout: stdoutWriter,
                stderr: stderrWriter));

            ExitCode = code;
            _completed = true;
            InstallProgressBar.IsIndeterminate = false;
            InstallProgressBar.Value = code == 0 ? 100 : 0;

            var combined = AuditSecretRedactor.Sanitize(
                (stdoutWriter.ToString() + Environment.NewLine + stderrWriter.ToString()).Trim());
            if (code == WindowsUacElevationLauncher.ErrorCancelled)
            {
                _consentController.SystemChangesPerformed = false;
                ProgressHeadlineText.Text = "Administrator approval (UAC) was cancelled.";
                InstallLogBox.Text = string.IsNullOrWhiteSpace(combined)
                    ? "Administrator approval (UAC) was cancelled. No changes were made to your computer, temporary setup files were cleaned up, and your invitation was not consumed."
                    : combined + Environment.NewLine + "Temporary setup files were cleaned up and your invitation remains unused.";
                await ReportLifecycleSafeAsync(
                    InvitationLifecycleState.AwaitingHostConsent,
                    "Administrator approval (UAC) was cancelled by the user.",
                    CancellationToken.None);
            }
            else if (code == 0)
            {
                InstallLogBox.Text = string.IsNullOrWhiteSpace(combined) ? $"Setup finished with status code {code}." : combined;
                ProgressHeadlineText.Text = "Leo Connect Host is installed!";
                PostInstallMessageText.Text = "This computer is now permanently registered with Leo Connect and ready for authorised remote sessions.";
                PostInstallNextStepsText.Text = "Leo Connect Host runs quietly in the background, survives restarts, and reconnects automatically after offline periods.";
                PostInstallSummaryCard.Visibility = Visibility.Visible;

                var handoffPath = _handoffFileOverride ?? HostInvitationHandoffClient.TryDiscoverHandoffFile(_packageRootOverride ?? AppContext.BaseDirectory);
                if (!string.IsNullOrWhiteSpace(handoffPath) && File.Exists(handoffPath))
                {
                    try { File.Delete(handoffPath); } catch { }
                }
            }
            else
            {
                InstallLogBox.Text = string.IsNullOrWhiteSpace(combined) ? $"Setup finished with status code {code}." : combined;
                ProgressHeadlineText.Text = "Setup could not finish cleanly.";
                await ReportLifecycleSafeAsync(InvitationLifecycleState.Failed, $"Installer exited with code {code}.", CancellationToken.None);
            }

            DeclineOrCancelButton.Visibility = Visibility.Collapsed;
            InstallHostButton.Content = "Finish";
            InstallHostButton.IsEnabled = true;
        }
        finally
        {
            _consentController.IsBusy = false;
            if (File.Exists(tempBootstrap))
            {
                try { File.Delete(tempBootstrap); } catch { }
            }
        }
    }

    private async void DeclineOrCancelButton_Click(object sender, RoutedEventArgs e)
    {
        await ExecuteDeclineAsync();
    }

    internal async Task ExecuteDeclineAsync()
    {
        DeclineOrCancelButton.IsEnabled = false;
        InstallHostButton.IsEnabled = false;
        if (_verifiedHandoff is not null)
        {
            await _consentController.DeclineConsentAsync();
        }
        ExitCode = 1;
        Close();
    }

    private async Task ReportLifecycleSafeAsync(InvitationLifecycleState state, string? reason, CancellationToken ct)
    {
        if (_verifiedHandoff is null)
            return;

        var ownsClient = _httpOverride is null;
        var http = _httpOverride ?? new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        try
        {
            await HostInvitationHandoffClient.ReportLifecycleAsync(
                http,
                _verifiedHandoff.BackendBaseUrl,
                _verifiedHandoff.EnrolmentToken,
                state,
                reason,
                allowLoopbackHttp: true,
                ct);
        }
        catch
        {
            // Non-blocking best-effort status reporting.
        }
        finally
        {
            if (ownsClient)
                http.Dispose();
        }
    }

    private static string? ReadArg(string[]? args, string flag)
    {
        if (args is null)
            return null;
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }
}
