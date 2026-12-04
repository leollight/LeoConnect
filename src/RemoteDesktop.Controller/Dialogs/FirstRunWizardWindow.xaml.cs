using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Controller.Services;

namespace RemoteDesktop.Controller.Dialogs;

public partial class FirstRunWizardWindow : Window
{
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly ControllerConfigStore _configStore;
    private readonly SessionClient _sessionClient;
    private readonly FirstRunWizardState _state = new();

    public FirstRunWizardWindow(ControllerConfigStore configStore, SessionClient sessionClient)
    {
        InitializeComponent();
        _configStore = configStore ?? throw new ArgumentNullException(nameof(configStore));
        _sessionClient = sessionClient ?? throw new ArgumentNullException(nameof(sessionClient));

        var cfg = _configStore.Load();
        _state.ServerUrl = string.IsNullOrWhiteSpace(cfg.BackendBaseUrl) ? string.Empty : cfg.BackendBaseUrl;
        _state.ComputerName = string.IsNullOrWhiteSpace(cfg.ControllerDeviceName) ? Environment.MachineName : cfg.ControllerDeviceName;
        _state.Role = string.Equals(cfg.PreferredRole, "BeControlled", StringComparison.OrdinalIgnoreCase)
            ? SetupComputerRole.BeControlled
            : SetupComputerRole.ControlOthers;
        _state.IsSignedInOrRegistered = _sessionClient.IsSignedIn;

        WizardServerUrlBox.Text = _state.ServerUrl;
        WizardComputerNameBox.Text = _state.ComputerName;
        RoleControlOthersRadio.IsChecked = _state.Role == SetupComputerRole.ControlOthers;
        RoleBeControlledRadio.IsChecked = _state.Role == SetupComputerRole.BeControlled;
        _state.AccountMode = SetupAccountMode.SignInExisting;

        RenderStep();
    }

    public bool CompletedSetup { get; private set; }

    private void RenderStep()
    {
        WizardErrorText.Visibility = Visibility.Collapsed;
        StepCounterText.Text = $"Step {_state.StepIndex + 1} of {FirstRunWizardState.TotalSteps}";
        WizardTitleText.Text = _state.CurrentStepTitle;
        WizardProgressBar.Value = _state.StepIndex + 1;

        Step0WelcomePanel.Visibility = _state.StepIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
        Step1AccountPanel.Visibility = _state.StepIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2NamePanel.Visibility = _state.StepIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3RolePanel.Visibility = _state.StepIndex == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4PermissionsPanel.Visibility = _state.StepIndex == 4 ? Visibility.Visible : Visibility.Collapsed;
        Step5FinishPanel.Visibility = _state.StepIndex == 5 ? Visibility.Visible : Visibility.Collapsed;

        WizardBackButton.IsEnabled = _state.CanGoBack;
        SkipWizardButton.Visibility = _state.StepIndex == FirstRunWizardState.TotalSteps - 1 ? Visibility.Collapsed : Visibility.Visible;
        WizardNextButton.Content = _state.StepIndex == FirstRunWizardState.TotalSteps - 1 ? "Finish" : "Next";

        if (_state.StepIndex == 4)
        {
            _state.Role = RoleBeControlledRadio.IsChecked == true
                ? SetupComputerRole.BeControlled
                : SetupComputerRole.ControlOthers;
            WizardPermissionsDetailText.Text = FirstRunWizardState.GetPermissionsOverviewForRole(_state.Role);
        }
        else if (_state.StepIndex == 5)
        {
            WizardSummaryText.Text =
                $"• Server Address : {_state.ServerUrl}\n" +
                $"• Account        : {(_sessionClient.SignedInEmail ?? _state.Email)}\n" +
                $"• Computer Name  : {_state.ComputerName}\n" +
                $"• Primary Role   : {FirstRunWizardState.FormatRoleLabel(_state.Role)}\n" +
                $"• Device Trust   : {_sessionClient.CurrentControllerTrustStatus}";
        }
    }

    private void ShowError(string message)
    {
        WizardErrorText.Text = message;
        WizardErrorText.Visibility = Visibility.Visible;
    }

    private async void CheckServerButton_Click(object sender, RoutedEventArgs e)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;
        var rawUrl = WizardServerUrlBox.Text.Trim();
        if (!FirstRunWizardState.TryValidateServerUrl(rawUrl, out var normalized, out var err))
        {
            ShowError(err);
            return;
        }

        CheckServerButton.IsEnabled = false;
        ServerCheckStatusText.Text = "Checking server...";
        try
        {
            var diag = await _sessionClient.CheckBackendConnectivityAsync(normalized);
            if (diag.Reachable)
            {
                ServerCheckStatusText.Text = diag.RequiresTlsWarning
                    ? "Connected! (Using local HTTP — use HTTPS before exposing on the internet.)"
                    : "Connected cleanly to your RemoteDesktop server.";
                await ProbeAccountStatusAsync(normalized);
            }
            else
            {
                ServerCheckStatusText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(diag.Message);
            }
        }
        finally
        {
            CheckServerButton.IsEnabled = true;
        }
    }

    private async Task ProbeAccountStatusAsync(string serverUrl)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            var status = await http.GetFromJsonAsync<AuthStatusDto>($"{serverUrl.TrimEnd('/')}/api/auth/status", WebJsonOptions);
            if (status is not null)
            {
                _state.ServerNeedsInitialAdminSetup = status.NeedsSetup;
                if (status.NeedsSetup)
                {
                    ModeCreateAccountRadio.Visibility = Visibility.Visible;
                    ModeCreateAccountRadio.IsEnabled = true;
                    ModeCreateAccountRadio.IsChecked = true;
                    AccountSubText.Text = "This server has not been provisioned yet. Provision the single platform Administrator account below.";
                }
                else
                {
                    ModeCreateAccountRadio.Visibility = Visibility.Collapsed;
                    ModeCreateAccountRadio.IsEnabled = false;
                    ModeSignInRadio.IsChecked = true;
                    AccountSubText.Text = "Sign in with your Administrator or Controller account, or activate a new Controller account using an Administrator-issued activation key.";
                }
            }
        }
        catch
        {
            ModeCreateAccountRadio.Visibility = Visibility.Collapsed;
            AccountSubText.Text = "Sign in with an existing account or activate a Controller account using an activation key.";
        }
    }

    private void AccountModeRadio_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded)
            return;

        var createMode = ModeCreateAccountRadio.IsChecked == true;
        var activateMode = ModeActivateControllerRadio.IsChecked == true;
        _state.AccountMode = createMode
            ? SetupAccountMode.CreateAdminAccount
            : activateMode
                ? SetupAccountMode.ActivateControllerAccount
                : SetupAccountMode.SignInExisting;
        ActivationKeyPanel.Visibility = activateMode ? Visibility.Visible : Visibility.Collapsed;
        CreateDisplayNamePanel.Visibility = createMode || activateMode ? Visibility.Visible : Visibility.Collapsed;
        WizardForgotPasswordButton.Visibility = !createMode && !activateMode ? Visibility.Visible : Visibility.Collapsed;
        WizardAuthenticateButton.Content = createMode
            ? "Create Administrator Account"
            : activateMode
                ? "Activate Controller Account"
                : "Sign In";
    }

    private string? _pendingVerificationEmail;

    private void WizardForgotPasswordButton_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new ForgotPasswordDialog(_sessionClient, _state.ServerUrl, WizardEmailBox.Text.Trim())
        {
            Owner = IsLoaded ? this : null
        };
        dlg.ShowDialog();
        if (dlg.PasswordWasReset)
        {
            WizardAuthStatusText.Text = "Your password has been updated. Sign in with your new password.";
        }
    }

    private async void WizardResendVerificationButton_Click(object sender, RoutedEventArgs e)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;
        var targetEmail = _pendingVerificationEmail ?? WizardEmailBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(targetEmail))
        {
            ShowError("Enter your email address first to resend the verification email.");
            return;
        }

        WizardResendVerificationButton.IsEnabled = false;
        try
        {
            var res = await _sessionClient.ResendVerificationEmailAsync(_state.ServerUrl, targetEmail);
            WizardAuthStatusText.Text = res.Message;
        }
        catch (Exception ex)
        {
            ShowError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            WizardResendVerificationButton.IsEnabled = true;
        }
    }

    private async void WizardAuthenticateButton_Click(object sender, RoutedEventArgs e)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;
        var email = WizardEmailBox.Text.Trim();
        var password = WizardPasswordBox.Password;
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
        {
            ShowError("Please enter both your email address and password.");
            return;
        }

        WizardAuthenticateButton.IsEnabled = false;
        WizardAuthStatusText.Text = "Connecting to your account...";
        try
        {
            if (ModeActivateControllerRadio.IsChecked == true)
            {
                var activationKey = WizardActivationKeyBox.Text.Trim();
                if (string.IsNullOrWhiteSpace(activationKey))
                {
                    throw new InvalidOperationException("Enter the Controller Activation Key issued by your Administrator.");
                }

                var displayName = string.IsNullOrWhiteSpace(WizardDisplayNameBox.Text) ? email : WizardDisplayNameBox.Text.Trim();
                var username = string.IsNullOrWhiteSpace(WizardUsernameBox.Text) ? null : WizardUsernameBox.Text.Trim();
                var actRes = await _sessionClient.ActivateAndSignInControllerAsync(
                    _state.ServerUrl,
                    new ActivateControllerAccountRequestDto(activationKey, email, displayName, password, Username: username));
                WizardActivationKeyBox.Clear();
                WizardPasswordBox.Clear();
                if (actRes.EmailVerificationRequired || !_sessionClient.IsSignedIn)
                {
                    _pendingVerificationEmail = actRes.Email;
                    WizardResendVerificationButton.Visibility = Visibility.Visible;
                    ModeSignInRadio.IsChecked = true;
                    WizardAuthStatusText.Text = actRes.Message ?? "Account created! Check your email and verify your address, then click Sign In.";
                    return;
                }

                _state.Email = _sessionClient.SignedInEmail ?? email;
                _state.IsSignedInOrRegistered = true;
                WizardAuthStatusText.Text = $"Controller account activated and signed in as {_state.Email}!";
                return;
            }

            if (ModeCreateAccountRadio.IsChecked == true)
            {
                var displayName = string.IsNullOrWhiteSpace(WizardDisplayNameBox.Text) ? "Primary Administrator" : WizardDisplayNameBox.Text.Trim();
                var setupRes = await _sessionClient.SetupInitialAdminAsync(
                    _state.ServerUrl,
                    new AdminSetupRequestDto(email, displayName, password));
                WizardPasswordBox.Clear();
                if (setupRes.EmailVerificationRequired || !_sessionClient.IsSignedIn)
                {
                    _pendingVerificationEmail = setupRes.Email;
                    WizardResendVerificationButton.Visibility = Visibility.Visible;
                    ModeCreateAccountRadio.Visibility = Visibility.Collapsed;
                    ModeSignInRadio.IsChecked = true;
                    WizardAuthStatusText.Text = setupRes.Message ?? "Administrator account created! Check your inbox and verify your email address, then sign in.";
                    return;
                }

                _state.Email = _sessionClient.SignedInEmail ?? email;
                _state.IsSignedInOrRegistered = true;
                WizardAuthStatusText.Text = $"Administrator account configured and signed in as {_state.Email}!";
                return;
            }

            await _sessionClient.SignInAsync(_state.ServerUrl, email, password);
            WizardPasswordBox.Clear();
            WizardResendVerificationButton.Visibility = Visibility.Collapsed;
            _pendingVerificationEmail = null;
            _state.Email = _sessionClient.SignedInEmail ?? email;
            _state.IsSignedInOrRegistered = true;
            WizardAuthStatusText.Text = $"Signed in cleanly as {_state.Email}!";
        }
        catch (AuthApiException authEx)
        {
            WizardAuthStatusText.Text = string.Empty;
            if (authEx.CanResendVerification)
            {
                _pendingVerificationEmail = authEx.Email ?? email;
                WizardResendVerificationButton.Visibility = Visibility.Visible;
            }
            ShowError(UserFriendlyErrorMapper.ToFriendlyMessage(authEx));
        }
        catch (Exception ex)
        {
            WizardAuthStatusText.Text = string.Empty;
            ShowError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            WizardAuthenticateButton.IsEnabled = true;
        }
    }

    private void WizardBackButton_Click(object sender, RoutedEventArgs e)
    {
        _state.GoBack();
        RenderStep();
    }

    private async void WizardNextButton_Click(object sender, RoutedEventArgs e)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;

        if (_state.StepIndex == 0)
        {
            _state.ServerUrl = WizardServerUrlBox.Text.Trim();
            if (!FirstRunWizardState.TryValidateServerUrl(_state.ServerUrl, out var normalized, out var err))
            {
                ShowError(err);
                return;
            }
            _state.ServerUrl = normalized;
            await ProbeAccountStatusAsync(normalized);
        }
        else if (_state.StepIndex == 1)
        {
            _state.IsSignedInOrRegistered = _sessionClient.IsSignedIn;
        }
        else if (_state.StepIndex == 2)
        {
            _state.ComputerName = WizardComputerNameBox.Text.Trim();
        }
        else if (_state.StepIndex == 3)
        {
            _state.Role = RoleBeControlledRadio.IsChecked == true
                ? SetupComputerRole.BeControlled
                : SetupComputerRole.ControlOthers;
        }
        else if (_state.StepIndex == 4)
        {
            _state.PermissionsReviewed = WizardPermissionsAgreeCheck.IsChecked == true;
        }
        else if (_state.StepIndex == FirstRunWizardState.TotalSteps - 1)
        {
            var cfg = _configStore.Load();
            cfg.BackendBaseUrl = _state.ServerUrl;
            cfg.ControllerDeviceName = _state.ComputerName;
            cfg.PreferredRole = _state.Role.ToString();
            cfg.FirstRunCompleted = true;
            _configStore.Save(cfg);
            CompletedSetup = true;
            DialogResult = true;
            Close();
            return;
        }

        if (!_state.TryAdvance(out var stepErr))
        {
            ShowError(stepErr);
            return;
        }

        RenderStep();
    }

    private void SkipWizardButton_Click(object sender, RoutedEventArgs e)
    {
        var cfg = _configStore.Load();
        cfg.FirstRunCompleted = true;
        _configStore.Save(cfg);
        DialogResult = false;
        Close();
    }
}
