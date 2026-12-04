using System.Windows;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Security;

namespace RemoteDesktop.Controller.Dialogs;

public partial class ForgotPasswordDialog : Window
{
    private readonly SessionClient _sessionClient;

    public ForgotPasswordDialog(SessionClient sessionClient, string? initialServerUrl = null, string? initialEmail = null)
    {
        InitializeComponent();
        _sessionClient = sessionClient ?? throw new ArgumentNullException(nameof(sessionClient));
        ResetServerUrlBox.Text = initialServerUrl?.Trim() ?? string.Empty;
        ResetEmailBox.Text = initialEmail?.Trim() ?? string.Empty;
    }

    public bool PasswordWasReset { get; private set; }

    private async void SendResetEmailButton_Click(object sender, RoutedEventArgs e)
    {
        ResetErrorText.Visibility = Visibility.Collapsed;
        ResetRequestStatusText.Visibility = Visibility.Collapsed;

        var serverUrl = ResetServerUrlBox.Text.Trim();
        var email = ResetEmailBox.Text.Trim();

        if (!FirstRunWizardState.TryValidateServerUrl(serverUrl, out var normalizedUrl, out var urlErr))
        {
            ShowError(urlErr);
            return;
        }

        if (!PasswordPolicyValidator.IsValidEmailFormat(email))
        {
            ShowError("Please enter a valid email address.");
            return;
        }

        SendResetEmailButton.IsEnabled = false;
        try
        {
            var res = await _sessionClient.RequestPasswordResetAsync(normalizedUrl, email);
            ResetRequestStatusText.Text = res.Message;
            ResetRequestStatusText.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            ShowError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            SendResetEmailButton.IsEnabled = true;
        }
    }

    private async void CompleteResetButton_Click(object sender, RoutedEventArgs e)
    {
        ResetErrorText.Visibility = Visibility.Collapsed;
        ResetRequestStatusText.Visibility = Visibility.Collapsed;

        var serverUrl = ResetServerUrlBox.Text.Trim();
        var token = ResetTokenBox.Text.Trim();
        var newPass = NewPasswordBox.Password;
        var confirmPass = ConfirmPasswordBox.Password;

        if (!FirstRunWizardState.TryValidateServerUrl(serverUrl, out var normalizedUrl, out var urlErr))
        {
            ShowError(urlErr);
            return;
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            ShowError("Enter the reset token from your password reset email.");
            return;
        }

        if (!PasswordPolicyValidator.TryValidate(newPass, out var passErr))
        {
            ShowError(passErr);
            return;
        }

        if (!string.Equals(newPass, confirmPass, StringComparison.Ordinal))
        {
            ShowError("The two passwords do not match.");
            return;
        }

        CompleteResetButton.IsEnabled = false;
        try
        {
            var res = await _sessionClient.ResetPasswordAsync(normalizedUrl, token, newPass, confirmPass);
            NewPasswordBox.Clear();
            ConfirmPasswordBox.Clear();
            ResetTokenBox.Clear();
            PasswordWasReset = true;
            ResetRequestStatusText.Text = res.Message;
            ResetRequestStatusText.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            ShowError(UserFriendlyErrorMapper.ToFriendlyMessage(ex));
        }
        finally
        {
            CompleteResetButton.IsEnabled = true;
        }
    }

    private void ShowError(string message)
    {
        ResetErrorText.Text = message;
        ResetErrorText.Visibility = Visibility.Visible;
    }
}
