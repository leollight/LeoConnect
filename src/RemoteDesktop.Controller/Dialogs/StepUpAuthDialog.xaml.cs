using System.Windows;

namespace RemoteDesktop.Controller.Dialogs;

public partial class StepUpAuthDialog : Window
{
    public StepUpAuthDialog(string actionTitle, string actionDetail, bool mfaEnabled = false)
    {
        InitializeComponent();
        ActionTitleText.Text = actionTitle;
        ActionDetailText.Text = actionDetail;
    }

    public string EnteredPassword { get; private set; } = string.Empty;
    public string? EnteredMfaCode => null;
    public string? EnteredRecoveryCode => null;

    public void ClearSensitiveInputs()
    {
        StepUpPasswordBox.Clear();
        EnteredPassword = string.Empty;
    }

    private void ConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(StepUpPasswordBox.Password))
        {
            ErrorText.Text = "Enter your current password to verify this action.";
            ErrorText.Visibility = Visibility.Visible;
            return;
        }

        EnteredPassword = StepUpPasswordBox.Password;
        DialogResult = true;
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
