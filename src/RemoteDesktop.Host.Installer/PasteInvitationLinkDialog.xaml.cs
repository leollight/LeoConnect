using System.Windows;

namespace RemoteDesktop.Host.Installer;

public partial class PasteInvitationLinkDialog : Window
{
    public PasteInvitationLinkDialog()
    {
        InitializeComponent();
        Loaded += (_, _) => InvitationLinkBox.Focus();
    }

    public string EnteredInvitationLink { get; private set; } = string.Empty;

    private void ConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        var raw = InvitationLinkBox.Text.Trim();
        if (!HostInvitationHandoffClient.TryParseInvitationUrl(raw, allowLoopbackHttp: true, out _, out _, out var err))
        {
            DialogErrorText.Text = err;
            DialogErrorText.Visibility = Visibility.Visible;
            return;
        }

        EnteredInvitationLink = raw;
        DialogResult = true;
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
