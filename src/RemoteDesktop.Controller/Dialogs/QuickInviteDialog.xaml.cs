using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Controller.Services;
using RemoteDesktop.Controller.ViewModels;

namespace RemoteDesktop.Controller.Dialogs;

public partial class QuickInviteDialog : Window
{
    private readonly ControllerAdminViewModel _adminVm;

    public QuickInviteDialog(ControllerAdminViewModel adminVm)
    {
        InitializeComponent();
        _adminVm = adminVm ?? throw new ArgumentNullException(nameof(adminVm));
    }

    private async void CreateQuickInviteButton_Click(object sender, RoutedEventArgs e)
    {
        QuickInviteErrorText.Visibility = Visibility.Collapsed;
        CreateQuickInviteButton.IsEnabled = false;

        try
        {
            var perms = DevicePermission.None;
            if (QuickPermViewScreen.IsChecked == true) perms |= DevicePermission.ViewScreen;
            if (QuickPermMouse.IsChecked == true) perms |= DevicePermission.ControlMouse;
            if (QuickPermKeyboard.IsChecked == true) perms |= DevicePermission.ControlKeyboard;
            if (QuickPermClipboard.IsChecked == true) perms |= DevicePermission.ClipboardAccess;
            if (QuickPermFileTransfer.IsChecked == true) perms |= DevicePermission.FileTransfer;
            if (QuickPermAudio.IsChecked == true) perms |= DevicePermission.AudioAccess;
            if (perms == DevicePermission.None)
                perms = DevicePermission.ViewScreen;

            var expiryStr = (QuickInviteExpiryCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "60";
            if (!int.TryParse(expiryStr, out var minutes))
                minutes = 60;

            var limitTag = (QuickInviteLimitModeCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "TotalConnections";
            var limitMode = string.Equals(limitTag, "SimultaneousUsers", StringComparison.OrdinalIgnoreCase)
                ? InvitationLimitMode.SimultaneousUsers
                : InvitationLimitMode.TotalConnections;

            if (!int.TryParse(QuickInviteMaxUsesBox.Text.Trim(), out var maxUses) || maxUses < 1)
                maxUses = 1;
            var isReusable = QuickInviteReusableCheck.IsChecked == true || maxUses > 1;

            var token = await _adminVm.CreateInvitationAsync(
                QuickInviteDeviceBox.Text.Trim(),
                perms,
                minutes,
                enableUnattended: true,
                autoApprove: true,
                maxUses: maxUses,
                limitMode: limitMode,
                isReusable: isReusable);

            QuickInviteLinkBox.Text = _adminVm.LatestInvitationLink;
            QuickInviteStatusText.Text = $"Expires at {token.ExpiresAt.LocalDateTime:g}. Copy and share this link — recipients use the standard universal Leo Connect Host app.";
            QuickInviteResultCard.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            QuickInviteErrorText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
            QuickInviteErrorText.Visibility = Visibility.Visible;
        }
        finally
        {
            CreateQuickInviteButton.IsEnabled = true;
        }
    }

    private void CopyQuickLinkButton_Click(object sender, RoutedEventArgs e)
    {
        QuickInviteStatusText.Text = _adminVm.CopyLatestInvitationLink();
    }

    private async void SaveQuickInviteZipButton_Click(object sender, RoutedEventArgs e)
    {
        QuickInviteErrorText.Visibility = Visibility.Collapsed;
        var save = new SaveFileDialog
        {
            Title = "Save Universal Host Setup Bundle (.zip)",
            FileName = "LeoConnectHost-Setup.zip",
            Filter = "Portable ZIP Archive (*.zip)|*.zip"
        };
        if (save.ShowDialog(this) != true)
            return;

        SaveQuickInviteZipButton.IsEnabled = false;
        try
        {
            QuickInviteStatusText.Text = $"Preparing universal Host setup ZIP ({Path.GetFileName(save.FileName)})...";
            var bytes = await _adminVm.DownloadLatestInvitationPackageZipAsync();
            await File.WriteAllBytesAsync(save.FileName, bytes);
            QuickInviteStatusText.Text = $"Saved universal Host setup ZIP to {Path.GetFileName(save.FileName)}.";
        }
        catch (Exception ex)
        {
            QuickInviteErrorText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
            QuickInviteErrorText.Visibility = Visibility.Visible;
        }
        finally
        {
            SaveQuickInviteZipButton.IsEnabled = true;
        }
    }

    private async void SaveQuickHandoffButton_Click(object sender, RoutedEventArgs e)
    {
        QuickInviteErrorText.Visibility = Visibility.Collapsed;
        var save = new SaveFileDialog
        {
            Title = "Save Host Invitation File (.rdinvite)",
            FileName = "host-invitation.rdinvite",
            Filter = "Leo Connect Invitation (*.rdinvite)|*.rdinvite"
        };
        if (save.ShowDialog(this) != true)
            return;

        SaveQuickHandoffButton.IsEnabled = false;
        try
        {
            var bytes = await _adminVm.DownloadLatestInvitationHandoffFileAsync();
            await File.WriteAllBytesAsync(save.FileName, bytes);
            QuickInviteStatusText.Text = $"Saved {Path.GetFileName(save.FileName)}. Open it with the standard universal Leo Connect Host installer.";
        }
        catch (Exception ex)
        {
            QuickInviteErrorText.Text = UserFriendlyErrorMapper.ToFriendlyMessage(ex);
            QuickInviteErrorText.Visibility = Visibility.Visible;
        }
        finally
        {
            SaveQuickHandoffButton.IsEnabled = true;
        }
    }
}
