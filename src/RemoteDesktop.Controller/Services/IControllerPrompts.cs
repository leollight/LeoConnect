using System.Windows;

namespace RemoteDesktop.Controller.Services;

public interface IConfirmationService
{
    bool Confirm(string title, string message, bool isDestructive = false);
}

public sealed class WpfConfirmationService : IConfirmationService
{
    public bool Confirm(string title, string message, bool isDestructive = false)
    {
        var icon = isDestructive ? MessageBoxImage.Warning : MessageBoxImage.Question;
        var result = MessageBox.Show(message, title, MessageBoxButton.YesNo, icon, MessageBoxResult.No);
        return result == MessageBoxResult.Yes;
    }
}

public sealed record StepUpPromptResult(
    bool Confirmed,
    string Password,
    string? MfaCode = null,
    string? RecoveryCode = null);

public interface IStepUpAuthPrompt
{
    Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled);
}

public sealed class WpfStepUpAuthPrompt : IStepUpAuthPrompt
{
    private readonly Func<Window?> _ownerProvider;

    public WpfStepUpAuthPrompt(Func<Window?> ownerProvider)
    {
        _ownerProvider = ownerProvider;
    }

    public Task<StepUpPromptResult> PromptAsync(string actionTitle, string actionDetail, bool mfaEnabled)
    {
        var dialog = new Dialogs.StepUpAuthDialog(actionTitle, actionDetail, mfaEnabled);
        var owner = _ownerProvider();
        if (owner is not null && owner.IsLoaded)
            dialog.Owner = owner;

        var ok = dialog.ShowDialog() == true;
        var result = ok
            ? new StepUpPromptResult(true, dialog.EnteredPassword, dialog.EnteredMfaCode, dialog.EnteredRecoveryCode)
            : new StepUpPromptResult(false, string.Empty);
        dialog.ClearSensitiveInputs();
        return Task.FromResult(result);
    }
}
