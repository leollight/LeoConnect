using RemoteDesktop.Contracts.Permissions;

namespace RemoteDesktop.Controller.Services;

public enum SetupAccountMode
{
    CreateAdminAccount = 0,
    SignInExisting = 1,
    ActivateControllerAccount = 2
}

public enum SetupComputerRole
{
    ControlOthers = 0,
    BeControlled = 1
}

/// <summary>
/// Pure state machine driving the beginner-friendly first-time setup wizard.
/// Keeps validation, step progression, and hosted-service honesty independent of WPF dialogs
/// so automated tests can verify every branch reliably.
/// </summary>
public sealed class FirstRunWizardState
{
    public const int TotalSteps = 6;

    public int StepIndex { get; private set; }
    public string ServerUrl { get; set; } = string.Empty;
    public SetupAccountMode AccountMode { get; set; } = SetupAccountMode.CreateAdminAccount;
    public bool? ServerNeedsInitialAdminSetup { get; set; }
    public string DisplayName { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string ActivationKey { get; set; } = string.Empty;
    public string ComputerName { get; set; } = Environment.MachineName;
    public SetupComputerRole Role { get; set; } = SetupComputerRole.ControlOthers;
    public bool PermissionsReviewed { get; set; } = true;
    public bool IsSignedInOrRegistered { get; set; }

    public string CurrentStepTitle => StepIndex switch
    {
        0 => "Welcome to RemoteDesktop",
        1 => AccountMode switch
        {
            SetupAccountMode.CreateAdminAccount => "Initial Platform Administrator Provisioning",
            SetupAccountMode.ActivateControllerAccount => "Activate Your Controller Account",
            _ => "Sign In to Your Account"
        },
        2 => "Name This Computer",
        3 => "How Will You Use This Computer?",
        4 => "Privacy & Permission Summary",
        5 => "You're All Set",
        _ => "Setup"
    };

    public bool CanGoBack => StepIndex > 0 && StepIndex < TotalSteps - 1;

    public static bool TryValidateServerUrl(string? rawUrl, out string normalizedUrl, out string plainEnglishError)
    {
        normalizedUrl = string.Empty;
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            plainEnglishError =
                "No RemoteDesktop server address is entered yet. Enter your platform server address (for example https://rdp.your-domain.example).";
            return false;
        }

        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            plainEnglishError = "Please enter a full web address starting with https:// or http:// (for example https://rdp.your-domain.example).";
            return false;
        }

        normalizedUrl = rawUrl.Trim().TrimEnd('/');
        plainEnglishError = string.Empty;
        return true;
    }

    public static string GetPermissionsOverviewForRole(SetupComputerRole role)
    {
        if (role == SetupComputerRole.BeControlled)
        {
            return "When you allow remote access to a computer:\n" +
                   "• Screen viewing can be shared with approved people.\n" +
                   "• Mouse and keyboard control only work when enabled and can be stopped immediately on the computer.\n" +
                   "• System audio is optional; the microphone remains blocked by default.\n" +
                   "• You can stop and revoke access at any time from the RemoteDesktop Host window.";
        }

        return "When controlling other computers from here:\n" +
               "• You can only view or control computers that are approved and have granted you permission.\n" +
               "• Remote control starts off safely until you turn it on during a session, and Ctrl+Alt+Pause releases it instantly.\n" +
               "• System audio plays through your speakers when permitted; remote microphones are never accessed without separate permission.";
    }

    public static string FormatRoleLabel(SetupComputerRole role) =>
        role == SetupComputerRole.BeControlled
            ? "Allow this or another computer to be controlled remotely"
            : "Control other computers from here";

    public static DevicePermission DefaultPermissionsForRole(SetupComputerRole role) =>
        role == SetupComputerRole.BeControlled
            ? DevicePermissionBundles.StandardRemoteControl
            : DevicePermission.ViewScreen;

    public bool TryAdvance(out string error)
    {
        error = string.Empty;

        switch (StepIndex)
        {
            case 0:
                if (!TryValidateServerUrl(ServerUrl, out var normalized, out error))
                    return false;
                ServerUrl = normalized;
                StepIndex = 1;
                return true;

            case 1:
                if (!IsSignedInOrRegistered)
                {
                    error = AccountMode switch
                    {
                        SetupAccountMode.CreateAdminAccount => "Complete initial Administrator setup or switch to Sign In / Activate Controller before continuing.",
                        SetupAccountMode.ActivateControllerAccount => "Activate your Controller account with your activation key or switch to Sign In before continuing.",
                        _ => "Please sign in first to connect this computer to your account."
                    };
                    return false;
                }
                StepIndex = 2;
                return true;

            case 2:
                if (string.IsNullOrWhiteSpace(ComputerName))
                {
                    error = "Give this computer a short, recognizable name (for example Living Room PC or Work Laptop).";
                    return false;
                }
                ComputerName = ComputerName.Trim();
                StepIndex = 3;
                return true;

            case 3:
                StepIndex = 4;
                return true;

            case 4:
                if (!PermissionsReviewed)
                {
                    error = "Please review the privacy summary before completing setup.";
                    return false;
                }
                StepIndex = 5;
                return true;

            default:
                return false;
        }
    }

    public void MoveToStep(int stepIndex)
    {
        StepIndex = Math.Clamp(stepIndex, 0, TotalSteps - 1);
    }

    public void GoBack()
    {
        if (CanGoBack)
            StepIndex--;
    }
}
