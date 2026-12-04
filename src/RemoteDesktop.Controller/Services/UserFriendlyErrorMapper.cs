using System.Net.Http;
using System.Net.Sockets;
using RemoteDesktop.Security;

namespace RemoteDesktop.Controller.Services;

public static class UserFriendlyErrorMapper
{
    public static string ToFriendlyMessage(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        if (exception is AuthApiException authEx)
        {
            return authEx.ErrorCode switch
            {
                "invalid_email" => "Please enter a valid email address.",
                "invalid_credentials" => "We couldn't sign you in with those details. Check your email address and password, or use Forgot password.",
                "incorrect_password" => "Incorrect password. Please try again.",
                "email_not_verified" => "Please verify your email address before signing in. Check your inbox for the verification link or click Resend Verification Email.",
                "account_locked" => "This account is temporarily locked due to too many failed sign-in attempts. Wait a few minutes or reset your password.",
                "account_disabled" => "This account has been disabled. Contact your Administrator for assistance.",
                "wrong_portal_role" => AuditSecretRedactor.Sanitize(authEx.Message),
                "session_expired" => "Your session has expired. Please sign in again.",
                "rate_limited" => "Too many requests were sent too quickly. Wait a moment and try again.",
                _ => AuditSecretRedactor.Sanitize(authEx.Message)
            };
        }

        if (exception is HttpRequestException httpEx && httpEx.InnerException is SocketException)
        {
            return "Unable to reach your Leo Connect server. Check your internet connection or verify the server address in Settings.";
        }

        if (exception is TaskCanceledException)
        {
            return "The connection timed out while waiting for a response. Please check your network and try again.";
        }

        return ToFriendlyMessage(exception.Message);
    }

    public static string ToFriendlyMessage(string? technicalMessage)
    {
        var sanitized = AuditSecretRedactor.Sanitize(technicalMessage ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(sanitized))
        {
            return "Something unexpected happened. Try refreshing, or open Help & Support for quick diagnostics.";
        }

        if (sanitized.Contains("PendingApproval", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("waiting for approval", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("must be approved", StringComparison.OrdinalIgnoreCase))
        {
            return "This computer is registered and waiting for approval before you can connect. Ask your administrator to approve it, or click Approve on the home banner.";
        }

        if (sanitized.Contains("HubException", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("SignalR", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("WebSocket", StringComparison.OrdinalIgnoreCase))
        {
            if (sanitized.Contains("not online", StringComparison.OrdinalIgnoreCase)
                || sanitized.Contains("offline", StringComparison.OrdinalIgnoreCase))
            {
                return "The remote computer appears to be offline or asleep right now. Make sure it is turned on and connected to the internet.";
            }

            if (sanitized.Contains("unauthorized", StringComparison.OrdinalIgnoreCase)
                || sanitized.Contains("forbidden", StringComparison.OrdinalIgnoreCase)
                || sanitized.Contains("denied", StringComparison.OrdinalIgnoreCase))
            {
                return "You don't currently have permission for that action on this computer. Check your approval or permission settings.";
            }

            return "Lost live communication with the RemoteDesktop server. We will reconnect automatically as soon as your network is stable.";
        }

        if (sanitized.Contains("actively refused", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("No such host", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("Name or service not known", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("Unable to connect", StringComparison.OrdinalIgnoreCase))
        {
            return "Unable to reach your RemoteDesktop server. Make sure the server is running and the server address in Setup/Settings is correct.";
        }

        if (sanitized.Contains("email_not_verified", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("verify your email", StringComparison.OrdinalIgnoreCase))
        {
            return "Please verify your email address before signing in. Check your inbox for the verification link or click Resend Verification Email.";
        }

        if (sanitized.Contains("session_expired", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("session has expired", StringComparison.OrdinalIgnoreCase))
        {
            return "Your session has expired. Please sign in again.";
        }

        if (sanitized.Contains("account_disabled", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("account has been disabled", StringComparison.OrdinalIgnoreCase))
        {
            return "This account has been disabled. Contact your Administrator for assistance.";
        }

        if (sanitized.Contains("401", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("Unauthorized", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("Invalid credentials", StringComparison.OrdinalIgnoreCase))
        {
            return "We couldn't sign you in with those details. Check your email address and password, or use Forgot password.";
        }

        if (sanitized.Contains("403", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("Forbidden", StringComparison.OrdinalIgnoreCase))
        {
            return "Your account doesn't have access to complete that step, or this workstation still needs administrator approval.";
        }

        if (sanitized.Contains("429", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("TooManyRequests", StringComparison.OrdinalIgnoreCase))
        {
            return "Too many attempts were sent too quickly. Wait a moment and try again.";
        }

        if (sanitized.Contains("revoked", StringComparison.OrdinalIgnoreCase))
        {
            return "Access to this device or session was turned off or revoked. An administrator can re-invite or re-approve it if needed.";
        }

        if (sanitized.Contains("locked", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("MFA", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("TOTP", StringComparison.OrdinalIgnoreCase))
        {
            return sanitized;
        }

        if (sanitized.Contains("Backend Server URL", StringComparison.OrdinalIgnoreCase)
            || sanitized.Contains("Backend URL", StringComparison.OrdinalIgnoreCase))
        {
            return "No server address is configured yet. Open the Setup Wizard or Settings to enter your RemoteDesktop server address.";
        }

        return sanitized;
    }
}
