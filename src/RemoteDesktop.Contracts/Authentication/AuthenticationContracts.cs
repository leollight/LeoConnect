namespace RemoteDesktop.Contracts.Authentication;

/// <summary>
/// Canonical three-role platform hierarchy: Administrator (single account), Controller, and Host.
/// No Operator, Viewer, Technician, or secondary Administrator roles exist.
/// </summary>
public static class AppRoles
{
    public const string Administrator = "Administrator";
    public const string Controller = "Controller";
    public const string Host = "Host";

    public static bool IsAdministrator(string? role) =>
        string.Equals(role?.Trim(), Administrator, StringComparison.OrdinalIgnoreCase);

    public static bool IsController(string? role) =>
        string.Equals(role?.Trim(), Controller, StringComparison.OrdinalIgnoreCase);

    public static bool IsHost(string? role) =>
        string.Equals(role?.Trim(), Host, StringComparison.OrdinalIgnoreCase);

    public static bool IsAdminEscalationAttempt(string? role)
    {
        var trimmed = role?.Trim();
        return string.Equals(trimmed, Administrator, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Admin", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "SuperAdmin", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "SystemAdmin", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsValidUserAccountRole(string? role) =>
        IsAdministrator(role) || IsController(role);
}

public sealed record AuthStatusDto(
    bool NeedsSetup,
    bool EnvPasscodeMode,
    bool EmailVerificationRequired = true,
    bool EmailDeliveryConfigured = false,
    bool TwoFactorEnforcedOnLogin = false);

public sealed record AdminSetupRequestDto(
    string Email,
    string DisplayName,
    string Password);

public sealed record LoginRequestDto(
    string Email,
    string Password,
    string? MfaCode = null,
    string? RecoveryCode = null,
    string? ExpectedRole = null,
    string? EmailTwoFactorCode = null,
    Guid? EmailTwoFactorChallengeId = null,
    bool RememberMe = false);

public sealed record ToggleEmailTwoFactorRequestDto(
    bool Enabled,
    string CurrentPassword);

public sealed record ResendEmailTwoFactorRequestDto(
    Guid ChallengeId,
    string Email);

public sealed record UpdateProfileRequestDto(
    string DisplayName);

public sealed record ChangePasswordRequestDto(
    string CurrentPassword,
    string NewPassword,
    string? ConfirmPassword = null,
    string? MfaCode = null,
    string? RecoveryCode = null);

public sealed record RequestEmailChangeRequestDto(
    string NewEmail,
    string CurrentPassword);

public sealed record ConfirmEmailChangeRequestDto(
    string Token);

public sealed record VerifyEmailRequestDto(string Token);

public sealed record VerifyEmailResponseDto(
    bool Verified,
    string Status,
    string Message,
    string? Email = null);

public sealed record ResendVerificationRequestDto(string Email);

public sealed record ForgotPasswordRequestDto(string Email);

public sealed record ResetPasswordRequestDto(
    string Token,
    string NewPassword,
    string? ConfirmPassword = null);

public sealed record AuthActionMessageDto(
    bool Accepted,
    string Message,
    string? Code = null);

public sealed record AuthErrorResponseDto(
    string Error,
    string Code,
    bool CanResendVerification = false,
    string? Email = null);

public sealed record RefreshTokenRequestDto(string RefreshToken);

public sealed record LogoutRequestDto(string? RefreshToken = null);

public sealed record MfaEnrolResponseDto(
    string Base32Secret,
    string OtpAuthUri);

public sealed record MfaVerifyRequestDto(string Code);

public sealed record MfaVerifyResponseDto(
    bool MfaEnabled,
    IReadOnlyList<string> RecoveryCodes);

public sealed record MfaDisableRequestDto(
    string Password,
    string? Code = null,
    string? RecoveryCode = null);

public sealed record MfaRecoveryRegenerateRequestDto(
    string Password,
    string Code);

public sealed record UserDto(
    Guid Id,
    string Email,
    string DisplayName,
    string Role,
    bool MfaEnabled,
    DateTimeOffset CreatedAt,
    bool IsDisabled = false,
    DateTimeOffset? LockoutEnd = null,
    int MaxHostQuota = 10,
    bool EmailVerified = false,
    DateTimeOffset? EmailVerifiedAt = null,
    string? Username = null,
    DateTimeOffset? ActivatedAt = null,
    int HostCreditBalance = 0,
    bool EmailTwoFactorEnabled = false);

public sealed record UpdateUserQuotaDto(int MaxHostQuota);

public sealed record CreateActivationKeyRequestDto(
    string TargetRole = AppRoles.Controller,
    int ExpiresInMinutes = 1440,
    int MaxUses = 1,
    int MaxHostQuota = 10,
    string? AssignedEmail = null,
    string? Note = null,
    int InitialHostCredits = 10);

public sealed record ActivationKeySummaryDto(
    Guid Id,
    string KeyPreview,
    string IssuedByEmail,
    string TargetRole,
    string? AssignedEmail,
    int MaxHostQuota,
    int MaxUses,
    int UsedCount,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt,
    DateTimeOffset? LastUsedAt,
    string? Note,
    bool IsActive,
    int InitialHostCredits = 10);

public sealed record ActivationKeyCreatedDto(
    ActivationKeySummaryDto Key,
    string RawActivationKey);

public sealed record ActivateControllerAccountRequestDto(
    string ActivationKey,
    string Email,
    string DisplayName,
    string Password,
    string? RequestedRole = null,
    string? Username = null);

public sealed record CreateUserRequestDto(
    string Email,
    string DisplayName,
    string Role,
    string Password,
    string? Username = null,
    int InitialHostCredits = 10);

public sealed record UpdateUserRoleDto(string Role);

public sealed record UpdateUserStatusDto(bool IsDisabled);

public sealed record LoginResponseDto(
    Guid UserId,
    string Email,
    string DisplayName,
    string Role,
    string AccessToken,
    DateTimeOffset ExpiresAt,
    string? RefreshToken = null,
    DateTimeOffset? RefreshTokenExpiresAt = null,
    bool MfaEnabled = false,
    bool EmailVerified = true,
    bool EmailVerificationRequired = false,
    string? Message = null,
    string? Username = null,
    DateTimeOffset? ActivatedAt = null,
    int HostCreditBalance = 0,
    bool EmailTwoFactorEnabled = false,
    bool EmailTwoFactorRequired = false,
    Guid? EmailTwoFactorChallengeId = null);

public sealed record AuthenticationEventDto(
    Guid Id,
    string SubjectType,
    string SubjectIdentifier,
    bool Succeeded,
    string FailureReason,
    string RemoteIp,
    DateTimeOffset OccurredAt);

public sealed record DeviceChallengeRequestDto(Guid DeviceId);

public sealed record DeviceChallengeDto(
    Guid DeviceId,
    string NonceBase64,
    DateTimeOffset ExpiresAt);

public sealed record DeviceChallengeResponseDto(
    Guid DeviceId,
    string NonceBase64,
    string SignatureBase64);

public sealed record DeviceAuthResponseDto(
    Guid DeviceId,
    bool IsApproved,
    bool IsRevoked,
    string AccessToken,
    DateTimeOffset ExpiresAt);

public sealed record ReauthenticateRequestDto(
    string Password,
    string? MfaCode = null,
    string? RecoveryCode = null);

public sealed record ReauthenticateResponseDto(
    bool Verified,
    DateTimeOffset ValidUntilUtc,
    string StepUpToken);
