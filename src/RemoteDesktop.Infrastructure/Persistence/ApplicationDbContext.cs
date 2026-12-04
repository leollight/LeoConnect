using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Credits;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;

namespace RemoteDesktop.Infrastructure.Persistence;

public sealed class UserEntity
{
    public Guid Id { get; set; }
    public string Email { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = AppRoles.Controller;
    public bool MfaEnabled { get; set; }
    public bool EmailTwoFactorEnabled { get; set; }
    public bool IsDisabled { get; set; }
    public bool EmailVerified { get; set; }
    public DateTimeOffset? EmailVerifiedAt { get; set; }
    public string SecurityStamp { get; set; } = Guid.NewGuid().ToString("N");
    public int FailedLoginCount { get; set; }
    public DateTimeOffset? LockoutEnd { get; set; }
    public int MaxHostQuota { get; set; } = 10;
    public int HostCreditBalance { get; set; }
    public Guid? ActivatedViaKeyId { get; set; }
    public DateTimeOffset? ActivatedAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    public UserMfaEntity? Mfa { get; set; }
    public ICollection<DevicePermissionEntity> Permissions { get; set; } = new List<DevicePermissionEntity>();
    public ICollection<RefreshTokenEntity> RefreshTokens { get; set; } = new List<RefreshTokenEntity>();
    public ICollection<EmailVerificationTokenEntity> EmailVerificationTokens { get; set; } = new List<EmailVerificationTokenEntity>();
    public ICollection<PasswordResetTokenEntity> PasswordResetTokens { get; set; } = new List<PasswordResetTokenEntity>();
    public ICollection<HostCreditTransactionEntity> CreditTransactions { get; set; } = new List<HostCreditTransactionEntity>();
    public ICollection<EmailTwoFactorChallengeEntity> EmailTwoFactorChallenges { get; set; } = new List<EmailTwoFactorChallengeEntity>();
}

public sealed class EmailVerificationTokenEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string TokenHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? InvalidatedAt { get; set; }
    public string RequestedFromIp { get; set; } = string.Empty;

    public UserEntity User { get; set; } = null!;
}

public sealed class PasswordResetTokenEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string TokenHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? InvalidatedAt { get; set; }
    public string RequestedFromIp { get; set; } = string.Empty;

    public UserEntity User { get; set; } = null!;
}

public sealed class SystemBootstrapEntity
{
    public string Key { get; set; } = string.Empty;
    public Guid ClaimedByUserId { get; set; }
    public string ClaimedByEmail { get; set; } = string.Empty;
    public DateTimeOffset ClaimedAt { get; set; }
}

public sealed class UserMfaEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string ProtectedTotpSecret { get; set; } = string.Empty;
    public bool IsVerified { get; set; }
    public DateTimeOffset ConfiguredAt { get; set; }

    public UserEntity User { get; set; } = null!;
}

public sealed class UserMfaRecoveryCodeEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string CodeHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }

    public UserEntity User { get; set; } = null!;
}

public sealed class RefreshTokenEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string TokenHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? ReplacedByTokenHash { get; set; }
    public string CreatedByIp { get; set; } = string.Empty;

    public UserEntity User { get; set; } = null!;
}

public sealed class DeviceEntity
{
    public Guid Id { get; set; }
    public string DisplayName { get; set; } = string.Empty;
    public string OperatingSystem { get; set; } = string.Empty;
    public string AppVersion { get; set; } = string.Empty;
    public DeviceStatus Status { get; set; }
    public bool IsApproved { get; set; }
    public bool IsRevoked { get; set; }
    public bool UnattendedAccessEnabled { get; set; }
    public DevicePermission ConsentedPermissions { get; set; } = DevicePermissionBundles.StandardRemoteControl;
    public bool ConsentedUnattendedAccess { get; set; }
    public Guid? OwnerUserId { get; set; }
    public string? OwnerEmail { get; set; }
    public string? MachineHardwareId { get; set; }
    public string EnrolmentMode { get; set; } = "Manual";
    public Guid? EnrolledViaTokenId { get; set; }
    public int MonitorCount { get; set; } = 1;
    public bool SupportsWindowsGraphicsCapture { get; set; } = true;
    public bool SupportsDxgiDuplication { get; set; } = true;
    public string PreferredEncoder { get; set; } = "Software H.264 Fallback (OpenH264)";
    public bool SupportsHardwareEncoding { get; set; }
    public bool SupportsAudioCapture { get; set; } = true;
    public DateTimeOffset RegisteredAt { get; set; }
    public DateTimeOffset? LastOnlineAt { get; set; }
    public DateTimeOffset? LastConnectedAt { get; set; }
    public DateTimeOffset? LastDisconnectedAt { get; set; }
    public DateTimeOffset? LastSeenAt { get; set; }
    public DateTimeOffset? ReconnectedAt { get; set; }
    public int FailedAuthCount { get; set; }
    public DateTimeOffset? AuthLockoutEnd { get; set; }
    public string? LastObservedPublicIp { get; set; }
    public string? LastReportedPrivateIp { get; set; }
    public string? LastIntermediaryProxyIp { get; set; }
    public DateTimeOffset? FirstObservedNetworkAt { get; set; }
    public DateTimeOffset? LastObservedNetworkAt { get; set; }

    public ICollection<DeviceKeyEntity> Keys { get; set; } = new List<DeviceKeyEntity>();
    public ICollection<DevicePermissionEntity> Permissions { get; set; } = new List<DevicePermissionEntity>();
    public ICollection<SessionEntity> HostSessions { get; set; } = new List<SessionEntity>();
    public ICollection<DeviceChallengeEntity> Challenges { get; set; } = new List<DeviceChallengeEntity>();
}

public sealed class DeviceKeyEntity
{
    public Guid Id { get; set; }
    public Guid DeviceId { get; set; }
    public string PublicKeyBase64 { get; set; } = string.Empty;
    public string Fingerprint { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }

    public DeviceEntity Device { get; set; } = null!;
}

public sealed class DeviceChallengeEntity
{
    public Guid Id { get; set; }
    public Guid DeviceId { get; set; }
    public string NonceHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }

    public DeviceEntity Device { get; set; } = null!;
}

public sealed class EnrolmentTokenEntity
{
    public Guid Id { get; set; }
    public string TokenHash { get; set; } = string.Empty;
    public string TokenPreview { get; set; } = string.Empty;
    public Guid IssuedByUserId { get; set; }
    public string IssuedByEmail { get; set; } = string.Empty;
    public string? IssuedByDisplayName { get; set; }
    public Guid? ControllerDeviceId { get; set; }
    public string? ControllerDeviceName { get; set; }
    public string? OrganisationName { get; set; }
    public string? ConfiguredBackendUrl { get; set; }
    public Guid? OwnerUserId { get; set; }
    public string? OwnerEmail { get; set; }
    public string? TargetDeviceName { get; set; }
    public Guid? TargetDeviceId { get; set; }
    public Guid? PackageId { get; set; }
    public bool AutoApproveOnEnrol { get; set; }
    public bool EnableUnattendedOnEnrol { get; set; }
    public DevicePermission GrantedPermissions { get; set; } = DevicePermissionBundles.StandardRemoteControl;
    public InvitationLifecycleState LifecycleState { get; set; } = InvitationLifecycleState.Created;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? DeliveredAt { get; set; }
    public DateTimeOffset? OpenedAt { get; set; }
    public DateTimeOffset? DownloadedAt { get; set; }
    public int DownloadCount { get; set; }
    public DateTimeOffset? ConsentPromptedAt { get; set; }
    public DateTimeOffset? InstallationStartedAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }
    public DateTimeOffset LifecycleUpdatedAt { get; set; }
    public string? LastLifecycleError { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
    public Guid? UsedByDeviceId { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? RevokedByEmail { get; set; }
    public Guid? HostProfileId { get; set; }
    public Guid? HostBuildId { get; set; }
    public int? HostProfileVersion { get; set; }
    public string? HostProfileName { get; set; }
    public string? BrandingSnapshotJson { get; set; }
    public int MaxUses { get; set; } = 1;
    public int UsedCount { get; set; }
    public InvitationLimitMode LimitMode { get; set; } = InvitationLimitMode.TotalConnections;
    public bool IsReusable { get; set; }
    public string? Notes { get; set; }
}

public sealed class HostIdentityProfileEntity
{
    public Guid Id { get; set; }
    public Guid OwnerUserId { get; set; }
    public string OwnerEmail { get; set; } = string.Empty;
    public string ProfileName { get; set; } = string.Empty;
    public int Version { get; set; } = 1;
    public bool IsArchived { get; set; }
    public string BrandingJson { get; set; } = string.Empty;
    public string? VersionHistoryJson { get; set; }
    public string? CustomIconFileName { get; set; }
    public string? CustomIconSha256 { get; set; }
    public string? CustomIconStoragePath { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }

    public UserEntity OwnerUser { get; set; } = null!;
    public ICollection<HostProfileBuildEntity> Builds { get; set; } = new List<HostProfileBuildEntity>();
}

public sealed class HostProfileBuildEntity
{
    public Guid Id { get; set; }
    public Guid? ProfileId { get; set; }
    public int ProfileVersion { get; set; }
    public string Status { get; set; } = "Pending";
    public string Mode { get; set; } = "Unavailable";
    public string ExecutableFileName { get; set; } = string.Empty;
    public string BrandingSnapshotJson { get; set; } = string.Empty;
    public string? ArtifactFileName { get; set; }
    public string? ArtifactStoragePath { get; set; }
    public string? StagedPackageDirectory { get; set; }
    public long? ArtifactSizeBytes { get; set; }
    public string? ArtifactSha256 { get; set; }
    public string? CapabilitiesJson { get; set; }
    public string? BuildLog { get; set; }
    public string? ErrorMessage { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }

    public HostIdentityProfileEntity? Profile { get; set; }
}

public sealed class EnrolmentPackageEntity
{
    public Guid Id { get; set; }
    public Guid TokenId { get; set; }
    public string TargetDeviceName { get; set; } = string.Empty;
    public Guid OwnerUserId { get; set; }
    public string OwnerEmail { get; set; } = string.Empty;
    public bool AutoApprove { get; set; } = true;
    public bool EnableUnattendedAccess { get; set; } = true;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}

public sealed class DevicePermissionEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public Guid DeviceId { get; set; }
    public DevicePermission Permissions { get; set; }
    public bool AllowUnattendedAccess { get; set; }
    public DateTimeOffset GrantedAt { get; set; }

    public UserEntity User { get; set; } = null!;
    public DeviceEntity Device { get; set; } = null!;
}

public sealed class SessionEntity
{
    public Guid Id { get; set; }
    public Guid HostDeviceId { get; set; }
    public Guid ControllerUserId { get; set; }
    public Guid ControllerDeviceId { get; set; }
    public string ControllerDeviceName { get; set; } = string.Empty;
    public SessionState State { get; set; }
    public bool RelayOnlyEnforced { get; set; } = true;
    public string? SelectedCandidateType { get; set; }
    public string? SelectedRelayAddress { get; set; }
    public bool RequestUnattended { get; set; }
    public string? HostPublicIp { get; set; }
    public string? HostPrivateIp { get; set; }
    public string? ControllerPublicIp { get; set; }
    public string? ControllerPrivateIp { get; set; }
    public string? ConnectionMode { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? ConnectedAt { get; set; }
    public DateTimeOffset? EndedAt { get; set; }
    public string? EndReason { get; set; }

    public DeviceEntity HostDevice { get; set; } = null!;
    public UserEntity ControllerUser { get; set; } = null!;
    public ICollection<SessionEventEntity> Events { get; set; } = new List<SessionEventEntity>();
}

public sealed class SessionEventEntity
{
    public Guid Id { get; set; }
    public Guid SessionId { get; set; }
    public SessionState PreviousState { get; set; }
    public SessionState NewState { get; set; }
    public string ActorIdentity { get; set; } = string.Empty;
    public string Note { get; set; } = string.Empty;
    public DateTimeOffset OccurredAt { get; set; }

    public SessionEntity Session { get; set; } = null!;
}

public sealed class AuditEventEntity
{
    public Guid Id { get; set; }
    public string EventType { get; set; } = string.Empty;
    public Guid? ActorUserId { get; set; }
    public string ActorEmail { get; set; } = string.Empty;
    public Guid? TargetDeviceId { get; set; }
    public Guid? SessionId { get; set; }
    public string Summary { get; set; } = string.Empty;
    public DateTimeOffset OccurredAt { get; set; }
}

public sealed class AuthenticationEventEntity
{
    public Guid Id { get; set; }
    public string SubjectType { get; set; } = string.Empty; // "User" | "Device"
    public string SubjectIdentifier { get; set; } = string.Empty;
    public bool Succeeded { get; set; }
    public string FailureReason { get; set; } = string.Empty;
    public string RemoteIp { get; set; } = string.Empty;
    public DateTimeOffset OccurredAt { get; set; }
}

public sealed class RevokedCredentialEntity
{
    public Guid Id { get; set; }
    public string CredentialJti { get; set; } = string.Empty;
    public Guid? DeviceId { get; set; }
    public Guid? UserId { get; set; }
    public string Reason { get; set; } = string.Empty;
    public DateTimeOffset RevokedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
}

public sealed class DeploymentSettingEntity
{
    public int Id { get; set; } = 1;
    public string Environment { get; set; } = "Development";
    public string BackendBaseUrl { get; set; } = string.Empty;
    public string TurnHost { get; set; } = string.Empty;
    public int TurnPort { get; set; } = 3478;
    public string TurnTransport { get; set; } = "udp";
    public string TurnRealm { get; set; } = "remotedesktop.local";
    public bool RelayOnly { get; set; }
    public string? StunUrls { get; set; }
    public string? ReplacementBackendBaseUrl { get; set; }
    public string? PreviousBackendBaseUrl { get; set; }
    public string MigrationStatus { get; set; } = "None";
    public long ConfigVersion { get; set; } = 1;
    public DateTimeOffset? MigrationStartedAt { get; set; }
    public DateTimeOffset? MigrationCompletedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class ControllerDeviceEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string UserEmail { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public string OperatingSystem { get; set; } = string.Empty;
    public string AppVersion { get; set; } = string.Empty;
    public string PublicKeyFingerprint { get; set; } = string.Empty;
    public ControllerTrustStatus TrustStatus { get; set; } = ControllerTrustStatus.PendingApproval;
    public DateTimeOffset RegisteredAt { get; set; }
    public DateTimeOffset? LastSeenAt { get; set; }
    public DateTimeOffset? ApprovedAt { get; set; }
    public string? ApprovedByEmail { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? RevokedByEmail { get; set; }
    public string? RevocationReason { get; set; }
    public string? LastObservedPublicIp { get; set; }
    public string? LastReportedPrivateIp { get; set; }
    public string? LastIntermediaryProxyIp { get; set; }
    public DateTimeOffset? FirstObservedNetworkAt { get; set; }
    public DateTimeOffset? LastObservedNetworkAt { get; set; }

    public UserEntity User { get; set; } = null!;
}

public sealed class ControllerActivationKeyEntity
{
    public Guid Id { get; set; }
    public string KeyHash { get; set; } = string.Empty;
    public string KeyPreview { get; set; } = string.Empty;
    public Guid IssuedByUserId { get; set; }
    public string IssuedByEmail { get; set; } = string.Empty;
    public string TargetRole { get; set; } = AppRoles.Controller;
    public string? AssignedEmail { get; set; }
    public int MaxHostQuota { get; set; } = 10;
    public int InitialHostCredits { get; set; } = 10;
    public int MaxUses { get; set; } = 1;
    public int UsedCount { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? RevokedByEmail { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
    public string? Note { get; set; }
}

public sealed class HostCreditTransactionEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public int Delta { get; set; }
    public int BalanceAfter { get; set; }
    public HostCreditTransactionType TransactionType { get; set; }
    public string IdempotencyKey { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public Guid? ActorUserId { get; set; }
    public string ActorEmail { get; set; } = string.Empty;
    public Guid? SessionId { get; set; }
    public Guid? HostDeviceId { get; set; }
    public Guid? CreditCodeId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    public UserEntity User { get; set; } = null!;
}

public sealed class CreditRedemptionCodeEntity
{
    public Guid Id { get; set; }
    public string CodeHash { get; set; } = string.Empty;
    public string CodePreview { get; set; } = string.Empty;
    public int Credits { get; set; }
    public Guid IssuedByUserId { get; set; }
    public string IssuedByEmail { get; set; } = string.Empty;
    public string? Note { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? RevokedByEmail { get; set; }
    public DateTimeOffset? RedeemedAt { get; set; }
    public Guid? RedeemedByUserId { get; set; }
    public string? RedeemedByEmail { get; set; }
}

public sealed class EmailTwoFactorChallengeEntity
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string CodeHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public int AttemptCount { get; set; }
    public int MaxAttempts { get; set; } = 5;
    public int ResendCount { get; set; }
    public DateTimeOffset LastSentAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? InvalidatedAt { get; set; }
    public string RequestedFromIp { get; set; } = string.Empty;

    public UserEntity User { get; set; } = null!;
}

public sealed class NetworkObservationEntity
{
    public Guid Id { get; set; }
    public string EntityKind { get; set; } = string.Empty; // "Host" | "Controller"
    public Guid DeviceId { get; set; }
    public string DeviceName { get; set; } = string.Empty;
    public Guid? UserId { get; set; }
    public Guid? SessionId { get; set; }
    public string? ObservedPublicIp { get; set; }
    public string? ReportedPrivateIp { get; set; }
    public string? TurnRelayAddress { get; set; }
    public string? IntermediaryProxyAddress { get; set; }
    public string ConnectionMode { get; set; } = "ControlPlaneHttps";
    public DateTimeOffset FirstObservedAt { get; set; }
    public DateTimeOffset LastObservedAt { get; set; }
    public bool IsCurrent { get; set; } = true;
}

public sealed class ApplicationDbContext : DbContext
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options) { }

    public DbSet<UserEntity> Users => Set<UserEntity>();
    public DbSet<UserMfaEntity> UserMfa => Set<UserMfaEntity>();
    public DbSet<UserMfaRecoveryCodeEntity> UserMfaRecoveryCodes => Set<UserMfaRecoveryCodeEntity>();
    public DbSet<SystemBootstrapEntity> SystemBootstraps => Set<SystemBootstrapEntity>();
    public DbSet<RefreshTokenEntity> RefreshTokens => Set<RefreshTokenEntity>();
    public DbSet<EmailVerificationTokenEntity> EmailVerificationTokens => Set<EmailVerificationTokenEntity>();
    public DbSet<PasswordResetTokenEntity> PasswordResetTokens => Set<PasswordResetTokenEntity>();
    public DbSet<DeviceEntity> Devices => Set<DeviceEntity>();
    public DbSet<DeviceKeyEntity> DeviceKeys => Set<DeviceKeyEntity>();
    public DbSet<DeviceChallengeEntity> DeviceChallenges => Set<DeviceChallengeEntity>();
    public DbSet<EnrolmentTokenEntity> EnrolmentTokens => Set<EnrolmentTokenEntity>();
    public DbSet<EnrolmentPackageEntity> EnrolmentPackages => Set<EnrolmentPackageEntity>();
    public DbSet<DevicePermissionEntity> DevicePermissions => Set<DevicePermissionEntity>();
    public DbSet<SessionEntity> Sessions => Set<SessionEntity>();
    public DbSet<SessionEventEntity> SessionEvents => Set<SessionEventEntity>();
    public DbSet<AuditEventEntity> AuditEvents => Set<AuditEventEntity>();
    public DbSet<AuthenticationEventEntity> AuthenticationEvents => Set<AuthenticationEventEntity>();
    public DbSet<RevokedCredentialEntity> RevokedCredentials => Set<RevokedCredentialEntity>();
    public DbSet<DeploymentSettingEntity> DeploymentSettings => Set<DeploymentSettingEntity>();
    public DbSet<ControllerDeviceEntity> ControllerDevices => Set<ControllerDeviceEntity>();
    public DbSet<ControllerActivationKeyEntity> ControllerActivationKeys => Set<ControllerActivationKeyEntity>();
    public DbSet<NetworkObservationEntity> NetworkObservations => Set<NetworkObservationEntity>();
    public DbSet<HostIdentityProfileEntity> HostIdentityProfiles => Set<HostIdentityProfileEntity>();
    public DbSet<HostProfileBuildEntity> HostProfileBuilds => Set<HostProfileBuildEntity>();
    public DbSet<HostCreditTransactionEntity> HostCreditTransactions => Set<HostCreditTransactionEntity>();
    public DbSet<CreditRedemptionCodeEntity> CreditRedemptionCodes => Set<CreditRedemptionCodeEntity>();
    public DbSet<EmailTwoFactorChallengeEntity> EmailTwoFactorChallenges => Set<EmailTwoFactorChallengeEntity>();

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        EnforceRoleAndSingleAdministratorInvariants();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override async Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        await EnforceRoleAndSingleAdministratorInvariantsAsync(cancellationToken);
        return await base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    private void EnforceRoleAndSingleAdministratorInvariants()
    {
        ValidateChangedEntities(out var candidateAdmins);
        if (candidateAdmins.Count == 0)
            return;

        if (candidateAdmins.Count > 1)
            throw new DbUpdateException("Single-Administrator constraint violation: only one Administrator account may exist.");

        var candidateId = candidateAdmins[0];
        var existingOtherAdmin = Users.AsNoTracking()
            .Any(u => u.Role == AppRoles.Administrator && u.Id != candidateId);
        if (existingOtherAdmin)
            throw new DbUpdateException("Single-Administrator constraint violation: an Administrator account already exists.");
    }

    private async Task EnforceRoleAndSingleAdministratorInvariantsAsync(CancellationToken cancellationToken)
    {
        ValidateChangedEntities(out var candidateAdmins);
        if (candidateAdmins.Count == 0)
            return;

        if (candidateAdmins.Count > 1)
            throw new DbUpdateException("Single-Administrator constraint violation: only one Administrator account may exist.");

        var candidateId = candidateAdmins[0];
        var existingOtherAdmin = await Users.AsNoTracking()
            .AnyAsync(u => u.Role == AppRoles.Administrator && u.Id != candidateId, cancellationToken);
        if (existingOtherAdmin)
            throw new DbUpdateException("Single-Administrator constraint violation: an Administrator account already exists.");
    }

    private void ValidateChangedEntities(out List<Guid> candidateAdmins)
    {
        candidateAdmins = new List<Guid>();

        foreach (var entry in ChangeTracker.Entries<UserEntity>())
        {
            if (entry.State is not (EntityState.Added or EntityState.Modified))
                continue;

            var role = entry.Entity.Role;
            if (!string.Equals(role, AppRoles.Administrator, StringComparison.Ordinal)
                && !string.Equals(role, AppRoles.Controller, StringComparison.Ordinal))
            {
                throw new DbUpdateException(
                    $"Invalid user role '{role}'. Only '{AppRoles.Administrator}' and '{AppRoles.Controller}' are permitted.");
            }

            if (string.Equals(role, AppRoles.Administrator, StringComparison.Ordinal))
            {
                candidateAdmins.Add(entry.Entity.Id);
            }
        }

        foreach (var entry in ChangeTracker.Entries<ControllerActivationKeyEntity>())
        {
            if (entry.State is not (EntityState.Added or EntityState.Modified))
                continue;

            if (!string.Equals(entry.Entity.TargetRole, AppRoles.Controller, StringComparison.Ordinal))
            {
                throw new DbUpdateException(
                    $"Invalid activation key target role '{entry.Entity.TargetRole}'. Activation keys may only provision '{AppRoles.Controller}' accounts.");
            }
        }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<UserEntity>(e =>
        {
            e.ToTable("users", t =>
            {
                t.HasCheckConstraint("CK_users_Role_Valid", "\"Role\" IN ('Administrator', 'Controller')");
            });
            e.HasKey(x => x.Id);
            e.Property(x => x.Email).HasMaxLength(256).IsRequired();
            e.Property(x => x.Username).HasMaxLength(64).IsRequired().HasDefaultValue(string.Empty);
            e.Property(x => x.DisplayName).HasMaxLength(128).IsRequired();
            e.Property(x => x.PasswordHash).HasMaxLength(512).IsRequired();
            e.Property(x => x.Role).HasMaxLength(32).IsRequired().HasDefaultValue(AppRoles.Controller);
            e.Property(x => x.EmailTwoFactorEnabled).HasDefaultValue(false);
            e.Property(x => x.EmailVerified).HasDefaultValue(false);
            e.Property(x => x.SecurityStamp).HasMaxLength(64).IsRequired().HasDefaultValue(string.Empty);
            e.Property(x => x.MaxHostQuota).HasDefaultValue(10);
            e.Property(x => x.HostCreditBalance).HasDefaultValue(0);
            e.HasIndex(x => x.Email).IsUnique();
            e.HasIndex(x => x.Username);
            e.HasIndex(x => x.Role)
                .HasDatabaseName("IX_users_SingleAdministrator")
                .IsUnique()
                .HasFilter("\"Role\" = 'Administrator'");
        });

        modelBuilder.Entity<SystemBootstrapEntity>(e =>
        {
            e.ToTable("system_bootstrap");
            e.HasKey(x => x.Key);
            e.Property(x => x.Key).HasMaxLength(64).IsRequired();
            e.Property(x => x.ClaimedByEmail).HasMaxLength(256).IsRequired();
        });

        modelBuilder.Entity<UserMfaEntity>(e =>
        {
            e.ToTable("user_mfa");
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.UserId).IsUnique();
            e.HasOne(x => x.User)
                .WithOne(u => u.Mfa)
                .HasForeignKey<UserMfaEntity>(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<UserMfaRecoveryCodeEntity>(e =>
        {
            e.ToTable("user_mfa_recovery_codes");
            e.HasKey(x => x.Id);
            e.Property(x => x.CodeHash).HasMaxLength(128).IsRequired();
            e.HasIndex(x => new { x.UserId, x.CodeHash }).IsUnique();
            e.HasOne(x => x.User)
                .WithMany()
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<RefreshTokenEntity>(e =>
        {
            e.ToTable("refresh_tokens");
            e.HasKey(x => x.Id);
            e.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.ReplacedByTokenHash).HasMaxLength(128);
            e.Property(x => x.CreatedByIp).HasMaxLength(64).IsRequired();
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasOne(x => x.User)
                .WithMany(u => u.RefreshTokens)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<EmailVerificationTokenEntity>(e =>
        {
            e.ToTable("email_verification_tokens");
            e.HasKey(x => x.Id);
            e.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.RequestedFromIp).HasMaxLength(64).IsRequired();
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.ExpiresAt);
            e.HasOne(x => x.User)
                .WithMany(u => u.EmailVerificationTokens)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<PasswordResetTokenEntity>(e =>
        {
            e.ToTable("password_reset_tokens");
            e.HasKey(x => x.Id);
            e.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.RequestedFromIp).HasMaxLength(64).IsRequired();
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.ExpiresAt);
            e.HasOne(x => x.User)
                .WithMany(u => u.PasswordResetTokens)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<DeviceEntity>(e =>
        {
            e.ToTable("devices");
            e.HasKey(x => x.Id);
            e.Property(x => x.DisplayName).HasMaxLength(128).IsRequired();
            e.Property(x => x.OperatingSystem).HasMaxLength(128).IsRequired();
            e.Property(x => x.AppVersion).HasMaxLength(64).IsRequired();
            e.Property(x => x.PreferredEncoder).HasMaxLength(128).IsRequired();
            e.Property(x => x.OwnerEmail).HasMaxLength(256);
            e.Property(x => x.MachineHardwareId).HasMaxLength(128);
            e.Property(x => x.EnrolmentMode).HasMaxLength(32).IsRequired();
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.ConsentedPermissions).HasDefaultValue(DevicePermissionBundles.StandardRemoteControl);
            e.Property(x => x.ConsentedUnattendedAccess).HasDefaultValue(false);
            e.Property(x => x.LastObservedPublicIp).HasMaxLength(64);
            e.Property(x => x.LastReportedPrivateIp).HasMaxLength(64);
            e.Property(x => x.LastIntermediaryProxyIp).HasMaxLength(64);
            e.HasIndex(x => x.MachineHardwareId);
            e.HasIndex(x => x.OwnerUserId);
        });

        modelBuilder.Entity<DeviceKeyEntity>(e =>
        {
            e.ToTable("device_keys");
            e.HasKey(x => x.Id);
            e.Property(x => x.PublicKeyBase64).HasMaxLength(1024).IsRequired();
            e.Property(x => x.Fingerprint).HasMaxLength(64).IsRequired();
            e.HasIndex(x => x.Fingerprint).IsUnique();
            e.HasOne(x => x.Device)
                .WithMany(d => d.Keys)
                .HasForeignKey(x => x.DeviceId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<DeviceChallengeEntity>(e =>
        {
            e.ToTable("device_challenges");
            e.HasKey(x => x.Id);
            e.Property(x => x.NonceHash).HasMaxLength(128).IsRequired();
            e.HasIndex(x => x.NonceHash).IsUnique();
            e.HasIndex(x => new { x.DeviceId, x.ExpiresAt });
            e.HasOne(x => x.Device)
                .WithMany(d => d.Challenges)
                .HasForeignKey(x => x.DeviceId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<EnrolmentTokenEntity>(e =>
        {
            e.ToTable("enrolment_tokens");
            e.HasKey(x => x.Id);
            e.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.TokenPreview).HasMaxLength(32).IsRequired();
            e.Property(x => x.IssuedByEmail).HasMaxLength(256).IsRequired();
            e.Property(x => x.IssuedByDisplayName).HasMaxLength(128);
            e.Property(x => x.ControllerDeviceName).HasMaxLength(128);
            e.Property(x => x.OrganisationName).HasMaxLength(128);
            e.Property(x => x.ConfiguredBackendUrl).HasMaxLength(256);
            e.Property(x => x.OwnerEmail).HasMaxLength(256);
            e.Property(x => x.TargetDeviceName).HasMaxLength(128);
            e.Property(x => x.RevokedByEmail).HasMaxLength(256);
            e.Property(x => x.GrantedPermissions).HasDefaultValue(DevicePermissionBundles.StandardRemoteControl);
            e.Property(x => x.LifecycleState).HasConversion<string>().HasMaxLength(32).HasDefaultValue(InvitationLifecycleState.Created);
            e.Property(x => x.DownloadCount).HasDefaultValue(0);
            e.Property(x => x.LastLifecycleError).HasMaxLength(512);
            e.Property(x => x.HostProfileName).HasMaxLength(128);
            e.Property(x => x.MaxUses).HasDefaultValue(1);
            e.Property(x => x.UsedCount).HasDefaultValue(0);
            e.Property(x => x.LimitMode).HasConversion<string>().HasMaxLength(32).HasDefaultValue(InvitationLimitMode.TotalConnections);
            e.Property(x => x.IsReusable).HasDefaultValue(false);
            e.Property(x => x.Notes).HasMaxLength(512);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.PackageId);
            e.HasIndex(x => x.LifecycleState);
            e.HasIndex(x => x.HostProfileId);
            e.HasIndex(x => x.HostBuildId);
        });

        modelBuilder.Entity<EnrolmentPackageEntity>(e =>
        {
            e.ToTable("enrolment_packages");
            e.HasKey(x => x.Id);
            e.Property(x => x.TargetDeviceName).HasMaxLength(128).IsRequired();
            e.Property(x => x.OwnerEmail).HasMaxLength(256).IsRequired();
            e.HasIndex(x => x.TokenId).IsUnique();
            e.HasIndex(x => x.OwnerUserId);
        });

        modelBuilder.Entity<DevicePermissionEntity>(e =>
        {
            e.ToTable("device_permissions");
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.UserId, x.DeviceId }).IsUnique();
            e.HasOne(x => x.User)
                .WithMany(u => u.Permissions)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasOne(x => x.Device)
                .WithMany(d => d.Permissions)
                .HasForeignKey(x => x.DeviceId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<SessionEntity>(e =>
        {
            e.ToTable("sessions");
            e.HasKey(x => x.Id);
            e.Property(x => x.ControllerDeviceName).HasMaxLength(128).IsRequired();
            e.Property(x => x.State).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.SelectedCandidateType).HasMaxLength(32);
            e.Property(x => x.SelectedRelayAddress).HasMaxLength(256);
            e.Property(x => x.HostPublicIp).HasMaxLength(64);
            e.Property(x => x.HostPrivateIp).HasMaxLength(64);
            e.Property(x => x.ControllerPublicIp).HasMaxLength(64);
            e.Property(x => x.ControllerPrivateIp).HasMaxLength(64);
            e.Property(x => x.ConnectionMode).HasMaxLength(32);
            e.Property(x => x.EndReason).HasMaxLength(512);
            e.HasIndex(x => x.HostDeviceId);
            e.HasIndex(x => x.ControllerUserId);
            e.HasOne(x => x.HostDevice)
                .WithMany(d => d.HostSessions)
                .HasForeignKey(x => x.HostDeviceId)
                .OnDelete(DeleteBehavior.Restrict);
            e.HasOne(x => x.ControllerUser)
                .WithMany()
                .HasForeignKey(x => x.ControllerUserId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<SessionEventEntity>(e =>
        {
            e.ToTable("session_events");
            e.HasKey(x => x.Id);
            e.Property(x => x.PreviousState).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.NewState).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.ActorIdentity).HasMaxLength(256).IsRequired();
            e.Property(x => x.Note).HasMaxLength(512).IsRequired();
            e.HasIndex(x => x.SessionId);
            e.HasOne(x => x.Session)
                .WithMany(s => s.Events)
                .HasForeignKey(x => x.SessionId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AuditEventEntity>(e =>
        {
            e.ToTable("audit_events");
            e.HasKey(x => x.Id);
            e.Property(x => x.EventType).HasMaxLength(64).IsRequired();
            e.Property(x => x.ActorEmail).HasMaxLength(256).IsRequired();
            e.Property(x => x.Summary).HasMaxLength(1024).IsRequired();
            e.HasIndex(x => x.OccurredAt);
        });

        modelBuilder.Entity<AuthenticationEventEntity>(e =>
        {
            e.ToTable("authentication_events");
            e.HasKey(x => x.Id);
            e.Property(x => x.SubjectType).HasMaxLength(32).IsRequired();
            e.Property(x => x.SubjectIdentifier).HasMaxLength(256).IsRequired();
            e.Property(x => x.FailureReason).HasMaxLength(512).IsRequired();
            e.Property(x => x.RemoteIp).HasMaxLength(64).IsRequired();
            e.HasIndex(x => x.OccurredAt);
        });

        modelBuilder.Entity<RevokedCredentialEntity>(e =>
        {
            e.ToTable("revoked_credentials");
            e.HasKey(x => x.Id);
            e.Property(x => x.CredentialJti).HasMaxLength(128).IsRequired();
            e.Property(x => x.Reason).HasMaxLength(512).IsRequired();
            e.HasIndex(x => x.CredentialJti).IsUnique();
            e.HasIndex(x => x.DeviceId);
        });

        modelBuilder.Entity<DeploymentSettingEntity>(e =>
        {
            e.ToTable("deployment_settings");
            e.HasKey(x => x.Id);
            e.Property(x => x.Environment).HasMaxLength(32).IsRequired();
            e.Property(x => x.BackendBaseUrl).HasMaxLength(256).IsRequired();
            e.Property(x => x.TurnHost).HasMaxLength(256).IsRequired();
            e.Property(x => x.TurnTransport).HasMaxLength(16).IsRequired();
            e.Property(x => x.TurnRealm).HasMaxLength(256).IsRequired();
            e.Property(x => x.RelayOnly).HasDefaultValue(false);
            e.Property(x => x.StunUrls).HasMaxLength(1024);
            e.Property(x => x.ReplacementBackendBaseUrl).HasMaxLength(256);
            e.Property(x => x.PreviousBackendBaseUrl).HasMaxLength(256);
            e.Property(x => x.MigrationStatus).HasMaxLength(32).IsRequired().HasDefaultValue("None");
            e.Property(x => x.ConfigVersion).HasDefaultValue(1L);
        });

        modelBuilder.Entity<ControllerDeviceEntity>(e =>
        {
            e.ToTable("controller_devices");
            e.HasKey(x => x.Id);
            e.Property(x => x.UserEmail).HasMaxLength(256).IsRequired();
            e.Property(x => x.DeviceName).HasMaxLength(128).IsRequired();
            e.Property(x => x.OperatingSystem).HasMaxLength(128).IsRequired();
            e.Property(x => x.AppVersion).HasMaxLength(64).IsRequired();
            e.Property(x => x.PublicKeyFingerprint).HasMaxLength(64).IsRequired();
            e.Property(x => x.TrustStatus).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.ApprovedByEmail).HasMaxLength(256);
            e.Property(x => x.RevokedByEmail).HasMaxLength(256);
            e.Property(x => x.RevocationReason).HasMaxLength(512);
            e.Property(x => x.LastObservedPublicIp).HasMaxLength(64);
            e.Property(x => x.LastReportedPrivateIp).HasMaxLength(64);
            e.Property(x => x.LastIntermediaryProxyIp).HasMaxLength(64);
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.TrustStatus);
            e.HasOne(x => x.User)
                .WithMany()
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ControllerActivationKeyEntity>(e =>
        {
            e.ToTable("controller_activation_keys", t =>
            {
                t.HasCheckConstraint("CK_controller_activation_keys_TargetRole_ControllerOnly", "\"TargetRole\" = 'Controller'");
            });
            e.HasKey(x => x.Id);
            e.Property(x => x.KeyHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.KeyPreview).HasMaxLength(32).IsRequired();
            e.Property(x => x.IssuedByEmail).HasMaxLength(256).IsRequired();
            e.Property(x => x.TargetRole).HasMaxLength(32).IsRequired().HasDefaultValue(AppRoles.Controller);
            e.Property(x => x.AssignedEmail).HasMaxLength(256);
            e.Property(x => x.InitialHostCredits).HasDefaultValue(10);
            e.Property(x => x.RevokedByEmail).HasMaxLength(256);
            e.Property(x => x.Note).HasMaxLength(512);
            e.HasIndex(x => x.KeyHash).IsUnique();
            e.HasIndex(x => x.ExpiresAt);
        });

        modelBuilder.Entity<NetworkObservationEntity>(e =>
        {
            e.ToTable("network_observations");
            e.HasKey(x => x.Id);
            e.Property(x => x.EntityKind).HasMaxLength(32).IsRequired();
            e.Property(x => x.DeviceName).HasMaxLength(128).IsRequired();
            e.Property(x => x.ObservedPublicIp).HasMaxLength(64);
            e.Property(x => x.ReportedPrivateIp).HasMaxLength(64);
            e.Property(x => x.TurnRelayAddress).HasMaxLength(256);
            e.Property(x => x.IntermediaryProxyAddress).HasMaxLength(256);
            e.Property(x => x.ConnectionMode).HasMaxLength(32).IsRequired();
            e.HasIndex(x => new { x.EntityKind, x.DeviceId, x.IsCurrent });
            e.HasIndex(x => x.LastObservedAt);
            e.HasIndex(x => x.SessionId);
        });

        modelBuilder.Entity<HostIdentityProfileEntity>(e =>
        {
            e.ToTable("host_identity_profiles");
            e.HasKey(x => x.Id);
            e.Property(x => x.OwnerEmail).HasMaxLength(256).IsRequired();
            e.Property(x => x.ProfileName).HasMaxLength(128).IsRequired();
            e.Property(x => x.Version).HasDefaultValue(1);
            e.Property(x => x.IsArchived).HasDefaultValue(false);
            e.Property(x => x.BrandingJson).IsRequired();
            e.Property(x => x.CustomIconFileName).HasMaxLength(128);
            e.Property(x => x.CustomIconSha256).HasMaxLength(128);
            e.Property(x => x.CustomIconStoragePath).HasMaxLength(512);
            e.HasIndex(x => x.OwnerUserId);
            e.HasIndex(x => new { x.OwnerUserId, x.IsArchived });
            e.HasOne(x => x.OwnerUser)
                .WithMany()
                .HasForeignKey(x => x.OwnerUserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<HostProfileBuildEntity>(e =>
        {
            e.ToTable("host_profile_builds");
            e.HasKey(x => x.Id);
            e.Property(x => x.Status).HasMaxLength(32).IsRequired().HasDefaultValue("Pending");
            e.Property(x => x.Mode).HasMaxLength(64).IsRequired().HasDefaultValue("Unavailable");
            e.Property(x => x.ExecutableFileName).HasMaxLength(128).IsRequired();
            e.Property(x => x.BrandingSnapshotJson).IsRequired();
            e.Property(x => x.ArtifactFileName).HasMaxLength(160);
            e.Property(x => x.ArtifactStoragePath).HasMaxLength(512);
            e.Property(x => x.StagedPackageDirectory).HasMaxLength(512);
            e.Property(x => x.ArtifactSha256).HasMaxLength(128);
            e.Property(x => x.ErrorMessage).HasMaxLength(1024);
            e.HasIndex(x => x.ProfileId);
            e.HasIndex(x => new { x.ProfileId, x.CreatedAt });
            e.HasOne(x => x.Profile)
                .WithMany(p => p.Builds)
                .HasForeignKey(x => x.ProfileId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<HostCreditTransactionEntity>(e =>
        {
            e.ToTable("host_credit_transactions");
            e.HasKey(x => x.Id);
            e.Property(x => x.TransactionType).HasConversion<string>().HasMaxLength(32).IsRequired();
            e.Property(x => x.IdempotencyKey).HasMaxLength(128).IsRequired();
            e.Property(x => x.Reason).HasMaxLength(512).IsRequired();
            e.Property(x => x.ActorEmail).HasMaxLength(256).IsRequired();
            e.HasIndex(x => x.IdempotencyKey).IsUnique();
            e.HasIndex(x => new { x.UserId, x.CreatedAt });
            e.HasOne(x => x.User)
                .WithMany(u => u.CreditTransactions)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<CreditRedemptionCodeEntity>(e =>
        {
            e.ToTable("credit_redemption_codes");
            e.HasKey(x => x.Id);
            e.Property(x => x.CodeHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.CodePreview).HasMaxLength(32).IsRequired();
            e.Property(x => x.IssuedByEmail).HasMaxLength(256).IsRequired();
            e.Property(x => x.Note).HasMaxLength(512);
            e.Property(x => x.RevokedByEmail).HasMaxLength(256);
            e.Property(x => x.RedeemedByEmail).HasMaxLength(256);
            e.HasIndex(x => x.CodeHash).IsUnique();
            e.HasIndex(x => x.ExpiresAt);
        });

        modelBuilder.Entity<EmailTwoFactorChallengeEntity>(e =>
        {
            e.ToTable("email_two_factor_challenges");
            e.HasKey(x => x.Id);
            e.Property(x => x.CodeHash).HasMaxLength(128).IsRequired();
            e.Property(x => x.AttemptCount).HasDefaultValue(0);
            e.Property(x => x.MaxAttempts).HasDefaultValue(5);
            e.Property(x => x.ResendCount).HasDefaultValue(0);
            e.Property(x => x.RequestedFromIp).HasMaxLength(64).IsRequired();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.ExpiresAt);
            e.HasOne(x => x.User)
                .WithMany(u => u.EmailTwoFactorChallenges)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
