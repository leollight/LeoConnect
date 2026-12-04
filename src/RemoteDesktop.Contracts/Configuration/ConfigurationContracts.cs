using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;

namespace RemoteDesktop.Contracts.Configuration;

public sealed record TurnEndpointDto(
    string Host,
    int Port,
    string Transport,
    string Realm);

public sealed record RuntimeConfigurationDto(
    string Environment,
    string BackendBaseUrl,
    string SignallingHubUrl,
    bool RelayOnly,
    bool TurnConfigured,
    TurnEndpointDto? Turn,
    IReadOnlyList<string>? StunUrls = null,
    SignedServerConfigDto? ServerMigration = null);

public sealed record SignedServerConfigDto(
    string ActiveBackendBaseUrl,
    string? ReplacementBackendBaseUrl,
    string MigrationStatus,
    long ConfigVersion,
    DateTimeOffset IssuedAtUtc,
    string SignatureBase64);

public sealed record ServerMigrationStatusDto(
    string CurrentBackendBaseUrl,
    string? ReplacementBackendBaseUrl,
    string? PreviousBackendBaseUrl,
    string MigrationStatus,
    long ConfigVersion,
    DateTimeOffset? MigrationStartedAt,
    DateTimeOffset? MigrationCompletedAt,
    SignedServerConfigDto SignedConfig);

public sealed record TestServerEndpointRequestDto(string TargetBackendBaseUrl);

public sealed record TestServerEndpointResultDto(
    string TargetBackendBaseUrl,
    bool Reachable,
    bool HealthOk,
    bool AuthStatusOk,
    string? RemoteVersion,
    string Message);

public sealed record StageServerMigrationRequestDto(
    string ReplacementBackendBaseUrl,
    string? Reason = null);

public sealed record CommitOrRollbackMigrationRequestDto(string? Reason = null);

public sealed record RelaySettingsDto(
    string Environment,
    string BackendBaseUrl,
    string TurnHost,
    int TurnPort,
    string TurnTransport,
    string TurnRealm,
    bool RelayOnly,
    IReadOnlyList<string>? StunUrls = null);

public sealed record UpdateRelaySettingsDto(
    string Environment,
    string? BackendBaseUrl,
    string? TurnHost,
    int? TurnPort,
    string? TurnTransport,
    string? TurnRealm,
    bool LoadProfileDefaults = false,
    bool? RelayOnly = null,
    IReadOnlyList<string>? StunUrls = null);

public sealed record ConfigValidationDto(
    string Environment,
    bool Valid,
    bool AdminConfigured,
    bool SessionSecretProvisioned,
    bool TurnConfigured,
    string TurnStatus,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<string> Errors);

public sealed record OverviewDto(
    IReadOnlyList<Authentication.UserDto> Users,
    IReadOnlyList<DeviceDto> Devices,
    IReadOnlyList<PermissionDto> Permissions,
    IReadOnlyList<SessionDto> Sessions,
    IReadOnlyList<AuditEventDto> AuditEvents,
    RelaySettingsDto RelayConfig,
    ConfigValidationDto ConfigValidation,
    IReadOnlyList<EnrolmentTokenDto> EnrolmentTokens,
    IReadOnlyList<EnrolmentPackageDto>? EnrolmentPackages = null,
    IReadOnlyList<ControllerDeviceDto>? ControllerDevices = null);
