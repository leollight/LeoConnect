using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Infrastructure.Persistence;

namespace RemoteDesktop.Backend.Services;

public sealed class ServerMigrationService
{
    private readonly ApplicationDbContext _db;
    private readonly LoadedSigningKey _signingKey;
    private readonly IEffectiveRelayService _relayService;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IHostEnvironment _environment;
    private readonly ControlPlaneNotifier _notifier;

    public ServerMigrationService(
        ApplicationDbContext db,
        LoadedSigningKey signingKey,
        IEffectiveRelayService relayService,
        IHttpClientFactory httpClientFactory,
        IHostEnvironment environment,
        ControlPlaneNotifier notifier)
    {
        _db = db;
        _signingKey = signingKey;
        _relayService = relayService;
        _httpClientFactory = httpClientFactory;
        _environment = environment;
        _notifier = notifier;
    }

    public static bool TryValidateEndpointUrl(string? rawUrl, bool allowHttpLoopback, out string normalizedUrl, out string error)
    {
        normalizedUrl = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            error = "A replacement server URL is required.";
            return false;
        }

        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
        {
            error = "Replacement server URL is not a valid absolute URL.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            error = "Server URL must contain only scheme, host, and optional port (no credentials, query, or fragment).";
            return false;
        }

        if (uri.Scheme == Uri.UriSchemeHttps)
        {
            normalizedUrl = uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
            return true;
        }

        if (allowHttpLoopback && uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)
        {
            normalizedUrl = uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
            return true;
        }

        error = "Replacement server URL must use HTTPS (HTTP is permitted only for loopback development testing).";
        return false;
    }

    public static string ComputeCanonicalPayload(
        string activeBackendBaseUrl,
        string? replacementBackendBaseUrl,
        string migrationStatus,
        long configVersion,
        DateTimeOffset issuedAtUtc) =>
        $"{activeBackendBaseUrl.Trim().TrimEnd('/')}|{replacementBackendBaseUrl?.Trim().TrimEnd('/') ?? string.Empty}|{migrationStatus.Trim()}|{configVersion}|{issuedAtUtc.ToUnixTimeSeconds()}";

    public static string SignPayload(string canonicalPayload, string secretKey)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes($"LeoConnect.ServerMigration.v1:{secretKey}"));
        var mac = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonicalPayload));
        return Convert.ToBase64String(mac);
    }

    public static bool VerifySignedConfig(SignedServerConfigDto config, string secretKey)
    {
        if (config is null || string.IsNullOrWhiteSpace(config.SignatureBase64))
            return false;

        var canonical = ComputeCanonicalPayload(
            config.ActiveBackendBaseUrl,
            config.ReplacementBackendBaseUrl,
            config.MigrationStatus,
            config.ConfigVersion,
            config.IssuedAtUtc);
        var expected = SignPayload(canonical, secretKey);
        try
        {
            var a = Convert.FromBase64String(expected);
            var b = Convert.FromBase64String(config.SignatureBase64);
            return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
        }
        catch
        {
            return false;
        }
    }

    public async Task<SignedServerConfigDto> BuildSignedConfigAsync(string fallbackRequestOrigin, CancellationToken ct = default)
    {
        var setting = await _db.DeploymentSettings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, ct);
        var effective = await _relayService.GetEffectiveOptionsAsync(ct);
        var activeUrl = !string.IsNullOrWhiteSpace(setting?.BackendBaseUrl)
            ? setting.BackendBaseUrl.TrimEnd('/')
            : (!string.IsNullOrWhiteSpace(effective.PublicBaseUrl) ? effective.PublicBaseUrl.TrimEnd('/') : fallbackRequestOrigin.TrimEnd('/'));
        var replacementUrl = string.IsNullOrWhiteSpace(setting?.ReplacementBackendBaseUrl) ? null : setting.ReplacementBackendBaseUrl.TrimEnd('/');
        var status = string.IsNullOrWhiteSpace(setting?.MigrationStatus) ? "None" : setting.MigrationStatus;
        var version = setting?.ConfigVersion > 0 ? setting.ConfigVersion : 1L;
        var issuedAt = DateTimeOffset.UtcNow;

        var canonical = ComputeCanonicalPayload(activeUrl, replacementUrl, status, version, issuedAt);
        var sig = SignPayload(canonical, _signingKey.Value);
        return new SignedServerConfigDto(activeUrl, replacementUrl, status, version, issuedAt, sig);
    }

    public async Task<ServerMigrationStatusDto> GetStatusAsync(string fallbackRequestOrigin, CancellationToken ct = default)
    {
        var setting = await _db.DeploymentSettings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, ct);
        var signed = await BuildSignedConfigAsync(fallbackRequestOrigin, ct);
        return new ServerMigrationStatusDto(
            signed.ActiveBackendBaseUrl,
            signed.ReplacementBackendBaseUrl,
            setting?.PreviousBackendBaseUrl,
            signed.MigrationStatus,
            signed.ConfigVersion,
            setting?.MigrationStartedAt,
            setting?.MigrationCompletedAt,
            signed);
    }

    public async Task<TestServerEndpointResultDto> TestReplacementEndpointAsync(
        string rawTargetUrl,
        CancellationToken ct = default)
    {
        if (!TryValidateEndpointUrl(rawTargetUrl, allowHttpLoopback: _environment.IsDevelopment(), out var normalized, out var err))
        {
            return new TestServerEndpointResultDto(rawTargetUrl ?? string.Empty, false, false, false, null, err);
        }

        using var client = _httpClientFactory.CreateClient();
        client.Timeout = TimeSpan.FromSeconds(8);

        var healthOk = false;
        var authOk = false;
        string? remoteVersion = null;

        try
        {
            using var healthRes = await client.GetAsync($"{normalized}/api/health", ct);
            if (healthRes.IsSuccessStatusCode)
            {
                var body = await healthRes.Content.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("version", out var vProp))
                    remoteVersion = vProp.GetString();
                healthOk = true;
            }

            using var authRes = await client.GetAsync($"{normalized}/api/auth/status", ct);
            authOk = authRes.IsSuccessStatusCode;

            var ok = healthOk && authOk;
            return new TestServerEndpointResultDto(
                normalized,
                Reachable: true,
                HealthOk: healthOk,
                AuthStatusOk: authOk,
                RemoteVersion: remoteVersion,
                Message: ok
                    ? $"Replacement server '{normalized}' passed health and auth-status validation (version {remoteVersion ?? "unknown"})."
                    : $"Connected to '{normalized}', but readiness probes failed (health={healthOk}, authStatus={authOk}).");
        }
        catch (Exception ex)
        {
            return new TestServerEndpointResultDto(
                normalized,
                Reachable: false,
                HealthOk: false,
                AuthStatusOk: false,
                RemoteVersion: null,
                Message: $"Connection test to '{normalized}' failed: {ex.Message}");
        }
    }

    public async Task<(int StatusCode, string? Error, ServerMigrationStatusDto? Status)> StageMigrationAsync(
        string rawReplacementUrl,
        string? reason,
        string actorEmail,
        string fallbackRequestOrigin,
        CancellationToken ct = default)
    {
        if (!TryValidateEndpointUrl(rawReplacementUrl, allowHttpLoopback: _environment.IsDevelopment(), out var normalized, out var err))
            return (StatusCodes.Status400BadRequest, err, null);

        var now = DateTimeOffset.UtcNow;
        var setting = await GetOrCreateDeploymentSettingAsync(fallbackRequestOrigin, now, ct);

        if (string.Equals(setting.BackendBaseUrl.TrimEnd('/'), normalized, StringComparison.OrdinalIgnoreCase))
            return (StatusCodes.Status409Conflict, "Replacement server URL matches the currently active backend URL.", null);

        setting.ReplacementBackendBaseUrl = normalized;
        setting.MigrationStatus = "Staged";
        setting.ConfigVersion = Math.Max(1, setting.ConfigVersion) + 1;
        setting.MigrationStartedAt = now;
        setting.MigrationCompletedAt = null;
        setting.UpdatedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ServerMigrationStaged",
            ActorEmail = actorEmail,
            Summary = $"Staged backend migration from '{setting.BackendBaseUrl}' to '{normalized}' (ConfigVersion={setting.ConfigVersion}). Reason: {(string.IsNullOrWhiteSpace(reason) ? "Administrator staged migration" : reason.Trim())}",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        return (StatusCodes.Status200OK, null, await GetStatusAsync(fallbackRequestOrigin, ct));
    }

    public async Task<(int StatusCode, string? Error, ServerMigrationStatusDto? Status)> CommitMigrationAsync(
        string? reason,
        string actorEmail,
        string fallbackRequestOrigin,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var setting = await GetOrCreateDeploymentSettingAsync(fallbackRequestOrigin, now, ct);

        if (string.IsNullOrWhiteSpace(setting.ReplacementBackendBaseUrl)
            || !string.Equals(setting.MigrationStatus, "Staged", StringComparison.OrdinalIgnoreCase))
        {
            return (StatusCodes.Status409Conflict, "Stage a validated replacement server URL before activating migration.", null);
        }

        var oldUrl = setting.BackendBaseUrl;
        var newUrl = setting.ReplacementBackendBaseUrl.TrimEnd('/');
        setting.PreviousBackendBaseUrl = oldUrl;
        setting.BackendBaseUrl = newUrl;
        setting.MigrationStatus = "Active";
        setting.ConfigVersion = Math.Max(1, setting.ConfigVersion) + 1;
        setting.MigrationCompletedAt = now;
        setting.UpdatedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ServerMigrationActivated",
            ActorEmail = actorEmail,
            Summary = $"Activated backend migration from '{oldUrl}' to '{newUrl}' (ConfigVersion={setting.ConfigVersion}). Reason: {(string.IsNullOrWhiteSpace(reason) ? "Administrator activated migration" : reason.Trim())}",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        return (StatusCodes.Status200OK, null, await GetStatusAsync(fallbackRequestOrigin, ct));
    }

    public async Task<(int StatusCode, string? Error, ServerMigrationStatusDto? Status)> RollbackMigrationAsync(
        string? reason,
        string actorEmail,
        string fallbackRequestOrigin,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var setting = await GetOrCreateDeploymentSettingAsync(fallbackRequestOrigin, now, ct);

        string restoredUrl;
        if (string.Equals(setting.MigrationStatus, "Active", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(setting.PreviousBackendBaseUrl))
        {
            restoredUrl = setting.PreviousBackendBaseUrl.TrimEnd('/');
            setting.BackendBaseUrl = restoredUrl;
            setting.ReplacementBackendBaseUrl = null;
            setting.MigrationStatus = "RolledBack";
        }
        else if (string.Equals(setting.MigrationStatus, "Staged", StringComparison.OrdinalIgnoreCase))
        {
            restoredUrl = setting.BackendBaseUrl;
            setting.ReplacementBackendBaseUrl = null;
            setting.MigrationStatus = "RolledBack";
        }
        else
        {
            return (StatusCodes.Status409Conflict, "No staged or active migration is available to roll back.", null);
        }

        setting.ConfigVersion = Math.Max(1, setting.ConfigVersion) + 1;
        setting.MigrationCompletedAt = now;
        setting.UpdatedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ServerMigrationRolledBack",
            ActorEmail = actorEmail,
            Summary = $"Rolled back backend migration to '{restoredUrl}' (ConfigVersion={setting.ConfigVersion}). Reason: {(string.IsNullOrWhiteSpace(reason) ? "Administrator initiated rollback" : reason.Trim())}",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        return (StatusCodes.Status200OK, null, await GetStatusAsync(fallbackRequestOrigin, ct));
    }

    private async Task<DeploymentSettingEntity> GetOrCreateDeploymentSettingAsync(
        string fallbackOrigin,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var setting = await _db.DeploymentSettings.FirstOrDefaultAsync(x => x.Id == 1, ct);
        if (setting is null)
        {
            var effective = await _relayService.GetEffectiveOptionsAsync(ct);
            setting = new DeploymentSettingEntity
            {
                Id = 1,
                Environment = _environment.EnvironmentName,
                BackendBaseUrl = !string.IsNullOrWhiteSpace(effective.PublicBaseUrl)
                    ? effective.PublicBaseUrl.TrimEnd('/')
                    : fallbackOrigin.TrimEnd('/'),
                TurnHost = effective.Host,
                TurnPort = effective.Port,
                TurnTransport = effective.Transport,
                TurnRealm = effective.Realm,
                RelayOnly = effective.RelayOnly,
                MigrationStatus = "None",
                ConfigVersion = 1,
                UpdatedAt = now
            };
            _db.DeploymentSettings.Add(setting);
        }
        else if (string.IsNullOrWhiteSpace(setting.BackendBaseUrl))
        {
            setting.BackendBaseUrl = fallbackOrigin.TrimEnd('/');
        }
        return setting;
    }
}
