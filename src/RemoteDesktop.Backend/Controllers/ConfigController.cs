using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Infrastructure.Persistence;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/config")]
[Authorize]
public sealed class ConfigController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly IHostEnvironment _environment;
    private readonly IConfiguration _configuration;
    private readonly IEffectiveRelayService _relayService;
    private readonly ControlPlaneNotifier _notifier;
    private readonly ServerMigrationService _migrationService;

    public ConfigController(
        ApplicationDbContext db,
        IHostEnvironment environment,
        IConfiguration configuration,
        IEffectiveRelayService relayService,
        ControlPlaneNotifier notifier,
        ServerMigrationService migrationService)
    {
        _db = db;
        _environment = environment;
        _configuration = configuration;
        _relayService = relayService;
        _notifier = notifier;
        _migrationService = migrationService;
    }

    [HttpGet("runtime")]
    public async Task<ActionResult<RuntimeConfigurationDto>> GetRuntimeConfiguration(CancellationToken cancellationToken)
    {
        var effective = await _relayService.GetEffectiveOptionsAsync(cancellationToken);
        var fallbackOrigin = $"{Request.Scheme}://{Request.Host}".TrimEnd('/');
        var baseUrl = !string.IsNullOrWhiteSpace(effective.PublicBaseUrl)
            ? effective.PublicBaseUrl.TrimEnd('/')
            : fallbackOrigin;
        var hubUrl = $"{baseUrl}/hubs/signalling";

        var isAdmin = User.IsInRole(AppRoles.Administrator);
        var isDevice = string.Equals(User.FindFirst("participant_type")?.Value, "device", StringComparison.OrdinalIgnoreCase);

        // Server-side TURN SharedSecret is never returned; internal TURN host/realm details are reserved for Administrator/Host.
        TurnEndpointDto? turnEndpoint = effective.IsConfigured && (isAdmin || isDevice)
            ? new TurnEndpointDto(
                effective.Host,
                effective.Port,
                effective.Transport,
                effective.Realm)
            : null;

        var signedMigration = await _migrationService.BuildSignedConfigAsync(fallbackOrigin, cancellationToken);

        return Ok(new RuntimeConfigurationDto(
            Environment: _environment.EnvironmentName,
            BackendBaseUrl: baseUrl,
            SignallingHubUrl: hubUrl,
            RelayOnly: effective.RelayOnly,
            TurnConfigured: effective.IsConfigured,
            Turn: turnEndpoint,
            StunUrls: isAdmin || isDevice ? effective.BuildStunUris() : Array.Empty<string>(),
            ServerMigration: signedMigration));
    }

    [HttpPut("relay")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<object>> UpdateRelayConfiguration(
        [FromBody] UpdateRelaySettingsDto request,
        CancellationToken cancellationToken)
    {
        var setting = await _db.DeploymentSettings.FirstOrDefaultAsync(x => x.Id == 1, cancellationToken);
        if (setting is null)
        {
            setting = new DeploymentSettingEntity { Id = 1 };
            _db.DeploymentSettings.Add(setting);
        }

        var envName = request.Environment is "Production" or "Development"
            ? request.Environment
            : _environment.EnvironmentName;

        if (request.LoadProfileDefaults)
        {
            setting.Environment = envName;
            setting.TurnHost = string.Empty;
            setting.TurnPort = envName == "Production" ? 3478 : 3478;
            setting.TurnTransport = "udp";
            setting.TurnRealm = envName == "Production" ? "remotedesktop.example" : "remotedesktop.local";
            setting.RelayOnly = false;
            setting.StunUrls = null;
        }
        else
        {
            setting.Environment = envName;
            if (request.BackendBaseUrl is not null)
                setting.BackendBaseUrl = request.BackendBaseUrl.Trim();
            if (request.TurnHost is not null)
                setting.TurnHost = request.TurnHost.Trim();
            if (request.TurnPort is > 0 and < 65536)
                setting.TurnPort = request.TurnPort.Value;
            if (request.TurnTransport is "udp" or "tcp" or "tls")
                setting.TurnTransport = request.TurnTransport;
            if (!string.IsNullOrWhiteSpace(request.TurnRealm))
                setting.TurnRealm = request.TurnRealm.Trim();
            if (request.RelayOnly.HasValue)
                setting.RelayOnly = request.RelayOnly.Value;
            if (request.StunUrls is not null)
            {
                var joined = string.Join(",", request.StunUrls
                    .Where(u => !string.IsNullOrWhiteSpace(u))
                    .Select(u => u.Trim()));
                setting.StunUrls = joined.Length <= 1024 ? joined : joined[..1024];
            }
        }

        setting.UpdatedAt = DateTimeOffset.UtcNow;

        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "RelayConfigUpdated",
            ActorEmail = actorEmail,
            Summary = $"Updated relay profile ({setting.Environment}): Host={setting.TurnHost}, Port={setting.TurnPort}, Transport={setting.TurnTransport}, RelayOnly={setting.RelayOnly}.",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        var effective = await _relayService.GetEffectiveOptionsAsync(cancellationToken);
        var hasAdmin = await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator && !u.IsDisabled, cancellationToken);
        var allowOptionalTurn = _environment.IsDevelopment()
            && _configuration.GetValue("Development:AllowUnconfiguredTurnForNonMediaStages", true);

        return Ok(new
        {
            relayConfig = new RelaySettingsDto(
                setting.Environment,
                effective.PublicBaseUrl,
                effective.Host,
                effective.Port,
                effective.Transport,
                effective.Realm,
                RelayOnly: effective.RelayOnly,
                StunUrls: effective.BuildStunUris()),
            configValidation = StartupConfigurationValidator.ToDto(
                _environment.EnvironmentName,
                hasAdmin,
                effective,
                allowOptionalTurn)
        });
    }
}
