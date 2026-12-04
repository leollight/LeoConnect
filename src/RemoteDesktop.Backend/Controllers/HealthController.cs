using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Diagnostics;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/health")]
public sealed class HealthController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly IEffectiveRelayService _relayService;
    private readonly IEmailSender _emailSender;
    private readonly SecurityOptions _securityOptions;
    private readonly IHostEnvironment _environment;
    private readonly IConfiguration _configuration;
    private readonly ILogger<HealthController> _logger;

    public HealthController(
        ApplicationDbContext db,
        IEffectiveRelayService relayService,
        IEmailSender emailSender,
        SecurityOptions securityOptions,
        IHostEnvironment environment,
        IConfiguration configuration,
        ILogger<HealthController> logger)
    {
        _db = db;
        _relayService = relayService;
        _emailSender = emailSender;
        _securityOptions = securityOptions;
        _environment = environment;
        _configuration = configuration;
        _logger = logger;
    }

    [HttpGet]
    [AllowAnonymous]
    public async Task<IActionResult> GetHealth(CancellationToken cancellationToken)
    {
        ApplyNoStoreHeaders();
        var serverTimeUtc = DateTimeOffset.UtcNow;
        try
        {
            var effectiveRelay = await _relayService.GetEffectiveOptionsAsync(cancellationToken);
            var hasAdmin = await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator && !u.IsDisabled, cancellationToken);
            var allowOptionalTurn = _environment.IsDevelopment()
                && _configuration.GetValue("Development:AllowUnconfiguredTurnForNonMediaStages", true);

            var validation = StartupConfigurationValidator.ToDto(
                _environment.EnvironmentName,
                hasAdmin,
                effectiveRelay,
                allowOptionalTurn);

            return Ok(new
            {
                status = validation.Valid ? "ok" : "degraded",
                ready = validation.Valid && hasAdmin,
                service = "RemoteDesktop.Backend",
                version = ResolveVersion(),
                environment = validation.Environment,
                serverTimeUtc,
                databaseReady = true,
                relayOnly = effectiveRelay.RelayOnly,
                iceTransportPolicy = effectiveRelay.RelayOnly ? "relay" : "all",
                turnConfigured = validation.TurnConfigured,
                turnStatus = validation.TurnStatus,
                emailDeliveryConfigured = _emailSender.IsConfigured,
                emailDeliveryMode = _emailSender.DeliveryMode,
                twoFactorEnforcedOnLogin = _securityOptions.EnforceTwoFactorOnLogin,
                warnings = validation.Warnings,
                errors = validation.Errors
            });
        }
        catch (Exception ex) when (DatabaseDiagnosticsHelper.IsDatabaseConnectivityException(ex))
        {
            _logger.LogWarning(
                "Health check database probe failed: {Reason}",
                DatabaseDiagnosticsHelper.SanitizeExceptionMessage(ex));

            return StatusCode(StatusCodes.Status503ServiceUnavailable, new
            {
                status = "unhealthy",
                ready = false,
                service = "RemoteDesktop.Backend",
                version = ResolveVersion(),
                environment = _environment.EnvironmentName,
                serverTimeUtc,
                databaseReady = false,
                relayOnly = false,
                error = "PostgreSQL database is unreachable."
            });
        }
    }

    /// <summary>
    /// Authenticated real-time liveness and controller trust status probe.
    /// Never cached; verifies database connectivity, user status, and controller device trust on every call.
    /// </summary>
    [HttpGet("live-status")]
    [Authorize]
    public async Task<ActionResult<LiveConnectionStatusDto>> GetLiveStatus(
        [FromQuery] Guid? controllerDeviceId,
        CancellationToken cancellationToken)
    {
        ApplyNoStoreHeaders();
        var serverTimeUtc = DateTimeOffset.UtcNow;
        var version = ResolveVersion();

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var callerId) || callerId == Guid.Empty)
            return Unauthorized();

        try
        {
            var caller = await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == callerId, cancellationToken);
            if (caller is null)
                return Unauthorized(new { error = "User account was not found." });

            var warnings = new List<string>();
            var trustStatus = "WebSession";
            var ownershipConflict = false;
            string? revocationReason = null;

            if (controllerDeviceId is Guid devId && devId != Guid.Empty)
            {
                var ctrlDevice = await _db.ControllerDevices
                    .AsNoTracking()
                    .FirstOrDefaultAsync(c => c.Id == devId, cancellationToken);

                if (ctrlDevice is null)
                {
                    trustStatus = "Unregistered";
                }
                else if (ctrlDevice.UserId != callerId && !AppRoles.IsAdministrator(caller.Role))
                {
                    // Another user registered this legacy machine ID — never misreport as revoked.
                    trustStatus = "Unregistered";
                    ownershipConflict = true;
                }
                else
                {
                    trustStatus = ctrlDevice.TrustStatus.ToString();
                    if (ctrlDevice.TrustStatus == ControllerTrustStatus.Revoked)
                    {
                        revocationReason = string.IsNullOrWhiteSpace(ctrlDevice.RevocationReason)
                            ? "Revoked by an administrator."
                            : AuditSecretRedactor.Sanitize(ctrlDevice.RevocationReason);
                    }
                }
            }

            var activeSessions = await _db.Sessions
                .AsNoTracking()
                .CountAsync(
                    s => s.ControllerUserId == callerId
                        && (s.State == SessionState.Created
                            || s.State == SessionState.AuthorisationPending
                            || s.State == SessionState.Authorised
                            || s.State == SessionState.RelayConnecting
                            || s.State == SessionState.Connected),
                    cancellationToken);

            var effectiveRelay = await _relayService.GetEffectiveOptionsAsync(cancellationToken);
            var allowOptionalTurn = _environment.IsDevelopment()
                && _configuration.GetValue("Development:AllowUnconfiguredTurnForNonMediaStages", true);
            var validation = StartupConfigurationValidator.ToDto(
                _environment.EnvironmentName,
                true,
                effectiveRelay,
                allowOptionalTurn);

            if (validation.Warnings.Count > 0)
                warnings.AddRange(validation.Warnings);

            var status = caller.IsDisabled
                ? "Degraded"
                : validation.Valid ? "Healthy" : "Degraded";

            return Ok(new LiveConnectionStatusDto(
                Status: status,
                Ready: !caller.IsDisabled && validation.Valid,
                DatabaseConnected: true,
                ServerTimeUtc: serverTimeUtc,
                ServiceVersion: version,
                Environment: _environment.EnvironmentName,
                ControllerTrustStatus: trustStatus,
                ControllerOwnershipConflict: ownershipConflict,
                RevocationReason: revocationReason,
                UserDisabled: caller.IsDisabled,
                ActiveSessionsCount: activeSessions,
                Warnings: warnings));
        }
        catch (Exception ex) when (DatabaseDiagnosticsHelper.IsDatabaseConnectivityException(ex))
        {
            _logger.LogWarning(
                "Authenticated live-status probe failed: {Reason}",
                DatabaseDiagnosticsHelper.SanitizeExceptionMessage(ex));

            return StatusCode(StatusCodes.Status503ServiceUnavailable, new LiveConnectionStatusDto(
                Status: "Unhealthy",
                Ready: false,
                DatabaseConnected: false,
                ServerTimeUtc: serverTimeUtc,
                ServiceVersion: version,
                Environment: _environment.EnvironmentName,
                ControllerTrustStatus: "Unknown",
                ControllerOwnershipConflict: false,
                RevocationReason: null,
                UserDisabled: false,
                ActiveSessionsCount: 0,
                Warnings: new[] { "Database connectivity check failed." }));
        }
    }

    private void ApplyNoStoreHeaders()
    {
        Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        Response.Headers.Pragma = "no-cache";
        Response.Headers["Expires"] = "0";
    }

    private static string ResolveVersion() =>
        typeof(HealthController).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(HealthController).Assembly.GetName().Version?.ToString()
        ?? "1.0.0";
}
