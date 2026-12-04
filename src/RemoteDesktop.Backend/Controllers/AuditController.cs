using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api")]
[Authorize(Policy = "UserAuthenticated")]
public sealed class AuditController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly IEffectiveRelayService _relayService;
    private readonly ISessionAuthorisationService _sessionAuth;
    private readonly SignallingConnectionTracker _tracker;
    private readonly IHostEnvironment _environment;
    private readonly IConfiguration _configuration;

    public AuditController(
        ApplicationDbContext db,
        IEffectiveRelayService relayService,
        ISessionAuthorisationService sessionAuth,
        SignallingConnectionTracker tracker,
        IHostEnvironment environment,
        IConfiguration configuration)
    {
        _db = db;
        _relayService = relayService;
        _sessionAuth = sessionAuth;
        _tracker = tracker;
        _environment = environment;
        _configuration = configuration;
    }

    [HttpGet("audit")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<IReadOnlyList<AuditEventDto>>> GetAuditEvents(
        [FromQuery] string? search = null,
        [FromQuery] string? eventType = null,
        [FromQuery] int limit = 250,
        CancellationToken cancellationToken = default)
    {
        var boundedLimit = Math.Clamp(limit, 1, 500);
        var events = await _db.AuditEvents
            .AsNoTracking()
            .OrderByDescending(e => e.OccurredAt)
            .Take(500)
            .ToListAsync(cancellationToken);

        var filtered = events.Select(EntityMappers.ToDto);
        if (!string.IsNullOrWhiteSpace(eventType))
        {
            var cleanType = eventType.Trim();
            filtered = filtered.Where(e => string.Equals(e.EventType, cleanType, StringComparison.OrdinalIgnoreCase));
        }
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            filtered = filtered.Where(e =>
                e.EventType.Contains(term, StringComparison.OrdinalIgnoreCase)
                || e.ActorEmail.Contains(term, StringComparison.OrdinalIgnoreCase)
                || e.Summary.Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        return Ok(filtered.Take(boundedLimit).ToList());
    }

    [HttpGet("overview")]
    public async Task<ActionResult<OverviewDto>> GetOverview(
        [FromQuery] bool includeAllHosts = false,
        CancellationToken cancellationToken = default)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerId);
        var isAdmin = User.IsInRole(AppRoles.Administrator);

        var rawUsers = isAdmin
            ? await _db.Users.AsNoTracking().OrderBy(u => u.CreatedAt).ToListAsync(cancellationToken)
            : await _db.Users.AsNoTracking().Where(u => u.Id == callerId).ToListAsync(cancellationToken);

        var users = rawUsers.Select(u => new UserDto(
            u.Id,
            u.Email,
            u.DisplayName,
            u.Role,
            u.MfaEnabled,
            u.CreatedAt,
            u.IsDisabled,
            u.LockoutEnd,
            u.MaxHostQuota,
            u.EmailVerified,
            u.EmailVerifiedAt,
            string.IsNullOrWhiteSpace(u.Username) ? (u.Email.Contains('@') ? u.Email[..u.Email.IndexOf('@')] : u.Email) : u.Username,
            u.ActivatedAt ?? u.CreatedAt,
            u.HostCreditBalance,
            u.EmailTwoFactorEnabled)).ToList();

        var permissionsQuery = _db.DevicePermissions.AsNoTracking();
        if (!isAdmin)
            permissionsQuery = permissionsQuery.Where(p => p.UserId == callerId);

        var permissions = await permissionsQuery
            .Select(p => new PermissionDto(p.Id, p.UserId, p.DeviceId, p.Permissions, p.AllowUnattendedAccess, p.GrantedAt))
            .ToListAsync(cancellationToken);

        var permittedDeviceIds = permissions.Where(p => p.Permissions != DevicePermission.None).Select(p => p.DeviceId).ToHashSet();

        // Prompt 2 & Prompt 5 Host Separation:
        // Admin's primary Computers dashboard shows ONLY Administrator-owned Hosts (OwnerUserId == null || OwnerUserId == callerId).
        // Controller-owned Hosts are managed inside People & Accounts -> Select Controller -> Hosts.
        var devicesQuery = _db.Devices.Include(d => d.Keys).AsNoTracking();
        if (!isAdmin)
            devicesQuery = devicesQuery.Where(d => d.OwnerUserId == callerId || permittedDeviceIds.Contains(d.Id));
        else if (!includeAllHosts)
            devicesQuery = devicesQuery.Where(d => d.OwnerUserId == null || d.OwnerUserId == callerId);

        var devices = await devicesQuery
            .OrderByDescending(d => d.RegisteredAt)
            .ToListAsync(cancellationToken);

        var ownedDeviceIds = devices.Select(d => d.Id).ToHashSet();
        var sessionsQuery = _db.Sessions.AsNoTracking();
        if (!isAdmin)
            sessionsQuery = sessionsQuery.Where(s => s.ControllerUserId == callerId);
        else if (!includeAllHosts)
            sessionsQuery = sessionsQuery.Where(s => s.ControllerUserId == callerId || ownedDeviceIds.Contains(s.HostDeviceId));

        var sessions = await sessionsQuery
            .OrderByDescending(s => s.CreatedAt)
            .Take(100)
            .ToListAsync(cancellationToken);

        var auditQuery = _db.AuditEvents.AsNoTracking();
        if (!isAdmin)
        {
            auditQuery = auditQuery.Where(e =>
                e.ActorUserId == callerId
                || (e.TargetDeviceId != null && (ownedDeviceIds.Contains(e.TargetDeviceId.Value) || permittedDeviceIds.Contains(e.TargetDeviceId.Value))));
        }

        var audit = await auditQuery
            .OrderByDescending(e => e.OccurredAt)
            .Take(250)
            .ToListAsync(cancellationToken);

        var now = DateTimeOffset.UtcNow;
        var activeTokensQuery = _db.EnrolmentTokens
            .AsNoTracking()
            .Where(t => t.UsedAt == null && t.RevokedAt == null && t.ExpiresAt > now);
        if (isAdmin && !includeAllHosts)
        {
            activeTokensQuery = activeTokensQuery.Where(t =>
                t.IssuedByUserId == callerId || t.OwnerUserId == null || t.OwnerUserId == callerId);
        }
        else if (!isAdmin)
        {
            activeTokensQuery = activeTokensQuery.Where(t =>
                t.IssuedByUserId == callerId || t.OwnerUserId == callerId);
        }

        var activeTokens = await activeTokensQuery
            .OrderByDescending(t => t.CreatedAt)
            .Select(t => new EnrolmentTokenDto(
                t.Id, t.TokenPreview, t.IssuedByEmail, t.ExpiresAt, false, false,
                t.TargetDeviceName, t.OwnerUserId, t.AutoApproveOnEnrol, t.EnableUnattendedOnEnrol, t.TargetDeviceId))
            .ToListAsync(cancellationToken);

        List<EnrolmentPackageDto> packages = new();
        if (isAdmin)
        {
            var rawPackages = await _db.EnrolmentPackages
                .OrderByDescending(p => p.CreatedAt)
                .Take(100)
                .ToListAsync(cancellationToken);
            var tokenIds = rawPackages.Select(p => p.TokenId).ToList();
            var tokensById = await _db.EnrolmentTokens
                .Where(t => tokenIds.Contains(t.Id))
                .ToDictionaryAsync(t => t.Id, cancellationToken);
            packages = rawPackages.Select(p =>
            {
                tokensById.TryGetValue(p.TokenId, out var tok);
                return new EnrolmentPackageDto(
                    p.Id, p.TokenId, p.TargetDeviceName, p.OwnerUserId, p.OwnerEmail,
                    p.AutoApprove, p.EnableUnattendedAccess, p.CreatedAt, p.ExpiresAt,
                    tok?.UsedAt != null, p.RevokedAt != null || tok?.RevokedAt != null,
                    tok?.UsedByDeviceId, tok?.TokenPreview);
            }).ToList();
        }

        var effectiveRelay = await _relayService.GetEffectiveOptionsAsync(cancellationToken);
        var hasAdmin = await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator && !u.IsDisabled, cancellationToken);
        var allowOptionalTurn = _environment.IsDevelopment()
            && _configuration.GetValue("Development:AllowUnconfiguredTurnForNonMediaStages", true);

        // Internal TURN host/realm details are reserved for the Administrator; Controllers only see readiness and policy.
        var relayDto = new RelaySettingsDto(
            _environment.EnvironmentName,
            effectiveRelay.PublicBaseUrl,
            isAdmin ? effectiveRelay.Host : string.Empty,
            isAdmin ? effectiveRelay.Port : 0,
            isAdmin ? effectiveRelay.Transport : string.Empty,
            isAdmin ? effectiveRelay.Realm : string.Empty,
            RelayOnly: effectiveRelay.RelayOnly,
            StunUrls: isAdmin ? effectiveRelay.BuildStunUris() : Array.Empty<string>());

        var validationDto = StartupConfigurationValidator.ToDto(
            _environment.EnvironmentName,
            hasAdmin,
            effectiveRelay,
            allowOptionalTurn);

        var usersById = users.ToDictionary(u => u.Id);
        var devicesById = devices.ToDictionary(d => d.Id);
        var grantLookup = permissions.ToDictionary(p => (p.UserId, p.DeviceId));
        var sessionDtos = sessions.Select(s =>
        {
            usersById.TryGetValue(s.ControllerUserId, out var u);
            devicesById.TryGetValue(s.HostDeviceId, out var d);
            grantLookup.TryGetValue((s.ControllerUserId, s.HostDeviceId), out var g);
            var perms = u is null
                ? DevicePermission.None
                : _sessionAuth.ResolveEffectivePermissions(
                    u.Role,
                    g?.Permissions ?? DevicePermission.None,
                    d?.OwnerUserId == u.Id,
                    hasExplicitGrantRecord: g is not null,
                    hostConsentedCeiling: d?.ConsentedPermissions);
            return EntityMappers.ToDto(s, perms);
        }).ToList();

        var ctrlQuery = _db.ControllerDevices.AsNoTracking();
        if (!isAdmin)
            ctrlQuery = ctrlQuery.Where(c => c.UserId == callerId);
        var controllerDevices = await ctrlQuery
            .OrderByDescending(c => c.RegisteredAt)
            .ToListAsync(cancellationToken);

        return Ok(new OverviewDto(
            users,
            devices.Select(d => EntityMappers.ToDto(
                d,
                includeNetworkAddresses: isAdmin,
                presence: _tracker.GetDevicePresence(d.Id),
                includePublicIpOnly: !isAdmin,
                hasActiveConnection: _tracker.HasActiveDeviceConnection(d.Id))).ToList(),
            permissions,
            sessionDtos,
            audit.Select(a =>
            {
                var dto = EntityMappers.ToDto(a);
                if (!isAdmin)
                {
                    var sanitizedSummary = AuditSecretRedactor.RedactIpAddresses(dto.Summary);
                    if (!string.IsNullOrWhiteSpace(effectiveRelay.Host))
                    {
                        sanitizedSummary = sanitizedSummary.Replace(effectiveRelay.Host, "[redacted-relay]", StringComparison.OrdinalIgnoreCase);
                    }
                    dto = dto with
                    {
                        Summary = sanitizedSummary
                    };
                }
                return dto;
            }).ToList(),
            relayDto,
            validationDto,
            activeTokens,
            packages,
            controllerDevices.Select(EntityMappers.ToDto).ToList()));
    }
}
