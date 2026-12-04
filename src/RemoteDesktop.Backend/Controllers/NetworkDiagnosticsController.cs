using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/network")]
[Authorize(Policy = "UserAuthenticated")]
public sealed class NetworkDiagnosticsController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly NetworkObservationService _networkService;
    private readonly ControlPlaneNotifier _notifier;
    private readonly SignallingConnectionTracker _tracker;

    public NetworkDiagnosticsController(
        ApplicationDbContext db,
        NetworkObservationService networkService,
        ControlPlaneNotifier notifier,
        SignallingConnectionTracker tracker)
    {
        _db = db;
        _networkService = networkService;
        _notifier = notifier;
        _tracker = tracker;
    }

    [HttpGet("admin/devices")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<IReadOnlyList<AdminNetworkDeviceSummaryDto>>> GetAdminNetworkDevices(
        [FromQuery] string? search = null,
        [FromQuery] string? kind = null,
        [FromQuery] string? connectionMode = null,
        CancellationToken cancellationToken = default)
    {
        var observations = await _db.NetworkObservations
            .AsNoTracking()
            .OrderByDescending(o => o.LastObservedAt)
            .Take(1000)
            .ToListAsync(cancellationToken);

        var obsByDevice = observations
            .GroupBy(o => (o.EntityKind, o.DeviceId))
            .ToDictionary(g => g.Key, g => g.ToList());

        var hosts = await _db.Devices.AsNoTracking().ToListAsync(cancellationToken);
        var ctrls = await _db.ControllerDevices.AsNoTracking().ToListAsync(cancellationToken);

        var results = new List<AdminNetworkDeviceSummaryDto>(hosts.Count + ctrls.Count);

        foreach (var h in hosts)
        {
            obsByDevice.TryGetValue((NetworkObservationKind.Host, h.Id), out var histEntities);
            histEntities ??= new List<NetworkObservationEntity>();
            var latest = histEntities.FirstOrDefault();

            var snapshot = new NetworkAddressSnapshotDto(
                ObservedPublicIp: h.LastObservedPublicIp ?? latest?.ObservedPublicIp,
                ReportedPrivateIp: h.LastReportedPrivateIp ?? latest?.ReportedPrivateIp,
                TurnRelayAddress: latest?.TurnRelayAddress,
                IntermediaryProxyAddress: h.LastIntermediaryProxyIp ?? latest?.IntermediaryProxyAddress,
                ConnectionMode: latest?.ConnectionMode ?? NetworkConnectionMode.ControlPlaneHttps,
                FirstObservedAt: h.FirstObservedNetworkAt ?? histEntities.LastOrDefault()?.FirstObservedAt,
                LastObservedAt: h.LastObservedNetworkAt ?? latest?.LastObservedAt ?? h.LastOnlineAt);

            var historyDtos = histEntities.Select(o => new NetworkHistoryEntryDto(
                o.Id, o.DeviceId, o.EntityKind, o.DeviceName, o.UserId, o.SessionId,
                o.ObservedPublicIp, o.ReportedPrivateIp, o.TurnRelayAddress, o.IntermediaryProxyAddress,
                o.ConnectionMode, o.FirstObservedAt, o.LastObservedAt, o.IsCurrent)).ToList();

            var effectiveHostStatus = EntityMappers.ResolveEffectiveDeviceStatus(
                h,
                _tracker.GetDevicePresence(h.Id),
                _tracker.HasActiveDeviceConnection(h.Id));

            results.Add(new AdminNetworkDeviceSummaryDto(
                h.Id, NetworkObservationKind.Host, h.DisplayName, h.OwnerUserId, h.OwnerEmail,
                effectiveHostStatus.ToString(), snapshot, historyDtos.Count, historyDtos));
        }

        foreach (var c in ctrls)
        {
            obsByDevice.TryGetValue((NetworkObservationKind.Controller, c.Id), out var histEntities);
            histEntities ??= new List<NetworkObservationEntity>();
            var latest = histEntities.FirstOrDefault();

            var snapshot = new NetworkAddressSnapshotDto(
                ObservedPublicIp: c.LastObservedPublicIp ?? latest?.ObservedPublicIp,
                ReportedPrivateIp: c.LastReportedPrivateIp ?? latest?.ReportedPrivateIp,
                TurnRelayAddress: latest?.TurnRelayAddress,
                IntermediaryProxyAddress: c.LastIntermediaryProxyIp ?? latest?.IntermediaryProxyAddress,
                ConnectionMode: latest?.ConnectionMode ?? NetworkConnectionMode.ControlPlaneHttps,
                FirstObservedAt: c.FirstObservedNetworkAt ?? histEntities.LastOrDefault()?.FirstObservedAt,
                LastObservedAt: c.LastObservedNetworkAt ?? latest?.LastObservedAt ?? c.LastSeenAt);

            var historyDtos = histEntities.Select(o => new NetworkHistoryEntryDto(
                o.Id, o.DeviceId, o.EntityKind, o.DeviceName, o.UserId, o.SessionId,
                o.ObservedPublicIp, o.ReportedPrivateIp, o.TurnRelayAddress, o.IntermediaryProxyAddress,
                o.ConnectionMode, o.FirstObservedAt, o.LastObservedAt, o.IsCurrent)).ToList();

            results.Add(new AdminNetworkDeviceSummaryDto(
                c.Id, NetworkObservationKind.Controller, c.DeviceName, c.UserId, c.UserEmail,
                c.TrustStatus.ToString(), snapshot, historyDtos.Count, historyDtos));
        }

        IEnumerable<AdminNetworkDeviceSummaryDto> filtered = results;
        if (!string.IsNullOrWhiteSpace(kind) && !kind.Equals("All", StringComparison.OrdinalIgnoreCase))
            filtered = filtered.Where(x => string.Equals(x.EntityKind, kind.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(connectionMode) && !connectionMode.Equals("All", StringComparison.OrdinalIgnoreCase))
            filtered = filtered.Where(x => string.Equals(x.Current.ConnectionMode, connectionMode.Trim(), StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            filtered = filtered.Where(x =>
                x.DeviceName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || (x.OwnerEmail?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (x.Current.ObservedPublicIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (x.Current.ReportedPrivateIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (x.Current.TurnRelayAddress?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        var finalList = filtered.OrderByDescending(x => x.Current.LastObservedAt ?? DateTimeOffset.MinValue).ToList();

        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "AdminNetworkDiagnosticsViewed",
            ActorEmail = actorEmail,
            Summary = $"Administrator {actorEmail} inspected platform network diagnostics ({finalList.Count} device record(s)).",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(finalList);
    }

    [HttpGet("admin/history")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<IReadOnlyList<NetworkHistoryEntryDto>>> GetAdminNetworkHistory(
        [FromQuery] Guid? deviceId = null,
        [FromQuery] string? search = null,
        [FromQuery] int limit = 250,
        CancellationToken cancellationToken = default)
    {
        var query = _db.NetworkObservations.AsNoTracking();
        if (deviceId.HasValue && deviceId.Value != Guid.Empty)
            query = query.Where(n => n.DeviceId == deviceId.Value);

        var rows = await query
            .OrderByDescending(n => n.LastObservedAt)
            .Take(Math.Clamp(limit, 1, 1000))
            .ToListAsync(cancellationToken);

        IEnumerable<NetworkObservationEntity> filtered = rows;
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            filtered = filtered.Where(n =>
                n.DeviceName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || (n.ObservedPublicIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (n.ReportedPrivateIp?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                || (n.TurnRelayAddress?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        var dtos = filtered.Select(n => new NetworkHistoryEntryDto(
            n.Id, n.DeviceId, n.EntityKind, n.DeviceName, n.UserId, n.SessionId,
            n.ObservedPublicIp, n.ReportedPrivateIp, n.TurnRelayAddress, n.IntermediaryProxyAddress,
            n.ConnectionMode, n.FirstObservedAt, n.LastObservedAt, n.IsCurrent)).ToList();

        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "AdminNetworkHistoryViewed",
            ActorEmail = actorEmail,
            TargetDeviceId = deviceId,
            Summary = $"Administrator {actorEmail} inspected network history timeline ({dtos.Count} entry/entries).",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(dtos);
    }

    [HttpPost("admin/retention/purge")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<NetworkRetentionPurgeResultDto>> PurgeNetworkHistory(
        [FromBody] NetworkRetentionPurgeRequestDto? request,
        CancellationToken cancellationToken)
    {
        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var result = await _networkService.PurgeExpiredHistoryAsync(request?.RetentionDays, actorEmail, cancellationToken);
        return Ok(result);
    }

    [HttpGet("controller/self")]
    public async Task<ActionResult<IReadOnlyList<ControllerSelfNetworkDto>>> GetMyControllerNetworkInfo(CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var callerId) || callerId == Guid.Empty)
            return Unauthorized();

        // Strictly privacy-preserving: returns caller's own Controller workstation status ONLY (zero IPs, zero other Controllers).
        var onlineCutoff = DateTimeOffset.UtcNow.AddMinutes(-15);
        var mine = await _db.ControllerDevices
            .AsNoTracking()
            .Where(c => c.UserId == callerId)
            .OrderByDescending(c => c.LastSeenAt ?? c.RegisteredAt)
            .Select(c => new ControllerSelfNetworkDto(
                c.Id,
                c.DeviceName,
                c.TrustStatus.ToString(),
                c.TrustStatus == ControllerTrustStatus.Trusted && (c.LastSeenAt ?? c.RegisteredAt) >= onlineCutoff,
                c.LastObservedNetworkAt ?? c.LastSeenAt))
            .ToListAsync(cancellationToken);

        return Ok(mine);
    }

    [HttpGet("controller/hosts/{deviceId:guid}")]
    public async Task<ActionResult<ControllerHostNetworkDto>> GetAuthorizedHostNetworkInfo(
        Guid deviceId,
        CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var callerId) || callerId == Guid.Empty)
            return Unauthorized();

        var device = await _db.Devices.AsNoTracking().FirstOrDefaultAsync(d => d.Id == deviceId, cancellationToken);
        if (device is null)
            return NotFound(new { error = "Host device not found." });

        var isAdmin = User.IsInRole(AppRoles.Administrator);
        if (!isAdmin && device.OwnerUserId != callerId)
        {
            var hasPerm = await _db.DevicePermissions.AsNoTracking()
                .AnyAsync(p => p.UserId == callerId && p.DeviceId == deviceId && p.Permissions != DevicePermission.None, cancellationToken);
            if (!hasPerm)
                return StatusCode(StatusCodes.Status403Forbidden, new { error = "You are not authorised to view this Host computer." });
        }

        var latestSession = await _db.Sessions.AsNoTracking()
            .Where(s => s.HostDeviceId == deviceId && (isAdmin || s.ControllerUserId == callerId))
            .OrderByDescending(s => s.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);

        var latestMode = latestSession?.ConnectionMode ?? NetworkConnectionMode.ControlPlaneHttps;
        var hasActive = latestSession is not null && !SessionStateTransitions.IsTerminal(latestSession.State);
        var effectiveStatus = EntityMappers.ResolveEffectiveDeviceStatus(
            device,
            _tracker.GetDevicePresence(device.Id),
            _tracker.HasActiveDeviceConnection(device.Id));
        var isOnline = effectiveStatus is DeviceStatus.Online or DeviceStatus.InSession;

        // Authorised Controller may see the Host's genuine status, Direct-vs-TURN mode, and public IP when available;
        // private LAN IPs, proxy headers, TURN internals, and other Controllers' IPs remain strictly Administrator-only.
        return Ok(new ControllerHostNetworkDto(
            device.Id,
            device.DisplayName,
            effectiveStatus.ToString(),
            isOnline,
            latestMode,
            hasActive,
            hasActive ? latestSession!.State.ToString() : null,
            device.LastSeenAt ?? device.LastOnlineAt,
            device.LastObservedPublicIp));
    }
}
