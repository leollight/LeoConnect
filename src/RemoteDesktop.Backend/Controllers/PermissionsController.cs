using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/permissions")]
[Authorize(Policy = "UserAuthenticated")]
public sealed class PermissionsController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ControlPlaneNotifier _notifier;

    public PermissionsController(ApplicationDbContext db, ControlPlaneNotifier notifier)
    {
        _db = db;
        _notifier = notifier;
    }

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<PermissionDto>>> ListPermissions(CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerId);
        var isAdmin = User.IsInRole(AppRoles.Administrator);

        var query = _db.DevicePermissions.AsNoTracking();
        if (!isAdmin)
            query = query.Where(p => p.UserId == callerId);

        var list = await query
            .Select(p => new PermissionDto(p.Id, p.UserId, p.DeviceId, p.Permissions, p.AllowUnattendedAccess, p.GrantedAt))
            .ToListAsync(cancellationToken);
        return Ok(list);
    }

    [HttpPut]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<PermissionDto>> UpsertPermission(
        [FromBody] UpsertPermissionDto request,
        CancellationToken cancellationToken)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == request.UserId, cancellationToken);
        var device = await _db.Devices.FirstOrDefaultAsync(d => d.Id == request.DeviceId, cancellationToken);
        if (user is null || device is null)
            return NotFound(new { error = "User or target device not found." });

        // Prompt 6: Administrators may configure permissions on any Host; Controllers may configure permissions
        // on their own Hosts (for themselves) without needing Administrator intervention, while NEVER exceeding
        // Host-owner restrictions (ConsentedPermissions ceiling).
        var isAdmin = User.IsInRole(AppRoles.Administrator);
        if (!isAdmin)
        {
            var callerIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
            if (!Guid.TryParse(callerIdStr, out var callerId)
                || device.OwnerUserId != callerId
                || request.UserId != callerId)
            {
                return Forbid();
            }
        }

        // Host Consent Ceiling: Administrator may restrict permissions immediately, but must never silently expand beyond Host consent.
        if ((request.Permissions & ~device.ConsentedPermissions) != DevicePermission.None)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                error = $"Cannot expand permissions beyond what Host '{device.DisplayName}' consented to ({device.ConsentedPermissions})."
            });
        }

        if (request.AllowUnattendedAccess && !device.ConsentedUnattendedAccess)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                error = $"Cannot grant unattended access for Host '{device.DisplayName}' because the Host did not consent to unattended access."
            });
        }

        var now = DateTimeOffset.UtcNow;
        var entity = await _db.DevicePermissions
            .FirstOrDefaultAsync(p => p.UserId == request.UserId && p.DeviceId == request.DeviceId, cancellationToken);
        var previousPermissions = entity?.Permissions ?? device.ConsentedPermissions;

        if (entity is null)
        {
            entity = new DevicePermissionEntity
            {
                Id = Guid.NewGuid(),
                UserId = request.UserId,
                DeviceId = request.DeviceId,
                Permissions = request.Permissions,
                AllowUnattendedAccess = request.AllowUnattendedAccess,
                GrantedAt = now
            };
            _db.DevicePermissions.Add(entity);
        }
        else
        {
            entity.Permissions = request.Permissions;
            entity.AllowUnattendedAccess = request.AllowUnattendedAccess;
            entity.GrantedAt = now;
        }

        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "PermissionUpdated",
            ActorEmail = actorEmail,
            TargetDeviceId = device.Id,
            Summary = $"Updated permissions for {user.Email} on {device.DisplayName}: {request.Permissions} (Unattended={request.AllowUnattendedAccess}).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);

        // Enforce stricter restrictions immediately on active sessions (ViewScreen removed, Unattended removed, or capabilities narrowed).
        var lostView = !request.Permissions.HasFlag(DevicePermission.ViewScreen);
        var lostUnattended = !request.AllowUnattendedAccess && !AppRoles.IsAdministrator(user.Role);
        var narrowedCapabilities = (previousPermissions & ~request.Permissions) != DevicePermission.None;
        var activeSessionsToRevoke = (lostView || lostUnattended || narrowedCapabilities)
            ? await _db.Sessions.Where(s => s.HostDeviceId == device.Id
                    && s.ControllerUserId == user.Id
                    && s.State != SessionState.Completed
                    && s.State != SessionState.Rejected
                    && s.State != SessionState.TimedOut
                    && s.State != SessionState.Cancelled
                    && s.State != SessionState.Failed
                    && s.State != SessionState.Revoked
                    && (lostView || narrowedCapabilities || s.RequestUnattended))
                .ToListAsync(cancellationToken)
            : new List<SessionEntity>();

        foreach (var s in activeSessionsToRevoke)
        {
            var prev = s.State;
            s.State = SessionState.Revoked;
            s.EndedAt = now;
            s.EndReason = lostView
                ? "ViewScreen permission revoked by Administrator"
                : narrowedCapabilities
                    ? "Session permissions restricted by Administrator"
                    : "Unattended permission revoked by Administrator";
            _db.SessionEvents.Add(new SessionEventEntity
            {
                Id = Guid.NewGuid(),
                SessionId = s.Id,
                PreviousState = prev,
                NewState = SessionState.Revoked,
                ActorIdentity = actorEmail,
                Note = s.EndReason,
                OccurredAt = now
            });
        }

        if (activeSessionsToRevoke.Count > 0 && device.Status == DeviceStatus.InSession)
        {
            device.Status = DeviceStatus.Online;
        }

        await _db.SaveChangesAsync(cancellationToken);

        foreach (var s in activeSessionsToRevoke)
        {
            await _notifier.NotifySessionRevokedAsync(s.Id, s.EndReason ?? "Permission revoked", cancellationToken);
            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(s), cancellationToken);
        }

        var dto = new PermissionDto(entity.Id, entity.UserId, entity.DeviceId, entity.Permissions, entity.AllowUnattendedAccess, entity.GrantedAt);
        await _notifier.NotifyPermissionUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }
}
