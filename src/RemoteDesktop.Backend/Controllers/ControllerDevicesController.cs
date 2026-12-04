using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/controller-devices")]
[Authorize(Policy = "UserAuthenticated")]
public sealed class ControllerDevicesController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ControlPlaneNotifier _notifier;
    private readonly NetworkObservationService _networkService;

    public ControllerDevicesController(
        ApplicationDbContext db,
        ControlPlaneNotifier notifier,
        NetworkObservationService networkService)
    {
        _db = db;
        _notifier = notifier;
        _networkService = networkService;
    }

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<ControllerDeviceDto>>> ListControllerDevices(CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerId);
        var isAdmin = User.IsInRole(AppRoles.Administrator);

        var query = _db.ControllerDevices.AsNoTracking();
        if (!isAdmin)
            query = query.Where(c => c.UserId == callerId);

        var items = await query
            .OrderByDescending(c => c.RegisteredAt)
            .ToListAsync(cancellationToken);

        return Ok(items.Select(EntityMappers.ToDto).ToList());
    }

    [HttpPost("register")]
    public async Task<ActionResult<ControllerDeviceDto>> RegisterControllerDevice(
        [FromBody] RegisterControllerDeviceRequestDto request,
        CancellationToken cancellationToken)
    {
        if (request.ControllerDeviceId == Guid.Empty || string.IsNullOrWhiteSpace(request.DeviceName))
            return BadRequest(new { error = "ControllerDeviceId and DeviceName are required." });

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var callerId) || callerId == Guid.Empty)
            return Unauthorized();

        var caller = await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == callerId, cancellationToken);
        if (caller is null || caller.IsDisabled)
            return Unauthorized(new { error = "User account is missing or disabled." });

        var cleanName = TrimBounded(request.DeviceName, 128);
        var cleanOs = string.IsNullOrWhiteSpace(request.OperatingSystem) ? "Windows" : TrimBounded(request.OperatingSystem, 128);
        var cleanVer = string.IsNullOrWhiteSpace(request.AppVersion) ? "1.0.0" : TrimBounded(request.AppVersion, 64);
        var cleanFp = string.IsNullOrWhiteSpace(request.PublicKeyFingerprint) ? "legacy" : TrimBounded(request.PublicKeyFingerprint, 64);
        var now = DateTimeOffset.UtcNow;

        var existing = await _db.ControllerDevices.FirstOrDefaultAsync(c => c.Id == request.ControllerDeviceId, cancellationToken);
        if (existing is not null)
        {
            if (existing.UserId != callerId && !AppRoles.IsAdministrator(caller.Role))
                return StatusCode(StatusCodes.Status403Forbidden, new
                {
                    code = "controller_owned_by_other_user",
                    error = "Controller device belongs to another user account."
                });

            if (existing.TrustStatus == ControllerTrustStatus.Revoked)
                return StatusCode(StatusCodes.Status403Forbidden, new
                {
                    code = "controller_revoked",
                    error = "This Controller device has been revoked by an administrator.",
                    reason = existing.RevocationReason
                });

            existing.DeviceName = cleanName;
            existing.OperatingSystem = cleanOs;
            existing.AppVersion = cleanVer;
            existing.PublicKeyFingerprint = cleanFp;
            existing.LastSeenAt = now;
            await _networkService.RecordObservationAsync(
                NetworkObservationKind.Controller,
                existing.Id,
                existing.DeviceName,
                existing.UserId,
                HttpContext,
                request.ReportedPrivateIp,
                connectionMode: NetworkConnectionMode.ControlPlaneHttps,
                cancellationToken: cancellationToken);
            await _db.SaveChangesAsync(cancellationToken);

            var updatedDto = EntityMappers.ToDto(existing);
            await _notifier.NotifyControllerDeviceUpdatedAsync(updatedDto, cancellationToken);
            return Ok(updatedDto);
        }

        var hasOtherActiveControllers = await _db.ControllerDevices
            .AnyAsync(c => c.UserId == callerId && c.TrustStatus != ControllerTrustStatus.Revoked, cancellationToken);

        // Prompt 6 Controller autonomy: first workstation for any authorised Administrator or Controller is auto-trusted
        // so normal connections do not require an Administrator to be online. Additional workstations still require review,
        // and the Administrator can revoke any workstation immediately.
        var autoTrust = !hasOtherActiveControllers;
        var entity = new ControllerDeviceEntity
        {
            Id = request.ControllerDeviceId,
            UserId = caller.Id,
            UserEmail = caller.Email,
            DeviceName = cleanName,
            OperatingSystem = cleanOs,
            AppVersion = cleanVer,
            PublicKeyFingerprint = cleanFp,
            TrustStatus = autoTrust ? ControllerTrustStatus.Trusted : ControllerTrustStatus.PendingApproval,
            RegisteredAt = now,
            LastSeenAt = now,
            ApprovedAt = autoTrust ? now : null,
            ApprovedByEmail = autoTrust ? caller.Email : null
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = autoTrust ? "ControllerDeviceAutoTrusted" : "ControllerDeviceRegistered",
            ActorUserId = caller.Id,
            ActorEmail = caller.Email,
            Summary = autoTrust
                ? $"Registered and auto-trusted primary {caller.Role} Controller device {cleanName} ({entity.Id})."
                : $"Registered Controller device {cleanName} ({entity.Id}) as PendingApproval.",
            OccurredAt = now
        };

        _db.ControllerDevices.Add(entity);
        _db.AuditEvents.Add(audit);
        await _networkService.RecordObservationAsync(
            NetworkObservationKind.Controller,
            entity.Id,
            entity.DeviceName,
            entity.UserId,
            HttpContext,
            request.ReportedPrivateIp,
            connectionMode: NetworkConnectionMode.ControlPlaneHttps,
            cancellationToken: cancellationToken);
        await _db.SaveChangesAsync(cancellationToken);

        var dto = EntityMappers.ToDto(entity);
        await _notifier.NotifyControllerDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Created(string.Empty, dto);
    }

    [HttpPost("{id:guid}/approve")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<ControllerDeviceDto>> ApproveControllerDevice(Guid id, CancellationToken cancellationToken)
    {
        var entity = await _db.ControllerDevices.FirstOrDefaultAsync(c => c.Id == id, cancellationToken);
        if (entity is null)
            return NotFound(new { error = "Controller device not found." });

        if (entity.TrustStatus == ControllerTrustStatus.Revoked)
            return Conflict(new { error = "Revoked Controller devices cannot be re-approved; register a new Controller device ID." });

        var now = DateTimeOffset.UtcNow;
        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        entity.TrustStatus = ControllerTrustStatus.Trusted;
        entity.ApprovedAt ??= now;
        entity.ApprovedByEmail ??= actorEmail;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ControllerDeviceApproved",
            ActorEmail = actorEmail,
            Summary = $"Approved Controller device {entity.DeviceName} ({entity.Id}) for user {entity.UserEmail}.",
            OccurredAt = now
        };

        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        var dto = EntityMappers.ToDto(entity);
        await _notifier.NotifyControllerDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPost("{id:guid}/revoke")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<ControllerDeviceDto>> RevokeControllerDevice(Guid id, CancellationToken cancellationToken)
    {
        var entity = await _db.ControllerDevices.FirstOrDefaultAsync(c => c.Id == id, cancellationToken);
        if (entity is null)
            return NotFound(new { error = "Controller device not found." });

        var now = DateTimeOffset.UtcNow;
        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var reason = "Controller device revoked by administrator";

        entity.TrustStatus = ControllerTrustStatus.Revoked;
        entity.RevokedAt = now;
        entity.RevokedByEmail = actorEmail;
        entity.RevocationReason = reason;

        var activeSessions = await _db.Sessions
            .Include(s => s.HostDevice)
            .Where(s => s.ControllerDeviceId == id
                && s.State != SessionState.Completed
                && s.State != SessionState.Rejected
                && s.State != SessionState.TimedOut
                && s.State != SessionState.Cancelled
                && s.State != SessionState.Failed
                && s.State != SessionState.Revoked)
            .ToListAsync(cancellationToken);

        foreach (var s in activeSessions)
        {
            var prev = s.State;
            s.State = SessionState.Revoked;
            s.EndedAt = now;
            s.EndReason = reason;
            _db.SessionEvents.Add(new SessionEventEntity
            {
                Id = Guid.NewGuid(),
                SessionId = s.Id,
                PreviousState = prev,
                NewState = SessionState.Revoked,
                ActorIdentity = actorEmail,
                Note = reason,
                OccurredAt = now
            });
            if (s.HostDevice is not null && s.HostDevice.Status == DeviceStatus.InSession)
            {
                s.HostDevice.Status = DeviceStatus.Online;
            }
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ControllerDeviceRevoked",
            ActorEmail = actorEmail,
            Summary = $"Revoked Controller device {entity.DeviceName} ({entity.Id}) belonging to {entity.UserEmail} and terminated {activeSessions.Count} active session(s).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        foreach (var s in activeSessions)
        {
            if (s.HostDevice is not null)
                await _notifier.NotifyDeviceUpdatedAsync(EntityMappers.ToDto(s.HostDevice), cancellationToken);
            await _notifier.NotifySessionRevokedAsync(s.Id, reason, cancellationToken);
            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(s), cancellationToken);
        }

        var dto = EntityMappers.ToDto(entity);
        await _notifier.NotifyControllerDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    private static string TrimBounded(string value, int maxLength)
    {
        var trimmed = value.Trim();
        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
    }
}
