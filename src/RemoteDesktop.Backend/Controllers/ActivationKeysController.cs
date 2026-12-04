using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/activation-keys")]
[Authorize(Policy = "AdminOnly")]
public sealed class ActivationKeysController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly ControlPlaneNotifier _notifier;

    public ActivationKeysController(ApplicationDbContext db, ControlPlaneNotifier notifier)
    {
        _db = db;
        _notifier = notifier;
    }

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<ActivationKeySummaryDto>>> ListActivationKeys(CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var entities = await _db.ControllerActivationKeys
            .AsNoTracking()
            .OrderByDescending(k => k.CreatedAt)
            .Take(200)
            .ToListAsync(cancellationToken);

        return Ok(entities.Select(k => ToSummaryDto(k, now)).ToList());
    }

    [HttpPost]
    public async Task<ActionResult<ActivationKeyCreatedDto>> CreateActivationKey(
        [FromBody] CreateActivationKeyRequestDto? request,
        CancellationToken cancellationToken)
    {
        var req = request ?? new CreateActivationKeyRequestDto();
        var rawTargetRole = string.IsNullOrWhiteSpace(req.TargetRole) ? AppRoles.Controller : req.TargetRole.Trim();

        // Hard security boundary: Controller activation keys may ONLY provision Controller accounts.
        if (AppRoles.IsAdminEscalationAttempt(rawTargetRole))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                error = "Controller activation keys cannot provision Administrator accounts; only one Administrator account may exist."
            });
        }

        if (!AppRoles.IsController(rawTargetRole))
        {
            return BadRequest(new
            {
                error = $"Controller activation keys may only assign the '{AppRoles.Controller}' role."
            });
        }

        const string targetRole = AppRoles.Controller;

        var callerIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(callerIdStr, out var callerUserId);
        var callerEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";

        var ttlMinutes = Math.Clamp(req.ExpiresInMinutes, 5, 43200);
        var maxUses = Math.Clamp(req.MaxUses, 1, 1000);
        var maxQuota = Math.Clamp(req.MaxHostQuota, 0, 1000);
        var initialCredits = Math.Clamp(req.InitialHostCredits, 0, 100_000);
        var assignedEmail = string.IsNullOrWhiteSpace(req.AssignedEmail) ? null : req.AssignedEmail.Trim().ToLowerInvariant();
        var note = string.IsNullOrWhiteSpace(req.Note) ? null : (req.Note.Trim().Length <= 512 ? req.Note.Trim() : req.Note.Trim()[..512]);

        var rawBytes = RandomNumberGenerator.GetBytes(32);
        var rawKey = $"ACT_{Convert.ToBase64String(rawBytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')}";
        var keyHash = EntityMappers.HashToken(rawKey);
        var keyPreview = AuditSecretRedactor.MaskTokenPreview(rawKey);
        var now = DateTimeOffset.UtcNow;

        var entity = new ControllerActivationKeyEntity
        {
            Id = Guid.NewGuid(),
            KeyHash = keyHash,
            KeyPreview = keyPreview,
            IssuedByUserId = callerUserId,
            IssuedByEmail = callerEmail,
            TargetRole = targetRole,
            AssignedEmail = assignedEmail,
            MaxHostQuota = maxQuota,
            InitialHostCredits = initialCredits,
            MaxUses = maxUses,
            UsedCount = 0,
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(ttlMinutes),
            Note = note
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ControllerActivationKeyCreated",
            ActorUserId = callerUserId == Guid.Empty ? null : callerUserId,
            ActorEmail = callerEmail,
            Summary = $"Issued Controller activation key {keyPreview} (Role={targetRole}, Quota={maxQuota}, InitialCredits={initialCredits}, MaxUses={maxUses}, TTL={ttlMinutes}m).",
            OccurredAt = now
        };

        _db.ControllerActivationKeys.Add(entity);
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Created(string.Empty, new ActivationKeyCreatedDto(ToSummaryDto(entity, now), rawKey));
    }

    [HttpPost("{id:guid}/revoke")]
    public async Task<ActionResult<ActivationKeySummaryDto>> RevokeActivationKey(Guid id, CancellationToken cancellationToken)
    {
        var entity = await _db.ControllerActivationKeys.FirstOrDefaultAsync(k => k.Id == id, cancellationToken);
        if (entity is null)
            return NotFound(new { error = "Activation key not found." });

        var now = DateTimeOffset.UtcNow;
        if (entity.RevokedAt is null)
        {
            var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
            entity.RevokedAt = now;
            entity.RevokedByEmail = actorEmail;

            var audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "ControllerActivationKeyRevoked",
                ActorEmail = actorEmail,
                Summary = $"Revoked Controller activation key {entity.KeyPreview}.",
                OccurredAt = now
            };
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(cancellationToken);
            await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        }

        return Ok(ToSummaryDto(entity, now));
    }

    private static ActivationKeySummaryDto ToSummaryDto(ControllerActivationKeyEntity k, DateTimeOffset now) =>
        new(
            k.Id,
            k.KeyPreview,
            k.IssuedByEmail,
            k.TargetRole,
            k.AssignedEmail,
            k.MaxHostQuota,
            k.MaxUses,
            k.UsedCount,
            k.CreatedAt,
            k.ExpiresAt,
            k.RevokedAt,
            k.LastUsedAt,
            k.Note,
            IsActive: k.RevokedAt is null && k.ExpiresAt > now && k.UsedCount < k.MaxUses,
            InitialHostCredits: k.InitialHostCredits);
}
