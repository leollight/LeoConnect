using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Credits;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Services;

public sealed class HostCreditService
{
    private static readonly SemaphoreSlim WalletLock = new(1, 1);

    private readonly ApplicationDbContext _db;
    private readonly IEmailSender _emailSender;
    private readonly IConfiguration _configuration;
    private readonly ControlPlaneNotifier _notifier;

    public HostCreditService(
        ApplicationDbContext db,
        IEmailSender emailSender,
        IConfiguration configuration,
        ControlPlaneNotifier notifier)
    {
        _db = db;
        _emailSender = emailSender;
        _configuration = configuration;
        _notifier = notifier;
    }

    public static HostCreditTransactionDto ToDto(HostCreditTransactionEntity t) =>
        new(
            t.Id,
            t.UserId,
            t.Delta,
            t.BalanceAfter,
            t.TransactionType,
            t.Reason,
            t.ActorEmail,
            t.SessionId,
            t.HostDeviceId,
            t.CreditCodeId,
            t.CreatedAt);

    public static CreditCodeSummaryDto ToCodeSummaryDto(CreditRedemptionCodeEntity c, DateTimeOffset now) =>
        new(
            c.Id,
            c.CodePreview,
            c.Credits,
            c.IssuedByEmail,
            c.Note,
            c.CreatedAt,
            c.ExpiresAt,
            c.RevokedAt,
            c.RedeemedAt,
            c.RedeemedByEmail,
            IsActive: c.RevokedAt is null && c.RedeemedAt is null && c.ExpiresAt > now);

    public async Task<HostCreditWalletDto> GetWalletAsync(Guid userId, CancellationToken ct = default)
    {
        var user = await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        var balance = user?.HostCreditBalance ?? 0;

        var transactions = await _db.HostCreditTransactions
            .AsNoTracking()
            .Where(t => t.UserId == userId)
            .OrderByDescending(t => t.CreatedAt)
            .Take(100)
            .ToListAsync(ct);

        return new HostCreditWalletDto(userId, balance, transactions.Select(ToDto).ToList());
    }

    public async Task<IReadOnlyList<CreditCodeSummaryDto>> ListCodesAsync(CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var rows = await _db.CreditRedemptionCodes
            .AsNoTracking()
            .OrderByDescending(c => c.CreatedAt)
            .Take(200)
            .ToListAsync(ct);
        return rows.Select(c => ToCodeSummaryDto(c, now)).ToList();
    }

    public HostCreditTransactionEntity? PrepareInitialAllocation(
        UserEntity user,
        int initialCredits,
        string reason,
        string actorEmail,
        Guid? actorUserId,
        DateTimeOffset now)
    {
        var clamped = Math.Clamp(initialCredits, 0, 100_000);
        user.HostCreditBalance += clamped;
        if (clamped <= 0)
            return null;

        var tx = new HostCreditTransactionEntity
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            Delta = clamped,
            BalanceAfter = user.HostCreditBalance,
            TransactionType = HostCreditTransactionType.ActivationAllocation,
            IdempotencyKey = $"activation:{user.Id}",
            Reason = string.IsNullOrWhiteSpace(reason) ? "Initial Host credits allocated on account activation." : reason.Trim(),
            ActorUserId = actorUserId,
            ActorEmail = actorEmail,
            CreatedAt = now
        };
        _db.HostCreditTransactions.Add(tx);
        return tx;
    }

    public async Task<(int StatusCode, string? Error, IssueHostCreditsResponseDto? Result)> IssueCreditsByAdminAsync(
        Guid targetUserId,
        int credits,
        string reason,
        Guid adminUserId,
        string adminEmail,
        CancellationToken ct = default)
    {
        if (credits is <= 0 or > 10_000)
            return (StatusCodes.Status400BadRequest, "Credit quantity must be between 1 and 10,000.", null);

        var cleanReason = string.IsNullOrWhiteSpace(reason) ? "Administrator Host-credit allocation" : reason.Trim();
        if (cleanReason.Length > 512)
            cleanReason = cleanReason[..512];

        UserEntity? targetUser;
        HostCreditTransactionEntity tx;
        AuditEventEntity audit;
        var now = DateTimeOffset.UtcNow;

        await WalletLock.WaitAsync(ct);
        try
        {
            targetUser = await _db.Users.FirstOrDefaultAsync(u => u.Id == targetUserId, ct);
            if (targetUser is null)
                return (StatusCodes.Status404NotFound, "Controller account was not found.", null);

            if (!AppRoles.IsController(targetUser.Role))
                return (StatusCodes.Status400BadRequest, "Host credits apply only to Controller accounts.", null);

            targetUser.HostCreditBalance += credits;
            var txId = Guid.NewGuid();
            tx = new HostCreditTransactionEntity
            {
                Id = txId,
                UserId = targetUser.Id,
                Delta = credits,
                BalanceAfter = targetUser.HostCreditBalance,
                TransactionType = HostCreditTransactionType.AdminIssuance,
                IdempotencyKey = $"admin-issue:{txId}",
                Reason = cleanReason,
                ActorUserId = adminUserId == Guid.Empty ? null : adminUserId,
                ActorEmail = adminEmail,
                CreatedAt = now
            };
            audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "HostCreditsIssued",
                ActorUserId = adminUserId == Guid.Empty ? null : adminUserId,
                ActorEmail = adminEmail,
                Summary = $"Issued {credits} Host credit(s) to {targetUser.Email} (NewBalance={targetUser.HostCreditBalance}). Reason: {cleanReason}",
                OccurredAt = now
            };

            _db.HostCreditTransactions.Add(tx);
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(ct);
        }
        finally
        {
            WalletLock.Release();
        }

        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        var org = _configuration["Branding:OrganisationName"] ?? Environment.GetEnvironmentVariable("ORGANISATION_NAME") ?? "Leo Connect";
        var msg = AccountEmailComposer.BuildHostCreditsIssuedMessage(
            targetUser.Email,
            targetUser.DisplayName,
            credits,
            targetUser.HostCreditBalance,
            cleanReason,
            adminEmail,
            org);
        var sendResult = await _emailSender.SendAsync(msg, ct);

        return (StatusCodes.Status200OK, null, new IssueHostCreditsResponseDto(
            targetUser.Id,
            credits,
            targetUser.HostCreditBalance,
            sendResult.Sent,
            ToDto(tx)));
    }

    /// <summary>
    /// Deducts exactly 1 Host credit once a Controller's remote session achieves a qualifying Connected state.
    /// Idempotent per SessionId: duplicate transitions or reconnects never cause duplicate deductions.
    /// Never terminates an already-established connection if balance reaches 0.
    /// </summary>
    public async Task<bool> TryConsumeCreditForConnectedSessionAsync(SessionEntity session, CancellationToken ct = default)
    {
        var idempotencyKey = $"session-connect:{session.Id}";

        AuditEventEntity? audit = null;
        await WalletLock.WaitAsync(ct);
        try
        {
            if (await _db.HostCreditTransactions.AnyAsync(t => t.IdempotencyKey == idempotencyKey, ct))
                return false;

            var controller = await _db.Users.FirstOrDefaultAsync(u => u.Id == session.ControllerUserId, ct);
            if (controller is null || !AppRoles.IsController(controller.Role))
                return false;

            var now = DateTimeOffset.UtcNow;
            var newBalance = Math.Max(0, controller.HostCreditBalance - 1);
            var delta = newBalance - controller.HostCreditBalance;
            controller.HostCreditBalance = newBalance;

            var tx = new HostCreditTransactionEntity
            {
                Id = Guid.NewGuid(),
                UserId = controller.Id,
                Delta = delta == 0 ? 0 : -1,
                BalanceAfter = controller.HostCreditBalance,
                TransactionType = HostCreditTransactionType.ConnectionConsumption,
                IdempotencyKey = idempotencyKey,
                Reason = $"Consumed 1 Host credit on successful connection to {session.HostDevice?.DisplayName ?? session.HostDeviceId.ToString()}.",
                ActorUserId = controller.Id,
                ActorEmail = controller.Email,
                SessionId = session.Id,
                HostDeviceId = session.HostDeviceId,
                CreatedAt = now
            };
            audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "HostCreditConsumed",
                ActorUserId = controller.Id,
                ActorEmail = controller.Email,
                TargetDeviceId = session.HostDeviceId,
                SessionId = session.Id,
                Summary = $"Consumed 1 Host credit for Controller {controller.Email} on session {session.Id} (Remaining={controller.HostCreditBalance}).",
                OccurredAt = now
            };

            _db.HostCreditTransactions.Add(tx);
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(ct);
        }
        finally
        {
            WalletLock.Release();
        }

        if (audit is not null)
        {
            try { await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct); } catch { }
        }
        return true;
    }

    public async Task<CreditCodeCreatedDto> CreateRedemptionCodeAsync(
        CreateCreditCodeRequestDto request,
        Guid adminUserId,
        string adminEmail,
        CancellationToken ct = default)
    {
        var credits = Math.Clamp(request.Credits, 1, 10_000);
        var hours = Math.Clamp(request.ExpiresInHours, 1, 24 * 365);
        var note = string.IsNullOrWhiteSpace(request.Note)
            ? null
            : (request.Note.Trim().Length <= 512 ? request.Note.Trim() : request.Note.Trim()[..512]);

        var rawBytes = RandomNumberGenerator.GetBytes(24);
        var rawCode = $"CRD_{Convert.ToBase64String(rawBytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')}";
        var codeHash = EntityMappers.HashToken(rawCode);
        var preview = AuditSecretRedactor.MaskTokenPreview(rawCode);
        var now = DateTimeOffset.UtcNow;

        var entity = new CreditRedemptionCodeEntity
        {
            Id = Guid.NewGuid(),
            CodeHash = codeHash,
            CodePreview = preview,
            Credits = credits,
            IssuedByUserId = adminUserId,
            IssuedByEmail = adminEmail,
            Note = note,
            CreatedAt = now,
            ExpiresAt = now.AddHours(hours)
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "CreditCodeCreated",
            ActorUserId = adminUserId == Guid.Empty ? null : adminUserId,
            ActorEmail = adminEmail,
            Summary = $"Generated single-use credit redemption code {preview} worth {credits} Host credit(s) (Expires {entity.ExpiresAt:u}).",
            OccurredAt = now
        };

        _db.CreditRedemptionCodes.Add(entity);
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);

        return new CreditCodeCreatedDto(ToCodeSummaryDto(entity, now), rawCode);
    }

    public async Task<(int StatusCode, string? Error, CreditCodeSummaryDto? Summary)> RevokeRedemptionCodeAsync(
        Guid codeId,
        string adminEmail,
        CancellationToken ct = default)
    {
        var entity = await _db.CreditRedemptionCodes.FirstOrDefaultAsync(c => c.Id == codeId, ct);
        if (entity is null)
            return (StatusCodes.Status404NotFound, "Credit redemption code was not found.", null);

        if (entity.RedeemedAt is not null)
            return (StatusCodes.Status409Conflict, "This credit code has already been redeemed and cannot be revoked.", null);

        var now = DateTimeOffset.UtcNow;
        if (entity.RevokedAt is null)
        {
            entity.RevokedAt = now;
            entity.RevokedByEmail = adminEmail;
            var audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "CreditCodeRevoked",
                ActorEmail = adminEmail,
                Summary = $"Revoked unused credit redemption code {entity.CodePreview}.",
                OccurredAt = now
            };
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(ct);
            await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);
        }

        return (StatusCodes.Status200OK, null, ToCodeSummaryDto(entity, now));
    }

    public async Task<(int StatusCode, string? Error, RedeemCreditCodeResponseDto? Result)> RedeemCodeAsync(
        Guid userId,
        string rawCode,
        CancellationToken ct = default)
    {
        var trimmed = rawCode.Trim();
        var suppliedHash = EntityMappers.HashToken(trimmed);
        var now = DateTimeOffset.UtcNow;

        HostCreditTransactionEntity tx;
        AuditEventEntity audit;
        int creditsAdded;
        int newBalance;

        await WalletLock.WaitAsync(ct);
        try
        {
            var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
            if (user is null || user.IsDisabled)
                return (StatusCodes.Status401Unauthorized, "User account is unavailable.", null);

            if (!AppRoles.IsController(user.Role))
                return (StatusCodes.Status403Forbidden, "Only Controller accounts redeem Host credit codes.", null);

            var codeEntity = await _db.CreditRedemptionCodes
                .FirstOrDefaultAsync(c => c.CodeHash == suppliedHash, ct);

            if (codeEntity is null
                || !CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(suppliedHash),
                    Encoding.UTF8.GetBytes(codeEntity.CodeHash)))
            {
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "CreditCodeRedemptionFailed",
                    ActorUserId = user.Id,
                    ActorEmail = user.Email,
                    Summary = $"Rejected invalid credit redemption code attempt by {user.Email}.",
                    OccurredAt = now
                });
                await _db.SaveChangesAsync(ct);
                return (StatusCodes.Status403Forbidden, "Credit code is invalid.", null);
            }

            if (codeEntity.RevokedAt is not null)
                return (StatusCodes.Status403Forbidden, "This credit code has been revoked by an Administrator.", null);

            if (codeEntity.ExpiresAt <= now)
                return (StatusCodes.Status410Gone, "This credit code has expired.", null);

            if (codeEntity.RedeemedAt is not null)
                return (StatusCodes.Status409Conflict, "This credit code has already been redeemed.", null);

            if (_db.Database.IsRelational())
            {
                var updated = await _db.CreditRedemptionCodes
                    .Where(c => c.Id == codeEntity.Id && c.RedeemedAt == null && c.RevokedAt == null && c.ExpiresAt > now)
                    .ExecuteUpdateAsync(s => s
                        .SetProperty(c => c.RedeemedAt, now)
                        .SetProperty(c => c.RedeemedByUserId, user.Id)
                        .SetProperty(c => c.RedeemedByEmail, user.Email),
                        ct);
                if (updated != 1)
                    return (StatusCodes.Status409Conflict, "This credit code has already been redeemed.", null);
            }
            else
            {
                codeEntity.RedeemedAt = now;
                codeEntity.RedeemedByUserId = user.Id;
                codeEntity.RedeemedByEmail = user.Email;
            }

            creditsAdded = codeEntity.Credits;
            user.HostCreditBalance += creditsAdded;
            newBalance = user.HostCreditBalance;

            tx = new HostCreditTransactionEntity
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                Delta = creditsAdded,
                BalanceAfter = newBalance,
                TransactionType = HostCreditTransactionType.CodeRedemption,
                IdempotencyKey = $"code-redeem:{codeEntity.Id}",
                Reason = $"Redeemed credit code {codeEntity.CodePreview} (+{creditsAdded} credits).",
                ActorUserId = user.Id,
                ActorEmail = user.Email,
                CreditCodeId = codeEntity.Id,
                CreatedAt = now
            };
            audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "CreditCodeRedeemed",
                ActorUserId = user.Id,
                ActorEmail = user.Email,
                Summary = $"Controller {user.Email} redeemed code {codeEntity.CodePreview} (+{creditsAdded} credits, NewBalance={newBalance}).",
                OccurredAt = now
            };

            _db.HostCreditTransactions.Add(tx);
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(ct);
        }
        finally
        {
            WalletLock.Release();
        }

        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), ct);
        return (StatusCodes.Status200OK, null, new RedeemCreditCodeResponseDto(creditsAdded, newBalance, ToDto(tx)));
    }
}
