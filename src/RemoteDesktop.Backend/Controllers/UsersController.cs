using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Credits;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/users")]
[Authorize(Policy = "AdminOnly")]
public sealed class UsersController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITokenService _tokenService;
    private readonly IEmailSender _emailSender;
    private readonly RelayOptions _relayOptions;
    private readonly SecurityOptions _securityOptions;
    private readonly IHostEnvironment _env;
    private readonly IConfiguration _configuration;
    private readonly ControlPlaneNotifier _notifier;
    private readonly HostCreditService _creditService;
    private readonly SignallingConnectionTracker _tracker;

    public UsersController(
        ApplicationDbContext db,
        IPasswordHasher passwordHasher,
        ITokenService tokenService,
        IEmailSender emailSender,
        RelayOptions relayOptions,
        SecurityOptions securityOptions,
        IHostEnvironment env,
        IConfiguration configuration,
        ControlPlaneNotifier notifier,
        HostCreditService creditService,
        SignallingConnectionTracker tracker)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
        _emailSender = emailSender;
        _relayOptions = relayOptions;
        _securityOptions = securityOptions;
        _env = env;
        _configuration = configuration;
        _notifier = notifier;
        _creditService = creditService;
        _tracker = tracker;
    }

    private static string ResolveUsername(string? requested, string email)
    {
        if (!string.IsNullOrWhiteSpace(requested))
        {
            var trimmed = requested.Trim();
            return trimmed.Length <= 64 ? trimmed : trimmed[..64];
        }
        var at = email.IndexOf('@');
        var local = at > 0 ? email[..at] : email;
        return local.Length <= 64 ? local : local[..64];
    }

    private static UserDto ToUserDto(UserEntity u) =>
        new(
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
            string.IsNullOrWhiteSpace(u.Username) ? ResolveUsername(null, u.Email) : u.Username,
            u.ActivatedAt ?? u.CreatedAt,
            u.HostCreditBalance,
            u.EmailTwoFactorEnabled);

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<UserDto>>> ListUsers(CancellationToken cancellationToken)
    {
        var entities = await _db.Users
            .AsNoTracking()
            .OrderBy(u => u.CreatedAt)
            .ToListAsync(cancellationToken);
        return Ok(entities.Select(ToUserDto).ToList());
    }

    [HttpPost]
    public async Task<ActionResult<UserDto>> CreateUser(
        [FromBody] CreateUserRequestDto request,
        CancellationToken cancellationToken)
    {
        if (!PasswordPolicyValidator.IsValidEmailFormat(request.Email)
            || string.IsNullOrWhiteSpace(request.DisplayName)
            || !PasswordPolicyValidator.TryValidate(request.Password, out var passError))
        {
            var err = !PasswordPolicyValidator.TryValidate(request.Password, out passError)
                ? passError
                : "Valid email, displayName, and password are required.";
            return BadRequest(new { error = err });
        }

        var cleanEmail = request.Email.Trim().ToLowerInvariant();
        if (await _db.Users.AnyAsync(u => u.Email == cleanEmail, cancellationToken))
            return Conflict(new { error = "A user with this email already exists." });

        var rawRole = string.IsNullOrWhiteSpace(request.Role) ? AppRoles.Controller : request.Role.Trim();
        if (AppRoles.IsAdminEscalationAttempt(rawRole))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                error = "Only one Administrator account may exist. Creating a second Administrator account is strictly prohibited."
            });
        }

        if (!AppRoles.IsController(rawRole))
        {
            return BadRequest(new
            {
                error = $"Only '{AppRoles.Controller}' accounts may be created here. Obsolete Operator/Viewer roles are not permitted."
            });
        }

        var role = AppRoles.Controller;
        var now = DateTimeOffset.UtcNow;
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var username = ResolveUsername(request.Username, cleanEmail);
        var user = new UserEntity
        {
            Id = Guid.NewGuid(),
            Email = cleanEmail,
            Username = username,
            DisplayName = request.DisplayName.Trim(),
            PasswordHash = _passwordHasher.HashPassword(request.Password),
            Role = role,
            MfaEnabled = false,
            EmailTwoFactorEnabled = false,
            IsDisabled = false,
            EmailVerified = false,
            EmailVerifiedAt = null,
            SecurityStamp = Guid.NewGuid().ToString("N"),
            HostCreditBalance = 0,
            ActivatedAt = now,
            CreatedAt = now
        };

        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        Guid.TryParse(User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value, out var actorId);

        _db.Users.Add(user);
        _creditService.PrepareInitialAllocation(
            user,
            request.InitialHostCredits,
            "Initial Host credits allocated on Administrator account creation.",
            actorEmail,
            actorId == Guid.Empty ? null : actorId,
            now);

        var (rawVerifyToken, verifyHash) = _tokenService.IssuePrefixedOpaqueToken("VER");
        var verifyExpiresAt = now.AddMinutes(Math.Clamp(_securityOptions.EmailVerificationTokenLifetimeMinutes, 5, 60 * 72));
        _db.EmailVerificationTokens.Add(new EmailVerificationTokenEntity
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = verifyHash,
            CreatedAt = now,
            ExpiresAt = verifyExpiresAt,
            RequestedFromIp = remoteIp
        });

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "UserCreated",
            ActorEmail = actorEmail,
            Summary = $"Created {role} account for {cleanEmail} (Username={username}, InitialCredits={user.HostCreditBalance}, email verification required).",
            OccurredAt = now
        };

        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        var baseUrl = await AccountEmailComposer.ResolveTrustedPublicBaseUrlAsync(_db, _relayOptions, Request, _env.IsDevelopment(), cancellationToken);
        if (!string.IsNullOrWhiteSpace(baseUrl))
        {
            var org = _configuration["Branding:OrganisationName"] ?? Environment.GetEnvironmentVariable("ORGANISATION_NAME") ?? "Leo Connect";
            var verifyMsg = AccountEmailComposer.BuildEmailVerificationMessage(user.Email, user.DisplayName, baseUrl, rawVerifyToken, verifyExpiresAt, org);
            await _emailSender.SendAsync(verifyMsg, cancellationToken);
        }

        return Created(string.Empty, ToUserDto(user));
    }

    [HttpPatch("{id:guid}/role")]
    public async Task<ActionResult<UserDto>> UpdateUserRole(
        Guid id,
        [FromBody] UpdateUserRoleDto request,
        CancellationToken cancellationToken)
    {
        var requestedRole = request.Role?.Trim() ?? string.Empty;
        if (AppRoles.IsAdminEscalationAttempt(requestedRole))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                error = "Promoting any account to Administrator is prohibited; only the single provisioned Administrator account may exist."
            });
        }

        if (!AppRoles.IsController(requestedRole))
        {
            return BadRequest(new
            {
                error = $"Invalid role '{request.Role}'. Supported user roles are '{AppRoles.Administrator}' (single provisioned account) and '{AppRoles.Controller}'."
            });
        }

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, cancellationToken);
        if (user is null)
            return NotFound(new { error = "User not found." });

        if (AppRoles.IsAdministrator(user.Role))
        {
            return Conflict(new { error = "Cannot demote or reassign the sole Administrator account." });
        }

        var oldRole = user.Role;
        user.Role = AppRoles.Controller;
        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "UserRoleUpdated",
            ActorEmail = actorEmail,
            Summary = $"Confirmed role for {user.Email} ({oldRole} -> {user.Role}).",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(ToUserDto(user));
    }

    [HttpPatch("{id:guid}/status")]
    public async Task<ActionResult<UserDto>> UpdateUserStatus(
        Guid id,
        [FromBody] UpdateUserStatusDto request,
        CancellationToken cancellationToken)
    {
        var callerIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (Guid.TryParse(callerIdStr, out var callerId) && callerId == id && request.IsDisabled)
            return Conflict(new { error = "You cannot suspend or disable the active Administrator account." });

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, cancellationToken);
        if (user is null)
            return NotFound(new { error = "User not found." });

        if (request.IsDisabled && AppRoles.IsAdministrator(user.Role))
        {
            return Conflict(new { error = "Cannot suspend or disable the sole Administrator account." });
        }

        var now = DateTimeOffset.UtcNow;
        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        user.IsDisabled = request.IsDisabled;

        var revokedSessions = new List<SessionEntity>();
        var restoredHosts = new List<DeviceEntity>();
        if (request.IsDisabled)
        {
            user.SecurityStamp = Guid.NewGuid().ToString("N");
            var tokens = await _db.RefreshTokens
                .Where(t => t.UserId == user.Id && t.RevokedAt == null)
                .ToListAsync(cancellationToken);
            foreach (var t in tokens)
                t.RevokedAt = now;

            // Immediately terminate any active sessions initiated by the suspended Controller.
            revokedSessions = await _db.Sessions
                .Include(s => s.HostDevice)
                .Where(s => s.ControllerUserId == user.Id
                    && s.State != SessionState.Completed
                    && s.State != SessionState.Rejected
                    && s.State != SessionState.TimedOut
                    && s.State != SessionState.Cancelled
                    && s.State != SessionState.Failed
                    && s.State != SessionState.Revoked)
                .ToListAsync(cancellationToken);

            const string suspendReason = "Controller account suspended by Administrator";
            foreach (var s in revokedSessions)
            {
                var prev = s.State;
                s.State = SessionState.Revoked;
                s.EndedAt = now;
                s.EndReason = suspendReason;
                _db.SessionEvents.Add(new SessionEventEntity
                {
                    Id = Guid.NewGuid(),
                    SessionId = s.Id,
                    PreviousState = prev,
                    NewState = SessionState.Revoked,
                    ActorIdentity = actorEmail,
                    Note = suspendReason,
                    OccurredAt = now
                });
                if (s.HostDevice is not null && s.HostDevice.Status == DeviceStatus.InSession)
                {
                    s.HostDevice.Status = DeviceStatus.Online;
                    restoredHosts.Add(s.HostDevice);
                }
            }
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = request.IsDisabled ? "ControllerSuspended" : "ControllerReactivated",
            ActorEmail = actorEmail,
            Summary = request.IsDisabled
                ? $"Suspended Controller account {user.Email} and terminated {revokedSessions.Count} active session(s)."
                : $"Reactivated Controller account {user.Email}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        foreach (var host in restoredHosts.DistinctBy(h => h.Id))
        {
            await _notifier.NotifyDeviceUpdatedAsync(EntityMappers.ToDto(host), cancellationToken);
        }
        foreach (var s in revokedSessions)
        {
            await _notifier.NotifySessionRevokedAsync(s.Id, s.EndReason ?? "Controller suspended", cancellationToken);
            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(s), cancellationToken);
        }
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(ToUserDto(user));
    }

    [HttpPost("{id:guid}/unlock")]
    public async Task<ActionResult<UserDto>> UnlockUser(Guid id, CancellationToken cancellationToken)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, cancellationToken);
        if (user is null)
            return NotFound(new { error = "User not found." });

        user.FailedLoginCount = 0;
        user.LockoutEnd = null;
        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "AccountUnlocked",
            ActorEmail = actorEmail,
            Summary = $"Cleared failed-login lockout for {user.Email}.",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(ToUserDto(user));
    }

    [HttpPatch("{id:guid}/quota")]
    public async Task<ActionResult<UserDto>> UpdateUserQuota(
        Guid id,
        [FromBody] UpdateUserQuotaDto request,
        CancellationToken cancellationToken)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, cancellationToken);
        if (user is null)
            return NotFound(new { error = "User not found." });

        var oldQuota = user.MaxHostQuota;
        user.MaxHostQuota = Math.Clamp(request.MaxHostQuota, 0, 1000);
        var actorEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "UserQuotaUpdated",
            ActorEmail = actorEmail,
            Summary = $"Changed MaxHostQuota for {user.Email} from {oldQuota} to {user.MaxHostQuota}.",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(ToUserDto(user));
    }

    [HttpGet("{id:guid}/details")]
    public async Task<ActionResult<ControllerAccountDetailDto>> GetControllerAccountDetails(
        Guid id,
        CancellationToken cancellationToken)
    {
        var user = await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == id, cancellationToken);
        if (user is null)
            return NotFound(new { error = "Account not found." });

        string? keyPreview = null;
        if (user.ActivatedViaKeyId is Guid keyId)
        {
            keyPreview = await _db.ControllerActivationKeys
                .AsNoTracking()
                .Where(k => k.Id == keyId)
                .Select(k => k.KeyPreview)
                .FirstOrDefaultAsync(cancellationToken);
        }

        var permittedIds = await _db.DevicePermissions
            .AsNoTracking()
            .Where(p => p.UserId == user.Id && p.Permissions != RemoteDesktop.Contracts.Permissions.DevicePermission.None)
            .Select(p => p.DeviceId)
            .ToListAsync(cancellationToken);

        var hostEntities = await _db.Devices
            .AsNoTracking()
            .Include(d => d.Keys)
            .Where(d => d.OwnerUserId == user.Id || permittedIds.Contains(d.Id))
            .OrderByDescending(d => d.RegisteredAt)
            .ToListAsync(cancellationToken);

        var hosts = hostEntities
            .Select(d => EntityMappers.ToDto(
                d,
                includeNetworkAddresses: true,
                presence: _tracker.GetDevicePresence(d.Id),
                hasActiveConnection: _tracker.HasActiveDeviceConnection(d.Id)))
            .ToList();

        var wallet = await _creditService.GetWalletAsync(user.Id, cancellationToken);

        return Ok(new ControllerAccountDetailDto(
            ToUserDto(user),
            user.ActivatedAt ?? user.CreatedAt,
            keyPreview,
            user.HostCreditBalance,
            hosts,
            wallet.Transactions));
    }

    [HttpPost("{id:guid}/credits")]
    public async Task<ActionResult<IssueHostCreditsResponseDto>> IssueHostCredits(
        Guid id,
        [FromBody] IssueHostCreditsRequestDto request,
        CancellationToken cancellationToken)
    {
        if (request is null)
            return BadRequest(new { error = "Credit issuance payload is required." });

        Guid.TryParse(User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value, out var adminId);
        var adminEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";

        var (statusCode, error, result) = await _creditService.IssueCreditsByAdminAsync(
            id,
            request.Credits,
            request.Reason,
            adminId,
            adminEmail,
            cancellationToken);

        if (result is null)
            return StatusCode(statusCode, new { error });

        return Ok(result);
    }
}
