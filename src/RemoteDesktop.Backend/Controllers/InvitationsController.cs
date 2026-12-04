using System.IO.Compression;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

/// <summary>
/// Universal Host connection-invitation management.
/// One standard Host application handles every computer and invitation; this controller
/// manages temporary/reusable authorisation records, server-side expiry and usage limits,
/// revocation, and clean handoff to the standard universal Host installer without ever
/// compiling, customising, or packaging per-invitation Host executables.
/// </summary>
[ApiController]
public sealed class InvitationsController : ControllerBase
{
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly TimeSpan DownloadAuthorizationLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan HandoffLifetime = TimeSpan.FromMinutes(30);

    private readonly ApplicationDbContext _db;
    private readonly byte[] _downloadSigningKey;
    private readonly IEffectiveRelayService _relayService;
    private readonly ControlPlaneNotifier _notifier;
    private readonly IHostEnvironment _environment;
    private readonly IConfiguration _configuration;
    private readonly IAuthenticodeVerifier _authenticodeVerifier = WindowsAuthenticodeVerifier.Instance;

    public InvitationsController(
        ApplicationDbContext db,
        LoadedSigningKey signingKey,
        IEffectiveRelayService relayService,
        ControlPlaneNotifier notifier,
        IHostEnvironment environment,
        IConfiguration configuration)
    {
        _db = db;
        _downloadSigningKey = SHA256.HashData(Encoding.UTF8.GetBytes(signingKey.Value));
        _relayService = relayService;
        _notifier = notifier;
        _environment = environment;
        _configuration = configuration;
    }

    public sealed record DownloadPackageFormOrJson(string? DownloadToken, string? Format = null);

    [HttpGet("api/invitations")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<IReadOnlyList<InvitationSummaryDto>>> ListInvitations(
        [FromQuery] string? scope = null,
        CancellationToken cancellationToken = default)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerUserId);
        var isAdmin = User.IsInRole(AppRoles.Administrator);

        var now = DateTimeOffset.UtcNow;
        var query = _db.EnrolmentTokens.AsNoTracking();
        if (!isAdmin)
        {
            query = query.Where(t => t.IssuedByUserId == callerUserId || t.OwnerUserId == callerUserId);
        }
        else if (string.Equals(scope, "mine", StringComparison.OrdinalIgnoreCase))
        {
            query = query.Where(t => t.IssuedByUserId == callerUserId || t.OwnerUserId == null || t.OwnerUserId == callerUserId);
        }

        var entities = await query
            .OrderByDescending(t => t.CreatedAt)
            .Take(150)
            .ToListAsync(cancellationToken);

        var deviceIds = entities
            .Where(e => e.UsedByDeviceId.HasValue)
            .Select(e => e.UsedByDeviceId!.Value)
            .Distinct()
            .ToList();

        var devicesById = deviceIds.Count > 0
            ? await _db.Devices.AsNoTracking().Where(d => deviceIds.Contains(d.Id)).ToDictionaryAsync(d => d.Id, cancellationToken)
            : new Dictionary<Guid, DeviceEntity>();

        var issuerIds = entities
            .Where(e => string.IsNullOrWhiteSpace(e.IssuedByDisplayName) && e.IssuedByUserId != Guid.Empty)
            .Select(e => e.IssuedByUserId)
            .Distinct()
            .ToList();
        var issuerNamesById = issuerIds.Count > 0
            ? await _db.Users.AsNoTracking()
                .Where(u => issuerIds.Contains(u.Id))
                .ToDictionaryAsync(u => u.Id, u => u.DisplayName, cancellationToken)
            : new Dictionary<Guid, string>();

        var simTokenIds = entities
            .Where(e => e.LimitMode == InvitationLimitMode.SimultaneousUsers)
            .Select(e => e.Id)
            .ToList();
        var activeSimByToken = new Dictionary<Guid, int>();
        if (simTokenIds.Count > 0)
        {
            var simDevices = await _db.Devices.AsNoTracking()
                .Where(d => d.EnrolledViaTokenId.HasValue && simTokenIds.Contains(d.EnrolledViaTokenId.Value))
                .Select(d => new { d.Id, TokenId = d.EnrolledViaTokenId!.Value })
                .ToListAsync(cancellationToken);
            if (simDevices.Count > 0)
            {
                var simDevIds = simDevices.Select(x => x.Id).ToList();
                var activeStates = new[]
                {
                    SessionState.AuthorisationPending,
                    SessionState.Authorised,
                    SessionState.RelayConnecting,
                    SessionState.Connected
                };
                var activeSessions = await _db.Sessions.AsNoTracking()
                    .Where(s => simDevIds.Contains(s.HostDeviceId) && activeStates.Contains(s.State))
                    .Select(s => s.HostDeviceId)
                    .ToListAsync(cancellationToken);
                var tokenByDev = simDevices.ToDictionary(x => x.Id, x => x.TokenId);
                foreach (var hostId in activeSessions)
                {
                    if (tokenByDev.TryGetValue(hostId, out var tid))
                        activeSimByToken[tid] = activeSimByToken.GetValueOrDefault(tid) + 1;
                }
            }
        }

        var result = entities.Select(e =>
        {
            DeviceEntity? dev = null;
            if (e.UsedByDeviceId is Guid devId)
                devicesById.TryGetValue(devId, out dev);
            issuerNamesById.TryGetValue(e.IssuedByUserId, out var fallbackName);
            var activeSim = activeSimByToken.GetValueOrDefault(e.Id);
            return EntityMappers.ToInvitationSummaryDto(e, dev, now, fallbackName, activeSim);
        }).ToList();

        return Ok(result);
    }

    [HttpPost("api/invitations")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<InvitationCreatedDto>> CreateInvitation(
        [FromBody] CreateInvitationRequestDto? request,
        CancellationToken cancellationToken)
    {
        var req = request ?? new CreateInvitationRequestDto();
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerUserId);
        var callerEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var isAdmin = User.IsInRole(AppRoles.Administrator);

        var ownerUserId = req.OwnerUserId ?? (callerUserId == Guid.Empty ? (Guid?)null : callerUserId);
        var ownerEmail = callerEmail;

        var isReusable = req.IsReusable || req.MaxUses > 1;
        var requestedMaxUses = req.MaxUses <= 0 ? 1 : req.MaxUses;
        if (!isReusable)
            requestedMaxUses = 1;
        if (requestedMaxUses is < 1 or > 500)
            return BadRequest(new { error = "Permitted uses / simultaneous users per invitation must be between 1 and 500." });

        var grantedPerms = req.GrantedPermissions == DevicePermission.None
            ? DevicePermissionBundles.StandardRemoteControl
            : req.GrantedPermissions;

        var now = DateTimeOffset.UtcNow;
        DateTimeOffset expiresAt;
        if (req.ExpiresAtUtc is DateTimeOffset explicitExpiry)
        {
            if (explicitExpiry <= now.AddSeconds(30))
                return BadRequest(new { error = "Invitation expiration date and time must be in the future." });
            if (explicitExpiry > now.AddDays(365))
                return BadRequest(new { error = "Invitation expiration cannot exceed 365 days." });
            expiresAt = explicitExpiry;
        }
        else
        {
            var ttlMinutes = Math.Clamp(req.ExpiresInMinutes, 1, 525600);
            expiresAt = now.AddMinutes(ttlMinutes);
        }

        if (!isAdmin)
        {
            var caller = await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == callerUserId && !u.IsDisabled, cancellationToken);
            if (caller is null)
                return Unauthorized(new { error = "Caller account is missing or disabled." });

            if (req.OwnerUserId.HasValue && req.OwnerUserId.Value != callerUserId)
                return StatusCode(StatusCodes.Status403Forbidden, new { error = "Controllers can only issue Host invitations bound to their own account." });

            // Prompt 3: When a Controller's Host-credit balance reaches 0, prevent creating new Host invitations
            // with a clear message while leaving existing active sessions undisturbed.
            if (caller.HostCreditBalance <= 0)
            {
                return StatusCode(StatusCodes.Status402PaymentRequired, new
                {
                    error = "Your Host credits have been exhausted. Contact your Administrator or redeem a valid credit code before creating new Host invitations.",
                    code = "host_credits_exhausted",
                    hostCreditBalance = caller.HostCreditBalance
                });
            }

            ownerUserId = callerUserId;
            ownerEmail = caller.Email;

            var activeHosts = await _db.Devices.CountAsync(d => d.OwnerUserId == callerUserId && !d.IsRevoked, cancellationToken);
            var openInviteTokens = await _db.EnrolmentTokens.AsNoTracking()
                .Where(t => (t.IssuedByUserId == callerUserId || t.OwnerUserId == callerUserId)
                    && t.UsedAt == null && t.RevokedAt == null && t.ExpiresAt > now)
                .Select(t => new { t.MaxUses, t.UsedCount })
                .ToListAsync(cancellationToken);
            var activeInviteSlots = openInviteTokens.Sum(t => Math.Max(1, t.MaxUses - t.UsedCount));
            if (caller.MaxHostQuota > 0 && activeHosts + activeInviteSlots + requestedMaxUses > caller.MaxHostQuota)
            {
                return StatusCode(StatusCodes.Status409Conflict, new
                {
                    error = $"Controller Host quota reached ({activeHosts} active Host(s) + {activeInviteSlots} open invitation slot(s) + {requestedMaxUses} requested / limit {caller.MaxHostQuota})."
                });
            }
        }
        else if (ownerUserId.HasValue && ownerUserId.Value != callerUserId)
        {
            var owner = await _db.Users.AsNoTracking()
                .FirstOrDefaultAsync(u => u.Id == ownerUserId.Value && !u.IsDisabled, cancellationToken);
            if (owner is null)
                return NotFound(new { error = "Target owner user account was not found or is disabled." });
            ownerEmail = owner.Email;
        }

        var callerRecord = callerUserId != Guid.Empty
            ? await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == callerUserId, cancellationToken)
            : null;
        var issuedByDisplayName = NormalizeInviterDisplayName(callerRecord?.DisplayName);
        var controllerDeviceName = string.IsNullOrWhiteSpace(req.ControllerDeviceName)
            ? null
            : TrimBounded(req.ControllerDeviceName, 128);
        var orgName = string.IsNullOrWhiteSpace(req.OrganisationName)
            ? (_configuration["Branding:OrganisationName"] ?? "Leo Connect")
            : TrimBounded(req.OrganisationName, 128);
        var resolvedTargetName = string.IsNullOrWhiteSpace(req.TargetDeviceName)
            ? null
            : TrimBounded(req.TargetDeviceName, 128);
        var cleanNotes = string.IsNullOrWhiteSpace(req.Notes) ? null : TrimBounded(req.Notes, 500);

        var rawToken = InvitationHandoffTokenService.GenerateOpaqueInvitationToken();
        var tokenHash = InvitationHandoffTokenService.ComputeTokenSha256Hex(rawToken);
        var baseUrl = await ResolveConfiguredBaseUrlAsync(cancellationToken);

        var entity = new EnrolmentTokenEntity
        {
            Id = Guid.NewGuid(),
            TokenHash = tokenHash,
            TokenPreview = AuditSecretRedactor.MaskTokenPreview(rawToken),
            IssuedByUserId = callerUserId,
            IssuedByEmail = callerEmail,
            IssuedByDisplayName = issuedByDisplayName,
            ControllerDeviceId = req.ControllerDeviceId,
            ControllerDeviceName = controllerDeviceName,
            OrganisationName = orgName,
            ConfiguredBackendUrl = baseUrl,
            OwnerUserId = ownerUserId,
            OwnerEmail = ownerEmail,
            TargetDeviceName = resolvedTargetName,
            AutoApproveOnEnrol = req.AutoApprove,
            EnableUnattendedOnEnrol = req.EnableUnattended,
            GrantedPermissions = grantedPerms,
            LifecycleState = InvitationLifecycleState.Created,
            CreatedAt = now,
            ExpiresAt = expiresAt,
            LifecycleUpdatedAt = now,
            MaxUses = requestedMaxUses,
            UsedCount = 0,
            LimitMode = req.LimitMode,
            IsReusable = isReusable,
            Notes = cleanNotes
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "InvitationCreated",
            ActorUserId = callerUserId == Guid.Empty ? null : callerUserId,
            ActorEmail = callerEmail,
            Summary = $"Created universal Host invitation {entity.TokenPreview} for {entity.TargetDeviceName ?? "new Windows computer"} (Permissions={grantedPerms}, Mode={req.LimitMode}, Reusable={isReusable}, MaxUses={requestedMaxUses}, Expires={expiresAt:u}).",
            OccurredAt = now
        };

        _db.EnrolmentTokens.Add(entity);
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        var summary = EntityMappers.ToInvitationSummaryDto(entity, null, now);
        await _notifier.NotifyInvitationUpdatedAsync(summary, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        var invitationUrl = $"{baseUrl}/invite/{Uri.EscapeDataString(rawToken)}";
        return Created(string.Empty, new InvitationCreatedDto(summary, rawToken, invitationUrl));
    }

    [HttpPost("api/invitations/{id:guid}/delivered")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<InvitationSummaryDto>> MarkInvitationDelivered(Guid id, CancellationToken cancellationToken)
    {
        var entity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.Id == id, cancellationToken);
        if (entity is null)
            return NotFound(new { error = "Invitation was not found." });

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerUserId);
        if (!User.IsInRole(AppRoles.Administrator) && entity.IssuedByUserId != callerUserId && entity.OwnerUserId != callerUserId)
            return Forbid();

        var now = DateTimeOffset.UtcNow;
        if (entity.LifecycleState == InvitationLifecycleState.Created && entity.RevokedAt is null && entity.UsedAt is null && entity.ExpiresAt > now)
        {
            entity.LifecycleState = InvitationLifecycleState.Delivered;
            entity.DeliveredAt = now;
            entity.LifecycleUpdatedAt = now;

            var actor = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
            var audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "InvitationDelivered",
                ActorEmail = actor,
                Summary = $"Marked invitation {entity.TokenPreview} as copied/shared.",
                OccurredAt = now
            };
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(cancellationToken);
            await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        }

        var dto = EntityMappers.ToInvitationSummaryDto(entity, null, now);
        await _notifier.NotifyInvitationUpdatedAsync(dto, cancellationToken);
        return Ok(dto);
    }

    [HttpPost("api/invitations/{id:guid}/revoke")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<InvitationSummaryDto>> RevokeInvitation(Guid id, CancellationToken cancellationToken)
    {
        var entity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.Id == id, cancellationToken);
        if (entity is null)
            return NotFound(new { error = "Invitation was not found." });

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerUserId);
        if (!User.IsInRole(AppRoles.Administrator) && entity.IssuedByUserId != callerUserId && entity.OwnerUserId != callerUserId)
            return Forbid();

        if (entity.UsedAt is not null && !entity.IsReusable)
            return Conflict(new { error = "This single-use invitation has already been used by a device." });

        var now = DateTimeOffset.UtcNow;
        if (entity.RevokedAt is null)
        {
            var actor = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
            entity.RevokedAt = now;
            entity.RevokedByEmail = actor;
            entity.LifecycleState = InvitationLifecycleState.Revoked;
            entity.LifecycleUpdatedAt = now;

            if (entity.PackageId is Guid pkgId)
            {
                var pkg = await _db.EnrolmentPackages.FirstOrDefaultAsync(p => p.Id == pkgId, cancellationToken);
                if (pkg is not null && pkg.RevokedAt is null)
                    pkg.RevokedAt = now;
            }

            var audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "InvitationRevoked",
                ActorEmail = actor,
                Summary = $"Revoked invitation {entity.TokenPreview} (UsedCount={entity.UsedCount}/{entity.MaxUses}).",
                OccurredAt = now
            };
            _db.AuditEvents.Add(audit);
            await _db.SaveChangesAsync(cancellationToken);
            await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        }

        var dto = EntityMappers.ToInvitationSummaryDto(entity, null, now);
        await _notifier.NotifyInvitationUpdatedAsync(dto, cancellationToken);
        return Ok(dto);
    }

    [HttpGet("invite/{token}")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public async Task<IActionResult> OpenInvitationLandingPage(string token, CancellationToken cancellationToken)
    {
        ApplySensitiveResponseHeaders(Response);

        var now = DateTimeOffset.UtcNow;
        var tokenHash = InvitationHandoffTokenService.ComputeTokenSha256Hex(token);
        var entity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);

        if (entity is null || !InvitationHandoffTokenService.VerifyTokenHashConstantTime(token, entity.TokenHash))
        {
            await RecordAnonymousAuditAsync("InvitationInvalidAccess", "Blocked access to an unrecognized invitation link.", now, cancellationToken);
            return NotFoundHtml("Invitation Link Not Valid", "This invitation link is unrecognized or has already been removed. Ask the person inviting you to send a new link.");
        }

        if (entity.RevokedAt is not null || entity.LifecycleState == InvitationLifecycleState.Revoked)
        {
            await RecordAnonymousAuditAsync("InvitationOpenedAfterRevocation", $"Blocked opening revoked invitation {entity.TokenPreview}.", now, cancellationToken);
            return GoneHtml("Invitation Revoked", "This invitation was revoked by the sender and can no longer be used.");
        }

        if (entity.ExpiresAt <= now)
        {
            if (InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState))
            {
                entity.LifecycleState = InvitationLifecycleState.Expired;
                entity.LifecycleUpdatedAt = now;
                await _db.SaveChangesAsync(cancellationToken);
                await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(entity, null, now), cancellationToken);
            }
            await RecordAnonymousAuditAsync("InvitationExpired", $"Blocked opening expired invitation {entity.TokenPreview}.", now, cancellationToken);
            return GoneHtml("Invitation Expired", "This invitation link has expired for your security. Ask the person inviting you to generate a new invitation.");
        }

        if (entity.UsedAt is not null || entity.UsedCount >= Math.Max(1, entity.MaxUses) || !InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState))
        {
            await RecordAnonymousAuditAsync("InvitationAlreadyUsed", $"Blocked opening exhausted invitation {entity.TokenPreview}.", now, cancellationToken);
            return GoneHtml("Invitation Limit Reached", "This invitation has already reached its permitted usage limit. Ask the sender for a fresh invitation.");
        }

        if (entity.LifecycleState is InvitationLifecycleState.Created or InvitationLifecycleState.Delivered)
        {
            entity.LifecycleState = InvitationLifecycleState.Opened;
            entity.OpenedAt ??= now;
            entity.LifecycleUpdatedAt = now;
        }
        else if (entity.OpenedAt is null)
        {
            entity.OpenedAt = now;
            entity.LifecycleUpdatedAt = now;
        }

        var openAudit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "InvitationOpened",
            ActorEmail = entity.OwnerEmail ?? entity.IssuedByEmail,
            Summary = $"Host opened universal invitation landing page {entity.TokenPreview}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(openAudit);
        await _db.SaveChangesAsync(cancellationToken);

        await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(entity, null, now), cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(openAudit), cancellationToken);

        var downloadToken = InvitationHandoffTokenService.IssueDownloadAuthorizationToken(
            entity.Id,
            entity.TokenHash,
            DownloadAuthorizationLifetime,
            _downloadSigningKey,
            rawInvitationToken: token.Trim());

        var installerDir = ResolveHostInstallerDirectory();
        var hasValidPackage = ValidateStagedPackageManifest(installerDir, out var manifest, out var packageError);
        var inviterDisplayName = await ResolveInvitationSenderDisplayNameAsync(entity, cancellationToken);
        var html = BuildLandingPageHtml(
            entity,
            inviterDisplayName,
            downloadToken,
            hasValidPackage,
            manifest,
            packageError);
        return Content(html, "text/html; charset=utf-8");
    }

    [HttpPost("api/invitations/download")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public async Task<IActionResult> DownloadHostPackage(CancellationToken cancellationToken)
    {
        ApplySensitiveResponseHeaders(Response);

        string? downloadToken = null;
        string? requestedFormat = Request.Query["format"].FirstOrDefault();
        if (Request.HasFormContentType)
        {
            var form = await Request.ReadFormAsync(cancellationToken);
            downloadToken = form["downloadToken"].FirstOrDefault();
            requestedFormat ??= form["format"].FirstOrDefault();
        }
        else
        {
            try
            {
                var body = await Request.ReadFromJsonAsync<DownloadPackageFormOrJson>(WebJsonOptions, cancellationToken);
                downloadToken = body?.DownloadToken;
                requestedFormat ??= body?.Format;
            }
            catch
            {
                return BadRequest(new { error = "Invalid download request." });
            }
        }

        if (!InvitationHandoffTokenService.TryVerifyDownloadAuthorizationToken(
            downloadToken,
            _downloadSigningKey,
            out var invitationId,
            out var invitationTokenHash,
            out var rawToken,
            out var failureReason)
            || string.IsNullOrWhiteSpace(rawToken))
        {
            await RecordAnonymousAuditAsync("InvitationDownloadRejected", $"Rejected download with invalid download token: {failureReason}", DateTimeOffset.UtcNow, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new { error = failureReason });
        }

        var now = DateTimeOffset.UtcNow;
        var entity = await _db.EnrolmentTokens
            .FirstOrDefaultAsync(t => t.Id == invitationId && t.TokenHash == invitationTokenHash, cancellationToken);

        if (entity is null)
            return NotFound(new { error = "Invitation was not found." });

        if (entity.RevokedAt is not null || entity.LifecycleState == InvitationLifecycleState.Revoked)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "This invitation has been revoked." });

        if (entity.ExpiresAt <= now)
        {
            if (InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState))
            {
                entity.LifecycleState = InvitationLifecycleState.Expired;
                entity.LifecycleUpdatedAt = now;
                await _db.SaveChangesAsync(cancellationToken);
                await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(entity, null, now), cancellationToken);
            }
            return StatusCode(StatusCodes.Status410Gone, new { error = "This invitation has expired." });
        }

        if (entity.UsedAt is not null || entity.UsedCount >= Math.Max(1, entity.MaxUses) || !InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState))
            return Conflict(new { error = "This invitation has already reached its usage limit." });

        var configuredBaseUrl = !string.IsNullOrWhiteSpace(entity.ConfiguredBackendUrl)
            ? entity.ConfiguredBackendUrl
            : await ResolveConfiguredBaseUrlAsync(cancellationToken);

        var inviterDisplayName = await ResolveInvitationSenderDisplayNameAsync(entity, cancellationToken);
        var handoffExpires = entity.ExpiresAt < now.Add(HandoffLifetime) ? entity.ExpiresAt : now.Add(HandoffLifetime);
        var handoff = new HostInvitationHandoffFileDto(
            entity.Id,
            configuredBaseUrl,
            rawToken,
            entity.OrganisationName ?? "Leo Connect",
            inviterDisplayName,
            entity.TargetDeviceName,
            entity.GrantedPermissions,
            entity.EnableUnattendedOnEnrol,
            entity.ExpiresAt,
            now,
            handoffExpires);

        var format = (requestedFormat ?? "exe").Trim().ToLowerInvariant();
        byte[] payloadBytes;
        string contentType;
        string downloadFileName;
        HostPackageManifestDto? manifest = null;

        if (format == "rdinvite" || format == "handoff")
        {
            payloadBytes = JsonSerializer.SerializeToUtf8Bytes(handoff, WebJsonOptions);
            contentType = "application/json";
            downloadFileName = "host-invitation.rdinvite";
        }
        else if (format == "exe")
        {
            // Serve the ONE standard universal Host installer executable with the lightweight invitation handoff overlay (zero custom builds/branding).
            var installerDir = ResolveHostInstallerDirectory();
            if (!ValidateStagedPackageManifest(installerDir, out manifest, out var manifestError))
            {
                await RecordAnonymousAuditAsync("HostPackageVerificationFailed", $"Blocked standard Host download for {entity.TokenPreview}: {manifestError}", now, cancellationToken);
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = manifestError, fallback = "Download ZIP" });
            }

            var standardExe = LocateUniversalHostExecutable(installerDir);
            if (standardExe is null || !HostSetupBundleCodec.HasValidMzHeader(standardExe))
            {
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new
                {
                    error = "The standard universal Leo Connect Host installer (.exe) is not staged on this server yet. Use Download ZIP or download the .rdinvite handoff file instead.",
                    alternativeFormat = "zip"
                });
            }

            var handoffBytes = JsonSerializer.SerializeToUtf8Bytes(handoff, WebJsonOptions);
            var overlay = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
            {
                ["host-invitation.rdinvite"] = handoffBytes
            };

            if (HostSetupBundleCodec.HasEmbeddedSetupPayload(standardExe))
            {
                payloadBytes = HostSetupBundleCodec.AppendInvitationOverlay(standardExe, overlay);
            }
            else
            {
                var tempSetup = Path.Combine(Path.GetTempPath(), $"lc-univ-setup-{Guid.NewGuid():N}.exe");
                try
                {
                    HostSetupBundleCodec.CreateSelfExtractingSetupExe(standardExe, installerDir, tempSetup);
                    payloadBytes = HostSetupBundleCodec.AppendInvitationOverlay(tempSetup, overlay);
                }
                finally
                {
                    try { if (System.IO.File.Exists(tempSetup)) System.IO.File.Delete(tempSetup); } catch { }
                }
            }

            contentType = "application/octet-stream";
            downloadFileName = "LeoConnectHost-Setup.exe";
        }
        else
        {
            // Default ZIP: bundles the ONE universal standard Host installer + host-invitation.rdinvite + README.
            var installerDir = ResolveHostInstallerDirectory();
            if (!ValidateStagedPackageManifest(installerDir, out manifest, out var manifestError))
            {
                await RecordAnonymousAuditAsync("HostPackageVerificationFailed", $"Blocked standard Host ZIP download for {entity.TokenPreview}: {manifestError}", now, cancellationToken);
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = manifestError });
            }

            payloadBytes = await BuildUniversalInvitationZipBytesAsync(installerDir, handoff, cancellationToken);
            contentType = "application/zip";
            downloadFileName = "LeoConnectHost-Setup.zip";
        }

        var artifactSha256 = Convert.ToHexString(SHA256.HashData(payloadBytes)).ToLowerInvariant();
        Response.Headers["X-Artifact-Sha256"] = artifactSha256;
        Response.Headers["Accept-Ranges"] = "none";
        Response.ContentLength = payloadBytes.Length;

        if (entity.LifecycleState is InvitationLifecycleState.Created or InvitationLifecycleState.Delivered or InvitationLifecycleState.Opened)
            entity.LifecycleState = InvitationLifecycleState.Downloaded;
        entity.DownloadedAt = now;
        entity.DownloadCount += 1;
        entity.LifecycleUpdatedAt = now;

        var dlAudit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "InvitationDownloaded",
            ActorEmail = entity.OwnerEmail ?? entity.IssuedByEmail,
            Summary = $"Downloaded universal Host package '{downloadFileName}' ({payloadBytes.Length} bytes, sha256={artifactSha256[..12]}...) for invitation {entity.TokenPreview} (attempt #{entity.DownloadCount}{(manifest is not null ? $", v{manifest.Version}" : string.Empty)}).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(dlAudit);
        await _db.SaveChangesAsync(cancellationToken);

        await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(entity, null, now), cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(dlAudit), cancellationToken);

        return File(payloadBytes, contentType, downloadFileName);
    }

    [HttpPost("api/invitations/decline")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public async Task<IActionResult> DeclineInvitationFromLandingPage(CancellationToken cancellationToken)
    {
        ApplySensitiveResponseHeaders(Response);

        string? downloadToken = null;
        if (Request.HasFormContentType)
        {
            var form = await Request.ReadFormAsync(cancellationToken);
            downloadToken = form["downloadToken"].FirstOrDefault();
        }

        if (InvitationHandoffTokenService.TryVerifyDownloadAuthorizationToken(
            downloadToken,
            _downloadSigningKey,
            out var invitationId,
            out var invitationTokenHash,
            out _,
            out _))
        {
            var now = DateTimeOffset.UtcNow;
            var entity = await _db.EnrolmentTokens
                .FirstOrDefaultAsync(t => t.Id == invitationId && t.TokenHash == invitationTokenHash, cancellationToken);
            if (entity is not null && InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState) && entity.UsedAt is null && !entity.IsReusable)
            {
                entity.LifecycleState = InvitationLifecycleState.Failed;
                entity.LastLifecycleError = "Host declined consent on invitation page.";
                entity.LifecycleUpdatedAt = now;
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "InvitationDeclinedByHost",
                    ActorEmail = "anonymous-host",
                    Summary = $"Host declined invitation {entity.TokenPreview} on the landing page prior to download.",
                    OccurredAt = now
                });
                await _db.SaveChangesAsync(cancellationToken);
                await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(entity, null, now), cancellationToken);
            }
        }

        return Content(
            BuildErrorHtml(
                "You declined Leo Connect Host",
                "No files were downloaded and no changes were made to your computer. You may safely close this page."),
            "text/html; charset=utf-8");
    }

    [HttpPost("api/invitations/{id:guid}/package-zip")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<IActionResult> DownloadInvitationPackageForSender(
        Guid id,
        [FromBody] DownloadInvitationPackageRequestDto request,
        CancellationToken cancellationToken)
    {
        ApplySensitiveResponseHeaders(Response);
        if (string.IsNullOrWhiteSpace(request.RawToken))
            return BadRequest(new { error = "Invitation token is required." });

        var entity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.Id == id, cancellationToken);
        if (entity is null)
            return NotFound(new { error = "Invitation was not found." });

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerUserId);
        if (!User.IsInRole(AppRoles.Administrator) && entity.IssuedByUserId != callerUserId && entity.OwnerUserId != callerUserId)
            return Forbid();

        if (!InvitationHandoffTokenService.VerifyTokenHashConstantTime(request.RawToken.Trim(), entity.TokenHash))
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Supplied invitation token does not match this invitation." });

        var now = DateTimeOffset.UtcNow;
        if (entity.RevokedAt is not null || entity.LifecycleState == InvitationLifecycleState.Revoked)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "This invitation has been revoked." });

        if (entity.ExpiresAt <= now)
            return StatusCode(StatusCodes.Status410Gone, new { error = "This invitation has expired." });

        if (entity.UsedAt is not null || entity.UsedCount >= Math.Max(1, entity.MaxUses) || !InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState))
            return Conflict(new { error = "This invitation has already reached its usage limit." });

        var installerDir = ResolveHostInstallerDirectory();
        if (!ValidateStagedPackageManifest(installerDir, out var manifest, out var manifestError))
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = manifestError });

        var configuredBaseUrl = !string.IsNullOrWhiteSpace(entity.ConfiguredBackendUrl)
            ? entity.ConfiguredBackendUrl
            : await ResolveConfiguredBaseUrlAsync(cancellationToken);

        var inviterDisplayName = await ResolveInvitationSenderDisplayNameAsync(entity, cancellationToken);
        var handoffExpires = entity.ExpiresAt < now.Add(HandoffLifetime) ? entity.ExpiresAt : now.Add(HandoffLifetime);
        var handoff = new HostInvitationHandoffFileDto(
            entity.Id,
            configuredBaseUrl,
            request.RawToken.Trim(),
            entity.OrganisationName ?? "Leo Connect",
            inviterDisplayName,
            entity.TargetDeviceName,
            entity.GrantedPermissions,
            entity.EnableUnattendedOnEnrol,
            entity.ExpiresAt,
            now,
            handoffExpires);

        var zipBytes = await BuildUniversalInvitationZipBytesAsync(installerDir, handoff, cancellationToken);

        if (entity.LifecycleState == InvitationLifecycleState.Created)
        {
            entity.LifecycleState = InvitationLifecycleState.Delivered;
            entity.DeliveredAt ??= now;
        }
        entity.DownloadedAt = now;
        entity.DownloadCount += 1;
        entity.LifecycleUpdatedAt = now;

        var actor = User.FindFirst(ClaimTypes.Email)?.Value ?? entity.IssuedByEmail;
        var dlAudit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "InvitationSenderZipGenerated",
            ActorEmail = actor,
            Summary = $"Exported universal Host setup bundle for invitation {entity.TokenPreview}{(manifest is not null ? $" (v{manifest.Version})" : string.Empty)}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(dlAudit);
        await _db.SaveChangesAsync(cancellationToken);

        await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(entity, null, now), cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(dlAudit), cancellationToken);

        return File(zipBytes, "application/zip", "LeoConnectHost-Setup.zip");
    }

    [HttpPost("api/invitations/{id:guid}/handoff-file")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<IActionResult> DownloadInvitationHandoffFileForSender(
        Guid id,
        [FromBody] DownloadInvitationPackageRequestDto request,
        CancellationToken cancellationToken)
    {
        ApplySensitiveResponseHeaders(Response);
        if (string.IsNullOrWhiteSpace(request.RawToken))
            return BadRequest(new { error = "Invitation token is required." });

        var entity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.Id == id, cancellationToken);
        if (entity is null)
            return NotFound(new { error = "Invitation was not found." });

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerUserId);
        if (!User.IsInRole(AppRoles.Administrator) && entity.IssuedByUserId != callerUserId && entity.OwnerUserId != callerUserId)
            return Forbid();

        if (!InvitationHandoffTokenService.VerifyTokenHashConstantTime(request.RawToken.Trim(), entity.TokenHash))
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Supplied invitation token does not match this invitation." });

        var now = DateTimeOffset.UtcNow;
        if (entity.RevokedAt is not null || entity.ExpiresAt <= now || entity.UsedAt is not null || entity.UsedCount >= Math.Max(1, entity.MaxUses) || !InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState))
            return Conflict(new { error = "Invitation is no longer active." });

        var configuredBaseUrl = !string.IsNullOrWhiteSpace(entity.ConfiguredBackendUrl)
            ? entity.ConfiguredBackendUrl
            : await ResolveConfiguredBaseUrlAsync(cancellationToken);

        var inviterDisplayName = await ResolveInvitationSenderDisplayNameAsync(entity, cancellationToken);
        var handoffExpires = entity.ExpiresAt < now.Add(HandoffLifetime) ? entity.ExpiresAt : now.Add(HandoffLifetime);
        var handoff = new HostInvitationHandoffFileDto(
            entity.Id,
            configuredBaseUrl,
            request.RawToken.Trim(),
            entity.OrganisationName ?? "Leo Connect",
            inviterDisplayName,
            entity.TargetDeviceName,
            entity.GrantedPermissions,
            entity.EnableUnattendedOnEnrol,
            entity.ExpiresAt,
            now,
            handoffExpires);

        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(handoff, WebJsonOptions);
        return File(jsonBytes, "application/json", "host-invitation.rdinvite");
    }

    [HttpPost("api/invitations/handoff/verify")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public async Task<ActionResult<InvitationResolutionDto>> VerifyHandoffToken(
        [FromBody] InvitationHandoffVerifyRequestDto request,
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        if (string.IsNullOrWhiteSpace(request.Token) || InvitationHandoffTokenService.IsDownloadAuthorizationToken(request.Token))
        {
            await RecordAnonymousAuditAsync("InvitationVerifyFailed", "Rejected invalid or download-only token during Host handoff verification.", now, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "This setup link is not a valid installation invitation." });
        }

        var hash = InvitationHandoffTokenService.ComputeTokenSha256Hex(request.Token);
        var entity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.TokenHash == hash, cancellationToken);

        if (entity is null || !InvitationHandoffTokenService.VerifyTokenHashConstantTime(request.Token, entity.TokenHash))
        {
            await RecordAnonymousAuditAsync("InvitationVerifyFailed", "Rejected unrecognized invitation token during Host handoff verification.", now, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Invitation is invalid or unrecognized." });
        }

        if (entity.RevokedAt is not null || entity.LifecycleState == InvitationLifecycleState.Revoked)
        {
            await RecordAnonymousAuditAsync("InvitationVerifyFailed", $"Rejected revoked invitation {entity.TokenPreview} during Host handoff verification.", now, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "This invitation was cancelled by the sender." });
        }

        if (entity.ExpiresAt <= now)
        {
            await RecordAnonymousAuditAsync("InvitationVerifyFailed", $"Rejected expired invitation {entity.TokenPreview} during Host handoff verification.", now, cancellationToken);
            return StatusCode(StatusCodes.Status410Gone, new { error = "This invitation has expired." });
        }

        if (entity.UsedAt is not null || entity.UsedCount >= Math.Max(1, entity.MaxUses) || !InvitationLifecycleTransitions.IsEnrolablePreState(entity.LifecycleState))
        {
            await RecordAnonymousAuditAsync("InvitationVerifyFailed", $"Rejected exhausted invitation {entity.TokenPreview} ({entity.UsedCount}/{entity.MaxUses}) during Host handoff verification.", now, cancellationToken);
            return Conflict(new { error = "This invitation has already reached its usage limit." });
        }

        var installerDir = ResolveHostInstallerDirectory();
        ValidateStagedPackageManifest(installerDir, out var manifest, out _);
        var expectedExe = ResolveDefaultInstallerExeName(installerDir);
        var manifestSha = manifest?.Files.FirstOrDefault(f => f.RelativePath.Equals(expectedExe, StringComparison.OrdinalIgnoreCase))?.Sha256
            ?? manifest?.Files.FirstOrDefault(f => f.RelativePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))?.Sha256;

        await RecordAnonymousAuditAsync("InvitationVerified", $"Verified active invitation {entity.TokenPreview} ({entity.UsedCount}/{entity.MaxUses} used, Mode={entity.LimitMode}).", now, cancellationToken);

        var inviterDisplayName = await ResolveInvitationSenderDisplayNameAsync(entity, cancellationToken);
        return Ok(new InvitationResolutionDto(
            entity.Id,
            entity.OrganisationName ?? "Leo Connect",
            inviterDisplayName,
            entity.TargetDeviceName,
            entity.GrantedPermissions,
            entity.EnableUnattendedOnEnrol,
            entity.AutoApproveOnEnrol,
            entity.LifecycleState,
            entity.ExpiresAt,
            manifest is not null,
            manifest?.Version,
            manifestSha,
            MaxUses: Math.Max(1, entity.MaxUses),
            UsedCount: entity.UsedCount,
            LimitMode: entity.LimitMode,
            IsReusable: entity.IsReusable));
    }

    [HttpPost("api/invitations/lifecycle")]
    [AllowAnonymous]
    [EnableRateLimiting("InvitationEndpoints")]
    public async Task<ActionResult<InvitationSummaryDto>> ReportHostLifecycle(
        [FromBody] InvitationLifecycleReportDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.Token) || InvitationHandoffTokenService.IsDownloadAuthorizationToken(request.Token))
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Invalid invitation token." });

        if (request.State is not (
            InvitationLifecycleState.AwaitingHostConsent or
            InvitationLifecycleState.InstallationStarted or
            InvitationLifecycleState.Failed))
        {
            return BadRequest(new { error = "Host installer can only report AwaitingHostConsent, InstallationStarted, or Failed states." });
        }

        var now = DateTimeOffset.UtcNow;
        var hash = InvitationHandoffTokenService.ComputeTokenSha256Hex(request.Token);
        var entity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.TokenHash == hash, cancellationToken);

        if (entity is null || !InvitationHandoffTokenService.VerifyTokenHashConstantTime(request.Token, entity.TokenHash))
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Invitation was not found." });

        if (entity.RevokedAt is not null || entity.UsedAt is not null || entity.ExpiresAt <= now)
            return Conflict(new { error = "Invitation is no longer active." });

        if (!InvitationLifecycleTransitions.CanTransition(entity.LifecycleState, request.State))
            return Conflict(new { error = $"Invalid invitation transition from {entity.LifecycleState} to {request.State}." });

        var previousState = entity.LifecycleState;
        entity.LifecycleState = request.State;
        entity.LifecycleUpdatedAt = now;
        if (request.State == InvitationLifecycleState.AwaitingHostConsent)
        {
            entity.ConsentPromptedAt ??= now;
            if (previousState == InvitationLifecycleState.InstallationStarted && !string.IsNullOrWhiteSpace(request.Reason))
                entity.LastLifecycleError = AuditSecretRedactor.Sanitize(TrimBounded(request.Reason, 500));
        }
        else if (request.State == InvitationLifecycleState.InstallationStarted)
            entity.InstallationStartedAt ??= now;
        else if (request.State == InvitationLifecycleState.Failed)
            entity.LastLifecycleError = AuditSecretRedactor.Sanitize(TrimBounded(request.Reason ?? "Host declined or cancelled installation.", 500));

        var eventType = request.State switch
        {
            InvitationLifecycleState.AwaitingHostConsent when previousState == InvitationLifecycleState.InstallationStarted => "InvitationInstallCancelled",
            InvitationLifecycleState.AwaitingHostConsent => "InvitationConsentPrompted",
            InvitationLifecycleState.InstallationStarted => "InvitationInstallStarted",
            _ => "InvitationFailed"
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = eventType,
            ActorEmail = entity.OwnerEmail ?? entity.IssuedByEmail,
            Summary = request.State == InvitationLifecycleState.Failed
                ? $"Invitation {entity.TokenPreview} stopped: {entity.LastLifecycleError}"
                : eventType == "InvitationInstallCancelled"
                    ? $"Invitation {entity.TokenPreview} installation cancelled without consuming invitation: {entity.LastLifecycleError}"
                    : $"Invitation {entity.TokenPreview} transitioned to {request.State}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        var summary = EntityMappers.ToInvitationSummaryDto(entity, null, now);
        await _notifier.NotifyInvitationUpdatedAsync(summary, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(summary);
    }

    private async Task<string> ResolveConfiguredBaseUrlAsync(CancellationToken ct)
    {
        var setting = await _db.DeploymentSettings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, ct);
        if (setting is not null && !string.IsNullOrWhiteSpace(setting.BackendBaseUrl))
            return setting.BackendBaseUrl.TrimEnd('/');

        var relay = await _relayService.GetEffectiveOptionsAsync(ct);
        if (!string.IsNullOrWhiteSpace(relay.PublicBaseUrl))
            return relay.PublicBaseUrl.TrimEnd('/');

        return $"{Request.Scheme}://{Request.Host}".TrimEnd('/');
    }

    private string ResolveHostInstallerDirectory()
    {
        var configured = _configuration["HostPackage:Directory"];
        if (!string.IsNullOrWhiteSpace(configured))
            return Path.GetFullPath(configured);

        return Path.Combine(_environment.ContentRootPath, "App_Data", "HostInstaller");
    }

    private static string? LocateUniversalHostExecutable(string installerDir)
    {
        if (string.IsNullOrWhiteSpace(installerDir) || !Directory.Exists(installerDir))
            return null;

        var candidates = new[]
        {
            "LeoConnectHost-Setup.exe",
            "LeoConnect.Host.Installer.exe",
            "RemoteDesktop.Host.Installer.exe"
        };

        foreach (var name in candidates)
        {
            var full = Path.Combine(installerDir, name);
            if (System.IO.File.Exists(full))
                return full;
        }

        return Directory.EnumerateFiles(installerDir, "*.exe", SearchOption.TopDirectoryOnly).FirstOrDefault();
    }

    private async Task<byte[]> BuildUniversalInvitationZipBytesAsync(
        string installerDir,
        HostInvitationHandoffFileDto handoff,
        CancellationToken ct)
    {
        await using var zipMs = new MemoryStream();
        using (var archive = new ZipArchive(zipMs, ZipArchiveMode.Create, leaveOpen: true))
        {
            var addedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var handoffEntry = archive.CreateEntry("host-invitation.rdinvite", CompressionLevel.Optimal);
            addedPaths.Add("host-invitation.rdinvite");
            await using (var s = handoffEntry.Open())
            {
                await JsonSerializer.SerializeAsync(s, handoff, WebJsonOptions, ct);
            }

            if (Directory.Exists(installerDir))
            {
                foreach (var file in Directory.EnumerateFiles(installerDir, "*", SearchOption.AllDirectories))
                {
                    var fileName = Path.GetFileName(file);
                    if (fileName.EndsWith(".key", StringComparison.OrdinalIgnoreCase)
                        || fileName.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase)
                        || fileName.EndsWith("-Setup.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var relPath = Path.GetRelativePath(installerDir, file).Replace('\\', '/');
                    if (!addedPaths.Add(relPath))
                        continue;

                    var entry = archive.CreateEntry(relPath, CompressionLevel.Optimal);
                    await using var es = entry.Open();
                    await using var fs = System.IO.File.OpenRead(file);
                    await fs.CopyToAsync(es, ct);
                }
            }

            if (addedPaths.Add("README-START-HERE.txt"))
            {
                var readmeEntry = archive.CreateEntry("README-START-HERE.txt", CompressionLevel.Optimal);
                await using var writer = new StreamWriter(readmeEntry.Open(), Encoding.UTF8);
                await writer.WriteAsync(BuildPlainSetupReadme(handoff, ResolveDefaultInstallerExeName(installerDir)));
            }
        }

        return zipMs.ToArray();
    }

    private static string NormalizeInviterDisplayName(string? displayName)
    {
        if (string.IsNullOrWhiteSpace(displayName))
            return "Leo Connect Support";

        var clean = System.Text.RegularExpressions.Regex.Replace(
            new string(displayName.Where(c => !char.IsControl(c)).ToArray()).Trim(),
            @"\s+",
            " ");

        if (clean.Length < 2 || clean.Contains('@'))
            return "Leo Connect Support";

        return clean.Length > 80 ? clean[..80].Trim() : clean;
    }

    private async Task<string> ResolveInvitationSenderDisplayNameAsync(EnrolmentTokenEntity entity, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(entity.IssuedByDisplayName) && !entity.IssuedByDisplayName.Contains('@'))
            return NormalizeInviterDisplayName(entity.IssuedByDisplayName);

        if (entity.IssuedByUserId != Guid.Empty)
        {
            var userDisplayName = await _db.Users.AsNoTracking()
                .Where(u => u.Id == entity.IssuedByUserId)
                .Select(u => u.DisplayName)
                .FirstOrDefaultAsync(ct);
            if (!string.IsNullOrWhiteSpace(userDisplayName) && !userDisplayName.Contains('@'))
                return NormalizeInviterDisplayName(userDisplayName);
        }

        return "Leo Connect Support";
    }

    private bool ValidateStagedPackageManifest(
        string installerDir,
        out HostPackageManifestDto? manifest,
        out string errorMessage)
    {
        manifest = null;
        var requireStaged = _configuration.GetValue("HostPackage:RequireStagedBinaries", false);
        var manifestPath = Path.Combine(installerDir, "host-package-manifest.json");
        var hasAnyExe = Directory.Exists(installerDir) && Directory.EnumerateFiles(installerDir, "*.exe", SearchOption.TopDirectoryOnly).Any();

        if (!Directory.Exists(installerDir) || (!hasAnyExe && !System.IO.File.Exists(manifestPath)))
        {
            if (requireStaged)
            {
                errorMessage = "The standard universal Host installer package has not been staged on this server yet.";
                return false;
            }

            errorMessage = string.Empty;
            return true;
        }

        if (!System.IO.File.Exists(manifestPath))
        {
            errorMessage = "The staged Host installer is missing host-package-manifest.json and cannot be integrity-verified.";
            return false;
        }

        try
        {
            manifest = JsonSerializer.Deserialize<HostPackageManifestDto>(System.IO.File.ReadAllText(manifestPath), WebJsonOptions);
        }
        catch
        {
            errorMessage = "The Host package manifest is malformed.";
            return false;
        }

        if (manifest is null || manifest.Files is null || manifest.Files.Count == 0)
        {
            errorMessage = "The Host package manifest contains no verifiable files.";
            return false;
        }

        var fullDir = Path.GetFullPath(installerDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rootPrefix = fullDir + Path.DirectorySeparatorChar;
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in manifest.Files)
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.RelativePath) || entry.RelativePath.Contains(':')
                || entry.RelativePath.StartsWith('\\') || entry.RelativePath.StartsWith('/'))
            {
                errorMessage = $"Installer manifest contains an unsafe path '{entry?.RelativePath}'.";
                return false;
            }

            var segments = entry.RelativePath.Split(['\\', '/']);
            if (segments.Any(s => string.IsNullOrWhiteSpace(s) || s is "." or ".."))
            {
                errorMessage = $"Installer manifest contains disallowed traversal '{entry.RelativePath}'.";
                return false;
            }

            var full = Path.GetFullPath(Path.Combine(fullDir, Path.Combine(segments)));
            if (!full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)
                || !seenPaths.Add(full)
                || !System.IO.File.Exists(full))
            {
                errorMessage = $"Required installer component '{entry.RelativePath}' is missing from the server.";
                return false;
            }

            string actualHash;
            using (var fs = System.IO.File.OpenRead(full))
            {
                actualHash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }

            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(actualHash),
                Encoding.ASCII.GetBytes(entry.Sha256.Trim().ToLowerInvariant())))
            {
                errorMessage = $"Integrity check failed for '{entry.RelativePath}' (SHA-256 mismatch).";
                return false;
            }

            if (manifest.RequireAuthenticodeSignature && full.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                var sig = _authenticodeVerifier.VerifyFile(full);
                var sigPolicy = new AuthenticodePolicy(
                    RequireSignature: true,
                    RequireTimestamp: manifest.RequireTimestamp,
                    ExpectedSignerSubject: manifest.ExpectedSignerSubject,
                    ExpectedSignerThumbprint: manifest.ExpectedSignerThumbprint);
                var (sigAllowed, sigFailure) = AuthenticodePolicyEvaluator.Evaluate(sig, sigPolicy);
                if (!sigAllowed)
                {
                    errorMessage = $"Executable '{entry.RelativePath}' failed Authenticode signature verification ({sigFailure}).";
                    return false;
                }
            }
        }

        errorMessage = string.Empty;
        return true;
    }

    private async Task RecordAnonymousAuditAsync(string eventType, string summary, DateTimeOffset now, CancellationToken ct)
    {
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = eventType,
            ActorEmail = "anonymous-host",
            Summary = AuditSecretRedactor.Sanitize(summary),
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(ct);
    }

    private static void ApplySensitiveResponseHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        response.Headers.Pragma = "no-cache";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; form-action 'self'";
    }

    private ContentResult NotFoundHtml(string title, string message)
    {
        var res = Content(BuildErrorHtml(title, message), "text/html; charset=utf-8");
        res.StatusCode = StatusCodes.Status404NotFound;
        return res;
    }

    private ContentResult GoneHtml(string title, string message)
    {
        var res = Content(BuildErrorHtml(title, message), "text/html; charset=utf-8");
        res.StatusCode = StatusCodes.Status410Gone;
        return res;
    }

    private static string BuildErrorHtml(string title, string message) =>
$@"<!DOCTYPE html>
<html lang=""en"">
<head>
<meta charset=""utf-8""/>
<meta name=""viewport"" content=""width=device-width, initial-scale=1""/>
<title>{WebUtility.HtmlEncode(title)} — Leo Connect</title>
<style>
body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #f3f6fa; color: #0f172a; margin: 0; padding: 32px 16px; }}
.card {{ max-width: 560px; margin: 40px auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 28px; box-shadow: 0 8px 24px rgba(15,23,42,.06); }}
h1 {{ margin: 0 0 12px; font-size: 22px; color: #991b1b; }}
p {{ margin: 0; line-height: 1.6; color: #334155; }}
</style>
</head>
<body>
<div class=""card"">
  <h1>{WebUtility.HtmlEncode(title)}</h1>
  <p>{WebUtility.HtmlEncode(message)}</p>
</div>
</body>
</html>";

    private static string FormatPermissionsList(DevicePermission perms)
    {
        var items = new List<string>();
        if (perms.HasFlag(DevicePermission.ViewScreen)) items.Add("View Screen");
        if (perms.HasFlag(DevicePermission.ControlMouse)) items.Add("Mouse Control");
        if (perms.HasFlag(DevicePermission.ControlKeyboard)) items.Add("Keyboard Control");
        if (perms.HasFlag(DevicePermission.ClipboardAccess)) items.Add("Clipboard Access");
        if (perms.HasFlag(DevicePermission.FileTransfer)) items.Add("File Transfer");
        if (perms.HasFlag(DevicePermission.AudioAccess)) items.Add("Audio Access");
        return items.Count > 0 ? string.Join(", ", items) : "View Screen";
    }

    private static string BuildLandingPageHtml(
        EnrolmentTokenEntity entity,
        string inviterDisplayName,
        string downloadToken,
        bool packageReady,
        HostPackageManifestDto? manifest,
        string packageError)
    {
        var sender = WebUtility.HtmlEncode(NormalizeInviterDisplayName(inviterDisplayName));
        var org = WebUtility.HtmlEncode(entity.OrganisationName ?? "Leo Connect");
        var target = WebUtility.HtmlEncode(entity.TargetDeviceName ?? "This Windows Computer");
        var perms = WebUtility.HtmlEncode(FormatPermissionsList(entity.GrantedPermissions));
        var expires = WebUtility.HtmlEncode($"{entity.ExpiresAt.UtcDateTime:yyyy-MM-dd HH:mm} UTC");
        var maxUses = Math.Max(1, entity.MaxUses);
        var remaining = Math.Max(0, maxUses - entity.UsedCount);
        var modeDesc = entity.LimitMode == InvitationLimitMode.SimultaneousUsers
            ? $"Up to {maxUses} simultaneous user(s)"
            : (entity.IsReusable ? $"Reusable ({remaining} of {maxUses} remaining)" : "Single-use invitation");
        var versionInfo = manifest is not null ? $"v{WebUtility.HtmlEncode(manifest.Version)}" : "Universal Standard Edition";

        var actionsHtml = packageReady
            ? $@"<div class=""actions"">
                   <form method=""post"" action=""/api/invitations/download"">
                     <input type=""hidden"" name=""downloadToken"" value=""{WebUtility.HtmlEncode(downloadToken)}""/>
                     <button type=""submit"" class=""btn"">Download</button>
                   </form>
                   <form method=""post"" action=""/api/invitations/download"">
                     <input type=""hidden"" name=""downloadToken"" value=""{WebUtility.HtmlEncode(downloadToken)}""/>
                     <input type=""hidden"" name=""format"" value=""zip""/>
                     <button type=""submit"" class=""btn-outline"">Download ZIP</button>
                   </form>
                   <form method=""post"" action=""/api/invitations/download"">
                     <input type=""hidden"" name=""downloadToken"" value=""{WebUtility.HtmlEncode(downloadToken)}""/>
                     <input type=""hidden"" name=""format"" value=""rdinvite""/>
                     <button type=""submit"" class=""btn-secondary"">Invitation File (.rdinvite)</button>
                   </form>
                 </div>"
            : $@"<div class=""warn"">Standard Host installer package is currently unavailable: {WebUtility.HtmlEncode(packageError)}</div>";

        return $@"<!DOCTYPE html>
<html lang=""en"">
<head>
<meta charset=""utf-8""/>
<meta name=""viewport"" content=""width=device-width, initial-scale=1""/>
<title>Leo Connect Host Invitation</title>
<style>
body {{ font-family: 'Segoe UI Variable Text', 'Segoe UI', system-ui, sans-serif; background: #f4f6fa; color: #0f172a; margin: 0; padding: 28px 16px; }}
.card {{ max-width: 760px; margin: 20px auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; overflow: hidden; box-shadow: 0 10px 28px rgba(15,23,42,.07); }}
.hero {{ background: #0b1b3b; color: #fff; padding: 24px 30px; }}
.hero h1 {{ margin: 0 0 6px; font-size: 22px; }}
.hero p {{ margin: 0; color: #cbd5e1; font-size: 14px; }}
.body {{ padding: 26px 30px 30px; }}
.box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
.kv {{ display: grid; grid-template-columns: 180px 1fr; gap: 8px 12px; font-size: 14px; }}
.kv strong {{ color: #334155; }}
.actions {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin-top: 12px; }}
.btn {{ display: inline-block; background: #1d63ed; color: #fff; border: 1px solid #1d63ed; border-radius: 8px; padding: 12px 20px; font-size: 14px; font-weight: 600; text-decoration: none; cursor: pointer; }}
.btn-secondary {{ display: inline-block; background: #0f172a; color: #fff; border: 1px solid #0f172a; border-radius: 8px; padding: 12px 18px; font-size: 14px; font-weight: 600; cursor: pointer; }}
.btn-outline {{ display: inline-block; background: #fff; color: #0f172a; border: 1px solid #cbd5e1; border-radius: 8px; padding: 11px 16px; font-size: 14px; font-weight: 600; cursor: pointer; }}
.warn {{ background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 12px; border-radius: 8px; }}
</style>
</head>
<body>
<div class=""card"">
  <div class=""hero"">
    <h1>Leo Connect — Remote Access Invitation</h1>
    <p>One universal standard Host application ({versionInfo})</p>
  </div>
  <div class=""body"">
    <div class=""box"">
      <div class=""kv"">
        <strong>Invited by:</strong><span>{sender} ({org})</span>
        <strong>Target Computer:</strong><span>{target}</span>
        <strong>Requested Access:</strong><span>{perms}</span>
        <strong>Usage Policy:</strong><span>{WebUtility.HtmlEncode(modeDesc)}</span>
        <strong>Expires:</strong><span>{expires}</span>
      </div>
    </div>
    <div class=""box"">
      <strong>How to connect using the standard Leo Connect Host application</strong>
      <p style=""margin:6px 0 0;font-size:14px;color:#475569;"">Click <strong>Download</strong> below to get the standard universal Windows Host installer (with this invitation ready for consent), or if Leo Connect Host is already installed, download the lightweight <code>.rdinvite</code> file or paste your invitation link directly inside Leo Connect Host.</p>
    </div>
    {actionsHtml}
  </div>
</div>
</body>
</html>";
    }

    private static string ResolveDefaultInstallerExeName(string? installerDir)
    {
        if (!string.IsNullOrWhiteSpace(installerDir) && Directory.Exists(installerDir))
        {
            if (System.IO.File.Exists(Path.Combine(installerDir, "LeoConnect.Host.Installer.exe")))
                return "LeoConnect.Host.Installer.exe";
            if (System.IO.File.Exists(Path.Combine(installerDir, "RemoteDesktop.Host.Installer.exe")))
                return "RemoteDesktop.Host.Installer.exe";
        }
        return "LeoConnect.Host.Installer.exe";
    }

    private static string BuildPlainSetupReadme(
        HostInvitationHandoffFileDto handoff,
        string executableName = "LeoConnect.Host.Installer.exe") =>
$@"Leo Connect Universal Host Setup
================================
Invited by          : {handoff.OrganisationName} ({handoff.ControllerIdentity})
Target computer     : {handoff.TargetDeviceName ?? "This PC"}
Installer file      : {executableName}
Invitation expires  : {handoff.InvitationExpiresAtUtc:u}

How to install:
1. Extract this folder and double-click {executableName} (or use your already-installed universal Leo Connect Host).
2. Review the requested permissions and click Install & Enrol (accept Windows UAC if prompted).
3. Once enrolled, Leo Connect Host runs permanently as a background Windows service and reconnects automatically after restarts or offline periods.
4. Uninstall anytime from Windows Settings -> Apps -> Installed apps.
";

    private static string TrimBounded(string value, int maxLen)
    {
        var t = value.Trim();
        return t.Length <= maxLen ? t : t[..maxLen];
    }
}
