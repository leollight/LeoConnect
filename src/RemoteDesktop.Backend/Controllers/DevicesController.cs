using System.IO.Compression;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/devices")]
public sealed class DevicesController : ControllerBase
{
    private const int MaxFailedDeviceAuthAttempts = 10;
    private static readonly TimeSpan DeviceAuthLockoutDuration = TimeSpan.FromMinutes(5);
    private static readonly SemaphoreSlim InMemoryEnrolLock = new(1, 1);

    private readonly ApplicationDbContext _db;
    private readonly IDeviceIdentityService _identityService;
    private readonly IDeviceChallengeStore _challengeStore;
    private readonly ITokenService _tokenService;
    private readonly ControlPlaneNotifier _notifier;
    private readonly SignallingConnectionTracker _tracker;
    private readonly IHostEnvironment _environment;
    private readonly NetworkObservationService _networkService;

    public DevicesController(
        ApplicationDbContext db,
        IDeviceIdentityService identityService,
        IDeviceChallengeStore challengeStore,
        ITokenService tokenService,
        ControlPlaneNotifier notifier,
        SignallingConnectionTracker tracker,
        IHostEnvironment environment,
        NetworkObservationService networkService)
    {
        _db = db;
        _identityService = identityService;
        _challengeStore = challengeStore;
        _tokenService = tokenService;
        _notifier = notifier;
        _tracker = tracker;
        _environment = environment;
        _networkService = networkService;
    }

    [HttpGet]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<IReadOnlyList<DeviceDto>>> GetDevices(
        [FromQuery] string? scope = null,
        [FromQuery] Guid? ownerUserId = null,
        CancellationToken cancellationToken = default)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerId);
        var isAdmin = User.IsInRole(AppRoles.Administrator);

        var query = _db.Devices
            .Include(d => d.Keys)
            .AsNoTracking();

        if (!isAdmin)
        {
            var permittedDeviceIds = await _db.DevicePermissions
                .Where(p => p.UserId == callerId && p.Permissions != DevicePermission.None)
                .Select(p => p.DeviceId)
                .ToListAsync(cancellationToken);

            query = query.Where(d => d.OwnerUserId == callerId || permittedDeviceIds.Contains(d.Id));
        }
        else if (ownerUserId.HasValue && ownerUserId.Value != Guid.Empty)
        {
            var targetId = ownerUserId.Value;
            var targetPermittedIds = await _db.DevicePermissions
                .Where(p => p.UserId == targetId && p.Permissions != DevicePermission.None)
                .Select(p => p.DeviceId)
                .ToListAsync(cancellationToken);

            query = query.Where(d => d.OwnerUserId == targetId || targetPermittedIds.Contains(d.Id));
        }
        else if (string.Equals(scope, "mine", StringComparison.OrdinalIgnoreCase))
        {
            // Prompt 2 & Prompt 5 Host Separation: Administrator's main Computers dashboard excludes Controller-owned Hosts.
            query = query.Where(d => d.OwnerUserId == null || d.OwnerUserId == callerId);
        }

        var devices = await query
            .OrderByDescending(d => d.RegisteredAt)
            .ToListAsync(cancellationToken);

        return Ok(devices.Select(d => EntityMappers.ToDto(
            d,
            includeNetworkAddresses: isAdmin,
            presence: _tracker.GetDevicePresence(d.Id),
            includePublicIpOnly: !isAdmin,
            hasActiveConnection: _tracker.HasActiveDeviceConnection(d.Id))).ToList());
    }

    [HttpGet("enrolment-tokens")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<IReadOnlyList<EnrolmentTokenDto>>> ListEnrolmentTokens(CancellationToken cancellationToken)
    {
        var tokens = await _db.EnrolmentTokens
            .OrderByDescending(t => t.CreatedAt)
            .Take(100)
            .Select(t => new EnrolmentTokenDto(
                t.Id,
                t.TokenPreview,
                t.IssuedByEmail,
                t.ExpiresAt,
                t.UsedAt != null,
                t.RevokedAt != null,
                t.TargetDeviceName,
                t.OwnerUserId,
                t.AutoApproveOnEnrol,
                t.EnableUnattendedOnEnrol,
                t.TargetDeviceId,
                t.GrantedPermissions))
            .ToListAsync(cancellationToken);

        return Ok(tokens);
    }

    [HttpPost("enrolment-token")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<EnrolmentTokenDto>> IssueEnrolmentToken(CancellationToken cancellationToken)
    {
        CreateEnrolmentTokenRequestDto? request = null;
        if (Request.ContentLength is > 0)
        {
            try
            {
                request = await Request.ReadFromJsonAsync<CreateEnrolmentTokenRequestDto>(cancellationToken);
            }
            catch
            {
                return BadRequest(new { error = "Invalid JSON payload for enrolment token request." });
            }
        }

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var callerUserId);
        var callerEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";

        var ownerUserId = request?.OwnerUserId ?? (callerUserId == Guid.Empty ? (Guid?)null : callerUserId);
        var ownerEmail = callerEmail;
        if (ownerUserId.HasValue && ownerUserId.Value != callerUserId)
        {
            var ownerUser = await _db.Users.FirstOrDefaultAsync(u => u.Id == ownerUserId.Value && !u.IsDisabled, cancellationToken);
            if (ownerUser is null)
                return NotFound(new { error = "Target owner user account not found or is disabled." });
            ownerEmail = ownerUser.Email;
        }

        if (request?.TargetDeviceId is Guid targetDevId)
        {
            var existingDevice = await _db.Devices.AnyAsync(d => d.Id == targetDevId, cancellationToken);
            if (!existingDevice)
                return NotFound(new { error = "Target device for re-enrolment was not found." });
        }

        var ttlMinutes = Math.Clamp(request?.ExpiresInMinutes ?? 15, 1, 1440);
        var rawToken = $"ENR-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}";
        var now = DateTimeOffset.UtcNow;
        var grantedPerms = request?.GrantedPermissions ?? DevicePermissionBundles.StandardRemoteControl;
        var entity = new EnrolmentTokenEntity
        {
            Id = Guid.NewGuid(),
            TokenHash = EntityMappers.HashToken(rawToken),
            TokenPreview = $"{rawToken[..8]}…",
            IssuedByUserId = callerUserId,
            IssuedByEmail = callerEmail,
            OwnerUserId = ownerUserId,
            OwnerEmail = ownerEmail,
            TargetDeviceName = string.IsNullOrWhiteSpace(request?.TargetDeviceName) ? null : request.TargetDeviceName.Trim(),
            TargetDeviceId = request?.TargetDeviceId,
            AutoApproveOnEnrol = request?.AutoApprove ?? false,
            EnableUnattendedOnEnrol = request?.EnableUnattended ?? false,
            GrantedPermissions = grantedPerms,
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(ttlMinutes)
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EnrolmentTokenIssued",
            ActorUserId = callerUserId == Guid.Empty ? null : callerUserId,
            ActorEmail = callerEmail,
            TargetDeviceId = request?.TargetDeviceId,
            Summary = $"Issued single-use {ttlMinutes}-minute device enrolment token ({grantedPerms}){(entity.TargetDeviceId.HasValue ? " for re-enrolment" : string.Empty)}.",
            OccurredAt = now
        };

        _db.EnrolmentTokens.Add(entity);
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Created(string.Empty, new EnrolmentTokenDto(
            entity.Id,
            rawToken,
            entity.IssuedByEmail,
            entity.ExpiresAt,
            Used: false,
            Revoked: false,
            entity.TargetDeviceName,
            entity.OwnerUserId,
            entity.AutoApproveOnEnrol,
            entity.EnableUnattendedOnEnrol,
            entity.TargetDeviceId,
            entity.GrantedPermissions));
    }

    [HttpPost("enrolment-token/{id:guid}/revoke")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<IActionResult> RevokeEnrolmentToken(Guid id, CancellationToken cancellationToken)
    {
        var tokenEntity = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.Id == id, cancellationToken);
        if (tokenEntity is null)
            return NotFound(new { error = "Enrolment token not found." });

        if (tokenEntity.UsedAt is not null)
            return Conflict(new { error = "Enrolment token has already been used." });

        if (tokenEntity.RevokedAt is not null)
            return Ok(new { status = "already_revoked" });

        var now = DateTimeOffset.UtcNow;
        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        tokenEntity.RevokedAt = now;
        tokenEntity.RevokedByEmail = email;
        tokenEntity.LifecycleState = InvitationLifecycleState.Revoked;
        tokenEntity.LifecycleUpdatedAt = now;

        if (tokenEntity.PackageId is Guid pkgId)
        {
            var pkg = await _db.EnrolmentPackages.FirstOrDefaultAsync(p => p.Id == pkgId, cancellationToken);
            if (pkg is not null && pkg.RevokedAt is null)
                pkg.RevokedAt = now;
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EnrolmentTokenRevoked",
            ActorEmail = email,
            Summary = $"Revoked unused enrolment token {tokenEntity.TokenPreview}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(tokenEntity, null, now), cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(new { status = "revoked", id = tokenEntity.Id });
    }

    [HttpPost("{id:guid}/re-enrol-token")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<EnrolmentTokenDto>> IssueReEnrolToken(Guid id, CancellationToken cancellationToken)
    {
        var device = await _db.Devices.FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null)
            return NotFound(new { error = "Device not found." });

        var callerIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(callerIdStr, out var callerUserId);
        var callerEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";

        var rawToken = $"RENR-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}";
        var now = DateTimeOffset.UtcNow;

        var entity = new EnrolmentTokenEntity
        {
            Id = Guid.NewGuid(),
            TokenHash = EntityMappers.HashToken(rawToken),
            TokenPreview = $"{rawToken[..9]}…",
            IssuedByUserId = callerUserId,
            IssuedByEmail = callerEmail,
            OwnerUserId = device.OwnerUserId ?? (callerUserId == Guid.Empty ? null : callerUserId),
            OwnerEmail = device.OwnerEmail ?? callerEmail,
            TargetDeviceName = device.DisplayName,
            TargetDeviceId = device.Id,
            AutoApproveOnEnrol = false,
            EnableUnattendedOnEnrol = false,
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(30)
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ReEnrolmentTokenIssued",
            ActorEmail = callerEmail,
            TargetDeviceId = device.Id,
            Summary = $"Issued single-use 30-minute re-enrolment token for device {device.DisplayName}.",
            OccurredAt = now
        };
        _db.EnrolmentTokens.Add(entity);
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Created(string.Empty, new EnrolmentTokenDto(
            entity.Id,
            rawToken,
            entity.IssuedByEmail,
            entity.ExpiresAt,
            Used: false,
            Revoked: false,
            entity.TargetDeviceName,
            entity.OwnerUserId,
            entity.AutoApproveOnEnrol,
            entity.EnableUnattendedOnEnrol,
            entity.TargetDeviceId));
    }

    [HttpGet("enrolment-packages")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<IReadOnlyList<EnrolmentPackageDto>>> ListEnrolmentPackages(CancellationToken cancellationToken)
    {
        var packages = await _db.EnrolmentPackages
            .OrderByDescending(p => p.CreatedAt)
            .Take(100)
            .ToListAsync(cancellationToken);

        var tokenIds = packages.Select(p => p.TokenId).ToList();
        var tokens = await _db.EnrolmentTokens
            .Where(t => tokenIds.Contains(t.Id))
            .ToDictionaryAsync(t => t.Id, cancellationToken);

        var result = packages.Select(p =>
        {
            tokens.TryGetValue(p.TokenId, out var tok);
            return new EnrolmentPackageDto(
                p.Id,
                p.TokenId,
                p.TargetDeviceName,
                p.OwnerUserId,
                p.OwnerEmail,
                p.AutoApprove,
                p.EnableUnattendedAccess,
                p.CreatedAt,
                p.ExpiresAt,
                Used: tok?.UsedAt != null,
                Revoked: p.RevokedAt != null || tok?.RevokedAt != null,
                EnrolledDeviceId: tok?.UsedByDeviceId,
                TokenPreview: tok?.TokenPreview);
        }).ToList();

        return Ok(result);
    }

    [HttpPost("enrolment-packages")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<object>> CreateEnrolmentPackage(
        [FromBody] CreateEnrolmentPackageRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.TargetDeviceName))
            return BadRequest(new { error = "TargetDeviceName is required." });

        var callerIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(callerIdStr, out var callerUserId);
        var callerEmail = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";

        var ownerId = request.OwnerUserId ?? callerUserId;
        var owner = await _db.Users.FirstOrDefaultAsync(u => u.Id == ownerId && !u.IsDisabled, cancellationToken);
        if (owner is null)
            return NotFound(new { error = "Authorised owner user account was not found or is disabled." });

        var ttlMinutes = Math.Clamp(request.ExpiresInMinutes, 5, 1440);
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddMinutes(ttlMinutes);
        var rawToken = $"PKG-{Convert.ToHexString(RandomNumberGenerator.GetBytes(8))}-{Convert.ToHexString(RandomNumberGenerator.GetBytes(8))}";
        var packageId = Guid.NewGuid();
        var tokenId = Guid.NewGuid();

        var tokenEntity = new EnrolmentTokenEntity
        {
            Id = tokenId,
            TokenHash = EntityMappers.HashToken(rawToken),
            TokenPreview = $"{rawToken[..10]}…",
            IssuedByUserId = callerUserId,
            IssuedByEmail = callerEmail,
            OwnerUserId = owner.Id,
            OwnerEmail = owner.Email,
            TargetDeviceName = request.TargetDeviceName.Trim(),
            PackageId = packageId,
            AutoApproveOnEnrol = request.AutoApprove,
            EnableUnattendedOnEnrol = request.EnableUnattendedAccess,
            CreatedAt = now,
            ExpiresAt = expiresAt
        };

        var packageEntity = new EnrolmentPackageEntity
        {
            Id = packageId,
            TokenId = tokenId,
            TargetDeviceName = request.TargetDeviceName.Trim(),
            OwnerUserId = owner.Id,
            OwnerEmail = owner.Email,
            AutoApprove = request.AutoApprove,
            EnableUnattendedAccess = request.EnableUnattendedAccess,
            CreatedAt = now,
            ExpiresAt = expiresAt
        };

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EnrolmentPackageCreated",
            ActorUserId = callerUserId == Guid.Empty ? null : callerUserId,
            ActorEmail = callerEmail,
            Summary = $"Prepared unattended enrolment package '{packageEntity.TargetDeviceName}' owned by {owner.Email} (AutoApprove={request.AutoApprove}, Unattended={request.EnableUnattendedAccess}, TTL={ttlMinutes}m).",
            OccurredAt = now
        };

        _db.EnrolmentTokens.Add(tokenEntity);
        _db.EnrolmentPackages.Add(packageEntity);
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        var backendBaseUrl = $"{Request.Scheme}://{Request.Host}".TrimEnd('/');
        var setting = await _db.DeploymentSettings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, cancellationToken);
        if (setting is not null && !string.IsNullOrWhiteSpace(setting.BackendBaseUrl))
            backendBaseUrl = setting.BackendBaseUrl.TrimEnd('/');

        var pkgDto = new EnrolmentPackageDto(
            packageEntity.Id,
            tokenEntity.Id,
            packageEntity.TargetDeviceName,
            packageEntity.OwnerUserId,
            packageEntity.OwnerEmail,
            packageEntity.AutoApprove,
            packageEntity.EnableUnattendedAccess,
            packageEntity.CreatedAt,
            packageEntity.ExpiresAt,
            Used: false,
            Revoked: false,
            EnrolledDeviceId: null,
            TokenPreview: tokenEntity.TokenPreview);

        var bootstrapDto = new EnrolmentBootstrapDto(
            packageEntity.Id,
            backendBaseUrl,
            rawToken,
            packageEntity.TargetDeviceName,
            packageEntity.ExpiresAt);

        return Created(string.Empty, new { package = pkgDto, bootstrap = bootstrapDto });
    }

    [HttpPost("enrolment-packages/{id:guid}/revoke")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<IActionResult> RevokeEnrolmentPackage(Guid id, CancellationToken cancellationToken)
    {
        var pkg = await _db.EnrolmentPackages.FirstOrDefaultAsync(p => p.Id == id, cancellationToken);
        if (pkg is null)
            return NotFound(new { error = "Enrolment package not found." });

        var token = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.Id == pkg.TokenId, cancellationToken);
        if (token?.UsedAt is not null)
            return Conflict(new { error = "Enrolment package has already been consumed by a device." });

        var now = DateTimeOffset.UtcNow;
        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        pkg.RevokedAt = now;
        if (token is not null && token.RevokedAt is null)
        {
            token.RevokedAt = now;
            token.RevokedByEmail = email;
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EnrolmentPackageRevoked",
            ActorEmail = email,
            Summary = $"Revoked unattended enrolment package '{pkg.TargetDeviceName}'.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(new { status = "revoked", packageId = pkg.Id });
    }

    [HttpPost("enrolment-packages/bundle")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<IActionResult> DownloadPackageBundle(
        [FromBody] EnrolmentBootstrapDto bootstrap,
        CancellationToken cancellationToken)
    {
        var tokenHash = EntityMappers.HashToken(bootstrap.EnrolmentToken);
        var now = DateTimeOffset.UtcNow;
        var token = await _db.EnrolmentTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.PackageId == bootstrap.PackageId && t.TokenHash == tokenHash, cancellationToken);

        if (token is null || token.UsedAt is not null || token.RevokedAt is not null || token.ExpiresAt <= now)
            return BadRequest(new { error = "Enrolment package is missing, expired, revoked, or already consumed." });

        await using var memoryStream = new MemoryStream();
        using (var archive = new ZipArchive(memoryStream, ZipArchiveMode.Create, leaveOpen: true))
        {
            var bootstrapEntry = archive.CreateEntry("enrolment-bootstrap.json", CompressionLevel.Optimal);
            await using (var entryStream = bootstrapEntry.Open())
            {
                await JsonSerializer.SerializeAsync(
                    entryStream,
                    bootstrap,
                    new JsonSerializerOptions { WriteIndented = true },
                    cancellationToken);
            }

            var scriptEntry = archive.CreateEntry("Install-UnattendedHost.ps1", CompressionLevel.Optimal);
            await using (var writer = new StreamWriter(scriptEntry.Open(), Encoding.UTF8))
            {
                await writer.WriteAsync(BuildLauncherPowerShellScript(bootstrap.IntendedDeviceName));
            }

            var readmeEntry = archive.CreateEntry("README-UNATTENDED-INSTALL.txt", CompressionLevel.Optimal);
            await using (var writer = new StreamWriter(readmeEntry.Open(), Encoding.UTF8))
            {
                await writer.WriteAsync(BuildInstallerReadme(bootstrap));
            }

            var stagedInstallerDir = Path.Combine(_environment.ContentRootPath, "App_Data", "HostInstaller");
            if (Directory.Exists(stagedInstallerDir))
            {
                foreach (var file in Directory.EnumerateFiles(stagedInstallerDir, "*", SearchOption.AllDirectories))
                {
                    var relPath = Path.GetRelativePath(stagedInstallerDir, file).Replace('\\', '/');
                    var entry = archive.CreateEntry($"HostInstaller/{relPath}", CompressionLevel.Optimal);
                    await using var es = entry.Open();
                    await using var fs = System.IO.File.OpenRead(file);
                    await fs.CopyToAsync(es, cancellationToken);
                }
            }
        }

        memoryStream.Position = 0;
        var safeName = new string(bootstrap.IntendedDeviceName
            .Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '-')
            .ToArray())
            .Trim('-');
        if (string.IsNullOrWhiteSpace(safeName)) safeName = "host";

        return File(memoryStream.ToArray(), "application/zip", $"RemoteDesktop-Host-{safeName}.zip");
    }

    [HttpPost("enrol")]
    [AllowAnonymous]
    [EnableRateLimiting("DeviceAuthEndpoints")]
    public async Task<ActionResult<DeviceDto>> EnrolDevice(
        [FromBody] DeviceRegistrationDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.DisplayName)
            || string.IsNullOrWhiteSpace(request.PublicKeyBase64)
            || string.IsNullOrWhiteSpace(request.EnrolmentToken))
        {
            return BadRequest(new { error = "DisplayName, PublicKeyBase64, and EnrolmentToken are required." });
        }

        if (InvitationHandoffTokenService.IsDownloadAuthorizationToken(request.EnrolmentToken))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Download authorisation tokens cannot be used as device enrolment credentials." });
        }

        string fingerprint;
        try
        {
            fingerprint = _identityService.ComputeFingerprint(request.PublicKeyBase64);
        }
        catch
        {
            return BadRequest(new { error = "PublicKeyBase64 must be valid ECDSA P-256 SubjectPublicKeyInfo base64." });
        }

        var now = DateTimeOffset.UtcNow;
        var tokenHash = EntityMappers.HashToken(request.EnrolmentToken);
        var cleanHardwareId = string.IsNullOrWhiteSpace(request.MachineHardwareId)
            ? null
            : request.MachineHardwareId.Trim();

        if (await _db.DeviceKeys.AnyAsync(k => k.Fingerprint == fingerprint, cancellationToken))
        {
            return Conflict(new { error = "A device with this cryptographic public key fingerprint is already enrolled." });
        }

        DeviceEntity device;
        List<AuditEventEntity> audits;
        List<SessionEntity> terminatedSessions;
        bool isReEnrol;
        EnrolmentTokenEntity? consumedTokenEntity;

        if (_db.Database.IsRelational())
        {
            await using var tx = await _db.Database.BeginTransactionAsync(cancellationToken);
            var tokenEntity = await _db.EnrolmentTokens
                .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.UsedAt == null && t.UsedCount < t.MaxUses && t.RevokedAt == null && t.ExpiresAt > now, cancellationToken);

            if (tokenEntity is null || !InvitationLifecycleTransitions.IsEnrolablePreState(tokenEntity.LifecycleState))
            {
                await RecordRejectedEnrolmentAsync(request.DisplayName, now, cancellationToken);
                return StatusCode(StatusCodes.Status403Forbidden, new { error = "Invalid, expired, revoked, or already-used enrolment token." });
            }

            if (tokenEntity.TargetDeviceId is null && cleanHardwareId is not null)
            {
                var duplicateHardware = await _db.Devices.AnyAsync(
                    d => d.MachineHardwareId == cleanHardwareId && !d.IsRevoked,
                    cancellationToken);
                if (duplicateHardware)
                    return Conflict(new { error = "This Windows machine is already enrolled. Revoke the prior device or issue a re-enrolment token." });
            }

            var targetDeviceId = tokenEntity.TargetDeviceId ?? Guid.NewGuid();
            var expectedUsedCount = tokenEntity.UsedCount;
            var nextUsedCount = expectedUsedCount + 1;
            var maxUses = Math.Max(1, tokenEntity.MaxUses);
            var fullyConsumed = nextUsedCount >= maxUses;
            var postEnrolState = fullyConsumed
                ? (tokenEntity.AutoApproveOnEnrol ? InvitationLifecycleState.Consumed : InvitationLifecycleState.EnrolmentPending)
                : tokenEntity.LifecycleState;
            DateTimeOffset? nextUsedAt = fullyConsumed ? now : null;

            var claimed = await _db.EnrolmentTokens
                .Where(t => t.Id == tokenEntity.Id && t.UsedAt == null && t.UsedCount == expectedUsedCount && t.UsedCount < t.MaxUses && t.RevokedAt == null && t.ExpiresAt > now)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(t => t.UsedCount, nextUsedCount)
                    .SetProperty(t => t.UsedAt, nextUsedAt)
                    .SetProperty(t => t.UsedByDeviceId, targetDeviceId)
                    .SetProperty(t => t.CompletedAt, now)
                    .SetProperty(t => t.LifecycleUpdatedAt, now)
                    .SetProperty(t => t.LifecycleState, postEnrolState),
                    cancellationToken);

            if (claimed != 1)
            {
                await tx.RollbackAsync(cancellationToken);
                return StatusCode(StatusCodes.Status403Forbidden, new { error = "Enrolment token was already consumed." });
            }

            tokenEntity.UsedCount = nextUsedCount;
            tokenEntity.UsedAt = nextUsedAt;
            tokenEntity.UsedByDeviceId = targetDeviceId;
            tokenEntity.CompletedAt = now;
            tokenEntity.LifecycleUpdatedAt = now;
            tokenEntity.LifecycleState = postEnrolState;
            consumedTokenEntity = tokenEntity;

            (device, audits, terminatedSessions, isReEnrol) = await ApplyEnrolmentMutationAsync(
                tokenEntity, targetDeviceId, request, fingerprint, cleanHardwareId, now, cancellationToken);
            await _db.SaveChangesAsync(cancellationToken);
            await tx.CommitAsync(cancellationToken);
        }
        else
        {
            await InMemoryEnrolLock.WaitAsync(cancellationToken);
            try
            {
                var tokenEntity = await _db.EnrolmentTokens
                    .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.UsedAt == null && t.UsedCount < t.MaxUses && t.RevokedAt == null && t.ExpiresAt > now, cancellationToken);

                if (tokenEntity is null || !InvitationLifecycleTransitions.IsEnrolablePreState(tokenEntity.LifecycleState))
                {
                    await RecordRejectedEnrolmentAsync(request.DisplayName, now, cancellationToken);
                    return StatusCode(StatusCodes.Status403Forbidden, new { error = "Invalid, expired, revoked, or already-used enrolment token." });
                }

                if (tokenEntity.TargetDeviceId is null && cleanHardwareId is not null)
                {
                    var duplicateHardware = await _db.Devices.AnyAsync(
                        d => d.MachineHardwareId == cleanHardwareId && !d.IsRevoked,
                        cancellationToken);
                    if (duplicateHardware)
                        return Conflict(new { error = "This Windows machine is already enrolled. Revoke the prior device or issue a re-enrolment token." });
                }

                var targetDeviceId = tokenEntity.TargetDeviceId ?? Guid.NewGuid();
                var maxUses = Math.Max(1, tokenEntity.MaxUses);
                tokenEntity.UsedCount += 1;
                var fullyConsumed = tokenEntity.UsedCount >= maxUses;
                tokenEntity.UsedAt = fullyConsumed ? now : null;
                tokenEntity.UsedByDeviceId = targetDeviceId;
                tokenEntity.CompletedAt = now;
                tokenEntity.LifecycleUpdatedAt = now;
                if (fullyConsumed)
                {
                    tokenEntity.LifecycleState = tokenEntity.AutoApproveOnEnrol
                        ? InvitationLifecycleState.Consumed
                        : InvitationLifecycleState.EnrolmentPending;
                }
                consumedTokenEntity = tokenEntity;

                (device, audits, terminatedSessions, isReEnrol) = await ApplyEnrolmentMutationAsync(
                    tokenEntity, targetDeviceId, request, fingerprint, cleanHardwareId, now, cancellationToken);
                await _db.SaveChangesAsync(cancellationToken);
            }
            finally
            {
                InMemoryEnrolLock.Release();
            }
        }

        if (isReEnrol)
        {
            await _notifier.DisconnectObsoleteDeviceConnectionsAsync(
                device.Id,
                fingerprint,
                "Host device re-enrolled with new cryptographic identity",
                cancellationToken);
            foreach (var session in terminatedSessions)
            {
                await _notifier.NotifySessionRevokedAsync(
                    session.Id,
                    session.EndReason ?? "Host device re-enrolled with new cryptographic identity",
                    cancellationToken);
                await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(session), cancellationToken);
            }
        }

        await _networkService.RecordObservationAsync(
            NetworkObservationKind.Host,
            device.Id,
            device.DisplayName,
            device.OwnerUserId,
            HttpContext,
            request.ReportedPrivateIp,
            connectionMode: NetworkConnectionMode.ControlPlaneHttps,
            cancellationToken: cancellationToken);
        await _db.SaveChangesAsync(cancellationToken);

        var dto = EntityMappers.ToDto(device, fingerprint);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        if (consumedTokenEntity is not null)
            await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(consumedTokenEntity, device, now), cancellationToken);
        foreach (var audit in audits)
            await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Created(string.Empty, dto);
    }

    [HttpPost("{id:guid}/rotate-key")]
    [Authorize(Policy = "DeviceAuthenticated")]
    public async Task<ActionResult<RotateDeviceKeyResponseDto>> RotateDeviceKey(
        Guid id,
        [FromBody] RotateDeviceKeyRequestDto request,
        CancellationToken cancellationToken)
    {
        var claimDeviceIdStr = User.FindFirst("device_id")?.Value;
        if (!Guid.TryParse(claimDeviceIdStr, out var claimDeviceId) || claimDeviceId != id)
            return Forbid();

        if (!_identityService.IsValidEcdsaPublicKey(request.NewPublicKeyBase64))
            return BadRequest(new { error = "NewPublicKeyBase64 must be valid ECDSA P-256 SubjectPublicKeyInfo base64." });

        var newFingerprint = _identityService.ComputeFingerprint(request.NewPublicKeyBase64);
        if (await _db.DeviceKeys.AnyAsync(k => k.Fingerprint == newFingerprint, cancellationToken))
            return Conflict(new { error = "Public key fingerprint is already in use." });

        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null || device.IsRevoked || !device.IsApproved)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Device is missing, revoked, or not approved." });

        var now = DateTimeOffset.UtcNow;
        foreach (var k in device.Keys.Where(k => k.RevokedAt == null))
            k.RevokedAt = now;

        _db.DeviceKeys.Add(new DeviceKeyEntity
        {
            Id = Guid.NewGuid(),
            DeviceId = device.Id,
            PublicKeyBase64 = request.NewPublicKeyBase64.Trim(),
            Fingerprint = newFingerprint,
            CreatedAt = now
        });

        var jti = User.FindFirst("jti")?.Value;
        await RevokeTrackedDeviceCredentialsAsync(device.Id, "Device cryptographic key rotated", now, newFingerprint, jti, cancellationToken);

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DeviceKeyRotated",
            ActorEmail = device.DisplayName,
            TargetDeviceId = device.Id,
            Summary = $"Device {device.DisplayName} rotated ECDSA identity key to fingerprint {newFingerprint[..Math.Min(12, newFingerprint.Length)]}…",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        await _notifier.DisconnectObsoleteDeviceConnectionsAsync(
            device.Id,
            newFingerprint,
            "Device rotated cryptographic identity key",
            cancellationToken);
        await _notifier.NotifyDeviceUpdatedAsync(EntityMappers.ToDto(device, newFingerprint), cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(new RotateDeviceKeyResponseDto(device.Id, newFingerprint, now));
    }

    [HttpPost("challenge")]
    [AllowAnonymous]
    [EnableRateLimiting("DeviceAuthEndpoints")]
    public async Task<ActionResult<DeviceChallengeDto>> IssueChallenge(
        [FromBody] DeviceChallengeRequestDto request,
        CancellationToken cancellationToken)
    {
        var device = await _db.Devices.AsNoTracking()
            .FirstOrDefaultAsync(d => d.Id == request.DeviceId, cancellationToken);

        if (device is null)
            return NotFound(new { error = "Enrolled device not found." });

        if (device.IsRevoked)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Device has been revoked." });

        if (device.AuthLockoutEnd is DateTimeOffset lockEnd && lockEnd > DateTimeOffset.UtcNow)
            return StatusCode(StatusCodes.Status429TooManyRequests, new { error = "Device authentication temporarily locked due to repeated failures." });

        var challenge = await _challengeStore.IssueChallengeAsync(device.Id, cancellationToken);
        return Ok(new DeviceChallengeDto(challenge.DeviceId, challenge.NonceBase64, challenge.ExpiresAt));
    }

    [HttpPost("authenticate")]
    [AllowAnonymous]
    [EnableRateLimiting("DeviceAuthEndpoints")]
    public async Task<ActionResult<DeviceAuthResponseDto>> AuthenticateDevice(
        [FromBody] DeviceChallengeResponseDto request,
        CancellationToken cancellationToken)
    {
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;
        var device = await _db.Devices
            .Include(d => d.Keys)
            .FirstOrDefaultAsync(d => d.Id == request.DeviceId, cancellationToken);

        if (device is null)
            return NotFound(new { error = "Device not found." });

        if (device.IsRevoked)
        {
            await RecordDeviceAuthFailureAsync(device, "Device credentials have been revoked.", remoteIp, now, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Device credentials have been revoked." });
        }

        if (!device.IsApproved)
        {
            await RecordDeviceAuthFailureAsync(device, "Device is awaiting explicit administrator approval.", remoteIp, now, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "Device is awaiting explicit administrator approval." });
        }

        if (device.AuthLockoutEnd is DateTimeOffset lockEnd && lockEnd > now)
        {
            await RecordDeviceAuthFailureAsync(device, $"Device authentication locked until {lockEnd:O}.", remoteIp, now, cancellationToken);
            return StatusCode(StatusCodes.Status429TooManyRequests, new { error = "Device authentication temporarily locked due to repeated failures." });
        }

        if (!await _challengeStore.TryConsumeChallengeAsync(request.DeviceId, request.NonceBase64, cancellationToken))
        {
            await RecordDeviceAuthFailureAsync(device, "Challenge nonce is missing, expired, or already used.", remoteIp, now, cancellationToken);
            return Unauthorized(new { error = "Challenge nonce is missing, expired, or already used." });
        }

        var activeKey = device.Keys
            .OrderByDescending(k => k.CreatedAt)
            .FirstOrDefault(k => k.RevokedAt == null);

        if (activeKey is null)
        {
            await RecordDeviceAuthFailureAsync(device, "No active public key bound to device.", remoteIp, now, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "No active public key is bound to this device." });
        }

        byte[] nonceBytes;
        byte[] sigBytes;
        try
        {
            nonceBytes = Convert.FromBase64String(request.NonceBase64);
            sigBytes = Convert.FromBase64String(request.SignatureBase64);
        }
        catch
        {
            return BadRequest(new { error = "Invalid base64 challenge or signature." });
        }

        if (!_identityService.VerifyChallengeSignature(activeKey.PublicKeyBase64, nonceBytes, sigBytes))
        {
            await RecordDeviceAuthFailureAsync(device, "ECDSA challenge signature verification failed.", remoteIp, now, cancellationToken);
            return Unauthorized(new { error = "Device signature verification failed." });
        }

        device.FailedAuthCount = 0;
        device.AuthLockoutEnd = null;
        var wasOffline = device.Status is DeviceStatus.Offline or DeviceStatus.Unreachable or DeviceStatus.Sleeping or DeviceStatus.Reconnecting;
        device.LastOnlineAt = now;
        device.LastSeenAt = now;
        if (wasOffline)
        {
            device.Status = DeviceStatus.Online;
            device.ReconnectedAt = now;
        }
        _tracker.RecordDeviceHeartbeat(device.Id, device.Status, "Awake", false, "Host authenticated.", now);

        _db.AuthenticationEvents.Add(new AuthenticationEventEntity
        {
            Id = Guid.NewGuid(),
            SubjectType = "Device",
            SubjectIdentifier = device.Id.ToString(),
            Succeeded = true,
            FailureReason = string.Empty,
            RemoteIp = remoteIp,
            OccurredAt = now
        });
        await _networkService.RecordObservationAsync(
            NetworkObservationKind.Host,
            device.Id,
            device.DisplayName,
            device.OwnerUserId,
            HttpContext,
            reportedPrivateIp: null,
            connectionMode: NetworkConnectionMode.ControlPlaneHttps,
            cancellationToken: cancellationToken);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyDeviceUpdatedAsync(EntityMappers.ToDto(device, activeKey.Fingerprint), cancellationToken);
        await SyncInvitationLifecycleForDeviceAsync(device, now, cancellationToken);

        var (token, expiresAt, jti) = _tokenService.IssueDeviceToken(device.Id, device.DisplayName, activeKey.Fingerprint);
        _tracker.TrackIssuedDeviceToken(device.Id, jti, activeKey.Fingerprint, expiresAt);
        return Ok(new DeviceAuthResponseDto(device.Id, device.IsApproved, device.IsRevoked, token, expiresAt));
    }

    private bool CallerCanManageDevice(DeviceEntity device)
    {
        if (User.IsInRole(AppRoles.Administrator))
            return true;
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        return Guid.TryParse(userIdStr, out var callerId) && callerId != Guid.Empty && device.OwnerUserId == callerId;
    }

    [HttpPost("{id:guid}/approve")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<DeviceDto>> ApproveDevice(Guid id, CancellationToken cancellationToken)
    {
        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null) return NotFound(new { error = "Device not found." });
        if (!CallerCanManageDevice(device)) return Forbid();
        if (device.IsRevoked) return Conflict(new { error = "Revoked devices cannot be re-approved; re-enrol with a new key." });

        var wasApproved = device.IsApproved;
        device.IsApproved = true;
        if (!wasApproved || device.Status is DeviceStatus.PendingApproval or DeviceStatus.Revoked)
            device.Status = DeviceStatus.Offline;

        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DeviceApproved",
            ActorEmail = email,
            TargetDeviceId = device.Id,
            Summary = $"Approved trusted device {device.DisplayName} (status remains {device.Status} until authenticated connection).",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        await SyncInvitationLifecycleForDeviceAsync(device, DateTimeOffset.UtcNow, cancellationToken);
        var dto = EntityMappers.ToDto(device);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPost("{id:guid}/reject")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<DeviceDto>> RejectPendingDevice(Guid id, CancellationToken cancellationToken)
    {
        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null) return NotFound(new { error = "Device not found." });
        if (!CallerCanManageDevice(device)) return Forbid();
        if (device.IsApproved) return Conflict(new { error = "Approved devices cannot be rejected; revoke them instead." });
        if (device.IsRevoked) return Conflict(new { error = "Device has already been revoked or rejected." });

        var now = DateTimeOffset.UtcNow;
        device.IsApproved = false;
        device.IsRevoked = true;
        device.UnattendedAccessEnabled = false;
        device.Status = DeviceStatus.Revoked;

        foreach (var key in device.Keys.Where(k => k.RevokedAt == null))
        {
            key.RevokedAt = now;
        }

        await InvalidatePendingDeviceChallengesAsync(device.Id, now, cancellationToken);

        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DeviceRejected",
            ActorEmail = email,
            TargetDeviceId = device.Id,
            Summary = $"Rejected pending device {device.DisplayName} prior to approval.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        await SyncInvitationLifecycleForDeviceAsync(device, now, cancellationToken, rejectionReason: "Pending device rejected by administrator.");
        var dto = EntityMappers.ToDto(device);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPost("{id:guid}/revoke")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<DeviceDto>> RevokeDevice(Guid id, CancellationToken cancellationToken)
    {
        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null) return NotFound(new { error = "Device not found." });
        if (!CallerCanManageDevice(device)) return Forbid();

        var now = DateTimeOffset.UtcNow;
        device.IsRevoked = true;
        device.IsApproved = false;
        device.UnattendedAccessEnabled = false;
        device.Status = DeviceStatus.Revoked;

        foreach (var key in device.Keys.Where(k => k.RevokedAt == null))
        {
            key.RevokedAt = now;
        }

        await RevokeTrackedDeviceCredentialsAsync(
            device.Id,
            "Host device revoked by administrator",
            now,
            validFingerprintToKeep: null,
            explicitJtiToRevoke: null,
            cancellationToken);
        await InvalidatePendingDeviceChallengesAsync(device.Id, now, cancellationToken);

        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var activeSessions = await TerminateActiveSessionsForDeviceAsync(
            device.Id,
            email,
            "Host device credentials revoked by administrator",
            now,
            cancellationToken);

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DeviceRevoked",
            ActorEmail = email,
            TargetDeviceId = device.Id,
            Summary = $"Revoked device {device.DisplayName} and terminated {activeSessions.Count} active session(s).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        await _notifier.DisconnectObsoleteDeviceConnectionsAsync(
            device.Id,
            validFingerprintToKeep: null,
            "Host device revoked by administrator",
            cancellationToken);
        await _notifier.NotifyDeviceRevokedAsync(device.Id, "Host device revoked by administrator", cancellationToken);
        foreach (var s in activeSessions)
        {
            await _notifier.NotifySessionRevokedAsync(s.Id, s.EndReason ?? "Device revoked", cancellationToken);
            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(s), cancellationToken);
        }

        var dto = EntityMappers.ToDto(device);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPost("{id:guid}/suspend")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<DeviceDto>> SuspendDevice(Guid id, CancellationToken cancellationToken)
    {
        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null) return NotFound(new { error = "Device not found." });
        if (!CallerCanManageDevice(device)) return Forbid();
        if (device.IsRevoked) return Conflict(new { error = "Revoked devices cannot be suspended." });

        var now = DateTimeOffset.UtcNow;
        device.IsApproved = false;
        device.Status = DeviceStatus.PendingApproval;

        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var activeSessions = await TerminateActiveSessionsForDeviceAsync(
            device.Id,
            email,
            "Host device temporarily suspended by administrator",
            now,
            cancellationToken);

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DeviceSuspended",
            ActorEmail = email,
            TargetDeviceId = device.Id,
            Summary = $"Suspended Host device {device.DisplayName} and terminated {activeSessions.Count} active session(s).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        await _notifier.DisconnectObsoleteDeviceConnectionsAsync(
            device.Id,
            validFingerprintToKeep: null,
            "Host device temporarily suspended by administrator",
            cancellationToken);
        foreach (var s in activeSessions)
        {
            await _notifier.NotifySessionRevokedAsync(s.Id, s.EndReason ?? "Device suspended", cancellationToken);
            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(s), cancellationToken);
        }

        var dto = EntityMappers.ToDto(device);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPost("{id:guid}/unsuspend")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<DeviceDto>> UnsuspendDevice(Guid id, CancellationToken cancellationToken)
    {
        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null) return NotFound(new { error = "Device not found." });
        if (!CallerCanManageDevice(device)) return Forbid();
        if (device.IsRevoked) return Conflict(new { error = "Revoked devices cannot be unsuspended." });

        device.IsApproved = true;
        if (device.Status == DeviceStatus.PendingApproval)
            device.Status = DeviceStatus.Offline;

        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DeviceUnsuspended",
            ActorEmail = email,
            TargetDeviceId = device.Id,
            Summary = $"Restored approval for Host device {device.DisplayName}.",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        var dto = EntityMappers.ToDto(device);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPatch("{id:guid}/unattended")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<DeviceDto>> ToggleUnattended(
        Guid id,
        [FromBody] ToggleUnattendedDto request,
        CancellationToken cancellationToken)
    {
        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null) return NotFound(new { error = "Device not found." });
        if (!device.IsApproved || device.IsRevoked)
            return Conflict(new { error = "Device must be approved and active before enabling unattended access." });

        if (request.Enabled && !device.ConsentedUnattendedAccess)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                error = $"Cannot enable unattended access on '{device.DisplayName}' because the Host has not consented to unattended access."
            });
        }

        device.UnattendedAccessEnabled = request.Enabled;

        var now = DateTimeOffset.UtcNow;
        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var terminatedUnattended = new List<SessionEntity>();
        if (!request.Enabled)
        {
            terminatedUnattended = await _db.Sessions
                .Where(s => s.HostDeviceId == device.Id
                    && s.RequestUnattended
                    && s.State != SessionState.Completed
                    && s.State != SessionState.Rejected
                    && s.State != SessionState.TimedOut
                    && s.State != SessionState.Cancelled
                    && s.State != SessionState.Failed
                    && s.State != SessionState.Revoked)
                .ToListAsync(cancellationToken);
            foreach (var s in terminatedUnattended)
            {
                var prev = s.State;
                s.State = SessionState.Revoked;
                s.EndedAt = now;
                s.EndReason = "Unattended access disabled by Administrator";
                _db.SessionEvents.Add(new SessionEventEntity
                {
                    Id = Guid.NewGuid(),
                    SessionId = s.Id,
                    PreviousState = prev,
                    NewState = SessionState.Revoked,
                    ActorIdentity = email,
                    Note = s.EndReason,
                    OccurredAt = now
                });
            }
            if (terminatedUnattended.Count > 0 && device.Status == DeviceStatus.InSession)
                device.Status = DeviceStatus.Online;
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DevicePolicyUpdated",
            ActorEmail = email,
            TargetDeviceId = device.Id,
            Summary = $"{(request.Enabled ? "Enabled" : "Disabled")} unattended access policy on {device.DisplayName}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        foreach (var s in terminatedUnattended)
        {
            await _notifier.NotifySessionRevokedAsync(s.Id, s.EndReason ?? "Unattended disabled", cancellationToken);
            await _notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(s), cancellationToken);
        }

        await SyncInvitationLifecycleForDeviceAsync(device, now, cancellationToken);
        var dto = EntityMappers.ToDto(device, includeNetworkAddresses: true);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPatch("{id:guid}/rename")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<DeviceDto>> RenameDevice(
        Guid id,
        [FromBody] RenameDeviceRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.DisplayName))
            return BadRequest(new { error = "DisplayName is required." });

        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null)
            return NotFound(new { error = "Device not found." });
        if (!CallerCanManageDevice(device))
            return Forbid();

        var cleanName = request.DisplayName.Trim();
        if (cleanName.Length > 128)
            cleanName = cleanName[..128];

        var previousName = device.DisplayName;
        device.DisplayName = cleanName;
        var email = User.FindFirst(ClaimTypes.Email)?.Value ?? "admin";
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "DeviceRenamed",
            ActorEmail = email,
            TargetDeviceId = device.Id,
            Summary = $"Renamed device '{previousName}' to '{cleanName}'.",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);

        await SyncInvitationLifecycleForDeviceAsync(device, DateTimeOffset.UtcNow, cancellationToken);
        var dto = EntityMappers.ToDto(device);
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);
        return Ok(dto);
    }

    [HttpPatch("{id:guid}/status")]
    [Authorize]
    public async Task<ActionResult<DeviceDto>> UpdateStatus(
        Guid id,
        [FromBody] UpdateDeviceStatusDto request,
        CancellationToken cancellationToken)
    {
        var participantType = User.FindFirst("participant_type")?.Value;
        var isAdmin = User.IsInRole(AppRoles.Administrator);
        if (string.Equals(participantType, "device", StringComparison.OrdinalIgnoreCase))
        {
            var claimId = User.FindFirst("device_id")?.Value;
            if (!Guid.TryParse(claimId, out var devClaimId) || devClaimId != id)
                return Forbid();
        }
        else if (!isAdmin)
        {
            return Forbid();
        }

        var device = await _db.Devices.Include(d => d.Keys).FirstOrDefaultAsync(d => d.Id == id, cancellationToken);
        if (device is null) return NotFound(new { error = "Device not found." });
        if (!device.IsApproved || device.IsRevoked)
            return Conflict(new { error = "Cannot update online status for unapproved or revoked devices." });

        if (request.Status is not (DeviceStatus.Online or DeviceStatus.Offline or DeviceStatus.InSession or DeviceStatus.Sleeping or DeviceStatus.Unreachable or DeviceStatus.Reconnecting))
            return BadRequest(new { error = "Status must be Online, Offline, InSession, Sleeping, Unreachable, or Reconnecting." });

        var now = DateTimeOffset.UtcNow;
        var effectiveStatus = request.Status;
        if (request.Status == DeviceStatus.Online && device.Status == DeviceStatus.InSession)
        {
            var hasConnectedSession = await _db.Sessions.AnyAsync(
                s => s.HostDeviceId == device.Id && s.State == SessionState.Connected,
                cancellationToken);
            if (hasConnectedSession)
                effectiveStatus = DeviceStatus.InSession;
        }
        var previousStatus = device.Status;
        device.Status = effectiveStatus;
        device.LastSeenAt = now;
        if (effectiveStatus is DeviceStatus.Online or DeviceStatus.InSession)
        {
            device.LastOnlineAt = now;
            if (previousStatus is DeviceStatus.Offline or DeviceStatus.Unreachable or DeviceStatus.Sleeping or DeviceStatus.Reconnecting)
                device.ReconnectedAt = now;
        }
        else if (effectiveStatus is DeviceStatus.Offline or DeviceStatus.Unreachable or DeviceStatus.Sleeping)
        {
            device.LastDisconnectedAt = now;
        }

        _tracker.RecordDeviceHeartbeat(
            device.Id,
            effectiveStatus,
            request.PowerState,
            request.IsSessionLocked,
            request.Reason,
            now);

        await _networkService.RecordObservationAsync(
            NetworkObservationKind.Host,
            device.Id,
            device.DisplayName,
            device.OwnerUserId,
            HttpContext,
            request.ReportedPrivateIp,
            connectionMode: NetworkConnectionMode.ControlPlaneHttps,
            cancellationToken: cancellationToken);

        await _db.SaveChangesAsync(cancellationToken);
        var dto = EntityMappers.ToDto(device, presence: _tracker.GetDevicePresence(device.Id));
        await _notifier.NotifyDeviceUpdatedAsync(dto, cancellationToken);
        if (request.Status is DeviceStatus.Online or DeviceStatus.InSession)
            await SyncInvitationLifecycleForDeviceAsync(device, now, cancellationToken);
        return Ok(dto);
    }

    private async Task SyncInvitationLifecycleForDeviceAsync(
        DeviceEntity device,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        string? rejectionReason = null)
    {
        if (device.EnrolledViaTokenId is not Guid tokenId)
            return;

        var inv = await _db.EnrolmentTokens.FirstOrDefaultAsync(t => t.Id == tokenId, cancellationToken);
        if (inv is null)
            return;

        var changed = false;
        if (!string.IsNullOrWhiteSpace(rejectionReason))
        {
            if (InvitationLifecycleTransitions.CanTransition(inv.LifecycleState, InvitationLifecycleState.Failed))
            {
                inv.LifecycleState = InvitationLifecycleState.Failed;
                inv.LastLifecycleError = rejectionReason;
                inv.LifecycleUpdatedAt = now;
                changed = true;
            }
        }
        else if (device.Status is DeviceStatus.Online or DeviceStatus.InSession)
        {
            if (inv.LifecycleState != InvitationLifecycleState.Active
                && InvitationLifecycleTransitions.CanTransition(inv.LifecycleState, InvitationLifecycleState.Active))
            {
                inv.LifecycleState = InvitationLifecycleState.Active;
                inv.LifecycleUpdatedAt = now;
                changed = true;
            }
        }
        else if (device.IsApproved
                 && inv.LifecycleState is InvitationLifecycleState.EnrolmentPending or InvitationLifecycleState.Consumed)
        {
            inv.LifecycleState = InvitationLifecycleState.Approved;
            inv.LifecycleUpdatedAt = now;
            changed = true;
        }

        if (changed)
        {
            await _db.SaveChangesAsync(cancellationToken);
        }

        await _notifier.NotifyInvitationUpdatedAsync(EntityMappers.ToInvitationSummaryDto(inv, device, now), cancellationToken);
    }

    private async Task<(DeviceEntity Device, List<AuditEventEntity> Audits, List<SessionEntity> TerminatedSessions, bool IsReEnrol)> ApplyEnrolmentMutationAsync(
        EnrolmentTokenEntity tokenEntity,
        Guid targetDeviceId,
        DeviceRegistrationDto request,
        string fingerprint,
        string? cleanHardwareId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var isReEnrol = tokenEntity.TargetDeviceId is not null;
        DeviceEntity? device = null;
        if (isReEnrol)
        {
            device = await _db.Devices
                .Include(d => d.Keys)
                .FirstOrDefaultAsync(d => d.Id == targetDeviceId, cancellationToken);
        }

        var effectiveOwnerId = tokenEntity.OwnerUserId ?? (tokenEntity.IssuedByUserId == Guid.Empty ? (Guid?)null : tokenEntity.IssuedByUserId);
        var effectiveOwnerEmail = tokenEntity.OwnerEmail ?? tokenEntity.IssuedByEmail;
        var autoApprove = tokenEntity.AutoApproveOnEnrol;
        var consentedUnattended = tokenEntity.EnableUnattendedOnEnrol;
        var enableUnattended = autoApprove && consentedUnattended;
        var consentedPermissions = tokenEntity.GrantedPermissions != DevicePermission.None
            ? tokenEntity.GrantedPermissions
            : DevicePermissionBundles.StandardRemoteControl;
        var audits = new List<AuditEventEntity>();
        var terminatedSessions = new List<SessionEntity>();
        var actorLabel = effectiveOwnerEmail ?? tokenEntity.IssuedByEmail;

        static string TrimBounded(string value, int maxLength)
        {
            var trimmed = value.Trim();
            return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
        }

        var safeDisplayName = TrimBounded(request.DisplayName, 128);
        var boundedHardwareId = cleanHardwareId is null ? null : TrimBounded(cleanHardwareId, 128);
        var caps = request.Capabilities;

        if (device is not null)
        {
            var revokedKeyCount = 0;
            foreach (var oldKey in device.Keys.Where(k => k.RevokedAt == null))
            {
                oldKey.RevokedAt = now;
                revokedKeyCount++;
            }

            if (revokedKeyCount > 0)
            {
                var keyRevokeAudit = new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "DeviceKeysRevoked",
                    ActorUserId = effectiveOwnerId,
                    ActorEmail = actorLabel,
                    TargetDeviceId = device.Id,
                    Summary = $"Revoked {revokedKeyCount} prior ECDSA key(s) for device {device.DisplayName} upon re-enrolment.",
                    OccurredAt = now
                };
                _db.AuditEvents.Add(keyRevokeAudit);
                audits.Add(keyRevokeAudit);
            }

            await RevokeTrackedDeviceCredentialsAsync(
                device.Id,
                "Host device re-enrolled with new cryptographic identity",
                now,
                validFingerprintToKeep: fingerprint,
                explicitJtiToRevoke: null,
                cancellationToken);
            await InvalidatePendingDeviceChallengesAsync(device.Id, now, cancellationToken);

            terminatedSessions = await TerminateActiveSessionsForDeviceAsync(
                device.Id,
                actorLabel,
                "Host device re-enrolled with new cryptographic identity",
                now,
                cancellationToken);
            if (terminatedSessions.Count > 0)
            {
                var sessionTermAudit = new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "DeviceSessionsTerminated",
                    ActorUserId = effectiveOwnerId,
                    ActorEmail = actorLabel,
                    TargetDeviceId = device.Id,
                    Summary = $"Terminated {terminatedSessions.Count} active session(s) for device {device.DisplayName} upon re-enrolment.",
                    OccurredAt = now
                };
                _db.AuditEvents.Add(sessionTermAudit);
                audits.Add(sessionTermAudit);
            }

            device.DisplayName = safeDisplayName;
            if (!string.IsNullOrWhiteSpace(request.OperatingSystem))
                device.OperatingSystem = TrimBounded(request.OperatingSystem, 128);
            else if (string.IsNullOrWhiteSpace(device.OperatingSystem))
                device.OperatingSystem = "Windows";

            if (!string.IsNullOrWhiteSpace(request.AppVersion))
                device.AppVersion = TrimBounded(request.AppVersion, 64);
            else if (string.IsNullOrWhiteSpace(device.AppVersion))
                device.AppVersion = "1.0.0";

            if (boundedHardwareId is not null)
                device.MachineHardwareId = boundedHardwareId;

            if (caps is not null)
            {
                if (caps.MonitorCount > 0)
                    device.MonitorCount = Math.Clamp(caps.MonitorCount, 1, 16);
                device.SupportsWindowsGraphicsCapture = caps.SupportsWindowsGraphicsCapture;
                device.SupportsDxgiDuplication = caps.SupportsDxgiDuplication;
                if (!string.IsNullOrWhiteSpace(caps.PreferredEncoder))
                    device.PreferredEncoder = TrimBounded(caps.PreferredEncoder, 128);
                device.SupportsHardwareEncoding = caps.SupportsHardwareEncoding;
                device.SupportsAudioCapture = caps.SupportsAudioCapture;
            }

            device.OwnerUserId ??= effectiveOwnerId;
            if (string.IsNullOrWhiteSpace(device.OwnerEmail))
                device.OwnerEmail = effectiveOwnerEmail;
            device.EnrolmentMode = tokenEntity.PackageId.HasValue ? "UnattendedPackage" : "Manual";
            device.EnrolledViaTokenId = tokenEntity.Id;
            device.IsRevoked = false;
            device.IsApproved = autoApprove;
            device.UnattendedAccessEnabled = enableUnattended;
            device.ConsentedPermissions = consentedPermissions;
            device.ConsentedUnattendedAccess = consentedUnattended;
            device.Status = autoApprove ? DeviceStatus.Offline : DeviceStatus.PendingApproval;
            device.FailedAuthCount = 0;
            device.AuthLockoutEnd = null;
            device.LastOnlineAt = null;
        }
        else
        {
            device = new DeviceEntity
            {
                Id = targetDeviceId,
                DisplayName = safeDisplayName,
                OperatingSystem = string.IsNullOrWhiteSpace(request.OperatingSystem) ? "Windows" : TrimBounded(request.OperatingSystem, 128),
                AppVersion = string.IsNullOrWhiteSpace(request.AppVersion) ? "1.0.0" : TrimBounded(request.AppVersion, 64),
                Status = autoApprove ? DeviceStatus.Offline : DeviceStatus.PendingApproval,
                IsApproved = autoApprove,
                IsRevoked = false,
                UnattendedAccessEnabled = enableUnattended,
                ConsentedPermissions = consentedPermissions,
                ConsentedUnattendedAccess = consentedUnattended,
                OwnerUserId = effectiveOwnerId,
                OwnerEmail = effectiveOwnerEmail,
                MachineHardwareId = boundedHardwareId,
                EnrolmentMode = tokenEntity.PackageId.HasValue ? "UnattendedPackage" : "Manual",
                EnrolledViaTokenId = tokenEntity.Id,
                MonitorCount = caps is not null ? Math.Clamp(caps.MonitorCount, 1, 16) : 1,
                SupportsWindowsGraphicsCapture = caps?.SupportsWindowsGraphicsCapture ?? true,
                SupportsDxgiDuplication = caps?.SupportsDxgiDuplication ?? true,
                PreferredEncoder = string.IsNullOrWhiteSpace(caps?.PreferredEncoder) ? "PendingMediaEngineIntegration" : TrimBounded(caps!.PreferredEncoder, 128),
                SupportsHardwareEncoding = caps?.SupportsHardwareEncoding ?? false,
                SupportsAudioCapture = caps?.SupportsAudioCapture ?? false,
                RegisteredAt = now,
                LastOnlineAt = null
            };
            _db.Devices.Add(device);
        }

        _db.DeviceKeys.Add(new DeviceKeyEntity
        {
            Id = Guid.NewGuid(),
            DeviceId = device.Id,
            PublicKeyBase64 = request.PublicKeyBase64.Trim(),
            Fingerprint = fingerprint,
            CreatedAt = now
        });

        var ownerForPerms = device.OwnerUserId ?? effectiveOwnerId;
        if (ownerForPerms is Guid ownerGuid && ownerGuid != Guid.Empty)
        {
            var ownerUser = await _db.Users.AsNoTracking()
                .FirstOrDefaultAsync(u => u.Id == ownerGuid && !u.IsDisabled, cancellationToken);
            if (ownerUser is not null)
            {
                var perm = await _db.DevicePermissions
                    .FirstOrDefaultAsync(p => p.UserId == ownerGuid && p.DeviceId == device.Id, cancellationToken);

                // Strictly bind owner permissions to the Host-consented permission set (zero silent expansion).
                var targetPerms = consentedPermissions;

                if (perm is null)
                {
                    _db.DevicePermissions.Add(new DevicePermissionEntity
                    {
                        Id = Guid.NewGuid(),
                        UserId = ownerGuid,
                        DeviceId = device.Id,
                        Permissions = targetPerms,
                        AllowUnattendedAccess = enableUnattended,
                        GrantedAt = now
                    });
                }
                else
                {
                    perm.Permissions = targetPerms;
                    perm.AllowUnattendedAccess = enableUnattended;
                    perm.GrantedAt = now;
                }
            }
        }

        var mainAudit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = isReEnrol ? "DeviceReEnrolled" : "DeviceEnrolled",
            ActorUserId = ownerForPerms,
            ActorEmail = actorLabel,
            TargetDeviceId = device.Id,
            Summary = $"{(isReEnrol ? "Re-enrolled" : "Enrolled")} device {device.DisplayName} (ECDSA {fingerprint[..Math.Min(12, fingerprint.Length)]}…, Mode={device.EnrolmentMode}, Status={device.Status}, Owner={device.OwnerEmail ?? actorLabel}).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(mainAudit);
        audits.Add(mainAudit);

        return (device, audits, terminatedSessions, isReEnrol);
    }

    private async Task<List<SessionEntity>> TerminateActiveSessionsForDeviceAsync(
        Guid deviceId,
        string actorIdentity,
        string reason,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var activeSessions = await _db.Sessions
            .Where(s => s.HostDeviceId == deviceId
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
                ActorIdentity = actorIdentity,
                Note = reason,
                OccurredAt = now
            });
        }

        return activeSessions;
    }

    private async Task RevokeTrackedDeviceCredentialsAsync(
        Guid deviceId,
        string reason,
        DateTimeOffset now,
        string? validFingerprintToKeep,
        string? explicitJtiToRevoke,
        CancellationToken cancellationToken)
    {
        var candidates = new List<(string Jti, DateTimeOffset ExpiresAt)>();
        foreach (var t in _tracker.ConsumeTrackedDeviceTokens(deviceId, validFingerprintToKeep))
            candidates.Add((t.Jti, t.ExpiresAt));

        if (!string.IsNullOrWhiteSpace(explicitJtiToRevoke)
            && candidates.All(c => !string.Equals(c.Jti, explicitJtiToRevoke, StringComparison.Ordinal)))
        {
            candidates.Add((explicitJtiToRevoke, now.AddHours(2)));
        }

        if (candidates.Count == 0)
            return;

        var candidateJtis = candidates.Select(c => c.Jti).ToList();
        var existingRevoked = await _db.RevokedCredentials
            .Where(r => candidateJtis.Contains(r.CredentialJti))
            .Select(r => r.CredentialJti)
            .ToListAsync(cancellationToken);
        var existingSet = existingRevoked.ToHashSet(StringComparer.Ordinal);

        foreach (var candidate in candidates)
        {
            if (existingSet.Add(candidate.Jti))
            {
                _db.RevokedCredentials.Add(new RevokedCredentialEntity
                {
                    Id = Guid.NewGuid(),
                    CredentialJti = candidate.Jti,
                    DeviceId = deviceId,
                    Reason = reason,
                    RevokedAt = now,
                    ExpiresAt = candidate.ExpiresAt > now ? candidate.ExpiresAt : now.AddHours(2)
                });
            }
        }
    }

    private async Task InvalidatePendingDeviceChallengesAsync(Guid deviceId, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var pendingChallenges = await _db.DeviceChallenges
            .Where(c => c.DeviceId == deviceId && c.ConsumedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var challenge in pendingChallenges)
        {
            challenge.ConsumedAt = now;
        }
    }

    private async Task RecordRejectedEnrolmentAsync(string displayName, DateTimeOffset now, CancellationToken ct)
    {
        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EnrolmentRejected",
            ActorEmail = displayName.Trim(),
            Summary = $"Rejected device enrolment for {displayName.Trim()}: invalid, expired, revoked, or already-used enrolment token.",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(ct);
    }

    private async Task RecordDeviceAuthFailureAsync(
        DeviceEntity device,
        string reason,
        string remoteIp,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (device.IsApproved && !device.IsRevoked)
        {
            device.FailedAuthCount += 1;
            if (device.FailedAuthCount >= MaxFailedDeviceAuthAttempts)
            {
                device.AuthLockoutEnd = now.Add(DeviceAuthLockoutDuration);
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "DeviceAuthLockedOut",
                    ActorEmail = device.DisplayName,
                    TargetDeviceId = device.Id,
                    Summary = $"Temporarily locked authentication for device {device.DisplayName} after {device.FailedAuthCount} failed attempts from {remoteIp}.",
                    OccurredAt = now
                });
            }
        }

        _db.AuthenticationEvents.Add(new AuthenticationEventEntity
        {
            Id = Guid.NewGuid(),
            SubjectType = "Device",
            SubjectIdentifier = device.Id.ToString(),
            Succeeded = false,
            FailureReason = reason,
            RemoteIp = remoteIp,
            OccurredAt = now
        });
        await _db.SaveChangesAsync(ct);
    }

    private static string BuildLauncherPowerShellScript(string targetDeviceName) => $@"param(
    [switch]$Silent
)
# Runs the bundled asInvoker installer directly; Windows UAC is triggered by the installer itself only when elevation is genuinely required.
$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Bootstrap = Join-Path $ScriptDir 'enrolment-bootstrap.json'
$InstallerExe = Join-Path $ScriptDir 'HostInstaller\RemoteDesktop.Host.Installer.exe'

if (-not (Test-Path $Bootstrap)) {{
    throw ""Missing enrolment-bootstrap.json at $Bootstrap""
}}

if (Test-Path $InstallerExe) {{
    $argsList = @('--bootstrap', $Bootstrap)
    if ($Silent) {{ $argsList += '--silent' }}
    Write-Host ""Launching RemoteDesktop Unattended Host Installer for {targetDeviceName}...""
    & $InstallerExe @argsList
    exit $LASTEXITCODE
}}

Write-Host ""RemoteDesktop.Host.Installer.exe was not bundled in HostInstaller/.""
Write-Host ""Run the built RemoteDesktop.Host.Installer.exe with: --bootstrap `""$Bootstrap`""""
exit 1
";

    private static string BuildInstallerReadme(EnrolmentBootstrapDto bootstrap) =>
$@"RemoteDesktop Unattended Host Package
=====================================
Package ID        : {bootstrap.PackageId}
Intended Device   : {bootstrap.IntendedDeviceName}
Backend URL       : {bootstrap.BackendBaseUrl}
Expires (UTC)     : {bootstrap.ExpiresAt:O}

Usage:
1. Ensure enrolment-bootstrap.json stays in the same directory as RemoteDesktop.Host.Installer.exe (or pass --bootstrap <path>).
2. Run as Windows Administrator:
     RemoteDesktop.Host.Installer.exe --bootstrap enrolment-bootstrap.json
   Or for silent deployment via MDM/Intune/SCCM:
     RemoteDesktop.Host.Installer.exe --bootstrap enrolment-bootstrap.json --silent

Security Notice:
- The single-use enrolment token expires automatically and can only enrol ONE device.
- No administrator password, user JWT, or shared master secret is included in this package.
- Once enrolment finishes, enrolment-bootstrap.json is removed from disk automatically.
";
}
