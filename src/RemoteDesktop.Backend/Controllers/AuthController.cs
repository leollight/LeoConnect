using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Services;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController : ControllerBase
{
    private const int MaxFailedLoginAttempts = 5;
    private const int MinEmergencyPasscodeLength = 16;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);
    private static readonly SemaphoreSlim SetupLock = new(1, 1);
    private static readonly SemaphoreSlim ActivationLock = new(1, 1);
    private static readonly ConcurrentDictionary<string, DateTimeOffset> ResendCooldownTracker = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, DateTimeOffset> ForgotPasswordCooldownTracker = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, DateTimeOffset> EmailChangeCooldownTracker = new(StringComparer.OrdinalIgnoreCase);

    private readonly ApplicationDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITokenService _tokenService;
    private readonly ITotpService _totpService;
    private readonly SecurityOptions _securityOptions;
    private readonly RelayOptions _relayOptions;
    private readonly IEmailSender _emailSender;
    private readonly IHostEnvironment _env;
    private readonly IConfiguration _configuration;
    private readonly ControlPlaneNotifier _notifier;
    private readonly LoadedSigningKey _signingKey;
    private readonly HostCreditService _creditService;

    public AuthController(
        ApplicationDbContext db,
        IPasswordHasher passwordHasher,
        ITokenService tokenService,
        ITotpService totpService,
        SecurityOptions securityOptions,
        RelayOptions relayOptions,
        IEmailSender emailSender,
        IHostEnvironment env,
        IConfiguration configuration,
        ControlPlaneNotifier notifier,
        LoadedSigningKey signingKey,
        HostCreditService creditService)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
        _totpService = totpService;
        _securityOptions = securityOptions;
        _relayOptions = relayOptions;
        _emailSender = emailSender;
        _env = env;
        _configuration = configuration;
        _notifier = notifier;
        _signingKey = signingKey;
        _creditService = creditService;
    }

    private bool IsEmailVerificationEnforced => !_env.IsDevelopment() || _securityOptions.RequireEmailVerification;
    private bool IsTwoFactorEnforcedOnLogin => _securityOptions.EnforceTwoFactorOnLogin;

    private string GetOrganisationName() =>
        _configuration["Branding:OrganisationName"]
        ?? Environment.GetEnvironmentVariable("ORGANISATION_NAME")
        ?? "Leo Connect";

    [HttpGet("status")]
    [AllowAnonymous]
    public async Task<ActionResult<AuthStatusDto>> GetStatus(CancellationToken cancellationToken)
    {
        var envPasscode = Environment.GetEnvironmentVariable("ADMIN_PASSCODE")?.Trim();
        var hasAdmin = await _db.SystemBootstraps.AnyAsync(b => b.Key == "PRIMARY_ADMIN", cancellationToken)
            || await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator && !u.IsDisabled, cancellationToken);
        var envPasscodeBootstrap = !hasAdmin && !string.IsNullOrWhiteSpace(envPasscode) && envPasscode.Length >= MinEmergencyPasscodeLength;
        return Ok(new AuthStatusDto(
            NeedsSetup: !envPasscodeBootstrap && !hasAdmin,
            EnvPasscodeMode: envPasscodeBootstrap,
            EmailVerificationRequired: IsEmailVerificationEnforced,
            EmailDeliveryConfigured: _emailSender.IsConfigured,
            TwoFactorEnforcedOnLogin: IsTwoFactorEnforcedOnLogin));
    }

    [HttpPost("setup")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<LoginResponseDto>> SetupInitialAdmin(
        [FromBody] AdminSetupRequestDto request,
        CancellationToken cancellationToken)
    {
        var envPasscode = Environment.GetEnvironmentVariable("ADMIN_PASSCODE")?.Trim();
        if (!string.IsNullOrWhiteSpace(envPasscode))
            return Conflict(new AuthErrorResponseDto("Administrator passcode bootstrap mode is active; interactive setup is disabled.", "setup_disabled"));

        if (!PasswordPolicyValidator.IsValidEmailFormat(request.Email))
            return BadRequest(new AuthErrorResponseDto("Please enter a valid email address.", "invalid_email"));

        if (!PasswordPolicyValidator.TryValidate(request.Password, out var passwordError))
            return BadRequest(new AuthErrorResponseDto(passwordError, "weak_password"));

        await SetupLock.WaitAsync(cancellationToken);
        try
        {
            var alreadyClaimed = await _db.SystemBootstraps.AnyAsync(b => b.Key == "PRIMARY_ADMIN", cancellationToken)
                || await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator, cancellationToken);
            if (alreadyClaimed)
                return Conflict(new AuthErrorResponseDto("Administrator account has already been configured. Only one Administrator account may exist.", "admin_already_configured"));

            var cleanEmail = request.Email.Trim().ToLowerInvariant();
            if (await _db.Users.AnyAsync(u => u.Email == cleanEmail, cancellationToken))
                return Conflict(new AuthErrorResponseDto("An account with this email already exists.", "email_exists"));

            var now = DateTimeOffset.UtcNow;
            var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var resolvedAdminUsername = cleanEmail.Contains('@') ? cleanEmail[..cleanEmail.IndexOf('@')] : cleanEmail;
            var user = new UserEntity
            {
                Id = Guid.NewGuid(),
                Email = cleanEmail,
                Username = resolvedAdminUsername,
                DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? "Primary Administrator" : request.DisplayName.Trim(),
                PasswordHash = _passwordHasher.HashPassword(request.Password),
                Role = AppRoles.Administrator,
                MfaEnabled = false,
                EmailTwoFactorEnabled = false,
                IsDisabled = false,
                EmailVerified = false,
                EmailVerifiedAt = null,
                ActivatedAt = now,
                HostCreditBalance = 0,
                SecurityStamp = Guid.NewGuid().ToString("N"),
                CreatedAt = now
            };

            var (rawVerifyToken, verifyHash) = _tokenService.IssuePrefixedOpaqueToken("VER");
            var verifyExpiresAt = now.AddMinutes(Math.Clamp(_securityOptions.EmailVerificationTokenLifetimeMinutes, 5, 60 * 72));
            var verifyEntity = new EmailVerificationTokenEntity
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                TokenHash = verifyHash,
                CreatedAt = now,
                ExpiresAt = verifyExpiresAt,
                RequestedFromIp = remoteIp
            };

            string? rawRefresh = null;
            DateTimeOffset? refreshExpiresAt = null;
            RefreshTokenEntity? refreshEntity = null;
            if (!IsEmailVerificationEnforced)
            {
                var issued = _tokenService.IssueRefreshToken();
                rawRefresh = issued.RawToken;
                refreshExpiresAt = issued.ExpiresAt;
                refreshEntity = new RefreshTokenEntity
                {
                    Id = Guid.NewGuid(),
                    UserId = user.Id,
                    TokenHash = issued.TokenHash,
                    CreatedAt = now,
                    ExpiresAt = issued.ExpiresAt,
                    CreatedByIp = remoteIp
                };
            }

            if (_db.Database.IsRelational())
            {
                await using var tx = await _db.Database.BeginTransactionAsync(cancellationToken);
                try
                {
                    if (_db.Database.IsNpgsql())
                    {
                        await _db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(724918201);", cancellationToken);
                    }

                    var raceClaimed = await _db.SystemBootstraps.AnyAsync(b => b.Key == "PRIMARY_ADMIN", cancellationToken)
                        || await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator, cancellationToken);
                    if (raceClaimed)
                    {
                        await tx.RollbackAsync(cancellationToken);
                        return Conflict(new AuthErrorResponseDto("Administrator account has already been claimed concurrently.", "admin_already_configured"));
                    }

                    _db.SystemBootstraps.Add(new SystemBootstrapEntity
                    {
                        Key = "PRIMARY_ADMIN",
                        ClaimedByUserId = user.Id,
                        ClaimedByEmail = user.Email,
                        ClaimedAt = now
                    });
                    _db.Users.Add(user);
                    _db.EmailVerificationTokens.Add(verifyEntity);
                    if (refreshEntity is not null)
                        _db.RefreshTokens.Add(refreshEntity);
                    _db.AuditEvents.Add(new AuditEventEntity
                    {
                        Id = Guid.NewGuid(),
                        EventType = "AdminClaimed",
                        ActorUserId = user.Id,
                        ActorEmail = user.Email,
                        Summary = "Primary administrator account created during first-run setup (email verification pending).",
                        OccurredAt = now
                    });
                    await _db.SaveChangesAsync(cancellationToken);
                    await tx.CommitAsync(cancellationToken);
                }
                catch (DbUpdateException)
                {
                    await tx.RollbackAsync(cancellationToken);
                    return Conflict(new AuthErrorResponseDto("Administrator account has already been claimed concurrently.", "admin_already_configured"));
                }
            }
            else
            {
                _db.SystemBootstraps.Add(new SystemBootstrapEntity
                {
                    Key = "PRIMARY_ADMIN",
                    ClaimedByUserId = user.Id,
                    ClaimedByEmail = user.Email,
                    ClaimedAt = now
                });
                _db.Users.Add(user);
                _db.EmailVerificationTokens.Add(verifyEntity);
                if (refreshEntity is not null)
                    _db.RefreshTokens.Add(refreshEntity);
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "AdminClaimed",
                    ActorUserId = user.Id,
                    ActorEmail = user.Email,
                    Summary = "Primary administrator account created during first-run setup (email verification pending).",
                    OccurredAt = now
                });
                try
                {
                    await _db.SaveChangesAsync(cancellationToken);
                }
                catch (DbUpdateException)
                {
                    return Conflict(new AuthErrorResponseDto("Administrator account has already been claimed concurrently.", "admin_already_configured"));
                }
            }

            var emailSent = await TrySendVerificationEmailAsync(user, rawVerifyToken, verifyExpiresAt, cancellationToken);

            if (IsEmailVerificationEnforced)
            {
                var msg = emailSent
                    ? "Administrator account created. Please check your email and click the verification link before signing in."
                    : "Administrator account created. Email verification is required before signing in (SMTP delivery is not yet configured on this server).";
                return Created(string.Empty, new LoginResponseDto(
                    user.Id,
                    user.Email,
                    user.DisplayName,
                    user.Role,
                    AccessToken: string.Empty,
                    ExpiresAt: now,
                    RefreshToken: null,
                    RefreshTokenExpiresAt: null,
                    MfaEnabled: user.MfaEnabled,
                    EmailVerified: false,
                    EmailVerificationRequired: true,
                    Message: msg,
                    Username: user.Username,
                    ActivatedAt: user.ActivatedAt ?? user.CreatedAt,
                    HostCreditBalance: user.HostCreditBalance,
                    EmailTwoFactorEnabled: user.EmailTwoFactorEnabled));
            }

            var (token, expiresAt, _) = _tokenService.IssueUserToken(user.Id, user.Email, user.Role, user.SecurityStamp);
            return Created(string.Empty, new LoginResponseDto(
                user.Id,
                user.Email,
                user.DisplayName,
                user.Role,
                token,
                expiresAt,
                rawRefresh,
                refreshExpiresAt,
                user.MfaEnabled,
                EmailVerified: user.EmailVerified,
                EmailVerificationRequired: false,
                Username: user.Username,
                ActivatedAt: user.ActivatedAt ?? user.CreatedAt,
                HostCreditBalance: user.HostCreditBalance,
                EmailTwoFactorEnabled: user.EmailTwoFactorEnabled));
        }
        finally
        {
            SetupLock.Release();
        }
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<LoginResponseDto>> Login(
        [FromBody] LoginRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Password))
            return BadRequest(new AuthErrorResponseDto("Please enter your email address and password.", "missing_credentials"));

        if (!PasswordPolicyValidator.IsValidEmailFormat(request.Email))
            return BadRequest(new AuthErrorResponseDto("Please enter a valid email address.", "invalid_email"));

        var cleanEmail = request.Email.Trim().ToLowerInvariant();
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;

        var user = await _db.Users
            .Include(u => u.Mfa)
            .FirstOrDefaultAsync(u => u.Email == cleanEmail, cancellationToken);

        if (user is not null && user.LockoutEnd is DateTimeOffset lockoutEnd && lockoutEnd > now)
        {
            _db.AuthenticationEvents.Add(new AuthenticationEventEntity
            {
                Id = Guid.NewGuid(),
                SubjectType = "User",
                SubjectIdentifier = cleanEmail,
                Succeeded = false,
                FailureReason = $"Account temporarily locked until {lockoutEnd:O}.",
                RemoteIp = remoteIp,
                OccurredAt = now
            });
            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "AuthLockoutRejected",
                ActorUserId = user.Id,
                ActorEmail = cleanEmail,
                Summary = $"Rejected sign-in for locked-out account {cleanEmail} from {remoteIp}.",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);
            return StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto(
                "This account is temporarily locked due to too many failed sign-in attempts. Wait a few minutes or reset your password.",
                "account_locked"));
        }

        // Check controlled emergency/bootstrap ADMIN_PASSCODE path only if valid, non-expired, and explicitly allowed.
        var emergencyResult = await TryEvaluateEmergencyPasscodeLoginAsync(request, user, cleanEmail, remoteIp, now, cancellationToken);
        if (emergencyResult.Handled)
            return emergencyResult.Response!;

        if (user is null)
        {
            await RecordFailedUserAttemptAsync(null, cleanEmail, remoteIp, "Unknown account.", now, cancellationToken);
            return Unauthorized(new AuthErrorResponseDto(
                "We couldn't sign you in with those details. Check your email address and password, or use Forgot password.",
                "invalid_credentials"));
        }

        if (!_passwordHasher.VerifyPassword(request.Password, user.PasswordHash))
        {
            await RecordFailedUserAttemptAsync(user, cleanEmail, remoteIp, "Invalid password.", now, cancellationToken);
            return Unauthorized(new AuthErrorResponseDto(
                "We couldn't sign you in with those details. Check your email address and password, or use Forgot password.",
                "invalid_credentials"));
        }

        if (user.IsDisabled)
        {
            await RecordFailedUserAttemptAsync(user, cleanEmail, remoteIp, "Account is disabled.", now, cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto(
                "This account has been disabled. Contact your Administrator for assistance.",
                "account_disabled"));
        }

        if (IsEmailVerificationEnforced && !user.EmailVerified)
        {
            _db.AuthenticationEvents.Add(new AuthenticationEventEntity
            {
                Id = Guid.NewGuid(),
                SubjectType = "User",
                SubjectIdentifier = cleanEmail,
                Succeeded = false,
                FailureReason = "Email address is not verified.",
                RemoteIp = remoteIp,
                OccurredAt = now
            });
            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "AuthBlockedUnverifiedEmail",
                ActorUserId = user.Id,
                ActorEmail = cleanEmail,
                Summary = $"Blocked sign-in for unverified account {cleanEmail} from {remoteIp}.",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);
            return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto(
                "Please verify your email address before signing in. Check your inbox for the verification link or click Resend Verification Email.",
                "email_not_verified",
                CanResendVerification: true,
                Email: user.Email));
        }

        if (IsTwoFactorEnforcedOnLogin && user.MfaEnabled && user.Mfa is { IsVerified: true })
        {
            var mfaPassed = await VerifyUserMfaOrRecoveryCodeAsync(user, request.MfaCode, request.RecoveryCode, now, cancellationToken);
            if (!mfaPassed)
            {
                await RecordFailedUserAttemptAsync(user, cleanEmail, remoteIp, "Missing or invalid TOTP MFA or recovery code.", now, cancellationToken);
                return Unauthorized(new { error = "Valid 6-digit MFA code or unused recovery code is required.", code = "mfa_required", mfaRequired = true });
            }
        }

        if (user.EmailTwoFactorEnabled)
        {
            var email2Fa = await EvaluateEmailTwoFactorOnLoginAsync(user, request, remoteIp, now, cancellationToken);
            if (!email2Fa.Passed)
                return email2Fa.FailureResponse!;
        }

        if (!string.IsNullOrWhiteSpace(request.ExpectedRole))
        {
            var expected = request.ExpectedRole.Trim();
            if (!AppRoles.IsValidUserAccountRole(expected))
            {
                return BadRequest(new AuthErrorResponseDto(
                    "Invalid sign-in portal role requested.",
                    "invalid_portal_role"));
            }

            if (!string.Equals(user.Role, expected, StringComparison.OrdinalIgnoreCase))
            {
                _db.AuthenticationEvents.Add(new AuthenticationEventEntity
                {
                    Id = Guid.NewGuid(),
                    SubjectType = "User",
                    SubjectIdentifier = cleanEmail,
                    Succeeded = false,
                    FailureReason = $"Portal role mismatch (attempted '{expected}' portal with '{user.Role}' account).",
                    RemoteIp = remoteIp,
                    OccurredAt = now
                });
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "AuthPortalRoleMismatch",
                    ActorUserId = user.Id,
                    ActorEmail = cleanEmail,
                    Summary = $"Blocked sign-in for '{cleanEmail}' ({user.Role}) on '{expected}' portal from {remoteIp}.",
                    OccurredAt = now
                });
                await _db.SaveChangesAsync(cancellationToken);

                var wrongPortalMessage = AppRoles.IsAdministrator(expected)
                    ? "This account is not authorised for the Administrator portal. Please sign in through the Controller portal."
                    : "This is an Administrator account. Please sign in through the Administrator portal.";
                return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto(wrongPortalMessage, "wrong_portal_role"));
            }
        }

        return await IssueSuccessfulLoginResponseAsync(user, remoteIp, now, isEmergencyPasscode: false, cancellationToken);
    }

    [HttpPost("verify-email")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<VerifyEmailResponseDto>> VerifyEmail(
        [FromBody] VerifyEmailRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.Token) || request.Token.Trim().StartsWith("EMC.", StringComparison.Ordinal))
            return BadRequest(new VerifyEmailResponseDto(false, "invalid", "Verification token is required."));

        var tokenHash = _tokenService.HashOpaqueToken(request.Token);
        var record = await _db.EmailVerificationTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);

        if (record is null)
            return BadRequest(new VerifyEmailResponseDto(false, "invalid", "This verification link is invalid. Request a new verification email from RemoteDesktop."));

        if (record.ConsumedAt is not null)
        {
            var usedMsg = record.User.EmailVerified
                ? "This verification link has already been used and your email is verified. You can sign in now."
                : "This verification link has already been used.";
            return Conflict(new VerifyEmailResponseDto(false, "already_used", usedMsg, record.User.Email));
        }

        var now = DateTimeOffset.UtcNow;
        if (record.InvalidatedAt is not null || record.ExpiresAt <= now)
            return StatusCode(StatusCodes.Status410Gone, new VerifyEmailResponseDto(false, "expired", "This verification link has expired. Request a new verification email from RemoteDesktop.", record.User.Email));

        record.ConsumedAt = now;
        record.User.EmailVerified = true;
        record.User.EmailVerifiedAt ??= now;

        var otherTokens = await _db.EmailVerificationTokens
            .Where(t => t.UserId == record.UserId && t.Id != record.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var other in otherTokens)
            other.InvalidatedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EmailVerified",
            ActorUserId = record.UserId,
            ActorEmail = record.User.Email,
            Summary = $"User '{record.User.Email}' verified email address.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(new VerifyEmailResponseDto(true, "verified", "Your email address has been verified. You can now sign in to RemoteDesktop.", record.User.Email));
    }

    [HttpPost("resend-verification")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<AuthActionMessageDto>> ResendVerificationEmail(
        [FromBody] ResendVerificationRequestDto request,
        CancellationToken cancellationToken)
    {
        if (!PasswordPolicyValidator.IsValidEmailFormat(request.Email))
            return BadRequest(new AuthErrorResponseDto("Please enter a valid email address.", "invalid_email"));

        var cleanEmail = request.Email.Trim().ToLowerInvariant();
        var now = DateTimeOffset.UtcNow;
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var cooldown = TimeSpan.FromSeconds(Math.Clamp(_securityOptions.EmailResendCooldownSeconds, 0, 3600));

        if (cooldown > TimeSpan.Zero && !TryAcquireCooldown(ResendCooldownTracker, $"{remoteIp}:{cleanEmail}", now, cooldown))
        {
            return StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto(
                "Please wait a moment before requesting another verification email.",
                "rate_limited"));
        }

        const string genericMessage = "If an unverified account exists for that email address, a new verification email has been sent.";
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == cleanEmail, cancellationToken);
        if (user is null || user.IsDisabled || user.EmailVerified)
            return Ok(new AuthActionMessageDto(true, genericMessage, "verification_resend_accepted"));

        var openTokens = await _db.EmailVerificationTokens
            .Where(t => t.UserId == user.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var open in openTokens)
            open.InvalidatedAt = now;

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
            EventType = "EmailVerificationResent",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"Issued fresh single-use email verification token for '{user.Email}' from {remoteIp}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        await TrySendVerificationEmailAsync(user, rawVerifyToken, verifyExpiresAt, cancellationToken);
        return Ok(new AuthActionMessageDto(true, genericMessage, "verification_resend_accepted"));
    }

    [HttpPost("forgot-password")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<AuthActionMessageDto>> ForgotPassword(
        [FromBody] ForgotPasswordRequestDto request,
        CancellationToken cancellationToken)
    {
        if (!PasswordPolicyValidator.IsValidEmailFormat(request.Email))
            return BadRequest(new AuthErrorResponseDto("Please enter a valid email address.", "invalid_email"));

        var cleanEmail = request.Email.Trim().ToLowerInvariant();
        var now = DateTimeOffset.UtcNow;
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var cooldown = TimeSpan.FromSeconds(Math.Clamp(_securityOptions.ForgotPasswordCooldownSeconds, 0, 3600));

        if (cooldown > TimeSpan.Zero && !TryAcquireCooldown(ForgotPasswordCooldownTracker, $"{remoteIp}:{cleanEmail}", now, cooldown))
        {
            return StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto(
                "Please wait a moment before requesting another password reset email.",
                "rate_limited"));
        }

        const string genericMessage = "If an account exists for that email address, we have sent instructions to your inbox.";
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == cleanEmail, cancellationToken);
        if (user is null || user.IsDisabled)
            return Ok(new AuthActionMessageDto(true, genericMessage, "forgot_password_accepted"));

        // Never bypass email verification via Forgot Password: guide unverified accounts to verify their email first.
        if (IsEmailVerificationEnforced && !user.EmailVerified)
        {
            var oldVerifyTokens = await _db.EmailVerificationTokens
                .Where(t => t.UserId == user.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
                .ToListAsync(cancellationToken);
            foreach (var old in oldVerifyTokens)
                old.InvalidatedAt = now;

            var (rawVerify, verifyHash) = _tokenService.IssuePrefixedOpaqueToken("VER");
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
            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "PasswordResetDeferredUnverified",
                ActorUserId = user.Id,
                ActorEmail = user.Email,
                Summary = $"Password reset requested for unverified account '{user.Email}' from {remoteIp}; sent email verification reminder instead.",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);

            var trustedBase = await AccountEmailComposer.ResolveTrustedPublicBaseUrlAsync(_db, _relayOptions, Request, _env.IsDevelopment(), cancellationToken);
            if (!string.IsNullOrWhiteSpace(trustedBase))
            {
                var reminder = AccountEmailComposer.BuildUnverifiedResetReminderMessage(
                    user.Email, user.DisplayName, trustedBase, rawVerify, verifyExpiresAt, GetOrganisationName());
                await _emailSender.SendAsync(reminder, cancellationToken);
            }

            return Ok(new AuthActionMessageDto(true, genericMessage, "forgot_password_accepted"));
        }

        var oldResetTokens = await _db.PasswordResetTokens
            .Where(t => t.UserId == user.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var old in oldResetTokens)
            old.InvalidatedAt = now;

        var (rawResetToken, resetHash) = _tokenService.IssuePrefixedOpaqueToken("RST");
        var resetExpiresAt = now.AddMinutes(Math.Clamp(_securityOptions.PasswordResetTokenLifetimeMinutes, 5, 240));
        _db.PasswordResetTokens.Add(new PasswordResetTokenEntity
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = resetHash,
            CreatedAt = now,
            ExpiresAt = resetExpiresAt,
            RequestedFromIp = remoteIp
        });
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "PasswordResetRequested",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"Password reset link requested for '{user.Email}' from {remoteIp} (expires {resetExpiresAt:O}).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        var baseUrl = await AccountEmailComposer.ResolveTrustedPublicBaseUrlAsync(_db, _relayOptions, Request, _env.IsDevelopment(), cancellationToken);
        if (!string.IsNullOrWhiteSpace(baseUrl))
        {
            var resetEmail = AccountEmailComposer.BuildPasswordResetMessage(
                user.Email, user.DisplayName, baseUrl, rawResetToken, resetExpiresAt, GetOrganisationName());
            await _emailSender.SendAsync(resetEmail, cancellationToken);
        }

        return Ok(new AuthActionMessageDto(true, genericMessage, "forgot_password_accepted"));
    }

    [HttpPost("reset-password")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<AuthActionMessageDto>> ResetPassword(
        [FromBody] ResetPasswordRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.Token))
            return BadRequest(new AuthErrorResponseDto("Password reset token is required.", "reset_token_invalid"));

        if (!PasswordPolicyValidator.TryValidate(request.NewPassword, out var policyError))
            return BadRequest(new AuthErrorResponseDto(policyError, "weak_password"));

        if (request.ConfirmPassword is not null && !string.Equals(request.NewPassword, request.ConfirmPassword, StringComparison.Ordinal))
            return BadRequest(new AuthErrorResponseDto("Passwords do not match.", "password_mismatch"));

        var tokenHash = _tokenService.HashOpaqueToken(request.Token);
        var record = await _db.PasswordResetTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);

        if (record is null)
            return BadRequest(new AuthErrorResponseDto("This password reset link is invalid. Request a new link from Forgot password.", "reset_token_invalid"));

        if (record.ConsumedAt is not null)
            return Conflict(new AuthErrorResponseDto("This password reset link has already been used. Request a new link if you need to change your password again.", "reset_token_used"));

        var now = DateTimeOffset.UtcNow;
        if (record.InvalidatedAt is not null || record.ExpiresAt <= now)
            return StatusCode(StatusCodes.Status410Gone, new AuthErrorResponseDto("This password reset link has expired. Request a new link from Forgot password.", "reset_token_expired"));

        if (record.User.IsDisabled)
            return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto("This account has been disabled. Contact your Administrator for assistance.", "account_disabled"));

        if (IsEmailVerificationEnforced && !record.User.EmailVerified)
            return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto("Please verify your email address before resetting your password.", "email_not_verified", CanResendVerification: true, Email: record.User.Email));

        record.ConsumedAt = now;
        record.User.PasswordHash = _passwordHasher.HashPassword(request.NewPassword);
        record.User.LockoutEnd = null;
        record.User.FailedLoginCount = 0;
        record.User.SecurityStamp = Guid.NewGuid().ToString("N");

        var activeRefreshTokens = await _db.RefreshTokens
            .Where(t => t.UserId == record.UserId && t.RevokedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var rt in activeRefreshTokens)
            rt.RevokedAt = now;

        var otherOpenResets = await _db.PasswordResetTokens
            .Where(t => t.UserId == record.UserId && t.Id != record.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var other in otherOpenResets)
            other.InvalidatedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "PasswordResetCompleted",
            ActorUserId = record.UserId,
            ActorEmail = record.User.Email,
            Summary = $"Completed password reset for '{record.User.Email}'; rotated session security stamp and revoked {activeRefreshTokens.Count} active refresh token(s).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(new AuthActionMessageDto(
            true,
            "Your password has been updated and all existing sessions have been signed out. You can now sign in with your new password.",
            "password_reset_completed"));
    }

    [HttpPost("activate-controller")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<LoginResponseDto>> ActivateControllerAccount(
        [FromBody] ActivateControllerAccountRequestDto request,
        CancellationToken cancellationToken)
    {
        if (Request.Query.ContainsKey("activationKey") || Request.Query.ContainsKey("key"))
        {
            return BadRequest(new AuthErrorResponseDto("Activation keys must be submitted in the request body and never in URL query parameters.", "invalid_request"));
        }

        if (!string.IsNullOrWhiteSpace(request.RequestedRole))
        {
            if (AppRoles.IsAdminEscalationAttempt(request.RequestedRole))
                return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto("Activation keys cannot grant Administrator privileges.", "admin_escalation_denied"));
            if (!AppRoles.IsController(request.RequestedRole))
                return BadRequest(new AuthErrorResponseDto("Controller activation may only provision the 'Controller' role.", "invalid_role"));
        }

        if (string.IsNullOrWhiteSpace(request.ActivationKey)
            || !PasswordPolicyValidator.IsValidEmailFormat(request.Email)
            || string.IsNullOrWhiteSpace(request.DisplayName)
            || !PasswordPolicyValidator.TryValidate(request.Password, out var passErr))
        {
            var errMsg = !PasswordPolicyValidator.TryValidate(request.Password, out passErr)
                ? passErr
                : "Valid activation key, email address, display name, and password are required.";
            return BadRequest(new AuthErrorResponseDto(errMsg, "invalid_request"));
        }

        var cleanEmail = request.Email.Trim().ToLowerInvariant();
        var cleanDisplayName = request.DisplayName.Trim();
        if (cleanDisplayName.Length > 128)
            cleanDisplayName = cleanDisplayName[..128];

        var suppliedHash = _tokenService.HashOpaqueToken(request.ActivationKey.Trim());
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;

        UserEntity createdUser;
        ControllerActivationKeyEntity redeemedKey;
        var (rawVerifyToken, verifyHash) = _tokenService.IssuePrefixedOpaqueToken("VER");
        var verifyExpiresAt = now.AddMinutes(Math.Clamp(_securityOptions.EmailVerificationTokenLifetimeMinutes, 5, 60 * 72));

        await ActivationLock.WaitAsync(cancellationToken);
        try
        {
            var keyEntity = await _db.ControllerActivationKeys
                .FirstOrDefaultAsync(k => k.KeyHash == suppliedHash, cancellationToken);

            if (keyEntity is null
                || !CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(suppliedHash),
                    Encoding.UTF8.GetBytes(keyEntity.KeyHash)))
            {
                return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto("Activation key is invalid.", "activation_key_invalid"));
            }

            if (keyEntity.RevokedAt is not null)
                return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto("Activation key has been revoked.", "activation_key_revoked"));

            if (keyEntity.ExpiresAt <= now)
                return StatusCode(StatusCodes.Status410Gone, new AuthErrorResponseDto("Activation key has expired.", "activation_key_expired"));

            if (keyEntity.UsedCount >= keyEntity.MaxUses)
                return Conflict(new AuthErrorResponseDto("Activation key usage limit has already been reached.", "activation_key_exhausted"));

            if (!string.IsNullOrWhiteSpace(keyEntity.AssignedEmail)
                && !string.Equals(keyEntity.AssignedEmail, cleanEmail, StringComparison.OrdinalIgnoreCase))
            {
                return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto("This activation key is bound to a different email address.", "activation_key_email_mismatch"));
            }

            if (!string.Equals(keyEntity.TargetRole, AppRoles.Controller, StringComparison.Ordinal))
            {
                return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto("Activation keys may only provision Controller accounts and can never grant Administrator privileges.", "admin_escalation_denied"));
            }

            if (await _db.Users.AnyAsync(u => u.Email == cleanEmail, cancellationToken))
            {
                return Conflict(new AuthErrorResponseDto("An account with this email already exists.", "email_exists"));
            }

            if (_db.Database.IsRelational())
            {
                var updated = await _db.ControllerActivationKeys
                    .Where(k => k.Id == keyEntity.Id && k.RevokedAt == null && k.ExpiresAt > now && k.UsedCount < k.MaxUses)
                    .ExecuteUpdateAsync(s => s
                        .SetProperty(k => k.UsedCount, k => k.UsedCount + 1)
                        .SetProperty(k => k.LastUsedAt, now),
                        cancellationToken);
                if (updated != 1)
                    return Conflict(new AuthErrorResponseDto("Activation key is no longer available for redemption.", "activation_key_exhausted"));
            }
            else
            {
                keyEntity.UsedCount += 1;
                keyEntity.LastUsedAt = now;
            }

            redeemedKey = keyEntity;
            var resolvedUsername = !string.IsNullOrWhiteSpace(request.Username)
                ? request.Username.Trim()
                : (cleanEmail.Contains('@') ? cleanEmail[..cleanEmail.IndexOf('@')] : cleanEmail);
            if (resolvedUsername.Length > 64)
                resolvedUsername = resolvedUsername[..64];

            createdUser = new UserEntity
            {
                Id = Guid.NewGuid(),
                Email = cleanEmail,
                Username = resolvedUsername,
                DisplayName = cleanDisplayName,
                PasswordHash = _passwordHasher.HashPassword(request.Password),
                Role = AppRoles.Controller,
                MaxHostQuota = keyEntity.MaxHostQuota,
                HostCreditBalance = 0,
                ActivatedViaKeyId = keyEntity.Id,
                ActivatedAt = now,
                MfaEnabled = false,
                EmailTwoFactorEnabled = false,
                IsDisabled = false,
                EmailVerified = false,
                EmailVerifiedAt = null,
                SecurityStamp = Guid.NewGuid().ToString("N"),
                CreatedAt = now
            };

            _db.Users.Add(createdUser);
            _creditService.PrepareInitialAllocation(
                createdUser,
                keyEntity.InitialHostCredits,
                $"Initial Host credits allocated via activation key {redeemedKey.KeyPreview}.",
                redeemedKey.IssuedByEmail,
                redeemedKey.IssuedByUserId == Guid.Empty ? null : redeemedKey.IssuedByUserId,
                now);
            _db.EmailVerificationTokens.Add(new EmailVerificationTokenEntity
            {
                Id = Guid.NewGuid(),
                UserId = createdUser.Id,
                TokenHash = verifyHash,
                CreatedAt = now,
                ExpiresAt = verifyExpiresAt,
                RequestedFromIp = remoteIp
            });
            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "ControllerAccountActivated",
                ActorUserId = createdUser.Id,
                ActorEmail = createdUser.Email,
                Summary = $"Activated {createdUser.Role} Controller account {createdUser.Email} (Username={createdUser.Username}) using key {redeemedKey.KeyPreview} (Quota={createdUser.MaxHostQuota}, InitialCredits={createdUser.HostCreditBalance}, EmailVerified=false).",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            ActivationLock.Release();
        }

        var emailSent = await TrySendVerificationEmailAsync(createdUser, rawVerifyToken, verifyExpiresAt, cancellationToken);

        if (IsEmailVerificationEnforced)
        {
            var msg = emailSent
                ? "Controller account created. Check your email and verify your address before signing in."
                : "Controller account created. Email verification is required before signing in.";
            return Created(string.Empty, new LoginResponseDto(
                createdUser.Id,
                createdUser.Email,
                createdUser.DisplayName,
                createdUser.Role,
                AccessToken: string.Empty,
                ExpiresAt: now,
                RefreshToken: null,
                RefreshTokenExpiresAt: null,
                MfaEnabled: createdUser.MfaEnabled,
                EmailVerified: false,
                EmailVerificationRequired: true,
                Message: msg,
                Username: createdUser.Username,
                ActivatedAt: createdUser.ActivatedAt,
                HostCreditBalance: createdUser.HostCreditBalance,
                EmailTwoFactorEnabled: createdUser.EmailTwoFactorEnabled));
        }

        var (rawRefresh, refreshHash, refreshExpiresAt) = _tokenService.IssueRefreshToken();
        _db.RefreshTokens.Add(new RefreshTokenEntity
        {
            Id = Guid.NewGuid(),
            UserId = createdUser.Id,
            TokenHash = refreshHash,
            CreatedAt = now,
            ExpiresAt = refreshExpiresAt,
            CreatedByIp = remoteIp
        });
        await _db.SaveChangesAsync(cancellationToken);

        var (token, expiresAt, _) = _tokenService.IssueUserToken(createdUser.Id, createdUser.Email, createdUser.Role, createdUser.SecurityStamp);
        return Created(string.Empty, new LoginResponseDto(
            createdUser.Id,
            createdUser.Email,
            createdUser.DisplayName,
            createdUser.Role,
            token,
            expiresAt,
            rawRefresh,
            refreshExpiresAt,
            createdUser.MfaEnabled,
            EmailVerified: createdUser.EmailVerified,
            EmailVerificationRequired: false,
            Username: createdUser.Username,
            ActivatedAt: createdUser.ActivatedAt ?? createdUser.CreatedAt,
            HostCreditBalance: createdUser.HostCreditBalance,
            EmailTwoFactorEnabled: createdUser.EmailTwoFactorEnabled));
    }

    [HttpPost("mfa/enrol")]
    [Authorize(Policy = "UserAuthenticated")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<MfaEnrolResponseDto>> EnrolMfa(CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.Include(u => u.Mfa).FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || user.IsDisabled)
            return Unauthorized();

        if (user.MfaEnabled && user.Mfa is { IsVerified: true })
        {
            return Conflict(new { error = "MFA is already enabled. Disable MFA with your password before re-enrolling." });
        }

        var secret = _totpService.GenerateBase32Secret();
        var protectedSecret = _totpService.ProtectSecret(secret);
        var now = DateTimeOffset.UtcNow;

        if (user.Mfa is null)
        {
            user.Mfa = new UserMfaEntity
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                ProtectedTotpSecret = protectedSecret,
                IsVerified = false,
                ConfiguredAt = now
            };
            _db.UserMfa.Add(user.Mfa);
        }
        else
        {
            user.Mfa.ProtectedTotpSecret = protectedSecret;
            user.Mfa.IsVerified = false;
            user.Mfa.ConfiguredAt = now;
            user.MfaEnabled = false;
        }

        await _db.SaveChangesAsync(cancellationToken);
        var uri = _totpService.BuildOtpAuthUri(GetOrganisationName(), user.Email, secret);
        return Ok(new MfaEnrolResponseDto(secret, uri));
    }

    [HttpPost("mfa/verify")]
    [Authorize(Policy = "UserAuthenticated")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<MfaVerifyResponseDto>> VerifyMfa([FromBody] MfaVerifyRequestDto request, CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.Include(u => u.Mfa).FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user?.Mfa is null)
            return BadRequest(new { error = "MFA enrolment has not been initiated." });

        var secret = _totpService.UnprotectSecret(user.Mfa.ProtectedTotpSecret);
        if (!_totpService.VerifyCode(secret, request.Code))
            return BadRequest(new { error = "Invalid TOTP verification code." });

        var now = DateTimeOffset.UtcNow;
        user.Mfa.IsVerified = true;
        user.MfaEnabled = true;

        var existingCodes = await _db.UserMfaRecoveryCodes.Where(c => c.UserId == user.Id).ToListAsync(cancellationToken);
        if (existingCodes.Count > 0)
            _db.UserMfaRecoveryCodes.RemoveRange(existingCodes);

        var rawCodes = _totpService.GenerateRecoveryCodes(8);
        foreach (var raw in rawCodes)
        {
            _db.UserMfaRecoveryCodes.Add(new UserMfaRecoveryCodeEntity
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                CodeHash = _totpService.HashRecoveryCode(raw),
                CreatedAt = now
            });
        }

        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "MfaEnabled",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"User {user.Email} verified and enabled TOTP MFA with 8 single-use recovery codes.",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(cancellationToken);
        return Ok(new MfaVerifyResponseDto(true, rawCodes));
    }

    [HttpPost("mfa/recovery-codes/regenerate")]
    [Authorize(Policy = "UserAuthenticated")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<MfaVerifyResponseDto>> RegenerateRecoveryCodes(
        [FromBody] MfaRecoveryRegenerateRequestDto request,
        CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.Include(u => u.Mfa).FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || !user.MfaEnabled || user.Mfa is not { IsVerified: true })
            return BadRequest(new { error = "MFA must be enabled before regenerating recovery codes." });

        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;

        if (!_passwordHasher.VerifyPassword(request.Password, user.PasswordHash))
        {
            await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid password during recovery code regeneration.", now, cancellationToken);
            return Unauthorized(new AuthErrorResponseDto("Incorrect password. Please try again.", "incorrect_password"));
        }

        var secret = _totpService.UnprotectSecret(user.Mfa.ProtectedTotpSecret);
        if (!_totpService.VerifyCode(secret, request.Code, now))
        {
            await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid TOTP code during recovery code regeneration.", now, cancellationToken);
            return Unauthorized(new { error = "Valid TOTP MFA code is required." });
        }
        var oldCodes = await _db.UserMfaRecoveryCodes.Where(c => c.UserId == user.Id).ToListAsync(cancellationToken);
        if (oldCodes.Count > 0)
            _db.UserMfaRecoveryCodes.RemoveRange(oldCodes);

        var newCodes = _totpService.GenerateRecoveryCodes(8);
        foreach (var raw in newCodes)
        {
            _db.UserMfaRecoveryCodes.Add(new UserMfaRecoveryCodeEntity
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                CodeHash = _totpService.HashRecoveryCode(raw),
                CreatedAt = now
            });
        }

        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "MfaRecoveryCodesRegenerated",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"User {user.Email} regenerated single-use MFA recovery codes.",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(cancellationToken);
        return Ok(new MfaVerifyResponseDto(true, newCodes));
    }

    [HttpPost("mfa/disable")]
    [Authorize(Policy = "UserAuthenticated")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<IActionResult> DisableMfa([FromBody] MfaDisableRequestDto request, CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.Include(u => u.Mfa).FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;
        if (user is null || !_passwordHasher.VerifyPassword(request.Password, user.PasswordHash))
        {
            await RecordFailedUserAttemptAsync(user, user?.Email ?? "unknown", remoteIp, "Invalid password when disabling MFA.", now, cancellationToken);
            return Unauthorized(new AuthErrorResponseDto("Incorrect password. Please try again.", "incorrect_password"));
        }

        if (IsTwoFactorEnforcedOnLogin && user.MfaEnabled && user.Mfa is { IsVerified: true })
        {
            var mfaPassed = await VerifyUserMfaOrRecoveryCodeAsync(user, request.Code, request.RecoveryCode, now, cancellationToken);
            if (!mfaPassed)
            {
                await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid TOTP or recovery code when disabling MFA.", now, cancellationToken);
                return Unauthorized(new { error = "Valid TOTP MFA code or unused recovery code is required to disable MFA." });
            }
        }

        if (user.Mfa is not null)
        {
            _db.UserMfa.Remove(user.Mfa);
        }

        var existingCodes = await _db.UserMfaRecoveryCodes.Where(c => c.UserId == user.Id).ToListAsync(cancellationToken);
        if (existingCodes.Count > 0)
            _db.UserMfaRecoveryCodes.RemoveRange(existingCodes);

        user.MfaEnabled = false;
        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "MfaDisabled",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"User {user.Email} disabled TOTP MFA.",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(cancellationToken);
        return Ok(new { mfaEnabled = false });
    }

    [HttpPost("reauthenticate")]
    [Authorize(Policy = "UserAuthenticated")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<ReauthenticateResponseDto>> Reauthenticate(
        [FromBody] ReauthenticateRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(request.Password))
            return BadRequest(new AuthErrorResponseDto("Please enter your password to continue.", "missing_password"));

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.Include(u => u.Mfa).FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || user.IsDisabled)
            return Unauthorized(new AuthErrorResponseDto("Your session is no longer valid. Please sign in again.", "session_expired"));

        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;

        if (!_passwordHasher.VerifyPassword(request.Password, user.PasswordHash))
        {
            await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid password during step-up reauthentication.", now, cancellationToken);
            return Unauthorized(new AuthErrorResponseDto("Incorrect password. Please try again.", "incorrect_password"));
        }

        if (IsTwoFactorEnforcedOnLogin && user.MfaEnabled && user.Mfa is { IsVerified: true })
        {
            var mfaPassed = await VerifyUserMfaOrRecoveryCodeAsync(user, request.MfaCode, request.RecoveryCode, now, cancellationToken);
            if (!mfaPassed)
            {
                await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Missing or invalid MFA/recovery code during step-up reauthentication.", now, cancellationToken);
                return Unauthorized(new { error = "Valid 6-digit MFA code or unused recovery code is required.", code = "mfa_required", mfaRequired = true });
            }
        }

        var validUntil = now.AddMinutes(5);
        var stepUpToken = $"STP-{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}";
        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "StepUpReauthSucceeded",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"Completed step-up reauthentication for {user.Email} from {remoteIp} (valid until {validUntil:O}).",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(cancellationToken);

        return Ok(new ReauthenticateResponseDto(true, validUntil, stepUpToken));
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<LoginResponseDto>> RefreshToken(
        [FromBody] RefreshTokenRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.RefreshToken))
            return BadRequest(new AuthErrorResponseDto("Refresh token is required.", "missing_refresh_token"));

        var now = DateTimeOffset.UtcNow;
        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var tokenHash = _tokenService.HashOpaqueToken(request.RefreshToken);

        var existing = await _db.RefreshTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);

        if (existing is null)
            return Unauthorized(new AuthErrorResponseDto("Your session has expired. Please sign in again.", "session_expired"));

        if (existing.RevokedAt is not null)
        {
            var activeTokens = await _db.RefreshTokens
                .Where(t => t.UserId == existing.UserId && t.RevokedAt == null)
                .ToListAsync(cancellationToken);
            foreach (var t in activeTokens)
                t.RevokedAt = now;

            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "RefreshTokenReuseDetected",
                ActorUserId = existing.UserId,
                ActorEmail = existing.User.Email,
                Summary = $"Detected reuse of rotated refresh token for {existing.User.Email}; revoked all active refresh tokens.",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);
            return Unauthorized(new AuthErrorResponseDto("Your session has expired or been revoked. Please sign in again.", "session_expired"));
        }

        if (existing.ExpiresAt <= now || existing.User.IsDisabled)
            return Unauthorized(new AuthErrorResponseDto("Your session has expired. Please sign in again.", "session_expired"));

        if (IsEmailVerificationEnforced && !existing.User.EmailVerified)
            return StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto(
                "Please verify your email address before signing in.",
                "email_not_verified",
                CanResendVerification: true,
                Email: existing.User.Email));

        var (newRawRefresh, newRefreshHash, newRefreshExpiresAt) = _tokenService.IssueRefreshToken();
        existing.RevokedAt = now;
        existing.ReplacedByTokenHash = newRefreshHash;

        _db.RefreshTokens.Add(new RefreshTokenEntity
        {
            Id = Guid.NewGuid(),
            UserId = existing.UserId,
            TokenHash = newRefreshHash,
            CreatedAt = now,
            ExpiresAt = newRefreshExpiresAt,
            CreatedByIp = remoteIp
        });
        await _db.SaveChangesAsync(cancellationToken);

        var (accessToken, expiresAt, _) = _tokenService.IssueUserToken(existing.User.Id, existing.User.Email, existing.User.Role, existing.User.SecurityStamp);
        var refreshUsername = string.IsNullOrWhiteSpace(existing.User.Username)
            ? (existing.User.Email.Contains('@') ? existing.User.Email[..existing.User.Email.IndexOf('@')] : existing.User.Email)
            : existing.User.Username;
        return Ok(new LoginResponseDto(
            existing.User.Id,
            existing.User.Email,
            existing.User.DisplayName,
            existing.User.Role,
            accessToken,
            expiresAt,
            newRawRefresh,
            newRefreshExpiresAt,
            existing.User.MfaEnabled,
            EmailVerified: existing.User.EmailVerified,
            EmailVerificationRequired: false,
            Username: refreshUsername,
            ActivatedAt: existing.User.ActivatedAt ?? existing.User.CreatedAt,
            HostCreditBalance: existing.User.HostCreditBalance,
            EmailTwoFactorEnabled: existing.User.EmailTwoFactorEnabled));
    }

    [HttpPost("logout")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<IActionResult> Logout(
        [FromBody] LogoutRequestDto? request,
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var jti = User.FindFirst("jti")?.Value;
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        Guid.TryParse(userIdStr, out var userId);

        if (!string.IsNullOrWhiteSpace(jti))
        {
            var exists = await _db.RevokedCredentials.AnyAsync(r => r.CredentialJti == jti, cancellationToken);
            if (!exists)
            {
                _db.RevokedCredentials.Add(new RevokedCredentialEntity
                {
                    Id = Guid.NewGuid(),
                    CredentialJti = jti,
                    UserId = userId == Guid.Empty ? null : userId,
                    Reason = "User signed out",
                    RevokedAt = now,
                    ExpiresAt = now.AddDays(1)
                });
            }
        }

        if (!string.IsNullOrWhiteSpace(request?.RefreshToken))
        {
            var refreshHash = _tokenService.HashOpaqueToken(request.RefreshToken);
            var tokenEntity = await _db.RefreshTokens
                .FirstOrDefaultAsync(t => t.TokenHash == refreshHash && t.RevokedAt == null, cancellationToken);
            if (tokenEntity is not null)
                tokenEntity.RevokedAt = now;
        }

        await _db.SaveChangesAsync(cancellationToken);
        return Ok(new { status = "signed_out" });
    }

    [HttpGet("me")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<UserDto>> GetCurrentUser(CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || user.IsDisabled)
            return Unauthorized();

        return Ok(new UserDto(
            user.Id,
            user.Email,
            user.DisplayName,
            user.Role,
            user.MfaEnabled,
            user.CreatedAt,
            user.IsDisabled,
            user.LockoutEnd,
            user.MaxHostQuota,
            user.EmailVerified,
            user.EmailVerifiedAt,
            string.IsNullOrWhiteSpace(user.Username) ? (user.Email.Contains('@') ? user.Email[..user.Email.IndexOf('@')] : user.Email) : user.Username,
            user.ActivatedAt ?? user.CreatedAt,
            user.HostCreditBalance,
            user.EmailTwoFactorEnabled));
    }

    [HttpPost("email-2fa/toggle")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<UserDto>> ToggleEmailTwoFactor(
        [FromBody] ToggleEmailTwoFactorRequestDto request,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.CurrentPassword))
            return BadRequest(new AuthErrorResponseDto("Your current password is required to change email two-factor authentication.", "invalid_request"));

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || user.IsDisabled)
            return Unauthorized();

        if (!_passwordHasher.VerifyPassword(request.CurrentPassword, user.PasswordHash))
            return Unauthorized(new AuthErrorResponseDto("Current password is incorrect.", "invalid_credentials"));

        var now = DateTimeOffset.UtcNow;
        user.EmailTwoFactorEnabled = request.Enabled;
        if (!request.Enabled)
        {
            var pending = await _db.EmailTwoFactorChallenges
                .Where(c => c.UserId == user.Id && c.ConsumedAt == null && c.InvalidatedAt == null)
                .ToListAsync(cancellationToken);
            foreach (var c in pending)
                c.InvalidatedAt = now;
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = request.Enabled ? "EmailTwoFactorEnabled" : "EmailTwoFactorDisabled",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = request.Enabled
                ? $"User {user.Email} enabled optional email-based two-factor authentication."
                : $"User {user.Email} disabled optional email-based two-factor authentication.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(new UserDto(
            user.Id,
            user.Email,
            user.DisplayName,
            user.Role,
            user.MfaEnabled,
            user.CreatedAt,
            user.IsDisabled,
            user.LockoutEnd,
            user.MaxHostQuota,
            user.EmailVerified,
            user.EmailVerifiedAt,
            string.IsNullOrWhiteSpace(user.Username) ? (user.Email.Contains('@') ? user.Email[..user.Email.IndexOf('@')] : user.Email) : user.Username,
            user.ActivatedAt ?? user.CreatedAt,
            user.HostCreditBalance,
            user.EmailTwoFactorEnabled));
    }

    [HttpPost("email-2fa/resend")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<AuthActionMessageDto>> ResendEmailTwoFactorCode(
        [FromBody] ResendEmailTwoFactorRequestDto request,
        CancellationToken cancellationToken)
    {
        const string genericMsg = "If an active sign-in verification challenge exists for this account, a new code has been sent.";
        if (request is null || request.ChallengeId == Guid.Empty || string.IsNullOrWhiteSpace(request.Email))
            return Ok(new AuthActionMessageDto(true, genericMsg, "email_2fa_resent"));

        var cleanEmail = request.Email.Trim().ToLowerInvariant();
        var now = DateTimeOffset.UtcNow;

        var challenge = await _db.EmailTwoFactorChallenges
            .Include(c => c.User)
            .FirstOrDefaultAsync(c => c.Id == request.ChallengeId && c.User.Email == cleanEmail, cancellationToken);

        if (challenge is null || challenge.ConsumedAt is not null || challenge.InvalidatedAt is not null || challenge.ExpiresAt <= now)
            return Ok(new AuthActionMessageDto(true, genericMsg, "email_2fa_resent"));

        if (challenge.ResendCount >= 3)
            return StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto("Maximum resend attempts reached for this verification code. Start sign-in again.", "email_2fa_resend_limit"));

        var cooldownSeconds = Math.Clamp(_securityOptions.EmailResendCooldownSeconds, 0, 3600);
        if (cooldownSeconds > 0 && (now - challenge.LastSentAt) < TimeSpan.FromSeconds(cooldownSeconds))
            return StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto("Please wait a moment before requesting another verification code.", "email_2fa_resend_cooldown"));

        var freshCode = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
        challenge.CodeHash = _tokenService.HashOpaqueToken(freshCode);
        challenge.ResendCount += 1;
        challenge.LastSentAt = now;
        challenge.ExpiresAt = now.AddMinutes(10);
        await _db.SaveChangesAsync(cancellationToken);

        var msg = AccountEmailComposer.BuildEmailTwoFactorCodeMessage(
            challenge.User.Email,
            challenge.User.DisplayName,
            freshCode,
            challenge.ExpiresAt,
            GetOrganisationName());
        await _emailSender.SendAsync(msg, cancellationToken);

        return Ok(new AuthActionMessageDto(true, genericMsg, "email_2fa_resent"));
    }

    [HttpPatch("profile")]
    [HttpPut("profile")]
    [HttpPost("profile")]
    [Authorize(Policy = "UserAuthenticated")]
    public async Task<ActionResult<UserDto>> UpdateOwnProfile(
        [FromBody] UpdateProfileRequestDto? request,
        CancellationToken cancellationToken)
    {
        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        if (request is null)
            return BadRequest(new AuthErrorResponseDto("Profile update payload is required.", "invalid_display_name"));

        var rawDisplayName = request.DisplayName ?? string.Empty;
        if (rawDisplayName.Any(char.IsControl))
            return BadRequest(new AuthErrorResponseDto("Display name cannot contain control characters.", "invalid_display_name"));

        var cleanDisplayName = System.Text.RegularExpressions.Regex.Replace(rawDisplayName.Trim(), @"\s+", " ");
        if (string.IsNullOrWhiteSpace(cleanDisplayName) || cleanDisplayName.Length < 2)
            return BadRequest(new AuthErrorResponseDto("Display name must be between 2 and 80 characters.", "invalid_display_name"));
        if (cleanDisplayName.Length > 80)
            return BadRequest(new AuthErrorResponseDto("Display name must be 80 characters or fewer.", "invalid_display_name"));

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || user.IsDisabled)
            return Unauthorized();

        var previousName = user.DisplayName;
        user.DisplayName = cleanDisplayName;
        var now = DateTimeOffset.UtcNow;
        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "ProfileUpdated",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"User '{user.Email}' updated display name from '{previousName}' to '{cleanDisplayName}'.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(new UserDto(
            user.Id,
            user.Email,
            user.DisplayName,
            user.Role,
            user.MfaEnabled,
            user.CreatedAt,
            user.IsDisabled,
            user.LockoutEnd,
            user.MaxHostQuota,
            user.EmailVerified,
            user.EmailVerifiedAt,
            string.IsNullOrWhiteSpace(user.Username) ? (user.Email.Contains('@') ? user.Email[..user.Email.IndexOf('@')] : user.Email) : user.Username,
            user.ActivatedAt ?? user.CreatedAt,
            user.HostCreditBalance,
            user.EmailTwoFactorEnabled));
    }

    [HttpPost("change-password")]
    [Authorize(Policy = "UserAuthenticated")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<LoginResponseDto>> ChangeOwnPassword(
        [FromBody] ChangePasswordRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(request.CurrentPassword))
            return BadRequest(new AuthErrorResponseDto("Current password is required.", "missing_password"));

        if (!PasswordPolicyValidator.TryValidate(request.NewPassword, out var policyError))
            return BadRequest(new AuthErrorResponseDto(policyError, "weak_password"));

        if (request.ConfirmPassword is not null && !string.Equals(request.NewPassword, request.ConfirmPassword, StringComparison.Ordinal))
            return BadRequest(new AuthErrorResponseDto("New passwords do not match.", "password_mismatch"));

        if (string.Equals(request.CurrentPassword, request.NewPassword, StringComparison.Ordinal))
            return BadRequest(new AuthErrorResponseDto("Your new password must be different from your current password.", "password_unchanged"));

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.Include(u => u.Mfa).FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || user.IsDisabled)
            return Unauthorized();

        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;

        if (!_passwordHasher.VerifyPassword(request.CurrentPassword, user.PasswordHash))
        {
            await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid current password during password change.", now, cancellationToken);
            return Unauthorized(new AuthErrorResponseDto("Current password is incorrect.", "incorrect_password"));
        }

        if (IsTwoFactorEnforcedOnLogin && user.MfaEnabled && user.Mfa is { IsVerified: true })
        {
            var mfaPassed = await VerifyUserMfaOrRecoveryCodeAsync(user, request.MfaCode, request.RecoveryCode, now, cancellationToken);
            if (!mfaPassed)
            {
                await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid MFA code during password change.", now, cancellationToken);
                return Unauthorized(new { error = "Valid 6-digit MFA code or unused recovery code is required.", code = "mfa_required", mfaRequired = true });
            }
        }

        user.PasswordHash = _passwordHasher.HashPassword(request.NewPassword);
        user.SecurityStamp = Guid.NewGuid().ToString("N");
        user.FailedLoginCount = 0;
        user.LockoutEnd = null;

        var activeRefreshTokens = await _db.RefreshTokens
            .Where(t => t.UserId == user.Id && t.RevokedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var rt in activeRefreshTokens)
            rt.RevokedAt = now;

        var (newRawRefresh, newRefreshHash, newRefreshExpiresAt) = _tokenService.IssueRefreshToken();
        _db.RefreshTokens.Add(new RefreshTokenEntity
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = newRefreshHash,
            CreatedAt = now,
            ExpiresAt = newRefreshExpiresAt,
            CreatedByIp = remoteIp
        });

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "PasswordChanged",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"User '{user.Email}' changed their password; rotated security stamp and revoked {activeRefreshTokens.Count} prior refresh token(s).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        var (accessToken, expiresAt, _) = _tokenService.IssueUserToken(user.Id, user.Email, user.Role, user.SecurityStamp);
        var changedPwUsername = string.IsNullOrWhiteSpace(user.Username)
            ? (user.Email.Contains('@') ? user.Email[..user.Email.IndexOf('@')] : user.Email)
            : user.Username;
        return Ok(new LoginResponseDto(
            user.Id,
            user.Email,
            user.DisplayName,
            user.Role,
            accessToken,
            expiresAt,
            newRawRefresh,
            newRefreshExpiresAt,
            user.MfaEnabled,
            EmailVerified: user.EmailVerified,
            EmailVerificationRequired: false,
            Message: "Password updated successfully. All other signed-in sessions have been revoked.",
            Username: changedPwUsername,
            ActivatedAt: user.ActivatedAt ?? user.CreatedAt,
            HostCreditBalance: user.HostCreditBalance,
            EmailTwoFactorEnabled: user.EmailTwoFactorEnabled));
    }

    [HttpPost("profile/email/request-change")]
    [Authorize(Policy = "UserAuthenticated")]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<AuthActionMessageDto>> RequestEmailChange(
        [FromBody] RequestEmailChangeRequestDto request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(request.CurrentPassword))
            return BadRequest(new AuthErrorResponseDto("Current password is required to change your email address.", "missing_password"));

        if (!PasswordPolicyValidator.IsValidEmailFormat(request.NewEmail))
            return BadRequest(new AuthErrorResponseDto("Please enter a valid new email address.", "invalid_email"));

        var userIdStr = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userIdStr, out var userId))
            return Unauthorized();

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || user.IsDisabled)
            return Unauthorized();

        var cleanNewEmail = request.NewEmail.Trim().ToLowerInvariant();
        if (string.Equals(cleanNewEmail, user.Email, StringComparison.OrdinalIgnoreCase))
            return BadRequest(new AuthErrorResponseDto("That is already your current email address.", "email_unchanged"));

        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var now = DateTimeOffset.UtcNow;

        if (!_passwordHasher.VerifyPassword(request.CurrentPassword, user.PasswordHash))
        {
            await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid password when requesting email change.", now, cancellationToken);
            return Unauthorized(new AuthErrorResponseDto("Current password is incorrect.", "incorrect_password"));
        }

        var cooldown = TimeSpan.FromSeconds(Math.Clamp(_securityOptions.EmailResendCooldownSeconds, 0, 3600));
        if (cooldown > TimeSpan.Zero && !TryAcquireCooldown(EmailChangeCooldownTracker, $"{user.Id}", now, cooldown))
        {
            return StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto(
                "Please wait a moment before requesting another email change confirmation.",
                "rate_limited"));
        }

        if (await _db.Users.AnyAsync(u => u.Email == cleanNewEmail && u.Id != user.Id, cancellationToken))
            return Conflict(new AuthErrorResponseDto("That email address is already associated with another account.", "email_exists"));

        var openTokens = await _db.EmailVerificationTokens
            .Where(t => t.UserId == user.Id && t.ConsumedAt == null && t.InvalidatedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var open in openTokens)
            open.InvalidatedAt = now;

        var expiresAt = now.AddMinutes(Math.Clamp(_securityOptions.EmailVerificationTokenLifetimeMinutes, 5, 60 * 72));
        var rawChangeToken = EmailChangeTokenHelper.IssueToken(_signingKey.Value, user.Id, cleanNewEmail, user.SecurityStamp, expiresAt);
        var tokenHash = _tokenService.HashOpaqueToken(rawChangeToken);

        _db.EmailVerificationTokens.Add(new EmailVerificationTokenEntity
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = tokenHash,
            CreatedAt = now,
            ExpiresAt = expiresAt,
            RequestedFromIp = remoteIp
        });

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EmailChangeRequested",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"User '{user.Email}' requested verified email address change to '{cleanNewEmail}' from {remoteIp}.",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        var baseUrl = await AccountEmailComposer.ResolveTrustedPublicBaseUrlAsync(_db, _relayOptions, Request, _env.IsDevelopment(), cancellationToken);
        var sent = false;
        if (!string.IsNullOrWhiteSpace(baseUrl))
        {
            var msg = AccountEmailComposer.BuildEmailChangeVerificationMessage(
                cleanNewEmail,
                user.DisplayName,
                baseUrl,
                rawChangeToken,
                expiresAt,
                GetOrganisationName());
            var sendResult = await _emailSender.SendAsync(msg, cancellationToken);
            sent = sendResult.Sent;
        }

        var responseMessage = sent
            ? $"A verification link has been sent to {cleanNewEmail}. Open that link to confirm your new email address."
            : $"Email change verification token generated for {cleanNewEmail}. Email delivery (SMTP) is not currently configured on this server.";

        return Ok(new AuthActionMessageDto(true, responseMessage, "email_change_verification_sent"));
    }

    [HttpPost("profile/email/confirm-change")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthEndpoints")]
    public async Task<ActionResult<VerifyEmailResponseDto>> ConfirmEmailChange(
        [FromBody] ConfirmEmailChangeRequestDto request,
        CancellationToken cancellationToken)
    {
        if (!EmailChangeTokenHelper.TryValidateToken(_signingKey.Value, request.Token, out var payload) || payload is null)
            return BadRequest(new VerifyEmailResponseDto(false, "invalid", "This email change confirmation link is invalid."));

        var tokenHash = _tokenService.HashOpaqueToken(request.Token.Trim());
        var record = await _db.EmailVerificationTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.UserId == payload.UserId, cancellationToken);

        if (record is null)
            return BadRequest(new VerifyEmailResponseDto(false, "invalid", "This email change confirmation link is invalid."));

        if (record.ConsumedAt is not null)
            return Conflict(new VerifyEmailResponseDto(false, "already_used", "This email change confirmation link has already been used.", record.User.Email));

        var now = DateTimeOffset.UtcNow;
        if (record.InvalidatedAt is not null || record.ExpiresAt <= now || DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAtUnixSeconds) <= now)
            return StatusCode(StatusCodes.Status410Gone, new VerifyEmailResponseDto(false, "expired", "This email change confirmation link has expired. Request a new change from your Profile page."));

        if (record.User.IsDisabled)
            return StatusCode(StatusCodes.Status403Forbidden, new VerifyEmailResponseDto(false, "disabled", "This account is disabled."));

        if (!string.Equals(record.User.SecurityStamp, payload.SecurityStamp, StringComparison.Ordinal))
            return StatusCode(StatusCodes.Status410Gone, new VerifyEmailResponseDto(false, "invalidated", "This link is no longer valid because your account security state changed. Request a new email change from Profile."));

        var normalizedNewEmail = payload.NewEmail.Trim().ToLowerInvariant();
        if (!PasswordPolicyValidator.IsValidEmailFormat(normalizedNewEmail))
            return BadRequest(new VerifyEmailResponseDto(false, "invalid", "Invalid target email address."));

        if (await _db.Users.AnyAsync(u => u.Email == normalizedNewEmail && u.Id != record.UserId, cancellationToken))
            return Conflict(new VerifyEmailResponseDto(false, "email_exists", "That email address is already in use by another account."));

        var previousEmail = record.User.Email;
        record.ConsumedAt = now;
        record.User.Email = normalizedNewEmail;
        record.User.EmailVerified = true;
        record.User.EmailVerifiedAt = now;
        record.User.SecurityStamp = Guid.NewGuid().ToString("N");

        // Synchronise the updated email address across owned Hosts, Controller workstations, and active invitations
        // so People & Accounts and every management screen automatically reflect the new address.
        var ownedDevices = await _db.Devices
            .Where(d => d.OwnerUserId == record.UserId)
            .ToListAsync(cancellationToken);
        foreach (var d in ownedDevices)
            d.OwnerEmail = normalizedNewEmail;

        var ownedControllers = await _db.ControllerDevices
            .Where(c => c.UserId == record.UserId)
            .ToListAsync(cancellationToken);
        foreach (var c in ownedControllers)
            c.UserEmail = normalizedNewEmail;

        var ownedTokens = await _db.EnrolmentTokens
            .Where(t => t.OwnerUserId == record.UserId || t.IssuedByUserId == record.UserId)
            .ToListAsync(cancellationToken);
        foreach (var t in ownedTokens)
        {
            if (t.OwnerUserId == record.UserId)
                t.OwnerEmail = normalizedNewEmail;
            if (t.IssuedByUserId == record.UserId)
                t.IssuedByEmail = normalizedNewEmail;
        }

        var ownedPackages = await _db.EnrolmentPackages
            .Where(p => p.OwnerUserId == record.UserId)
            .ToListAsync(cancellationToken);
        foreach (var p in ownedPackages)
            p.OwnerEmail = normalizedNewEmail;

        var activeRefreshTokens = await _db.RefreshTokens
            .Where(t => t.UserId == record.UserId && t.RevokedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var rt in activeRefreshTokens)
            rt.RevokedAt = now;

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EmailAddressChanged",
            ActorUserId = record.UserId,
            ActorEmail = normalizedNewEmail,
            Summary = $"User changed verified email address from '{previousEmail}' to '{normalizedNewEmail}'; revoked {activeRefreshTokens.Count} active refresh token(s).",
            OccurredAt = now
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return Ok(new VerifyEmailResponseDto(
            true,
            "email_changed",
            $"Your email address has been updated to {normalizedNewEmail}. Please sign in with your new email address.",
            normalizedNewEmail));
    }

    [HttpGet("events")]
    [Authorize(Policy = "AdminOnly")]
    public async Task<ActionResult<IReadOnlyList<AuthenticationEventDto>>> GetAuthEvents(CancellationToken cancellationToken)
    {
        var events = await _db.AuthenticationEvents
            .OrderByDescending(e => e.OccurredAt)
            .Take(200)
            .Select(e => new AuthenticationEventDto(e.Id, e.SubjectType, e.SubjectIdentifier, e.Succeeded, e.FailureReason, e.RemoteIp, e.OccurredAt))
            .ToListAsync(cancellationToken);
        return Ok(events);
    }

    private async Task<bool> TrySendVerificationEmailAsync(
        UserEntity user,
        string rawVerifyToken,
        DateTimeOffset expiresAtUtc,
        CancellationToken ct)
    {
        var baseUrl = await AccountEmailComposer.ResolveTrustedPublicBaseUrlAsync(_db, _relayOptions, Request, _env.IsDevelopment(), ct);
        if (string.IsNullOrWhiteSpace(baseUrl))
            return false;

        var email = AccountEmailComposer.BuildEmailVerificationMessage(
            user.Email,
            user.DisplayName,
            baseUrl,
            rawVerifyToken,
            expiresAtUtc,
            GetOrganisationName());
        var result = await _emailSender.SendAsync(email, ct);
        return result.Sent;
    }

    private static bool TryAcquireCooldown(
        ConcurrentDictionary<string, DateTimeOffset> tracker,
        string key,
        DateTimeOffset now,
        TimeSpan cooldown)
    {
        if (tracker.TryGetValue(key, out var last) && now - last < cooldown)
            return false;
        tracker[key] = now;
        return true;
    }

    private async Task<(bool Handled, ActionResult<LoginResponseDto>? Response)> TryEvaluateEmergencyPasscodeLoginAsync(
        LoginRequestDto request,
        UserEntity? existingUser,
        string cleanEmail,
        string remoteIp,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var envPasscode = Environment.GetEnvironmentVariable("ADMIN_PASSCODE")?.Trim();
        if (string.IsNullOrWhiteSpace(envPasscode) || envPasscode.Length < MinEmergencyPasscodeLength)
            return (false, null);

        var suppliedHash = SHA256.HashData(Encoding.UTF8.GetBytes(request.Password));
        var expectedHash = SHA256.HashData(Encoding.UTF8.GetBytes(envPasscode));
        if (!CryptographicOperations.FixedTimeEquals(suppliedHash, expectedHash))
            return (false, null);

        var expiresAtStr = Environment.GetEnvironmentVariable("ADMIN_PASSCODE_EXPIRES_AT")?.Trim();
        if (!string.IsNullOrWhiteSpace(expiresAtStr)
            && (!DateTimeOffset.TryParse(expiresAtStr, out var passcodeExpiry) || passcodeExpiry <= now))
        {
            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "EmergencyPasscodeRejected",
                ActorEmail = cleanEmail,
                Summary = $"Rejected expired ADMIN_PASSCODE login attempt from {remoteIp}.",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);
            return (true, Unauthorized(new AuthErrorResponseDto("Emergency administrator passcode has expired.", "emergency_passcode_expired")));
        }

        if (!string.IsNullOrWhiteSpace(request.ExpectedRole) && !AppRoles.IsAdministrator(request.ExpectedRole))
        {
            return (true, StatusCode(StatusCodes.Status403Forbidden, new AuthErrorResponseDto(
                "Emergency administrator recovery must be performed through the Administrator portal.",
                "wrong_portal_role")));
        }

        var pinnedEmergencyEmail = Environment.GetEnvironmentVariable("ADMIN_EMERGENCY_EMAIL")?.Trim().ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(pinnedEmergencyEmail) && !string.Equals(cleanEmail, pinnedEmergencyEmail, StringComparison.Ordinal))
        {
            await RecordFailedUserAttemptAsync(existingUser, cleanEmail, remoteIp, "Email not authorised for emergency passcode recovery.", now, cancellationToken);
            return (true, Unauthorized(new AuthErrorResponseDto("We couldn't sign you in with those details.", "invalid_credentials")));
        }

        var anyAdminExists = await _db.SystemBootstraps.AnyAsync(b => b.Key == "PRIMARY_ADMIN", cancellationToken)
            || await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator, cancellationToken);

        if (anyAdminExists)
        {
            var emergencyExplicitlyEnabled = string.Equals(
                Environment.GetEnvironmentVariable("ADMIN_EMERGENCY_LOGIN_ENABLED")?.Trim(),
                "true",
                StringComparison.OrdinalIgnoreCase);

            if (!emergencyExplicitlyEnabled)
            {
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "EmergencyPasscodeBlocked",
                    ActorEmail = cleanEmail,
                    Summary = $"Blocked ADMIN_PASSCODE login for {cleanEmail} from {remoteIp} because primary administrator is already provisioned and ADMIN_EMERGENCY_LOGIN_ENABLED is not true.",
                    OccurredAt = now
                });
                await _db.SaveChangesAsync(cancellationToken);
                return (true, Unauthorized(new AuthErrorResponseDto("Emergency passcode login is disabled after initial administrator setup.", "emergency_passcode_disabled")));
            }

            if (existingUser is null || !AppRoles.IsAdministrator(existingUser.Role) || existingUser.IsDisabled)
            {
                await RecordFailedUserAttemptAsync(existingUser, cleanEmail, remoteIp, "Emergency passcode rejected: target account is not the active Administrator.", now, cancellationToken);
                return (true, Unauthorized(new AuthErrorResponseDto("We couldn't sign you in with those details.", "invalid_credentials")));
            }

            if (IsTwoFactorEnforcedOnLogin && existingUser.MfaEnabled && existingUser.Mfa is { IsVerified: true })
            {
                var mfaPassed = await VerifyUserMfaOrRecoveryCodeAsync(existingUser, request.MfaCode, request.RecoveryCode, now, cancellationToken);
                if (!mfaPassed)
                {
                    await RecordFailedUserAttemptAsync(existingUser, cleanEmail, remoteIp, "Emergency passcode rejected: missing or invalid MFA/recovery code.", now, cancellationToken);
                    return (true, Unauthorized(new { error = "Valid 6-digit MFA code or unused recovery code is required.", code = "mfa_required", mfaRequired = true }));
                }
            }

            var response = await IssueSuccessfulLoginResponseAsync(existingUser, remoteIp, now, isEmergencyPasscode: true, cancellationToken);
            return (true, response);
        }

        // Initial bootstrap when NO Administrator exists yet: atomically claim PRIMARY_ADMIN.
        await SetupLock.WaitAsync(cancellationToken);
        try
        {
            var claimedConcurrently = await _db.SystemBootstraps.AnyAsync(b => b.Key == "PRIMARY_ADMIN", cancellationToken)
                || await _db.Users.AnyAsync(u => u.Role == AppRoles.Administrator, cancellationToken);
            if (claimedConcurrently)
            {
                return (true, Conflict(new AuthErrorResponseDto("Administrator account was already initialized.", "admin_already_configured")));
            }

            if (existingUser is not null)
            {
                return (true, Conflict(new AuthErrorResponseDto("An existing non-Administrator account cannot be elevated via emergency bootstrap.", "admin_escalation_denied")));
            }

            var newAdmin = new UserEntity
            {
                Id = Guid.NewGuid(),
                Email = cleanEmail,
                DisplayName = "Primary Administrator",
                PasswordHash = _passwordHasher.HashPassword(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))),
                Role = AppRoles.Administrator,
                MfaEnabled = false,
                EmailVerified = false,
                SecurityStamp = Guid.NewGuid().ToString("N"),
                CreatedAt = now
            };

            _db.SystemBootstraps.Add(new SystemBootstrapEntity
            {
                Key = "PRIMARY_ADMIN",
                ClaimedByUserId = newAdmin.Id,
                ClaimedByEmail = newAdmin.Email,
                ClaimedAt = now
            });
            _db.Users.Add(newAdmin);
            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "AdminClaimedViaEmergencyPasscode",
                ActorUserId = newAdmin.Id,
                ActorEmail = newAdmin.Email,
                Summary = $"Provisioned initial administrator {newAdmin.Email} via ADMIN_PASSCODE bootstrap from {remoteIp}.",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);

            var response = await IssueSuccessfulLoginResponseAsync(newAdmin, remoteIp, now, isEmergencyPasscode: true, cancellationToken);
            return (true, response);
        }
        finally
        {
            SetupLock.Release();
        }
    }

    private async Task<bool> VerifyUserMfaOrRecoveryCodeAsync(
        UserEntity user,
        string? mfaCode,
        string? recoveryCode,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (user.Mfa is { IsVerified: true } && !string.IsNullOrWhiteSpace(mfaCode))
        {
            var secret = _totpService.UnprotectSecret(user.Mfa.ProtectedTotpSecret);
            if (_totpService.VerifyCode(secret, mfaCode, now))
                return true;
        }

        if (!string.IsNullOrWhiteSpace(recoveryCode))
        {
            var unusedCodes = await _db.UserMfaRecoveryCodes
                .Where(c => c.UserId == user.Id && c.UsedAt == null)
                .ToListAsync(ct);

            var matched = unusedCodes.FirstOrDefault(c => _totpService.VerifyRecoveryCodeHash(recoveryCode, c.CodeHash));
            if (matched is null)
                return false;

            bool consumed;
            if (_db.Database.IsRelational())
            {
                var updated = await _db.UserMfaRecoveryCodes
                    .Where(c => c.Id == matched.Id && c.UsedAt == null)
                    .ExecuteUpdateAsync(s => s.SetProperty(c => c.UsedAt, now), ct);
                consumed = updated == 1;
            }
            else
            {
                matched.UsedAt = now;
                consumed = true;
            }

            if (consumed)
            {
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "MfaRecoveryCodeUsed",
                    ActorUserId = user.Id,
                    ActorEmail = user.Email,
                    Summary = $"Single-use MFA recovery code consumed by {user.Email}.",
                    OccurredAt = now
                });
                return true;
            }
        }

        return false;
    }

    private async Task<ActionResult<LoginResponseDto>> IssueSuccessfulLoginResponseAsync(
        UserEntity user,
        string remoteIp,
        DateTimeOffset now,
        bool isEmergencyPasscode,
        CancellationToken cancellationToken)
    {
        user.FailedLoginCount = 0;
        user.LockoutEnd = null;
        if (string.IsNullOrWhiteSpace(user.SecurityStamp))
            user.SecurityStamp = Guid.NewGuid().ToString("N");

        var (rawRefresh, refreshHash, refreshExpiresAt) = _tokenService.IssueRefreshToken();
        _db.RefreshTokens.Add(new RefreshTokenEntity
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = refreshHash,
            CreatedAt = now,
            ExpiresAt = refreshExpiresAt,
            CreatedByIp = remoteIp
        });
        _db.AuthenticationEvents.Add(new AuthenticationEventEntity
        {
            Id = Guid.NewGuid(),
            SubjectType = "User",
            SubjectIdentifier = user.Email,
            Succeeded = true,
            FailureReason = string.Empty,
            RemoteIp = remoteIp,
            OccurredAt = now
        });
        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = isEmergencyPasscode ? "EmergencyAdminPasscodeUsed" : "AuthSuccess",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = isEmergencyPasscode
                ? $"Emergency ADMIN_PASSCODE sign-in succeeded for {user.Email} from {remoteIp}."
                : $"User signed in ({user.Role}, EmailVerified={user.EmailVerified}).",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(cancellationToken);

        var (token, expiresAt, _) = _tokenService.IssueUserToken(user.Id, user.Email, user.Role, user.SecurityStamp);
        var loginUsername = string.IsNullOrWhiteSpace(user.Username)
            ? (user.Email.Contains('@') ? user.Email[..user.Email.IndexOf('@')] : user.Email)
            : user.Username;
        return Ok(new LoginResponseDto(
            user.Id,
            user.Email,
            user.DisplayName,
            user.Role,
            token,
            expiresAt,
            rawRefresh,
            refreshExpiresAt,
            user.MfaEnabled,
            EmailVerified: user.EmailVerified,
            EmailVerificationRequired: false,
            Username: loginUsername,
            ActivatedAt: user.ActivatedAt ?? user.CreatedAt,
            HostCreditBalance: user.HostCreditBalance,
            EmailTwoFactorEnabled: user.EmailTwoFactorEnabled));
    }

    private async Task<(bool Passed, ActionResult<LoginResponseDto>? FailureResponse)> EvaluateEmailTwoFactorOnLoginAsync(
        UserEntity user,
        LoginRequestDto request,
        string remoteIp,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.EmailTwoFactorCode))
        {
            var priorChallenges = await _db.EmailTwoFactorChallenges
                .Where(c => c.UserId == user.Id && c.ConsumedAt == null && c.InvalidatedAt == null)
                .ToListAsync(cancellationToken);
            foreach (var c in priorChallenges)
                c.InvalidatedAt = now;

            var rawCode = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
            var challenge = new EmailTwoFactorChallengeEntity
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                CodeHash = _tokenService.HashOpaqueToken(rawCode),
                CreatedAt = now,
                LastSentAt = now,
                ExpiresAt = now.AddMinutes(10),
                AttemptCount = 0,
                MaxAttempts = 5,
                ResendCount = 0,
                RequestedFromIp = remoteIp
            };
            _db.EmailTwoFactorChallenges.Add(challenge);
            _db.AuditEvents.Add(new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "EmailTwoFactorCodeSent",
                ActorUserId = user.Id,
                ActorEmail = user.Email,
                Summary = $"Issued 6-digit email verification code challenge {challenge.Id} for {user.Email} from {remoteIp}.",
                OccurredAt = now
            });
            await _db.SaveChangesAsync(cancellationToken);

            var msg = AccountEmailComposer.BuildEmailTwoFactorCodeMessage(
                user.Email,
                user.DisplayName,
                rawCode,
                challenge.ExpiresAt,
                GetOrganisationName());
            await _emailSender.SendAsync(msg, cancellationToken);

            return (false, Unauthorized(new
            {
                error = "A 6-digit verification code has been sent to your email address. Enter it to complete sign-in.",
                code = "email_2fa_required",
                emailTwoFactorRequired = true,
                emailTwoFactorChallengeId = challenge.Id
            }));
        }

        EmailTwoFactorChallengeEntity? activeChallenge = null;
        if (request.EmailTwoFactorChallengeId is Guid cid && cid != Guid.Empty)
        {
            activeChallenge = await _db.EmailTwoFactorChallenges
                .FirstOrDefaultAsync(c => c.Id == cid && c.UserId == user.Id, cancellationToken);
        }
        else
        {
            activeChallenge = await _db.EmailTwoFactorChallenges
                .Where(c => c.UserId == user.Id && c.ConsumedAt == null && c.InvalidatedAt == null)
                .OrderByDescending(c => c.CreatedAt)
                .FirstOrDefaultAsync(cancellationToken);
        }

        if (activeChallenge is null || activeChallenge.ConsumedAt is not null || activeChallenge.InvalidatedAt is not null)
        {
            return (false, Unauthorized(new
            {
                error = "Your email verification code is invalid or no longer active. Sign in again to request a fresh code.",
                code = "email_2fa_invalid",
                emailTwoFactorRequired = true
            }));
        }

        if (activeChallenge.ExpiresAt <= now)
        {
            activeChallenge.InvalidatedAt = now;
            await _db.SaveChangesAsync(cancellationToken);
            return (false, Unauthorized(new
            {
                error = "Your email verification code has expired. Sign in again to request a new code.",
                code = "email_2fa_expired",
                emailTwoFactorRequired = true
            }));
        }

        if (activeChallenge.AttemptCount >= activeChallenge.MaxAttempts)
        {
            activeChallenge.InvalidatedAt = now;
            await _db.SaveChangesAsync(cancellationToken);
            return (false, StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto(
                "Too many incorrect email verification attempts. Start sign-in again to request a new code.",
                "email_2fa_attempts_exceeded")));
        }

        var suppliedHash = _tokenService.HashOpaqueToken(request.EmailTwoFactorCode.Trim());
        var expectedBytes = Encoding.UTF8.GetBytes(activeChallenge.CodeHash);
        var suppliedBytes = Encoding.UTF8.GetBytes(suppliedHash);
        if (expectedBytes.Length != suppliedBytes.Length || !CryptographicOperations.FixedTimeEquals(expectedBytes, suppliedBytes))
        {
            activeChallenge.AttemptCount += 1;
            var exhausted = activeChallenge.AttemptCount >= activeChallenge.MaxAttempts;
            if (exhausted)
                activeChallenge.InvalidatedAt = now;
            await RecordFailedUserAttemptAsync(user, user.Email, remoteIp, "Invalid email 2FA verification code.", now, cancellationToken);
            if (exhausted)
            {
                return (false, StatusCode(StatusCodes.Status429TooManyRequests, new AuthErrorResponseDto(
                    "Too many incorrect email verification attempts. Start sign-in again to request a new code.",
                    "email_2fa_attempts_exceeded")));
            }
            return (false, Unauthorized(new
            {
                error = "Incorrect verification code. Please check your email and try again.",
                code = "email_2fa_invalid",
                emailTwoFactorRequired = true,
                emailTwoFactorChallengeId = activeChallenge.Id
            }));
        }

        activeChallenge.ConsumedAt = now;
        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "EmailTwoFactorVerified",
            ActorUserId = user.Id,
            ActorEmail = user.Email,
            Summary = $"Verified email two-factor challenge {activeChallenge.Id} for {user.Email} from {remoteIp}.",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(cancellationToken);
        return (true, null);
    }

    private async Task RecordFailedUserAttemptAsync(
        UserEntity? user,
        string cleanEmail,
        string remoteIp,
        string reason,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (user is not null && !user.IsDisabled)
        {
            user.FailedLoginCount += 1;
            if (user.FailedLoginCount >= MaxFailedLoginAttempts)
            {
                user.LockoutEnd = now.Add(LockoutDuration);
                _db.AuditEvents.Add(new AuditEventEntity
                {
                    Id = Guid.NewGuid(),
                    EventType = "AccountLockedOut",
                    ActorUserId = user.Id,
                    ActorEmail = cleanEmail,
                    Summary = $"Locked account {cleanEmail} for {LockoutDuration.TotalMinutes:F0} minutes after {user.FailedLoginCount} failed sign-in attempts from {remoteIp}.",
                    OccurredAt = now
                });
            }
        }

        _db.AuthenticationEvents.Add(new AuthenticationEventEntity
        {
            Id = Guid.NewGuid(),
            SubjectType = "User",
            SubjectIdentifier = cleanEmail,
            Succeeded = false,
            FailureReason = reason,
            RemoteIp = remoteIp,
            OccurredAt = now
        });
        _db.AuditEvents.Add(new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "AuthFailure",
            ActorUserId = user?.Id,
            ActorEmail = cleanEmail,
            Summary = $"Failed sign-in attempt rejected from {remoteIp}: {reason}",
            OccurredAt = now
        });
        await _db.SaveChangesAsync(ct);
    }
}
