using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Backend.Configuration;
using RemoteDesktop.Backend.Hubs;
using RemoteDesktop.Contracts.Authentication;
using RemoteDesktop.Contracts.Common;
using RemoteDesktop.Contracts.Configuration;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Services;

public sealed record SessionParticipantVerification(
    bool IsAuthorised,
    string ParticipantRole,
    string ActorIdentity,
    string FailureReason,
    bool RelayOnlyEnforced = true,
    DevicePermission EffectivePermissions = DevicePermission.None,
    Guid TargetDeviceId = default,
    Guid? ActorUserId = null);

public interface ISessionParticipantAuthorizer
{
    Task<SessionParticipantVerification> VerifyParticipantAsync(
        ClaimsPrincipal? principal,
        Guid sessionId,
        CancellationToken cancellationToken);

    Task<(bool IsValid, string FailureReason)> VerifyActiveDeviceCredentialAsync(
        ClaimsPrincipal? principal,
        CancellationToken cancellationToken);
}

public sealed class SessionParticipantAuthorizer : ISessionParticipantAuthorizer
{
    private readonly ApplicationDbContext _db;
    private readonly ISessionAuthorisationService _sessionAuth;
    private readonly SecurityOptions _securityOptions;
    private readonly IHostEnvironment _env;

    public SessionParticipantAuthorizer(
        ApplicationDbContext db,
        ISessionAuthorisationService sessionAuth,
        SecurityOptions securityOptions,
        IHostEnvironment env)
    {
        _db = db;
        _sessionAuth = sessionAuth;
        _securityOptions = securityOptions;
        _env = env;
    }

    public async Task<(bool IsValid, string FailureReason)> VerifyActiveDeviceCredentialAsync(
        ClaimsPrincipal? principal,
        CancellationToken cancellationToken)
    {
        if (principal?.Identity?.IsAuthenticated != true)
            return (false, "Caller is not authenticated.");

        var participantType = principal.FindFirst("participant_type")?.Value;
        if (!string.Equals(participantType, "device", StringComparison.OrdinalIgnoreCase))
            return (true, string.Empty);

        var jti = principal.FindFirst("jti")?.Value;
        if (!string.IsNullOrWhiteSpace(jti))
        {
            var isRevokedToken = await _db.RevokedCredentials
                .AnyAsync(r => r.CredentialJti == jti, cancellationToken);
            if (isRevokedToken)
                return (false, "Device credential has been revoked.");
        }

        var deviceClaim = principal.FindFirst("device_id")?.Value;
        if (!Guid.TryParse(deviceClaim, out var deviceId) || deviceId == Guid.Empty)
            return (false, "Device identity claim is missing or invalid.");

        var device = await _db.Devices.AsNoTracking()
            .FirstOrDefaultAsync(d => d.Id == deviceId, cancellationToken);
        if (device is null || device.IsRevoked || !device.IsApproved)
            return (false, "Device is missing, revoked, or no longer approved.");

        var fpClaim = principal.FindFirst("device_fingerprint")?.Value;
        if (string.IsNullOrWhiteSpace(fpClaim))
            return (false, "Device cryptographic key fingerprint claim is missing.");

        var keyStillActive = await _db.DeviceKeys.AsNoTracking()
            .AnyAsync(k => k.DeviceId == deviceId && k.Fingerprint == fpClaim && k.RevokedAt == null, cancellationToken);
        if (!keyStillActive)
            return (false, "Device key bound to this credential has been revoked or superseded by re-enrolment.");

        return (true, string.Empty);
    }

    public async Task<SessionParticipantVerification> VerifyParticipantAsync(
        ClaimsPrincipal? principal,
        Guid sessionId,
        CancellationToken cancellationToken)
    {
        if (principal?.Identity?.IsAuthenticated != true)
            return new(false, string.Empty, string.Empty, "Caller is not authenticated.");

        var session = await _db.Sessions
            .Include(s => s.HostDevice)
            .FirstOrDefaultAsync(s => s.Id == sessionId, cancellationToken);

        if (session is null)
            return new(false, string.Empty, string.Empty, "Session does not exist.");

        if (SessionStateTransitions.IsTerminal(session.State) || session.State == SessionState.Created)
            return new(false, string.Empty, string.Empty, $"Session state '{session.State}' is not active for signalling.");

        if (session.HostDevice.IsRevoked || !session.HostDevice.IsApproved)
            return new(false, string.Empty, string.Empty, "Target host device is revoked or not approved.");

        var jti = principal.FindFirst("jti")?.Value;
        if (!string.IsNullOrWhiteSpace(jti))
        {
            var isRevokedToken = await _db.RevokedCredentials
                .AnyAsync(r => r.CredentialJti == jti, cancellationToken);
            if (isRevokedToken)
                return new(false, string.Empty, string.Empty, "Caller credential has been revoked.");
        }

        var controllerUser = await _db.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == session.ControllerUserId, cancellationToken);
        if (controllerUser is null || controllerUser.IsDisabled)
            return new(false, string.Empty, string.Empty, "Controller user account is missing or disabled.");

        var enforceEmailVerification = !_env.IsDevelopment() || _securityOptions.RequireEmailVerification;
        if (enforceEmailVerification && !controllerUser.EmailVerified)
            return new(false, string.Empty, string.Empty, "Controller user email address has not been verified.");

        var grant = await _db.DevicePermissions.AsNoTracking()
            .FirstOrDefaultAsync(p => p.UserId == controllerUser.Id && p.DeviceId == session.HostDeviceId, cancellationToken);
        var isOwner = session.HostDevice.OwnerUserId == controllerUser.Id;
        var effectivePermissions = _sessionAuth.ResolveEffectivePermissions(
            controllerUser.Role,
            grant?.Permissions ?? DevicePermission.None,
            isOwner,
            hasExplicitGrantRecord: grant is not null,
            hostConsentedCeiling: session.HostDevice.ConsentedPermissions);
        var controllerIsAdmin = AppRoles.IsAdministrator(controllerUser.Role);

        if (!_sessionAuth.CanInitiateSession(
            session.HostDevice.IsApproved,
            session.HostDevice.IsRevoked,
            session.RequestUnattended,
            session.HostDevice.UnattendedAccessEnabled,
            (grant?.AllowUnattendedAccess ?? false) || (isOwner && session.HostDevice.UnattendedAccessEnabled),
            effectivePermissions,
            controllerIsAdmin))
        {
            return new(false, string.Empty, string.Empty, "Controller user no longer holds active ViewScreen or unattended permission for this device.");
        }

        var participantType = principal.FindFirst("participant_type")?.Value;
        if (string.Equals(participantType, "device", StringComparison.OrdinalIgnoreCase))
        {
            var deviceClaim = principal.FindFirst("device_id")?.Value;
            if (!Guid.TryParse(deviceClaim, out var deviceId) || deviceId != session.HostDeviceId)
                return new(false, string.Empty, string.Empty, "Authenticated device is not the host of this session.");

            var (deviceCredValid, deviceFailure) = await VerifyActiveDeviceCredentialAsync(principal, cancellationToken);
            if (!deviceCredValid)
                return new(false, string.Empty, string.Empty, deviceFailure);

            return new(true, "HostDevice", session.HostDevice.DisplayName, string.Empty, session.RelayOnlyEnforced, effectivePermissions, session.HostDeviceId, controllerUser.Id);
        }

        var userClaim = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value
            ?? principal.FindFirst("sub")?.Value;
        if (!Guid.TryParse(userClaim, out var userId))
            return new(false, string.Empty, string.Empty, "User identity claim is missing.");

        if (session.ControllerUserId != userId)
            return new(false, string.Empty, string.Empty, "User is not a participant in this session.");

        var tokenStamp = principal.FindFirst("sec_stamp")?.Value;
        if (!string.IsNullOrWhiteSpace(controllerUser.SecurityStamp)
            && !string.Equals(tokenStamp, controllerUser.SecurityStamp, StringComparison.Ordinal))
        {
            return new(false, string.Empty, string.Empty, "User session has been invalidated after a password reset or security update.");
        }

        return new(true, "ControllerUser", controllerUser.Email, string.Empty, session.RelayOnlyEnforced, effectivePermissions, session.HostDeviceId, userId);
    }
}

public sealed record TrackedDeviceConnection(
    string ConnectionId,
    Guid DeviceId,
    string Fingerprint,
    string? Jti,
    Action AbortConnection);

public sealed record TrackedDeviceToken(
    string Jti,
    string Fingerprint,
    DateTimeOffset ExpiresAt);

public sealed class SignallingConnectionTracker
{
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Guid, string>> _memberships = new();
    private readonly ConcurrentDictionary<Guid, ConcurrentDictionary<string, TrackedDeviceConnection>> _deviceConnections = new();
    private readonly ConcurrentDictionary<Guid, ConcurrentDictionary<string, TrackedDeviceToken>> _issuedDeviceTokens = new();
    private readonly ConcurrentDictionary<string, byte> _invalidatedConnections = new();

    public void RegisterMembership(string connectionId, Guid sessionId, string participantRole)
    {
        if (_invalidatedConnections.ContainsKey(connectionId))
            return;

        var sessions = _memberships.GetOrAdd(connectionId, _ => new ConcurrentDictionary<Guid, string>());
        sessions[sessionId] = participantRole;
    }

    public bool IsSessionMember(string connectionId, Guid sessionId) =>
        !_invalidatedConnections.ContainsKey(connectionId)
        && _memberships.TryGetValue(connectionId, out var sessions)
        && sessions.ContainsKey(sessionId);

    public bool IsConnectionInvalidated(string connectionId) =>
        _invalidatedConnections.ContainsKey(connectionId);

    private readonly ConcurrentDictionary<Guid, RemoteInputTrackerState> _remoteInputStates = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _auditThrottle = new();
    private readonly ConcurrentDictionary<Guid, HostPresenceSnapshot> _devicePresence = new();

    public sealed record HostPresenceSnapshot(
        DateTimeOffset LastHeartbeatUtc,
        DeviceStatus ReportedStatus,
        DateTimeOffset? HubDisconnectedAtUtc,
        string? PowerState,
        bool IsSessionLocked,
        string? Detail);

    public void RecordDeviceHeartbeat(
        Guid deviceId,
        DeviceStatus reportedStatus,
        string? powerState,
        bool? isSessionLocked,
        string? detail,
        DateTimeOffset nowUtc)
    {
        if (deviceId == Guid.Empty) return;
        _devicePresence.AddOrUpdate(
            deviceId,
            _ => new HostPresenceSnapshot(
                nowUtc,
                reportedStatus,
                reportedStatus is DeviceStatus.Online or DeviceStatus.InSession ? null : nowUtc,
                powerState,
                isSessionLocked ?? false,
                detail),
            (_, existing) => existing with
            {
                LastHeartbeatUtc = nowUtc,
                ReportedStatus = reportedStatus,
                HubDisconnectedAtUtc = reportedStatus is DeviceStatus.Online or DeviceStatus.InSession ? null : existing.HubDisconnectedAtUtc,
                PowerState = powerState ?? existing.PowerState,
                IsSessionLocked = isSessionLocked ?? existing.IsSessionLocked,
                Detail = detail ?? existing.Detail
            });
    }

    public void RecordDeviceHubConnected(Guid deviceId, DateTimeOffset nowUtc)
    {
        if (deviceId == Guid.Empty) return;
        _devicePresence.AddOrUpdate(
            deviceId,
            _ => new HostPresenceSnapshot(nowUtc, DeviceStatus.Online, null, "Awake", false, "Host connected via signalling."),
            (_, existing) => existing with
            {
                LastHeartbeatUtc = nowUtc,
                HubDisconnectedAtUtc = null,
                PowerState = "Awake",
                Detail = "Host connected via signalling."
            });
    }

    public void RecordDeviceHubDisconnected(Guid deviceId, DateTimeOffset nowUtc)
    {
        if (deviceId == Guid.Empty) return;
        _devicePresence.AddOrUpdate(
            deviceId,
            _ => new HostPresenceSnapshot(nowUtc, DeviceStatus.Unreachable, nowUtc, null, false, "Host signalling connection dropped."),
            (_, existing) => existing with
            {
                HubDisconnectedAtUtc = nowUtc,
                Detail = string.Equals(existing.PowerState, "Suspend", StringComparison.OrdinalIgnoreCase)
                    ? "Host laptop entered Sleep/Suspend."
                    : "Host signalling connection dropped; waiting for recovery."
            });
    }

    public HostPresenceSnapshot? GetDevicePresence(Guid deviceId) =>
        _devicePresence.TryGetValue(deviceId, out var snap) ? snap : null;

    public bool HasActiveDeviceConnection(Guid deviceId) =>
        _deviceConnections.TryGetValue(deviceId, out var conns) && !conns.IsEmpty;

    private sealed class RemoteInputTrackerState
    {
        public readonly object Sync = new();
        public long LastSequence;
        public readonly Queue<DateTimeOffset> WindowTimestamps = new();
    }

    public bool TryValidateAndRecordRemoteInput(
        Guid sessionId,
        long sequenceNumber,
        int maxEventsPerSecond,
        bool exemptFromRateLimit,
        DateTimeOffset nowUtc,
        out string reason)
    {
        var state = _remoteInputStates.GetOrAdd(sessionId, _ => new RemoteInputTrackerState());
        lock (state.Sync)
        {
            if (sequenceNumber <= state.LastSequence)
            {
                reason = $"Replayed or out-of-order input sequence ({sequenceNumber} <= {state.LastSequence}).";
                return false;
            }

            if (!exemptFromRateLimit)
            {
                var cutoff = nowUtc.AddSeconds(-1);
                while (state.WindowTimestamps.Count > 0 && state.WindowTimestamps.Peek() < cutoff)
                    state.WindowTimestamps.Dequeue();

                if (state.WindowTimestamps.Count >= maxEventsPerSecond)
                {
                    reason = $"Remote input rate limit exceeded ({maxEventsPerSecond}/s).";
                    return false;
                }

                state.WindowTimestamps.Enqueue(nowUtc);
            }

            state.LastSequence = sequenceNumber;
            reason = string.Empty;
            return true;
        }
    }

    public void ClearRemoteInputState(Guid sessionId) =>
        _remoteInputStates.TryRemove(sessionId, out _);

    public bool ShouldRecordThrottledAudit(string key, TimeSpan cooldown)
    {
        var now = DateTimeOffset.UtcNow;
        if (_auditThrottle.TryGetValue(key, out var last) && now - last < cooldown)
            return false;

        _auditThrottle[key] = now;
        return true;
    }

    public void RemoveSessionMembership(string connectionId, Guid sessionId)
    {
        if (_memberships.TryGetValue(connectionId, out var sessions))
        {
            sessions.TryRemove(sessionId, out _);
        }
    }

    public void TrackIssuedDeviceToken(Guid deviceId, string jti, string fingerprint, DateTimeOffset expiresAt)
    {
        if (deviceId == Guid.Empty || string.IsNullOrWhiteSpace(jti))
            return;

        var tokens = _issuedDeviceTokens.GetOrAdd(deviceId, _ => new ConcurrentDictionary<string, TrackedDeviceToken>());
        var now = DateTimeOffset.UtcNow;
        foreach (var existing in tokens)
        {
            if (existing.Value.ExpiresAt <= now)
                tokens.TryRemove(existing.Key, out _);
        }
        tokens[jti] = new TrackedDeviceToken(jti, fingerprint, expiresAt);
    }

    public IReadOnlyList<TrackedDeviceToken> ConsumeTrackedDeviceTokens(Guid deviceId, string? activeFingerprintToKeep = null)
    {
        if (!_issuedDeviceTokens.TryGetValue(deviceId, out var tokens))
            return Array.Empty<TrackedDeviceToken>();

        var now = DateTimeOffset.UtcNow;
        var consumed = new List<TrackedDeviceToken>();
        foreach (var kvp in tokens)
        {
            if (kvp.Value.ExpiresAt <= now)
            {
                tokens.TryRemove(kvp.Key, out _);
                continue;
            }

            if (activeFingerprintToKeep is null || !string.Equals(kvp.Value.Fingerprint, activeFingerprintToKeep, StringComparison.Ordinal))
            {
                if (tokens.TryRemove(kvp.Key, out var removed))
                    consumed.Add(removed);
            }
        }

        return consumed;
    }

    public void RegisterDeviceConnection(
        Guid deviceId,
        string connectionId,
        string fingerprint,
        string? jti,
        Action abortConnection)
    {
        var connections = _deviceConnections.GetOrAdd(deviceId, _ => new ConcurrentDictionary<string, TrackedDeviceConnection>());
        connections[connectionId] = new TrackedDeviceConnection(connectionId, deviceId, fingerprint, jti, abortConnection);
    }

    public IReadOnlyList<TrackedDeviceConnection> InvalidateObsoleteDeviceConnections(
        Guid deviceId,
        string? validFingerprintToKeep = null)
    {
        if (!_deviceConnections.TryGetValue(deviceId, out var connections))
            return Array.Empty<TrackedDeviceConnection>();

        var revoked = new List<TrackedDeviceConnection>();
        foreach (var kvp in connections)
        {
            var entry = kvp.Value;
            if (validFingerprintToKeep is null
                || !string.Equals(entry.Fingerprint, validFingerprintToKeep, StringComparison.Ordinal))
            {
                _invalidatedConnections[entry.ConnectionId] = 0;
                _memberships.TryRemove(entry.ConnectionId, out _);
                if (connections.TryRemove(entry.ConnectionId, out var removed))
                    revoked.Add(removed);
            }
        }

        return revoked;
    }

    public bool UnregisterDeviceConnection(Guid deviceId, string connectionId)
    {
        _invalidatedConnections.TryRemove(connectionId, out _);
        if (!_deviceConnections.TryGetValue(deviceId, out var connections))
            return false;

        connections.TryRemove(connectionId, out _);
        return connections.IsEmpty;
    }

    public void RemoveConnection(string connectionId)
    {
        _memberships.TryRemove(connectionId, out _);
        _invalidatedConnections.TryRemove(connectionId, out _);
    }
}

public sealed record DeviceChallengeRecord(Guid DeviceId, string NonceBase64, DateTimeOffset ExpiresAt);

public interface IDeviceChallengeStore
{
    Task<DeviceChallengeRecord> IssueChallengeAsync(Guid deviceId, CancellationToken cancellationToken);
    Task<bool> TryConsumeChallengeAsync(Guid deviceId, string nonceBase64, CancellationToken cancellationToken);
}

public sealed class EfDeviceChallengeStore : IDeviceChallengeStore
{
    private static readonly SemaphoreSlim InMemoryLock = new(1, 1);
    private readonly ApplicationDbContext _db;

    public EfDeviceChallengeStore(ApplicationDbContext db) => _db = db;

    public async Task<DeviceChallengeRecord> IssueChallengeAsync(Guid deviceId, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var cutoff = now.AddMinutes(-5);

        if (_db.Database.IsRelational())
        {
            await _db.DeviceChallenges
                .Where(c => c.DeviceId == deviceId && (c.ExpiresAt <= cutoff || c.ConsumedAt != null))
                .ExecuteDeleteAsync(cancellationToken);
        }
        else
        {
            await InMemoryLock.WaitAsync(cancellationToken);
            try
            {
                var stale = await _db.DeviceChallenges
                    .Where(c => c.DeviceId == deviceId && (c.ExpiresAt <= cutoff || c.ConsumedAt != null))
                    .ToListAsync(cancellationToken);
                if (stale.Count > 0)
                {
                    _db.DeviceChallenges.RemoveRange(stale);
                }
            }
            finally
            {
                InMemoryLock.Release();
            }
        }

        var nonceBytes = RandomNumberGenerator.GetBytes(32);
        var nonceBase64 = Convert.ToBase64String(nonceBytes);
        var nonceHash = HashNonceBytes(nonceBytes);
        var expiresAt = now.AddSeconds(60);

        _db.DeviceChallenges.Add(new DeviceChallengeEntity
        {
            Id = Guid.NewGuid(),
            DeviceId = deviceId,
            NonceHash = nonceHash,
            CreatedAt = now,
            ExpiresAt = expiresAt,
            ConsumedAt = null
        });
        await _db.SaveChangesAsync(cancellationToken);

        return new DeviceChallengeRecord(deviceId, nonceBase64, expiresAt);
    }

    public async Task<bool> TryConsumeChallengeAsync(Guid deviceId, string nonceBase64, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(nonceBase64))
            return false;

        byte[] nonceBytes;
        try
        {
            nonceBytes = Convert.FromBase64String(nonceBase64.Trim());
        }
        catch
        {
            return false;
        }

        if (nonceBytes.Length < 16)
            return false;

        var nonceHash = HashNonceBytes(nonceBytes);
        var now = DateTimeOffset.UtcNow;

        if (_db.Database.IsRelational())
        {
            var affected = await _db.DeviceChallenges
                .Where(c => c.DeviceId == deviceId
                    && c.NonceHash == nonceHash
                    && c.ConsumedAt == null
                    && c.ExpiresAt > now)
                .ExecuteUpdateAsync(
                    setters => setters.SetProperty(c => c.ConsumedAt, now),
                    cancellationToken);

            return affected == 1;
        }

        await InMemoryLock.WaitAsync(cancellationToken);
        try
        {
            var challenge = await _db.DeviceChallenges
                .FirstOrDefaultAsync(c => c.DeviceId == deviceId
                    && c.NonceHash == nonceHash
                    && c.ConsumedAt == null
                    && c.ExpiresAt > now,
                    cancellationToken);

            if (challenge is null)
                return false;

            challenge.ConsumedAt = now;
            await _db.SaveChangesAsync(cancellationToken);
            return true;
        }
        finally
        {
            InMemoryLock.Release();
        }
    }

    private static string HashNonceBytes(byte[] nonceBytes)
    {
        var hash = SHA256.HashData(nonceBytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}

public interface IEffectiveRelayService
{
    Task<RelayOptions> GetEffectiveOptionsAsync(CancellationToken cancellationToken);
    Task<ITurnCredentialProvider> GetTurnCredentialProviderAsync(CancellationToken cancellationToken);
}

public sealed class EffectiveRelayService : IEffectiveRelayService
{
    private readonly ApplicationDbContext _db;
    private readonly RelayOptions _baseOptions;

    public EffectiveRelayService(ApplicationDbContext db, RelayOptions baseOptions)
    {
        _db = db;
        _baseOptions = baseOptions;
    }

    public async Task<RelayOptions> GetEffectiveOptionsAsync(CancellationToken cancellationToken)
    {
        var stored = await _db.DeploymentSettings.FirstOrDefaultAsync(x => x.Id == 1, cancellationToken);
        if (stored is null)
            return _baseOptions;

        var storedStunUrls = string.IsNullOrWhiteSpace(stored.StunUrls)
            ? _baseOptions.StunUrls
            : stored.StunUrls.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        return new RelayOptions
        {
            Host = string.IsNullOrWhiteSpace(stored.TurnHost) ? _baseOptions.Host : stored.TurnHost,
            Port = stored.TurnPort is > 0 and < 65536 ? stored.TurnPort : _baseOptions.Port,
            TlsPort = _baseOptions.TlsPort,
            Transport = string.IsNullOrWhiteSpace(stored.TurnTransport) ? _baseOptions.Transport : stored.TurnTransport,
            EnableTcpFallback = _baseOptions.EnableTcpFallback,
            EnableTlsFallback = _baseOptions.EnableTlsFallback,
            Realm = string.IsNullOrWhiteSpace(stored.TurnRealm) ? _baseOptions.Realm : stored.TurnRealm,
            PublicBaseUrl = string.IsNullOrWhiteSpace(stored.BackendBaseUrl) ? _baseOptions.PublicBaseUrl : stored.BackendBaseUrl,
            RelayOnly = stored.RelayOnly,
            SharedSecret = _baseOptions.SharedSecret,
            StunUrls = storedStunUrls
        };
    }

    public async Task<ITurnCredentialProvider> GetTurnCredentialProviderAsync(CancellationToken cancellationToken)
    {
        var effective = await GetEffectiveOptionsAsync(cancellationToken);
        return new TurnCredentialProvider(effective.SharedSecret, effective.BuildTurnUris(), effective.RelayOnly);
    }
}

public sealed class ControlPlaneNotifier
{
    private readonly IHubContext<SignallingHub> _hubContext;
    private readonly SignallingConnectionTracker _tracker;

    public ControlPlaneNotifier(IHubContext<SignallingHub> hubContext, SignallingConnectionTracker tracker)
    {
        _hubContext = hubContext;
        _tracker = tracker;
    }

    public Task NotifyDeviceUpdatedAsync(DeviceDto device, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.ControlPlaneGroup).SendAsync("DeviceUpdated", device, ct);

    public Task NotifySessionUpdatedAsync(SessionDto session, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.ControlPlaneGroup).SendAsync("SessionUpdated", session, ct);

    public Task NotifyPermissionUpdatedAsync(PermissionDto permission, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.ControlPlaneGroup).SendAsync("PermissionUpdated", permission, ct);

    public Task NotifyAuditCreatedAsync(AuditEventDto audit, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.ControlPlaneGroup).SendAsync("AuditCreated", audit, ct);

    public Task NotifyControllerDeviceUpdatedAsync(ControllerDeviceDto device, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.ControlPlaneGroup).SendAsync("ControllerDeviceUpdated", device, ct);

    public Task NotifyInvitationUpdatedAsync(InvitationSummaryDto invitation, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.ControlPlaneGroup).SendAsync("InvitationUpdated", invitation, ct);

    public Task NotifySessionAuthorisedToDeviceAsync(Guid deviceId, SessionGrantPayload grant, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.DeviceGroupName(deviceId))
            .SendAsync("SessionAuthorised", grant, ct);

    public Task NotifyDeviceRevokedAsync(Guid deviceId, string reason, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.DeviceGroupName(deviceId))
            .SendAsync("DeviceRevoked", new SessionTerminationDto(Guid.Empty, reason), ct);

    public Task NotifySessionRevokedAsync(Guid sessionId, string reason, CancellationToken ct) =>
        _hubContext.Clients.Group(SignallingHub.SessionGroupName(sessionId))
            .SendAsync("SessionRevoked", new SessionTerminationDto(sessionId, reason), ct);

    public async Task DisconnectObsoleteDeviceConnectionsAsync(
        Guid deviceId,
        string? validFingerprintToKeep,
        string reason,
        CancellationToken ct)
    {
        var obsoleteConnections = _tracker.InvalidateObsoleteDeviceConnections(deviceId, validFingerprintToKeep);
        if (obsoleteConnections.Count == 0)
            return;

        var connectionIds = obsoleteConnections.Select(c => c.ConnectionId).ToList();
        try
        {
            await _hubContext.Clients.Clients(connectionIds)
                .SendAsync("DeviceRevoked", new SessionTerminationDto(Guid.Empty, reason), ct);
        }
        catch
        {
            // Best-effort revocation notification before forcefully aborting obsolete connections.
        }

        foreach (var entry in obsoleteConnections)
        {
            try
            {
                entry.AbortConnection();
            }
            catch
            {
                // Ignore if already disconnected.
            }
        }
    }
}

public static class EntityMappers
{
    public static string HashToken(string rawToken)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken.Trim()));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static readonly TimeSpan DefaultHeartbeatTimeout = TimeSpan.FromSeconds(90);

    public static DeviceStatus ResolveEffectiveDeviceStatus(
        DeviceEntity device,
        SignallingConnectionTracker.HostPresenceSnapshot? presence,
        bool? hasActiveConnection,
        DateTimeOffset? nowUtc = null,
        TimeSpan? heartbeatTimeout = null)
    {
        if (device.IsRevoked)
            return DeviceStatus.Revoked;
        if (!device.IsApproved)
            return DeviceStatus.PendingApproval;

        var status = device.Status;
        if (hasActiveConnection == true)
            return status is DeviceStatus.InSession or DeviceStatus.Sleeping or DeviceStatus.Offline ? status : DeviceStatus.Online;

        if (hasActiveConnection == false
            && status is DeviceStatus.Online or DeviceStatus.InSession or DeviceStatus.Reconnecting or DeviceStatus.Unreachable)
        {
            var now = nowUtc ?? DateTimeOffset.UtcNow;
            var timeout = heartbeatTimeout ?? DefaultHeartbeatTimeout;
            var lastSeen = presence?.LastHeartbeatUtc ?? device.LastSeenAt ?? device.LastOnlineAt;
            if (lastSeen is null || (now - lastSeen.Value) >= timeout)
            {
                return string.Equals(presence?.PowerState, "Suspend", StringComparison.OrdinalIgnoreCase)
                    ? DeviceStatus.Sleeping
                    : DeviceStatus.Offline;
            }
        }

        return status;
    }

    public static DeviceDto ToDto(
        DeviceEntity device,
        string? activeFingerprint = null,
        bool includeNetworkAddresses = false,
        SignallingConnectionTracker.HostPresenceSnapshot? presence = null,
        bool includePublicIpOnly = false,
        bool? hasActiveConnection = null,
        TimeSpan? heartbeatTimeout = null)
    {
        var fp = activeFingerprint
            ?? device.Keys.OrderByDescending(k => k.CreatedAt).FirstOrDefault(k => k.RevokedAt == null)?.Fingerprint
            ?? device.Keys.OrderByDescending(k => k.CreatedAt).FirstOrDefault()?.Fingerprint
            ?? string.Empty;

        var effectiveStatus = ResolveEffectiveDeviceStatus(device, presence, hasActiveConnection, heartbeatTimeout: heartbeatTimeout);
        var availabilityDetail = effectiveStatus == DeviceStatus.Offline && device.Status != DeviceStatus.Offline
            ? "Host offline (no active connection or recent heartbeat)."
            : presence?.Detail ?? effectiveStatus switch
            {
                DeviceStatus.Sleeping => "Host laptop is asleep (lid closed or Windows Sleep).",
                DeviceStatus.Unreachable => "Host is temporarily unreachable; waiting for network or wake recovery.",
                DeviceStatus.Reconnecting => "Host is reconnecting after wake or network change.",
                DeviceStatus.InSession => presence?.IsSessionLocked == true
                    ? "Active session — Host Windows desktop is locked."
                    : "Active remote support session (Shared Screen).",
                DeviceStatus.Online => presence?.IsSessionLocked == true
                    ? "Host online (Windows lock screen)."
                    : "Host online and ready.",
                DeviceStatus.Offline => "Host offline.",
                DeviceStatus.Revoked => "Device access revoked.",
                _ => "Pending approval."
            };

        var effectiveLastSeen = presence?.LastHeartbeatUtc ?? device.LastSeenAt ?? device.LastOnlineAt;

        return new DeviceDto(
            device.Id,
            device.DisplayName,
            device.OperatingSystem,
            device.AppVersion,
            fp,
            effectiveStatus,
            device.IsApproved,
            device.IsRevoked,
            device.UnattendedAccessEnabled,
            device.RegisteredAt,
            device.LastOnlineAt,
            new DeviceCapabilitiesDto(
                device.MonitorCount,
                device.SupportsWindowsGraphicsCapture,
                device.SupportsDxgiDuplication,
                device.PreferredEncoder,
                device.SupportsHardwareEncoding,
                device.SupportsAudioCapture),
            device.OwnerUserId,
            device.OwnerEmail,
            device.MachineHardwareId,
            device.EnrolmentMode,
            (includeNetworkAddresses || includePublicIpOnly) ? device.LastObservedPublicIp : null,
            includeNetworkAddresses ? device.LastReportedPrivateIp : null,
            device.ConsentedPermissions,
            device.ConsentedUnattendedAccess,
            LastHeartbeatAt: effectiveLastSeen,
            AvailabilityDetail: availabilityDetail,
            IsInteractiveSessionLocked: presence?.IsSessionLocked ?? false,
            LastConnectedAt: device.LastConnectedAt,
            LastDisconnectedAt: device.LastDisconnectedAt,
            LastSeenAt: effectiveLastSeen,
            ReconnectedAt: device.ReconnectedAt);
    }

    public static SessionDto ToDto(SessionEntity session) =>
        ToDto(session, DevicePermission.None);

    public static SessionDto ToDto(SessionEntity session, DevicePermission grantedPermissions) =>
        new(
            session.Id,
            session.HostDeviceId,
            session.ControllerUserId,
            session.ControllerDeviceId,
            session.ControllerDeviceName,
            session.State,
            session.RelayOnlyEnforced,
            session.SelectedCandidateType,
            session.RequestUnattended,
            session.CreatedAt,
            session.ConnectedAt,
            session.EndedAt,
            session.EndReason,
            grantedPermissions);

    public static AuditEventDto ToDto(AuditEventEntity evt) =>
        new(
            evt.Id,
            evt.EventType,
            evt.ActorEmail,
            evt.TargetDeviceId,
            evt.SessionId,
            AuditSecretRedactor.Sanitize(evt.Summary),
            evt.OccurredAt);

    public static ControllerDeviceDto ToDto(ControllerDeviceEntity entity) =>
        new(
            entity.Id,
            entity.UserId,
            entity.UserEmail,
            entity.DeviceName,
            entity.OperatingSystem,
            entity.AppVersion,
            entity.PublicKeyFingerprint,
            entity.TrustStatus,
            entity.RegisteredAt,
            entity.LastSeenAt,
            entity.ApprovedAt,
            entity.ApprovedByEmail,
            entity.RevokedAt,
            entity.RevokedByEmail,
            entity.RevocationReason);

    public static InvitationSummaryDto ToInvitationSummaryDto(
        EnrolmentTokenEntity entity,
        DeviceEntity? enrolledDevice,
        DateTimeOffset now,
        string? fallbackDisplayName = null,
        int activeSimultaneousSessions = 0)
    {
        var effectiveState = entity.LifecycleState;
        if (entity.RevokedAt is not null)
        {
            effectiveState = InvitationLifecycleState.Revoked;
        }
        else if (entity.ExpiresAt <= now && InvitationLifecycleTransitions.IsEnrolablePreState(effectiveState))
        {
            effectiveState = InvitationLifecycleState.Expired;
        }
        else if (enrolledDevice is not null)
        {
            if (enrolledDevice.IsRevoked)
                effectiveState = InvitationLifecycleState.Failed;
            else if (enrolledDevice.Status is DeviceStatus.Online or DeviceStatus.InSession)
                effectiveState = InvitationLifecycleState.Active;
            else if (enrolledDevice.IsApproved && effectiveState is InvitationLifecycleState.EnrolmentPending or InvitationLifecycleState.Consumed)
                effectiveState = InvitationLifecycleState.Approved;
        }

        var inviterName = !string.IsNullOrWhiteSpace(entity.IssuedByDisplayName) && !entity.IssuedByDisplayName.Contains('@')
            ? entity.IssuedByDisplayName.Trim()
            : (!string.IsNullOrWhiteSpace(fallbackDisplayName) && !fallbackDisplayName.Contains('@')
                ? fallbackDisplayName.Trim()
                : "Leo Connect Support");

        return new InvitationSummaryDto(
            entity.Id,
            entity.TokenPreview,
            entity.IssuedByEmail,
            entity.ControllerDeviceName,
            entity.OrganisationName,
            entity.ConfiguredBackendUrl ?? string.Empty,
            entity.TargetDeviceName,
            entity.OwnerUserId,
            entity.GrantedPermissions,
            entity.AutoApproveOnEnrol,
            entity.EnableUnattendedOnEnrol,
            effectiveState,
            entity.CreatedAt,
            entity.ExpiresAt,
            entity.DeliveredAt,
            entity.OpenedAt,
            entity.DownloadedAt,
            entity.DownloadCount,
            entity.ConsentPromptedAt,
            entity.InstallationStartedAt,
            entity.UsedAt,
            entity.RevokedAt,
            entity.UsedByDeviceId,
            enrolledDevice?.Status,
            entity.LastLifecycleError,
            entity.MaxUses <= 0 ? 1 : entity.MaxUses,
            entity.UsedCount,
            inviterName,
            entity.LimitMode,
            entity.IsReusable,
            activeSimultaneousSessions,
            entity.Notes);
    }
}
