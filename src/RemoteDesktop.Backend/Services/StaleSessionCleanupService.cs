using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Infrastructure.Persistence;
using RemoteDesktop.Security;

namespace RemoteDesktop.Backend.Services;

public interface IStaleSessionCleanupService
{
    Task<int> RunSweepAsync(DateTimeOffset? nowOverride = null, CancellationToken cancellationToken = default);
}

public sealed class StaleSessionCleanupService : BackgroundService, IStaleSessionCleanupService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<StaleSessionCleanupService> _logger;
    private readonly TimeSpan _cleanupInterval;
    private readonly TimeSpan _pendingAuthorisationTimeout;
    private readonly TimeSpan _signallingConnectTimeout;
    private readonly TimeSpan _offlineActiveTimeout;
    private readonly TimeSpan _hostHeartbeatTimeout;

    public StaleSessionCleanupService(
        IServiceScopeFactory scopeFactory,
        IConfiguration configuration,
        ILogger<StaleSessionCleanupService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;

        _cleanupInterval = TimeSpan.FromSeconds(Math.Max(5, configuration.GetValue("Sessions:CleanupIntervalSeconds", 30)));
        _pendingAuthorisationTimeout = TimeSpan.FromSeconds(Math.Max(1, configuration.GetValue("Sessions:PendingAuthorisationTimeoutSeconds", 300)));
        _signallingConnectTimeout = TimeSpan.FromSeconds(Math.Max(1, configuration.GetValue("Sessions:SignallingConnectTimeoutSeconds", 300)));
        _offlineActiveTimeout = TimeSpan.FromSeconds(Math.Max(1, configuration.GetValue("Sessions:OfflineActiveTimeoutSeconds", 300)));
        _hostHeartbeatTimeout = TimeSpan.FromSeconds(Math.Max(15, configuration.GetValue("Hosts:HeartbeatTimeoutSeconds", 90)));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Run an initial sweep quickly after startup so stale Online records never linger.
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            await RunSweepAsync(nowOverride: null, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Initial stale session/device cleanup sweep encountered an error.");
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_cleanupInterval, stoppingToken);
                var swept = await RunSweepAsync(nowOverride: null, stoppingToken);
                if (swept > 0)
                    _logger.LogInformation("Stale session cleanup closed {Count} stale session(s).", swept);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Stale session cleanup sweep encountered an error.");
            }
        }
    }

    public async Task<int> RunSweepAsync(DateTimeOffset? nowOverride = null, CancellationToken cancellationToken = default)
    {
        var now = nowOverride ?? DateTimeOffset.UtcNow;

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var notifier = scope.ServiceProvider.GetRequiredService<ControlPlaneNotifier>();
        var tracker = scope.ServiceProvider.GetService<SignallingConnectionTracker>();

        // 1. Mark hosts with no active SignalR connection and stale/missing heartbeats as Offline (or Sleeping).
        // Never skip devices whose in-memory tracker presence is null (e.g. after a server restart or clean disconnect).
        if (tracker is not null)
        {
            var candidateDevices = await db.Devices
                .Include(d => d.Keys)
                .Where(d => !d.IsRevoked && d.IsApproved
                    && (d.Status == DeviceStatus.Online
                        || d.Status == DeviceStatus.InSession
                        || d.Status == DeviceStatus.Reconnecting
                        || d.Status == DeviceStatus.Unreachable))
                .ToListAsync(cancellationToken);

            var staleDevices = new List<DeviceEntity>();
            foreach (var dev in candidateDevices)
            {
                if (tracker.HasActiveDeviceConnection(dev.Id))
                    continue;
                var presence = tracker.GetDevicePresence(dev.Id);
                var lastBeat = presence?.LastHeartbeatUtc ?? dev.LastSeenAt ?? dev.LastOnlineAt;
                if (lastBeat is null || now - lastBeat.Value >= _hostHeartbeatTimeout)
                {
                    dev.Status = string.Equals(presence?.PowerState, "Suspend", StringComparison.OrdinalIgnoreCase)
                        ? DeviceStatus.Sleeping
                        : DeviceStatus.Offline;
                    dev.LastDisconnectedAt = dev.LastDisconnectedAt is null || (lastBeat is not null && dev.LastDisconnectedAt < lastBeat)
                        ? now
                        : dev.LastDisconnectedAt;
                    if (lastBeat is not null)
                        dev.LastSeenAt = lastBeat;
                    staleDevices.Add(dev);
                }
            }

            if (staleDevices.Count > 0)
            {
                await db.SaveChangesAsync(cancellationToken);
                foreach (var dev in staleDevices)
                {
                    try
                    {
                        await notifier.NotifyDeviceUpdatedAsync(
                            EntityMappers.ToDto(dev, presence: tracker.GetDevicePresence(dev.Id), hasActiveConnection: false),
                            cancellationToken);
                    }
                    catch { }
                }
            }
        }

        var openSessions = await db.Sessions
            .Include(s => s.HostDevice)
            .Where(s => s.State != SessionState.Completed
                && s.State != SessionState.Rejected
                && s.State != SessionState.TimedOut
                && s.State != SessionState.Cancelled
                && s.State != SessionState.Failed
                && s.State != SessionState.Revoked)
            .ToListAsync(cancellationToken);

        var cleaned = new List<(SessionEntity Session, AuditEventEntity Audit, bool WasRevoked)>();

        foreach (var session in openSessions)
        {
            var presence = tracker?.GetDevicePresence(session.HostDeviceId);
            var evaluation = EvaluateSession(session, now, presence);
            if (!evaluation.ShouldClose)
                continue;

            var previousState = session.State;
            session.State = evaluation.TargetState;
            session.EndedAt = now;
            session.EndReason = evaluation.Reason;

            db.SessionEvents.Add(new SessionEventEntity
            {
                Id = Guid.NewGuid(),
                SessionId = session.Id,
                PreviousState = previousState,
                NewState = evaluation.TargetState,
                ActorIdentity = "system:stale-session-cleanup",
                Note = evaluation.Reason,
                OccurredAt = now
            });

            var audit = new AuditEventEntity
            {
                Id = Guid.NewGuid(),
                EventType = "session.stale_cleaned",
                ActorUserId = null,
                ActorEmail = "system@remotedesktop.local",
                TargetDeviceId = session.HostDeviceId,
                SessionId = session.Id,
                Summary = AuditSecretRedactor.Sanitize(
                    $"Stale session transitioned from {previousState} to {evaluation.TargetState}: {evaluation.Reason}"),
                OccurredAt = now
            };
            db.AuditEvents.Add(audit);
            cleaned.Add((session, audit, evaluation.TargetState == SessionState.Revoked));
        }

        if (cleaned.Count == 0)
            return 0;

        await db.SaveChangesAsync(cancellationToken);

        foreach (var item in cleaned)
        {
            try
            {
                if (item.WasRevoked)
                    await notifier.NotifySessionRevokedAsync(item.Session.Id, item.Session.EndReason ?? "Revoked", cancellationToken);

                await notifier.NotifySessionUpdatedAsync(EntityMappers.ToDto(item.Session), cancellationToken);
                await notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(item.Audit), cancellationToken);
            }
            catch
            {
                // Best-effort control-plane broadcast after DB state commit.
            }
        }

        return cleaned.Count;
    }

    private (bool ShouldClose, SessionState TargetState, string Reason) EvaluateSession(
        SessionEntity session,
        DateTimeOffset now,
        SignallingConnectionTracker.HostPresenceSnapshot? presence)
    {
        if (session.HostDevice is not null && session.HostDevice.IsRevoked)
            return (true, SessionState.Revoked, "Host device was revoked while session remained open.");

        switch (session.State)
        {
            case SessionState.Created:
            case SessionState.AuthorisationPending:
                if (now - session.CreatedAt >= _pendingAuthorisationTimeout)
                    return (true, SessionState.TimedOut, "Session expired before host authorisation completed.");
                break;

            case SessionState.Authorised:
            case SessionState.RelayConnecting:
                if (now - session.CreatedAt >= _signallingConnectTimeout)
                    return (true, SessionState.TimedOut, "Session signalling timed out before establishing media connection.");
                break;

            case SessionState.Connected:
            case SessionState.Disconnected:
                if (session.HostDevice is not null && session.HostDevice.Status is not (DeviceStatus.Online or DeviceStatus.InSession))
                {
                    var lastSeen = presence?.HubDisconnectedAtUtc
                        ?? presence?.LastHeartbeatUtc
                        ?? session.HostDevice.LastOnlineAt
                        ?? session.ConnectedAt
                        ?? session.CreatedAt;
                    if (now - lastSeen >= _offlineActiveTimeout)
                    {
                        var reason = session.HostDevice.Status == DeviceStatus.Sleeping
                            ? "Session grace period expired while host laptop remained asleep."
                            : "Session grace period expired because host device remained unreachable past timeout.";
                        return (true, SessionState.TimedOut, reason);
                    }
                }
                break;
        }

        return (false, session.State, string.Empty);
    }
}
