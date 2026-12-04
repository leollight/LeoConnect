using System.Net;
using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using RemoteDesktop.Contracts.Network;
using RemoteDesktop.Infrastructure.Persistence;

namespace RemoteDesktop.Backend.Services;

public sealed class NetworkObservationService
{
    private readonly ApplicationDbContext _db;
    private readonly IConfiguration _configuration;
    private readonly ControlPlaneNotifier _notifier;

    public NetworkObservationService(
        ApplicationDbContext db,
        IConfiguration configuration,
        ControlPlaneNotifier notifier)
    {
        _db = db;
        _configuration = configuration;
        _notifier = notifier;
    }

    public static (string? ObservedPublicIp, string? IntermediaryProxyAddress) ExtractClientAddresses(HttpContext? httpContext)
    {
        if (httpContext is null)
            return (null, null);

        var remoteIp = NormalizeIpString(httpContext.Connection.RemoteIpAddress?.ToString());

        string? proxyChain = null;
        if (httpContext.Request.Headers.TryGetValue("X-Forwarded-For", out var xff) && !string.IsNullOrWhiteSpace(xff))
        {
            var rawXff = xff.ToString().Trim();
            // Do not blindly trust arbitrary XFF as device public IP unless ForwardedHeaders already resolved RemoteIpAddress;
            // record any unconsumed proxy hop chain separately as IntermediaryProxyAddress.
            if (!string.Equals(rawXff, remoteIp, StringComparison.OrdinalIgnoreCase))
            {
                proxyChain = rawXff.Length <= 256 ? rawXff : rawXff[..256];
            }
        }
        else if (httpContext.Request.Headers.TryGetValue("Via", out var via) && !string.IsNullOrWhiteSpace(via))
        {
            var rawVia = via.ToString().Trim();
            proxyChain = rawVia.Length <= 256 ? rawVia : rawVia[..256];
        }

        return (remoteIp, proxyChain);
    }

    public static string? NormalizePrivateIp(string? rawIp) => NormalizeIpString(rawIp);

    public async Task RecordObservationAsync(
        string entityKind,
        Guid deviceId,
        string deviceName,
        Guid? userId,
        HttpContext? httpContext,
        string? reportedPrivateIp,
        Guid? sessionId = null,
        string connectionMode = NetworkConnectionMode.ControlPlaneHttps,
        string? turnRelayAddress = null,
        CancellationToken cancellationToken = default)
    {
        if (deviceId == Guid.Empty)
            return;

        var (observedPublicIp, proxyAddress) = ExtractClientAddresses(httpContext);
        var cleanPrivateIp = NormalizeIpString(reportedPrivateIp);
        var cleanRelay = string.IsNullOrWhiteSpace(turnRelayAddress)
            ? null
            : (turnRelayAddress.Trim().Length <= 256 ? turnRelayAddress.Trim() : turnRelayAddress.Trim()[..256]);
        var cleanMode = string.IsNullOrWhiteSpace(connectionMode) ? NetworkConnectionMode.ControlPlaneHttps : connectionMode.Trim();
        var now = DateTimeOffset.UtcNow;

        if (string.Equals(entityKind, NetworkObservationKind.Host, StringComparison.OrdinalIgnoreCase))
        {
            var host = _db.Devices.Local.FirstOrDefault(d => d.Id == deviceId)
                ?? await _db.Devices.FirstOrDefaultAsync(d => d.Id == deviceId, cancellationToken);
            if (host is not null)
            {
                if (!string.IsNullOrWhiteSpace(observedPublicIp))
                    host.LastObservedPublicIp = observedPublicIp;
                if (!string.IsNullOrWhiteSpace(cleanPrivateIp))
                    host.LastReportedPrivateIp = cleanPrivateIp;
                if (!string.IsNullOrWhiteSpace(proxyAddress))
                    host.LastIntermediaryProxyIp = proxyAddress;
                host.FirstObservedNetworkAt ??= now;
                host.LastObservedNetworkAt = now;
            }
        }
        else if (string.Equals(entityKind, NetworkObservationKind.Controller, StringComparison.OrdinalIgnoreCase))
        {
            var ctrl = _db.ControllerDevices.Local.FirstOrDefault(c => c.Id == deviceId)
                ?? await _db.ControllerDevices.FirstOrDefaultAsync(c => c.Id == deviceId, cancellationToken);
            if (ctrl is not null)
            {
                if (!string.IsNullOrWhiteSpace(observedPublicIp))
                    ctrl.LastObservedPublicIp = observedPublicIp;
                if (!string.IsNullOrWhiteSpace(cleanPrivateIp))
                    ctrl.LastReportedPrivateIp = cleanPrivateIp;
                if (!string.IsNullOrWhiteSpace(proxyAddress))
                    ctrl.LastIntermediaryProxyIp = proxyAddress;
                ctrl.FirstObservedNetworkAt ??= now;
                ctrl.LastObservedNetworkAt = now;
            }
        }

        // Preserve previously known values when recording a media-mode update (e.g. TURN relay check) without an HTTP public IP change,
        // and NEVER overwrite ObservedPublicIp with a TURN relay address.
        var currentRows = await _db.NetworkObservations
            .Where(n => n.EntityKind == entityKind && n.DeviceId == deviceId && n.IsCurrent)
            .OrderByDescending(n => n.LastObservedAt)
            .ToListAsync(cancellationToken);

        var latest = currentRows.FirstOrDefault();
        var effectivePublicIp = observedPublicIp ?? latest?.ObservedPublicIp;
        var effectivePrivateIp = cleanPrivateIp ?? latest?.ReportedPrivateIp;
        var effectiveProxy = proxyAddress ?? latest?.IntermediaryProxyAddress;

        if (latest is not null
            && string.Equals(latest.ObservedPublicIp, effectivePublicIp, StringComparison.OrdinalIgnoreCase)
            && string.Equals(latest.ReportedPrivateIp, effectivePrivateIp, StringComparison.OrdinalIgnoreCase)
            && string.Equals(latest.TurnRelayAddress, cleanRelay ?? latest.TurnRelayAddress, StringComparison.OrdinalIgnoreCase)
            && string.Equals(latest.IntermediaryProxyAddress, effectiveProxy, StringComparison.OrdinalIgnoreCase)
            && string.Equals(latest.ConnectionMode, cleanMode, StringComparison.OrdinalIgnoreCase)
            && (!sessionId.HasValue || latest.SessionId == sessionId))
        {
            latest.LastObservedAt = now;
            if (!latest.SessionId.HasValue && sessionId.HasValue)
                latest.SessionId = sessionId;
            return;
        }

        foreach (var prev in currentRows)
            prev.IsCurrent = false;

        _db.NetworkObservations.Add(new NetworkObservationEntity
        {
            Id = Guid.NewGuid(),
            EntityKind = entityKind,
            DeviceId = deviceId,
            DeviceName = string.IsNullOrWhiteSpace(deviceName) ? entityKind : deviceName.Trim(),
            UserId = userId,
            SessionId = sessionId,
            ObservedPublicIp = effectivePublicIp,
            ReportedPrivateIp = effectivePrivateIp,
            TurnRelayAddress = cleanRelay,
            IntermediaryProxyAddress = effectiveProxy,
            ConnectionMode = cleanMode,
            FirstObservedAt = now,
            LastObservedAt = now,
            IsCurrent = true
        });
    }

    public async Task<NetworkRetentionPurgeResultDto> PurgeExpiredHistoryAsync(
        int? retentionDaysOverride,
        string actorEmail,
        CancellationToken cancellationToken = default)
    {
        var configuredDays = _configuration.GetValue("NetworkAuditing:RetentionDays", 90);
        var days = Math.Clamp(retentionDaysOverride ?? configuredDays, 1, 3650);
        var cutoff = DateTimeOffset.UtcNow.AddDays(-days);
        int purged;

        if (_db.Database.IsRelational())
        {
            purged = await _db.NetworkObservations
                .Where(n => !n.IsCurrent && n.LastObservedAt < cutoff)
                .ExecuteDeleteAsync(cancellationToken);
        }
        else
        {
            var expired = await _db.NetworkObservations
                .Where(n => !n.IsCurrent && n.LastObservedAt < cutoff)
                .ToListAsync(cancellationToken);
            purged = expired.Count;
            if (expired.Count > 0)
                _db.NetworkObservations.RemoveRange(expired);
        }

        var audit = new AuditEventEntity
        {
            Id = Guid.NewGuid(),
            EventType = "NetworkHistoryRetentionPurged",
            ActorEmail = actorEmail,
            Summary = $"Purged {purged} historical network observation record(s) older than {days} day(s).",
            OccurredAt = DateTimeOffset.UtcNow
        };
        _db.AuditEvents.Add(audit);
        await _db.SaveChangesAsync(cancellationToken);
        await _notifier.NotifyAuditCreatedAsync(EntityMappers.ToDto(audit), cancellationToken);

        return new NetworkRetentionPurgeResultDto(purged, days, cutoff);
    }

    private static string? NormalizeIpString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var trimmed = raw.Trim();
        if (!IPAddress.TryParse(trimmed, out var ip))
            return null;

        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        return ip.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6
            ? ip.ToString()
            : null;
    }
}
