using System.Net;
using RemoteDesktop.Contracts.Signalling;
using SIPSorcery.Net;
using SIPSorceryMedia.Abstractions;

namespace RemoteDesktop.Media.WebRtc;

public sealed record ObservedIceCandidatePair(
    string? LocalCandidateType,
    string? RemoteCandidateType,
    string? TransportProtocol,
    string? LocalAddress,
    string? RemoteAddress,
    string? RelayServerAddress);

public sealed record RtcpObservedMetrics(
    double? RttMs,
    double? PacketLossPercent,
    uint? Jitter);

/// <summary>
/// Inspects SIPSorcery ICE channel state for genuinely nominated candidate pairs without inferring from policy.
/// </summary>
public static class WebRtcIceDiagnostics
{
    public static ObservedIceCandidatePair? TryObserveSelectedCandidatePair(RTCPeerConnection? peerConnection)
    {
        if (peerConnection is null)
            return null;

        try
        {
            var entry = peerConnection.GetRtpChannel()?.NominatedEntry;
            if (entry is null)
                return null;

            var local = entry.LocalCandidate;
            var remote = entry.RemoteCandidate;
            if (local is null && remote is null)
                return null;

            var localType = local?.type.ToString().ToLowerInvariant();
            var remoteType = remote?.type.ToString().ToLowerInvariant();
            string? relayServerAddress = null;
            if (local?.IceServer?.ServerEndPoint is { } localRelayEp)
            {
                relayServerAddress = localRelayEp.ToString();
            }
            else if (remote?.IceServer?.ServerEndPoint is { } remoteRelayEp)
            {
                relayServerAddress = remoteRelayEp.ToString();
            }
            else if (localType == "relay" && local is not null)
            {
                relayServerAddress = $"{local.address}:{local.port}";
            }

            return new ObservedIceCandidatePair(
                LocalCandidateType: localType,
                RemoteCandidateType: remoteType,
                TransportProtocol: (local ?? remote)?.protocol.ToString().ToLowerInvariant(),
                LocalAddress: local is null ? null : $"{local.address}:{local.port}",
                RemoteAddress: remote is null ? null : $"{remote.address}:{remote.port}",
                RelayServerAddress: relayServerAddress);
        }
        catch
        {
            return null;
        }
    }

    public static SelectedCandidatePairDto? ToSelectedCandidatePairDto(
        Guid sessionId,
        ObservedIceCandidatePair? pair,
        string pairState = "succeeded")
    {
        if (sessionId == Guid.Empty || pair is null ||
            string.IsNullOrWhiteSpace(pair.LocalCandidateType) ||
            string.IsNullOrWhiteSpace(pair.RemoteCandidateType))
        {
            return null;
        }

        return new SelectedCandidatePairDto(
            SessionId: sessionId,
            LocalCandidateType: pair.LocalCandidateType,
            RemoteCandidateType: pair.RemoteCandidateType,
            TransportProtocol: pair.TransportProtocol ?? "udp",
            RelayServerAddress: pair.RelayServerAddress ?? string.Empty,
            PairState: pairState);
    }

    public static string NormaliseCandidateLine(string? candidateLine)
    {
        var trimmed = (candidateLine ?? string.Empty).Trim();
        if (trimmed.StartsWith("a=candidate:", StringComparison.OrdinalIgnoreCase))
            return trimmed["a=".Length..].Trim();

        if (trimmed.StartsWith("candidate:", StringComparison.OrdinalIgnoreCase))
            return trimmed;

        return $"candidate:{trimmed}";
    }

    /// <summary>
    /// Extracts genuine RTCP RTT (RFC 3550 §6.4.1 compact-NTP formula) and packet-loss fraction
    /// from SIPSorcery RTCP reception reports. Absent metrics remain null and are never coerced to zero.
    /// </summary>
    public static RtcpObservedMetrics ExtractRtcpMetrics(RTCPCompoundPacket? packet, DateTime utcNow)
    {
        if (packet is null)
            return new RtcpObservedMetrics(null, null, null);

        var reports = packet.ReceiverReport?.ReceptionReports is { Count: > 0 } rrReports
            ? rrReports
            : packet.SenderReport?.ReceptionReports;

        if (reports is null || reports.Count == 0)
            return new RtcpObservedMetrics(null, null, null);

        var sample = reports[0];
        var packetLossPercent = Math.Round((sample.FractionLost / 256.0) * 100.0, 2);
        double? rttMs = null;

        if (sample.LastSenderReportTimestamp != 0)
        {
            var ntpNow = RTCPSession.DateTimeToNtpTimestamp(utcNow);
            var compactNow = (uint)((ntpNow >> 16) & 0xFFFFFFFFUL);
            var rttUnits = unchecked(compactNow - sample.LastSenderReportTimestamp - sample.DelaySinceLastSenderReport);
            var candidateMs = (rttUnits / 65536.0) * 1000.0;
            if (double.IsFinite(candidateMs) && candidateMs is >= 0 and <= 30_000.0)
            {
                rttMs = Math.Round(candidateMs, 2);
            }
        }

        return new RtcpObservedMetrics(rttMs, packetLossPercent, sample.Jitter);
    }
}
