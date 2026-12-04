namespace RemoteDesktop.Security;

public enum NetworkFailureCategory
{
    Unknown = 0,
    DnsResolution = 1,
    WindowsFirewallOutboundBlock = 2,
    CorporateProxyOrFirewall = 3,
    RouterOrStrictNat = 4,
    VpnInterference = 5,
    TurnRelayUnavailable = 6,
    BackendUnreachable = 7,
    TlsCertificateError = 8
}

public sealed record NetworkConnectivityDiagnosticReport(
    NetworkFailureCategory Category,
    string Direction,
    string Protocol,
    string DestinationHost,
    int DestinationPort,
    string PlainEnglishSummary,
    IReadOnlyList<string> SafeRemediationSteps);

/// <summary>
/// Outbound-only connectivity failure classifier compatible with Windows Defender Firewall
/// enabled with default inbound blocking. Never recommends disabling Windows Firewall.
/// </summary>
public static class NetworkConnectivityDiagnostics
{
    public static NetworkConnectivityDiagnosticReport ClassifyFailure(
        string destinationHost,
        int destinationPort,
        string protocol,
        string? rawErrorMessage,
        bool isVpnActive = false,
        bool isTurnPath = false)
    {
        var msg = rawErrorMessage ?? string.Empty;
        var host = string.IsNullOrWhiteSpace(destinationHost) ? "unknown-host" : destinationHost.Trim();
        var proto = string.IsNullOrWhiteSpace(protocol) ? "HTTPS" : protocol.Trim().ToUpperInvariant();

        if (msg.Contains("No such host", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("Name or service not known", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("DNS", StringComparison.OrdinalIgnoreCase))
        {
            return new NetworkConnectivityDiagnosticReport(
                NetworkFailureCategory.DnsResolution,
                "Outbound",
                proto,
                host,
                destinationPort,
                $"Outbound {proto} connection to {host}:{destinationPort} could not resolve the server hostname (DNS failure).",
                [
                    $"Verify DNS resolution for '{host}' works on this PC.",
                    "Confirm local DNS or VPN split-DNS settings can resolve the RemoteDesktop domain."
                ]);
        }

        if (msg.Contains("SSL", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("TLS", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("AuthenticationException", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("certificate", StringComparison.OrdinalIgnoreCase))
        {
            return new NetworkConnectivityDiagnosticReport(
                NetworkFailureCategory.TlsCertificateError,
                "Outbound",
                proto,
                host,
                destinationPort,
                $"Outbound TLS handshake to {host}:{destinationPort} failed because the server certificate was untrusted or mismatched.",
                [
                    "Verify system clock/time synchronization and TLS certificate chain for the Backend or TURNS endpoint.",
                    "Check whether an enterprise TLS inspection proxy is intercepting outbound HTTPS traffic."
                ]);
        }

        if (msg.Contains("WSAEACCES", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("10013", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("forbidden by its access permissions", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("policy", StringComparison.OrdinalIgnoreCase))
        {
            return new NetworkConnectivityDiagnosticReport(
                NetworkFailureCategory.WindowsFirewallOutboundBlock,
                "Outbound",
                proto,
                host,
                destinationPort,
                $"Local Windows Firewall or endpoint security policy blocked outbound {proto} traffic to {host}:{destinationPort}.",
                [
                    "Keep Windows Defender Firewall enabled with default inbound blocking.",
                    $"Allow only scoped outbound {proto} traffic for the signed RemoteDesktop executable to {host}:{destinationPort}."
                ]);
        }

        if (isVpnActive)
        {
            return new NetworkConnectivityDiagnosticReport(
                NetworkFailureCategory.VpnInterference,
                "Outbound",
                proto,
                host,
                destinationPort,
                $"Outbound {proto} traffic to {host}:{destinationPort} failed while a VPN tunnel is active.",
                [
                    "Check VPN split-tunneling rules or UDP encapsulation policies (prefer TURNS TCP/443 or TURN TCP when VPN drops UDP).",
                    "Keep Windows Defender Firewall enabled."
                ]);
        }

        if (isTurnPath || proto is "TURN" or "TURNS" or "UDP")
        {
            return new NetworkConnectivityDiagnosticReport(
                isTurnPath ? NetworkFailureCategory.TurnRelayUnavailable : NetworkFailureCategory.RouterOrStrictNat,
                "Outbound",
                proto,
                host,
                destinationPort,
                $"Outbound {proto} media relay check to {host}:{destinationPort} timed out across the current NAT or upstream firewall.",
                [
                    "Confirm TURN over TLS (TCP/443 or TCP/5349) fallback is enabled on the relay for restrictive NAT/corporate networks.",
                    "Do not disable Windows Defender Firewall or open general inbound ports on Host PCs."
                ]);
        }

        if (msg.Contains("407", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("proxy", StringComparison.OrdinalIgnoreCase))
        {
            return new NetworkConnectivityDiagnosticReport(
                NetworkFailureCategory.CorporateProxyOrFirewall,
                "Outbound",
                proto,
                host,
                destinationPort,
                $"Corporate proxy or egress firewall intercepted outbound {proto} traffic to {host}:{destinationPort}.",
                [
                    "Permit outbound HTTPS (443) and WebSocket upgrade connections to the RemoteDesktop domain through the corporate egress proxy.",
                    "Keep Windows Defender Firewall enabled."
                ]);
        }

        return new NetworkConnectivityDiagnosticReport(
            NetworkFailureCategory.BackendUnreachable,
            "Outbound",
            proto,
            host,
            destinationPort,
            $"Outbound {proto} connection to {host}:{destinationPort} could not reach the RemoteDesktop service ({AuditSecretRedactor.Sanitize(msg)}).",
            [
                $"Verify internet connectivity and reachability of {host}:{destinationPort} over outbound {proto}.",
                "Windows Defender Firewall default inbound blocking is compatible; check upstream router or ISP filtering only if HTTPS/443 is blocked."
            ]);
    }
}
