# RemoteDesktop Windows Firewall & Two-PC Network Acceptance Guide (`1.0.0-stage2g1.4`)

## 1. Outbound-Only Architecture

RemoteDesktop Host and Controller are engineered to operate cleanly with **Windows Defender Firewall enabled and default inbound blocking active** across Domain, Private, and Public profiles:

- **Control Plane / Signalling:** Strictly **outbound HTTPS / WSS (TCP 443)** initiated from Host and Controller toward the Backend server.
- **Media / Input Transport:** **Outbound ICE / STUN / WebRTC** peer-to-peer when direct NAT traversal succeeds, automatically falling back to **outbound TURN relay (UDP/TCP 3478 or TURNS TLS 5349/443)** behind strict symmetric/corporate NATs or firewalls.
- **Zero Inbound Workstation Ports:** Never instruct end users to disable Windows Defender Firewall or open inbound TCP/RDP ports on Host PCs.

## 2. Read-Only Workstation Firewall Diagnostic Tool

Run [`scripts\Test-FirewallConnectivity.ps1`](../scripts/Test-FirewallConnectivity.ps1) on any Windows PC (standard non-elevated PowerShell):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-FirewallConnectivity.ps1 `
  -BackendUrl "https://rdp.yourdomain.com" `
  -TurnHost "turn.yourdomain.com" `
  -TurnPort 3478 `
  -JsonOutputPath .\firewall-report.json
```

This script is strictly read-only (`firewallRuleChangesMade=false`, `elevationRequested=false`) and reports:
1. Windows Defender Firewall profile states (`Domain`, `Private`, `Public`: Enabled + DefaultInboundAction + DefaultOutboundAction).
2. Outbound DNS + TCP reachability to Backend and TURN without altering system rules.

## 3. Two-PC & WAN/NAT/TURN Manual Verification Checklist

Automated tests verify IP classification (`DirectWebRtc` vs `TurnRelay` vs `ControlPlaneHttps`), TURN address isolation (never overwriting `ObservedPublicIp`), and outbound failure classification locally; **physical two-PC cross-network acceptance remains pending operator two-machine execution**:

1. Deploy Backend + Coturn on the external VPS with TLS (`https://`) and verify `Verify-CoturnMediaPaths.ps1`.
2. Ensure both Windows Host and Windows Controller keep Windows Defender Firewall **On (Default Inbound = Block)**.
3. Test same-LAN / home NAT session -> confirm Admin Network UI (`🌐 Network & IPs`) reports `DirectWebRtc` with accurate `ObservedPublicIp` and `ReportedPrivateIp`.
4. Test across carrier/corporate NAT or mobile hotspot -> confirm automatic relay fallback -> confirm Admin Network UI reports `TurnRelay`, populates `TurnRelayAddress`, and keeps Host `ObservedPublicIp` distinct from the TURN server IP.
5. Verify a standard `Operator` account can inspect only its own Controller device (`/api/network/controller/self`) and authorised Host (`/api/network/controller/hosts/{id}`), while receiving `403 Forbidden` on `/api/network/admin/*`.
6. Verify the Admin's identity displays visibly on the Host Agent banner whenever an Admin controls a Host.
