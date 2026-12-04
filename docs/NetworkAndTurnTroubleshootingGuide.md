# Network, Firewall & STUN/TURN Troubleshooting Guide (`1.0.0-stage2g1.5`)

## 1. Adaptive International Connectivity Architecture
RemoteDesktop Stage 2G.1.5 defaults to **Adaptive Direct WebRTC + STUN + Automatic Coturn TURN Fallback** (`Relay:RelayOnly = false`, `iceTransportPolicy = "all"`):

1. **Control Plane & Signalling:** Outbound HTTPS / WSS (`TCP 443`) from both Host and Controller to the internet-reachable Backend.
2. **Direct NAT Traversal (Preferred for Low Latency):** WebRTC ICE gathers host and STUN server-reflexive (`srflx`) candidates using configured STUN endpoints (`Relay:StunUrls`, defaulting to `stun:<Relay:Host>:<Relay:Port>`).
3. **Automatic TURN Relay Fallback:** When symmetric NATs, CGNAT, or strict enterprise/ISP firewalls prevent direct P2P media, ICE automatically falls back to ephemeral HMAC-authenticated Coturn TURN relay over **UDP `3478`**, **TCP `3478`**, or **TLS/TURNS `5349`**.
4. **Strict Relay-Only Override (Optional):** Administrators can still enforce `RelayOnly = true` (`iceTransportPolicy = "relay"`) at any time via `PUT /api/config/relay` or `TURN_RELAY_ONLY=true`.

## 2. Windows Defender Firewall (Must Remain Enabled)
- **Never disable Windows Defender Firewall** and **never open inbound TCP/UDP ports** on Host or Controller workstations.
- Both Host and Controller initiate **outbound-only** connections:
  - Outbound `TCP 443` (HTTPS API, downloads, SignalR WSS)
  - Outbound `UDP/TCP 3478` and `TCP 5349` (STUN / TURN / TURNS)
  - Outbound ephemeral UDP for direct WebRTC when permitted by NAT

## 3. Read-Only Diagnostic Tools (No Elevation, Zero Rule Changes)
Run from the extracted distribution root:
```powershell
# 1. Inspect Windows Defender Firewall profiles & outbound reachability
powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Test-FirewallConnectivity.ps1 -BackendUrl https://rdp.your-domain.example -TurnHost turn.your-domain.example

# 2. Verify external HTTPS Backend & Coturn deployment readiness (rejects localhost/HTTP)
powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Test-ExternalDeploymentReadiness.ps1 -BackendUrl https://rdp.your-domain.example -TurnHost turn.your-domain.example
```

## 4. Common International Pilot Failure Modes & Fixes
| Symptom | Likely Cause | Fix |
|---|---|---|
| `Test-ExternalDeploymentReadiness.ps1` exits `2` (`loopback` / `http`) | Backend still pointed at `localhost` or plaintext HTTP | Deploy Backend to VPS behind Nginx + Let's Encrypt HTTPS and set `Relay__PublicBaseUrl=https://rdp.your-domain.example`. |
| Host invitation opens, download returns `503` | `HostInstaller` binaries not staged on Backend VPS | Copy `Host\` contents into `/opt/remotedesktop/backend/App_Data/HostInstaller` and set `remotedesktop` ownership. |
| Controller connects to signalling, video stays negotiating | Symmetric NAT + Coturn unreachable on `3478`/`5349` or `49152-65535/udp` | Verify VPS cloud security group & UFW open UDP/TCP `3478`, TCP `5349`, UDP `49152-65535`, and `external-ip` in `/etc/turnserver.conf` matches VPS public IP. |
| `403 Forbidden` when Controller requests `/api/network/admin/*` | Expected security boundary | Only the sole Administrator account may view Host/Controller IP addresses and network history. |
| Host installer reports `UAC cancelled` | User clicked No on UAC prompt | Temporary files were cleaned up and the invitation was NOT consumed; re-run `RemoteDesktop.Host.Installer.exe` to retry. |
