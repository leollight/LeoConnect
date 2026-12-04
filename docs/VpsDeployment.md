# Portable VPS Deployment Guide

The entire control plane and relay architecture is portable across local development and Linux VPS production without redesign or hardcoded hostnames/IPs.

## Production Stack
- **Ubuntu 24.04 LTS** VPS
- **ASP.NET Core 10 (`RemoteDesktop.Backend`)** behind **Nginx** + **Certbot TLS**
- **PostgreSQL** (`remotedesktop_prod` database, least-privilege `remotedesktop_app` role)
- **Coturn** (`turn:` UDP/TCP on port `3478` + `turns:` TLS 1.2+ on TCP `5349` + ephemeral UDP media relay range `49152-65535/udp`)
- **React Dashboard (`web/RemoteDesktop.WebDashboard`)**: built once with `npm run build` (`dist/`) and served over HTTPS by Nginx on the same origin as `/api` and `/hubs`, eliminating cross-origin issues.

## Firewall Port Distinction & Security Hygiene
| Port / Range | Protocol | Purpose | Exposed To |
| :--- | :--- | :--- | :--- |
| `22` | TCP | SSH administration (rate-limited) | Admin IP |
| `80`, `443` | TCP | Certbot HTTP-01 + HTTPS Backend/Dashboard/SignalR | Public HTTPS clients |
| `3478` | UDP + TCP | STUN / TURN listening port (authentication & allocations) | Host & Controller peers |
| `5349` | TCP (+ optional UDP) | TURNS TLS 1.2+ listening fallback port | Firewalled Host & Controller peers |
| `49152–65535` | UDP | Coturn ephemeral media relay sockets (RTP/SRTP forwarding) | Peer-to-relay traffic |

> **Important Distinction:** Ports `3478`/`5349` are control/listening ports for STUN/TURN authentication (`use-auth-secret` HMAC-SHA1). Actual relayed SRTP/VP8 packets flow over allocated sockets in `49152–65535/udp`. Never expose `5432` (PostgreSQL) or `5000` (Kestrel loopback) publicly, and never place `TURN_SHARED_SECRET` or `session-signing.key` inside client packages or source archives.

## Deployment Steps
1. Provision base VPS dependencies (PostgreSQL, Coturn, Nginx, Certbot, UFW, .NET 10):
   ```bash
   sudo ./deployment/vps/install-vps.sh
   ```
2. Configure DNS `A`/`AAAA` records for your backend domain (e.g. `rdp.your-domain.example`) and TURN relay domain (e.g. `turn.your-domain.example`), then issue TLS certificates via Certbot (`sudo certbot certonly --nginx -d turn.your-domain.example`).
3. Provision Coturn (`deployment/vps/deploy-relay.sh`):
   ```bash
   sudo ./deployment/vps/deploy-relay.sh turn.your-domain.example 3478 turn.your-domain.example [optional-public-nat-ip] [--rotate-secret]
   ```
   - Keeps `TURN_SHARED_SECRET` strictly in `/etc/remotedesktop/server.env` (`0640`) and `/etc/turnserver.conf` (`0640`), preserving existing secrets across idempotent upgrades unless `--rotate-secret` is explicitly passed.
   - Configures UDP `3478`, TCP fallback (`TURN_ENABLE_TCP_FALLBACK=true`), and TLS `5349` (`TURN_ENABLE_TLS_FALLBACK=true`), blocks loopback/RFC1918/IPv6 link-local & cloud metadata peer IPs (`169.254.0.0/16`), and installs `certbot-coturn-hook.sh` scoped strictly to the configured TURN domain.
4. Publish and deploy `RemoteDesktop.Backend` (`deployment/vps/deploy-backend.sh`) and apply EF Core migrations:
   ```bash
   dotnet ef database update --project src/RemoteDesktop.Infrastructure --startup-project src/RemoteDesktop.Backend
   ```
5. Build `web/RemoteDesktop.WebDashboard`:
   ```bash
   cd web/RemoteDesktop.WebDashboard
   npm ci && npm run build
   ```
   Copy `dist/` to Nginx web root (`/var/www/remotedesktop-dashboard`) and configure Nginx to serve SPA static files on `/` while proxying `/api` and `/hubs` (with WebSocket upgrade headers) to `http://127.0.0.1:5000`.
6. On Windows client PCs, generated `enrolment-bootstrap.json` packages will automatically carry `https://rdp.your-domain.example` and require zero inbound firewall ports on client networks.
7. **Live Coturn Verification & Log Hygiene:**
   - Run `pwsh ./scripts/Verify-CoturnMediaPaths.ps1 -BackendBaseUrl https://rdp.your-domain.example -TurnHost turn.your-domain.example -TurnSharedSecret "<SECRET>"` from an external test workstation to verify TCP `3478`/`5349` reachability and real `RelayOnly` VP8 transport.
   - Inspect Coturn logs cleanly with sensitive IPs/usernames redacted before sharing:
     ```bash
     sudo journalctl -u coturn -n 200 --no-pager | sed -E 's/user=[^ ]+/user=[REDACTED]/g'
     ```
