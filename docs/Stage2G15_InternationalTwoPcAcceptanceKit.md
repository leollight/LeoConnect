# Stage 2G.1.5 — Real Two-Computer International Acceptance Test Kit (`1.0.0-stage2g1.5`)

**Status:** `PENDING LIVE EXECUTION` — *Do not mark any test passed unless the real live operation between two physically separate Windows computers in different countries was actually performed and recorded.*

## 1. Prerequisites Before Starting

1. **External Internet-Reachable Backend (HTTPS + WSS):**
   - Deploy `BackendDeployment\` to an internet-reachable Linux VPS behind Nginx + Let's Encrypt HTTPS (`https://rdp.your-domain.example`).
   - Run EF Core migrations (`dotnet ef database update`) against PostgreSQL 17.
   - Stage `Host\` binaries into `/opt/remotedesktop/backend/App_Data/HostInstaller` and `ControllerSetup\` binaries into `/opt/remotedesktop/backend/App_Data/ControllerPackage`.
   - Provision the single **Administrator** account once during initial setup.
2. **External Internet-Reachable Coturn STUN/TURN Infrastructure:**
   - Provision Coturn via `deployment/vps/deploy-relay.sh turn.your-domain.example 3478` with Let's Encrypt TLS (`5349`), UDP/TCP `3478`, and `TURN_RELAY_ONLY=false` (adaptive Direct WebRTC + STUN + automatic TURN fallback).
   - Confirm server firewall opens inbound TCP `443` (Backend HTTPS/WSS), UDP/TCP `3478` (STUN/TURN), TCP `5349` (TURNS), and Coturn relay UDP port range (`49152–65535`).
3. **Read-Only External & Firewall Pre-Flight Check (Computer A):**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Test-ExternalDeploymentReadiness.ps1 -BackendUrl https://rdp.your-domain.example -TurnHost turn.your-domain.example
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Test-FirewallConnectivity.ps1 -BackendUrl https://rdp.your-domain.example -TurnHost turn.your-domain.example
   ```
   - Confirm **Windows Defender Firewall remains enabled** on Domain, Private, and Public profiles with default inbound blocking on both computers.
4. **Unsigned Development Pilot Build Notice (if not yet commercially OV/EV signed):**
   - Inform your friend in advance that this pilot installer is currently an unsigned Development build (`isDevelopmentUnsigned=true`). Windows SmartScreen may show *"Windows protected your PC"*; verify the SHA-256 checksum from `Checksums\SHA256SUMS.txt` before choosing *More info -> Run anyway*.

---

## 2. Test Topology & Responsibilities

### Computer A — Platform Owner (Your Windows Computer)
- **Do NOT install the Host on Computer A.**
- Launch `RemoteDesktop.Controller.exe` and connect to `https://rdp.your-domain.example`.
- Use the **Administrator** account to manage the platform, create/activate a separate **Controller** account (or test Controller workflow), inspect authorised network diagnostics, restrict permissions, suspend Controller, and trigger emergency session termination.
- Sign in as **Controller**, create a Host invitation, send the single invitation link to your friend, connect to the Host, and verify live screen viewing, keyboard/mouse input, and system playback audio.

### Computer B — Friend's Windows Computer (Different Country, Separate Internet Connection)
Your friend performs only these four steps (no manual server URL, no manual configuration files, no firewall edits):
1. **Open the invitation link** (`https://rdp.your-domain.example/invite/...`) in their browser.
2. **Download the Host application** (`RemoteDesktop-Host-Setup.zip`) and extract all files.
3. **Review the permissions** shown clearly on the invitation page and inside `RemoteDesktop.Host.Installer.exe`.
4. **Accept the invitation and installation** (tick the consent box, click **Install RemoteDesktop Host**, and approve Windows UAC).

---

## 3. Required Live Acceptance Tests (Record Actual Results Only)

> **Rule:** Never mark a row `PASSED` unless the actual live operation across two separate countries/networks succeeded. Record UTC timestamps and redacted diagnostics (never include raw tokens, passwords, or private keys).

| # | Required Live Test | Result (`PENDING` / `PASSED` / `FAILED`) | Timestamp (UTC) | Observed Behaviour & Redacted Diagnostics |
|---|---|---|---|---|
| 1 | Controller creates Host invitation | `PENDING LIVE EXECUTION` | — | — |
| 2 | Friend opens invitation link from another country | `PENDING LIVE EXECUTION` | — | — |
| 3 | Host application download works remotely over HTTPS | `PENDING LIVE EXECUTION` | — | — |
| 4 | Host installer validates invitation & package SHA-256 manifest | `PENDING LIVE EXECUTION` | — | — |
| 5 | Friend reviews permissions and explicitly consents | `PENDING LIVE EXECUTION` | — | — |
| 6 | Host installation succeeds (Windows Firewall remains enabled) | `PENDING LIVE EXECUTION` | — | — |
| 7 | Host cryptographic enrolment succeeds automatically | `PENDING LIVE EXECUTION` | — | — |
| 8 | Enrolled Host appears Online in Controller device list (with ZERO IP leak to Controller) | `PENDING LIVE EXECUTION` | — | — |
| 9 | Controller connects to Host across international internet | `PENDING LIVE EXECUTION` | — | — |
| 10 | Live screen viewing works cleanly | `PENDING LIVE EXECUTION` | — | — |
| 11 | Remote keyboard and mouse control works cleanly | `PENDING LIVE EXECUTION` | — | — |
| 12 | Remote system playback audio works cleanly (microphone remains blocked) | `PENDING LIVE EXECUTION` | — | — |
| 13 | TURN relay fallback works when direct connectivity is unavailable (verified via symmetric/restrictive NAT or temporary `RelayOnly=true` test toggle) | `PENDING LIVE EXECUTION` | — | — |
| 14 | Administrator terminates active session immediately | `PENDING LIVE EXECUTION` | — | — |
| 15 | Administrator suspends Controller (immediately revoking active sessions & blocking reconnect) | `PENDING LIVE EXECUTION` | — | — |
| 16 | Administrator restricts Host permissions (immediately revoking active session & clamping new session; cannot expand beyond Host consent) | `PENDING LIVE EXECUTION` | — | — |
| 17 | Administrator views authorised network diagnostics (distinct Public IP, Private IP, Direct vs TURN mode, audited query) while Controller sees status/mode only | `PENDING LIVE EXECUTION` | — | — |
| 18 | Revoked invitations, revoked Hosts, and consumed credentials cannot be reused | `PENDING LIVE EXECUTION` | — | — |

---

## 4. Clean Post-Test Cleanup (Optional on Computer B)
- Your friend can end any active session instantly by clicking **Stop & Revoke Now** in the RemoteDesktop Host Agent window.
- To remove RemoteDesktop Host completely from Computer B: **Settings -> Apps -> Installed apps -> RemoteDesktop Unattended Host -> Uninstall** (or run `RemoteDesktop.Host.Installer.exe --uninstall --purge` as Administrator).
