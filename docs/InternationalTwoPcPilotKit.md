# International Two-PC Pilot Kit (`1.0.0-stage2g1.5`)

**Classification:** `INTERNATIONAL PILOT READY (UNSIGNED DEVELOPMENT BUILD)`  
**Prerequisite Warning:** Automated tests verify security invariants, three-role RBAC, Controller IP privacy, Host consent ceilings, adaptive STUN+TURN URI derivation, and non-elevated Windows preflight locally. **Cross-network international execution between two real PCs, an external HTTPS VPS, live Coturn media relay, and commercial OV/EV Authenticode code signing still await external deployment and execution.**

## 1. Platform Role Architecture (Three Roles Only)
1. **Administrator** (strictly single account): Holds exclusive rights to platform setup, Controller activation keys, emergency session termination, Controller/Host suspension, permission restrictions within Host consent bounds, and audited full network/IP diagnostics.
2. **Controller**: Activates via Administrator-issued `ACT_...` key, issues own Host invitations within quota, approves own pending Hosts, and connects to authorised Hosts. **Controllers never see any IP addresses (Public, Private, TURN, or Proxy)** — only Host online status, connection mode (`DirectWebRtc` / `TurnRelay` / `ControlPlaneHttps`), and active session state.
3. **Host**: Enrolled via single-use `/invite/{token}` link with explicit consent screen recording `HostConsentedPermissions` and `HostConsentedUnattended`. Microphone and camera remain permanently blocked.

## 2. External Infrastructure Prerequisites
1. **VPS / Reverse Proxy (Public HTTPS / WSS TCP 443):**
   - Deploy `BackendDeployment\app\` using [`deployment\vps\deploy-ubuntu-24.04.sh`](../deployment/vps/deploy-ubuntu-24.04.sh) (Caddy / Nginx TLS termination on a real domain, e.g. `https://remote.yourdomain.com`).
   - Do **not** use `http://localhost:5000` for cross-network testing.
2. **Coturn STUN + TURN + TURNS Server (International Connectivity Default):**
   - Production defaults set `RelayOnly = false` (adaptive ICE: direct peer-to-peer via STUN UDP 3478 first, seamless automatic fallback to TURN UDP/TCP 3478 and TURNS TLS 5349 when behind strict/carrier NATs).
   - Ensure VPS firewall allows TCP 443, UDP/TCP 3478, TLS 5349, and Coturn UDP relay port range `49152-65535`.
   - Keep **Windows Defender Firewall ON (Default Inbound = Block)** on both Windows Host and Windows Controller PCs.
3. **Verify External Server Before Pilot:**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Test-ExternalDeploymentReadiness.ps1 `
     -BackendUrl "https://remote.yourdomain.com" `
     -TurnHost "turn.yourdomain.com" `
     -TurnPort 3478 `
     -TurnTlsPort 5349 `
     -JsonOutputPath .\external-readiness.json
   ```

## 3. Two-PC International Pilot Sequence (PC A Controller, PC B Host)
1. **Administrator Bootstrapping:** Launch `Controller\RemoteDesktop.Controller.exe`, complete **First-Run Wizard -> Set Up This Platform (Primary Administrator)** pointed at `https://remote.yourdomain.com`, enroll MFA, and create a `Controller` activation key under **Invitations & Keys** (or **Users**).
2. **PC A (Remote Supporter — Controller):**
   - Send PC A the public Controller link `https://remote.yourdomain.com/download/controller` (zero Host secrets embedded) plus the `ACT_...` activation key out-of-band.
   - Extract the ZIP and run `RemoteDesktop.Controller.Installer.exe` *(expect Windows SmartScreen warning on unsigned Development builds — click More info -> Run anyway only after verifying checksum against `Checksums\SHA256SUMS.txt`)*.
   - In the First-Run Wizard choose **Join With an Activation Key**, enter `https://remote.yourdomain.com`, the `ACT_...` key, name, email, and password.
   - Click **Invite Computer**, choose Host permissions and expiry, then copy the single-use `/invite/{token}` URL.
3. **PC B (Assisted Computer — Host):**
   - Open the `/invite/{token}` link in a browser and download the Host setup ZIP.
   - Extract all files and run `RemoteDesktop.Host.Installer.exe` *(same SmartScreen notice applies to unsigned Development builds)*.
   - Review the plain-English consent card, tick consent, and accept Windows UAC when installing `RemoteDesktopHostService`.
4. **Connection & Verification Checklist:**
   - PC A approves PC B (if manual approval chosen) with **zero Administrator intervention** and starts remote control.
   - Verify screen/mouse/keyboard/audio work smoothly, Host Agent banner shows supporter identity cleanly, and **Stop & Revoke Now** immediately severs the session on PC B.
   - Confirm PC A's UI & `/api/devices` / `/api/network/controller/*` reveal **zero IP addresses**, while the single Administrator's `Network & IPs` view audits and displays accurate `DirectWebRtc` vs `TurnRelay` diagnostics.
