# Two-PC Local LAN Testing Guide

Use this procedure to verify unattended Host installation, automatic enrolment, reboot persistence, unattended session authorisation, and revocation across **two physical Windows PCs** on the same local network.

## Topology
- **PC-1 (Admin / Server PC):** Runs PostgreSQL, `RemoteDesktop.Backend`, `RemoteDesktop.WebDashboard`, and `RemoteDesktop.Controller`.
- **PC-2 (Target Client PC):** Clean Windows 10/11 PC with no .NET SDK, no source code, and no user account on RemoteDesktop.

## Step 1 — Start Backend & Dashboard on PC-1
1. Find PC-1's LAN IP (e.g., `192.168.1.50`) and allow inbound TCP port `5000` (or HTTPS reverse proxy port) in Windows Defender Firewall on PC-1.
2. Start `RemoteDesktop.Backend` bound to LAN interface:
   ```powershell
   $env:ASPNETCORE_URLS = "http://0.0.0.0:5000"
   $env:ASPNETCORE_ENVIRONMENT = "Development"
   $env:REMOTEDESKTOP_DB = "Host=localhost;Port=5432;Database=remotedesktop_dev;Username=postgres;Password=<your-password>"
   dotnet run --project src/RemoteDesktop.Backend/RemoteDesktop.Backend.csproj
   ```
3. Build the Host installer payload and stage it:
   ```powershell
   pwsh ./installer/Build-HostPackage.ps1 -StageToBackend
   ```
4. Start `RemoteDesktop.WebDashboard` (`npm run dev`), open `http://localhost:3000`, and complete First-Run Admin setup.
5. Under **Relay / TURN**, set **Backend Public Base URL** to `http://192.168.1.50:5000` (or your HTTPS URL) and save.

## Step 2 — Generate Device-Specific Package on PC-1
1. Open **Unattended Packages** in the Admin Dashboard.
2. Enter `Target Device Name` (e.g., `LAB-CLIENT-02`), leave owner as your Admin account, check **Auto-approve** and **Pre-authorise unattended remote access**.
3. Click **Generate Device-Specific Package** -> **Download Unattended Package (.zip)**.
4. Transfer the `.zip` file to PC-2 (browser download or shared folder).

## Step 3 — Install on PC-2 (Unattended Client Experience)
1. Extract the `.zip` on PC-2.
2. Run as Administrator (without entering any RemoteDesktop username or password):
   ```powershell
   .\HostInstaller\RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json
   ```
3. Verify on PC-2:
   - `enrolment-bootstrap.json` was automatically deleted after enrolment.
   - Run `pwsh ./scripts/Verify-WindowsHostInstall.ps1` (read-only `-Action Check`) and verify:
     - `RemoteDesktopHostService` exists with `StartType = Automatic`, `Status = Running`, `depend= Tcpip`, and failure recovery (`5000 / 15000 / 30000 ms`).
     - `RemoteDesktop.Host.Agent.exe` is running once in the active interactive session (zero duplicates) and `\\.\pipe\RemoteDesktop.Host.AgentIpc` is available.
     - No warnings appear on `HostSecrets` ACLs, and `Application` Event Log shows `RemoteDesktopHostService` startup without secrets or errors.
4. Verify on PC-1 (Dashboard **Devices** tab):
   - `LAB-CLIENT-02` appears automatically as `Online` with `Unattended = Enabled` and `Owner = <your-admin-email>`.

## Step 4 — Controller Unattended Connection, Failure Recovery & Reboot Recovery
1. On PC-1, launch `RemoteDesktop.Controller.exe`, enter `http://192.168.1.50:5000`, sign in, select `LAB-CLIENT-02`, and click **Connect (Unattended)**.
   - Confirm the session is authorised immediately and Stage 2A captured preview frames render in the Controller.
2. **Test unexpected process termination / recovery on PC-2 (elevated):**
   - Kill `RemoteDesktop.Host.Service.exe` (`Stop-Process -Name RemoteDesktop.Host.Service -Force`) and verify SCM restarts `RemoteDesktopHostService` within ~5 seconds using the preserved `DeviceId` and identity key.
   - Kill `RemoteDesktop.Host.Agent.exe` and verify `HostWorker` re-launches a single agent in the active interactive session without creating duplicates.
3. **Test temporary backend outage recovery:**
   - Temporarily stop `RemoteDesktop.Backend` on PC-1, wait 15 seconds, then restart `RemoteDesktop.Backend`. Verify PC-2 automatically re-authenticates and returns `Online` without losing its `DeviceId`.
4. Reboot PC-2 and wait for Windows to reach the lock/login screen (do not log in or open any RemoteDesktop app manually on PC-2).
5. Verify on PC-1 that `LAB-CLIENT-02` automatically reconnects and returns to `Online` (and capture pauses/resumes cleanly across Windows lock/unlock).

## Step 5 — Revocation & Clean Uninstall
1. On PC-1, click **Revoke** on `LAB-CLIENT-02`. Confirm PC-2 is blocked from re-authenticating (`403 Forbidden`).
2. On PC-2, uninstall via **Windows Settings -> Apps -> RemoteDesktop Unattended Host** (or `--uninstall --purge --silent`).

---

## Step 6 — Stage 2B.4 Separate-Network ICE Path & Live Coturn Verification Checklist

Run when two PCs are across genuinely separate networks (e.g. LAN vs cellular hotspot) alongside a deployed VPS Coturn instance:

1. **Direct Path (`TURN_RELAY_ONLY=false`, `STUN_URLS=""`):**
   - Connect via `RemoteDesktop.Controller.exe` and verify the HUD shows `ICE Candidate: host->host (udp)` (nominally observed, not inferred) and `End-to-End Media: Verified (Rendered)` once VP8 frames render.
2. **STUN-Assisted Path (`TURN_RELAY_ONLY=false`, `STUN_URLS=stun:<turn-domain>:3478`):**
   - Connect across NATs and record observed candidate types (`srflx` / `prflx` / `host`), connection establishment time, and sustained rendered FPS/bitrate.
3. **TURN-Relayed Path (`TURN_RELAY_ONLY=true`, `RelayOnly` enforced):**
   - Execute `pwsh ./scripts/Verify-CoturnMediaPaths.ps1` OR connect with `RemoteDesktop.Controller.exe`.
   - Record from HUD + Coturn logs (with secrets/usernames redacted):
     - Nominated candidate pair (`relay->relay`), relay server address (`<turn-domain>:49152-65535`), and transport (`udp` or `tcp`/`tls` fallback).
     - Connection establishment time and sustained rendered frame count over >= 60 seconds.
   - Test mid-stream session end (`End Session`), mid-stream `Revoke` device, and Coturn restart/outage recovery cleanly.
