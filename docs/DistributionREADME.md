# Leo Connect Windows Distribution (`1.1.0-universal`)

**Readiness Status:** `UNIVERSAL HOST RELEASE READY` *(All local builds, automated security/regression/master-spec test suites, and Windows packages verified locally; external VPS/Coturn deployment, commercial OV/EV code signing, Node.js web bundle rebuild, and live international two-PC acceptance test remain external steps.)*

## Core Architecture: One Universal Host Application
Leo Connect uses **one standard universal Windows Host application** (`LeoConnectHost-Setup.exe`) and **one standard Windows Controller application** (`LeoConnect.Controller.Installer.exe`). Neither Administrators nor Controllers ever build, compile, customise, or package separate Host executables per invitation.

## Bundle Layout
- `Install-LeoConnect.cmd` — One-click launcher for the standard Windows Controller installer.
- `LeoConnectHost-Setup.exe` — Primary standalone universal Windows Host installer.
- `ControllerSetup\` — **One-Click Controller Setup (`LeoConnect.Controller.Installer.exe`)**, `Payload\` (self-contained `win-x64`), `controller-package-manifest.json`, and `version-manifest.json`.
- `Host\` — **Universal Host Setup (`LeoConnect.Host.Installer.exe` + `LeoConnectHost-Setup.exe`)**, `Payload\LeoConnect.Host.Service.exe`, `Payload\LeoConnect.Host.Agent.exe`, `host-package-manifest.json`, and `version-manifest.json`.
- `Controller\` — Portable self-contained `win-x64` WPF Controller (`LeoConnect.Controller.exe`).
- `BackendDeployment\` — Portable .NET 10 ASP.NET Core Backend (`app\`), Ubuntu Linux VPS + Coturn deployment scripts (`vps\`), Windows PostgreSQL backup/restore scripts (`windows-scripts\`), and `version-manifest.json`.
- `ConfigurationTemplates\` — Non-secret configuration templates (`server.production.example.json`, `turnserver.conf.template`, `nginx-remotedesktop.conf.template`, etc.).
- `Documentation\` — `ServerMigrationAndRollbackGuide.md`, `AdministratorGuide.md`, `ControllerInstallationGuide.md`, `HostInstallationGuide.md`, `NetworkAndTurnTroubleshootingGuide.md`, `ProductionCodeSigningGuide.md`, `KnownLimitations.md`, and `ReleaseNotes.md`.
- `TestKit\` — Read-only verification & readiness scripts including `Test-ExternalDeploymentReadiness.ps1`, `Test-FirewallConnectivity.ps1`, `Invoke-HostInstallPreflight.ps1`, `Test-HostInstallPreflight.ps1`, `Invoke-ArtifactSigning.ps1`, and `Run-UserValidationKit.ps1`.
- `Checksums\SHA256SUMS.txt` — SHA-256 checksums covering every distribution file.

## How to Install & Connect Two Windows PCs
1. **Your PC (Controller):** Run `ControllerSetup\LeoConnect.Controller.Installer.exe` (or download from `https://<server>/download/controller`), enter your HTTPS server address, activate with an Administrator-issued activation key (which allocates your initial Host credits) or sign in (with optional **Remember Me** and **Email 2FA**).
2. **Remote PC (Host) — Universal Host + Connection Invitation Link:**
   - In the Controller desktop app, click **Generate Invitation**, set expiry date/time, connection limit (`TotalConnections` or `SimultaneousUsers`), single-use or reusable policy, and permissions, then click **Copy & Share Link**.
   - Send the invitation link (`https://<server>/invite/INV_...`) to the remote user.
   - If the remote PC does not yet have the standard universal Host installed, they download `LeoConnectHost-Setup.exe` from the invitation page or `https://<server>/download/host` and run it once.
   - The Host consents, registers permanently for unattended reconnection (surviving restarts and invitation expiration), and appears **Online** in the owning Controller's **Computers** list.

## Safe Server & Network Migration
Administrators can migrate the backend server URL or STUN/TURN infrastructure from **Settings -> Server & Network Configuration / Safe Migration** without reinstalling Host or Controller apps. See `Documentation\ServerMigrationAndRollbackGuide.md`.
