# Installation Guide

## Prerequisites (Build / Development Host)
- **.NET 10 SDK** (for building `RemoteDesktop.sln` and running tests)
- **PostgreSQL 16+** (authoritative control-plane database)
- **Node.js 20+ & npm** (for building and serving `web/RemoteDesktop.WebDashboard`)
- **Windows 10/11 x64** — see [WindowsCompatibility.md](WindowsCompatibility.md) for officially supported builds (`Windows 10 Enterprise LTSC 2019+ [17763+]`, `LTSC 2021 [19044+]`, `Windows 11 x64`), best-effort targets (`Windows 10 Home/Pro 22H2 [19045]`), and unsupported environments (`Windows 7/8/8.1`, `Server Core`, `x86`, `ARM64`).

> End-user target Windows PCs receiving the unattended Host installer do **not** need the .NET SDK, Node.js, or Visual Studio when published self-contained (`--self-contained true`).

## 1. Database & Backend Setup (Local Development)
1. Create a PostgreSQL database (e.g. `remotedesktop_dev`) and configure the connection string via `REMOTEDESKTOP_DB` environment variable or `src/RemoteDesktop.Backend/appsettings.Development.json` (see `deployment/local/server.development.example.json`).
2. Apply EF Core migrations:
   ```powershell
   dotnet ef database update --project src/RemoteDesktop.Infrastructure --startup-project src/RemoteDesktop.Backend
   ```
3. Build and run the backend:
   ```powershell
   dotnet restore RemoteDesktop.sln
   dotnet build RemoteDesktop.sln -c Debug
   dotnet run --project src/RemoteDesktop.Backend/RemoteDesktop.Backend.csproj
   ```

## 2. React Administration Dashboard Setup
```powershell
cd web/RemoteDesktop.WebDashboard
npm install
npm run dev
```
The dashboard listens on `http://localhost:3000` and proxies `/api` and `/hubs` to `http://localhost:5000` (configurable via `VITE_DEV_PROXY_TARGET`).
On first launch, create the primary administrator account via the First-Run Setup screen.

## 3. Building & Staging the Unattended Host Installer
Build the self-contained Host installer and stage it into the backend so dashboard ZIP downloads bundle the real installer automatically:
```powershell
pwsh ./installer/Build-HostPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained -StageToBackend
```
*(Optional WiX v4 MSI build: `wix build installer/wix/RemoteDesktop.Host.wxs -d PayloadDir=artifacts\HostInstaller\Payload -o artifacts\RemoteDesktop.Host.msi`.)*

## 4. Installing the Unattended Host on a Target Client PC
1. Issue a device-specific package and `enrolment-bootstrap.json` either:
   - Via the **React Admin Dashboard** -> **Unattended Packages** (`Generate Device-Specific Package` -> `Download Unattended Package (.zip)`), **OR**
   - Directly via the Backend HTTP API from PowerShell (no WPF Controller required):
     ```powershell
     # Authenticate as Admin (include mfaCode if MFA is enabled on the admin account)
     $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/auth/login" -ContentType "application/json" -Body (@{
         email = "admin@remotedesktop.local"
         password = "<ADMIN_PASSWORD>"
     } | ConvertTo-Json)

     $headers = @{ Authorization = "Bearer $($login.accessToken)" }
     $pkgResponse = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5000/api/devices/enrolment-packages" -Headers $headers -ContentType "application/json" -Body (@{
         targetDeviceName = $env:COMPUTERNAME
         expiresInMinutes = 60
         autoApprove = $true
         enableUnattendedAccess = $true
     } | ConvertTo-Json)

     $pkgResponse.bootstrap | ConvertTo-Json -Depth 5 | Set-Content .\enrolment-bootstrap.json -Encoding UTF8
     ```
2. Run the installer on the target Windows PC (`RemoteDesktop.Host.Installer.exe` uses an `asInvoker` manifest and requests Windows UAC only when elevation is genuinely required):
   - Inspect CLI help (`--help` or `-h` exits immediately with code `0` and never triggers UAC or installation):
     ```powershell
     .\RemoteDesktop.Host.Installer.exe --help
     ```
   - **Fresh interactive install** (validates inputs first, then triggers one UAC prompt if not already elevated, registers SCM DACLs allowing the installing user SID to manage Start/Stop without UAC):
     ```powershell
     .\HostInstaller\RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json
     ```
   - **Silent MDM / elevated deployment** (from an already-elevated MDM/Intune/SCCM/PowerShell session):
     ```powershell
     .\HostInstaller\RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json --silent
     ```
   - Optionally delegate non-admin service start/stop rights to a specific user or group via `--management-account <domain\user|SID>`.
3. The installer automatically copies binaries to `%ProgramFiles%\RemoteDesktop\Host`, secures `%ProgramData%\RemoteDesktop\HostSecrets`, runs `enrol --bootstrap`, deletes the consumed `enrolment-bootstrap.json`, registers `RemoteDesktopHostService` (`AUTO_START`, `depend= Tcpip`, `restart/5000/restart/15000/restart/30000`, `failureflag 1`), applies the least-privilege SCM DACL, registers the `RemoteDesktopInteractiveAgent` ONLOGON task, starts the service, and brings the device `Online`.
   - Re-running the installer detects an existing installation, stops the service cleanly, backs up the existing installation, updates binaries idempotently without creating duplicate service registrations or overwriting device identity/DPAPI secrets, and rolls back automatically on failure. Routine application updates into a writable install folder with delegated service-control rights run without UAC.
   - Optional least-privilege mode: pass `--service-account "NT AUTHORITY\LocalService"` if agent startup will rely strictly on user logon rather than Session 0 `WTSQueryUserToken` launch.
4. Service lifecycle CLI commands & verification script:
   - Query status (read-only, **never triggers UAC**): `.\RemoteDesktop.Host.Installer.exe --status` or `.\scripts\Verify-WindowsHostInstall.ps1` (`-Action Check` is safe and non-destructive by default).
   - Start / Stop / Restart (**no UAC** when running as the delegated management account or an administrator; triggers single UAC prompt otherwise): `.\RemoteDesktop.Host.Installer.exe --start | --stop | --restart`.
   - Uninstall cleanly (requests UAC cleanly if not already elevated; preserves `%ProgramData%\RemoteDesktop` unless `--purge` is passed): `.\RemoteDesktop.Host.Installer.exe --uninstall --silent`.
5. Installation logs are written to `%ProgramData%\RemoteDesktop\Logs\host-*.log`, and runtime service diagnostics are emitted to the Windows `Application` Event Log (`Source = RemoteDesktopHostService`).

## 5. Building & Running the Standalone Windows Controller
```powershell
pwsh ./installer/Build-ControllerPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained
```
Copy `artifacts\Controller` to any administrator or operator Windows PC, launch `RemoteDesktop.Controller.exe`, enter your backend URL, and sign in.

- **Controller Workstation Trust:** On first sign-in, a Controller workstation registers its ECDSA P-256 identity with `/api/controller-devices/register`. The primary administrator's first Controller is auto-trusted; additional workstations and non-admin workstations enter `PendingApproval` and must be approved by an administrator under **Settings & Trust -> Approve Controller** before initiating remote sessions.
- **Invitations & Pending Enrolments:** Administrators use the **Invitations & Pending** tab to generate short-lived, single-use invitations with a selected permission bundle (`StandardRemoteControl`, `ViewAndAudio`, or `ViewScreen`), copy the one-time code or `remotedesktop://enrol?...` link (no permanent secrets included), and approve newly enrolled devices.
- **EF Core Migration Note:** Ensure `20261126170000_Stage2DAdministrationAndControllerTrust` is applied (`dotnet ef database update --project src/RemoteDesktop.Infrastructure --startup-project src/RemoteDesktop.Backend`) before deploying the Stage 2D/2E backend against PostgreSQL.

## 6. Stage 2E Operational Guides, Versioning & Backups
- **Version Discovery & Manifests:** Both `Build-HostPackage.ps1` and `Build-ControllerPackage.ps1` read `<InformationalVersion>` dynamically from `Directory.Build.props` (`1.0.0-stage2e`), verify `.NET 10` SDK availability, and emit `version-manifest.json`. Check CLI/server versions via `.\RemoteDesktop.Host.Installer.exe --version`, `.\Payload\RemoteDesktop.Host.Service.exe --version` (both exit `0` without UAC), and `GET /api/health` (`version`).
- **Upgrades & Secret-Redacted Logs:** Upgrades clean up obsolete prior-version payload binaries inside the install folder only after verified backup (`device-identity.dat`, `device-config*.json`, `enrolment-bootstrap.json`, installer executable, and logs remain untouched). Installer logs in `%ProgramData%\RemoteDesktop\Logs\host-*.log` automatically redact secrets via `AuditSecretRedactor`.
- **PostgreSQL Backup & Restore:**
  - *Linux VPS:* `sudo bash deployment/vps/backup-postgres.sh /var/backups/remotedesktop` and `sudo systemctl stop remotedesktop-backend && sudo bash deployment/vps/restore-postgres.sh <file.dump> --force`.
  - *Windows (verified on PostgreSQL 17.12):* `powershell -File .\scripts\Backup-Postgres.ps1 -Database remotedesktop_prod` and `powershell -File .\scripts\Restore-Postgres.ps1 -BackupFile <file>.dump -Database remotedesktop_prod -Force`.
- **Operational Documentation:**
  - [Stage2E_ProductionReadiness.md](Stage2E_ProductionReadiness.md)
  - [ConfigurationReference.md](ConfigurationReference.md)
  - [DeploymentChecklist.md](DeploymentChecklist.md)
  - [TwoPcAndCoturnTestChecklist.md](TwoPcAndCoturnTestChecklist.md)
  - [Troubleshooting.md](Troubleshooting.md)
  - [ReleaseNotes.md](ReleaseNotes.md)
