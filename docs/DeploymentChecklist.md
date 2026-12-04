# Production Deployment, Upgrade, Rollback & Security Checklist

> **Release Decision Gate:** Stage 2E build is **`READY WITH DOCUMENTED LIMITATIONS`**. Complete Section 6 and [TwoPcAndCoturnTestChecklist.md](TwoPcAndCoturnTestChecklist.md) on your staging/target hosts before marking a live rollout `VERIFIED`.

## 1. Pre-Deployment Configuration & Infrastructure
- [ ] PostgreSQL 16/17+ provisioned with least-privilege application role (not superuser). See [ConfigurationReference.md](ConfigurationReference.md).
- [ ] Signing key pre-provisioned (`SESSION_SIGNING_KEY_PATH` / `/var/lib/remotedesktop/session-signing.key`, mode `0600`, >= 32 random bytes; live keys are never bundled in archives).
- [ ] `/etc/remotedesktop/server.env` (mode `0600`) sets `ASPNETCORE_ENVIRONMENT=Production`, `REMOTEDESKTOP_DB`, `Relay__Host`, `Relay__Realm`, and `Relay__SharedSecret` (>= 32 chars).
- [ ] Coturn configured with matching `static-auth-secret`, TLS cert, `3478` UDP/TCP, `5349` TLS (if used), and UDP relay range open in cloud/host firewall.

## 2. Backend & Web Deployment
1. [ ] Back up existing DB before schema updates:
   - Linux VPS: `sudo bash deployment/vps/backup-postgres.sh /var/backups/remotedesktop`
   - Windows DB host: `powershell -File .\scripts\Backup-Postgres.ps1 -Database remotedesktop_prod -Username rd_app`
2. [ ] Build Release artifacts (`RemoteDesktop.Backend` + `web/RemoteDesktop.WebDashboard` `npm install && npm run build`).
3. [ ] Apply EF Core migrations (`dotnet ef database update --project src/RemoteDesktop.Infrastructure --startup-project src/RemoteDesktop.Backend`).
4. [ ] Deploy binaries, restart `remotedesktop-backend`, verify `GET https://<domain>/api/health` returns `200 OK`, `version: "1.0.0-stage2e"`, `databaseReady: true`, `turnConfigured: true`.
5. [ ] Complete first-run admin setup and enable TOTP MFA + save recovery codes offline.

## 3. Host & Controller Packaging and Upgrade
1. [ ] Build self-contained packages (online NuGet restore required on clean machine):
   ```powershell
   pwsh ./installer/Build-HostPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained -StageToBackend
   pwsh ./installer/Build-ControllerPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained
   ```
   Verify `version-manifest.json` reports `1.0.0-stage2e`.
2. [ ] Verify non-UAC version flags:
   ```powershell
   .\RemoteDesktop.Host.Installer.exe --version
   .\Payload\RemoteDesktop.Host.Service.exe --version
   ```
3. [ ] `[Administrator PowerShell]` Run staged fresh/upgrade install on staging Windows PC:
   ```powershell
   .\RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json --silent
   .\scripts\Verify-WindowsHostInstall.ps1 -Action Check
   ```

## 4. Database & Service Rollback
1. [ ] Stop Backend before restoring DB (`sudo systemctl stop remotedesktop-backend`).
2. [ ] Restore previous backend release artifacts.
3. [ ] Only when schema/data rollback is needed, verify checksum and pass explicit force flag:
   - Linux VPS: `sudo bash deployment/vps/restore-postgres.sh /var/backups/remotedesktop/<file>.dump --force`
   - Windows DB host: `powershell -File .\scripts\Restore-Postgres.ps1 -BackupFile <file>.dump -Database remotedesktop_prod -Username rd_app -Force`
4. [ ] Start Backend and re-verify `/api/health`.

## 5. Security Verification
- [ ] Unauthenticated requests to `/api/devices`, `/api/audit`, `/api/sessions` return `401`.
- [ ] `Viewer` accounts get `403` on `/api/audit`, `/api/users`, and `/api/devices/enrolment-packages`.
- [ ] Invalid role (`SuperRoot`) in `POST /api/users` returns `400 BadRequest`.
- [ ] Untrusted (`PendingApproval`) or `Revoked` Controller workstations cannot start sessions.
- [ ] `%ProgramData%\RemoteDesktop\HostSecrets` restricts NTFS permissions exclusively to `SYSTEM` and `Administrators`.
- [ ] Installer logs (`%ProgramData%\RemoteDesktop\Logs\host-*.log`) contain zero raw JWTs, passwords, `enrolmentToken`, or `sharedSecret`.
