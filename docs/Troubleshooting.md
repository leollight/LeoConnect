# Troubleshooting & Operational Runbook

## 1. Collecting Safe Diagnostics Without Leaking Secrets
- **Host Installer Logs:** `%ProgramData%\RemoteDesktop\Logs\host-*.log`. Every line passes through `AuditSecretRedactor.Sanitize` (masking JWTs, `enrolmentToken`, `sharedSecret`, `servicePassword`, `password`, recovery codes, and URIs with token parameters).
- **Host Service Runtime Events:** Query the Windows `Application` Event Log:
  ```powershell
  Get-EventLog -LogName Application -Source RemoteDesktopHostService -Newest 50 | Format-Table TimeGenerated, EntryType, Message -AutoSize
  ```
- **Check Versions Without UAC:**
  ```powershell
  .\RemoteDesktop.Host.Installer.exe --version
  .\Payload\RemoteDesktop.Host.Service.exe --version
  Invoke-RestMethod http://127.0.0.1:5000/api/health
  ```
- **Never attach raw `server.env`, `session-signing.key`, `enrolment-bootstrap.json`, or DB connection strings with passwords to bug reports.**

## 2. Backend Fails on Startup or Returns `503 unhealthy`
- **Symptom:** `/api/health` returns `503` (`databaseReady: false`), or Kestrel aborts on startup.
- **Fixes:**
  1. Check `REMOTEDESKTOP_DB` / `ConnectionStrings:DefaultConnection` and test connectivity with `pg_isready` / `psql`.
  2. Apply pending EF Core migrations:
     ```powershell
     dotnet ef database update --project src/RemoteDesktop.Infrastructure --startup-project src/RemoteDesktop.Backend
     ```
  3. Outside Development, confirm `SESSION_SECRET` / `Security:SessionSecret` (`>= 32` chars, no placeholders) or `Security:SessionSigningKeyPath` points to an existing readable key file (`0600`). Automatic key creation is disabled in Production.
  4. Outside Development, ensure `Relay:Host`, `Relay:Realm`, and 32+ char `Relay:SharedSecret` are configured.

## 3. Host Installation, UAC, Service Account & Upgrade Issues
- **Exit code `1223`:** UAC prompt was declined. Re-run `--bootstrap <path>` cleanly and accept UAC, or run `--silent` from an `[Administrator PowerShell]` window.
- **Error `1069` / custom service account logon failure:** Verify credentials or use default `LocalSystem` (needed for Session 0 `WTSQueryUserToken` desktop agent launch) or `NT AUTHORITY\LocalService` (`ONLOGON` scheduled task mode).
- **Inspect service status safely (no UAC):** `.\RemoteDesktop.Host.Installer.exe --status` or `.\scripts\Verify-WindowsHostInstall.ps1 -Action Check`.
- **Restarting or upgrading fails (`[Administrator PowerShell]` if not delegated):** Confirm no editor/debugger holds locks on `%ProgramFiles%\RemoteDesktop\Host\RemoteDesktop.Host.Service.exe`. Failed upgrades roll back from backup automatically and keep `%ProgramData%\RemoteDesktop\HostSecrets` untouched.

## 4. Agent IPC, Capture, Input & Audio Issues
- **`PendingApproval` device:** Admin must approve in Controller **Devices** (or issue an `AutoApprove=true` enrolment package).
- **Online Host shows no video/input:** Ensure an unlocked interactive Windows user session (`winsta0\default`) exists (Session 0 and `Winlogon`/UAC/locked desktops intentionally block capture/injection), confirm `RemoteDesktop.Host.Agent.exe` is in the exact install folder matching SCM verification, and confirm `%ProgramData%\RemoteDesktop\HostSecrets` restricts NTFS permissions to `SYSTEM` + `Administrators`.
- **Keyboard/mouse blocked while video works:** Ensure `ControlKeyboard` / `ControlMouse` flags (`StandardRemoteControl`) exist on the user's permission grant and that remote control wasn't revoked locally via **Stop & Revoke Session**.
- **No remote audio:** Confirm `AudioAccess` is granted, Controller mute is off, and the Host Windows session has an active audio render endpoint (WASAPI playback loopback).

## 5. WebRTC, Coturn & Stale Sessions
- **ICE fails in `RelayOnly`:** Verify `/api/health` (`turnConfigured: true`), confirm Coturn `static-auth-secret` matches `Relay:SharedSecret`, confirm UDP/TCP `3478`, TLS `5349` (if enabled), and UDP relay port range `49152-65535` are reachable externally, and test with `.\scripts\Verify-CoturnMediaPaths.ps1`.
- **Sessions close automatically after outage:** `StaleSessionCleanupService` runs every `Sessions:CleanupIntervalSeconds` (`60s` default) and expires sessions stalled past `PendingAuthorisationTimeoutSeconds` (`300s`), `SignallingConnectTimeoutSeconds` (`300s`), or `OfflineActiveTimeoutSeconds` (`300s`), logging `session.stale_cleaned` in `/api/audit`.
