# Physical Two-PC, Elevated Service & External Coturn Manual Test Checklist

> **Note on PostgreSQL (`VERIFIED` in isolated PG 17.12):** Database migrations (5 migrations, 18 domain tables + `__EFMigrationsHistory`), persistence across restart, revocation, idempotent DDL execution, `Backup-Postgres.ps1`, and `Restore-Postgres.ps1` passed against an isolated PostgreSQL `17.12` instance (`33/33` `Backend.Tests`, `19,1,1,1` restored parity). Production VPS PostgreSQL (`deployment/vps/backup-postgres.sh` / `restore-postgres.sh`) should still be smoke-tested on Linux before go-live.

The remaining checks below were **`NOT RUN` / `BLOCKED`** in this single-PC non-elevated environment and must be performed manually:

## 1. Elevated Windows Service Install, Recovery, Upgrade & Reboot (`BLOCKED` — needs `[Administrator PowerShell]`)
- **Prerequisites:** Disposable Windows 10 (17763+/19044+) or Windows 11 x64 VM/PC with Administrator privileges.
- [ ] `[Administrator PowerShell]` Fresh install using an admin-issued bootstrap:
  ```powershell
  .\RemoteDesktop.Host.Installer.exe --bootstrap .\enrolment-bootstrap.json --silent
  .\scripts\Verify-WindowsHostInstall.ps1 -Action Check
  ```
- [ ] `[Administrator PowerShell]` Run the explicit service contract test if testing locally:
  ```powershell
  dotnet test tests/RemoteDesktop.Windows.IntegrationTests/RemoteDesktop.Windows.IntegrationTests.csproj --filter "HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract"
  ```
- [ ] `[Administrator PowerShell]` Crash-recovery check: kill `RemoteDesktop.Host.Service.exe` (`taskkill /F /IM RemoteDesktop.Host.Service.exe`) and confirm SCM restarts it automatically within ~5–15 seconds.
- [ ] Reboot Windows cleanly and confirm `RemoteDesktopHostService` auto-starts and reconnects as `Online` using its preserved ECDSA/DPAPI key without re-enrolment.
- [ ] `[Administrator PowerShell]` Upgrade over the existing install with a newer payload package (place a dummy `OldObsolete.dll` in install folder first to verify safe cleanup while `device-config.json`, secrets, and logs remain intact).
- [ ] `[Administrator PowerShell]` Test `--uninstall --silent` (preserves `%ProgramData%\RemoteDesktop\HostSecrets`), then `--uninstall --purge --silent`.

## 2. Live Desktop Capture on Unlocked Hardware (`NOT RUN`)
- **Prerequisites:** Interactive unlocked Windows desktop session (not headless/non-interactive CI session).
- [ ] Run:
  ```powershell
  dotnet test tests/RemoteDesktop.Windows.IntegrationTests/RemoteDesktop.Windows.IntegrationTests.csproj --filter "ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame"
  ```
- [ ] Verify non-zero BGRA desktop frame dimensions match your physical monitor DPI/scaling.

## 3. Live External Coturn TURN Relay Verification (`BLOCKED` — no external Coturn host)
- **Prerequisites:** Provisioned Linux Coturn VPS (`deployment/vps/install-vps.sh` + `deploy-relay.sh`) reachable from two separate NATs/networks with `Relay:RelayOnly=true`.
- [ ] Set external Coturn env vars and run the live opt-in test:
  ```powershell
  $env:COTURN_TEST_HOST = "<TURN_HOSTNAME>"
  $env:COTURN_TEST_SECRET = "<SHARED_SECRET>"
  dotnet test tests/RemoteDesktop.Windows.IntegrationTests/RemoteDesktop.Windows.IntegrationTests.csproj --filter "LiveExternalCoturn_SeparateNetwork_OptInVerification"
  ```
- [ ] Run `pwsh ./scripts/Verify-CoturnMediaPaths.ps1` across UDP `3478`, TCP fallback, and TLS `5349`.
- [ ] Confirm nominated ICE pair reports `local=relay` and `remote=relay` with real VP8 video, Opus audio, and `SendInput` traversing Coturn cleanly.

## 4. Physical Two-PC End-to-End Verification (`NOT RUN` — single PC)
- **Prerequisites:** PC-A (Host) and PC-B (Controller) running Windows 10/11 x64 across separate networks via production/staging VPS Backend + Coturn.
- [ ] Generate a single-use invitation in WPF Controller **Invitations & Pending** on an approved Admin workstation; install & enrol PC-A.
- [ ] Sign in on a second Controller PC (PC-B); verify `PendingApproval` blocks remote session until approved in **Settings & Trust**.
- [ ] Start remote session (`RelayOnly=true`): verify real desktop VP8 streaming, HUD metrics, multi-monitor cursor mapping, modifier keys (`Ctrl`, `Shift`, `Alt`), mouse wheel, WASAPI playback audio + mute toggle, and `Ctrl+Alt+Pause` keyboard grab release.
- [ ] Click **Stop & Revoke Session** on PC-A Host Agent banner; confirm held keys/buttons release on PC-A and PC-B disconnects immediately.
- [ ] Restart Backend mid-session and verify automatic reconnect; verify mid-session Controller/Device revocation disconnects immediately.

## 5. Online Self-Contained Publish Check (`NOT RUN` — requires online NuGet `win-x64` restore)
- [ ] On a connected build machine with .NET 10 SDK & Node 20+:
  ```powershell
  pwsh ./installer/Build-HostPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained -StageToBackend
  pwsh ./installer/Build-ControllerPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained
  ```
  *(Open `RemoteDesktop.sln` in Visual Studio 2022/2026 or run `dotnet build` / `dotnet test` cleanly to build & debug locally.)*
