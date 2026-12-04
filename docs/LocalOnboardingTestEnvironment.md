# Isolated Local Test Environment — Stage 2G.1.2 (`1.0.0-stage2g1.2`)

This guide explains how to spin up, run acceptance checks against, stop, and completely reset a repeatable local RemoteDesktop one-link onboarding test environment **without** touching the production/development PostgreSQL service on port `5432`, workspace signing keys, Windows services, or firewall rules.

## 1. Isolation Guarantees

| Resource | Production / Everyday Dev PC | Stage 2G.1.2 Isolated Test Environment |
|---|---|---|
| PostgreSQL Port | `5432` (Windows Service) — **UNTOUCHED** | **`55432`** (user-space `pg_ctl.exe` on `127.0.0.1` only) |
| PostgreSQL Data Directory | System service `data` folder — **UNTOUCHED** | `%LOCALAPPDATA%\RemoteDesktop\TestEnv-2G1.2\pgdata` |
| Database Name & User | Production/dev database — **UNTOUCHED** | `remotedesktop_stage2g12_test` (`rd_test_admin`, random test password) |
| Backend HTTP Port | Standard app port — **UNTOUCHED** | **`http://127.0.0.1:55180`** |
| Session Signing Key | `src\RemoteDesktop.Backend\App_Data\session-signing.key` — **UNTOUCHED** | `%LOCALAPPDATA%\RemoteDesktop\TestEnv-2G1.2\keys\test-session-signing.key` |
| Host Installer Staging | N/A | `%LOCALAPPDATA%\RemoteDesktop\TestEnv-2G1.2\HostInstaller` (`host-package-manifest.json`) |
| Windows Services / Registry | Local host services — **NOT INSTALLED** | `[SIMULATED HOST INSTALLER EXECUTOR]` only |

> [!IMPORTANT]
> Both [Start-LocalOnboardingTestEnv.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Start-LocalOnboardingTestEnv.ps1) and [Reset-LocalOnboardingTestEnv.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Reset-LocalOnboardingTestEnv.ps1) contain hard safety refusals against port `5432`, `Program Files`, the repository root, and `src\RemoteDesktop.Backend\App_Data`.

## 2. Quick-Start PowerShell Commands (Standard Non-Elevated PowerShell)

### Start Isolated Environment (PostgreSQL `55432` + Backend `55180`)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Start-LocalOnboardingTestEnv.ps1
```
Expected output concludes with:
```text
ISOLATED TEST ENV READY:
  BaseUrl          : http://127.0.0.1:55180
  PostgresPort     : 55432
  Database         : remotedesktop_stage2g12_test
```

### Run Live Local Runtime Acceptance Suite
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Invoke-Stage2G12AcceptanceTest.ps1
```
Optional flags:
- `-AutoStart`: initializes & starts the isolated environment if not already running.
- `-StopAfterRun`: stops Backend `55180` and PG `55432` after finishing.
- Evidence output JSON is written to `%LOCALAPPDATA%\RemoteDesktop\TestEnv-2G1.2\acceptance-results.json`.

### Run Automated Real-PostgreSQL Tests Against Isolated Port `55432`
```powershell
$pw = (Get-Content "$env:LOCALAPPDATA\RemoteDesktop\TestEnv-2G1.2\keys\pg-test.pw" -Raw).Trim()
$env:REMOTEDESKTOP_TEST_PG = "Host=127.0.0.1;Port=55432;Database=postgres;Username=rd_test_admin;Password=$pw"
dotnet test .\tests\RemoteDesktop.Backend.Tests\RemoteDesktop.Backend.Tests.csproj -c Release --no-build --filter "RealPostgres"
$env:REMOTEDESKTOP_TEST_PG = $null
```

### Stop Processes Without Deleting Test Data
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Stop-LocalOnboardingTestEnv.ps1
```

### Clean Non-Destructive Test Data Reset (Wipes Only `TestEnv-2G1.2`)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Reset-LocalOnboardingTestEnv.ps1
```
Pass `-Restart` to wipe and immediately initialize a fresh clean cluster on ports `55432` / `55180`.
