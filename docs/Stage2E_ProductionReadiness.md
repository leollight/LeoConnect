# Stage 2E — Production Readiness, Deployment Validation & Real-World Verification

**Version:** `1.0.0-stage2e`  
**Overall Readiness Decision:** `READY WITH DOCUMENTED LIMITATIONS`  
*(All solution builds, version reporting, installer hardening, security failure matrix, secret redaction, stale-session recovery, automated media/resilience/UI suites, and an isolated real PostgreSQL 17.12 migration/persistence/backup/restore pass succeeded. Elevated Windows Service SCM/reboot, live external Coturn relay, live desktop capture, and physical two-PC tests remain `NOT RUN` and are required before full production rollout.)*

## 1. Status Labels Used
- **VERIFIED** — actually executed successfully in the relevant environment.
- **AUTOMATED-VERIFIED** — passed an automated test, but not necessarily a real deployment.
- **PARTIALLY VERIFIED** — some parts passed, others remain untested.
- **NOT RUN** — not executed.
- **BLOCKED** — could not be executed because a required dependency, permission or environment was unavailable.
- **FAILED** — executed and failed *(none at closeout)*.

## 2. Stage 2E Implementation & Defect Fixes Summary
1. **Consistent Version Reporting (`VERIFIED`):**
   - [Directory.Build.props](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/Directory.Build.props) sets `1.0.0-stage2e` solution-wide (`InformationalVersion`, `VersionPrefix=1.0.0`, `VersionSuffix=stage2e`).
   - Added `--version` / `-v` to both `InstallerCli.cs` and `RemoteDesktop.Host.Service/Program.cs` (both exited `0` outputting `1.0.0-stage2e`).
   - Updated `HostEnrolmentClient.cs` and `SessionClient.cs` to report `AssemblyInformationalVersionAttribute` instead of generic assembly fallback `1.0.0`.
   - Added `version` to `HealthController.cs` (`200 OK` and `503 Service Unavailable`) and dynamic version lookup into `Build-HostPackage.ps1` / `Build-ControllerPackage.ps1`.
2. **Installer Hardening & Secret Redaction Fix (`AUTOMATED-VERIFIED`):**
   - `InstallerStreamLogger` in `InstallerCli.cs` sanitizes every console and disk log line via `AuditSecretRedactor.Sanitize`.
   - Fixed a defect in `AuditSecretRedactor.cs` where `enrolmentToken=`, `sharedSecret=`, and `servicePassword=` key-value pairs bypassed redaction.
   - Added `HostInstallationEngine.CleanupObsoletePayloadFilesOnUpgrade` to clean obsolete payload binaries safely during upgrades only after a verified backup while preserving `RemoteDesktop.Host.Installer.exe`, `enrolment-bootstrap.json`, `*.key`, `*.log`, and `device-config*.json`.
3. **EF Core 10 Model/Snapshot Alignment & Real PostgreSQL 17.12 Verification (`VERIFIED`):**
   - Fixed a real `HasPendingModelChanges() == true` drift between `ApplicationDbContext` (`EnrolmentTokenEntity.GrantedPermissions` default `15`) and `ApplicationDbContextModelSnapshot.cs` (removed duplicate `ControllerDeviceEntity` relationship block).
   - Added `"controller_devices"` (18th table) to `PostgresPersistenceTests.cs`.
   - Initialized an isolated disposable PostgreSQL `17.12` cluster (`127.0.0.1:55432`) and executed `PostgresPersistenceTests.RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd` (`33/33` `Backend.Tests` passed, `0` skipped), EF Core `MigrateAsync()`, `26,478`-byte idempotent SQL re-execution, `scripts/Backup-Postgres.ps1`, `Restore-Postgres.ps1` refusal without `-Force`, and verified `Restore-Postgres.ps1 -Force` restoring identical table/row counts (`19` tables including `__EFMigrationsHistory`, `users=1`, `devices=1`, `audit_events=1`).
4. **Backend Stale-Session Recovery, RBAC Input Fix & Test Concurrency Fix (`AUTOMATED-VERIFIED`):**
   - Added `StaleSessionCleanupService` (`src/RemoteDesktop.Backend/Services/StaleSessionCleanupService.cs`) to transition stalled/abandoned/revoked/offline-host sessions cleanly with `SessionEventEntity`, `AuditEventEntity`, and SignalR notifications.
   - Fixed `UsersController.CreateUser` silently coercing invalid roles (`"SuperRoot"`) into `"Operator"` instead of returning `400 BadRequest`.
   - Added `tests/RemoteDesktop.Backend.Tests/AssemblyInfo.cs` (`DisableTestParallelization = true`) fixing a cross-class `ADMIN_PASSCODE` env-var race condition between `BackendIntegrationTests` and `PostgresPersistenceTests`.

## 3. Verified Build, Test & Benchmark Evidence
- **Builds (`VERIFIED`):** `Debug` (`0 Warning(s), 0 Error(s)`) and `Release` (`0 Warning(s), 0 Error(s)`).
- **Self-Contained `win-x64` Release Packaging (`VERIFIED`):**
  - `installer/Build-HostPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained:$true -StageToBackend:$false`: `681` files (`295,227,116` bytes), `version-manifest.json` (`1.0.0-stage2e`, `dotnetSdk=10.0.404`), `ProductVersion=1.0.0-stage2e`, `FileVersion=1.0.0.0`, both `--version` CLI checks exited `0`, `0` secrets in artifacts.
  - `installer/Build-ControllerPackage.ps1 -Configuration Release -Runtime win-x64 -SelfContained:$true`: `441` files (`185,739,057` bytes), `version-manifest.json` (`1.0.0-stage2e`), `ProductVersion=1.0.0-stage2e`, `FileVersion=1.0.0.0`.
  - `installer/wix/RemoteDesktop.Host.wxs` validated as well-formed XML (`wix` CLI unavailable -> `.msi` build `BLOCKED`); `web/RemoteDesktop.WebDashboard` build `BLOCKED` (`node`/`npm` absent locally); `deployment/vps/*.sh` verified `0` CR bytes (pure LF), live Linux execution `BLOCKED` (no WSL distro installed). See [Stage2E_ReleaseCandidateGate.md](Stage2E_ReleaseCandidateGate.md).
- **Complete Automated Test Matrix (`AUTOMATED-VERIFIED`):**
  - `RemoteDesktop.Contracts.Tests`: `3 passed, 0 failed, 0 skipped, 3 total`
  - `RemoteDesktop.Security.Tests`: `38 passed, 0 failed, 0 skipped, 38 total`
  - `RemoteDesktop.Backend.Tests`:
    - Disposable PG 17.12 (`REMOTEDESKTOP_TEST_PG` set): **`33 passed, 0 failed, 0 skipped, 33 total`**
    - Standard env (`REMOTEDESKTOP_TEST_PG` unset): **`32 passed, 0 failed, 1 skipped, 33 total`** *(skipped: `RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd` — requires `REMOTEDESKTOP_TEST_PG`)*
  - `RemoteDesktop.Windows.IntegrationTests`: **`99 passed, 0 failed, 3 skipped, 102 total`** *(skipped: `HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract`, `ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame`, `LiveExternalCoturn_SeparateNetwork_OptInVerification`)*
  - **Combined Totals:** `172 passed, 0 failed, 4 skipped, 176 total` (default env) / `173 passed, 0 failed, 3 skipped, 176 total` (with disposable PG 17.12 enabled).
- **Measured Loopback VP8 Benchmark (`AUTOMATED-VERIFIED`, `640x480 @ 15fps`, `RelayOnly=false`, `SyntheticPatternCapture`):**
  - First-frame latency: `467.0 ms`
  - Sustained `3.00s` loopback window: `41` decoded frames (`13.66 FPS`)
  - Managed memory delta: `+56.78 MB`; process working set: `248.8 MB` *(synthetic local loopback only; not representative of live WAN Coturn networks)*.
