# Stage 2G Product Polish & Verification Report (`1.0.0-stage2g`)

## Build & Automated Test Verification (Observed)
- **Debug Build (`RemoteDesktop.sln -c Debug`):** `0 Warning(s), 0 Error(s)`
- **Release Build (`RemoteDesktop.sln -c Release`):** `0 Warning(s), 0 Error(s)`
- **Automated Tests (`RemoteDesktop.sln -c Release`, standard environment):**
  - `RemoteDesktop.Contracts.Tests`: `3 passed, 0 failed, 0 skipped` (`3` total)
  - `RemoteDesktop.Security.Tests`: `41 passed, 0 failed, 0 skipped` (`41` total)
  - `RemoteDesktop.Backend.Tests`: `32 passed, 0 failed, 1 skipped` (`33` total; Postgres-env test skipped without `RD_PG_TEST_CONNECTION`)
  - `RemoteDesktop.Windows.IntegrationTests`: `105 passed, 0 failed, 3 skipped` (`108` total)
  - **Combined Total:** **`181 passed, 0 failed, 4 skipped` (`185` total)**

## Key Improvements Implemented in Stage 2G
- Eliminated recursive preview mirroring in `RemoteDesktop.Host.Agent` for both WGC and DXGI capture (`WindowCaptureExclusionHelper` + fallback preview suppression), while preserving visible local active-session status, privacy guarantee, and immediate **Stop & Revoke Now**.
- Modernized **Controller** and **Host Agent** UI with Windows 11-inspired Fluent tokens, dynamic **Light / Dark Themes**, plain-English **My Computers** dashboard, hidden-by-default Advanced Diagnostics HUD, plain-English connection phases (`ConnectionStatusTranslator`), and plain-English error translation (`UserFriendlyErrorMapper`).
- Added one-click **`RemoteDesktop.Controller.Installer`** (`ControllerSetup\`) with full install, desktop/Start Menu shortcuts, per-user Add/Remove Programs metadata, upgrade identity preservation, rollback on fault, and clean uninstall, plus a GUI wizard on **`RemoteDesktop.Host.Installer`**.
- Added 6-step **First-Time Setup Wizard**, one-click **Invite Someone** modal, prominent `"A new computer is waiting for approval."` banner, built-in **Help & Diagnostics**, and **`ReleaseUpdateService`** (SHA-256 + `WinVerifyTrust` + atomic backup/rollback).

## Honest Limitations (`NOT RUN` / `BLOCKED`)
- Physical two-PC capture/input/audio UX pilot (`NOT RUN` locally).
- Elevated Windows Service SCM lifecycle tests on a disposable VM (`BLOCKED` locally; not executed on dev PC).
- Live external Coturn relay (`COTURN_TEST_HOST`), React WebDashboard (`node` absent), Linux VPS bash execution, WiX MSI compilation (`wix` absent), and live signed release CDN hosting remain unverified locally.
