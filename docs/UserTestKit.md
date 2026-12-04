# User Validation Test Kit Guide (`Run-UserValidationKit.ps1`)

[Run-UserValidationKit.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Run-UserValidationKit.ps1) (`TestKit\Run-UserValidationKit.ps1` inside the distribution bundle) is a **safe, non-destructive** validation script you can run before and during testing.

## Safety Guarantees
This script **never automatically**:
- Elevates privileges (no UAC prompt)
- Reboots Windows
- Installs or uninstalls services or software
- Purges user data or deletes databases
- Regenerates or modifies signing keys (`session-signing.key`)
- Modifies production configuration

*(Privileged lifecycle operations and physical two-PC checks remain explicit manual checklists in [WindowsServiceLifecycleChecklist.md](WindowsServiceLifecycleChecklist.md) and [TwoPcPilotChecklist.md](TwoPcPilotChecklist.md).)*

## Usage Examples
1. **Verify downloaded ZIP integrity & zero leaked secrets (before extracting):**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Run-UserValidationKit.ps1 `
       -Mode VerifyArchive -DistributionZip .\RemoteDesktop-Stage2F-Windows-Distribution.zip
   ```
2. **Verify extracted distribution folder checksums & EXE versions:**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Run-UserValidationKit.ps1 `
       -Mode VerifyExtracted -ExtractedRoot .
   ```
3. **Environment & .NET/Node/WiX diagnostics only:**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Run-UserValidationKit.ps1 -Mode Diagnostics
   ```
4. **Build Debug/Release and run full automated tests from source checkout:**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Run-UserValidationKit.ps1 `
       -Mode BuildAndTest -SourceRoot .
   ```
   Add `-IncludeLiveDesktopCapture` on an **unlocked desktop session** to also run `ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame`.
5. **Optional read-only PostgreSQL & Coturn reachability checks (no secrets on CLI):**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\TestKit\Run-UserValidationKit.ps1 `
       -Mode Diagnostics -CheckPostgres -PostgresHost 127.0.0.1 -PostgresPort 5432 -PostgresDatabase postgres -PostgresUser postgres `
       -CoturnHost turn.your-domain.example -CoturnPort 3478
   ```
