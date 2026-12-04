# Stage 2G.1.4 Release Readiness Report (`1.0.0-stage2g1.4`)

**Product Version:** `1.0.0-stage2g1.4` (`AssemblyVersion` / `FileVersion`: `1.0.0.0`)  
**Readiness Classification:** **DEVELOPMENT & PILOT READY — COMMERCIAL OV/EV PRODUCTION CODE SIGNING BLOCKED PENDING CERTIFICATE; REAL ELEVATED HOST SERVICE INSTALL & TWO-PC WAN/TURN VERIFICATION PENDING TARGET EXECUTION**

---

## 1. Builds & Static Quality Gates (Verified)
- **`Debug` (`RemoteDesktop.sln`):** `0 Warning(s), 0 Error(s)` (all 16 projects compiled cleanly).
- **`Release` (`RemoteDesktop.sln`):** `0 Warning(s), 0 Error(s)` (all 16 projects compiled cleanly).
- **Protected Signing Key Preservation:** `src\RemoteDesktop.Backend\App_Data\session-signing.key` confirmed untouched (`398` bytes, `2026-11-25 14:54:41 UTC`).

## 2. Automated Verification Results (Verified After Final Edit)
- **Full `Release` C# Test Suite (`228` total -> `223 passed, 0 failed, 5 skipped`):**
  - `RemoteDesktop.Contracts.Tests`: `3 passed, 0 failed, 0 skipped` (`Total: 3`)
  - `RemoteDesktop.Security.Tests`: `56 passed, 0 failed, 0 skipped` (`Total: 56` — includes 15 new `Stage2G14` Authenticode policy matrix, `ReleaseUpdateService` rejection/rollback, `ACT_` secret redaction, and `NetworkConnectivityDiagnostics` outbound classification cases)
  - `RemoteDesktop.Backend.Tests`: `41 passed, 0 failed, 2 skipped` (`Total: 43` — includes 3 comprehensive `Stage2G14` end-to-end suites covering two-link separation, `ACT_` activation keys/concurrency/role limits, Operator quota/isolation/no-`AutoApprove`, Viewer `403`, Host vs Controller IP visibility isolation, TURN relay isolation, Admin audit/retention purge, and suspend/unsuspend; 2 `RealPostgres_*` skipped without `REMOTEDESKTOP_TEST_PG`)
  - `RemoteDesktop.Windows.IntegrationTests`: `123 passed, 0 failed, 3 skipped` (`Total: 126` — 3 opt-in hardware/service/external-Coturn tests skipped by environment policy)
- **Windows PowerShell 5.1 Security & Preflight Suite (`Test-HostInstallPreflight.ps1`):** `21 run, 21 passed, 0 failed` (OS detection matrix across Win10 LTSC/22H2, Win11 26100/26300 shim, Server Desktop/Core, conflicting/unknown fail-closed checks, live OS probe, signing pipeline `Development` vs fail-closed `Production`, manifest signer mismatch rejection, and read-only firewall check).

## 3. Workstation Live Read-Only Verification (`LEO-DAVINCI`)
- **Outstanding Issue A (`RESOLVED & VERIFIED`):**
  - `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName` reports Microsoft's compatibility shim `"Windows 10 Pro"`, while build `26300` (`UBR 9974`, `DisplayVersion 26H2`, `InstallationType=Client`) and `Win32_OperatingSystem.Caption = "Microsoft Windows 11 Pro"` accurately resolve via `Invoke-HostInstallPreflight.ps1` to:
    `Windows 11 Pro 26H2 (Build 26300.9974, Identity=Resolved, Tier=OfficiallySupported, x64=True, Session=1, Elevated=False)` with `registryProductNameShimDetected = true`.
- **Host State & Secrets:** Non-elevated live inspection confirmed `InstallDir=Absent | Service=NotInstalled | Task=Absent | UninstallReg=Absent | EventLog=Absent | UnknownState=False`, `0` secrets leaked in JSON reports (`stage2g14-preflight-report.json`, `stage2g14-firewall-report.json`).
- **Windows Firewall Profiles (`Test-FirewallConnectivity.ps1`, read-only):** `Status=Inspected | Profiles=3 | RuleChangesMade=False | ElevationRequested=False` (`Domain`, `Private`, `Public` all `Enabled=True`, `DefaultInboundAction=NotConfigured`, `DefaultOutboundAction=NotConfigured`).

## 4. Signing Status (Outstanding Issue B) & Remaining External Gates
- **Authenticode Pipeline (`PIPELINE & POLICY VERIFIED; REAL PRODUCTION SIGNING BLOCKED`):**
  - `Invoke-ArtifactSigning.ps1` enforces explicit `Development` (`isDevelopmentUnsigned=true`) vs fail-closed `Production` (`signtool.exe` or HSM `-SigningCommand` + RFC3161 timestamp + X.509 chain + signer subject/thumbprint). Commercial OV/EV signing could not be performed locally because no commercial code-signing certificate exists on this machine; distributed Stage `1.0.0-stage2g1.4` binaries remain `Development` unsigned.
- **Not Executed Locally (By Design / Environment Scope):**
  1. Real elevated `RemoteDesktopHostService` installation against this workstation (deferred to clean target Windows PC/VM per `Stage2G13_RealInstallAcceptanceProcedure.md`).
  2. Physical two-PC cross-network / WAN / external Coturn verification (`FirewallAndNetworkAcceptanceGuide.md`).
