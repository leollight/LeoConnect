# Stage 2G.1.3.1 — Real Host Installation Readiness & Preflight Security Report (`1.0.0-stage2g1.3.1`)

**Version:** `1.0.0-stage2g1.3.1`  
**Overall Readiness Status:** **`READY FOR CONTROLLED REAL-INSTALLATION PILOT (PREFLIGHT SECURITY CORRECTIONS VERIFIED; REAL ELEVATED OS INSTALL DEFERRED UNTIL STAGE C TARGET RUN)`**

> [!IMPORTANT]
> **Honesty & Verification Boundary:** No real Windows Service installation, scheduled task creation, registry modification, firewall rule change, reboot, or PostgreSQL change was executed on the developer's everyday workstation during Stage 2G.1.3 / 2G.1.3.1. Automated service/rollback coverage uses isolated fake executors (`IsolatedFakeHostExecutor`, `CancelledUacLauncher`), isolated temp directories, and Windows PowerShell 5.1 security tests (`Test-HostInstallPreflight.ps1`). Runtime inspection was performed via the strictly read-only, fail-closed [Invoke-HostInstallPreflight.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Invoke-HostInstallPreflight.ps1). Real OS service installation remains deferred to [Stage2G13_RealInstallAcceptanceProcedure.md](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/docs/Stage2G13_RealInstallAcceptanceProcedure.md).

---

## 1. Authoritative Baseline & Stage 2G.1.3.1 Security Corrections
- **Product Version (`Directory.Build.props`):** `1.0.0-stage2g1.3.1` (`AssemblyVersion` / `FileVersion`: `1.0.0.0`, `InformationalVersion`: `1.0.0-stage2g1.3.1`).
- **Stage 2G.1.3.1 Security Corrections Applied:**
  1. **Fail-Closed Preflight Readiness ([Invoke-HostInstallPreflight.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Invoke-HostInstallPreflight.ps1)):**
     - `PreflightReady=True` (exit `0`) is returned **only** when OS compatibility passes (`64-bit`, build >= `17763`), zero installation probes return an unknown/inconclusive state (`hasUnknownState == false`), package verification passes (`packageExists`, `manifestPresent`, strict schema validation, canonical path containment, all 3 core Host executables present, SHA-256 + `sizeBytes` match, and valid Authenticode signatures on all EXEs when `requireAuthenticodeSignature == true`), and handoff validation passes (mandatory unless explicit `-PackageOnly` is requested without a handoff file or `-VerifyOnline`).
     - Exit code `2` is returned whenever `preflightReady == false`.
     - Tri-state probe parsers (`ConvertFrom-ScQueryResult`, `ConvertFrom-SchtasksQueryResult`, `ConvertFrom-RegistryProbeOutcome`, `Resolve-DirectoryState`) ensure `Access is denied`, RPC errors (`network address is invalid`), and query failures map to `UnknownAccessDenied` / `UnknownQueryError` (`confirmed=false`, `exists=null`) and force `PreflightReady=False`.
  2. **Canonical Manifest Path Containment ([Invoke-HostInstallPreflight.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Invoke-HostInstallPreflight.ps1) & [HostInvitationHandoff.cs](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/src/RemoteDesktop.Host.Installer/HostInvitationHandoff.cs)):**
     - Replaced prefix-based `StartsWith()` checks with canonical root-prefix containment (`Get-RootPrefixWithSeparator` ending in `\`).
     - Rejects empty/whitespace/control characters, absolute paths, root-relative (`\`/`/`), drive-qualified (`C:\`, `C:foo`), alternate data streams (`:`), UNC (`\\server\share`, `//server/share`, `\\?\`), parent/current traversal (`..`, `.`), reserved Windows DOS names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`9`, `LPT1`-`9`), reparse points/symlinks, sibling prefix-collisions (`HostPkg` vs `HostPkgEvil`), and case/separator duplicate manifest entries.
  3. **Preflight Integrity, Separation & Redaction:**
     - Preserves 100% read-only Windows installation state; diagnostic JSON report is written ONLY to an explicit `-OutputReportPath` outside protected RemoteDesktop directories (`$InstallDir`, `%ProgramData%\RemoteDesktop`, `%LOCALAPPDATA%\RemoteDesktop\Controller`).
     - Explicitly separates `localValidationPassed` (format, HTTPS/loopback transport, expiry) from `onlineVerifyRequested` / `onlineVerifyStatus` / `onlineVerifyPassed`.
     - Redacts `INV_...`, multi-segment `DLT_...`, JWTs (`eyJ...`), `Bearer` tokens, and password/secret/token fields across stdout and saved JSON reports.

---

## 2. Explicit Windows State Changes During Real Host Installation (Source-Verified)

| # | Operation | Exact Target | Required Privilege | Rollback / Uninstall Method |
|---|---|---|---|---|
| 1 | Extract / Copy Host binaries | `%ProgramFiles%\RemoteDesktop\Host\` (`Service`, `Agent`, `Installer` + DLLs) | Administrator (UAC) | Failed fresh install deletes `InstallDir` if newly created; failed upgrade restores verified DPAPI+HMAC backup; `--uninstall` deletes `InstallDir` (guarded by `hasHostPayload`) |
| 2 | Create secrets dir & restrictive DACL | `%ProgramData%\RemoteDesktop\HostSecrets` (`SYSTEM` + `Admins` FullControl, protected) | Administrator (UAC) | Preserved across `--uninstall`; deleted only on explicit `--uninstall --purge` |
| 3 | Write device config & ECDSA private key | `HostSecrets\device-config.json`, `HostSecrets\device-identity.dat` (DPAPI `LocalMachine`) | Administrator (UAC) / `LocalSystem` | Temporary `rd-bootstrap-*.json` deleted immediately; config/key preserved unless `--uninstall --purge` |
| 4 | Write IPC shared secret | `%ProgramData%\RemoteDesktop\Ipc\agent-ipc.key` (`SYSTEM` + `Admins` + `Interactive` Read) | `LocalSystem` / Admin | Re-generated on demand by Host Service; deleted only on `--uninstall --purge` |
| 5 | Register & configure Windows Service | SCM `RemoteDesktopHostService` (`start= auto`, `obj= LocalSystem`, `depend= Tcpip`) | Administrator (UAC) | Rollback / `--uninstall` runs `sc.exe stop` + `sc.exe delete RemoteDesktopHostService` |
| 6 | Configure crash & non-crash recovery | `sc.exe failure reset= 86400 actions= restart/5000/restart/15000/restart/30000`, `failureflag= 1` | Administrator (UAC) | Removed automatically when service is deleted via `sc.exe delete` |
| 7 | Apply least-privilege service DACL | SCM DACL (`sdset RemoteDesktopHostService`): FullControl `SY`/`BA`, Start/Stop/Query to installing SID | Administrator (UAC) | Restored from `PreUpgradeSnapshot` on upgrade rollback or removed on `sc.exe delete` |
| 8 | Register Windows Event Log source | Event Log `Application`, source `RemoteDesktopHostService` | Administrator (UAC) | Verified/registered idempotently; harmless source metadata retained on uninstall |
| 9 | Register interactive logon task | Task `\RemoteDesktopInteractiveAgent` (`LogonTrigger`, `S-1-5-32-545`, `LeastPrivilege`) | Administrator (UAC) | Deleted via `schtasks.exe /Delete /TN "RemoteDesktopInteractiveAgent" /F` on rollback or `--uninstall` |
| 10 | Register Add/Remove Programs metadata | `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RemoteDesktopHost` | Administrator (UAC) | Deleted via `RemoveUninstallRegistryEntry` on rollback or `--uninstall` |
| 11 | Create runtime Named Pipe | `\\.\pipe\RemoteDesktop.Host.AgentIpc` (`SYSTEM`/`Admins` Full, `Interactive` RW, `Network`/`Anon` Deny) | Service Runtime (`LocalSystem`) | Closed automatically when `RemoteDesktopHostService` stops |
| 12 | Modify Windows Firewall | **NONE** (outbound-only HTTPS/WSS/TURN) | N/A | N/A |

---

## 3. Build, Automated Test & Read-Only Preflight Results (`1.0.0-stage2g1.3.1`)

### 3.1 Solution Builds
- `dotnet build RemoteDesktop.sln -c Debug -m:1 --no-restore`: **0 Warning(s), 0 Error(s)** (`00:00:07.49`)
- `dotnet build RemoteDesktop.sln -c Release -m:1 --no-restore`: **0 Warning(s), 0 Error(s)** (`00:00:07.55`)

### 3.2 Windows PowerShell 5.1 Preflight Security Suite (`scripts\Test-HostInstallPreflight.ps1`)
- **PowerShell Runtime:** Windows PowerShell `5.1.26100.9818`
- **Result:** **12 run, 12 passed, 0 failed**
- Covers: missing package (omitted & nonexistent), missing manifest, missing handoff in default invitation mode, invalid manifest structure (malformed JSON, missing `requireAuthenticodeSignature`, missing core exe, invalid SHA-256 hex), SHA-256 & size mismatch, required Authenticode missing, required Authenticode invalid (`HashMismatch` on byte-tampered copy of signed binary) + positive signed binary validation, traversal (`../`, `..\`, `./`, `CON.exe`), absolute/drive/ADS/UNC paths, sibling prefix-collision paths (`HostPkgPrefix` vs `HostPkgPrefixEvil`), duplicate/ambiguous case+separator entries, tri-state unknown installation states forcing `PreflightReady=False`, local vs online handoff separation, protected report output path refusal, secret redaction, and no false-positive `PreflightReady=True`.

### 3.3 Full Automated Test Suite (`dotnet test RemoteDesktop.sln -c Release --no-build -m:1 -- xUnit.ParallelizeTestCollections=false`)
| Test Assembly | Total | Passed | Failed | Skipped | Duration | Scope |
|---|---:|---:|---:|---:|---:|---|
| `RemoteDesktop.Contracts.Tests` | 3 | 3 | 0 | 0 | 319 ms | DTO & lifecycle contracts |
| `RemoteDesktop.Security.Tests` | 41 | 41 | 0 | 0 | 4 s | Crypto, JWT, RBAC, redaction, updates |
| `RemoteDesktop.Backend.Tests` | 40 | 38 | 0 | 2 | 56 s | API, EF Core, invitations (`2` `RealPostgres` skips) |
| `RemoteDesktop.Windows.IntegrationTests` | 126 | 123 | 0 | 3 | 2 m | WPF, SignalR, WebRTC, IPC, Host Installer security & rollback + PS 5.1 suite (`3` env-gated skips) |
| **Solution Total** | **210** | **205** | **0** | **5** | — | **0 failures** |

### 3.4 Focused Stage 2G.1.3 / 2G.1.3.1 Tests (`--filter "Category=Stage2G13"`)
- **Result:** **Total: 13, Passed: 13, Failed: 0, Skipped: 0** (`21 s`) — includes all simulated installer/rollback tests (`IsolatedFakeHostExecutor`, `CancelledUacLauncher`), C# `HostPackageVerifier` path containment tests, and live execution of the Windows PowerShell 5.1 preflight security suite (`Test-HostInstallPreflight.ps1`).

### 3.5 Actual Read-Only Runtime Preflight Verification (`Invoke-HostInstallPreflight.ps1`)
Executed strictly read-only against staged Release `1.0.0-stage2g1.3.1` Host binaries + sample `.rdinvite` (no invitation consumed, zero Windows changes):
1. **Restricted Sandbox Environment:**
   - `Existing State`: `InstallDir=Absent | Service=NotInstalled | Task=UnknownQueryError | UninstallReg=Absent | EventLog=UnknownAccessDenied | UnknownState=True`
   - `Package Check`: `Passed=True | Version=1.0.0-stage2g1.3.1 | HashesValid=True`
   - `PreflightReady`: **`False`** (Exit code `2` — proves fail-closed refusal when sandbox blocks Task Scheduler RPC & `EventLog\Application`).
2. **Real Non-Elevated Windows 11 Workstation (`Session 1`, `Elevated=False`):**
   - `OS/Arch/Sess`: `Windows 10 Pro 26H2 (Build 26300, x64=True, Session=1, Elevated=False)`, `compatible = true`
   - `Existing State`: `InstallDir=Absent | Service=NotInstalled | Task=Absent | UninstallReg=Absent | EventLog=Absent | UnknownState=False`
   - `Package Check`: `Passed=True | Version=1.0.0-stage2g1.3.1 | HashesValid=True (3/3 EXEs) | RequireSigned=False | SignedValid=False (NotSigned)`
   - `Handoff Check`: `Required=True | Found=True | LocalValidationPassed=True | OnlineVerifyStatus=NotRequested | Passed=True`
   - `PreflightReady`: **`True`** (Exit code `0`, `0` secret leaks in saved JSON report).

---

## 4. Outstanding Blockers Before Public Rollout
1. **Real Elevated Target Windows OS Installation (`DEFERRED`):** Executing Stage C–G in [Stage2G13_RealInstallAcceptanceProcedure.md](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/docs/Stage2G13_RealInstallAcceptanceProcedure.md) on a clean test Windows 10/11 PC or VM.
2. **Authenticode Code Signing:** Release binaries remain unsigned locally (`requireAuthenticodeSignature: false`); an EV/OV code-signing certificate is required before enforcing `requireAuthenticodeSignature: true` for public users.
3. **External Infrastructure:** Live two-PC NAT traversal across separate networks with `COTURN_TEST_HOST` and a TLS-terminated production Backend domain (`https://...`).
