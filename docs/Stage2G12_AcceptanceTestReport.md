# Stage 2G.1.2 Acceptance Test Report (`1.0.0-stage2g1.2`)

**Version:** `1.0.0-stage2g1.2`  
**Workflow Under Validation:** Controller -> Generate Invitation -> Browser -> Download -> Host Installer -> Test Enrolment -> Controller Approval  
**Overall Local Acceptance Decision:** **`LOCAL ONE-LINK WORKFLOW VERIFIED (SIMULATED HOST INSTALL EXECUTOR LOCALLY; REAL OS SERVICE/TWO-PC/CODE-SIGNING REMAIN BLOCKED ON EXTERNAL ENVIRONMENT)`**

> [!IMPORTANT]
> Local runtime and automated WPF Host Installer tests intentionally execute Host enrolment through a clearly labeled simulated installer executor (`[SIMULATED HOST INSTALLER EXECUTOR — NO REAL WINDOWS SERVICE INSTALLED]`) so no Windows services, firewall rules, registry entries, Program Files folders, or port `5432` databases are modified on this developer PC. Simulated execution is never represented as a real elevated Windows installation.

---

## 1. Build Verification
- `dotnet build RemoteDesktop.sln -c Debug -m:1 --no-restore`: **0 Warning(s), 0 Error(s)** (exit code `0`, `00:00:26.61`)
- `dotnet build RemoteDesktop.sln -c Release -m:1 --no-restore`: **0 Warning(s), 0 Error(s)** (exit code `0`, `00:00:26.33`)
- Product Version (`Directory.Build.props`): `1.0.0-stage2g1.2`

---

## 2. Automated Test Suite Results

### 2A. Standard Release Suite (`dotnet test RemoteDesktop.sln -c Release --no-build -m:1 --logger "console;verbosity=normal" -- xUnit.ParallelizeTestCollections=false`)
Command exited with code **0**. Sequential collection execution was used to prevent concurrent WebRTC pipeline GC/localhost-ICE contention inside the shared `testhost` process.

| Test Assembly | Total | Passed | Failed | Skipped | Duration |
|---|---:|---:|---:|---:|---:|
| `RemoteDesktop.Contracts.Tests` | 3 | 3 | 0 | 0 | 0.6815 s |
| `RemoteDesktop.Security.Tests` | 41 | 41 | 0 | 0 | 4.4184 s |
| `RemoteDesktop.Backend.Tests` | 40 | 38 | 0 | 2 | 45.4288 s |
| `RemoteDesktop.Windows.IntegrationTests` | 113 | 110 | 0 | 3 | 1.6838 min |
| **Standard Suite Total** | **197** | **192** | **0** | **5** | — |

Skipped in standard environment (environment-gated opt-in contracts):
1. `RemoteDesktop.Backend.Tests.Stage2G12AcceptanceTests.RealPostgres_Stage2G12_FullOneLinkOnboardingAndApprovalLifecycle` *(verified separately against isolated PostgreSQL `55432` below)*
2. `RemoteDesktop.Backend.Tests.PostgresPersistenceTests.RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd` *(verified separately against isolated PostgreSQL `55432` below)*
3. `RemoteDesktop.Windows.IntegrationTests.WindowsSecurityAndHostIntegrationTests.HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract` *(requires Administrator VM SCM)*
4. `RemoteDesktop.Windows.IntegrationTests.WindowsSecurityAndHostIntegrationTests.ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame` *(requires unlocked interactive desktop capture opt-in)*
5. `RemoteDesktop.Windows.IntegrationTests.CoturnIcePathIntegrationTests.LiveExternalCoturn_SeparateNetwork_OptInVerification` *(requires separate-network `COTURN_TEST_HOST`)*

### 2B. Isolated Real PostgreSQL 17.12 Run on Port `55432`
Executed against the isolated user-space cluster in `%LOCALAPPDATA%\RemoteDesktop\TestEnv-2G1.2\pgdata` on port `55432` (`Host=127.0.0.1;Port=55432;Database=postgres;Username=rd_test_admin;Password=<ephemeral-test-pw>`):
- Command: `dotnet test tests\RemoteDesktop.Backend.Tests\RemoteDesktop.Backend.Tests.csproj -c Release --no-build --filter "RealPostgres" --logger "console;verbosity=normal"`
- Result: **Total: 2, Passed: 2, Failed: 0, Skipped: 0** (`8.1611 s`)
  - `RealPostgres_Stage2G12_FullOneLinkOnboardingAndApprovalLifecycle`: **PASS** (verified full EF Core migration history through `20261127100000_Stage2G1OneLinkInvitationLifecycle`, link delivery, browser open, download retries, handoff verification, consent/install reporting, ECDSA enrolment & auth, device approval, online activation, and persistence across simulated backend restart)
  - `RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd`: **PASS**

Combined unique automated coverage across Standard + Isolated PostgreSQL `55432`: **194 passed, 0 failed, 3 environment-blocked skips**.

---

## 3. Actual Local Runtime Test Results (`PG 55432` + `Backend 55180` + Live Chromium Browser)

### 3A. Scripted Local Runtime Acceptance (`scripts\Invoke-Stage2G12AcceptanceTest.ps1`)
Executed live against `http://127.0.0.1:55180` backed by PostgreSQL 17.12 on `127.0.0.1:55432`:
- `[01] [PASS]` Isolated PG `55432` + Backend `55180`: `/api/health` returned `databaseReady=true` on `remotedesktop_stage2g12_test`.
- `[02] [PASS]` Controller invitations: created 2 distinct `INV_` links for the same target device with different expiry (`30m` vs `120m`) and permission sets (`7` vs `1`).
- `[03] [PASS]` Delivered & Revoke: transition to `Delivered`, revoking second invite blocked browser open with `HTTP 410 Gone`.
- `[04] [PASS]` Valid browser open: `GET /invite/{token}` returned `200 OK`, issued `DLT_` download token, HTML excluded raw `INV_` token, state became `Opened`, `UsedAt=null`.
- `[05] [PASS]` Scoped download token boundary: `POST /api/devices/enrol` with `DLT_` returned `403 Forbidden`.
- `[06] [PASS]` Package download, retry & integrity: 2 consecutive downloads succeeded (`DownloadCount=2`, state `Downloaded`, `UsedAt=null`), ZIP extracted cleanly and matched all `3` EXE SHA-256 hashes in `host-package-manifest.json` (`requireAuthenticodeSignature=False` locally).
- `[07] [PASS (SIMULATED INSTALL EXECUTOR)]` Handoff verify (`200 OK`) -> `AwaitingHostConsent` -> `InstallationStarted` -> simulated ECDSA P-256 test enrolment -> `201 Created`, device `0c317e5c-904d-464d-8a57-20e9f60bfb1c` entered `PendingApproval`, invitation transitioned to `EnrolmentPending` (no Windows service installed).
- `[08] [PASS]` Single-use & consumed link check: replay enrolment returned `403 Forbidden`; reopening consumed link returned `410 Gone`.
- `[09] [PASS]` Approval & activation: `POST /api/devices/{id}/approve` -> `challenge`/`authenticate` ECDSA signature verified -> `PATCH /status Online` -> invitation transitioned to `Active`.
- `[10] [PASS]` 6-way concurrent enrolment race + pending rejection: parallel runspace burst produced **1** `HTTP 201` and **5** `HTTP 403`; rejecting pending device moved invitation to `Failed`.
- `[11] [PASS]` Consent decline + audit verification: consent refusal reported `Failed`; `35` audit events verified with `0` leaked raw `INV_` or `DLT_` secrets.

### 3B. Live Headless Browser Verification (`http://127.0.0.1:55180`)
- Verified host-observed origin `http://127.0.0.1:55180` with `blocked_origins: none`.
- **Valid Invitation Landing Page**: rendered heading `"Set up RemoteDesktop with Stage 2G.1.2 Local Acceptance Lab"`, controller `"Live Acceptance Controller"`, permission summary, and `"Download for Windows"` button; clicking **Download for Windows** submitted `POST /api/invitations/download` (`HTTP 200 OK`, `application/zip`, `RemoteDesktop-Host-Setup.zip`); server state verified as `Downloaded`, `DownloadCount=1`, `UsedAt=null`.
- **Cancelled Invitation Page**: rendered HTTP `410 Gone` page with heading `"Invitation Cancelled"` and plain-English explanation (screenshot verified: [final_step_10.png](file:///C:/Users/deenl/.gemini/antigravity/brain/e34f9ebf-0126-43a4-bd58-2cedf8db9825/browser_evidence/af14e4f5-a4dc-4069-b0ec-b68374198dd8/final_step_10.png)).

### 3C. Clean Reset Verification (`scripts\Reset-LocalOnboardingTestEnv.ps1`)
- Stopped isolated Backend & PostgreSQL `55432` and deleted `%LOCALAPPDATA%\RemoteDesktop\TestEnv-2G1.2` (`TestRootExists=False`).
- Workspace signing key `src\RemoteDesktop.Backend\App_Data\session-signing.key` verified completely untouched (`Length = 398`, `LastWriteTimeUtc = 2026-11-25T14:54:41.9906400Z`).

### 3D. Real WPF & Browser Screenshot Evidence
- Controller Invitations live status (`Active (connected)`): [wpf-controller-invitations.png](file:///C:/Users/deenl/.gemini/antigravity/brain/e34f9ebf-0126-43a4-bd58-2cedf8db9825/stage2g12-evidence/wpf-controller-invitations.png)
- Host Installer verified handoff consent screen (checkbox unchecked by default): [wpf-host-installer-consent.png](file:///C:/Users/deenl/.gemini/antigravity/brain/e34f9ebf-0126-43a4-bd58-2cedf8db9825/stage2g12-evidence/wpf-host-installer-consent.png)
- Host Installer expired/invalid handoff rejection screen: [wpf-host-installer-invalid.png](file:///C:/Users/deenl/.gemini/antigravity/brain/e34f9ebf-0126-43a4-bd58-2cedf8db9825/stage2g12-evidence/wpf-host-installer-invalid.png)
- Browser cancelled invitation (`410 Gone`) screen: [final_step_10.png](file:///C:/Users/deenl/.gemini/antigravity/brain/e34f9ebf-0126-43a4-bd58-2cedf8db9825/browser_evidence/af14e4f5-a4dc-4069-b0ec-b68374198dd8/final_step_10.png)

---

## 4. Numbered Stage 2G.1.2 Acceptance Checklist, Commands & Expected Outputs

### 4.1 Environment Isolation
| # | Verification Item | Status | How Verified |
|---|---|---|---|
| 1 | Separate PostgreSQL cluster/port (`55432`, zero impact on `5432`) | **PASS** | `Start-LocalOnboardingTestEnv.ps1` + `RealPostgres` xUnit run |
| 2 | Isolated test signing key, credentials, and user identity | **PASS** | `keys\test-session-signing.key` + `rd_test_admin` + `session-signing.key` untouched (`398` bytes) |
| 3 | Non-destructive test-only reset procedure | **PASS** | `Reset-LocalOnboardingTestEnv.ps1` verified `TestRootExists=False` |
| 4 | Zero PowerShell auto-elevation or host Windows service changes | **PASS** | All runs executed non-elevated; Host install uses simulated executor |

### 4.2 Controller Invitations
| # | Verification Item | Status | How Verified |
|---|---|---|---|
| 5 | Invitation creation & unique 256-bit `INV_` token | **PASS** | `Stage2G12AcceptanceTests` + Runtime Check `[02]` |
| 6 | Distinct links for repeated invitations to same target | **PASS** | `ControllerInvitations_...` + Runtime Check `[02]` |
| 7 | Configurable expiry (`15m`/`30m`/`60m`/`120m`) | **PASS** | `ControllerInvitations_...` + Runtime Check `[02]` |
| 8 | Permission selection (`ViewScreen`, `ViewAndAudio`, `StandardRemoteControl`, `EnableUnattended`) | **PASS** | `ControllerInvitations_...` + Enrolment permission grant check |
| 9 | Invitation revocation | **PASS** | Runtime Check `[03]` + `Stage2G12AcceptanceTests` |
| 10 | Copy-link behaviour & secret-redacted UI feedback | **PASS** | `LocalAcceptance_...` SignalR test (`Clipboard` + `Delivered`) |
| 11 | Controller live SignalR status updates (`InvitationUpdated`) | **PASS** | `LocalAcceptance_...` (`Delivered` -> `Downloaded` -> `EnrolmentPending` -> `Approved` -> `Active`) |
| 12 | Invitation audit events without raw token leaks | **PASS** | Runtime Check `[11]` (`35` events, `0` leaks) + `ControllerInvitations_...` |

### 4.3 Browser Landing Page & Setup Package Download
| # | Verification Item | Status | How Verified |
|---|---|---|---|
| 13 | Opening a valid invitation (`200 OK`, no-store, no-referrer) | **PASS** | Live `browser` test + Runtime Check `[04]` + Backend tests |
| 14 | Opening an expired invitation (`410 Gone`) | **PASS** | `BrowserAndDownload_...` |
| 15 | Opening a revoked invitation (`410 Gone`) | **PASS** | Live `browser` test (`final_step_10.png`) + Runtime Check `[03]` |
| 16 | Opening an already-consumed invitation (`410 Gone`) | **PASS** | Runtime Check `[08]` + `Stage2G1OneLinkInvitationTests` |
| 17 | Downloading correct Host setup ZIP (`host-invitation.rdinvite` + manifest) | **PASS** | Live `browser` download + Runtime Check `[06]` |
| 18 | Download retry & status (`Downloaded`, `DownloadCount=2`) without consumption (`UsedAt=null`) | **PASS** | Runtime Check `[06]` + `BrowserAndDownload_...` |
| 19 | Package integrity (`SHA-256`) & Authenticode signature enforcement | **PASS** | Tampered SHA-256 -> `503`; unsigned EXE with `RequireAuthenticodeSignature=true` -> `503` via real `WindowsAuthenticodeVerifier` |

### 4.4 Host Installer Onboarding & Consent (Simulated Service Executor Locally)
| # | Verification Item | Status | How Verified |
|---|---|---|---|
| 20 | Automatic `host-invitation.rdinvite` discovery | **PASS** | `HostInstaller_...` (`TryDiscoverHandoffFile`) + `LocalAcceptance_...` |
| 21 | Correct invitation, org & Controller association on UI | **PASS** | `HostInstaller_...` (`Contoso Labs`, `Helpdesk Agent`) |
| 22 | Invalid / altered / corrupted / insecure URL handoff rejection | **PASS** | `HostInstaller_...` (corrupt JSON, HTTP non-loopback rejected) |
| 23 | Expired handoff rejection | **PASS** | `HostInstaller_...` (`wpf-host-installer-invalid.png`) |
| 24 | Replayed / already-consumed handoff rejection | **PASS** | `HostInstaller_...` (`replayed.rdinvite`) |
| 25 | Missing manifest / invalid publisher signature rejection (`WinVerifyTrust`) | **PASS** | `HostInstaller_...` (`HostPackageVerifier.VerifyPackageDirectory` with `WindowsAuthenticodeVerifier.Instance`) |
| 26 | Refusing consent (`ConsentAgreeCheckBox` unchecked + Decline) reports `Failed`, zero changes | **PASS** | `HostInstaller_...` (`ExecuteDeclineAsync()`, `InstallExecuted=False`) |
| 27 | Cancelling installation reports `Failed`, zero changes | **PASS** | `HostInstaller_...` (`CancelInstallationAsync()`) |
| 28 | End-to-end Controller -> Browser -> Download -> Host Wizard -> Test Enrolment -> Approval | **PASS (SIMULATED INSTALL EXECUTOR)** | `LocalAcceptance_...` (`SimulatedHostInstallerExecutor`) + Runtime Check `[07]` |

### 4.5 Enrolment & Single-Use Enforcement
| # | Verification Item | Status | How Verified |
|---|---|---|---|
| 29 | Correct device, owner & permission association | **PASS** | `Enrolment_...` + Runtime Checks `[07]`/`[09]` |
| 30 | Pending admin approval -> Approval -> ECDSA auth -> `Online` -> `Active` | **PASS** | `Enrolment_...` + Runtime Check `[09]` + `RealPostgres` |
| 31 | Pending device rejection transitions invitation to `Failed` | **PASS** | `Enrolment_...` + Runtime Check `[10]` |
| 32 | Single-use enforcement & 6-way concurrent enrolment race protection | **PASS** | `Enrolment_...` (`1 Created, 5 Forbidden`) + Runtime Check `[10]` |

### 4.6 Unverified Real-World / Privileged / External Scenarios
| # | Scenario | Status | Reason |
|---|---|---|---|
| 33 | Real UAC + SCM Host service install/start/upgrade/uninstall on target Windows PC | **BLOCKED** | Must not alter dev PC Windows services; requires isolated `[Administrator PowerShell]` VM/second PC |
| 34 | Production EV/OV Authenticode-signed EXE, hosted HTTPS domain, two-PC cross-NAT Coturn media | **BLOCKED** | Requires publisher code-signing certificate, second physical PC, public TLS domain, and external `COTURN_TEST_HOST` |

---

## 5. Copy-Pasteable User PowerShell Commands & Expected Outputs

```powershell
# 1. Start isolated PostgreSQL (port 55432) + Backend (port 55180)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Start-LocalOnboardingTestEnv.ps1
# Expected: prints "ISOLATED TEST ENV READY:" with PostgresPort=55432 and BaseUrl=http://127.0.0.1:55180

# 2. Run the repeatable live local acceptance test
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Invoke-Stage2G12AcceptanceTest.ps1
# Expected: "[01]..[11]" PASS lines including "[SIMULATED HOST INSTALLER EXECUTOR]" and "ALL 11 STAGE 2G.1.2 LOCAL RUNTIME ACCEPTANCE CHECKS PASSED."

# 3. Run Real PostgreSQL xUnit persistence tests against port 55432
$pw = (Get-Content "$env:LOCALAPPDATA\RemoteDesktop\TestEnv-2G1.2\keys\pg-test.pw" -Raw).Trim()
$env:REMOTEDESKTOP_TEST_PG = "Host=127.0.0.1;Port=55432;Database=postgres;Username=rd_test_admin;Password=$pw"
dotnet test .\tests\RemoteDesktop.Backend.Tests\RemoteDesktop.Backend.Tests.csproj -c Release --no-build --filter "RealPostgres"
$env:REMOTEDESKTOP_TEST_PG = $null
# Expected: "Passed! - Failed: 0, Passed: 2, Skipped: 0, Total: 2"

# 4. Run full automated solution suite (sequential collections)
dotnet test .\RemoteDesktop.sln -c Release --no-build -m:1 -- xUnit.ParallelizeTestCollections=false
# Expected: 192 passed, 0 failed, 5 skipped (when REMOTEDESKTOP_TEST_PG is unset)

# 5. Clean non-destructive reset of test environment only
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Reset-LocalOnboardingTestEnv.ps1
# Expected: "Isolated Stage 2G.1.2 test environment reset completed cleanly"
```

---

## 6. Deferred Validation Matrices (Requires External Hardware, Privilege, or Infrastructure)

### 6A. Requires a Second Physical PC
1. Cross-device one-link flow from Controller PC -> Host PC (`GET https://<domain>/invite/...` -> Edge/Chrome download -> extract ZIP -> double-click `RemoteDesktop.Host.Installer.exe` -> consent -> real enrolment -> Controller approval).
2. Live remote desktop video/cursor rendering, keyboard/mouse input injection (`Win32 SendInput`), and WASAPI system loopback audio playback across physical machines.
3. Host-side local "Stop & Revoke Now" banner/control terminating an active physical session.

### 6B. Requires Administrator Privileges (Elevated VM / Target Test PC)
1. `RemoteDesktop.Host.Installer.exe` creating `Program Files\RemoteDesktop`, `%ProgramData%\RemoteDesktop`, registry keys, Windows Defender Firewall rules, and registering `RemoteDesktop.HostService` in SCM.
2. `HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract`: SCM crash recovery, reboot persistence, in-place upgrade preservation, and `--uninstall --purge`.
3. Dual-process Session 0 Service <-> interactive User Session `RemoteDesktop.Host.Agent.exe` DXGI/WGC capture under live UAC prompts / lock screen.

### 6C. Requires External Infrastructure
1. EV/OV publisher Authenticode code signing on `RemoteDesktop.Host.Installer.exe`, `RemoteDesktop.Host.Service.exe`, `RemoteDesktop.Host.Agent.exe`, and `RemoteDesktop.Controller.exe` flipping `requireAuthenticodeSignature` to `true` in `host-package-manifest.json`.
2. Hosted VPS Backend behind public HTTPS TLS termination (Caddy/Nginx) with configured `DeploymentSettings.BackendBaseUrl` / `Relay:PublicBaseUrl`.
3. Live external Coturn relay across separate symmetric NATs (`LiveExternalCoturn_SeparateNetwork_OptInVerification` with `COTURN_TEST_HOST`).
