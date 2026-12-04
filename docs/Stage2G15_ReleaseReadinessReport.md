# Stage 2G.1.5 — Final Platform Alignment & International Two-PC Pilot Readiness Report (`1.0.0-stage2g1.5`)

**Product Version:** `1.0.0-stage2g1.5`  
**Authoritative Baseline:** `RemoteDesktop-Stage2G1.4-TwoLinkIdentityNetworkSigning.zip` (SHA-256 `243CCC09AC3D9CED28D0552C73C99E7A7438807009E2C007ECB2D7386776D956`)  
**Honest Readiness Classification:** **`INTERNATIONAL PILOT READY`** *(NOT `INTERNATIONAL PILOT VERIFIED` and NOT `PRODUCTION READY` until external VPS + Coturn deployment, live cross-country two-PC acceptance execution, and commercial OV/EV Authenticode signing are completed.)*

---

## 1. Verified Automated Results (Code, Builds & Isolated Tests)

- **Debug Build (`RemoteDesktop.sln -c Debug`):** Succeeded — **0 warnings, 0 errors**.
- **Release Build (`RemoteDesktop.sln -c Release`):** Succeeded — **0 warnings, 0 errors**.
- **Release xUnit Test Suite (`dotnet test -c Release --no-build`):** **230 passed, 0 failed, 5 opt-in skipped** (235 total):
  - `RemoteDesktop.Contracts.Tests`: **3 passed, 0 failed, 0 skipped**
  - `RemoteDesktop.Security.Tests`: **56 passed, 0 failed, 0 skipped**
  - `RemoteDesktop.Backend.Tests`: **45 passed, 0 failed, 2 skipped** *(2 opt-in `[PostgresFact]` tests require `REMOTEDESKTOP_TEST_PG`)*
  - `RemoteDesktop.Windows.IntegrationTests`: **126 passed, 0 failed, 3 skipped** *(opt-in elevated SCM service install test, live desktop capture test, and live external `COTURN_TEST_HOST` test)*
- **Windows PowerShell 5.1 Security & Readiness Suite (`scripts\Test-HostInstallPreflight.ps1`):** **22 passed, 0 failed** (covering fail-closed preflight, canonical manifest path containment, Windows 11 Build 26300 multi-indicator OS identity, Development vs fail-closed Production signing pipeline, read-only firewall check, and read-only external deployment readiness script rejecting `localhost`/HTTP).

### Key Stage 2G.1.5 Security & Functional Guarantees Verified Automatically
1. **Strict Three-Role Hierarchy (`Administrator`, `Controller`, `Host`):** Obsolete `Operator`, `Viewer`, and `Technician` roles eliminated across Contracts, DB migration/constraints, Security, Backend API, SignalR Hub, WPF Controller, Host Agent, WebDashboard, tests, and docs.
2. **Single-Administrator Enforcement (All 7 Escalation Vectors Tested):**
   - Public `/api/auth/setup` after initial provisioning -> `409 Conflict`
   - Activation keys targeting `Administrator`/`Admin`/`Operator`/`Viewer` + tampered DB row -> `403`/`400`/`DbUpdateException`
   - Direct `POST /api/users` with `Administrator`/`Admin` -> `403`; legacy roles -> `400`
   - Role manipulation `PATCH /api/users/{id}/role` promote (`403`), demote sole Administrator (`409`), and activation `RequestedRole` spoofing (`403`)
   - Database-level `SaveChangesAsync` insert/update of second `Administrator` or legacy role -> `DbUpdateException` (backed by PostgreSQL partial unique index `IX_users_SingleAdministrator` and table `CHECK` constraints)
   - Emergency `ADMIN_PASSCODE` recovery -> never creates second Administrator or elevates Controller (`401`)
   - 10-way concurrent `/api/auth/setup` storm -> strictly 1 `201 Created`, 9 `409 Conflict`, strictly 1 Administrator row
3. **Strict Controller IP Privacy & Audited Administrator Diagnostics:**
   - Verified zero leakage of IPv4, IPv6, private IPs, proxy IPs, or TURN relay server hostnames/IPs across non-Admin Controller `/api/devices`, `/api/overview`, `/api/network/controller/self`, `/api/network/controller/hosts/{id}`, `/api/config/runtime`, audit summaries, session status messages, and WebRTC HUD.
   - Verified Administrator retains full distinct `ObservedPublicIp`, `ReportedPrivateIp`, `TurnRelayAddress`, `IntermediaryProxyAddress`, historical timeline, retention purge, and audit logging.
4. **Adaptive International Connectivity (Direct WebRTC + STUN + Coturn TURN Fallback):**
   - Verified default `Relay:RelayOnly = false`, `iceTransportPolicy = "all"`, STUN + ephemeral HMAC TURN issuance, Direct (`srflx`) & TURN (`relay`) candidate pair transitions, and dynamic Administrator `RelayOnly = true` override.
5. **Host Consent Ceiling, Immediate Supervision Termination & Safe UAC Cancel:**
   - Verified `ConsentedPermissions` / `ConsentedUnattendedAccess` ceiling prevents silent expansion (`403 Forbidden`), while permission narrowing, unattended disable, Host suspension, and Controller suspension immediately terminate active sessions.
   - Verified Host UAC cancellation (`1223`) cleans up temporary bootstrap files and returns invitation to `AwaitingHostConsent` without consuming or failing it.

---

## 2. Verified Packaging & Local Smoke Checks
- Clean non-destructive EF Core migration `20261127223500_Stage2G15ThreeRoleSingleAdminAndConsentCeiling` added (migrating `Admin -> Administrator` and `Operator/Viewer -> Controller` while preserving all existing records and secrets).
- `RemoteDesktop-Stage2G1.5-Windows-Distribution.zip` built via `installer\Build-DistributionBundle.ps1 -Configuration Release -Runtime win-x64 -BuildMode Development -VerifyControllerStart` with manifest SHA-256 verification, CLI `--version` and `FileVersionInfo` (`1.0.0-stage2g1.5`) validation, Controller launch verification, and zero excluded build/secret files.
- Clean source archive `RemoteDesktop-Stage2G1.5-FinalPlatformAlignment.zip` built excluding `bin/`, `obj/`, `artifacts/`, `App_Data/`, `.git/`, `.vs/`, `node_modules/`, keys, and archives.

---

## 3. Verified Workstation Safety (Part 10)
- Zero Windows Services installed or modified (`RemoteDesktopHostService` untouched).
- Zero Scheduled Tasks registered or modified.
- Zero Windows Defender Firewall or Defender changes made.
- Local PostgreSQL 17 instance (port `5432`), existing Backend port `5000`, `session-signing.key`, `%ProgramData%\RemoteDesktop\HostSecrets`, and pre-existing folders were never modified or overwritten.

---

## 4. Not Yet Verified Locally (Pending External Infrastructure & Live Run)
- **External Internet VPS + HTTPS Backend Deployment:** Requires Linux VPS, DNS, Nginx + Let's Encrypt TLS, PostgreSQL 17 migration, and staging `Host\` + `ControllerSetup\` into `App_Data/`.
- **External Public Coturn STUN/TURN Infrastructure:** Requires running `deployment/vps/deploy-relay.sh` on an internet-reachable host with UDP/TCP `3478`, TLS `5349`, and relay UDP ports open.
- **Real Two-Computer International Acceptance Test (Part 11 — 18 Live Tests):** All 18 tests in [Stage2G15_InternationalTwoPcAcceptanceKit.md](Stage2G15_InternationalTwoPcAcceptanceKit.md) remain **`PENDING LIVE EXECUTION`** between Computer A (User's Windows PC) and Computer B (Friend's Windows PC in another country).
- **Commercial OV/EV Authenticode Production Signing:** Blocked locally due to absence of a commercial code-signing certificate; Development pilot binaries are explicitly flagged `isDevelopmentUnsigned=true`.
- **PostgreSQL Live Migration Integration Tests (`[PostgresFact]`):** Deferred to a disposable PostgreSQL test DB (`REMOTEDESKTOP_TEST_PG`) or VPS migration run.
- **WebDashboard TypeScript/Vite Production Build:** Updated in source (`web\RemoteDesktop.WebDashboard\src\*`), not compiled locally because `node`/`npm` are absent on this workstation.

---

## 5. Unimplemented Optional Features (Explicit Scope Boundary)
- Remote clipboard synchronisation: **Not implemented**.
- Remote file transfer: **Not implemented**.
- Remote camera access: **Not implemented**.
- Remote microphone capture: **Blocked by design**.
