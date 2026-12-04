# Release Notes — `1.1.0-universal` (One Universal Host Application, Host-Credit Wallet, Controller Autonomy, Optional Email 2FA & Safe Server Migration)

**Release Version:** `1.1.0-universal`  
**Overall Readiness Status:** **`UNIVERSAL HOST RELEASE READY`** *(All local builds, automated security/regression/master-spec test suites, and Windows packaging checks pass; Node.js web bundle rebuild, external VPS/Coturn deployment, commercial OV/EV Authenticode signing, and live international two-PC acceptance execution remain external steps.)*

## New in `1.1.0-universal`
- **Core Architectural Rule — One Universal Standard Host Application:**
  - Eliminated all per-invitation Host building, compiling, designing, and packaging (`HostProfilesController`, `HostIdentityBuildService`, `BuiltInHostIconCatalog`, `ServerImageToIcoConverter`, `HostIdentityContracts`, `HostBrandingRuntime`, `MainWindow.HostDesigner`, `ColorPickerDialog`, `HostDesignerPage`, and unused WiX template `RemoteDesktop.Host.wxs`).
  - All remote Windows machines install the single standard universal **Leo Connect Host** application (`/download/host`, `LeoConnectHost-Setup.exe`). Administrators and Controllers simply generate revocable connection invitation links and configure expiry, connection limits (`TotalConnections` vs `SimultaneousUsers`), single-use/reusable policy, and permissions server-side.
- **Website, Official Controller Downloads & Activation Keys (Prompt 1):**
  - Public Controller download landing page (`/download/controller`), manifest (`/api/downloads/controller/manifest`), and Windows package endpoint (`/api/downloads/controller/package`) alongside the universal Host installer (`/download/host`), surfaced on `WelcomePage.tsx`.
  - Controller activation keys support initial Host-credit allocation (`InitialHostCredits`), controlled redemption policies, transactional credit issuance, activation timestamps (`ActivatedAt`), `Username`, duplicate-activation prevention, and verified email change synchronization across accounts, owned Hosts, workstations, and tokens.
- **Administrator People & Accounts & Host Separation (Prompt 2):**
  - Streamlined People & Accounts listing to display `Email`, `Username`, `Activated (UTC)`, and `Host Credits` (removing unnecessary `2FA` and `Disabled` columns from the main list).
  - Clicking an account row loads full details (`GET /api/users/{id}/details`): activation metadata, security/status controls, registered Hosts (with manage & connect actions), credit transaction history, and direct Administrator credit issuance (`POST /api/users/{id}/credits`) with automatic email notification.
  - Strict Host separation: Controller-owned Hosts no longer clutter the Administrator's main **Computers** dashboard (`GET /api/overview` / `GET /api/devices?scope=mine`) and are accessed exclusively via **People & Accounts -> Select Controller -> Hosts**.
- **Host-Credit Wallet & Single-Use Redemption Codes (Prompt 3):**
  - Credits deduct **strictly 1 credit per qualifying connected session** (`SessionState.Connected`) with per-session idempotency (`session-connect:{sessionId}`). Failed, rejected, or cancelled connections and invitation creation deduct 0 credits.
  - Zero-balance Controllers cannot generate new Host invitations (`402 PaymentRequired`, `host_credits_exhausted`) without interrupting already active sessions.
  - Administrators can generate single-use `CRD_...` credit redemption codes (with credit count, expiry, revocation, and audit logging); Controllers redeem codes atomically (`POST /api/credits/redeem`) with concurrency/replay protection and an immutable ledger.
- **Computers Dashboard & Genuine Availability Tracking (Prompt 5):**
  - Removed the `Unattended` column from the Ready to Connect listing; displays `Computer Name`, `Availability`, `Last Connected`, `Last Disconnected`, and `Last Seen`.
  - Added durable presence timestamps (`LastConnectedAt`, `LastDisconnectedAt`, `LastSeenAt`, `ReconnectedAt`) and automatic duplicate-free reconnection even after extended offline periods.
- **Controller Autonomy & Host Permissions (Prompt 6):**
  - Removed the Administrator-online approval bottleneck: a Controller's first workstation is auto-trusted, and owning Controllers can approve, reject, suspend, unsuspend, rename, revoke, and configure permissions (`ViewScreen`, `ControlMouse`, `ControlKeyboard`, `ClipboardAccess`, `FileTransfer`, `AudioAccess`) on their own Hosts within the Host-owner `ConsentedPermissions` ceiling.
  - Authorized Controllers see their own Hosts' genuine availability and `ObservedPublicIp`, while private LAN IPs, other Controllers' IPs, proxy headers, TURN internals, and network history remain strictly Administrator-only.
- **Remember Me (DPAPI) & Optional Email 2FA (Prompt 7):**
  - Desktop sign-in includes a **Remember Me** option storing an encrypted refresh token via Windows DPAPI (`ProtectedDataScope.CurrentUser`, never plaintext passwords), cleared automatically on logout or token revocation.
  - Optional **Email 2FA** toggle in My Profile / Security settings enforcing short-lived 6-digit OTP verification codes on login (10-minute expiry, 5 max attempts, 3 max resends with cooldown, and anti-enumeration protection).
- **Administrator Safe Server & Network Migration (Prompt 8):**
  - Added Administrator-only **Server & Network Configuration / Safe Migration** workflow (`/api/server-migration/status|test|stage|commit|rollback`) distributing HMAC-SHA256–signed runtime configuration (`GET /api/config/runtime`) automatically to Controllers and Host Services without reinstallation or data loss, with health-checked cutover and instant rollback. See [ServerMigrationAndRollbackGuide.md](ServerMigrationAndRollbackGuide.md).

---

# Release Notes — `1.0.0-stage2g1.5` (Final Platform Alignment & International Two-PC Pilot Readiness)

**Release Version:** `1.0.0-stage2g1.5`  
**Overall Readiness Status:** **`INTERNATIONAL PILOT READY`** *(All local builds, automated security/regression suites, and packaging checks pass; external VPS/Coturn deployment, commercial OV/EV Authenticode signing, and real two-country two-PC acceptance execution remain pending external execution.)*

## New in Stage 2G.1.5 (`1.0.0-stage2g1.5`)
- **Final Strict Three-Role Platform Hierarchy (`Administrator`, `Controller`, `Host`):**
  - Eliminated all obsolete `Operator`, `Viewer`, and `Technician` roles across Contracts, EF Core migrations/constraints, Security, Backend API, SignalR Hub, WPF Controller UI, Host Agent, WebDashboard, tests, and documentation.
  - Added non-destructive EF Core migration `20261127223500_Stage2G15ThreeRoleSingleAdminAndConsentCeiling` migrating `Admin -> Administrator` and `Operator/Viewer -> Controller` while preserving existing data and credentials.
- **Single-Administrator Enforcement Across All Layers:**
  - Enforced strictly one `Administrator` account via PostgreSQL partial unique index (`IX_users_SingleAdministrator`), table `CHECK` constraints (`CK_users_Role_Valid`, `CK_controller_activation_keys_TargetRole_ControllerOnly`), EF Core `SaveChanges` guard, provisioning logic, service-layer authorisation, API endpoints, and UI.
  - Verified against all 7 escalation attack vectors (public registration, activation keys, direct API, role manipulation, DB-level privilege manipulation, emergency account recovery, and 10-way concurrent registration storm) without locking out the legitimate Administrator.
- **Strict Controller IP Privacy & Audited Administrator Network Diagnostics:**
  - Stripped Host/Controller/proxy/TURN relay IP addresses from all non-Admin Controller API responses (`/api/devices`, `/api/overview`, `/api/network/controller/self`, `/api/network/controller/hosts/{id}`, `/api/config/runtime`), audit summaries (IPv4 + IPv6 redaction), session messages, and the WebRTC diagnostics HUD.
  - Preserved full audited Administrator visibility into distinct `ObservedPublicIp`, `ReportedPrivateIp`, `TurnRelayAddress`, `IntermediaryProxyAddress`, connection mode, and network history.
- **Adaptive International Connectivity (Direct WebRTC + STUN + Coturn TURN Fallback):**
  - Switched default transport mode to adaptive (`Relay:RelayOnly = false`, `iceTransportPolicy = "all"`) offering STUN + ephemeral HMAC-authenticated Coturn TURN (UDP/TCP 3478 + TLS 5349), while preserving dynamic Administrator `RelayOnly = true` override.
  - Removed hardcoded `localhost` defaults from Controller First-Run Wizard, MainWindow, and invitation link construction; added read-only `scripts\Test-ExternalDeploymentReadiness.ps1` and updated `deployment\vps\deploy-relay.sh` & `server.production.example.json`.
- **Host Consent Ceiling, Immediate Supervision Termination & Safe UAC Cancellation:**
  - Bound each enrolled Host to its Host-consented permission ceiling (`ConsentedPermissions`, `ConsentedUnattendedAccess`), blocking silent expansion beyond Host consent (`403`) while immediately terminating active sessions on permission restriction, unattended disable, Host suspension, or Controller suspension.
  - Streamlined friend Host onboarding (default `AutoApprove = true` upon explicit Host consent within Controller quota) and hardened UAC cancellation so temporary bootstrap files are deleted without consuming or failing the invitation (`InstallationStarted -> AwaitingHostConsent`).
  - Added Controller Activation Key mode directly to the WPF First-Run Wizard and added Suspend/Unsuspend Host controls to Controller & WebDashboard UIs.
- **International Two-PC Acceptance Kit:**
  - Added [Stage2G15_InternationalTwoPcAcceptanceKit.md](Stage2G15_InternationalTwoPcAcceptanceKit.md) covering Computer A (Admin + Controller) and Computer B (Friend 4-step remote onboarding) with all 18 numbered live tests tracked honestly as `PENDING LIVE EXECUTION`.

---

# Release Notes — `1.0.0-stage2g1.4` (Two-Link Distribution, Platform Identity, Network Visibility & Production Signing)

**Release Version:** `1.0.0-stage2g1.4`  
**Overall Readiness Status:** **`DEVELOPMENT & PILOT READY (PRODUCTION CODE SIGNING & TWO-PC / REAL-HOST OS VERIFICATION PENDING EXTERNAL REQUIREMENTS)`**

## New in Stage 2G.1.4 (`1.0.0-stage2g1.4`)
- **Accurate Multi-Indicator Windows OS Identity ([Invoke-HostInstallPreflight.ps1](../scripts/Invoke-HostInstallPreflight.ps1)):**
  - Fixed Outstanding Issue A where Windows 11 Build `26300` was misidentified as `"Windows 10 Pro"` due to Microsoft's legacy registry `ProductName` compatibility shim. Resolves `Windows 11` cleanly via build `>= 22000`, `InstallationType`, `ProductType`, Edition, DisplayVersion, and CIM `Win32_OperatingSystem`, preserves raw values, and fails closed on conflicting or missing OS indicators (`ConflictingIndicators` / `Unknown`).
- **Two Separate Official Distributions ([ControllerDistributionController.cs](../src/RemoteDesktop.Backend/Controllers/ControllerDistributionController.cs)):**
  - Public general Controller download landing page (`GET /download/controller`), integrity manifest (`GET /api/downloads/controller/manifest`), and package download (`POST /api/downloads/controller/package`) containing zero Host tokens, `.rdinvite` handoffs, or secrets.
  - Hardened single-use Host invitation link (`/invite/{token}`) remains strictly separate, expiring, revocable, quota-bounded for `Operator`, and blocked for `Viewer`.
- **Controller Activation Keys & Strict Role Boundaries ([ActivationKeysController.cs](../src/RemoteDesktop.Backend/Controllers/ActivationKeysController.cs) & [AuthController.cs](../src/RemoteDesktop.Backend/Controllers/AuthController.cs)):**
  - Administrator-issued `ACT_...` activation keys stored as SHA-256 hashes at rest (`MaxUses` atomic enforcement, expiry, revocation, audit redaction, URL query-parameter rejection) for provisioning `Operator` or `Viewer` accounts ONLY — Administrator activation via key is blocked (`403`).
  - Backend-enforced `MaxHostQuota`, Operator isolation, `AutoApprove=false` boundary for `Operator`, Host `suspend`/`unsuspend`, and visible Administrator identity on the Host Agent active-session banner.
- **Role-Restricted Network Visibility & Audited IP Diagnostics ([NetworkDiagnosticsController.cs](../src/RemoteDesktop.Backend/Controllers/NetworkDiagnosticsController.cs) & [NetworkObservationService.cs](../src/RemoteDesktop.Backend/Services/NetworkObservationService.cs)):**
  - Controllers see only their own workstation and authorised Host's current public/private IP and Direct vs TURN connection mode (zero IP history, zero other Controllers' IPs).
  - Administrators see Hosts + Controllers, distinct `ObservedPublicIp`, `ReportedPrivateIp`, `TurnRelayAddress`, `IntermediaryProxyAddress`, historical IP timeline, retention purge, and searchable Admin UI (`🌐 Network & IPs`) with every Admin query audited.
- **Authenticode Production Signing Pipeline & Outbound Firewall Compatibility ([Invoke-ArtifactSigning.ps1](../scripts/Invoke-ArtifactSigning.ps1) & [Test-FirewallConnectivity.ps1](../scripts/Test-FirewallConnectivity.ps1)):**
  - Explicit `Development` (`isDevelopmentUnsigned=true`) vs fail-closed `Production` signing modes supporting `signtool.exe` and external HSM/EV `-SigningCommand`, RFC3161 timestamping, chain trust, signer subject/thumbprint enforcement, and 12-case `AuthenticodePolicyEvaluator` + `ReleaseUpdateService` rejection matrix.
  - Read-only firewall profile inspection & outbound Backend/TURN reachability diagnostics preserving Windows Defender Firewall default inbound blocking.

## Previous Stage 2G.1.3.1 Baseline Preserved
- Fail-closed preflight readiness, canonical manifest path containment, and tri-state Windows service/task/registry probes.

## Known Limitations
1. Real commercial OV/EV Authenticode production signing is **blocked** locally without an organisation code-signing certificate (pipeline implemented & fixture-tested; shipped binaries remain `Development` unsigned).
2. Real `RemoteDesktopHostService` elevated OS installation was intentionally NOT executed on this everyday developer workstation.
3. Physical two-PC onboarding, cross-NAT WebRTC/TURN session verification, and external hosted Coturn validation remain pending operator two-machine execution.

**Release Version:** `1.0.0-stage2g1.3.1`  
**Overall Readiness Status:** **`READY FOR CONTROLLED REAL-INSTALLATION PILOT (PREFLIGHT HARDENED & VERIFIED; REAL ELEVATED OS RUN DEFERRED TO STAGE C)`**

## New in Stage 2G.1.3.1 (`1.0.0-stage2g1.3.1`)
- **Fail-Closed Preflight Readiness ([Invoke-HostInstallPreflight.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Invoke-HostInstallPreflight.ps1)):**
  - Enforces fail-closed `PreflightReady=False` (exit `2`) when `-PackageDir` is omitted/missing, `host-package-manifest.json` is absent or malformed, schema fields (`product`, `version`, `runtime`, boolean `requireAuthenticodeSignature`, `generatedAtUtc`, `files`) are invalid, core Host executables are omitted, file sizes or SHA-256 digests mismatch, `requireAuthenticodeSignature=true` encounters unsigned or invalid-signature binaries, invitation handoff files are missing/invalid/expired (in default invitation mode; `-PackageOnly` explicitly scopes standalone bundle checks), or `-VerifyOnline` fails.
  - Converts all Windows probes (`sc.exe`, `schtasks.exe`, Uninstall registry, `EventLog\Application` registry, install/secrets directories) to tri-state probes so `UnknownAccessDenied` and `UnknownQueryError` are NEVER treated as confirmed absence and always force `PreflightReady=False`.
  - Refuses writing diagnostic reports unless `-OutputReportPath` is explicitly provided and outside protected RemoteDesktop directories.
- **Canonical Manifest Path Containment ([Invoke-HostInstallPreflight.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Invoke-HostInstallPreflight.ps1) & [HostInvitationHandoff.cs](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/src/RemoteDesktop.Host.Installer/HostInvitationHandoff.cs)):**
  - Eliminated prefix-collision `StartsWith()` checks in both PowerShell preflight and C# `HostPackageVerifier`; enforces canonical trailing-separator root containment, rejects absolute, root-relative, drive-qualified, UNC, alternate data stream (`:`), parent-traversal (`..`), `.`, reparse point/symlink, and duplicate/ambiguous case/separator entries.
- **Automated PowerShell 5.1 & xUnit Security Tests ([Test-HostInstallPreflight.ps1](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/scripts/Test-HostInstallPreflight.ps1) & [Stage2G13HostInstallReadinessTests.cs](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/tests/RemoteDesktop.Windows.IntegrationTests/Stage2G13HostInstallReadinessTests.cs)):**
  - Added 12 Windows PowerShell 5.1 security test suites (wired into xUnit `Stage2G13`) plus C# containment regression coverage.

## Known Limitations
1. Real `RemoteDesktopHostService` installation was intentionally NOT executed on the developer's everyday workstation.
2. Release EXEs remain unsigned locally (`requireAuthenticodeSignature: false`); an EV/OV Authenticode code-signing certificate is required before public distribution.
3. Physical two-PC onboarding, elevated VM SCM service lifecycle verification, and live external Coturn relay across separate NATs remain deferred until external target execution.