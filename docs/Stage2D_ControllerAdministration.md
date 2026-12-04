# Stage 2D — WPF Controller Administration, Invitations & Controller Trust

**Status:** **In Progress** *(Automated unit, Backend integration, ViewModel, and STA WPF UI tests passing; production deployment, physical two-PC operation, and live external Coturn verification pending)*

---

## 1. Navigation & Administration Console Architecture

The WPF application (`src/RemoteDesktop.Controller`) now provides a full administration console built on `ControllerAdminViewModel` (`src/RemoteDesktop.Controller/ViewModels/ControllerAdminViewModel.cs`) and styled with a shared theme resource dictionary (`src/RemoteDesktop.Controller/Styles/AdminTheme.xaml`):

1. **Overview Dashboard:** Displays KPI counts (`Total Devices`, `Online`, `Offline`, `Pending Approval`, `Active Sessions`, `Active Invitations`), backend/TURN validation health, pending-approval device queue, online devices quick-connect list, and active session summary.
2. **Remote Desktop Viewport:** Preserves Stage 2B/2C WebRTC VP8/Opus media streaming, Diagnostics HUD, Start/Stop Control, red STOP CONTROL, Audio On/Off, ICE Restart, `Ctrl+Alt+Pause`, and focus/deactivation release-all safety.
3. **Devices:** Search, status filter (`All`, `Online`, `Offline`, `PendingApproval`, `InSession`, `Revoked`), sorting (`Name`, `Status`, `LastSeen`, `Registered`), full identity/last-seen/grant inspection, and Admin actions (`Approve`, `Reject`, `Rename`, `Toggle Unattended`, `Re-Enrol Token`, `Revoke`). Device revocation preserves database records and audit history while immediately revoking keys and terminating active sessions.
4. **Invitations & Pending Enrolments (Admin-only):** Generates time-limited, single-use, server-hashed enrolment invitations with selectable permission bundle (`StandardRemoteControl`, `ViewAndAudio`, `ViewScreen`), unattended-access setting, auto-approve option, expiry window, `remotedesktop://enrol?...` shareable link (containing zero permanent credentials), clipboard copy with masked status logs (`SafeClipboardHelper`), invitation revocation (`Active` / `Consumed` / `Revoked` / `Expired`), and pending device Approve/Reject queue.
5. **Sessions:** Search and filter (`ActiveOnly` / `All`), inspect Host/Controller identities, granted session permissions, media/candidate path, and terminate active sessions (with destructive confirmation and synchronized WebRTC/control teardown).
6. **Users (Admin-only):** Search/role filter, create user accounts, change roles (`Admin`, `Operator`, `Viewer`), disable/enable accounts (with confirmation and step-up verification), and unlock lockouts.
7. **Permissions:** Explains **Screen Viewing** vs **Keyboard/Mouse Control** vs **System Audio** (while keeping microphone capture blocked), lets Admins apply quick permission bundles (`StandardRemoteControl`, `ViewAndAudio`, `ViewScreen`) or granular flags + `AllowUnattendedAccess`, and exposes a read-only view for non-Admin accounts. Viewer accounts are prevented by both UI role gating (`NavInvitationsButton`, `NavUsersButton`, `NavAuditButton` collapsed) and Backend `[Authorize(Policy = "AdminOnly")]` policies from performing administrative actions.
8. **Audit Log (Admin-only):** Searchable, categorized timeline combining `AuditEventEntity` and `AuthenticationEventEntity` events (`Auth & MFA`, `Devices & Enrolment`, `Invitations`, `Sessions`, `Permissions`, `Remote Control`, `Security & Connectivity`), with mandatory secret redaction (`AuditSecretRedactor`).
9. **Settings & Trust:** Backend connectivity probe, TOTP MFA enrolment/verification/backup recovery code copy, Controller workstation identity fingerprint, step-up reauthentication verification (`StepUpAuthDialog`), and trusted Controller device Approve/Revoke table.

---

## 2. Backend Security & Controller Device Trust Additions

- **`AuditSecretRedactor` (`src/RemoteDesktop.Security/AuditSecretRedactor.cs`):** Scrubs JWTs, Bearer headers, raw `ENR-`/`RENR-`/`PKG-` tokens, `?token=` URI parameters, and password/TURN/signing secret key-value pairs before audit DTO mapping (`EntityMappers.ToDto`) and UI status display, while preserving masked token previews (e.g. `ENR-1234…`).
- **Controller Workstation Trust (`ControllerDevicesController` & `controller_devices` table via migration `20261126170000_Stage2DAdministrationAndControllerTrust`):**
  - Each Controller installation generates a persistent ECDSA P-256 identity keypair (`ControllerConfigStore` using `DeviceIdentityService.CreateDeviceKeyPair()` and DPAPI `LocalMachine` protection).
  - Signing in registers the Controller workstation via `POST /api/controller-devices/register`: the initial Admin workstation auto-trusts so bootstrap administrators are not locked out; additional workstations and non-Admin workstations register as `PendingApproval`.
  - `SessionsController.RequestSession` denies session creation (`403`) if the registered Controller device is `PendingApproval` or `Revoked`.
  - Revoking a Controller workstation (`POST /api/controller-devices/{id}/revoke`) immediately transitions its active sessions to `Revoked`, broadcasts `SessionRevoked` and `ControllerDeviceUpdated`, and rejects future re-registration (`403`).
- **Step-Up Reauthentication (`POST /api/auth/reauthenticate`):** Verifies the caller's current password (and TOTP / unused recovery code when MFA is enabled), logs `StepUpReauthSucceeded` or auth failure audits, and unlocks a 5-minute step-up window in the Controller before destructive revocations or user deactivation.
- **Database Migration Included:** `20261126170000_Stage2DAdministrationAndControllerTrust` adds `enrolment_tokens.GrantedPermissions` (default `15`) and the `controller_devices` table.

---

## 3. Automated Verification Scope (Post-Final-Edit Run)

All tests ran against isolated loopback Kestrel backends / EF InMemory stores using temporary test accounts (`0` mutations to any live database or admin account):

- **Builds (`RemoteDesktop.sln`):** `Debug` and `Release` built with **0 warnings, 0 errors**.
- **Test Matrix (12 targets — 160 passed, 0 failed, 4 skipped):**
  - `RemoteDesktop.Contracts.Tests`: **3 passed, 0 failed, 0 skipped**
  - `RemoteDesktop.Security.Tests`: **38 passed, 0 failed, 0 skipped** (includes `Stage2DAdminSecurityTests.cs`)
  - `RemoteDesktop.Backend.Tests`: **26 passed, 0 failed, 1 skipped** (`RealPostgres_Migrations_PersistenceAcrossRestart_AndRevocation_WorkEndToEnd`) (includes `Stage2DAdministrationBackendTests.cs`)
  - `Stage2DAdministration` (`Stage2DControllerAdminTests.cs`): **2 passed, 0 failed, 0 skipped** (`AdminViewModel_DashboardInvitationsDevicesUsersPermissionsSessionsAuditAndTrust_WorkEndToEnd`, `ControllerWpfMainWindow_AdminNavigationInvitationCopyAndViewerGating_WorkOnStaUiThread`)
  - `Stage2CRemoteControlAudio`: **2 passed, 0 failed, 0 skipped**
  - `Stage2B5Resilience`: **6 passed, 0 failed, 0 skipped**
  - `CoturnIcePaths`: **5 passed, 0 failed, 0 skipped**
  - `CoturnLive`: **0 passed, 0 failed, 1 skipped** (`LiveExternalCoturn_SeparateNetwork_OptInVerification`)
  - `WebRtcMedia`: **5 passed, 0 failed, 0 skipped**
  - `WebRtcSignalling`: **3 passed, 0 failed, 0 skipped**
  - `MultiEndpoint`: **7 passed, 0 failed, 0 skipped**
  - `WindowsSecurityAndHostIntegrationTests`: **63 passed, 0 failed, 2 skipped** (`HostServiceLifecycle_InstallStartRecoveryRestartAndUninstall_VerificationContract`, `ScreenCapture_LiveDesktopCapture_CapturesRealBgraFrame`)

> **Pending Real-World Verification:** Automated UI and integration suites do not replace live PostgreSQL migration rollout checks, physical two-PC desktop/service testing, or live external Coturn relay verification across separate networks.
