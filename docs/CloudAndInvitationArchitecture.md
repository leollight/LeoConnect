# Cloud Distribution, Multi-Device Controller, Invitation & Camera Architecture

This document defines how `RemoteDesktop` extends its existing control-plane, security, and Windows host infrastructure across private cloud distribution, multi-device Controller access, optional VPS/VPN topologies, time-limited client invitations, and transparent, consent-gated remote camera capture.

---

## 1. Existing Infrastructure Audit & Reuse Inventory

| Capability | Existing Implementation in Solution | What Can Be Reused Directly | What Is Still Needed |
| :--- | :--- | :--- | :--- |
| User Accounts, MFA & RBAC | `UsersController`, `AuthController` (PBKDF2-SHA256 210k iterations, TOTP MFA + recovery codes, refresh token rotation + reuse detection, JWT `jti` revocation, lockout, rate limiting) | Account login/refresh/logout, MFA enrolment/verification, `Admin`/`Operator`/`Viewer` policies, `AuthenticationEvents` | Per-device trust/approval records for Controller endpoints (`ControllerDeviceEntity`) before newly installed Controllers can access hosts |
| Host Enrolment & Crypto Identity | `DeviceIdentityService` (ECDSA P-256 + Windows DPAPI `LocalMachine` keys + `HostSecrets` ACLs), `HostEnrolmentClient`, `DevicesController.EnrolDevice` | Hardware-ID duplicate prevention, single-use token consumption, atomic challenge store (`EfDeviceChallengeStore`), `PendingApproval -> Offline -> Online` state machine | Persistent cryptographic identity & backend registration flow for Controller installations (`ControllerDeviceId` is now persisted in `ControllerConfigStore`) |
| Client Invitations & Packages | `EnrolmentTokenEntity` (`SHA-256` hash, expiry, revocation, single-use `UsedAt`), `EnrolmentPackageEntity`, `/api/devices/enrolment-token`, `/api/devices/enrolment-packages/bundle` | Single-use hashed tokens, expiry & revocation logic, server-side ownership binding, bootstrap JSON removal on client | Dedicated anonymous public invitation landing/download resolution endpoint (`/api/invitations/{opaqueCode}`), Controller UI tab for generating/copying/revoking 24h invitation links |
| Device Approval, Rejection & Revocation | `DevicesController.ApproveDevice`, `DevicesController.RejectPendingDevice` (`POST /api/devices/{id}/reject`), `DevicesController.RevokeDevice` (`POST /api/devices/{id}/revoke`) | Immediate active key/JWT/SignalR termination and preserved `AuditEvents` history across approve, reject, and revoke | Controller WPF UI workflow panels surfacing `PendingApproval` devices and one-click Approve/Reject/Revoke controls |
| Sessions, Signalling & Relay Policy | `SessionsController`, `SignallingHub` (`SignallingConnectionTracker`), `SessionClient`, `HostWorker`, `TurnRelayConfiguration` (`RelayOnly`) | Real-time SignalR `DeviceUpdated`, `SessionUpdated`, `SessionAuthorised`, `SessionRevoked`, `DeviceRevoked`, and relay-only candidate enforcement | Live WebRTC media transport over Coturn (`Stage 2B`), input/audio (`Stage 2C`), and release metadata endpoints |
| Installer & Self-Contained Packaging | `Build-HostPackage.ps1`, `Build-ControllerPackage.ps1`, `HostInstallationEngine` (staged SHA-256 + HMAC/DPAPI backup promotion and rollback, UAC `asInvoker` policy, SCM DACLs) | Self-contained `win-x64` packages (no .NET SDK or Visual Studio required on target PCs) and transactional upgrade rollback | Authenticode code signing (`Stage 2F`), Controller MSI/setup wrapper (`installer/wix/`), and private cloud release manifest integration |

---

## 2. Private Cloud Distribution Architecture

### Separation of Control Plane and Artifact Storage
- **Control Plane (`RemoteDesktop.Backend` + PostgreSQL):** Stores release metadata only (`ReleaseManifest` records: version, channel `Stable` / `Beta`, target component `Controller` / `Host`, platform `win-x64`, `SHA-256` digest, Authenticode certificate thumbprint, detached manifest signature, minimum compatible protocol version, published timestamp, `IsApproved` / `IsDeprecated`).
- **Artifact Storage Layer (Private S3-compatible / Azure Blob / Private HTTPS Object Store):** Hosts immutable, versioned, Authenticode-signed installer packages (`RemoteDesktop-Controller-<ver>-win-x64.exe`/`.msi` and `RemoteDesktop-Host-<ver>-win-x64.exe`). The database and backend never store or serve raw binaries inline, and downloads never contain signing keys, admin credentials, JWTs, or permanent device keys.
- **Resolution & Secure Download Flow:**
  1. Authenticated Controllers or validated public invitations call `GET /api/releases/latest?component=Host|Controller&channel=Stable`.
  2. The backend returns the latest approved `ReleaseManifestDto` plus a **short-lived, read-only pre-signed download URL** (e.g. 5–10 minute TTL) scoped exclusively to that immutable versioned object key.
  3. Installing clients and self-updaters verify: (a) TLS transport certificate, (b) `SHA-256` hash against the manifest, and (c) Windows Authenticode publisher signature before execution.
- **Updates & Rollback:**
  - Host upgrades reuse `HostInstallationEngine`'s existing staging, SHA-256 + DPAPI/HMAC-authenticated backup manifest, and automatic rollback if `RemoteDesktopHostService` fails health verification.
  - Zero end-user prerequisites: self-contained `.NET 10` (`--self-contained true -r win-x64`) binaries require neither Visual Studio nor `.NET SDK` installation.

---

## 3. Multi-Device Controller Architecture

To allow one administrator/operator to use a primary desktop, a travelling laptop, or replacement PCs seamlessly without binding the account to a single machine:

1. **Per-PC Controller Identity:** `ControllerConfigStore` now assigns and persists a unique `ControllerDeviceId` (alongside `ControllerDeviceName`) in isolated `%LocalAppData%\RemoteDesktop\controller-config.json`.
2. **Stage 2D Backend `ControllerDeviceEntity` Registration & Trust Gate:**
   - Upon signing into an account from a new Controller installation (`POST /api/auth/login` + MFA when enabled), the Controller submits its `ControllerDeviceId`, friendly machine name, OS version, and app version (optionally backed by an asymmetric DPAPI user-scoped ECDSA key).
   - Previously unseen Controller devices enter `PendingAuthorisation` (`IsTrusted = false`) and **do not** gain immediate session initiation access to existing remote Hosts until authorised via an existing trusted Admin session, email/MFA step-up verification, or explicit admin approval (`POST /api/controllers/{id}/approve`).
   - Administrators can view active Controller devices, force sign-out via refresh-token + JWT `jti` revocation, and revoke lost/stolen laptops (`POST /api/controllers/{id}/revoke`) without deleting audit trails.

---

## 4. Optional VPS / VPN Compatibility

As documented in [VpsDeployment.md](VpsDeployment.md), VPS and VPN topologies remain completely optional:

- **Zero Hardcoded IPs:** Both `RemoteDesktop.Controller` (`ControllerConfigStore`) and `RemoteDesktop.Host.Service` (`PortableDeviceConfigStore`) resolve the configured backend HTTPS URL dynamically and retrieve live SignalR/TURN endpoints via `GET /api/config/runtime` ([ConfigController.cs](file:///C:/Users/deenl/.gemini/antigravity/scratch/RemoteDesktop/src/RemoteDesktop.Backend/Controllers/ConfigController.cs#L37-L62)).
- **Optional Direct/VPS/VPN Topologies:** Works identically over direct residential/office internet (with HTTPS reverse-proxied backend + Coturn TURN relay), site-to-site or client VPNs (WireGuard/OpenVPN/Tailscale), or cloud VPS reverse proxies (`ForwardedHeadersOptions` + trusted `KnownProxies`/`KnownNetworks`).
- **Dynamic IP & NAT Resilience:** Device and Controller authentication use bearer JWTs, refresh token rotation (`SessionClient.RefreshSessionAsync`), and SignalR `.WithAutomaticReconnect()`, paired with `HostWorker`'s exponential retry backoff so IP address changes and temporary tunnel drops recover without re-enrolment.
- **Connection & TLS Diagnostics:** `SessionClient.CheckBackendConnectivityAsync` probes `/api/health` and reports structured diagnostics (`Healthy`, `InvalidUrl`, `DnsResolutionFailed`, `TlsCertificateError`, `ConnectionRefusedOrFirewallBlocked`, `BackendUnavailable`, `Timeout`) plus non-loopback plaintext HTTP TLS warnings (`RequiresTlsWarning`).

---

## 5. Client Invitation & Installation Workflow Integration

1. **Generation (`Stage 2A.4` API ready via `SessionClient.CreateClientInvitationTokenAsync`):** Controller requests a 24-hour (`1440`-minute) single-use invitation (`AutoApprove = false` by default). Backend stores only `SHA-256(token)` and emits an audit event (`EnrolmentTokenIssued`).
2. **Shareable Link (`Stage 2D`):** Controller copies an opaque invitation URL (`https://<backend>/invite/<opaque-token>`) containing **no** admin passwords, JWTs, or private keys.
3. **Server-Side Validation & Download:** Client opens the link; backend validates non-expired/unused/unrevoked state without consuming the enrolment token yet and issues a short-lived pre-signed download link for the latest approved signed `Host` installer plus a minimal bootstrap descriptor (`BackendBaseUrl`, opaque token, expiry).
4. **Installation & Enrolment:** Client installs `RemoteDesktop.Host.Service` (`HostInstallationEngine`) and runs `HostEnrolmentClient` (`POST /api/devices/enrol`), generating a machine-local DPAPI-protected ECDSA P-256 key pair and consuming the single-use token atomically (replay attempts return `403`, audit `EnrolmentTokenRevoked`/`DeviceEnrolled` recorded).
5. **Approval / Rejection (`DevicesController.ApproveDevice` / `RejectPendingDevice`):** Because `AutoApprove = false`, the newly enrolled Host remains `PendingApproval` (`Status = PendingApproval`) until the Controller reviews it and calls `ApproveDeviceAsync` or `RejectPendingDevice` (`DeviceRejected` audit preserved). Lost or unused links can be cancelled immediately via `RevokeEnrolmentTokenAsync`; compromised or retired devices are terminated via `RevokeDeviceAsync` (`DeviceRevoked` audit preserved indefinitely).

---

## 6. Transparent, Consent-Gated Remote Camera & Media Capture Architecture (`Stage 2E`)

In strict alignment with the project security model and [Roadmap.md](Roadmap.md), remote camera access is **never silent or hidden**:

- **Explicit Separate Permission (`DevicePermission.CameraAccess`):** Desktop viewing (`ViewScreen`) **must not** implicitly grant webcam/camera access; camera capture requires explicit `DevicePermission.CameraAccess` alongside explicit user/policy consent (`IsRevoked == false`, `IsApproved == true`).
- **Mandatory Visible Local Indicators & Local Control:** Whenever remote camera capture or recording is active on a Host, `RemoteDesktop.Host.Agent` displays an unmistakable, persistent on-screen **Camera Active / Recording** banner with the requesting Controller identity (complementing Windows hardware camera LEDs and OS privacy indicators) plus an immediate one-click **Stop & Revoke** local control that signals `HostWorker` -> Backend `SessionRevoked` and tears down capture cleanly.
- **Auditing & Streaming Policy:** Every camera start, stop, recording toggle, and local user revocation writes immutable `AuditEventEntity` records (`CameraCaptureStarted`, `CameraCaptureStopped`, `CameraRecordingSavedToController`). Frames/encoded media stream via bounded memory channels (`Channel` / WebRTC media track over TURN) straight to the authorised Controller PC, where the user selects the save destination (`%USERPROFILE%\Videos\RemoteDesktop` or user-picked folder), with **zero permanent camera media written to the Host disk by default**.

---

## 7. Revised Phased Implementation Roadmap

1. **Stage 2A.4 (Immediate Priority — In Progress):**
   - *Milestone 1 (Completed):* Single-PC multi-endpoint loopback Kestrel + WebSocket/SignalR + NamedPipe IPC integration suite (`HostWorker`, `SessionClient`, `IsolatedKestrelBackend`).
   - *Milestone 2 (Implemented Now):* Backend pending-device `reject` endpoint, persistent `ControllerDeviceId`, `SessionClient` refresh token renewal, network/TLS diagnostics, invitation/approval/rejection integration tests, and architecture alignment.
   - *Milestone 3 (Pending Hardware/Media):* Two-PC LAN and isolated Hyper-V VM SCM/service/reboot verification (`Build-HostPackage.ps1` + `Verify-WindowsHostInstall.ps1`).
2. **Stage 2B — WebRTC Video & Coturn TURN Traversal:** H.264/HEVC encoding, adaptive bitrate, and live TURN-relayed WebRTC media streams across NAT/VPN/VPS networks.
3. **Stage 2C — Remote Input & Audio:** Explicit `ControlMouse`/`ControlKeyboard`/`AudioAccess`-gated `SendInput` and WASAPI audio streaming.
4. **Stage 2D — Multi-Device Controller Trust, Invitation Portal & Release Manifests:** `ControllerDeviceEntity` trust/approval workflow, Controller WPF admin tabs (Invitations, Pending Approvals, Devices, Audit, Network Diagnostics), anonymous `/invite/{code}` landing & download page, and signed release manifest metadata endpoints.
5. **Stage 2E — Transparent Consent-Gated Remote Camera:** Dedicated `DevicePermission.CameraAccess`, MediaFoundation camera provider, bounded memory streaming to Controller-selected local destination, mandatory visible Host Agent recording/camera indicators, local Stop & Revoke button, and audit events.
6. **Stage 2F — Cloud Artifact Storage & Production Hardening:** Private S3/Blob pre-signed installer distribution, Authenticode signing pipeline, automated Controller/Host MSI installers (`installer/wix/`), and self-update/rollback integration.
