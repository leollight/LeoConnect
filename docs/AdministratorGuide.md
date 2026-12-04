# Administrator Operations & Governance Guide (`1.0.0-stage2g1.5`)

## 1. Final Three-Role Platform Hierarchy
RemoteDesktop enforces exactly three application roles across the database, backend API, SignalR hub, WPF Controller, Host Agent, and WebDashboard:

1. **`Administrator`** — **Strictly one account platform-wide**, provisioned once during initial setup (`POST /api/auth/setup`). Cannot be duplicated via public registration, activation keys, API calls, role edits, DB inserts/updates, or emergency recovery.
2. **`Controller`** — Registered users created directly by the Administrator or activated using an Administrator-issued **Controller Activation Key** (`ACT_...`). Controllers can invite Hosts within their assigned quota, connect to their authorised Hosts, and view connection status/quality (without seeing any Host/Controller/TURN IP addresses).
3. **`Host`** — Enrolled remote Windows machines authenticating via ECDSA P-256 device keys.

*(Obsolete roles `Operator`, `Viewer`, and `Technician` have been completely removed and are rejected server-side.)*

## 2. Provisioning Controllers
- **Direct Creation:** In Controller -> **People & Accounts -> Add Controller Account**, create a `Controller` account.
- **Activation Key Flow:**
  1. Share the general Controller download link (`https://<your-domain>/download/controller`).
  2. Under **People & Accounts -> Controller Activation Keys**, issue a short-lived, usage-bounded activation key (strictly scoped to `Controller`).
  3. The recipient launches `RemoteDesktop.Controller.exe`, selects **Activate Controller with Activation Key** in the First-Run Wizard, enters their key/email/password, and signs in.
  4. Approve their workstation under **Settings & Trust -> Controller Trust -> Approve**.

## 3. Supervision, Permissions & Host Consent Ceiling
- **Host Consent Ceiling:** When a Host consents to an invitation, its consented permissions (`ConsentedPermissions`) and unattended consent (`ConsentedUnattendedAccess`) are recorded permanently on the Host device.
- **Restriction (Always Allowed, Immediate Effect):** The Administrator can narrow permissions or disable unattended access at any time; any active session affected by the restriction is **immediately terminated**.
- **Expansion Beyond Consent (Blocked — `403 Forbidden`):** Neither the Administrator nor any Controller can silently grant capabilities (such as mouse/keyboard, audio, or unattended access) that the Host never consented to. Expanding permissions requires a fresh Host invitation and explicit Host consent.
- **Emergency Actions:**
  - **Disconnect Session:** Immediately terminates any active session (`Sessions -> Disconnect Session`).
  - **Suspend / Unsuspend Controller:** Immediately revokes refresh tokens and terminates all active sessions owned by that Controller (`People & Accounts -> Suspend / Restore`).
  - **Suspend / Unsuspend / Revoke Host:** Immediately terminates active sessions and disconnects the Host (`All Computers -> Suspend Host / Remove Access`).

## 4. Network Diagnostics & IP Visibility (Administrator Only)
- Only the **Administrator** can access **Network & IPs** (`/api/network/admin/devices`, `/api/network/admin/history`, `/api/network/admin/retention/purge`).
- Distinct fields are preserved without overwriting: `ObservedPublicIp`, `ReportedPrivateIp`, `TurnRelayAddress`, `IntermediaryProxyAddress`, and `ConnectionMode` (`DirectWebRtc` vs `TurnRelay`).
- Every Administrator network/history inspection is recorded in the platform audit log.
- Non-Admin Controllers NEVER receive Host, Controller, proxy, or TURN relay IP addresses in API responses, audit summaries, or the WebRTC HUD.

## 5. Non-Destructive Database Upgrade from Stage 2G.1.4
Apply the EF Core migration `20261127223500_Stage2G15ThreeRoleSingleAdminAndConsentCeiling`:
- Migrates existing `Admin` -> `Administrator`, `Operator`/`Viewer` -> `Controller`.
- Preserves the existing legitimate Administrator account and all enrolled Hosts/keys/sessions/audit logs.
- Adds PostgreSQL partial unique index `IX_users_SingleAdministrator` and role `CHECK` constraints enforcing the single-Administrator and three-role invariants at the database layer.
