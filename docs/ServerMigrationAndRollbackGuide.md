# Leo Connect — Server & Network Migration and Rollback Guide

**Applies to:** Leo Connect `1.1.0-universal` and later  
**Audience:** Platform Administrators

This guide explains how to migrate your Leo Connect backend server, domain name, IP address, or STUN/TURN relay infrastructure to a new server **without reinstalling the universal Host application on remote computers, without reinstalling Controller desktop apps, and without losing accounts, Host registrations, Host-credit balances, or audit history.**

---

## 1. How Safe Server Migration Works

Leo Connect implements an Administrator-controlled, HMAC-SHA256–signed runtime configuration distribution system (`/api/server-migration/*` + `/api/config/runtime`):

1. **Current Server Stays Live:** Staging a replacement endpoint never interrupts active sessions or disconnects existing Hosts/Controllers.
2. **Pre-Cutover Verification:** The Administrator tests the replacement server endpoint (`/api/health`) directly from the **Server & Network Configuration** panel before committing.
3. **Database & Key Continuity:** Both the existing and replacement servers share (or migrate cleanly from) the same PostgreSQL database and `session-signing.key` (or `Security:SessionSigningKeyBase64`), ensuring:
   - Existing Host device certificates, fingerprints, and permanent unattended registrations remain valid.
   - Existing Controller accounts, activation history, Host-credit balances, and immutable credit ledger entries remain intact.
   - Signed configuration updates issued by the backend can be cryptographically verified by both Controllers and Hosts.
4. **Automatic Signed Distribution:**
   - Once the Administrator commits cutover, the backend increments `ConfigVersion`, persists the active endpoint and `PreviousBackendBaseUrl`, and publishes a signed `SignedServerConfigDto` payload at `GET /api/config/runtime` (with an HMAC-SHA256 signature over `ConfigVersion`, `ActiveBackendBaseUrl`, `PreviousBackendBaseUrl`, `TurnHost`, `TurnPort`, `TurnTransport`, `StunUrls`, `RelayOnly`, and `IssuedAtUtc`).
   - **Host Service (`LeoConnect.Host.Service`)** periodically polls `/api/config/runtime`. When it detects a newer `ConfigVersion` with a new `ActiveBackendBaseUrl`, it verifies the replacement endpoint's `/api/health` FIRST before persisting the new URL (`PreviousBackendBaseUrl` is saved for automatic fallback) and reconnecting seamlessly.
   - **Controller Desktop App (`LeoConnect.Controller`)** fetches the signed runtime config during refresh/sync, validates the HTTPS/endpoint URL, persists the updated `BackendBaseUrl` in local config, and reconnects without requiring reinstallation.
5. **Reversible Rollback:** At any time, the Administrator can trigger **Rollback to Previous Server**, which increments `ConfigVersion` again, restores `PreviousBackendBaseUrl` as the active endpoint, marks the migration status as `RolledBack`, records an immutable audit event, and broadcasts the signed rollback configuration to connected Controllers and Hosts.

---

## 2. Step-by-Step Migration Procedure

### Step 1: Prepare the Replacement Server (Old Server Remains Active)
1. Provision the replacement server with .NET 10, Nginx/reverse proxy with valid TLS/HTTPS certificate (e.g., `https://rdp-new.your-domain.example`), and optional Coturn STUN/TURN relay.
2. Copy the existing `session-signing.key` (or `Security:SessionSigningKeyBase64`) securely to the replacement server so device JWTs and signed runtime configs remain mutually trusted.
3. Replicate or restore your PostgreSQL database snapshot to the replacement server (see `scripts/Backup-Postgres.ps1` and `scripts/Restore-Postgres.ps1`), keeping the existing server online during verification.
4. Start the replacement backend and confirm `https://rdp-new.your-domain.example/api/health` returns HTTP `200 OK` with `"ready": true`.

### Step 2: Test the Replacement Endpoint from the Administrator Console
1. Sign in to the Leo Connect Administrator desktop app (or call the Admin API).
2. Navigate to **Settings -> Server & Network Configuration / Safe Migration (Administrator Only)**.
3. Review the currently active endpoint, `ConfigVersion`, and `MigrationStatus`.
4. Enter the replacement HTTPS server URL (e.g., `https://rdp-new.your-domain.example`) and a clear **Migration Reason**.
5. Click **1. Test Replacement Server** (`POST /api/server-migration/test`).
   - The backend validates the URL syntax and HTTPS scheme, probes `{target}/api/health`, measures latency, and reports whether the replacement server is healthy and reachable.
   - Do **not** proceed to cutover if the test reports unhealthy or unreachable.

### Step 3: Stage the Replacement Configuration
1. Click **2. Stage Migration** (`POST /api/server-migration/stage`).
2. Confirm `MigrationStatus` changes to `Staged` while `CurrentBackendBaseUrl` remains your existing server.
3. Verify your final PostgreSQL cutover / read-write switchover so both servers are synchronized before redirecting clients.

### Step 4: Activate Signed Cutover
1. Click **3. Activate Signed Cutover** (`POST /api/server-migration/commit`) and confirm the prompt.
2. The backend:
   - Increments `ConfigVersion`.
   - Saves the previous URL into `PreviousBackendBaseUrl`.
   - Promotes `StagedBackendBaseUrl` to `ActiveBackendBaseUrl` and sets `MigrationStatus = Active`.
   - Emits an HMAC-SHA256–signed `SignedServerConfigDto` via `GET /api/config/runtime`.
   - Logs a `ServerMigrationCommitted` audit event recording the Administrator email, old URL, new URL, reason, and `ConfigVersion`.
3. Keep the old server online for a transition window (recommended: 24–72 hours, or until all offline Hosts have woken up and pulled the signed update). Even Hosts that were offline for days or weeks will automatically receive the signed update if the old server stays up or if DNS points to the new server.

### Step 5: Verify Client & Host Reconnection
1. Open **Computers** in the Administrator Console and **People & Accounts -> Select Controller -> Registered Hosts**.
2. Confirm online Hosts reconnect automatically with updated `LastSeenAt` / `ReconnectedAt` timestamps and **no duplicate Host entries**.
3. Run a test remote control session through the replacement server to verify video, input, clipboard/file transfer, and STUN/TURN relay behavior.

---

## 3. Rollback Procedure

If any issue occurs on the replacement server:

1. In the Administrator Console, open **Settings -> Server & Network Configuration / Safe Migration**.
2. Enter a clear **Rollback Reason** (e.g., `"High TURN latency on new region — reverting"`).
3. Click **Rollback to Previous Server** (`POST /api/server-migration/rollback`) and confirm.
4. The backend:
   - Restores `PreviousBackendBaseUrl` as the active endpoint.
   - Increments `ConfigVersion` so every Controller and Host recognizes the rollback as a newer signed configuration.
   - Sets `MigrationStatus = RolledBack` and writes a `ServerMigrationRolledBack` audit event.
5. **Automatic Host Fail-Safe:** Even if the replacement server itself becomes unreachable before a manual rollback, each Host Service retains `PreviousBackendBaseUrl` in its encrypted local device config (`device-config.json`) and verifies `/api/health` before adopting any new URL.

---

## 4. API Reference (Administrator-Only Endpoints)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| `GET` | `/api/server-migration/status` | Inspect current active URL, previous URL, staged URL, `ConfigVersion`, `MigrationStatus`, and latest signed config metadata. |
| `POST` | `/api/server-migration/test` | Validate and probe a replacement backend URL (`/api/health`) and measure latency without modifying active state. |
| `POST` | `/api/server-migration/stage` | Stage a validated replacement URL and optional STUN/TURN overrides while keeping the current server active. |
| `POST` | `/api/server-migration/commit` | Commit staged cutover, increment `ConfigVersion`, sign the runtime config with HMAC-SHA256, and record audit trail. |
| `POST` | `/api/server-migration/rollback` | Revert to `PreviousBackendBaseUrl`, increment `ConfigVersion`, issue signed rollback config, and record audit trail. |
| `GET` | `/api/config/runtime` | Public/authenticated endpoint consumed by Controllers and Hosts to fetch the latest HMAC-SHA256–signed runtime configuration (`SignedServerConfigDto`). |

---

## 5. Security Guarantees

- **Strict Role Enforcement:** All `/api/server-migration/*` endpoints require the `Administrator` role (`403 Forbidden` for Controllers and unauthenticated callers).
- **Tamper Detection:** Every `SignedServerConfigDto` includes an HMAC-SHA256 signature computed using the backend signing secret (`VerifySignedConfig` rejects any modified URL, port, version, or timestamp).
- **Zero Plaintext Secrets:** TURN secrets and signing keys are never exposed in unsigned public payloads or logs.
- **Full Audit Trail:** Every test, stage, commit, and rollback is permanently recorded in the Audit Log.
