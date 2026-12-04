# Stage 2G.1.5 — Isolated Oracle Cloud ARM64 Two-PC Test Runbook

> **IMPORTANT — NO DEPLOYMENT PERFORMED OR AUTHORIZED:**
> All files in this directory were prepared and statically reviewed **locally only**. Nothing has been deployed to Oracle Cloud, no VPS connection was opened during remediation, no firewall rule, database, certificate, or service has been modified, and **separate explicit operator approval is required before any remote execution**.

---

## 1. Planned Test-Only Resource Names & Paths

| Resource | Planned Test-Only Value |
| :--- | :--- |
| Public IPv4 (OCI 1:1 NAT) | `132.145.31.227` |
| Private VNIC IPv4 | `10.0.0.234` (`enp0s6`) |
| Backend systemd unit | `remotedesktop-stage2g15-test.service` (`Type=simple`) |
| Dedicated Linux account / group | `remotedesktop-stage2g15-test` (never reuses production `remotedesktop`) |
| Backend listener | `http://127.0.0.1:55180` (loopback-only; never exposed publicly) |
| Deployment directory | `/opt/remotedesktop/stage2g15-test` (read-only `root:remotedesktop-stage2g15-test` `0750`/`0640`) |
| Runtime writable state dir | `/var/lib/remotedesktop-stage2g15-test` (`StateDirectory`, `0750`) |
| Environment file | `/etc/remotedesktop/stage2g15-test.env` (`root:root` `0600`) |
| Provenance & backup store | `/var/lib/remotedesktop-stage2g15-test-meta/` (`root:root` `0700`) |
| Test PostgreSQL database | `remotedesktop_stage2g15_test` (on loopback `127.0.0.1:5432`) |
| Test PostgreSQL role | `remotedesktop_stage2g15_app` (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`) |
| Isolated Coturn unit | `coturn-stage2g15-test.service` |
| Isolated Coturn config | `/etc/coturn/turnserver-stage2g15-test.conf` (`root:turnserver` `0640`) |
| Isolated Coturn cert store | `/etc/coturn/stage2g15-test-certs/current/{fullchain,privkey}.pem` (atomic symlink revision) |
| Nginx test vhost | `/etc/nginx/sites-available/remotedesktop-stage2g15-test` -> `sites-enabled/remotedesktop-stage2g15-test` |
| HTTP-01 challenge webroot | `/var/www/acme-challenge-stage2g15` |
| Certbot renewal deploy hook | `/etc/letsencrypt/renewal-hooks/deploy/stage2g15-test-tls-sync.sh` (`root:root` `0750`) |
| Firewall rule tag | `iptables` `INPUT` rules tagged `stage2g15-test:*` (inserted above `REJECT`; **NO UFW**) |

---

## 2. Production & Host Resources That Must Remain Untouched

Every script enforces explicit refusal guards and must never modify:

- PostgreSQL database `remotedesktop_prod`, role `remotedesktop_app`, `postgresql.conf`, or `pg_hba.conf`.
- Shared `/etc/remotedesktop` directory ownership/permissions (if already present) and `/etc/remotedesktop/server.env`.
- `/opt/remotedesktop/backend`, `remotedesktop-backend.service`, Linux user `remotedesktop`, and port `5000`.
- Stock `/etc/turnserver.conf`, stock `coturn.service`, and shared `/etc/coturn/certs`.
- `/etc/nginx/sites-enabled/default`, unrelated Nginx sites, and the running `nginx` service lifecycle during rollback.
- Existing OCI `iptables` `OUTPUT -> InstanceServices` chain (`169.254.0.0/16`), SSH `22/tcp` rule, and all unrelated firewall rules.
- Development laptop PostgreSQL (`5432`), local backend (`5000`), and `RemoteDesktopHostService`.

---

## 3. Preflight Requirements & Operator Review Checklist

Before approving any future remote deployment:

1. **OCI VCN Security List / NSG (Oracle Cloud Console):** Allow inbound ONLY `80/tcp`, `443/tcp`, `3478/udp+tcp`, `5349/tcp+udp`, `49152–65535/udp`, and restricted `22/tcp`. Keep `5432/tcp`, `5000/tcp`, `55180/tcp`, and `111/tcp+udp` strictly closed.
2. **PostgreSQL Isolation Prerequisite:** `provision-test-db.sh` verifies read-only that `remotedesktop_prod` does **not** grant `CONNECT` to `PUBLIC`. If `PUBLIC` has `CONNECT` on `remotedesktop_prod`, provisioning **stops safely** without changing production ACLs — a separately approved production change would be required first.
3. **Coexistence Stop Conditions:** Deployment **stops before mutating** if:
   - `ufw` is active or OCI's `InstanceServices` chain / SSH `22/tcp` rule is missing.
   - Any existing Nginx site already binds `server_name 132.145.31.227` or listens on port `443`.
   - Stock `coturn.service` is active/enabled, or an unrelated process binds ports `3478`, `5349`, or `55180`.
   - `remotedesktop_stage2g15_test`, `remotedesktop_stage2g15_app`, or `/etc/remotedesktop/stage2g15-test.env` already exists without a matching Stage 2G.1.5 provenance record in `/var/lib/remotedesktop-stage2g15-test-meta/provenance.json`.
   - Outdated Ubuntu `apt` `certbot` (`2.9.0`) is installed.

---

## 4. What Each Script Changes and How It Fails

| Script | Default Mode | What `--apply` / Action Changes | Failure Behavior |
| :--- | :--- | :--- | :--- |
| `configure-oci-iptables-stage2g15-test.sh` | `--dry-run` | Creates fresh timestamped live + `rules.v4` backups (`0600`), inserts 7 tagged `stage2g15-test:*` rules above `INPUT REJECT`, persists via `netfilter-persistent save`. | Rule insertions are sequential (not atomic). Any insert or persistence error prints exact inserted rules, notes live-vs-persisted drift, and provides `--rollback` recovery instructions. |
| `provision-test-db.sh` | `--dry-run` | Creates dedicated user `remotedesktop-stage2g15-test`, creates `remotedesktop_stage2g15_app` + `remotedesktop_stage2g15_test`, revokes `PUBLIC` on test DB, writes `REMOTEDESKTOP_DB` to `stage2g15-test.env` (`root:root 0600`), records OID provenance, runs positive & negative isolation checks. | Stops before mutation on any `remotedesktop_prod` `PUBLIC` ACL issue or ambiguous existing role/DB. Shreds temp SQL on trap; never echoes passwords. Supports `--verify-only` read-only checks. |
| `certbot-stage2g15-deploy-hook.sh` | Invoked by Certbot (`--dry-run` / `--test-mode` available) | Validates cert expiry, IP SAN (`132.145.31.227`), and cert/key pubkey match (ECDSA & RSA), copies dereferenced PEMs into `rev-<stamp>/` (`root:turnserver 0640`), flips `current` symlink atomically (`mv -Tf`), runs `nginx -t && systemctl reload nginx`, restarts `coturn-stage2g15-test.service`. | Fails closed (non-zero) if cert/key mismatch, IP SAN missing, `turnserver` user absent, `nginx -t` fails, or `coturn-stage2g15-test.service` fails to restart. Staging dir cleaned on failure; previous `current` target stays intact. |
| `deploy-stage2g15-test.sh` | `--dry-run` | Runs 10 tracked stages (`stage-1-packages` .. `stage-10-verify`). Publishes Backend & verifies `win-x64` Host/ControllerSetup SHA-256 manifests inside a sibling temp dir BEFORE switching `/opt/remotedesktop/stage2g15-test`. | Writes progress to `deploy-state.json`. On any error, `ERR` trap stops at the failing stage, preserves all backups & state, does **not** run a broad automatic rollback, and prints exact manual recovery steps without disclosing secrets. |
| `rollback-stage2g15-test.sh` | `--dry-run` (`--confirm-rollback` required) | Removes ONLY proven `stage2g15-test` units, test Nginx vhost (validates `nginx -t` before & after, never stops Nginx), isolated Coturn files, hook, shredded test env file, app/state dirs, tagged iptables rules, and provenance-verified test DB/role. | Refuses to drop DB or role if `provenance.json` is absent or OID/owner mismatches. Rejects unexpected symlinks or path traversal. Leaves shared services, OS packages, backups, and `remotedesktop_prod` intact. |

---

## 5. Backups & Restoration Limits

- All pre-change backups are written with `root:root` `0600` under `/var/lib/remotedesktop-stage2g15-test-meta/backups/`.
- `configure-oci-iptables-stage2g15-test.sh` writes a fresh timestamped `iptables-live-*.v4` and `rules.v4-*.bak` on every mutating run and never silently reuses an old backup.
- `deploy-stage2g15-test.sh` preserves any prior `/opt/remotedesktop/stage2g15-test` as `/opt/remotedesktop/.stage2g15-test-prev.<UTC_STAMP>` during directory switch.
- **Restoration limits:** Rollback intentionally does **not** blindly run `iptables-restore` or restore shared configs, because unrelated rules or production sites could have changed since backup time. Operators should inspect timestamped backups manually if selective restoration is ever needed.

---

## 6. Certificate Issuance, Renewal & Runtime Assumptions

- **Certbot version:** Ubuntu 24.04 `apt` `certbot` is `2.9.0-1` (unsupported). Domain-free IPv4 certificates require **Snap Certbot `>= 5.4.0`** with `--preferred-profile shortlived --webroot --ip-address 132.145.31.227 --cert-name 132.145.31.227`.
- **Short-lived renewal (~160 hours / ~6 days):** Port `80/tcp` must remain reachable so `/.well-known/acme-challenge/` succeeds automatically ~every 3 days via `snap.certbot.renew.timer`.
- **Coturn syntax & TURNS IP SAN:** `turnserver-stage2g15-test.conf.template` targets Ubuntu 24.04 ARM64 `coturn 4.6.1-1build4` (observed via `apt-cache policy` in Phase 1). Neither Coturn runtime startup nor SIPSorcery `turns:132.145.31.227:5349` IP-SAN TLS handshakes have been live-tested yet; both must be explicitly verified after an approved deployment.
- **Nginx logging vs query strings:** `proxy_pass http://127.0.0.1:55180;` (no trailing slash) preserves query strings upstream (required for SignalR `?id=...&access_token=...` and admin search filters), while `log_format remotedesktop_stage2g15_safe` logs `$uri` (omitting query strings) and `/hubs/signalling` + `/invite/` disable access logging completely. Backend env also sets `Logging__LogLevel__Microsoft.AspNetCore.Hosting.Diagnostics=Warning` so raw invitation/token URLs are not written to `journald`.

---

## 7. Validation Levels — Static vs Controlled Disposable vs Live VPS

| Validation Level | What It Verifies | What It Does NOT Verify |
| :--- | :--- | :--- |
| **1. Local static validation (completed on dev PC)** | Shell syntax (`bash -n` if available), PowerShell AST/parser check, LF line endings, forbidden/dangerous command scans, production guard presence, template placeholder & config checks, secret hygiene. | Real Linux package installation, OCI VCN firewall reachability, live Let's Encrypt issuance, live Coturn `4.6.1` config load, live PostgreSQL 17 ACLs, or real WebRTC/TURN traffic. |
| **2. Controlled disposable-environment test (optional pre-VPS)** | Running `certbot-stage2g15-deploy-hook.sh --test-mode` against a disposable self-signed IP-SAN cert, or testing scripts inside a disposable Ubuntu 24.04 VM/container with mock `nginx`/`coturn`/PostgreSQL 17. | Real Oracle Cloud 1:1 NAT (`132.145.31.227/10.0.0.234`), OCI VCN Security List, or cross-country internet NAT traversal. |
| **3. Actual Oracle Cloud VPS deployment (requires separate explicit approval)** | End-to-end HTTPS/WSS (`https://132.145.31.227`), live short-lived IP cert renewal (`certbot renew --dry-run`), live Coturn `3478`/`5349`/`49152–65535`, direct WebRTC STUN, forced TURN `RelayOnly=true`, and 18 two-PC acceptance tests. | **Not yet authorized or executed.** |

### Local Static Validation Commands (Zero Remote Access)

```powershell
# PowerShell parser check on Scripts\Verify-CoturnMediaPaths.ps1:
$tokens = $null; $errs = $null
[System.Management.Automation.Language.Parser]::ParseFile(
  "C:\Users\deenl\.gemini\antigravity\scratch\RemoteDesktop-Stage2G1.5-Source\scripts\Verify-CoturnMediaPaths.ps1",
  [ref]$tokens, [ref]$errs) | Out-Null
$errs
```

```bash
# On any Linux host / WSL with bash & openssl (read-only syntax + hook test-mode):
for s in deployment/vps/stage2g15-test/*.sh; do bash -n "$s"; done
```
