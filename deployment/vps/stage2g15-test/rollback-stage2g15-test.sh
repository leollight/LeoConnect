#!/usr/bin/env bash
set -euo pipefail

# Stage 2G.1.5 Isolated Test — Provenance-Verified Safe Rollback & Teardown Script
#
# Strict safety guarantees:
#   - Defaults to --dry-run (modifies nothing until --confirm-rollback is explicitly supplied)
#   - Removes ONLY resources proven to belong to stage2g15-test
#   - NEVER touches remotedesktop_prod, remotedesktop_app, /opt/remotedesktop/backend,
#     /etc/remotedesktop/server.env, remotedesktop-backend.service, shared /etc/remotedesktop directory,
#     /etc/turnserver.conf, stock coturn.service, shared /etc/coturn/certs, /etc/nginx/sites-enabled/default,
#     unrelated Nginx sites, SSH 22/tcp, or OCI's InstanceServices iptables chain
#   - NEVER stops or disables shared Nginx service (validates nginx -t before & after removing only test site)
#   - Before dropping remotedesktop_stage2g15_test or remotedesktop_stage2g15_app, verifies BOTH exact names
#     AND matching creation provenance + PostgreSQL OIDs from /var/lib/remotedesktop-stage2g15-test-meta/provenance.json;
#     if provenance is missing or ambiguous, REFUSES to drop the database/role
#   - Verifies every path and rejects unexpected symlinks or path traversal
#
# Usage:
#   sudo bash rollback-stage2g15-test.sh --dry-run
#   sudo bash rollback-stage2g15-test.sh --confirm-rollback [--keep-iptables] [--delete-cert]

if [[ "$-" == *x* ]]; then
  set +x
fi

MODE="dry-run"
KEEP_IPTABLES="false"
DELETE_CERT="false"

readonly PUBLIC_IP="132.145.31.227"
readonly TEST_DB="remotedesktop_stage2g15_test"
readonly TEST_ROLE="remotedesktop_stage2g15_app"
readonly PROD_DB="remotedesktop_prod"
readonly PROD_ROLE="remotedesktop_app"

readonly APP_DIR="/opt/remotedesktop/stage2g15-test"
readonly STATE_DIR="/var/lib/remotedesktop-stage2g15-test"
readonly META_DIR="/var/lib/remotedesktop-stage2g15-test-meta"
readonly PROVENANCE_FILE="${META_DIR}/provenance.json"
readonly ENV_FILE="/etc/remotedesktop/stage2g15-test.env"
readonly PROD_ENV_FILE="/etc/remotedesktop/server.env"

readonly BACKEND_SERVICE="remotedesktop-stage2g15-test.service"
readonly COTURN_SERVICE="coturn-stage2g15-test.service"
readonly COTURN_CONF="/etc/coturn/turnserver-stage2g15-test.conf"
readonly COTURN_CERT_ROOT="/etc/coturn/stage2g15-test-certs"
readonly COTURN_CERT_NAME_FILE="/etc/coturn/stage2g15-test-cert-name"

readonly NGINX_SITE_NAME="remotedesktop-stage2g15-test"
readonly NGINX_AVAIL="/etc/nginx/sites-available/${NGINX_SITE_NAME}"
readonly NGINX_ENABLED="/etc/nginx/sites-enabled/${NGINX_SITE_NAME}"
readonly ACME_WEBROOT="/var/www/acme-challenge-stage2g15"
readonly CERT_HOOK_DST="/etc/letsencrypt/renewal-hooks/deploy/stage2g15-test-tls-sync.sh"

for arg in "$@"; do
  case "${arg}" in
    --dry-run)          MODE="dry-run" ;;
    --confirm-rollback) MODE="rollback" ;;
    --keep-iptables)    KEEP_IPTABLES="true" ;;
    --delete-cert)      DELETE_CERT="true" ;;
    *)
      echo "ERROR: Unknown argument '${arg}'. Use --dry-run, --confirm-rollback, --keep-iptables, or --delete-cert." >&2
      exit 2
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run this script as root (sudo)." >&2
  exit 1
fi

# Hardcoded production protection guards
if [[ "${TEST_DB}" == "${PROD_DB}" \
   || "${TEST_ROLE}" == "${PROD_ROLE}" \
   || "${APP_DIR}" == "/opt/remotedesktop/backend" \
   || "${ENV_FILE}" == "${PROD_ENV_FILE}" \
   || "${BACKEND_SERVICE}" == "remotedesktop-backend.service" \
   || "${COTURN_SERVICE}" == "coturn.service" \
   || "${COTURN_CONF}" == "/etc/turnserver.conf" \
   || "${COTURN_CERT_ROOT}" == "/etc/coturn/certs" ]]; then
  echo "ERROR: Production protection guard triggered. Aborting rollback." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

assert_safe_non_symlink_path() {
  local target="$1"
  if [[ -z "${target}" || "${target}" == "/" || "${target}" == *".."* ]]; then
    echo "ERROR: Unsafe target path rejected: '${target}'." >&2
    exit 1
  fi
  if [[ -L "${target}" ]]; then
    echo "ERROR: Unexpected symlink rejected at '${target}'. Refusing removal." >&2
    exit 1
  fi
}

# Inspect PostgreSQL & provenance status (read-only) before planning or acting
verify_pg_provenance() {
  DB_PROVENANCE_VERIFIED="false"
  ROLE_PROVENANCE_VERIFIED="false"
  PROVENANCE_REASON="Provenance file '${PROVENANCE_FILE}' is absent."

  if [[ -f "${PROVENANCE_FILE}" && ! -L "${PROVENANCE_FILE}" ]] && command -v python3 >/dev/null 2>&1; then
    local live_db_oid live_db_owner live_role_oid other_owned_dbs prov_check
    live_db_oid="$(sudo -u postgres psql -tAc "SELECT oid FROM pg_database WHERE datname='${TEST_DB}';" 2>/dev/null | tr -d '[:space:]' || true)"
    live_db_owner="$(sudo -u postgres psql -tAc "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='${TEST_DB}';" 2>/dev/null | tr -d '[:space:]' || true)"
    live_role_oid="$(sudo -u postgres psql -tAc "SELECT oid FROM pg_roles WHERE rolname='${TEST_ROLE}';" 2>/dev/null | tr -d '[:space:]' || true)"
    other_owned_dbs="$(sudo -u postgres psql -tAc "SELECT count(*) FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE r.rolname='${TEST_ROLE}' AND d.datname <> '${TEST_DB}';" 2>/dev/null | tr -d '[:space:]' || echo "1")"

    prov_check="$(python3 - "${PROVENANCE_FILE}" "${TEST_DB}" "${live_db_oid}" "${live_db_owner}" "${TEST_ROLE}" "${live_role_oid}" "${other_owned_dbs}" <<'PYEOF'
import json, sys
pfile, exp_db, live_db_oid, live_db_owner, exp_role, live_role_oid, other_owned = sys.argv[1:8]
try:
    with open(pfile, "r", encoding="utf-8") as f:
        d = json.load(f)
except Exception as ex:
    print(f"false|false|Failed parsing provenance JSON: {ex}")
    sys.exit(0)
if not isinstance(d, dict) or d.get("schema_version") != "stage2g15-test-provenance-v1":
    print("false|false|Provenance schema_version missing or invalid")
    sys.exit(0)
pg = d.get("postgres") if isinstance(d.get("postgres"), dict) else {}
db_ok = (
    pg.get("db_name") == exp_db
    and pg.get("db_created_by_script") is True
    and live_db_oid.isdigit()
    and str(pg.get("db_oid", "")) == live_db_oid
    and live_db_owner == exp_role
)
role_ok = (
    pg.get("role_name") == exp_role
    and pg.get("role_created_by_script") is True
    and live_role_oid.isdigit()
    and str(pg.get("role_oid", "")) == live_role_oid
    and other_owned == "0"
)
reasons = []
if not live_db_oid:
    reasons.append("test database not present")
elif not db_ok:
    reasons.append("test database provenance/OID/owner mismatch")
if not live_role_oid:
    reasons.append("test role not present")
elif other_owned != "0":
    reasons.append(f"test role owns {other_owned} other database(s)")
elif not role_ok:
    reasons.append("test role provenance/OID mismatch")
msg = "verified" if (db_ok and role_ok) else "; ".join(reasons)
print(f"{'true' if db_ok else 'false'}|{'true' if role_ok else 'false'}|{msg}")
PYEOF
)"
    IFS='|' read -r DB_PROVENANCE_VERIFIED ROLE_PROVENANCE_VERIFIED PROVENANCE_REASON <<< "${prov_check}"
  fi
}

verify_pg_provenance

echo "=== Stage 2G.1.5 Isolated Test Rollback (mode=${MODE}) ==="
echo ""
echo "1. WHAT ROLLBACK REMOVES (strictly stage2g15-test-only resources):"
echo "   - Systemd units    : /etc/systemd/system/${BACKEND_SERVICE}, /etc/systemd/system/${COTURN_SERVICE}"
echo "   - App & state dirs : ${APP_DIR}, ${STATE_DIR}"
echo "   - Test env file    : ${ENV_FILE} (shredded; shared /etc/remotedesktop dir preserved)"
echo "   - Nginx test vhost : ${NGINX_ENABLED} (symlink verified), ${NGINX_AVAIL}, ${ACME_WEBROOT}"
echo "   - Coturn test files: ${COTURN_CONF}, ${COTURN_CERT_ROOT}, ${COTURN_CERT_NAME_FILE}"
echo "   - Certbot hook     : ${CERT_HOOK_DST}"
echo "   - Test DB/role     : ${TEST_DB} (provenance_verified=${DB_PROVENANCE_VERIFIED}), ${TEST_ROLE} (provenance_verified=${ROLE_PROVENANCE_VERIFIED}) [${PROVENANCE_REASON}]"
echo "   - Firewall rules   : tagged 'stage2g15-test:*' iptables INPUT rules (keep_iptables=${KEEP_IPTABLES})"
echo "   - Let's Encrypt    : IP cert '${PUBLIC_IP}' removed ONLY if --delete-cert passed (delete_cert=${DELETE_CERT})"
echo ""
echo "2. WHAT ROLLBACK RESTORES:"
echo "   - None automatically on shared configs (production/shared configs were never overwritten)."
echo "   - Any backups inside ${META_DIR}/backups remain preserved for operator inspection."
echo ""
echo "3. WHAT ROLLBACK INTENTIONALLY LEAVES BEHIND (PROTECTED):"
echo "   - PostgreSQL cluster postgresql@17-main, database '${PROD_DB}', role '${PROD_ROLE}'"
echo "   - Shared /etc/remotedesktop directory and any production /etc/remotedesktop/server.env"
echo "   - Production backend paths (/opt/remotedesktop/backend, remotedesktop-backend.service)"
echo "   - Nginx service, /etc/nginx/sites-enabled/default, and all unrelated Nginx sites"
echo "   - Stock coturn.service, /etc/turnserver.conf, and shared /etc/coturn/certs"
echo "   - Installed OS packages (nginx, coturn, snap certbot, python3, unzip)"
echo "   - Dedicated Linux account 'remotedesktop-stage2g15-test' (retained safely unless removed manually)"
echo "   - SSH 22/tcp and OCI iptables chain 'InstanceServices'"

if [[ "${MODE}" == "dry-run" ]]; then
  echo ""
  echo "[DRY-RUN] No changes were made. Pass --confirm-rollback to execute."
  exit 0
fi

# === CONFIRMED ROLLBACK EXECUTION ===

# 1. Stop, disable, and remove ONLY stage2g15-test systemd units
for unit in "${BACKEND_SERVICE}" "${COTURN_SERVICE}"; do
  unit_path="/etc/systemd/system/${unit}"
  if systemctl list-unit-files --no-pager "${unit}" 2>/dev/null | grep -q "${unit}"; then
    systemctl disable --now "${unit}" || true
  fi
  if [[ -e "${unit_path}" ]]; then
    assert_safe_non_symlink_path "${unit_path}"
    rm -f "${unit_path}"
    echo "[REMOVED] ${unit_path}"
  fi
done
systemctl daemon-reload

# 2. Narrowly remove ONLY the stage2g15-test Nginx site; NEVER stop or disable Nginx!
NGINX_CHANGED="false"
if command -v nginx >/dev/null 2>&1 && [[ -L "${NGINX_ENABLED}" || -e "${NGINX_AVAIL}" ]]; then
  if ! nginx -t >/dev/null 2>&1; then
    echo "WARNING: Pre-rollback 'nginx -t' reported existing config errors; removing only test site and re-testing." >&2
  fi
fi

if [[ -L "${NGINX_ENABLED}" ]]; then
  # Use exact readlink (not readlink -f) so multi-hop or redirected symlinks cannot fool the check
  LINK_TARGET="$(readlink "${NGINX_ENABLED}" || true)"
  if [[ "${LINK_TARGET}" != "${NGINX_AVAIL}" ]]; then
    echo "ERROR: Unexpected symlink target for '${NGINX_ENABLED}' -> '${LINK_TARGET}' (expected '${NGINX_AVAIL}'). Refusing removal." >&2
    exit 1
  fi
  rm -f "${NGINX_ENABLED}"
  NGINX_CHANGED="true"
  echo "[REMOVED] ${NGINX_ENABLED}"
elif [[ -e "${NGINX_ENABLED}" ]]; then
  echo "ERROR: '${NGINX_ENABLED}' is not the expected symlink; refusing automatic removal." >&2
  exit 1
fi

if [[ -e "${NGINX_AVAIL}" ]]; then
  assert_safe_non_symlink_path "${NGINX_AVAIL}"
  rm -f "${NGINX_AVAIL}"
  NGINX_CHANGED="true"
  echo "[REMOVED] ${NGINX_AVAIL}"
fi

if [[ -e "${ACME_WEBROOT}" ]]; then
  assert_safe_non_symlink_path "${ACME_WEBROOT}"
  rm -rf "${ACME_WEBROOT}"
  echo "[REMOVED] ${ACME_WEBROOT}"
fi

if [[ "${NGINX_CHANGED}" == "true" ]] && command -v nginx >/dev/null 2>&1; then
  if nginx -t; then
    if systemctl is-active --quiet nginx; then
      systemctl reload nginx
      echo "[OK] Validated post-rollback Nginx configuration and reloaded Nginx (service left running)."
    else
      echo "[OK] Validated post-rollback Nginx configuration (Nginx was not active; left untouched)."
    fi
  else
    echo "ERROR: Post-rollback 'nginx -t' failed! Nginx was NOT stopped; inspect /etc/nginx manually." >&2
    exit 1
  fi
fi

# 3. Remove ONLY dedicated stage2g15-test Coturn files (NEVER touch /etc/turnserver.conf or /etc/coturn/certs or stock coturn.service)
for p in "${COTURN_CONF}" "${COTURN_CERT_NAME_FILE}"; do
  if [[ -e "${p}" ]]; then
    assert_safe_non_symlink_path "${p}"
    shred -u "${p}" 2>/dev/null || rm -f "${p}"
    echo "[REMOVED] ${p}"
  fi
done
if [[ -e "${COTURN_CERT_ROOT}" ]]; then
  assert_safe_non_symlink_path "${COTURN_CERT_ROOT}"
  rm -rf "${COTURN_CERT_ROOT}"
  echo "[REMOVED] ${COTURN_CERT_ROOT}"
fi

# 4. Remove Certbot deploy hook (and delete IP cert ONLY if explicitly requested via --delete-cert)
if [[ -e "${CERT_HOOK_DST}" ]]; then
  assert_safe_non_symlink_path "${CERT_HOOK_DST}"
  rm -f "${CERT_HOOK_DST}"
  echo "[REMOVED] ${CERT_HOOK_DST}"
fi
if [[ "${DELETE_CERT}" == "true" && -x /usr/bin/certbot ]]; then
  if /usr/bin/certbot delete --non-interactive --cert-name "${PUBLIC_IP}"; then
    echo "[REMOVED] Let's Encrypt certificate lineage '${PUBLIC_IP}'."
  else
    echo "[WARN] Certbot could not delete certificate lineage '${PUBLIC_IP}' (may already be absent)." >&2
  fi
fi

# 5. Securely remove ONLY stage2g15-test.env, APP_DIR, and STATE_DIR (NEVER delete shared /etc/remotedesktop)
if [[ -e "${ENV_FILE}" ]]; then
  assert_safe_non_symlink_path "${ENV_FILE}"
  shred -u "${ENV_FILE}" 2>/dev/null || rm -f "${ENV_FILE}"
  echo "[REMOVED] ${ENV_FILE} (shredded)"
fi
for d in "${APP_DIR}" "${STATE_DIR}"; do
  if [[ -e "${d}" ]]; then
    assert_safe_non_symlink_path "${d}"
    rm -rf "${d}"
    echo "[REMOVED] ${d}"
  fi
done

# 6. Provenance-gated database & role drop (serialized via flock + re-verified right before DROP)
if command -v flock >/dev/null 2>&1; then
  exec 9>/run/stage2g15-test-db-provision.lock
  if ! flock -n 9; then
    echo "ERROR: Another Stage 2G.1.5 database operation holds /run/stage2g15-test-db-provision.lock. Refusing drop." >&2
    exit 1
  fi
fi
verify_pg_provenance

if [[ "${DB_PROVENANCE_VERIFIED}" == "true" ]]; then
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c \
    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${TEST_DB}' AND pid <> pg_backend_pid();" >/dev/null || true
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${TEST_DB}\";" >/dev/null
  echo "[REMOVED] Dropped provenance-verified test database '${TEST_DB}'."
else
  echo "[REFUSED] Did NOT drop database '${TEST_DB}': ${PROVENANCE_REASON}" >&2
fi

if [[ "${ROLE_PROVENANCE_VERIFIED}" == "true" ]]; then
  if sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='${TEST_DB}';" | grep -q 1; then
    echo "[REFUSED] Did NOT drop role '${TEST_ROLE}' because '${TEST_DB}' still exists." >&2
  else
    sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DROP ROLE IF EXISTS \"${TEST_ROLE}\";" >/dev/null
    echo "[REMOVED] Dropped provenance-verified test role '${TEST_ROLE}'."
  fi
else
  echo "[REFUSED] Did NOT drop role '${TEST_ROLE}': ${PROVENANCE_REASON}" >&2
fi

# 7. Remove ONLY tagged stage2g15-test:* iptables rules (unless --keep-iptables)
if [[ "${KEEP_IPTABLES}" == "false" && -f "${SCRIPT_DIR}/configure-oci-iptables-stage2g15-test.sh" ]]; then
  bash "${SCRIPT_DIR}/configure-oci-iptables-stage2g15-test.sh" --rollback
fi

# 8. Post-rollback preservation audit
echo ""
echo "=== Post-Rollback Preservation Verification ==="
sudo -u postgres psql -c "\l+ ${PROD_DB}"
sudo -u postgres psql -c "\du"
iptables -S InstanceServices >/dev/null && echo "[OK] OCI InstanceServices chain intact."
iptables -S INPUT | grep -Eq -- '--dport 22\b.*-j ACCEPT' && echo "[OK] SSH 22/tcp rule intact."
systemctl is-active --quiet postgresql@17-main && echo "[OK] postgresql@17-main active and untouched."
echo "Note: Backups and provenance history remain preserved in '${META_DIR}' for audit."
echo "Rollback complete."
