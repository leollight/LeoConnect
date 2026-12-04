#!/usr/bin/env bash
set -euo pipefail

# Stage 2G.1.5 Isolated Test — PostgreSQL 17 Test Database & Role Provisioner
#
# Strict isolation & safety guarantees:
#   - Defaults to --dry-run (modifies nothing until --apply is explicitly supplied)
#   - Also supports --verify-only for read-only positive/negative checks in a controlled environment
#   - NEVER modifies remotedesktop_prod, remotedesktop_app, postgresql.conf, pg_hba.conf,
#     /etc/remotedesktop/server.env, or existing ownership/permissions of shared /etc/remotedesktop
#   - If remotedesktop_prod grants CONNECT via PUBLIC, STOPS safely without altering production ACLs
#   - Refuses ambiguous or privileged pre-existing test role/database states without proven provenance
#   - Uses dedicated test-only Linux service user (remotedesktop-stage2g15-test) and root:root 0600 env file
#   - Records provenance metadata under /var/lib/remotedesktop-stage2g15-test-meta/provenance.json
#   - Never exposes passwords in stdout, stderr, logs, command-line argv, or shell xtrace
#
# Usage:
#   sudo bash provision-test-db.sh --dry-run                 (default; read-only preview)
#   sudo bash provision-test-db.sh --apply [--rotate-db-password]
#   sudo bash provision-test-db.sh --verify-only             (read-only controlled-env checks)

# Disable shell xtrace immediately so no secret can ever leak if invoked under `bash -x`.
if [[ "$-" == *x* ]]; then
  set +x
fi

MODE="dry-run"
ROTATE_PASSWORD="false"

readonly TEST_DB="remotedesktop_stage2g15_test"
readonly TEST_ROLE="remotedesktop_stage2g15_app"
readonly PROD_DB="remotedesktop_prod"
readonly PROD_ROLE="remotedesktop_app"
readonly ENV_DIR="/etc/remotedesktop"
readonly ENV_FILE="${ENV_DIR}/stage2g15-test.env"
readonly PROD_ENV_FILE="${ENV_DIR}/server.env"
readonly META_DIR="/var/lib/remotedesktop-stage2g15-test-meta"
readonly PROVENANCE_FILE="${META_DIR}/provenance.json"
readonly SERVICE_USER="remotedesktop-stage2g15-test"

for arg in "$@"; do
  case "${arg}" in
    --dry-run)            MODE="dry-run" ;;
    --apply)              MODE="apply" ;;
    --verify-only)        MODE="verify-only" ;;
    --rotate-db-password) ROTATE_PASSWORD="true" ;;
    *)
      echo "ERROR: Unknown argument '${arg}'. Use --dry-run, --apply, --verify-only, or --rotate-db-password." >&2
      exit 2
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run this script as root (sudo)." >&2
  exit 1
fi

# Hardcoded production refusal guards
case "${TEST_DB}" in
  "${PROD_DB}"|postgres|template0|template1)
    echo "ERROR: Refusing to target protected database '${TEST_DB}'." >&2
    exit 1
    ;;
esac
case "${TEST_ROLE}" in
  "${PROD_ROLE}"|postgres)
    echo "ERROR: Refusing to target protected role '${TEST_ROLE}'." >&2
    exit 1
    ;;
esac
if [[ "${ENV_FILE}" == "${PROD_ENV_FILE}" ]]; then
  echo "ERROR: Refusing to target production environment file '${ENV_FILE}'." >&2
  exit 1
fi

# Reject unexpected symlinks on target env file or metadata paths
for check_path in "${ENV_FILE}" "${META_DIR}" "${PROVENANCE_FILE}"; do
  if [[ -L "${check_path}" ]]; then
    echo "ERROR: Refusing to operate on unexpected symlink '${check_path}'." >&2
    exit 1
  fi
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required for safe configuration parsing and provenance tracking." >&2
  exit 1
fi

# Verify PostgreSQL cluster is reachable and bound strictly to localhost:5432
PG_LISTEN="$(sudo -u postgres psql -tAc "SHOW listen_addresses;" | tr -d '[:space:]')"
PG_PORT="$(sudo -u postgres psql -tAc "SHOW port;" | tr -d '[:space:]')"
PG_VER="$(sudo -u postgres psql -tAc "SHOW server_version;")"

if [[ "${PG_LISTEN}" != "localhost" && "${PG_LISTEN}" != "127.0.0.1" ]]; then
  echo "ERROR: PostgreSQL listen_addresses is '${PG_LISTEN}' (expected 'localhost' or '127.0.0.1'). Refusing to proceed." >&2
  exit 1
fi
if [[ "${PG_PORT}" != "5432" ]]; then
  echo "ERROR: Unexpected PostgreSQL port '${PG_PORT}' (expected 5432)." >&2
  exit 1
fi

# Read-only inspection of production DB isolation posture (NEVER mutates remotedesktop_prod)
PROD_EXISTS="$(sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='${PROD_DB}';" | tr -d '[:space:]')"
PROD_SNAPSHOT_BEFORE=""
PROD_PUBLIC_CONNECT="f"
if [[ "${PROD_EXISTS}" == "1" ]]; then
  PROD_SNAPSHOT_BEFORE="$(sudo -u postgres psql -tAc "SELECT d.oid, d.datname, pg_get_userbyid(d.datdba), COALESCE(d.datacl::text, '<default>'), pg_database_size(d.datname) FROM pg_database d WHERE d.datname='${PROD_DB}';")"
  PROD_PUBLIC_CONNECT="$(sudo -u postgres psql -tAc "SELECT has_database_privilege('public', '${PROD_DB}', 'CONNECT');" | tr -d '[:space:]')"
fi

# Read-only inspection of existing test role & database state
ROLE_INFO="$(sudo -u postgres psql -tAc "SELECT r.oid || '|' || r.rolsuper || '|' || r.rolcreatedb || '|' || r.rolcreaterole || '|' || r.rolcanlogin || '|' || r.rolinherit || '|' || r.rolbypassrls FROM pg_roles r WHERE r.rolname='${TEST_ROLE}';" | tr -d '[:space:]')"
ROLE_MEMBERSHIPS="$(sudo -u postgres psql -tAc "SELECT COALESCE(string_agg(g.rolname, ','), '') FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member JOIN pg_roles g ON g.oid = m.roleid WHERE r.rolname='${TEST_ROLE}';" | tr -d '[:space:]')"
DB_INFO="$(sudo -u postgres psql -tAc "SELECT d.oid || '|' || pg_get_userbyid(d.datdba) || '|' || COALESCE(d.datacl::text, '<default>') FROM pg_database d WHERE d.datname='${TEST_DB}';" | tr -d '[:space:]')"

ROLE_EXISTS="0"
[[ -n "${ROLE_INFO}" ]] && ROLE_EXISTS="1"
DB_EXISTS="0"
[[ -n "${DB_INFO}" ]] && DB_EXISTS="1"

DB_PUBLIC_OWNER=""
DB_TABLE_COUNT="0"
if [[ "${DB_EXISTS}" == "1" ]]; then
  DB_PUBLIC_OWNER="$(sudo -u postgres psql -d "${TEST_DB}" -tAc "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='public';" | tr -d '[:space:]')"
  DB_TABLE_COUNT="$(sudo -u postgres psql -d "${TEST_DB}" -tAc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';" | tr -d '[:space:]')"
fi

HAS_PROVENANCE="false"
PROV_ROLE_OID=""
PROV_DB_OID=""
if [[ -f "${PROVENANCE_FILE}" ]]; then
  PROV_PARSE="$(python3 - "${PROVENANCE_FILE}" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        d = json.load(f)
except Exception as ex:
    print(f"INVALID|||{ex}")
    sys.exit(0)
if not isinstance(d, dict) or d.get("schema_version") != "stage2g15-test-provenance-v1":
    print("INVALID|||Unexpected or missing schema_version")
    sys.exit(0)
pg = d.get("postgres") if isinstance(d.get("postgres"), dict) else {}
print(f"VALID|{pg.get('role_oid','')}|{pg.get('db_oid','')}|ok")
PYEOF
)"
  IFS='|' read -r PROV_STATUS PROV_ROLE_OID PROV_DB_OID PROV_ERR <<< "${PROV_PARSE}"
  if [[ "${PROV_STATUS}" != "VALID" ]]; then
    echo "ERROR: Existing provenance file '${PROVENANCE_FILE}' is malformed or unrecognized (${PROV_ERR}). Refusing to proceed." >&2
    exit 1
  fi
  HAS_PROVENANCE="true"
fi

echo "=== Stage 2G.1.5 Isolated Test Database Provisioner (mode=${MODE}) ==="
echo "PostgreSQL version             : ${PG_VER} (listen_addresses=${PG_LISTEN}, port=${PG_PORT})"
echo "Production DB (${PROD_DB})     : exists=${PROD_EXISTS:-0}, public_connect=${PROD_PUBLIC_CONNECT}"
echo "Target test role (${TEST_ROLE}): exists=${ROLE_EXISTS} (memberships=${ROLE_MEMBERSHIPS:-none})"
echo "Target test DB (${TEST_DB})    : exists=${DB_EXISTS} (public_owner=${DB_PUBLIC_OWNER:-n/a}, public_tables=${DB_TABLE_COUNT})"
echo "Provenance record              : ${PROVENANCE_FILE} (present=${HAS_PROVENANCE})"
echo "Target env file                : ${ENV_FILE} (root:root 0600; shared ${ENV_DIR} untouched if already present)"
echo "Dedicated service user         : ${SERVICE_USER}"

# CRITICAL ISOLATION GATE: If remotedesktop_prod allows CONNECT through PUBLIC, STOP without modifying production!
if [[ "${PROD_EXISTS}" == "1" && "${PROD_PUBLIC_CONNECT}" == "t" ]]; then
  echo "ERROR: Isolation prerequisite failed — production database '${PROD_DB}' currently allows CONNECT via PUBLIC." >&2
  echo "       This script WILL NOT revoke PUBLIC or alter '${PROD_DB}' ACLs automatically." >&2
  echo "       Obtain separate explicit approval to tighten '${PROD_DB}' CONNECT privileges before provisioning '${TEST_DB}'." >&2
  exit 1
fi

# Inspect partial / pre-existing test role or database safety before mutating anything
validate_existing_test_resources() {
  if [[ "${ROLE_EXISTS}" == "1" ]]; then
    IFS='|' read -r r_oid r_super r_createdb r_createrole r_login r_inherit r_bypass <<< "${ROLE_INFO}"
    if [[ "${r_super}" == "t" || "${r_createdb}" == "t" || "${r_createrole}" == "t" || "${r_bypass}" == "t" ]]; then
      echo "ERROR: Pre-existing role '${TEST_ROLE}' has elevated privileges (super=${r_super}, createdb=${r_createdb}, createrole=${r_createrole}, bypassrls=${r_bypass}). Refusing to touch it." >&2
      exit 1
    fi
    if [[ -n "${ROLE_MEMBERSHIPS}" ]]; then
      echo "ERROR: Pre-existing role '${TEST_ROLE}' belongs to other roles (${ROLE_MEMBERSHIPS}), which risks inherited access. Refusing to proceed." >&2
      exit 1
    fi
    if [[ "${HAS_PROVENANCE}" != "true" || "${PROV_ROLE_OID}" != "${r_oid}" ]]; then
      echo "ERROR: Role '${TEST_ROLE}' (oid=${r_oid}) already exists without matching Stage 2G.1.5 provenance record (${PROVENANCE_FILE}). Refusing to assume ownership or alter password." >&2
      exit 1
    fi
  fi

  if [[ "${DB_EXISTS}" == "1" ]]; then
    IFS='|' read -r d_oid d_owner _d_acl <<< "${DB_INFO}"
    if [[ "${d_owner}" != "${TEST_ROLE}" ]]; then
      echo "ERROR: Pre-existing database '${TEST_DB}' is owned by '${d_owner}' (expected '${TEST_ROLE}'). Refusing to touch it." >&2
      exit 1
    fi
    if [[ "${HAS_PROVENANCE}" != "true" || "${PROV_DB_OID}" != "${d_oid}" ]]; then
      echo "ERROR: Database '${TEST_DB}' (oid=${d_oid}) already exists without matching Stage 2G.1.5 provenance record (${PROVENANCE_FILE}). Refusing to modify or reuse it." >&2
      exit 1
    fi
  fi

  # Guard against partial orphan state (e.g., DB exists without role, or env file exists without provenance)
  if [[ "${DB_EXISTS}" == "1" && "${ROLE_EXISTS}" == "0" ]]; then
    echo "ERROR: Partial state detected — database '${TEST_DB}' exists without role '${TEST_ROLE}'. Resolve manually before proceeding." >&2
    exit 1
  fi
  if [[ -f "${ENV_FILE}" && "${HAS_PROVENANCE}" != "true" ]]; then
    echo "ERROR: Environment file '${ENV_FILE}' already exists without matching provenance record (${PROVENANCE_FILE}). Refusing to overwrite unverified file." >&2
    exit 1
  fi
}

# Controlled-environment positive & negative verification helper (read-only)
run_controlled_env_verification() {
  echo ""
  echo "=== Controlled-Environment Read-Only Isolation Verification ==="
  if [[ "${ROLE_EXISTS}" != "1" || "${DB_EXISTS}" != "1" ]]; then
    echo "ERROR: Verification requires '${TEST_ROLE}' and '${TEST_DB}' to exist." >&2
    exit 1
  fi
  if [[ ! -f "${ENV_FILE}" ]]; then
    echo "ERROR: Expected isolated env file '${ENV_FILE}' is missing." >&2
    exit 1
  fi

  local env_perm env_owner
  env_perm="$(stat -c '%a' "${ENV_FILE}")"
  env_owner="$(stat -c '%U:%G' "${ENV_FILE}")"
  if [[ "${env_owner}" != "root:root" || "${env_perm}" != "600" ]]; then
    echo "ERROR: '${ENV_FILE}' must be owned by root:root with mode 600 (found ${env_owner} ${env_perm})." >&2
    exit 1
  fi
  echo "[PASS] Env file permissions verified (${ENV_FILE}: ${env_owner} ${env_perm})."

  # Parse REMOTEDESKTOP_DB safely using Python (no brittle sed/cut; no password printed)
  local parsed_check
  parsed_check="$(python3 - "${ENV_FILE}" "${TEST_DB}" "${TEST_ROLE}" <<'PYEOF'
import sys
env_path, exp_db, exp_role = sys.argv[1], sys.argv[2], sys.argv[3]
dsn = None
with open(env_path, "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        k, sep, v = s.partition("=")
        if sep and k.strip() == "REMOTEDESKTOP_DB":
            dsn = v.strip()
            break
if not dsn:
    raise SystemExit("ERROR: REMOTEDESKTOP_DB missing from test env file.")
parts = {}
for item in dsn.split(";"):
    if not item.strip():
        continue
    k, sep, v = item.partition("=")
    if sep:
        parts[k.strip().lower()] = v.strip()
if parts.get("host") not in ("127.0.0.1", "localhost") or parts.get("port") != "5432":
    raise SystemExit("ERROR: REMOTEDESKTOP_DB does not target loopback 127.0.0.1:5432.")
if parts.get("database") != exp_db or parts.get("username") != exp_role:
    raise SystemExit(f"ERROR: REMOTEDESKTOP_DB targets unexpected db/user ({parts.get('database')}/{parts.get('username')}).")
if len(parts.get("password", "")) < 32:
    raise SystemExit("ERROR: REMOTEDESKTOP_DB password shorter than 32 chars.")
print("OK")
PYEOF
)"
  [[ "${parsed_check}" == "OK" ]] || exit 1
  echo "[PASS] REMOTEDESKTOP_DB targets loopback 127.0.0.1:5432 (${TEST_DB} / ${TEST_ROLE})."

  # Role privilege & membership checks
  local r_check
  r_check="$(sudo -u postgres psql -tAc "SELECT rolsuper || '|' || rolcreatedb || '|' || rolcreaterole || '|' || rolinherit || '|' || rolbypassrls FROM pg_roles WHERE rolname='${TEST_ROLE}';" | tr -d '[:space:]')"
  if [[ "${r_check}" != "f|f|f|f|f" && "${r_check}" != "false|false|false|false|false" ]]; then
    echo "ERROR: Role '${TEST_ROLE}' attributes do not match strict least-privilege profile (got ${r_check}, expected f|f|f|f|f or false|false|false|false|false)." >&2
    exit 1
  fi
  local m_count
  m_count="$(sudo -u postgres psql -tAc "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member WHERE r.rolname='${TEST_ROLE}';" | tr -d '[:space:]')"
  if [[ "${m_count}" != "0" ]]; then
    echo "ERROR: Role '${TEST_ROLE}' has ${m_count} inherited role membership(s)." >&2
    exit 1
  fi
  echo "[PASS] Role '${TEST_ROLE}' is least-privilege (NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS, 0 memberships)."

  # Database ownership & PUBLIC revocation check on test DB
  local test_pub_conn
  test_pub_conn="$(sudo -u postgres psql -tAc "SELECT has_database_privilege('public', '${TEST_DB}', 'CONNECT');" | tr -d '[:space:]')"
  if [[ "${test_pub_conn}" != "f" ]]; then
    echo "ERROR: PUBLIC still has CONNECT privilege on '${TEST_DB}'." >&2
    exit 1
  fi
  local test_role_can_test
  test_role_can_test="$(sudo -u postgres psql -tAc "SELECT has_database_privilege('${TEST_ROLE}', '${TEST_DB}', 'CONNECT');" | tr -d '[:space:]')"
  if [[ "${test_role_can_test}" != "t" ]]; then
    echo "ERROR: '${TEST_ROLE}' cannot connect to '${TEST_DB}'." >&2
    exit 1
  fi
  echo "[PASS] Positive privilege check: '${TEST_ROLE}' has CONNECT on '${TEST_DB}' and PUBLIC is revoked."

  # Live TCP auth test: always verify positive test-role -> test-DB auth, plus negative prod-DB denial when prod exists
  python3 - "${ENV_FILE}" "${TEST_DB}" "${TEST_ROLE}" "${PROD_DB}" "${PROD_EXISTS:-0}" <<'PYEOF'
import os, subprocess, sys
env_path, test_db, test_role, prod_db, prod_exists = sys.argv[1:6]
pw = ""
with open(env_path, "r", encoding="utf-8") as f:
    for line in f:
        k, sep, v = line.strip().partition("=")
        if sep and k.strip() == "REMOTEDESKTOP_DB":
            for item in v.strip().split(";"):
                ik, isep, iv = item.partition("=")
                if isep and ik.strip().lower() == "password":
                    pw = iv.strip()
if not pw:
    raise SystemExit("ERROR: Could not extract password for verification.")
env = os.environ.copy()
env["PGPASSWORD"] = pw
pos = subprocess.run(
    ["psql", "-h", "127.0.0.1", "-p", "5432", "-U", test_role, "-d", test_db, "-tAc", "SELECT 1;"],
    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
)
if pos.returncode != 0:
    raise SystemExit("ERROR: Positive TCP connection test for test role -> test DB failed.")
if prod_exists == "1":
    neg = subprocess.run(
        ["psql", "-h", "127.0.0.1", "-p", "5432", "-U", test_role, "-d", prod_db, "-tAc", "SELECT 1;"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if neg.returncode == 0:
        raise SystemExit("ERROR: NEGATIVE ISOLATION FAILURE — test role connected to production DB!")
PYEOF
  echo "[PASS] Positive TCP auth check passed: '${TEST_ROLE}' authenticated to '${TEST_DB}' on 127.0.0.1:5432."

  # Negative isolation check against production DB catalog ACL
  if [[ "${PROD_EXISTS}" == "1" ]]; then
    local test_role_can_prod
    test_role_can_prod="$(sudo -u postgres psql -tAc "SELECT has_database_privilege('${TEST_ROLE}', '${PROD_DB}', 'CONNECT');" | tr -d '[:space:]')"
    if [[ "${test_role_can_prod}" != "f" ]]; then
      echo "ERROR: ISOLATION FAILURE — '${TEST_ROLE}' has CONNECT privilege on '${PROD_DB}'!" >&2
      exit 1
    fi
    echo "[PASS] Negative isolation check: '${TEST_ROLE}' is DENIED connection to '${PROD_DB}' (both catalog ACL & TCP auth)."
  fi
}

if [[ "${MODE}" == "verify-only" ]]; then
  run_controlled_env_verification
  exit 0
fi

validate_existing_test_resources

if [[ "${MODE}" == "dry-run" ]]; then
  echo ""
  echo "[DRY-RUN] Preflight passed. No database, role, user, or file changes were made. Planned actions:"
  echo "  1. Ensure dedicated test system user '${SERVICE_USER}' exists (--system --no-create-home --shell /usr/sbin/nologin)."
  echo "  2. Ensure ${META_DIR} (0700 root:root) exists for provenance & backups."
  echo "  3. If ${ENV_DIR} does not exist, create it (0755 root:root); if it already exists, DO NOT change its ownership or mode."
  echo "  4. Create/update least-privilege role '${TEST_ROLE}' (LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS) with 48-hex random password."
  echo "  5. Create database '${TEST_DB}' owned by '${TEST_ROLE}', revoke PUBLIC CONNECT, assign public schema ownership to '${TEST_ROLE}'."
  echo "  6. Write REMOTEDESKTOP_DB atomically to '${ENV_FILE}' (root:root 0600, never printing password)."
  echo "  7. Record role/database OIDs and provenance in '${PROVENANCE_FILE}' (root:root 0600)."
  echo "  8. Run positive & negative isolation checks confirming '${TEST_ROLE}' accesses '${TEST_DB}' and is DENIED '${PROD_DB}'."
  exit 0
fi

# === APPLY MODE ===
umask 077

# Serialize concurrent provisioning runs via exclusive flock to prevent TOCTOU races on role/DB/provenance
if command -v flock >/dev/null 2>&1; then
  exec 9>/run/stage2g15-test-db-provision.lock
  if ! flock -n 9; then
    echo "ERROR: Another Stage 2G.1.5 database provisioning/rollback operation holds /run/stage2g15-test-db-provision.lock." >&2
    exit 1
  fi
fi

# 1. Dedicated test-only Linux service user (never reuses production 'remotedesktop' account)
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/remotedesktop-stage2g15-test --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
  echo "Created dedicated test service user '${SERVICE_USER}'."
fi

# 2. Dedicated test metadata directory (strictly root:root 0700)
install -d -o root -g root -m 0700 "${META_DIR}" "${META_DIR}/backups"

# 3. Create /etc/remotedesktop ONLY if absent; NEVER alter ownership/permissions if it already exists!
if [[ ! -d "${ENV_DIR}" ]]; then
  install -d -o root -g root -m 0755 "${ENV_DIR}"
  echo "Created '${ENV_DIR}' (0755 root:root)."
else
  echo "Shared directory '${ENV_DIR}' already exists; preserving its existing ownership and permissions untouched."
fi

# Back up existing test env file before any update
TIMESTAMP_UTC="$(date -u +%Y%m%dT%H%M%SZ)"
if [[ -f "${ENV_FILE}" ]]; then
  cp -p "${ENV_FILE}" "${META_DIR}/backups/stage2g15-test.env.${TIMESTAMP_UTC}.bak"
  chmod 0600 "${META_DIR}/backups/stage2g15-test.env.${TIMESTAMP_UTC}.bak"
fi

# Preserve existing test password on verified idempotent re-run unless --rotate-db-password
DB_PASS=""
if [[ "${ROTATE_PASSWORD}" == "false" && -f "${ENV_FILE}" ]]; then
  DB_PASS="$(python3 - "${ENV_FILE}" <<'PYEOF'
import sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        k, sep, v = line.strip().partition("=")
        if sep and k.strip() == "REMOTEDESKTOP_DB":
            for item in v.strip().split(";"):
                ik, isep, iv = item.partition("=")
                if isep and ik.strip().lower() == "password":
                    print(iv.strip())
                    sys.exit(0)
PYEOF
)"
fi
if [[ -z "${DB_PASS}" || "${#DB_PASS}" -lt 32 || ! "${DB_PASS}" =~ ^[0-9a-fA-F]+$ ]]; then
  DB_PASS="$(openssl rand -hex 24)"
fi

# Track whether this script newly created the role/database for rollback provenance
ROLE_CREATED_BY_SCRIPT="false"
DB_CREATED_BY_SCRIPT="false"
if [[ "${ROLE_EXISTS}" == "0" ]]; then ROLE_CREATED_BY_SCRIPT="true"; fi
if [[ "${DB_EXISTS}" == "0" ]]; then DB_CREATED_BY_SCRIPT="true"; fi

# Execute role SQL via a 0600 temporary file; write as root BEFORE chown to postgres so Ubuntu 24.04 fs.protected_regular=2 allows O_CREAT in /tmp
SQL_TMP="$(mktemp /tmp/stage2g15-db-role.XXXXXX.sql)"
chmod 0600 "${SQL_TMP}"
trap 'if [[ -f "${SQL_TMP:-}" ]]; then shred -u "${SQL_TMP}" 2>/dev/null || rm -f "${SQL_TMP}"; fi; unset DB_PASS' EXIT

if [[ "${ROLE_EXISTS}" == "1" ]]; then
  cat > "${SQL_TMP}" <<SQL
ALTER ROLE "${TEST_ROLE}" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '${DB_PASS}';
SQL
else
  cat > "${SQL_TMP}" <<SQL
CREATE ROLE "${TEST_ROLE}" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '${DB_PASS}';
SQL
fi

chown postgres:postgres "${SQL_TMP}"
sudo -u postgres psql -v ON_ERROR_STOP=1 -f "${SQL_TMP}" >/dev/null
shred -u "${SQL_TMP}" 2>/dev/null || rm -f "${SQL_TMP}"

if [[ "${DB_EXISTS}" != "1" ]]; then
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${TEST_DB}\" OWNER \"${TEST_ROLE}\" ENCODING 'UTF8';" >/dev/null
  echo "Created isolated test database '${TEST_DB}' owned by '${TEST_ROLE}'."
fi

# Tighten privileges strictly on TEST_DB (never touches PROD_DB)
sudo -u postgres psql -v ON_ERROR_STOP=1 -c "REVOKE ALL ON DATABASE \"${TEST_DB}\" FROM PUBLIC;" >/dev/null
sudo -u postgres psql -v ON_ERROR_STOP=1 -c "GRANT CONNECT, TEMPORARY, CREATE ON DATABASE \"${TEST_DB}\" TO \"${TEST_ROLE}\";" >/dev/null
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "ALTER SCHEMA public OWNER TO \"${TEST_ROLE}\"; REVOKE CREATE ON SCHEMA public FROM PUBLIC;" >/dev/null

# Update REMOTEDESKTOP_DB in ENV_FILE atomically via Python (root:root 0600; password passed via env, not argv)
export STAGE2G15_DB_PASS="${DB_PASS}"
python3 - "${ENV_FILE}" "${TEST_DB}" "${TEST_ROLE}" <<'PYEOF'
import os, tempfile, sys
env_file, db_name, role_name = sys.argv[1:4]
pw = os.environ["STAGE2G15_DB_PASS"]
lines = []
if os.path.isfile(env_file):
    with open(env_file, "r", encoding="utf-8") as f:
        for line in f:
            k, sep, _ = line.strip().partition("=")
            if sep and k.strip() == "REMOTEDESKTOP_DB":
                continue
            lines.append(line.rstrip("\n"))
lines.insert(0, f"REMOTEDESKTOP_DB=Host=127.0.0.1;Port=5432;Database={db_name};Username={role_name};Password={pw}")
parent = os.path.dirname(env_file)
fd, tmp_path = tempfile.mkstemp(prefix=".stage2g15-test.env.", dir=parent)
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, env_file)
except Exception:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
    raise
PYEOF
unset STAGE2G15_DB_PASS DB_PASS

# Capture authoritative post-create OIDs and record provenance
NEW_ROLE_OID="$(sudo -u postgres psql -tAc "SELECT oid FROM pg_roles WHERE rolname='${TEST_ROLE}';" | tr -d '[:space:]')"
NEW_DB_OID="$(sudo -u postgres psql -tAc "SELECT oid FROM pg_database WHERE datname='${TEST_DB}';" | tr -d '[:space:]')"
ROLE_EXISTS="1"
DB_EXISTS="1"

python3 - "${PROVENANCE_FILE}" "${TIMESTAMP_UTC}" "${TEST_DB}" "${NEW_DB_OID}" "${DB_CREATED_BY_SCRIPT}" "${TEST_ROLE}" "${NEW_ROLE_OID}" "${ROLE_CREATED_BY_SCRIPT}" "${ENV_FILE}" "${SERVICE_USER}" <<'PYEOF'
import json, os, sys, tempfile
prov_path, ts, db_name, db_oid, db_created, role_name, role_oid, role_created, env_file, svc_user = sys.argv[1:11]
data = {}
if os.path.isfile(prov_path):
    with open(prov_path, "r", encoding="utf-8") as f:
        data = json.load(f)
prev_pg = data.get("postgres", {})
data["schema_version"] = "stage2g15-test-provenance-v1"
data["updated_at_utc"] = ts
data["service_user"] = svc_user
data["env_file"] = env_file
data["postgres"] = {
    "db_name": db_name,
    "db_oid": db_oid,
    "db_created_by_script": prev_pg.get("db_created_by_script", False) or (db_created == "true"),
    "role_name": role_name,
    "role_oid": role_oid,
    "role_created_by_script": prev_pg.get("role_created_by_script", False) or (role_created == "true"),
    "provisioned_at_utc": prev_pg.get("provisioned_at_utc", ts),
}
fd, tmp = tempfile.mkstemp(prefix=".provenance.", dir=os.path.dirname(prov_path))
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.chown(tmp, 0, 0)
    os.replace(tmp, prov_path)
except Exception:
    if os.path.exists(tmp):
        os.unlink(tmp)
    raise
PYEOF

# Run positive & negative isolation checks
run_controlled_env_verification

# Confirm production DB snapshot is unchanged
if [[ "${PROD_EXISTS}" == "1" ]]; then
  PROD_SNAPSHOT_AFTER="$(sudo -u postgres psql -tAc "SELECT d.oid, d.datname, pg_get_userbyid(d.datdba), COALESCE(d.datacl::text, '<default>'), pg_database_size(d.datname) FROM pg_database d WHERE d.datname='${PROD_DB}';")"
  if [[ "${PROD_SNAPSHOT_BEFORE}" != "${PROD_SNAPSHOT_AFTER}" ]]; then
    echo "WARNING: '${PROD_DB}' metadata changed during provisioning window ('${PROD_SNAPSHOT_BEFORE}' -> '${PROD_SNAPSHOT_AFTER}')." >&2
  else
    echo "[PASS] Confirmed '${PROD_DB}' metadata is 100% untouched."
  fi
fi

echo "[OK] Isolated PostgreSQL test provisioning complete (env=${ENV_FILE} root:root 0600; password redacted)."
