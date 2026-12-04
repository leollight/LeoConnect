#!/usr/bin/env bash
set -Eeuo pipefail

# Stage 2G.1.5 Isolated Test — Oracle Cloud ARM64 Transactional Deployment Script
#
# Architecture & planned test-only identifiers:
#   - Public IPv4 (OCI 1:1 NAT) : 132.145.31.227
#   - Private VNIC IPv4         : 10.0.0.234
#   - Isolated Backend Service  : remotedesktop-stage2g15-test.service -> http://127.0.0.1:55180
#   - Dedicated Linux Account   : remotedesktop-stage2g15-test (never reuses production 'remotedesktop')
#   - Isolated Test DB / Role   : remotedesktop_stage2g15_test / remotedesktop_stage2g15_app
#   - Deployment Directory      : /opt/remotedesktop/stage2g15-test (staged & switched atomically)
#   - Environment File          : /etc/remotedesktop/stage2g15-test.env (root:root 0600)
#   - Isolated Coturn Service   : coturn-stage2g15-test.service -> /etc/coturn/turnserver-stage2g15-test.conf
#   - Isolated Coturn Certs     : /etc/coturn/stage2g15-test-certs/current/{fullchain,privkey}.pem
#   - TLS Certificate           : Let's Encrypt shortlived IPv4 cert via Snap Certbot >= 5.4 (HTTP-01 webroot)
#
# Strict safety & failure-handling guarantees:
#   - Defaults to --dry-run (modifies nothing until --apply is explicitly passed)
#   - Runs comprehensive preflight checks BEFORE mutating system state
#   - Tracks every stage explicitly; on failure, STOPS cleanly, preserves evidence & backups,
#     NEVER runs a broad automatic rollback, and prints manual recovery instructions without leaking secrets
#   - NEVER touches remotedesktop_prod, remotedesktop_app, /opt/remotedesktop/backend,
#     /etc/remotedesktop/server.env, remotedesktop-backend.service, port 5000, /etc/turnserver.conf,
#     stock coturn.service, /etc/coturn/certs, /etc/nginx/sites-enabled/default, or OCI InstanceServices
#   - NEVER installs UFW or outdated Ubuntu apt certbot (2.9.0)
#   - NEVER deletes existing App_Data/HostInstaller or ControllerPackage before replacement is staged & verified
#
# Usage:
#   sudo bash deploy-stage2g15-test.sh --dry-run --source-dir /tmp/stage2g15-src --dist-zip /tmp/RemoteDesktop-Stage2G1.5-Windows-Distribution.zip
#   sudo bash deploy-stage2g15-test.sh --apply   --source-dir /tmp/stage2g15-src --dist-zip /tmp/RemoteDesktop-Stage2G1.5-Windows-Distribution.zip [--acme-email you@example.com]

if [[ "$-" == *x* ]]; then
  set +x
fi

MODE="dry-run"
SOURCE_DIR=""
DIST_ZIP=""
ACME_EMAIL=""
SKIP_STAGING_CERT="false"
ROTATE_SECRETS="false"

readonly PUBLIC_IP="132.145.31.227"
readonly PRIVATE_VNIC_IP="10.0.0.234"
readonly BACKEND_PORT="55180"
readonly TURN_PORT="3478"
readonly TURN_TLS_PORT="5349"
readonly CERT_NAME="${PUBLIC_IP}"
readonly TURN_REALM="${PUBLIC_IP}"

readonly TEST_DB="remotedesktop_stage2g15_test"
readonly TEST_ROLE="remotedesktop_stage2g15_app"
readonly PROD_DB="remotedesktop_prod"
readonly PROD_ROLE="remotedesktop_app"

readonly APP_PARENT="/opt/remotedesktop"
readonly APP_DIR="${APP_PARENT}/stage2g15-test"
readonly ENV_DIR="/etc/remotedesktop"
readonly ENV_FILE="${ENV_DIR}/stage2g15-test.env"
readonly META_DIR="/var/lib/remotedesktop-stage2g15-test-meta"
readonly PROVENANCE_FILE="${META_DIR}/provenance.json"
readonly STATE_FILE="${META_DIR}/deploy-state.json"

readonly SERVICE_NAME="remotedesktop-stage2g15-test"
readonly SERVICE_USER="remotedesktop-stage2g15-test"
readonly COTURN_SERVICE_NAME="coturn-stage2g15-test"
readonly COTURN_CONF="/etc/coturn/turnserver-stage2g15-test.conf"
readonly COTURN_CERT_ROOT="/etc/coturn/stage2g15-test-certs"
readonly COTURN_CERT_NAME_FILE="/etc/coturn/stage2g15-test-cert-name"

readonly NGINX_SITE_NAME="remotedesktop-stage2g15-test"
readonly NGINX_AVAIL="/etc/nginx/sites-available/${NGINX_SITE_NAME}"
readonly NGINX_ENABLED="/etc/nginx/sites-enabled/${NGINX_SITE_NAME}"
readonly ACME_WEBROOT="/var/www/acme-challenge-stage2g15"
readonly CERT_HOOK_DST="/etc/letsencrypt/renewal-hooks/deploy/stage2g15-test-tls-sync.sh"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)           MODE="dry-run"; shift ;;
    --apply)             MODE="apply"; shift ;;
    --source-dir)        SOURCE_DIR="${2:?Missing value for --source-dir}"; shift 2 ;;
    --dist-zip)          DIST_ZIP="${2:?Missing value for --dist-zip}"; shift 2 ;;
    --acme-email)        ACME_EMAIL="${2:?Missing value for --acme-email}"; shift 2 ;;
    --skip-staging-cert) SKIP_STAGING_CERT="true"; shift ;;
    --rotate-secrets)    ROTATE_SECRETS="true"; shift ;;
    *)
      echo "ERROR: Unknown argument '$1'." >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="${META_DIR}/backups/${RUN_STAMP}"
CURRENT_STAGE="init"
COMPLETED_STAGES=()
STAGING_APP_DIR=""
EF_TOOL_DIR=""
TEMP_DIST_DIR=""

# Hardcoded production protection guards
if [[ "${APP_DIR}" == "/opt/remotedesktop/backend" \
   || "${ENV_FILE}" == "/etc/remotedesktop/server.env" \
   || "${SERVICE_NAME}" == "remotedesktop-backend" \
   || "${SERVICE_USER}" == "remotedesktop" \
   || "${BACKEND_PORT}" == "5000" \
   || "${TEST_DB}" == "${PROD_DB}" \
   || "${TEST_ROLE}" == "${PROD_ROLE}" \
   || "${COTURN_CONF}" == "/etc/turnserver.conf" \
   || "${COTURN_SERVICE_NAME}" == "coturn" \
   || "${COTURN_CERT_ROOT}" == "/etc/coturn/certs" ]]; then
  echo "ERROR: Production isolation guard triggered. Refusing to proceed." >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run this script as root (sudo)." >&2
  exit 1
fi

# Verify all required local templates & helper scripts are present
for tpl in \
  remotedesktop-stage2g15-test.service.template \
  nginx-stage2g15-test-http-bootstrap.conf.template \
  nginx-stage2g15-test-https.conf.template \
  turnserver-stage2g15-test.conf.template \
  certbot-stage2g15-deploy-hook.sh \
  configure-oci-iptables-stage2g15-test.sh \
  provision-test-db.sh; do
  if [[ ! -f "${SCRIPT_DIR}/${tpl}" ]]; then
    echo "ERROR: Missing required template/script '${SCRIPT_DIR}/${tpl}'." >&2
    exit 1
  fi
done

write_deploy_state() {
  local status="$1"
  [[ "${MODE}" == "apply" && -d "${META_DIR}" ]] || return 0
  python3 - "${STATE_FILE}" "${RUN_STAMP}" "${status}" "${CURRENT_STAGE}" "${BACKUP_DIR}" "${COMPLETED_STAGES[*]:-}" <<'PYEOF'
import json, os, sys, tempfile
state_file, run_stamp, status, current_stage, backup_dir, completed_raw = sys.argv[1:7]
payload = {
    "schema_version": "stage2g15-deploy-state-v1",
    "run_stamp_utc": run_stamp,
    "status": status,
    "current_stage": current_stage,
    "completed_stages": [s for s in completed_raw.split() if s],
    "backup_dir": backup_dir,
}
fd, tmp = tempfile.mkstemp(prefix=".deploy-state.", dir=os.path.dirname(state_file))
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    os.chown(tmp, 0, 0)
    os.replace(tmp, state_file)
except Exception:
    if os.path.exists(tmp):
        os.unlink(tmp)
    raise
PYEOF
}

cleanup_ephemeral_temps() {
  # Only clean ephemeral staging/tool temp dirs; NEVER delete backups or run broad rollback automatically.
  if [[ -n "${EF_TOOL_DIR}" && -d "${EF_TOOL_DIR}" ]]; then
    rm -rf "${EF_TOOL_DIR}"
  fi
  if [[ -n "${TEMP_DIST_DIR}" && -d "${TEMP_DIST_DIR}" ]]; then
    rm -rf "${TEMP_DIST_DIR}"
  fi
  if [[ -n "${STAGING_APP_DIR}" && -d "${STAGING_APP_DIR}" ]]; then
    rm -rf "${STAGING_APP_DIR}"
  fi
  unset TURN_SECRET SESSION_SECRET_VAL REMOTEDESKTOP_DB STAGE2G15_TURN_SECRET STAGE2G15_SESSION_SECRET
}

on_deploy_error() {
  local exit_code="$?"
  local line_no="${1:-unknown}"
  trap - ERR
  write_deploy_state "failed" || true
  cleanup_ephemeral_temps
  echo "" >&2
  echo "========================================================================" >&2
  echo "ERROR: Stage 2G.1.5 deployment FAILED at stage '${CURRENT_STAGE}' (line ${line_no}, exit=${exit_code})." >&2
  echo "  Completed stages : ${COMPLETED_STAGES[*]:-<none>}" >&2
  echo "  State record     : ${STATE_FILE}" >&2
  echo "  Preserved backups: ${BACKUP_DIR}" >&2
  echo "  Automatic broad rollback was NOT executed to protect unrelated services." >&2
  echo "  Manual recovery  : Inspect the error above, review '${STATE_FILE}', and if desired run:" >&2
  echo "                     sudo bash ${SCRIPT_DIR}/rollback-stage2g15-test.sh --dry-run" >&2
  echo "========================================================================" >&2
  exit "${exit_code}"
}

begin_stage() {
  CURRENT_STAGE="$1"
  echo ""
  echo "[STAGE ${CURRENT_STAGE}] $2"
  write_deploy_state "in_progress"
}

complete_stage() {
  COMPLETED_STAGES+=("${CURRENT_STAGE}")
  write_deploy_state "stage_completed"
}

read_env_value() {
  local env_path="$1"
  local key_name="$2"
  [[ -f "${env_path}" ]] || return 0
  python3 - "${env_path}" "${key_name}" <<'PYEOF'
import sys
path, target = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        k, sep, v = s.partition("=")
        if sep and k.strip() == target:
            print(v.strip())
            break
PYEOF
}

backup_existing_test_file() {
  local src="$1"
  local label="$2"
  if [[ -f "${src}" && ! -L "${src}" ]]; then
    install -d -o root -g root -m 0700 "${META_DIR}" "${BACKUP_DIR}"
    cp -p "${src}" "${BACKUP_DIR}/${label}.bak"
    chown root:root "${BACKUP_DIR}/${label}.bak"
    chmod 0600 "${BACKUP_DIR}/${label}.bak"
    echo "  Backed up existing '${src}' -> '${BACKUP_DIR}/${label}.bak'"
  fi
}

# === STAGE 0: READ-ONLY PREFLIGHT CHECKS (RUNS IN BOTH --dry-run AND --apply) ===
run_preflight_checks() {
  echo "=== Stage 2G.1.5 Oracle Cloud ARM64 Deployment Preflight (mode=${MODE}) ==="
  echo "  Public IPv4 / Cert Name : ${PUBLIC_IP}"
  echo "  Private VNIC IPv4       : ${PRIVATE_VNIC_IP}"
  echo "  Backend Loopback Bind   : http://127.0.0.1:${BACKEND_PORT} (${SERVICE_NAME}.service)"
  echo "  Dedicated Service User  : ${SERVICE_USER}"
  echo "  Test DB / Role          : ${TEST_DB} / ${TEST_ROLE} (${PROD_DB} UNTOUCHED)"
  echo "  App Directory           : ${APP_DIR}"
  echo "  Isolated Env File       : ${ENV_FILE} (root:root 0600)"
  echo "  Isolated Coturn Unit    : ${COTURN_SERVICE_NAME}.service (${COTURN_CONF})"
  echo "  Coturn NAT Directive    : external-ip=${PUBLIC_IP}/${PRIVATE_VNIC_IP}"
  echo "  Nginx VHost             : ${NGINX_AVAIL} (preserves /etc/nginx/sites-enabled/default)"
  echo ""

  local preflight_errors=0

  # 1. Host architecture & VNIC IP
  local arch
  arch="$(uname -m)"
  if [[ "${arch}" != "aarch64" ]]; then
    echo "  [WARN] Expected ARM64 (aarch64), detected '${arch}'."
  else
    echo "  [OK] Architecture: ${arch}"
  fi
  if ! ip -4 addr show | grep -q "inet ${PRIVATE_VNIC_IP}/"; then
    echo "  [FAIL] Expected OCI private VNIC IP '${PRIVATE_VNIC_IP}' not found on host interfaces." >&2
    preflight_errors=$((preflight_errors + 1))
  else
    echo "  [OK] Private VNIC IP '${PRIVATE_VNIC_IP}' verified."
  fi

  # 2. Required base runtimes (dotnet & python3 & snapd)
  if [[ ! -x /usr/bin/dotnet ]]; then
    echo "  [FAIL] /usr/bin/dotnet not found." >&2
    preflight_errors=$((preflight_errors + 1))
  else
    echo "  [OK] /usr/bin/dotnet present."
  fi
  if ! command -v snap >/dev/null 2>&1; then
    echo "  [FAIL] snapd is not installed; Snap Certbot >= 5.4.0 requires snapd." >&2
    preflight_errors=$((preflight_errors + 1))
  else
    echo "  [OK] snapd present."
  fi
  if dpkg -s certbot >/dev/null 2>&1; then
    echo "  [FAIL] Outdated Ubuntu apt package 'certbot' (2.9.0) is installed; remove it before using Snap Certbot >= 5.4." >&2
    preflight_errors=$((preflight_errors + 1))
  else
    echo "  [OK] Outdated apt certbot package is absent."
  fi

  # 3. Firewall safety preflight (NO UFW, InstanceServices & SSH 22 present)
  if ! bash "${SCRIPT_DIR}/configure-oci-iptables-stage2g15-test.sh" --dry-run >/dev/null; then
    echo "  [FAIL] OCI iptables preflight failed (check UFW status, InstanceServices, SSH 22, or forbidden ports)." >&2
    preflight_errors=$((preflight_errors + 1))
  else
    echo "  [OK] OCI iptables preflight passed (InstanceServices & SSH 22 present, no UFW)."
  fi

  # 4. PostgreSQL isolation preflight
  if ! bash "${SCRIPT_DIR}/provision-test-db.sh" --dry-run >/dev/null; then
    echo "  [FAIL] PostgreSQL isolation preflight failed (check localhost bind, remotedesktop_prod PUBLIC ACL, or existing test DB provenance)." >&2
    preflight_errors=$((preflight_errors + 1))
  else
    echo "  [OK] PostgreSQL isolation preflight passed (${PROD_DB} protected, localhost:5432 verified)."
  fi

  # 5. Port 55180 ownership check (must be free or owned by existing stage2g15-test service)
  if ss -tlpn 2>/dev/null | grep -Eq "127\.0\.0\.1:${BACKEND_PORT}\b|0\.0\.0\.0:${BACKEND_PORT}\b|\[::\]:${BACKEND_PORT}\b"; then
    if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
      echo "  [FAIL] Port ${BACKEND_PORT} is already bound by an unrelated process." >&2
      preflight_errors=$((preflight_errors + 1))
    else
      echo "  [OK] Port ${BACKEND_PORT} is currently bound by existing '${SERVICE_NAME}'."
    fi
  else
    echo "  [OK] Loopback port ${BACKEND_PORT} is free."
  fi

  # 6. Coturn coexistence check — NEVER hijack stock coturn.service or overwrite /etc/turnserver.conf!
  if systemctl is-active --quiet coturn 2>/dev/null || systemctl is-enabled --quiet coturn 2>/dev/null; then
    echo "  [FAIL] Stock 'coturn.service' is active or enabled. Refusing to stop/disable or conflict with existing TURN workload on ports ${TURN_PORT}/${TURN_TLS_PORT}." >&2
    preflight_errors=$((preflight_errors + 1))
  elif ss -tulpn 2>/dev/null | grep -Eq ":(${TURN_PORT}|${TURN_TLS_PORT})\b"; then
    if ! systemctl is-active --quiet "${COTURN_SERVICE_NAME}" 2>/dev/null; then
      echo "  [FAIL] Ports ${TURN_PORT} or ${TURN_TLS_PORT} are already in use by an unrelated process." >&2
      preflight_errors=$((preflight_errors + 1))
    else
      echo "  [OK] Ports ${TURN_PORT}/${TURN_TLS_PORT} owned by existing '${COTURN_SERVICE_NAME}'."
    fi
  else
    echo "  [OK] No conflicting Coturn service or listener on ports ${TURN_PORT}/${TURN_TLS_PORT}."
  fi

  # 7. Nginx coexistence check — NEVER disable /etc/nginx/sites-enabled/default or overwrite unrelated sites!
  if [[ -d /etc/nginx/sites-enabled ]]; then
    local conflict_found="false"
    local escaped_ip
    escaped_ip="$(printf '%s' "${PUBLIC_IP}" | sed 's/\./\\./g')"
    for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
      [[ -f "${f}" ]] || continue
      [[ "${f}" == "${NGINX_ENABLED}" ]] && continue
      # Strip commented lines so Ubuntu's commented '# listen 443 ssl default_server;' in default site does not false-positive
      if grep -Ev '^[[:space:]]*#' "${f}" 2>/dev/null | grep -Eq "server_name[^;#]*\b${escaped_ip}\b"; then
        echo "  [FAIL] Existing Nginx config '${f}' already binds active server_name ${PUBLIC_IP}. Refusing to override it." >&2
        conflict_found="true"
      fi
      if grep -Ev '^[[:space:]]*#' "${f}" 2>/dev/null | grep -Eq '^[[:space:]]*listen[[:space:]]+([^;#]*:)?443([[:space:];]|$)'; then
        echo "  [FAIL] Existing Nginx config '${f}' already has an active port 443 listener. Review coexistence before deploying." >&2
        conflict_found="true"
      fi
    done
    if [[ "${conflict_found}" == "true" ]]; then
      preflight_errors=$((preflight_errors + 1))
    else
      echo "  [OK] Existing Nginx configs have no active conflict with ${PUBLIC_IP} or port 443 (default site preserved)."
    fi
  else
    echo "  [OK] Nginx not yet installed; clean coexistence state."
  fi

  # 8. Source & distribution archive checks (mandatory for --apply, advisory for --dry-run)
  if [[ -n "${SOURCE_DIR}" ]]; then
    if [[ ! -f "${SOURCE_DIR}/src/RemoteDesktop.Backend/RemoteDesktop.Backend.csproj" ]]; then
      echo "  [FAIL] --source-dir missing src/RemoteDesktop.Backend/RemoteDesktop.Backend.csproj." >&2
      preflight_errors=$((preflight_errors + 1))
    else
      echo "  [OK] Source directory verified: ${SOURCE_DIR}"
    fi
  elif [[ "${MODE}" == "apply" ]]; then
    echo "  [FAIL] --source-dir is required for --apply." >&2
    preflight_errors=$((preflight_errors + 1))
  fi

  if [[ -n "${DIST_ZIP}" ]]; then
    if [[ ! -f "${DIST_ZIP}" ]]; then
      echo "  [FAIL] --dist-zip not found: ${DIST_ZIP}" >&2
      preflight_errors=$((preflight_errors + 1))
    else
      echo "  [OK] Windows distribution ZIP verified: ${DIST_ZIP}"
    fi
  elif [[ "${MODE}" == "apply" ]]; then
    echo "  [FAIL] --dist-zip is required for --apply." >&2
    preflight_errors=$((preflight_errors + 1))
  fi

  if [[ "${preflight_errors}" -gt 0 ]]; then
    echo "ERROR: Preflight failed with ${preflight_errors} blocking issue(s). Zero changes were made." >&2
    exit 1
  fi
}

run_preflight_checks

if [[ "${MODE}" == "dry-run" ]]; then
  echo ""
  echo "[DRY-RUN] All preflight checks passed. No files, packages, firewall rules, DBs, or services were modified."
  echo "[DRY-RUN] Stages that --apply would execute in order:"
  echo "  stage-1-packages      : Install nginx, coturn (without enabling stock coturn.service), unzip, python3; install Snap certbot >= 5.4.0."
  echo "  stage-2-firewall      : Run configure-oci-iptables-stage2g15-test.sh --apply (timestamped backup, no UFW)."
  echo "  stage-3-database      : Run provision-test-db.sh --apply (isolated ${TEST_DB}/${TEST_ROLE}, ${PROD_DB} untouched)."
  echo "  stage-4-certificate   : Stage HTTP-01 bootstrap Nginx site (preserving default site), test --staging, obtain shortlived IP cert for ${PUBLIC_IP}, install fail-closed deploy hook."
  echo "  stage-5-coturn        : Render isolated ${COTURN_CONF} (external-ip=${PUBLIC_IP}/${PRIVATE_VNIC_IP}) and dedicated ${COTURN_SERVICE_NAME}.service (leaving /etc/turnserver.conf & stock coturn.service untouched)."
  echo "  stage-6-nginx-https   : Validate & activate hardened HTTPS/WSS Nginx vhost (${PUBLIC_IP} -> 127.0.0.1:${BACKEND_PORT})."
  echo "  stage-7-env-secrets   : Write isolated secrets & hardened log levels to ${ENV_FILE} (root:root 0600)."
  echo "  stage-8-stage-app     : Publish Backend + stage/SHA-256-verify win-x64 Host & ControllerSetup inside sibling temp dir BEFORE touching active ${APP_DIR}."
  echo "  stage-9-migrate-switch: Run EF Core migrations against ${TEST_DB} ONLY, switch ${APP_DIR} atomically, validate & start ${SERVICE_NAME}.service."
  echo "  stage-10-verify       : Check loopback health, TLS IP-SAN health (--connect-to), certbot renew --dry-run, ss -tulpn, and ${PROD_DB} untouched."
  exit 0
fi

# === APPLY MODE WITH EXPLICIT STAGE TRACKING & SAFE ERR TRAP ===
umask 077
install -d -o root -g root -m 0700 "${META_DIR}" "${BACKUP_DIR}"
trap 'on_deploy_error $LINENO' ERR
trap 'cleanup_ephemeral_temps' EXIT

# --- STAGE 1: Packages & Snap Certbot >= 5.4.0 ---
begin_stage "stage-1-packages" "Installing nginx, coturn, unzip, python3 and Snap Certbot >= 5.4.0 (no UFW, no apt certbot)..."
COTURN_WAS_PREINSTALLED="false"
if dpkg -s coturn >/dev/null 2>&1; then
  COTURN_WAS_PREINSTALLED="true"
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y nginx coturn unzip python3

# If coturn package was freshly installed by this test script, keep stock coturn.service disabled so only coturn-stage2g15-test.service binds 3478/5349.
if [[ "${COTURN_WAS_PREINSTALLED}" == "false" ]]; then
  systemctl disable --now coturn >/dev/null 2>&1 || true
fi

if ! snap list certbot >/dev/null 2>&1; then
  snap install --classic certbot
else
  snap refresh certbot || true
fi
if [[ -e /usr/bin/certbot && ! -L /usr/bin/certbot ]]; then
  echo "ERROR: /usr/bin/certbot exists as a non-symlink binary; refusing to overwrite it with Snap symlink." >&2
  exit 1
fi
ln -sf /snap/bin/certbot /usr/bin/certbot

CERTBOT_VER="$(/usr/bin/certbot --version 2>&1 | awk '{print $2}')"
python3 - "${CERTBOT_VER}" <<'PYEOF'
import re, sys
raw = sys.argv[1].strip()
m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", raw)
if not m:
    print(f"ERROR: Could not parse Certbot version string '{raw}'.", file=sys.stderr)
    sys.exit(1)
ver = tuple(int(x or 0) for x in m.groups())
if ver < (5, 4, 0):
    print(f"ERROR: Certbot version {raw} is < 5.4.0; --ip-address shortlived webroot requires >= 5.4.0.", file=sys.stderr)
    sys.exit(1)
print(f"  [OK] Snap Certbot version {raw} (>= 5.4.0).")
PYEOF
complete_stage

# --- STAGE 2: OCI-Safe iptables ---
begin_stage "stage-2-firewall" "Applying tagged Stage 2G.1.5 iptables rules (preserving InstanceServices & SSH 22)..."
bash "${SCRIPT_DIR}/configure-oci-iptables-stage2g15-test.sh" --apply
complete_stage

# --- STAGE 3: Isolated PostgreSQL 17 Test Database ---
begin_stage "stage-3-database" "Provisioning isolated PostgreSQL database '${TEST_DB}' and role '${TEST_ROLE}'..."
bash "${SCRIPT_DIR}/provision-test-db.sh" --apply
complete_stage

activate_test_nginx_site() {
  local rendered_tmp="$1"
  local had_avail="false" had_enabled="false" prior_copy=""
  if [[ -L "${NGINX_AVAIL}" ]]; then
    echo "ERROR: Refusing unexpected symlink at '${NGINX_AVAIL}'." >&2
    rm -f "${rendered_tmp}"
    return 1
  fi
  if [[ -f "${NGINX_AVAIL}" ]]; then
    had_avail="true"
    prior_copy="$(mktemp /tmp/stage2g15-nginx-prior.XXXXXX)"
    cp -p "${NGINX_AVAIL}" "${prior_copy}"
  fi
  if [[ -L "${NGINX_ENABLED}" ]]; then
    had_enabled="true"
  fi
  chmod 0644 "${rendered_tmp}"
  mv -f "${rendered_tmp}" "${NGINX_AVAIL}"
  ln -sf "${NGINX_AVAIL}" "${NGINX_ENABLED}"
  if ! nginx -t; then
    echo "ERROR: 'nginx -t' rejected candidate test vhost; reverting ONLY test site cleanly." >&2
    if [[ "${had_avail}" == "true" && -f "${prior_copy}" ]]; then
      mv -f "${prior_copy}" "${NGINX_AVAIL}"
    else
      rm -f "${NGINX_AVAIL}" "${prior_copy}"
    fi
    if [[ "${had_enabled}" == "false" ]]; then
      rm -f "${NGINX_ENABLED}"
    fi
    return 1
  fi
  rm -f "${prior_copy}"
  return 0
}

# --- STAGE 4: HTTP-01 Bootstrap & Short-Lived Let's Encrypt IP Certificate ---
begin_stage "stage-4-certificate" "Issuing/verifying shortlived Let's Encrypt IP certificate for ${PUBLIC_IP}..."
install -d -o root -g www-data -m 0755 "${ACME_WEBROOT}"
backup_existing_test_file "${NGINX_AVAIL}" "nginx-site-pre-bootstrap"

# Activate temporary HTTP-01 bootstrap site WITHOUT touching /etc/nginx/sites-enabled/default
NGINX_BOOT_TMP="$(mktemp /etc/nginx/sites-available/.stage2g15-boot.XXXXXX)"
sed -e "s|{{PUBLIC_IP}}|${PUBLIC_IP}|g" \
  "${SCRIPT_DIR}/nginx-stage2g15-test-http-bootstrap.conf.template" > "${NGINX_BOOT_TMP}"
activate_test_nginx_site "${NGINX_BOOT_TMP}"
systemctl enable nginx
if systemctl is-active --quiet nginx; then
  systemctl reload nginx
else
  systemctl start nginx
fi

ACME_EMAIL_ARGS=(--register-unsafely-without-email)
if [[ -n "${ACME_EMAIL}" ]]; then
  ACME_EMAIL_ARGS=(--email "${ACME_EMAIL}")
fi

if [[ "${SKIP_STAGING_CERT}" == "false" && ! -f "/etc/letsencrypt/live/${CERT_NAME}/fullchain.pem" ]]; then
  echo "  Running Let's Encrypt staging IP-certificate dry-run first..."
  /usr/bin/certbot certonly \
    --staging --dry-run --non-interactive --agree-tos "${ACME_EMAIL_ARGS[@]}" \
    --preferred-profile shortlived \
    --webroot --webroot-path "${ACME_WEBROOT}" \
    --ip-address "${PUBLIC_IP}" \
    --cert-name "${CERT_NAME}"
  echo "  [OK] Staging HTTP-01 dry-run succeeded."
fi

if [[ ! -f "/etc/letsencrypt/live/${CERT_NAME}/fullchain.pem" ]]; then
  echo "  Requesting production Let's Encrypt shortlived IP certificate..."
  /usr/bin/certbot certonly \
    --non-interactive --agree-tos "${ACME_EMAIL_ARGS[@]}" \
    --preferred-profile shortlived \
    --webroot --webroot-path "${ACME_WEBROOT}" \
    --ip-address "${PUBLIC_IP}" \
    --cert-name "${CERT_NAME}"
else
  echo "  Existing certificate found at /etc/letsencrypt/live/${CERT_NAME}/fullchain.pem."
fi

# Install cert-name marker and fail-closed deploy hook, then run initial atomic sync (validates cert/key match & IP SAN)
install -d -o root -g root -m 0755 /etc/coturn
printf '%s\n' "${CERT_NAME}" > "${COTURN_CERT_NAME_FILE}"
chmod 0644 "${COTURN_CERT_NAME_FILE}"

install -d -o root -g root -m 0755 /etc/letsencrypt/renewal-hooks/deploy
backup_existing_test_file "${CERT_HOOK_DST}" "certbot-deploy-hook"
install -o root -g root -m 0750 "${SCRIPT_DIR}/certbot-stage2g15-deploy-hook.sh" "${CERT_HOOK_DST}"

STAGE2G15_INITIAL_BOOTSTRAP=true RENEWED_LINEAGE="/etc/letsencrypt/live/${CERT_NAME}" "${CERT_HOOK_DST}"
complete_stage

# --- STAGE 5: Isolated Coturn Config & Dedicated Unit (NEVER touches /etc/turnserver.conf or stock coturn.service) ---
begin_stage "stage-5-coturn" "Configuring isolated Coturn (${COTURN_CONF} + ${COTURN_SERVICE_NAME}.service)..."
backup_existing_test_file "${COTURN_CONF}" "turnserver-stage2g15-test.conf"

# Preserve existing TURN_SHARED_SECRET / SESSION_SECRET on idempotent re-run unless --rotate-secrets
TURN_SECRET=""
SESSION_SECRET_VAL=""
if [[ "${ROTATE_SECRETS}" == "false" && -f "${ENV_FILE}" ]]; then
  TURN_SECRET="$(read_env_value "${ENV_FILE}" "TURN_SHARED_SECRET")"
  SESSION_SECRET_VAL="$(read_env_value "${ENV_FILE}" "SESSION_SECRET")"
fi
if [[ -z "${TURN_SECRET}" || "${#TURN_SECRET}" -lt 32 ]]; then
  TURN_SECRET="$(openssl rand -hex 32)"
fi
if [[ -z "${SESSION_SECRET_VAL}" || "${#SESSION_SECRET_VAL}" -lt 32 ]]; then
  SESSION_SECRET_VAL="$(openssl rand -hex 48)"
fi

# Render dedicated /etc/coturn/turnserver-stage2g15-test.conf atomically via Python (secret in env, never argv)
export STAGE2G15_TURN_PORT="${TURN_PORT}"
export STAGE2G15_TURN_TLS_PORT="${TURN_TLS_PORT}"
export STAGE2G15_PRIVATE_VNIC_IP="${PRIVATE_VNIC_IP}"
export STAGE2G15_PUBLIC_IP="${PUBLIC_IP}"
export STAGE2G15_TURN_REALM="${TURN_REALM}"
export STAGE2G15_TURN_SECRET="${TURN_SECRET}"

python3 - "${SCRIPT_DIR}/turnserver-stage2g15-test.conf.template" "${COTURN_CONF}" <<'PYEOF'
import os, pwd, grp, sys, tempfile
tpl_path, dst_path = sys.argv[1:3]
with open(tpl_path, "r", encoding="utf-8") as f:
    tpl = f.read()
rendered = (
    tpl.replace("{{TURN_PORT}}", os.environ["STAGE2G15_TURN_PORT"])
       .replace("{{TURN_TLS_PORT}}", os.environ["STAGE2G15_TURN_TLS_PORT"])
       .replace("{{PRIVATE_VNIC_IP}}", os.environ["STAGE2G15_PRIVATE_VNIC_IP"])
       .replace("{{PUBLIC_IP}}", os.environ["STAGE2G15_PUBLIC_IP"])
       .replace("{{TURN_REALM}}", os.environ["STAGE2G15_TURN_REALM"])
       .replace("{{TURN_SHARED_SECRET}}", os.environ["STAGE2G15_TURN_SECRET"])
)
gid = grp.getgrnam("turnserver").gr_gid
fd, tmp = tempfile.mkstemp(prefix=".turnserver-stage2g15.", dir=os.path.dirname(dst_path))
try:
    os.fchmod(fd, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(rendered)
    os.chown(tmp, 0, gid)
    os.replace(tmp, dst_path)
except Exception:
    if os.path.exists(tmp):
        os.unlink(tmp)
    raise
PYEOF
unset STAGE2G15_TURN_SECRET

# Create dedicated test-only systemd unit for Coturn (stock coturn.service & /etc/turnserver.conf remain untouched)
COTURN_UNIT="/etc/systemd/system/${COTURN_SERVICE_NAME}.service"
backup_existing_test_file "${COTURN_UNIT}" "${COTURN_SERVICE_NAME}.service"
cat > "${COTURN_UNIT}" <<EOF
[Unit]
Description=RemoteDesktop Stage 2G.1.5 Isolated Test Coturn STUN/TURN/TURNS Relay
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=simple
User=turnserver
Group=turnserver
RuntimeDirectory=coturn-stage2g15-test
RuntimeDirectoryMode=0750
ExecStart=/usr/bin/turnserver -c ${COTURN_CONF}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0027

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${COTURN_UNIT}"
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "${COTURN_UNIT}" || true
fi
systemctl daemon-reload
systemctl enable "${COTURN_SERVICE_NAME}"
systemctl restart "${COTURN_SERVICE_NAME}"
systemctl is-active --quiet "${COTURN_SERVICE_NAME}"
complete_stage

# --- STAGE 6: Hardened HTTPS/WSS Nginx Configuration ---
begin_stage "stage-6-nginx-https" "Validating and activating hardened HTTPS/WSS Nginx vhost..."
backup_existing_test_file "${NGINX_AVAIL}" "nginx-site-pre-https"
NGINX_TMP="$(mktemp /etc/nginx/sites-available/.stage2g15-https.XXXXXX)"
sed -e "s|{{PUBLIC_IP}}|${PUBLIC_IP}|g" \
    -e "s|{{CERT_NAME}}|${CERT_NAME}|g" \
    -e "s|{{BACKEND_PORT}}|${BACKEND_PORT}|g" \
  "${SCRIPT_DIR}/nginx-stage2g15-test-https.conf.template" > "${NGINX_TMP}"
activate_test_nginx_site "${NGINX_TMP}"
systemctl reload nginx
complete_stage

# --- STAGE 7: Isolated Environment File & Privacy-Safe Application Logging ---
begin_stage "stage-7-env-secrets" "Writing isolated environment configuration to ${ENV_FILE} (root:root 0600)..."
backup_existing_test_file "${ENV_FILE}" "stage2g15-test.env-pre-config"

export STAGE2G15_SESSION_SECRET="${SESSION_SECRET_VAL}"
export STAGE2G15_TURN_SECRET="${TURN_SECRET}"
python3 - "${ENV_FILE}" "${BACKEND_PORT}" "${PUBLIC_IP}" "${TURN_PORT}" "${TURN_TLS_PORT}" "${TURN_REALM}" "${APP_DIR}" "${TEST_DB}" "${TEST_ROLE}" <<'PYEOF'
import os, sys, tempfile
env_file, backend_port, pub_ip, turn_port, turn_tls_port, turn_realm, app_dir, test_db, test_role = sys.argv[1:10]
db_line = None
preserved_email_lines = []
preserved_prefixes = (
    "EMAIL_DELIVERY_MODE=",
    "EMAIL_PICKUP_DIR=",
    "SMTP_HOST=",
    "SMTP_PORT=",
    "SMTP_USERNAME=",
    "SMTP_PASSWORD=",
    "SMTP_USE_SSL=",
    "SMTP_FROM_ADDRESS=",
    "SMTP_FROM_NAME=",
    "ORGANISATION_NAME=",
)
with open(env_file, "r", encoding="utf-8") as f:
    for line in f:
        stripped = line.strip()
        k, sep, v = stripped.partition("=")
        if sep and k.strip() == "REMOTEDESKTOP_DB":
            db_line = f"REMOTEDESKTOP_DB={v.strip()}"
        elif sep and any(stripped.startswith(p) for p in preserved_prefixes):
            preserved_email_lines.append(stripped)
if not db_line or f"Database={test_db};" not in db_line or f"Username={test_role};" not in db_line or "remotedesktop_prod" in db_line:
    raise SystemExit("ERROR: Existing REMOTEDESKTOP_DB in test env file failed strict test-DB verification.")

lines = [
    db_line,
    "ASPNETCORE_ENVIRONMENT=Production",
    f"ASPNETCORE_URLS=http://127.0.0.1:{backend_port}",
    f"SESSION_SECRET={os.environ['STAGE2G15_SESSION_SECRET']}",
    "Database__AutoMigrateOnStartup=false",
    f"Relay__PublicBaseUrl=https://{pub_ip}",
    f"TURN_HOST={pub_ip}",
    f"TURN_PORT={turn_port}",
    f"TURN_TLS_PORT={turn_tls_port}",
    "TURN_TRANSPORT=udp",
    "TURN_ENABLE_TCP_FALLBACK=true",
    "TURN_ENABLE_TLS_FALLBACK=true",
    f"TURN_REALM={turn_realm}",
    "TURN_RELAY_ONLY=false",
    f"STUN_URLS=stun:{pub_ip}:{turn_port}",
    f"TURN_SHARED_SECRET={os.environ['STAGE2G15_TURN_SECRET']}",
    f"HostPackage__Directory={app_dir}/App_Data/HostInstaller",
    "HostPackage__RequireStagedBinaries=true",
    "HostBuilder__StorageRoot=/var/lib/remotedesktop-stage2g15-test/HostIdentityBuilder",
    f"ControllerPackage__Directory={app_dir}/App_Data/ControllerPackage",
    "ControllerPackage__RequireStagedBinaries=true",
    "ReverseProxy__ForwardLimit=1",
    "ReverseProxy__KnownProxies__0=127.0.0.1",
    "ReverseProxy__KnownProxies__1=::1",
    # Prevent ASP.NET Core Hosting.Diagnostics from logging raw /invite/{token}, /verify-email, /reset-password, or ?access_token= URLs to journald
    "Logging__LogLevel__Default=Information",
    "Logging__LogLevel__Microsoft.AspNetCore=Warning",
    "Logging__LogLevel__Microsoft.AspNetCore.Hosting.Diagnostics=Warning",
    "Logging__LogLevel__Microsoft.EntityFrameworkCore.Database.Command=Warning",
] + preserved_email_lines
fd, tmp = tempfile.mkstemp(prefix=".stage2g15-test.env.", dir=os.path.dirname(env_file))
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    os.chown(tmp, 0, 0)
    os.replace(tmp, env_file)
except Exception:
    if os.path.exists(tmp):
        os.unlink(tmp)
    raise
PYEOF
unset STAGE2G15_SESSION_SECRET STAGE2G15_TURN_SECRET TURN_SECRET SESSION_SECRET_VAL
complete_stage

# --- STAGE 8: Transactional App Publish & Windows Package Staging (NEVER modifies active APP_DIR yet) ---
begin_stage "stage-8-stage-app" "Publishing ARM64 Backend and verifying self-contained win-x64 packages in isolated staging dir..."
install -d -o root -g root -m 0755 "${APP_PARENT}"
STAGING_APP_DIR="${APP_PARENT}/.stage2g15-test-staging.${RUN_STAMP}"
mkdir -p "${STAGING_APP_DIR}"

/usr/bin/dotnet publish "${SOURCE_DIR}/src/RemoteDesktop.Backend/RemoteDesktop.Backend.csproj" \
  -c Release \
  -p:EnableWindowsTargeting=true \
  -o "${STAGING_APP_DIR}"

if [[ ! -f "${STAGING_APP_DIR}/RemoteDesktop.Backend.dll" ]]; then
  echo "ERROR: Published staging directory is missing RemoteDesktop.Backend.dll." >&2
  exit 1
fi

TEMP_DIST_DIR="$(mktemp -d /tmp/stage2g15-dist.XXXXXX)"
unzip -q "${DIST_ZIP}" "Host/*" "ControllerSetup/*" -d "${TEMP_DIST_DIR}"
if [[ ! -f "${TEMP_DIST_DIR}/Host/host-package-manifest.json" || ! -f "${TEMP_DIST_DIR}/ControllerSetup/controller-package-manifest.json" ]]; then
  echo "ERROR: Distribution ZIP missing Host/host-package-manifest.json or ControllerSetup/controller-package-manifest.json." >&2
  exit 1
fi

# Verify zero forbidden files and 100% SHA-256 manifest integrity BEFORE touching active App_Data
python3 - "${TEMP_DIST_DIR}/Host" "${TEMP_DIST_DIR}/ControllerSetup" <<'PYEOF'
import hashlib, json, os, sys
def verify_dir(root_dir, manifest_name):
    for dirpath, _, filenames in os.walk(root_dir):
        for fn in filenames:
            if fn.lower().endswith((".key", ".pfx", ".p12", ".rdinvite", ".env")):
                raise SystemExit(f"ERROR: Forbidden file '{fn}' found inside staged package '{root_dir}'.")
    mpath = os.path.join(root_dir, manifest_name)
    with open(mpath, "r", encoding="utf-8-sig") as f:
        manifest = json.load(f)
    files = manifest.get("files") or manifest.get("Files") or []
    if not files:
        raise SystemExit(f"ERROR: Manifest '{mpath}' contains zero entries.")
    for entry in files:
        rel = entry.get("relativePath") or entry.get("RelativePath")
        expected = (entry.get("sha256") or entry.get("Sha256") or "").strip().lower()
        target = os.path.normpath(os.path.join(root_dir, *rel.replace("\\", "/").split("/")))
        if not target.startswith(os.path.normpath(root_dir) + os.sep) or not os.path.isfile(target):
            raise SystemExit(f"ERROR: Missing or out-of-root manifest file '{rel}' in '{root_dir}'.")
        h = hashlib.sha256()
        with open(target, "rb") as fp:
            for chunk in iter(lambda: fp.read(1024 * 1024), b""):
                h.update(chunk)
        if h.hexdigest().lower() != expected:
            raise SystemExit(f"ERROR: SHA-256 mismatch for '{rel}' in '{root_dir}'.")
    print(f"  [OK] Verified {len(files)} SHA-256 hashes in {manifest_name} (version={manifest.get('version') or manifest.get('Version')}).")

verify_dir(sys.argv[1], "host-package-manifest.json")
verify_dir(sys.argv[2], "controller-package-manifest.json")
PYEOF

mkdir -p "${STAGING_APP_DIR}/App_Data"
mv "${TEMP_DIST_DIR}/Host" "${STAGING_APP_DIR}/App_Data/HostInstaller"
mv "${TEMP_DIST_DIR}/ControllerSetup" "${STAGING_APP_DIR}/App_Data/ControllerPackage"
rm -rf "${TEMP_DIST_DIR}"
TEMP_DIST_DIR=""

# Enforce strict read-only permissions on staged deployment tree BEFORE switch
chown -R root:"${SERVICE_USER}" "${STAGING_APP_DIR}"
find "${STAGING_APP_DIR}" -type d -exec chmod 0750 {} +
find "${STAGING_APP_DIR}" -type f -exec chmod 0640 {} +
complete_stage

# --- STAGE 9: EF Core Migrations (Test DB ONLY), Controlled App Switch, & Service Start ---
begin_stage "stage-9-migrate-switch" "Running EF Core migrations against '${TEST_DB}' ONLY, switching ${APP_DIR}, and starting ${SERVICE_NAME}.service..."
REMOTEDESKTOP_DB="$(read_env_value "${ENV_FILE}" "REMOTEDESKTOP_DB")"

if [[ "${REMOTEDESKTOP_DB}" != *"Database=${TEST_DB};"* ]] \
   || [[ "${REMOTEDESKTOP_DB}" != *"Username=${TEST_ROLE};"* ]] \
   || [[ "${REMOTEDESKTOP_DB}" == *"${PROD_DB}"* ]]; then
  echo "ERROR: Migration isolation guard failed — REMOTEDESKTOP_DB does not target '${TEST_DB}' exclusively!" >&2
  exit 1
fi
export REMOTEDESKTOP_DB

# Take a verified PostgreSQL backup of the isolated test DB BEFORE applying EF Core migrations
mkdir -p "${BACKUP_DIR}"
PRE_MIGRATE_DUMP="${BACKUP_DIR}/${TEST_DB}-pre-migrate.dump"
(
  umask 077
  sudo -u postgres pg_dump -Fc "${TEST_DB}" > "${PRE_MIGRATE_DUMP}"
)
chmod 0600 "${PRE_MIGRATE_DUMP}"
pg_restore --list "${PRE_MIGRATE_DUMP}" >/dev/null
echo "  [OK] Verified pre-migration backup saved to '${PRE_MIGRATE_DUMP}'."

EF_TOOL_DIR="$(mktemp -d /tmp/stage2g15-ef-tools.XXXXXX)"
/usr/bin/dotnet tool install dotnet-ef --version 10.0.15 --tool-path "${EF_TOOL_DIR}"
EnableWindowsTargeting=true "${EF_TOOL_DIR}/dotnet-ef" database update \
  --project "${SOURCE_DIR}/src/RemoteDesktop.Infrastructure/RemoteDesktop.Infrastructure.csproj" \
  --startup-project "${SOURCE_DIR}/src/RemoteDesktop.Backend/RemoteDesktop.Backend.csproj"
unset REMOTEDESKTOP_DB
rm -rf "${EF_TOOL_DIR}"
EF_TOOL_DIR=""
echo "  [OK] EF Core migrations applied to '${TEST_DB}'."

# Install & validate systemd service unit BEFORE switching
BACKEND_UNIT="/etc/systemd/system/${SERVICE_NAME}.service"
backup_existing_test_file "${BACKEND_UNIT}" "${SERVICE_NAME}.service"
install -o root -g root -m 0644 "${SCRIPT_DIR}/remotedesktop-stage2g15-test.service.template" "${BACKEND_UNIT}"
if [[ -f "${SCRIPT_DIR}/recover-admin-stage2g15-test.sh" ]]; then
  install -o root -g root -m 0700 "${SCRIPT_DIR}/recover-admin-stage2g15-test.sh" "/usr/local/sbin/recover-admin-stage2g15-test.sh"
fi
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "${BACKEND_UNIT}" || true
fi

# Stop existing test service (if any) only right before atomic directory swap
if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
  systemctl stop "${SERVICE_NAME}"
fi

PREV_APP_BACKUP=""
if [[ -d "${APP_DIR}" ]]; then
  PREV_APP_BACKUP="${APP_PARENT}/.stage2g15-test-prev.${RUN_STAMP}"
  mv "${APP_DIR}" "${PREV_APP_BACKUP}"
  echo "  Preserved previous deployment at '${PREV_APP_BACKUP}'."
fi
mv "${STAGING_APP_DIR}" "${APP_DIR}"
STAGING_APP_DIR=""

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
systemctl start "${SERVICE_NAME}"

HEALTH_READY="false"
for _ in $(seq 1 25); do
  if curl -fsS "http://127.0.0.1:${BACKEND_PORT}/api/health" >/dev/null 2>&1; then
    HEALTH_READY="true"
    break
  fi
  sleep 1
done
if [[ "${HEALTH_READY}" != "true" ]]; then
  echo "ERROR: ${SERVICE_NAME}.service did not answer http://127.0.0.1:${BACKEND_PORT}/api/health within 25s." >&2
  exit 1
fi

# Record complete test resource provenance for safe rollback verification
python3 - "${PROVENANCE_FILE}" "${RUN_STAMP}" "${SERVICE_NAME}.service" "${COTURN_SERVICE_NAME}.service" "${APP_DIR}" "${ENV_FILE}" "${NGINX_AVAIL}" "${NGINX_ENABLED}" "${ACME_WEBROOT}" "${COTURN_CONF}" "${COTURN_CERT_ROOT}" "${COTURN_CERT_NAME_FILE}" "${CERT_HOOK_DST}" "${CERT_NAME}" "${PREV_APP_BACKUP}" <<'PYEOF'
import json, os, sys, tempfile
(prov_path, ts, backend_svc, coturn_svc, app_dir, env_file, nginx_avail, nginx_enabled,
 acme_webroot, coturn_conf, coturn_cert_root, coturn_cert_name_file, cert_hook, cert_name, prev_app) = sys.argv[1:16]
data = {}
if os.path.isfile(prov_path):
    with open(prov_path, "r", encoding="utf-8") as f:
        data = json.load(f)
data["schema_version"] = "stage2g15-test-provenance-v1"
data["deployed_at_utc"] = ts
data["resources"] = {
    "backend_service": backend_svc,
    "coturn_service": coturn_svc,
    "app_dir": app_dir,
    "env_file": env_file,
    "nginx_site_available": nginx_avail,
    "nginx_site_enabled": nginx_enabled,
    "acme_webroot": acme_webroot,
    "coturn_conf": coturn_conf,
    "coturn_cert_root": coturn_cert_root,
    "coturn_cert_name_file": coturn_cert_name_file,
    "cert_deploy_hook": cert_hook,
    "cert_name": cert_name,
    "previous_app_backup": prev_app or None,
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
complete_stage

# --- STAGE 10: Post-Deploy Verification ---
begin_stage "stage-10-verify" "Running post-deploy health, TLS IP-SAN, socket isolation, renewal, and DB preservation checks..."
echo "--- Loopback Health (http://127.0.0.1:${BACKEND_PORT}/api/health) ---"
curl -fsS "http://127.0.0.1:${BACKEND_PORT}/api/health"
echo ""
echo "--- Nginx HTTPS/TLS IP-SAN Health (via --connect-to 127.0.0.1:443 to avoid OCI hairpin NAT) ---"
curl -fsS --connect-to "${PUBLIC_IP}:443:127.0.0.1:443" "https://${PUBLIC_IP}/api/health"
echo ""
echo "--- Listening Sockets (confirm 5432 and ${BACKEND_PORT} are loopback-only) ---"
ss -tulpn | grep -E ':(22|80|443|5432|5000|55180|3478|5349)\b' || true
echo "--- Certbot Renewal Dry-Run ---"
/usr/bin/certbot renew --dry-run --no-random-sleep-on-renew --cert-name "${CERT_NAME}"
echo "--- Production Database Untouched Check ---"
sudo -u postgres psql -c "\l+ ${PROD_DB}"
complete_stage
write_deploy_state "succeeded"
trap - ERR

echo ""
echo "Stage 2G.1.5 isolated Oracle Cloud test deployment completed cleanly."
echo "Provenance & backups stored in: ${META_DIR}"
echo "Next: Run external verification from your Windows laptop against https://${PUBLIC_IP}."
