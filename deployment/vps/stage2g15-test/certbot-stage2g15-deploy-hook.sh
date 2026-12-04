#!/usr/bin/env bash
set -euo pipefail

# Stage 2G.1.5 Isolated Test — Fail-Closed Certbot Deploy Hook for Short-Lived IP Certificate Renewal
# Target install path: /etc/letsencrypt/renewal-hooks/deploy/stage2g15-test-tls-sync.sh (0750 root:root)
#
# Safety & atomicity design:
#   1. Fails closed (non-zero exit) if required files, cert name, turnserver user, nginx, or coturn-stage2g15-test are missing/failing.
#   2. Validates X.509 certificate validity, expected IP SAN (IP Address:<cert-name>), and certificate/private-key
#      public-key correspondence (works for both ECDSA and RSA) BEFORE installing anything.
#   3. Installs the validated pair into a dedicated test-only versioned directory
#      (/etc/coturn/stage2g15-test-certs/rev-<UTC_STAMP>/) with root:turnserver 0640 permissions, then performs a
#      single atomic POSIX symlink flip (`current` via `mv -Tf`) so fullchain.pem & privkey.pem can NEVER mismatch.
#   4. Never touches shared /etc/coturn/certs or stock coturn.service.
#   5. Validates Nginx (`nginx -t`) and reloads Nginx, then restarts `coturn-stage2g15-test.service`.
#   6. Supports `--dry-run` and `--test-mode` for safe local testing with disposable test certificates.
#
# Usage:
#   RENEWED_LINEAGE=/etc/letsencrypt/live/132.145.31.227 /etc/letsencrypt/renewal-hooks/deploy/stage2g15-test-tls-sync.sh
#   RENEWED_LINEAGE=/tmp/test-cert bash certbot-stage2g15-deploy-hook.sh --test-mode --dry-run

if [[ "$-" == *x* ]]; then
  set +x
fi

DRY_RUN="false"
TEST_MODE="false"

for arg in "$@"; do
  case "${arg}" in
    --dry-run)   DRY_RUN="true" ;;
    --test-mode) TEST_MODE="true" ;;
    *)
      echo "[stage2g15-tls-sync] ERROR: Unknown argument '${arg}'. Use --dry-run or --test-mode." >&2
      exit 2
      ;;
  esac
done

CERT_NAME_FILE="/etc/coturn/stage2g15-test-cert-name"
COTURN_CERT_ROOT="/etc/coturn/stage2g15-test-certs"
COTURN_SERVICE="coturn-stage2g15-test.service"
TARGET_GROUP="turnserver"
SKIP_SYSTEMCTL="false"
EXPECTED_CERT_NAME="132.145.31.227"

if [[ "${TEST_MODE}" == "true" ]]; then
  if [[ -z "${STAGE2G15_CERT_ROOT:-}" ]]; then
    echo "[stage2g15-tls-sync] ERROR: --test-mode requires STAGE2G15_CERT_ROOT to point to an isolated temporary directory." >&2
    exit 1
  fi
  NORM_TEST_ROOT="$(printf '%s' "${STAGE2G15_CERT_ROOT}" | tr -s '/')"
  case "${NORM_TEST_ROOT}" in
    /*) ;;
    *)
      echo "[stage2g15-tls-sync] ERROR: --test-mode requires an absolute path for STAGE2G15_CERT_ROOT." >&2
      exit 1
      ;;
  esac
  case "${NORM_TEST_ROOT}" in
    /|/etc|/etc/*|/var/lib|/var/lib/*|/var/www|/var/www/*|/opt|/opt/*|/usr|/usr/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|/boot|/boot/*|/root|/root/*|/run|/run/*|/srv|/srv/*|/sys|/sys/*|/proc|/proc/*|/dev|/dev/*)
      echo "[stage2g15-tls-sync] ERROR: --test-mode refuses system path '${STAGE2G15_CERT_ROOT}'." >&2
      exit 1
      ;;
  esac
  if [[ -n "${STAGE2G15_CERT_NAME_FILE:-}" ]]; then
    NORM_NAME_FILE="$(printf '%s' "${STAGE2G15_CERT_NAME_FILE}" | tr -s '/')"
    case "${NORM_NAME_FILE}" in
      *".."*|/|/etc|/etc/*|/opt|/opt/*|/var/lib|/var/lib/*|/usr|/usr/*)
        echo "[stage2g15-tls-sync] ERROR: --test-mode refuses system or traversal path in STAGE2G15_CERT_NAME_FILE ('${STAGE2G15_CERT_NAME_FILE}')." >&2
        exit 1
        ;;
    esac
  fi
  if [[ -n "${RENEWED_LINEAGE:-}" ]]; then
    NORM_LINEAGE="$(printf '%s' "${RENEWED_LINEAGE}" | tr -s '/')"
    case "${NORM_LINEAGE}" in
      /etc/letsencrypt|/etc/letsencrypt/*|/etc/coturn|/etc/coturn/*)
        echo "[stage2g15-tls-sync] ERROR: --test-mode refuses real certificate path in RENEWED_LINEAGE ('${RENEWED_LINEAGE}')." >&2
        exit 1
        ;;
    esac
  fi
  CERT_NAME_FILE="${STAGE2G15_CERT_NAME_FILE:-}"
  COTURN_CERT_ROOT="${STAGE2G15_CERT_ROOT}"
  EXPECTED_CERT_NAME="${STAGE2G15_EXPECTED_CERT_NAME:-}"
  TARGET_GROUP="${STAGE2G15_TARGET_GROUP:-}"
  SKIP_SYSTEMCTL="true"
fi

if [[ -z "${RENEWED_LINEAGE:-}" ]]; then
  echo "[stage2g15-tls-sync] ERROR: RENEWED_LINEAGE is empty; cannot verify renewed certificate lineage." >&2
  exit 1
fi

# Reject path traversal in RENEWED_LINEAGE or COTURN_CERT_ROOT
case "${RENEWED_LINEAGE}" in
  *".."*)
    echo "[stage2g15-tls-sync] ERROR: Path traversal rejected in RENEWED_LINEAGE." >&2
    exit 1
    ;;
esac
case "${COTURN_CERT_ROOT}" in
  *".."*)
    echo "[stage2g15-tls-sync] ERROR: Path traversal rejected in COTURN_CERT_ROOT." >&2
    exit 1
    ;;
esac

if [[ -f "${CERT_NAME_FILE}" && ! -L "${CERT_NAME_FILE}" ]]; then
  EXPECTED_CERT_NAME="$(tr -d '[:space:]' < "${CERT_NAME_FILE}")"
fi
if [[ -z "${EXPECTED_CERT_NAME}" ]]; then
  echo "[stage2g15-tls-sync] ERROR: Expected certificate name is empty." >&2
  exit 1
fi

LINEAGE_NAME="$(basename "${RENEWED_LINEAGE}")"
if [[ "${LINEAGE_NAME}" != "${EXPECTED_CERT_NAME}" ]]; then
  echo "[stage2g15-tls-sync] Skipping unrelated certificate lineage '${LINEAGE_NAME}' (expected '${EXPECTED_CERT_NAME}')."
  exit 0
fi

SRC_FULLCHAIN="${RENEWED_LINEAGE}/fullchain.pem"
SRC_PRIVKEY="${RENEWED_LINEAGE}/privkey.pem"
if [[ ! -s "${SRC_FULLCHAIN}" || ! -s "${SRC_PRIVKEY}" ]]; then
  echo "[stage2g15-tls-sync] ERROR: Required non-empty PEM files missing in '${RENEWED_LINEAGE}'." >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "[stage2g15-tls-sync] ERROR: openssl is required to validate certificate/key correspondence." >&2
  exit 1
fi

# 1. Validate certificate is not expired
if ! openssl x509 -in "${SRC_FULLCHAIN}" -noout -checkend 0 >/dev/null 2>&1; then
  echo "[stage2g15-tls-sync] ERROR: Certificate '${SRC_FULLCHAIN}' is expired or unreadable." >&2
  exit 1
fi

# 2. Validate exact IP SAN is present (escape regex dots via POSIX sed to avoid Bash 5.2 patsub_replacement quirks)
if [[ "${EXPECTED_CERT_NAME}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  ESCAPED_IP="$(printf '%s' "${EXPECTED_CERT_NAME}" | sed 's/\./\\./g')"
  if ! openssl x509 -in "${SRC_FULLCHAIN}" -noout -text 2>/dev/null | grep -Eq "(^|[[:space:],])IP Address:${ESCAPED_IP}([[:space:],]|$)"; then
    echo "[stage2g15-tls-sync] ERROR: Certificate does not contain exact required IP SAN 'IP Address:${EXPECTED_CERT_NAME}'." >&2
    exit 1
  fi
fi

# 3. Validate certificate and private key correspondence (supports ECDSA and RSA; prints zero key material)
CERT_PUB_HASH="$(openssl x509 -in "${SRC_FULLCHAIN}" -pubkey -noout 2>/dev/null | openssl dgst -sha256 -r | awk '{print $1}')"
KEY_PUB_HASH="$(openssl pkey -in "${SRC_PRIVKEY}" -pubout 2>/dev/null | openssl dgst -sha256 -r | awk '{print $1}')"
if [[ -z "${CERT_PUB_HASH}" || -z "${KEY_PUB_HASH}" || "${CERT_PUB_HASH}" != "${KEY_PUB_HASH}" ]]; then
  echo "[stage2g15-tls-sync] ERROR: Certificate and private key DO NOT MATCH. Refusing installation." >&2
  exit 1
fi
echo "[stage2g15-tls-sync] Verified certificate validity, IP SAN '${EXPECTED_CERT_NAME}', and cert/key pubkey correspondence."

# 4. Verify required target user/group and services exist BEFORE installing (fail closed)
if [[ -n "${TARGET_GROUP}" ]]; then
  if ! id -u "${TARGET_GROUP}" >/dev/null 2>&1 || ! getent group "${TARGET_GROUP}" >/dev/null 2>&1; then
    echo "[stage2g15-tls-sync] ERROR: Required Coturn user or group '${TARGET_GROUP}' does not exist." >&2
    exit 1
  fi
fi
if [[ "${TEST_MODE}" != "true" ]]; then
  if [[ "${EUID}" -ne 0 ]]; then
    echo "[stage2g15-tls-sync] ERROR: Deploy hook must run as root." >&2
    exit 1
  fi
  if ! command -v nginx >/dev/null 2>&1; then
    echo "[stage2g15-tls-sync] ERROR: nginx binary not found." >&2
    exit 1
  fi
fi

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[stage2g15-tls-sync] [DRY-RUN] Validation passed. Would atomically stage new revision under '${COTURN_CERT_ROOT}', flip '${COTURN_CERT_ROOT}/current', validate/reload nginx, and restart '${COTURN_SERVICE}'."
  exit 0
fi

# 5. Stage dereferenced cert+key pair into a fresh versioned revision directory, re-verify, then atomically flip symlink
umask 077
if [[ -L "${COTURN_CERT_ROOT}" ]]; then
  echo "[stage2g15-tls-sync] ERROR: Refusing unexpected symlink at '${COTURN_CERT_ROOT}'." >&2
  exit 1
fi

if [[ -n "${TARGET_GROUP}" ]]; then
  install -d -o root -g "${TARGET_GROUP}" -m 0750 "${COTURN_CERT_ROOT}"
else
  mkdir -p "${COTURN_CERT_ROOT}"
  chmod 0750 "${COTURN_CERT_ROOT}"
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)-$$"
REV_DIR="${COTURN_CERT_ROOT}/rev-${STAMP}"
LINK_TMP="${COTURN_CERT_ROOT}/.current.tmp.$$"

cleanup_staging() {
  rm -f "${LINK_TMP:-}"
  if [[ -n "${REV_DIR:-}" && -d "${REV_DIR}" ]]; then
    rm -rf "${REV_DIR}"
  fi
}
trap cleanup_staging EXIT

mkdir -p "${REV_DIR}"
chmod 0750 "${REV_DIR}"
cp -L "${SRC_FULLCHAIN}" "${REV_DIR}/fullchain.pem"
cp -L "${SRC_PRIVKEY}" "${REV_DIR}/privkey.pem"
chmod 0640 "${REV_DIR}/fullchain.pem" "${REV_DIR}/privkey.pem"

if [[ -n "${TARGET_GROUP}" ]]; then
  chown root:"${TARGET_GROUP}" "${REV_DIR}" "${REV_DIR}/fullchain.pem" "${REV_DIR}/privkey.pem"
fi

# Re-verify correspondence on the dereferenced staged files before flipping the active pointer
STAGED_CERT_HASH="$(openssl x509 -in "${REV_DIR}/fullchain.pem" -pubkey -noout 2>/dev/null | openssl dgst -sha256 -r | awk '{print $1}')"
STAGED_KEY_HASH="$(openssl pkey -in "${REV_DIR}/privkey.pem" -pubout 2>/dev/null | openssl dgst -sha256 -r | awk '{print $1}')"
if [[ "${STAGED_CERT_HASH}" != "${CERT_PUB_HASH}" || "${STAGED_KEY_HASH}" != "${KEY_PUB_HASH}" ]]; then
  echo "[stage2g15-tls-sync] ERROR: Staged certificate/key post-copy verification failed; aborting switch." >&2
  exit 1
fi

# Atomic directory switch: Coturn reads .../current/fullchain.pem and .../current/privkey.pem simultaneously from one revision
ln -s "rev-${STAMP}" "${LINK_TMP}"
mv -Tf "${LINK_TMP}" "${COTURN_CERT_ROOT}/current"
trap - EXIT

# Prune old revisions beyond the 3 most recent (keep previous revisions for safe manual rollback)
if [[ -d "${COTURN_CERT_ROOT}" ]]; then
  find "${COTURN_CERT_ROOT}" -maxdepth 1 -mindepth 1 -type d -name 'rev-*' | sort | head -n -3 | while IFS= read -r old_rev; do
    [[ "${old_rev}" == "${REV_DIR}" ]] && continue
    rm -rf "${old_rev}"
  done
fi

echo "[stage2g15-tls-sync] Atomically activated '${COTURN_CERT_ROOT}/current -> rev-${STAMP}' (mode 0640)."

# 6. Reload Nginx and restart dedicated coturn-stage2g15-test.service (fail closed on any error)
if [[ "${SKIP_SYSTEMCTL}" != "true" ]]; then
  if ! nginx -t; then
    echo "[stage2g15-tls-sync] ERROR: 'nginx -t' failed; refusing reload." >&2
    exit 1
  fi
  if ! systemctl is-active --quiet nginx; then
    echo "[stage2g15-tls-sync] ERROR: nginx service is not active; cannot confirm HTTPS certificate reload." >&2
    exit 1
  fi
  systemctl reload nginx
  echo "[stage2g15-tls-sync] Validated and reloaded nginx."

  if [[ "${STAGE2G15_INITIAL_BOOTSTRAP:-false}" != "true" ]]; then
    if ! systemctl list-unit-files --no-pager "${COTURN_SERVICE}" 2>/dev/null | grep -q "${COTURN_SERVICE}"; then
      echo "[stage2g15-tls-sync] ERROR: Expected dedicated unit '${COTURN_SERVICE}' is not installed." >&2
      exit 1
    fi
    systemctl restart "${COTURN_SERVICE}"
    if ! systemctl is-active --quiet "${COTURN_SERVICE}"; then
      echo "[stage2g15-tls-sync] ERROR: '${COTURN_SERVICE}' is not active after restart." >&2
      exit 1
    fi
    echo "[stage2g15-tls-sync] Restarted '${COTURN_SERVICE}' cleanly."
  else
    echo "[stage2g15-tls-sync] Initial bootstrap flag set; '${COTURN_SERVICE}' will be started by deploy-stage2g15-test.sh."
  fi
fi
