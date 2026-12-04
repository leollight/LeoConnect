#!/usr/bin/env bash
set -Eeuo pipefail

# Stage 2G.1.5+ Operator-Authorized Administrator Recovery Wrapper (Local Server Operator Only)
#
# Runs RemoteDesktop.Backend.dll --admin-recovery safely against the isolated Stage 2G.1.5
# deployment (/opt/remotedesktop/stage2g15-test, /etc/remotedesktop/stage2g15-test.env)
# after taking a verified PostgreSQL backup for any mutating command.
#
# Usage:
#   sudo bash recover-admin-stage2g15-test.sh status
#   sudo bash recover-admin-stage2g15-test.sh reset-password --email admin@example.com --verify-email --confirm
#   sudo bash recover-admin-stage2g15-test.sh verify-email --email admin@example.com --confirm
#   sudo bash recover-admin-stage2g15-test.sh reopen-first-run-setup --archive-admin-email admin@example.com --confirm-reopen-admin-setup

if [[ "$-" == *x* ]]; then
  set +x
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run this recovery tool as root (sudo) on the VPS." >&2
  exit 1
fi

readonly APP_DIR="/opt/remotedesktop/stage2g15-test"
readonly ENV_FILE="/etc/remotedesktop/stage2g15-test.env"
readonly SERVICE_NAME="remotedesktop-stage2g15-test"
readonly TEST_DB="remotedesktop_stage2g15_test"
readonly BACKUP_ROOT="/var/lib/remotedesktop-stage2g15-test-meta/admin-recovery-backups"

if [[ ! -f "${APP_DIR}/RemoteDesktop.Backend.dll" ]]; then
  echo "ERROR: Backend binary not found at ${APP_DIR}/RemoteDesktop.Backend.dll" >&2
  exit 1
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "ERROR: Environment file not found at ${ENV_FILE}" >&2
  exit 1
fi

SUBCMD="${1:-}"
if [[ -z "${SUBCMD}" ]]; then
  echo "Usage: sudo bash $0 <status|reset-password|verify-email|reopen-first-run-setup> [options...]" >&2
  exit 2
fi

take_verified_db_backup() {
  mkdir -p "${BACKUP_ROOT}"
  chmod 0700 "${BACKUP_ROOT}"
  local stamp
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  local dump_path="${BACKUP_ROOT}/${TEST_DB}-pre-${SUBCMD}-${stamp}.dump"
  echo "Taking verified PostgreSQL backup to ${dump_path}..."
  (
    umask 077
    sudo -u postgres pg_dump -Fc "${TEST_DB}" > "${dump_path}"
  )
  chmod 0600 "${dump_path}"
  pg_restore --list "${dump_path}" >/dev/null
  echo "Backup verified successfully: ${dump_path}"
}

if [[ "${SUBCMD}" != "status" ]]; then
  take_verified_db_backup
fi

# Load systemd EnvironmentFile KEY=VALUE entries safely without shell-evaluating semicolons or echoing secrets
while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
  line="${raw_line%$'\r'}"
  [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
  if [[ "${line}" == *=* ]]; then
    key="${line%%=*}"
    val="${line#*=}"
    if [[ "${key}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      export "${key}=${val}"
    fi
  fi
done < "${ENV_FILE}"

if [[ "${SUBCMD}" == "reset-password" ]]; then
  has_stdin="false"
  for arg in "$@"; do
    if [[ "${arg}" == "--password-stdin" || "${arg}" == "--password-file" ]]; then
      has_stdin="true"
    fi
  done

  if [[ "${has_stdin}" == "false" ]]; then
    read -r -s -p "Enter new Administrator password: " NEW_PASS
    echo ""
    read -r -s -p "Confirm new Administrator password: " CONFIRM_PASS
    echo ""
    if [[ "${NEW_PASS}" != "${CONFIRM_PASS}" ]]; then
      unset NEW_PASS CONFIRM_PASS
      echo "ERROR: Passwords do not match." >&2
      exit 2
    fi
    printf '%s' "${NEW_PASS}" | /usr/bin/dotnet "${APP_DIR}/RemoteDesktop.Backend.dll" --admin-recovery "$@" --password-stdin
    unset NEW_PASS CONFIRM_PASS
  else
    /usr/bin/dotnet "${APP_DIR}/RemoteDesktop.Backend.dll" --admin-recovery "$@"
  fi
else
  /usr/bin/dotnet "${APP_DIR}/RemoteDesktop.Backend.dll" --admin-recovery "$@"
fi

if [[ "${SUBCMD}" != "status" ]]; then
  echo "Restarting ${SERVICE_NAME} to flush any cached in-memory state..."
  systemctl restart "${SERVICE_NAME}"
  systemctl is-active "${SERVICE_NAME}"
fi
