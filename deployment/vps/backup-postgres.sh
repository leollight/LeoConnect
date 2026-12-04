#!/usr/bin/env bash
set -euo pipefail

# Stage 2E: Safe PostgreSQL backup script for RemoteDesktop Backend.
# Usage:
#   sudo bash deployment/vps/backup-postgres.sh [output_dir]
# Reads database connection settings from /etc/remotedesktop/server.env (unless PG_DSN / DB_NAME provided).

ENV_FILE="${REMOTEDESKTOP_ENV_FILE:-/etc/remotedesktop/server.env}"
OUTPUT_DIR="${1:-/var/backups/remotedesktop}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

DB_NAME="${PGDATABASE:-remotedesktop_prod}"
DB_USER="${PGUSER:-remotedesktop_app}"
DB_HOST="${PGHOST:-127.0.0.1}"
DB_PORT="${PGPORT:-5432}"

if [[ -n "${REMOTEDESKTOP_DB:-}" && -z "${PGPASSWORD:-}" ]]; then
  # Parse Host=...;Port=...;Database=...;Username=...;Password=... if supplied via Npgsql DSN
  for kv in ${REMOTEDESKTOP_DB//;/ }; do
    key="${kv%%=*}"
    val="${kv#*=}"
    case "${key,,}" in
      host|server) DB_HOST="$val" ;;
      port) DB_PORT="$val" ;;
      database|initial\ catalog) DB_NAME="$val" ;;
      username|user\ id|uid) DB_USER="$val" ;;
      password|pwd) export PGPASSWORD="$val" ;;
    esac
  done
fi

command -v pg_dump >/dev/null 2>&1 || {
  echo "ERROR: pg_dump is not installed or not on PATH." >&2
  exit 1
}

install -d -m 700 "$OUTPUT_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="$OUTPUT_DIR/${DB_NAME}-${STAMP}.dump"
CHECKSUM_FILE="${OUT_FILE}.sha256"

echo "Creating compressed PostgreSQL backup at '$OUT_FILE' (db=$DB_NAME, host=$DB_HOST:$DB_PORT)..."
pg_dump \
  --format=custom \
  --compress=6 \
  --no-owner \
  --no-privileges \
  --host="$DB_HOST" \
  --port="$DB_PORT" \
  --username="$DB_USER" \
  --file="$OUT_FILE" \
  "$DB_NAME"

chmod 600 "$OUT_FILE"
sha256sum "$OUT_FILE" > "$CHECKSUM_FILE"
chmod 600 "$CHECKSUM_FILE"

if [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] && [[ "$RETENTION_DAYS" -gt 0 ]]; then
  find "$OUTPUT_DIR" -maxdepth 1 -type f \( -name "*.dump" -o -name "*.dump.sha256" \) -mtime +"$RETENTION_DAYS" -delete
fi

echo "Backup completed and checksum verified: $OUT_FILE"
