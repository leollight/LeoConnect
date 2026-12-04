#!/usr/bin/env bash
set -euo pipefail

# Provisions Coturn TURN relay with TLS certificates and server-only TURN_SHARED_SECRET.
# Usage: sudo ./deploy-relay.sh <turn-domain> [turn-port] [turn-realm] [external-ip] [--rotate-secret]
TURN_HOST_VALUE="${1:?Provide public TURN domain name}"
TURN_PORT_VALUE="${2:-3478}"
TURN_REALM_VALUE="${3:-$TURN_HOST_VALUE}"
EXTERNAL_IP_VALUE="${4:-}"
ROTATE_SECRET=false

for arg in "$@"; do
  if [ "$arg" = "--rotate-secret" ]; then
    ROTATE_SECRET=true
  fi
done
if [ "${EXTERNAL_IP_VALUE}" = "--rotate-secret" ]; then
  EXTERNAL_IP_VALUE=""
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_DIR="/etc/remotedesktop"
ENV_FILE="${ENV_DIR}/server.env"
CERT_SRC_DIR="/etc/letsencrypt/live/${TURN_HOST_VALUE}"
COTURN_CERT_DIR="/etc/coturn/certs"

if [ ! -f "${CERT_SRC_DIR}/fullchain.pem" ] || [ ! -f "${CERT_SRC_DIR}/privkey.pem" ]; then
  echo "TLS certificate not found at ${CERT_SRC_DIR}. Obtain a Let's Encrypt cert first:"
  echo "  sudo certbot certonly --nginx -d ${TURN_HOST_VALUE}"
  exit 1
fi

umask 077
mkdir -p "${COTURN_CERT_DIR}"
cp "${CERT_SRC_DIR}/fullchain.pem" "${COTURN_CERT_DIR}/fullchain.pem"
cp "${CERT_SRC_DIR}/privkey.pem" "${COTURN_CERT_DIR}/privkey.pem"
chown -R root:turnserver "${COTURN_CERT_DIR}"
chmod 750 "${COTURN_CERT_DIR}"
chmod 640 "${COTURN_CERT_DIR}/fullchain.pem" "${COTURN_CERT_DIR}/privkey.pem"
printf '%s\n' "${TURN_HOST_VALUE}" > /etc/coturn/turn-domain
chmod 644 /etc/coturn/turn-domain

mkdir -p "${ENV_DIR}"
chown root:remotedesktop "${ENV_DIR}" || true
chmod 750 "${ENV_DIR}"
touch "${ENV_FILE}"
chown root:remotedesktop "${ENV_FILE}" || true
chmod 640 "${ENV_FILE}"

# Preserve existing TURN_SHARED_SECRET across idempotent re-runs unless --rotate-secret is requested.
TURN_SECRET=""
if [ "${ROTATE_SECRET}" = "false" ] && grep -q '^TURN_SHARED_SECRET=' "${ENV_FILE}"; then
  TURN_SECRET="$(grep -m1 '^TURN_SHARED_SECRET=' "${ENV_FILE}" | cut -d= -f2-)"
fi
if [ -z "${TURN_SECRET}" ] || [ "${#TURN_SECRET}" -lt 32 ]; then
  TURN_SECRET="$(openssl rand -hex 32)"
fi

if [ -n "${EXTERNAL_IP_VALUE}" ]; then
  EXTERNAL_IP_LINE="external-ip=${EXTERNAL_IP_VALUE}"
else
  EXTERNAL_IP_LINE="# external-ip=<PUBLIC_IP> # Set when running behind 1:1 cloud NAT"
fi

# Render /etc/turnserver.conf via Python without leaking TURN_SECRET onto argv/ps output.
export TURN_PORT_VALUE TURN_REALM_VALUE TURN_SECRET EXTERNAL_IP_LINE
python3 - "${SCRIPT_DIR}/turnserver.conf.template" /etc/turnserver.conf <<'PYEOF'
import os, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    tpl = f.read()
rendered = (
    tpl.replace("{{TURN_PORT}}", os.environ["TURN_PORT_VALUE"])
       .replace("{{TURN_REALM}}", os.environ["TURN_REALM_VALUE"])
       .replace("{{TURN_SHARED_SECRET}}", os.environ["TURN_SECRET"])
       .replace("{{TURN_EXTERNAL_IP_LINE}}", os.environ["EXTERNAL_IP_LINE"])
)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write(rendered)
PYEOF

chown root:turnserver /etc/turnserver.conf
chmod 640 /etc/turnserver.conf

if [ -f /etc/default/coturn ]; then
  sed -i 's/^#*TURNSERVER_ENABLED=.*/TURNSERVER_ENABLED=1/' /etc/default/coturn
fi

# Synchronize server-side environment values for ASP.NET Core backend (never distributed to clients)
grep -v -E '^(TURN_HOST|TURN_PORT|TURN_TLS_PORT|TURN_TRANSPORT|TURN_ENABLE_TCP_FALLBACK|TURN_ENABLE_TLS_FALLBACK|TURN_REALM|TURN_RELAY_ONLY|STUN_URLS|TURN_SHARED_SECRET)=' "${ENV_FILE}" > "${ENV_FILE}.tmp" || true
{
  cat "${ENV_FILE}.tmp"
  printf 'TURN_HOST=%s\n' "${TURN_HOST_VALUE}"
  printf 'TURN_PORT=%s\n' "${TURN_PORT_VALUE}"
  printf 'TURN_TLS_PORT=5349\n'
  printf 'TURN_TRANSPORT=udp\n'
  printf 'TURN_ENABLE_TCP_FALLBACK=true\n'
  printf 'TURN_ENABLE_TLS_FALLBACK=true\n'
  printf 'TURN_REALM=%s\n' "${TURN_REALM_VALUE}"
  printf 'TURN_RELAY_ONLY=false\n'
  printf 'STUN_URLS=stun:%s:%s\n' "${TURN_HOST_VALUE}" "${TURN_PORT_VALUE}"
  printf 'TURN_SHARED_SECRET=%s\n' "${TURN_SECRET}"
} > "${ENV_FILE}"
rm -f "${ENV_FILE}.tmp"
unset TURN_SECRET

install -m 750 "${SCRIPT_DIR}/certbot-coturn-hook.sh" /etc/letsencrypt/renewal-hooks/deploy/coturn-cert-sync.sh 2>/dev/null || true

systemctl enable coturn
systemctl restart coturn
if systemctl is-active --quiet remotedesktop-backend; then
  systemctl restart remotedesktop-backend
fi

echo "Coturn provisioned for ${TURN_HOST_VALUE}:${TURN_PORT_VALUE} (TLS 5349, realm=${TURN_REALM_VALUE})."
