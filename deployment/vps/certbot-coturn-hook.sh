#!/usr/bin/env bash
set -euo pipefail

# Certbot deploy hook to copy renewed Let's Encrypt certs into /etc/coturn/certs only when the TURN domain renewed.
TURN_DOMAIN_FILE="/etc/coturn/turn-domain"
COTURN_CERT_DIR="/etc/coturn/certs"

if [ -z "${RENEWED_LINEAGE:-}" ] || [ ! -d "${COTURN_CERT_DIR}" ]; then
  exit 0
fi

if [ -f "${TURN_DOMAIN_FILE}" ]; then
  TURN_DOMAIN="$(tr -d '[:space:]' < "${TURN_DOMAIN_FILE}")"
  LINEAGE_DOMAIN="$(basename "${RENEWED_LINEAGE}")"
  DOMAINS_LIST=" ${RENEWED_DOMAINS:-} "
  if [ "${LINEAGE_DOMAIN}" != "${TURN_DOMAIN}" ] && [[ "${DOMAINS_LIST}" != *" ${TURN_DOMAIN} "* ]]; then
    exit 0
  fi
fi

umask 077
cp "${RENEWED_LINEAGE}/fullchain.pem" "${COTURN_CERT_DIR}/fullchain.pem"
cp "${RENEWED_LINEAGE}/privkey.pem" "${COTURN_CERT_DIR}/privkey.pem"
chown -R root:turnserver "${COTURN_CERT_DIR}"
chmod 640 "${COTURN_CERT_DIR}/fullchain.pem" "${COTURN_CERT_DIR}/privkey.pem"
systemctl restart coturn || true
