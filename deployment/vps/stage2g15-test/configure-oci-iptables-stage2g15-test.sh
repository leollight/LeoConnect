#!/usr/bin/env bash
set -euo pipefail

# Stage 2G.1.5 Isolated Test — OCI-Safe iptables Firewall Manager (NO UFW)
#
# Strict safety guarantees:
#   - Preserves OCI's OUTPUT -> InstanceServices chain (169.254.0.0/16), SSH 22/tcp, and all unrelated rules
#   - NEVER flushes tables (-F), NEVER replaces live rulesets (iptables-restore), NEVER removes unrelated rules
#   - Creates a fresh timestamped backup (0600 root:root) on EVERY mutating run — never reuses an old backup
#   - Handles missing /etc/iptables/rules.v4 and persistence failures explicitly without claiming false atomicity
#   - Rollback removes ONLY rules tagged with comment prefix "stage2g15-test:"
#
# Usage:
#   sudo bash configure-oci-iptables-stage2g15-test.sh --dry-run   (default; read-only preview)
#   sudo bash configure-oci-iptables-stage2g15-test.sh --apply
#   sudo bash configure-oci-iptables-stage2g15-test.sh --rollback

MODE="dry-run"
readonly BACKUP_DIR="/var/lib/remotedesktop-stage2g15-test-meta/backups"
readonly PERSIST_FILE="/etc/iptables/rules.v4"

for arg in "$@"; do
  case "${arg}" in
    --dry-run)  MODE="dry-run" ;;
    --apply)    MODE="apply" ;;
    --rollback) MODE="rollback" ;;
    *)
      echo "ERROR: Unknown argument '${arg}'. Use --dry-run, --apply, or --rollback." >&2
      exit 2
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run this script as root (sudo)." >&2
  exit 1
fi

if ! command -v iptables >/dev/null 2>&1 || ! command -v iptables-save >/dev/null 2>&1; then
  echo "ERROR: Required binaries 'iptables' and 'iptables-save' not found." >&2
  exit 1
fi

# Safety Check 1: Refuse if UFW is active (prevents mixing UFW with OCI netfilter-persistent iptables)
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  echo "ERROR: UFW is active. Stage 2G.1.5 OCI policy forbids mixing UFW with OCI iptables/netfilter-persistent." >&2
  exit 1
fi

# Safety Check 2: Verify OCI InstanceServices chain exists
if ! iptables -S InstanceServices >/dev/null 2>&1; then
  echo "ERROR: Expected OCI iptables chain 'InstanceServices' not found. Refusing to modify firewall." >&2
  exit 1
fi

# Safety Check 3: Verify existing SSH 22/tcp ACCEPT rule is present before any change
if ! iptables -S INPUT | grep -Eq -- '-p tcp.*--dport 22([[:space:]]|$).*-j ACCEPT'; then
  echo "ERROR: Expected SSH (22/tcp) ACCEPT rule not found in INPUT chain. Refusing to modify firewall to prevent lockout." >&2
  exit 1
fi

# Exact allowed Stage 2G.1.5 public ports (strictly excludes 5432/tcp, 5000/tcp, 55180/tcp, 111/tcp+udp)
# Note: 49152:65535 is UDP-only for Coturn media relay; backend 55180 is loopback-only TCP (127.0.0.1:55180).
# Format: "<proto>|<dport>|<comment>"
readonly RULES=(
  "tcp|80|stage2g15-test:http-acme"
  "tcp|443|stage2g15-test:https-wss"
  "udp|3478|stage2g15-test:stun-turn-udp"
  "tcp|3478|stage2g15-test:stun-turn-tcp"
  "tcp|5349|stage2g15-test:turns-tls-tcp"
  "udp|5349|stage2g15-test:turns-dtls-udp"
  "udp|49152:65535|stage2g15-test:turn-relay-udp"
)

find_reject_lines() {
  # Match column 2 ($2 == "REJECT") specifically so comments mentioning "REJECT" cannot cause false matches.
  iptables -L INPUT --line-numbers -n | awk '$2 == "REJECT" { print $1 }'
}

rule_exists() {
  local proto="$1" dport="$2" comment="$3"
  iptables -C INPUT -p "${proto}" -m "${proto}" --dport "${dport}" -m comment --comment "${comment}" -j ACCEPT >/dev/null 2>&1
}

assert_forbidden_ports_closed() {
  local current
  current="$(iptables -S INPUT)"
  for forbidden_tcp in 5432 5000 55180 111; do
    if echo "${current}" | grep -Eq -- "-p tcp.*--dport ${forbidden_tcp}([[:space:]:]|$).*-j ACCEPT"; then
      echo "ERROR: Safety check failed — forbidden TCP port ${forbidden_tcp} has an ACCEPT rule in iptables INPUT!" >&2
      exit 1
    fi
  done
  if echo "${current}" | grep -Eq -- '-p udp.*--dport 111([[:space:]:]|$).*-j ACCEPT'; then
    echo "ERROR: Safety check failed — forbidden UDP port 111 (rpcbind) has an ACCEPT rule in iptables INPUT!" >&2
    exit 1
  fi
}

create_timestamped_backup() {
  local label="$1"
  local stamp live_bak persist_bak
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  umask 077
  install -d -o root -g root -m 0700 "/var/lib/remotedesktop-stage2g15-test-meta" "${BACKUP_DIR}"

  live_bak="${BACKUP_DIR}/iptables-live-${label}-${stamp}.v4"
  iptables-save > "${live_bak}"
  chown root:root "${live_bak}"
  chmod 0600 "${live_bak}"
  echo "Created fresh timestamped live iptables snapshot: ${live_bak} (0600 root:root)"

  if [[ -f "${PERSIST_FILE}" && ! -L "${PERSIST_FILE}" ]]; then
    persist_bak="${BACKUP_DIR}/rules.v4-${label}-${stamp}.bak"
    cp -p "${PERSIST_FILE}" "${persist_bak}"
    chown root:root "${persist_bak}"
    chmod 0600 "${persist_bak}"
    echo "Created fresh timestamped persistence-file backup: ${persist_bak} (0600 root:root)"
  else
    echo "NOTE: Persistence file '${PERSIST_FILE}' does not currently exist; live snapshot '${live_bak}' was recorded."
  fi
}

persist_iptables_safely() {
  local op_label="$1"
  if command -v netfilter-persistent >/dev/null 2>&1 && [[ -d /etc/iptables ]]; then
    if ! netfilter-persistent save; then
      echo "ERROR: Live iptables rules were updated during '${op_label}', BUT 'netfilter-persistent save' FAILED!" >&2
      echo "       Live kernel rules and persisted '${PERSIST_FILE}' are now out of sync." >&2
      echo "       Recovery: inspect 'sudo iptables -L INPUT --line-numbers -n' and run '--rollback' or fix persistence before rebooting." >&2
      return 1
    fi
    echo "Persisted rules via 'netfilter-persistent save'."
    return 0
  fi

  if [[ -d /etc/iptables && ! -L "${PERSIST_FILE}" ]]; then
    local tmp_persist
    tmp_persist="$(mktemp /etc/iptables/.rules.v4.stage2g15.XXXXXX)"
    chmod 0600 "${tmp_persist}"
    if iptables-save > "${tmp_persist}" && mv -f "${tmp_persist}" "${PERSIST_FILE}"; then
      echo "Persisted rules atomically to '${PERSIST_FILE}'."
      return 0
    fi
    rm -f "${tmp_persist}"
    echo "ERROR: Failed writing '${PERSIST_FILE}' after live rule change '${op_label}'." >&2
    return 1
  fi

  echo "WARNING: Neither 'netfilter-persistent' nor '/etc/iptables' directory is present." >&2
  echo "         Live rules were modified during '${op_label}', but persistence across reboot could NOT be confirmed." >&2
  return 1
}

REJECT_LINES="$(find_reject_lines || true)"
REJECT_COUNT="$(echo "${REJECT_LINES}" | awk 'NF { c++ } END { print c+0 }')"
FIRST_REJECT_LINE="$(echo "${REJECT_LINES}" | awk 'NF { print $1; exit }')"

echo "=== Stage 2G.1.5 OCI iptables Manager (mode=${MODE}) ==="
echo "OCI InstanceServices chain     : PRESENT (preserved untouched)"
echo "SSH 22/tcp ACCEPT rule         : PRESENT (preserved untouched)"
echo "INPUT REJECT rule(s)           : count=${REJECT_COUNT}, first_line=${FIRST_REJECT_LINE:-<none>}"
echo "Persistence file (${PERSIST_FILE}) : $( [[ -f "${PERSIST_FILE}" ]] && echo 'present' || echo 'MISSING' )"
echo "Protected ports kept closed    : 5432/tcp, 5000/tcp, 55180/tcp, 111/tcp+udp"

assert_forbidden_ports_closed

if [[ "${MODE}" == "dry-run" ]]; then
  echo ""
  echo "[DRY-RUN] No firewall changes will be made. Planned tagged INPUT rules (inserted above REJECT line ${FIRST_REJECT_LINE:-<missing>}):"
  for entry in "${RULES[@]}"; do
    IFS='|' read -r proto dport comment <<< "${entry}"
    if rule_exists "${proto}" "${dport}" "${comment}"; then
      echo "  [ALREADY PRESENT] -p ${proto} --dport ${dport} (${comment})"
    else
      echo "  [WOULD INSERT]    iptables -I INPUT ${FIRST_REJECT_LINE:-<reject-line>} -p ${proto} -m ${proto} --dport ${dport} -m comment --comment '${comment}' -j ACCEPT"
    fi
  done
  echo "  [WOULD BACKUP]    Fresh timestamped snapshot in ${BACKUP_DIR} (0600 root:root)"
  echo "  [WOULD PERSIST]   netfilter-persistent save (or atomic /etc/iptables/rules.v4 write)"
  echo "  [NOTE]            iptables updates are rule-by-rule (not atomic); partial failures report exact inserted rules."
  exit 0
fi

if [[ "${MODE}" == "apply" ]]; then
  if [[ "${REJECT_COUNT}" -ne 1 || -z "${FIRST_REJECT_LINE}" ]]; then
    echo "ERROR: Expected exactly 1 REJECT rule in INPUT chain (found ${REJECT_COUNT}). Refusing blind insertion." >&2
    exit 1
  fi

  create_timestamped_backup "apply"

  INSERTED_THIS_RUN=()
  for entry in "${RULES[@]}"; do
    IFS='|' read -r proto dport comment <<< "${entry}"
    if rule_exists "${proto}" "${dport}" "${comment}"; then
      echo "  [SKIP] Already present: ${proto}/${dport} (${comment})"
      continue
    fi

    CUR_REJECT="$(find_reject_lines | awk 'NF { print $1; exit }')"
    if ! iptables -I INPUT "${CUR_REJECT}" -p "${proto}" -m "${proto}" --dport "${dport}" -m comment --comment "${comment}" -j ACCEPT; then
      echo "ERROR: Failed inserting rule ${proto}/${dport} (${comment})." >&2
      echo "       PARTIAL STATE: Rules already inserted during this run: ${INSERTED_THIS_RUN[*]:-<none>}" >&2
      echo "       Recovery: run 'sudo bash $0 --rollback' to remove only stage2g15-test:* rules." >&2
      exit 1
    fi
    INSERTED_THIS_RUN+=("${proto}/${dport}:${comment}")
    echo "  [ADDED] Inserted ${proto}/${dport} (${comment}) above INPUT REJECT (line ${CUR_REJECT})."
  done

  # Post-apply safety invariants
  assert_forbidden_ports_closed
  if ! iptables -S InstanceServices >/dev/null 2>&1 || ! iptables -S INPUT | grep -Eq -- '-p tcp.*--dport 22([[:space:]]|$).*-j ACCEPT'; then
    echo "ERROR: Post-apply invariant failed (InstanceServices or SSH 22/tcp rule missing)!" >&2
    exit 1
  fi

  persist_iptables_safely "apply"

  echo "Updated INPUT chain:"
  iptables -L INPUT --line-numbers -n
  exit 0
fi

if [[ "${MODE}" == "rollback" ]]; then
  create_timestamped_backup "rollback"
  echo "Removing ONLY rules tagged with stage2g15-test:* (SSH 22, InstanceServices, and all unrelated rules untouched)..."

  REMOVED_COUNT=0
  for entry in "${RULES[@]}"; do
    IFS='|' read -r proto dport comment <<< "${entry}"
    while rule_exists "${proto}" "${dport}" "${comment}"; do
      if ! iptables -D INPUT -p "${proto}" -m "${proto}" --dport "${dport}" -m comment --comment "${comment}" -j ACCEPT; then
        echo "ERROR: Failed removing tagged rule ${proto}/${dport} (${comment}) after removing ${REMOVED_COUNT} rule(s)." >&2
        echo "       Inspect 'sudo iptables -L INPUT --line-numbers -n' and remove remaining stage2g15-test:* rules manually." >&2
        exit 1
      fi
      REMOVED_COUNT=$((REMOVED_COUNT + 1))
      echo "  [REMOVED] ${proto}/${dport} (${comment})"
    done
  done

  if [[ "${REMOVED_COUNT}" -eq 0 ]]; then
    echo "No stage2g15-test:* rules were present in INPUT."
  else
    persist_iptables_safely "rollback"
  fi

  echo "Post-rollback INPUT chain:"
  iptables -L INPUT --line-numbers -n
  exit 0
fi
