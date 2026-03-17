#!/usr/bin/env bash
# =============================================================================
# Network Namespace Isolation Manager
# Version: 1.0.0
#
# Research basis:
#   - Malware analysis traffic MUST be separated from OSINT traffic
#   - Malware C2 callbacks could compromise Tor anonymity if not isolated
#   - OSINT requires Tor routing; malware analysis requires air-gap
#   - Qubes OS compartmentalization model implemented via Linux netns
#
# Architecture:
#   ns-airgap   → No network (malware analysis, sandboxing)
#   ns-tor      → All traffic via Tor (OSINT, sensitive browsing)
#   ns-pentest  → Direct interface (controlled pentesting — use ethically)
#   ns-forensic → Read-only mounts, no network (evidence analysis)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

log()     { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[✗]${RESET} $*"; exit 1; }
section() { echo -e "\n${BOLD}${BLUE}══ $* ══${RESET}\n"; }

[[ $EUID -ne 0 ]] && error "Run as root"

# ─── Namespace Definitions ────────────────────────────────────────────────────
declare -A NS_DESC=(
  [ns-airgap]="Air-gapped (malware analysis) — zero network access"
  [ns-tor]="Tor-routed (OSINT/recon) — all traffic via Tor"
  [ns-pentest]="Direct interface (pentesting) — use on authorized targets only"
  [ns-forensic]="Forensic mode — read-only mounts, no network, hash logging"
)

# ─── Create Namespaces ────────────────────────────────────────────────────────
create_namespaces() {
  section "CREATING NETWORK NAMESPACES"

  for ns in ns-airgap ns-tor ns-pentest ns-forensic; do
    if ip netns list | grep -q "^${ns}"; then
      warn "Namespace $ns already exists — skipping"
    else
      ip netns add "$ns"
      log "Created: $ns — ${NS_DESC[$ns]}"
    fi
  done

  # Loopback up in each namespace
  for ns in ns-airgap ns-tor ns-pentest ns-forensic; do
    ip netns exec "$ns" ip link set lo up 2>/dev/null || true
  done
}

# ─── Air-gap Namespace (Malware Analysis) ────────────────────────────────────
setup_airgap() {
  section "AIR-GAP NAMESPACE (Malware Analysis)"

  # Loopback ONLY — no external interfaces
  ip netns exec ns-airgap ip link set lo up

  # Block all traffic at iptables level inside namespace
  ip netns exec ns-airgap iptables -P INPUT   DROP
  ip netns exec ns-airgap iptables -P OUTPUT  DROP
  ip netns exec ns-airgap iptables -P FORWARD DROP

  # Allow loopback only
  ip netns exec ns-airgap iptables -A INPUT  -i lo -j ACCEPT
  ip netns exec ns-airgap iptables -A OUTPUT -o lo -j ACCEPT

  log "Air-gap namespace: ZERO network access (loopback only)"
  log "Use: ip netns exec ns-airgap <command>"
  log "  e.g: ip netns exec ns-airgap python3 malware_sample.py"
}

# ─── Tor Namespace (OSINT / Recon) ────────────────────────────────────────────
setup_tor_namespace() {
  section "TOR NAMESPACE (OSINT / Recon)"

  # Create veth pair: veth-tor-host <-> veth-tor-ns
  ip link add veth-tor-host type veth peer name veth-tor-ns 2>/dev/null || true
  ip link set veth-tor-ns netns ns-tor

  # Host side
  ip addr add 10.200.1.1/24 dev veth-tor-host 2>/dev/null || true
  ip link set veth-tor-host up

  # Namespace side
  ip netns exec ns-tor ip addr add 10.200.1.2/24 dev veth-tor-ns
  ip netns exec ns-tor ip link set veth-tor-ns up
  ip netns exec ns-tor ip link set lo up
  ip netns exec ns-tor ip route add default via 10.200.1.1

  # NAT on host
  iptables -t nat -A POSTROUTING -s 10.200.1.0/24 -o veth-tor-host -j MASQUERADE 2>/dev/null || true
  echo 1 > /proc/sys/net/ipv4/ip_forward

  # Route all namespace traffic through Tor transparent proxy
  TOR_UID=$(id -u tor 2>/dev/null || echo "43")

  ip netns exec ns-tor iptables -t nat -A OUTPUT \
    -p tcp --syn -j REDIRECT --to-ports 9040 2>/dev/null || true

  ip netns exec ns-tor iptables -t nat -A OUTPUT \
    -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || true

  # DNS: point to Tor DNS port
  mkdir -p /etc/netns/ns-tor/
  echo "nameserver 127.0.0.1" > /etc/netns/ns-tor/resolv.conf

  log "Tor namespace active: 10.200.1.2 → Tor → Internet"
  log "Use: ip netns exec ns-tor <command>"
  log "  e.g: ip netns exec ns-tor firefox"
  log "  e.g: ip netns exec ns-tor theharvester -d target.com -b google"
}

# ─── Pentest Namespace (Direct/Controlled) ────────────────────────────────────
setup_pentest_namespace() {
  section "PENTEST NAMESPACE (Direct Interface)"

  # Detect primary network interface
  PRIMARY_IF=$(ip route show default | awk '/default/ {print $5}' | head -1)
  [[ -z "$PRIMARY_IF" ]] && warn "No default route found — pentest namespace will have loopback only" && return

  # Create veth pair for pentest namespace
  ip link add veth-pt-host type veth peer name veth-pt-ns 2>/dev/null || true
  ip link set veth-pt-ns netns ns-pentest

  ip addr add 10.201.1.1/24 dev veth-pt-host 2>/dev/null || true
  ip link set veth-pt-host up

  ip netns exec ns-pentest ip addr add 10.201.1.2/24 dev veth-pt-ns
  ip netns exec ns-pentest ip link set veth-pt-ns up
  ip netns exec ns-pentest ip link set lo up
  ip netns exec ns-pentest ip route add default via 10.201.1.1

  # NAT through primary interface (direct — not via Tor)
  iptables -t nat -A POSTROUTING -s 10.201.1.0/24 -o "$PRIMARY_IF" -j MASQUERADE 2>/dev/null || true

  # DNS for pentest namespace
  mkdir -p /etc/netns/ns-pentest/
  echo "nameserver 8.8.8.8" > /etc/netns/ns-pentest/resolv.conf
  echo "nameserver 1.1.1.1" >> /etc/netns/ns-pentest/resolv.conf

  warn "Pentest namespace: DIRECT connection (not Tor) — for authorized targets only"
  log "Use: ip netns exec ns-pentest nmap -sV <target>"
}

# ─── Forensic Namespace ───────────────────────────────────────────────────────
setup_forensic_namespace() {
  section "FORENSIC NAMESPACE"

  # No network access
  ip netns exec ns-forensic iptables -P INPUT   DROP 2>/dev/null || true
  ip netns exec ns-forensic iptables -P OUTPUT  DROP 2>/dev/null || true
  ip netns exec ns-forensic iptables -P FORWARD DROP 2>/dev/null || true
  ip netns exec ns-forensic iptables -A INPUT  -i lo -j ACCEPT 2>/dev/null || true
  ip netns exec ns-forensic iptables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true

  log "Forensic namespace: no network (evidence integrity preserved)"
}

# ─── Domain-Specific Launcher Scripts ────────────────────────────────────────
create_launchers() {
  section "CREATING DOMAIN LAUNCHERS"

  # ── Malware Analysis Launcher ──────────────────────────────────────────────
  cat > /usr/local/bin/launch-malware <<'EOF'
#!/usr/bin/env bash
# Launch a command in the air-gapped malware analysis namespace
# Usage: launch-malware <command> [args...]
#   e.g: launch-malware python3 /samples/suspicious.py
#   e.g: launch-malware ghidra
#        launch-malware radare2 /samples/malware.exe

[[ $EUID -ne 0 ]] && exec sudo "$0" "$@"
[[ $# -eq 0 ]] && echo "Usage: launch-malware <command> [args...]" && exit 1

echo -e "\033[0;31m[MALWARE ANALYSIS MODE]\033[0m"
echo -e "\033[0;31m  Network: AIR-GAPPED (zero connectivity)\033[0m"
echo -e "\033[0;31m  Warning: Do NOT use this namespace for anything else\033[0m\n"

exec ip netns exec ns-airgap "$@"
EOF

  # ── OSINT Launcher ────────────────────────────────────────────────────────
  cat > /usr/local/bin/launch-osint <<'EOF'
#!/usr/bin/env bash
# Launch a command in the Tor-routed OSINT namespace
# Usage: launch-osint <command> [args...]
#   e.g: launch-osint theharvester -d target.com -b google
#   e.g: launch-osint recon-ng
#   e.g: launch-osint firefox

[[ $EUID -ne 0 ]] && exec sudo "$0" "$@"
[[ $# -eq 0 ]] && echo "Usage: launch-osint <command> [args...]" && exit 1

# Verify Tor is running
systemctl is-active --quiet tor || { echo "Tor not running — start with: systemctl start tor"; exit 1; }

# Quick Tor validation
TOR_CHECK=$(ip netns exec ns-tor curl -s --max-time 15 \
  https://check.torproject.org/api/ip 2>/dev/null | \
  python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('IsTor','false'))" 2>/dev/null || echo "false")

if [[ "$TOR_CHECK" != "True" ]]; then
  echo -e "\033[0;31m[!!] Tor validation FAILED — aborting to prevent IP leak\033[0m"
  exit 1
fi

TOR_IP=$(ip netns exec ns-tor curl -s --max-time 10 https://api.ipify.org 2>/dev/null || echo "?")
echo -e "\033[0;32m[OSINT MODE] Tor confirmed — Exit IP: $TOR_IP\033[0m\n"

exec ip netns exec ns-tor "$@"
EOF

  # ── Pentest Launcher ──────────────────────────────────────────────────────
  cat > /usr/local/bin/launch-pentest <<'EOF'
#!/usr/bin/env bash
# Launch a command in the pentest namespace (direct connection)
# AUTHORIZED USE ONLY

[[ $EUID -ne 0 ]] && exec sudo "$0" "$@"
[[ $# -eq 0 ]] && echo "Usage: launch-pentest <command> [args...]" && exit 1

echo -e "\033[1;33m[PENTEST MODE]\033[0m"
echo -e "\033[1;33m  Network: DIRECT (not Tor)\033[0m"
echo -e "\033[1;33m  [!] AUTHORIZED TARGETS ONLY\033[0m\n"

exec ip netns exec ns-pentest "$@"
EOF

  # ── Forensic Mode Launcher ────────────────────────────────────────────────
  cat > /usr/local/bin/launch-forensic <<'EOF'
#!/usr/bin/env bash
# Launch forensic tools in isolated namespace with hash logging
# Automatically mounts evidence read-only and generates chain of custody log

[[ $EUID -ne 0 ]] && exec sudo "$0" "$@"
[[ $# -eq 0 ]] && { echo "Usage: launch-forensic <evidence_path> [tool]"; exit 1; }

EVIDENCE="$1"
TOOL="${2:-bash}"
COC_LOG="/var/log/chain-of-custody/$(date +%Y%m%d-%H%M%S).log"

mkdir -p /var/log/chain-of-custody /mnt/evidence-ro

echo -e "\033[0;34m[FORENSIC MODE]\033[0m"
echo -e "\033[0;34m  Network: AIR-GAPPED\033[0m"
echo -e "\033[0;34m  Evidence: $EVIDENCE (READ-ONLY)\033[0m"
echo -e "\033[0;34m  CoC Log: $COC_LOG\033[0m\n"

# Chain of custody header
cat >> "$COC_LOG" <<HEADER
================================================================================
CHAIN OF CUSTODY LOG
================================================================================
Date/Time:   $(date -u "+%Y-%m-%d %H:%M:%S UTC")
Analyst:     $(whoami)
Hostname:    $(hostname)
Kernel:      $(uname -r)
Evidence:    $EVIDENCE
Tool:        $TOOL
================================================================================
HEADER

# Hash evidence BEFORE touching it (integrity baseline)
if [[ -f "$EVIDENCE" ]]; then
  SHA256=$(sha256sum "$EVIDENCE" | awk '{print $1}')
  SHA512=$(sha512sum "$EVIDENCE" | awk '{print $1}')
  echo "SHA-256 (pre):  $SHA256" | tee -a "$COC_LOG"
  echo "SHA-512 (pre):  $SHA512" | tee -a "$COC_LOG"

  # Mount as read-only loopback if it's a disk image
  if file "$EVIDENCE" | grep -qE "disk image|filesystem"; then
    mount -o ro,loop "$EVIDENCE" /mnt/evidence-ro
    echo "Mounted (RO):   /mnt/evidence-ro" | tee -a "$COC_LOG"
  fi
elif [[ -b "$EVIDENCE" ]]; then
  # Block device — mount read-only
  mount -o ro "$EVIDENCE" /mnt/evidence-ro
  SHA256=$(sha256sum "$EVIDENCE" | awk '{print $1}')
  echo "SHA-256 (device): $SHA256" | tee -a "$COC_LOG"
  echo "Mounted (RO):   /mnt/evidence-ro" | tee -a "$COC_LOG"
fi

echo "Analysis start: $(date -u)" | tee -a "$COC_LOG"
echo "---" | tee -a "$COC_LOG"

# Launch tool in forensic namespace
ip netns exec ns-forensic "$TOOL"

# Post-analysis hash verification
echo "---" | tee -a "$COC_LOG"
echo "Analysis end: $(date -u)" | tee -a "$COC_LOG"
if [[ -f "$EVIDENCE" ]]; then
  SHA256_POST=$(sha256sum "$EVIDENCE" | awk '{print $1}')
  echo "SHA-256 (post): $SHA256_POST" | tee -a "$COC_LOG"
  if [[ "$SHA256" == "$SHA256_POST" ]]; then
    echo "INTEGRITY: VERIFIED — evidence unchanged" | tee -a "$COC_LOG"
  else
    echo "INTEGRITY: FAILED — evidence hash mismatch!" | tee -a "$COC_LOG"
  fi
fi

# Unmount
umount /mnt/evidence-ro 2>/dev/null || true

echo ""
echo -e "\033[0;34m[✓] Chain of custody log: $COC_LOG\033[0m"
EOF

  chmod +x /usr/local/bin/launch-{malware,osint,pentest,forensic}
  log "Domain launchers installed"
}

# ─── Namespace Status ─────────────────────────────────────────────────────────
show_status() {
  section "NAMESPACE STATUS"

  echo -e "${BOLD}Active namespaces:${RESET}"
  ip netns list | while read -r ns rest; do
    echo -e "  ${GREEN}●${RESET} $ns — ${NS_DESC[$ns]:-unknown}"
  done

  echo ""
  echo -e "${BOLD}Launchers:${RESET}"
  echo "  launch-malware  <cmd>  → air-gapped namespace"
  echo "  launch-osint    <cmd>  → Tor-routed namespace"
  echo "  launch-pentest  <cmd>  → direct namespace"
  echo "  launch-forensic <img>  → forensic namespace + CoC logging"
}

# ─── Teardown ─────────────────────────────────────────────────────────────────
teardown() {
  section "TEARING DOWN NAMESPACES"

  for ns in ns-airgap ns-tor ns-pentest ns-forensic; do
    ip netns del "$ns" 2>/dev/null && log "Removed: $ns" || warn "Not found: $ns"
  done

  for veth in veth-tor-host veth-pt-host; do
    ip link del "$veth" 2>/dev/null || true
  done

  log "Namespaces torn down"
}

# ─── Systemd persistent service ───────────────────────────────────────────────
install_service() {
  cat > /etc/systemd/system/netns-isolation.service <<'EOF'
[Unit]
Description=Network Namespace Isolation (malware/OSINT/pentest/forensic)
After=network.target tor.service
Wants=tor.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/netns-manager setup
ExecStop=/usr/local/bin/netns-manager teardown

[Install]
WantedBy=multi-user.target
EOF

  cp "$0" /usr/local/bin/netns-manager
  chmod +x /usr/local/bin/netns-manager
  systemctl enable netns-isolation.service
  log "Systemd service installed: netns-isolation"
}

# ─── Main ─────────────────────────────────────────────────────────────────────
usage() {
  echo "Usage: $0 {setup|teardown|status|install-service}"
  echo ""
  echo "  setup           Create all isolation namespaces"
  echo "  teardown        Remove all namespaces"
  echo "  status          Show namespace status"
  echo "  install-service Install as systemd service (auto-start on boot)"
  echo ""
  echo "Launchers (after setup):"
  echo "  launch-malware  <cmd>   Air-gapped malware analysis"
  echo "  launch-osint    <cmd>   Tor-routed OSINT"
  echo "  launch-pentest  <cmd>   Direct pentest interface"
  echo "  launch-forensic <img>   Forensic mode + chain of custody"
}

case "${1:-setup}" in
  setup)
    create_namespaces
    setup_airgap
    setup_tor_namespace
    setup_pentest_namespace
    setup_forensic_namespace
    create_launchers
    show_status
    ;;
  teardown) teardown ;;
  status)   show_status ;;
  install-service) install_service ;;
  *) usage ;;
esac
