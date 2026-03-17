#!/usr/bin/env bash
# =============================================================================
# Anonymity Control Panel
# Toggle Tor, check leaks, manage identity rotation
# =============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

TOR_SOCKS="127.0.0.1:9050"
TOR_CONTROL="127.0.0.1:9051"
CURL_TOR="curl -s --socks5-hostname $TOR_SOCKS --max-time 15"

header() {
  clear
  echo -e "${BOLD}${BLUE}"
  echo "  ╔══════════════════════════════════════════╗"
  echo "  ║       ANONYMITY CONTROL PANEL            ║"
  echo "  ╚══════════════════════════════════════════╝"
  echo -e "${RESET}"
}

# ─── Status Check ─────────────────────────────────────────────────────────────
check_status() {
  header
  echo -e "${BOLD}[ ANONYMITY STATUS ]${RESET}"
  echo ""

  # Tor service
  if systemctl is-active --quiet tor; then
    echo -e "  Tor Service:      ${GREEN}● RUNNING${RESET}"
  else
    echo -e "  Tor Service:      ${RED}● STOPPED${RESET}"
  fi

  # Tor circuit
  TOR_IP=$($CURL_TOR https://api.ipify.org 2>/dev/null || echo "CIRCUIT DOWN")
  if [[ "$TOR_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    echo -e "  Tor Exit IP:      ${GREEN}$TOR_IP${RESET}"
  else
    echo -e "  Tor Exit IP:      ${RED}FAILED${RESET}"
  fi

  # Check if actually using Tor
  TOR_CHECK=$($CURL_TOR https://check.torproject.org/api/ip 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print('YES' if d.get('IsTor') else 'NO')" 2>/dev/null || echo "UNKNOWN")
  if [[ "$TOR_CHECK" == "YES" ]]; then
    echo -e "  Tor Verified:     ${GREEN}✓ CONFIRMED TOR${RESET}"
  else
    echo -e "  Tor Verified:     ${RED}✗ NOT TOR (LEAK RISK!)${RESET}"
  fi

  echo ""

  # MAC addresses
  echo -e "${BOLD}[ NETWORK INTERFACES ]${RESET}"
  ip -o link show | while read -r line; do
    IFACE=$(echo "$line" | awk '{print $2}' | tr -d ':')
    MAC=$(echo "$line" | grep -oP '(?<=ether )\S+' || echo "N/A")
    STATE=$(echo "$line" | grep -oP '(?<=state )\S+' || echo "?")
    [[ "$IFACE" == "lo" ]] && continue
    echo -e "  $IFACE  MAC: ${CYAN}$MAC${RESET}  State: $STATE"
  done

  echo ""

  # DNS check
  echo -e "${BOLD}[ DNS CONFIGURATION ]${RESET}"
  echo -e "  Resolv.conf: $(grep nameserver /etc/resolv.conf | head -1 | awk '{print $2}')"

  # Check for DNS leaks via Tor
  DNS_TEST=$($CURL_TOR https://www.dnsleaktest.com/results.json 2>/dev/null | python3 -c "
import sys, json
try:
  data = json.load(sys.stdin)
  for entry in data[:2]:
    print(f\"  DNS Server: {entry.get('ip','?')} ({entry.get('country','?')})\")
except:
  print('  DNS leak test unavailable')
" 2>/dev/null || echo "  DNS test failed")
  echo -e "$DNS_TEST"

  echo ""

  # Firewall
  echo -e "${BOLD}[ FIREWALL ]${RESET}"
  if ufw status 2>/dev/null | grep -q "Status: active"; then
    echo -e "  UFW:              ${GREEN}● ACTIVE${RESET}"
    ufw status 2>/dev/null | grep -v "Status" | head -8 | sed 's/^/  /'
  else
    echo -e "  UFW:              ${YELLOW}○ INACTIVE${RESET}"
  fi

  echo ""
  echo -e "  ${CYAN}Press any key to continue...${RESET}"
  read -rn1
}

# ─── New Identity ─────────────────────────────────────────────────────────────
new_identity() {
  echo -e "${CYAN}[>] Requesting new Tor identity...${RESET}"

  # Signal Tor to build new circuits
  if command -v torctl &>/dev/null; then
    torctl newnym && echo -e "${GREEN}[+] New identity requested via torctl${RESET}"
  else
    # Direct control port signal
    (echo -e "AUTHENTICATE\nSIGNAL NEWNYM\nQUIT" | nc -q1 127.0.0.1 9051) 2>/dev/null \
      && echo -e "${GREEN}[+] New Tor identity requested${RESET}" \
      || echo -e "${YELLOW}[!] Control port unavailable — restart Tor instead${RESET}"
  fi

  sleep 3  # Wait for new circuits

  NEW_IP=$($CURL_TOR https://api.ipify.org 2>/dev/null || echo "?")
  echo -e "  New exit IP: ${GREEN}$NEW_IP${RESET}"
}

# ─── MAC Rotation ─────────────────────────────────────────────────────────────
rotate_mac() {
  echo -e "${CYAN}[>] Rotating MAC addresses...${RESET}"

  ip link show | grep -oP '^\d+: \K[^:]+' | grep -v lo | while read -r iface; do
    OLD_MAC=$(ip link show "$iface" | grep -oP '(?<=ether )\S+')

    # Take interface down, change MAC, bring up
    ip link set "$iface" down 2>/dev/null
    macchanger -r "$iface" 2>/dev/null
    ip link set "$iface" up 2>/dev/null

    NEW_MAC=$(ip link show "$iface" | grep -oP '(?<=ether )\S+')
    echo -e "  ${iface}: ${RED}$OLD_MAC${RESET} → ${GREEN}$NEW_MAC${RESET}"
  done

  # Reconnect NetworkManager
  nmcli networking off && nmcli networking on 2>/dev/null || true
  echo -e "${GREEN}[+] MAC rotation complete${RESET}"
}

# ─── Tor Toggle ───────────────────────────────────────────────────────────────
toggle_tor() {
  if systemctl is-active --quiet tor; then
    echo -e "${YELLOW}[!] Disabling Tor transparent proxy...${RESET}"
    systemctl stop tor

    # Flush iptables back to permissive (WARNING: exposed)
    iptables -F
    iptables -X
    iptables -t nat -F
    iptables -t nat -X
    iptables -P INPUT   ACCEPT
    iptables -P OUTPUT  ACCEPT
    iptables -P FORWARD DROP
    echo -e "${RED}[!] WARNING: Traffic is now DIRECT — not anonymized${RESET}"
  else
    echo -e "${GREEN}[>] Enabling Tor transparent proxy...${RESET}"
    systemctl start tor
    sleep 3
    bash /etc/iptables/tor-rules.sh 2>/dev/null || warn "iptables rules not found — run harden.sh first"
    echo -e "${GREEN}[+] Tor transparent proxy active${RESET}"
  fi
}

# ─── Panic Wipe ───────────────────────────────────────────────────────────────
panic_wipe() {
  echo -e "${RED}${BOLD}[!!] EMERGENCY WIPE${RESET}"
  echo -e "${RED}This will clear RAM-based traces, logs, and browser data.${RESET}"
  echo -e "${YELLOW}Type 'WIPE' to confirm: ${RESET}"
  read -r CONFIRM

  [[ "$CONFIRM" != "WIPE" ]] && echo "Cancelled" && return

  # Clear bash history
  history -c
  cat /dev/null > ~/.bash_history

  # Tor logs
  cat /dev/null > /var/log/tor/notices.log 2>/dev/null || true

  # System logs (keep structure, wipe content)
  journalctl --rotate 2>/dev/null
  journalctl --vacuum-time=1s 2>/dev/null

  # Browser cache
  rm -rf ~/.cache/mozilla/firefox/ 2>/dev/null || true
  rm -rf ~/.cache/chromium/ 2>/dev/null || true

  # /tmp wipe
  find /tmp -type f -exec shred -uz {} \; 2>/dev/null || true

  # Sync memory
  sync
  echo 3 > /proc/sys/vm/drop_caches

  echo -e "${GREEN}[+] Emergency wipe complete${RESET}"
}

# ─── Full Leak Test ───────────────────────────────────────────────────────────
leak_test() {
  header
  echo -e "${BOLD}[ COMPREHENSIVE LEAK TEST ]${RESET}"
  echo ""

  # IP leak
  echo -e "${CYAN}[1] IP Address Test${RESET}"
  DIRECT_IP=$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null || echo "BLOCKED")
  TOR_IP=$($CURL_TOR https://api.ipify.org 2>/dev/null || echo "TOR DOWN")
  echo "    Direct:  $DIRECT_IP"
  echo "    Via Tor: $TOR_IP"
  [[ "$DIRECT_IP" == "$TOR_IP" ]] && echo -e "    ${RED}[!!] POSSIBLE LEAK — IPs MATCH${RESET}" || echo -e "    ${GREEN}[✓] IPs differ${RESET}"

  echo ""
  echo -e "${CYAN}[2] WebRTC Leak (requires browser)${RESET}"
  echo "    Visit: https://browserleaks.com/webrtc"

  echo ""
  echo -e "${CYAN}[3] DNS Leak Test${RESET}"
  echo "    Visit: https://dnsleaktest.com (via Tor browser)"

  echo ""
  echo -e "${CYAN}[4] Hostname Check${RESET}"
  echo "    Hostname: $(hostname)"
  [[ "$(hostname)" =~ (kali|arch|user|ubuntu) ]] && echo -e "    ${YELLOW}[!] Generic hostname detected — good${RESET}"

  echo ""
  echo -e "${CYAN}[5] Timezone Check${RESET}"
  echo "    TZ: $(timedatectl show --property=Timezone --value)"
  [[ "$(timedatectl show --property=Timezone --value)" == "UTC" ]] \
    && echo -e "    ${GREEN}[✓] UTC — reduced metadata leakage${RESET}" \
    || echo -e "    ${YELLOW}[!] Non-UTC timezone — consider changing to UTC${RESET}"

  echo ""
  echo -e "  ${CYAN}Press any key to continue...${RESET}"
  read -rn1
}

# ─── Menu ─────────────────────────────────────────────────────────────────────
main_menu() {
  while true; do
    header
    echo -e "  ${BOLD}SELECT ACTION:${RESET}"
    echo ""
    echo -e "  ${GREEN}[1]${RESET} Check anonymity status"
    echo -e "  ${GREEN}[2]${RESET} Full leak test"
    echo -e "  ${GREEN}[3]${RESET} New Tor identity"
    echo -e "  ${GREEN}[4]${RESET} Rotate MAC addresses"
    echo -e "  ${GREEN}[5]${RESET} Toggle Tor on/off"
    echo -e "  ${RED}[6]${RESET} Emergency panic wipe"
    echo -e "  ${CYAN}[q]${RESET} Quit"
    echo ""
    printf "  Choice: "
    read -rn1 choice
    echo ""

    case "$choice" in
      1) check_status ;;
      2) leak_test ;;
      3) [[ $EUID -ne 0 ]] && echo "Needs root" || new_identity ;;
      4) [[ $EUID -ne 0 ]] && echo "Needs root" || rotate_mac ;;
      5) [[ $EUID -ne 0 ]] && echo "Needs root" || toggle_tor ;;
      6) [[ $EUID -ne 0 ]] && echo "Needs root" || panic_wipe ;;
      q|Q) echo ""; exit 0 ;;
      *) echo "Invalid choice" ;;
    esac
  done
}

main_menu
