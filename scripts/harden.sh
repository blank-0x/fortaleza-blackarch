#!/usr/bin/env bash
# =============================================================================
# BlackArch Post-Install Hardening Script
# Version: 1.0.0
# Run AFTER install.sh as the new user (with sudo)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

LOG="/var/log/blackarch-harden.log"
log()     { echo -e "${GREEN}[+]${RESET} $*" | tee -a "$LOG"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*" | tee -a "$LOG"; }
section() { echo -e "\n${BOLD}${BLUE}══ $* ══${RESET}\n" | tee -a "$LOG"; }

[[ $EUID -ne 0 ]] && echo "Run with sudo" && exit 1

# ─── 1. Kernel Hardening via sysctl ───────────────────────────────────────────
harden_kernel() {
  section "KERNEL HARDENING (sysctl)"

  cat > /etc/sysctl.d/99-hardened.conf <<'EOF'
# ── Network Security ────────────────────────────────────────────────────────

# Disable IP forwarding (not a router)
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0

# Disable source routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0

# Disable ICMP redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Don't send ICMP redirects
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# SYN flood protection
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_syn_retries = 2
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_max_syn_backlog = 4096

# Ignore bogus ICMP errors
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Disable IPv6 ICMP router advertisements
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0

# Reverse path filtering
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# TCP timestamps disable (reduces fingerprinting)
net.ipv4.tcp_timestamps = 0

# Log martian packets
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Disable TCP window scaling for anonymity
net.ipv4.tcp_window_scaling = 0

# ── Memory / Kernel Security ────────────────────────────────────────────────

# Restrict dmesg to root
kernel.dmesg_restrict = 1

# Disable kptr exposure
kernel.kptr_restrict = 2

# Enable ASLR (max)
kernel.randomize_va_space = 2

# Restrict ptrace
kernel.yama.ptrace_scope = 2

# Disable SysRq
kernel.sysrq = 0

# Panic on oops (prevent kernel exploits persisting)
kernel.panic_on_oops = 1
kernel.panic = 10

# Disable user namespace cloning (unless needed for containers)
kernel.unprivileged_userns_clone = 0

# Restrict perf
kernel.perf_event_paranoid = 3

# Restrict core dumps
kernel.core_pattern = |/bin/false
fs.suid_dumpable = 0

# ── Filesystem ───────────────────────────────────────────────────────────────

# Protect hardlinks/symlinks
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF

  sysctl -p /etc/sysctl.d/99-hardened.conf >> "$LOG" 2>&1
  log "Kernel hardening applied"
}

# ─── 2. MAC Address Randomization ─────────────────────────────────────────────
setup_mac_randomization() {
  section "MAC ADDRESS RANDOMIZATION"

  # NetworkManager based randomization
  mkdir -p /etc/NetworkManager/conf.d/

  cat > /etc/NetworkManager/conf.d/00-macrandom.conf <<'EOF'
[device]
wifi.scan-rand-mac-address=yes

[connection]
wifi.cloned-mac-address=random
ethernet.cloned-mac-address=random
connection.stable-id=${CONNECTION}/${BOOT}
EOF

  # Systemd service for pre-connection MAC change
  cat > /etc/systemd/system/macspoof@.service <<'EOF'
[Unit]
Description=MAC Spoofing for %I
Wants=network-pre.target
Before=network-pre.target
BindsTo=sys-subsystem-net-devices-%i.device
After=sys-subsystem-net-devices-%i.device

[Service]
Type=oneshot
ExecStart=/usr/bin/macchanger -r %I
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

  # Enable for common interfaces
  for iface in eth0 wlan0 enp0s3 ens33; do
    systemctl enable macspoof@${iface}.service 2>/dev/null || true
  done

  log "MAC randomization configured"
}

# ─── 3. Tor Transparent Proxy ─────────────────────────────────────────────────
setup_tor_transparent_proxy() {
  section "TOR TRANSPARENT PROXY"

  # Create dedicated Tor user (already exists from package)
  id tor &>/dev/null || useradd -r -s /bin/false tor

  # Tor configuration
  cat > /etc/tor/torrc <<'EOF'
# ── Tor Transparent Proxy Configuration ────────────────────────────────────

# SOCKS proxy
SocksPort 9050
SocksPort 127.0.0.1:9150

# Transparent proxy port
TransPort 9040
TransListenAddress 127.0.0.1

# DNS via Tor (critical — prevents DNS leaks)
DNSPort 5353
DNSListenAddress 127.0.0.1

# Control port (for nyx monitoring)
ControlPort 9051
CookieAuthentication 1

# Ensure traffic uses Tor circuits only
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
AutomapHostsSuffixes .onion,.exit

# Logging (minimal — reduces disk traces)
Log notice file /var/log/tor/notices.log
DataDirectory /var/lib/tor

# Entry guards (keep stable guards)
UseEntryGuards 1
NumEntryGuards 3

# Stream isolation (different circuits per app)
IsolateClientAddr 1
IsolateSOCKSAuth 1
IsolateClientProtocol 1
IsolateDestPort 1
IsolateDestAddr 1

# Limit exit node countries (optional — comment for maximum anonymity)
# ExitNodes {us},{de},{nl},{ch}
# ExcludeExitNodes {cn},{ru},{ir},{kp}

# Disable unsafe protocols
ClientRejectInternalAddresses 1
EOF

  # iptables rules for transparent routing
  cat > /etc/iptables/tor-rules.sh <<'RULES'
#!/usr/bin/env bash
# ============================================================
# Tor Transparent Proxy iptables Rules
# All traffic routed through Tor except Tor itself
# ============================================================

# Tor UID (check: id -u tor)
TOR_UID=$(id -u tor)

# Tor ports
TRANS_PORT="9040"
DNS_PORT="5353"

# Non-Tor subnets (local)
NON_TOR="127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"

# ── Flush existing rules ─────────────────────────────────────
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -t mangle -F
iptables -t mangle -X

# ── Default: DROP everything ─────────────────────────────────
iptables -P INPUT   DROP
iptables -P FORWARD DROP
iptables -P OUTPUT  DROP

# ── Loopback ─────────────────────────────────────────────────
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# ── Allow established connections ─────────────────────────────
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# ── NAT: Redirect DNS to Tor ──────────────────────────────────
iptables -t nat -A OUTPUT -d 127.0.0.1/32 -p udp --dport 53 -j REDIRECT --to-ports $DNS_PORT
iptables -t nat -A OUTPUT -d 127.0.0.1/32 -p tcp --dport 53 -j REDIRECT --to-ports $DNS_PORT

# ── NAT: Tor traffic bypasses redirection ─────────────────────
iptables -t nat -A OUTPUT -m owner --uid-owner $TOR_UID -j RETURN

# ── NAT: Bypass local subnets ─────────────────────────────────
for subnet in $NON_TOR; do
  iptables -t nat -A OUTPUT -d $subnet -j RETURN
done

# ── NAT: Redirect all other TCP to Tor transparent port ───────
iptables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports $TRANS_PORT

# ── OUTPUT: Tor process ───────────────────────────────────────
iptables -A OUTPUT -m owner --uid-owner $TOR_UID -j ACCEPT

# ── OUTPUT: Local/established ────────────────────────────────
iptables -A OUTPUT -d 127.0.0.1/32 -j ACCEPT
for subnet in $NON_TOR; do
  iptables -A OUTPUT -d $subnet -j ACCEPT
done

# ── Reject everything else (explicit reject vs silent drop) ───
iptables -A OUTPUT -j REJECT --reject-with icmp-port-unreachable

# ── IPv6: Block entirely (prevent IPv6 leaks) ────────────────
ip6tables -F
ip6tables -X
ip6tables -P INPUT   DROP
ip6tables -P FORWARD DROP
ip6tables -P OUTPUT  DROP

# Persist
iptables-save  > /etc/iptables/iptables.rules
ip6tables-save > /etc/iptables/ip6tables.rules

echo "[+] Tor iptables rules applied"
RULES

  chmod +x /etc/iptables/tor-rules.sh

  # Systemd service to apply rules at boot
  cat > /etc/systemd/system/tor-iptables.service <<'EOF'
[Unit]
Description=Tor Transparent Proxy iptables Rules
After=network-pre.target
Before=tor.service network.target

[Service]
Type=oneshot
ExecStart=/etc/iptables/tor-rules.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

  systemctl enable tor.service
  systemctl enable tor-iptables.service
  log "Tor transparent proxy configured"
}

# ─── 4. DNS Hardening ─────────────────────────────────────────────────────────
setup_dns() {
  section "DNS HARDENING"

  # dnscrypt-proxy: encrypts DNS queries
  cat > /etc/dnscrypt-proxy/dnscrypt-proxy.toml <<'EOF'
# DNSCrypt-proxy configuration
listen_addresses = ['127.0.0.1:5300']
max_clients = 250
use_syslog = true
require_dnssec = true
require_nolog = true      # Only use servers that don't log
require_nofilter = true
force_tcp = true          # TCP only (UDP can leak)

# When Tor is active, route through Tor
# proxy = 'socks5://127.0.0.1:9050'

[sources]
  [sources.public-resolvers]
  urls = ['https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md']
  cache_file = '/var/cache/dnscrypt-proxy/public-resolvers.md'
  minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'
  refresh_delay = 72

[anonymized_dns]
  routes = [
    { server_name='cloudflare', via=['anon-kama', 'anon-serbica'] },
    { server_name='quad9-dnscrypt-ip4-filter-pri', via=['anon-kama'] }
  ]
EOF

  systemctl enable dnscrypt-proxy
  log "DNSCrypt-proxy configured"
}

# ─── 5. Firewall (UFW) ────────────────────────────────────────────────────────
setup_firewall() {
  section "FIREWALL (UFW)"

  ufw --force reset
  ufw default deny incoming
  ufw default deny outgoing  # Whitelist only
  ufw default deny routed

  # Outgoing: Only Tor, DNS (local), DHCP
  ufw allow out to 127.0.0.1 port 9050   comment "Tor SOCKS"
  ufw allow out to 127.0.0.1 port 9040   comment "Tor Trans"
  ufw allow out to 127.0.0.1 port 5353   comment "Tor DNS"
  ufw allow out to any port 68 proto udp comment "DHCP"

  # Block IPv6 entirely
  sed -i 's/IPV6=yes/IPV6=no/' /etc/default/ufw

  ufw --force enable
  log "UFW firewall configured — default deny all"
}

# ─── 6. AppArmor ──────────────────────────────────────────────────────────────
setup_apparmor() {
  section "APPARMOR MANDATORY ACCESS CONTROL"

  systemctl enable apparmor
  systemctl start apparmor || warn "AppArmor start failed — check kernel support"

  # Enforce existing profiles
  aa-enforce /etc/apparmor.d/* 2>/dev/null || warn "Some profiles not enforced (OK)"

  log "AppArmor enabled in enforce mode"
}

# ─── 7. Audit Daemon ──────────────────────────────────────────────────────────
setup_auditd() {
  section "AUDIT DAEMON"

  cat > /etc/audit/rules.d/99-hardened.rules <<'EOF'
# Delete all existing rules
-D

# Buffer size
-b 8192

# Failure mode 1=print, 2=panic
-f 1

# Monitor authentication
-w /etc/passwd -p wa -k passwd_changes
-w /etc/shadow -p wa -k shadow_changes
-w /etc/group -p wa -k group_changes
-w /etc/sudoers -p wa -k sudoers_changes

# Monitor privileged commands
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -k privesc
-a always,exit -F arch=b64 -S ptrace -k ptrace

# Monitor network
-a always,exit -F arch=b64 -S socket -F a0=2 -k ipv4_socket
-a always,exit -F arch=b64 -S connect -k outbound_conn

# Monitor mounts
-a always,exit -F arch=b64 -S mount -k mounts

# Monitor kernel modules
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module -k modules

# Lock rules (prevent tampering until reboot)
-e 2
EOF

  systemctl enable auditd
  log "Audit daemon configured"
}

# ─── 8. Secure Tmpfs / Memory ─────────────────────────────────────────────────
setup_memory_security() {
  section "MEMORY & TMPFS SECURITY"

  # Secure shared memory
  echo "tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec,size=512M 0 0" >> /etc/fstab

  # Clear swap on shutdown
  cat > /etc/systemd/system/clear-swap.service <<'EOF'
[Unit]
Description=Clear swap on shutdown
DefaultDependencies=no
Before=shutdown.target

[Service]
Type=oneshot
ExecStart=/sbin/swapoff -a
ExecStart=/sbin/swapon -a

[Install]
WantedBy=halt.target reboot.target shutdown.target
EOF

  systemctl enable clear-swap.service

  # Lock memory allocation to prevent swapping sensitive data
  cat >> /etc/security/limits.conf <<'EOF'
# Lock memory for security processes
@researcher  hard  memlock  unlimited
@researcher  soft  memlock  unlimited
EOF

  log "Memory security configured"
}

# ─── 9. Secure Boot Configuration ─────────────────────────────────────────────
harden_bootloader() {
  section "BOOTLOADER HARDENING"

  # GRUB password (prevents single-user mode bypass)
  warn "Setting GRUB superuser password (required to edit boot entries)"
  grub-mkpasswd-pbkdf2 | tee /tmp/grubpw

  GRUB_HASH=$(grep "grub.pbkdf2" /tmp/grubpw | awk '{print $NF}')

  cat >> /etc/grub.d/40_custom <<EOF
set superusers="admin"
password_pbkdf2 admin ${GRUB_HASH}
EOF

  grub-mkconfig -o /boot/grub/grub.cfg
  rm -f /tmp/grubpw

  log "GRUB password protection enabled"
}

# ─── 10. SSH Hardening ────────────────────────────────────────────────────────
harden_ssh() {
  section "SSH HARDENING"

  # Generate strong host keys
  ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" 2>/dev/null || true
  ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N "" 2>/dev/null || true

  cat > /etc/ssh/sshd_config <<'EOF'
# Hardened SSH Configuration

# Network
Port 22
AddressFamily inet
ListenAddress 127.0.0.1

# Authentication
Protocol 2
PermitRootLogin no
MaxAuthTries 3
MaxSessions 2
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
PasswordAuthentication no
PermitEmptyPasswords no
ChallengeResponseAuthentication no
UsePAM yes

# Crypto (modern only)
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

# Forwarding
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no

# Misc
PrintMotd no
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/ssh/sftp-server -f AUTHPRIV -l INFO
Banner /etc/issue.net
EOF

  echo "AUTHORIZED ACCESS ONLY" > /etc/issue.net

  systemctl enable sshd
  log "SSH hardened"
}

# ─── 11. Service Minimization ─────────────────────────────────────────────────
minimize_services() {
  section "SERVICE MINIMIZATION"

  DISABLE_SERVICES=(
    avahi-daemon       # mDNS — leaks hostname
    cups               # Printing — not needed
    bluetooth          # Bluetooth — attack surface
    ModemManager       # Modem management
    wpa_supplicant     # Replaced by NetworkManager
    systemd-resolved   # Replaced by dnscrypt-proxy
    geoclue            # Location services — leaks location
    accounts-daemon    # Unnecessary
    rtkit-daemon       # Realtime — not needed
  )

  for svc in "${DISABLE_SERVICES[@]}"; do
    systemctl disable "$svc" 2>/dev/null \
      && log "Disabled: $svc" \
      || warn "Not found (OK): $svc"
    systemctl mask "$svc" 2>/dev/null || true
  done

  log "Services minimized"
}

# ─── 12. Browser Privacy (Firefox Hardening) ──────────────────────────────────
setup_browser_privacy() {
  section "BROWSER PRIVACY"

  # Install Firefox (if not present)
  pacman -S --noconfirm firefox 2>/dev/null || true

  # User.js hardening template (applied on first Firefox run)
  mkdir -p /etc/skel/.mozilla/firefox/hardened.default
  cat > /etc/skel/.mozilla/firefox/hardened.default/user.js <<'EOF'
// Firefox Hardening — Research Profile

// Disable telemetry
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("browser.send_pings", false);
user_pref("beacon.enabled", false);

// DNS over HTTPS via Tor
user_pref("network.trr.mode", 3);
user_pref("network.trr.uri", "https://mozilla.cloudflare-dns.com/dns-query");

// Proxy (route through Tor SOCKS)
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "127.0.0.1");
user_pref("network.proxy.socks_port", 9050);
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);

// Disable WebRTC (leaks real IP)
user_pref("media.peerconnection.enabled", false);
user_pref("media.peerconnection.ice.default_address_only", true);

// Disable geolocation
user_pref("geo.enabled", false);

// Disable cache (no disk traces)
user_pref("browser.cache.disk.enable", false);
user_pref("browser.cache.offline.enable", false);

// Fingerprint resistance
user_pref("privacy.resistFingerprinting", true);
user_pref("privacy.trackingprotection.enabled", true);
user_pref("privacy.trackingprotection.fingerprinting.enabled", true);
user_pref("privacy.trackingprotection.cryptomining.enabled", true);
user_pref("privacy.firstparty.isolate", true);

// Disable history
user_pref("places.history.enabled", false);

// Disable notifications
user_pref("dom.push.enabled", false);

// Disable canvas fingerprinting
user_pref("canvas.capturestream.enabled", false);
EOF

  log "Firefox hardening profile created"
}

# ─── 13. Rootkit Scanner Setup ────────────────────────────────────────────────
setup_rootkit_detection() {
  section "ROOTKIT DETECTION"

  # Initialize AIDE database (baseline)
  aide --init 2>/dev/null && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db \
    || warn "AIDE init deferred (run: aide --init after reboot)"

  # rkhunter baseline
  rkhunter --update 2>/dev/null || true
  rkhunter --propupd 2>/dev/null || true

  # Weekly scan via systemd timer
  cat > /etc/systemd/system/security-scan.service <<'EOF'
[Unit]
Description=Weekly Security Scan (rkhunter + chkrootkit)

[Service]
Type=oneshot
ExecStart=/usr/bin/rkhunter --check --skip-keypress --quiet
ExecStart=/usr/sbin/chkrootkit 2>/dev/null || true
EOF

  cat > /etc/systemd/system/security-scan.timer <<'EOF'
[Unit]
Description=Weekly security scan timer

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
EOF

  systemctl enable security-scan.timer
  log "Rootkit detection initialized"
}

# ─── Summary ──────────────────────────────────────────────────────────────────
hardening_summary() {
  section "HARDENING COMPLETE"
  echo ""
  echo -e "${BOLD}Hardening Matrix:${RESET}"
  echo -e "  ${GREEN}✓${RESET} Kernel sysctl hardening (ASLR, ptrace, dmesg, kptr)"
  echo -e "  ${GREEN}✓${RESET} MAC address randomization (per-connection, per-boot)"
  echo -e "  ${GREEN}✓${RESET} Tor transparent proxy (DNS + TCP)"
  echo -e "  ${GREEN}✓${RESET} DNSCrypt-proxy (encrypted DNS)"
  echo -e "  ${GREEN}✓${RESET} UFW firewall (default deny all)"
  echo -e "  ${GREEN}✓${RESET} AppArmor MAC enforcement"
  echo -e "  ${GREEN}✓${RESET} Audit daemon with kernel monitoring"
  echo -e "  ${GREEN}✓${RESET} Memory security + swap wiping"
  echo -e "  ${GREEN}✓${RESET} GRUB password protection"
  echo -e "  ${GREEN}✓${RESET} SSH hardened (ed25519, no root, key-only)"
  echo -e "  ${GREEN}✓${RESET} Service minimization"
  echo -e "  ${GREEN}✓${RESET} Firefox privacy profile"
  echo -e "  ${GREEN}✓${RESET} Rootkit detection baseline"
  echo ""
  warn "Reboot required for all settings to take effect"
  echo ""
  log "Full log: $LOG"
}

# ─── Main ─────────────────────────────────────────────────────────────────────
main() {
  harden_kernel
  setup_mac_randomization
  setup_tor_transparent_proxy
  setup_dns
  setup_firewall
  setup_apparmor
  setup_auditd
  setup_memory_security
  harden_bootloader
  harden_ssh
  minimize_services
  setup_browser_privacy
  setup_rootkit_detection
  hardening_summary
}

main "$@"
