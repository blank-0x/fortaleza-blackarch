#!/usr/bin/env bash
# =============================================================================
# BlackArch Hardened — Custom ISO Builder
# Version: 1.0.0
# Builds a custom live ISO with all hardening pre-configured
# Run on an existing Arch/BlackArch system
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

# ─── Config ───────────────────────────────────────────────────────────────────
ISO_NAME="blackarch-hardened"
ISO_VERSION="$(date +%Y.%m.%d)"
ISO_LABEL="${ISO_NAME}-${ISO_VERSION}"
BUILD_DIR="/tmp/iso-build"
PROFILE_DIR="${BUILD_DIR}/profile"
WORK_DIR="${BUILD_DIR}/work"
OUT_DIR="${BUILD_DIR}/output"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

section "CUSTOM ISO BUILDER — ${ISO_LABEL}"

# ─── Dependencies ─────────────────────────────────────────────────────────────
check_deps() {
  section "CHECKING DEPENDENCIES"

  DEPS=(archiso mksquashfs xorriso edk2-ovmf dosfstools libisoburn)
  for dep in "${DEPS[@]}"; do
    pacman -Qi "$dep" &>/dev/null \
      && log "Found: $dep" \
      || { warn "Installing: $dep"; pacman -S --noconfirm "$dep"; }
  done
}

# ─── Profile Setup ────────────────────────────────────────────────────────────
setup_profile() {
  section "SETTING UP BUILD PROFILE"

  rm -rf "$BUILD_DIR"
  mkdir -p "$PROFILE_DIR" "$WORK_DIR" "$OUT_DIR"

  # Use releng profile as base
  cp -r /usr/share/archiso/configs/releng/. "$PROFILE_DIR/"

  log "Profile base copied from releng"

  # ── packages.x86_64 ──────────────────────────────────────────────────────────
  cat > "${PROFILE_DIR}/packages.x86_64" <<'PKGS'
# Base system
base
base-devel
linux-hardened
linux-hardened-headers
linux-firmware
intel-ucode
amd-ucode

# Init / Boot
grub
efibootmgr
mkinitcpio

# Encryption
cryptsetup
lvm2

# Network
networkmanager
network-manager-applet
openssh
curl
wget

# Tor + Anonymization
tor
torsocks
nyx
proxychains-ng
macchanger
dnscrypt-proxy

# Firewall
iptables
ufw

# Security
apparmor
audit
fail2ban
firejail
rkhunter
chkrootkit
lynis
aide

# System tools
vim
nano
git
htop
tmux
tree
rsync
bash-completion
python
python-pip

# BlackArch tools (trimmed set for ISO — install full set post-boot)
nmap
masscan
nikto
sqlmap
metasploit
burpsuite
wireshark-qt
aircrack-ng
hashcat
john
volatility3
autopsy
sleuthkit
ghidra
radare2
gdb
frida
zaproxy
maltego

# Forensics
foremost
scalpel
dc3dd
safecopy
ddrescue

# OSINT
theharvester
recon-ng
spiderfoot
maltego

# Misc
bleachbit
secure-delete
PKGS

  log "Package list created"
}

# ─── Custom Files Overlay ─────────────────────────────────────────────────────
setup_overlay() {
  section "CUSTOM FILE OVERLAY"

  AIROOTFS="${PROFILE_DIR}/airootfs"
  mkdir -p "${AIROOTFS}/etc/"{sysctl.d,systemd/system,tor,iptables,ssh,apparmor.d,NetworkManager/conf.d}
  mkdir -p "${AIROOTFS}/usr/local/bin"
  mkdir -p "${AIROOTFS}/root/scripts"

  # ── Copy hardening scripts ────────────────────────────────────────────────
  cp "${SCRIPT_DIR}/harden.sh"  "${AIROOTFS}/root/scripts/"
  cp "${SCRIPT_DIR}/install.sh" "${AIROOTFS}/root/scripts/"
  chmod +x "${AIROOTFS}/root/scripts/"*.sh

  # ── sysctl hardening ─────────────────────────────────────────────────────
  cat > "${AIROOTFS}/etc/sysctl.d/99-hardened.conf" <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_timestamps = 0
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 2
kernel.sysrq = 0
kernel.panic_on_oops = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF

  # ── MAC randomization ────────────────────────────────────────────────────
  cat > "${AIROOTFS}/etc/NetworkManager/conf.d/00-macrandom.conf" <<'EOF'
[device]
wifi.scan-rand-mac-address=yes
[connection]
wifi.cloned-mac-address=random
ethernet.cloned-mac-address=random
EOF

  # ── Tor config ───────────────────────────────────────────────────────────
  cat > "${AIROOTFS}/etc/tor/torrc" <<'EOF'
SocksPort 9050
TransPort 9040
DNSPort 5353
DNSListenAddress 127.0.0.1
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
AutomapHostsSuffixes .onion,.exit
Log notice file /var/log/tor/notices.log
DataDirectory /var/lib/tor
EOF

  # ── Welcome message ──────────────────────────────────────────────────────
  cat > "${AIROOTFS}/etc/motd" <<'EOF'

  ██████╗ ██╗      █████╗  ██████╗██╗  ██╗ █████╗ ██████╗  ██████╗██╗  ██╗
  ██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝██╔══██╗██╔══██╗██╔════╝██║  ██║
  ██████╔╝██║     ███████║██║     █████╔╝ ███████║██████╔╝██║     ███████║
  ██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ██╔══██║██╔══██╗██║     ██╔══██║
  ██████╔╝███████╗██║  ██║╚██████╗██║  ██╗██║  ██║██║  ██║╚██████╗██║  ██║
  ╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝

  HARDENED • ANONYMIZED • RESEARCH BUILD

  Quick Start:
    Install to disk:   bash /root/scripts/install.sh
    Post-install:      bash /root/scripts/harden.sh
    Check Tor:         curl --socks5 127.0.0.1:9050 https://check.torproject.org/api/ip
    Network status:    bash /usr/local/bin/net-status

  [!] FOR AUTHORIZED RESEARCH USE ONLY

EOF

  # ── Network status tool ──────────────────────────────────────────────────
  cat > "${AIROOTFS}/usr/local/bin/net-status" <<'NETSTATUS'
#!/usr/bin/env bash
# Quick anonymity status check
echo ""
echo "=== NETWORK ANONYMITY STATUS ==="
echo ""

# Real IP check (bypassing Tor — should FAIL if Tor is working)
REAL_IP=$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null || echo "BLOCKED")
echo "Direct IP:   $REAL_IP"

# Tor IP
TOR_IP=$(curl -s --socks5 127.0.0.1:9050 --max-time 10 https://api.ipify.org 2>/dev/null || echo "TOR NOT RUNNING")
echo "Tor IP:      $TOR_IP"

# MAC addresses
echo ""
echo "=== MAC ADDRESSES ==="
ip link | grep -E "^[0-9]|ether" | grep -A1 "^[0-9]" | grep "ether" | awk '{print $2}'

# DNS leak check
echo ""
echo "=== DNS ==="
cat /etc/resolv.conf | grep nameserver
NETSTATUS

  chmod +x "${AIROOTFS}/usr/local/bin/net-status"

  # ── systemd services to enable in ISO ───────────────────────────────────
  mkdir -p "${AIROOTFS}/etc/systemd/system/multi-user.target.wants"

  # Enable tor on live boot
  ln -sf /usr/lib/systemd/system/tor.service \
    "${AIROOTFS}/etc/systemd/system/multi-user.target.wants/tor.service" 2>/dev/null || true

  ln -sf /usr/lib/systemd/system/NetworkManager.service \
    "${AIROOTFS}/etc/systemd/system/multi-user.target.wants/NetworkManager.service" 2>/dev/null || true

  log "Overlay files created"
}

# ─── ISO Build ────────────────────────────────────────────────────────────────
build_iso() {
  section "BUILDING ISO"

  log "Starting mkarchiso build — this takes 20-60 minutes..."

  mkarchiso \
    -v \
    -w "$WORK_DIR" \
    -o "$OUT_DIR" \
    "$PROFILE_DIR" \
    2>&1 | tee /tmp/iso-build.log

  ISO_FILE="${OUT_DIR}/$(ls ${OUT_DIR}/*.iso 2>/dev/null | head -1)"

  if [[ -f "$ISO_FILE" ]]; then
    log "ISO built successfully: $ISO_FILE"

    # Generate checksums
    sha256sum "$ISO_FILE" > "${ISO_FILE}.sha256"
    sha512sum "$ISO_FILE" > "${ISO_FILE}.sha512"
    log "Checksums generated"

    # Rename with our label
    FINAL_ISO="${OUT_DIR}/${ISO_LABEL}.iso"
    mv "$ISO_FILE" "$FINAL_ISO"
    sed -i "s|$(basename $ISO_FILE)|${ISO_LABEL}.iso|g" "${ISO_FILE}.sha256" "${ISO_FILE}.sha512" 2>/dev/null || true
    mv "${ISO_FILE}.sha256" "${FINAL_ISO}.sha256"
    mv "${ISO_FILE}.sha512" "${FINAL_ISO}.sha512"

    log "Final ISO: $FINAL_ISO"
    log "Size: $(du -sh $FINAL_ISO | cut -f1)"
  else
    error "ISO build failed — check /tmp/iso-build.log"
  fi
}

# ─── QEMU Test ────────────────────────────────────────────────────────────────
test_iso() {
  section "TESTING ISO IN QEMU"

  local ISO_FILE="${OUT_DIR}/${ISO_LABEL}.iso"

  if ! command -v qemu-system-x86_64 &>/dev/null; then
    warn "QEMU not installed — skipping test"
    return
  fi

  warn "Launching QEMU with 4GB RAM for ISO test..."
  warn "Press Ctrl+Alt+G to release mouse. Close window when done."

  qemu-system-x86_64 \
    -m 4096 \
    -smp 2 \
    -cdrom "$ISO_FILE" \
    -boot d \
    -enable-kvm \
    -cpu host \
    -vga virtio \
    -nic user,model=virtio \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2-ovmf/x64/OVMF_CODE.fd \
    2>/dev/null &

  log "QEMU launched in background (PID: $!)"
}

# ─── Summary ──────────────────────────────────────────────────────────────────
build_summary() {
  section "BUILD COMPLETE"

  echo ""
  echo -e "${BOLD}Output files:${RESET}"
  ls -lh "${OUT_DIR}/${ISO_LABEL}"* 2>/dev/null || true
  echo ""
  echo -e "${BOLD}Write to USB:${RESET}"
  echo "  sudo dd if=${OUT_DIR}/${ISO_LABEL}.iso of=/dev/sdX bs=4M status=progress oflag=sync"
  echo "  OR"
  echo "  sudo cp ${OUT_DIR}/${ISO_LABEL}.iso /dev/sdX"
  echo ""
  echo -e "${BOLD}Verify integrity:${RESET}"
  echo "  sha256sum -c ${OUT_DIR}/${ISO_LABEL}.iso.sha256"
  echo ""
}

# ─── Main ─────────────────────────────────────────────────────────────────────
main() {
  check_deps
  setup_profile
  setup_overlay
  build_iso
  test_iso
  build_summary
}

main "$@"
