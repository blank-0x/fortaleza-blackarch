#!/usr/bin/env bash
# =============================================================================
# BlackArch Hardened — Install Script
# Version: 1.2.0
# GitHub:  https://github.com/blank-0x/blackarch-hardened
#
# Hardware profile: HP Workstation / Intel i7 / 16GB RAM
# Disk strategy:
#   /dev/sda (256GB SSD) → OS root (LUKS2 encrypted)
#   /dev/sdb (120GB SSD) → VMs + tools (LUKS2 encrypted)
#   /dev/sdc (300GB HDD) → Evidence storage (LUKS2 encrypted)
#
# Also supports portable install to any target disk.
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

# ─── Version ──────────────────────────────────────────────────────────────────
VERSION="1.2.0"
GITHUB="https://github.com/blank-0x/blackarch-hardened"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

LOG_FILE="/tmp/blackarch-install-$(date +%Y%m%d-%H%M%S).log"

log()     { echo -e "${GREEN}[+]${RESET} $*" | tee -a "$LOG_FILE"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*" | tee -a "$LOG_FILE"; }
error()   { echo -e "${RED}[✗]${RESET} $*" | tee -a "$LOG_FILE"; exit 1; }
section() { echo -e "\n${BOLD}${BLUE}══ $* ══${RESET}\n" | tee -a "$LOG_FILE"; }
prompt()  { echo -e "${CYAN}[?]${RESET} $*"; }

banner() {
cat <<'EOF'
██████╗ ██╗      █████╗  ██████╗██╗  ██╗ █████╗ ██████╗  ██████╗██╗  ██╗
██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝██╔══██╗██╔══██╗██╔════╝██║  ██║
██████╔╝██║     ███████║██║     █████╔╝ ███████║██████╔╝██║     ███████║
██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ██╔══██║██╔══██╗██║     ██╔══██║
██████╔╝███████╗██║  ██║╚██████╗██║  ██╗██║  ██║██║  ██║╚██████╗██║  ██║
╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝
EOF
  echo -e "  ${BOLD}v${VERSION}${RESET} — ${BLUE}${GITHUB}${RESET}"
  echo -e "  ${YELLOW}[!] AUTHORIZED USE ONLY — Security Research & Education${RESET}"
  echo ""
}

[[ $EUID -ne 0 ]] && error "Run as root: sudo make install"

# ─── Hardware Profile ─────────────────────────────────────────────────────────
# HP Workstation / Intel i7 / 16GB RAM
CPU_VENDOR="intel"          # intel → intel-ucode only (no amd-ucode needed)
RAM_GB=16
SWAP_SIZE="8GiB"            # Half of RAM — good balance for 16GB
EFI_SIZE="512MiB"
BOOT_SIZE="1GiB"

# LUKS2 — tuned for SSD (higher iter-time OK on fast SSD)
LUKS_CIPHER="aes-xts-plain64"
LUKS_KEYSIZE="512"
LUKS_HASH="sha512"
LUKS_ITER_TIME="5000"       # 5s — strong brute-force resistance, SSD handles it

# System
HOSTNAME="workstation"      # Generic — reduces fingerprinting
TIMEZONE="UTC"
LOCALE="en_US.UTF-8"
NEW_USER="researcher"

# ─── Install Mode ─────────────────────────────────────────────────────────────
select_install_mode() {
  section "INSTALL MODE"

  echo ""
  echo -e "  ${BOLD}Select installation target:${RESET}"
  echo ""
  echo -e "  ${GREEN}[1]${RESET} HP Workstation (optimized)"
  echo -e "      SSD 256GB → OS | SSD 120GB → VMs/Tools | HDD 300GB → Evidence"
  echo ""
  echo -e "  ${GREEN}[2]${RESET} Portable / single disk"
  echo -e "      Install to any detected disk (for USB, other machines, etc.)"
  echo ""
  printf "  Choice [1/2]: "
  read -rn1 MODE
  echo ""

  case "$MODE" in
    1) install_hp_workstation ;;
    2) install_portable ;;
    *) error "Invalid choice" ;;
  esac
}

# ─── HP Workstation 3-Disk Setup ─────────────────────────────────────────────
install_hp_workstation() {
  section "HP WORKSTATION — 3-DISK LAYOUT"

  echo -e "  ${BOLD}Detected disks:${RESET}"
  lsblk -d -o NAME,SIZE,TYPE,MODEL | grep -v loop
  echo ""

  warn "This will configure THREE disks:"
  warn "  OS disk    (256GB SSD)  — enter path, e.g. /dev/sda"
  warn "  Tools disk (120GB SSD)  — enter path, e.g. /dev/sdb"
  warn "  Evidence disk (300GB HDD) — enter path, e.g. /dev/sdc"
  echo ""

  prompt "OS disk (256GB SSD): "
  read -r OS_DISK
  prompt "Tools disk (120GB SSD): "
  read -r TOOLS_DISK
  prompt "Evidence disk (300GB HDD): "
  read -r EVIDENCE_DISK

  for disk in "$OS_DISK" "$TOOLS_DISK" "$EVIDENCE_DISK"; do
    [[ ! -b "$disk" ]] && error "Not a valid disk: $disk"
  done

  warn "ALL DATA on $OS_DISK, $TOOLS_DISK, $EVIDENCE_DISK will be DESTROYED"
  prompt "Type 'CONFIRM' to proceed: "
  read -r CONFIRM
  [[ "$CONFIRM" != "CONFIRM" ]] && error "Aborted"

  # Partition OS disk
  _partition_os_disk "$OS_DISK"
  _encrypt_disk "$OS_DISK" "cryptroot" "OS"
  _format_os "$OS_DISK"

  # Partition tools disk
  _partition_data_disk "$TOOLS_DISK" "crypttools" "TOOLS"

  # Partition evidence disk
  _partition_data_disk "$EVIDENCE_DISK" "cryptevidence" "EVIDENCE"

  _mount_all "$OS_DISK"
  _install_base
  _generate_fstab_multidisk "$OS_DISK" "$TOOLS_DISK" "$EVIDENCE_DISK"
  _configure_chroot "$OS_DISK"
  _install_blackarch
  _post_install_summary_multidisk
}

# ─── Portable / Single Disk ───────────────────────────────────────────────────
install_portable() {
  section "PORTABLE INSTALL — SINGLE DISK"

  echo ""
  lsblk -d -o NAME,SIZE,TYPE,MODEL | grep -v loop
  echo ""
  prompt "Target disk (e.g. /dev/sda, /dev/nvme0n1): "
  read -r TARGET_DISK

  [[ ! -b "$TARGET_DISK" ]] && error "Invalid disk: $TARGET_DISK"

  warn "ALL DATA on $TARGET_DISK will be DESTROYED"
  prompt "Type 'CONFIRM' to proceed: "
  read -r CONFIRM
  [[ "$CONFIRM" != "CONFIRM" ]] && error "Aborted"

  _partition_os_disk "$TARGET_DISK"
  _encrypt_disk "$TARGET_DISK" "cryptroot" "OS"
  _format_os "$TARGET_DISK"
  _mount_all "$TARGET_DISK"
  _install_base
  _generate_fstab "$TARGET_DISK"
  _configure_chroot "$TARGET_DISK"
  _install_blackarch
  _post_install_summary
}

# ─── Partition Helpers ────────────────────────────────────────────────────────
_partition_os_disk() {
  local DISK="$1"
  section "PARTITIONING OS DISK: $DISK"

  wipefs -af "$DISK" >> "$LOG_FILE" 2>&1
  sgdisk --zap-all "$DISK" >> "$LOG_FILE" 2>&1

  parted -s "$DISK" mklabel gpt
  parted -s "$DISK" mkpart EFI  fat32  1MiB       "$EFI_SIZE"
  parted -s "$DISK" set 1 esp on
  parted -s "$DISK" mkpart BOOT ext4   "$EFI_SIZE" "$((512 + 1024))MiB"
  parted -s "$DISK" mkpart SWAP linux-swap "$((512 + 1024))MiB" "$((512 + 1024 + 8192))MiB"
  parted -s "$DISK" mkpart ROOT ext4   "$((512 + 1024 + 8192))MiB" 100%

  partprobe "$DISK"; sleep 2
  log "OS disk partitioned"
}

_partition_data_disk() {
  local DISK="$1"
  local LABEL="$2"
  local PURPOSE="$3"

  section "PARTITIONING $PURPOSE DISK: $DISK"

  wipefs -af "$DISK" >> "$LOG_FILE" 2>&1
  sgdisk --zap-all "$DISK" >> "$LOG_FILE" 2>&1
  parted -s "$DISK" mklabel gpt
  parted -s "$DISK" mkpart "${PURPOSE}" ext4 1MiB 100%

  partprobe "$DISK"; sleep 2

  # Determine partition suffix
  local PART="${DISK}1"
  [[ "$DISK" == *nvme* ]] && PART="${DISK}p1"

  log "Encrypting $PURPOSE disk..."
  warn "Set LUKS passphrase for $PURPOSE disk ($DISK):"
  cryptsetup luksFormat \
    --type luks2 \
    --cipher "$LUKS_CIPHER" \
    --key-size "$LUKS_KEYSIZE" \
    --hash "$LUKS_HASH" \
    --iter-time "$LUKS_ITER_TIME" \
    --use-random \
    --verify-passphrase \
    "$PART"

  cryptsetup luksOpen "$PART" "$LABEL"
  mkfs.ext4 -L "$PURPOSE" "/dev/mapper/${LABEL}"
  log "$PURPOSE disk encrypted and formatted"
}

_encrypt_disk() {
  local DISK="$1"
  local LABEL="$2"
  local PURPOSE="$3"

  local PART="${DISK}4"
  [[ "$DISK" == *nvme* ]] && PART="${DISK}p4"

  section "LUKS2 ENCRYPTION: $PURPOSE ($PART)"
  log "Cipher: $LUKS_CIPHER | Keysize: ${LUKS_KEYSIZE}bit | Hash: $LUKS_HASH | Iter: ${LUKS_ITER_TIME}ms"
  warn "Set your LUKS passphrase (20+ chars recommended for real engagements):"

  cryptsetup luksFormat \
    --type luks2 \
    --cipher "$LUKS_CIPHER" \
    --key-size "$LUKS_KEYSIZE" \
    --hash "$LUKS_HASH" \
    --iter-time "$LUKS_ITER_TIME" \
    --use-random \
    --verify-passphrase \
    "$PART"

  cryptsetup luksOpen "$PART" "$LABEL"
  log "LUKS2 container active: /dev/mapper/${LABEL}"
}

_format_os() {
  local DISK="$1"

  local EFI_PART="${DISK}1"
  local BOOT_PART="${DISK}2"
  local SWAP_PART="${DISK}3"
  [[ "$DISK" == *nvme* ]] && {
    EFI_PART="${DISK}p1"
    BOOT_PART="${DISK}p2"
    SWAP_PART="${DISK}p3"
  }

  mkfs.fat -F32 -n EFI "$EFI_PART"
  mkfs.ext4 -L "boot" -O "^has_journal" "$BOOT_PART"   # No journal on /boot (reduces writes/traces)
  mkfs.ext4 -L "root" "/dev/mapper/cryptroot"
  mkswap -L "swap" "$SWAP_PART"
  log "Filesystems formatted"
}

_mount_all() {
  local DISK="$1"

  local EFI_PART="${DISK}1"
  local BOOT_PART="${DISK}2"
  local SWAP_PART="${DISK}3"
  [[ "$DISK" == *nvme* ]] && {
    EFI_PART="${DISK}p1"
    BOOT_PART="${DISK}p2"
    SWAP_PART="${DISK}p3"
  }

  mount /dev/mapper/cryptroot /mnt
  mkdir -p /mnt/{boot,efi}
  mount "$BOOT_PART" /mnt/boot
  mount "$EFI_PART"  /mnt/efi
  swapon "$SWAP_PART" || true
  log "Filesystems mounted"
}

# ─── Base System ──────────────────────────────────────────────────────────────
_install_base() {
  section "BASE SYSTEM INSTALL"

  # Intel only (HP workstation + i7) — skip amd-ucode
  reflector --country US,DE,NL --latest 10 --sort rate \
    --save /etc/pacman.d/mirrorlist 2>/dev/null || warn "reflector failed — using existing mirrors"

  pacstrap /mnt \
    base base-devel \
    linux-hardened linux-hardened-headers linux-firmware \
    intel-ucode \
    grub efibootmgr \
    networkmanager \
    cryptsetup lvm2 \
    sudo vim git curl wget \
    python python-pip \
    bash-completion htop tmux \
    2>&1 | tee -a "$LOG_FILE"

  log "Base system installed (intel-ucode, linux-hardened)"
}

# ─── fstab ────────────────────────────────────────────────────────────────────
_generate_fstab() {
  genfstab -U /mnt >> /mnt/etc/fstab
  # Harden mount options
  sed -i 's|ext4\s*defaults|ext4 defaults,noatime,nodiratime|g' /mnt/etc/fstab
  echo "tmpfs /tmp     tmpfs defaults,nosuid,nodev,noexec,mode=1777,size=4G  0 0" >> /mnt/etc/fstab
  echo "tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec,size=2G            0 0" >> /mnt/etc/fstab
  log "fstab generated"
}

_generate_fstab_multidisk() {
  local OS_DISK="$1"
  local TOOLS_DISK="$2"
  local EVIDENCE_DISK="$3"

  _generate_fstab

  # Mount points for additional disks
  mkdir -p /mnt/tools /mnt/evidence

  # Tools disk (auto-mount at boot with crypttab)
  local TOOLS_PART="${TOOLS_DISK}1"
  [[ "$TOOLS_DISK" == *nvme* ]] && TOOLS_PART="${TOOLS_DISK}p1"
  local TOOLS_UUID=$(blkid -s UUID -o value "$TOOLS_PART")

  local EVIDENCE_PART="${EVIDENCE_DISK}1"
  [[ "$EVIDENCE_DISK" == *nvme* ]] && EVIDENCE_PART="${EVIDENCE_DISK}p1"
  local EVIDENCE_UUID=$(blkid -s UUID -o value "$EVIDENCE_PART")

  # crypttab entries
  echo "crypttools  UUID=${TOOLS_UUID}     none luks,noearly" >> /mnt/etc/crypttab
  echo "cryptevidence UUID=${EVIDENCE_UUID} none luks,noearly,noauto" >> /mnt/etc/crypttab

  # fstab entries
  echo "/dev/mapper/crypttools    /tools    ext4 defaults,noatime 0 2" >> /mnt/etc/fstab
  echo "/dev/mapper/cryptevidence /evidence ext4 defaults,noatime,ro 0 2" >> /mnt/etc/fstab

  log "Multi-disk fstab + crypttab configured"
  log "  /tools    → Tools/VM disk (auto-mount)"
  log "  /evidence → Evidence disk (manual mount, read-only by default)"
}

# ─── Chroot ───────────────────────────────────────────────────────────────────
_configure_chroot() {
  local DISK="$1"
  local ROOT_PART="${DISK}4"
  [[ "$DISK" == *nvme* ]] && ROOT_PART="${DISK}p4"

  section "CHROOT CONFIGURATION"

  arch-chroot /mnt /bin/bash <<CHROOT
set -euo pipefail

ln -sf /usr/share/zoneinfo/UTC /etc/localtime
hwclock --systohc --utc

echo "en_US.UTF-8 UTF-8" > /etc/locale.gen
locale-gen
echo "LANG=en_US.UTF-8" > /etc/locale.conf
echo "KEYMAP=us" > /etc/vconsole.conf
echo "workstation" > /etc/hostname

cat > /etc/hosts <<EOF
127.0.0.1   localhost
::1         localhost
127.0.1.1   workstation.localdomain workstation
EOF

# mkinitcpio — encrypt hook
sed -i 's/^HOOKS=.*/HOOKS=(base udev autodetect keyboard keymap consolefont modconf block encrypt lvm2 filesystems fsck)/' /etc/mkinitcpio.conf
mkinitcpio -p linux-hardened

# GRUB with LUKS2
ROOT_UUID=\$(blkid -s UUID -o value ${ROOT_PART})
sed -i "s|GRUB_CMDLINE_LINUX=\"\"|GRUB_CMDLINE_LINUX=\"cryptdevice=UUID=\${ROOT_UUID}:cryptroot root=/dev/mapper/cryptroot\"|" /etc/default/grub

cat >> /etc/default/grub <<EOF

# Security hardening kernel params
GRUB_CMDLINE_LINUX_DEFAULT="quiet loglevel=3 apparmor=1 security=apparmor audit=1 slab_nomerge slub_debug=FZP page_alloc.shuffle=1 pti=on vsyscall=none debugfs=off oops=panic mce=0 tsx=off tsx_async_abort=full,nosmt"
GRUB_ENABLE_CRYPTODISK=y
EOF

grub-install --target=x86_64-efi --efi-directory=/efi --bootloader-id=GRUB --recheck
grub-mkconfig -o /boot/grub/grub.cfg

# User
useradd -m -G wheel,audio,video,optical,storage -s /bin/bash researcher
echo "Set password for researcher:"
passwd researcher
echo "%wheel ALL=(ALL:ALL) ALL" > /etc/sudoers.d/wheel
chmod 440 /etc/sudoers.d/wheel
passwd -l root

# Services
systemctl enable NetworkManager

echo "[CHROOT] Complete"
CHROOT
  log "Chroot configuration complete"
}

# ─── BlackArch ────────────────────────────────────────────────────────────────
_install_blackarch() {
  section "BLACKARCH REPOSITORY + TOOLS"

  arch-chroot /mnt /bin/bash <<'CHROOT'
# Verify strap.sh before running (SHA1 check)
curl -sL https://blackarch.org/strap.sh -o /tmp/strap.sh
EXPECTED="9c15f5d3d6f3f8ad63a6927ba78ed54f1a52176b"
ACTUAL=$(sha1sum /tmp/strap.sh | awk '{print $1}')
if [[ "$ACTUAL" != "$EXPECTED" ]]; then
  echo "[!!] strap.sh SHA1 MISMATCH — possible tampering"
  echo "     Expected: $EXPECTED"
  echo "     Actual:   $ACTUAL"
  echo "[!!] Aborting BlackArch install"
  exit 1
fi
echo "[+] strap.sh SHA1 verified"
chmod +x /tmp/strap.sh
/tmp/strap.sh

pacman -Syyu --noconfirm

# Install by functional group — modular, avoids bloat
GROUPS=(
  blackarch-networking
  blackarch-webapp
  blackarch-exploitation
  blackarch-forensic
  blackarch-malware
  blackarch-recon
  blackarch-reversing
  blackarch-wireless
  blackarch-sniffing
  blackarch-crypto
  blackarch-anti-forensic
)

for grp in "${GROUPS[@]}"; do
  pacman -S --noconfirm --needed "$grp" 2>/dev/null \
    || echo "[!] $grp partial install (OK)"
done

# Essential individual tools
pacman -S --noconfirm --needed \
  tor torsocks torctl nyx \
  proxychains-ng macchanger \
  firejail apparmor audit \
  fail2ban ufw \
  dnscrypt-proxy \
  qemu-full virt-manager \
  bleachbit secure-delete wipe \
  rkhunter chkrootkit lynis aide \
  dc3dd foremost scalpel \
  volatility3 autopsy sleuthkit \
  ghidra radare2 gdb frida \
  metasploit burpsuite wireshark-qt \
  nmap masscan nikto sqlmap \
  aircrack-ng hashcat john \
  theharvester recon-ng spiderfoot \
  2>/dev/null || true
CHROOT
}

# ─── Summaries ────────────────────────────────────────────────────────────────
_post_install_summary() {
  section "INSTALLATION COMPLETE"
  log "System: BlackArch Hardened v${VERSION}"
  log "Kernel: linux-hardened + intel-ucode"
  log "Encryption: LUKS2 AES-XTS-512/SHA-512/5000ms"
  log "User: researcher (sudo wheel)"
  echo ""
  warn "NEXT STEPS:"
  echo "  1. Unmount and reboot"
  echo "  2. Verify LUKS decryption prompt on boot"
  echo "  3. sudo make harden"
  echo "  4. sudo make antiforensics"
  echo "  5. sudo make netns"
  echo "  6. sudo make secure-boot  (after verifying boot works)"
  echo ""
  log "Log: $LOG_FILE"
}

_post_install_summary_multidisk() {
  _post_install_summary
  echo ""
  log "Disk layout:"
  log "  / (root)  → ${OS_DISK} (LUKS2 encrypted)"
  log "  /tools    → ${TOOLS_DISK} (LUKS2 encrypted, auto-mount)"
  log "  /evidence → ${EVIDENCE_DISK} (LUKS2 encrypted, read-only, manual mount)"
  echo ""
  warn "Evidence disk (/evidence) requires manual unlock:"
  echo "  cryptsetup luksOpen /dev/sdX1 cryptevidence"
  echo "  mount /dev/mapper/cryptevidence /evidence"
}

# ─── Main ─────────────────────────────────────────────────────────────────────
main() {
  clear
  banner
  echo "Log: $LOG_FILE"
  echo ""
  select_install_mode
}

main "$@"
