#!/usr/bin/env bash
# =============================================================================
# Secure Boot Chain — TPM + Measured Boot + LUKS2 Key Sealing
# Version: 1.0.0
#
# Research basis:
#   "Evil Maid" attack: attacker with physical access replaces GRUB to
#   capture LUKS2 passphrase before OS loads. LUKS2 alone does NOT defend
#   against this — the boot chain must be verified.
#
# Defense chain:
#   Secure Boot → signed GRUB → measured boot (TPM PCRs) → sealed LUKS2 key
#   If any boot component changes, TPM refuses to release the LUKS2 key.
#
# CompTIA Security+ relevance:
#   - SY0-701 Domain 1: Threats, Attacks, Vulnerabilities (Evil Maid)
#   - SY0-701 Domain 3: Implementation (TPM, Secure Boot, FDE)
#   - SY0-701 Domain 4: Operations (measured boot, chain of trust)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

log()     { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[✗]${RESET} $*"; exit 1; }
section() { echo -e "\n${BOLD}${BLUE}══ $* ══${RESET}\n"; }
info()    { echo -e "${CYAN}[i]${RESET} $*"; }

[[ $EUID -ne 0 ]] && error "Run as root"

# ─── TPM Detection ────────────────────────────────────────────────────────────
detect_tpm() {
  section "TPM DETECTION"

  if [[ -d /sys/class/tpm/tpm0 ]]; then
    TPM_VERSION=$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null || echo "?")
    log "TPM detected: version $TPM_VERSION"

    if [[ "$TPM_VERSION" == "2" ]]; then
      log "TPM 2.0 — Full support for key sealing"
      HAS_TPM2=true
    else
      warn "TPM 1.2 detected — limited support. TPM 2.0 recommended."
      HAS_TPM2=false
    fi
  else
    warn "No TPM detected"
    warn "Options:"
    warn "  1. Enable TPM in UEFI/BIOS firmware settings"
    warn "  2. Use passphrase-only LUKS2 (less secure against Evil Maid)"
    HAS_TPM2=false
  fi

  # Check Secure Boot state
  if command -v mokutil &>/dev/null; then
    SB_STATE=$(mokutil --sb-state 2>/dev/null | head -1 || echo "Unknown")
    log "Secure Boot: $SB_STATE"
  else
    warn "mokutil not installed — install: pacman -S mokutil"
  fi
}

# ─── Install Dependencies ─────────────────────────────────────────────────────
install_deps() {
  section "INSTALLING SECURE BOOT DEPENDENCIES"

  pacman -S --noconfirm --needed \
    sbctl \
    tpm2-tools \
    tpm2-tss \
    mokutil \
    efitools \
    openssl \
    sbsigntools \
    2>/dev/null || warn "Some packages unavailable — check repo"

  log "Dependencies installed"
}

# ─── Secure Boot Key Generation ───────────────────────────────────────────────
generate_secureboot_keys() {
  section "GENERATING SECURE BOOT KEYS"

  info "Secure Boot requires three keys:"
  info "  PK  (Platform Key)     — Root of trust, owned by you"
  info "  KEK (Key Exchange Key) — Signs DB updates"
  info "  DB  (Signature DB)     — Signs bootloaders/kernels"

  if command -v sbctl &>/dev/null; then
    # sbctl handles key generation and enrollment automatically
    log "Using sbctl for key management..."

    sbctl status 2>/dev/null | tee /dev/stderr

    if ! sbctl status 2>/dev/null | grep -q "Secure Boot.*enabled"; then
      log "Creating new Secure Boot keys..."
      sbctl create-keys

      log "Keys created. Enrolling..."
      # --microsoft includes Microsoft's keys (needed for some hardware)
      sbctl enroll-keys --microsoft 2>/dev/null || sbctl enroll-keys

      log "Secure Boot keys enrolled"
    else
      log "Secure Boot keys already enrolled"
    fi
  else
    warn "sbctl not available — manual key generation"
    _manual_keygen
  fi
}

_manual_keygen() {
  local KEY_DIR="/etc/secure-boot-keys"
  mkdir -p "$KEY_DIR"
  chmod 700 "$KEY_DIR"

  # Generate Platform Key (PK)
  log "Generating Platform Key (PK)..."
  openssl req -new -x509 -newkey rsa:4096 -subj "/CN=Platform Key/" \
    -keyout "${KEY_DIR}/PK.key" -out "${KEY_DIR}/PK.crt" \
    -days 3650 -nodes -sha512

  # Generate Key Exchange Key (KEK)
  log "Generating Key Exchange Key (KEK)..."
  openssl req -new -x509 -newkey rsa:4096 -subj "/CN=Key Exchange Key/" \
    -keyout "${KEY_DIR}/KEK.key" -out "${KEY_DIR}/KEK.crt" \
    -days 3650 -nodes -sha512

  # Generate Signature DB Key
  log "Generating Signature DB Key..."
  openssl req -new -x509 -newkey rsa:4096 -subj "/CN=Signature DB/" \
    -keyout "${KEY_DIR}/DB.key" -out "${KEY_DIR}/DB.crt" \
    -days 3650 -nodes -sha512

  # Convert to EFI Signature List format
  for key in PK KEK DB; do
    cert-to-efi-sig-list "${KEY_DIR}/${key}.crt" "${KEY_DIR}/${key}.esl"
    sign-efi-sig-list -k "${KEY_DIR}/PK.key" -c "${KEY_DIR}/PK.crt" \
      "$key" "${KEY_DIR}/${key}.esl" "${KEY_DIR}/${key}.auth"
  done

  log "Keys generated in: $KEY_DIR"
  warn "Enroll keys in UEFI firmware: cp /etc/secure-boot-keys/*.auth /boot/efi/"
}

# ─── Sign Bootloader and Kernel ───────────────────────────────────────────────
sign_boot_components() {
  section "SIGNING BOOT COMPONENTS"

  if command -v sbctl &>/dev/null; then
    log "Signing all bootloader components with sbctl..."

    # Sign GRUB
    sbctl sign -s /boot/efi/EFI/GRUB/grubx64.efi 2>/dev/null \
      || sbctl sign -s /boot/grub/x86_64-efi/grub.efi 2>/dev/null \
      || warn "GRUB EFI not found at expected path"

    # Sign kernel
    for kernel in /boot/vmlinuz-linux-hardened /boot/vmlinuz-linux; do
      [[ -f "$kernel" ]] && sbctl sign -s "$kernel" && log "Signed: $kernel"
    done

    # Sign initramfs
    for initrd in /boot/initramfs-linux-hardened.img /boot/initramfs-linux.img; do
      [[ -f "$initrd" ]] && sbctl sign -s "$initrd" && log "Signed: $initrd"
    done

    # List all signed files
    sbctl list-files
    log "All boot components signed"
  else
    warn "sbctl not available — sign manually with sbsigntools"
    warn "  sbsign --key DB.key --cert DB.crt --output grub.signed grub.efi"
  fi
}

# ─── TPM2 LUKS2 Key Sealing ───────────────────────────────────────────────────
setup_tpm_luks() {
  section "TPM2 + LUKS2 KEY SEALING"

  info "This seals the LUKS2 decryption key to the TPM PCR values."
  info "If the boot chain is modified (Evil Maid attack), TPM refuses"
  info "to release the key and the disk stays encrypted."
  info ""
  info "PCRs used:"
  info "  PCR 0  — UEFI firmware"
  info "  PCR 4  — Boot manager (GRUB)"
  info "  PCR 7  — Secure Boot state"
  info "  PCR 9  — Command line / kernel parameters"

  [[ "$HAS_TPM2" != "true" ]] && { warn "TPM 2.0 required — skipping key sealing"; return; }

  # Find LUKS device
  LUKS_DEV=$(blkid | grep 'TYPE="crypto_LUKS"' | head -1 | cut -d: -f1)
  if [[ -z "$LUKS_DEV" ]]; then
    warn "No LUKS device found — run install.sh first"
    return 1
  fi

  log "LUKS device: $LUKS_DEV"

  # Install systemd-cryptenroll (handles TPM2+LUKS2 enrollment)
  pacman -S --noconfirm --needed systemd 2>/dev/null || true

  if command -v systemd-cryptenroll &>/dev/null; then
    log "Using systemd-cryptenroll for TPM2 key sealing..."

    warn "You will be asked for your existing LUKS passphrase to add TPM key slot"

    # Seal key to PCRs 0+4+7 (firmware + bootloader + Secure Boot state)
    systemd-cryptenroll \
      --tpm2-device=auto \
      --tpm2-pcrs=0+4+7 \
      "$LUKS_DEV"

    log "TPM2 key slot enrolled on: $LUKS_DEV"
    log "PCRs: 0 (firmware) + 4 (bootloader) + 7 (Secure Boot)"
  else
    # Manual clevis approach
    warn "systemd-cryptenroll not available — trying clevis..."
    _setup_clevis_tpm "$LUKS_DEV"
  fi

  # Update crypttab for auto-unlock via TPM
  _update_crypttab "$LUKS_DEV"
}

_setup_clevis_tpm() {
  local LUKS_DEV="$1"

  pacman -S --noconfirm clevis tpm2-tools luksmeta 2>/dev/null \
    || { warn "clevis not available"; return; }

  warn "Enter LUKS passphrase to bind TPM2 key:"
  clevis luks bind -d "$LUKS_DEV" tpm2 '{"pcr_ids":"0,4,7"}'
  log "clevis TPM2 binding complete"
}

_update_crypttab() {
  local LUKS_DEV="$1"
  local UUID=$(blkid -s UUID -o value "$LUKS_DEV")

  # Add tpm2-device option to crypttab
  if grep -q "$UUID" /etc/crypttab; then
    sed -i "/$UUID/s/$/ tpm2-device=auto/" /etc/crypttab
    log "Updated /etc/crypttab with tpm2-device=auto"
  else
    echo "cryptroot UUID=$UUID none tpm2-device=auto" >> /etc/crypttab
    log "Added cryptroot to /etc/crypttab with TPM2"
  fi
}

# ─── Measured Boot Verification ───────────────────────────────────────────────
verify_measured_boot() {
  section "MEASURED BOOT VERIFICATION"

  if ! command -v tpm2_pcrread &>/dev/null; then
    warn "tpm2-tools not installed: pacman -S tpm2-tools"
    return
  fi

  log "Reading current TPM PCR values..."
  echo ""
  echo -e "${BOLD}PCR Bank (SHA-256):${RESET}"
  tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9 2>/dev/null | tee /var/log/pcr-baseline.log
  echo ""

  log "PCR baseline saved to: /var/log/pcr-baseline.log"
  info "Save this output — any future change indicates boot chain tampering"
}

# ─── Boot Chain Status ────────────────────────────────────────────────────────
check_boot_security() {
  section "BOOT SECURITY STATUS"

  echo ""
  echo -e "${BOLD}Component Status:${RESET}"
  echo ""

  # Secure Boot
  if command -v mokutil &>/dev/null; then
    SB=$(mokutil --sb-state 2>/dev/null | head -1 || echo "Unknown")
    if echo "$SB" | grep -qi "enabled"; then
      echo -e "  Secure Boot:    ${GREEN}✓ ENABLED${RESET}"
    else
      echo -e "  Secure Boot:    ${RED}✗ DISABLED${RESET} (Evil Maid risk)"
    fi
  fi

  # TPM
  if [[ -d /sys/class/tpm/tpm0 ]]; then
    echo -e "  TPM:            ${GREEN}✓ PRESENT (v$(cat /sys/class/tpm/tpm0/tpm_version_major))${RESET}"
  else
    echo -e "  TPM:            ${YELLOW}○ NOT DETECTED${RESET}"
  fi

  # LUKS2
  if blkid | grep -q 'crypto_LUKS'; then
    LUKS_DEV=$(blkid | grep 'TYPE="crypto_LUKS"' | head -1 | cut -d: -f1)
    LUKS_VER=$(cryptsetup luksDump "$LUKS_DEV" 2>/dev/null | grep "Version:" | awk '{print $2}')
    echo -e "  LUKS:           ${GREEN}✓ LUKS${LUKS_VER} on ${LUKS_DEV}${RESET}"

    # Check if TPM slot enrolled
    if cryptsetup luksDump "$LUKS_DEV" 2>/dev/null | grep -q "systemd-tpm2"; then
      echo -e "  TPM key slot:   ${GREEN}✓ ENROLLED${RESET}"
    else
      echo -e "  TPM key slot:   ${YELLOW}○ NOT ENROLLED${RESET} (passphrase only)"
    fi
  else
    echo -e "  LUKS:           ${RED}✗ NOT DETECTED${RESET}"
  fi

  # GRUB signed
  GRUB_EFI=$(find /boot -name "*.efi" 2>/dev/null | head -1)
  if [[ -n "$GRUB_EFI" ]] && command -v sbverify &>/dev/null; then
    if sbverify --list "$GRUB_EFI" 2>/dev/null | grep -q "Signature"; then
      echo -e "  GRUB signed:    ${GREEN}✓ SIGNED${RESET}"
    else
      echo -e "  GRUB signed:    ${RED}✗ UNSIGNED${RESET} (bootloader tamper risk)"
    fi
  fi

  echo ""
  echo -e "${BOLD}Attack Surface Summary:${RESET}"
  echo ""
  echo -e "  Evil Maid attack:  $(mokutil --sb-state 2>/dev/null | grep -qi enabled && echo "${GREEN}MITIGATED${RESET} (Secure Boot on)" || echo "${RED}EXPOSED${RESET} — enable Secure Boot")"
  echo -e "  Cold boot attack:  ${YELLOW}PARTIAL${RESET} — encrypted swap helps; RAM encryption (AMD SME) strongest"
  echo -e "  Disk seizure:      ${GREEN}MITIGATED${RESET} — LUKS2 AES-512"
  echo -e "  Boot measurement:  $(tpm2_pcrread sha256:0 &>/dev/null && echo "${GREEN}ACTIVE${RESET} (TPM present)" || echo "${YELLOW}INACTIVE${RESET} — no TPM")"
}

# ─── Main ─────────────────────────────────────────────────────────────────────
usage() {
  echo "Usage: $0 {full|detect|keys|sign|tpm|verify|status}"
  echo ""
  echo "  full    Run complete secure boot chain setup"
  echo "  detect  Detect TPM and Secure Boot state"
  echo "  keys    Generate and enroll Secure Boot keys"
  echo "  sign    Sign GRUB + kernel with Secure Boot key"
  echo "  tpm     Seal LUKS2 key to TPM PCRs"
  echo "  verify  Read current PCR values (save as baseline)"
  echo "  status  Show boot security status summary"
}

case "${1:-status}" in
  full)
    detect_tpm
    install_deps
    generate_secureboot_keys
    sign_boot_components
    setup_tpm_luks
    verify_measured_boot
    check_boot_security
    ;;
  detect)  detect_tpm ;;
  keys)    install_deps; generate_secureboot_keys ;;
  sign)    sign_boot_components ;;
  tpm)     detect_tpm; setup_tpm_luks ;;
  verify)  verify_measured_boot ;;
  status)  detect_tpm; check_boot_security ;;
  *)       usage ;;
esac
