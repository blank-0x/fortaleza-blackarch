#!/usr/bin/env bash
# =============================================================================
# Safe Rolling Update Script
# Version: 1.2.0
#
# Research basis:
#   - Rolling releases can silently break LUKS initramfs, AppArmor, signed boot
#   - NVIDIA 590 dropped Pascal support — update broke GPU silently
#   - Always check Arch news before updating
#   - After kernel update: rebuild initramfs, re-sign boot components
#   - After AppArmor update: re-enforce profiles
#   - Partial upgrades (pacman -S without -Syyu) cause library mismatches
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

LOG="/var/log/blackarch-hardened/updates.log"
mkdir -p "$(dirname $LOG)"

log()     { echo -e "${GREEN}[+]${RESET} $*" | tee -a "$LOG"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*" | tee -a "$LOG"; }
error()   { echo -e "${RED}[✗]${RESET} $*" | tee -a "$LOG"; exit 1; }
section() { echo -e "\n${BOLD}${BLUE}══ $* ══${RESET}\n" | tee -a "$LOG"; }

[[ $EUID -ne 0 ]] && error "Run as root: sudo make update"

echo "[$(date -u)] Update session started" >> "$LOG"

# ─── Step 1: Check Arch News ──────────────────────────────────────────────────
check_arch_news() {
  section "ARCH LINUX SECURITY NEWS"

  log "Fetching Arch Linux recent news (check for manual interventions)..."

  # Fetch RSS feed — look for news items in last 30 days
  NEWS=$(curl -s --max-time 10 \
    "https://archlinux.org/feeds/news/" 2>/dev/null | \
    grep -oP '(?<=<title>)[^<]+' | grep -v "Arch Linux" | head -5 \
    || echo "Could not fetch news — check https://archlinux.org/news manually")

  echo ""
  echo -e "${BOLD}Recent Arch Linux news:${RESET}"
  echo "$NEWS" | while IFS= read -r item; do
    echo -e "  ${CYAN}•${RESET} $item"
  done

  # Also check BlackArch news
  echo ""
  log "Check https://blackarch.org for tool updates"

  echo ""
  warn "Review news above for manual interventions before proceeding"
  printf "Continue with update? [y/N]: "
  read -rn1 CONT; echo ""
  [[ "$CONT" != "y" && "$CONT" != "Y" ]] && { log "Update cancelled by user"; exit 0; }
}

# ─── Step 2: Pre-update snapshot ──────────────────────────────────────────────
pre_update_snapshot() {
  section "PRE-UPDATE STATE SNAPSHOT"

  CURRENT_KERNEL=$(uname -r)
  log "Current kernel: $CURRENT_KERNEL"

  # Record current package versions for rollback reference
  pacman -Q > "/var/log/blackarch-hardened/packages-before-$(date +%Y%m%d).txt"
  log "Package list saved"

  # Check disk space (rolling updates can be large)
  ROOT_FREE=$(df -h / | awk 'NR==2{print $4}')
  log "Free disk space (/): $ROOT_FREE"

  # Snapshot LUKS header (backup before update — kernel changes can affect initramfs)
  LUKS_DEV=$(blkid | grep 'TYPE="crypto_LUKS"' | head -1 | cut -d: -f1)
  if [[ -n "$LUKS_DEV" ]]; then
    HEADER_BACKUP="/var/log/blackarch-hardened/luks-header-backup-$(date +%Y%m%d).img"
    cryptsetup luksHeaderBackup "$LUKS_DEV" --header-backup-file "$HEADER_BACKUP"
    chmod 600 "$HEADER_BACKUP"
    log "LUKS header backup: $HEADER_BACKUP"
  fi
}

# ─── Step 3: Perform Update ───────────────────────────────────────────────────
perform_update() {
  section "SYSTEM UPDATE (pacman -Syyu)"

  # Full sync + upgrade — NEVER partial upgrade
  log "Syncing repos and upgrading all packages..."
  pacman -Syyu --noconfirm 2>&1 | tee -a "$LOG"

  log "Update complete"
}

# ─── Step 4: Post-update checks ───────────────────────────────────────────────
post_update_checks() {
  section "POST-UPDATE INTEGRITY CHECKS"

  NEW_KERNEL=$(ls /boot/vmlinuz-* 2>/dev/null | head -1 | grep -oP '(?<=vmlinuz-).*')

  # Check if kernel was updated
  if [[ "$NEW_KERNEL" != "$CURRENT_KERNEL" ]]; then
    warn "Kernel updated: $CURRENT_KERNEL → $NEW_KERNEL"
    _handle_kernel_update "$NEW_KERNEL"
  else
    log "Kernel unchanged: $CURRENT_KERNEL"
  fi

  # Check AppArmor profiles
  _check_apparmor

  # Check Secure Boot signatures
  _check_secureboot_sigs

  # Orphan cleanup
  _cleanup_orphans

  # Verify critical services still running
  _verify_services
}

_handle_kernel_update() {
  local NEW_KERNEL="$1"

  section "KERNEL UPDATE HANDLER"
  warn "Kernel changed — rebuilding initramfs and re-signing boot components"

  # Rebuild initramfs with encrypt hook
  mkinitcpio -p linux-hardened
  log "initramfs rebuilt"

  # Re-sign if Secure Boot is configured
  if command -v sbctl &>/dev/null && sbctl status 2>/dev/null | grep -q "Secure Boot.*enabled"; then
    log "Re-signing boot components for Secure Boot..."
    sbctl sign /boot/vmlinuz-linux-hardened 2>/dev/null || warn "Kernel signing failed"
    sbctl sign /boot/initramfs-linux-hardened.img 2>/dev/null || warn "initramfs signing failed"
    log "Boot components re-signed"
  else
    warn "Secure Boot not configured — skip signing"
    warn "Run 'sudo make secure-boot' to configure"
  fi

  # Regenerate GRUB config
  grub-mkconfig -o /boot/grub/grub.cfg
  log "GRUB config regenerated"

  warn "REBOOT REQUIRED to load new kernel: $NEW_KERNEL"
}

_check_apparmor() {
  section "APPARMOR PROFILE CHECK"

  if systemctl is-active --quiet apparmor; then
    # Re-enforce profiles after update
    aa-enforce /etc/apparmor.d/* 2>/dev/null | grep -c "enforce" | \
      xargs -I{} log "AppArmor: {} profiles in enforce mode"
  else
    warn "AppArmor not running — enable with: systemctl start apparmor"
  fi
}

_check_secureboot_sigs() {
  if command -v sbctl &>/dev/null; then
    # Check if any signed files are now invalid
    UNSIGNED=$(sbctl list-files 2>/dev/null | grep -c "✗" || echo 0)
    if [[ "$UNSIGNED" -gt 0 ]]; then
      warn "$UNSIGNED boot files need re-signing"
      warn "Run: sudo make secure-boot"
    else
      log "All Secure Boot signatures valid"
    fi
  fi
}

_cleanup_orphans() {
  section "ORPHAN CLEANUP"

  ORPHANS=$(pacman -Qdt 2>/dev/null | wc -l)
  if [[ "$ORPHANS" -gt 0 ]]; then
    log "Removing $ORPHANS orphaned packages..."
    pacman -Rs $(pacman -Qdt) --noconfirm 2>/dev/null || warn "Some orphans could not be removed"
  else
    log "No orphaned packages"
  fi

  # Clear package cache (keep last 2 versions for rollback)
  paccache -rk2 2>/dev/null || pacman -Scc --noconfirm 2>/dev/null
  log "Package cache cleaned"
}

_verify_services() {
  section "SERVICE VERIFICATION"

  CRITICAL_SERVICES=(tor NetworkManager apparmor auditd ufw)

  for svc in "${CRITICAL_SERVICES[@]}"; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      log "Service running: $svc"
    else
      warn "Service NOT running: $svc — restart with: systemctl start $svc"
    fi
  done

  # Verify Tor still routing
  TOR_CHECK=$(curl -s --socks5-hostname 127.0.0.1:9050 --max-time 15 \
    https://check.torproject.org/api/ip 2>/dev/null | \
    python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('IsTor','false'))" \
    2>/dev/null || echo "false")

  if [[ "$TOR_CHECK" == "True" ]]; then
    log "Tor routing: confirmed active"
  else
    warn "Tor routing: FAILED — run 'make anon-status'"
  fi
}

# ─── Step 5: Summary ──────────────────────────────────────────────────────────
update_summary() {
  section "UPDATE COMPLETE"

  echo ""
  echo -e "${BOLD}Summary:${RESET}"
  echo -e "  ${GREEN}✓${RESET} System updated (pacman -Syyu)"
  echo -e "  ${GREEN}✓${RESET} Orphans cleaned"
  echo -e "  ${GREEN}✓${RESET} Package cache pruned"
  echo -e "  ${GREEN}✓${RESET} Services verified"
  echo ""

  NEW_KERNEL_LOADED=$(uname -r)
  INSTALLED_KERNEL=$(ls /boot/vmlinuz-* 2>/dev/null | head -1 | grep -oP '(?<=vmlinuz-).*' || echo "unknown")

  if [[ "$NEW_KERNEL_LOADED" != "$INSTALLED_KERNEL" ]]; then
    warn "Installed kernel ($INSTALLED_KERNEL) differs from running kernel ($NEW_KERNEL_LOADED)"
    warn "REBOOT REQUIRED"
  else
    log "Running kernel matches installed kernel: $NEW_KERNEL_LOADED"
  fi

  echo ""
  log "Full log: $LOG"
  echo "[$(date -u)] Update session complete" >> "$LOG"
}

# ─── Main ─────────────────────────────────────────────────────────────────────
main() {
  check_arch_news
  pre_update_snapshot
  perform_update
  post_update_checks
  update_summary
}

main "$@"
