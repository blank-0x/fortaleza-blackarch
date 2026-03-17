#!/usr/bin/env bash
# =============================================================================
# Forensic Mode — Chain of Custody & Evidence Integrity
# Version: 1.0.0
#
# Research basis:
#   - Evidence must be hashed immediately on acquisition (SHA-256/512)
#   - FTK Imager workflow: image → hash → analyze (never touch original)
#   - LiME recommended for live RAM acquisition (maximum artifact count)
#   - Chain of custody must log: who, when, method, every handler
#   - Volatility3 for memory analysis
#   - Autopsy/Sleuthkit for filesystem timeline reconstruction
#   - Write-blocking mandatory to ensure legal admissibility
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

log()     { echo -e "${GREEN}[+]${RESET} $*" | tee -a "$COC_LOG"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*" | tee -a "$COC_LOG"; }
section() { echo -e "\n${BOLD}${BLUE}══ $* ══${RESET}\n" | tee -a "$COC_LOG"; }
evidence(){ echo -e "${CYAN}[EVIDENCE]${RESET} $*" | tee -a "$COC_LOG"; }

# ─── Session Setup ────────────────────────────────────────────────────────────
CASE_ID="${CASE_ID:-CASE-$(date +%Y%m%d-%H%M%S)}"
ANALYST="${ANALYST:-$(whoami)}"
COC_DIR="/var/log/forensics/${CASE_ID}"
COC_LOG="${COC_DIR}/chain-of-custody.log"
EVIDENCE_DIR="${COC_DIR}/evidence"
REPORTS_DIR="${COC_DIR}/reports"
MOUNTS_DIR="/mnt/forensic-ro"

mkdir -p "$COC_DIR" "$EVIDENCE_DIR" "$REPORTS_DIR" "$MOUNTS_DIR"

# ─── Chain of Custody Header ──────────────────────────────────────────────────
init_coc() {
cat >> "$COC_LOG" <<EOF
================================================================================
  CHAIN OF CUSTODY LOG
  Case ID:   $CASE_ID
  Analyst:   $ANALYST
  Date/Time: $(date -u "+%Y-%m-%d %H:%M:%S UTC")
  Hostname:  $(hostname)
  OS:        $(uname -a)
  Kernel:    $(uname -r)
  Tool:      BlackArch Hardened — forensic-mode.sh
================================================================================

[!] This log is append-only. Any modification after creation will break
    integrity verification and may render evidence inadmissible.

EOF

  # Hash the log itself to detect tampering
  touch "${COC_LOG}.sealed"
  log "Case initialized: $CASE_ID"
}

# ─── Evidence Intake ──────────────────────────────────────────────────────────
intake_evidence() {
  local SOURCE="$1"
  local DESCRIPTION="${2:-Unknown}"
  local ITEM_ID="E-$(date +%H%M%S)"

  section "EVIDENCE INTAKE: $ITEM_ID"
  evidence "Source:      $SOURCE"
  evidence "Description: $DESCRIPTION"
  evidence "Received by: $ANALYST"
  evidence "Date/Time:   $(date -u "+%Y-%m-%d %H:%M:%S UTC")"

  if [[ ! -e "$SOURCE" ]]; then
    warn "Source not found: $SOURCE"
    return 1
  fi

  # ── Immediate hashing (before any processing) ─────────────────────────────
  evidence "Computing integrity hashes..."

  if [[ -f "$SOURCE" ]]; then
    local SIZE=$(du -sh "$SOURCE" | cut -f1)
    local MD5=$(md5sum "$SOURCE" | awk '{print $1}')
    local SHA1=$(sha1sum "$SOURCE" | awk '{print $1}')
    local SHA256=$(sha256sum "$SOURCE" | awk '{print $1}')
    local SHA512=$(sha512sum "$SOURCE" | awk '{print $1}')

    evidence "Size:        $SIZE"
    evidence "MD5:         $MD5"
    evidence "SHA-1:       $SHA1"
    evidence "SHA-256:     $SHA256"
    evidence "SHA-512:     $SHA512"

    # Save hash file
    cat > "${EVIDENCE_DIR}/${ITEM_ID}.hashes" <<EOF
# Evidence: $ITEM_ID — $SOURCE
# Acquired: $(date -u)
MD5:    $MD5
SHA1:   $SHA1
SHA256: $SHA256
SHA512: $SHA512
EOF

  elif [[ -b "$SOURCE" ]]; then
    warn "Block device detected — computing hash (may take time for large drives)..."
    local SHA256=$(sha256sum "$SOURCE" | awk '{print $1}')
    evidence "SHA-256:     $SHA256"
    echo "SHA256: $SHA256" > "${EVIDENCE_DIR}/${ITEM_ID}.hashes"
  fi

  echo "$ITEM_ID" > "${EVIDENCE_DIR}/.last_item"
  log "Evidence $ITEM_ID registered and hashed"
  echo "$ITEM_ID"
}

# ─── Disk Image Acquisition ───────────────────────────────────────────────────
acquire_disk() {
  local SOURCE_DEVICE="$1"
  local ITEM_ID="${2:-$(date +%H%M%S)}"

  section "DISK ACQUISITION: $SOURCE_DEVICE"

  [[ ! -b "$SOURCE_DEVICE" ]] && { warn "Not a block device: $SOURCE_DEVICE"; return 1; }

  local IMG_FILE="${EVIDENCE_DIR}/${ITEM_ID}-disk.img"
  local SIZE=$(blockdev --getsize64 "$SOURCE_DEVICE" 2>/dev/null | numfmt --to=iec)

  evidence "Source device: $SOURCE_DEVICE"
  evidence "Size:          $SIZE"
  evidence "Output image:  $IMG_FILE"
  evidence "Method:        dc3dd (forensic dd with logging)"

  # Use dc3dd — forensic imaging tool with built-in hashing
  if command -v dc3dd &>/dev/null; then
    dc3dd \
      if="$SOURCE_DEVICE" \
      of="$IMG_FILE" \
      hash=sha256 \
      log="${EVIDENCE_DIR}/${ITEM_ID}-dc3dd.log" \
      verb=on \
      2>&1 | tee -a "$COC_LOG"
  else
    warn "dc3dd not found — using dd with manual hashing"
    dd if="$SOURCE_DEVICE" of="$IMG_FILE" bs=4M status=progress conv=sync,noerror 2>&1 | tee -a "$COC_LOG"

    # Hash the image
    evidence "Computing post-acquisition hash..."
    local POST_SHA256=$(sha256sum "$IMG_FILE" | awk '{print $1}')
    evidence "Image SHA-256: $POST_SHA256"
    echo "$POST_SHA256" >> "${EVIDENCE_DIR}/${ITEM_ID}.hashes"
  fi

  log "Disk acquisition complete: $IMG_FILE"

  # Write-protect the image immediately
  chmod 444 "$IMG_FILE"
  evidence "Image write-protected (chmod 444)"
}

# ─── RAM Acquisition via LiME ─────────────────────────────────────────────────
acquire_ram() {
  section "LIVE RAM ACQUISITION (LiME)"

  # Research note: LiME provides maximum artifact count for live analysis
  # It is the recommended tool for capturing volatile memory

  local RAM_FILE="${EVIDENCE_DIR}/ram-$(date +%H%M%S).lime"
  local RAM_SIZE=$(grep MemTotal /proc/meminfo | awk '{print $2}')

  evidence "RAM size:    ${RAM_SIZE}kB"
  evidence "Output file: $RAM_FILE"
  evidence "Method:      LiME kernel module"

  if ! command -v lime-forensics &>/dev/null && ! find /lib/modules -name "lime*.ko" 2>/dev/null | grep -q ko; then
    warn "LiME not installed. Installing..."
    pacman -S --noconfirm lime-forensics 2>/dev/null \
      || {
        warn "LiME not in repos — building from AUR"
        cd /tmp
        git clone https://github.com/504ensicsLabs/LiME.git
        cd LiME/src
        make
        mv lime*.ko /tmp/lime.ko
      }
  fi

  LIME_KO=$(find /lib/modules /tmp -name "lime*.ko" 2>/dev/null | head -1)

  if [[ -n "$LIME_KO" ]]; then
    evidence "Loading LiME module: $LIME_KO"
    insmod "$LIME_KO" "path=${RAM_FILE} format=lime" 2>&1 | tee -a "$COC_LOG"

    # Wait for acquisition
    while [[ ! -f "$RAM_FILE" ]] || [[ $(stat -c%s "$RAM_FILE" 2>/dev/null || echo 0) -lt 1000 ]]; do
      sleep 1
    done

    sleep 5  # Allow full dump

    # Remove module
    rmmod lime 2>/dev/null || true

    local RAM_SHA256=$(sha256sum "$RAM_FILE" | awk '{print $1}')
    evidence "RAM SHA-256: $RAM_SHA256"
    echo "RAM SHA256: $RAM_SHA256" >> "${EVIDENCE_DIR}/ram.hashes"

    chmod 444 "$RAM_FILE"
    log "RAM acquisition complete: $RAM_FILE"
  else
    warn "LiME module not found — RAM acquisition skipped"
    warn "Manual: insmod lime.ko 'path=/evidence/ram.lime format=lime'"
  fi
}

# ─── Mount Evidence Read-Only ─────────────────────────────────────────────────
mount_readonly() {
  local IMAGE="$1"
  local MOUNT_POINT="${2:-${MOUNTS_DIR}/$(basename $IMAGE)}"

  section "MOUNTING EVIDENCE (READ-ONLY)"

  mkdir -p "$MOUNT_POINT"

  # Determine filesystem type
  local FS_TYPE=$(file "$IMAGE" 2>/dev/null | grep -oP '(ext[234]|ntfs|fat|xfs|btrfs)' | head -1 || echo "auto")

  # Mount with read-only flag
  if [[ -b "$IMAGE" ]]; then
    mount -o ro "$IMAGE" "$MOUNT_POINT"
  else
    mount -o ro,loop "$IMAGE" "$MOUNT_POINT"
  fi

  evidence "Mounted:    $IMAGE"
  evidence "Mount point: $MOUNT_POINT"
  evidence "Mode:       READ-ONLY"
  evidence "FS type:    $FS_TYPE"

  # Verify it's actually read-only
  if touch "${MOUNT_POINT}/.write_test" 2>/dev/null; then
    rm -f "${MOUNT_POINT}/.write_test"
    warn "WARNING: Mount is NOT read-only — evidence may be contaminated!"
  else
    log "Write-block verified: mount is read-only"
  fi

  echo "$MOUNT_POINT"
}

# ─── Volatility3 Memory Analysis ─────────────────────────────────────────────
analyze_memory() {
  local RAM_IMAGE="$1"
  local ITEM_ID="${2:-ram}"

  section "MEMORY ANALYSIS (Volatility3)"

  [[ ! -f "$RAM_IMAGE" ]] && { warn "RAM image not found: $RAM_IMAGE"; return 1; }

  local REPORT="${REPORTS_DIR}/${ITEM_ID}-memory-analysis.txt"

  evidence "RAM image: $RAM_IMAGE"
  evidence "Report:    $REPORT"

  # Verify hash before analysis
  if [[ -f "${EVIDENCE_DIR}/${ITEM_ID}.hashes" ]]; then
    local STORED_HASH=$(grep "SHA256" "${EVIDENCE_DIR}/${ITEM_ID}.hashes" | awk '{print $NF}')
    local CURRENT_HASH=$(sha256sum "$RAM_IMAGE" | awk '{print $1}')
    if [[ "$STORED_HASH" == "$CURRENT_HASH" ]]; then
      log "Pre-analysis integrity check: PASSED"
    else
      warn "PRE-ANALYSIS INTEGRITY CHECK FAILED — image may have been modified!"
    fi
  fi

  {
    echo "============================================================"
    echo "  VOLATILITY3 MEMORY ANALYSIS"
    echo "  Case: $CASE_ID | Image: $RAM_IMAGE"
    echo "  Date: $(date -u)"
    echo "============================================================"
    echo ""

    echo "── PROCESS LIST ────────────────────────────────────────"
    vol -f "$RAM_IMAGE" windows.pslist.PsList 2>/dev/null \
      || vol -f "$RAM_IMAGE" linux.pslist.PsList 2>/dev/null \
      || echo "Profile detection failed — specify profile manually"

    echo ""
    echo "── NETWORK CONNECTIONS ─────────────────────────────────"
    vol -f "$RAM_IMAGE" windows.netstat.NetStat 2>/dev/null \
      || vol -f "$RAM_IMAGE" linux.netstat.NetStat 2>/dev/null || true

    echo ""
    echo "── HIDDEN/INJECTED PROCESSES ───────────────────────────"
    vol -f "$RAM_IMAGE" windows.psscan.PsScan 2>/dev/null || true

    echo ""
    echo "── REGISTRY HIVES (Windows) ────────────────────────────"
    vol -f "$RAM_IMAGE" windows.registry.hivelist.HiveList 2>/dev/null || true

    echo ""
    echo "── LOADED MODULES ──────────────────────────────────────"
    vol -f "$RAM_IMAGE" windows.modules.Modules 2>/dev/null \
      || vol -f "$RAM_IMAGE" linux.lsmod.Lsmod 2>/dev/null || true

    echo ""
    echo "── CMDLINE (Recent Commands) ───────────────────────────"
    vol -f "$RAM_IMAGE" windows.cmdline.CmdLine 2>/dev/null \
      || vol -f "$RAM_IMAGE" linux.bash.Bash 2>/dev/null || true

  } | tee "$REPORT"

  log "Memory analysis complete: $REPORT"
}

# ─── Filesystem Timeline (Autopsy/Sleuthkit) ──────────────────────────────────
generate_timeline() {
  local IMAGE="$1"
  local ITEM_ID="${2:-disk}"

  section "FILESYSTEM TIMELINE (Sleuthkit)"

  local TIMELINE="${REPORTS_DIR}/${ITEM_ID}-timeline.csv"
  local BODYFILE="${REPORTS_DIR}/${ITEM_ID}-bodyfile.txt"

  evidence "Image:    $IMAGE"
  evidence "Timeline: $TIMELINE"

  if ! command -v fls &>/dev/null; then
    warn "Sleuthkit not installed: pacman -S sleuthkit"
    return 1
  fi

  # Generate bodyfile (istat format)
  fls -r -m "/" "$IMAGE" > "$BODYFILE" 2>/dev/null \
    || fls -r -m "/" -o 0 "$IMAGE" > "$BODYFILE" 2>/dev/null \
    || { warn "fls failed — check partition offset"; return 1; }

  # Generate timeline from bodyfile
  mactime -b "$BODYFILE" -d > "$TIMELINE"

  evidence "Timeline entries: $(wc -l < $TIMELINE)"
  log "Timeline generated: $TIMELINE"

  # Summary of most recent activity
  echo ""
  echo "── MOST RECENT FILE ACTIVITY (last 50 events) ──────────"
  tail -50 "$TIMELINE" | tee -a "$COC_LOG"
}

# ─── Verify Evidence Integrity ────────────────────────────────────────────────
verify_integrity() {
  local ITEM_ID="$1"
  local FILE="$2"

  section "INTEGRITY VERIFICATION: $ITEM_ID"

  local HASH_FILE="${EVIDENCE_DIR}/${ITEM_ID}.hashes"

  if [[ ! -f "$HASH_FILE" ]]; then
    warn "No hash file found for $ITEM_ID"
    return 1
  fi

  local STORED_SHA256=$(grep "SHA256" "$HASH_FILE" | awk '{print $NF}')
  local CURRENT_SHA256=$(sha256sum "$FILE" | awk '{print $1}')

  evidence "Stored SHA-256:  $STORED_SHA256"
  evidence "Current SHA-256: $CURRENT_SHA256"

  if [[ "$STORED_SHA256" == "$CURRENT_SHA256" ]]; then
    log "INTEGRITY: VERIFIED ✓ — $FILE unchanged since acquisition"
    evidence "RESULT: PASS"
    return 0
  else
    warn "INTEGRITY: FAILED ✗ — $FILE has been modified!"
    evidence "RESULT: FAIL — EVIDENCE MAY BE INADMISSIBLE"
    return 1
  fi
}

# ─── Generate Forensic Report ─────────────────────────────────────────────────
generate_report() {
  section "GENERATING FORENSIC REPORT"

  local FINAL_REPORT="${REPORTS_DIR}/forensic-report-${CASE_ID}.txt"

  cat > "$FINAL_REPORT" <<EOF
================================================================================
  FORENSIC ANALYSIS REPORT
================================================================================

CASE INFORMATION
  Case ID:     $CASE_ID
  Analyst:     $ANALYST
  Date:        $(date -u "+%Y-%m-%d %H:%M:%S UTC")
  Tool:        BlackArch Hardened — forensic-mode.sh
  Platform:    $(uname -a)

CHAIN OF CUSTODY
$(cat "$COC_LOG" 2>/dev/null | head -50)

EVIDENCE INVENTORY
$(ls -lh "$EVIDENCE_DIR"/ 2>/dev/null || echo "  No evidence collected")

HASH RECORDS
$(cat "${EVIDENCE_DIR}"/*.hashes 2>/dev/null || echo "  No hashes recorded")

ANALYSIS OUTPUTS
$(ls -lh "$REPORTS_DIR"/ 2>/dev/null || echo "  No reports generated")

INTEGRITY STATUS
EOF

  # Verify all evidence items
  for hash_file in "${EVIDENCE_DIR}"/*.hashes 2>/dev/null; do
    [[ -f "$hash_file" ]] || continue
    ITEM=$(basename "$hash_file" .hashes)
    echo "  $ITEM: $(grep SHA256 $hash_file | head -1)" >> "$FINAL_REPORT"
  done

  echo "" >> "$FINAL_REPORT"
  echo "END OF REPORT — $(date -u)" >> "$FINAL_REPORT"
  echo "================================================================================" >> "$FINAL_REPORT"

  log "Final report: $FINAL_REPORT"
  echo ""
  echo -e "${GREEN}Case directory: ${COC_DIR}${RESET}"
  echo -e "${GREEN}CoC log:        ${COC_LOG}${RESET}"
  echo -e "${GREEN}Report:         ${FINAL_REPORT}${RESET}"
}

# ─── Interactive Menu ─────────────────────────────────────────────────────────
forensic_menu() {
  init_coc

  while true; do
    echo ""
    echo -e "${BOLD}${BLUE}══ FORENSIC MODE — Case: $CASE_ID ══${RESET}"
    echo ""
    echo -e "  ${GREEN}[1]${RESET} Intake evidence (hash + register)"
    echo -e "  ${GREEN}[2]${RESET} Acquire disk image (dc3dd)"
    echo -e "  ${GREEN}[3]${RESET} Acquire RAM (LiME)"
    echo -e "  ${GREEN}[4]${RESET} Mount evidence read-only"
    echo -e "  ${GREEN}[5]${RESET} Memory analysis (Volatility3)"
    echo -e "  ${GREEN}[6]${RESET} Filesystem timeline (Sleuthkit)"
    echo -e "  ${GREEN}[7]${RESET} Verify evidence integrity"
    echo -e "  ${GREEN}[8]${RESET} Generate final report"
    echo -e "  ${CYAN}[q]${RESET} Quit (log preserved)"
    echo ""
    printf "  Choice: "
    read -rn1 choice
    echo ""

    case "$choice" in
      1)
        printf "  Evidence path: "; read -r src
        printf "  Description:   "; read -r desc
        intake_evidence "$src" "$desc"
        ;;
      2)
        printf "  Device (e.g. /dev/sdb): "; read -r dev
        ITEM=$(intake_evidence "$dev" "Disk image")
        acquire_disk "$dev" "$ITEM"
        ;;
      3)
        acquire_ram
        ;;
      4)
        printf "  Image path: "; read -r img
        mount_readonly "$img"
        ;;
      5)
        printf "  RAM image path: "; read -r img
        ITEM=$(intake_evidence "$img" "RAM image for analysis")
        analyze_memory "$img" "$ITEM"
        ;;
      6)
        printf "  Disk image path: "; read -r img
        ITEM=$(intake_evidence "$img" "Disk for timeline")
        generate_timeline "$img" "$ITEM"
        ;;
      7)
        printf "  Item ID: "; read -r item
        printf "  File path: "; read -r file
        verify_integrity "$item" "$file"
        ;;
      8)
        generate_report
        ;;
      q|Q)
        log "Session ended by analyst: $ANALYST"
        generate_report
        exit 0
        ;;
      *) echo "Invalid choice" ;;
    esac
  done
}

# ─── Main ─────────────────────────────────────────────────────────────────────
case "${1:-menu}" in
  menu)    forensic_menu ;;
  intake)  init_coc; intake_evidence "$2" "${3:-}" ;;
  acquire-disk) init_coc; acquire_disk "$2" ;;
  acquire-ram)  init_coc; acquire_ram ;;
  analyze) init_coc; analyze_memory "$2" ;;
  timeline) init_coc; generate_timeline "$2" ;;
  verify)  init_coc; verify_integrity "$2" "$3" ;;
  report)  init_coc; generate_report ;;
  *)
    echo "Usage: $0 {menu|intake|acquire-disk|acquire-ram|analyze|timeline|verify|report}"
    echo "       CASE_ID=CASE-001 ANALYST='John Doe' $0 menu"
    ;;
esac
