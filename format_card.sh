#!/usr/bin/env bash
# Format a removable USB SD card into one MBR partition (starting at 4 MiB)
# with FAT32 or exFAT, then run a read-only fsck.
#
# Guards: target must be a removable USB block device with exact sector count,
# not mounted, no holders, and not the root device. Dry run unless --yes.
# Root required.
set -euo pipefail

usage() {
  cat <<EOF
Usage: sudo $0 --device /dev/sda --sectors N --fs fat32|exfat --name NAME [--yes]
  --device DEV    target block device (e.g. /dev/sda)
  --sectors N     exact card size in 512-byte sectors (must match)
  --fs FS         fat32 or exfat (default: fat32; use exfat for >4 GiB files)
  --name NAME     volume label (1-11 chars FAT32, 1-15 chars exFAT)
  --yes           actually partition + format (default: dry run)
EOF
}

DEV=""; SECTORS=""; FS="fat32"; VOLNAME=""; YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --device) DEV="${2:-}"; shift 2 ;;
    --sectors) SECTORS="${2:-}"; shift 2 ;;
    --fs) FS="${2:-}"; shift 2 ;;
    --name) VOLNAME="${2:-}"; shift 2 ;;
    --yes) YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ -n "$DEV" && -n "$SECTORS" && -n "$VOLNAME" ]] || { usage >&2; exit 2; }
[[ "$FS" == "fat32" || "$FS" == "exfat" ]] || { echo "ERROR: --fs must be fat32 or exfat" >&2; exit 2; }
[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: run as root" >&2; exit 1; }

VOLNAME=$(echo "$VOLNAME" | tr '[:lower:]' '[:upper:]')
if [[ "$FS" == "fat32" ]]; then
  [[ "$VOLNAME" =~ ^[A-Z0-9_-]{1,11}$ ]] || { echo "ERROR: FAT32 label must be 1-11 chars A-Z0-9_-" >&2; exit 2; }
  PT_TYPE="c"
else
  [[ "$VOLNAME" =~ ^[A-Z0-9_-]{1,15}$ ]] || { echo "ERROR: exFAT label must be 1-15 chars A-Z0-9_-" >&2; exit 2; }
  PT_TYPE="7"
fi

NAME=$(basename "$DEV")
SYS="/sys/block/$NAME"
[[ -r "$SYS/size" ]] || { echo "REFUSE: $SYS/size not found" >&2; exit 1; }
REMOVABLE=$(tr -d '[:space:]' < "$SYS/removable" 2>/dev/null || echo "")
DEVPATH=$(readlink -f "$SYS/device" 2>/dev/null || true)
[[ "$REMOVABLE" == "1" && "$DEVPATH" == *usb* ]] || { echo "REFUSE: $DEV is not a removable USB device" >&2; exit 1; }
ACTUAL=$(tr -d '[:space:]' < "$SYS/size")
[[ "$ACTUAL" == "$SECTORS" ]] || { echo "REFUSE: $DEV has $ACTUAL sectors, expected $SECTORS" >&2; exit 1; }
if grep -qE "^${DEV}([0-9]+)?[[:space:]]" /proc/mounts; then
  echo "REFUSE: $DEV (or a partition) is mounted" >&2; exit 1
fi
if find "$SYS" -maxdepth 2 -path '*/holders/*' -print -quit 2>/dev/null | grep -q .; then
  echo "REFUSE: $DEV has holders (in use)" >&2; exit 1
fi
if findmnt -n -o SOURCE / 2>/dev/null | grep -qE "^${DEV}([0-9]+)?$"; then
  echo "REFUSE: $DEV backs the root filesystem" >&2; exit 1
fi

START=8192  # 4 MiB
PARTSECTORS=$((SECTORS - START))
[[ "$PARTSECTORS" -gt 0 ]] || { echo "REFUSE: card too small" >&2; exit 1; }
PART="${DEV}1"

echo "Target: $DEV ($SECTORS sectors), single MBR partition at sector $START, fs=$FS label=$VOLNAME"
if [[ "$YES" -ne 1 ]]; then
  echo "DRY RUN: would create partition (start=$START size=$PARTSECTORS type=$PT_TYPE) and run mkfs.$FS -n $VOLNAME $PART, then read-only fsck."
  echo "Re-run with --yes to erase and format $DEV."
  exit 0
fi

echo "Creating MBR partition table..."
sfdisk --wipe always --wipe-partitions always "$DEV" >/dev/null <<EOF
label: dos
unit: sectors

start=$START, size=$PARTSECTORS, type=$PT_TYPE
EOF
partprobe "$DEV" 2>/dev/null || true
udevadm settle 2>/dev/null || true
for _ in $(seq 1 10); do [[ -b "$PART" ]] && break; sleep 1; done
[[ -b "$PART" ]] || { echo "ERROR: partition $PART did not appear" >&2; exit 1; }

if [[ "$FS" == "fat32" ]]; then
  echo "Formatting FAT32..."
  mkfs.vfat -F 32 -n "$VOLNAME" "$PART" >/dev/null
  echo "Read-only fsck..."
  fsck.vfat -n "$PART"
else
  echo "Formatting exFAT..."
  mkfs.exfat -n "$VOLNAME" "$PART" >/dev/null
  echo "Read-only fsck..."
  fsck.exfat -n "$PART"
fi
sync
echo "FORMAT_OK $PART ($FS, label $VOLNAME)"
