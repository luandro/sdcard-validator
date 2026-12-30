#!/usr/bin/env bash
# Native-slot SD erase helper (Linux CMD38 erase/DISCARD via blkdiscard).
# For use on a board with a real /dev/mmcblk SD slot (e.g. Raspberry Pi or
# Libre Computer RK3328 booted from USB/network). NOT for the USB card reader.
#
# Guards: device must be /dev/mmcblk* whose /sys/block/<dev>/device/type is
# exactly "SD" (eMMC reports "MMC"), size must match --sectors, and it must
# not be mounted, in swap, or back the root filesystem.
#
# Dry run unless --yes is given. Root required.
set -euo pipefail

usage() {
  cat <<EOF
Usage: sudo $0 --sectors N [--yes] /dev/mmcblkN
  --sectors N   exact card size in 512-byte sectors (must match)
  --yes         actually run blkdiscard (default: dry run)
EOF
}

SECTORS=""; YES=0; DEV=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --sectors) SECTORS="${2:-}"; shift 2 ;;
    --yes) YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; usage; exit 2 ;;
    *) DEV="$1"; shift ;;
  esac
done
[[ -n "$DEV" && -n "$SECTORS" ]] || { usage >&2; exit 2; }
[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: run as root" >&2; exit 1; }
[[ "$DEV" == /dev/mmcblk* ]] || { echo "REFUSE: $DEV is not a native /dev/mmcblk* device" >&2; exit 1; }

NAME=$(basename "$DEV")
SYS="/sys/block/$NAME"
[[ -r "$SYS/size" ]] || { echo "REFUSE: $SYS/size not found" >&2; exit 1; }
TYPE=$(cat "$SYS/device/type" 2>/dev/null || true)
if [[ "$TYPE" != "SD" ]]; then
  echo "REFUSE: $DEV device/type='$TYPE' (must be 'SD'; eMMC is 'MMC')" >&2
  exit 1
fi
ACTUAL=$(tr -d '[:space:]' < "$SYS/size")
if [[ "$ACTUAL" != "$SECTORS" ]]; then
  echo "REFUSE: $DEV has $ACTUAL sectors, expected $SECTORS" >&2
  exit 1
fi
if grep -qE "^${DEV}(p[0-9]+)?[[:space:]]" /proc/mounts; then
  echo "REFUSE: $DEV (or a partition) is mounted" >&2
  exit 1
fi
if grep -qE "^${DEV}(p[0-9]+)?[[:space:]]" /proc/swaps; then
  echo "REFUSE: $DEV (or a partition) is in use as swap" >&2
  exit 1
fi
if findmnt -n -o SOURCE / 2>/dev/null | grep -qE "^${DEV}(p[0-9]+)?$"; then
  echo "REFUSE: $DEV backs the root filesystem" >&2
  exit 1
fi
if find "$SYS" -path '*/holders/*' -print -quit 2>/dev/null | grep -q .; then
  echo "REFUSE: $DEV has holders (in use by device-mapper/LVM/etc.)" >&2
  exit 1
fi

echo "Native SD device: $DEV ($SECTORS sectors, $(numfmt --to=iec-i --suffix=B "$((SECTORS * 512))" 2>/dev/null || echo "$((SECTORS * 512)) bytes"))"
for f in name manfid oemid date serial cid csd scr ssr; do
  p="$SYS/device/$f"
  if [[ -r "$p" ]]; then
    echo "  $f=$(cat "$p" 2>/dev/null)"
  fi
done

if [[ "$YES" -ne 1 ]]; then
  echo "DRY RUN: would run: blkdiscard $DEV"
  echo "Re-run with --yes to erase (all data on card destroyed)."
  exit 0
fi

echo "Running blkdiscard $DEV ..."
if ! blkdiscard "$DEV"; then
  echo "ERROR: blkdiscard failed (no fallback attempted)" >&2
  exit 1
fi
sync
echo "NATIVE_ERASE_OK $DEV"
