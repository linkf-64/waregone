#!/usr/bin/env bash
# Make a new, empty results disk image (FAT32, label WGRESULTS). No root needed.
#   new-results-disk.sh [IMAGE]      default: $LAB_DIR/results.img
# The old image is renamed to results-<time>.img.old, never deleted.
set -euo pipefail
# shellcheck source=lab/host/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
need mkfs.vfat
img="${1:-$LAB_DIR/results.img}"
mkdir -p "$(dirname "$img")"
[[ -e "$img" ]] && mv -- "$img" "$img.$(date +%Y%m%d-%H%M%S).old"
truncate -s "${LAB_RESULTS_MIB}M" "$img"
mkfs.vfat -F 32 -n WGRESULTS "$img" >/dev/null
echo "$img"
