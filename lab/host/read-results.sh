#!/usr/bin/env bash
# Copy results.json out of the results disk image. Run it only when the VM is shut down.
#   read-results.sh [IMAGE] [OUT_DIR]
# It uses mtools: no mount, no root, no kernel file system code on the untrusted image.
# It copies only the file results.json, and refuses a file above 8 MiB.
# Treat the file as data. Never run or open anything else from the image.
set -euo pipefail
# shellcheck source=lab/host/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
need mcopy
img="${1:-$LAB_DIR/results.img}"
out="${2:-$LAB_DIR/results-out}"
state="$(virsh_lab domstate "$LAB_VM" 2>/dev/null || echo unknown)"
[[ "$state" == "shut off" ]] || die "the VM state is '$state'. Shut the VM down first."
mkdir -p "$out"
dest="$out/results-$(date +%Y%m%d-%H%M%S).json"
mcopy -n -i "$img" ::results.json "$dest" || die "no results.json on the results disk"
size="$(stat -c %s "$dest")"
(( size <= 8*1024*1024 )) || { rm -f "$dest"; die "results.json is too large ($size bytes)"; }
echo "$dest"
