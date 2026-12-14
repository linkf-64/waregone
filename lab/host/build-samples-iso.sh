#!/usr/bin/env bash
# Build the read-only sample ISO. The host never runs or unpacks a sample.
#   build-samples-iso.sh --samples DIR --bin DIR --out FILE.iso [--archive] [--allow-real] [--extra-bin DIR]
#
#   --samples DIR   folders malware/ clean/ ransom/ [ransom-real/]  (see stage_samples.py)
#   --bin DIR       folders linux/ and windows/ with wg, wg-agent (wg.exe, wg-agent.exe)
#   --extra-bin DIR extra tools for the guest, for example 7z.exe (copied as opaque files)
#   --archive       put each sample in a password-protected 7z archive (password: infected)
set -euo pipefail
# shellcheck source=lab/host/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
samples="" bindir="" out="" extra="" archive=() real=()
while (($#)); do
    case "$1" in
        --samples) samples="$2"; shift 2 ;;
        --bin) bindir="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --extra-bin) extra="$2"; shift 2 ;;
        --archive) archive=(--archive); shift ;;
        --allow-real) real=(--allow-real); shift ;;
        *) die "unknown option $1" ;;
    esac
done
[[ -n "$samples" && -n "$bindir" && -n "$out" ]] || die "need --samples, --bin and --out"
[[ ! -e "$out" ]] || die "$out exists. Use a new file name."
need xorriso
stage="$(mktemp -d "${TMPDIR:-/tmp}/wglab-stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
python -I "$LAB_HOST_DIR/stage_samples.py" --samples "$samples" --out "$stage/iso" "${archive[@]}" "${real[@]}"
mkdir -p "$stage/iso/bin" "$stage/iso/guest"
cp -r "$bindir/linux" "$bindir/windows" "$stage/iso/bin/" 2>/dev/null || die "--bin needs linux/ and windows/ folders"
[[ -z "$extra" ]] || cp -r "$extra"/. "$stage/iso/bin/windows/"
cp "$LAB_HOST_DIR/../guest/"{run_lab.py,run-lab.ps1,fake-ransom.sh,fake-ransom.ps1} "$stage/iso/guest/"
(cd "$stage/iso" && find bin guest -type f -print0 | sort -z | xargs -0 sha256sum >MANIFEST-tools.sha256)
xorriso -as mkisofs -quiet -V WGLAB -R -J -o "$out" "$stage/iso"
echo "ISO: $out"
sha256sum "$out"
echo "Sample hashes (SHA-256, taken on the host before the ISO was built):"
cat "$stage/iso/MANIFEST.sha256"
