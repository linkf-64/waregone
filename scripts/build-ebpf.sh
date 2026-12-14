#!/usr/bin/env bash
# Build the eBPF object of the Linux file sensor and copy it to rust/ebpf/out/.
# The wg-guard feature "ebpf" embeds that file (include_bytes_aligned!).
#
# Needs (user level, no system packages beyond a system LLVM that bpf-linker accepts):
#   rustup toolchain install nightly --component rust-src
#   cargo install bpf-linker
#
# Usage: scripts/build-ebpf.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ebpf="$root/rust/ebpf"
out="$ebpf/out"

for tool in cargo rustup bpf-linker; do
    command -v "$tool" >/dev/null || {
        echo "error: '$tool' not found. See docs/sensor-linux.md, section Build." >&2
        exit 1
    }
done
rustup toolchain list | grep -q '^nightly' || {
    echo "error: no nightly toolchain. Run: rustup toolchain install nightly --component rust-src" >&2
    exit 1
}

# A separate target folder: this build must not disturb the normal workspace build.
export CARGO_TARGET_DIR="${WG_EBPF_TARGET_DIR:-$ebpf/target}"
(cd "$ebpf/wg-sensor-ebpf" && cargo +nightly build --release)

mkdir -p "$out"
cp "$CARGO_TARGET_DIR/bpfel-unknown-none/release/wg-sensor-ebpf" "$out/wg-sensor.bpf.o"
echo "built: $out/wg-sensor.bpf.o"
