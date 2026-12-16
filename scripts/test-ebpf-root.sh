#!/usr/bin/env bash
# Run the root-only eBPF sensor tests.
#
#   1. scripts/build-ebpf.sh            (as your user: builds the eBPF object)
#   2. scripts/test-ebpf-root.sh        (as your user: builds the test binary, then asks for
#                                        root with "sudo -A" and runs only that binary)
#
# Root never runs cargo or rustc. You can also run step 2 directly as root with the
# path of the test binary as the only argument.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    cd "$root/rust"
    bin="$(cargo test -p wg-guard --features ebpf --test ebpf_root --no-run --message-format=json \
        | python3 -c 'import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except ValueError: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="ebpf_root":
        print(m["executable"])' | tail -n1)"
    [ -x "$bin" ] || { echo "error: test binary not found" >&2; exit 1; }
    exec sudo -A "$root/scripts/test-ebpf-root.sh" "$bin"
fi

bin="${1:?usage: test-ebpf-root.sh <test-binary>}"
exec "$bin" --ignored --test-threads=1 --nocapture
