#!/usr/bin/env bash
# One lab run: check, new results disk, start, wait for shutdown, read results, report, revert.
#   run-session.sh [--report-out FILE.md]
# The guest must start the runner by itself at boot (see docs/lab.md), or you start it
# in the VM window. The guest powers off when it is done. The host stops the VM after
# $LAB_TIMEOUT_SEC seconds if it does not.
set -euo pipefail
# shellcheck source=lab/host/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
need virsh
report_out="$LAB_DIR/report-$(date +%Y%m%d-%H%M%S).md"
[[ "${1:-}" == "--report-out" ]] && report_out="$2"

echo "== 1. isolation check"
check_isolation || die "isolation check failed. Nothing was started."
[[ "$(virsh_lab domstate "$LAB_VM")" == "shut off" ]] || die "the VM is not shut off"

echo "== 2. revert to snapshot '$LAB_SNAPSHOT' (before the run)"
virsh_lab snapshot-revert "$LAB_VM" "$LAB_SNAPSHOT"

echo "== 3. new results disk"
"$LAB_HOST_DIR/new-results-disk.sh" >/dev/null

echo "== 4. start the VM (timeout ${LAB_TIMEOUT_SEC}s)"
virsh_lab start "$LAB_VM"
trap 'virsh_lab destroy "$LAB_VM" >/dev/null 2>&1 || true' INT TERM
deadline=$((SECONDS + LAB_TIMEOUT_SEC))
while [[ "$(virsh_lab domstate "$LAB_VM")" != "shut off" ]]; do
    if ((SECONDS > deadline)); then
        echo "TIMEOUT: the host stops the VM now (virsh destroy)" >&2
        virsh_lab destroy "$LAB_VM"
        break
    fi
    sleep 5
done
trap - INT TERM

echo "== 5. read results"
json="$("$LAB_HOST_DIR/read-results.sh")" || json=""

echo "== 6. revert to snapshot '$LAB_SNAPSHOT' (after the run)"
virsh_lab snapshot-revert "$LAB_VM" "$LAB_SNAPSHOT"

if [[ -n "$json" ]]; then
    python -I "$LAB_HOST_DIR/report.py" "$json" -o "$report_out"
    echo "report: $report_out"
else
    die "no results. The VM was reverted."
fi
