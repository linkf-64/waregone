#!/usr/bin/env bash
# Take the clean snapshot. Run it once, when the VM is shut down and the guest is ready.
set -euo pipefail
# shellcheck source=lab/host/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
need virsh
[[ "$(virsh_lab domstate "$LAB_VM")" == "shut off" ]] || die "shut the VM down first"
python -I "$LAB_HOST_DIR/check_isolation.py" --vm "$LAB_VM" --connect "$LAB_URI" --skip-snapshot
virsh_lab snapshot-create-as "$LAB_VM" "$LAB_SNAPSHOT" --description "clean guest, before any sample"
check_isolation
