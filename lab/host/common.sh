# Shared settings for the lab scripts. Source this file; do not run it.
LAB_HOST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Defaults (override in lab.conf)
LAB_VM=waregone-lab
LAB_DIR="$HOME/waregone-lab"
LAB_SNAPSHOT=clean
LAB_URI=qemu:///system
LAB_TIMEOUT_SEC=1800
LAB_MEM_MIB=4096
LAB_VCPUS=2
LAB_DISK_GIB=40
LAB_RESULTS_MIB=64
if [[ -f "$LAB_HOST_DIR/lab.conf" ]]; then
    # shellcheck source=/dev/null
    source "$LAB_HOST_DIR/lab.conf"
fi
virsh_lab() { virsh --connect "$LAB_URI" "$@"; }
die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "program '$1' is missing"; }
check_isolation() { python -I "$LAB_HOST_DIR/check_isolation.py" --vm "$LAB_VM" --connect "$LAB_URI" --snapshot "$LAB_SNAPSHOT"; }
