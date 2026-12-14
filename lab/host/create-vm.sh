#!/usr/bin/env bash
# Define the lab VM from vm.xml.template. This changes the libvirt state: the user runs it.
#   create-vm.sh --samples-iso FILE.iso [--installer-iso OS.iso]
# It makes the images in $LAB_DIR, runs check_isolation on the new XML (not on the system),
# and then runs "virsh define". It never starts the VM. It never uses sudo.
set -euo pipefail
# shellcheck source=lab/host/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
need virsh; need qemu-img
iso="" installer=""
while (($#)); do
    case "$1" in
        --samples-iso) iso="$2"; shift 2 ;;
        --installer-iso) installer="$2"; shift 2 ;;
        *) die "unknown option $1" ;;
    esac
done
[[ -f "$iso" ]] || die "need --samples-iso FILE.iso (see build-samples-iso.sh)"
iso="$(realpath "$iso")"
mkdir -p "$LAB_DIR"
sys="$LAB_DIR/system.qcow2"
[[ ! -e "$sys" ]] || die "$sys exists. Remove it by hand if you want a new VM."
qemu-img create -f qcow2 "$sys" "${LAB_DISK_GIB}G" >/dev/null
res="$("$LAB_HOST_DIR/new-results-disk.sh")"
disk=""
if [[ -n "$installer" ]]; then
    installer="$(realpath "$installer")"
    disk="    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='$installer'/><target dev='sdd' bus='sata'/><readonly/></disk>"
fi
xml="$LAB_DIR/$LAB_VM.xml"
python -I - "$LAB_HOST_DIR/vm.xml.template" "$xml" "$LAB_VM" "$sys" "$res" "$iso" "$LAB_MEM_MIB" "$LAB_VCPUS" "$disk" <<'PY'
import sys
src, dst, name, sysimg, res, iso, mem, cpus, inst = sys.argv[1:]
t = open(src, encoding="utf-8").read()
for k, v in {"@NAME@": name, "@SYSTEM_IMG@": sysimg, "@RESULTS_IMG@": res, "@SAMPLES_ISO@": iso,
             "@MEM_MIB@": mem, "@VCPUS@": cpus, "@INSTALLER_DISK@": inst}.items():
    t = t.replace(k, v)
open(dst, "w", encoding="utf-8").write(t)
PY
python -I "$LAB_HOST_DIR/check_isolation.py" --xml "$xml" --snapshots "$LAB_SNAPSHOT"
virsh_lab define "$xml"
cat <<MSG
VM '$LAB_VM' is defined. It is not started.
Next: install the guest OS (no network), copy nothing in, shut down, then run make-snapshot.sh.
MSG
