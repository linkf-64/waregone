#!/usr/bin/env bash
# Fail loudly if the lab VM has a NIC, a shared folder, a host channel or no clean snapshot.
set -euo pipefail
# shellcheck source=lab/host/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
need virsh
check_isolation
