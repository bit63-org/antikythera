#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor phase 4 (.kiro/specs/harbor-virt-on-virt/ Requirement 5.4, task
# 8): oar-blk with helm and hull. One server (topologies/combined.topo,
# whose slot 1 is a storage board) with hull in L1 and an ak-test-
# controller. The script creates a VM and a 1 GiB volume, attaches the
# volume (its virtio-blk function boots the VM), then detaches it, deletes
# it and destroys the VM. L0 checks oar-blk keeps the volume in its
# directory while it exists and erases it on delete-volume; L1 that the VM
# ran. Exits non-zero on any failure (Requirement 6.1).
#
# Usage: harbor/phase4.sh --keys DIR [--keep]   (as harbor/phase3.sh)

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=harbor/servers.sh
source "${HARBOR_DIR}/servers.sh"

keys=""
keep=0
topo="${HARBOR_DIR}/topologies/combined.topo"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keys) keys="$2"; shift 2 ;;
        --keep) keep=1; shift ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -f "${keys}/controller.pem" ]] || die "--keys DIR: the key the build compiled into hull-agent"
bin_dir="${AK_BUILD_DIR}/src"
for b in ak-helm ak-oar-net ak-oar-blk ak-test-controller hull-init hull-agent ak-harbor-tenant; do
    [[ -x "${bin_dir}/${b}" ]] || die "${bin_dir}/${b} not built"
done
"${SV_DCNET}" probe >/dev/null || die "cannot make network namespaces here: $("${SV_DCNET}" probe || true)"
"${HARBOR_DIR}/check-host.sh" >/dev/null || die "host check failed (harbor/check-host.sh)"

step="${RUN_DIR}/phase4.step"
rm -f "${step}".*

# shellcheck disable=SC2317  # called by servers_up
phase_script() {
    local s="$1" slot
    slot="$(awk '$1 == "slot" && $5 == "type" && $6 == "blk_fn" {print $2; exit}' "${SV_DIR[${s}]}/hull.conf")"
    printf '%s\nexpect ok\n' "create-vm 1 1 1024" "create-volume 0x100 1 1" "attach-volume 0x100 1 ${slot} 0"
    printf 'wait-file %s\n' "${step}.booted"
    # A detach from a running VM is accepted at once; the function's
    # pool_state change is hull's word that it was released.
    printf 'detach-volume 0x100 1 %s 0 30 force\nexpect accepted\nwait pool_state\n' "${slot}"
    printf '%s\nexpect ok\n' "delete-volume 0x100" "destroy-vm 1"
}

# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
    [[ "${keep}" -eq 1 ]] && { log "left ${SV_SERVERS[*]} running"; return; }
    servers_down
}
trap cleanup EXIT

servers_up "${topo}" "${keys}" "${bin_dir}" || exit 1
s="${SV_SERVERS[0]}"
log_dir="${SV_DIR[${s}]}"
volumes="${log_dir}/blk0-volumes"
# shellcheck disable=SC2317  # called through wait_for
vmms() { sv_l1 "${s}" "${SV_COUNT_VMMS}" 2>/dev/null; }
count_volumes() { find "${volumes}" -type f 2>/dev/null | wc -l; }

booted=0
for ((t = 0; t < 300; t++)); do
    [[ "$(vmms)" == 1 ]] && { booted=1; break; }
    kill -0 "${SV_CTL[${s}]}" 2>/dev/null || break
    sleep 1
done
if [[ "${booted}" -eq 1 ]]; then
    pass "${s}: attach-volume booted VM 1 from the storage board's virtio-blk function"
else
    fail "${s}: VM 1 never ran ($(tail -1 "${log_dir}/controller.log"))"
fi
if [[ "$(count_volumes)" -ge 1 ]]; then
    pass "${s}: oar-blk keeps the volume in ${volumes}"
else
    fail "${s}: no volume file in ${volumes}"
fi
touch "${step}.booted"
sv_controller_wait "${s}" 300 || true
if [[ "$(count_volumes)" -eq 0 ]]; then
    pass "${s}: delete-volume erased the volume"
else
    fail "${s}: $(count_volumes) file(s) left in ${volumes} after delete-volume"
fi
if [[ "$(vmms)" == 0 ]]; then
    pass "${s}: destroy-vm stopped VM 1's Cloud Hypervisor"
else
    fail "${s}: a Cloud Hypervisor is still running in L1"
fi
if [[ "${sv_status}" -eq 0 ]]; then
    log "phase 4 passed: a volume attached, booted a VM, detached and was erased"
else
    log "phase 4 FAILED; logs in ${log_dir}"
fi
exit "${sv_status}"
