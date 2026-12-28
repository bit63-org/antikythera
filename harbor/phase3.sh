#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor phase 3 (.kiro/specs/harbor-virt-on-virt/ Requirement 5.3, task
# 8): helm and hull run the mailbox lifecycle with signed commands. One
# server (topologies/combined.topo) with hull in L1 and an ak-test-
# controller that signs every command; hull-agent takes them only under
# the controller key compiled into it. The script:
#
#   create-network, create-vm, attach-device (the NIC that boots the VM),
#   vm-status, a second NIC hot-plugged and detached, destroy-vm, a second
#   destroy-vm (unknown_vm), delete-network
#
# each answered by hull through helm as the script expects (the hot-plug
# and the detach happen in the running VM), and L1 is checked: one Cloud
# Hypervisor runs once the VM boots, and none is left after destroy-vm. Exits non-zero on any failure (Requirement 6.1).
#
# Usage: harbor/phase3.sh --keys DIR [--keep]
#   --keys  the directory whose controller.pem the build compiled into
#           hull-agent (harbor/phase5.sh keys DIR makes it)
#   --keep  leave everything running afterwards
#
# Needs what harbor/phase5.sh needs, for one server.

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

step="${RUN_DIR}/phase3.step"
rm -f "${step}".*

# shellcheck disable=SC2317  # called by servers_up
phase_script() {
    local s="$1" slot
    slot="$(awk '$1 == "slot" && $5 == "type" && $6 == "nic_vf" {print $2; exit}' "${SV_DIR[${s}]}/hull.conf")"
    printf '%s\nexpect ok\n' "create-network 5" "create-vm 1 1 1024" \
        "attach-device 1 ${slot} nic 0 5 0x10 52:54:bf:01:00:02" "vm-status 1"
    printf 'wait-file %s\n' "${step}.booted"
    printf '%s\nexpect ok\n' "attach-device 1 ${slot} nic 1 5 0x11 52:54:bf:01:00:04"
    printf 'wait-file %s\n' "${step}.plugged"
    # Accepted at once from a running VM; the function's pool_state change
    # is hull's word that the guest let go of it.
    printf 'detach-device 1 %s nic 1 30 force\nexpect accepted\nwait pool_state\n' "${slot}"
    printf 'wait-file %s\n' "${step}.unplugged"
    printf '%s\nexpect ok\n' "destroy-vm 1"
    printf 'destroy-vm 1\nexpect unknown_vm\n'
    printf 'delete-network 5\nexpect ok\n'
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

# Cloud Hypervisor processes in L1: one per running VM.
# shellcheck disable=SC2317  # called through wait_for
vmms() { sv_l1 "${s}" "${SV_COUNT_VMMS}" 2>/dev/null; }

# wait_for WHAT CMD WANT SECONDS
wait_for() {
    local what="$1" cmd="$2" want="$3" got=""
    for ((t = 0; t < $4; t++)); do
        got="$(${cmd})"
        [[ "${got}" == "${want}" ]] && { pass "${s}: ${what}"; return 0; }
        kill -0 "${SV_CTL[${s}]}" 2>/dev/null || break
        sleep 1
    done
    fail "${s}: ${what}: got ${got:-nothing}, want ${want} ($(tail -1 "${log_dir}/controller.log"))"
    return 1
}

# The controller waits at each file until the check before it is done;
# hull's answer to each command is the controller's `expect`.
if wait_for "create-vm and the first NIC booted VM 1 under one Cloud Hypervisor" vmms 1 300; then
    touch "${step}.booted" "${step}.plugged" "${step}.unplugged"
    wait_for "destroy-vm stopped VM 1's Cloud Hypervisor" vmms 0 300 || true
fi
touch "${step}.booted" "${step}.plugged" "${step}.unplugged"
sv_controller_wait "${s}" 300 || true
if [[ "${sv_status}" -eq 0 ]]; then
    log "phase 3 passed: the lifecycle ran through helm and hull with signed commands"
else
    log "phase 3 FAILED; logs in ${log_dir}"
fi
exit "${sv_status}"
