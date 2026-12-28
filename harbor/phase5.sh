#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor phase 5, multi-server (.kiro/specs/harbor-virt-on-virt/
# Requirement 5.4, task 8): two servers on the datacenter bridge
# (topologies/two-server.topo), each with hull in L1 and its own
# ak-test-controller. Each controller makes VPC 5, a VM with one NIC on
# its server's network role, and sends both servers the same signed
# mapping (VM 1 on srv1 is 10.0.0.2 behind srv1's VTEP, VM 1 on srv2
# 10.0.0.3 behind srv2's). The tenants ping each other; the run passes
# when br-dc carries the echo requests and replies both ways inside
# Geneve between the two servers' VTEPs, and then both VMs and the VPC
# are destroyed cleanly. Exits non-zero on any failure (Requirement 6.1).
#
# Usage: harbor/phase5.sh --keys DIR [--topology FILE] [--keep]
#   --keys      the directory whose controller.pem the build compiled into
#               hull-agent (harbor/phase5.sh keys DIR prints the cmake
#               arguments and makes the key if it is missing)
#   --topology  default harbor/topologies/two-server.topo; the first two
#               servers take part
#   --keep      leave everything running afterwards
#
# Needs: ak-helm, ak-oar-net, ak-oar-blk, ak-test-controller, hull-init,
# hull-agent and ak-harbor-tenant in $AK_BUILD_DIR/src (AK_VFIO_USER=ON),
# harbor/deps.sh qemu image ch, tcpdump, and harbor/dcnet.sh probe passing.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=harbor/servers.sh
source "${HARBOR_DIR}/servers.sh"

if [[ "${1:-}" == "keys" ]]; then
    servers_keys "${2:?usage: harbor/phase5.sh keys DIR}"
    exit 0
fi

keys=""
topo="${HARBOR_DIR}/topologies/two-server.topo"
keep=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keys) keys="$2"; shift 2 ;;
        --topology) topo="$2"; shift 2 ;;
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
command -v tcpdump >/dev/null || die "tcpdump not found"
"${SV_DCNET}" probe >/dev/null || die "cannot make network namespaces here: $("${SV_DCNET}" probe || true)"
"${HARBOR_DIR}/check-host.sh" --servers 2 >/dev/null || die "host check failed (harbor/check-host.sh --servers 2)"

done_file="${RUN_DIR}/phase5.done"
rm -f "${done_file}"
vni=5
mapfile -t plan < <("${HARBOR_DIR}/topology.py" dc-plan "${topo}")
[[ "${#plan[@]}" -ge 2 ]] || die "${topo} has fewer than two servers"
# Server i's VM: NIC 0x10+i with MAC 52:54:bf:01:00:(02+i), so
# ak-harbor-tenant takes 10.0.0.(2+i) and pings 10.0.0.(3-i).
declare -A nic=() mac=() ip=() vtep=()
for i in 0 1; do
    s="${plan[i]%%=*}"
    nic[${s}]="$(printf '0x%x' $((0x10 + i)))"
    mac[${s}]="$(printf '52:54:bf:01:00:%02x' $((2 + i)))"
    ip[${s}]="10.0.0.$((2 + i))"
    # The server's first VTEP: the plan lists its own address, then them.
    vtep[${s}]="$(cut -d, -f2 <<<"${plan[i]#*=}")"
done
pair=("${plan[0]%%=*}" "${plan[1]%%=*}")
mapping="map-update ${vni} 1"
for s in "${pair[@]}"; do
    mapping+=" ${nic[${s}]},${mac[${s}]},${vtep[${s}]},${ip[${s}]}"
done

# phase_script SERVER: its controller's part.
# shellcheck disable=SC2317  # called by servers_up
phase_script() {
    local s="$1" slot
    if [[ -z "${nic[${s}]:-}" ]]; then
        printf 'wait-file %s\n' "${done_file}"
        return
    fi
    slot="$(awk '$1 == "slot" && $5 == "type" && $6 == "nic_vf" {print $2; exit}' "${SV_DIR[${s}]}/hull.conf")"
    printf '%s\nexpect ok\n' "create-network ${vni}" "create-vm 1 1 1024" \
        "attach-device 1 ${slot} nic 0 ${vni} ${nic[${s}]} ${mac[${s}]}"
    printf '%s\nwait map_applied\n' "${mapping}"
    printf 'wait-file %s\n' "${done_file}"
    printf '%s\nexpect ok\n' "destroy-vm 1" "delete-network ${vni}"
}

# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
    if [[ "${keep}" -eq 1 ]]; then
        log "left ${SV_SERVERS[*]} running; renders in ${RUN_DIR}/$(basename "${topo}" .topo)-*"
        return
    fi
    servers_down
}
trap cleanup EXIT

servers_up "${topo}" "${keys}" "${bin_dir}" || exit 1

# Both mappings applied: each controller logs map_applied once its helm
# reports it.
for s in "${pair[@]}"; do
    for ((t = 0; t < 300; t++)); do
        grep -q "map_applied" "${SV_DIR[${s}]}/controller.log" && break
        kill -0 "${SV_CTL[${s}]}" 2>/dev/null || break
        sleep 1
    done
    if grep -q "map_applied" "${SV_DIR[${s}]}/controller.log"; then
        pass "${s}: VM 1 runs on NIC ${nic[${s}]} (${ip[${s}]}), and its network role applied the mapping"
    else
        fail "${s}: no map_applied: $(tail -2 "${SV_DIR[${s}]}/controller.log" | tr '\n' ' ')"
    fi
done

# The tenants' pings, seen on the datacenter bridge: tcpdump decodes the
# Geneve payload, so each line names the inner addresses.
if [[ "${sv_status}" -eq 0 ]]; then
    cap="${RUN_DIR}/phase5-br-dc.txt"
    timeout 60 "${SV_DCNET}" exec --dir "${SV_DC_DIR}" dc -- \
        tcpdump -Z root -n -l -i br-dc -c 400 udp port 6081 >"${cap}" 2>"${cap}.err" || true
    a="${ip[${pair[0]}]}" b="${ip[${pair[1]}]}"
    for dir_ in "${a} > ${b}" "${b} > ${a}"; do
        req="$(grep -cF "${dir_}: ICMP echo request" "${cap}" || true)"
        rep="$(grep -cF "${dir_}: ICMP echo reply" "${cap}" || true)"
        if [[ "${req}" -gt 0 && "${rep}" -gt 0 ]]; then
            pass "br-dc carried ${dir_}: ${req} echo request(s) and ${rep} reply(ies), in Geneve between the servers' VTEPs"
        else
            fail "br-dc carried ${dir_}: ${req} echo request(s) and ${rep} reply(ies) in 60 s (want both; ${cap})"
        fi
    done
    if grep -q "${vtep[${pair[0]}]}.*> ${vtep[${pair[1]}]}" "${cap}" &&
        grep -q "${vtep[${pair[1]}]}.*> ${vtep[${pair[0]}]}" "${cap}"; then
        pass "the outer addresses are the two VTEPs (${vtep[${pair[0]}]} and ${vtep[${pair[1]}]})"
    else
        fail "no Geneve between ${vtep[${pair[0]}]} and ${vtep[${pair[1]}]} both ways (${cap})"
        sed 's/^/      tcpdump: /' "${cap}.err" | tail -5
    fi
fi

touch "${done_file}"
for s in "${SV_SERVERS[@]}"; do
    sv_controller_wait "${s}" 300 || true
done
if [[ "${sv_status}" -eq 0 ]]; then
    log "phase 5 passed: two servers' tenants talked over br-dc"
else
    log "phase 5 FAILED; logs in ${RUN_DIR}/$(basename "${topo}" .topo)-*"
fi
exit "${sv_status}"
