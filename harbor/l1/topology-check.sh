#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside L1, as root, after harbor/placement.sh copied a topology
# render into DIR (.kiro/specs/harbor-virt-on-virt/ Requirement 4.1). Checks
# that L1's PCIe tree is the layout the topology describes, then runs hull's
# own init over the rendered allow-list, the way hull would boot on it:
#
#   1. every expected function is at its slot's root port, at its function
#      number, with its PCI ID, and nothing else is below that port;
#   2. each function is alone in its IOMMU group (hull fails closed if not);
#   3. hull-init --no-mount finds the mailbox and every slot's functions,
#      binds them to vfio-pci, checks the groups and writes its inventory;
#      the inventory names exactly the expected slots, types, function
#      numbers and addresses.
#
# Prints PASS/FAIL lines and exits non-zero on any FAIL.
#
# Usage: sudo topology-check.sh DIR   (DIR holds expect, hull.conf,
#                                      server-id and hull-init)

set -uo pipefail
shopt -s nullglob

dir="${1:?usage: topology-check.sh DIR}"
sysdev=/sys/bus/pci/devices

# The functions below a root port: its secondary bus's entries in sysfs.
# Only names that are whole PCI addresses: a port's directory also holds
# its PCIe service devices (0000:00:10.0:pcie001 and so on), which a
# looser glob would count as functions.
below() {
    local f=("${sysdev}/$1"/0000:*)
    printf '%s\n' "${f[@]##*/}" | grep -E '^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$' || true
}
failures=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }

declare -A hull_type=([nic]=nic_vf [blk]=blk_fn)
declare -A per_port=()      # port BDF -> number of expected functions
declare -A hull_index=()    # "board" -> next hull function number
declare -a want_inventory=()

while read -r port fn id kind board; do
    [[ -n "${port}" ]] || continue
    per_port[${port}]=$((${per_port[${port}]:-0} + 1))
    if [[ ! -d "/sys/bus/pci/devices/${port}" ]]; then
        fail "${board}: root port ${port} missing"
        continue
    fi
    # The device behind a root port is on its secondary bus, device 0.
    bdf="$(below "${port}" | grep -m1 -E ":00\\.${fn}\$" || true)"
    if [[ -z "${bdf}" ]]; then
        fail "${board}: no function ${fn} below ${port} (want ${kind} ${id})"
        continue
    fi
    got="$(sed 's/^0x//' "/sys/bus/pci/devices/${bdf}/vendor"):$(sed 's/^0x//' "/sys/bus/pci/devices/${bdf}/device")"
    if [[ "${got}" == "${id}" ]]; then
        pass "${board}: ${kind} at ${bdf} (port ${port} function ${fn}, ${id})"
    else
        fail "${board}: ${bdf} is ${got}, want ${kind} ${id}"
    fi

    group="$(basename "$(readlink -f "/sys/bus/pci/devices/${bdf}/iommu_group")")"
    in_group=("/sys/kernel/iommu_groups/${group}/devices"/*)
    members="$(printf '%s ' "${in_group[@]##*/}")"
    if [[ "${members}" == "${bdf} " ]]; then
        pass "${board}: ${bdf} alone in IOMMU group ${group}"
    else
        fail "${board}: ${bdf} shares IOMMU group ${group} with: ${members}"
    fi

    if [[ "${kind}" != "mailbox" ]]; then
        n="${hull_index[${board}]:-0}"
        hull_index[${board}]=$((n + 1))
        slot="$(awk -v p="${port}" '$1 == "slot" && $3 == "port" && $4 == p {print $2}' "${dir}/hull.conf")"
        want_inventory+=("${slot} ${hull_type[${kind}]} ${n} ${bdf}")
    fi
done <"${dir}/expect"

for port in "${!per_port[@]}"; do
    have="$(below "${port}" | grep -c . || true)"
    if [[ "${have}" -eq "${per_port[${port}]}" ]]; then
        pass "port ${port}: ${have} function(s), as the topology says"
    else
        fail "port ${port}: ${have} function(s) below it, topology says ${per_port[${port}]}"
    fi
done

# hull's init over the rendered allow-list. vfio-pci is built into hull's
# kernel; L1's stock kernel has it as a module.
modprobe vfio-pci
rm -rf "${dir}/hull-run"
mkdir -p "${dir}/hull-run"
if "${dir}/hull-init" --no-mount --config "${dir}/hull.conf" --run-dir "${dir}/hull-run" \
        --agent /bin/true >"${dir}/hull-init.log" 2>&1; then
    pass "hull-init accepted the layout (mailbox found, every function bound to vfio-pci and isolated)"
else
    fail "hull-init refused the layout: $(tail -1 "${dir}/hull-init.log")"
fi

if [[ -f "${dir}/hull-run/inventory" ]]; then
    sort "${dir}/hull-run/inventory" | sed 's/^/      inventory: /'
    got="$(awk '{print $1, $2, $3, $4}' "${dir}/hull-run/inventory" | sort)"
    want="$(printf '%s\n' "${want_inventory[@]}" | sort)"
    if [[ "${got}" == "${want}" ]]; then
        pass "hull inventory: ${#want_inventory[@]} function(s) at the expected slots, numbers and addresses"
    else
        fail "hull inventory differs from the topology; want:"
        printf '      want: %s\n' "${want_inventory[@]}"
    fi
else
    fail "hull-init wrote no inventory"
fi

mailbox_bdf="$(awk '$4 == "mailbox" {print $1}' "${dir}/expect")"
if [[ -n "${mailbox_bdf}" ]]; then
    mbx="$(below "${mailbox_bdf}" | grep -m1 -E ':00\.0$' || true)"
    drv="$(basename "$(readlink -f "/sys/bus/pci/devices/${mbx}/driver" 2>/dev/null)" 2>/dev/null)"
    if [[ "${drv}" == "vfio-pci" ]]; then
        pass "mailbox ${mbx} bound to vfio-pci, as hull's agent opens it"
    else
        fail "mailbox ${mbx} bound to '${drv:-nothing}', not vfio-pci"
    fi
fi

echo
if [[ "${failures}" -eq 0 ]]; then
    echo "topology check passed"
else
    echo "topology check: ${failures} failure(s)"
    exit 1
fi
