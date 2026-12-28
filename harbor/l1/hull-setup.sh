#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Runs as root inside L1 for phases 3-5 (.kiro/specs/harbor-virt-on-virt/
# Requirements 5.3 and 5.4): makes the Ubuntu L1 look enough like hull's
# own image for hull-init and hull-agent, builds the tenant payload, and
# starts hull-init, which binds the topology's functions to vfio-pci, reads
# the server ID and execs hull-agent on helm's mailbox.
#
# What hull-init's own step 1 does on hull's image (it runs here with
# --no-mount): /dev/kvm open to every UID, 1 GiB pages at /run/hull/mem
# for tenant RAM, the doorbell directory, and the cgroup controllers
# per-VM cgroups use, under /sys/fs/cgroup/hull (systemd owns the root).
#
# Usage: hull-setup.sh DIR PAGES
#   DIR    holds hull-init, hull-agent, cloud-hypervisor, ak-harbor-tenant,
#          tenant-init.sh, l2-image.sh, hull.conf and server-id; logs and
#          the payload are written there too (hull.log)
#   PAGES  1 GiB pages to reserve for tenants
#
# Returns once hull-agent serves the mailbox, or fails with hull.log's tail.

set -euo pipefail

dir="${1:?usage: hull-setup.sh DIR PAGES}"
pages="${2:?usage: hull-setup.sh DIR PAGES}"
agent_timeout_s=180

die() {
    echo "FAIL  hull-setup: $*"
    exit 1
}

# --- 1 GiB pages and hugetlbfs ----------------------------------------------
nr=/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages
[[ -w "${nr}" ]] || die "no 1 GiB page support in L1 (does L0 give L1 -cpu host with pdpe1gb?)"
# l1/run.sh reserves one at boot; ask for more only if the run wants more.
[[ "$(cat "${nr}")" -ge "${pages}" ]] || echo "${pages}" >"${nr}"
got="$(cat "${nr}")"
[[ "${got}" -ge "${pages}" ]] || die "only ${got} of ${pages} 1 GiB page(s) could be reserved"
mkdir -p /run/hull/doorbell
chmod 0711 /run/hull/doorbell
# /dev/kvm 0666, as hull-init makes it (init_main.cpp): Ubuntu's udev
# leaves it 0660 root:kvm, and each jailed VMM, a UID of its own, failed
# KVM_CREATE_VM with EACCES.
[[ -c /dev/kvm ]] || die "no /dev/kvm in L1 (is L0's kvm module loaded with nested=1?)"
chmod 0666 /dev/kvm
mountpoint -q /run/hull/mem || {
    mkdir -p /run/hull/mem
    mount -t hugetlbfs -o pagesize=1G,mode=0711 hugetlbfs /run/hull/mem
}

# --- cgroups -----------------------------------------------------------------
cg=/sys/fs/cgroup/hull
echo "+cpuset +hugetlb +pids +memory" >/sys/fs/cgroup/cgroup.subtree_control
mkdir -p "${cg}"
echo "+cpuset +hugetlb +pids +memory" >"${cg}/cgroup.subtree_control"

# --- the tenant payload ----------------------------------------------------
modprobe vfio-pci
"${dir}/l2-image.sh" "${dir}/tenant" "${dir}/ak-harbor-tenant" "${dir}/tenant-init.sh" \
    virtio-net virtio-blk >"${dir}/tenant-image.log" 2>&1 ||
    die "tenant image: $(tail -1 "${dir}/tenant-image.log")"
# Cloud Hypervisor runs jailed as an unprivileged user, and hull-agent,
# which opens the jail's Landlock paths, keeps no CAP_DAC_OVERRIDE: the
# payload must be readable by anyone, on a path anyone may walk. Ubuntu
# leaves home directories 0750, which made every launch landlock_failed,
# so each parent gets o+x.
chmod 0755 "${dir}" "${dir}/tenant"
chmod 0644 "${dir}/tenant/vmlinux" "${dir}/tenant/initramfs.cpio.gz"
chmod 0755 "${dir}/cloud-hypervisor"
p="${dir}"
while [[ "${p}" != / ]]; do
    p="$(dirname "${p}")"
    chmod o+x "${p}"
done

# --- hull-init, then hull-agent ----------------------------------------------
rm -rf /run/hull/agent-started "${dir}/hull.log"
setsid "${dir}/hull-init" --no-mount --config "${dir}/hull.conf" --run-dir /run/hull \
    --agent "${dir}/hull-agent" --kernel "${dir}/tenant/vmlinux" \
    --initramfs "${dir}/tenant/initramfs.cpio.gz" --vmm-stderr \
    -- --cloud-hypervisor "${dir}/cloud-hypervisor" --cgroup "${cg}" \
    </dev/null >"${dir}/hull.log" 2>&1 &
echo $! >"${dir}/hull.pid"
for ((t = 0; t < agent_timeout_s; t++)); do
    grep -q "hull-agent: server [0-9]*, boot epoch [0-9]*" "${dir}/hull.log" && break
    kill -0 "$(cat "${dir}/hull.pid")" 2>/dev/null || die "hull exited: $(tail -3 "${dir}/hull.log" | tr '\n' ' ')"
    sleep 1
done
grep -q "hull-agent: server [0-9]*, boot epoch [0-9]*" "${dir}/hull.log" ||
    die "hull-agent did not come up in ${agent_timeout_s}s: $(tail -3 "${dir}/hull.log" | tr '\n' ' ')"
echo "PASS  hull-init bound the functions and hull-agent serves the mailbox ($(grep -o 'hull-agent: server [0-9]*, boot epoch [0-9]*' "${dir}/hull.log" | head -1))"
