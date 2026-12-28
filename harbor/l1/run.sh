#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Starts one harbor "server": N board processes (ak-testdev for phase 1)
# and an L1 QEMU VM whose slots are emulated PCIe switch downstream ports,
# each with one vfio-user-pci device connected to a board process.
# (.kiro/specs/harbor-virt-on-virt/ Requirements 2 and 3.)
#
# Board processes start before QEMU: that ordering is harbor's stand-in for
# helm's power sequencing (slots ready before the host leaves reset).
#
# Usage: harbor/l1/run.sh [--name srv1] [--slots N] [--topology rootports|switch]
#                         [--mem 4G] [--cpus 4] [--ssh-port 2222]
#                         [--boot-function PATH] [--mailbox SOCKET]
#
# --boot-function attaches the disk helm writes before every host release
# (ak-helm's boot-function directive; .kiro/specs/server-provisioning/
# design "The boot function") as a read-only virtio-blk drive: the GPT
# with the hull UKI and the "ak-provisioning" partition that hull-init
# measures and reads. It stands in for the control slot's read-only block
# function. Booting the UKI from it also needs OVMF in place of this
# VM's firmware, which the strict hull run (phase 6, server-provisioning
# task 7) supplies.
#
# --mailbox connects a vfio-user-pci device on its own root port to
# ak-helm's mailbox socket (its `mailbox` directive; helm task 8): the
# control mailbox function hull finds by vendor and device ID and maps
# through VFIO. ak-helm must already be serving the socket.
#
# Topologies:
#   rootports  one pcie-root-port per slot (default)
#   switch     root port -> x3130 upstream -> one xio3130 downstream per slot
#              (opt-in: QEMU 10.2's emulated xio3130 downstream ports have no
#              ACS, so each endpoint shares an IOMMU group with its port)
#
# Rendered mode (Requirement 4.1): harbor/l1/run.sh --rendered DIR
#   boots the server harbor/topology.py rendered into DIR, as ak-helm's
#   `host` process: the board processes are helm's slots, already running,
#   so this starts none and only waits for each function's socket; the PCIe
#   devices come from DIR/qemu.args, and name, CPUs, memory and SSH port
#   from DIR/placement. QEMU runs in the foreground (exec, no -daemonize),
#   so holding the host, which signals this process, stops L1. Disk, seed
#   and console log live in DIR. The other options do not apply.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

name="srv1"
slots=2
topology="rootports"
mem="4G"
cpus=4
ssh_port=2222
overlay_size="20G"
boot_function=""
mailbox=""
rendered=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rendered) rendered="$2"; shift 2 ;;
        --name) name="$2"; shift 2 ;;
        --slots) slots="$2"; shift 2 ;;
        --topology) topology="$2"; shift 2 ;;
        --mem) mem="$2"; shift 2 ;;
        --cpus) cpus="$2"; shift 2 ;;
        --ssh-port) ssh_port="$2"; shift 2 ;;
        --boot-function) boot_function="$2"; shift 2 ;;
        --mailbox) mailbox="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ "${topology}" == "switch" || "${topology}" == "rootports" ]] || die "unknown topology: ${topology}"

# Reads KEY from DIR/placement (KEY=VALUE lines written by topology.py).
placement_value() {
    local v
    v="$(sed -n "s/^$1=//p" "${rendered}/placement")"
    [[ -n "${v}" ]] || die "${rendered}/placement has no $1"
    printf '%s\n' "${v}"
}

qemu="$(qemu_bin)"; qemu_img="$(qemu_img_bin)"; testdev="$(testdev_bin)"
[[ -n "${qemu}" && -n "${qemu_img}" ]] || die "QEMU not found (harbor/check-host.sh)"
[[ -n "${rendered}" || -x "${testdev}" ]] || die "ak-testdev not built at ${testdev}"
[[ -f "${L1_IMAGE}" ]] || die "L1 image missing (harbor/deps.sh image)"

if [[ -n "${rendered}" ]]; then
    [[ -f "${rendered}/qemu.args" && -f "${rendered}/placement" ]] ||
        die "${rendered} is not a topology render (harbor/topology.py render)"
    dir="$(cd "${rendered}" && pwd)"
    name="$(placement_value server)"
    cpus="$(placement_value cpus)"
    mem="$(placement_value mem)"
    ssh_port="$(placement_value ssh_port)"
    slots=0
else
    dir="${RUN_DIR}/${name}"
fi
[[ -e "${dir}/qemu.pid" ]] && kill -0 "$(cat "${dir}/qemu.pid")" 2>/dev/null &&
    die "${name} looks like it is running; harbor/l1/stop.sh --name ${name}"
mkdir -p "${dir}"

# --- SSH key and cloud-init seed (phases 1-5 only; the strict hull image
# of phase 6 has no network) -------------------------------------------------
key="${RUN_DIR}/id_ed25519"
[[ -f "${key}" ]] || ssh-keygen -q -t ed25519 -N '' -C harbor -f "${key}"

# The IOMMU has to be on, strict, with ATS off, in L1 exactly as in hull
# (.kiro/specs/hull-host-agent/ Requirement 2.4). One 1 GiB page is
# reserved at boot for hull's tenant RAM (l1/hull-setup.sh): reserving it
# later fails, since a booted 4 GiB L1 has no free 1 GiB-aligned range
# left. A rendered server also isolates its upper CPUs (all but one of
# two, all but two of four or more): hull hands only isolated CPUs to
# tenants, so without them every create-vm is insufficient_resources.
# cloud-init writes the kernel command line and reboots once.
isolate=""
if [[ -n "${rendered}" && "${cpus}" -ge 2 ]]; then
    first=$((cpus >= 4 ? 2 : 1))
    isolate=" isolcpus=${first}"
    [[ "${first}" -lt $((cpus - 1)) ]] && isolate+="-$((cpus - 1))"
fi
cat >"${dir}/user-data" <<EOF
#cloud-config
hostname: ${name}
users:
  - name: harbor
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "${key}.pub")
packages: [pciutils, python3, busybox-static, cpio, zstd]
write_files:
  - path: /etc/default/grub.d/90-antikythera.cfg
    content: |
      GRUB_CMDLINE_LINUX_DEFAULT="\$GRUB_CMDLINE_LINUX_DEFAULT intel_iommu=on iommu.strict=1 pci=noats hugepagesz=1G hugepages=1${isolate}"
runcmd:
  - [update-grub]
power_state:
  mode: reboot
  condition: true
EOF
printf 'instance-id: %s\nlocal-hostname: %s\n' "${name}" "${name}" >"${dir}/meta-data"
cloud-localds "${dir}/seed.img" "${dir}/user-data" "${dir}/meta-data"

[[ -f "${dir}/disk.qcow2" ]] ||
    "${qemu_img}" create -q -f qcow2 -F qcow2 -b "${L1_IMAGE}" "${dir}/disk.qcow2" "${overlay_size}"

# --- Board processes ------------------------------------------------------
board_socket_timeout_s=10
for ((i = 0; i < slots; i++)); do
    sock="${dir}/slot${i}.sock"
    "${testdev}" --socket "${sock}" --slot "${i}" >"${dir}/slot${i}.log" 2>&1 &
    echo $! >"${dir}/slot${i}.pid"
    for ((t = 0; t < board_socket_timeout_s * 10; t++)); do
        [[ -S "${sock}" ]] && break
        sleep 0.1
    done
    [[ -S "${sock}" ]] || die "board process for slot ${i} did not create ${sock}; see ${dir}/slot${i}.log"
done
log "${slots} board process(es) ready"

# --- L1 QEMU --------------------------------------------------------------
args=(
    -name "${name}"
    -machine "q35,accel=kvm,kernel-irqchip=split,memory-backend=mem"
    -cpu host -smp "${cpus}" -m "${mem}"
    # vfio-user maps guest RAM into the board processes, so it must be shared.
    -object "memory-backend-memfd,id=mem,size=${mem},share=on"
    # The vIOMMU comes before any PCI device it translates for.
    -device "intel-iommu,intremap=on,caching-mode=on,device-iotlb=off"
    -drive "file=${dir}/disk.qcow2,if=virtio,format=qcow2"
    -drive "file=${dir}/seed.img,if=virtio,format=raw"
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${ssh_port}-:22"
    -device "virtio-net-pci,netdev=n0"
    -display none -serial "file:${dir}/console.log"
    -pidfile "${dir}/qemu.pid" -daemonize
)

if [[ -n "${boot_function}" ]]; then
    [[ -f "${boot_function}" ]] || die "boot function ${boot_function} does not exist (has helm filled it?)"
    args+=(-drive "file=${boot_function},if=virtio,format=raw,readonly=on")
fi

if [[ -n "${mailbox}" ]]; then
    [[ -S "${mailbox}" ]] || die "mailbox socket ${mailbox} does not exist (is ak-helm serving it?)"
    # Its own root port, so the function has an IOMMU group of its own.
    # Chassis numbers 2..slots+1 belong to the slots.
    args+=(-device "pcie-root-port,id=mbx,chassis=$((slots + 2)),slot=0"
           -device "{\"driver\":\"vfio-user-pci\",\"id\":\"mailbox\",\"bus\":\"mbx\",\"socket\":{\"type\":\"unix\",\"path\":\"${mailbox}\"}}")
fi

if [[ "${topology}" == "switch" ]]; then
    args+=(-device "pcie-root-port,id=rp0,chassis=1,slot=0"
           -device "x3130-upstream,id=sw0,bus=rp0")
fi
for ((i = 0; i < slots; i++)); do
    if [[ "${topology}" == "switch" ]]; then
        args+=(-device "xio3130-downstream,id=slot${i},bus=sw0,chassis=$((i + 2)),slot=0")
    else
        args+=(-device "pcie-root-port,id=slot${i},chassis=$((i + 2)),slot=0")
    fi
    args+=(-device "{\"driver\":\"vfio-user-pci\",\"id\":\"ep${i}\",\"bus\":\"slot${i}\",\"socket\":{\"type\":\"unix\",\"path\":\"${dir}/slot${i}.sock\"}}")
done

if [[ -n "${rendered}" ]]; then
    # helm reported its slots link-ready before releasing the host, but wait
    # briefly for every function socket anyway: a missing one is a render
    # or board-process bug, and QEMU's own error for it is unhelpful.
    mapfile -d '' -t devices <"${dir}/qemu.args"
    while read -r sock; do
        for ((t = 0; t < board_socket_timeout_s * 10; t++)); do
            [[ -S "${sock}" ]] && break
            sleep 0.1
        done
        [[ -S "${sock}" ]] || die "function socket ${sock} does not exist (is its board process running?)"
    done < <(grep -oE '"path":"[^"]+"' "${dir}/qemu.args" | cut -d'"' -f4)
    args+=("${devices[@]}")
    # QMP for harbor/board.py, which hot-plugs a slot's functions again
    # after helm power-cycles it (fault injection, task 10).
    rm -f "${dir}/qmp.sock"
    args+=(-qmp "unix:${dir}/qmp.sock,server=on,wait=off")
    # Foreground: helm is this process's parent and holds the host by
    # signalling it, so QEMU must be this process, not a daemon.
    for ((i = 0; i < ${#args[@]}; i++)); do
        [[ "${args[i]}" == "-daemonize" ]] && unset 'args[i]'
    done
    args=("${args[@]}")
    printf '%q ' "${qemu}" "${args[@]}" >"${dir}/qemu.cmdline"
    echo "${ssh_port}" >"${dir}/ssh-port"
    log "${name} starting in the foreground ($(placement_value placement) placement); console: ${dir}/console.log"
    exec "${qemu}" "${args[@]}"
fi

printf '%q ' "${qemu}" "${args[@]}" >"${dir}/qemu.cmdline"
"${qemu}" "${args[@]}"
echo "${ssh_port}" >"${dir}/ssh-port"
log "${name} started (topology=${topology}, slots=${slots}); console: ${dir}/console.log"
