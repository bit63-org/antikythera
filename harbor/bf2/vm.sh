#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Starts, stops and resets one of the two VMs of harbor's bluefield2 mode
# (.kiro/specs/bluefield2-control-card/ Requirement 9.1, task 10). ak-bmc-
# sim (harbor/bmc_sim.py) runs it as its --card-cmd and --host-cmd, so the
# card's power follows the host's the way a slot-powered BlueField-2's
# does; harbor/bluefield2.sh runs it for the install and for `cmdline`.
#
#   card  QEMU, 8 vCPU and 16 GiB by default, UEFI Secure Boot (OVMF, or
#         AAVMF for arm64), its eMMC as a virtio disk with the real layout,
#         the out-of-band port on br-dc (user networking when there is no
#         br-dc, with ak-bmc-sim at 10.0.2.100:443, a controller at
#         10.0.2.101:7443 and the boot layer (boot_layer.py) at
#         10.0.2.102:80: the ports on L0 that bluefield2.sh wrote to the
#         run directory's bmc.port, controller.port and boot-layer.port;
#         without controller.port, BF2_CONTROLLER_PORT, default 7443),
#         and one NIC per host-side function, each standing in for the
#         function's representor
#   data  the split placement's data card (task 12), once harbor/
#         bluefield2.sh has installed it (RUN_DIR/data-card): the same card
#         image on its own eMMC copy, its variables saying AkPlacement=data,
#         the guest NIC functions (which then leave the card VM) and its
#         end of the direct cable. It is slot-powered like the card: the
#         card's start and stop start and stop it too
#   host  the server's L1: q35 with an emulated IOMMU, OVMF, the host port
#         first in boot order (helm's UEFI HTTP Boot), the mailbox function
#         on a root port of its own so hull can bind it to vfio-pci, and the
#         guest NIC functions. Prepared for hull (prepare --host-cert,
#         --host-tpm): Secure Boot and a TPM 2.0 from swtpm. The mailbox
#         is a virtio-net function with the reserved MAC hull's mailbox
#         table looks for, or with --host-mailbox e1000e an e1000e under
#         a hull-packet kernel's driver (the AF_PACKET fallback)
#
# Each function is a NIC pair over a unix socket in the run directory: the
# card's end listens, the host's end connects and reconnects, so either VM
# can restart alone. A guest NIC hot-plug (harbor/bluefield2.sh nic add)
# is a QMP device_add on a spare root port of the host, connected to one of
# the card's spare NICs, which listen from boot.
#
# The direct cable between the two cards is one more NIC pair, card p1 to
# data p1 (run/dac.sock, the card's end listening), present on the card
# whether or not a data card is installed.
#
# Prepared with --storage-vm (BF2_STORAGE_VM, storage-vm-nvme task 19f),
# the host also has storage VM 1's two functions on its root bus, each
# alone in its IOMMU group: a blank NVMe drive at 00:1a.0 (run/storage-
# drive.img) and the storage network function at 00:1b.0, one more
# host-side function of the card (the card's end
# pf0sv0), which oar-net bridges to the storage VLAN on its uplink p1.
# Both ends of that link connect to harbor/bf2/link_relay.py (run/
# storage-card.sock and run/storage-host.sock), which drops what a side
# doesn't take: joined directly, the host's undrained function stalled
# the card's QEMU.
#
# Usage: harbor/bf2/vm.sh RUN_DIR card|data|host start|stop|restart|cmdline
#   RUN_DIR  written by `harbor/bluefield2.sh prepare` (its bf2.env)
#   start    run QEMU in the background (no-op when it is running)
#   stop     quit QEMU (no-op when it is not running)
#   restart  a system reset through QMP: the VM reboots, its sockets stay
#   cmdline  print the QEMU command line, one argument per line
# The install (bluefield2.sh install) passes BF2_CARD_EXTRA_DISK, a disk
# the card boots once ahead of its eMMC.

set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../lib.sh"

[[ $# -eq 3 ]] || { usage_from_header "${BASH_SOURCE[0]}" >&2; exit 2; }
run="$1" vm="$2" action="$3"
[[ -f "${run}/bf2.env" ]] || die "${run}/bf2.env missing (harbor/bluefield2.sh prepare)"
# shellcheck source=/dev/null
source "${run}/bf2.env"
[[ "${vm}" == card || "${vm}" == data || "${vm}" == host ]] || die "unknown VM: ${vm}"

pidfile="${run}/${vm}.pid"
qmp="${run}/${vm}.qmp"
console="${run}/${vm}-console.log"

# MAC of function $1 (0 host port, 1 mailbox, 2+ guest NICs) on side $2
# (0 card, 1 host): locally administered, stable across runs.
mac() { printf '52:54:bf:%02x:%02x:%02x\n' "$2" "$(($1 / 256))" "$(($1 % 256))"; }

# The function names, in order: host port, mailbox, then the guest NICs
# present at boot.
functions() {
    printf 'hostport\nmailbox\n'
    local i
    for ((i = 0; i < BF2_GUEST_NICS; i++)); do printf 'guest%d\n' "${i}"; done
}

# With a data card installed the guest NICs are its functions, not the
# card's.
split() { [[ -f "${run}/data-card" ]]; }
on_card() { if split; then [[ "$1" != guest* ]]; else true; fi; }

# The direct cable's MAC, the same at both ends (harbor/bf2/build.sh's
# init.conf names it p1 on either card).
dac_mac=52:54:bf:00:fe:00
# The storage VM's network function (--storage-vm): its representor on the
# card (pf0sv0 in build.sh's init.conf) and the host's end. Outside the
# numbered functions, so the spare NICs' MACs stay as they are.
storage_card_mac=52:54:bf:00:fd:00
storage_host_mac=52:54:bf:01:fd:00
storage_vm() { [[ "${BF2_STORAGE_VM:-no}" == yes ]]; }

# QEMU 9.2 renamed the stream netdev's reconnect (seconds) to reconnect-ms.
reconnect_opt() {
    local v major minor
    v="$("${BF2_HOST_QEMU}" --version | sed -n 's/.*version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
    read -r major minor <<<"${v}"
    if ((major > 9 || (major == 9 && minor >= 2))); then
        printf 'reconnect-ms=1000\n'
    else
        printf 'reconnect=1\n'
    fi
}

# Spare PCIe root ports for hot-plug, then one per function present at
# boot. $1 is the bus prefix.
root_ports() {
    local i
    for ((i = 0; i < BF2_ROOT_PORTS; i++)); do
        printf -- '-device\npcie-root-port,id=%s%d,chassis=%d,slot=%d\n' "$1" "${i}" "$((i + 1))" "$((i + 1))"
    done
}

# The accelerator: "-machine ...,accel=X", or, under TCG with
# BF2_TCG_THREAD set (single), a separate -accel, since the two cannot be
# combined. Single-threaded TCG is slower but avoids the MTTCG crashes some
# distribution QEMUs have.
accel_args() {
    if [[ "$1" == tcg && -n "${BF2_TCG_THREAD:-}" ]]; then
        printf '%s\n' -machine "$2" -accel "tcg,thread=${BF2_TCG_THREAD}"
    else
        printf '%s\n' -machine "$2,accel=$1"
    fi
}

card_args() {
    local accel="tcg" i=0 name disk="${run}/emmc.img" vars="${run}/card-vars.fd" qemu_name="ak-card"
    local mem="${BF2_CARD_MEM}"
    if [[ "${vm}" == data ]]; then
        # Less memory than the card: no helm and no oar-blk run there
        # (BF2_DATA_MEM, default 8G or the card's, whichever is less).
        disk="${run}/data-emmc.img" vars="${run}/data-vars.fd" qemu_name="ak-data-card"
        mem="${BF2_DATA_MEM:-8G}"
        [[ "${BF2_CARD_MEM}" =~ ^[1-7]G$ ]] && mem="${BF2_CARD_MEM}"
    fi
    [[ "${BF2_CARD_ACCEL}" == kvm ]] && accel="kvm"
    if [[ "${BF2_ARCH}" == x86_64 ]]; then
        printf '%s\n' "${BF2_CARD_QEMU}"
        accel_args "${accel}" "q35,smm=on"
        printf '%s\n' -global driver=cfi.pflash01,property=secure,value=on
        [[ "${accel}" == kvm ]] && printf '%s\n' -cpu host
    else
        printf '%s\n' "${BF2_CARD_QEMU}"
        accel_args "${accel}" "virt,gic-version=3"
        printf '%s\n' -cpu max
    fi
    printf '%s\n' -name "${qemu_name}" -smp "${BF2_CARD_CPUS}" -m "${mem}" \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=${BF2_FW_CODE}" \
        -drive "if=pflash,format=raw,unit=1,file=${vars}" \
        -display none -serial "file:${console}" -no-user-config -nodefaults \
        -qmp "unix:${qmp},server=on,wait=off" -pidfile "${pidfile}" \
        -device virtio-rng-pci
    # The representors of NICs hot-plugged later: one spare NIC per spare
    # root port, listening from boot. A real card makes its representors in
    # software, so the card needs no PCI hot-plug; only the host does.
    [[ "${vm}" == card ]] && root_ports cp
    for ((i = 0; i < BF2_ROOT_PORTS; i++)); do
        [[ "${vm}" == card ]] || break
        printf '%s\n' -netdev "stream,id=spare${i},server=on,addr.type=unix,addr.path=${run}/spare${i}.sock" \
            -device "virtio-net-pci,netdev=spare${i},id=spare${i},bus=cp${i},disable-legacy=on,mac=$(mac "$((2 + BF2_GUEST_NICS + i))" 0)"
    done
    i=0
    # The eMMC first, so the card's kernel names it /dev/vda whether or not
    # install media follows (the installer is built with --disk /dev/vda).
    printf '%s\n' -drive "file=${disk},format=raw,if=none,id=emmc" \
        -device "virtio-blk-pci,drive=emmc,bootindex=1"
    if [[ -n "${BF2_CARD_EXTRA_DISK:-}" ]]; then
        printf '%s\n' -drive "file=${BF2_CARD_EXTRA_DISK},format=raw,if=none,id=install" \
            -device "virtio-blk-pci,drive=install,bootindex=0"
    fi
    # The out-of-band port: harbor's datacenter bridge when there is one.
    if [[ "${vm}" == data ]]; then
        # The data card has no helm: nothing to forward but its fault
        # agent (data-agent.port).
        local agent=""
        [[ -f "${run}/data-agent.port" ]] &&
            agent=",hostfwd=tcp:127.0.0.1:$(cat "${run}/data-agent.port")-10.0.2.15:7600"
        printf '%s\n' -netdev "user,id=oob${agent}"
    elif [[ -n "${BF2_OOB_BRIDGE}" ]]; then
        printf '%s\n' -netdev "bridge,id=oob,br=${BF2_OOB_BRIDGE}"
    else
        # QEMU's user network: the card is 10.0.2.15 (init.conf), and the
        # BMC and controller addresses in its helm.conf are forwarded to
        # L0, one fwd.py per connection.
        # A port nothing listens on (1) refuses the card's connection.
        local fwd="python3 -I ${here}/fwd.py" bmc_port=1 ctrl_port="${BF2_CONTROLLER_PORT:-7443}"
        local layer_port=1
        [[ -f "${run}/bmc.port" ]] && bmc_port="$(cat "${run}/bmc.port")"
        [[ -f "${run}/controller.port" ]] && ctrl_port="$(cat "${run}/controller.port")"
        [[ -f "${run}/boot-layer.port" ]] && layer_port="$(cat "${run}/boot-layer.port")"
        # And the other way: the card's fault agent (harbor's image only)
        # on L0's agent.port.
        local agent=""
        [[ -f "${run}/agent.port" ]] &&
            agent=",hostfwd=tcp:127.0.0.1:$(cat "${run}/agent.port")-10.0.2.15:7600"
        printf '%s\n' -netdev "user,id=oob,guestfwd=tcp:10.0.2.100:443-cmd:${fwd} ${bmc_port},guestfwd=tcp:10.0.2.101:7443-cmd:${fwd} ${ctrl_port},guestfwd=tcp:10.0.2.102:80-cmd:${fwd} ${layer_port}${agent}"
    fi
    # Second in boot order: with both slots refused, the card's UEFI falls
    # back to HTTP Boot over this port (Requirement 5.4).
    printf '%s\n' -device "virtio-net-pci,netdev=oob,mac=52:54:bf:00:ff:00,bootindex=2"
    # The direct cable: the card's end listens, the data card's reconnects.
    if [[ "${vm}" == card ]]; then
        printf '%s\n' -netdev "stream,id=dac,server=on,addr.type=unix,addr.path=${run}/dac.sock"
    else
        printf '%s\n' -netdev "stream,id=dac,server=off,$(reconnect_opt),addr.type=unix,addr.path=${run}/dac.sock"
    fi
    # With --storage-vm the cable carries the storage VLAN, tagged, to
    # oar-net's AF_XDP socket on p1. A virtio-net NIC whose driver takes
    # VIRTIO_NET_F_CTRL_VLAN (Linux always does) has QEMU drop every tagged
    # frame whose VID the driver never registered, and nothing registers
    # 30 (no VLAN device: oar-net reads the raw port), so harbor run 11's
    # ARP requests never reached the card. ctrl_vlan=off has QEMU pass
    # every VID, as the card's uplink does.
    local dac_opts=""
    storage_vm && dac_opts=",ctrl_vlan=off"
    printf '%s\n' -device "virtio-net-pci,netdev=dac,id=dac,disable-legacy=on,mac=${dac_mac}${dac_opts}"
    # Each function's representor, numbered as on the host (the MACs the
    # card's init.conf names), on whichever card serves it.
    while read -r name; do
        if [[ "${vm}" == card ]] && on_card "${name}" || [[ "${vm}" == data && "${name}" == guest* ]]; then
            # The card's end of the host port too, with --storage-vm: set
            # against the host's end, it shows which side held a frame.
            [[ "${vm}" == card && "${name}" == hostport ]] && storage_vm &&
                printf '%s\n' -object "filter-dump,id=dump-${name},netdev=${name},file=${run}/card-${name}.pcap"
            # With --storage-vm each function's cable is a link_relay.py
            # between the two QEMUs (harbor/bluefield2.sh storage-vm), as
            # the storage link's is: a host function nothing drives yet
            # (the mailbox, until hull boots) otherwise fills the socket and
            # stalls the card's QEMU in its write (harbor run 10).
            local link="stream,id=${name},server=on,addr.type=unix,addr.path=${run}/${name}.sock"
            storage_vm &&
                link="stream,id=${name},server=off,$(reconnect_opt),addr.type=unix,addr.path=${run}/${name}-card.sock"
            printf '%s\n' -device "pcie-root-port,id=cf${i},chassis=$((64 + i)),slot=$((64 + i))" \
                -netdev "${link}" \
                -device "virtio-net-pci,netdev=${name},id=${name},bus=cf${i},disable-legacy=on,mac=$(mac "${i}" 0)"
        fi
        i=$((i + 1))
    done < <(functions)
    if [[ "${vm}" == card ]] && storage_vm; then
        printf '%s\n' -device "pcie-root-port,id=cfsv,chassis=96,slot=96" \
            -netdev "stream,id=storage,server=off,$(reconnect_opt),addr.type=unix,addr.path=${run}/storage-card.sock" \
            -device "virtio-net-pci,netdev=storage,id=storage,bus=cfsv,disable-legacy=on,mac=${storage_card_mac}"
    fi
}

# The host's TPM: swtpm on a socket in the run directory, started with
# the host VM and kept across its resets, as a server's TPM is.
tpm_sock="${run}/host-tpm.sock"
tpm_pidfile="${run}/host-tpm.pid"
tpm_running() { [[ -f "${tpm_pidfile}" ]] && kill -0 "$(cat "${tpm_pidfile}")" 2>/dev/null; }
start_tpm() {
    tpm_running && return 0
    mkdir -p "${run}/host-tpm"
    rm -f "${tpm_sock}"
    swtpm socket --tpm2 --tpmstate "dir=${run}/host-tpm" --ctrl "type=unixio,path=${tpm_sock}" \
        --pid "file=${tpm_pidfile}" --log "file=${run}/host-tpm.log" --daemon
    local _
    for _ in $(seq 1 50); do [[ -S "${tpm_sock}" ]] && return 0; sleep 0.1; done
    die "swtpm did not start (see ${run}/host-tpm.log)"
}
stop_tpm() {
    tpm_running && kill "$(cat "${tpm_pidfile}")" 2>/dev/null
    rm -f "${tpm_pidfile}"
}

host_args() {
    local accel="tcg" i=0 name boot reconnect machine="q35,kernel-irqchip=split" model nic_opts addr mac
    [[ "${BF2_HOST_ACCEL}" == kvm ]] && accel="kvm"
    reconnect="$(reconnect_opt)"
    printf '%s\n' "${BF2_HOST_QEMU}"
    # Secure Boot needs SMM and the variable store behind it.
    [[ "${BF2_HOST_SECURE_BOOT:-no}" == yes ]] && machine="${machine},smm=on"
    accel_args "${accel}" "${machine}"
    [[ "${BF2_HOST_SECURE_BOOT:-no}" == yes ]] &&
        printf '%s\n' -global driver=cfi.pflash01,property=secure,value=on
    # aw-bits=48, as in harbor/kvm.sh: q35 puts 64-bit BARs above 2^39,
    # QEMU's default IOMMU width, and Cloud Hypervisor maps a guest NIC's
    # BARs for peer-to-peer; at 39 bits that map fails with EINVAL.
    printf '%s\n' -name "ak-host" -smp "${BF2_HOST_CPUS}" -m "${BF2_HOST_MEM}" \
        -device "intel-iommu,intremap=on,caching-mode=on,device-iotlb=off,aw-bits=48" \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=${BF2_HOST_FW_CODE}" \
        -drive "if=pflash,format=raw,unit=1,file=${run}/host-vars.fd" \
        -display none -serial "file:${console}" -no-user-config -nodefaults \
        -qmp "unix:${qmp},server=on,wait=off" -pidfile "${pidfile}"
    # hull mounts 1 GiB hugetlbfs pages: under TCG, a CPU that has them.
    if [[ "${accel}" == kvm ]]; then
        printf '%s\n' -cpu host
    else
        printf '%s\n' -cpu max
    fi
    if [[ "${BF2_HOST_TPM:-no}" == yes ]]; then
        printf '%s\n' -chardev "socket,id=chrtpm,path=${tpm_sock}" \
            -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0
    fi
    root_ports hp
    if [[ -n "${BF2_HOST_DISK}" ]]; then
        printf '%s\n' -drive "file=${BF2_HOST_DISK},if=none,id=hostdisk" \
            -device "virtio-blk-pci,drive=hostdisk,bootindex=2"
    fi
    while read -r name; do
        boot=""
        # The host port is first in boot order: helm's UEFI HTTP Boot.
        [[ "${name}" == hostport ]] && boot=",bootindex=1"
        model="virtio-net-pci" nic_opts=",disable-legacy=on,iommu_platform=on,ats=off"
        # The mailbox as a NIC hull's hull-packet kernel drives (its
        # stand-in for the ConnectX port); no option ROM, so the host's
        # firmware never tries to boot from it.
        # Otherwise it is a virtio-net function with the reserved MAC
        # 02:41:4b:4d:42:01, which hull's mailbox table finds it by and
        # hull drives with its own VFIO driver (host-model-profiles task
        # 3): a BlueField-2 with virtio-net emulation.
        mac="$(mac "${i}" 1)"
        if [[ "${name}" == mailbox && "${BF2_HOST_MAILBOX:-virtio}" == e1000e ]]; then
            model="e1000e" nic_opts=",romfile="
        elif [[ "${name}" == mailbox ]]; then
            mac="02:41:4b:4d:42:01" nic_opts+=",romfile="
        fi
        # A root port each: every function is alone in its IOMMU group, and
        # the mailbox can go to vfio-pci without the others. The guest
        # NICs' ports are at fixed addresses, 00:18.0 on (hull.conf's slot
        # 1 names them: harbor/bf2/build.sh; QEMU's switch downstream
        # ports have no ACS, so one switch would make them one group),
        # and QEMU writes what crosses each to run/<name>.pcap.
        addr=""
        if [[ "${name}" == guest* ]]; then
            addr=",addr=0x$(printf '%x' $((0x18 + ${name#guest})))"
            printf '%s\n' -object "filter-dump,id=dump-${name},netdev=${name},file=${run}/${name}.pcap"
        elif [[ "${name}" == hostport ]] && storage_vm; then
            # The firmware's DHCP and HTTP Boot with helm, for a failed
            # boot's log (harbor/bf2/ipv4_pcap.py).
            printf '%s\n' -object "filter-dump,id=dump-${name},netdev=${name},file=${run}/${name}.pcap"
        fi
        printf '%s\n' -device "pcie-root-port,id=hf${i},chassis=$((64 + i)),slot=$((64 + i))${addr}" \
            -netdev "stream,id=${name},server=off,${reconnect},addr.type=unix,addr.path=${run}/${name}$(storage_vm && printf -- -host).sock" \
            -device "${model},netdev=${name},id=${name},bus=hf${i}${nic_opts},mac=${mac}${boot}"
        i=$((i + 1))
    done < <(functions)
    if storage_vm; then
        # Storage VM 1's drive and network function, passed through by
        # VFIO: an emulated NVMe honours the vIOMMU on its own, the
        # virtio-net function needs iommu_platform=on (harbor/kvm.sh's
        # storage VM functions are the same). No option ROM on the NIC:
        # the host's firmware must not try to boot from it.
        printf '%s\n' -drive "file=${run}/storage-drive.img,format=raw,if=none,id=sv1d0" \
            -device "nvme,serial=akbf2svdrive0,drive=sv1d0,bus=pcie.0,addr=0x1a" \
            -object "filter-dump,id=dump-storage,netdev=storage,file=${run}/storage.pcap" \
            -netdev "stream,id=storage,server=off,${reconnect},addr.type=unix,addr.path=${run}/storage-host.sock" \
            -device "virtio-net-pci,netdev=storage,id=storage,bus=pcie.0,addr=0x1b,disable-legacy=on,iommu_platform=on,ats=off,romfile=,mac=${storage_host_mac}"
    fi
}

args() {
    if [[ "${vm}" == host ]]; then host_args; else card_args; fi
}

running() { [[ -f "${pidfile}" ]] && kill -0 "$(cat "${pidfile}")" 2>/dev/null; }

qmp_cmd() { python3 -I "${here}/qmp.py" "${qmp}" "$@" >/dev/null; }

case "${action}" in
    cmdline) args ;;
    start)
        if ! running; then
            [[ "${vm}" == host && "${BF2_HOST_TPM:-no}" == yes ]] && start_tpm
            mapfile -t argv < <(args)
            printf '%q ' "${argv[@]}" >"${run}/${vm}.cmdline"
            "${argv[@]}" -daemonize
            log "${vm} VM started (console ${console})"
        fi
        # Slot-powered: the data card comes up with the card (after it, so
        # the cable's listening end is there), never from install media.
        if [[ "${vm}" == card ]] && split; then
            BF2_CARD_EXTRA_DISK="" "${BASH_SOURCE[0]}" "${run}" data start
        fi
        ;;
    stop)
        # And goes down with it, whether or not it is still installed.
        [[ "${vm}" == card ]] && "${BASH_SOURCE[0]}" "${run}" data stop
        running || exit 0
        qmp_cmd quit || kill "$(cat "${pidfile}")" 2>/dev/null || true
        for _ in $(seq 1 50); do running || break; sleep 0.1; done
        running && kill -9 "$(cat "${pidfile}")" 2>/dev/null
        rm -f "${pidfile}"
        [[ "${vm}" == host ]] && stop_tpm
        log "${vm} VM stopped"
        ;;
    restart)
        running || die "${vm} VM is not running"
        qmp_cmd system_reset
        log "${vm} VM reset"
        ;;
    *) die "unknown action: ${action}" ;;
esac
