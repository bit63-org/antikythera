#!/usr/bin/env bash
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Boots a guest from an iSCSI volume the way a tenant does
# (.kiro/specs/storage-vm-nvme/ task 17d, docs/guest-firmware.md): the
# storage VM's own iSCSI target (ak-iscsi-boot-target) serves a disk whose
# EFI system partition holds the UEFI shell and a startup script that
# prints a marker, and the patched firmware logs in with mutual CHAP from
# the fw_cfg file hull writes, finds the disk and boots it.
#
#   hull/guest-firmware/check.sh --fw DIR --target BIN --work DIR
#                                [--ch DIR]
#
# --fw      build.sh --ovmf's output (guest-firmware, guest-firmware-debug,
#           ovmf.fd, shell.efi)
# --target  the ak-iscsi-boot-target binary (an AK_VFIO_USER build with SPDK)
# --work    scratch directory; logs stay there
# --ch      boot CLOUDHV.fd under Cloud Hypervisor from DIR (hull's
#           patched build: fw_cfg on) through a tap with dnsmasq for
#           DHCP, as hull boots tenants. Needs /dev/kvm and root (sudo).
#           If that boot fails, guest-firmware-debug boots the same way
#           and its log (iSCSI, fw_cfg and boot lines) is printed.
#           Without it, QEMU (TCG) boots ovmf.fd on its user network: the
#           same IScsiDxe and settings reader, no KVM or root needed.
#
# Needs python3, sgdisk, mkfs.vfat and mtools, and qemu-system-x86_64 or
# (with --ch) ip and dnsmasq.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../../harbor/lib.sh"

fw="" target="" work="" ch=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --fw) fw="$2"; shift 2 ;;
        --target) target="$2"; shift 2 ;;
        --work) work="$2"; shift 2 ;;
        --ch) ch="$2"; shift 2 ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument '$1' (hull/guest-firmware/check.sh --help)" ;;
    esac
done
[[ -n "${fw}" && -n "${target}" && -n "${work}" ]] || die "--fw, --target and --work are required"
[[ -x "${target}" ]] || die "${target} is not executable"
for f in guest-firmware ovmf.fd shell.efi; do
    [[ -f "${fw}/${f}" ]] || die "${fw}/${f} missing (build.sh --ovmf)"
done

mkdir -p "${work}"
work="$(cd "${work}" && pwd)"
marker="AK-ISCSI-BOOT-OK"
# A VM and a volume as helm names them, and secrets as helm draws them.
vm_id=42
volume_id=51
secret="Abcdefgh12345678"
peer_secret="Zyxwvuts98765432"

# --- the boot disk: GPT, one EFI system partition ---------------------------
disk="${work}/disk.img"
esp="${work}/esp.img"
rm -f "${disk}" "${esp}"
truncate -s 64M "${disk}"
sgdisk -o -n 1:2048:124927 -t 1:ef00 "${disk}" >/dev/null
truncate -s $(((124927 - 2048 + 1) * 512)) "${esp}"
mkfs.vfat "${esp}" >/dev/null
mmd -i "${esp}" ::/EFI ::/EFI/BOOT
mcopy -i "${esp}" "${fw}/shell.efi" ::/EFI/BOOT/BOOTX64.EFI
printf 'echo %s\r\nreset -s\r\n' "${marker}" >"${work}/startup.nsh"
mcopy -i "${esp}" "${work}/startup.nsh" ::/startup.nsh
dd if="${esp}" of="${disk}" bs=512 seek=2048 conv=notrunc status=none
rm -f "${esp}"

serial="${work}/serial.log"
rm -f "${serial}"
pids=()
# shellcheck disable=SC2317  # the EXIT trap runs it
cleanup() {
    for p in "${pids[@]}"; do
        kill "${p}" 2>/dev/null || sudo kill "${p}" 2>/dev/null || true
    done
    if [[ -n "${ch}" ]]; then
        sudo ip link del ak-fwtap 2>/dev/null || true
    fi
}
trap cleanup EXIT

start_target() {  # IPV4 [LISTEN]
    "${target}" "${disk}" "$1" "${vm_id}" "${volume_id}" "${secret}" "${peer_secret}" \
        "${work}/iscsi-boot" "${2:-$1}" >"${work}/target.log" 2>&1 &
    pids+=("$!")
    for _ in $(seq 1 100); do
        grep -q "serving" "${work}/target.log" && return 0
        kill -0 "${pids[-1]}" 2>/dev/null || break
        sleep 0.2
    done
    cat "${work}/target.log" >&2
    die "the iSCSI target did not start"
}

if [[ -z "${ch}" ]]; then
    log "QEMU (TCG) with ovmf.fd"
    start_target 10.0.2.2 127.0.0.1
    # The target listens on loopback; QEMU's user network forwards the
    # guest's 10.0.2.2 there. An RNG: EDK2's network stack needs one.
    timeout 420 qemu-system-x86_64 -machine q35 -m 1024 -accel tcg -cpu max \
        -bios "${fw}/ovmf.fd" -display none -no-reboot \
        -serial "file:${serial}" -debugcon "file:${work}/debug.log" \
        -global isa-debugcon.iobase=0x402 \
        -netdev user,id=n0 -device virtio-net-pci,netdev=n0,romfile= \
        -device virtio-rng-pci \
        -fw_cfg "name=opt/org.bit63.antikythera/iscsi-boot,file=${work}/iscsi-boot" \
        -fw_cfg name=opt/org.tianocore/ISCSISupport,string=yes \
        -fw_cfg name=opt/org.tianocore/IPv4PXESupport,string=no >"${work}/vmm.log" 2>&1 ||
        true
else
    log "Cloud Hypervisor with guest-firmware"
    [[ -x "${ch}/cloud-hypervisor" ]] || die "${ch}/cloud-hypervisor missing"
    sudo ip tuntap add dev ak-fwtap mode tap user "$(id -u)"
    sudo ip addr add 192.168.249.1/24 dev ak-fwtap
    sudo ip link set ak-fwtap up
    # shellcheck disable=SC2024  # the log is the runner's, not root's
    sudo dnsmasq --no-daemon --conf-file=/dev/null --interface=ak-fwtap --bind-interfaces \
        --port=0 --dhcp-range=192.168.249.10,192.168.249.20,1h \
        --dhcp-leasefile="${work}/leases" >"${work}/dnsmasq.log" 2>&1 &
    pids+=("$!")
    start_target 192.168.249.1
    # As hull's VmExtras::iscsi_boot_file: an item read from the file at
    # boot, nothing else through fw_cfg; and hull's virtio-rng.
    ch_boot() {  # ch_boot FIRMWARE SERIAL LOG: a guest that never boots
        # waits in the boot manager, so the limit ends it.
        timeout 180 "${ch}/cloud-hypervisor" --firmware "$1" \
            --cpus boot=1 --memory size=1024M --rng src=/dev/urandom \
            --net "tap=ak-fwtap,mac=52:54:00:12:34:56" \
            --fw-cfg-config "e820=off,kernel=off,cmdline=off,initramfs=off,acpi_table=off,items=[name=opt/org.bit63.antikythera/iscsi-boot,file=${work}/iscsi-boot]" \
            --serial "file=$2" --console off >"$3" 2>&1 || true
    }
    ch_boot "${fw}/guest-firmware" "${serial}" "${work}/vmm.log"
    if ! grep -aq "^${marker}" "${serial}" 2>/dev/null && [[ -f "${fw}/guest-firmware-debug" ]]; then
        log "no boot; again with guest-firmware-debug for its log"
        ch_boot "${fw}/guest-firmware-debug" "${work}/debug-serial.log" "${work}/debug-vmm.log"
        printf '==== debug-serial.log (iSCSI, fw_cfg, network and boot lines)\n' >&2
        grep -aiE "iscsi|fwcfg|fw_cfg|fw cfg|dhcp|ip4|tcp|udp|arp|mnp|snp|virtio|boot|platform|error|assert|fail" \
            "${work}/debug-serial.log" | tr -cd '\11\12\15\40-\176' | tail -n 250 >&2 || true
    fi
fi

if grep -aq "^${marker}" "${serial}" 2>/dev/null; then
    log "booted from iSCSI: ${marker}"
    exit 0
fi
for f in vmm.log target.log serial.log debug.log dnsmasq.log; do
    [[ -f "${work}/${f}" ]] || continue
    printf '==== %s\n' "${f}" >&2
    tail -n 60 "${work}/${f}" | tr -cd '\11\12\15\40-\176' >&2
done
die "the guest did not boot from its iSCSI volume"
