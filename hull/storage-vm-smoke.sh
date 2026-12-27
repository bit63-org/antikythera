#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Boots a storage VM image (hull/build-storage-vm.sh) as its kernel under
# QEMU, with an emulated NVMe drive, and checks it reaches oar-blk
# (storage-vm-nvme task 6):
#
#   1. the image's PVH entry boots with the command line hull gives it
#      (src/proto/storage_vm_boot.hpp), and ak-card-init runs from the
#      built-in initramfs and starts ak-storage-vm --boot;
#   2. ak-storage-vm reads its number, slot and functions from the line,
#      finds the drive with no NVMe driver of the kernel's on it, hands it
#      to vfio-pci in no-IOMMU mode, and mounts its hugepages;
#   3. SPDK's own NVMe driver attaches the drive (it shows as bdev
#      nvme0n1 with the drive's size), which is the QEMU NVMe drive case
#      task 8 left for a VM;
#   4. ak-storage-vm dials hull's notify port: with no vsock device here
#      it keeps dialling, which is where a storage VM waits for hull.
#
# hull matches the image against its descriptor at boot. TCG, no KVM
# needed; a minute or two. Cloud Hypervisor, the windows and the relay
# are harbor's storage-vm mode (task 13).
#
# Usage: hull/storage-vm-smoke.sh --image-dir DIR [--timeout SECONDS]
#   --image-dir  hull/build-storage-vm.sh's --out
#   KEEP_CONSOLE=FILE in the environment keeps the console log there.

set -euo pipefail

die() {
    printf 'storage-vm-smoke: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'storage-vm-smoke: %s\n' "$*"; }

image_dir=""
limit=300
while [[ $# -gt 0 ]]; do
    case "$1" in
        --image-dir) image_dir="$2"; shift 2 ;;
        --timeout) limit="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
image="${image_dir}/storage-vm.raw"
[[ -f "${image}" && -f "${image}.akhi.raw" ]] ||
    die "--image-dir needs storage-vm.raw and storage-vm.raw.akhi.raw"
command -v qemu-system-x86_64 >/dev/null || die "qemu-system-x86_64 not found"
readelf -n "${image}" | grep -q "Xen" || die "${image} has no PVH entry note"

run="$(mktemp -d)"
qemu_pid=""
cleanup() {
    if [[ -n "${qemu_pid}" ]]; then
        kill "${qemu_pid}" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
    [[ -n "${KEEP_CONSOLE:-}" ]] && cp "${console}" "${KEEP_CONSOLE}"
    rm -rf "${run}"
}
trap cleanup EXIT
console="${run}/console.log"
: >"${console}"
# 256 MiB: 65536 blocks of 4096 bytes, or 524288 of 512.
truncate -s 256M "${run}/drive.raw"

# What hull would pass for `storage-vm 1 cpus ... memory 2048 slot 4
# functions 2` (hugepages: half of the memory, in 2 MiB pages; SPDK's
# iSCSI and NVMe-oF pools need most of 1 GiB at start-up).
# With the storage network's settings (task 10): the NIC comes up with
# them, and this image, built without controller keys or a storage CA,
# says it takes no network volumes.
cmdline="ak.storage_vm=1 ak.slot=4 ak.functions=2 ak.server_id=7 ak.ip=10.0.2.15/24"
cmdline+=" ak.gw=10.0.2.2 hugepages=512"
accel=(-accel tcg)
[[ -w /dev/kvm ]] && accel=(-accel kvm -accel tcg)
qemu-system-x86_64 -machine q35 "${accel[@]}" -cpu max -m 2048 -smp 3 -display none \
    -no-reboot -monitor none -kernel "${image}" -append "${cmdline}" \
    -drive "file=${run}/drive.raw,if=none,id=drive0,format=raw" \
    -device nvme,serial=akdrive0,drive=drive0 \
    -netdev user,id=net0,restrict=on -device virtio-net-pci,netdev=net0 \
    -serial "file:${console}" &
qemu_pid=$!

# Each line, in order; a panic or ak-storage-vm refusing its line fails at
# once.
expect=(
    "ak-card-init: started storage-vm"
    "ak-storage-vm: drive 0000:00:"
    "ak-storage-vm: storage VM 1, slot 4, 2 function(s), 1 drive(s)"
    "ak-storage-vm: storage network on eth0 10.0.2.15/24"
    "ak-storage-vm: this image has no controller keys or storage CA: no network volumes"
    "ak-storage-vm: bdev nvme0n1: "
    "ak-storage-vm: dialling hull's notify port 2049"
)
deadline=$((SECONDS + limit))
for want in "${expect[@]}"; do
    until grep -qF "${want}" "${console}"; do
        if grep -qE "Kernel panic|ak-card-init: .*(cannot|killed)|ak-storage-vm: (usage|/proc/cmdline|storage network:)" \
            "${console}"; then
            cat "${console}" >&2
            die "the storage VM failed before: ${want}"
        fi
        kill -0 "${qemu_pid}" 2>/dev/null || { cat "${console}" >&2; die "QEMU exited before: ${want}"; }
        ((SECONDS < deadline)) || { cat "${console}" >&2; die "timed out waiting for: ${want}"; }
        sleep 1
    done
    log "ok: ${want}"
done
grep -qE "ak-storage-vm: bdev nvme0n1: (65536 blocks of 4096|524288 blocks of 512) bytes" \
    "${console}" || { cat "${console}" >&2; die "nvme0n1 is not the 256 MiB drive"; }
grep -q "ak-storage-vm: drive .* is nvme0n1" "${console}" || die "the drive was not taken"
grep -E '^ak-(card-init|storage-vm): ' "${console}" || true
log "the storage VM image boots to oar-blk with SPDK on its drive"
