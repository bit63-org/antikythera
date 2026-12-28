#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Boots a helm guest image (hull/build-helm-guest.sh) as its kernel under
# QEMU and checks it reaches helm (helm-kvm-guests task 12):
#
#   1. the image's PVH entry boots with no command line, as hull's does,
#      and ak-card-init runs from the built-in initramfs;
#   2. ak-card-init waits for the helm disk, as a standby does until hull
#      promotes it (hotplug-wait); the test then hot-plugs a blank GPT
#      disk with an ak-helm-state partition through an ACPI hot-plug
#      root port, as Cloud Hypervisor adds the helm disk, and init sees
#      it arrive;
#   3. ak-card-init starts helm in its cgroup;
#   4. ak-helm accepts its kvm helm.conf and serves its mailbox on the
#      vsock port, dialling hull: with no vsock device here it says so
#      and keeps dialling.
#
# hull matches the image against its descriptor at boot
# (hull/install-smoke.sh covers that path). TCG, no KVM needed; about a
# minute. Cloud Hypervisor and the
# real vsock are harbor's kvm mode (task 12, on nested KVM).
#
# Usage: hull/helm-guest-smoke.sh --image-dir DIR [--timeout SECONDS]
#   --image-dir  hull/build-helm-guest.sh's --out

set -euo pipefail

die() {
    printf 'helm-guest-smoke: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'helm-guest-smoke: %s\n' "$*"; }

image_dir=""
limit=180
while [[ $# -gt 0 ]]; do
    case "$1" in
        --image-dir) image_dir="$2"; shift 2 ;;
        --timeout) limit="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
image="${image_dir}/helm-guest.raw"
[[ -f "${image}" && -f "${image}.akhi.raw" ]] ||
    die "--image-dir needs helm-guest.raw and helm-guest.raw.akhi.raw"
command -v qemu-system-x86_64 >/dev/null || die "qemu-system-x86_64 not found"
command -v sgdisk >/dev/null || die "sgdisk not found (gdisk)"
readelf -n "${image}" | grep -q "Xen" || die "${image} has no PVH entry note"

run="$(mktemp -d)"
qemu_pid=""
cleanup() {
    if [[ -n "${qemu_pid}" ]]; then
        kill "${qemu_pid}" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
    rm -rf "${run}"
}
trap cleanup EXIT
console="${run}/console.log"
: >"${console}"

# The helm disk, plugged in once init waits for it: a GPT with the
# partition hotplug-wait names (unformatted: init only has to see it).
disk="${run}/helm-disk.img"
truncate -s 64M "${disk}"
sgdisk -n 1:2048:+32M -c 1:ak-helm-state "${disk}" >/dev/null

monitor="${run}/monitor.sock"
accel=(-accel tcg)
[[ -w /dev/kvm ]] && accel=(-accel kvm -accel tcg)
qemu-system-x86_64 -machine q35 "${accel[@]}" -cpu max -m 1024 -smp 2 -display none \
    -no-reboot -monitor "unix:${monitor},server=on,wait=off" -kernel "${image}" \
    -serial "file:${console}" -device pcie-root-port,id=rp1,chassis=1,bus=pcie.0,addr=0x5 \
    -drive "if=none,id=helmdisk,format=raw,file=${disk}" &
qemu_pid=$!

# An HMP command on QEMU's monitor.
monitor_cmd() {
    python3 -I - "${monitor}" "$1" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
time.sleep(1)
s.close()
PY
}

# Each line, in order; a panic or helm refusing its configuration fails
# at once. After the first, the disk goes in.
expect=(
    "ak-card-init: waiting for hot-plugged devices: partition ak-helm-state"
    "ak-card-init: hot-plugged devices arrived after "
    "ak-card-init: running as a combined card"
    "ak-card-init: started helm"
    "ak-helm: mailbox: vsock port "
)
deadline=$((SECONDS + limit))
for want in "${expect[@]}"; do
    if [[ "${want}" == "ak-card-init: hot-plugged devices arrived after " ]]; then
        monitor_cmd "device_add virtio-blk-pci,drive=helmdisk,bus=rp1,id=helm-disk"
        log "hot-plugged the helm disk"
    fi
    until grep -qF "${want}" "${console}"; do
        if grep -qE "Kernel panic|ak-card-init: .*(cannot|exited)|ak-helm: .*(usage|line [0-9]+)" \
            "${console}"; then
            cat "${console}" >&2
            die "the guest failed before: ${want}"
        fi
        kill -0 "${qemu_pid}" 2>/dev/null || { cat "${console}" >&2; die "QEMU exited before: ${want}"; }
        ((SECONDS < deadline)) || { cat "${console}" >&2; die "timed out waiting for: ${want}"; }
        sleep 1
    done
    log "ok: ${want}"
done
grep -E '^ak-(card-init|helm): ' "${console}" || true
log "the helm guest image boots to helm"
