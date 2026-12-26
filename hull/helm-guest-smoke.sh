#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Boots a helm guest image (hull/build-helm-guest.sh) as its kernel under
# QEMU and checks it reaches helm (helm-kvm-guests task 12):
#
#   1. the image's PVH entry boots with no command line, as hull's does,
#      and ak-card-init runs from the built-in initramfs;
#   2. ak-card-init starts helm in its cgroup;
#   3. ak-helm accepts its kvm helm.conf and serves its mailbox on the
#      vsock port, dialling hull: with no vsock device here it says so
#      and keeps dialling, which is what a standby guest does too.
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

accel=(-accel tcg)
[[ -w /dev/kvm ]] && accel=(-accel kvm -accel tcg)
qemu-system-x86_64 -machine q35 "${accel[@]}" -cpu max -m 1024 -smp 2 -display none \
    -no-reboot -monitor none -kernel "${image}" -serial "file:${console}" &
qemu_pid=$!

# Each line, in order; a panic or helm refusing its configuration fails
# at once.
expect=(
    "ak-card-init: running as a combined card"
    "ak-card-init: started helm"
    "ak-helm: mailbox: vsock port "
)
deadline=$((SECONDS + limit))
for want in "${expect[@]}"; do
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
