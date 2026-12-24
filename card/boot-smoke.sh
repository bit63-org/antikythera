#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Boots an x86_64 card image (card/build-image.sh --arch x86_64) in QEMU
# and checks the chain the UKI's command line sets up (bluefield2-
# control-card task 5; harbor's card VM, task 10, builds on it): dm-init
# opens slot A's root behind dm-verity, the kernel mounts the erofs root,
# ak-card-init sets up the cgroups and starts helm. Then it flips one
# byte of the root and checks dm-verity refuses it.
#
# Direct kernel boot with the UKI's own command line: no firmware, no
# KVM needed (TCG), about a minute each way.
#
# Usage: card/boot-smoke.sh --image-dir DIR --kernel BZIMAGE

set -euo pipefail

die() {
    printf 'boot-smoke: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'boot-smoke: %s\n' "$*"; }

dir=""
kernel=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --image-dir) dir="$2"; shift 2 ;;
        --kernel) kernel="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -f "${dir}/root.img" && -f "${dir}/uki-a.efi" ]] || die "--image-dir needs root.img and uki-a.efi"
[[ -f "${kernel}" ]] || die "--kernel BZIMAGE is required"
for tool in qemu-system-x86_64 sgdisk objcopy; do
    command -v "${tool}" >/dev/null || die "${tool} not found"
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
size="$(stat -c %s "${dir}/root.img")"
disk="${work}/disk.img"
truncate -s $((size + 4 * 1024 * 1024)) "${disk}"
sgdisk -o -n "1:2048:+$((size / 512))" -c 1:ak-root-a "${disk}" >/dev/null
dd if="${dir}/root.img" of="${disk}" bs=512 seek=2048 conv=notrunc status=none
cmdline="$(objcopy -O binary --only-section=.cmdline "${dir}/uki-a.efi" /dev/stdout | tr -d '\0')"

boot() {
    # 8 CPUs: the budgets in card/init.conf name cores 0-7.
    timeout 150 qemu-system-x86_64 -m 3072 -smp 8 -nographic -no-reboot \
        -kernel "${kernel}" -append "${cmdline}" \
        -drive "file=$1,format=raw,if=virtio" >"$2" 2>&1 || true
}

boot "${disk}" "${work}/good.log"
grep -q "VFS: Mounted root (erofs filesystem) readonly" "${work}/good.log" ||
    { cat "${work}/good.log"; die "the verity root did not mount"; }
grep -q "ak-card-init: started helm" "${work}/good.log" ||
    { cat "${work}/good.log"; die "ak-card-init did not start helm"; }
log "slot A booted: verity root mounted, ak-card-init started helm"

printf 'X' | dd of="${disk}" bs=1 seek=$((2048 * 512 + 1124)) conv=notrunc status=none
boot "${disk}" "${work}/bad.log"
grep -q "device-mapper: verity: .* is corrupted" "${work}/bad.log" ||
    { cat "${work}/bad.log"; die "a corrupted root was not refused"; }
log "a corrupted root is refused by dm-verity"
