#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Runs the card's factory installer against a blank disk in QEMU, then
# boots what it wrote (bluefield2-control-card task 7; harbor's card VM,
# task 10, builds on it):
#
#   1. the installer (direct kernel boot of the card-installer kernel and
#      card/build-installer.sh's initramfs) partitions a blank 16 GiB
#      virtio disk, writes both slots and powers off;
#   2. the table has the five partitions, and both roots hold the
#      image's root byte for byte;
#   3. the card kernel with slot B's command line boots the installed
#      disk to helm;
#   4. a reinstall with --keep-store leaves the sealed store's bytes, and
#      one without wipes them.
#
# No UEFI (TCG, no firmware), so the boot entries are not written here;
# card_installer_test covers them.
#
# Usage: card/install-smoke.sh --image-dir DIR --installer-dir DIR
#            --installer-kernel BZIMAGE --kernel BZIMAGE

set -euo pipefail

die() {
    printf 'install-smoke: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'install-smoke: %s\n' "$*"; }

image_dir="" installer_dir="" installer_kernel="" kernel=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --image-dir) image_dir="$2"; shift 2 ;;
        --installer-dir) installer_dir="$2"; shift 2 ;;
        --installer-kernel) installer_kernel="$2"; shift 2 ;;
        --kernel) kernel="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -f "${installer_dir}/installer.cpio.gz" ]] || die "--installer-dir needs installer.cpio.gz"
[[ -f "${image_dir}/root.img" && -f "${image_dir}/uki-b.efi" ]] || die "--image-dir needs a full image"
[[ -f "${installer_kernel}" && -f "${kernel}" ]] || die "--installer-kernel and --kernel are required"
for tool in qemu-system-x86_64 sgdisk objcopy; do
    command -v "${tool}" >/dev/null || die "${tool} not found"
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
disk="${work}/emmc.img"
truncate -s 16G "${disk}"

install() {
    timeout 300 qemu-system-x86_64 -m 2048 -smp 2 -nographic -no-reboot \
        -kernel "${installer_kernel}" -initrd "${installer_dir}/installer.cpio.gz" \
        -append "console=ttyS0 panic=10 rdinit=/init -- --disk /dev/vda $*" \
        -drive "file=${disk},format=raw,if=virtio" >"${work}/install.log" 2>&1 || true
    grep -q "ak-card-install: done; powering down" "${work}/install.log" ||
        { cat "${work}/install.log"; die "the installer did not finish"; }
}

# Byte offset and size of partition $1 (1-based) from sgdisk.
part() {
    sgdisk -i "$1" "${disk}" | awk '
        /First sector:/ {f=$3} /Last sector:/ {l=$3}
        END {print f*512, (l-f+1)*512}'
}

install
log "installer finished"
names="$(sgdisk -p "${disk}" | awk '/^ +[0-9]/ {print $NF}' | tr '\n' ' ')"
[[ "${names}" == "ak-esp ak-root-a ak-root-b ak-store ak-cache " ]] ||
    die "unexpected partitions: ${names}"
size="$(stat -c %s "${image_dir}/root.img")"
for n in 2 3; do
    read -r off _ < <(part "${n}")
    cmp -n "${size}" <(tail -c +"$((off + 1))" "${disk}" | head -c "${size}") "${image_dir}/root.img" ||
        die "partition ${n} does not hold the root"
done
log "table and both roots verified"

cmdline="$(objcopy -O binary --only-section=.cmdline "${image_dir}/uki-b.efi" /dev/stdout | tr -d '\0')"
timeout 150 qemu-system-x86_64 -m 3072 -smp 8 -nographic -no-reboot -kernel "${kernel}" \
    -append "${cmdline}" -drive "file=${disk},format=raw,if=virtio" >"${work}/boot.log" 2>&1 || true
grep -q "ak-card-init: started helm" "${work}/boot.log" ||
    { cat "${work}/boot.log"; die "slot B did not boot to helm"; }
log "slot B boots to helm"

read -r store _ < <(part 4)
printf 'AKSTORE-MARK' | dd of="${disk}" bs=1 seek="${store}" conv=notrunc status=none
install --keep-store
[[ "$(dd if="${disk}" bs=1 skip="${store}" count=12 status=none | tr -d '\0')" == AKSTORE-MARK ]] ||
    die "--keep-store wiped the store"
install
[[ "$(dd if="${disk}" bs=1 skip="${store}" count=12 status=none | tr -d '\0')" != AKSTORE-MARK ]] ||
    die "a reinstall without --keep-store left the store"
log "the store is kept only with --keep-store"
