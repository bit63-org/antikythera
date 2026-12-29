#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds the BlueField card's factory installer (.kiro/specs/bluefield2-
# control-card/ Requirement 5, design "Factory install and recovery";
# task 7): one signed UKI the card UEFI HTTP-boots over its out-of-band
# port, served by kythira metal's boot layer. Its initramfs holds
#
#   /init             ak-card-install (src/card/install_main.cpp)
#   /usr/sbin/mkfs.fat  to format the ESP (dosfstools)
#   /usr/sbin/mke2fs    to format ak-state, helm's files (e2fsprogs)
#   /payload/         the card image's parts from card/build-image.sh:
#                     uki-a.efi, uki-b.efi and root.img, and with
#                     --profile the card model's signed model profile
#                     as model-profile.raw, which the installer writes to
#                     ak-provisioning (host-model-profiles task 8)
#
# so the installer needs no network of its own. NVIDIA's mlxconfig and
# mlxprivhost, which set DPU mode and the host restriction, join the
# vendored files in task 13; until then the installer runs without
# --mst-device and the card checks (task 2) apply the restriction on
# first boot.
#
# Usage: card/build-installer.sh --arch arm64|x86_64 --bin-dir DIR
#            --image-dir DIR --kernel IMAGE --out DIR [--sysroot DIR]
#            [--mkfs-fat PATH] [--mke2fs PATH] [--stub EFI_STUB] [--key KEY --cert CERT |
#            --unsigned] [--profile FILE] [--initramfs-only] [-- INSTALLER_ARG...]
#   --image-dir  card/build-image.sh's --out (a full image, not --root-only)
#   --kernel     harbor/kernel/build.sh --variant card-installer --build
#   --profile    a signed model profile whose card section names this card
#              model's ports (ak-model-profile, then ak-image-sign); the
#              card image stays one image, the installer is per model
#   INSTALLER_ARG  go on the UKI's command line after "--", to
#              ak-card-install (e.g. --mst-device /dev/mst/mt41686_pciconf0)

set -euo pipefail

die() {
    printf 'build-installer: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'build-installer: %s\n' "$*"; }

card_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=card/lib.sh
source "${card_dir}/lib.sh"

arch=""
bin_dir=""
image_dir=""
kernel=""
out=""
sysroot="/"
mkfs_fat=""
mke2fs=""
stub=""
key=""
cert=""
unsigned=0
profile=""
initramfs_only=0
installer_args=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) arch="$2"; shift 2 ;;
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --image-dir) image_dir="$2"; shift 2 ;;
        --kernel) kernel="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        --mkfs-fat) mkfs_fat="$2"; shift 2 ;;
        --mke2fs) mke2fs="$2"; shift 2 ;;
        --stub) stub="$2"; shift 2 ;;
        --key) key="$2"; shift 2 ;;
        --cert) cert="$2"; shift 2 ;;
        --unsigned) unsigned=1; shift ;;
        --profile) profile="$2"; shift 2 ;;
        --initramfs-only) initramfs_only=1; shift ;;
        --) shift; installer_args=("$@"); break ;;
        *) die "unknown argument: $1" ;;
    esac
done

case "${arch}" in
    arm64) triple=aarch64-linux-gnu efi_arch=aa64 elf_machine=AArch64 console=ttyAMA0 ;;
    x86_64) triple=x86_64-linux-gnu efi_arch=x64 elf_machine="X86-64" console=ttyS0 ;;
    *) die "--arch arm64 or x86_64 is required" ;;
esac
[[ -f "${bin_dir}/ak-card-install" ]] || die "--bin-dir must hold ak-card-install"
for part in uki-a.efi uki-b.efi root.img; do
    [[ -f "${image_dir}/${part}" ]] || die "--image-dir lacks ${part} (build-image.sh without --root-only)"
done
[[ -n "${out}" ]] || die "--out DIR is required"
[[ -z "${profile}" || -f "${profile}" ]] || die "--profile ${profile}: no such file"
mkfs_fat="${mkfs_fat:-${sysroot%/}/usr/sbin/mkfs.fat}"
[[ -f "${mkfs_fat}" ]] || mkfs_fat="${sysroot%/}/sbin/mkfs.fat"
[[ -f "${mkfs_fat}" ]] || die "mkfs.fat for ${arch} not found (dosfstools; --mkfs-fat)"
mke2fs="${mke2fs:-${sysroot%/}/usr/sbin/mke2fs}"
[[ -f "${mke2fs}" ]] || mke2fs="${sysroot%/}/sbin/mke2fs"
[[ -f "${mke2fs}" ]] || die "mke2fs for ${arch} not found (e2fsprogs; --mke2fs)"
command -v cpio >/dev/null || die "cpio not found"

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
root="${out}/initramfs"
rm -rf "${root}"
mkdir -p "${root}"/{proc,sys,dev,run,payload}
install_bin "${bin_dir}/ak-card-install" /init
install_bin "${mkfs_fat}" /usr/sbin/mkfs.fat
install_bin "${mke2fs}" /usr/sbin/mke2fs
for part in uki-a.efi uki-b.efi root.img; do
    cp "${image_dir}/${part}" "${root}/payload/${part}"
done
if [[ -n "${profile}" ]]; then
    cp "${profile}" "${root}/payload/model-profile.raw"
fi
initramfs="${out}/installer.cpio.gz"
(cd "${root}" && find . -print0 | LC_ALL=C sort -z |
    cpio --null -o -H newc --quiet --reproducible) | gzip -n -6 >"${initramfs}"
log "initramfs ${initramfs} ($(stat -c %s "${initramfs}") bytes)"
cmdline="console=${console} panic=10 rdinit=/init"
if [[ ${#installer_args[@]} -gt 0 ]]; then
    cmdline+=" -- ${installer_args[*]}"
fi
printf '%s\n' "${cmdline}" >"${out}/installer.cmdline"
[[ "${initramfs_only}" -eq 1 ]] && exit 0

[[ -f "${kernel}" ]] || die "--kernel IMAGE is required"
command -v ukify >/dev/null || die "ukify not found"
stub="${stub:-/usr/lib/systemd/boot/efi/linux${efi_arch}.efi.stub}"
[[ -f "${stub}" ]] || die "EFI stub not found: ${stub}"
sign_args=()
if [[ "${unsigned}" -eq 0 ]]; then
    [[ -f "${key}" && -f "${cert}" ]] || die "--key and --cert are required (or --unsigned)"
    sign_args=(--signtool=sbsign --secureboot-private-key="${key}" --secureboot-certificate="${cert}")
fi
ukify build --linux="${kernel}" --initrd="${initramfs}" --stub="${stub}" --efi-arch="${efi_arch}" \
    --cmdline="${cmdline}" "${sign_args[@]}" --output="${out}/installer.efi" >/dev/null
log "installer ${out}/installer.efi"
