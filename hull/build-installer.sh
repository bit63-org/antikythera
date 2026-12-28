#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds a kvm host's installer (.kiro/specs/helm-kvm-guests/
# Requirement 8.6-8.7, design "Boot"; task 10c): one signed UKI the
# host's UEFI HTTP-boots over the control port's NIC, served by kythira
# metal's boot layer to a host the controller marked for install. Its
# initramfs holds
#
#   /init               ak-host-install (src/card/host_install_main.cpp)
#   /usr/sbin/mkfs.fat  to format the helm disk's ESP (dosfstools)
#   /usr/sbin/mke2fs    to format ak-helm-state, helm's files (e2fsprogs)
#   /payload/           what both boot slots get: hull.efi (hull/
#                       build-image.sh), helm-guest.raw and its signed
#                       descriptor helm-guest.raw.akhi.raw, and with
#                       --storage-vm storage-vm.raw and
#                       storage-vm.raw.akhi.raw, and with each
#                       --service-vm service-vm-<service>.raw and its
#                       descriptor (hull-host-agent task 12e-2)
#
# so the installer needs no network of its own. The kernel is
# harbor/kernel/build.sh --variant host-installer (x86_64).
#
# Usage: hull/build-installer.sh --bin-dir DIR --hull-image-dir DIR
#            --helm-guest IMAGE --helm-guest-descriptor FILE --out DIR
#            [--storage-vm IMAGE --storage-vm-descriptor FILE]
#            [--service-vm khold|s3_storage IMAGE DESCRIPTOR]...
#            [--kernel BZIMAGE] [--sysroot DIR] [--mkfs-fat PATH]
#            [--mke2fs PATH] [--stub EFI_STUB]
#            [--key KEY --cert CERT | --unsigned] [--initramfs-only]
#            [-- INSTALLER_ARG...]
#   --bin-dir         the build tree's src/ (ak-host-install)
#   --hull-image-dir  hull/build-image.sh's --out (hull.efi)
#   INSTALLER_ARG     go on the UKI's command line after "--", to
#                     ak-host-install: --disk DEV is required there, and
#                     --check-device BDF names the functions hull will
#                     need alone in their IOMMU groups
#
# Output in --out: installer.cpio.gz, installer.cmdline and, unless
# --initramfs-only, installer.efi.

set -euo pipefail

die() {
    printf 'host-installer: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'host-installer: %s\n' "$*"; }

hull_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${hull_dir}/.." && pwd)"
# shellcheck source=card/lib.sh
source "${repo}/card/lib.sh"

bin_dir=""
hull_image_dir=""
helm_guest=""
helm_guest_descriptor=""
storage_vm=""
storage_vm_descriptor=""
kernel=""
out=""
mkfs_fat=""
mke2fs=""
stub="/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
key=""
cert=""
unsigned=0
initramfs_only=0
installer_args=()
service_vms=()  # SERVICE IMAGE DESCRIPTOR, repeated
# Read by card/lib.sh's install_bin and copy_libs.
# shellcheck disable=SC2034
sysroot="/" triple=x86_64-linux-gnu arch=x86_64 elf_machine="X86-64"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --hull-image-dir) hull_image_dir="$2"; shift 2 ;;
        --helm-guest) helm_guest="$2"; shift 2 ;;
        --helm-guest-descriptor) helm_guest_descriptor="$2"; shift 2 ;;
        --storage-vm) storage_vm="$2"; shift 2 ;;
        --storage-vm-descriptor) storage_vm_descriptor="$2"; shift 2 ;;
        --service-vm)
            [[ $# -ge 4 ]] || die "--service-vm SERVICE IMAGE DESCRIPTOR"
            case "$2" in khold | s3_storage) ;; *) die "--service-vm: no service $2" ;; esac
            [[ -f "$3" && -f "$4" ]] || die "--service-vm $2: $3 or $4 missing"
            service_vms+=("$2" "$3" "$4")
            shift 4
            ;;
        --kernel) kernel="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        --mkfs-fat) mkfs_fat="$2"; shift 2 ;;
        --mke2fs) mke2fs="$2"; shift 2 ;;
        --stub) stub="$2"; shift 2 ;;
        --key) key="$2"; shift 2 ;;
        --cert) cert="$2"; shift 2 ;;
        --unsigned) unsigned=1; shift ;;
        --initramfs-only) initramfs_only=1; shift ;;
        --) shift; installer_args=("$@"); break ;;
        *) die "unknown argument: $1" ;;
    esac
done

[[ -f "${bin_dir}/ak-host-install" ]] || die "--bin-dir must hold ak-host-install"
[[ -f "${hull_image_dir}/hull.efi" ]] || die "--hull-image-dir must hold hull.efi (hull/build-image.sh)"
[[ -f "${helm_guest}" ]] || die "--helm-guest IMAGE is required"
[[ -f "${helm_guest_descriptor}" ]] || die "--helm-guest-descriptor FILE is required"
if [[ -n "${storage_vm}${storage_vm_descriptor}" ]]; then
    [[ -f "${storage_vm}" && -f "${storage_vm_descriptor}" ]] ||
        die "--storage-vm IMAGE and --storage-vm-descriptor FILE go together"
fi
[[ -n "${out}" ]] || die "--out DIR is required"
mkfs_fat="${mkfs_fat:-${sysroot%/}/usr/sbin/mkfs.fat}"
[[ -f "${mkfs_fat}" ]] || mkfs_fat="${sysroot%/}/sbin/mkfs.fat"
[[ -f "${mkfs_fat}" ]] || die "mkfs.fat not found (dosfstools; --mkfs-fat)"
mke2fs="${mke2fs:-${sysroot%/}/usr/sbin/mke2fs}"
[[ -f "${mke2fs}" ]] || mke2fs="${sysroot%/}/sbin/mke2fs"
[[ -f "${mke2fs}" ]] || die "mke2fs not found (e2fsprogs; --mke2fs)"
command -v cpio >/dev/null || die "cpio not found"

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
root="${out}/initramfs"
rm -rf "${root}"
mkdir -p "${root}"/{proc,sys,dev,run,payload}
install_bin "${bin_dir}/ak-host-install" /init
install_bin "${mkfs_fat}" /usr/sbin/mkfs.fat
install_bin "${mke2fs}" /usr/sbin/mke2fs
cp "${hull_image_dir}/hull.efi" "${root}/payload/hull.efi"
cp "${helm_guest}" "${root}/payload/helm-guest.raw"
cp "${helm_guest_descriptor}" "${root}/payload/helm-guest.raw.akhi.raw"
if [[ -n "${storage_vm}" ]]; then
    cp "${storage_vm}" "${root}/payload/storage-vm.raw"
    cp "${storage_vm_descriptor}" "${root}/payload/storage-vm.raw.akhi.raw"
fi
for ((i = 0; i < ${#service_vms[@]}; i += 3)); do
    cp "${service_vms[i + 1]}" "${root}/payload/service-vm-${service_vms[i]}.raw"
    cp "${service_vms[i + 2]}" "${root}/payload/service-vm-${service_vms[i]}.raw.akhi.raw"
done
initramfs="${out}/installer.cpio.gz"
(cd "${root}" && find . -print0 | LC_ALL=C sort -z |
    cpio --null -o -H newc --quiet --reproducible) | gzip -n -6 >"${initramfs}"
log "initramfs ${initramfs} ($(stat -c %s "${initramfs}") bytes)"
cmdline="console=ttyS0,115200 panic=10 rdinit=/init"
if [[ ${#installer_args[@]} -gt 0 ]]; then
    cmdline+=" -- ${installer_args[*]}"
fi
printf '%s\n' "${cmdline}" >"${out}/installer.cmdline"
[[ "${initramfs_only}" -eq 1 ]] && exit 0

[[ -f "${kernel}" ]] || die "--kernel BZIMAGE is required (harbor/kernel/build.sh --variant host-installer)"
[[ " ${installer_args[*]} " == *" --disk "* ]] ||
    die "the UKI's command line is fixed: give ak-host-install's --disk DEV after --"
command -v ukify >/dev/null || die "ukify not found"
[[ -f "${stub}" ]] || die "EFI stub not found: ${stub}"
sign_args=()
if [[ "${unsigned}" -eq 0 ]]; then
    [[ -f "${key}" && -f "${cert}" ]] || die "--key and --cert are required (or --unsigned)"
    sign_args=(--signtool=sbsign --secureboot-private-key="${key}" --secureboot-certificate="${cert}")
fi
ukify build --linux="${kernel}" --initrd="${initramfs}" --stub="${stub}" --efi-arch=x64 \
    --cmdline="${cmdline}" "${sign_args[@]}" --output="${out}/installer.efi" >/dev/null
log "installer ${out}/installer.efi"
