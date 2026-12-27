#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds the storage VM image (.kiro/specs/storage-vm-nvme/ Requirements
# 1.2 and 1.3, design "The storage VM image"; task 6): the file a kvm
# host's helm disk slot carries beside hull.efi and the helm guest image,
# which hull verifies against its descriptor and boots as each storage
# VM's kernel under Cloud Hypervisor. It is one ELF, the storage-vm
# kernel's vmlinux (PVH entry), with this initramfs built in:
#
#   /init                     ak-card-init (src/card/init_main.cpp)
#   /etc/ak-card/init.conf    hull/storage-vm-init.conf
#   /usr/bin/ak-storage-vm    with the shared libraries it needs (SPDK
#                             and DPDK are linked in statically)
#   /etc/ak-storage-vm/openssl.cnf   hull/storage-vm-openssl.cnf
#
# Nothing in it is per host: hull passes the storage VM's number, slot
# and functions on the kernel command line (src/proto/storage_vm_boot.hpp),
# so one signed image serves every server of a release.
#
# Output in --out:
#   storage-vm.raw            the image
#   storage-vm.raw.akhi.raw   its unsigned descriptor (ak-image-pack
#                             --host --kind storage-vm); signing is the
#                             release's, with the helm image keys
#   initramfs.cpio            what is built in (reproducible, mkcpio.py)
#
# Usage: hull/build-storage-vm.sh --bin-dir DIR --linux SRC --out DIR
#            [--image-version N] [--signing-key-id N] [--sysroot DIR] [-j N]
#   --bin-dir   the build tree's src/ (ak-card-init, ak-storage-vm,
#               ak-image-pack), configured with SPDK (AK_HAS_SPDK)
#   --linux     a Linux source tree for harbor/kernel/build.sh
#
# The kernel build takes several minutes; the image is the kernel, so
# every change to the initramfs rebuilds it.

set -euo pipefail

die() {
    printf 'storage-vm: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'storage-vm: %s\n' "$*"; }

hull_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${hull_dir}/.." && pwd)"
# shellcheck source=card/lib.sh
source "${repo}/card/lib.sh"

bin_dir=""
linux=""
out=""
image_version=1
signing_key_id=1
jobs="$(nproc)"
# Read by card/lib.sh's install_bin and copy_libs.
# shellcheck disable=SC2034
sysroot="/" triple=x86_64-linux-gnu arch=x86_64 elf_machine="X86-64"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --linux) linux="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --image-version) image_version="$2"; shift 2 ;;
        --signing-key-id) signing_key_id="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done

for b in ak-card-init ak-storage-vm ak-image-pack; do
    [[ -f "${bin_dir}/${b}" ]] || die "--bin-dir must hold ${b} (ak-storage-vm needs SPDK)"
done
[[ -n "${linux}" ]] || die "--linux SRC is required"
[[ -n "${out}" ]] || die "--out DIR is required"

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
root="${out}/rootfs"
rm -rf "${root}"
# /var/run and /var/tmp: DPDK's runtime directory and SPDK's CPU locks, on
# the initramfs's own writable root.
mkdir -p "${root}"/{proc,sys,dev,run,tmp,etc/ak-card,etc/ak-storage-vm,var/run,var/tmp,usr/bin}

# --- 1. the root ------------------------------------------------------------
install_bin "${bin_dir}/ak-card-init" /init
install_bin "${bin_dir}/ak-storage-vm" /usr/bin/ak-storage-vm
cp "${hull_dir}/storage-vm-init.conf" "${root}/etc/ak-card/init.conf"
cp "${hull_dir}/storage-vm-openssl.cnf" "${root}/etc/ak-storage-vm/openssl.cnf"
for forbidden in bin/sh bin/bash usr/bin/sh usr/bin/bash bin/busybox usr/bin/busybox \
    usr/sbin/sshd; do
    [[ ! -e "${root}/${forbidden}" ]] || die "/${forbidden} is in the root"
done

# --- 2. the initramfs, built into the kernel --------------------------------
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
cpio="${out}/initramfs.cpio"
python3 -I "${hull_dir}/mkcpio.py" --root "${root}" --out "${cpio}" \
    --node dev/console:0600:c:5:1 --node dev/null:0666:c:1:3
log "initramfs ${cpio}: $(stat -c %s "${cpio}") bytes"
"${repo}/harbor/kernel/build.sh" --src "${linux}" --out "${out}/kernel" --variant storage-vm \
    --initramfs "${cpio}" --build -j "${jobs}"
cp "${out}/kernel/vmlinux" "${out}/storage-vm.raw"
log "image ${out}/storage-vm.raw: $(stat -c %s "${out}/storage-vm.raw") bytes"

# --- 3. the descriptor ------------------------------------------------------
rm -rf "${out}/packed"
mkdir -p "${out}/packed"
"${bin_dir}/ak-image-pack" --host --out "${out}/packed" --image-version "${image_version}" \
    --signing-key-id "${signing_key_id}" --kind storage-vm "${out}/storage-vm.raw" >/dev/null
descriptors=("${out}"/packed/*/descriptor.unsigned)
[[ ${#descriptors[@]} -eq 1 && -f "${descriptors[0]}" ]] || die "ak-image-pack wrote no descriptor"
cp "${descriptors[0]}" "${out}/storage-vm.raw.akhi.raw"
log "descriptor ${out}/storage-vm.raw.akhi.raw"
