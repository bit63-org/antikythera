#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds a kvm host's helm guest image (.kiro/specs/helm-kvm-guests/
# Requirement 2, design "The helm guests"; task 12): the file each helm
# disk slot carries beside hull.efi, which hull verifies against its
# descriptor and boots as every helm guest's kernel under Cloud
# Hypervisor. It is one ELF, the helm-guest kernel's vmlinux (PVH entry),
# with this initramfs built in:
#
#   /init                     ak-card-init (src/card/init_main.cpp)
#   /etc/ak-card/init.conf    hull/helm-guest-init.conf + --init-extra
#   /usr/bin/ak-helm          with the shared libraries it needs
#   /etc/ak/                  --etc DIR: helm.conf (profile kvm,
#                             mailbox-vsock, vsock slots) and the files it
#                             names
#
# One image serves every model: a model's own vsock slots (its boards'
# and service VMs' sidebands) belong in models/<name>/helm.conf, the model
# profile's helm section, which hull hands each guest as an initrd at
# /etc/ak/helm.conf.d/model.conf and helm merges after this helm.conf
# (host-model-profiles task 6). Slots baked here still work, for an
# image that boots without a profile (AK_BAKED_HOST_CONFIG).
#
# Output in --out:
#   helm-guest.raw            the image
#   helm-guest.raw.akhi.raw   its unsigned descriptor (ak-image-pack
#                             --host --kind helm-guest); signing is the
#                             release's, with the helm image keys
#   initramfs.cpio            what is built in (reproducible, mkcpio.py)
#
# Usage: hull/build-helm-guest.sh --bin-dir DIR --etc DIR --linux SRC --out DIR
#            [--init-extra FILE] [--extra-bin FILE]... [--image-version N]
#            [--signing-key-id N] [--sysroot DIR] [-j N]
#   --bin-dir   the build tree's src/ (ak-card-init, ak-helm, ak-image-pack)
#   --linux     a Linux source tree for harbor/kernel/build.sh
#   --extra-bin another program in /usr/bin, with its libraries: harbor's
#               fault agent (src/harbor/card_agent.hpp), which only a test
#               image carries and an --init-extra service line starts
#
# The kernel build takes several minutes; the image is the kernel, so
# every change to the initramfs rebuilds it.

set -euo pipefail

die() {
    printf 'helm-guest: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'helm-guest: %s\n' "$*"; }

hull_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${hull_dir}/.." && pwd)"
# shellcheck source=card/lib.sh
source "${repo}/card/lib.sh"

bin_dir=""
etc=""
linux=""
out=""
init_extra=""
extra_bins=()
image_version=1
signing_key_id=1
jobs="$(nproc)"
# Read by card/lib.sh's install_bin and copy_libs.
# shellcheck disable=SC2034
sysroot="/" triple=x86_64-linux-gnu arch=x86_64 elf_machine="X86-64"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --etc) etc="$2"; shift 2 ;;
        --linux) linux="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --init-extra) init_extra="$2"; shift 2 ;;
        --extra-bin) extra_bins+=("$2"); shift 2 ;;
        --image-version) image_version="$2"; shift 2 ;;
        --signing-key-id) signing_key_id="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done

for b in ak-card-init ak-helm ak-image-pack; do
    [[ -f "${bin_dir}/${b}" ]] || die "--bin-dir must hold ${b}"
done
[[ -f "${etc}/helm.conf" ]] || die "--etc DIR must hold helm.conf"
grep -qx 'profile kvm' "${etc}/helm.conf" || die "${etc}/helm.conf: a helm guest needs 'profile kvm'"
[[ -n "${linux}" ]] || die "--linux SRC is required"
[[ -n "${out}" ]] || die "--out DIR is required"
[[ -z "${init_extra}" || -f "${init_extra}" ]] || die "--init-extra: no such file: ${init_extra}"

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
root="${out}/rootfs"
rm -rf "${root}"
mkdir -p "${root}"/{proc,sys,dev,run,tmp,etc/ak-card,var/lib,usr/bin}

# --- 1. the root ------------------------------------------------------------
install_bin "${bin_dir}/ak-card-init" /init
install_bin "${bin_dir}/ak-helm" /usr/bin/ak-helm
for b in "${extra_bins[@]+"${extra_bins[@]}"}"; do
    [[ -f "${b}" ]] || die "--extra-bin: no such file: ${b}"
    install_bin "${b}" "/usr/bin/$(basename "${b}")"
done
cat "${hull_dir}/helm-guest-init.conf" ${init_extra:+"${init_extra}"} >"${root}/etc/ak-card/init.conf"
cp -r "${etc}" "${root}/etc/ak"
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
"${repo}/harbor/kernel/build.sh" --src "${linux}" --out "${out}/kernel" --variant helm-guest \
    --initramfs "${cpio}" --build -j "${jobs}"
cp "${out}/kernel/vmlinux" "${out}/helm-guest.raw"
log "image ${out}/helm-guest.raw: $(stat -c %s "${out}/helm-guest.raw") bytes"

# --- 3. the descriptor ------------------------------------------------------
rm -rf "${out}/packed"
mkdir -p "${out}/packed"
"${bin_dir}/ak-image-pack" --host --out "${out}/packed" --image-version "${image_version}" \
    --signing-key-id "${signing_key_id}" --kind helm-guest "${out}/helm-guest.raw" >/dev/null
descriptors=("${out}"/packed/*/descriptor.unsigned)
[[ ${#descriptors[@]} -eq 1 && -f "${descriptors[0]}" ]] || die "ak-image-pack wrote no descriptor"
cp "${descriptors[0]}" "${out}/helm-guest.raw.akhi.raw"
log "descriptor ${out}/helm-guest.raw.akhi.raw"
