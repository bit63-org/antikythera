#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds what harbor's bluefield2 mode boots (bluefield2-control-card task
# 10), from a build tree and a Linux source tree:
#
#   OUT/db.key, db.crt    a throwaway Secure Boot key: the mode enrolls the
#                         certificate as PK, KEK and db, so nothing else boots
#   OUT/kernel-card/      harbor/kernel/build.sh --variant card --build
#   OUT/kernel-installer/ the card-installer variant
#   OUT/image/            card/build-image.sh, signed with OUT/db.key
#   OUT/installer/        card/build-installer.sh; the installer writes
#                         /dev/vda, which is the card VM's eMMC
#
# then prints the `harbor/bluefield2.sh prepare` arguments that use them.
#
# Usage: harbor/bf2/build.sh --arch x86_64|arm64 --bin-dir DIR --linux-src DIR
#            --out DIR [--sysroot DIR] [--pack PATH] [-j N]
#   --bin-dir  the build tree's src/ for --arch (ak-helm, ak-card-init,
#              ak-card-install, ak-card-pack)
#   --sysroot  --arch's libraries and mkfs.fat (default /)
#   --pack     a native ak-card-pack when --bin-dir is a cross build

set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../lib.sh"

arch="" bin_dir="" linux="" out="" sysroot="/" pack="" jobs="$(nproc)"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) arch="$2"; shift 2 ;;
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --linux-src) linux="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        --pack) pack="$2"; shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
case "${arch}" in
    x86_64) image="arch/x86/boot/bzImage" ;;
    arm64) image="arch/arm64/boot/Image" ;;
    *) die "--arch x86_64|arm64" ;;
esac
[[ -d "${bin_dir}" && -d "${linux}" && -n "${out}" ]] || die "--bin-dir, --linux-src and --out are required"
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"

if [[ ! -f "${out}/db.key" ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=harbor bluefield2 db" \
        -keyout "${out}/db.key" -out "${out}/db.crt" 2>/dev/null
fi
for variant in card card-installer; do
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --variant "${variant}" --arch "${arch}" \
        --out "${out}/kernel-${variant#card-}" --build -j "${jobs}"
done
# The card's helm starts on the harbor profile until ak-helm has the
# bluefield2 profile (dpu-profiles tasks 3-5).
printf 'profile harbor\n' >"${out}/helm.conf"
pack_args=()
[[ -n "${pack}" ]] && pack_args=(--pack "${pack}")
"${REPO_DIR}/card/build-image.sh" --arch "${arch}" --bin-dir "${bin_dir}" --sysroot "${sysroot}" \
    --out "${out}/image" --kernel "${out}/kernel-card/${image}" --helm-conf "${out}/helm.conf" \
    --key "${out}/db.key" --cert "${out}/db.crt" "${pack_args[@]+"${pack_args[@]}"}"
"${REPO_DIR}/card/build-installer.sh" --arch "${arch}" --bin-dir "${bin_dir}" --sysroot "${sysroot}" \
    --image-dir "${out}/image" --kernel "${out}/kernel-installer/${image}" --out "${out}/installer" \
    --key "${out}/db.key" --cert "${out}/db.crt" -- --disk /dev/vda
log "built; prepare with:"
printf '  harbor/bluefield2.sh prepare --arch %s --image-dir %s --installer %s --cert %s\n' \
    "${arch}" "${out}/image" "${out}/installer/installer.efi" "${out}/db.crt"
