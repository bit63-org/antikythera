#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Assembles the release images that hold other images
# (release/build-images.sh, "assemble" in its manifest):
#
#   hull-storage  hull plus the storage VM image and its signed descriptor
#                 (hull/build-image.sh --storage-vm)
#   installer-<model>  a kvm host's installer, one per kvm model (its
#                 command line names the model's helm disk): hull.efi,
#                 the helm guest and storage VM images with their
#                 descriptors, and any service VM images given
#                 (hull/build-installer.sh)
#   card          the AKCI container of the card's two UKIs and its root
#                 (ak-card-pack)
#
# build-images.sh runs this over the unsigned parts, so both build pools
# make and compare the same bytes. The sign stage runs it again with
# --signed, after Secure Boot signing hull.efi and the card's UKIs and
# signing the helm guest's and storage VM's descriptors, and then signs
# (and packs) what it makes. It must run in the same release builder as
# the build: the images copy the builder's shared libraries (and the
# installer its mkfs.fat and mke2fs).
#
# Usage: release/assemble.sh --build DIR --out DIR [--signed DIR]
#            [--service-vm khold|s3_storage IMAGE DESCRIPTOR]...
#   --build   build-images.sh's --out (its parts/ and images)
#   --signed  the signed parts, by the names build-images.sh gives them:
#             hull.efi, helm-guest.raw.akhi.raw, storage-vm.raw.akhi.raw,
#             uki-a.efi, uki-b.efi; any one missing is taken unsigned
#             from --build
#   --service-vm  a service VM image and its signed descriptor for the
#             installer's payload (kythira's build), repeatable
#
# Writes OUT/<name>/ for each image the build asked for
# (parts/want-<name>; installer-<model> for each parts/installer-args/
# <model>.args), with pcr11 beside each UKI.

set -euo pipefail

die() {
    printf 'release-assemble: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'release-assemble: %s\n' "$*"; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/.." && pwd)"
build=""
out=""
signed=""
service_vms=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --build) build="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --signed) signed="$2"; shift 2 ;;
        --service-vm)
            [[ $# -ge 4 ]] || die "--service-vm SERVICE IMAGE DESCRIPTOR"
            service_vms+=(--service-vm "$2" "$3" "$4")
            shift 4
            ;;
        -h | --help)
            awk '/^# Assembles the release images/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -f "${build}/build-manifest.json" || -d "${build}/parts" ]] || die "--build DIR (build-images.sh's --out) is required"
[[ -n "${out}" ]] || die "--out DIR is required"
[[ -z "${signed}" || -d "${signed}" ]] || die "--signed ${signed}: not a directory"
build="$(cd "${build}" && pwd)"
parts="${build}/parts"
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
# The build's SOURCE_DATE_EPOCH, and its kernel build stamps: the same
# parts must give the same bytes here as in the build.
epoch="$(cat "${parts}/epoch" 2>/dev/null || true)"
[[ "${epoch}" =~ ^[0-9]+$ ]] || die "${parts}/epoch: no SOURCE_DATE_EPOCH"
export SOURCE_DATE_EPOCH="${epoch}"

# part NAME UNSIGNED: the signed copy when --signed has it, else the build's.
part() {
    if [[ -n "${signed}" && -f "${signed}/$1" ]]; then
        printf '%s\n' "${signed}/$1"
    else
        [[ -f "$2" ]] || die "no $1: neither in --signed nor at $2"
        printf '%s\n' "$2"
    fi
}

if [[ -f "${parts}/want-hull-storage" ]]; then
    log "hull-storage"
    rm -rf "${out}/hull-storage"
    "${repo}/hull/build-image.sh" --bin-dir "${parts}/bin" --kernel "${parts}/hull.bzImage" \
        --guest-firmware "${parts}/guest-firmware" --cloud-hypervisor "${parts}/cloud-hypervisor" \
        --storage-vm "${build}/storage-vm/storage-vm.raw" \
        --storage-vm-descriptor "$(part storage-vm.raw.akhi.raw "${build}/storage-vm/storage-vm.raw.akhi.raw")" \
        --unsigned --out "${out}/hull-storage" 2> >(grep -v -- '--unsigned: Secure Boot will refuse' >&2)
fi

if [[ -f "${parts}/want-installer" ]]; then
    # One installer per kvm model: ak-host-install's arguments on its
    # command line name the model's helm disk. build-images.sh checked
    # each model's models/<name>/installer.args and kept them in
    # parts/installer-args/<name>.args, so the sign stage assembles from
    # the arguments the build used, not from its own checkout's.
    shopt -s nullglob
    model_args=("${parts}"/installer-args/*.args)
    shopt -u nullglob
    [[ ${#model_args[@]} -gt 0 ]] || die "${parts}/installer-args: no model's arguments (build-images.sh writes them)"
    sv=()
    if [[ -f "${build}/storage-vm/storage-vm.raw" ]]; then
        sv=(--storage-vm "${build}/storage-vm/storage-vm.raw" --storage-vm-descriptor
            "$(part storage-vm.raw.akhi.raw "${build}/storage-vm/storage-vm.raw.akhi.raw")")
    fi
    hull_efi="$(part hull.efi "${build}/hull/hull.efi")"
    helm_desc="$(part helm-guest.raw.akhi.raw "${build}/helm-guest/helm-guest.raw.akhi.raw")"
    for args_file in "${model_args[@]}"; do
        model="$(basename "${args_file}" .args)"
        dest="${out}/installer-${model}"
        log "installer-${model}: $(paste -sd ' ' "${args_file}")"
        rm -rf "${dest}" "${dest}-hull"
        # build-installer.sh takes hull.efi from a directory.
        mkdir -p "${dest}-hull"
        cp "${hull_efi}" "${dest}-hull/hull.efi"
        mapfile -t installer_args <"${args_file}"
        "${repo}/hull/build-installer.sh" --bin-dir "${parts}/bin" --hull-image-dir "${dest}-hull" \
            --helm-guest "${build}/helm-guest/helm-guest.raw" --helm-guest-descriptor "${helm_desc}" \
            "${sv[@]+"${sv[@]}"}" "${service_vms[@]+"${service_vms[@]}"}" \
            --kernel "${parts}/installer.bzImage" --unsigned --out "${dest}" --initramfs-only \
            -- "${installer_args[@]}"
        rm -rf "${dest}-hull"
        # build-installer.sh's cpio keeps each staged file's mtime, the time
        # it was copied, so two runs differ. Until it clamps them itself
        # (a change under hull/, which starts harbor runs), the staged root
        # is clamped to SOURCE_DATE_EPOCH here and the archive and UKI made
        # again the way it makes them.
        find "${dest}/initramfs" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
        (cd "${dest}/initramfs" && find . -print0 | LC_ALL=C sort -z |
            cpio --null -o -H newc --quiet --reproducible) | gzip -n -6 >"${dest}/installer.cpio.gz"
        ukify build --linux="${parts}/installer.bzImage" --initrd="${dest}/installer.cpio.gz" \
            --stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub --efi-arch=x64 \
            --cmdline="$(cat "${dest}/installer.cmdline")" --output="${dest}/installer.efi" >/dev/null
        python3 -I "${repo}/hull/pcr11.py" "${dest}/installer.efi" >"${dest}/pcr11"
    done
fi

if [[ -f "${parts}/want-card" ]]; then
    log "card"
    rm -rf "${out}/card"
    mkdir -p "${out}/card"
    hash_offset="$(sed -n 's/^hash_offset=\([0-9]*\)$/\1/p' "${build}/card/root.verity")"
    root_hash="$(sed -n 's/^root_hash=\([0-9a-f]*\)$/\1/p' "${build}/card/root.verity")"
    [[ -n "${hash_offset:-}" && -n "${root_hash:-}" ]] || die "${build}/card/root.verity has no hash_offset or root_hash"
    "${parts}/bin/ak-card-pack" --uki-a "$(part uki-a.efi "${build}/card/uki-a.efi")" \
        --uki-b "$(part uki-b.efi "${build}/card/uki-b.efi")" --root "${build}/card/root.img" \
        --hash-offset "${hash_offset}" --root-hash "${root_hash}" --out "${out}/card/card.img"
fi
log "done: ${out}"
