#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Resolves (and optionally builds) the hull kernel from `allnoconfig` plus
# the committed fragments (.kiro/specs/hull-host-agent/ Requirement 2.1),
# then checks the resolved .config with check-config.py.
#
# Usage: harbor/kernel/build.sh --src LINUX_TREE [--out DIR]
#            [--variant hull|hull-packet|hull-xdp|l1-debug|card|card-installer|host-installer|helm-guest|storage-vm]
#            [--arch x86_64|arm64] [--initramfs CPIO] [--fragment FILE]... [--build]
#            [-j N]
#   --src      a Linux source tree (kernel.org tarball or Ubuntu's
#              linux-source package); it is not modified, output goes to
#              --out via O=
#   --out      build directory (default harbor/.run/kernel/<variant>)
#   --variant  hull (strict, default) or hull-packet (hull plus IPv4 code
#              and the mlx5 Ethernet driver, for the AF_PACKET mailbox on
#              a card without virtio-net emulation; dpu-profiles task 3)
#              or hull-xdp (hull-packet plus AF_XDP and the BPF syscall,
#              for oar-net's XdpUplink on a kvm host whose NIC needs its
#              kernel driver; helm-kvm-guests task 8)
#              or l1-debug (hull plus IP, virtio
#              disks and ext4, for booting harbor's L1 disk) or card (the
#              BlueField card image's kernel, card.config plus
#              card-<arch>.config: arm64 for the card, x86_64 for
#              harbor's native card VM; bluefield2-control-card task 5)
#              or card-installer (the card kernel with an initramfs, for
#              the factory installer; task 7) or host-installer (x86_64
#              only: card-installer plus NVMe and AHCI, for a kvm host's
#              installer; helm-kvm-guests task 10c) or helm-guest
#              (x86_64 only: card-installer plus the PVH entry, vsock and
#              the CRB TPM, for a kvm host's helm guest; task 12)
#              or storage-vm (x86_64 only: a fragment of its own, for
#              the storage VM image; storage-vm-nvme task 6)
#   --initramfs  build this cpio into the kernel (CONFIG_INITRAMFS_SOURCE):
#              the helm guest and storage VM images are one file each,
#              the vmlinux
#   --fragment one more fragment after the variant's, checked like them
#              (harbor's arm64 card VM: card-vm-arm64.config)
#   --build    also build the kernel image (bzImage on x86_64, Image on
#              arm64)
#
# Building for an arch other than the host's uses $CROSS_COMPILE, or
# aarch64-linux-gnu- for arm64 when that compiler is installed. Without
# one the config still resolves, with the host compiler's answers to
# Kconfig's compiler checks.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

kernel_dir="${HARBOR_DIR}/kernel"
src=""
out=""
variant="hull"
arch="x86_64"
build=0
initramfs=""
jobs="$(nproc)"
extra_fragments=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --src) src="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --variant) variant="$2"; shift 2 ;;
        --arch) arch="$2"; shift 2 ;;
        --build) build=1; shift ;;
        --initramfs) initramfs="$2"; shift 2 ;;
        --fragment) extra_fragments+=("$2"); shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[[ -n "${src}" ]] || die "--src LINUX_TREE is required"
[[ -f "${src}/Makefile" && -d "${src}/scripts/kconfig" ]] || die "not a Linux source tree: ${src}"
case "${variant}" in
    hull | hull-packet | hull-xdp | l1-debug)
        [[ -f "${kernel_dir}/${arch}.config" ]] || die "no fragment for arch ${arch}"
        fragments=("${kernel_dir}/hull.config" "${kernel_dir}/${arch}.config")
        [[ "${variant}" == l1-debug ]] && fragments+=("${kernel_dir}/l1-debug.config")
        [[ "${variant}" == hull-packet || "${variant}" == hull-xdp ]] &&
            fragments+=("${kernel_dir}/hull-packet.config")
        [[ "${variant}" == hull-xdp ]] && fragments+=("${kernel_dir}/hull-xdp.config")
        ;;
    card | card-installer | host-installer | helm-guest)
        [[ -f "${kernel_dir}/card-${arch}.config" ]] || die "no card fragment for arch ${arch}"
        [[ "${variant}" == card || "${variant}" == card-installer || "${arch}" == x86_64 ]] ||
            die "${variant} is x86_64 only"
        fragments=("${kernel_dir}/card.config" "${kernel_dir}/card-${arch}.config")
        [[ "${variant}" != card ]] && fragments+=("${kernel_dir}/card-installer.config")
        [[ "${variant}" == host-installer ]] && fragments+=("${kernel_dir}/host-installer.config")
        [[ "${variant}" == helm-guest ]] && fragments+=("${kernel_dir}/helm-guest.config")
        ;;
    storage-vm)
        [[ "${arch}" == x86_64 ]] || die "storage-vm is x86_64 only"
        fragments=("${kernel_dir}/storage-vm.config")
        ;;
    *) die "unknown variant: ${variant}" ;;
esac

cross=()
if [[ -n "${CROSS_COMPILE:-}" ]]; then
    cross=(CROSS_COMPILE="${CROSS_COMPILE}")
elif [[ "${arch}" == arm64 && "$(uname -m)" != aarch64 ]]; then
    if command -v aarch64-linux-gnu-gcc >/dev/null; then
        cross=(CROSS_COMPILE=aarch64-linux-gnu-)
    elif [[ "${build}" -eq 1 ]]; then
        die "building arm64 needs aarch64-linux-gnu-gcc or CROSS_COMPILE"
    fi
fi

out="${out:-${RUN_DIR}/kernel/${variant}}"
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"

for fragment in "${extra_fragments[@]+"${extra_fragments[@]}"}"; do
    [[ -f "${fragment}" ]] || die "--fragment: no such file: ${fragment}"
    fragments+=("${fragment}")
done

# The built-in initramfs is a fragment of its own, written into --out: its
# path is the caller's, so check-config.py compares it like any other.
if [[ -n "${initramfs}" ]]; then
    [[ -f "${initramfs}" ]] || die "--initramfs: no such file: ${initramfs}"
    initramfs="$(cd "$(dirname "${initramfs}")" && pwd)/$(basename "${initramfs}")"
    printf 'CONFIG_INITRAMFS_SOURCE="%s"\n' "${initramfs}" >"${out}/initramfs.config"
    fragments+=("${out}/initramfs.config")
fi

# KCONFIG_ALLCONFIG pins every option the fragments name while allnoconfig
# turns everything else off; later fragments override earlier ones.
cat "${fragments[@]}" >"${out}/fragments.config"
log "resolving ${variant} config for ${arch} in ${out}"
make -s -C "${src}" O="${out}" ARCH="${arch}" "${cross[@]}" \
    KCONFIG_ALLCONFIG="${out}/fragments.config" allnoconfig

python3 "${kernel_dir}/check-config.py" --config "${out}/.config" \
    --variant "${variant}" --arch "${arch}" "${fragments[@]}"

if [[ "${build}" -eq 1 ]]; then
    log "building ${variant} kernel (-j${jobs})"
    make -s -C "${src}" O="${out}" ARCH="${arch}" "${cross[@]}" -j"${jobs}"
    log "kernel image: ${out}/$(make -s -C "${src}" O="${out}" ARCH="${arch}" "${cross[@]}" image_name)"
fi
