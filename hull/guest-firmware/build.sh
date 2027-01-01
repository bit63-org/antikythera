#!/usr/bin/env bash
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds the firmware Cloud Hypervisor boots tenants with: EDK2's
# CloudHvX64 with hull/guest-firmware/patches/ (.kiro/specs/storage-vm-nvme/
# task 17d, docs/guest-firmware.md).
#
#   hull/guest-firmware/build.sh [--out DIR] [--ovmf] [--keep]
#
# Clones EDK2 at the pinned commit (EDK2_COMMIT in harbor/lib.sh) with its
# submodules, applies the patches in order, and builds CloudHvX64 RELEASE
# with GCC. The firmware goes to --out (default harbor/.prefix/
# guest-firmware-<tag>) as `guest-firmware`, with SHA256SUMS beside it.
# The patches let IScsiDxe boot a VM from an iSCSI volume with the
# settings hull hands it through fw_cfg (src/proto/iscsi_boot.hpp); the
# rest is upstream EDK2, which boots virtio-blk, NVMe and iSCSI disks.
# The build is reproducible (the tree's path and the time leave no trace),
# and the script fails unless the firmware matches FW_SHA256 in
# harbor/lib.sh.
#
# --ovmf   also build OvmfPkgX64 (DEBUG, iSCSI on) as `ovmf.fd` and the
#          UEFI shell as `shell.efi`: QEMU's stand-in for check.sh, whose
#          IScsiDxe is the same code; and CloudHvX64 DEBUG, its log on
#          the serial port, as `guest-firmware-debug`, which check.sh
#          boots under Cloud Hypervisor when the release build fails
# --keep   leave the EDK2 tree in place and print where it is
#
# Needs git, gcc, make, nasm, iasl (acpica-tools), uuid-dev and python3.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../../harbor/lib.sh"

out="${FW_DIR}"
ovmf=0
keep=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) out="$2"; shift 2 ;;
        --ovmf) ovmf=1; shift ;;
        --keep) keep=1; shift ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument '$1' (hull/guest-firmware/build.sh --help)" ;;
    esac
done

for tool in git gcc make nasm iasl python3 sha256sum; do
    command -v "${tool}" >/dev/null || die "${tool} not found"
done

work="$(mktemp -d)"
if [[ "${keep}" -eq 0 ]]; then
    trap 'rm -rf "${work}"' EXIT
fi
src="${work}/edk2"
log "cloning EDK2 ${EDK2_TAG} (${EDK2_COMMIT})"
git -c advice.detachedHead=false clone -q --depth 1 --branch "${EDK2_TAG}" "${EDK2_URL}" "${src}"
[[ "$(git -C "${src}" rev-parse HEAD)" == "${EDK2_COMMIT}" ]] ||
    die "EDK2 ${EDK2_TAG} is not ${EDK2_COMMIT}: the tag moved"
git -C "${src}" submodule update -q --init --depth 1 --recommend-shallow

# git apply keeps the CRLF line ends most EDK2 sources use.
for p in "${here}"/patches/*.patch; do
    log "applying $(basename "${p}")"
    git -C "${src}" apply --whitespace=nowarn "${p}"
done

patches=("${here}"/patches/*.patch)
log "building EDK2 ${EDK2_TAG} CloudHvX64 with ${#patches[@]} patches"
jobs="$(nproc)"
(
    cd "${src}"
    export PYTHON_COMMAND=python3
    export SOURCE_DATE_EPOCH=0
    set +u
    # shellcheck disable=SC1091
    source ./edksetup.sh >/dev/null
    set -u
    make -s -C BaseTools -j "${jobs}" >"${work}/basetools.log" 2>&1 ||
        { tail -40 "${work}/basetools.log" >&2; exit 1; }
    # IScsiDxe starts by default: CloudHvX64 leaves NETWORK_ISCSI_DEFAULT_
    # ENABLE undefined, which NetworkComponents.dsc.inc reads as FALSE, so
    # IScsiDxe would wait for an opt/org.tianocore/ISCSISupport item hull
    # never sends. That per-module override was also why the digest
    # wasn't stable: BaseTools sized its PCD from the override ("no", 3
    # bytes) or the default ("yes", 4), whichever module's autogen won.
    build -q -a X64 -t GCC -b RELEASE -n "${jobs}" -p OvmfPkg/CloudHv/CloudHvX64.dsc \
        -D NETWORK_ISCSI_DEFAULT_ENABLE=TRUE \
        >"${work}/cloudhv.log" 2>&1 || { tail -40 "${work}/cloudhv.log" >&2; exit 1; }
    if [[ "${ovmf}" -eq 1 ]]; then
        build -q -a X64 -t GCC -b DEBUG -n "${jobs}" -p OvmfPkg/CloudHv/CloudHvX64.dsc \
            -D NETWORK_ISCSI_DEFAULT_ENABLE=TRUE -D DEBUG_ON_SERIAL_PORT=TRUE \
            >"${work}/cloudhv-debug.log" 2>&1 || { tail -40 "${work}/cloudhv-debug.log" >&2; exit 1; }
        build -q -a X64 -t GCC -b DEBUG -n "${jobs}" -p OvmfPkg/OvmfPkgX64.dsc \
            -D NETWORK_ISCSI_ENABLE=TRUE >"${work}/ovmf.log" 2>&1 ||
            { tail -40 "${work}/ovmf.log" >&2; exit 1; }
    fi
)

mkdir -p "${out}"
install -m 0644 "${src}/Build/CloudHvX64/RELEASE_GCC/FV/CLOUDHV.fd" "${out}/guest-firmware"
if [[ "${ovmf}" -eq 1 ]]; then
    install -m 0644 "${src}/Build/CloudHvX64/DEBUG_GCC/FV/CLOUDHV.fd" "${out}/guest-firmware-debug"
    install -m 0644 "${src}/Build/OvmfX64/DEBUG_GCC/FV/OVMF.fd" "${out}/ovmf.fd"
    install -m 0644 "${src}/Build/OvmfX64/DEBUG_GCC/X64/Shell.efi" "${out}/shell.efi"
fi
(cd "${out}" && sha256sum guest-firmware >SHA256SUMS)
cat "${out}/SHA256SUMS" >&2
if [[ "${keep}" -eq 1 ]]; then
    log "EDK2 tree kept in ${src}"
fi
got="$(sha256sum "${out}/guest-firmware" | cut -d' ' -f1)"
if [[ "${got}" != "${FW_SHA256}" ]]; then
    die "the firmware does not match FW_SHA256 in harbor/lib.sh; if the patches changed, set
FW_SHA256=\"${got}\""
fi
