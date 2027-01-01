#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds Cloud Hypervisor with the storage VM's patches
# (.kiro/specs/storage-vm-nvme/ task 2, docs/storage-vm-cloud-hypervisor.md).
#
#   hull/cloud-hypervisor/build.sh [--out DIR] [--source TARBALL] [--keep]
#
# Downloads the release's vendored source archive (or takes --source),
# checks its pinned SHA-256, applies hull/cloud-hypervisor/patches/ in
# order, and builds static cloud-hypervisor and ch-remote offline with the
# release's toolchain and musl target and the ivshmem and fw_cfg features
# on (fw_cfg carries a tenant's iSCSI boot settings to its firmware). The two
# binaries go to --out (default harbor/.prefix/cloud-hypervisor-<v>-ak),
# with SHA256SUMS beside them. The build is reproducible: same source,
# patches, toolchain and target give the same bytes in any directory and
# with any Ubuntu 24.04 point release of gcc, and the script fails unless
# they match CH_AK_BIN_SHA256 and CH_AK_REMOTE_SHA256 in harbor/lib.sh.
#
# --keep   leave the build tree in place and print where it is
#
# Needs curl, xz, patch, rustup (it installs the pinned toolchain and the
# musl target), musl-tools and binutils (objcopy).

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../../harbor/lib.sh"

out="${CH_AK_DIR}"
source_tarball=""
keep=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) out="$2"; shift 2 ;;
        --source) source_tarball="$2"; shift 2 ;;
        --keep) keep=1; shift ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument '$1' (hull/cloud-hypervisor/build.sh --help)" ;;
    esac
done

for tool in curl xz patch rustup musl-gcc objcopy sha256sum; do
    command -v "${tool}" >/dev/null || die "${tool} not found"
done

if [[ -z "${source_tarball}" ]]; then
    source_tarball="${PREFIX}/src/cloud-hypervisor-${CH_PIN_VERSION}.tar.xz"
    if [[ ! -f "${source_tarball}" ]] ||
        ! echo "${CH_SRC_SHA256}  ${source_tarball}" | sha256sum -c - >/dev/null 2>&1; then
        mkdir -p "$(dirname "${source_tarball}")"
        log "downloading ${CH_SRC_URL}"
        curl --retry 3 -sSfL -o "${source_tarball}.part" "${CH_SRC_URL}"
        mv "${source_tarball}.part" "${source_tarball}"
    fi
fi
echo "${CH_SRC_SHA256}  ${source_tarball}" | sha256sum -c - >/dev/null ||
    die "${source_tarball} does not match the pinned SHA-256 of Cloud Hypervisor ${CH_PIN_VERSION}'s source"

work="$(mktemp -d)"
if [[ "${keep}" -eq 0 ]]; then
    trap 'rm -rf "${work}"' EXIT
fi
tar -C "${work}" -xJf "${source_tarball}"
src="${work}/cloud-hypervisor-${CH_PIN_VERSION}"
[[ -d "${src}/vendor" ]] || die "${source_tarball} has no vendored crates"

for p in "${here}"/patches/*.patch; do
    log "applying $(basename "${p}")"
    patch -d "${src}" -p1 --batch --forward --quiet <"${p}"
done

rustup toolchain install --profile minimal "${CH_RUST_TOOLCHAIN}" >/dev/null
rustup target add --toolchain "${CH_RUST_TOOLCHAIN}" "${CH_TARGET}" >/dev/null

# Reproducible: no build paths in the binaries, a fixed timestamp, no
# host CPU tuning, and the crates only from the archive's vendor/. The C
# in the vendored crates (zstd) is built by the host's gcc, which records
# its exact package version in .comment; GNU ld's build ID hashes that
# too. Neither is code, and both made a hosted runner's gcc point release
# give different bytes from the same sources, so the build ID is off and
# .comment is removed after the link.
export SOURCE_DATE_EPOCH=0
export CARGO_HOME="${work}/cargo-home"
export CARGO_TARGET_DIR="${work}/target"
export RUSTFLAGS="--remap-path-prefix=${src}=/cloud-hypervisor --remap-path-prefix=${CARGO_HOME}=/cargo -C strip=symbols -C link-arg=-Wl,--build-id=none"
export CC_x86_64_unknown_linux_musl=musl-gcc
patches=("${here}"/patches/*.patch)
log "building Cloud Hypervisor ${CH_PIN_VERSION} with ${#patches[@]} patches"
(cd "${src}" &&
    cargo "+${CH_RUST_TOOLCHAIN}" build --offline --locked --release \
        --target "${CH_TARGET}" --features ivshmem,fw_cfg \
        --bin cloud-hypervisor --bin ch-remote)

mkdir -p "${out}"
for bin in cloud-hypervisor ch-remote; do
    install -m 0755 "${CARGO_TARGET_DIR}/${CH_TARGET}/release/${bin}" "${out}/${bin}"
    objcopy --remove-section=.comment "${out}/${bin}"
done
readelf -l "${out}/cloud-hypervisor" | grep -q "program interpreter" &&
    die "${out}/cloud-hypervisor is not static"
(cd "${out}" && sha256sum cloud-hypervisor ch-remote >SHA256SUMS)
log "built into ${out}:"
cat "${out}/SHA256SUMS" >&2
if [[ "${keep}" -eq 1 ]]; then
    log "build tree kept in ${work}"
fi

# The pins in harbor/lib.sh say what these sources give. A difference is
# either a patch change (update the pins) or a build that is not
# reproducible here (a different musl or C toolchain): both need a look.
got_bin="$(sha256sum "${out}/cloud-hypervisor" | cut -d' ' -f1)"
got_remote="$(sha256sum "${out}/ch-remote" | cut -d' ' -f1)"
if [[ "${got_bin}" != "${CH_AK_BIN_SHA256}" || "${got_remote}" != "${CH_AK_REMOTE_SHA256}" ]]; then
    die "the binaries do not match the pins in harbor/lib.sh; if the patches changed, set
CH_AK_BIN_SHA256=\"${got_bin}\"
CH_AK_REMOTE_SHA256=\"${got_remote}\""
fi
log "both binaries match the pins in harbor/lib.sh"
