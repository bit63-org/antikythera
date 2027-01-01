# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Shared helpers for harbor scripts (.kiro/specs/harbor-virt-on-virt/).
# Sourced, never executed.

# shellcheck shell=bash
# Variables here are consumed by the scripts that source this file.
# shellcheck disable=SC2034

HARBOR_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${HARBOR_DIR}/.." && pwd)"
PREFIX="${HARBOR_PREFIX:-${HARBOR_DIR}/.prefix}"
RUN_DIR="${HARBOR_RUN_DIR:-${HARBOR_DIR}/.run}"
AK_BUILD_DIR="${AK_BUILD_DIR:-${REPO_DIR}/build}"

# Minimum QEMU with the vfio-user client, and the version deps.sh pins.
QEMU_MIN_MAJOR=10
QEMU_MIN_MINOR=1
QEMU_PIN_VERSION="10.2.4"
QEMU_PIN_SHA256="821b545b92f165e57dddccac5077d76d4d436a226595b8813ad59306bbfd0746"

# L1 guest image: Ubuntu 24.04 server cloud image, verified against the
# release's SHA256SUMS at download time.
L1_IMAGE_URL_BASE="https://cloud-images.ubuntu.com/releases/noble/release"
L1_IMAGE_NAME="ubuntu-24.04-server-cloudimg-amd64.img"
L1_IMAGE="${PREFIX}/images/${L1_IMAGE_NAME}"

# Cloud Hypervisor for L1 (phase 2 on): the upstream static release
# binaries, checked against the SHA-256 digests GitHub publishes for the
# release assets.
CH_PIN_VERSION="v54.0"
CH_URL_BASE="https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_PIN_VERSION}"
CH_BIN_SHA256="4f4f98a3d661a40f3e5272627cc895a1b2e525f2f6bedf5f895f9cd21ba5c65b"  # cloud-hypervisor-static
CH_REMOTE_SHA256="acd5be240d5c73373effbe818908fc03e313ec8486237904bff11d93b71b1c83"  # ch-remote-static
CH_DIR="${PREFIX}/cloud-hypervisor-${CH_PIN_VERSION}"

# Cloud Hypervisor with the storage VM's patches (.kiro/specs/storage-vm-nvme/
# task 2, hull/cloud-hypervisor/): built from the release's vendored source
# archive, which needs no network to build, with the toolchain and target
# of the upstream static release and the ivshmem and fw_cfg features on
# (fw_cfg: a tenant's iSCSI boot settings, storage-vm-nvme task 17d).
CH_SRC_URL="${CH_URL_BASE}/cloud-hypervisor-${CH_PIN_VERSION}.tar.xz"
CH_SRC_SHA256="72681ec9c85fe7a456f21eb9e716c690ff1e16a154e396fb8d0cc42e89b3db7f"
CH_RUST_TOOLCHAIN="1.89.0"
CH_TARGET="x86_64-unknown-linux-musl"
CH_AK_DIR="${PREFIX}/cloud-hypervisor-${CH_PIN_VERSION}-ak"
# What that build gives, byte for byte, on Ubuntu 24.04 (musl-tools 1.2.4).
# A patch change moves both: build.sh prints the new values to put here.
CH_AK_BIN_SHA256="ba36f3a824d39878d1baed532ad934c36209acff11d7add4237be94c859decef"  # cloud-hypervisor
CH_AK_REMOTE_SHA256="6bfad9f8a40d4aae55952d0c67e59f38416a8bcb9acfba55a50d7a21692206d4"  # ch-remote

# The firmware Cloud Hypervisor boots tenants with (hull/guest-firmware/,
# .kiro/specs/storage-vm-nvme/ task 17d): EDK2's CloudHvX64 at this tag,
# checked against its commit, with the carried patches.
EDK2_URL="https://github.com/tianocore/edk2.git"
EDK2_TAG="edk2-stable202611"
EDK2_COMMIT="556dcfb466e9f05affeaff881d738807f8156d3c"
# What that build gives, byte for byte, on Ubuntu 24.04 (gcc 13, nasm
# 2.16). A patch change moves it: build.sh prints the new value.
FW_SHA256="48d081a5f2f3a7175bfca437d2bddd30dd5ccb07fc22848ecdd59a8395163a56"  # guest-firmware
FW_DIR="${PREFIX}/guest-firmware-${EDK2_TAG}"

# vfio-user test device identity (src/oar/testdev/main.cpp).
TESTDEV_VENDOR="1de5"
TESTDEV_DEVICE="a001"

log() { printf 'harbor: %s\n' "$*" >&2; }
warn() { printf 'harbor: warning: %s\n' "$*" >&2; }

# Print a script's header comment as its --help text: the comment block
# after the shebang, minus the copyright and SPDX lines. Matched on
# content, not a line range, so editing the header cannot shift it.
usage_from_header() {
    awk 'NR == 1 && /^#!/ {next}
         /^# (Copyright|SPDX-License-Identifier)/ {next}
         /^#/ {sub(/^# ?/, ""); print; next}
         {exit}' "$1" | sed '/./,$!d'
}
die() {
    printf 'harbor: error: %s\n' "$*" >&2
    exit 1
}

# Prefer the pinned build in $PREFIX; fall back to the system QEMU.
qemu_bin() {
    if [[ -x "${PREFIX}/bin/qemu-system-x86_64" ]]; then
        printf '%s\n' "${PREFIX}/bin/qemu-system-x86_64"
    else
        command -v qemu-system-x86_64 || true
    fi
}

qemu_img_bin() {
    if [[ -x "${PREFIX}/bin/qemu-img" ]]; then
        printf '%s\n' "${PREFIX}/bin/qemu-img"
    else
        command -v qemu-img || true
    fi
}

testdev_bin() { printf '%s\n' "${AK_BUILD_DIR}/src/ak-testdev"; }
guest_testdev_bin() { printf '%s\n' "${AK_BUILD_DIR}/src/ak-guest-testdev"; }
