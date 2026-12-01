#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Installs harbor's dependencies (.kiro/specs/harbor-virt-on-virt/
# Requirement 1.2). Everything but the system packages goes into
# harbor/.prefix (or $HARBOR_PREFIX), so the system QEMU is never touched.
# Every step is idempotent: re-running skips what is already in place.
#
# Usage: harbor/deps.sh [system|qemu|image|ch|all]...
#
#   system  apt packages for building QEMU and running harbor (Debian 13
#           or Ubuntu 24.04; uses sudo, installs only what is missing)
#   qemu    QEMU 10.2.4 (x86_64-softmmu with the vfio-user client), built
#           from the upstream tarball after checking its pinned SHA-256.
#           Skipped when the prefix, or the system, already has 10.2.4
#           with vfio-user-pci.
#   image   the Ubuntu 24.04 cloud image, verified against SHA256SUMS
#   ch      Cloud Hypervisor v54.0 static binaries, pinned SHA-256
#           (phase 2 on)
#   all     all four, in that order (the default)
#
# Environment: HARBOR_PREFIX (install prefix), HARBOR_JOBS (parallel
# build jobs, default nproc). The QEMU build runs under nice so a shared
# host's other work keeps its CPU.
#
# A checksum mismatch is always fatal: a wrong tarball, binary or image is
# never something to warn about and continue from.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Build dependencies of QEMU's x86_64-softmmu target with slirp, plus the
# tools harbor's scripts call. The same names exist on both releases.
SYSTEM_PACKAGES=(
    build-essential ninja-build pkg-config python3 python3-venv flex bison
    libglib2.0-dev libpixman-1-dev libslirp-dev zlib1g-dev
    curl ca-certificates xz-utils
    cloud-image-utils openssh-client
)

install_system() {
    local id="" version_id=""
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        id="$(. /etc/os-release && echo "${ID:-}")"
        # shellcheck disable=SC1091
        version_id="$(. /etc/os-release && echo "${VERSION_ID:-}")"
    fi
    case "${id}:${version_id}" in
        debian:13 | ubuntu:24.04) ;;
        *) die "system: supported on Debian 13 and Ubuntu 24.04, not '${id} ${version_id}'; install the equivalents of: ${SYSTEM_PACKAGES[*]}" ;;
    esac

    local missing=() pkg
    for pkg in "${SYSTEM_PACKAGES[@]}"; do
        [[ "$(dpkg-query -W -f='${db:Status-Status}' "${pkg}" 2>/dev/null)" == installed ]] ||
            missing+=("${pkg}")
    done
    if [[ "${#missing[@]}" -eq 0 ]]; then
        log "system packages already installed (${id} ${version_id})"
        return
    fi
    log "installing on ${id} ${version_id}: ${missing[*]}"
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}"
}

# Prints the version of a qemu-system-x86_64 if it is the pinned one and
# has the vfio-user client, nothing otherwise.
pinned_qemu_ok() {
    local bin="$1" version
    [[ -x "${bin}" ]] || return 1
    version="$("${bin}" --version | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
    [[ "${version}" == "${QEMU_PIN_VERSION}" ]] || return 1
    "${bin}" -device help 2>/dev/null | grep -q '"vfio-user-pci"'
}

fetch_qemu() {
    if pinned_qemu_ok "${PREFIX}/bin/qemu-system-x86_64"; then
        log "QEMU ${QEMU_PIN_VERSION} already installed in ${PREFIX}"
        return
    fi
    local system_qemu
    system_qemu="$(command -v qemu-system-x86_64 || true)"
    if [[ -n "${system_qemu}" ]] && pinned_qemu_ok "${system_qemu}"; then
        log "system QEMU ${system_qemu} is ${QEMU_PIN_VERSION} with vfio-user-pci; not building"
        return
    fi

    local src="${PREFIX}/src"
    local tarball="qemu-${QEMU_PIN_VERSION}.tar.xz"
    mkdir -p "${src}"
    if [[ ! -f "${src}/${tarball}" ]]; then
        log "downloading ${tarball}"
        curl --retry 3 -sSfL -o "${src}/${tarball}.part" "https://download.qemu.org/${tarball}"
        mv "${src}/${tarball}.part" "${src}/${tarball}"
    fi
    echo "${QEMU_PIN_SHA256}  ${src}/${tarball}" | sha256sum -c - >/dev/null ||
        die "${tarball} does not match its pinned SHA-256; delete it and re-run"
    log "verified ${tarball} (SHA-256 ${QEMU_PIN_SHA256})"

    rm -rf "${src}/qemu-${QEMU_PIN_VERSION}"
    tar -xJf "${src}/${tarball}" -C "${src}"
    local build="${src}/qemu-${QEMU_PIN_VERSION}/build"
    local jobs="${HARBOR_JOBS:-$(nproc)}"
    mkdir -p "${build}"
    log "building QEMU ${QEMU_PIN_VERSION} with ${jobs} jobs"
    (
        cd "${build}"
        # The vfio-user client is built by default on Linux; only the
        # (unneeded) server side has a meson switch.
        ../configure --prefix="${PREFIX}" \
            --target-list=x86_64-softmmu \
            --enable-kvm --enable-slirp \
            --disable-docs --disable-gtk --disable-sdl --disable-opengl
        nice -n 19 make -j"${jobs}"
        make install
    )
    pinned_qemu_ok "${PREFIX}/bin/qemu-system-x86_64" ||
        die "the built QEMU is not ${QEMU_PIN_VERSION} with vfio-user-pci"
    log "installed $("${PREFIX}/bin/qemu-system-x86_64" --version | head -1) into ${PREFIX}"
}

fetch_image() {
    local dir="${PREFIX}/images"
    mkdir -p "${dir}"
    curl --retry 3 -sSfL -o "${dir}/SHA256SUMS" "${L1_IMAGE_URL_BASE}/SHA256SUMS"
    local expected
    expected="$(grep " \*${L1_IMAGE_NAME}\$" "${dir}/SHA256SUMS" | cut -d' ' -f1)"
    [[ -n "${expected}" ]] || die "${L1_IMAGE_NAME} not listed in SHA256SUMS"
    if [[ -f "${L1_IMAGE}" ]] && echo "${expected}  ${L1_IMAGE}" | sha256sum -c - >/dev/null 2>&1; then
        log "${L1_IMAGE_NAME} already downloaded and verified"
        return
    fi
    log "downloading ${L1_IMAGE_NAME}"
    curl --retry 3 -sSfL -o "${L1_IMAGE}.part" "${L1_IMAGE_URL_BASE}/${L1_IMAGE_NAME}"
    mv "${L1_IMAGE}.part" "${L1_IMAGE}"
    echo "${expected}  ${L1_IMAGE}" | sha256sum -c - >/dev/null ||
        die "${L1_IMAGE_NAME} does not match SHA256SUMS"
    log "verified ${L1_IMAGE_NAME}"
}

fetch_ch() {
    mkdir -p "${CH_DIR}"
    local name sum dest
    for pair in "cloud-hypervisor-static:${CH_BIN_SHA256}:cloud-hypervisor" \
                "ch-remote-static:${CH_REMOTE_SHA256}:ch-remote"; do
        IFS=: read -r name sum dest <<<"${pair}"
        if [[ ! -f "${CH_DIR}/${dest}" ]] ||
            ! echo "${sum}  ${CH_DIR}/${dest}" | sha256sum -c - >/dev/null 2>&1; then
            log "downloading ${name} ${CH_PIN_VERSION}"
            curl --retry 3 -sSfL -o "${CH_DIR}/${dest}.part" "${CH_URL_BASE}/${name}"
            mv "${CH_DIR}/${dest}.part" "${CH_DIR}/${dest}"
        fi
        echo "${sum}  ${CH_DIR}/${dest}" | sha256sum -c - >/dev/null ||
            die "${name} does not match its pinned SHA-256; delete ${CH_DIR} and re-run"
        chmod 0755 "${CH_DIR}/${dest}"
    done
    log "verified Cloud Hypervisor ${CH_PIN_VERSION} in ${CH_DIR}"
}

[[ $# -gt 0 ]] || set -- all
for what in "$@"; do
    case "${what}" in
        system) install_system ;;
        qemu) fetch_qemu ;;
        image) fetch_image ;;
        ch) fetch_ch ;;
        all) install_system; fetch_qemu; fetch_image; fetch_ch ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown step '${what}' (harbor/deps.sh --help)" ;;
    esac
done
