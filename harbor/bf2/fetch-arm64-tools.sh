#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Fetches the arm64 card's build tools that an amd64 build host's own
# packages cannot give it, unpacked under --out:
#
#   usr/lib/systemd/boot/efi/linuxaa64.efi.stub   systemd-boot-efi: the UKIs'
#                                                 stub (the amd64 package
#                                                 ships only linuxx64)
#   usr/sbin/mkfs.fat                             dosfstools  } run by the
#   usr/sbin/mke2fs                               e2fsprogs   } installer on
#                                                               the card
#
# These packages are not Multi-Arch: same, so they cannot be installed
# beside the host's own; the libraries mke2fs needs are, and come from the
# host's arm64 multiarch packages (.github/scripts/arm64-multiarch.sh),
# where card/lib.sh's copy_libs finds them.
#
# The packages come from the Ubuntu ports archive through apt, with its
# own lists and cache in a scratch directory, so the archive signature is
# checked against the system keyring and nothing of the host's apt state
# changes. Needs no root.
#
# Usage: harbor/bf2/fetch-arm64-tools.sh --out DIR

set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../lib.sh"

out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) out="$2"; shift 2 ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -n "${out}" ]] || die "--out is required"
arch=arm64
packages=(systemd-boot-efi dosfstools e2fsprogs)
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
[[ -r "${keyring}" ]] || die "no ${keyring}: this fetches from the Ubuntu ports archive"
# shellcheck source=/dev/null
codename="$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-}")"
[[ -n "${codename}" ]] || die "no VERSION_CODENAME in /etc/os-release"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/lists/partial" "${work}/cache/archives/partial" "${work}/debs"
for suite in "${codename}" "${codename}-updates" "${codename}-security"; do
    printf 'deb [arch=%s signed-by=%s] http://ports.ubuntu.com/ubuntu-ports %s main universe\n' \
        "${arch}" "${keyring}" "${suite}"
done >"${work}/sources.list"
: >"${work}/status"
opts=(-o "Dir::Etc::SourceList=${work}/sources.list" -o "Dir::Etc::SourceParts=/dev/null"
    -o "Dir::State::Lists=${work}/lists" -o "Dir::State::Status=${work}/status"
    -o "Dir::Cache=${work}/cache" -o "APT::Architecture=${arch}" -o "APT::Architectures=${arch}"
    -o "Debug::NoLocking=1" -o "APT::Sandbox::User=$(id -un)" -o Acquire::Retries=3)
apt-get "${opts[@]}" -qq update
(cd "${work}/debs" && apt-get "${opts[@]}" -qq download "${packages[@]/%/:${arch}}")
mkdir -p "${out}"
for pkg in "${packages[@]}"; do
    deb=("${work}/debs/${pkg}"_*_"${arch}".deb)
    [[ -f "${deb[0]}" ]] || die "apt downloaded no ${pkg}:${arch}"
    dpkg-deb -x "${deb[0]}" "${out}"
    log "arm64 tools: $(basename "${deb[0]}")"
done
for f in usr/lib/systemd/boot/efi/linuxaa64.efi.stub usr/sbin/mkfs.fat usr/sbin/mke2fs; do
    [[ -f "${out}/${f}" ]] || die "${f} not in the fetched packages"
done
