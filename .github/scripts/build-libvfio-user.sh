#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds libvfio-user the way vcpkg-overlays/libvfio-user/ does, without
# vcpkg: the portfile's pinned commit, its patches in the portfile's order,
# the same meson options, static, installed under PREFIX. CI uses it
# because its jobs take libraries from the Ubuntu archive, not vcpkg.
#
#   .github/scripts/build-libvfio-user.sh PREFIX [--test | --cross aarch64]
#
# --test           also run upstream's unit tests on the patched tree
# --cross aarch64  cross-build for 64-bit Arm Linux with GCC 14, as
#                  cmake/toolchains/aarch64-linux-gnu.cmake does, against
#                  the arm64 json-c of .github/scripts/arm64-multiarch.sh
#                  (the BlueField-2 card's oar-net and oar-blk). No tests:
#                  nothing arm64 runs on the build host.
#
# The commit and patch list are read from the portfile, so the two cannot
# drift. Needs git, meson, ninja, json-c and cmocka headers.

set -euo pipefail

usage="usage: build-libvfio-user.sh PREFIX [--test | --cross aarch64]"
prefix="${1:?${usage}}"
run_tests=0 cross=""
case "${2:-}" in
    "") ;;
    --test) run_tests=1 ;;
    --cross)
        [[ "${3:-}" == aarch64 ]] || { echo "build-libvfio-user: --cross takes aarch64" >&2; exit 2; }
        cross=aarch64 ;;
    *) echo "${usage}" >&2; exit 2 ;;
esac

port="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../vcpkg-overlays/libvfio-user" && pwd)"
ref="$(sed -nE 's/^[[:space:]]*REF[[:space:]]+([0-9a-f]{40})[[:space:]]*$/\1/p' "${port}/portfile.cmake")"
[[ -n "${ref}" ]] || { echo "build-libvfio-user: no REF in ${port}/portfile.cmake" >&2; exit 1; }
mapfile -t patches < <(sed -nE 's/^[[:space:]]+([0-9]{4}-[^[:space:]]+\.patch)[[:space:]]*$/\1/p' \
                           "${port}/portfile.cmake")
[[ "${#patches[@]}" -gt 0 ]] || { echo "build-libvfio-user: no PATCHES in the portfile" >&2; exit 1; }

# The sources and build tree sit beside PREFIX, not in a mktemp directory:
# their path ends up in the library (__FILE__, meson's build directory),
# and from there in ak-helm and ak-storage-vm. A random path made every
# release build of those images differ; a path derived from PREFIX is the
# same wherever PREFIX is (release/build-images.sh's DEPS).
prefix="${prefix%/}"
src="${prefix}.src"
rm -rf "${src}"
mkdir -p "${src}"
trap 'rm -rf "${src}"' EXIT
git -C "${src}" init -q
git -C "${src}" fetch -q --depth 1 https://github.com/nutanix/libvfio-user.git "${ref}"
git -C "${src}" checkout -q FETCH_HEAD
for p in "${patches[@]}"; do
    echo "build-libvfio-user: applying ${p}"
    git -C "${src}" apply --ignore-whitespace "${port}/${p}"
done

# The portfile's options, plus the static library vcpkg's default triplet
# builds. meson's default (debug) build type: at -O2 GCC's maybe-
# uninitialized warning fails upstream's sample client under -Werror.
cross_args=()
if [[ "${cross}" == aarch64 ]]; then
    # The same compilers and arm64 pkg-config directory as the CMake
    # toolchain file, so the library and the tree that links it agree.
    cat >"${src}/cross.ini" <<'CROSS'
[binaries]
c = 'aarch64-linux-gnu-gcc-14'
cpp = 'aarch64-linux-gnu-g++-14'
ar = 'aarch64-linux-gnu-ar'
strip = 'aarch64-linux-gnu-strip'
pkg-config = 'pkg-config'

[properties]
pkg_config_libdir = ['/usr/lib/aarch64-linux-gnu/pkgconfig', '/usr/share/pkgconfig']

[host_machine]
system = 'linux'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'
CROSS
    cross_args=(--cross-file "${src}/cross.ini")
fi
meson setup "${src}/build" "${src}" "${cross_args[@]}" --prefix="${prefix}" --libdir=lib \
    --default-library=static \
    -Dtran-pipe=false -Ddebug-logs=disabled -Dshadow-ioeventfd=false \
    -Dclient-server-test=false >"${src}/setup.log" || { cat "${src}/setup.log" >&2; exit 1; }
ninja -C "${src}/build" install >/dev/null
if [[ "${run_tests}" -eq 1 ]]; then
    meson test -C "${src}/build" --suite unit --print-errorlogs
fi
echo "build-libvfio-user: ${ref} with ${#patches[@]} patches installed in ${prefix}${cross:+ (${cross})}"
