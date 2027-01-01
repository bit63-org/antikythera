#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds SPDK the way vcpkg-overlays/spdk/ does, without vcpkg: the
# portfile's SPDK, DPDK and ISA-L commits, its patches, libvfio-user from
# the libvfio-user port (commit and patches), the shared configure options,
# installed under PREFIX. CI uses it because its jobs take libraries from
# the Ubuntu archive, not vcpkg.
#
#   .github/scripts/build-spdk.sh PREFIX [--cross aarch64]
#
# --cross aarch64  cross-build for 64-bit Arm Linux (the BlueField-2
#                  card's storage target, dpu-profiles task 8) with the
#                  compilers and arm64 pkg-config directory of the CMake
#                  toolchain file and build-libvfio-user.sh --cross: DPDK
#                  for the generic armv8-a platform, ISA-L for the host
#                  triplet. SPDK's own makefiles refuse a DPDK cross build
#                  and build libvfio-user natively, so the script hands
#                  both a meson cross file.
#
# Needs git, make, meson, ninja, nasm, python3-pyelftools and the headers
# of libaio, libnuma, uuid, openssl, json-c and cmocka (the arm64 ones for
# --cross: .github/scripts/arm64-multiarch.sh plus libaio-dev:arm64,
# libnuma-dev:arm64 and uuid-dev:arm64). About 10 minutes on four cores.

set -euo pipefail

usage="usage: build-spdk.sh PREFIX [--cross aarch64]"
prefix="${1:?${usage}}"
cross=""
if [[ $# -gt 1 ]]; then
    [[ "$2" == --cross && "${3:-}" == aarch64 && $# -eq 3 ]] || { echo "${usage}" >&2; exit 2; }
    cross=aarch64
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
port="$(cd "${here}/../../vcpkg-overlays/spdk" && pwd)"
lvu_port="$(cd "${here}/../../vcpkg-overlays/libvfio-user" && pwd)"

pin() {
    sed -nE "s/^set\\($1 ([0-9a-f]{40})\\).*/\\1/p" "${port}/portfile.cmake"
}
spdk_ref="$(pin SPDK_REF)"
dpdk_ref="$(pin DPDK_REF)"
isal_ref="$(pin ISAL_REF)"
lvu_ref="$(sed -nE 's/^[[:space:]]*REF[[:space:]]+([0-9a-f]{40})[[:space:]]*$/\1/p' "${lvu_port}/portfile.cmake")"
for v in spdk_ref dpdk_ref isal_ref lvu_ref; do
    [[ -n "${!v}" ]] || { echo "build-spdk: no ${v} in the portfiles" >&2; exit 1; }
done
mapfile -t options < <(sed -nE 's/^[[:space:]]+"(--[^"]+)"[[:space:]]*$/\1/p' "${port}/configure-options.cmake")

# The sources and build trees sit beside PREFIX, not in a mktemp
# directory: SPDK and DPDK keep their paths (__FILE__ in asserts and log
# lines), which ak-storage-vm links in. A random path made every release
# build of the storage VM differ; a path derived from PREFIX is the same
# wherever PREFIX is (release/build-images.sh's DEPS).
prefix="${prefix%/}"
work="${prefix}.src"
rm -rf "${work}"
mkdir -p "${work}"
trap 'rm -rf "${work}"' EXIT
fetch() {  # fetch URL COMMIT DIR
    git init -q "$3"
    git -C "$3" fetch -q --depth 1 "$1" "$2"
    git -C "$3" checkout -q FETCH_HEAD
}
fetch https://github.com/spdk/spdk.git "${spdk_ref}" "${work}/spdk"
fetch https://github.com/spdk/dpdk.git "${dpdk_ref}" "${work}/spdk/dpdk"
fetch https://github.com/intel/isa-l.git "${isal_ref}" "${work}/spdk/isa-l"
fetch https://github.com/nutanix/libvfio-user.git "${lvu_ref}" "${work}/libvfio-user"
for p in "${port}"/*.patch; do
    echo "build-spdk: applying spdk/$(basename "${p}")"
    git -C "${work}/spdk" apply --ignore-whitespace "${p}"
done
for p in "${lvu_port}"/*.patch; do
    echo "build-spdk: applying libvfio-user/$(basename "${p}")"
    git -C "${work}/libvfio-user" apply --ignore-whitespace "${p}"
done

cd "${work}/spdk"
configure_env=()
if [[ "${cross}" == aarch64 ]]; then
    cat >"${work}/cross.ini" <<'CROSS'
[binaries]
c = 'aarch64-linux-gnu-gcc-14'
cpp = 'aarch64-linux-gnu-g++-14'
ar = 'aarch64-linux-gnu-gcc-ar-14'
strip = 'aarch64-linux-gnu-strip'
pkg-config = 'pkg-config'

[properties]
pkg_config_libdir = ['/usr/lib/aarch64-linux-gnu/pkgconfig', '/usr/share/pkgconfig']
platform = 'generic'

[host_machine]
system = 'linux'
cpu_family = 'aarch64'
cpu = 'armv8-a'
endian = 'little'
CROSS
    # DPDK: the cross file in place of SPDK's refusal; libvfio-user: the
    # same file, or meson would take the cross compiler as a native one.
    sed -i -E 's#^\$\(error Automatic DPDK cross build is not supported.*#DPDK_OPTS += --cross-file '"${work}"'/cross.ini#; /^with e\.g\. `meson build --cross-file/d' \
        dpdkbuild/Makefile
    grep -q -- "--cross-file ${work}/cross.ini" dpdkbuild/Makefile ||
        { echo "build-spdk: dpdkbuild/Makefile changed; the cross build needs a new edit" >&2; exit 1; }
    # shellcheck disable=SC2016  # $(VFIO_USER_CFG_OPTS) is make's
    sed -i -E 's#meson setup \$\(VFIO_USER_CFG_OPTS\)#meson setup --cross-file '"${work}"'/cross.ini $(VFIO_USER_CFG_OPTS)#' \
        vfiouserbuild/Makefile
    grep -q -- "--cross-file ${work}/cross.ini" vfiouserbuild/Makefile ||
        { echo "build-spdk: vfiouserbuild/Makefile changed; the cross build needs a new edit" >&2; exit 1; }
    # armv8-a for DPDK's and SPDK's -march; the x86 option goes.
    mapfile -t options < <(printf '%s\n' "${options[@]}" | grep -v '^--target-arch=')
    options+=(--target-arch=armv8-a --cross-prefix=aarch64-linux-gnu)
    configure_env=(CC=aarch64-linux-gnu-gcc-14 CXX=aarch64-linux-gnu-g++-14
        AR=aarch64-linux-gnu-gcc-ar-14 LD=aarch64-linux-gnu-ld
        PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig)
fi
env "${configure_env[@]}" ./configure --prefix="${prefix}" --with-vfio-user="${work}/libvfio-user" "${options[@]}"
env "${configure_env[@]}" make -j"$(nproc)"
env "${configure_env[@]}" make install

# Static only, as vcpkg's default triplet: without the shared DPDK libraries
# the linker cannot pick them over the archives. spdk_syslibs.pc names
# ISA-L by its path in the build tree; it is installed beside the rest.
find "${prefix}" -name '*.so' -delete -o -name '*.so.*' -delete
find "${prefix}/lib/dpdk" -depth -type d -empty -delete 2>/dev/null || true
sed -i -E 's#[^ ]*/isa-l/\.libs/libisal\.a#-lisal#' "${prefix}/lib/pkgconfig/spdk_syslibs.pc"
echo "build-spdk: SPDK ${spdk_ref} (DPDK ${dpdk_ref}, libvfio-user ${lvu_ref}) installed in ${prefix}"
