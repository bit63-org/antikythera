#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds libvfio-user the way vcpkg-overlays/libvfio-user/ does, without
# vcpkg: the portfile's pinned commit, its patches in the portfile's order,
# the same meson options, static, installed under PREFIX. CI uses it
# because its jobs take libraries from the Ubuntu archive, not vcpkg.
#
#   .github/scripts/build-libvfio-user.sh PREFIX [--test]
#
# --test   also run upstream's unit tests on the patched tree
#
# The commit and patch list are read from the portfile, so the two cannot
# drift. Needs git, meson, ninja, json-c and cmocka headers.

set -euo pipefail

prefix="${1:?usage: build-libvfio-user.sh PREFIX [--test]}"
run_tests=0
[[ "${2:-}" == "--test" ]] && run_tests=1

port="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../vcpkg-overlays/libvfio-user" && pwd)"
ref="$(sed -nE 's/^[[:space:]]*REF[[:space:]]+([0-9a-f]{40})[[:space:]]*$/\1/p' "${port}/portfile.cmake")"
[[ -n "${ref}" ]] || { echo "build-libvfio-user: no REF in ${port}/portfile.cmake" >&2; exit 1; }
mapfile -t patches < <(sed -nE 's/^[[:space:]]+([0-9]{4}-[^[:space:]]+\.patch)[[:space:]]*$/\1/p' \
                           "${port}/portfile.cmake")
[[ "${#patches[@]}" -gt 0 ]] || { echo "build-libvfio-user: no PATCHES in the portfile" >&2; exit 1; }

src="$(mktemp -d)"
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
meson setup "${src}/build" "${src}" --prefix="${prefix}" --libdir=lib \
    --default-library=static \
    -Dtran-pipe=false -Ddebug-logs=disabled -Dshadow-ioeventfd=false \
    -Dclient-server-test=false >/dev/null
ninja -C "${src}/build" install >/dev/null
if [[ "${run_tests}" -eq 1 ]]; then
    meson test -C "${src}/build" --suite unit --print-errorlogs
fi
echo "build-libvfio-user: ${ref} with ${#patches[@]} patches installed in ${prefix}"
