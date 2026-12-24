# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash disable=SC2154  # the caller sets root, arch, elf_machine, ...
#
# Shared by card/build-image.sh and card/build-installer.sh: stage ELF
# binaries for the card with the shared libraries they need. The caller
# sets root (the staging directory), sysroot, triple, arch and
# elf_machine, and defines die.

check_arch() {
    local machine
    machine="$(readelf -h "$1" 2>/dev/null | awk -F: '/Machine:/{gsub(/^ +/,"",$2); print $2}')"
    [[ "${machine}" == *"${elf_machine}"* ]] || die "$1 is not ${arch} (${machine:-not ELF})"
}

# Library search path under the sysroot, Ubuntu multiarch first.
lib_dirs_for() {
    lib_dirs=("${sysroot%/}/lib/${triple}" "${sysroot%/}/usr/lib/${triple}"
        "${sysroot%/}/lib" "${sysroot%/}/usr/lib" "${sysroot%/}/lib64")
}
declare -A copied=()

# Copies ELF $1's interpreter and NEEDED libraries, recursively, keeping
# their paths under the sysroot.
copy_libs() {
    local elf="$1" interp lib dir found
    lib_dirs_for
    interp="$(readelf -l "${elf}" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')"
    if [[ -n "${interp}" && -z "${copied[${interp}]:-}" ]]; then
        [[ -e "${sysroot%/}${interp}" ]] || die "interpreter ${interp} not in ${sysroot}"
        mkdir -p "${root}$(dirname "${interp}")"
        cp -L "${sysroot%/}${interp}" "${root}${interp}"
        copied[${interp}]=1
    fi
    while read -r lib; do
        [[ -n "${copied[${lib}]:-}" ]] && continue
        # The interpreter is a NEEDED entry of libc too; it is in place.
        [[ -n "${interp}" && "${lib}" == "$(basename "${interp}")" ]] && continue
        found=""
        for dir in "${lib_dirs[@]}"; do
            if [[ -e "${dir}/${lib}" ]]; then
                found="${dir}/${lib}"
                break
            fi
        done
        [[ -n "${found}" ]] || die "${lib} (needed by $(basename "${elf}")) not in ${sysroot}"
        local dest="${root}/usr/lib/${triple}/${lib}"
        mkdir -p "$(dirname "${dest}")"
        cp -L "${found}" "${dest}"
        copied[${lib}]=1
        copy_libs "${found}"
    done < <(readelf -d "${elf}" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
}

install_bin() {
    local src="$1" dest="$2"
    check_arch "${src}"
    mkdir -p "${root}$(dirname "${dest}")"
    install -m 0755 "${src}" "${root}${dest}"
    copy_libs "${src}"
}
