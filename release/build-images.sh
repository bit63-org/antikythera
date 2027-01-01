#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Builds every antikythera image of a release, unsigned, for one fleet
# (kythira's .kiro/specs/image-release-pipeline/ Requirement 1, task 1):
# the release workflow's build jobs run this beside kythira's
# releases/build-images.sh, on two machines, and compare the results.
#
#   hull         the host UKI (hull/build-image.sh, the release form: no
#                hull.conf, AK_BAKED_HOST_CONFIG=OFF, nothing per model
#                or per host), with EDK2 CloudHvX64 as the tenants'
#                firmware (hull/guest-firmware/)
#   helm-guest   a kvm host's helm guest image, with AK_CARDLESS_HOSTS
#   storage-vm   the storage VM image, with AK_HOST_STORAGE_VM
#   card         the BlueField-2 card image (arm64 cross): its two UKIs,
#                its dm-verity root and the AKCI container, with helm
#                and the data role (ak-oar-net, ak-oar-blk)
#   hull-storage the BlueField-2 storage host's UKI (hull plus the storage
#                VM image), with AK_HOST_STORAGE_VM
#   installer-<model>  a kvm host's installer UKI, with AK_CARDLESS_HOSTS,
#                one per kvm model in models/ (hull.conf `profile kvm`):
#                its command line carries models/<model>/installer.args,
#                which name the model's helm disk
#
# A kind whose option the profile turns off is left out and the manifest
# says so (Requirement 1.3). The last three hold images the sign stage
# signs (hull.efi, the helm guest's and storage VM's descriptors, the
# card's UKIs), so they cannot be finished here: this builds them from
# the unsigned parts, so both pools compare them, and lists them under
# "assemble"; the sign stage runs release/assemble.sh again over the
# signed parts, in the same builder, to make the images it signs.
#
# Every input that changes an image's bytes comes from the resolved
# profile, the pinned downloads, the checkout and SOURCE_DATE_EPOCH, so
# two machines with the same inputs build the same bytes. The kernels'
# own build stamps are pinned from the epoch too (KBUILD_BUILD_*), and
# every compiler sees fixed paths (-ffile-prefix-map).
#
# The test fleet only. helm learns its server ID when it enrolls and a
# card reads its own BMC and port values from a host section outside the
# image, but the helm guest's and card's helm.conf still take the
# controller, its CA and the enroll endpoint from release/test-fleet/'s
# stand-in (the fleet profile has no helm values yet), the card's data
# role takes its server ID on its command line, and a release hull
# reserves no huge pages. So this refuses every other fleet (see
# docs/release-images.md, "Open before a real fleet").
#
# Writes OUT/build-manifest.json: per image its name, kind (as
# ak-image-pack --kind spells it; "installer" is none of those, metal's
# boot layer serves it), file, size, SHA-256 and the PCR it predicts
# (PCR 11 for a UKI; for a helm guest or storage VM image the digest
# systemd-stub extends PCR 13 with, its SHA-256), the kinds left out and
# why, what the sign stage must assemble again, and the toolchain.
#
# Usage: release/build-images.sh --profile RESOLVED_JSON --epoch EPOCH
#            --linux LINUX_TREE --out DIR [-j N] [--deps DIR] [--skip NAME,...]
#   --profile  kythira's releases/fleet_profile.py resolve JSON
#   --epoch    SOURCE_DATE_EPOCH for every image
#   --linux    a Linux tree (Ubuntu's linux-source-6.8.0 in CI)
#   --deps     where the pinned downloads and the libraries this builds
#              (SPDK, libvfio-user, the patched Cloud Hypervisor, the
#              arm64 card tools) are kept between runs (default
#              OUT/work/deps); everything in it is checked against its
#              pin, so a kept copy is held to the same bytes
#   --skip     leave these images out (local checks only; the release
#              workflow builds all of them)
#
# Needs the packages in release/packages.txt (and the arm64 multiarch
# libraries of .github/scripts/arm64-multiarch.sh for the card), and
# kconfiglib (KCONFIG_PYTHON, else .github/scripts/kconfig-python.sh).

set -euo pipefail

fail() {
    printf 'release-images: error: %s\n' "$*" >&2
    exit 1
}
say() { printf 'release-images: %s\n' "$*"; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/.." && pwd)"
profile=""
epoch=""
linux=""
out=""
deps=""
skip=","
jobs="$(nproc)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile) profile="$2"; shift 2 ;;
        --epoch) epoch="$2"; shift 2 ;;
        --linux) linux="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --deps) deps="$2"; shift 2 ;;
        --skip) skip=",$2,"; shift 2 ;;
        -j) jobs="$2"; shift 2 ;;
        -h | --help)
            # Matched by content, never by line numbers (CLAUDE.md).
            awk '/^# Builds every antikythera image/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ -f "${profile}" ]] || fail "--profile RESOLVED_JSON is required"
[[ "${epoch}" =~ ^[0-9]+$ ]] || fail "--epoch SECONDS is required"
[[ -f "${linux}/Makefile" ]] || fail "--linux LINUX_TREE is required"
[[ -n "${out}" ]] || fail "--out DIR is required"
[[ "${jobs}" =~ ^[0-9]+$ && "${jobs}" -gt 0 ]] || fail "-j takes a number"
wanted() { [[ "${skip}" != *",$1,"* ]]; }

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
work="${out}/work"
mkdir -p "${work}"
deps="${deps:-${work}/deps}"
mkdir -p "${deps}"
deps="$(cd "${deps}" && pwd)"
profile="$(cd "$(dirname "${profile}")" && pwd)/$(basename "${profile}")"

# --- the fleet's values -------------------------------------------------------
fleet_dir="${work}/fleet"
rm -rf "${fleet_dir}"
mkdir -p "${fleet_dir}"
python3 -I "${here}/profile_values.py" "${profile}" "${fleet_dir}"
fleet="" profile_digest="" image_keys="" controller_keys="" signing_key_id=""
cardless="" host_storage_vm=""
# shellcheck disable=SC1091
source "${fleet_dir}/values.sh"
[[ "${fleet}" == test ]] ||
    fail "fleet ${fleet}: only the test fleet builds yet. The helm guest and card images still take their controller, its CA and the enroll endpoint from the test fleet's stand-in, and the card's data role its server ID; a real fleet's release waits for those and the rest of the open list (docs/release-images.md, \"Open before a real fleet\")"
say "fleet ${fleet}, profile ${profile_digest}, epoch ${epoch}"
say "AK_CARDLESS_HOSTS=${cardless}, AK_HOST_STORAGE_VM=${host_storage_vm}"

# What the profile leaves out (Requirement 1.3): never built another way.
declare -A left_out=()
if [[ "${cardless}" != ON ]]; then
    left_out[helm-guest]="cardless-hosts off (AK_CARDLESS_HOSTS)"
    left_out[installer]="cardless-hosts off (AK_CARDLESS_HOSTS)"
fi
if [[ "${host_storage_vm}" != ON ]]; then
    left_out[storage-vm]="host-storage-vm off (AK_HOST_STORAGE_VM)"
    left_out[hull-storage]="host-storage-vm off (AK_HOST_STORAGE_VM)"
fi
builds() { wanted "$1" && [[ -z "${left_out[$1]:-}" ]]; }
# The installer carries the helm guest (and the storage VM when there is
# one); hull-storage carries the storage VM.
if builds installer && ! builds helm-guest; then fail "--skip helm-guest needs --skip installer"; fi
if builds hull-storage && ! builds storage-vm; then fail "--skip storage-vm needs --skip hull-storage"; fi
if builds installer && ! wanted hull; then fail "--skip hull needs --skip installer"; fi
# One installer per kvm model (host-model-profiles task 14): each kvm
# model's models/<name>/installer.args, checked now rather than after
# the build, and kept for assemble.sh in parts/installer-args/.
if builds installer; then
    rm -rf "${work}/installer-args"
    installer_models="$(python3 -I "${here}/installer_models.py" "${repo}/models" "${work}/installer-args")" ||
        fail "models/: see release/installer_models.py"
    say "installers for: $(paste -sd ' ' <<<"${installer_models}")"
fi

export SOURCE_DATE_EPOCH="${epoch}"
KBUILD_BUILD_TIMESTAMP="$(date -u -d "@${epoch}" '+%a %b %e %H:%M:%S UTC %Y')"
export KBUILD_BUILD_TIMESTAMP
export KBUILD_BUILD_USER=antikythera KBUILD_BUILD_HOST=release KBUILD_BUILD_VERSION=1
# harbor/lib.sh's prefix: Cloud Hypervisor goes here, never into the
# checkout, which the release builder mounts read-only.
export HARBOR_PREFIX="${deps}/harbor-prefix"
# shellcheck source=harbor/lib.sh
source "${repo}/harbor/lib.sh"

# --- the pinned downloads -----------------------------------------------------
# release/pins: NAME URL SHA-256, fetched once into DEPS and checked on
# every run.
pinned() {
    local name="$1" url sum line
    line="$(awk -v n="${name}" '$1 == n {print $2, $3}' "${here}/pins")"
    [[ -n "${line}" ]] || fail "release/pins has no ${name}"
    read -r url sum <<<"${line}"
    local dest="${deps}/pinned/${name}"
    mkdir -p "${deps}/pinned"
    if [[ ! -f "${dest}" ]] || ! echo "${sum}  ${dest}" | sha256sum -c --quiet - 2>/dev/null; then
        say "fetching ${name} (${url})" >&2
        curl --retry 4 --retry-all-errors -sSfL -o "${dest}.part" "${url}" ||
            fail "could not fetch ${name} from ${url}"
        mv "${dest}.part" "${dest}"
    fi
    echo "${sum}  ${dest}" | sha256sum -c --quiet - ||
        fail "${name} from ${url} does not match its pinned SHA-256 ${sum}"
    printf '%s\n' "${dest}"
}

prefix_map="-ffile-prefix-map=${repo}=/antikythera -ffile-prefix-map=${work}=/build -ffile-prefix-map=${deps}=/deps"
kconfig_python="${KCONFIG_PYTHON:-}"
[[ -n "${kconfig_python}" ]] || kconfig_python="$("${repo}/.github/scripts/kconfig-python.sh")"
fleet_cmake=(
    -DAK_KCONFIG="${repo}/configs/release_defconfig"
    -DPython3_EXECUTABLE="${kconfig_python}"
    -DAK_CARDLESS_HOSTS="${cardless}" -DAK_HOST_STORAGE_VM="${host_storage_vm}"
    -DAK_BAKED_HOST_CONFIG=OFF
    -DAK_HELM_IMAGE_KEYS="${image_keys}"
    -DAK_HULL_CONTROLLER_KEYS="${controller_keys}"
    -DAK_STORAGE_CA_FILE="${fleet_dir}/storage-ca.pem"
    -DCMAKE_BUILD_TYPE=Release -DAK_TESTS=OFF -DAK_COMPILER_LAUNCHER=none
    -DCMAKE_C_FLAGS="${prefix_map}" -DCMAKE_CXX_FLAGS="${prefix_map}"
)

# --- the x86_64 tree ----------------------------------------------------------
x86="${work}/x86_64"
x86_targets=(hull-init hull-agent ak-image-pack)
builds helm-guest && x86_targets+=(ak-card-init ak-helm)
builds installer && x86_targets+=(ak-host-install)
if [[ "${host_storage_vm}" == ON ]]; then
    x86_targets+=(ak-storage-relay)
    builds storage-vm && x86_targets+=(ak-storage-vm ak-card-init)
fi
builds card && x86_targets+=(ak-card-pack ak-helm)
x86_cmake=()
x86_env=()
if builds storage-vm; then
    # ak-storage-vm: SPDK and libvfio-user from the overlay ports' commits
    # and patches (the scripts CI uses), built once into DEPS.
    if [[ ! -f "${deps}/libvfio-user/.done" ]]; then
        rm -rf "${deps}/libvfio-user"
        "${repo}/.github/scripts/build-libvfio-user.sh" "${deps}/libvfio-user"
        touch "${deps}/libvfio-user/.done"
    fi
    if [[ ! -f "${deps}/spdk/.done" ]]; then
        rm -rf "${deps}/spdk"
        "${repo}/.github/scripts/build-spdk.sh" "${deps}/spdk"
        touch "${deps}/spdk/.done"
    fi
    x86_cmake=(-DAK_VFIO_USER=ON -DCMAKE_PREFIX_PATH="${deps}/libvfio-user")
    x86_env=(PKG_CONFIG_PATH="${deps}/spdk/lib/pkgconfig")
else
    x86_cmake=(-DAK_VFIO_USER=OFF)
fi
say "x86_64 tree: ${x86_targets[*]}"
# From the checkout, as kythira's builder: genconfig.py resolves the
# Kconfig tree from CMake's working directory.
(cd "${repo}" && env "${x86_env[@]+"${x86_env[@]}"}" cmake -S "${repo}" -B "${x86}" -G Ninja \
    -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14 \
    "${fleet_cmake[@]}" "${x86_cmake[@]}" >"${work}/x86_64-configure.log") ||
    fail "configuring the x86_64 tree failed (${work}/x86_64-configure.log)"
check_tree() {  # check_tree DIR: the tree has the profile's options
    local autoconf="$1/generated/ak/autoconf.hpp" sym want
    for sym in AK_CARDLESS_HOSTS:"${cardless}" AK_HOST_STORAGE_VM:"${host_storage_vm}"; do
        want=0
        [[ "${sym#*:}" == ON ]] && want=1
        grep -qx "#define ${sym%%:*} ${want}" "${autoconf}" ||
            fail "$1 was not configured with ${sym%%:*}=${sym#*:}"
    done
    grep -q '^AK_BAKED_HOST_CONFIG:BOOL=OFF$' "$1/CMakeCache.txt" ||
        fail "$1 was not configured with AK_BAKED_HOST_CONFIG=OFF"
}
check_tree "${x86}"
if builds storage-vm; then
    grep -q '^AK_HAS_SPDK:INTERNAL=ON' "${x86}/CMakeCache.txt" ||
        fail "the x86_64 tree found no SPDK (${deps}/spdk)"
fi
env "${x86_env[@]+"${x86_env[@]}"}" cmake --build "${x86}" --parallel "${jobs}" \
    --target "${x86_targets[@]}"
bin="${x86}/src"
# The keys are strings in the binaries: a tree that missed them would
# boot to "no helm image keys compiled in".
for b in hull-init hull-agent; do
    grep -aq "${image_keys%%;*}" "${bin}/${b}" || fail "${bin}/${b} lacks the profile's image keys"
done

# --- the arm64 tree (the card) ------------------------------------------------
arm="${work}/arm64"
if builds card; then
    say "arm64 tree (card)"
    # The data role (ak-oar-net; ak-oar-blk beside it) links libvfio-user:
    # the overlay port's commit and patches cross-built for arm64 into
    # DEPS, as the arm64 CI job does.
    if [[ ! -f "${deps}/libvfio-user-arm64/.done" ]]; then
        rm -rf "${deps}/libvfio-user-arm64"
        "${repo}/.github/scripts/build-libvfio-user.sh" "${deps}/libvfio-user-arm64" --cross aarch64
        touch "${deps}/libvfio-user-arm64/.done"
    fi
    (cd "${repo}" && cmake -S "${repo}" -B "${arm}" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="${repo}/cmake/toolchains/aarch64-linux-gnu.cmake" \
        "${fleet_cmake[@]}" -DAK_VFIO_USER=ON -DCMAKE_PREFIX_PATH="${deps}/libvfio-user-arm64" \
        >"${work}/arm64-configure.log") ||
        fail "configuring the arm64 tree failed (${work}/arm64-configure.log)"
    check_tree "${arm}"
    cmake --build "${arm}" --parallel "${jobs}" --target ak-card-init ak-helm ak-oar-net ak-oar-blk
    # The aa64 stub, which the amd64 systemd-boot-efi does not ship.
    [[ -f "${deps}/arm64-tools/usr/lib/systemd/boot/efi/linuxaa64.efi.stub" ]] ||
        "${repo}/harbor/bf2/fetch-arm64-tools.sh" --out "${deps}/arm64-tools"
fi

# --- kernels ------------------------------------------------------------------
kernel() {  # kernel VARIANT ARCH: builds into WORK/kernel-VARIANT-ARCH
    say "kernel ${1} (${2})" >&2
    "${repo}/harbor/kernel/build.sh" --src "${linux}" --out "${work}/kernel-$1-$2" \
        --variant "$1" --arch "$2" --build -j "${jobs}" >&2
    printf '%s\n' "${work}/kernel-$1-$2"
}
hull_kernel=""
if wanted hull || builds hull-storage; then
    hull_kernel="$(kernel hull x86_64)/arch/x86/boot/bzImage"
fi
installer_kernel=""
builds installer && installer_kernel="$(kernel host-installer x86_64)/arch/x86/boot/bzImage"
card_kernel=""
builds card && card_kernel="$(kernel card arm64)/arch/arm64/boot/Image"

entries="${work}/entries.jsonl"
: >"${entries}"
# entry NAME KIND FILE PCR_KIND PCR_VALUE_FILE|- [ASSEMBLE]
entry() {
    python3 -I - "$@" "${out}" >>"${entries}" <<'EOF'
import hashlib, json, os, sys
args = sys.argv[1:]
out = args.pop()
name, kind, path, pcr_kind, pcr_file = args[:5]
assemble = len(args) > 5 and args[5] == "assemble"
data = open(path, "rb").read()
digest = hashlib.sha256(data).hexdigest()
pcr = {}
if pcr_kind == "pcr11":
    pcr = {"pcr11": open(pcr_file).read().split()[0]}
elif pcr_kind == "pcr13-digest":
    # systemd-stub measures the extra file itself: PCR 13 extends with
    # its SHA-256 (hull-host-agent design "Measured boot").
    pcr = {"pcr13-digest": digest}
print(json.dumps({
    "name": name, "kind": kind, "service": None,
    "file": os.path.relpath(path, out), "size": len(data), "sha256": digest,
    "pcr": pcr, "assemble": assemble,
}, sort_keys=True))
EOF
}

# --- storage VM ---------------------------------------------------------------
if builds storage-vm; then
    say "storage-vm"
    "${repo}/hull/build-storage-vm.sh" --bin-dir "${bin}" --linux "${linux}" \
        --out "${out}/storage-vm" --signing-key-id "${signing_key_id}" -j "${jobs}"
    entry storage-vm storage-vm "${out}/storage-vm/storage-vm.raw" pcr13-digest -
fi

# --- helm guest ---------------------------------------------------------------
# A helm.conf that goes in an image names no server (helm learns its ID
# when it enrolls) and none of a host's own lines (a card's host section).
no_host_values() {
    if grep -qE '^(server-id|bmc-redfish|bmc-ipmi|bmc-pin|bmc-system|http-boot-mac|board-serial|board-firmware)[[:space:]]' "$1"; then
        fail "$1 names a server or a host's own value: those stay out of the image"
    fi
}

if builds helm-guest; then
    say "helm-guest (stand-in host: release/test-fleet/helm-guest.conf)"
    etc="${work}/helm-guest-etc"
    rm -rf "${etc}"
    mkdir -p "${etc}"
    install -m 0644 "${fleet_dir}/helm-ca.pem" "${etc}/ca.pem"
    sed -e "s/@CONTROLLER_KEYS@/${controller_keys}/" "${here}/test-fleet/helm-guest.conf" \
        >"${etc}/helm.conf"
    "${bin}/ak-helm" --check "${etc}/helm.conf" || fail "ak-helm refuses the helm guest's helm.conf"
    no_host_values "${etc}/helm.conf"
    "${repo}/hull/build-helm-guest.sh" --bin-dir "${bin}" --etc "${etc}" --linux "${linux}" \
        --out "${out}/helm-guest" --signing-key-id "${signing_key_id}" -j "${jobs}"
    entry helm-guest helm-guest "${out}/helm-guest/helm-guest.raw" pcr13-digest -
fi

# --- hull ---------------------------------------------------------------------
# What hull/build-image.sh --release refuses is refused here too: that
# flag also refuses --unsigned, and the build stage is unsigned (the sign
# stage signs), so this passes the release form's arguments without it.
# check_tree held the tree to AK_BAKED_HOST_CONFIG=OFF; nothing per model
# or per host (--hull-conf, --provisioning, --guest-kernel, --vmm-stderr,
# hull.server_id=) is passed.
firmware=""
ch=""
if wanted hull || builds hull-storage; then
    # Tenants' firmware: EDK2 CloudHvX64 with the iSCSI boot patch, built
    # from its pinned commit (hull/guest-firmware/build.sh), and the
    # patched Cloud Hypervisor on every profile: its fw_cfg feature carries
    # an iSCSI boot volume's settings to that firmware (storage-vm-nvme
    # task 17d), and a profile with storage VMs needs its memory windows
    # and notify device. Both are held to their pins.
    if ! echo "${FW_SHA256}  ${FW_DIR}/guest-firmware" | sha256sum -c --quiet - 2>/dev/null; then
        "${repo}/hull/guest-firmware/build.sh" --out "${FW_DIR}"
    fi
    firmware="${FW_DIR}/guest-firmware"
    if ! echo "${CH_AK_BIN_SHA256}  ${CH_AK_DIR}/cloud-hypervisor" |
        sha256sum -c --quiet - 2>/dev/null; then
        "${repo}/hull/cloud-hypervisor/build.sh" --out "${CH_AK_DIR}"
    fi
    ch="${CH_AK_DIR}/cloud-hypervisor"
fi
hull_args=(--bin-dir "${bin}" --kernel "${hull_kernel}" --guest-firmware "${firmware}"
    --cloud-hypervisor "${ch}" --unsigned)
if wanted hull; then
    say "hull"
    "${repo}/hull/build-image.sh" "${hull_args[@]}" --out "${out}/hull" 2> >(grep -v -- '--unsigned: Secure Boot will refuse' >&2)
    [[ ! -e "${out}/hull/rootfs/etc/hull/hull.conf" ]] || fail "the hull image has a hull.conf"
    entry hull hull "${out}/hull/hull.efi" pcr11 "${out}/hull/pcr11"
fi

# --- card parts -----------------------------------------------------------------
if builds card; then
    say "card (stand-in host: release/test-fleet/card-helm.conf)"
    card_etc="${work}/card-etc"
    rm -rf "${card_etc}"
    mkdir -p "${card_etc}/etc/ak"
    install -m 0644 "${fleet_dir}/helm-ca.pem" "${card_etc}/etc/ak/ca.pem"
    sed -e "s/@CONTROLLER_KEYS@/${controller_keys}/" -e "s/@IMAGE_KEYS@/${image_keys}/" \
        "${here}/test-fleet/card-helm.conf" >"${work}/card-helm.conf"
    # The card's own values (BMC, host port MAC) are not in the image: a
    # card reads them from /var/lib/ak/host.conf. The check uses the
    # stand-in host section, and the image's file must need one.
    "${bin}/ak-helm" --check "${work}/card-helm.conf" --host "${here}/test-fleet/card-host.conf" ||
        fail "ak-helm refuses the card's helm.conf with the stand-in host section"
    no_host_values "${work}/card-helm.conf"
    for role in ak-oar-net ak-oar-blk; do
        [[ -f "${arm}/src/${role}" ]] || fail "the arm64 tree has no ${role}: the card would carry no data role"
    done
    # The data role's services (stand-in host: release/test-fleet/card-roles.conf),
    # one --controller-key per controller key.
    key_args=""
    IFS=';' read -ra keys <<<"${controller_keys}"
    for k in "${keys[@]}"; do key_args+="${key_args:+ }--controller-key ${k}"; done
    sed -e "s/@CONTROLLER_KEY_ARGS@/${key_args}/" "${here}/test-fleet/card-roles.conf" \
        >"${work}/card-roles.conf"
    "${repo}/card/build-image.sh" --arch arm64 --bin-dir "${arm}/src" --sysroot / \
        --pack "${bin}/ak-card-pack" --kernel "${card_kernel}" --helm-conf "${work}/card-helm.conf" \
        --init-extra "${work}/card-roles.conf" --overlay "${card_etc}" --stub "${deps}/arm64-tools/usr/lib/systemd/boot/efi/linuxaa64.efi.stub" \
        --out "${out}/card" --unsigned 2> >(grep -v -- "--unsigned: for harbor" >&2)
    for slot in a b; do
        python3 -I "${repo}/hull/pcr11.py" "${out}/card/uki-${slot}.efi" >"${out}/card/pcr11-${slot}"
        entry "card-uki-${slot}" card-uki "${out}/card/uki-${slot}.efi" pcr11 "${out}/card/pcr11-${slot}"
    done
    entry card-root card-root "${out}/card/root.img" "" -
fi

# --- what the sign stage assembles again ----------------------------------------
# The parts release/assemble.sh needs besides the signed images, kept in
# OUT/parts so the sign stage needs no build tree.
parts="${out}/parts"
rm -rf "${parts}"
mkdir -p "${parts}/bin"
for b in hull-init hull-agent ak-storage-relay ak-host-install ak-card-pack; do
    [[ -f "${bin}/${b}" ]] && install -m 0755 "${bin}/${b}" "${parts}/bin/${b}"
done
[[ -n "${hull_kernel}" ]] && install -m 0644 "${hull_kernel}" "${parts}/hull.bzImage"
[[ -n "${installer_kernel}" ]] && install -m 0644 "${installer_kernel}" "${parts}/installer.bzImage"
[[ -n "${firmware}" ]] && install -m 0644 "${firmware}" "${parts}/guest-firmware"
[[ -n "${ch}" ]] && install -m 0755 "${ch}" "${parts}/cloud-hypervisor"
printf '%s\n' "${epoch}" >"${parts}/epoch"
builds hull-storage && touch "${parts}/want-hull-storage"
if builds installer; then
    cp -r "${work}/installer-args" "${parts}/installer-args"
    touch "${parts}/want-installer"
fi
builds card && touch "${parts}/want-card"
"${here}/assemble.sh" --build "${out}" --out "${out}/assembled"
assembled=(hull-storage:hull:hull-storage.efi card:card:card.img)
if [[ -d "${parts}/installer-args" ]]; then
    for a in "${parts}"/installer-args/*.args; do
        assembled+=("installer-$(basename "${a}" .args):installer:installer.efi")
    done
fi
for e in "${assembled[@]}"; do
    IFS=: read -r name kind file <<<"${e}"
    f="${out}/assembled/${name}/${file}"
    [[ -f "${f}" ]] || continue
    pcr_kind=""
    [[ "${file}" == *.efi ]] && pcr_kind=pcr11
    entry "${name}" "${kind}" "${f}" "${pcr_kind}" "${out}/assembled/${name}/pcr11" assemble
done

# --- the manifest ---------------------------------------------------------------
left="${work}/left-out.json"
pairs=()
for k in "${!left_out[@]}"; do pairs+=("${k}" "${left_out[${k}]}"); done
python3 -I -c 'import json, sys
a = sys.argv[2:]
json.dump(dict(zip(a[::2], a[1::2])), open(sys.argv[1], "w"), sort_keys=True)' \
    "${left}" "${pairs[@]+"${pairs[@]}"}"
python3 -I - "${entries}" "${out}/build-manifest.json" "${fleet}" "${epoch}" "${profile_digest}" \
    "$(git -C "${repo}" rev-parse HEAD 2>/dev/null || echo unknown)" "${linux}" "${left}" \
    "${cardless}" "${host_storage_vm}" <<'EOF'
import json, os, subprocess, sys
entries, path, fleet, epoch, profile, commit, linux, left, cardless, storage = sys.argv[1:]

def first_line(*argv):
    try:
        out = subprocess.run(argv, capture_output=True, text=True, check=False).stdout
        return out.splitlines()[0].strip() if out else None
    except OSError:
        return None

images = [json.loads(line) for line in open(entries)]
manifest = {
    "format": 1,
    "repository": "antikythera",
    "commit": commit,
    "fleet": fleet,
    "epoch": int(epoch),
    "profile": profile,
    "options": {"AK_CARDLESS_HOSTS": cardless == "ON",
                "AK_HOST_STORAGE_VM": storage == "ON",
                "AK_BAKED_HOST_CONFIG": False},
    "images": images,
    "left-out": json.load(open(left)),
    # Images that hold signed ones: the sign stage signs the images they
    # hold, then runs release/assemble.sh over the signed parts and signs
    # what it makes. Their digests here are of the unsigned assembly.
    "assemble": sorted(i["name"] for i in images if i["assemble"]),
    "stand-ins": "test fleet: helm guest and card helm.conf, and the card's data role, name release/test-fleet's stand-in host",
    "toolchain": {
        "cc": first_line("gcc-14", "--version"),
        "cc-arm64": first_line("aarch64-linux-gnu-gcc-14", "--version"),
        "ukify": first_line("ukify", "--version"),
        "kernel": first_line("make", "-s", "-C", linux, "kernelversion"),
        "python": first_line("python3", "--version"),
    },
}
with open(path + ".tmp", "w") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(path + ".tmp", path)
EOF
say "wrote ${out}/build-manifest.json ($(wc -l <"${entries}") images)"
