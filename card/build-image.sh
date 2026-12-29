#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds the BlueField card image (.kiro/specs/bluefield2-control-card/
# Requirements 4.1-4.3, design "The card image"; task 5):
#
#   1. stage the root: ak-card-init as /sbin/ak-card-init, ak-helm (and
#      ak-oar-net, ak-oar-blk when built), their shared libraries from
#      --sysroot, card/init.conf, --helm-conf, and the vendored files of
#      card/vendor.manifest checked against their digests;
#   2. erofs root, then its dm-verity hash tree appended in the same file
#      (veritysetup --hash-offset);
#   3. two UKIs (ukify), one per slot, whose command lines differ only in
#      the root partition, signed with --key/--cert (sbsign);
#   4. ak-card-pack: the AKCI container (src/proto/card_image.hpp).
#
# --root-only stops after step 2 (the CI check: the root builds and its
# hash tree verifies). --debug adds a static busybox shell on the
# console and sets the image's debug flag. --unsigned leaves the UKIs
# unsigned, for harbor's native card VM only.
#
# Usage: card/build-image.sh --arch arm64|x86_64 --bin-dir DIR --out DIR
#            [--sysroot DIR] [--helm-conf FILE] [--vendor-dir DIR]
#            [--kernel IMAGE] [--stub EFI_STUB] [--key KEY --cert CERT |
#            --unsigned] [--debug [--busybox PATH]] [--root-only]
#            [--init-extra FILE] [--overlay DIR] [--extra-bin FILE ...]
#   --bin-dir  the build tree's src/ (ak-helm, ak-card-init, ak-card-pack
#              for --arch; ak-card-pack runs here, so with a cross build
#              give --pack from a native tree)
#   --sysroot  where --arch's shared libraries live (default /: Ubuntu's
#              multiarch /usr/lib/<triple>)
#   --kernel   the card kernel (harbor/kernel/build.sh --variant card
#              --build): arch/arm64/boot/Image or arch/x86/boot/bzImage
#   --stub     systemd's EFI stub (default /usr/lib/systemd/boot/efi/
#              linux{aa64,x64}.efi.stub)
#   --pack     ak-card-pack to run (default BIN_DIR/ak-card-pack)
#   --init-extra  lines appended to card/init.conf, such as the `link` and
#              `address` lines naming a machine's ports (harbor's card VM); a
#              `roles PART` line there replaces card/init.conf's for PART.
#              For harbor only: a release image takes those lines from the
#              card model's profile (card/build-installer.sh --profile,
#              host-model-profiles task 8), so one image fits every card
#   --overlay  a directory copied over the root before it is sealed:
#              harbor's card VM puts its throwaway certificates and card
#              facts there; a production image has none
#   --extra-bin  a program installed as /usr/bin/NAME with its libraries,
#              repeatable: harbor's card VM adds its fault agent
#              (ak-harbor-card-agent); a production image has none

set -euo pipefail

die() {
    printf 'build-image: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'build-image: %s\n' "$*"; }
warn() { printf 'build-image: warning: %s\n' "$*" >&2; }

card_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=card/lib.sh
source "${card_dir}/lib.sh"
arch=""
bin_dir=""
out=""
sysroot="/"
helm_conf=""
vendor_dir=""
kernel=""
stub=""
key=""
cert=""
unsigned=0
debug=0
busybox="/bin/busybox"
root_only=0
pack=""
init_extra=""
overlay=""
extra_bins=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) arch="$2"; shift 2 ;;
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        --helm-conf) helm_conf="$2"; shift 2 ;;
        --vendor-dir) vendor_dir="$2"; shift 2 ;;
        --kernel) kernel="$2"; shift 2 ;;
        --stub) stub="$2"; shift 2 ;;
        --key) key="$2"; shift 2 ;;
        --cert) cert="$2"; shift 2 ;;
        --unsigned) unsigned=1; shift ;;
        --debug) debug=1; shift ;;
        --busybox) busybox="$2"; shift 2 ;;
        --root-only) root_only=1; shift ;;
        --pack) pack="$2"; shift 2 ;;
        --init-extra) init_extra="$2"; shift 2 ;;
        --overlay) overlay="$2"; shift 2 ;;
        --extra-bin) extra_bins+=("$2"); shift 2 ;;
        -h | --help)
            # Print the comment block after the copyright notice, matched
            # by content rather than by line numbers.
            awk '/^# Builds the BlueField card image/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done

case "${arch}" in
    arm64) triple=aarch64-linux-gnu efi_arch=aa64 elf_machine=AArch64 console=ttyAMA0 ;;
    x86_64) triple=x86_64-linux-gnu efi_arch=x64 elf_machine="X86-64" console=ttyS0 ;;
    *) die "--arch arm64 or x86_64 is required" ;;
esac
[[ -n "${bin_dir}" && -d "${bin_dir}" ]] || die "--bin-dir DIR is required"
[[ -n "${out}" ]] || die "--out DIR is required"
pack="${pack:-${bin_dir}/ak-card-pack}"
if [[ "${root_only}" -eq 0 ]]; then
    [[ -f "${kernel}" ]] || die "--kernel IMAGE is required for a full image"
    [[ -f "${helm_conf}" ]] || die "--helm-conf FILE is required for a full image"
    if [[ "${unsigned}" -eq 0 ]]; then
        [[ -f "${key}" && -f "${cert}" ]] || die "--key and --cert are required (or --unsigned)"
    fi
    stub="${stub:-/usr/lib/systemd/boot/efi/linux${efi_arch}.efi.stub}"
    [[ -f "${stub}" ]] || die "EFI stub not found: ${stub}"
    [[ -x "${pack}" ]] || die "ak-card-pack not found: ${pack}"
fi
for tool in mkfs.erofs veritysetup readelf sha256sum; do
    command -v "${tool}" >/dev/null || die "${tool} not found (DEPENDENCIES.md, card image)"
done

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
root="${out}/rootfs"
rm -rf "${root}"
mkdir -p "${root}"/{proc,sys,dev,run,tmp,sbin,usr/bin,usr/sbin,etc/ak,etc/ak-card,var/lib/ak}
# The store and cache partitions mount under /var/lib/ak (task 6).

# --- 1. the root ------------------------------------------------------------
[[ -f "${bin_dir}/ak-card-init" ]] || die "${bin_dir}/ak-card-init not built"
[[ -f "${bin_dir}/ak-helm" ]] || die "${bin_dir}/ak-helm not built"
install_bin "${bin_dir}/ak-card-init" /sbin/ak-card-init
install_bin "${bin_dir}/ak-helm" /usr/bin/ak-helm
for role in ak-oar-net ak-oar-blk; do
    if [[ -f "${bin_dir}/${role}" ]]; then
        install_bin "${bin_dir}/${role}" "/usr/bin/${role}"
    else
        warn "${role} not built (AK_VFIO_USER=OFF?): left out of the image"
    fi
done
for extra in "${extra_bins[@]+"${extra_bins[@]}"}"; do
    [[ -f "${extra}" ]] || die "--extra-bin ${extra}: no such file"
    install_bin "${extra}" "/usr/bin/$(basename "${extra}")"
done
if [[ -n "${helm_conf}" ]]; then
    install -m 0644 "${helm_conf}" "${root}/etc/ak/helm.conf"
else
    warn "no --helm-conf: the root has no /etc/ak/helm.conf"
fi

conf="${root}/etc/ak-card/init.conf"
cp "${card_dir}/init.conf" "${conf}"
if [[ -n "${init_extra}" ]]; then
    [[ -f "${init_extra}" ]] || die "--init-extra ${init_extra}: no such file"
    # A `roles PART` line there replaces card/init.conf's line for PART
    # (init takes one line per part).
    while read -r word part _; do
        [[ "${word}" == roles ]] && sed -i "/^roles ${part}\( \|\$\)/d" "${conf}"
    done <"${init_extra}"
    cat "${init_extra}" >>"${conf}"
fi

# Vendored files (card/vendor.manifest).
while read -r digest source dest mode service cgroup args; do
    [[ -z "${digest}" || "${digest}" == \#* ]] && continue
    [[ -n "${vendor_dir}" ]] || die "card/vendor.manifest lists ${source}: --vendor-dir is required"
    [[ "${digest}" =~ ^[0-9a-f]{64}$ && "${dest}" == /* && "${mode}" =~ ^[0-7]{3,4}$ ]] ||
        die "card/vendor.manifest: bad line for ${source}"
    [[ -f "${vendor_dir}/${source}" ]] || die "vendored ${source} missing from ${vendor_dir}"
    actual="$(sha256sum "${vendor_dir}/${source}" | cut -d' ' -f1)"
    [[ "${actual}" == "${digest}" ]] || die "vendored ${source}: digest ${actual}, manifest says ${digest}"
    mkdir -p "${root}$(dirname "${dest}")"
    install -m "${mode}" "${vendor_dir}/${source}" "${root}${dest}"
    if readelf -h "${root}${dest}" >/dev/null 2>&1; then
        check_arch "${root}${dest}"
        copy_libs "${root}${dest}"
    fi
    if [[ -n "${service}" ]]; then
        printf 'service %s %s %s %s\n' "${service}" "${cgroup}" "${dest}" "${args}" >>"${conf}"
    fi
done <"${card_dir}/vendor.manifest"

# Drop services whose program is not in the root, and their names from the
# roles lines, which go last so that they follow every service they name
# (vendored ones included; init_config.hpp).
tmp_conf="$(mktemp)"
declare -A dropped=()
roles_lines=()
while IFS= read -r line; do
    read -r directive name _ program _ <<<"${line}"
    if [[ "${directive}" == service && ! -e "${root}${program}" ]]; then
        warn "dropping '${line}': ${program} is not in the root"
        dropped["${name}"]=1
        continue
    fi
    if [[ "${directive}" == roles ]]; then
        roles_lines+=("${line}")
        continue
    fi
    printf '%s\n' "${line}" >>"${tmp_conf}"
done <"${conf}"
for line in "${roles_lines[@]}"; do
    read -r -a words <<<"${line%%#*}"
    kept=("${words[0]}" "${words[1]}")
    for name in "${words[@]:2}"; do
        [[ -n "${dropped[${name}]:-}" ]] || kept+=("${name}")
    done
    printf '%s\n' "${kept[*]}" >>"${tmp_conf}"
done
mv "${tmp_conf}" "${conf}"
chmod 0644 "${conf}"

if [[ "${debug}" -eq 1 ]]; then
    [[ -f "${busybox}" ]] || die "--debug needs a static busybox for ${arch} (--busybox)"
    check_arch "${busybox}"
    readelf -l "${busybox}" | grep -q "program interpreter" && die "${busybox} is not static"
    mkdir -p "${root}/bin"
    install -m 0755 "${busybox}" "${root}/bin/busybox"
    ln -s busybox "${root}/bin/sh"
    printf '\n# Debug image only.\nconsole shell system /bin/sh\n' >>"${conf}"
fi

if [[ -n "${overlay}" ]]; then
    [[ -d "${overlay}" ]] || die "--overlay ${overlay}: not a directory"
    cp -a "${overlay}/." "${root}/"
fi

# --- 2. erofs and dm-verity -------------------------------------------------
# Fixed timestamps, owners and UUID so the same inputs give the same root
# and root hash.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
img="${out}/root.img"
rm -f "${img}"
mkfs.erofs -zlz4hc -T"${SOURCE_DATE_EPOCH}" --all-root \
    -U6b796b61-0000-4000-8000-000000000005 "${img}" "${root}" >/dev/null
data_size="$(stat -c %s "${img}")"
block=4096
data_blocks=$(((data_size + block - 1) / block))
truncate -s $((data_blocks * block)) "${img}"
hash_offset=$((data_blocks * block))
# The salt is the data's own digest: reproducible, and still unique per
# image. No verity superblock: the kernel command line carries every
# parameter, so the hash tree starts exactly at hash_offset, which is
# what the image header and the table's hash start block say.
salt="$(sha256sum "${img}" | cut -d' ' -f1)"
verity_args=(--no-superblock --hash-offset="${hash_offset}" --data-blocks="${data_blocks}"
    --data-block-size="${block}" --hash-block-size="${block}" --hash=sha256 --salt="${salt}")
verity_out="$(veritysetup format "${verity_args[@]}" "${img}" "${img}")"
root_hash="$(awk -F: '/^Root hash:/{gsub(/[ \t]/,"",$2); print $2}' <<<"${verity_out}")"
[[ "${root_hash}" =~ ^[0-9a-f]{64}$ ]] || die "veritysetup gave no root hash"
root_size="$(stat -c %s "${img}")"
if ((root_size % block != 0)); then
    truncate -s $(((root_size + block - 1) / block * block)) "${img}"
    root_size="$(stat -c %s "${img}")"
fi
veritysetup verify "${verity_args[@]}" "${img}" "${img}" "${root_hash}" ||
    die "the hash tree does not verify"
cat >"${out}/root.verity" <<VERITY
data_blocks=${data_blocks}
hash_offset=${hash_offset}
root_size=${root_size}
root_hash=${root_hash}
salt=${salt}
VERITY
log "root ${img}: ${data_blocks} data blocks, hash tree at ${hash_offset}, root hash ${root_hash}"
[[ "${root_only}" -eq 1 ]] && exit 0

# --- 3. the UKIs ------------------------------------------------------------
command -v ukify >/dev/null || die "ukify not found (DEPENDENCIES.md, card image)"
sectors=$((data_blocks * block / 512))
cmdline_for() {
    local part="PARTLABEL=ak-root-$1"
    # ak.debug marks the debug image to helm, which reports it
    # (Requirement 4.2); the command line is signed with the UKI.
    local debug_word=""
    [[ "${debug}" -eq 1 ]] && debug_word=" ak.debug"
    printf '%s' "ro rootfstype=erofs root=/dev/dm-0 init=/sbin/ak-card-init console=${console} panic=10${debug_word}" \
        " dm-mod.waitfor=${part}" \
        " dm-mod.create=\"ak-root,,,ro,0 ${sectors} verity 1 ${part} ${part} ${block} ${block}" \
        " ${data_blocks} ${data_blocks} sha256 ${root_hash} ${salt}\""
}
os_release="${out}/os-release"
printf 'ID=antikythera-card\nNAME="Antikythera card"\nVERSION_ID=%s\n' \
    "$(git -C "${card_dir}" describe --always --dirty 2>/dev/null || echo unknown)" >"${os_release}"
sign_args=()
if [[ "${unsigned}" -eq 0 ]]; then
    sign_args=(--signtool=sbsign --secureboot-private-key="${key}" --secureboot-certificate="${cert}")
else
    warn "--unsigned: for harbor's native card VM only, never a card"
fi
for slot in a b; do
    ukify build --linux="${kernel}" --stub="${stub}" --efi-arch="${efi_arch}" \
        --cmdline="$(cmdline_for "${slot}")" --os-release="@${os_release}" \
        "${sign_args[@]}" --output="${out}/uki-${slot}.efi" >/dev/null
done
log "UKIs ${out}/uki-a.efi and uki-b.efi"

# --- 4. the container -------------------------------------------------------
pack_args=(--uki-a "${out}/uki-a.efi" --uki-b "${out}/uki-b.efi" --root "${img}"
    --hash-offset "${hash_offset}" --root-hash "${root_hash}" --out "${out}/card.img")
[[ "${debug}" -eq 1 ]] && pack_args+=(--debug)
"${pack}" "${pack_args[@]}"
