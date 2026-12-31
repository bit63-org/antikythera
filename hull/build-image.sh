#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds hull's host image (.kiro/specs/hull-host-agent/ Requirement 1,
# task 10): one signed Unified Kernel Image holding the strict kernel, the
# initramfs that is the host's whole read-only root, and the command line.
#
#   1. stage the root: hull-init as /init, hull-agent (and, when
#      hull.conf has storage-vm lines or there is no hull.conf,
#      ak-storage-relay), Cloud Hypervisor (checked against the pinned
#      v54.0 digest), the tenant guest firmware (or harbor's tenant kernel
#      and initramfs), with --hull-conf the allow-list as
#      /etc/hull/hull.conf, and the shared
#      libraries the binaries need. No shell, no sshd, no package
#      manager (Requirement 1.4): the build fails if one is staged;
#   2. a reproducible cpio of it (hull/mkcpio.py), zstd-compressed;
#   3. the UKI (ukify): kernel, initramfs, command line, os-release,
#      signed for Secure Boot with --key/--cert (sbsign);
#   4. pcr11: the PCR 11 value systemd's stub will leave in the TPM
#      (hull/pcr11.py), which hull-init prints at boot.
#
# The command line is the fixed part of Requirement 2.4 (strict IOMMU,
# no ATS, 1 GiB pages) plus --cmdline-extra for what depends on the
# machine (hugepages=N, isolated guest cores, hull.server_id=; with --release
# none of these: the model profile's hugepages and guest-cpus lines and the
# frame give them). Under Secure Boot
# the stub ignores any command line the boot loader passes, so this is
# the whole of it. Arguments after the kernel's `--` reach hull-init,
# which passes `--firmware` on to the agent: that is how the agent learns
# where the guest firmware is (or `--kernel` and `--initramfs`).
#
# One image boots every server model (.kiro/specs/host-model-profiles/
# Requirement 1, task 9): without --hull-conf the image carries no
# allow-list and hull-init takes it from the model profile the measured
# Provisioning frame names. --hull-conf bakes one in for harbor and
# development, and only a tree configured with AK_BAKED_HOST_CONFIG=ON
# (the default) has a hull-init that reads it; the build refuses a
# --hull-conf its hull-init would ignore. --release is what the release
# pipeline passes: it refuses everything per-model or test-only
# (--hull-conf, --provisioning, --unsigned, --vmm-stderr, --guest-kernel)
# and a tree whose hull-init would read a baked hull.conf, so a release
# image starts only with a profile.
#
# Usage: hull/build-image.sh --bin-dir DIR --kernel BZIMAGE [--hull-conf FILE]
#            (--guest-firmware FILE | --guest-kernel FILE [--guest-initramfs FILE])
#            --out DIR
#            (--key KEY --cert CERT | --unsigned)
#            [--cloud-hypervisor FILE] [--cmdline-extra TEXT]
#            [--console DEV] [--stub EFI_STUB] [--sysroot DIR] [--vmm-stderr]
#            [--provisioning FILE] [--release]
#            [--storage-vm FILE --storage-vm-descriptor FILE]
#   --bin-dir          the build tree's src/ (hull-init, hull-agent;
#                      ak-storage-relay for a hull.conf with storage VMs)
#   --kernel           harbor/kernel/build.sh --variant hull --build's
#                      arch/x86/boot/bzImage (or hull-packet's)
#   --hull-conf        an allow-list (src/hull/host_setup.hpp) baked into
#                      the image: harbor and development only
#   --guest-firmware   the firmware Cloud Hypervisor boots tenants with,
#                      passed to the agent as --firmware
#   --guest-kernel     instead, a kernel tenants boot directly (harbor: a
#                      PVH vmlinux, with its command line built in), with
#                      --guest-initramfs as its initramfs
#   --cloud-hypervisor default harbor/.prefix's (harbor/deps.sh ch); a
#                      hull.conf with storage VMs needs the patched build
#                      (hull/cloud-hypervisor/build.sh, CH_AK_DIR)
#   --unsigned         for tests only: Secure Boot refuses the image
#   --vmm-stderr       the VMMs' errors, and each helm guest's serial, on
#                      the console (harbor's kvm mode)
#   --provisioning     a provisioning frame (proto/provisioning.hpp) as
#                      /etc/hull/provisioning, for hull.conf's `server-id
#                      file /etc/hull/provisioning`: harbor's kvm service VM
#                      case (hull-host-agent task 12f), whose layout no boot
#                      function can carry on a kvm host. hull-init
#                      measures it into PCR 15 before reading it
#   --release          a release image: see above. Needs BIN_DIR/../
#                      CMakeCache.txt to show AK_BAKED_HOST_CONFIG=OFF
#   --storage-vm       the hull-storage variant (storage-vm-nvme
#                      Requirement 19.6, task 19e): a BlueField-2 host
#                      whose oar-blk runs in storage VMs boots over UEFI
#                      HTTP Boot, which fetches one file, so the storage
#                      VM image (hull/build-storage-vm.sh's storage-vm.raw)
#                      and --storage-vm-descriptor (its signed descriptor)
#                      go into the initramfs at /.extra/sysext/, where
#                      hull.conf's storage-vm lines look by default, and
#                      are measured into PCR 11 with hull. Needs the
#                      patched Cloud Hypervisor and ak-storage-relay. The
#                      image is hull-storage.efi; a release builds it as
#                      a second hull release line
#
# Output in --out: hull.efi (the image; hull-storage.efi with
# --storage-vm), initramfs.cpio.zst, cmdline,
# pcr11 and SHA256SUMS. Same inputs and SOURCE_DATE_EPOCH give the same
# initramfs, the same unsigned UKI and so the same PCR 11; only the
# signature differs between builds (sbsign's PKCS#7 carries a signing
# time), and the stub does not measure it.

set -euo pipefail

hull_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${hull_dir}/.." && pwd)"
# shellcheck source=harbor/lib.sh
source "${repo}/harbor/lib.sh"
# shellcheck source=card/lib.sh
source "${repo}/card/lib.sh"
# After harbor/lib.sh, whose own die/log/warn these replace.
die() {
    printf 'hull-image: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'hull-image: %s\n' "$*"; }
warn() { printf 'hull-image: warning: %s\n' "$*" >&2; }

bin_dir=""
kernel=""
hull_conf=""
guest_firmware="" guest_kernel="" guest_initramfs="" agent_payload=""
out=""
key=""
cert=""
unsigned=0
cloud_hypervisor="${CH_DIR}/cloud-hypervisor"
cmdline_extra=""
vmm_stderr=0
provisioning=""
release=0
storage_vm="" storage_vm_descriptor=""
console="ttyS0,115200"
stub="/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
# Read by card/lib.sh's install_bin and copy_libs.
# shellcheck disable=SC2034
sysroot="/" triple=x86_64-linux-gnu arch=x86_64 elf_machine="X86-64"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --kernel) kernel="$2"; shift 2 ;;
        --hull-conf) hull_conf="$2"; shift 2 ;;
        --guest-firmware) guest_firmware="$2"; shift 2 ;;
        --guest-kernel) guest_kernel="$2"; shift 2 ;;
        --guest-initramfs) guest_initramfs="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --key) key="$2"; shift 2 ;;
        --cert) cert="$2"; shift 2 ;;
        --unsigned) unsigned=1; shift ;;
        --cloud-hypervisor) cloud_hypervisor="$2"; shift 2 ;;
        --cmdline-extra) cmdline_extra="$2"; shift 2 ;;
        --vmm-stderr) vmm_stderr=1; shift ;;
        --provisioning) provisioning="$2"; shift 2 ;;
        --release) release=1; shift ;;
        --storage-vm) storage_vm="$2"; shift 2 ;;
        --storage-vm-descriptor) storage_vm_descriptor="$2"; shift 2 ;;
        --console) console="$2"; shift 2 ;;
        --stub) stub="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        -h | --help)
            # The comment block after the copyright notice, matched by
            # content rather than by line numbers.
            awk '/^# Builds hull.s host image/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done

[[ -n "${bin_dir}" && -d "${bin_dir}" ]] || die "--bin-dir DIR is required"
[[ -f "${kernel}" ]] || die "--kernel BZIMAGE is required"
[[ -z "${hull_conf}" || -f "${hull_conf}" ]] || die "--hull-conf ${hull_conf}: no such file"
# Whether this tree's hull-init reads a baked hull.conf
# (src/CMakeLists.txt AK_BAKED_HOST_CONFIG; ON when the cache predates it).
baked="unknown"
if [[ -f "${bin_dir}/../CMakeCache.txt" ]]; then
    baked="$(sed -n 's/^AK_BAKED_HOST_CONFIG:BOOL=//p' "${bin_dir}/../CMakeCache.txt")"
    case "${baked}" in
        ON | on | TRUE | true | 1 | YES | yes) baked=ON ;;
        "") baked=ON ;;
        *) baked=OFF ;;
    esac
fi
# Whether this tree's hull can run storage VMs at all: only with
# AK_HOST_STORAGE_VM (cardless-host-option task 6), which kconfig writes
# into the tree's generated/ak/autoconf.hpp; a tree from before that
# option always could.
storage_vms=yes
if grep -Eqs '^#define AK_HOST_STORAGE_VM 0$' "${bin_dir}/../generated/ak/autoconf.hpp"; then
    storage_vms=no
fi
[[ -z "${storage_vm}" || "${storage_vms}" == yes ]] ||
    die "--storage-vm: ${bin_dir}/.. is built without AK_HOST_STORAGE_VM"
if [[ "${release}" -eq 1 ]]; then
    for opt in "hull-conf:${hull_conf}" "provisioning:${provisioning}" \
        "guest-kernel:${guest_kernel}"; do
        [[ -z "${opt#*:}" ]] || die "--release: no --${opt%%:*} (a release image has nothing per model or per test)"
    done
    [[ "${unsigned}" -eq 0 ]] || die "--release: no --unsigned"
    [[ "${vmm_stderr}" -eq 0 ]] || die "--release: no --vmm-stderr"
    case " ${cmdline_extra} " in
        *" hull.server_id="*) die "--release: no hull.server_id= (the server ID comes from the frame)" ;;
    esac
    # host-model-profiles Requirement 7: pages and guest cores are per
    # model, so they come from the profile's hugepages and guest-cpus lines.
    case " ${cmdline_extra} " in
        *" hugepages="* | *" isolcpus="*)
            die "--release: no hugepages= or isolcpus= (the model profile's hugepages and guest-cpus lines set them)" ;;
    esac
    [[ "${baked}" == OFF ]] ||
        die "--release: ${bin_dir}/.. must be configured with -DAK_BAKED_HOST_CONFIG=OFF (is ${baked})"
elif [[ -n "${hull_conf}" && "${baked}" == OFF ]]; then
    die "--hull-conf: ${bin_dir}/.. has AK_BAKED_HOST_CONFIG=OFF, so its hull-init ignores a baked hull.conf"
fi
[[ -z "${provisioning}" || -f "${provisioning}" ]] ||
    die "--provisioning ${provisioning}: no such file"
if [[ -n "${guest_kernel}" ]]; then
    [[ -z "${guest_firmware}" ]] || die "--guest-firmware and --guest-kernel are exclusive"
    [[ -f "${guest_kernel}" ]] || die "--guest-kernel ${guest_kernel}: no such file"
    [[ -z "${guest_initramfs}" || -f "${guest_initramfs}" ]] ||
        die "--guest-initramfs ${guest_initramfs}: no such file"
else
    [[ -z "${guest_initramfs}" ]] || die "--guest-initramfs needs --guest-kernel"
    [[ -f "${guest_firmware}" ]] || die "--guest-firmware FILE (or --guest-kernel) is required"
fi
if [[ -n "${storage_vm}" || -n "${storage_vm_descriptor}" ]]; then
    [[ -f "${storage_vm}" ]] || die "--storage-vm FILE: no such file (${storage_vm:-none given})"
    [[ -f "${storage_vm_descriptor}" ]] ||
        die "--storage-vm-descriptor FILE: no such file (${storage_vm_descriptor:-none given})"
fi
[[ -n "${out}" ]] || die "--out DIR is required"
if [[ "${unsigned}" -eq 0 ]]; then
    [[ -f "${key}" && -f "${cert}" ]] || die "--key and --cert are required (or --unsigned)"
fi
[[ -f "${stub}" ]] || die "EFI stub not found: ${stub} (systemd-boot-efi)"
[[ -f "${cloud_hypervisor}" ]] || die "Cloud Hypervisor not found: ${cloud_hypervisor} (harbor/deps.sh ch)"
for tool in ukify zstd readelf sha256sum python3; do
    command -v "${tool}" >/dev/null || die "${tool} not found (DEPENDENCIES.md, hull image)"
done
[[ "${unsigned}" -eq 1 ]] || command -v sbsign >/dev/null || die "sbsign not found (sbsigntool)"
case "${cmdline_extra}" in
    *--*) die "--cmdline-extra may not contain '--': the agent's arguments are fixed" ;;
esac

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
root="${out}/rootfs"
rm -rf "${root}"
mkdir -p "${root}"/{proc,sys,dev,run,etc/hull,usr/bin,usr/lib/hull}

# --- 1. the root ------------------------------------------------------------
for b in hull-init hull-agent; do
    [[ -f "${bin_dir}/${b}" ]] || die "${bin_dir}/${b} not built"
done
install_bin "${bin_dir}/hull-init" /init
install_bin "${bin_dir}/hull-agent" /usr/bin/hull-agent
# Storage VMs (storage-vm-nvme task 5): hull-agent starts one relay per
# storage VM from its default --storage-relay path.
# Without a baked hull.conf, a model's profile may name storage VMs, so
# the relay is always there, unless the tree's hull cannot run any.
has_storage_vms=no
[[ -n "${hull_conf}" ]] && grep -Eq '^[[:space:]]*storage-vm[[:space:]]' "${hull_conf}" &&
    has_storage_vms=yes
[[ -n "${storage_vm}" ]] && has_storage_vms=yes
if [[ "${has_storage_vms}" == yes || (-z "${hull_conf}" && "${storage_vms}" == yes) ]]; then
    [[ -f "${bin_dir}/ak-storage-relay" ]] ||
        die "${hull_conf:-a profile image} may have storage VMs: ${bin_dir}/ak-storage-relay not built"
    install_bin "${bin_dir}/ak-storage-relay" /usr/sbin/ak-storage-relay
fi

# The pinned upstream release, or the pinned build with the storage VM's
# patches (hull/cloud-hypervisor/build.sh), which a hull.conf with storage
# VMs needs: their memory windows and notify device are the patches'.
ch_sum="$(sha256sum "${cloud_hypervisor}" | cut -d' ' -f1)"
if [[ "${has_storage_vms}" == yes ]]; then
    [[ "${ch_sum}" == "${CH_AK_BIN_SHA256}" ]] ||
        die "${hull_conf:-the hull-storage image} has storage VMs: ${cloud_hypervisor} (SHA-256 ${ch_sum}) is not the patched Cloud Hypervisor ${CH_PIN_VERSION} (${CH_AK_BIN_SHA256}; hull/cloud-hypervisor/build.sh)"
else
    [[ "${ch_sum}" == "${CH_BIN_SHA256}" || "${ch_sum}" == "${CH_AK_BIN_SHA256}" ]] ||
        die "${cloud_hypervisor}: SHA-256 ${ch_sum}, not Cloud Hypervisor ${CH_PIN_VERSION}'s ${CH_BIN_SHA256} or its patched build's ${CH_AK_BIN_SHA256}"
fi
install -m 0755 "${cloud_hypervisor}" "${root}/usr/bin/cloud-hypervisor"
readelf -l "${root}/usr/bin/cloud-hypervisor" | grep -q "program interpreter" &&
    die "${cloud_hypervisor} is not the static build"
if [[ -n "${guest_kernel}" ]]; then
    install -m 0644 "${guest_kernel}" "${root}/usr/lib/hull/guest-kernel"
    agent_payload=" --kernel /usr/lib/hull/guest-kernel"
    if [[ -n "${guest_initramfs}" ]]; then
        install -m 0644 "${guest_initramfs}" "${root}/usr/lib/hull/guest-initramfs"
        agent_payload+=" --initramfs /usr/lib/hull/guest-initramfs"
    fi
else
    install -m 0644 "${guest_firmware}" "${root}/usr/lib/hull/guest-firmware"
    agent_payload=" --firmware /usr/lib/hull/guest-firmware"
fi
[[ -n "${hull_conf}" ]] && install -m 0644 "${hull_conf}" "${root}/etc/hull/hull.conf"
[[ -n "${provisioning}" ]] && install -m 0600 "${provisioning}" "${root}/etc/hull/provisioning"
# The hull-storage variant: the storage VM image and its descriptor where
# src/hull/storage_vm_config.hpp's default_storage_vm_image names them. On
# a kvm host systemd-stub puts them there from the ESP; here they are
# part of the initramfs, so PCR 11 covers them.
image_name=hull.efi
if [[ -n "${storage_vm}" ]]; then
    mkdir -p "${root}/.extra/sysext"
    install -m 0644 "${storage_vm}" "${root}/.extra/sysext/storage-vm.raw"
    install -m 0644 "${storage_vm_descriptor}" "${root}/.extra/sysext/storage-vm.raw.akhi.raw"
    image_name=hull-storage.efi
fi

# Requirement 1.4, checked rather than trusted: nothing a shell, remote
# login or package manager would need made it in.
for forbidden in bin/sh bin/bash usr/bin/sh usr/bin/bash bin/busybox usr/bin/busybox \
    usr/sbin/sshd usr/bin/apt usr/bin/dpkg usr/bin/rpm; do
    [[ ! -e "${root}/${forbidden}" ]] || die "/${forbidden} is in the root (Requirement 1.4)"
done

# --- 2. the initramfs -------------------------------------------------------
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
cpio="${out}/initramfs.cpio"
python3 -I "${hull_dir}/mkcpio.py" --root "${root}" --out "${cpio}" \
    --node dev/console:0600:c:5:1 --node dev/null:0666:c:1:3
rm -f "${cpio}.zst"
zstd -q -19 --rm "${cpio}" -o "${cpio}.zst"
log "initramfs ${cpio}.zst: $(stat -c %s "${cpio}.zst") bytes"

# --- 3. the UKI -------------------------------------------------------------
# hugepagesz=1G: without it x86 has no 1 GiB hstate and hull-init cannot
# mount /dev/hugepages; the page count (hugepages=N) is per machine.
cmdline="console=${console} panic=10 intel_iommu=on iommu.strict=1 pci=noats hugepagesz=1G"
[[ -n "${cmdline_extra}" ]] && cmdline+=" ${cmdline_extra}"
cmdline+=" --${agent_payload}"
((vmm_stderr)) && cmdline+=" --vmm-stderr"
printf '%s' "${cmdline}" >"${out}/cmdline"
os_release="${out}/os-release"
printf 'ID=antikythera-hull\nNAME="Antikythera hull"\nVERSION_ID=%s\n' \
    "$(git -C "${repo}" describe --always --dirty 2>/dev/null || echo unknown)" >"${os_release}"
[[ -n "${storage_vm}" ]] && printf 'VARIANT_ID=storage\n' >>"${os_release}"
sign_args=()
if [[ "${unsigned}" -eq 0 ]]; then
    sign_args=(--signtool=sbsign --secureboot-private-key="${key}" --secureboot-certificate="${cert}")
else
    warn "--unsigned: Secure Boot will refuse this image; for tests only"
fi
uki="${out}/${image_name}"
rm -f "${out}/hull.efi" "${out}/hull-storage.efi"
ukify build --linux="${kernel}" --initrd="${cpio}.zst" --stub="${stub}" --efi-arch=x64 \
    --cmdline="${cmdline}" --os-release="@${os_release}" \
    "${sign_args[@]}" --output="${uki}" >/dev/null
[[ -f "${uki}" ]] || die "ukify wrote no image"

# --- 4. the measurement -----------------------------------------------------
python3 -I "${hull_dir}/pcr11.py" "${uki}" >"${out}/pcr11"
(cd "${out}" && sha256sum "${image_name}" initramfs.cpio.zst cmdline pcr11 >SHA256SUMS)
log "UKI ${uki}, PCR 11 $(cat "${out}/pcr11")"
