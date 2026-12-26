#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Runs a kvm host's installer against a blank disk in QEMU under UEFI,
# then boots what it wrote (helm-kvm-guests task 10c):
#
#   1. the installer (OVMF's direct kernel boot of the host-installer
#      kernel with hull/build-installer.sh's initramfs) partitions a blank
#      virtio disk, writes both slots, writes the ak-helm-a and ak-helm-b
#      boot entries into the VM's UEFI variables and powers off;
#   2. the table has the four helm disk partitions, ak-helm-state is ext4
#      and each slot on the ESP holds hull.efi, the helm guest image and
#      its descriptor byte for byte;
#   3. the VM boots again from the disk alone, through the entries the
#      installer wrote: systemd-stub passes slot A's extra files into the
#      initrd and measures them into PCR 13, and hull-init prints the PCR
#      11 the build predicted, finds the helm guest image matching its
#      descriptor and a non-zero PCR 13, then stops at the kvm profile
#      (its supervisor joins hull-init in task 5b);
#   4. a reinstall with --keep-store leaves the sealed store and
#      ak-helm-state as they were, and one without wipes them.
#
# The hull image must be built with a `profile kvm` hull.conf. Secure
# Boot stays off here (hull/boot-smoke.sh covers it): OVMF without keys,
# so the unsigned boot of step 1 and the signed image of step 3 both run.
# TCG, no KVM needed; a few minutes in all.
#
# Usage: hull/install-smoke.sh --hull-image-dir DIR --installer-dir DIR
#            --installer-kernel BZIMAGE --helm-guest IMAGE
#            [--ovmf-code FILE] [--ovmf-vars FILE] [--timeout SECONDS]

set -euo pipefail

die() {
    printf 'host-install-smoke: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'host-install-smoke: %s\n' "$*"; }

image_dir="" installer_dir="" installer_kernel="" helm_guest=""
ovmf_code="/usr/share/OVMF/OVMF_CODE_4M.fd"
ovmf_vars="/usr/share/OVMF/OVMF_VARS_4M.fd"
limit=300
while [[ $# -gt 0 ]]; do
    case "$1" in
        --hull-image-dir) image_dir="$2"; shift 2 ;;
        --installer-dir) installer_dir="$2"; shift 2 ;;
        --installer-kernel) installer_kernel="$2"; shift 2 ;;
        --helm-guest) helm_guest="$2"; shift 2 ;;
        --ovmf-code) ovmf_code="$2"; shift 2 ;;
        --ovmf-vars) ovmf_vars="$2"; shift 2 ;;
        --timeout) limit="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -f "${image_dir}/hull.efi" && -f "${image_dir}/pcr11" ]] || die "--hull-image-dir needs hull.efi and pcr11"
[[ -f "${installer_dir}/installer.cpio.gz" ]] || die "--installer-dir needs installer.cpio.gz"
[[ -f "${installer_kernel}" ]] || die "--installer-kernel BZIMAGE is required"
[[ -f "${helm_guest}" && -f "${helm_guest}.akhi.raw" ]] ||
    die "--helm-guest IMAGE (with IMAGE.akhi.raw beside it) is required"
[[ -f "${ovmf_code}" && -f "${ovmf_vars}" ]] || die "OVMF not found (apt ovmf)"
for tool in qemu-system-x86_64 swtpm sgdisk mcopy; do
    command -v "${tool}" >/dev/null || die "${tool} not found"
done

work="$(mktemp -d)"
swtpm_pid=""
cleanup() {
    [[ -n "${swtpm_pid}" ]] && kill "${swtpm_pid}" 2>/dev/null
    rm -rf "${work}"
}
trap cleanup EXIT
disk="${work}/helm-disk.img"
truncate -s 10G "${disk}"
cp "${ovmf_vars}" "${work}/vars.fd"

# Runs QEMU with the helm disk and the VM's variables, logging the
# console to `logf` and stopping once it shows `stop` (an extended regex)
# or the VM powers off.
run() {
    local logf="$1" stop="$2"
    shift 2
    timeout "${limit}" qemu-system-x86_64 -machine q35 -cpu max -m 2048 -smp 2 \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=${ovmf_code}" \
        -drive "if=pflash,format=raw,unit=1,file=${work}/vars.fd" \
        -drive "file=${disk},format=raw,if=none,id=helm" -device virtio-blk-pci,drive=helm \
        -nographic -no-reboot -nic none "$@" >"${logf}" 2>&1 &
    local qemu_pid=$!
    while kill -0 "${qemu_pid}" 2>/dev/null; do
        if grep -Eq -- "${stop}" "${logf}"; then
            sleep 1
            kill "${qemu_pid}" 2>/dev/null || true
            break
        fi
        sleep 1
    done
    wait "${qemu_pid}" 2>/dev/null || true
}

expect() {
    grep -q -- "$2" "$1" || {
        tr -d '\r' <"$1" | tail -n 60
        die "$3"
    }
}

install() {
    run "${work}/install.log" "ak-host-install: (done|FAILED)" \
        -kernel "${installer_kernel}" -initrd "${installer_dir}/installer.cpio.gz" \
        -append "console=ttyS0,115200 panic=10 rdinit=/init -- --disk /dev/vda $*"
    expect "${work}/install.log" "ak-host-install: done; powering down" "the installer did not finish"
}

# Byte offset and size of partition $1 (1-based) from sgdisk.
part() {
    sgdisk -i "$1" "${disk}" | awk '
        /First sector:/ {f=$3} /Last sector:/ {l=$3}
        END {print f*512, (l-f+1)*512}'
}

install
expect "${work}/install.log" "first in BootOrder" "the installer wrote no boot entries"
log "installer finished"
names="$(sgdisk -p "${disk}" | awk '/^ +[0-9]/ {print $NF}' | tr '\n' ' ')"
[[ "${names}" == "ak-helm-esp ak-helm-store ak-helm-state ak-helm-cache " ]] ||
    die "unexpected partitions: ${names}"
ext4_magic() {
    local off
    read -r off _ < <(part 3)
    dd if="${disk}" bs=1 skip="$((off + 1080))" count=2 status=none | od -An -tx1 | tr -d ' '
}
[[ "$(ext4_magic)" == 53ef ]] || die "ak-helm-state is not ext4"
read -r esp _ < <(part 1)
for slot in a b; do
    extra="::/EFI/ak/hull-${slot}.efi.extra.d"
    cmp <(mcopy -n -i "${disk}@@${esp}" "::/EFI/ak/hull-${slot}.efi" - ) "${image_dir}/hull.efi" ||
        die "slot ${slot} does not hold hull.efi"
    cmp <(mcopy -n -i "${disk}@@${esp}" "${extra}/helm-guest.raw" - ) "${helm_guest}" ||
        die "slot ${slot} does not hold the helm guest image"
    cmp <(mcopy -n -i "${disk}@@${esp}" "${extra}/helm-guest.raw.akhi.raw" - ) \
        "${helm_guest}.akhi.raw" || die "slot ${slot} does not hold the descriptor"
done
log "table, ak-helm-state and both slots verified"

# The disk's own boot, through the installer's entries, with a TPM.
mkdir -p "${work}/tpm"
swtpm socket --tpm2 --tpmstate dir="${work}/tpm" \
    --ctrl type=unixio,path="${work}/swtpm.sock" --terminate >/dev/null 2>&1 &
swtpm_pid=$!
for _ in $(seq 50); do
    [[ -S "${work}/swtpm.sock" ]] && break
    sleep 0.1
done
run "${work}/boot.log" "Rebooting in|end Kernel panic" \
    -chardev "socket,id=chrtpm,path=${work}/swtpm.sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0
kill "${swtpm_pid}" 2>/dev/null || true
wait "${swtpm_pid}" 2>/dev/null || true
swtpm_pid=""
want_pcr="$(cat "${image_dir}/pcr11")"
expect "${work}/boot.log" "hull-init: PCR 11 sha256 ${want_pcr}" \
    "the disk did not boot slot A's hull image (PCR 11 ${want_pcr})"
expect "${work}/boot.log" "hull-init: helm guest image version .* matches its descriptor" \
    "hull-init did not find the slot's helm guest image"
pcr13="$(tr -d '\r' <"${work}/boot.log" | sed -n 's/.*hull-init: PCR 13 sha256 \([0-9a-f]*\).*/\1/p' | head -n 1)"
[[ -n "${pcr13}" && "${pcr13}" != "$(printf '0%.0s' $(seq 64))" ]] ||
    die "PCR 13 does not measure the helm guest image (${pcr13:-not printed})"
# A build without helm image keys (CI's) stops there; with them, hull-init
# goes on to the agent, which this disk's guest-less QEMU cannot satisfy.
expect "${work}/boot.log" "profile kvm: no helm image keys compiled in" \
    "hull-init did not stop at the kvm profile for want of helm image keys"
log "the disk boots slot A; the helm guest image is delivered, matched and in PCR 13 ${pcr13}"

read -r store _ < <(part 2)
read -r state _ < <(part 3)
printf 'AKSTORE-MARK' | dd of="${disk}" bs=1 seek="${store}" conv=notrunc status=none
printf 'AKSTATE-MARK' | dd of="${disk}" bs=1 seek="${state}" conv=notrunc status=none
mark_at() { dd if="${disk}" bs=1 skip="$1" count=12 status=none | tr -d '\0'; }
install --keep-store
[[ "$(mark_at "${store}")" == AKSTORE-MARK ]] || die "--keep-store wiped the store"
[[ "$(mark_at "${state}")" == AKSTATE-MARK ]] || die "--keep-store wiped ak-helm-state"
[[ "$(ext4_magic)" == 53ef ]] || die "--keep-store lost ak-helm-state's filesystem"
install
[[ "$(mark_at "${store}")" != AKSTORE-MARK ]] || die "a reinstall without --keep-store left the store"
[[ "$(mark_at "${state}")" != AKSTATE-MARK ]] || die "a reinstall without --keep-store left ak-helm-state"
log "the store and ak-helm-state are kept only with --keep-store"
