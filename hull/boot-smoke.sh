#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Boots a signed hull image (hull/build-image.sh) in QEMU under UEFI
# Secure Boot with a software TPM (hull task 10, Requirement 1) and
# checks the chain end to end:
#
#   1. signed with the db key: OVMF loads it with Secure Boot on, the
#      kernel reports Secure Boot and lockdown in confidentiality mode,
#      and hull-init prints a PCR 11 equal to the build's prediction
#      (the image's pcr11 file). With no mailbox in the VM, hull-init then
#      stops the boot at discovery, which is what it must do on a host
#      whose devices are not what the allow-list says;
#   2. one byte of the signed command line changed: refused by firmware;
#   3. signed with a key the firmware does not trust: refused.
#
# The firmware's Secure Boot keys are made here: a fresh PK and KEK, and
# --cert (the image's signing certificate) as the only db entry.
# OVMF_CODE_4M.secboot.fd needs SMM, so the machine is q35 with smm=on.
# -cpu max for 1 GiB pages, which hull-init mounts. TCG, no KVM
# needed; about a minute in all.
#
# Usage: hull/boot-smoke.sh --image-dir DIR --cert CERT
#            [--ovmf-code FILE] [--ovmf-vars FILE] [--timeout SECONDS]

set -euo pipefail

die() {
    printf 'hull-boot-smoke: error: %s\n' "$*" >&2
    exit 1
}
log() { printf 'hull-boot-smoke: %s\n' "$*"; }

dir=""
cert=""
ovmf_code="/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
ovmf_vars="/usr/share/OVMF/OVMF_VARS_4M.fd"
limit=240
while [[ $# -gt 0 ]]; do
    case "$1" in
        --image-dir) dir="$2"; shift 2 ;;
        --cert) cert="$2"; shift 2 ;;
        --ovmf-code) ovmf_code="$2"; shift 2 ;;
        --ovmf-vars) ovmf_vars="$2"; shift 2 ;;
        --timeout) limit="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -f "${dir}/hull.efi" && -f "${dir}/pcr11" ]] || die "--image-dir needs hull.efi and pcr11"
[[ -f "${cert}" ]] || die "--cert CERT (the image's signing certificate) is required"
[[ -f "${ovmf_code}" && -f "${ovmf_vars}" ]] || die "OVMF not found (apt ovmf)"
for tool in qemu-system-x86_64 swtpm virt-fw-vars sbattach sbsign sbverify openssl mkfs.fat \
    mcopy mmd objdump; do
    command -v "${tool}" >/dev/null || die "${tool} not found (DEPENDENCIES.md, hull image)"
done
sbverify --cert "${cert}" "${dir}/hull.efi" >/dev/null 2>&1 ||
    die "${dir}/hull.efi is not signed by ${cert}"

work="$(mktemp -d)"
swtpm_pid=""
cleanup() {
    [[ -n "${swtpm_pid}" ]] && kill "${swtpm_pid}" 2>/dev/null
    rm -rf "${work}"
}
trap cleanup EXIT

# Firmware keys: our own PK and KEK, the image's certificate in db.
owner="6b796b61-0000-4000-8000-00000000000a"
for k in pk kek other; do
    openssl req -quiet -newkey rsa:2048 -nodes -keyout "${work}/${k}.key" -new -x509 \
        -sha256 -days 1 -subj "/CN=hull boot-smoke ${k}/" -out "${work}/${k}.crt" 2>/dev/null
done
virt-fw-vars --input "${ovmf_vars}" --output "${work}/vars.fd" \
    --set-pk "${owner}" "${work}/pk.crt" --add-kek "${owner}" "${work}/kek.crt" \
    --add-db "${owner}" "${cert}" --secure-boot >/dev/null 2>&1 ||
    die "virt-fw-vars could not enroll the keys"

# The tampered and foreign-signed copies.
unsigned="${work}/unsigned.efi"
cp "${dir}/hull.efi" "${unsigned}"
sbattach --remove "${unsigned}" >/dev/null
sbsign --key "${work}/other.key" --cert "${work}/other.crt" --output "${work}/foreign.efi" \
    "${unsigned}" >/dev/null 2>&1
cp "${dir}/hull.efi" "${work}/tampered.efi"
cmdline_off="$(objdump -h "${dir}/hull.efi" | awk '$2 == ".cmdline" {print $6}')"
[[ -n "${cmdline_off}" ]] || die "no .cmdline section in ${dir}/hull.efi"
cmdline_off=$((16#${cmdline_off}))
# "console" -> "Console": still a valid PE, no longer the signed bytes.
printf 'C' | dd of="${work}/tampered.efi" bs=1 seek="${cmdline_off}" conv=notrunc status=none

esp_for() {
    local efi="$1" img="$2"
    rm -f "${img}"
    truncate -s 64M "${img}"
    mkfs.fat -F 32 "${img}" >/dev/null
    mmd -i "${img}" ::/EFI ::/EFI/BOOT
    mcopy -i "${img}" "${efi}" ::/EFI/BOOT/BOOTX64.EFI
}

# Boots `efi` and logs the console to `logf`, stopping early once the
# console shows `stop` (an extended regex): a refused image leaves OVMF
# retrying its boot options until the time limit otherwise.
boot() {
    local efi="$1" logf="$2" stop="$3"
    esp_for "${efi}" "${work}/esp.img"
    cp "${work}/vars.fd" "${work}/vars-run.fd"
    rm -rf "${work}/tpm"
    mkdir -p "${work}/tpm"
    swtpm socket --tpm2 --tpmstate dir="${work}/tpm" \
        --ctrl type=unixio,path="${work}/swtpm.sock" --terminate >/dev/null 2>&1 &
    swtpm_pid=$!
    for _ in $(seq 50); do
        [[ -S "${work}/swtpm.sock" ]] && break
        sleep 0.1
    done
    timeout "${limit}" qemu-system-x86_64 -machine q35,smm=on -cpu max -m 2048 -smp 2 \
        -global driver=cfi.pflash01,property=secure,value=on \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=${ovmf_code}" \
        -drive "if=pflash,format=raw,unit=1,file=${work}/vars-run.fd" \
        -chardev "socket,id=chrtpm,path=${work}/swtpm.sock" \
        -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
        -drive "file=${work}/esp.img,format=raw,if=none,id=esp" \
        -device virtio-blk-pci,drive=esp,bootindex=1 \
        -nographic -no-reboot -nic none >"${logf}" 2>&1 &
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
    kill "${swtpm_pid}" 2>/dev/null || true
    wait "${swtpm_pid}" 2>/dev/null || true
    swtpm_pid=""
    rm -f "${work}/swtpm.sock"
}

expect() {
    grep -q -- "$2" "$1" || {
        tr -d '\r' <"$1" | tail -n 60
        die "$3"
    }
}

want_pcr="$(cat "${dir}/pcr11")"
boot "${dir}/hull.efi" "${work}/signed.log" "Rebooting in|end Kernel panic"
expect "${work}/signed.log" "Secure boot enabled" "the signed image did not boot under Secure Boot"
expect "${work}/signed.log" "Kernel is locked down from Kernel configuration" \
    "the kernel is not locked down"
expect "${work}/signed.log" "hull-init: PCR 11 sha256 " "hull-init printed no PCR 11"
got_pcr="$(tr -d '\r' <"${work}/signed.log" | sed -n 's/.*hull-init: PCR 11 sha256 \([0-9a-f]*\).*/\1/p' | head -n 1)"
[[ "${got_pcr}" == "${want_pcr}" ]] ||
    die "PCR 11 is ${got_pcr}, the build predicted ${want_pcr}"
expect "${work}/signed.log" "hull-init: mailbox: no function" "hull-init did not stop at discovery"
log "signed image booted under Secure Boot, locked down, PCR 11 ${got_pcr} as predicted"

for case in tampered foreign; do
    boot "${work}/${case}.efi" "${work}/${case}.log" "Access Denied|Linux version"
    if grep -q "Linux version" "${work}/${case}.log"; then
        tr -d '\r' <"${work}/${case}.log" | tail -n 40
        die "the ${case} image was not refused by Secure Boot"
    fi
    expect "${work}/${case}.log" "Access Denied" "the firmware did not say why the ${case} image failed"
    log "the ${case} image is refused by Secure Boot"
done
