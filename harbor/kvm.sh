#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor's kvm mode (.kiro/specs/helm-kvm-guests/ Requirement 12, task 12):
# one cardless server as an L1 VM on nested KVM. L1 boots its helm disk
# under UEFI Secure Boot with a software TPM, and hull on it starts the
# helm group as Cloud Hypervisor guests, which is the same thing harbor
# does on L0, one level down.
#
#   L0
#   └── server L1   q35 + vIOMMU, OVMF Secure Boot, swtpm, nested KVM
#         helm disk   virtio-blk 00:04.0 (boot; passed to the active guest)
#         control     virtio-net 00:03.0 on QEMU's user network
#                     (passed to the active guest; L0 is 10.0.2.2)
#         hull        hull-init, hull-agent, the helm group under
#                     Cloud Hypervisor, every guest from the slot's image
#         NVMe drive  QEMU nvme 00:05.0  } build --storage-vm only: passed
#         storage net virtio-net 00:06.0 } to storage VM 1
#                     (.kiro/specs/storage-vm-nvme/ task 13), the NIC on
#                     a user network of its own, 10.0.3.0/24
#
# Commands (all take --run DIR, default harbor/.run/kvm):
#
#   keys          throwaway keys in DIR/keys: the helm image signing key
#                 and the controller command key. Prints the CMake
#                 arguments the build tree needs: hull-agent and hull-init
#                 only verify with keys compiled in
#   build --bin-dir DIR --linux SRC [-j N] [--seat-cpus LIST]
#                 [--seat-memory MIB] [--mem SIZE] [--cpus N]
#                 [--storage-vm [--storage-vm-cpus LIST]
#                  [--storage-vm-memory MIB]]
#       everything L1 boots: a throwaway PKI and the helm guest's
#       helm.conf (controller 10.0.2.2:7443), the helm guest image
#       (hull/build-helm-guest.sh) with its descriptor signed by the image
#       key, the hull image for a `profile kvm` hull.conf signed for
#       Secure Boot, and the host installer holding both. --bin-dir is a
#       build tree's src/ configured with the `keys` arguments.
#       --storage-vm adds storage VM 1 (storage-vm-nvme task 13): its
#       image (hull/build-storage-vm.sh, so --bin-dir needs
#       AK_VFIO_USER=ON with SPDK for ak-storage-vm, and ak-storage-relay)
#       signed with the same image key, hull.conf's storage-vm lines with
#       L1's NVMe drive and second NIC passed to it, the relay in the hull image and the
#       image in both slots; L1 grows to 8G and 6 vCPUs unless --mem and
#       --cpus say otherwise
#   install       boot the installer against a blank helm disk: it writes
#                 both slots and the ak-helm-a/b entries and powers off;
#                 then the VM's firmware gets its Secure Boot keys
#   up            start swtpm and L1, which boots the helm disk's slot A
#   down          stop L1 and swtpm
#   wait REGEX [SECONDS]   wait for a line on L1's console
#   console       print L1's console so far
#   cmdline       print L1's QEMU command line
#   smoke         the per-change check: install, up, then on L1's console
#                 slot A's hull image (its predicted PCR 11), hull-agent
#                 starting the kvm host, helm guest 1 promoted and its
#                 helm connected to the mailbox; with --storage-vm also
#                 storage VM 1's image matched, booted under Cloud
#                 Hypervisor with the drive, oar-blk serving inside it
#                 and its heartbeat reaching hull; then down
#
# Needs /dev/kvm on L0 with nested virtualization (harbor/check-host.sh):
# without it L1 runs on TCG, which boots hull but cannot run its guests.
# The controller, enrollment, tenants, faults and migrations are task
# 12's later scenarios, which drive these commands.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

run="${RUN_DIR}/kvm"
boot_timeout_s="${KVM_BOOT_TIMEOUT_S:-900}"
install_timeout_s="${KVM_INSTALL_TIMEOUT_S:-900}"
# antikythera's vendor GUID (helm/card_placement.hpp) owns the enrolled keys.
key_owner="3c5e1a7d-8b42-4f6e-a1d9-5b0c7e2f9a14"
control_mac="52:54:00:4b:00:03"

args=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --run) run="$2"; shift 2 ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) args+=("$1"); shift ;;
    esac
done
set -- "${args[@]+"${args[@]}"}"
[[ $# -gt 0 ]] || { usage_from_header "${BASH_SOURCE[0]}" >&2; exit 2; }
command="$1"
shift

keys="${run}/keys"
env_file() { printf '%s\n' "${run}/kvm.env"; }
load_env() {
    [[ -f "$(env_file)" ]] || die "$(env_file) missing: run 'harbor/kvm.sh build' first"
    # shellcheck source=/dev/null
    source "$(env_file)"
}

first_file() {
    local f
    for f in "$@"; do [[ -f "${f}" ]] && { printf '%s\n' "${f}"; return 0; }; done
    return 1
}

# An Ed25519 key's raw public key in hex, as AK_*_KEYS name it.
ed25519_hex() {
    openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'
}

# Signs a host image descriptor in place: Ed25519 over bytes [0, 0x40),
# the signature in the last 64 (proto/host_image.hpp), as the release
# pipeline does with the real key.
sign_descriptor() {
    local file="$1" key="$2" tmp
    [[ "$(stat -c %s "${file}")" -eq 128 ]] || die "${file} is not a 128-byte host image descriptor"
    tmp="$(mktemp -d)"
    head -c 64 "${file}" >"${tmp}/signed"
    openssl pkeyutl -sign -rawin -inkey "${key}" -in "${tmp}/signed" -out "${tmp}/sig"
    [[ "$(stat -c %s "${tmp}/sig")" -eq 64 ]] || die "openssl wrote no Ed25519 signature"
    cat "${tmp}/signed" "${tmp}/sig" >"${file}"
    rm -rf "${tmp}"
}

cmd_keys() {
    mkdir -p "${keys}"
    local k
    for k in image controller; do
        [[ -f "${keys}/${k}.pem" ]] ||
            openssl genpkey -algorithm ed25519 -out "${keys}/${k}.pem" 2>/dev/null
        chmod 0600 "${keys}/${k}.pem"
    done
    printf -- '-DAK_HELM_IMAGE_KEYS=1:%s -DAK_HULL_CONTROLLER_KEYS=1:%s\n' \
        "$(ed25519_hex "${keys}/image.pem")" "$(ed25519_hex "${keys}/controller.pem")"
}

cmd_build() {
    local bin_dir="" linux="" jobs seat_cpus="1" seat_memory=1024 mem="" cpus=""
    local storage_vm=0 sv_cpus="2,3,4" sv_memory=2048
    jobs="$(nproc)"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --bin-dir) bin_dir="$2"; shift 2 ;;
            --linux) linux="$2"; shift 2 ;;
            -j) jobs="$2"; shift 2 ;;
            --seat-cpus) seat_cpus="$2"; shift 2 ;;
            --seat-memory) seat_memory="$2"; shift 2 ;;
            --mem) mem="$2"; shift 2 ;;
            --cpus) cpus="$2"; shift 2 ;;
            --storage-vm) storage_vm=1; shift ;;
            --storage-vm-cpus) sv_cpus="$2"; shift 2 ;;
            --storage-vm-memory) sv_memory="$2"; shift 2 ;;
            *) die "build: unknown argument: $1" ;;
        esac
    done
    [[ -n "${bin_dir}" && -n "${linux}" ]] || die "build: --bin-dir DIR and --linux SRC are required"
    [[ -f "${keys}/image.pem" && -f "${keys}/controller.pem" ]] ||
        die "no keys in ${keys}: run 'harbor/kvm.sh keys' and build with its arguments"
    local b
    local bins=(hull-init hull-agent ak-host-install ak-card-init ak-helm ak-image-pack)
    ((storage_vm)) && bins+=(ak-storage-vm ak-storage-relay)
    for b in "${bins[@]}"; do
        [[ -f "${bin_dir}/${b}" ]] || die "${bin_dir}/${b} not built"
    done
    if ((storage_vm)); then
        mem="${mem:-8G}"
        cpus="${cpus:-6}"
    else
        mem="${mem:-4G}"
        cpus="${cpus:-4}"
    fi
    # The key is a string in both binaries: a tree built without the
    # `keys` arguments would boot to "no helm image keys compiled in".
    local image_hex
    image_hex="$(ed25519_hex "${keys}/image.pem")"
    for b in hull-init hull-agent; do
        grep -aq "1:${image_hex}" "${bin_dir}/${b}" ||
            die "${bin_dir}/${b} was not built with this run's keys ('harbor/kvm.sh keys')"
    done
    [[ "${seat_memory}" =~ ^[0-9]+$ ]] || die "--seat-memory takes MiB"
    [[ "${sv_memory}" =~ ^[0-9]+$ ]] || die "--storage-vm-memory takes MiB"
    local tool
    for tool in openssl virt-fw-vars swtpm mcopy sgdisk ukify sbsign; do
        command -v "${tool}" >/dev/null || die "${tool} not found (harbor/deps.sh system)"
    done
    mkdir -p "${run}"

    # --- the helm guest: PKI, helm.conf, image, signed descriptor ---------
    local pki="${run}/pki" etc="${run}/helm-etc" ec
    mkdir -p "${pki}"
    if [[ ! -f "${pki}/ca.pem" ]]; then
        ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30)
        openssl req -x509 "${ec[@]}" -subj "/CN=harbor kvm CA" \
            -keyout "${pki}/ca.key" -out "${pki}/ca.pem" 2>/dev/null
        for who in server-7 controller; do
            openssl req "${ec[@]}" -subj "/CN=${who}" -keyout "${pki}/${who}.key" \
                -out "${pki}/${who}.csr" 2>/dev/null
            openssl x509 -req -in "${pki}/${who}.csr" -CA "${pki}/ca.pem" -CAkey "${pki}/ca.key" \
                -CAcreateserial -days 30 -out "${pki}/${who}.pem" \
                -extfile <(printf 'subjectAltName=IP:10.0.2.2,DNS:%s\n' "${who}") 2>/dev/null
            rm -f "${pki}/${who}.csr"
        done
        chmod 0600 "${pki}"/*.key
    fi
    rm -rf "${etc}"
    mkdir -p "${etc}"
    install -m 0644 "${pki}/ca.pem" "${pki}/server-7.pem" "${etc}/"
    install -m 0600 "${pki}/server-7.key" "${etc}/"
    cat >"${etc}/helm.conf" <<CONF
server-id 7
profile kvm
controller 10.0.2.2:7443
controller-name controller
ca /etc/ak/ca.pem
cert /etc/ak/server-7.pem
key /etc/ak/server-7.key
audit-log /run/helm-audit.log
master-key ephemeral
mailbox-vsock 1024
CONF
    # The control port, by the MAC L1's QEMU gives it, on QEMU's user
    # network with L0 at 10.0.2.2.
    printf 'link %s ctl0\naddress ctl0 10.0.2.15/24 via 10.0.2.2\n' "${control_mac}" \
        >"${run}/helm-init-extra.conf"
    "${REPO_DIR}/hull/build-helm-guest.sh" --bin-dir "${bin_dir}" --etc "${etc}" \
        --linux "${linux}" --init-extra "${run}/helm-init-extra.conf" --out "${run}/helm-guest" \
        -j "${jobs}"
    sign_descriptor "${run}/helm-guest/helm-guest.raw.akhi.raw" "${keys}/image.pem"

    # --- the storage VM image (--storage-vm) --------------------------------
    # One image for every storage VM, verified by hull with the helm
    # image keys (hull/storage_vm_supervisor.hpp), so this run's image key
    # signs it too.
    local installer_sv=()
    if ((storage_vm)); then
        "${REPO_DIR}/hull/build-storage-vm.sh" --bin-dir "${bin_dir}" --linux "${linux}" \
            --out "${run}/storage-vm" -j "${jobs}"
        sign_descriptor "${run}/storage-vm/storage-vm.raw.akhi.raw" "${keys}/image.pem"
        installer_sv=(--storage-vm "${run}/storage-vm/storage-vm.raw"
            --storage-vm-descriptor "${run}/storage-vm/storage-vm.raw.akhi.raw")
    fi

    # --- the hull image ----------------------------------------------------
    local db="${run}/db"
    if [[ ! -f "${db}.crt" ]]; then
        openssl req -quiet -newkey rsa:2048 -nodes -keyout "${db}.key" -new -x509 -sha256 \
            -days 30 -subj "/CN=harbor kvm db/" -out "${db}.crt" 2>/dev/null
    fi
    # The helm disk and the control port at fixed addresses on L1's root
    # bus (cmd_up), each alone in its IOMMU group.
    cat >"${run}/hull.conf" <<CONF
server-id cmdline
profile kvm
helm-guest cpus ${seat_cpus} memory ${seat_memory}
helm-control-port pci 0000:00:03.0
helm-disk pci 0000:00:04.0
CONF
    local pages=$(((seat_memory + 1023) / 1024 + 1))
    if ((storage_vm)); then
        # Slot 4 and two functions, as hull/storage-vm-smoke.sh's; the
        # drive and the storage network function are L1's 00:05.0 and
        # 00:06.0 (l1_args), each alone in its IOMMU group on the root bus.
        cat >>"${run}/hull.conf" <<CONF
storage-vm 1 cpus ${sv_cpus} memory ${sv_memory} slot 4 functions 2
storage-vm-drive 1 pci 0000:00:05.0
storage-vm-net 1 pci 0000:00:06.0 address 10.0.3.15/24 gateway 10.0.3.2
CONF
        pages=$((pages + (sv_memory + 1023) / 1024))
    fi
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --out "${run}/kernel-hull" --variant hull \
        --build -j "${jobs}"
    head -c 4096 /dev/zero >"${run}/guest-firmware"
    "${REPO_DIR}/hull/build-image.sh" --bin-dir "${bin_dir}" \
        --kernel "${run}/kernel-hull/arch/x86/boot/bzImage" --hull-conf "${run}/hull.conf" \
        --guest-firmware "${run}/guest-firmware" --key "${db}.key" --cert "${db}.crt" \
        --cmdline-extra "hugepages=${pages} hull.server_id=7" --vmm-stderr --out "${run}/hull-image"

    # --- the installer -----------------------------------------------------
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --out "${run}/kernel-installer" \
        --variant host-installer --build -j "${jobs}"
    "${REPO_DIR}/hull/build-installer.sh" --bin-dir "${bin_dir}" \
        --hull-image-dir "${run}/hull-image" --helm-guest "${run}/helm-guest/helm-guest.raw" \
        --helm-guest-descriptor "${run}/helm-guest/helm-guest.raw.akhi.raw" \
        "${installer_sv[@]+"${installer_sv[@]}"}" --out "${run}/installer" --initramfs-only

    local qemu accel="tcg" fw_code fw_vars
    qemu="$(qemu_bin)"
    [[ -n "${qemu}" ]] || die "QEMU not found (harbor/deps.sh qemu)"
    [[ -w /dev/kvm ]] && accel="kvm"
    fw_code="$(first_file /usr/share/OVMF/OVMF_CODE_4M.secboot.fd /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd)" ||
        die "OVMF with Secure Boot not found (apt install ovmf)"
    fw_vars="$(first_file /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/edk2/ovmf/OVMF_VARS.fd)" ||
        die "OVMF variables not found"
    {
        printf 'KVM_QEMU=%q\nKVM_ACCEL=%q\n' "${qemu}" "${accel}"
        printf 'KVM_FW_CODE=%q\nKVM_FW_VARS=%q\n' "${fw_code}" "${fw_vars}"
        printf 'KVM_MEM=%q\nKVM_CPUS=%q\n' "${mem}" "${cpus}"
        printf 'KVM_STORAGE_VM=%q\n' "${storage_vm}"
    } >"$(env_file)"
    log "kvm mode built in ${run} (L1 on ${accel})"
}

pid_running() { [[ -f "${run}/$1.pid" ]] && kill -0 "$(cat "${run}/$1.pid")" 2>/dev/null; }

# L1's QEMU command line, one argument per line. $1 is "install" (the
# installer as OVMF's direct kernel boot) or "boot" (the helm disk alone,
# with the TPM).
l1_args() {
    local accel_args=(-accel tcg) cpu=max
    if [[ "${KVM_ACCEL}" == kvm ]]; then
        accel_args=(-accel kvm)
        cpu=host
    fi
    local a=(
        -name harbor-kvm-l1
        -machine "q35,kernel-irqchip=split" "${accel_args[@]}" -cpu "${cpu}"
        -smp "${KVM_CPUS}" -m "${KVM_MEM}"
        # aw-bits=48: q35 puts 64-bit BARs above 2^39, QEMU's default
        # IOMMU width, and Cloud Hypervisor maps the helm disk's BARs for
        # peer-to-peer; at 39 bits that map fails with EINVAL.
        -device "intel-iommu,intremap=on,caching-mode=on,device-iotlb=off,aw-bits=48"
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=${KVM_FW_CODE}"
        -drive "if=pflash,format=raw,unit=1,file=${run}/vars.fd"
        # iommu_platform=on (modern devices only, hence disable-legacy):
        # hull passes both functions through to the helm guest by VFIO,
        # so they DMA to IOVAs (the guest's physical addresses) that only
        # the IOMMU maps to L1 memory. A QEMU virtio device bypasses the
        # vIOMMU unless told otherwise; the helm guest's first read of
        # its disk then never completes.
        -netdev "user,id=ctl"
        -device "virtio-net-pci,netdev=ctl,mac=${control_mac},bus=pcie.0,addr=0x3,disable-legacy=on,iommu_platform=on"
        -drive "file=${run}/helm-disk.img,format=raw,if=none,id=helm"
        -device "virtio-blk-pci,drive=helm,bus=pcie.0,addr=0x4,disable-legacy=on,iommu_platform=on"
    )
    if [[ "${KVM_STORAGE_VM:-0}" == 1 ]]; then
        # Storage VM 1's drive and NIC, both passed through by VFIO: the
        # storage VM's SPDK drives the NVMe from user space (an emulated
        # NVMe device honours the vIOMMU on its own), its kernel the NIC
        # (iommu_platform=on, as the helm guest's).
        a+=(-drive "file=${run}/storage-drive.img,format=raw,if=none,id=sv1d0"
            -device "nvme,serial=aksvdrive0,drive=sv1d0,bus=pcie.0,addr=0x5"
            -netdev "user,id=sv1n,net=10.0.3.0/24,restrict=on"
            -device "virtio-net-pci,netdev=sv1n,bus=pcie.0,addr=0x6,disable-legacy=on,iommu_platform=on")
    fi
    a+=(
        -display none -no-reboot -monitor none
        -serial "file:${run}/console.log"
    )
    if [[ "$1" == install ]]; then
        a+=(-kernel "${run}/kernel-installer/arch/x86/boot/bzImage"
            -initrd "${run}/installer/installer.cpio.gz"
            -append "console=ttyS0,115200 panic=10 rdinit=/init -- --disk /dev/vda")
    else
        a+=(-chardev "socket,id=chrtpm,path=${run}/swtpm.sock"
            -tpmdev "emulator,id=tpm0,chardev=chrtpm" -device "tpm-crb,tpmdev=tpm0")
    fi
    printf '%s\n' "${a[@]}"
}

cmd_cmdline() {
    load_env
    printf '%q ' "${KVM_QEMU}"
    l1_args boot | while IFS= read -r a; do printf '%q ' "${a}"; done
    printf '\n'
}

wait_console() {
    local regex="$1" timeout="${2:-${boot_timeout_s}}" deadline
    deadline=$((SECONDS + timeout))
    while ! tr -d '\r' <"${run}/console.log" 2>/dev/null | grep -aEq -- "${regex}"; do
        ((SECONDS < deadline)) || die "L1: no '${regex}' on the console after ${timeout} s"
        pid_running l1 || die "L1 exited before '${regex}' (see ${run}/console.log)"
        sleep 2
    done
}

cmd_install() {
    load_env
    pid_running l1 && die "L1 is running: 'harbor/kvm.sh down' first"
    rm -f "${run}/helm-disk.img" "${run}/storage-drive.img" "${run}/console.log"
    truncate -s 10G "${run}/helm-disk.img"
    [[ "${KVM_STORAGE_VM:-0}" == 1 ]] && truncate -s 1G "${run}/storage-drive.img"
    cp "${KVM_FW_VARS}" "${run}/vars.fd"
    local a=()
    mapfile -t a < <(l1_args install)
    "${KVM_QEMU}" "${a[@]}" >"${run}/qemu.log" 2>&1 &
    printf '%s\n' "$!" >"${run}/l1.pid"
    local deadline=$((SECONDS + install_timeout_s))
    while pid_running l1; do
        if ((SECONDS >= deadline)); then
            kill "$(cat "${run}/l1.pid")" 2>/dev/null || true
            die "the installer did not finish in ${install_timeout_s} s"
        fi
        sleep 2
    done
    rm -f "${run}/l1.pid"
    grep -aq "ak-host-install: done; powering down" "${run}/console.log" ||
        die "the installer stopped early (see ${run}/console.log)"
    grep -aq "first in BootOrder" "${run}/console.log" || die "the installer wrote no boot entries"
    # Secure Boot on now, over the entries the installer wrote: the hull
    # image's certificate as PK, KEK and the only db entry.
    virt-fw-vars --input "${run}/vars.fd" --output "${run}/vars-sb.fd" \
        --set-pk "${key_owner}" "${run}/db.crt" --add-kek "${key_owner}" "${run}/db.crt" \
        --add-db "${key_owner}" "${run}/db.crt" --secure-boot >/dev/null
    mv "${run}/vars-sb.fd" "${run}/vars.fd"
    mv "${run}/console.log" "${run}/install.log"
    log "installed: both slots and the boot entries written, Secure Boot on"
}

cmd_up() {
    load_env
    pid_running l1 && { log "L1 already running"; return 0; }
    [[ -f "${run}/helm-disk.img" ]] || die "no helm disk: run 'harbor/kvm.sh install' first"
    if ! pid_running swtpm; then
        mkdir -p "${run}/tpm"
        rm -f "${run}/swtpm.sock"
        swtpm socket --tpm2 --tpmstate dir="${run}/tpm" \
            --ctrl type=unixio,path="${run}/swtpm.sock" --terminate >"${run}/swtpm.log" 2>&1 &
        printf '%s\n' "$!" >"${run}/swtpm.pid"
        for _ in $(seq 50); do
            [[ -S "${run}/swtpm.sock" ]] && break
            sleep 0.1
        done
        [[ -S "${run}/swtpm.sock" ]] || die "swtpm did not start (see ${run}/swtpm.log)"
    fi
    : >"${run}/console.log"
    local a=()
    mapfile -t a < <(l1_args boot)
    "${KVM_QEMU}" "${a[@]}" >"${run}/qemu.log" 2>&1 &
    printf '%s\n' "$!" >"${run}/l1.pid"
    log "L1 started (${KVM_ACCEL}); console ${run}/console.log"
}

cmd_down() {
    local p
    for p in l1 swtpm; do
        if pid_running "${p}"; then
            kill "$(cat "${run}/${p}.pid")" 2>/dev/null || true
        fi
        rm -f "${run}/${p}.pid"
    done
    log "L1 stopped"
}

# On a failed smoke, the end of L1's console goes to stdout: hull's
# lines, Cloud Hypervisor's stderr and the helm guest's own serial
# console (the debug image's --vmm-stderr), so a CI log shows why
# without the artifact.
smoke_exit() {
    local rc=$?
    if ((rc != 0)) && [[ -f "${run}/console.log" ]]; then
        # hull's own lines first, from the whole console: a guest's boot
        # log can push the one that says why out of the tail.
        log "L1 console, every hull and storage relay line:"
        tr -d '\r' <"${run}/console.log" |
            grep -aoE "(hull-init|hull-agent|ak-storage-relay): .*" | head -n 200 || true
        log "L1 console, last 300 lines:"
        tr -d '\r' <"${run}/console.log" | grep -av "Could not get VFIO IRQ info" | tail -n 300
    fi
    cmd_down
}

cmd_smoke() {
    load_env
    [[ "${KVM_ACCEL}" == kvm ]] ||
        die "smoke needs /dev/kvm with nested virtualization: L1's hull runs Cloud Hypervisor"
    trap smoke_exit EXIT
    cmd_install
    cmd_up
    local pcr11
    pcr11="$(cat "${run}/hull-image/pcr11")"
    wait_console "hull-init: PCR 11 sha256 ${pcr11}"
    log "ok: Secure Boot booted slot A's hull image (PCR 11 ${pcr11})"
    wait_console "hull-init: helm guest image version .* matches its descriptor"
    wait_console "hull-agent: kvm, server 7"
    log "ok: hull-agent runs the kvm host"
    wait_console "hull-agent: helm guest 1 active"
    log "ok: helm guest 1 booted and was promoted"
    wait_console "hull-agent: helm mailbox: connected"
    log "ok: its helm dialled the mailbox"
    if [[ "${KVM_STORAGE_VM:-0}" == 1 ]]; then
        # hull-init prints its image check before the agent starts, so
        # it is on the console by now.
        wait_console "hull-init: storage VM 1 image version .* matches its descriptor" 10
        log "ok: slot A's storage VM image matches its descriptor"
        wait_console "hull-agent: storage VM 1 up"
        log "ok: storage VM 1 booted under Cloud Hypervisor"
        wait_console "ak-storage-vm: drive .* is nvme0n1"
        wait_console "ak-storage-vm: storage VM 1, slot 4, 2 function\\(s\\), 1 drive\\(s\\)"
        wait_console "ak-storage-vm: storage network on .* 10.0.3.15/24"
        # The drive is blank: SPDK opens it, and oar-blk leaves it
        # unassigned (never formatted) until the controller assigns it,
        # so the serving line counts no drives.
        wait_console "ak-storage-vm: drive nvme0n1 .*no volume store, unassigned"
        wait_console "ak-storage-vm: .*function\\(s\\), 0 drive\\(s\\), .*serving"
        log "ok: oar-blk serves in it, with L1's NVMe drive under SPDK"
        wait_console "hull-agent: storage VM 1 heartbeat"
        log "ok: its heartbeat reaches hull"
    fi
    log "kvm smoke passed"
}

case "${command}" in
    keys) cmd_keys "$@" ;;
    build) cmd_build "$@" ;;
    install) cmd_install "$@" ;;
    up) cmd_up "$@" ;;
    down) cmd_down "$@" ;;
    wait) [[ $# -ge 1 ]] || die "wait REGEX [SECONDS]"; load_env; wait_console "$@" ;;
    console) tr -d '\r' <"${run}/console.log" ;;
    cmdline) cmd_cmdline ;;
    smoke) cmd_smoke "$@" ;;
    *) die "unknown command: ${command} (see --help)" ;;
esac
