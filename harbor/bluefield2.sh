#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor's bluefield2 mode (.kiro/specs/bluefield2-control-card/
# Requirement 9.1-9.4, task 10): the card is a VM, the server's host is an
# L1 VM, and ak-bmc-sim (harbor/bmc_sim.py) is the server's BMC, which
# powers the card with the host the way the slot powers a BlueField-2.
#
#   L0
#   ├── card VM   UEFI Secure Boot, eMMC with the real layout, OOB on br-dc
#   │     NICs ═══ unix-socket pairs ═══╗  host port, mailbox, guest NICs
#   ├── host L1   q35 + IOMMU, OVMF, host port first in boot order
#   └── ak-bmc-sim  Redfish power, BIOS jobs, AC recovery, coupled power
#
# Commands (all take --run DIR, default harbor/.run/bf2):
#
#   prepare --image-dir DIR --installer EFI --cert CRT --pki DIR [options]
#       a blank 16 GiB eMMC, install media holding the signed factory
#       installer, card UEFI variables with CRT enrolled as PK, KEK and db
#       (Secure Boot on), the BMC's TLS key from DIR (harbor/bf2/build.sh's
#       pki, whose certificate the card's helm pins), and bf2.env
#         --arch x86_64|arm64   card architecture (default x86_64: native,
#                               KVM when /dev/kvm exists; arm64 runs TCG)
#         --card-cpus N --card-mem SIZE   default 8 and 16G (Requirement 9.1)
#         --host-cpus N --host-mem SIZE   default 4 and 8G
#         --guest-nics N         guest NIC functions present at boot (2)
#         --root-ports N         spare root ports for hot-plug (8)
#         --warm-reset keep|reset   the card on a host restart (keep)
#         --host-disk FILE       a disk for the host behind the host port
#         --oob-bridge NAME|none the card's OOB bridge (br-dc if it exists)
#         --host-cert CRT        Secure Boot on the host too, with CRT as its
#                                PK, KEK and db (the hull image's signer)
#         --host-tpm             a TPM 2.0 in the host (swtpm)
#         --host-mailbox virtio|e1000e   the host's mailbox function
#                                (virtio); e1000e for hull's packet mailbox
#         --storage-vm           storage VM 1's functions in the host: a
#                                blank 1 GiB NVMe drive and one more card
#                                function, its storage network (vm.sh)
#   install       boot the card from the install media: ak-card-install
#                 partitions the eMMC, writes both slots and the boot
#                 entries, and powers off; then the BMC credentials file
#                 goes into ak-state, where an operator's would (debugfs),
#                 for helm to seal on its first start
#   up            start ak-bmc-sim (both VMs off, as after AC is applied)
#   power on|off|restart   a Redfish reset, as kythira's redfish driver sends
#   bmc JSON      one control request to ak-bmc-sim (see bmc_sim.py), e.g.
#                 '{"op":"ac","present":false}'
#   nic add|del NAME   hot-plug a guest NIC into the host (QMP), wired to one
#                 of the card's spare NICs
#   wait card|host REGEX [SECONDS]   wait for a line on a VM's console
#   cmdline card|host   print a VM's QEMU command line
#   smoke         the per-change check: install, power on, the card boots
#                 its eMMC under Secure Boot to helm, hot-plug and unplug a
#                 guest NIC, a warm reset keeps the card, power off stops both
#   faults        task 11's faults that need no controller, on the combined
#                 card: a card reset under a running host, the BMC
#                 unreachable, host firmware drift (both park the host
#                 until fixed), cold start by AC loss, and both slots
#                 refused (OOB fallback, then a reinstall); with
#                 BF2_BMC_TIME_SCALE scaling ak-bmc-sim's delays
#   hull-boot --hull-dir DIR --pki DIR --controller BIN [--load] [--guests]
#                 the host boots hull from the card (dpu-profiles
#                 Requirement 4, Clark's carrier choice of 2026-12-25): a
#                 test controller (BIN, ak-test-controller, signing with
#                 DIR's controller-ed25519.pem) assigns DIR's hull.efi
#                 (harbor/bf2/build.sh --hull) with the model profile
#                 DIR/profiles/harbor-bf2/profile, the boot layer
#                 (bf2/boot_layer.py) serves both, the card's helm fetches
#                 them and serves the image to the host's UEFI HTTP Boot;
#                 under Secure Boot the host's PCR 11 must match the
#                 build's pcr11, hull-init must measure the provisioning
#                 frame and the profile it asks helm for over the mailbox
#                 into PCR 15 before using them, and take its allow-list
#                 from the profile (host-model-profiles task 10). At the
#                 end the controller assigns the same image with the
#                 profile of models/harbor-bf2-one and power-cycles the
#                 host, which must boot the other model from the same
#                 image: the same PCR 11, the other profile, one guest
#                 NIC function. Needs prepare --host-cert and --host-tpm,
#                 and the host's virtio-net mailbox (the default).
#                 --load then runs task 11's load test (Requirement 6.7)
#                 with hull up: the controller times vm-status commands,
#                 which helm relays to hull over the mailbox, first with
#                 the card idle and then with every CPU of the data roles'
#                 cgroups (oar-net, oar-blk) spinning through the fault
#                 agent; each must come back before helm's command
#                 timeout with the controller link up throughout, helm
#                 not restarted and the card not reset. Needs the agent,
#                 as role-faults does. --guests first runs two tenants
#                 on hull, one guest NIC function each, which ping each
#                 other through the card's oar-net (task 11, guests);
#                 with both running, a host power-off is refused (the
#                 drain), helm is crashed and restarted in place, keeps
#                 both guests' functions instead of cleaning them, and
#                 refuses the power-off again, with the guests' pings
#                 never waiting long for a reply (task 12, Requirement
#                 8.4-8.5); needs a KVM host (nested KVM for hull's VMs)
#                 and the agent. --migrate (with --guests) then moves the
#                 server to the split placement and back, the same guests
#                 running and checked in each (split's steps, Requirement
#                 8)
#   storage-vm --hull-dir DIR --pki DIR --controller BIN
#                 the host_storage placement (storage-vm-nvme task 19f,
#                 Requirement 19): helm and oar-net on the card, oar-blk
#                 only in storage VM 1 on the host. A test controller
#                 (BIN) sends a host-storage card_placement, which helm
#                 keeps for the card's next boot; a host power cycle boots
#                 the card as host-storage (helm, and oar-net with the
#                 storage function's representor on VLAN 30 of its uplink
#                 p1, no oar-blk), the controller assigns DIR's hull-
#                 storage.efi (harbor/bf2/build.sh --storage-vm's
#                 OUT/hull-storage) with models/harbor-bf2-storage's
#                 profile, and the host boots it as hull-boot's does. hull
#                 checks the storage VM image the UKI carries and boots
#                 storage VM 1 under Cloud Hypervisor with the host's NVMe
#                 drive and the card's storage function; oar-blk in it
#                 formats the drive and serves; helm's slot 4 opens its
#                 sideband to the storage VM over the host port (sideband
#                 frames hull only forwards); an ARP request on VLAN 30
#                 from p1's far end (bf2/storage_net.py) is answered by the
#                 storage VM. Then the controller creates VM 1 and a 1 GiB
#                 volume and attaches it as NVMe on the storage VM's
#                 function 0: helm prepares it over that sideband, hull
#                 boots the tenant through its relay, and the tenant times
#                 I/O to it (ak-harbor-tenant). Needs prepare --storage-vm,
#                 --host-cert, --host-tpm, --host-cpus 6 and a KVM host
#                 (nested KVM for the storage VM and the tenant)
#   role-faults   task 11's faults inside the card, through the fault
#                 agent in harbor's card image (src/harbor/card_agent.hpp):
#                 helm crashes, the data role (oar-net) is killed, and it
#                 runs out of its cgroup's memory. Each time ak-card-init
#                 restarts only that service, helm opens the data role's
#                 new sideband, and the host keeps running. Needs a card
#                 image built with ak-oar-net (AK_VFIO_USER) and the agent,
#                 and the card on QEMU's user network
#   split --pki DIR --controller BIN
#                 the move between placements both ways (task 12,
#                 Requirements 8.2-8.3): the controller sends a split
#                 card_placement, the data card and its cable are
#                 installed (a second card VM, the guest NICs its
#                 functions), and a host power cycle boots the card as
#                 the control card, which opens the data card's oar-net
#                 over the cable; then combined again, the data card
#                 removed, and another power cycle brings oar-net back on
#                 the card. Needs a card image built with ak-oar-net
#   card-update --update-dir DIR --pki DIR --controller BIN
#                 the card's own image update and its decommission (task
#                 11): a test controller assigns DIR's card.img (harbor/
#                 bf2/build.sh's OUT/image-update), helm writes the
#                 inactive slot with nothing restarted, a host power cycle
#                 boots it on trial, keep_image makes it the primary (the
#                 next power cycle boots it again), then helm carries out
#                 a decommission and forgets its identity
#   down          power off and stop ak-bmc-sim
#
# The scenarios of tasks 11 and 12 drive these commands. What the card's
# helm does with the functions (mailbox, HTTP boot, guests) is ak-helm's
# bluefield2 profile; with no controller listening on L0's port 7443 it
# keeps the host parked and retries its link.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

bf2="${HARBOR_DIR}/bf2"
run="${RUN_DIR}/bf2"
# The owner GUID of the enrolled keys: antikythera's vendor GUID
# (helm/card_placement.hpp).
key_owner="3c5e1a7d-8b42-4f6e-a1d9-5b0c7e2f9a14"
install_timeout_s="${BF2_INSTALL_TIMEOUT_S:-3600}"
boot_timeout_s="${BF2_BOOT_TIMEOUT_S:-1800}"
# The card serials the split placement names: the card's (card.facts in
# harbor/bf2/build.sh's image) and the data card's, which runs no helm.
card_serial=HARBOR-BF2-0 data_serial=HARBOR-BF2-1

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

env_file() { printf '%s\n' "${run}/bf2.env"; }
load_env() {
    [[ -f "$(env_file)" ]] || die "$(env_file) missing: run 'harbor/bluefield2.sh prepare' first"
    # shellcheck source=/dev/null
    source "$(env_file)"
}

# First existing file of the arguments.
first_file() {
    local f
    for f in "$@"; do [[ -f "${f}" ]] && { printf '%s\n' "${f}"; return 0; }; done
    return 1
}

qemu_for() {
    if [[ "$1" == arm64 ]]; then
        if [[ -x "${PREFIX}/bin/qemu-system-aarch64" ]]; then
            printf '%s\n' "${PREFIX}/bin/qemu-system-aarch64"
        else
            command -v qemu-system-aarch64 || true
        fi
    else
        qemu_bin
    fi
}

cmd_prepare() {
    local image_dir="" installer="" cert="" arch="x86_64" card_cpus=8 card_mem="16G"
    local host_cpus=4 host_mem="8G" guest_nics=2 root_ports=8 warm_reset="keep"
    local host_disk="" oob="auto" pki="" host_cert="" host_tpm="no" host_mailbox="virtio"
    local storage_vm="no"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --image-dir) image_dir="$2"; shift 2 ;;
            --installer) installer="$2"; shift 2 ;;
            --cert) cert="$2"; shift 2 ;;
            --arch) arch="$2"; shift 2 ;;
            --card-cpus) card_cpus="$2"; shift 2 ;;
            --card-mem) card_mem="$2"; shift 2 ;;
            --host-cpus) host_cpus="$2"; shift 2 ;;
            --host-mem) host_mem="$2"; shift 2 ;;
            --guest-nics) guest_nics="$2"; shift 2 ;;
            --root-ports) root_ports="$2"; shift 2 ;;
            --warm-reset) warm_reset="$2"; shift 2 ;;
            --host-disk) host_disk="$2"; shift 2 ;;
            --oob-bridge) oob="$2"; shift 2 ;;
            --pki) pki="$2"; shift 2 ;;
            --host-cert) host_cert="$2"; shift 2 ;;
            --host-tpm) host_tpm="yes"; shift ;;
            --host-mailbox) host_mailbox="$2"; shift 2 ;;
            --storage-vm) storage_vm="yes"; shift ;;
            *) die "prepare: unknown argument: $1" ;;
        esac
    done
    [[ "${arch}" == x86_64 || "${arch}" == arm64 ]] || die "--arch x86_64|arm64"
    [[ "${warm_reset}" == keep || "${warm_reset}" == reset ]] || die "--warm-reset keep|reset"
    [[ -f "${image_dir}/uki-a.efi" ]] || die "--image-dir: card/build-image.sh's --out"
    [[ -f "${installer}" ]] || die "--installer: card/build-installer.sh's installer.efi"
    [[ -f "${cert}" ]] || die "--cert: the certificate the image is signed with"
    [[ -f "${pki}/bmc.crt" && -f "${pki}/bmc.key" && -f "${pki}/bmc.credentials" ]] ||
        die "--pki: harbor/bf2/build.sh's OUT/pki"
    [[ "${guest_nics}" =~ ^[0-9]+$ && "${root_ports}" =~ ^[0-9]+$ ]] ||
        die "--guest-nics and --root-ports take a number"
    [[ -z "${host_disk}" || -f "${host_disk}" ]] || die "--host-disk ${host_disk}: no such file"
    [[ -z "${host_cert}" || -f "${host_cert}" ]] || die "--host-cert ${host_cert}: no such file"
    [[ "${host_mailbox}" == virtio || "${host_mailbox}" == e1000e ]] ||
        die "--host-mailbox virtio|e1000e"
    if [[ "${host_tpm}" == yes ]]; then
        command -v swtpm >/dev/null || die "swtpm not found (apt install swtpm)"
    fi
    local tool
    for tool in virt-fw-vars mkfs.fat mcopy openssl python3; do
        command -v "${tool}" >/dev/null || die "${tool} not found (harbor/deps.sh system)"
    done

    local card_qemu host_qemu fw_code fw_vars host_code host_vars boot_name accel="tcg"
    card_qemu="$(qemu_for "${arch}")"
    host_qemu="$(qemu_bin)"
    [[ -n "${card_qemu}" && -n "${host_qemu}" ]] || die "QEMU not found (harbor/deps.sh qemu)"
    if [[ "${arch}" == x86_64 ]]; then
        fw_code="$(first_file /usr/share/OVMF/OVMF_CODE_4M.secboot.fd /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd)" ||
            die "OVMF with Secure Boot not found (apt install ovmf)"
        fw_vars="$(first_file /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/edk2/ovmf/OVMF_VARS.fd)" ||
            die "OVMF variables not found"
        boot_name="BOOTX64.EFI"
        [[ -w /dev/kvm ]] && accel="kvm"
    else
        # The Secure Boot build: Ubuntu's AAVMF_CODE.fd is the one without,
        # which boots anything whatever db holds.
        fw_code="$(first_file /usr/share/AAVMF/AAVMF_CODE.secboot.fd /usr/share/edk2/aarch64/QEMU_EFI.secboot.fd)" ||
            die "AAVMF with Secure Boot not found (apt install qemu-efi-aarch64)"
        fw_vars="$(first_file /usr/share/AAVMF/AAVMF_VARS.fd)" || die "AAVMF variables not found"
        boot_name="BOOTAA64.EFI"
    fi
    host_code="$(first_file /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/edk2/ovmf/OVMF_CODE.fd)" ||
        die "OVMF not found (apt install ovmf)"
    host_vars="${fw_vars}"
    [[ "${arch}" == x86_64 ]] || host_vars="$(first_file /usr/share/OVMF/OVMF_VARS_4M.fd)"
    if [[ -n "${host_cert}" ]]; then
        host_code="$(first_file /usr/share/OVMF/OVMF_CODE_4M.secboot.fd /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd)" ||
            die "OVMF with Secure Boot not found (apt install ovmf)"
    fi
    local host_accel="tcg"
    [[ -w /dev/kvm ]] && host_accel="kvm"
    if [[ "${oob}" == auto ]]; then
        oob=""
        ip link show br-dc >/dev/null 2>&1 && oob="br-dc"
    elif [[ "${oob}" == none ]]; then
        oob=""
    fi

    mkdir -p "${run}"
    rm -f "${run}"/*.sock
    truncate -s 0 "${run}/emmc.img"
    truncate -s 16G "${run}/emmc.img"
    # The install media: the signed installer at the removable-media path,
    # which UEFI boots when no boot entry names a disk.
    rm -f "${run}/install.img"
    # Room for the installer, which carries the whole card image (a debug
    # build's data roles make it large), and FAT's own overhead.
    local media_mib
    media_mib=$(( $(stat -c %s "${installer}") * 5 / 4 / 1048576 + 32 ))
    ((media_mib >= 64)) || media_mib=64
    truncate -s "${media_mib}M" "${run}/install.img"
    mkfs.fat -F 32 -n AK-INSTALL "${run}/install.img" >/dev/null
    MTOOLS_SKIP_CHECK=1 mmd -i "${run}/install.img" ::/EFI ::/EFI/BOOT
    MTOOLS_SKIP_CHECK=1 mcopy -i "${run}/install.img" "${installer}" "::/EFI/BOOT/${boot_name}"
    # Secure Boot on, with the image's own certificate as the platform key,
    # the KEK and the only db entry: anything not signed by it is refused.
    virt-fw-vars --input "${fw_vars}" --output "${run}/card-vars.fd" \
        --set-pk "${key_owner}" "${cert}" --add-kek "${key_owner}" "${cert}" \
        --add-db "${key_owner}" "${cert}" --secure-boot >/dev/null
    if [[ -n "${host_cert}" ]]; then
        virt-fw-vars --input "${host_vars}" --output "${run}/host-vars.fd" \
            --set-pk "${key_owner}" "${host_cert}" --add-kek "${key_owner}" "${host_cert}" \
            --add-db "${key_owner}" "${host_cert}" --secure-boot >/dev/null
    else
        cp "${host_vars}" "${run}/host-vars.fd"
    fi
    rm -rf "${run}/host-tpm"
    # Storage VM 1's drive: blank, so oar-blk formats it (the model's
    # blank-drives format).
    rm -f "${run}/storage-drive.img" "${run}/storage.pcap" "${run}/hostport.pcap" "${run}/card-hostport.pcap"
    [[ "${storage_vm}" == yes ]] && truncate -s 1G "${run}/storage-drive.img"
    install -m 0600 "${pki}/bmc.key" "${pki}/bmc.credentials" "${run}/"
    install -m 0644 "${pki}/bmc.crt" "${run}/"
    cp "${image_dir}/uki-a.efi" "${run}/uki-a.efi"

    {
        printf 'BF2_ARCH=%q\n' "${arch}"
        printf 'BF2_CARD_QEMU=%q\nBF2_HOST_QEMU=%q\n' "${card_qemu}" "${host_qemu}"
        printf 'BF2_CARD_ACCEL=%q\nBF2_HOST_ACCEL=%q\n' "${accel}" "${host_accel}"
        printf 'BF2_CARD_CPUS=%q\nBF2_CARD_MEM=%q\n' "${card_cpus}" "${card_mem}"
        printf 'BF2_HOST_CPUS=%q\nBF2_HOST_MEM=%q\n' "${host_cpus}" "${host_mem}"
        printf 'BF2_FW_CODE=%q\nBF2_HOST_FW_CODE=%q\n' "${fw_code}" "${host_code}"
        printf 'BF2_GUEST_NICS=%q\nBF2_ROOT_PORTS=%q\n' "${guest_nics}" "${root_ports}"
        printf 'BF2_WARM_RESET=%q\nBF2_HOST_DISK=%q\nBF2_OOB_BRIDGE=%q\n' \
            "${warm_reset}" "${host_disk}" "${oob}"
        printf 'BF2_HOST_SECURE_BOOT=%q\nBF2_HOST_TPM=%q\nBF2_HOST_MAILBOX=%q\n' \
            "$([[ -n "${host_cert}" ]] && echo yes || echo no)" "${host_tpm}" "${host_mailbox}"
        printf 'BF2_STORAGE_VM=%q\n' "${storage_vm}"
    } >"$(env_file)"
    : >"${run}/nics"
    log "bluefield2 mode prepared in ${run} (card ${arch}, ${accel}; host ${host_accel})"
}

vm_running() { [[ -f "${run}/$1.pid" ]] && kill -0 "$(cat "${run}/$1.pid")" 2>/dev/null; }

# The console of VM $1 from its mark on: a card reset keeps its QEMU and
# its console file, so a fault's checks start where the fault did. A
# console shorter than its mark is a new QEMU's, read whole.
console_mark() { stat -c %s "${run}/$1-console.log" 2>/dev/null >"${run}/$1.mark" || echo 0 >"${run}/$1.mark"; }
console_since() {
    local file="${run}/$1-console.log" mark=0
    [[ -f "${run}/$1.mark" ]] && mark="$(cat "${run}/$1.mark")"
    [[ -f "${file}" ]] || return 0
    (($(stat -c %s "${file}") >= mark)) || mark=0
    tail -c "+$((mark + 1))" "${file}"
}

# Wait for REGEX on VM $1's console since its mark, up to $3 seconds;
# fails on timeout.
wait_console() {
    local vm="$1" regex="$2" timeout="${3:-${boot_timeout_s}}" deadline
    deadline=$((SECONDS + timeout))
    while ! console_since "${vm}" | grep -aEq "${regex}"; do
        ((SECONDS < deadline)) || die "${vm}: no '${regex}' on the console after ${timeout} s"
        vm_running "${vm}" || die "${vm}: the VM exited before '${regex}' (see ${run}/${vm}-console.log)"
        sleep 2
    done
}

cmd_install() {
    load_env
    vm_running card && die "the card VM is running: power off first"
    rm -f "${run}/card-console.log" "${run}/card.mark" "${run}/data-card" \
        "${run}/data-console.log" "${run}/data.mark"
    BF2_CARD_EXTRA_DISK="${run}/install.img" "${bf2}/vm.sh" "${run}" card start
    local deadline=$((SECONDS + install_timeout_s))
    while vm_running card; do
        ((SECONDS < deadline)) || { "${bf2}/vm.sh" "${run}" card stop; die "the installer did not finish"; }
        sleep 5
    done
    rm -f "${run}/card.pid"
    grep -aq "ak-card-install: done; powering down" "${run}/card-console.log" ||
        die "the installer stopped early (see ${run}/card-console.log)"
    grep -aq "boot entries .* first in BootOrder" "${run}/card-console.log" ||
        die "the installer wrote no boot entries"
    # A second card for the split placement (task 12), installed the same
    # way: a copy of this eMMC and its variables, saying AkPlacement=data,
    # as a card the controller had already made the data card would. It
    # joins only once data-card is there (vm.sh).
    cp --sparse=always "${run}/emmc.img" "${run}/data-emmc.img"
    printf '{"version":2,"variables":[{"name":"AkPlacement","guid":"%s","attr":7,"data":"%s"}]}\n' \
        "${key_owner}" "$(printf data | od -An -tx1 | tr -d ' \n')" >"${run}/data-placement.json"
    virt-fw-vars --input "${run}/card-vars.fd" --output "${run}/data-vars.fd" \
        --set-json "${run}/data-placement.json" >/dev/null 2>&1 ||
        die "could not write the data card's AkPlacement"
    put_credentials
    log "installed: both slots, the boot entries and the BMC credentials written"
}

# The operator's step on a real card: the BMC credentials file in
# ak-state, which helm seals into its store and removes on its first
# start (dpu-profiles Requirement 3.3). debugfs writes into the ext4
# partition inside the eMMC image without mounting it.
put_credentials() {
    local start sectors part
    # The GPT's entry named ak-state: first LBA and length in sectors.
    read -r start sectors < <(python3 -I - "${run}/emmc.img" <<'PY'
import struct, sys
with open(sys.argv[1], "rb") as f:
    f.seek(512)
    hdr = f.read(92)
    lba, count, size = struct.unpack_from("<QII", hdr, 72)
    f.seek(lba * 512)
    for _ in range(count):
        e = f.read(size)
        first, last = struct.unpack_from("<QQ", e, 32)
        if e[56:128].decode("utf-16-le").rstrip("\0") == "ak-state":
            print(first, last - first + 1)
PY
)
    [[ -n "${start}" ]] || die "the eMMC has no ak-state partition"
    part="${run}/ak-state.img"
    dd if="${run}/emmc.img" of="${part}" bs=512 skip="${start}" count="${sectors}" status=none
    debugfs -w -f - "${part}" >/dev/null 2>&1 <<CMDS
rm bmc.credentials
write ${run}/bmc.credentials bmc.credentials
sif bmc.credentials uid 0
sif bmc.credentials gid 0
sif bmc.credentials mode 0100600
CMDS
    debugfs -R "stat bmc.credentials" "${part}" 2>/dev/null | grep -q "Mode:  0600" ||
        die "could not write the BMC credentials into ak-state"
    dd if="${part}" of="${run}/emmc.img" bs=512 seek="${start}" conv=notrunc status=none
    rm -f "${part}"
}

bmc_url() { printf 'https://127.0.0.1:%s\n' "$(cat "${run}/bmc.port")"; }
bmc_pid_running() { [[ -f "${run}/bmc.pid" ]] && kill -0 "$(cat "${run}/bmc.pid")" 2>/dev/null; }

# A BIOS that meets the R640 firmware policy in harbor/bf2/build.sh's
# helm.conf (helm/host_firmware_policy.cpp), so the card serves the host.
policy_bios=(
    --attribute BootSeqRetry=Enabled --attribute HttpDev1Interface=NIC.Slot.2-1-1
    --attribute UefiBootSeq=NIC.HttpDevice.1-1 --attribute PxeDev2EnDis=Disabled
    --attribute PxeDev3EnDis=Disabled --attribute PxeDev4EnDis=Disabled
    --attribute UsbPorts=OnlyBackPortsOn --attribute SecureBootPolicy=Custom
    --attribute AcPwrRcvry=On --attribute AcPwrRcvryDelay=User
)

cmd_up() {
    load_env
    bmc_pid_running && { log "ak-bmc-sim already running"; return 0; }
    rm -f "${run}/bmc.port" "${run}/bmc.control"
    : >"${run}/bmc.log"
    python3 -I "${HARBOR_DIR}/bmc_sim.py" --cert "${run}/bmc.crt" --key "${run}/bmc.key" \
        --port-file "${run}/bmc.port" --log "${run}/bmc.log" --control "${run}/bmc.control" \
        --host-cmd "${bf2}/vm.sh ${run} host" --card-cmd "${bf2}/vm.sh ${run} card" \
        --warm-reset "${BF2_WARM_RESET}" --time-scale "${BF2_BMC_TIME_SCALE:-1}" \
        "${policy_bios[@]}" >>"${run}/bmc.stderr" 2>&1 &
    printf '%s\n' "$!" >"${run}/bmc.pid"
    local i
    for i in $(seq 1 100); do
        [[ -f "${run}/bmc.port" && -S "${run}/bmc.control" ]] && break
        bmc_pid_running || die "ak-bmc-sim exited (see ${run}/bmc.stderr)"
        sleep 0.1
    done
    [[ -f "${run}/bmc.port" ]] || die "ak-bmc-sim did not start"
    log "ak-bmc-sim on $(bmc_url) (try ${i})"
}

cmd_power() {
    local kind
    case "${1:-}" in
        on) kind="On" ;;
        off) kind="ForceOff" ;;
        restart) kind="ForceRestart" ;;
        *) die "power on|off|restart" ;;
    esac
    bmc_pid_running || die "ak-bmc-sim is not running (harbor/bluefield2.sh up)"
    curl -sS --fail --cacert "${run}/bmc.crt" -u admin:harbor-bmc \
        -H 'Content-Type: application/json' -d "{\"ResetType\":\"${kind}\"}" \
        "$(bmc_url)/redfish/v1/Systems/1/Actions/ComputerSystem.Reset" >/dev/null
    log "power ${1}"
}

cmd_bmc() {
    [[ $# -eq 1 ]] || die "bmc JSON"
    bmc_pid_running || die "ak-bmc-sim is not running (harbor/bluefield2.sh up)"
    python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(30)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
line = s.makefile().readline()
print(line, end="")
sys.exit(0 if json.loads(line).get("ok") else 1)' "${run}/bmc.control" "$1"
}

# Hot-plug guest NIC NAME into the host: a virtio-net function on the
# first free spare root port, connected to the card's spare NIC on the same
# port (the function's representor). Unplug takes the function away again;
# the card's spare stays for the next plug.
cmd_nic() {
    load_env
    local op="${1:-}" name="${2:-}" port index reconnect
    [[ "${name}" =~ ^[a-z][a-z0-9]{0,15}$ ]] || die "nic add|del NAME (lowercase letters and digits)"
    { vm_running card && vm_running host; } || die "both VMs must be running (power on)"
    case "${op}" in
        add)
            grep -q "^${name} " "${run}/nics" && die "${name} is already plugged"
            for ((port = 0; port < BF2_ROOT_PORTS; port++)); do
                grep -q " ${port}\$" "${run}/nics" || break
            done
            ((port < BF2_ROOT_PORTS)) || die "no spare root port left"
            index=$((2 + BF2_GUEST_NICS + port))
            reconnect='"reconnect":1'
            if "${BF2_HOST_QEMU}" --version | grep -Eq 'version (9\.[2-9]|[1-9][0-9])'; then
                reconnect='"reconnect-ms":1000'
            fi
            python3 -I "${bf2}/qmp.py" "${run}/host.qmp" \
                netdev_add "{\"type\":\"stream\",\"id\":\"${name}\",\"server\":false,${reconnect},\"addr\":{\"type\":\"unix\",\"path\":\"${run}/spare${port}.sock\"}}" \
                device_add "{\"driver\":\"virtio-net-pci\",\"id\":\"${name}\",\"netdev\":\"${name}\",\"bus\":\"hp${port}\",\"disable-legacy\":\"on\",\"iommu_platform\":true,\"mac\":\"$(printf '52:54:bf:01:%02x:%02x' $((index / 256)) $((index % 256)))\"}" >/dev/null
            printf '%s %s\n' "${name}" "${port}" >>"${run}/nics"
            log "guest NIC ${name} plugged on root port ${port}"
            ;;
        del)
            grep -q "^${name} " "${run}/nics" || die "${name} is not plugged"
            python3 -I "${bf2}/qmp.py" "${run}/host.qmp" device_del "{\"id\":\"${name}\"}" >/dev/null
            # device_del ends when the host acks the unplug; the netdev goes
            # once the device has.
            local i
            for i in $(seq 1 30); do
                python3 -I "${bf2}/qmp.py" "${run}/host.qmp" qom-list "{\"path\":\"/machine/peripheral\"}" |
                    grep -q "\"name\": \"${name}\"" || break
                sleep 1
            done
            python3 -I "${bf2}/qmp.py" "${run}/host.qmp" netdev_del "{\"id\":\"${name}\"}" >/dev/null ||
                die "${name}: the host did not release the function after ${i} s"
            sed -i "/^${name} /d" "${run}/nics"
            log "guest NIC ${name} unplugged"
            ;;
        *) die "nic add|del NAME" ;;
    esac
}

# Count of lines matching REGEX in the BMC's event log.
bmc_events() { grep -c "$1" "${run}/bmc.log" 2>/dev/null || true; }

cmd_smoke() {
    load_env
    cmd_install
    cmd_up
    cmd_power on
    wait_console card "ak-card-init: started helm"
    # The kernel's own word, so a firmware that does not enforce Secure
    # Boot fails here rather than in the faults' corrupted slots.
    grep -aq "secureboot: Secure boot enabled" "${run}/card-console.log" ||
        die "card: the kernel booted without Secure Boot (see ${run}/card-console.log)"
    log "card: booted its eMMC under Secure Boot to helm"
    grep -aq "running as a combined card" "${run}/card-console.log" ||
        die "the card did not start in the combined placement"
    # helm on the bluefield2 profile: the credentials sealed, the BMC
    # reached, the representors served, and the host left as it is.
    wait_console card "bmc-credentials: sealed into the store" 600
    wait_console card "mailbox: Ethernet on pf0mb" 600
    wait_console card "http-boot: serving on pf0hpf" 600
    wait_console card "ak-helm: boot: " 600
    log "card: helm sealed the BMC credentials and serves the mailbox and HTTP Boot"
    wait_console host "Start (PXE|HTTP) over" 600
    log "host: in UEFI, network-booting from the host port"
    cmd_nic add smoke0
    cmd_nic del smoke0
    local before
    before="$(bmc_events '"event": "card"')"
    cmd_power restart
    [[ "$(bmc_events '"event": "card"')" -eq "${before}" || "${BF2_WARM_RESET}" == reset ]] ||
        die "a warm reset touched the card with --warm-reset keep"
    log "warm reset: the card kept running (${BF2_WARM_RESET})"
    cmd_power off
    vm_running card && die "the card VM still runs with the host off"
    vm_running host && die "the host VM still runs after power off"
    log "power off: both VMs stopped"
    cmd_down
    log "smoke PASS"
}

# The card's helm up and serving the host: the BMC credentials in its
# store, the firmware policy met, the mailbox and HTTP Boot open.
wait_serving() {
    wait_console card "ak-card-init: started helm"
    wait_console card "mailbox: Ethernet on pf0mb" 600
    wait_console card "http-boot: serving on pf0hpf" 600
    wait_console card "ak-helm: boot: " 600
}

# helm up with the host parked: no DHCP or HTTP on the host port
# (Requirement 3.1), for the reason REGEX on the console.
wait_parked() {
    wait_console card "ak-card-init: started helm"
    wait_console card "$1" 600
    wait_console card "http-boot: host parked, not serving on pf0hpf" 600
    wait_console card "ak-helm: boot: " 600
    ! console_since card | grep -aq "http-boot: serving on" ||
        die "the card served the host although it should be parked"
}

# Reset the card alone under the running host, as its watchdog or a
# crash would; the host must keep running (Requirement 3.6, 4.6).
card_reset() {
    local host_pid
    host_pid="$(cat "${run}/host.pid")"
    console_mark card
    cmd_bmc '{"op":"card","action":"restart"}' >/dev/null
    if [[ "$(cat "${run}/host.pid")" != "${host_pid}" ]] || ! kill -0 "${host_pid}"; then
        die "the host VM did not survive a card reset"
    fi
}

# Refuse both card slots: flip bytes inside each signed UKI on the ESP so
# Secure Boot rejects them (the eMMC is the card's; the card is off).
break_slots() {
    local slot tmp
    tmp="$(mktemp -d)"
    for slot in a b; do
        mcopy -n -i "${run}/emmc.img@@1M" "::/EFI/ak/card-${slot}.efi" "${tmp}/card.efi"
        python3 -I -c '
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(0, 2)
    size = f.tell()
    f.seek(size // 2)
    b = f.read(64)
    f.seek(size // 2)
    f.write(bytes(x ^ 0xFF for x in b))' "${tmp}/card.efi"
        mcopy -o -i "${run}/emmc.img@@1M" "${tmp}/card.efi" "::/EFI/ak/card-${slot}.efi"
    done
    rm -rf "${tmp}"
}

# The fault scenarios of task 11 that need no controller, on the
# combined card. Each ends with helm serving the host again.
cmd_faults() {
    load_env
    cmd_install
    cmd_up
    cmd_power on
    wait_serving
    log "boot: helm serves the host"

    card_reset
    wait_serving
    log "fault 1 PASS: the card reset under a running host and served it again"

    cmd_bmc '{"op":"reachable","value":false}' >/dev/null
    card_reset
    wait_parked "host firmware: BIOS unreadable"
    cmd_bmc '{"op":"reachable","value":true}' >/dev/null
    card_reset
    wait_serving
    log "fault 2 PASS: with the BMC unreachable helm kept the host parked"

    cmd_bmc '{"op":"set_attribute","name":"PxeDev1EnDis","value":"Enabled"}' >/dev/null
    card_reset
    wait_parked "host firmware: PxeDev1EnDis differs from the policy"
    cmd_bmc '{"op":"set_attribute","name":"PxeDev1EnDis","value":"Disabled"}' >/dev/null
    card_reset
    wait_serving
    log "fault 3 PASS: host firmware drift kept the host parked until put back"

    cmd_bmc '{"op":"ac","present":false}' >/dev/null
    local i
    for i in $(seq 1 30); do
        { vm_running card || vm_running host; } || break
        sleep 1
    done
    { vm_running card || vm_running host; } && die "a VM still runs with AC pulled"
    # The VMs start again with new consoles, read whole.
    rm -f "${run}/card.mark" "${run}/host.mark"
    cmd_bmc '{"op":"ac","present":true}' >/dev/null
    for i in $(seq 1 600); do
        vm_running host && break
        sleep 1
    done
    vm_running host || die "the host did not power on after AC returned"
    grep -q PowerRestorePolicy "${run}/bmc.log" || die "the host came back without AC recovery"
    wait_serving
    log "fault 4 PASS: cold start by AC loss: the BMC powered the host on and helm served it"

    cmd_power off
    break_slots
    rm -f "${run}/card.mark" "${run}/host.mark"
    cmd_power on
    wait_console card "Access Denied" 1200
    wait_console card 'Start (PXE|HTTP) over|Boot[0-9A-F]+ "UEFI (PXE|HTTP)' 1200
    console_since card | grep -aq "ak-card-init:" && die "the card booted a refused slot"
    log "fault 5: both slots refused, the card fell back to its OOB port"
    cmd_power off
    cmd_install
    cmd_power on
    wait_serving
    log "fault 5 PASS: both slots bad: OOB fallback, reinstall, helm serves again"

    cmd_down
    log "faults PASS"
}

# One command to the card's fault agent; dies unless it answers ok.
agent() {
    local reply
    reply="$(python3 -I -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)
s.sendall(sys.argv[2].encode() + b"\n")
print(s.makefile().readline().strip())
' "$(cat "${run}/agent.port")" "$*")" || die "agent: no answer to '$*'"
    [[ "${reply}" == ok* ]] || die "agent: '$*': ${reply}"
    log "agent: $*: ${reply}"
}

# The card kernel's network counters, through the fault agent when this
# case has one (run/agent.port): the virtio interrupts, NET_RX/NET_TX
# softirqs, softnet_stat and each link's packets, for a job log that has
# to say what the card did while a frame waited. Never fails.
card_counters() {
    [[ -f "${run}/agent.port" ]] || return 0
    log "card counters ($1):"
    local file reply
    for file in interrupts softirqs softnet net-dev; do
        reply="$(python3 -I -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)
s.sendall(sys.argv[2].encode() + b"\n")
print(s.makefile().readline().strip())
' "$(cat "${run}/agent.port")" "proc ${file}" 2>&1)" || true
        printf '%s\n' "${reply#ok }" | tr ';' '\n' |
            grep -aE 'CPU|virtio|NET_RX|NET_TX|^[0-9a-f]{8} |pf0|p1:|oob0' >&2 || true
    done
}

# The card's console since its mark shows no new kernel: the card VM
# was not reset (a restarted service is not a card reboot).
card_not_reset() {
    ! console_since card | grep -aq "Linux version" || die "the card rebooted: $1"
}

cmd_role_faults() {
    load_env
    [[ -z "${BF2_OOB_BRIDGE}" ]] || die "role-faults: the agent is reached through QEMU's user network (prepare --oob-bridge none)"
    python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])' \
        >"${run}/agent.port"
    cmd_install
    cmd_up
    cmd_power on
    wait_serving
    wait_console card "ak-helm: boot: 1 slot\(s\) ready" 600
    # The data role's server came from helm, not its command line
    # (server-provisioning Requirement 2.7).
    wait_console card "ak-helm: wrote server 7 to /run/ak/identity" 60
    wait_console card "ak-oar-net: server 7 \(from /run/ak/identity\)" 60
    log "card: helm linked to the data role ak-card-init runs"
    local host_pid
    host_pid="$(cat "${run}/host.pid")"

    # 1. helm crashes: init restarts helm alone, and it serves again.
    console_mark card
    agent kill helm segv
    wait_console card "ak-card-init: restarting helm in" 120
    wait_console card "http-boot: serving on pf0hpf" 600
    wait_console card "ak-helm: boot: 1 slot\(s\) ready" 600
    card_not_reset "after helm crashed"
    log "helm crash: restarted alone, serving again"

    # 2. The data role killed: init restarts it, helm opens its new
    # sideband; helm itself is untouched.
    console_mark card
    agent kill oar-net kill
    wait_console card "ak-card-init: restarting oar-net in" 120
    wait_console card "ak-helm: slot 1: recovered" 300
    ! console_since card | grep -aq "restarting helm" || die "helm restarted with the data role"
    card_not_reset "after the data role was killed"
    log "data role killed: restarted alone, helm reopened its sideband"

    # 3. The data role over its memory limit: the cgroup is killed whole
    # (memory.oom.group), oar-net with the hog, and restarted alone.
    console_mark card
    agent hog oar-net
    wait_console card "ak-card-init: restarting oar-net in" 300
    wait_console card "ak-helm: slot 1: recovered" 300
    ! console_since card | grep -aq "restarting helm" || die "helm restarted with the data role"
    card_not_reset "after the data role ran out of memory"
    log "data role out of memory: killed whole, restarted alone"

    if [[ "$(cat "${run}/host.pid")" != "${host_pid}" ]] || ! vm_running host; then
        die "the host VM did not keep running through the card's faults"
    fi
    log "host: kept running throughout"
    cmd_down
    rm -f "${run}/agent.port"
    log "role-faults PASS"
}

# Stop a helper started by hull-boot, by its pid file $1.
stop_helper() {
    [[ -f "$1" ]] && kill "$(cat "$1")" 2>/dev/null
    rm -f "$1"
}

# The controller's round trips in its log from line $1 on, in ms:
# "COUNT MEDIAN MAX".
round_trips() {
    tail -n "+$1" "${run}/controller.log" | { grep -ao 'round trip [0-9]* us' || true; } | awk '{print $3}' |
        sort -n | awk '{v[NR] = $1} END {if (NR == 0) {print "0 0 0"; exit}
            printf "%d %d %d\n", NR, v[int((NR + 1) / 2)] / 1000, v[NR] / 1000}'
}

# Task 11's load test, with hull up and the controller waiting on
# load.go (see hull-boot --load).
load_test() {
    local rounds_idle=10 seconds=900 i start
    # From here: hull-boot --guests has round trips of its own before.
    start="$(($(wc -l <"${run}/controller.log") + 1))"
    : >"${run}/load.go"
    for i in $(seq 1 600); do
        [[ "$(round_trips "${start}" | cut -d' ' -f1)" -ge "${rounds_idle}" ]] && break
        kill -0 "$(cat "${run}/controller.pid")" 2>/dev/null || break
        sleep 1
    done
    local idle
    idle="$(round_trips "${start}")"
    [[ "${idle%% *}" -ge "${rounds_idle}" ]] ||
        die "load: ${idle%% *} of ${rounds_idle} idle round trips (see ${run}/controller.log)"
    log "load: idle, ${rounds_idle} round trips, median $(cut -d' ' -f2 <<<"${idle}") ms, max $(cut -d' ' -f3 <<<"${idle}") ms"

    local mark host_pid
    mark="$(($(wc -l <"${run}/controller.log") + 1))"
    host_pid="$(cat "${run}/host.pid")"
    console_mark card
    agent load oar-net "${seconds}"
    agent load oar-blk "${seconds}"
    : >"${run}/load.on"
    local pid status=0
    pid="$(cat "${run}/controller.pid")"
    wait "${pid}" || status=$?
    rm -f "${run}/controller.pid"
    [[ "${status}" -eq 0 ]] ||
        die "load: the controller failed under load, status ${status}: $(tail -n 2 "${run}/controller.log")"
    local busy
    busy="$(round_trips "${mark}")"
    ! console_since card | grep -aq "restarting helm" || die "load: helm restarted under load"
    card_not_reset "under load"
    if [[ "$(cat "${run}/host.pid")" != "${host_pid}" ]] || ! vm_running host; then
        die "load: the host VM did not keep running"
    fi
    log "load: data roles saturated, ${busy%% *} round trips, median $(cut -d' ' -f2 <<<"${busy}") ms, max $(cut -d' ' -f3 <<<"${busy}") ms, each within helm's command timeout, the controller link up throughout"
}

# The guests' part of the controller script (hull-boot --guests), once
# guests.go appears: VPC 5 with NICs 0x10 and 0x11 on the card's one
# VTEP, then VM 1 on guest NIC function 0 and VM 2 on function 1, each
# NIC with its host function's MAC (vm.sh's mac N 1: the card's
# guest-port stand-in sets the MAC on its own end, not on the host's),
# then, once guests.drain appears, a host power-off that must be refused
# while they run; once guests.restart appears (helm crashed), the link
# served until helm comes back and the power-off refused again; then,
# once guests.done appears, both VMs destroyed.
# $1 names the phase's files (default guests): hull-boot --migrate runs
# it again on the data card and once more after the move back.
guests_script() {
    local p="${run}/${1:-guests}"
    printf 'wait-file %s\n' "${p}.go"
    printf '%s\nexpect ok\n' "create-network 5" \
        "create-vm 1 1 1024" "attach-device 1 1 nic 0 5 0x10 52:54:bf:01:00:02" \
        "create-vm 2 1 1024" "attach-device 2 1 nic 1 5 0x11 52:54:bf:01:00:03"
    printf 'map-update 5 1 0x10,52:54:bf:01:00:02,::1,10.0.0.2 0x11,52:54:bf:01:00:03,::1,10.0.0.3\n'
    printf 'wait map_applied\n'
    printf 'wait-file %s\nhost-power off\nexpect conflict\n' "${p}.drain"
    printf 'wait-file %s\nwait-reconnect\n' "${p}.restart"
    printf 'host-power off\nexpect conflict\n'
    printf 'wait-file %s\n' "${p}.done"
    printf '%s\nexpect ok\n' "destroy-vm 1" "destroy-vm 2"
}

# The controller's round trips so far (each expect that passed logs one).
trips() { grep -ac 'round trip' "${run}/controller.log" || true; }

# Waits up to $2 s for $1 round trips, failing the guests test with $3.
wait_trips() {
    local i pid
    pid="$(cat "${run}/controller.pid")"
    for i in $(seq 1 "$2"); do
        [[ "$(trips)" -ge "$1" ]] && return 0
        kill -0 "${pid}" 2>/dev/null ||
            guests_fail "the controller stopped: $(tail -n 2 "${run}/controller.log")"
        sleep 1
    done
    guests_fail "$3"
}

# Echo requests and replies of guest $1 (0 or 1) to its peer, from its
# host function's pcap: "REQUESTS REPLIES".
# With $2 (a `date +%s.%N` time), from then on, and a third number: the
# longest wait for a reply in ms.
guest_pings() {
    local self=$((2 + $1)) peer=$((3 - $1))
    python3 -I "${bf2}/icmp_pcap.py" "${run}/guest$1.pcap" "10.0.0.${self}" "10.0.0.${peer}" ${2:+"$2"}
}

# The guests' phase files of hull-boot --guests and --migrate.
clear_phases() {
    local phase
    for phase in guests split back; do
        rm -f "${run}/${phase}".{go,drain,restart,done}
    done
}

# hull-boot --migrate's part of the controller script, after the guests'
# (task 12, Requirement 8): the split card_placement, the link again once
# the power cycle that applies it has brought helm back as the control
# card, the guests' phase on the data card's oar-net, then combined again
# and the guests' phase once more on the card's own.
migrate_script() {
    printf '%s\n' "card-placement 1 split ${card_serial} ${data_serial}" wait-reconnect
    guests_script split
    printf '%s\n' "card-placement 2 combined ${card_serial}" wait-reconnect
    guests_script back
}

# The host back on hull after a power cycle: helm boots the image it
# keeps, and hull-agent serves the mailbox again.
hull_up_again() {
    wait_serving
    wait_console card "boot function: hull [0-9a-f]+ \(1\)" 900
    wait_console host "hull-agent: server 7, boot epoch [1-9][0-9]*, sequence floor" 1200
}

# Both directions with guests (Requirement 8.1-8.5): the guests were
# destroyed (the drain), the controller's split placement is kept, the
# data card and its cable go in, and a host power cycle boots the card as
# the control card, the guest NICs now the data card's functions. The
# same two guests, by their MACs and addresses, ping each other through
# the data card's oar-net, the power-off is refused while they run, and
# helm restarted in place keeps them, over the cable. Then back: combined,
# the data card out, a power cycle, and the guests once more on the card.
migrate_test() {
    wait_console card "ak-helm: card placement: kept, this card runs as control from its next boot" 300
    ! grep -aq "card placement refused\|AkPlacement could not be set" "${run}/card-console.log" ||
        guests_fail "helm did not keep the split placement"
    : >"${run}/data-card"
    rm -f "${run}"/guest*.pcap
    power_cycle
    wait_console card "running as a control card" 900
    wait_console data "ak-oar-net: helm sideband on ether:p1: session open" 900
    wait_console card "ak-helm: slot 1: sideband open on p1 to the data card" 600
    hull_up_again
    log "migrate: the card runs as the control card and reaches the data card's oar-net over the cable"
    guests_test split "the data card's"

    wait_console card "ak-helm: card placement: kept, this card runs as combined from its next boot" 300
    rm -f "${run}/data-card" "${run}"/guest*.pcap
    power_cycle
    wait_console card "running as a combined card" 900
    wait_console card "ak-card-init: started oar-net \(pid" 300
    hull_up_again
    ! vm_running data || guests_fail "the data card is still running"
    log "migrate: combined again, oar-net back on the card"
    guests_test back
}

# Two tenants on hull, one guest NIC function each, with the card's
# oar-net between them (hull-boot --guests): the controller creates the
# VPC and both VMs and attaches the NICs, helm prepares each guest port
# and relays each command to hull over the mailbox, hull boots each VM
# on its function (a kernel payload, ak-harbor-tenant), and each guest
# pings the other. The pings and their replies must cross the card:
# each guest's host function carries both, in its pcap. Then both VMs
# are destroyed.
# Fail the guests test with $1, after printing what hull, its VMMs, helm
# and oar-net said (the job's log is all a CI run shows without its
# artifacts).
guests_fail() {
    {
        printf -- '--- host: hull-agent and Cloud Hypervisor ---\n'
        console_since host | grep -aiE 'hull-agent|cloud-hypervisor|error|vfio' | tail -n 40 || true
        printf -- '--- card: helm and oar-net ---\n'
        grep -aE 'ak-helm|oar-net' "${run}/card-console.log" | tail -n 40 || true
        if [[ -f "${run}/data-card" ]]; then
            printf -- '--- data card: oar-net ---\n'
            grep -aE 'ak-card-init|oar-net' "${run}/data-console.log" | tail -n 40 || true
        fi
        printf -- '--- controller ---\n'
        tail -n 20 "${run}/controller.log" || true
    } >&2
    die "guests: $1"
}

# $1 names the phase's files as for guests_script; $2 says whose oar-net
# carries the guests. The round trips count from the phase's start.
guests_test() {
    local p="${run}/${1:-guests}" whose="the card's" base pages
    [[ -n "${2:-}" ]] && whose="$2"
    base="$(trips)"
    pages="$(console_since host | grep -aoE 'hull-agent: server 7.* [0-9]+ page\(s\)' | tail -1 |
        grep -oE '[0-9]+ page' | cut -d' ' -f1)"
    [[ "${pages:-0}" -ge 2 ]] ||
        guests_fail "hull has ${pages:-no} 1 GiB page(s) for tenants, want 2 (prepare --host-mem 8G)"
    : >"${p}.go"
    local i got0="0 0" got1="0 0" want=5
    for i in $(seq 1 300); do
        got0="$(guest_pings 0)" got1="$(guest_pings 1)"
        if [[ "${got0#* }" -ge "${want}" && "${got1#* }" -ge "${want}" ]]; then
            break
        fi
        kill -0 "$(cat "${run}/controller.pid")" 2>/dev/null ||
            guests_fail "the controller stopped: $(tail -n 2 "${run}/controller.log")"
        sleep 2
    done
    [[ "${got0#* }" -ge "${want}" && "${got1#* }" -ge "${want}" ]] ||
        guests_fail "VM 1 sent ${got0% *} pings with ${got0#* } replies, VM 2 ${got1% *} with ${got1#* }, want ${want} replies each (see ${run}/controller.log)"
    log "guests: VM 1 and VM 2 booted on hull and ping each other through ${whose} oar-net (${got0#* } and ${got1#* } replies)"

    # The drain (Requirement 8.4): the five set-up commands, then a
    # power-off helm refuses with conflict while the guests run.
    : >"${p}.drain"
    wait_trips $((base + 6)) 120 "the host power-off was not refused while the guests ran"
    log "guests: a host power-off is refused while they run"

    # helm restarted in place (Requirement 8.5): it crashes, ak-card-init
    # restarts it, and it keeps both functions oar-net still serves for
    # the guests instead of cleaning them; hull's census confirms the VMs,
    # so the power-off is refused again. The guests' pings go on.
    local since
    since="$(date +%s.%N)"
    console_mark card
    # The controller first, so it is waiting for helm's drop (wait-
    # reconnect) rather than for this file when the link goes: it looks
    # for the file every 250 ms.
    : >"${p}.restart"
    sleep 1
    agent kill helm segv
    wait_console card "ak-card-init: restarting helm in" 120
    wait_console card "ak-helm: slot 1: 2 function\(s\) still serve guests: kept, not cleaned" 600
    # The host's boot too: a new epoch would leave hull's frames, which
    # carry the old one, unheard, and every later command unanswered.
    wait_console card "boot epoch [0-9]+, resumed: helm restarted under it" 60
    wait_trips $((base + 7)) 600 "the power-off was not refused after helm restarted (did hull's census confirm the VMs?)"
    card_not_reset "after helm crashed under running guests"
    log "guests: helm restarted in place, kept both guests' functions, and refuses the power-off again"
    sleep 5  # pings after helm is back, too
    local r0 r1 gap0 gap1 limit_ms=3000
    read -r _ r0 gap0 <<<"$(guest_pings 0 "${since}")"
    read -r _ r1 gap1 <<<"$(guest_pings 1 "${since}")"
    [[ "${r0}" -ge 10 && "${r1}" -ge 10 ]] ||
        guests_fail "after helm restarted VM 1 had ${r0} replies, VM 2 ${r1}, want 10 each"
    [[ "${gap0}" -le "${limit_ms}" && "${gap1}" -le "${limit_ms}" ]] ||
        guests_fail "guest traffic stopped while helm restarted: VM 1 waited ${gap0} ms for a reply, VM 2 ${gap1} ms (at most ${limit_ms})"
    log "guests: their pings went on through helm's restart (${r0} and ${r1} replies, longest wait ${gap0} and ${gap1} ms)"

    : >"${p}.done"
    # With --load the controller goes on to the load test, so it is not
    # waited for here.
    wait_trips $((base + 9)) 300 "both VMs were not destroyed within 300 s"
    log "guests: both VMs destroyed"
}

# The boot layer (bf2/boot_layer.py) serving each FILE under its SHA-256,
# as kythira's image store would, an image under v1/images/<sha256>/data
# and a FILE after --profile, a model profile, under v1/profiles/<sha256>;
# helm reaches it at 10.0.2.102:80.
start_boot_layer() {
    local f digest i profile=no
    rm -rf "${run}/boot-layer" "${run}/boot-layer.port"
    for f in "$@"; do
        if [[ "${f}" == --profile ]]; then
            profile=yes
            continue
        fi
        digest="$(sha256sum "${f}" | cut -d' ' -f1)"
        if [[ "${profile}" == yes ]]; then
            mkdir -p "${run}/boot-layer/images/v1/profiles"
            cp "${f}" "${run}/boot-layer/images/v1/profiles/${digest}"
        else
            mkdir -p "${run}/boot-layer/images/v1/images/${digest}"
            cp "${f}" "${run}/boot-layer/images/v1/images/${digest}/data"
        fi
        profile=no
    done
    python3 -I "${bf2}/boot_layer.py" --root "${run}/boot-layer" \
        --port-file "${run}/boot-layer.port" --log "${run}/boot-layer.log" \
        >>"${run}/boot-layer.stderr" 2>&1 &
    printf '%s\n' "$!" >"${run}/boot-layer.pid"
    for i in $(seq 1 100); do
        [[ -f "${run}/boot-layer.port" ]] && return 0
        sleep 0.1
    done
    die "the boot layer did not start (see ${run}/boot-layer.stderr)"
}

# ak-test-controller ($1) on run/controller.script, with $2's PKI, as
# the controller helm's link reaches at 10.0.2.101 (run/controller.port).
start_controller() {
    local controller="$1" pki="$2" port i
    port="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
    printf '%s\n' "${port}" >"${run}/controller.port"
    "${controller}" --listen "127.0.0.1:${port}" --ca "${pki}/ca.pem" \
        --cert "${pki}/controller.pem" --key "${pki}/controller.key" \
        --signing-key "${pki}/controller-ed25519.pem" --key-id 1 --server-id 7 \
        --client-name server-7 --timeout "${boot_timeout_s}" --script "${run}/controller.script" \
        >"${run}/controller.log" 2>&1 &
    printf '%s\n' "$!" >"${run}/controller.pid"
    for i in $(seq 1 100); do
        grep -q "listening on" "${run}/controller.log" && return 0
        sleep 0.1
    done
    die "ak-test-controller did not start (see ${run}/controller.log)"
}

# Power the host off and on through the BMC: the card loses slot power
# with it and boots again (Requirement 4.6: the only way an image update
# applies).
power_cycle() {
    cmd_power off
    rm -f "${run}/card.mark" "${run}/host.mark"
    cmd_power on
}

# Task 11's card image update and decommission. The controller assigns
# OUT/image-update/card.img (kind card); helm fetches it from the boot
# layer, writes the inactive slot and arms BootNext with nothing
# restarted. A host power cycle boots it on trial. keep_image makes it
# the primary, which the next power cycle shows by booting it again.
# Then the decommission: helm reports it, clears its keys, media and
# identity, and stops.
cmd_card_update() {
    local update_dir="" pki="" controller=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --update-dir) update_dir="$2"; shift 2 ;;
            --pki) pki="$2"; shift 2 ;;
            --controller) controller="$2"; shift 2 ;;
            *) die "card-update: unknown argument: $1" ;;
        esac
    done
    [[ -f "${update_dir}/card.img" ]] || die "--update-dir: harbor/bf2/build.sh's OUT/image-update"
    [[ -f "${pki}/controller-ed25519.pem" && -f "${pki}/controller.pem" ]] ||
        die "--pki: harbor/bf2/build.sh's OUT/pki"
    [[ -x "${controller}" ]] || die "--controller: the build tree's ak-test-controller"
    load_env
    local image="${update_dir}/card.img" digest
    digest="$(sha256sum "${image}" | cut -d' ' -f1)"
    cmd_install
    start_boot_layer "${image}"
    printf '%s\n' "card-image 1 1 ${image}" wait-reconnect "power-policy 1 0 ${image}" \
        wait-reconnect "decommission 1" "wait decommission_progress" >"${run}/controller.script"
    start_controller "${controller}" "${pki}"

    cmd_up
    cmd_power on
    wait_serving
    wait_console card "PARTLABEL=ak-root-a" 60
    local host_pid
    host_pid="$(cat "${run}/host.pid")"
    console_mark card
    local i
    for i in $(seq 1 600); do
        grep -aq "ak-helm: card image: written to the inactive slot" "${run}/card-console.log" && break
        grep -aq "ak-helm: card image: " "${run}/card-console.log" &&
            die "helm: $(grep -a 'ak-helm: card image' "${run}/card-console.log" | tail -1)"
        sleep 2
    done
    grep -aq "ak-helm: card image: written to the inactive slot" "${run}/card-console.log" ||
        die "helm did not write the card image within 1200 s"
    grep -q "GET /images/v1/images/${digest}/data" "${run}/boot-layer.log" ||
        die "helm did not fetch the card image from the boot layer"
    if [[ "$(cat "${run}/host.pid")" != "${host_pid}" ]] || ! vm_running host; then
        die "writing the card image restarted the host"
    fi
    card_not_reset "writing the card image"
    log "update: helm fetched ${digest:0:16} and wrote the inactive slot, nothing restarted"

    power_cycle
    wait_serving
    wait_console card "PARTLABEL=ak-root-b" 60
    grep -aq "PARTLABEL=ak-root-a" "${run}/card-console.log" &&
        die "the card booted slot A after the power cycle"
    wait_console card "ak-helm: card image: the running slot is the primary" 600
    log "update: the power cycle booted slot B on trial, and keep_image made it the primary"

    power_cycle
    wait_serving
    wait_console card "PARTLABEL=ak-root-b" 60
    log "update: the next power cycle booted slot B again"

    wait_console card "ak-helm: decommissioned: keys, media and identity cleared" 600
    local pid status=0
    pid="$(cat "${run}/controller.pid")"
    wait "${pid}" || status=$?
    rm -f "${run}/controller.pid"
    [[ "${status}" -eq 0 ]] ||
        die "the controller failed, status ${status}: $(tail -n 2 "${run}/controller.log")"
    grep -q "kind=decommission_progress" "${run}/controller.log" ||
        die "the controller got no decommission_progress report"
    log "decommission: helm reported it and cleared its keys, media and identity"

    stop_helper "${run}/boot-layer.pid"
    rm -f "${run}/controller.port" "${run}/boot-layer.port"
    cmd_down
    log "card-update PASS"
}

# Task 12's move between placements, both ways, with no guests (hull-boot
# --guests --migrate runs it with guests): the controller's card_placement
# is kept for the next card boot, and only a host power cycle (the card's
# power) applies it.
cmd_split() {
    local pki="" controller=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --pki) pki="$2"; shift 2 ;;
            --controller) controller="$2"; shift 2 ;;
            *) die "split: unknown argument: $1" ;;
        esac
    done
    [[ -f "${pki}/controller-ed25519.pem" && -f "${pki}/controller.pem" ]] ||
        die "--pki: harbor/bf2/build.sh's OUT/pki"
    [[ -x "${controller}" ]] || die "--controller: the build tree's ak-test-controller"
    load_env
    cmd_install
    rm -f "${run}/split.done"
    printf '%s\n' "card-placement 1 split ${card_serial} ${data_serial}" wait-reconnect \
        "card-placement 2 combined ${card_serial}" wait-reconnect \
        "wait-file ${run}/split.done" >"${run}/controller.script"
    start_controller "${controller}" "${pki}"
    cmd_up
    cmd_power on
    wait_serving
    wait_console card "ak-helm: boot: 1 slot\(s\) ready" 600
    grep -aq "running as a combined card" "${run}/card-console.log" ||
        die "the card did not start in the combined placement"
    wait_console card "ak-helm: card placement: kept, this card runs as control from its next boot" 300
    ! console_since card | grep -aq "card placement refused" || die "helm refused the placement"
    log "combined: helm kept the split placement for its next boot; nothing moved"
    split_to_data_card
    combined_again
    : >"${run}/split.done"
    local pid status=0
    pid="$(cat "${run}/controller.pid")"
    wait "${pid}" || status=$?
    rm -f "${run}/controller.pid" "${run}/split.done"
    [[ "${status}" -eq 0 ]] ||
        die "the controller failed, status ${status}: $(tail -n 2 "${run}/controller.log")"
    rm -f "${run}/controller.port"
    cmd_down
    log "split PASS"
}

# The data card and its cable go in, and a power cycle makes the card the
# control card: helm with no data role of its own, which opens slot 1
# over the cable to the data card's oar-net.
split_to_data_card() {
    : >"${run}/data-card"
    console_mark card
    console_mark data
    power_cycle
    wait_console card "running as a control card" 900
    wait_console card "ak-helm: control card of a split placement: sidebands on p1" 600
    wait_console data "running as a data card" 900
    wait_console data "ak-card-init: started oar-net-data \\(pid" 300
    wait_console data "ak-oar-net: helm sideband on ether:p1: session open" 600
    wait_console card "ak-helm: slot 1: sideband open on p1 to the data card" 600
    wait_console card "http-boot: serving on pf0hpf" 600
    ! console_since card | grep -aqE "ak-card-init: started oar-net \(pid" ||
        die "the control card started its own oar-net"
    ! console_since data | grep -aq "ak-card-init: started helm" || die "the data card started helm"
    log "split: the control card runs helm alone and reaches the data card's oar-net over the cable"
}

# Back to combined: the controller's record is kept, the data card comes
# out, and a power cycle brings oar-net back on the card.
combined_again() {
    wait_console card "ak-helm: card placement: kept, this card runs as combined from its next boot" 600
    rm -f "${run}/data-card"
    console_mark card
    power_cycle
    wait_console card "running as a combined card" 900
    wait_console card "ak-card-init: started oar-net \\(pid" 300
    wait_console card "ak-helm: boot: 1 slot\(s\) ready" 600
    ! vm_running data || die "the data card is still running"
    ! console_since card | grep -aq "split placement" || die "helm still runs as the control card"
    log "combined: oar-net is back on the card and helm links to it"
}

# wait_console on the host, but on failure first the host's own lines
# (hull-init, hull-agent, the kernel's VFIO and panic lines) and helm's
# mailbox lines into the job log, since CI keeps the consoles only as an
# artifact.
host_wait() {
    if ! (wait_console host "$@"); then
        log "host console (last hull and kernel lines):"
        console_since host | tr -d '\r' | grep -aE 'hull-|vfio|VFIO|virtio|DMAR|panic|Kernel|Call Trace|error' |
            tail -n 60 >&2 || true
        # The firmware's boot attempts, when hull never started.
        log "host console (firmware boot lines):"
        console_since host | tr -d '\r' | grep -aE 'BdsDxe|HTTP|URI|Boot0|MAC:|Error' |
            tail -n 30 >&2 || true
        if [[ -f "${run}/hostport.pcap" ]]; then
            log "host port, the host's end (IPv4):"
            python3 -I "${bf2}/ipv4_pcap.py" "${run}/hostport.pcap" 80 >&2 || true
        fi
        if [[ -f "${run}/card-hostport.pcap" ]]; then
            log "host port, the card's end (IPv4):"
            python3 -I "${bf2}/ipv4_pcap.py" "${run}/card-hostport.pcap" 80 >&2 || true
        fi
        card_counters "the host wait failed"
        if [[ -f "${run}/link-sampler.log" ]]; then
            log "host port's virtio queues, both ends (link-sampler.log, last samples):"
            tail -n 200 "${run}/link-sampler.log" >&2 || true
        fi
        if [[ -f "${run}/card-stall.log" ]]; then
            log "card QEMU, healthy and while it didn't answer QMP (card-stall.log):"
            head -n 3000 "${run}/card-stall.log" >&2 || true
        fi
        log "card console (helm's mailbox and boot lines):"
        console_since card | tr -d '\r' | grep -aE 'mailbox|provision|boot function|http-boot' |
            tail -n 30 >&2 || true
        log "controller log (last lines):"
        tail -n 20 "${run}/controller.log" >&2 || true
        die "host: no '$1' on the console"
    fi
}

# The same for a wait on the card's console.
card_wait() {
    if ! (wait_console card "$@"); then
        log "card console (helm's last lines):"
        console_since card | tr -d '\r' | grep -a 'ak-helm' | tail -n 40 >&2 || true
        # The roles helm doesn't speak for: what init started and how each
        # ended, and what the data roles said (the job log is often all a
        # reader has, without the uploaded console).
        log "card console (init's and the data roles' last lines):"
        console_since card | tr -d '\r' | grep -aE 'ak-card-init|ak-oar-(net|blk)|ak-storage' |
            tail -n 40 >&2 || true
        log "card console (last lines):"
        console_since card | tr -d '\r' | tail -n 30 >&2 || true
        log "BMC log (last lines):"
        tail -n 10 "${run}/bmc.log" >&2 || true
        log "controller log (last lines):"
        tail -n 20 "${run}/controller.log" >&2 || true
        die "card: no '$1' on the console"
    fi
}

# Waits up to $1 seconds for hull-init to start on the host, resetting the
# host through the BMC (a warm reset: the card stays up) each time its
# firmware gives up with nothing to boot, at most $2 times. The firmware
# doesn't try again by itself, so one late answer from helm (the card's
# QEMU stalled for minutes in harbor runs 2 to 10, blocked in a write to
# a host link nothing read, until link_relay.py took every link) would
# fail the case. helm keeps serving the image
# until hull's first mailbox frame, so a second try finds it. Each reset
# is logged, so a pass says it needed one.
host_boot_retrying() {
    local timeout="$1" retries="$2" deadline seen=0 n
    deadline=$((SECONDS + timeout))
    while ! console_since host | grep -aq "hull-init: PCR 11 sha256 "; do
        ((SECONDS < deadline)) || return 0  # hull_model_booted's wait reports it
        n="$(console_since host | grep -ac "BdsDxe: No bootable option or device was found" || true)"
        if ((n > seen)); then
            seen="${n}"
            ((retries > 0)) || return 0
            retries=$((retries - 1))
            log "host: the firmware found nothing to boot (helm's HTTP Boot didn't answer in time); resetting the host"
            card_counters "the firmware gave up"
            cmd_power restart
        fi
        sleep 5
    done
}

# The host up on hull image $1 with model profile $2 (both SHA-256s), of
# model $3 with $4 guest NIC functions, since the consoles' marks: helm
# fetched both from the boot layer and served the image to the host's
# HTTP Boot; Secure Boot ran it (systemd's stub measured it into PCR 11,
# which must be the build's), hull-init measured the frame helm sent
# over the mailbox into PCR 15, took its allow-list from the profile the
# frame names, and found the mailbox by the table's Ethernet row; and
# hull-agent serves the mailbox.
hull_model_booted() {
    local digest="$1" profile_digest="$2" model="$3" functions="$4"
    card_wait "boot function: hull ${digest:0:16} \(1\)" 900
    grep -q "GET /images/v1/images/${digest}/data" "${run}/boot-layer.log" ||
        die "helm did not fetch the image from the boot layer"
    grep -q "GET /images/v1/profiles/${profile_digest}" "${run}/boot-layer.log" ||
        die "helm did not fetch ${model}'s profile ${profile_digest:0:16} from the boot layer"
    log "card: helm fetched the assigned hull image and ${model}'s profile and serves the image on the host port"

    host_wait "hull-init: PCR 11 sha256 " 900
    local want got
    want="$(tr -d '[:space:]' <"${hull_dir}/pcr11")"
    got="$(console_since host | grep -ao 'hull-init: PCR 11 sha256 [0-9a-f]*' | head -1 | awk '{print $5}')"
    [[ "${got}" == "${want}" ]] || die "host PCR 11 is ${got}, the build predicted ${want}"
    log "host: booted the signed hull image under Secure Boot, PCR 11 ${got:0:16}"
    host_wait "hull-init: provisioning sha256 " 300
    local line frame pcr15 expect
    line="$(console_since host | grep -ao 'hull-init: provisioning sha256 [0-9a-f]*, PCR 15 sha256 [0-9a-f]*' | head -1)"
    frame="$(awk '{print $4}' <<<"${line}" | tr -d ,)"
    pcr15="$(awk '{print $8}' <<<"${line}")"
    # PCR 15 starts at zeros, and hull-init's is its only extend.
    expect="$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(bytes(32) + bytes.fromhex(sys.argv[1])).hexdigest())' "${frame}")"
    [[ -n "${frame}" && "${pcr15}" == "${expect}" ]] ||
        die "host PCR 15 is ${pcr15:-unread}, want ${expect} for the frame ${frame:-unread}"
    host_wait "hull-init: model ${model}, release 1, profile sha256 ${profile_digest}" 120
    host_wait "hull-init: mailbox [0-9a-f:.]+ \(ethernet\), ${functions} function\(s\), server 7, boot epoch [1-9]" 120
    # hull-agent up on the mailbox: it takes the controller key the
    # harbor build compiled into it, attached, and serves.
    host_wait "hull-agent: server 7, boot epoch [1-9][0-9]*, sequence floor" 300
    ! console_since host | grep -aq "Kernel panic" || die "the host's hull panicked: $(console_since host | grep -a 'hull-agent:' | tail -1)"
    log "host: hull-init measured helm's frame into PCR 15 (${pcr15:0:16}), took model ${model}'s allow-list (${functions} guest NIC function(s)) from its profile, and hull-agent serves the mailbox"
}

cmd_hull_boot() {
    local hull_dir="" pki="" controller="" load=no guests=no migrate=no i
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --hull-dir) hull_dir="$2"; shift 2 ;;
            --pki) pki="$2"; shift 2 ;;
            --controller) controller="$2"; shift 2 ;;
            --load) load=yes; shift ;;
            --guests) guests=yes; shift ;;
            --migrate) migrate=yes; shift ;;
            *) die "hull-boot: unknown argument: $1" ;;
        esac
    done
    [[ -f "${hull_dir}/hull.efi" && -f "${hull_dir}/pcr11" ]] ||
        die "--hull-dir: harbor/bf2/build.sh --hull's OUT/hull"
    local profile="${hull_dir}/profiles/harbor-bf2/profile" second="${hull_dir}/profiles/harbor-bf2-one/profile"
    [[ -f "${profile}" && -f "${second}" ]] ||
        die "--hull-dir: no model profiles in ${hull_dir}/profiles (harbor/bf2/build.sh --hull)"
    [[ -f "${pki}/controller-ed25519.pem" && -f "${pki}/controller.pem" ]] ||
        die "--pki: harbor/bf2/build.sh's OUT/pki"
    [[ -x "${controller}" ]] || die "--controller: the build tree's ak-test-controller"
    load_env
    [[ "${BF2_HOST_SECURE_BOOT}" == yes && "${BF2_HOST_TPM}" == yes &&
        "${BF2_HOST_MAILBOX}" == virtio ]] ||
        die "hull-boot: prepare with --host-cert and --host-tpm, and the virtio mailbox"
    [[ "${migrate}" == no || "${guests}" == yes ]] || die "hull-boot --migrate needs --guests"
    rm -f "${run}/agent.port" "${run}/load.go" "${run}/load.on" "${run}/model2.go" "${run}"/guest*.pcap
    clear_phases
    if [[ "${guests}" == yes ]]; then
        [[ "${BF2_GUEST_NICS}" -ge 2 ]] || die "hull-boot --guests: prepare with --guest-nics 2 or more"
        [[ "${BF2_HOST_ACCEL}" == kvm ]] ||
            die "hull-boot --guests: tenants need nested KVM in the host (a KVM harbor host)"
    fi
    if [[ "${load}" == yes || "${guests}" == yes ]]; then
        [[ -z "${BF2_OOB_BRIDGE}" ]] ||
            die "hull-boot --load and --guests: the agent is reached through QEMU's user network (prepare --oob-bridge none)"
        python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])' \
            >"${run}/agent.port"
    fi
    cmd_install

    # The boot layer, holding the image and both models' profiles under
    # the keys helm asks for.
    local digest profile_digest second_digest
    digest="$(sha256sum "${hull_dir}/hull.efi" | cut -d' ' -f1)"
    profile_digest="$(sha256sum "${profile}" | cut -d' ' -f1)"
    second_digest="$(sha256sum "${second}" | cut -d' ' -f1)"
    start_boot_layer "${hull_dir}/hull.efi" --profile "${profile}" --profile "${second}"

    # The controller: it waits for helm to register, assigns the image,
    # then waits on a report that never comes (vm_exited: no tenant runs),
    # only to keep the link up until the scenario stops it.
    # With --load it then times vm-status (VM 1 is unknown to hull, so
    # helm relays each to hull over the mailbox and back), idle once
    # load.go appears and under load once load.on does, then ends.
    # Before the load test (the controller ends with it): the second
    # model, the same image assigned with the other profile once
    # model2.go appears, and a host power cycle to boot it. The guests
    # are destroyed by then; force, so that helm does not refuse the
    # cycle for a VM it has not yet seen exit.
    {
        printf 'boot-image 1 1 %s %s\n' "${hull_dir}/hull.efi" "${profile}"
        [[ "${guests}" == yes ]] && guests_script
        [[ "${migrate}" == yes ]] && migrate_script
        printf 'wait-file %s\n' "${run}/model2.go"
        printf 'boot-image 2 1 %s %s\n' "${hull_dir}/hull.efi" "${second}"
        printf 'host-power cycle force\nexpect ok\n'
        if [[ "${load}" == yes ]]; then
            printf 'wait-file %s\n' "${run}/load.go"
            for i in $(seq 1 10); do printf 'vm-status 1\nexpect unknown_vm\nsleep 500\n'; done
            printf 'wait-file %s\n' "${run}/load.on"
            for i in $(seq 1 30); do printf 'vm-status 1\nexpect unknown_vm\nsleep 500\n'; done
        elif [[ "${guests}" == no ]]; then
            printf 'wait vm_exited\n'
        fi
    } >"${run}/controller.script"
    start_controller "${controller}" "${pki}"

    cmd_up
    cmd_power on
    wait_serving
    hull_model_booted "${digest}" "${profile_digest}" harbor-bf2 2
    grep -q "server 7 registered" "${run}/controller.log" ||
        die "helm filled the boot function without the controller's link"
    [[ "${guests}" == yes ]] && guests_test
    [[ "${migrate}" == yes ]] && migrate_test

    # Two models, one image (host-model-profiles task 10): the controller
    # assigns the same image with harbor-bf2-one's profile and power-
    # cycles the host, which boots it with that model's allow-list.
    console_mark card
    console_mark host
    : >"${run}/model2.go"
    hull_model_booted "${digest}" "${second_digest}" harbor-bf2-one 1
    log "two models: the same hull image booted harbor-bf2 and then harbor-bf2-one, each with its own profile"
    [[ "${load}" == yes ]] && load_test

    stop_helper "${run}/controller.pid"
    stop_helper "${run}/boot-layer.pid"
    rm -f "${run}/controller.port" "${run}/boot-layer.port" "${run}/agent.port" \
        "${run}/load.go" "${run}/load.on" "${run}/model2.go"
    clear_phases
    cmd_down
    log "hull-boot PASS"
}

# The host_storage placement (storage-vm-nvme task 19f): see the header.
# Where the case can fail on the host it prints hull's, the storage VM's
# and the tenant's lines first (host_wait), as CI keeps the consoles only
# as an artifact.
cmd_storage_vm() {
    local hull_dir="" pki="" controller=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --hull-dir) hull_dir="$2"; shift 2 ;;
            --pki) pki="$2"; shift 2 ;;
            --controller) controller="$2"; shift 2 ;;
            *) die "storage-vm: unknown argument: $1" ;;
        esac
    done
    local image="${hull_dir}/hull-storage.efi" profile="${hull_dir}/profiles/harbor-bf2-storage/profile"
    [[ -f "${image}" && -f "${hull_dir}/pcr11" && -f "${profile}" ]] ||
        die "--hull-dir: harbor/bf2/build.sh --storage-vm's OUT/hull-storage"
    [[ -f "${pki}/controller-ed25519.pem" && -f "${pki}/controller.pem" ]] ||
        die "--pki: harbor/bf2/build.sh's OUT/pki"
    [[ -x "${controller}" ]] || die "--controller: the build tree's ak-test-controller"
    load_env
    [[ "${BF2_STORAGE_VM:-no}" == yes && "${BF2_HOST_SECURE_BOOT}" == yes && "${BF2_HOST_TPM}" == yes &&
        "${BF2_HOST_MAILBOX}" == virtio ]] ||
        die "storage-vm: prepare with --storage-vm, --host-cert and --host-tpm, and the virtio mailbox"
    [[ "${BF2_HOST_CPUS}" -ge 6 && "${BF2_GUEST_NICS}" -ge 2 ]] ||
        die "storage-vm: prepare with --host-cpus 6 or more (the model's cores 2-5) and 2 guest NICs"
    [[ "${BF2_HOST_ACCEL}" == kvm ]] ||
        die "storage-vm: the storage VM and the tenant need nested KVM in the host (a KVM harbor host)"
    rm -f "${run}/storage.go" "${run}/storage.stop" "${run}/storage-net.log" "${run}/host.mark"
    # The storage link's cable, before either VM starts (both reconnect
    # to it): harbor/bf2/link_relay.py, which drops what the host's
    # storage function doesn't take instead of stalling the card's QEMU.
    # Every host function's cable too (harbor/bf2/vm.sh): in harbor run 10
    # the card's QEMU sat in a write to the mailbox link for minutes, as
    # helm's mailbox frames filled a socket that nothing on the host read
    # before hull, and the host's HTTP Boot DHCP waited behind it.
    local link links=(storage hostport mailbox) g
    for ((g = 0; g < BF2_GUEST_NICS; g++)); do links+=("guest${g}"); done
    for link in "${links[@]}"; do
        stop_helper "${run}/${link}-link.pid"
        python3 -I "${bf2}/link_relay.py" --a "${run}/${link}-card.sock" --b "${run}/${link}-host.sock" \
            --log "${run}/${link}-link.log" >>"${run}/${link}-link.stderr" 2>&1 &
        printf '%s\n' "$!" >"${run}/${link}-link.pid"
    done
    # The fault agent, only to read the card's network counters when a
    # wait fails (card_counters).
    if [[ -z "${BF2_OOB_BRIDGE}" ]]; then
        python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])' \
            >"${run}/agent.port"
    fi
    cmd_install

    local digest profile_digest
    digest="$(sha256sum "${image}" | cut -d' ' -f1)"
    profile_digest="$(sha256sum "${profile}" | cut -d' ' -f1)"
    start_boot_layer "${image}" --profile "${profile}"
    # The placement first: helm keeps it for the card's next boot, which
    # the host power cycle below is. Then the image, once helm is back,
    # and VM 1 with its volume once the storage VM serves (storage.go);
    # VM 1 goes when the tenant has timed its I/O (storage.stop). The
    # image comes after that power cycle has started the host's firmware,
    # which found nothing to boot (harbor run 2: "Unexpected network
    # error" and no hull), so helm cycles the host once more to boot it,
    # as hull-boot's second model does.
    {
        printf '%s\n' "card-placement 1 host-storage ${card_serial}" wait-reconnect
        printf 'boot-image 1 1 %s %s\n' "${image}" "${profile}"
        printf 'host-power cycle force\nexpect ok\n'
        printf 'wait-file %s\n' "${run}/storage.go"
        printf '%s\nexpect ok\n' "create-vm 1 1 1024" "create-volume 0x51 1 1" \
            "attach-volume 0x51 1 4 0 nvme"
        printf 'wait-file %s\n' "${run}/storage.stop"
        printf '%s\nexpect ok\n' "destroy-vm 1"
    } >"${run}/controller.script"
    start_controller "${controller}" "${pki}"
    # The switch port behind the card's p1: plugged in before the card
    # starts, and plugged back after each of its restarts.
    python3 -I "${bf2}/storage_net.py" --socket "${run}/dac.sock" --log "${run}/storage-net.log" \
        --vlan 30 --target 10.0.3.15 --source 10.0.3.2 >>"${run}/storage-net.stderr" 2>&1 &
    printf '%s\n' "$!" >"${run}/storage-net.pid"
    # Both ends of the host port's virtio queues every 10 s, for a host
    # that doesn't boot (harbor runs 4 and 5: the firmware's DHCP
    # discovers reached the card minutes late, together).
    rm -f "${run}/link-sampler.log" "${run}/card-stall.log"
    local agent_port=()
    [[ -f "${run}/agent.port" ]] && agent_port=(--agent-port "$(cat "${run}/agent.port")")
    python3 -I "${bf2}/link_sampler.py" --card-qmp "${run}/card.qmp" --host-qmp "${run}/host.qmp" \
        --device hostport --link pf0hpf "${agent_port[@]}" --interval 10 \
        --card-pid "${run}/card.pid" --stall-log "${run}/card-stall.log" \
        --log "${run}/link-sampler.log" >>"${run}/link-sampler.stderr" 2>&1 &
    printf '%s\n' "$!" >"${run}/link-sampler.pid"

    cmd_up
    cmd_power on
    wait_serving
    card_wait "running as a combined card" 60
    card_wait "ak-helm: card placement: kept, this card runs as host-storage from its next boot" 600
    ! console_since card | grep -aq "card placement refused" || die "helm refused the host-storage placement"
    log "combined: helm kept the host-storage placement for its next boot; nothing moved"

    power_cycle
    wait_serving
    card_wait "running as a host-storage card" 60
    card_wait "ak-card-init: started oar-net-storage \\(pid" 300
    card_wait "ak-helm: host_storage placement: storage VM sidebands on pf0mb" 300
    # Either of oar-net's storage lines: the first is printed as the
    # representor goes promiscuous, and the kernel's line about that can
    # land inside it on the shared console. The ARP check below is what
    # proves the port.
    card_wait "ak-oar-net: (storage 1 port on VLAN 30 at pf0sv0|storage target in storage VM 1)" 300
    ! console_since card | grep -aqE "ak-card-init: started oar-(blk|net) \\(pid" ||
        die "the host-storage card started a role of the combined placement"
    log "host-storage: the card runs helm and oar-net with the storage function on VLAN 30, and no oar-blk"

    card_counters "before the host boots"
    host_boot_retrying 900 2
    hull_model_booted "${digest}" "${profile_digest}" harbor-bf2-storage 2
    host_wait "hull-init: storage VM 1 image version .* matches its descriptor" 60
    log "host: hull-storage carries storage VM 1's signed image, measured with hull"
    host_wait "hull-agent: storage VM 1 up" 600
    # Guests' serial lines share the host's console with hull's log, and
    # hull's heartbeat often lands inside a storage VM line (harbor/
    # kvm.sh's drive lines, AK #387): match a short tail of each only.
    host_wait "2 function\\(s\\), 1 drive\\(s\\)" 600
    host_wait "10\\.0\\.3\\.15/24" 300
    host_wait "\\(ak\\.format_blank\\)" 600
    host_wait "image store\\(s\\), serving" 600
    host_wait "hull-agent: storage VM 1 heartbeat" 300
    log "host: storage VM 1 runs under Cloud Hypervisor, formatted the host's NVMe drive and serves"
    card_wait "ak-helm: slot 4: sideband open on pf0mb to host storage VM 1" 600
    log "sideband: helm's slot 4 reached storage VM 1 over the host port"

    local deadline=$((SECONDS + 300))
    while ! grep -aq "arp reply: 10.0.3.15 is at" "${run}/storage-net.log" 2>/dev/null &&
        ((SECONDS < deadline)); do
        sleep 2
    done
    if ! grep -aq "arp reply: 10.0.3.15 is at" "${run}/storage-net.log" 2>/dev/null; then
        log "storage network log:"
        cat "${run}/storage-net.log" >&2 2>/dev/null || true
        card_counters "no ARP reply"
        die "storage network: no ARP reply from the storage VM on VLAN 30 within 300 s"
    fi
    log "storage network: the storage VM answered on VLAN 30 through the card's uplink ($(grep -a 'arp reply' "${run}/storage-net.log" | head -1 | sed 's/.* is at //'))"

    grep -q "server 7 registered" "${run}/controller.log" ||
        die "helm booted the host without the controller's link"
    # helm reports the storage VM's functions once its sideband is open;
    # without them in two minutes the commands go anyway, and
    # create-volume says why.
    deadline=$((SECONDS + 120))
    while ! grep -aEq "kind=inventory .*functions=[1-9]" "${run}/controller.log" &&
        ((SECONDS < deadline)); do
        sleep 2
    done
    grep -aEq "kind=inventory .*functions=[1-9]" "${run}/controller.log" ||
        log "no inventory with the storage VM's functions yet; attaching anyway"
    : >"${run}/storage.go"
    host_wait "hull-agent: storage VM 1 function 0, VM 1: attached, interrupts direct" 300
    log "tenant: VM 1 has volume 0x51 as NVMe on storage VM 1's function 0"
    host_wait "ak-harbor-tenant: latency nvme" 300
    host_wait "ak-harbor-tenant: latency done" 900
    log "tenant: $(console_since host | tr -d '\r' | grep -ao 'ak-harbor-tenant: latency round [0-9]* read .*' | tail -1)"
    console_since host | tr -d '\r' | grep -aoE "ak-harbor-tenant: latency round [0-9]+ [a-z-]+ n=[0-9]+ errors=[1-9]" &&
        die "tenant: I/O errors on the storage VM's volume"

    : >"${run}/storage.stop"
    local pid status=0
    pid="$(cat "${run}/controller.pid")"
    deadline=$((SECONDS + 120))
    while kill -0 "${pid}" 2>/dev/null && ((SECONDS < deadline)); do
        sleep 1
    done
    kill -0 "${pid}" 2>/dev/null && die "VM 1 was not destroyed within 120 s"
    wait "${pid}" || status=$?
    rm -f "${run}/controller.pid"
    [[ "${status}" -eq 0 ]] ||
        die "the controller failed, status ${status}: $(tail -n 2 "${run}/controller.log")"
    log "tenant: VM 1 destroyed"

    stop_helper "${run}/storage-net.pid"
    stop_helper "${run}/link-sampler.pid"
    stop_helper "${run}/boot-layer.pid"
    rm -f "${run}/controller.port" "${run}/boot-layer.port" "${run}/storage.go" "${run}/storage.stop" "${run}/agent.port"
    cmd_down
    log "storage-vm PASS"
}

cmd_down() {
    stop_helper "${run}/storage-net.pid"
    stop_helper "${run}/link-sampler.pid"
    local pid
    for pid in "${run}"/*-link.pid; do
        stop_helper "${pid}"
    done
    stop_helper "${run}/controller.pid"
    stop_helper "${run}/boot-layer.pid"
    if bmc_pid_running; then
        cmd_power off 2>/dev/null || true
        kill "$(cat "${run}/bmc.pid")" 2>/dev/null || true
    fi
    rm -f "${run}/bmc.pid"
    if [[ -f "$(env_file)" ]]; then
        "${bf2}/vm.sh" "${run}" host stop
        "${bf2}/vm.sh" "${run}" card stop
    fi
    : >"${run}/nics" 2>/dev/null || true
    log "bluefield2 mode down"
}

case "${command}" in
    prepare) cmd_prepare "$@" ;;
    install) cmd_install ;;
    up) cmd_up ;;
    power) cmd_power "$@" ;;
    bmc) cmd_bmc "$@" ;;
    nic) cmd_nic "$@" ;;
    wait) load_env; wait_console "$@" ;;
    cmdline) "${bf2}/vm.sh" "${run}" "${1:-card}" cmdline ;;
    smoke) cmd_smoke ;;
    faults) cmd_faults ;;
    hull-boot) cmd_hull_boot "$@" ;;
    card-update) cmd_card_update "$@" ;;
    split) cmd_split "$@" ;;
    storage-vm) cmd_storage_vm "$@" ;;
    role-faults) cmd_role_faults ;;
    down) cmd_down ;;
    *) die "unknown command: ${command} (--help)" ;;
esac
