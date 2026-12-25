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
    local host_disk="" oob="auto" pki=""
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
        fw_code="$(first_file /usr/share/AAVMF/AAVMF_CODE.fd /usr/share/AAVMF/AAVMF_CODE.ms.fd)" ||
            die "AAVMF not found (apt install qemu-efi-aarch64)"
        fw_vars="$(first_file /usr/share/AAVMF/AAVMF_VARS.fd)" || die "AAVMF variables not found"
        boot_name="BOOTAA64.EFI"
    fi
    host_code="$(first_file /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/edk2/ovmf/OVMF_CODE.fd)" ||
        die "OVMF not found (apt install ovmf)"
    host_vars="${fw_vars}"
    [[ "${arch}" == x86_64 ]] || host_vars="$(first_file /usr/share/OVMF/OVMF_VARS_4M.fd)"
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
    truncate -s 64M "${run}/install.img"
    mkfs.fat -F 32 -n AK-INSTALL "${run}/install.img" >/dev/null
    MTOOLS_SKIP_CHECK=1 mmd -i "${run}/install.img" ::/EFI ::/EFI/BOOT
    MTOOLS_SKIP_CHECK=1 mcopy -i "${run}/install.img" "${installer}" "::/EFI/BOOT/${boot_name}"
    # Secure Boot on, with the image's own certificate as the platform key,
    # the KEK and the only db entry: anything not signed by it is refused.
    virt-fw-vars --input "${fw_vars}" --output "${run}/card-vars.fd" \
        --set-pk "${key_owner}" "${cert}" --add-kek "${key_owner}" "${cert}" \
        --add-db "${key_owner}" "${cert}" --secure-boot >/dev/null
    cp "${host_vars}" "${run}/host-vars.fd"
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
    } >"$(env_file)"
    : >"${run}/nics"
    log "bluefield2 mode prepared in ${run} (card ${arch}, ${accel}; host ${host_accel})"
}

vm_running() { [[ -f "${run}/$1.pid" ]] && kill -0 "$(cat "${run}/$1.pid")" 2>/dev/null; }

# Wait for REGEX on VM $1's console, up to $3 seconds; fails on timeout.
wait_console() {
    local vm="$1" regex="$2" timeout="${3:-${boot_timeout_s}}" deadline
    deadline=$((SECONDS + timeout))
    while ! grep -aEq "${regex}" "${run}/${vm}-console.log" 2>/dev/null; do
        ((SECONDS < deadline)) || die "${vm}: no '${regex}' on the console after ${timeout} s"
        vm_running "${vm}" || die "${vm}: the VM exited before '${regex}' (see ${run}/${vm}-console.log)"
        sleep 2
    done
}

cmd_install() {
    load_env
    vm_running card && die "the card VM is running: power off first"
    rm -f "${run}/card-console.log"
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

cmd_up() {
    load_env
    bmc_pid_running && { log "ak-bmc-sim already running"; return 0; }
    rm -f "${run}/bmc.port" "${run}/bmc.control"
    : >"${run}/bmc.log"
    python3 -I "${HARBOR_DIR}/bmc_sim.py" --cert "${run}/bmc.crt" --key "${run}/bmc.key" \
        --port-file "${run}/bmc.port" --log "${run}/bmc.log" --control "${run}/bmc.control" \
        --host-cmd "${bf2}/vm.sh ${run} host" --card-cmd "${bf2}/vm.sh ${run} card" \
        --warm-reset "${BF2_WARM_RESET}" >>"${run}/bmc.stderr" 2>&1 &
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

cmd_down() {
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
    down) cmd_down ;;
    *) die "unknown command: ${command} (--help)" ;;
esac
