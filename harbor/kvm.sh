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
#         khold drive QEMU nvme 00:07.0  } build --service-vms only: the
#         khold net   virtio-net 00:08.0 } khold service VM's, its NIC on
#                     10.0.3.0/24 with the node's hold port forwarded to
#                     L0's 127.0.0.1:17460
#         S3 drive    QEMU nvme 00:09.0  } and the S3 service VM's, its NIC
#         S3 net      virtio-net 00:0a.0 } on 10.0.4.0/24
#                     (.kiro/specs/hull-host-agent/ task 12f)
#         root port   QEMU pcie-root-port 00:0b.0 } build --direct-drives
#         direct drive QEMU nvme behind it        } only: hull's direct
#                     drive 6.0 (.kiro/specs/storage-vm-nvme/ task 20d),
#                     which needs harbor/deps.sh's QEMU (its nvme device
#                     sanitizes: harbor/qemu-patches/0002)
#
# Commands (all take --run DIR, default harbor/.run/kvm):
#
#   keys          throwaway keys in DIR/keys: the helm image signing key
#                 and the controller command key. Prints the CMake
#                 arguments the build tree needs: hull-agent and hull-init
#                 only verify with keys compiled in, and a kvm host needs
#                 AK_CARDLESS_HOSTS (and AK_HOST_STORAGE_VM for
#                 --storage-vm)
#   build --bin-dir DIR --linux SRC [-j N] [--seat-cpus LIST]
#                 [--seat-memory MIB] [--mem SIZE] [--cpus N]
#                 [--storage-vm [--storage-vm-cpus LIST]
#                  [--storage-vm-memory MIB]]
#                 [--service-vms --kythira SRC --kythira-nodes DIR]
#                 [--direct-drives]
#                 [--pair | --server-id N --controller-port P --standby
#                  --kernels-from DIR]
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
#       --cpus say otherwise. It also builds what `latency` needs: helm's
#       slot line for the storage VM's sideband, tenants' kernel and
#       initramfs (ak-harbor-tenant, so --bin-dir also needs it and
#       ak-test-controller), a hull.conf whose storage VM formats the
#       blank drive, and that hull image twice, once per interrupt mode,
#       each with its own installer (installer-direct, installer-relay).
#       --service-vms instead adds a storage host's two service VMs
#       (hull-host-agent task 12f), from kythira's real images: SRC is a
#       kythira checkout and DIR holds its khold_node and s3_gateway_node
#       (its Metal Module run's service-vm-nodes). The init and the TPM key
#       provider are compiled from SRC, and SRC's images/uki/build.sh
#       builds the khold image (with --bin-dir's ak-khold, trusting this
#       run's storage CA, its helm slot 1 vsock:1057) and the S3 one
#       (booting from a boot node at 10.0.4.2:9443 nobody serves); each is
#       packed with ak-image-pack --kind service-vm --service and signed
#       with the image key, and goes in both slots. hull.conf gets the
#       allow-list (both drives and NICs, a TPM range for the S3 VM) and
#       `server-id mailbox`: hull-agent asks the active helm guest for
#       this boot's frame (hull-host-agent Requirement 12, task 13e). So
#       the helm guest is a production one: not enrolled, a sealed store
#       and its keys on the helm disk, enrolling with harbor's stand-in
#       for kythira metal (harbor/enroll_endpoint.py with ak-harbor-enroll)
#       and taking its layout from the test controller; it also carries
#       harbor's fault agent (ak-harbor-card-agent), which crashes helm
#       for the restart check. Needs ak-khold, ak-test-controller,
#       ak-harbor-enroll and ak-harbor-card-agent in --bin-dir, g++-14 and
#       libboost-json-dev.
#       --direct-drives (with --storage-vm: a tenant boots by its first
#       volume) adds a whole NVMe drive behind L1's root port 00:0b.0 and
#       hull.conf's `direct-drive 6 port 0000:00:0b.0 id 1b36:0010`, so it
#       is drive 6.0, and grows the storage VM's drive to 3G for the two
#       volumes of `drives`. QEMU must be harbor/deps.sh's: QEMU's nvme
#       device has no Sanitize command or log without harbor's patch
#       --pair builds the two-server case (helm-kvm-guests task 12):
#       server 7 here and server 8 in DIR/server-8, each with its own PKI,
#       helm.conf (server 8's controller is 10.0.2.2:7445), helm guest
#       image, hull image and installer, the keys shared, and both
#       hull.confs with a standby seat (--standby: `max 2`, the standby on
#       CPU 2; L1 gets 6G). Server 8 is built by the same command with
#       --server-id 8 --controller-port 7445 --standby --kernels-from DIR,
#       which copies server 7's kernel build trees so only the helm
#       guest's initramfs is linked again. Needs ak-test-controller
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
#                 and its heartbeat reaching hull; with --service-vms
#                 the service VM case below instead of the storage VM's;
#                 then down
#   latency       (--storage-vm builds) the interrupt latency comparison of
#                 storage-vm-nvme task 12: for each interrupt mode, relay
#                 (phase 1: the relay turns the storage VM's notify frames
#                 into the tenant's interrupts) then direct (phase 2: the
#                 storage VM's store to its notify device raises them),
#                 install that mode's hull image, boot L1, and have the
#                 test controller (ak-test-controller on L0's 127.0.0.1:
#                 7443, which helm reaches as 10.0.2.2:7443) create VM 1,
#                 a 1 GiB volume on the storage VM's drive and attach it to
#                 VM 1 as NVMe on storage VM 1's function 0. hull boots the
#                 tenant (ak-harbor-tenant) through the relay; it times
#                 queue-depth-1 4 KiB I/O and prints the numbers on its
#                 console, which reaches L1's. Then VM 1 is destroyed and
#                 L1 stopped. Each mode's lines go to DIR/latency-MODE.txt,
#                 and DIR/latency-summary.md compares the two (each figure
#                 the median over the tenant's rounds)
#   drives        (--direct-drives builds) the direct drive case of
#                 storage-vm-nvme task 20d, on latency's direct image (its
#                 storage VM formats its drive). L1 first boots with a
#                 drive that may hold data (its Sanitize Status log has no
#                 Global Data Erased, and a mark is written on it): hull
#                 must hold it at boot, "data present at boot", and leave
#                 the mark. Then L1 boots again with a new blank drive and
#                 the test controller: hull reads the drive ready, helm's
#                 capacity has the drive, VM 1 gets it at
#                 create-vm (VM 3 asking for it then gets conflict) and
#                 boots by a volume; its tenant (ak-harbor-tenant) finds the
#                 drive blank and writes a pattern on it. VM 1 is destroyed:
#                 hull sanitizes the drive (its DRIVE_SANITIZED ok reaches
#                 the controller as a drive_sanitized report) and it is
#                 ready again. VM 2 gets it and must find it blank, not VM
#                 1's pattern; after VM 2 it is sanitized and ready again
#   pair          (--pair builds) two servers at once: both installed and
#                 booted, each with its own ak-test-controller (server 7's
#                 on L0's 127.0.0.1:7443, server 8's on :7445). On each,
#                 hull-agent runs the kvm host and helm guest 1 is active
#                 on the mailbox; the controller sees hull's one-guest
#                 group in helm_group_status (hull to helm to controller),
#                 sends a signed helm_group growing it to two, waits for
#                 an active guest and a standby, then shrinks it to one
#                 and waits for that; both servers' scripts run side by
#                 side. Then both L1s are stopped
#
# The service VM case (smoke after build --service-vms; hull-host-agent
# Requirement 12.6, task 13e), two boots of one install:
#
#   boot 1  helm is not enrolled: hull is told "unprovisioned" and runs
#           with server ID 0 while the enrollment endpoint (L0's
#           127.0.0.1:7444) refuses helm. Then the endpoint admits it:
#           helm enrolls, and hull takes the frame helm writes (epoch E)
#           with no reboot, extending PCR 15 with its SHA-256, which helm
#           confirms (hull measured boot E, matched). Only then does the
#           test controller (L0's 127.0.0.1:7443) send the host's signed
#           service_vm_layout, which helm keeps for the next boot. Then
#           helm crashes (the fault agent) and ak-card-init restarts it in
#           place: the new helm finds the epoch in hull's hello and
#           begins no boot.
#   boot 2  L1 loses power and boots again: helm, enrolled now, writes
#           epoch E + 1 (the restart spent none) with the stored layout,
#           and hull starts both service VMs from it. The controller
#           answers helm's certificate request with this run's storage CA.
#           The khold VM's init takes the host from hull's frame, formats
#           its drive and starts ak-khold, whose certificate comes from the
#           controller through helm over the vsock sideband; then the node
#           serves TLS on its hold port with it, checked from L0 against
#           the storage CA, and its heartbeat reaches hull. The S3 VM's
#           init reads the same frame and quotes hull's PCRs through
#           hull's TPM proxy (its PCR 15 must be the one hull-agent left),
#           then tries to enroll with kythira metal, which needs metal's
#           helm driver (metal-host-lifecycle task 16) to take an
#           antikythera host's PCR 15 and cannot succeed yet: it never
#           beats, so hull fences it and starts it again, which the case
#           checks too.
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
# The service VM case (task 12f): the controller helm.conf names (L0's
# loopback is 10.0.2.2 on QEMU's user network) and the khold node's hold
# port forwarded to L0.
svc_controller_port=7443
khold_hold_port=17460
# Task 13e: harbor's stand-in for kythira metal's enrollment endpoint
# (helm reaches it as 10.0.2.2:7444), and the helm guest's fault agent's
# port forwarded to L0.
enroll_port=7444
agent_port=17600
# The installer `install` boots (latency picks each mode's).
installer="installer"
# The direct drive's Sanitize Status at L1's start (drives' first boot:
# off, a drive that may hold data).
drive_sanitized=on
# The controller helm.conf names (10.0.2.2:7443 is L0's loopback on QEMU's
# user network) and latency's run of ak-test-controller.
controller_port=7443
# The pair's second server's controller (helm reaches it as 10.0.2.2:7445).
pair_port=7445
pair_timeout_s="${KVM_PAIR_TIMEOUT_S:-1200}"
latency_timeout_s="${KVM_LATENCY_TIMEOUT_S:-1200}"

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
    # A kvm host is cardless code, a storage VM host storage VM code, and
    # direct drives are their own (.kiro/specs/cardless-host-option/):
    # -DAK_...=ON needs no kconfiglib on the runner.
    printf -- '-DAK_CARDLESS_HOSTS=ON -DAK_HOST_STORAGE_VM=ON -DAK_DIRECT_DRIVES=ON -DAK_HELM_IMAGE_KEYS=1:%s -DAK_HULL_CONTROLLER_KEYS=1:%s\n' \
        "$(ed25519_hex "${keys}/image.pem")" "$(ed25519_hex "${keys}/controller.pem")"
}

# The two service VM images (build --service-vms; hull-host-agent task
# 12f), built by kythira's own images/uki/build.sh from the kythira
# checkout $4 with its node binaries in $5, then packed and signed as the
# release would; also the provisioning frame naming them. $1 is the build
# tree's src/, $2 the Linux tree, $3 the jobs.
build_service_vms() {
    local bin_dir="$1" linux="$2" jobs="$3" kythira="$4" nodes="$5" pki="${run}/pki" cxx=g++-14
    command -v "${cxx}" >/dev/null || die "${cxx} not found (the kythira init is C++23)"
    # The storage CA the controller answers khold's request from, and the
    # CA the S3 image trusts boot nodes by (nothing serves one here).
    if [[ ! -f "${pki}/storage-ca.pem" ]]; then
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
            -subj "/CN=harbor kvm storage CA" -keyout "${pki}/storage-ca.key" \
            -out "${pki}/storage-ca.pem" 2>/dev/null
        chmod 0600 "${pki}/storage-ca.key"
    fi
    local kb="${run}/kythira-bin"
    mkdir -p "${kb}"
    # As kythira's Metal Module service-vm and khold-vm jobs build them:
    # header-only kythira code against the system's Boost.JSON and OpenSSL,
    # with kythira's cardless-host support, which a service VM needs
    # (CONFIG_ANTIKYTHERA_CARDLESS_HOSTS; a kythira from before it ignores
    # the definition).
    "${cxx}" -std=c++23 -O2 -I"${kythira}/include" -I"${kythira}/generated" \
        -I"${kythira}/services/metal/include" -DKYTHIRA_HAS_OPENSSL \
        -DKYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS=1 \
        "${kythira}/services/metal/cmd/metal_image/main.cpp" -o "${kb}/kythira-metal-image" \
        -lboost_json -lssl -lcrypto
    "${cxx}" -std=c++23 -O2 -fPIC -shared -fvisibility=hidden -I"${kythira}/include" \
        -I"${kythira}/generated" -I"${kythira}/services/metal/include" \
        "${kythira}/services/metal/cmd/metal_tpm_provider/provider.cpp" \
        -o "${kb}/kythira-metal-tpm.so" -lcrypto -Wl,--exclude-libs,ALL -Wl,-Bsymbolic
    install -m 0755 "${nodes}/khold_node" "${nodes}/s3_gateway_node" "${kb}/"

    # khold: ak-khold over khold_node, its settings matching helm.conf's
    # slot 1 line; the controller key is any Ed25519 key (no khold
    # controller signs layouts here).
    cat >"${run}/khold.env" <<ENV
KYTHIRA_KHOLD_CONTROLLER_KEYS=1:$(ed25519_hex "${keys}/controller.pem")
KYTHIRA_KHOLD_VM_ADDR=20
KYTHIRA_KHOLD_VM_HELM_ADDR=8
KYTHIRA_KHOLD_VM_EID=30
KYTHIRA_KHOLD_VM_HELM_EID=10
KYTHIRA_KHOLD_VM_LINK_MBPS=1000
KYTHIRA_KHOLD_BIND=0.0.0.0
KYTHIRA_LOG_LEVEL=info
ENV
    local uki="${kythira}/services/metal/images/uki/build.sh"
    "${uki}" --image service_vm --service-vm khold --init "${kb}/kythira-metal-image" \
        --ca "${pki}/storage-ca.pem" --service "${kb}/khold_node" --ak-khold "${bin_dir}/ak-khold" \
        --service-env "${run}/khold.env" --kernel-src "${linux}" --out "${run}/svc-khold" -j "${jobs}"
    "${uki}" --image service_vm --service-vm s3_storage --init "${kb}/kythira-metal-image" \
        --ca "${pki}/ca.pem" --service "${kb}/s3_gateway_node" --provider "${kb}/kythira-metal-tpm.so" \
        --boot-url "https://10.0.4.2:9443" --kernel-src "${linux}" --out "${run}/svc-s3" -j "${jobs}"
    local svc dir descriptors
    for svc in khold s3_storage; do
        dir="${run}/svc-khold"
        [[ "${svc}" == s3_storage ]] && dir="${run}/svc-s3"
        rm -rf "${dir}/packed"
        mkdir -p "${dir}/packed"
        "${bin_dir}/ak-image-pack" --host --out "${dir}/packed" --image-version 1 \
            --signing-key-id 1 --kind service-vm --service "${svc}" "${dir}/service-vm.raw" >/dev/null
        descriptors=("${dir}"/packed/*/descriptor.unsigned)
        [[ ${#descriptors[@]} -eq 1 && -f "${descriptors[0]}" ]] ||
            die "ak-image-pack wrote no ${svc} descriptor"
        cp "${descriptors[0]}" "${dir}/service-vm.raw.akhi.raw"
        sign_descriptor "${dir}/service-vm.raw.akhi.raw" "${keys}/image.pem"
    done

    # The host's layout as kythira's registry renders it: one VM a CPU and
    # a 1 GiB page each, its drive by the serial l1_args gives it, its NIC
    # a whole port. The test controller sends it to helm as a signed
    # service_vm_layout record (task 13e), and helm writes it into the
    # frame of the host's next boot.
    cat >"${run}/layout" <<LAYOUT
service-vm khold cpus 2 mem 1024M drives akkholddrive0 net port 0000:00:08.0
service-vm s3_storage cpus 3 mem 1024M drives aks3drive0 net port 0000:00:0a.0
LAYOUT
}

cmd_build() {
    local bin_dir="" linux="" jobs seat_cpus="1" seat_memory=1024 mem="" cpus=""
    local storage_vm=0 sv_cpus="2,3,4" sv_memory=2048
    local service_vms=0 kythira="" kythira_nodes="" direct_drives=0
    local server_id=7 ctl_port="${controller_port}" standby=0 kernels_from="" two=0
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
            --service-vms) service_vms=1; shift ;;
            --kythira) kythira="$2"; shift 2 ;;
            --kythira-nodes) kythira_nodes="$2"; shift 2 ;;
            --direct-drives) direct_drives=1; shift ;;
            --server-id) server_id="$2"; shift 2 ;;
            --controller-port) ctl_port="$2"; shift 2 ;;
            --standby) standby=1; shift ;;
            --kernels-from) kernels_from="$2"; shift 2 ;;
            --pair) two=1; standby=1; shift ;;
            *) die "build: unknown argument: $1" ;;
        esac
    done
    [[ -n "${bin_dir}" && -n "${linux}" ]] || die "build: --bin-dir DIR and --linux SRC are required"
    [[ "${server_id}" =~ ^[1-9][0-9]*$ ]] || die "build: --server-id takes a server number"
    if ((two)); then
        ((storage_vm || service_vms || direct_drives)) && die "build: --pair is a case of its own"
        ((server_id == 7)) || die "build: --pair builds servers 7 and 8"
    fi
    ((storage_vm || service_vms)) && ((server_id != 7 || standby)) &&
        die "build: --server-id and --standby are the plain case's (and --pair's)"
    [[ -f "${keys}/image.pem" && -f "${keys}/controller.pem" ]] ||
        die "no keys in ${keys}: run 'harbor/kvm.sh keys' and build with its arguments"
    local b
    local bins=(hull-init hull-agent ak-host-install ak-card-init ak-helm ak-image-pack)
    ((storage_vm)) && bins+=(ak-storage-vm ak-storage-relay ak-harbor-tenant ak-test-controller)
    if ((service_vms)); then
        ((storage_vm)) && die "build: --storage-vm and --service-vms are separate cases"
        [[ -f "${kythira}/services/metal/images/uki/build.sh" ]] ||
            die "build: --service-vms needs --kythira SRC, a kythira checkout"
        for b in khold_node s3_gateway_node; do
            [[ -f "${kythira_nodes}/${b}" ]] || die "build: --kythira-nodes has no ${b}"
        done
        bins+=(ak-khold ak-test-controller ak-harbor-enroll ak-harbor-card-agent)
    fi
    ((direct_drives && !storage_vm)) &&
        die "build: --direct-drives needs --storage-vm (its tenants boot by a volume)"
    # The build tree must have the cardless code ('keys' prints the
    # argument): without it hull-init refuses this case's hull.conf.
    local autoconf="${bin_dir}/../generated/ak/autoconf.hpp"
    grep -qx '#define AK_CARDLESS_HOSTS 1' "${autoconf}" 2>/dev/null ||
        die "${bin_dir} was not built with AK_CARDLESS_HOSTS (see 'harbor/kvm.sh keys')"
    echo "kvm: build tree ${bin_dir}/..: AK_CARDLESS_HOSTS=y"
    if ((storage_vm)); then
        grep -qx '#define AK_HOST_STORAGE_VM 1' "${autoconf}" 2>/dev/null ||
            die "${bin_dir} was not built with AK_HOST_STORAGE_VM (see 'harbor/kvm.sh keys')"
        echo "kvm: build tree ${bin_dir}/..: AK_HOST_STORAGE_VM=y"
    fi
    if ((direct_drives)); then
        grep -qx '#define AK_DIRECT_DRIVES 1' "${autoconf}" 2>/dev/null ||
            die "${bin_dir} was not built with AK_DIRECT_DRIVES (see 'harbor/kvm.sh keys')"
        echo "kvm: build tree ${bin_dir}/..: AK_DIRECT_DRIVES=y"
        local q
        q="$(qemu_bin)"
        if [[ -z "${q}" ]] || ! "${q}" -device nvme,help 2>/dev/null | grep -q 'sanitized='; then
            die "QEMU ${q:-(none)} has no nvme sanitize: build harbor's with harbor/deps.sh qemu"
        fi
    fi
    for b in "${bins[@]}"; do
        [[ -f "${bin_dir}/${b}" ]] || die "${bin_dir}/${b} not built"
    done
    if ((storage_vm || service_vms)); then
        mem="${mem:-8G}"
        cpus="${cpus:-6}"
    elif ((standby)); then
        # One 1 GiB page more for the standby's seat, on CPU 2.
        mem="${mem:-6G}"
        cpus="${cpus:-4}"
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
    # A second server of a pair reuses the first's kernel build trees: the
    # kernels are the same, and make only relinks what changed (the helm
    # guest's initramfs).
    if [[ -n "${kernels_from}" ]]; then
        local k
        for k in kernel-hull kernel-installer helm-guest/kernel; do
            [[ -d "${kernels_from}/${k}" ]] || continue
            mkdir -p "$(dirname "${run}/${k}")"
            rm -rf "${run:?}/${k}"
            cp -a "${kernels_from}/${k}" "${run}/${k}"
        done
    fi

    # --- the helm guest: PKI, helm.conf, image, signed descriptor ---------
    local pki="${run}/pki" etc="${run}/helm-etc" ec
    mkdir -p "${pki}"
    if [[ ! -f "${pki}/ca.pem" ]]; then
        ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30)
        openssl req -x509 "${ec[@]}" -subj "/CN=harbor kvm CA" \
            -keyout "${pki}/ca.key" -out "${pki}/ca.pem" 2>/dev/null
        for who in "server-${server_id}" controller; do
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
    install -m 0644 "${pki}/ca.pem" "${etc}/"
    if ((service_vms)); then
        # Task 13e: a helm that enrolls (with harbor/enroll_endpoint.py,
        # trusted by the run's CA as `controller`) and keeps its
        # certificate, keys, store anchor and sealed store on the helm
        # disk (ak-card-init mounts ak-helm-state at /var/lib/ak), so it
        # stays enrolled, and keeps the boot epoch and the layout, across
        # a restart and a power cut. The controller key verifies the
        # layout record. Like a release image's, its helm.conf names no
        # server: helm learns server 7 from the endpoint when it enrolls,
        # starts again under it and takes it from its sealed enrollment
        # record from then on (server-provisioning Requirement 2.5).
        cat >"${etc}/helm.conf" <<CONF
profile kvm
controller 10.0.2.2:${svc_controller_port}
controller-name controller
ca /etc/ak/ca.pem
cert /var/lib/ak/helm.pem
key /var/lib/ak/helm.key
audit-log /run/helm-audit.log
master-key /var/lib/ak/master.key
store /dev/disk/by-partlabel/ak-helm-store
store-size 4294967296
store-anchor /var/lib/ak/store.anchor
attestation /var/lib/ak/attestation
enroll 10.0.2.2:${enroll_port}
enroll-name controller
controller-keys 1:$(ed25519_hex "${keys}/controller.pem")
mailbox-vsock 1024
CONF
    else
        install -m 0644 "${pki}/server-${server_id}.pem" "${etc}/"
        install -m 0600 "${pki}/server-${server_id}.key" "${etc}/"
        cat >"${etc}/helm.conf" <<CONF
server-id ${server_id}
profile kvm
controller 10.0.2.2:${ctl_port}
controller-name controller
ca /etc/ak/ca.pem
cert /etc/ak/server-${server_id}.pem
key /etc/ak/server-${server_id}.key
audit-log /run/helm-audit.log
master-key ephemeral
mailbox-vsock 1024
CONF
        # The resize case's helm verifies the controller's helm_group
        # records (helm-kvm-guests task 5b-6) with the run's controller key.
        ((standby)) && printf 'controller-keys 1:%s\n' "$(ed25519_hex "${keys}/controller.pem")" \
            >>"${etc}/helm.conf"
    fi
    # The khold service VM's sideband: hull joins vsock port 1056 + khold
    # (1) to the VM's 2050. Bus addresses and EIDs as the khold image's
    # service.env below says (helm's first).
    ((service_vms)) && printf 'slot 1 vsock:1057 8 20 10 30\n' >>"${etc}/helm.conf"
    # Storage VM 1's sideband (proto/storage_vm_boot.hpp): its slot 4,
    # vsock port 1040 + 1, helm 0x08 / EID 8, the storage VM 0x14 / EID 20.
    ((storage_vm)) && printf 'slot 4 vsock:1041 0x08 0x14 8 20\n' >>"${etc}/helm.conf"
    # The control port, by the MAC L1's QEMU gives it, on QEMU's user
    # network with L0 at 10.0.2.2.
    printf 'link %s ctl0\naddress ctl0 10.0.2.15/24 via 10.0.2.2\n' "${control_mac}" \
        >"${run}/helm-init-extra.conf"
    # harbor's fault agent (task 13e's helm restart), on the control port:
    # L1's QEMU forwards L0's 127.0.0.1:${agent_port} to it.
    local agent=()
    if ((service_vms)); then
        printf '%s\n' "cgroup agent memory-max=64M weight=10" \
            "service card-agent agent /usr/bin/ak-harbor-card-agent --port 7600" \
            >>"${run}/helm-init-extra.conf"
        agent=(--extra-bin "${bin_dir}/ak-harbor-card-agent")
    fi
    "${REPO_DIR}/hull/build-helm-guest.sh" --bin-dir "${bin_dir}" --etc "${etc}" \
        --linux "${linux}" --init-extra "${run}/helm-init-extra.conf" \
        "${agent[@]+"${agent[@]}"}" --out "${run}/helm-guest" -j "${jobs}"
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

    # --- the service VM images (--service-vms) ------------------------------
    local installer_svc=()
    if ((service_vms)); then
        build_service_vms "${bin_dir}" "${linux}" "${jobs}" "${kythira}" "${kythira_nodes}"
        installer_svc=(--service-vm khold "${run}/svc-khold/service-vm.raw"
            "${run}/svc-khold/service-vm.raw.akhi.raw"
            --service-vm s3_storage "${run}/svc-s3/service-vm.raw"
            "${run}/svc-s3/service-vm.raw.akhi.raw")
    fi

    # --- the hull image ----------------------------------------------------
    local db="${run}/db"
    if [[ ! -f "${db}.crt" ]]; then
        openssl req -quiet -newkey rsa:2048 -nodes -keyout "${db}.key" -new -x509 -sha256 \
            -days 30 -subj "/CN=harbor kvm db/" -out "${db}.crt" 2>/dev/null
    fi
    # The helm disk and the control port at fixed addresses on L1's root
    # bus (cmd_up), each alone in its IOMMU group.
    local server_id_line="server-id cmdline" isolate=""
    ((service_vms)) && server_id_line="server-id mailbox"
    # --standby: the group may grow to two guests, the standby on CPU 2
    # with the active guest's memory (helm-kvm-guests task 12's resize).
    local group_max=""
    ((standby)) && group_max=" max 2 standby-cpus 2 standby-memory ${seat_memory}"
    cat >"${run}/hull.conf" <<CONF
${server_id_line}
profile kvm
helm-guest cpus ${seat_cpus} memory ${seat_memory}${group_max}
helm-control-port pci 0000:00:03.0
helm-disk pci 0000:00:04.0
CONF
    local pages=$(((seat_memory + 1023) / 1024 + 1))
    ((standby)) && pages=$((pages + (seat_memory + 1023) / 1024))
    local cmdline_extra guest_payload=()
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --out "${run}/kernel-hull" --variant hull \
        --build -j "${jobs}"
    if ((storage_vm)); then
        # Slot 4 and two functions, as hull/storage-vm-smoke.sh's; the
        # drive and the storage network function are L1's 00:05.0 and
        # 00:06.0 (l1_args), each alone in its IOMMU group on the root bus.
        # The drive is blank and stays so for the smoke unless the
        # storage VM formats it (blank-drives format, latency's images).
        cat >>"${run}/hull.conf" <<CONF
storage-vm 1 cpus ${sv_cpus} memory ${sv_memory} slot 4 functions 2
storage-vm-drive 1 pci 0000:00:05.0
storage-vm-net 1 pci 0000:00:06.0 address 10.0.3.15/24 gateway 10.0.3.2
CONF
        # The direct drive: QEMU's nvme (1b36:0010) behind root port
        # 00:0b.0 (l1_args), alone in its IOMMU group as the port has ACS.
        ((direct_drives)) &&
            printf 'direct-drive 6 port 0000:00:0b.0 id 1b36:0010\n' >>"${run}/hull.conf"
        # One 1 GiB page more for latency's tenant, and the cores the helm
        # seat and the storage VM leave isolated for it: hull-agent gives
        # tenants only isolated cores.
        pages=$((pages + (sv_memory + 1023) / 1024 + 1))
        cmdline_extra="hugepages=${pages} isolcpus=1-$((cpus - 1)) hull.server_id=7"
        # Tenants boot a kernel: the helm-guest variant (PVH, NVMe,
        # virtio-net), with ak-harbor-tenant as /init.
        "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --variant helm-guest \
            --out "${run}/kernel-tenant" --build -j "${jobs}"
        rm -rf "${run}/tenant-root"
        mkdir -p "${run}/tenant-root"
        install -m 0755 "${bin_dir}/ak-harbor-tenant" "${run}/tenant-root/init"
        python3 -I "${REPO_DIR}/hull/mkcpio.py" --root "${run}/tenant-root" \
            --out "${run}/tenant.cpio" --node dev/console:0600:c:5:1
        guest_payload=(--guest-kernel "${run}/kernel-tenant/vmlinux"
            --guest-initramfs "${run}/tenant.cpio")
        # Cloud Hypervisor with the storage VM's patches (hull/cloud-
        # hypervisor/): the upstream release has no vm.add-ivshmem, so a
        # tenant's memory windows cannot be opened, nor the notify device.
        local ch_ak="${CH_AK_DIR}/cloud-hypervisor"
        [[ -x "${ch_ak}" ]] ||
            die "${ch_ak} not found: build it with hull/cloud-hypervisor/build.sh"
        echo "${CH_AK_BIN_SHA256}  ${ch_ak}" | sha256sum -c --quiet - ||
            die "${ch_ak} is not the pinned patched build (harbor/lib.sh CH_AK_BIN_SHA256)"
        guest_payload+=(--cloud-hypervisor "${ch_ak}")
    else
        cmdline_extra="hugepages=${pages} hull.server_id=${server_id}"
        head -c 4096 /dev/zero >"${run}/guest-firmware"
        guest_payload=(--guest-firmware "${run}/guest-firmware")
    fi
    if ((service_vms)); then
        # Both VMs' drives and NICs (l1_args), each alone in its IOMMU
        # group on the root bus; the S3 VM's TPM range apart from helm's.
        cat >>"${run}/hull.conf" <<CONF
tpm-proxy /dev/tpmrm0 nv-range 0x01c10000-0x01c100ff
service-vm-drive pci 0000:00:07.0
service-vm-drive pci 0000:00:09.0
service-vm-net port 0000:00:08.0
service-vm-net port 0000:00:0a.0
service-vm-tpm nv-range 0x01c20000-0x01c200ff
CONF
        pages=$((pages + 2))
        # The layout's CPUs (2 for khold, 3 for S3) must be isolated:
        # hull gives a service VM only isolated CPUs no seat holds. No
        # hull.server_id: the server comes from helm's frame.
        isolate=" isolcpus=2-3"
        cmdline_extra="hugepages=${pages}${isolate}"
    fi
    "${REPO_DIR}/hull/build-image.sh" --bin-dir "${bin_dir}" \
        --kernel "${run}/kernel-hull/arch/x86/boot/bzImage" --hull-conf "${run}/hull.conf" \
        "${guest_payload[@]}" --key "${db}.key" --cert "${db}.crt" \
        --cmdline-extra "${cmdline_extra}" --vmm-stderr --out "${run}/hull-image"
    # latency's two images: the storage VM formats its blank drive, and
    # tenants' completions take the relay (phase 1) or the notify device
    # (phase 2, hull's default).
    local mode
    if ((storage_vm)); then
        for mode in relay direct; do
            sed "s/^storage-vm 1 .*/& blank-drives format interrupts ${mode}/" "${run}/hull.conf" \
                >"${run}/hull-${mode}.conf"
            grep -q "interrupts ${mode}" "${run}/hull-${mode}.conf" || die "hull-${mode}.conf"
            "${REPO_DIR}/hull/build-image.sh" --bin-dir "${bin_dir}" \
                --kernel "${run}/kernel-hull/arch/x86/boot/bzImage" \
                --hull-conf "${run}/hull-${mode}.conf" "${guest_payload[@]}" --key "${db}.key" \
                --cert "${db}.crt" --cmdline-extra "${cmdline_extra}" --vmm-stderr \
                --out "${run}/hull-image-${mode}"
        done
    fi

    # --- the installer -----------------------------------------------------
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --out "${run}/kernel-installer" \
        --variant host-installer --build -j "${jobs}"
    local images=(installer:hull-image)
    ((storage_vm)) && images+=(installer-relay:hull-image-relay installer-direct:hull-image-direct)
    local pair
    for pair in "${images[@]}"; do
        "${REPO_DIR}/hull/build-installer.sh" --bin-dir "${bin_dir}" \
            --hull-image-dir "${run}/${pair#*:}" --helm-guest "${run}/helm-guest/helm-guest.raw" \
            --helm-guest-descriptor "${run}/helm-guest/helm-guest.raw.akhi.raw" \
            "${installer_sv[@]+"${installer_sv[@]}"}" "${installer_svc[@]+"${installer_svc[@]}"}" \
            --out "${run}/${pair%%:*}" --initramfs-only
    done
    if ((storage_vm || service_vms || two)); then
        install -m 0755 "${bin_dir}/ak-test-controller" "${run}/ak-test-controller"
    fi
    ((service_vms)) && install -m 0755 "${bin_dir}/ak-harbor-enroll" "${run}/ak-harbor-enroll"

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
        printf 'KVM_SERVICE_VMS=%q\n' "${service_vms}"
        printf 'KVM_DIRECT_DRIVES=%q\n' "${direct_drives}"
        printf 'KVM_SERVER_ID=%q\nKVM_CONTROLLER_PORT=%q\nKVM_PAIR=%q\n' "${server_id}" \
            "${ctl_port}" "${two}"
    } >"$(env_file)"
    log "kvm mode built in ${run} (server ${server_id}, L1 on ${accel})"
    if ((two)); then
        # The pair's second server: its own run directory, PKI, helm
        # guest image (server 8's helm.conf), hull image and installer,
        # with this run's image and controller keys.
        local second="${run}/server-8"
        mkdir -p "${second}"
        rm -rf "${second}/keys"
        cp -a "${keys}" "${second}/keys"
        "${BASH_SOURCE[0]}" --run "${second}" build --bin-dir "${bin_dir}" --linux "${linux}" \
            -j "${jobs}" --seat-cpus "${seat_cpus}" --seat-memory "${seat_memory}" \
            --mem "${mem}" --cpus "${cpus}" --server-id 8 --controller-port "${pair_port}" \
            --standby --kernels-from "${run}"
    fi
}

pid_running() { [[ -f "${run}/$1.pid" ]] && kill -0 "$(cat "${run}/$1.pid")" 2>/dev/null; }

# L1's QEMU command line, one argument per line. $1 is "install" (the
# installer as OVMF's direct kernel boot) or "boot" (the helm disk alone,
# with the TPM).
l1_args() {
    local accel_args=(-accel tcg) cpu=max ctl_fwd=""
    # The helm guest's fault agent (task 13e), on its control port.
    [[ "${KVM_SERVICE_VMS:-0}" == 1 ]] && ctl_fwd=",hostfwd=tcp:127.0.0.1:${agent_port}-10.0.2.15:7600"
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
        -netdev "user,id=ctl${ctl_fwd}"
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
    if [[ "${KVM_DIRECT_DRIVES:-0}" == 1 ]]; then
        # The direct drive (storage-vm-nvme task 20d), behind a root port
        # so it has a port for hull.conf's line. sanitized=on: its Sanitize
        # Status log says nothing was written since its last sanitize
        # (Global Data Erased), as a new drive's; off: it may hold data.
        # The port's link is 5 GT/s: hull resets a drive a VM gave back
        # with a secondary bus reset, after which Linux waits for Data
        # Link Layer Link Active on a faster port, and QEMU's root port
        # never sets it ("not set in 100 msec": the reset fails and hull
        # holds the drive, reliant run 4). Up to 5 GT/s Linux waits a fixed
        # delay instead, and the reset works (checked in a TCG guest).
        a+=(-device "pcie-root-port,id=rp6,bus=pcie.0,addr=0xb,chassis=6,x-speed=5,x-width=4"
            -drive "file=${run}/direct-drive.img,format=raw,if=none,id=dd6,discard=unmap"
            -device "nvme,serial=akdirect0,drive=dd6,bus=rp6,sanitized=${drive_sanitized}")
    fi
    if [[ "${KVM_SERVICE_VMS:-0}" == 1 ]]; then
        # The service VMs' drives and NICs (task 12f), passed through by
        # VFIO as the storage VM's are. The khold node's hold port is
        # forwarded to L0 for the TLS check; the S3 network reaches
        # nothing.
        a+=(-drive "file=${run}/khold-drive.img,format=raw,if=none,id=svkd"
            -device "nvme,serial=akkholddrive0,drive=svkd,bus=pcie.0,addr=0x7"
            -netdev "user,id=svkn,net=10.0.3.0/24,restrict=on,hostfwd=tcp:127.0.0.1:${khold_hold_port}-10.0.3.15:7460"
            -device "virtio-net-pci,netdev=svkn,bus=pcie.0,addr=0x8,disable-legacy=on,iommu_platform=on"
            -drive "file=${run}/s3-drive.img,format=raw,if=none,id=svsd"
            -device "nvme,serial=aks3drive0,drive=svsd,bus=pcie.0,addr=0x9"
            -netdev "user,id=svsn,net=10.0.4.0/24,restrict=on"
            -device "virtio-net-pci,netdev=svsn,bus=pcie.0,addr=0xa,disable-legacy=on,iommu_platform=on")
    fi
    a+=(
        -display none -no-reboot -monitor none
        -serial "file:${run}/console.log"
    )
    # OVMF's debug port, for an L1 that stops before its kernel prints.
    [[ "${KVM_SERVICE_VMS:-0}" == 1 ]] &&
        a+=(-debugcon "file:${run}/ovmf.log" -global isa-debugcon.iobase=0x402)
    if [[ "$1" == install ]]; then
        a+=(-kernel "${run}/kernel-installer/arch/x86/boot/bzImage"
            -initrd "${run}/${installer}/installer.cpio.gz"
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

# The L1 console with split lines mended. hull-agent writes to the
# serial port while helm's console is relayed onto it, so a helm line can
# arrive cut in two around a whole hull line ("ak-hel" + "hull-agent:
# ...\n" + "m: mailbox: ..."). Where a known writer's prefix starts past
# column 1, the text before it is the head of the next line.
console_text() {
    tr -d '\r' <"${run}/console.log" 2>/dev/null | awk '
        {
            line = carry $0
            carry = ""
            at = match(line, /(hull-agent|hull-init|ak-helm|ak-card-init|ak-harbor-card-agent|cloud-hypervisor): /)
            if (at > 1) {
                carry = substr(line, 1, at - 1)
                line = substr(line, at)
            }
            print line
        }
        END { if (carry != "") print carry }'
}

wait_console() {
    local regex="$1" timeout="${2:-${boot_timeout_s}}" deadline
    deadline=$((SECONDS + timeout))
    # Not grep -q: it stops reading at the first match, tr dies of
    # SIGPIPE on a console past the pipe's buffer, and pipefail turns the
    # match into a miss.
    while ! console_text | grep -aE -- "${regex}" >/dev/null; do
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
    if [[ "${KVM_STORAGE_VM:-0}" == 1 ]]; then
        # drives makes two 1 GiB volumes on it.
        if [[ "${KVM_DIRECT_DRIVES:-0}" == 1 ]]; then
            truncate -s 3G "${run}/storage-drive.img"
        else
            truncate -s 1G "${run}/storage-drive.img"
        fi
    fi
    if [[ "${KVM_DIRECT_DRIVES:-0}" == 1 ]]; then
        rm -f "${run}/direct-drive.img"
        truncate -s 1G "${run}/direct-drive.img"
    fi
    if [[ "${KVM_SERVICE_VMS:-0}" == 1 ]]; then
        rm -f "${run}/khold-drive.img" "${run}/s3-drive.img"
        truncate -s 1G "${run}/khold-drive.img" "${run}/s3-drive.img"
    fi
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
    local p pids=()
    for p in l1 swtpm svc-controller controller enroll; do
        if pid_running "${p}"; then
            pids+=("$(cat "${run}/${p}.pid")")
            kill "${pids[-1]}" 2>/dev/null || true
        fi
        rm -f "${run}/${p}.pid"
    done
    # Gone before returning: a QEMU still tearing down holds its image
    # locks and swtpm its state's lock, and the next 'up' would race them.
    # wait reaps this shell's own children (cmd_up's), so a zombie never
    # passes for a running process; another shell's are reaped by init.
    local deadline=$((SECONDS + 30)) pid
    for pid in "${pids[@]}"; do
        wait "${pid}" 2>/dev/null || true
        while kill -0 "${pid}" 2>/dev/null; do
            if ((SECONDS >= deadline)); then
                kill -KILL "${pid}" 2>/dev/null || true
                sleep 1
                break
            fi
            sleep 0.2
        done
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
            grep -aoE "(hull-init|hull-agent|ak-storage-relay|kythira-metal-image|ak-khold|ak-helm|ak-card-init): .*" |
            head -n 400 || true
        if [[ -f "${run}/svc-controller.log" ]]; then
            log "controller log, last 40 lines:"
            tail -n 40 "${run}/svc-controller.log" || true
        fi
        if [[ -f "${run}/enroll.log" ]]; then
            log "enrollment endpoint log, last 20 lines:"
            tail -n 20 "${run}/enroll.log" || true
        fi
        log "L1 console, last 300 lines:"
        tr -d '\r' <"${run}/console.log" | grep -av "Could not get VFIO IRQ info" | tail -n 300
        if [[ "${KVM_SERVICE_VMS:-0}" == 1 ]]; then
            # Why L1 itself stopped, which its console cannot say: QEMU's
            # own errors, the TPM's, OVMF's debug port, and the boot
            # variables boot 1 left for boot 2. The artifact has them too,
            # but not every reader can fetch it.
            local f
            for f in qemu swtpm ovmf; do
                [[ -s "${run}/${f}.log" ]] || continue
                log "${f}.log, last 60 lines:"
                tr -d '\r' <"${run}/${f}.log" | tail -n 60 || true
            done
            if [[ -f "${run}/console-boot1.log" ]]; then
                log "boot 1's hull lines about boot entries and slots:"
                tr -d '\r' <"${run}/console-boot1.log" |
                    grep -aiE "hull-agent: .*(boot ?next|boot ?order|boot entr|slot|disk boot)" | tail -n 40 || true
            fi
            if command -v virt-fw-vars >/dev/null; then
                log "L1's boot variables now:"
                virt-fw-vars --input "${run}/vars.fd" --print 2>&1 | grep -aE "Boot|SecureBoot|MemoryOverwrite" || true
            fi
        fi
    fi
    cmd_down
}

cmd_smoke() {
    load_env
    [[ "${KVM_ACCEL}" == kvm ]] ||
        die "smoke needs /dev/kvm with nested virtualization: L1's hull runs Cloud Hypervisor"
    trap smoke_exit EXIT
    cmd_install
    if [[ "${KVM_SERVICE_VMS:-0}" == 1 ]]; then
        smoke_service_vms
        log "kvm smoke passed"
        return 0
    fi
    cmd_up
    local pcr11
    pcr11="$(cat "${run}/hull-image/pcr11")"
    wait_console "hull-init: PCR 11 sha256 ${pcr11}"
    log "ok: Secure Boot booted slot A's hull image (PCR 11 ${pcr11})"
    wait_console "hull-init: helm guest image version .* matches its descriptor"
    wait_console "hull-agent: kvm, server ${KVM_SERVER_ID:-7}"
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
        # The drive has no volume store: SPDK opens it, and oar-blk holds
        # it (never formatted), since QEMU's NVMe drive keeps no Sanitize
        # Status log to say it holds no data (storage-vm task 6d), so the
        # serving line counts no drives. hull's heartbeat line often lands
        # inside this one (it answers the storage VM's notify dial just
        # before it), so match the tail only: L1 has one drive.
        wait_console "held, not formatted"
        wait_console "0 drive\\(s\\), [0-9]+ image store\\(s\\), serving"
        log "ok: oar-blk serves in it, with L1's NVMe drive under SPDK"
        wait_console "hull-agent: storage VM 1 heartbeat"
        log "ok: its heartbeat reaches hull"
    fi
    log "kvm smoke passed"
}

# ak-test-controller on L0's 127.0.0.1:7443 with the run's PKI and
# controller key, as the controller helm dials, running $1 as its script.
start_controller() {
    local script="$1" _
    python3 -I -c 'import socket, sys; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1])))' \
        "${controller_port}" 2>/dev/null ||
        die "127.0.0.1:${controller_port} is taken: helm.conf's controller must be there"
    "${run}/ak-test-controller" --listen "127.0.0.1:${controller_port}" --ca "${run}/pki/ca.pem" \
        --cert "${run}/pki/controller.pem" --key "${run}/pki/controller.key" \
        --signing-key "${keys}/controller.pem" --key-id 1 --server-id 7 \
        --client-name server-7 --timeout "${latency_timeout_s}" --script "${script}" \
        >"${run}/controller.log" 2>&1 &
    printf '%s\n' "$!" >"${run}/controller.pid"
    for _ in $(seq 1 100); do
        grep -q "listening on" "${run}/controller.log" && return 0
        sleep 0.1
    done
    die "ak-test-controller did not start (see ${run}/controller.log)"
}

stop_controller() {
    if pid_running controller; then
        kill "$(cat "${run}/controller.pid")" 2>/dev/null || true
    fi
    rm -f "${run}/controller.pid"
}

latency_exit() {
    local rc=$?
    if ((rc != 0)); then
        if [[ -f "${run}/controller.log" ]]; then
            log "controller log, last 30 lines:"
            tail -n 30 "${run}/controller.log" >&2 || true
        fi
        if [[ -f "${run}/console.log" ]]; then
            log "L1 console, hull, relay, storage VM and tenant lines:"
            tr -d '\r' <"${run}/console.log" |
                grep -aoE "(hull-init|hull-agent|ak-storage-relay|ak-storage-vm|ak-harbor-tenant|nvme[0-9]*|cloud-hypervisor): .*" |
                tail -n 200 || true
            log "L1 console, last 150 lines:"
            tr -d '\r' <"${run}/console.log" | grep -av "Could not get VFIO IRQ info" | tail -n 150
        fi
    fi
    stop_controller
    cmd_down
}

# One mode's run (relay or direct): its lines in run/latency-MODE.txt.
latency_mode() {
    local mode="$1"
    installer="installer-${mode}"
    [[ -f "${run}/${installer}/installer.cpio.gz" ]] ||
        die "no ${installer}: build with --storage-vm"
    rm -f "${run}/latency.go" "${run}/latency.stop"
    # VM 1 (1 vCPU, 1 GiB), volume 0x51 (1 GiB) on the storage VM's drive,
    # attached as NVMe on storage VM 1's function 0 (slot 4): hull boots
    # the tenant with it. The commands wait until the storage VM serves
    # with its drive formatted (latency.go); VM 1 goes when the tenant is
    # done (latency.stop).
    {
        printf 'wait-file %s\n' "${run}/latency.go"
        printf '%s\nexpect ok\n' "create-vm 1 1 1024" "create-volume 0x51 1 1" \
            "attach-volume 0x51 1 4 0 nvme"
        printf 'wait-file %s\n' "${run}/latency.stop"
        printf '%s\nexpect ok\n' "destroy-vm 1"
    } >"${run}/controller.script"
    cmd_install
    start_controller "${run}/controller.script"
    cmd_up
    wait_console "hull-agent: helm mailbox: connected"
    # Every guest's serial shares L1's console with hull's log, so a line
    # can be split by another (run 9 had "ak-st" + a hull line +
    # "orage-vm: ..."; AK #388's run 2 had "...nvme0n1: no v" + hull's
    # heartbeat + "olume store, formatted (ak.format_blank)"; AK #387's
    # run 1 had "...format" + heartbeat + "ted (ak.format_blank)"): match
    # a short piece only. Only a freshly formatted drive prints it.
    wait_console "\\(ak\\.format_blank\\)"
    wait_console "1 drive\\(s\\), [0-9]+ image store\\(s\\), serving"
    wait_console "hull-agent: storage VM 1 heartbeat"
    grep -q "server 7 registered" "${run}/controller.log" ||
        wait_log "${run}/controller.log" "server 7 registered" 300
    # helm takes VM commands once it has released the host, after its
    # default power policy's wait (about 300 s: the test controller sends
    # no policy), and reports its slots' functions then.
    wait_console "ak-helm: boot: .*host released" 600
    # helm learns the storage VM's functions over the sideband once the
    # storage VM serves, and reports its inventory with them; without one
    # in two minutes the commands go anyway, and create-volume says why.
    local deadline=$((SECONDS + 120))
    while ! grep -aEq "kind=inventory .*functions=[1-9]" "${run}/controller.log" &&
        ((SECONDS < deadline)); do
        sleep 2
    done
    grep -aEq "kind=inventory .*functions=[1-9]" "${run}/controller.log" ||
        log "${mode}: no inventory with the storage VM's functions yet; attaching anyway"
    log "${mode}: storage VM 1 serves its formatted drive, helm is registered: attaching"
    : >"${run}/latency.go"
    wait_console "hull-agent: storage VM 1 function 0, VM 1: attached, interrupts ${mode}" 300
    log "${mode}: VM 1 attached through the relay, interrupts ${mode}"
    if [[ "${mode}" == direct ]]; then
        wait_console "hull-agent: storage VM 1 function 0: vectors .* wired to the notify device" 300
        log "${mode}: the tenant's vectors are wired to the storage VM's notify device"
    fi
    wait_console "ak-harbor-tenant: latency nvme" 300
    wait_console "ak-harbor-tenant: latency done" "${latency_timeout_s}"
    tr -d '\r' <"${run}/console.log" | grep -ao "ak-harbor-tenant: latency .*" \
        >"${run}/latency-${mode}.txt"
    if [[ "${mode}" == relay ]] &&
        tr -d '\r' <"${run}/console.log" | grep -aq "wired to the notify device"; then
        die "relay: vectors were wired to the notify device"
    fi
    : >"${run}/latency.stop"
    deadline=$((SECONDS + 120))
    while pid_running controller && ((SECONDS < deadline)); do
        sleep 1
    done
    pid_running controller && die "${mode}: VM 1 was not destroyed in 120 s"
    rm -f "${run}/controller.pid"
    grep -q "round trip" "${run}/controller.log" || die "${mode}: the controller ran no command"
    cp "${run}/controller.log" "${run}/controller-${mode}.log"
    cp "${run}/console.log" "${run}/console-${mode}.log"
    cmd_down
    log "${mode}: $(grep -c ' round ' "${run}/latency-${mode}.txt") line(s) in ${run}/latency-${mode}.txt"
}

# --- the service VM case (hull-host-agent task 12f) --------------------------

# ak-test-controller on L0's 127.0.0.1:7443, the controller helm.conf
# names, with the run's PKI and controller key (task 13e's order): once
# hull has measured boot 1's frame (svc.layout) it sends the host's signed
# layout; it serves helm's link through helm's crash (svc.restart) and
# L1's power cut (svc.cycle), then answers helm's first certificate
# request (the khold VM's, through helm) from the storage CA, and keeps
# the link up until the case is done.
svc_controller_start() {
    # Each wait-file takes helm back when it reconnects with a renewed
    # certificate (it renews on PROVISIONED), so the case waits for that
    # renewal before each command it sends (svc_renewed).
    printf '%s\n' "wait-file ${run}/svc.layout" "service-vm-layout 1 ${run}/layout" \
        "wait-file ${run}/svc.restart" wait-reconnect "wait-file ${run}/svc.cycle" \
        wait-reconnect "wait-file ${run}/svc.renewed2" \
        "issue-role-certificate ${run}/pki/storage-ca.pem ${run}/pki/storage-ca.key" \
        "wait-file ${run}/svc.done" >"${run}/svc-controller.script"
    rm -f "${run}"/svc.{layout,restart,cycle,renewed2,done}
    "${run}/ak-test-controller" --listen "127.0.0.1:${svc_controller_port}" \
        --ca "${run}/pki/ca.pem" --cert "${run}/pki/controller.pem" \
        --key "${run}/pki/controller.key" --signing-key "${keys}/controller.pem" --key-id 1 \
        --server-id 7 --client-name server-7 --timeout 1800 \
        --script "${run}/svc-controller.script" >"${run}/svc-controller.log" 2>&1 &
    printf '%s\n' "$!" >"${run}/svc-controller.pid"
    local _
    for _ in $(seq 1 100); do
        grep -q "listening on" "${run}/svc-controller.log" && return 0
        pid_running svc-controller || break
        sleep 0.1
    done
    die "ak-test-controller did not start (see ${run}/svc-controller.log)"
}

# harbor's stand-in for kythira metal's enrollment endpoint on L0's
# 127.0.0.1:7444 (helm.conf's enroll 10.0.2.2:7444), serving TLS as
# `controller` of the run's CA and signing helm's certificate with it. It
# refuses helm until svc.admit exists.
svc_enroll_start() {
    rm -f "${run}/svc.admit"
    python3 -I "${REPO_DIR}/harbor/enroll_endpoint.py" --listen "127.0.0.1:${enroll_port}" \
        --cert "${run}/pki/controller.pem" --key "${run}/pki/controller.key" \
        --ca "${run}/pki/ca.pem" --ca-key "${run}/pki/ca.key" --tool "${run}/ak-harbor-enroll" \
        --server-id 7 --gate "${run}/svc.admit" --work "${run}/enroll" >"${run}/enroll.log" 2>&1 &
    printf '%s\n' "$!" >"${run}/enroll.pid"
    local _
    for _ in $(seq 1 100); do
        grep -q "listening on" "${run}/enroll.log" && return 0
        pid_running enroll || break
        sleep 0.1
    done
    die "the enrollment endpoint did not start (see ${run}/enroll.log)"
}

# One command to the helm guest's fault agent; dies unless it answers ok.
svc_agent() {
    local reply
    reply="$(python3 -I -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)
s.sendall(sys.argv[2].encode() + b"\n")
print(s.makefile().readline().strip())
' "${agent_port}" "$*")" || die "agent: no answer to '$*'"
    [[ "${reply}" == ok* ]] || die "agent: '$*': ${reply}"
    log "agent: $*: ${reply}"
}

# The lines of this boot's console matching $1, counted.
console_count() { console_text | grep -acE -- "$1" || true; }

# hull-agent's measurement of helm's frame this boot: "FRAME_SHA256
# PCR15", after checking that PCR 15 is exactly one extend of a reset
# PCR with the frame's digest, which is what hull-agent did and nothing
# else did (no frame from hull-init on a mailbox host).
svc_measured() {
    local line frame pcr
    wait_console "hull-agent: provisioning sha256 [0-9a-f]{64}, PCR 15 sha256 [0-9a-f]{64}" 300
    line="$(console_text | grep -aoE "hull-agent: provisioning sha256 .*" | head -n 1)"
    frame="$(sed -E 's/.*provisioning sha256 ([0-9a-f]{64}).*/\1/' <<<"${line}")"
    pcr="$(sed -E 's/.*PCR 15 sha256 ([0-9a-f]{64}).*/\1/' <<<"${line}")"
    python3 -I -c '
import hashlib, sys
want = hashlib.sha256(bytes(32) + bytes.fromhex(sys.argv[1])).hexdigest()
sys.exit(0 if want == sys.argv[2] else f"PCR 15 is {sys.argv[2]}, not one extend with the frame ({want})")
' "${frame}" "${pcr}" || die "PCR 15 holds more than helm's frame"
    printf '%s %s\n' "${frame}" "${pcr}"
}

# The boot epoch hull-agent took from helm's frame this boot.
svc_epoch() {
    wait_console "hull-agent: from helm: server 7, boot epoch [0-9]+," 300
    console_text | grep -aoE "hull-agent: from helm: server 7, boot epoch [0-9]+," |
        head -n 1 | sed -E 's/.*boot epoch ([0-9]+),/\1/'
}

# L1 loses power: QEMU killed, swtpm (--terminate) gone with it; the
# disks and the TPM's state stay for the next `up`.
svc_power_cut() {
    local pid tpm
    pid="$(cat "${run}/l1.pid")"
    tpm="$(cat "${run}/swtpm.pid" 2>/dev/null || true)"
    kill -KILL "${pid}" 2>/dev/null || true
    # Both are this shell's children (cmd_up): wait reaps them, so a
    # zombie never passes for a running process (kill -0 succeeds on one)
    # and boot 2's swtpm never meets the old one still holding the TPM
    # state's lock.
    wait "${pid}" 2>/dev/null || true
    rm -f "${run}/l1.pid"
    if [[ -n "${tpm}" ]]; then
        for _ in $(seq 1 50); do
            kill -0 "${tpm}" 2>/dev/null || break
            sleep 0.1
        done
        kill "${tpm}" 2>/dev/null || true
        wait "${tpm}" 2>/dev/null || true
    fi
    rm -f "${run}/swtpm.pid" "${run}/swtpm.sock"
}

# helm's Nth renewal, and the controller link it then reconnects while
# the controller waits for FILE (no reconnect within a minute is taken as
# a renewal that came before the link was up).
svc_renewed() {
    local n="$1" file="$2" deadline=$((SECONDS + 300))
    while (($(grep -ac "renewed server 7's certificate" "${run}/enroll.log" || true) < n)); do
        ((SECONDS < deadline)) || die "helm did not renew its certificate (${n}) within 300 s"
        sleep 2
    done
    deadline=$((SECONDS + 60))
    while ! grep -aqF "helm reconnected while waiting for ${file}" "${run}/svc-controller.log"; do
        ((SECONDS < deadline)) || { log "helm renewed (${n}) before its controller link was up"; return 0; }
        sleep 2
    done
}

# Boot L1 after the power cut, through one firmware reset. Runs 2 and 4
# of the case saw OVMF stop L1 before it loaded anything (no boot entry
# tried, no kernel line; QEMU, swtpm and the boot variables all clean).
# Most likely the first boot of hull's UKI after the installer is where
# OVMF records its memory type information, and the next boot
# warm-resets once to apply what changed. A real host resets and boots;
# -no-reboot, there so a hull panic ends the test, makes QEMU exit
# instead. So an L1 that exits before its kernel printed anything is
# started once more; one that exits after is a failure as before.
svc_boot_again() {
    local pcr11="$1" deadline
    cmd_up
    deadline=$((SECONDS + 120))
    while ((SECONDS < deadline)) && pid_running l1; do
        console_text | grep -aqE "Linux version|hull-init: " && break
        sleep 1
    done
    if ! pid_running l1 && ! console_text | grep -aqE "Linux version|hull-init: "; then
        cp "${run}/console.log" "${run}/console-boot2-reset.log"
        log "L1's firmware reset before loading hull (OVMF applying new memory type information); powering it on again"
        svc_power_cut
        cmd_up
    fi
    wait_console "hull-init: PCR 11 sha256 ${pcr11}"
}

wait_log() {
    local file="$1" regex="$2" timeout="$3" deadline
    deadline=$((SECONDS + timeout))
    while ! grep -aEq -- "${regex}" "${file}" 2>/dev/null; do
        ((SECONDS < deadline)) || die "no '${regex}' in ${file} after ${timeout} s"
        sleep 2
    done
}

# The khold node over TLS on its forwarded hold port, with a client
# certificate of the storage CA: it must present the certificate helm
# brought ak-khold, naming server 7 and the VM's address, verified
# against the storage CA.
svc_check_khold_tls() {
    local pki="${run}/pki"
    if [[ ! -f "${pki}/khold-client.pem" ]]; then
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=khold-client" \
            -keyout "${pki}/khold-client.key" -out "${pki}/khold-client.csr" 2>/dev/null
        openssl x509 -req -in "${pki}/khold-client.csr" -CA "${pki}/storage-ca.pem" \
            -CAkey "${pki}/storage-ca.key" -CAcreateserial -days 1 -out "${pki}/khold-client.pem" \
            -extfile <(printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=clientAuth\n') 2>/dev/null
        rm -f "${pki}/khold-client.csr"
    fi
    python3 -I - "${khold_hold_port}" "${pki}/storage-ca.pem" "${pki}/khold-client.pem" \
        "${pki}/khold-client.key" <<'PY'
import socket, ssl, sys, time
port, ca, crt, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.load_verify_locations(ca)
ctx.load_cert_chain(crt, key)
want = "urn:antikythera:server:7"
last = ""
end = time.time() + 180
while time.time() < end:
    try:
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            with ctx.wrap_socket(s) as t:
                san = t.getpeercert().get("subjectAltName", ())
                uris = [v for k, v in san if k == "URI"]
                ips = [v for k, v in san if k == "IP Address"]
                if uris != [want] or "10.0.3.15" not in ips:
                    sys.exit(f"the khold node answered as {uris} {ips}, not {want} at 10.0.3.15")
                print(f"{t.version()} as {uris[0]} at 10.0.3.15, verified against the storage CA")
                sys.exit(0)
    except (OSError, ssl.SSLError) as e:
        last = str(e)
        time.sleep(3)
sys.exit(f"the khold node did not answer TLS on 127.0.0.1:{port}: {last}")
PY
}

smoke_service_vms() {
    local pcr11 l1_pid epoch1 epoch2 measured frame pcr15 layout_bytes tls renewals
    svc_enroll_start
    svc_controller_start
    cmd_up
    pcr11="$(cat "${run}/hull-image/pcr11")"
    wait_console "hull-init: PCR 11 sha256 ${pcr11}"
    log "ok: Secure Boot booted slot A's hull image (PCR 11 ${pcr11})"
    wait_console "hull-init: helm guest image version .* matches its descriptor"
    l1_pid="$(cat "${run}/l1.pid")"

    # --- boot 1: an unenrolled helm, hull unprovisioned, then the frame ----
    wait_console "hull-agent: server-id mailbox: starting the helm group" 300
    wait_console "hull-agent: helm guest 1 active" 600
    wait_console "ak-helm: mailbox: vsock port 1024: unprovisioned until enrolled" 600
    wait_console "hull-agent: helm has no server ID for this host yet \\(not enrolled\\): server ID 0" 300
    wait_log "${run}/enroll.log" "refused: enrollment_closed" 300
    log "ok: helm enrolls, refused; hull runs with server ID 0 meanwhile"
    # hull asks again every 5 s and helm keeps beating: a minute on, hull
    # still has no frame and has not fenced helm.
    sleep 60
    [[ "$(console_count "hull-agent: kvm, server")" == 0 ]] || die "hull went on with no frame"
    [[ "$(console_count "hull-agent: .*fenced")" == 0 ]] || die "hull fenced an enrolling helm"
    [[ "$(console_count "service VM up")" == 0 ]] || die "a service VM started with no frame"
    log "ok: a minute later hull still waits, unfenced, with no service VM"
    : >"${run}/svc.admit"
    wait_log "${run}/enroll.log" "begin from server 7 \\(found by its EK\\)" 600
    wait_log "${run}/enroll.log" "issued a certificate for server 7" 600
    wait_console "ak-helm: enrolled as server 7" 300
    wait_console "ak-helm: starting again as server 7" 60
    wait_console "ak-helm: server 7 \\(from the enrollment record\\)" 120
    log "ok: the endpoint admitted helm, which learned server 7, enrolled with its activated credential and started again under it"
    epoch1="$(svc_epoch)"
    wait_console "ak-helm: host boot ${epoch1} begun for hull \\(0 layout byte\\(s\\)\\)" 60
    measured="$(svc_measured)"
    read -r frame pcr15 <<<"${measured}"
    wait_console "ak-helm: hull measured boot ${epoch1} \\(matched\\)" 300
    # PROVISIONED makes helm renew its attestation, so metal's copy of
    # PCR 15 is this boot's; its link then reconnects.
    svc_renewed 1 "${run}/svc.layout"
    wait_console "hull-agent: kvm, server 7, .* 0 service VM\\(s\\)" 300
    [[ "$(cat "${run}/l1.pid")" == "${l1_pid}" && "$(console_count "hull-init: PCR 11")" == 1 ]] ||
        die "L1 rebooted before hull had its frame"
    log "ok: hull took helm's frame with no reboot: server 7, epoch ${epoch1}, PCR 15 ${pcr15} (frame ${frame}), which helm confirmed"
    wait_log "${run}/svc-controller.log" "server 7 registered" 300

    # The layout, then helm crashes and ak-card-init restarts it in place:
    # hull, which has its frame, says the epoch in its hello, so the new
    # helm begins no boot.
    layout_bytes="$(stat -c %s "${run}/layout")"
    : >"${run}/svc.layout"
    wait_log "${run}/svc-controller.log" "service_vm_layout generation 1 sent" 120
    sleep 5
    : >"${run}/svc.restart"
    sleep 1
    svc_agent kill helm segv
    wait_console "ak-card-init: restarting helm" 120
    wait_console "ak-helm: stored service VM layout: generation 1, ${layout_bytes} byte\\(s\\)" 300
    wait_console "ak-helm: hull measured boot ${epoch1} \\(unverified\\)" 300
    wait_log "${run}/svc-controller.log" "server 7 registered again" 300
    [[ "$(console_count "ak-helm: host boot [0-9]+ begun")" == 1 ]] ||
        die "the restarted helm began another host boot"
    log "ok: helm restarted with the layout kept, and began no boot (hull's epoch ${epoch1})"

    # --- boot 2: L1 loses power; helm writes the next epoch and the layout -
    cp "${run}/console.log" "${run}/console-boot1.log"
    renewals="$(grep -ac "renewed server 7's certificate" "${run}/enroll.log" || true)"
    : >"${run}/svc.cycle"
    sleep 1
    svc_power_cut
    log "L1 powered off; booting it again"
    svc_boot_again "${pcr11}"
    epoch2="$(svc_epoch)"
    [[ "${epoch2}" == $((epoch1 + 1)) ]] ||
        die "boot 2 has epoch ${epoch2}, not ${epoch1} + 1: the restart spent an epoch, or none was spent"
    wait_console "ak-helm: host boot ${epoch2} begun for hull \\(${layout_bytes} layout byte\\(s\\)\\)" 60
    [[ "$(console_count "unprovisioned until enrolled")" == 0 ]] || die "helm forgot its enrollment"
    measured="$(svc_measured)"
    read -r frame pcr15 <<<"${measured}"
    wait_console "ak-helm: hull measured boot ${epoch2} \\(matched\\)" 300
    svc_renewed $((renewals + 1)) "${run}/svc.renewed2"
    : >"${run}/svc.renewed2"
    wait_console "hull-agent: kvm, server 7, .* 2 service VM\\(s\\)" 300
    log "ok: boot 2 took epoch ${epoch2} and helm's stored layout (PCR 15 ${pcr15})"
    wait_console "hull-agent: .*khold service VM up" 300
    wait_console "hull-agent: .*s3_storage service VM up" 300
    log "ok: hull-agent booted both VMs from the slot's signed service VM images"

    # khold: the init takes the host from the frame, readies the drive and
    # starts ak-khold, which enrolls through helm.
    wait_console "kythira-metal-image: service VM khold of host 7" 300
    wait_console "kythira-metal-image: storage address 10.0.3.15, 1 drives" 300
    wait_console "ak-khold: server 7 sideband vsock:2050" 300
    log "ok: the khold VM's init started ak-khold over its formatted drive"
    wait_log "${run}/svc-controller.log" "kind=cert_request .*slot=1" 600
    wait_console "ak-khold: storage certificate installed" 300
    log "ok: ak-khold installed the certificate the controller signed, through helm's sideband"
    tls="$(svc_check_khold_tls 2>&1)" || die "${tls}"
    log "ok: the khold node serves TLS: ${tls}"
    wait_console "hull-agent: .*khold service VM heartbeat" 300
    log "ok: the khold VM's heartbeat reaches hull"

    # S3: the init reads the same frame and quotes hull's PCRs through
    # hull's TPM proxy; enrollment needs kythira metal task 16, so it never
    # beats and hull starts it again.
    wait_console "kythira-metal-image: service VM s3_storage of host 7" 300
    wait_console "kythira-metal-image: PCR 15 sha256 ${pcr15}" 300
    log "ok: the S3 VM read hull's frame and sees hull-agent's PCR 15 through the TPM proxy"
    wait_console "hull-agent: .*s3_storage service VM lost" 600
    wait_console "hull-agent: .*s3_storage service VM up again" 300
    log "ok: hull fenced the S3 VM that never beat and started it again"
    if [[ "$(console_count "khold service VM lost")" != 0 ]]; then
        die "hull lost the khold VM, which beats"
    fi
    : >"${run}/svc.done"
}

cmd_latency() {
    load_env
    [[ "${KVM_ACCEL}" == kvm ]] || die "latency needs /dev/kvm with nested virtualization"
    [[ "${KVM_STORAGE_VM:-0}" == 1 ]] || die "latency needs a --storage-vm build"
    trap latency_exit EXIT
    local mode
    for mode in relay direct; do
        latency_mode "${mode}"
    done
    python3 -I "${REPO_DIR}/harbor/latency_summary.py" \
        "${run}/latency-relay.txt" "${run}/latency-direct.txt" >"${run}/latency-summary.md"
    cat "${run}/latency-summary.md"
    log "latency comparison done: ${run}/latency-summary.md"
}

# --- the direct drive case (storage-vm-nvme task 20d) ------------------------

drives_exit() {
    local rc=$?
    if ((rc != 0)); then
        if [[ -f "${run}/controller.log" ]]; then
            log "controller log, last 40 lines:"
            tail -n 40 "${run}/controller.log" >&2 || true
        fi
        if [[ -f "${run}/console.log" ]]; then
            log "L1 console, hull, storage VM and tenant lines:"
            tr -d '\r' <"${run}/console.log" |
                grep -aoE "(hull-init|hull-agent|ak-storage-relay|ak-storage-vm|ak-harbor-tenant|ak-helm|cloud-hypervisor): .*" |
                tail -n 200 || true
            log "L1 console, last 150 lines:"
            tr -d '\r' <"${run}/console.log" | grep -av "Could not get VFIO IRQ info" | tail -n 150
        fi
        local f
        for f in qemu swtpm; do
            if [[ -s "${run}/${f}.log" ]]; then
                log "${f}.log, last 40 lines:"
                tail -n 40 "${run}/${f}.log" || true
            fi
        done
    fi
    stop_controller
    cmd_down
}

# Waits until L1's console has at least $2 lines matching $1.
wait_console_count() {
    local regex="$1" want="$2" timeout="${3:-${boot_timeout_s}}" deadline
    deadline=$((SECONDS + timeout))
    while (($(console_count "${regex}") < want)); do
        ((SECONDS < deadline)) || die "L1: fewer than ${want} '${regex}' on the console after ${timeout} s"
        pid_running l1 || die "L1 exited before ${want} '${regex}' (see ${run}/console.log)"
        sleep 2
    done
}

cmd_drives() {
    load_env
    [[ "${KVM_ACCEL}" == kvm ]] || die "drives needs /dev/kvm with nested virtualization"
    [[ "${KVM_DIRECT_DRIVES:-0}" == 1 ]] || die "drives needs a --direct-drives build"
    trap drives_exit EXIT
    installer="installer-direct"
    [[ -f "${run}/${installer}/installer.cpio.gz" ]] || die "no ${installer}: build with --storage-vm"
    local drive="direct drive 6\\.0" ready="direct drive 6\\.0 \\(serial akdirect0, .*\\): ready"
    local mark="harbor kvm drives: data hull must not wipe"

    # 1. A drive that may hold data is held at boot and left alone
    #    (Requirement 20.3, design "Boot"): hull never wipes at boot.
    cmd_install
    printf '%s\n' "${mark}" | dd of="${run}/direct-drive.img" conv=notrunc status=none
    drive_sanitized=off
    cmd_up
    wait_console "hull-agent: ${drive} \\(serial akdirect0, model QEMU NVMe Ctrl, .*\\): held"
    wait_console "hull-agent: ${drive} held: data present at boot" 30
    log "ok: hull holds a drive that may hold data at boot"
    wait_console "hull-agent: helm mailbox: connected"
    (($(console_count "sanitiz") == 0)) || die "hull sanitized a drive at boot"
    cmd_down
    cp "${run}/console.log" "${run}/console-held.log"
    head -c "${#mark}" "${run}/direct-drive.img" | grep -qxF "${mark}" ||
        die "the held drive's data changed"
    log "ok: hull left the held drive's data alone"

    # 2. A blank drive: two tenants in turn, a sanitize after each. A
    #    fresh install (its new, blank drive image too), as latency's
    #    modes do: the second boot of one install has OVMF warm-reset
    #    once (see svc_boot_again), which -no-reboot makes an exit; run 1
    #    of this case saw exactly that. The install's new varstore has no
    #    such reset.
    rm -f "${run}"/drives.*
    cmd_install
    drive_sanitized=on
    {
        printf 'wait-file %s\n' "${run}/drives.go"
        printf '%s\nexpect %s\n' "create-vm 1 1 1024 drive 6 0" ok \
            "create-vm 3 1 1024 drive 6 0" conflict \
            "create-volume 0x51 1 1" ok "attach-volume 0x51 1 4 0 nvme" ok
        printf 'wait-file %s\n' "${run}/drives.vm1"
        printf '%s\nexpect ok\n' "destroy-vm 1"
        printf 'wait-file %s\n' "${run}/drives.vm2"
        printf '%s\nexpect ok\n' "create-vm 2 1 1024 drive 6 0" "create-volume 0x52 2 1" \
            "attach-volume 0x52 2 4 0 nvme"
        printf 'wait-file %s\n' "${run}/drives.vm2-done"
        printf '%s\nexpect ok\n' "destroy-vm 2"
        printf 'wait-file %s\n' "${run}/drives.done"
    } >"${run}/controller.script"
    start_controller "${run}/controller.script"
    cmd_up
    wait_console "hull-agent: ${ready}"
    log "ok: hull reads the blank drive ready"
    wait_console "hull-agent: helm mailbox: connected"
    # As latency's: the storage VM serves its formatted drive, helm has
    # registered and released the host (its default policy's wait).
    wait_console "\\(ak\\.format_blank\\)"
    wait_console "1 drive\\(s\\), [0-9]+ image store\\(s\\), serving"
    wait_log "${run}/controller.log" "server 7 registered" 300
    wait_console "ak-helm: boot: .*host released" 600
    # No hardware_identity check: this helm.conf has no board-serial, so
    # helm keeps no identity to report (block_interfaces' direct drive bit
    # is hardware_identity_test's); helm learning the drive shows as its
    # capacity below.

    : >"${run}/drives.go"
    wait_console "hull-agent: ${drive} \\(serial akdirect0, .*\\): in use" 300
    log "ok: VM 1 holds the drive"
    # helm reports the slot's capacity on each change of the drive's
    # state: by now at least once.
    wait_log "${run}/controller.log" "kind=capacity slot=6 .*drives=1 " 120
    log "ok: helm's capacity has the drive"
    wait_console "ak-harbor-tenant: drive nvme[0-9]+n1 serial akdirect0 model QEMU NVMe Ctrl [0-9]+ MiB: " 600
    wait_console "ak-harbor-tenant: drive nvme[0-9]+n1: wrote the harbor pattern" 120
    (($(console_count "ak-harbor-tenant: drive .*: blank") == 1)) ||
        die "VM 1's tenant did not find the new drive blank"
    log "ok: VM 1's tenant found the drive blank and wrote its pattern"
    : >"${run}/drives.vm1"
    wait_console "hull-agent: ${drive} \\(serial akdirect0, .*\\): sanitizing" 300
    wait_console "hull-agent: direct drive slot 6 sanitized: ok \\(" 900
    wait_console_count "hull-agent: ${ready}" 2 300
    wait_log "${run}/controller.log" "kind=drive_sanitized direct slot=6 result=0 " 120
    log "ok: hull sanitized the drive after VM 1 and it is ready again"

    : >"${run}/drives.vm2"
    wait_console_count "hull-agent: ${drive} \\(serial akdirect0, .*\\): in use" 2 300
    wait_console_count "ak-harbor-tenant: drive nvme[0-9]+n1: wrote the harbor pattern" 2 600
    if (($(console_count "ak-harbor-tenant: drive .*: holds") != 0)); then
        die "VM 2's tenant found data on the drive: $(tr -d '\r' <"${run}/console.log" |
            grep -aoE "ak-harbor-tenant: drive .*: holds.*" | head -n 1)"
    fi
    (($(console_count "ak-harbor-tenant: drive .*: blank") == 2)) ||
        die "VM 2's tenant did not find the drive blank"
    log "ok: VM 2's tenant found the drive blank, not VM 1's pattern"
    : >"${run}/drives.vm2-done"
    wait_console_count "hull-agent: direct drive slot 6 sanitized: ok \\(" 2 900
    wait_console_count "hull-agent: ${ready}" 3 300
    log "ok: sanitized and ready again after VM 2"
    if (($(console_count "hull-agent: ${drive} held") != 0)); then
        die "hull held the drive in the blank case"
    fi
    : >"${run}/drives.done"
    local pid
    deadline=$((SECONDS + 60))
    pid="$(cat "${run}/controller.pid")"
    while kill -0 "${pid}" 2>/dev/null && ((SECONDS < deadline)); do
        sleep 1
    done
    kill -0 "${pid}" 2>/dev/null && die "the controller did not finish its script"
    wait "${pid}" || die "the controller's script failed (see ${run}/controller.log)"
    rm -f "${run}/controller.pid"
    cp "${run}/controller.log" "${run}/controller-drives.log"
    cp "${run}/console.log" "${run}/console-drives.log"
    log "direct drive case passed"
}

# --- the two-server case (helm-kvm-guests task 12) ---------------------------

# One server's controller: ak-test-controller on L0's 127.0.0.1:PORT (helm
# dials 10.0.2.2:PORT) with that server's PKI and the run's controller key,
# running the resize script: the one-guest group hull reports through helm
# (helm_group_status), then a signed helm_group growing it to two, a
# standby up beside the active guest, and one shrinking it back.
pair_controller() {
    local dir="$1" server="$2" port="$3"
    python3 -I -c 'import socket, sys; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1])))' \
        "${port}" 2>/dev/null || die "127.0.0.1:${port} is taken: server ${server}'s controller must be there"
    printf '%s\n' "wait-helm-group 1" "helm-group 1 2" "wait-helm-group 2" \
        "helm-group 2 1" "wait-helm-group 1" >"${dir}/pair.script"
    "${run}/ak-test-controller" --listen "127.0.0.1:${port}" --ca "${dir}/pki/ca.pem" \
        --cert "${dir}/pki/controller.pem" --key "${dir}/pki/controller.key" \
        --signing-key "${keys}/controller.pem" --key-id 1 --server-id "${server}" \
        --client-name "server-${server}" --timeout "${pair_timeout_s}" \
        --script "${dir}/pair.script" >"${dir}/controller.log" 2>&1 &
    printf '%s\n' "$!" >"${dir}/controller.pid"
    local _
    for _ in $(seq 1 100); do
        grep -q "listening on" "${dir}/controller.log" && return 0
        sleep 0.1
    done
    die "server ${server}'s ak-test-controller did not start (see ${dir}/controller.log)"
}

pair_exit() {
    local rc=$? second="${run}/server-8" dir
    if ((rc != 0)); then
        for dir in "${run}" "${second}"; do
            if [[ -f "${dir}/controller.log" ]]; then
                log "${dir}: controller log, last 30 lines:"
                tail -n 30 "${dir}/controller.log" >&2 || true
            fi
            if [[ -f "${dir}/console.log" ]]; then
                log "${dir}: L1 console, every hull and helm line:"
                tr -d '\r' <"${dir}/console.log" |
                    grep -aoE "(hull-init|hull-agent|ak-helm|ak-card-init): .*" | tail -n 200 || true
            fi
        done
    fi
    "${BASH_SOURCE[0]}" --run "${second}" down || true
    cmd_down
}

# Waits for a controller to finish its script; fails on its failure.
pair_wait_controller() {
    local dir="$1" server="$2" pid
    pid="$(cat "${dir}/controller.pid")"
    if ! wait "${pid}"; then
        die "server ${server}: the controller's resize script failed (see ${dir}/controller.log)"
    fi
    rm -f "${dir}/controller.pid"
}

cmd_pair() {
    load_env
    [[ "${KVM_ACCEL}" == kvm ]] || die "pair needs /dev/kvm with nested virtualization"
    [[ "${KVM_PAIR:-0}" == 1 ]] || die "pair needs a 'build --pair'"
    local second="${run}/server-8" dir
    [[ -f "${second}/kvm.env" ]] || die "no second server in ${second}: build again with --pair"
    trap pair_exit EXIT
    cmd_install
    "${BASH_SOURCE[0]}" --run "${second}" install
    pair_controller "${run}" 7 "${controller_port}"
    pair_controller "${second}" 8 "${pair_port}"
    cmd_up
    "${BASH_SOURCE[0]}" --run "${second}" up
    local server
    for server in 7 8; do
        dir="${run}"
        ((server == 8)) && dir="${second}"
        "${BASH_SOURCE[0]}" --run "${dir}" wait "hull-agent: kvm, server ${server}"
        "${BASH_SOURCE[0]}" --run "${dir}" wait "hull-agent: helm guest 1 active"
        "${BASH_SOURCE[0]}" --run "${dir}" wait "hull-agent: helm mailbox: connected"
        log "ok: server ${server}: hull runs the kvm host, helm guest 1 is active on its mailbox"
    done
    for server in 7 8; do
        dir="${run}"
        ((server == 8)) && dir="${second}"
        wait_log "${dir}/controller.log" "server ${server} registered" 600
        log "ok: server ${server}'s helm registered with its controller"
    done
    # Both scripts run at once: each server's group grows and shrinks
    # while the other's runs.
    pair_wait_controller "${run}" 7
    log "ok: server 7: one guest reported, grown to an active guest and a standby, shrunk back"
    pair_wait_controller "${second}" 8
    log "ok: server 8: the same, beside server 7"
    log "kvm pair passed"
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
    latency) cmd_latency "$@" ;;
    drives) cmd_drives "$@" ;;
    pair) cmd_pair "$@" ;;
    *) die "unknown command: ${command} (see --help)" ;;
esac
