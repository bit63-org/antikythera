#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Builds what harbor's bluefield2 mode boots (bluefield2-control-card task
# 10), from a build tree and a Linux source tree:
#
#   OUT/db.key, db.crt    a throwaway Secure Boot key: the mode enrolls the
#                         certificate as PK, KEK and db, so nothing else boots
#   OUT/pki/              throwaway certificates: a CA, helm's (server 7)
#                         and the controller's under it, and ak-bmc-sim's
#                         (IP 10.0.2.100, pinned by helm), plus the BMC
#                         credentials file the install writes to ak-state,
#                         and the controller's Ed25519 signing key, which
#                         helm takes as its controller and image key
#   OUT/kernel-card/      harbor/kernel/build.sh --variant card --build
#   OUT/kernel-installer/ the card-installer variant
#   OUT/image/            card/build-image.sh, signed with OUT/db.key, with
#                         a helm.conf on the bluefield2 profile (below)
#   OUT/installer/        card/build-installer.sh; the installer writes
#                         /dev/vda, which is the card VM's eMMC
#   OUT/image-update/     a second card image, the same but for the file
#                         /etc/ak/harbor-image, so its digest differs: what
#                         `harbor/bluefield2.sh card-update` assigns
#   OUT/hull-build/       with --hull: hull-init and hull-agent with
#                         harbor's key compiled in as the controller and
#                         image key, the tenant program (ak-harbor-tenant),
#                         ak-model-profile and ak-image-sign
#   OUT/kernel-tenant/    with --hull: the helm-guest kernel variant (a
#                         PVH vmlinux with virtio-net), tenants' kernel
#   OUT/tenant.cpio       with --hull: their initramfs, ak-harbor-tenant
#                         as /init
#   OUT/hull/             with --hull: the host's signed hull UKI
#                         (hull/build-image.sh, with OUT/db.key, no
#                         hull.conf in it), on the hull kernel
#                         (OUT/kernel-hull), and profiles/<model>/profile,
#                         the signed model profiles of models/harbor-bf2
#                         and models/harbor-bf2-one, for
#                         `harbor/bluefield2.sh hull-boot`
#   OUT/storage-vm/       with --storage-vm: the storage VM image
#                         (hull/build-storage-vm.sh), its descriptor
#                         signed with harbor's key, which hull-init and
#                         hull-agent take as the image key
#   OUT/hull-storage/     with --storage-vm: the hull-storage UKI (hull/
#                         build-image.sh --storage-vm, the patched Cloud
#                         Hypervisor) and profiles/harbor-bf2-storage/
#                         profile, for `harbor/bluefield2.sh storage-vm`
#
# then prints the `harbor/bluefield2.sh prepare` arguments that use them.
#
# Usage: harbor/bf2/build.sh --arch x86_64|arm64 --bin-dir DIR --linux-src DIR
#            --out DIR [--sysroot DIR] [--pack PATH] [--stub EFI_STUB] [--hull DIR]
#            [--storage-vm] [-j N]
#   --bin-dir  the build tree's src/ for --arch (ak-helm, ak-card-init,
#              ak-card-install, ak-card-pack)
#   --sysroot  --arch's libraries and mkfs.fat (default /)
#   --pack     a native ak-card-pack when --bin-dir is a cross build
#   --stub     systemd's EFI stub for --arch (default the build host's
#              /usr/lib/systemd/boot/efi/linux{x64,aa64}.efi.stub)
# An arm64 card built on a host without arm64 tools (an amd64 host: its
# systemd-boot-efi has no aa64 stub, its mkfs.fat and mke2fs are amd64)
# takes them from OUT/arm64-tools, fetched by bf2/fetch-arm64-tools.sh.
#   --hull     an x86_64 build tree's src/: also build the host's hull
#              image, with hull-init and hull-agent rebuilt in OUT/hull-build
#              from that tree's compiler and build type plus harbor's
#              controller key. The host is x86_64 whatever --arch the card is
#   --storage-vm the host_storage placement (storage-vm-nvme task 19f):
#              --arch x86_64 and --hull, both trees built with
#              AK_HOST_STORAGE_VM, --bin-dir's with ak-storage-vm (SPDK)
#              and ak-image-pack, and the patched Cloud Hypervisor
#              (hull/cloud-hypervisor/build.sh). The card image then also
#              runs as host-storage: helm's slot 4 is storage VM 1's
#              sideband over the host port, and oar-net bridges the
#              storage function's representor (pf0sv0) to VLAN 30 on p1,
#              its uplink here. Its own card image: the other cases must
#              not see a slot that only this placement can open

set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../lib.sh"

arch="" bin_dir="" linux="" out="" sysroot="/" pack="" stub="" hull_bin="" jobs="$(nproc)"
storage_vm=no
while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) arch="$2"; shift 2 ;;
        --bin-dir) bin_dir="$2"; shift 2 ;;
        --linux-src) linux="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --sysroot) sysroot="$2"; shift 2 ;;
        --pack) pack="$2"; shift 2 ;;
        --stub) stub="$2"; shift 2 ;;
        --hull) hull_bin="$2"; shift 2 ;;
        --storage-vm) storage_vm=yes; shift ;;
        -j) jobs="$2"; shift 2 ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
case "${arch}" in
    x86_64) image="arch/x86/boot/bzImage" efi_arch=x64 ;;
    arm64) image="arch/arm64/boot/Image" efi_arch=aa64 ;;
    *) die "--arch x86_64|arm64" ;;
esac
[[ -d "${bin_dir}" && -d "${linux}" && -n "${out}" ]] || die "--bin-dir, --linux-src and --out are required"
# A tree's build option, from the autoconf.hpp kconfig writes (y or n).
tree_option() {
    if grep -qx "#define $2 1" "$1/../generated/ak/autoconf.hpp" 2>/dev/null; then echo y; else echo n; fi
}
if [[ "${storage_vm}" == yes ]]; then
    [[ "${arch}" == x86_64 && -n "${hull_bin}" ]] || die "--storage-vm needs --arch x86_64 and --hull"
    for tree in "${bin_dir}" "${hull_bin}"; do
        [[ "$(tree_option "${tree}" AK_HOST_STORAGE_VM)" == y ]] ||
            die "--storage-vm: ${tree}/.. is built without AK_HOST_STORAGE_VM"
    done
    for b in ak-oar-net ak-storage-vm ak-image-pack ak-card-init; do
        [[ -f "${bin_dir}/${b}" ]] || die "--storage-vm: ${bin_dir}/${b} not built"
    done
    [[ -x "${CH_AK_DIR}/cloud-hypervisor" ]] ||
        die "--storage-vm: ${CH_AK_DIR}/cloud-hypervisor not found (hull/cloud-hypervisor/build.sh)"
fi
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"

if [[ ! -f "${out}/db.key" ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=harbor bluefield2 db" \
        -keyout "${out}/db.key" -out "${out}/db.crt" 2>/dev/null
fi
# The arm64 card kernel is the BlueField's; harbor's card VM is QEMU's
# virt machine, whose disk and ports are virtio.
vm_fragment=()
[[ "${arch}" == arm64 ]] && vm_fragment=(--fragment "${REPO_DIR}/harbor/kernel/card-vm-arm64.config")
for variant in card card-installer; do
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --variant "${variant}" --arch "${arch}" \
        --out "${out}/kernel-${variant#card-}" --build -j "${jobs}" "${vm_fragment[@]+"${vm_fragment[@]}"}"
done
# --- the card's helm --------------------------------------------------------
# Throwaway PKI. The card VM reaches ak-bmc-sim at 10.0.2.100:443 and a
# controller at 10.0.2.101:7443: vm.sh forwards both from QEMU's user
# network to L0 (harbor/bf2/fwd.py).
pki="${out}/pki"
mkdir -p "${pki}"
if [[ ! -f "${pki}/ca.pem" ]]; then
    ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30)
    openssl req -x509 "${ec[@]}" -subj "/CN=harbor bluefield2 CA" \
        -keyout "${pki}/ca.key" -out "${pki}/ca.pem" 2>/dev/null
    for who in server-7 controller; do
        openssl req "${ec[@]}" -subj "/CN=${who}" -keyout "${pki}/${who}.key" \
            -out "${pki}/${who}.csr" 2>/dev/null
        openssl x509 -req -in "${pki}/${who}.csr" -CA "${pki}/ca.pem" -CAkey "${pki}/ca.key" \
            -CAcreateserial -days 30 -out "${pki}/${who}.pem" \
            -extfile <(printf 'subjectAltName=IP:10.0.2.101,DNS:%s\n' "${who}") 2>/dev/null
        rm -f "${pki}/${who}.csr"
    done
    openssl req -x509 "${ec[@]}" -subj /CN=ak-bmc-sim \
        -addext subjectAltName=IP:10.0.2.100,IP:127.0.0.1 \
        -keyout "${pki}/bmc.key" -out "${pki}/bmc.crt" 2>/dev/null
    printf 'admin\nharbor-bmc\n' >"${pki}/bmc.credentials"
    chmod 0600 "${pki}"/*.key "${pki}/bmc.credentials"
fi
pin="sha256:$(openssl x509 -in "${pki}/bmc.crt" -outform der | sha256sum | cut -d' ' -f1)"
# The controller's signing key (ak-test-controller --signing-key), key ID
# 1. harbor has one key for both roles: helm verifies the controller's
# records and the images they assign under it.
if [[ ! -f "${pki}/controller-ed25519.pem" ]]; then
    openssl genpkey -algorithm ed25519 -out "${pki}/controller-ed25519.pem"
    chmod 0600 "${pki}/controller-ed25519.pem"
fi
signing_pub="$(openssl pkey -in "${pki}/controller-ed25519.pem" -pubout -outform der |
    tail -c 32 | od -An -tx1 -v | tr -d ' \n')"

# What the image carries beyond the card's own files: the certificates,
# and the card facts that stand in for the mst device (Requirement 9.4).
overlay="${out}/overlay"
rm -rf "${overlay}"
mkdir -p "${overlay}/etc/ak"
install -m 0644 "${pki}/ca.pem" "${pki}/server-7.pem" "${overlay}/etc/ak/"
install -m 0600 "${pki}/server-7.key" "${overlay}/etc/ak/"
printf 'mode dpu\ncrypto yes\nsecure_boot yes\nmodel MBF2H332A-AEEOT\nserial HARBOR-BF2-0\n' \
    >"${overlay}/etc/ak/card.facts"
printf 'restricted\n' >"${overlay}/etc/ak/card.restriction"
# The metal boot layer (harbor/bf2/boot_layer.py), at 10.0.2.102:80 through
# QEMU's user network: where helm fetches the host image it is assigned.
printf 'endpoint = http://10.0.2.102:80\nbucket = images\nstyle = path\n' \
    >"${overlay}/etc/ak/boot-layer.conf"

# The card VM's NICs by their MACs (harbor/bf2/vm.sh): the out-of-band
# port on QEMU's user network, the host port's and the mailbox's
# representors, the guest NICs' and the port the split placement's direct
# cable joins (vm.sh gives both cards' ports one MAC: it is a cable).
cat >"${out}/init-extra.conf" <<'CONF'
link 52:54:bf:00:ff:00 oob0
link 52:54:bf:00:00:00 pf0hpf
link 52:54:bf:00:00:01 pf0mb
link 52:54:bf:00:00:02 pf0vf0
link 52:54:bf:00:00:03 pf0vf1
link 52:54:bf:00:fe:00 p1
address oob0 10.0.2.15/24 via 10.0.2.2
CONF
# --storage-vm: the storage function's representor (harbor/bf2/vm.sh).
[[ "${storage_vm}" == yes ]] && printf 'link 52:54:bf:00:fd:00 pf0sv0\n' >>"${out}/init-extra.conf"

# The card's data role, when the build tree has ak-oar-net (AK_VFIO_USER):
# init runs it in its own cgroup and restarts it, and helm's slot 1 only
# opens its sideband (the slot line below, which has no ARGV). Its guest
# ports are the first two guest NICs' representors; one card has no
# peers, so the VTEP is the loopback address. The combined card's oar-net
# takes its server ID and VTEP from the identity file helm writes
# (identity-file and vtep in helm.conf below), as a fleet's shared image
# must (server-provisioning Requirement 2.7); the data card runs no helm,
# so oar-net-data keeps both on its command line. The fault agent
# (src/harbor/card_agent.hpp) lets harbor crash a service or run one out
# of memory from L0: harbor's image only.
#
# The split placement (task 12): the same image on both cards. The data
# card runs oar-net-data, the same role with its sideband on p1 to the
# control card's helm, which then opens slot 1 there (split-sideband in
# helm.conf); its key and its pin of helm's key live in ak-state.
extra_bins=()
data_slot=""
split_conf=""
combined_roles=(helm) control_roles=(helm) data_roles=() host_storage_roles=(helm)
if [[ -f "${bin_dir}/ak-oar-net" ]]; then
    role_args="--underlay-mtu 1500 --controller-key 1:${signing_pub} --addr 0x10 --helm-addr 0x08 --eid 9 --helm-eid 8 --guest-port pf0vf0,veth,pf0vf0 --guest-port pf0vf1,veth,pf0vf1 --guest-port-io packet"
    printf '%s\n' "service oar-net oar-net /usr/bin/ak-oar-net --identity /run/ak/identity ${role_args} --sideband /run/oar-net.sock" \
        "service oar-net-data oar-net /usr/bin/ak-oar-net --vtep ::1 --server-id 7 ${role_args} --sideband ether:p1 --sideband-slot 1 --sideband-key /var/lib/ak/sideband.key --sideband-pin /var/lib/ak/helm-sideband.pin" \
        >>"${out}/init-extra.conf"
    data_slot="slot 1 /run/oar-net.sock 0x08 0x10 8 9"
    split_conf=$'split-sideband p1\nsideband-key /var/lib/ak/sideband.key'
    combined_roles+=(oar-net) data_roles+=(oar-net-data)
    # The host_storage placement's data role (--storage-vm): the same role
    # with p1 as its uplink (a VTEP of its own there, as the storage VLAN
    # needs one, so not the identity file's) and the storage function's
    # representor as storage port 1 on VLAN 30, whose storage VM serves the
    # guest storage address.
    if [[ "${storage_vm}" == yes ]]; then
        printf '%s\n' "service oar-net-storage oar-net /usr/bin/ak-oar-net --vtep fd00:bf2::7 --server-id 7 --uplink p1 ${role_args} --storage-rep 30:pf0sv0,veth,pf0sv0 --storage-target-port 1 --sideband /run/oar-net.sock" \
            >>"${out}/init-extra.conf"
        host_storage_roles+=(oar-net-storage)
        # Storage VM 1's sideband: slot 4 (the model's storage-vm line),
        # helm 0x08 / EID 8 and the storage VM 0x14 / EID 20, as kvm's.
        data_slot+=$'\nslot 4 host-storage-vm:1 0x08 0x14 8 20'
    fi
else
    warn "${bin_dir}/ak-oar-net not built (AK_VFIO_USER=OFF): the card runs no data role"
fi
if [[ -f "${bin_dir}/ak-harbor-card-agent" ]]; then
    printf 'service card-agent system /usr/bin/ak-harbor-card-agent --port 7600\n' \
        >>"${out}/init-extra.conf"
    extra_bins+=(--extra-bin "${bin_dir}/ak-harbor-card-agent")
    combined_roles+=(card-agent) control_roles+=(card-agent) data_roles+=(card-agent)
    host_storage_roles+=(card-agent)
fi
printf 'roles %s\n' "combined ${combined_roles[*]}" "control ${control_roles[*]}" \
    "data ${data_roles[*]}" >>"${out}/init-extra.conf"
[[ "${storage_vm}" == yes ]] &&
    printf 'roles %s\n' "host-storage ${host_storage_roles[*]}" >>"${out}/init-extra.conf"

# The host port's MAC on the host side (vm.sh mac 0 1). The store is the
# whole ak-store partition (card/gpt.hpp, 4 GiB): helm's default of 1 MiB
# cannot hold the host image it is assigned. hull's agent gets 20 minutes
# to come up, not 2: under TCG the host's firmware alone takes minutes
# before it reaches the host port.
# The host firmware policy helm checks on every card boot (Requirement
# 3.2); harbor/bluefield2.sh up gives ak-bmc-sim a BIOS that matches it.
host_http="NIC.Slot.2-1-1" host_boot="NIC.HttpDevice.1-1"
cat >"${out}/helm.conf" <<CONF
server-id 7
profile bluefield2
controller 10.0.2.101:7443
controller-name controller
ca /etc/ak/ca.pem
cert /etc/ak/server-7.pem
key /etc/ak/server-7.key
audit-log /var/lib/ak/audit.log
master-key /var/lib/ak/master.key
store /dev/disk/by-partlabel/ak-store
store-size 4294967296
host-start-timeout-ms 1200000
store-anchor /var/lib/ak/store.anchor
power-on-policy skip
identity-file /run/ak/identity
vtep ::1
mailbox-link pf0mb
http-boot pf0hpf
http-boot-mac 52:54:bf:01:00:00
card-facts /etc/ak/card.facts
card-restriction /etc/ak/card.restriction
card-efivars /sys/firmware/efi/efivars
card-slots /run/ak-esp
card-status /sys/block/vda/device
bmc-redfish 10.0.2.100:443
bmc-pin ${pin}
bmc-credentials /var/lib/ak/bmc.credentials
host-firmware-http ${host_http}
host-firmware-boot ${host_boot}
controller-keys 1:${signing_pub}
image-keys 1:${signing_pub}
boot-layer /etc/ak/boot-layer.conf
${data_slot}
${split_conf}
CONF
image_args=()
[[ -n "${pack}" ]] && image_args=(--pack "${pack}")
installer_args=()
host_stub="/usr/lib/systemd/boot/efi/linux${efi_arch}.efi.stub"
if [[ "${arch}" == arm64 && "$(uname -m)" != aarch64 ]]; then
    tools="${out}/arm64-tools"
    [[ -f "${tools}/usr/sbin/mke2fs" ]] || "${here}/fetch-arm64-tools.sh" --out "${tools}"
    [[ -f "${host_stub}" ]] || host_stub="${tools}${host_stub}"
    installer_args=(--mkfs-fat "${tools}/usr/sbin/mkfs.fat" --mke2fs "${tools}/usr/sbin/mke2fs")
fi
stub="${stub:-${host_stub}}"
[[ -f "${stub}" ]] || die "no EFI stub for ${arch}: ${stub} (pass --stub)"
image_args+=(--stub "${stub}")
installer_args+=(--stub "${stub}")
"${REPO_DIR}/card/build-image.sh" --arch "${arch}" --bin-dir "${bin_dir}" --sysroot "${sysroot}" \
    --out "${out}/image" --kernel "${out}/kernel-card/${image}" --helm-conf "${out}/helm.conf" \
    --init-extra "${out}/init-extra.conf" --overlay "${overlay}" \
    --key "${out}/db.key" --cert "${out}/db.crt" "${image_args[@]+"${image_args[@]}"}" \
    "${extra_bins[@]+"${extra_bins[@]}"}"
"${REPO_DIR}/card/build-installer.sh" --arch "${arch}" --bin-dir "${bin_dir}" --sysroot "${sysroot}" \
    --image-dir "${out}/image" --kernel "${out}/kernel-installer/${image}" --out "${out}/installer" \
    --key "${out}/db.key" --cert "${out}/db.crt" "${installer_args[@]}" -- --disk /dev/vda
# The update: the same image with a file of its own in the root, so its
# root hash, UKIs and container digest all differ from the installed one.
rm -rf "${out}/overlay-update"
cp -a "${overlay}" "${out}/overlay-update"
printf 'update\n' >"${out}/overlay-update/etc/ak/harbor-image"
"${REPO_DIR}/card/build-image.sh" --arch "${arch}" --bin-dir "${bin_dir}" --sysroot "${sysroot}" \
    --out "${out}/image-update" --kernel "${out}/kernel-card/${image}" --helm-conf "${out}/helm.conf" \
    --init-extra "${out}/init-extra.conf" --overlay "${out}/overlay-update" \
    --key "${out}/db.key" --cert "${out}/db.crt" "${image_args[@]+"${image_args[@]}"}" \
    "${extra_bins[@]+"${extra_bins[@]}"}"
# --- the host's hull image -------------------------------------------------
# One hull image for every model (host-model-profiles task 10): the image
# bakes in no hull.conf (AK_BAKED_HOST_CONFIG=OFF, as a release builds
# it), and hull-init takes its allow-list from a signed model profile
# that helm sends over the mailbox with the provisioning frame (task 7).
# The mailbox is the host's virtio-net function with the reserved MAC
# 02:41:4b:4d:42:01 (vm.sh), which hull finds by the mailbox table's
# Ethernet row and drives with its own VFIO driver, as on a BlueField-2
# with virtio-net emulation (task 3). The models are models/harbor-bf2
# (slot 1 = the guest NIC functions at 00:18.0 and 00:19.0, the card's
# oar-net guest ports, each on a root port of its own so each is alone
# in its IOMMU group) and models/harbor-bf2-one (00:18.0 alone), each
# built with ak-model-profile for release 1, the image_version
# hull-boot assigns, and signed with harbor's key (pki/controller-
# ed25519.pem, which helm takes as its image key too) into
# OUT/hull/profiles/<model>/profile. Tenants boot a kernel, not
# firmware: the helm-guest variant, with ak-harbor-tenant as /init, which
# takes its address from its MAC and pings its peer (bluefield2.sh
# hull-boot --guests). Two 1 GiB pages and two isolated cores (of the
# host's four) are theirs, and their VMMs' errors go to the host's
# console (--vmm-stderr). hull-agent only takes commands signed by a
# controller key compiled into it (Requirement 4.1), and hull-init only
# a profile signed by an image key compiled into it, so hull-init and
# hull-agent are built again in OUT/hull-build, configured like the
# --hull tree but with harbor's key as both: the --hull tree itself is
# left as it is, so no harbor key ends up in it.
hull_args=()
if [[ -n "${hull_bin}" ]]; then
    hull_cache="$(dirname "${hull_bin}")/CMakeCache.txt"
    [[ -f "${hull_cache}" ]] || die "--hull: no CMakeCache.txt above ${hull_bin}"
    cache_value() { sed -n "s/^$1:[A-Z]*=//p" "${hull_cache}" | head -1; }
    hull_cmake=(-DAK_TESTS=OFF -DAK_BAKED_HOST_CONFIG=OFF "-DAK_HULL_CONTROLLER_KEYS=1:${signing_pub}"
        "-DAK_HELM_IMAGE_KEYS=1:${signing_pub}")
    [[ -n "$(cache_value CMAKE_GENERATOR)" ]] && hull_cmake+=(-G "$(cache_value CMAKE_GENERATOR)")
    for v in CMAKE_BUILD_TYPE CMAKE_CXX_COMPILER CMAKE_C_COMPILER; do
        [[ -n "$(cache_value "${v}")" ]] && hull_cmake+=("-D${v}=$(cache_value "${v}")")
    done
    # The storage VM code, when the --hull tree has it (--storage-vm needs
    # it): hull's storage VM host and ak-storage-relay.
    [[ "$(tree_option "${hull_bin}" AK_HOST_STORAGE_VM)" == y ]] && hull_cmake+=(-DAK_HOST_STORAGE_VM=ON)
    cmake -S "${REPO_DIR}" -B "${out}/hull-build" "${hull_cmake[@]}" >/dev/null
    # A profile image carries the storage VM relay when the tree builds
    # one (hull/build-image.sh): only a tree with AK_HOST_STORAGE_VM, or
    # one from before that option.
    relay=()
    cmake --build "${out}/hull-build" --target help | grep -qw ak-storage-relay &&
        relay=(ak-storage-relay)
    cmake --build "${out}/hull-build" --parallel "${jobs}" --target hull-init hull-agent \
        ak-harbor-tenant ak-model-profile ak-image-sign "${relay[@]+"${relay[@]}"}" >/dev/null
    hull_bin="${out}/hull-build/src"
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --variant hull --arch x86_64 \
        --out "${out}/kernel-hull" --build -j "${jobs}"
    "${REPO_DIR}/harbor/kernel/build.sh" --src "${linux}" --variant helm-guest --arch x86_64 \
        --out "${out}/kernel-tenant" --build -j "${jobs}"
    rm -rf "${out}/tenant-root"
    mkdir -p "${out}/tenant-root"
    install -m 0755 "${hull_bin}/ak-harbor-tenant" "${out}/tenant-root/init"
    python3 -I "${REPO_DIR}/hull/mkcpio.py" --root "${out}/tenant-root" --out "${out}/tenant.cpio" \
        --node dev/console:0600:c:5:1
    "${REPO_DIR}/hull/build-image.sh" --bin-dir "${hull_bin}" \
        --kernel "${out}/kernel-hull/arch/x86/boot/bzImage" \
        --guest-kernel "${out}/kernel-tenant/vmlinux" --guest-initramfs "${out}/tenant.cpio" \
        --cmdline-extra "hugepages=2 isolcpus=2-3" --vmm-stderr \
        --key "${out}/db.key" --cert "${out}/db.crt" --out "${out}/hull"
    # models/$1's profile for release 1, signed with harbor's key, in
    # $2/profiles/$1/profile.
    sign_profile() {
        local dir="$2/profiles/$1"
        "${hull_bin}/ak-model-profile" --release 1 --key-id 1 "${REPO_DIR}/models/$1" "${dir}"
        "${hull_bin}/ak-image-sign" --signed-bytes profile "${dir}" >"${dir}/signed-bytes"
        openssl pkeyutl -sign -rawin -inkey "${pki}/controller-ed25519.pem" \
            -in "${dir}/signed-bytes" -out "${dir}/profile.sig"
        "${hull_bin}/ak-image-sign" --image-keys "1:${signing_pub}" --sig-profile "${dir}/profile.sig" \
            "${dir}" >/dev/null
        [[ -f "${dir}/profile" ]] || die "ak-image-sign wrote no ${dir}/profile"
    }
    rm -rf "${out}/hull/profiles"
    for model in harbor-bf2 harbor-bf2-one; do
        sign_profile "${model}" "${out}/hull"
    done
    hull_args=(--host-cert "${out}/db.crt" --host-tpm)
fi
# --- the hull-storage image (--storage-vm) ---------------------------------
# The host of the host_storage placement (storage-vm-nvme task 19f): the
# storage VM image (hull/build-storage-vm.sh, from --bin-dir, which has
# SPDK) with its descriptor signed by harbor's key, which hull-init and
# hull-agent take as the helm image key; hull-storage.efi carries both in
# its initramfs, with the patched Cloud Hypervisor that the storage VM's
# memory windows and notify device need. The model harbor-bf2-storage
# names storage VM 1 on cores 3-5 with 2 GiB, so the host (6 cores,
# bluefield2.sh storage-vm's) isolates cores 2-5 and holds five 1 GiB
# pages: three for the storage VM, one for the tenant VM the case
# attaches a volume to, one spare.
if [[ "${storage_vm}" == yes ]]; then
    "${REPO_DIR}/hull/build-storage-vm.sh" --bin-dir "${bin_dir}" --linux "${linux}" \
        --out "${out}/storage-vm" -j "${jobs}"
    descriptor="${out}/storage-vm/storage-vm.raw.akhi.raw"
    [[ "$(stat -c %s "${descriptor}")" -eq 128 ]] || die "${descriptor} is not a 128-byte descriptor"
    head -c 64 "${descriptor}" >"${out}/storage-vm/signed-bytes"
    openssl pkeyutl -sign -rawin -inkey "${pki}/controller-ed25519.pem" \
        -in "${out}/storage-vm/signed-bytes" -out "${out}/storage-vm/descriptor.sig"
    [[ "$(stat -c %s "${out}/storage-vm/descriptor.sig")" -eq 64 ]] || die "openssl wrote no Ed25519 signature"
    cat "${out}/storage-vm/signed-bytes" "${out}/storage-vm/descriptor.sig" >"${descriptor}"
    "${REPO_DIR}/hull/build-image.sh" --bin-dir "${hull_bin}" \
        --kernel "${out}/kernel-hull/arch/x86/boot/bzImage" \
        --guest-kernel "${out}/kernel-tenant/vmlinux" --guest-initramfs "${out}/tenant.cpio" \
        --cmdline-extra "hugepages=5 isolcpus=2-5" --vmm-stderr \
        --cloud-hypervisor "${CH_AK_DIR}/cloud-hypervisor" \
        --storage-vm "${out}/storage-vm/storage-vm.raw" --storage-vm-descriptor "${descriptor}" \
        --key "${out}/db.key" --cert "${out}/db.crt" --out "${out}/hull-storage"
    [[ -f "${out}/hull-storage/hull-storage.efi" ]] || die "hull/build-image.sh wrote no hull-storage.efi"
    rm -rf "${out}/hull-storage/profiles"
    sign_profile harbor-bf2-storage "${out}/hull-storage"
fi
log "built; prepare with:"
printf '  harbor/bluefield2.sh prepare --arch %s --image-dir %s --installer %s --cert %s --pki %s%s\n' \
    "${arch}" "${out}/image" "${out}/installer/installer.efi" "${out}/db.crt" "${pki}" \
    "${hull_args[*]+ ${hull_args[*]}}"
