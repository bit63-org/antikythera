#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Check a resolved kernel .config against its fragments and rules.

Kconfig drops a fragment option silently when its dependencies are not
met, so a fragment alone proves nothing. This checks the .config that
`make allnoconfig` produced from the fragments:

1. every option in every fragment (later fragments win) holds;
2. the options .kiro/specs/hull-host-agent/ Requirement 2.2 asks for are
   built in, independent of what the fragments say, so a fragment edit
   cannot quietly drop one;
3. for the strict hull variant, nothing Requirement 2.3 forbids is
   enabled; hull-packet (.kiro/specs/dpu-profiles/ task 3's AF_PACKET
   mailbox) may add only IPv4 code, AF_PACKET and the host port's NIC
   driver, and must leave IPv6 out; hull-xdp (.kiro/specs/helm-kvm-guests/
   task 8's XdpUplink) is hull-packet plus AF_XDP and the BPF syscall.

The card variant (.kiro/specs/bluefield2-control-card/ task 5) has its own
required and forbidden lists, for arm64 (the BlueField-2) and x86_64
(harbor's native card VM).

Usage: check-config.py --config .config --variant hull|hull-packet|hull-xdp|l1-debug|card|card-installer|host-installer|helm-guest|storage-vm
                       [--arch x86_64|arm64] FRAGMENT...
Exits 0 when every check passes, 1 otherwise, listing every problem.
"""

import argparse
import re
import sys

_SET = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$")
_UNSET = re.compile(r"^# (CONFIG_[A-Za-z0-9_]+) is not set$")

# Requirement 2.2: KVM, IOMMU with interrupt remapping, VFIO and vfio-pci
# with SR-IOV, IRQ bypass, PCIe port drivers, AER, DPC, a console, AF_UNIX.
# Plus the strict-IOMMU default, which makes Requirement 2.4's iommu.strict
# hold even if the command line loses it.
REQUIRED = [
    "CONFIG_KVM",
    "CONFIG_IOMMU_SUPPORT",
    "CONFIG_IOMMU_DEFAULT_DMA_STRICT",
    "CONFIG_IRQ_REMAP",
    "CONFIG_VFIO",
    "CONFIG_VFIO_PCI",
    "CONFIG_PCI_IOV",
    "CONFIG_IRQ_BYPASS_MANAGER",
    "CONFIG_PCIEPORTBUS",
    "CONFIG_PCIEAER",
    "CONFIG_PCIE_DPC",
    "CONFIG_TTY",
    "CONFIG_UNIX",
    "CONFIG_HUGETLBFS",
    # host-model-profiles task 12: hull-init reserves 1 GiB pages at runtime.
    "CONFIG_CONTIG_ALLOC",
    "CONFIG_BLK_DEV_INITRD",
    # Requirement 1 (hull task 10): the TPM the UKI's measurements and
    # hull-init's PCR 15 extend go to, and lockdown in confidentiality
    # mode fixed at build time.
    "CONFIG_TCG_TPM",
    "CONFIG_TCG_CRB",
    "CONFIG_TCG_TIS",
    # helm-kvm-guests task 5b: the helm disk's boot entries, set for helm.
    "CONFIG_EFIVAR_FS",
    "CONFIG_SECURITY_LOCKDOWN_LSM",
    "CONFIG_SECURITY_LOCKDOWN_LSM_EARLY",
    "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY",
]
REQUIRED_ARCH = {
    "x86_64": [
        "CONFIG_KVM_INTEL",
        "CONFIG_KVM_AMD",
        "CONFIG_INTEL_IOMMU",
        "CONFIG_INTEL_IOMMU_DEFAULT_ON",
        "CONFIG_AMD_IOMMU",
        "CONFIG_SERIAL_8250_CONSOLE",
        "CONFIG_EFI_STUB",
        # host-model-profiles task 12: NUMA nodes from the SRAT, so 1 GiB
        # pages are reserved per socket.
        "CONFIG_ACPI_NUMA",
    ],
}

# Requirement 2.3: no IP, NIC drivers, USB, sound, GPU drivers, pciehp, or
# block filesystems (the initramfs needs none, so no block layer at all).
# Modules are off so the signed UKI is the whole kernel.
FORBIDDEN_HULL = [
    "CONFIG_INET",
    "CONFIG_NETDEVICES",
    "CONFIG_ETHERNET",
    "CONFIG_WLAN",
    "CONFIG_USB_SUPPORT",
    "CONFIG_USB",
    "CONFIG_SOUND",
    "CONFIG_SND",
    "CONFIG_DRM",
    "CONFIG_FB",
    "CONFIG_HOTPLUG_PCI",
    "CONFIG_HOTPLUG_PCI_PCIE",
    "CONFIG_BLOCK",
    "CONFIG_MODULES",
    "CONFIG_KEXEC",
    "CONFIG_KEXEC_FILE",
]

# The card (bluefield2-control-card Requirements 2.1, 4.1, 6.1, 6.4): its
# root on erofs behind dm-verity with no initramfs, cgroup v2 budgets, the
# ConnectX NIC with its eswitch, AF_XDP, the controller link's IP, the
# watchdog. No modules.
REQUIRED_CARD = [
    "CONFIG_BLOCK",
    "CONFIG_BLK_DEV_DM",
    "CONFIG_DM_INIT",
    "CONFIG_DM_VERITY",
    "CONFIG_EROFS_FS",
    "CONFIG_EROFS_FS_ZIP",
    "CONFIG_VFAT_FS",
    "CONFIG_EXT4_FS",
    "CONFIG_EFIVAR_FS",
    "CONFIG_CGROUPS",
    "CONFIG_CPUSETS",
    "CONFIG_MEMCG",
    "CONFIG_FAIR_GROUP_SCHED",
    "CONFIG_CGROUP_PIDS",
    "CONFIG_INET",
    "CONFIG_PACKET",
    "CONFIG_UNIX",
    "CONFIG_TUN",
    "CONFIG_NET_NS",
    "CONFIG_XDP_SOCKETS",
    "CONFIG_MLX5_CORE",
    "CONFIG_MLX5_CORE_EN",
    "CONFIG_MLX5_ESWITCH",
    "CONFIG_NET_SWITCHDEV",
    "CONFIG_VFIO",
    "CONFIG_WATCHDOG",
    "CONFIG_WATCHDOG_NOWAYOUT",
    "CONFIG_TTY",
]
REQUIRED_CARD_ARCH = {
    "arm64": [
        "CONFIG_EFI_STUB",
        "CONFIG_ARM_SMMU_V3",
        "CONFIG_ARM_SBSA_WATCHDOG",
        "CONFIG_MMC_DW_BLUEFIELD",
        "CONFIG_MMC_BLOCK",
        "CONFIG_SERIAL_AMBA_PL011_CONSOLE",
        "CONFIG_CRYPTO_AES_ARM64_CE",
    ],
    "x86_64": [
        "CONFIG_EFI_STUB",
        "CONFIG_VIRTIO_BLK",
        "CONFIG_VIRTIO_NET",
        "CONFIG_SERIAL_8250_CONSOLE",
        "CONFIG_I6300ESB_WDT",
    ],
}
FORBIDDEN_CARD = [
    "CONFIG_MODULES",
    "CONFIG_KEXEC",
    "CONFIG_KEXEC_FILE",
    "CONFIG_BLK_DEV_INITRD",
    "CONFIG_MAGIC_SYSRQ",
    "CONFIG_SOUND",
    "CONFIG_DRM",
    # The card side of rshim: the host must not reach the card's console.
    "CONFIG_MLXBF_TMFIFO",
]

# The factory installer (task 7): the card kernel with an initramfs, which
# carries the installer and the image it writes.
INSTALLER_CARD = ["CONFIG_BLK_DEV_INITRD", "CONFIG_RD_GZIP"]

# A kvm host's installer (helm-kvm-guests task 10c): the x86_64 card
# installer plus the helm disk's controllers, the ESP it formats and the
# UEFI variables it writes.
REQUIRED_HOST_INSTALLER = [
    "CONFIG_BLK_DEV_NVME",
    "CONFIG_BLK_DEV_SD",
    "CONFIG_SATA_AHCI",
    "CONFIG_VFAT_FS",
    "CONFIG_EFIVAR_FS",
]

# A kvm host's helm guest (helm-kvm-guests task 12): the x86_64 card
# installer's initramfs kernel plus Cloud Hypervisor's PVH entry, the vsock
# its mailbox and sidebands use, the CRB its vTPM appears as, and the
# NVMe helm disk the active guest is given, and ACPI PCI hot-plug, by
# which Cloud Hypervisor adds the helm disk and control port on promotion.
REQUIRED_HELM_GUEST = [
    "CONFIG_PVH",
    "CONFIG_VSOCKETS",
    "CONFIG_VIRTIO_VSOCKETS",
    "CONFIG_TCG_TPM",
    "CONFIG_TCG_CRB",
    "CONFIG_BLK_DEV_NVME",
    "CONFIG_HOTPLUG_PCI",
    "CONFIG_HOTPLUG_PCI_ACPI",
]

# The storage VM (storage-vm-nvme task 6): its own x86_64 fragment, not
# the card's. Cloud Hypervisor's PVH entry and PCI segments, vsock to
# hull, the storage network, vfio-pci in no-IOMMU mode for SPDK's NVMe
# driver and hugetlbfs for SPDK's memory, and no NVMe or other block
# driver, so nothing in the kernel can take a drive from SPDK
# (Requirement 1.2).
REQUIRED_STORAGE_VM = [
    "CONFIG_PVH",
    "CONFIG_X86_X2APIC",
    "CONFIG_ACPI",
    "CONFIG_PCI_MSI",
    "CONFIG_PCI_MMCONFIG",
    "CONFIG_HOTPLUG_PCI",
    "CONFIG_HOTPLUG_PCI_ACPI",
    "CONFIG_SERIAL_8250_CONSOLE",
    "CONFIG_VIRTIO_PCI",
    "CONFIG_VSOCKETS",
    "CONFIG_VIRTIO_VSOCKETS",
    "CONFIG_INET",
    "CONFIG_VIRTIO_NET",
    "CONFIG_VFIO",
    "CONFIG_VFIO_PCI",
    "CONFIG_VFIO_NOIOMMU",
    "CONFIG_HUGETLBFS",
    "CONFIG_PROC_PAGE_MONITOR",
    "CONFIG_BLK_DEV_INITRD",
    "CONFIG_CGROUPS",
    "CONFIG_CPUSETS",
    "CONFIG_MEMCG",
    "CONFIG_UNIX",
    "CONFIG_TTY",
]
FORBIDDEN_STORAGE_VM = [
    "CONFIG_BLK_DEV_NVME",
    "CONFIG_BLK_DEV_SD",
    "CONFIG_VIRTIO_BLK",
    "CONFIG_ATA",
    "CONFIG_NVME_CORE",
    "CONFIG_MODULES",
    "CONFIG_KEXEC",
    "CONFIG_KEXEC_FILE",
    "CONFIG_MAGIC_SYSRQ",
    "CONFIG_BINFMT_SCRIPT",
    "CONFIG_USB_SUPPORT",
    "CONFIG_SOUND",
    "CONFIG_DRM",
]

# The AF_PACKET mailbox (dpu-profiles task 3): what hull-packet adds to
# hull, every one of them required, and what it must still leave out.
HULL_PACKET_ALLOWED = ["CONFIG_INET", "CONFIG_NETDEVICES", "CONFIG_ETHERNET"]
REQUIRED_HULL_PACKET = ["CONFIG_INET", "CONFIG_PACKET", "CONFIG_MLX5_CORE", "CONFIG_MLX5_CORE_EN"]
FORBIDDEN_HULL_PACKET = ["CONFIG_IPV6", "CONFIG_NETFILTER", "CONFIG_BRIDGE", "CONFIG_TUN"]

# oar-net's XdpUplink on a kvm host (helm-kvm-guests task 8): hull-packet
# plus the XDP socket and the syscall that loads its redirect program.
REQUIRED_HULL_XDP = REQUIRED_HULL_PACKET + ["CONFIG_BPF_SYSCALL", "CONFIG_XDP_SOCKETS"]

VARIANTS = ("hull", "hull-packet", "hull-xdp", "l1-debug", "card", "card-installer", "host-installer",
            "helm-guest", "storage-vm")


def parse(lines):
    """Map CONFIG_ name to value; "n" for `# ... is not set` lines."""
    values = {}
    for raw in lines:
        line = raw.strip()
        m = _SET.match(line)
        if m:
            values[m.group(1)] = m.group(2)
            continue
        m = _UNSET.match(line)
        if m:
            values[m.group(1)] = "n"
    return values


def is_enabled(config, name):
    return config.get(name, "n") in ("y", "m")


def fragment_problems(config, fragments):
    wanted = {}
    for fragment in fragments:
        wanted.update(fragment)
    return [f"{name}: fragment sets {want}, resolved to {config.get(name, 'n')}"
            for name, want in sorted(wanted.items()) if config.get(name, "n") != want]


def check_storage_vm(config, fragments, arch):
    if arch != "x86_64":
        raise ValueError(f"unknown arch for storage-vm: {arch}")
    problems = fragment_problems(config, fragments)
    for name in REQUIRED_STORAGE_VM:
        if config.get(name) != "y":
            problems.append(f"{name}: required built in (storage-vm), "
                            f"resolved to {config.get(name, 'n')}")
    for name in FORBIDDEN_STORAGE_VM:
        if is_enabled(config, name):
            problems.append(f"{name}: forbidden in the storage VM, resolved to {config[name]}")
    return problems


def check(config, fragments, variant, arch):
    """Return a list of problems; empty means the .config passes."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant: {variant}")
    if variant == "storage-vm":
        return check_storage_vm(config, fragments, arch)
    card = variant in ("card", "card-installer", "host-installer", "helm-guest")
    installer = variant in ("card-installer", "host-installer", "helm-guest")
    arches = REQUIRED_CARD_ARCH if card else REQUIRED_ARCH
    x86_only = variant in ("host-installer", "helm-guest")
    if arch not in arches or (x86_only and arch != "x86_64"):
        raise ValueError(f"unknown arch for {variant}: {arch}")

    wanted = {}
    for fragment in fragments:
        wanted.update(fragment)

    problems = []
    for name, want in sorted(wanted.items()):
        got = config.get(name, "n")
        if got != want:
            problems.append(f"{name}: fragment sets {want}, resolved to {got}")

    required = REQUIRED_CARD + REQUIRED_CARD_ARCH[arch] if card else REQUIRED + REQUIRED_ARCH[arch]
    if installer:
        required = required + INSTALLER_CARD
    if variant == "host-installer":
        required = required + REQUIRED_HOST_INSTALLER
    if variant == "helm-guest":
        required = required + REQUIRED_HELM_GUEST
    if variant == "hull-packet":
        required = required + REQUIRED_HULL_PACKET
    if variant == "hull-xdp":
        required = required + REQUIRED_HULL_XDP
    for name in required:
        if config.get(name) != "y":
            problems.append(f"{name}: required built in ({variant}), "
                            f"resolved to {config.get(name, 'n')}")
    if card:
        for name in FORBIDDEN_CARD:
            if installer and name in INSTALLER_CARD:
                continue
            if is_enabled(config, name):
                problems.append(f"{name}: forbidden on the card, resolved to {config[name]}")

    if variant in ("hull-packet", "hull-xdp"):
        for name in FORBIDDEN_HULL + FORBIDDEN_HULL_PACKET:
            if name in HULL_PACKET_ALLOWED:
                continue
            if is_enabled(config, name):
                problems.append(f"{name}: forbidden in {variant}, resolved to {config[name]}")
    if variant == "hull":
        for name in FORBIDDEN_HULL:
            if is_enabled(config, name):
                problems.append(f"{name}: forbidden in hull (Requirement 2.3), "
                                f"resolved to {config[name]}")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", required=True, help="resolved .config")
    ap.add_argument("--variant", required=True, choices=VARIANTS)
    ap.add_argument("--arch", default="x86_64",
                    choices=sorted(set(REQUIRED_ARCH) | set(REQUIRED_CARD_ARCH)))
    ap.add_argument("fragments", nargs="+", help="fragments, in apply order")
    args = ap.parse_args(argv)

    with open(args.config, encoding="utf-8") as f:
        config = parse(f)
    fragments = []
    for path in args.fragments:
        with open(path, encoding="utf-8") as f:
            fragments.append(parse(f))

    problems = check(config, fragments, args.variant, args.arch)
    for p in problems:
        print(f"check-config: {p}", file=sys.stderr)
    if problems:
        print(f"check-config: {args.variant}: {len(problems)} problem(s)",
              file=sys.stderr)
        return 1
    print(f"check-config: {args.variant}: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
