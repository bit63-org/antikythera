#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for harbor/kernel/check-config.py and the committed fragments.

The fragment tests need no kernel tree: they check that the fragments
themselves ask for every settable Requirement 2.2 option and never enable
a Requirement 2.3 one. Whether Kconfig keeps those settings is checked
against a real tree by harbor/kernel/build.sh (the kernel-config CI job).
"""

import importlib.util
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
KERNEL = REPO / "harbor" / "kernel"

_spec = importlib.util.spec_from_file_location("check_config",
                                               KERNEL / "check-config.py")
cc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cc)

# Selected by other options, with no prompt of their own: a fragment cannot
# set them, so only the resolved-.config check can see them.
# Options no fragment can set: selected or derived by Kconfig from ones
# that are (CONTIG_ALLOC from COMPACTION and CMA, ACPI_NUMA from
# X86_64_ACPI_NUMA); check-config.py checks them in the resolved config.
HIDDEN = {"CONFIG_IRQ_BYPASS_MANAGER", "CONFIG_CONTIG_ALLOC", "CONFIG_ACPI_NUMA"}


def full_config(**overrides):
    """A resolved .config that satisfies every hull rule, plus overrides."""
    config = {name: "y" for name in cc.REQUIRED + cc.REQUIRED_ARCH["x86_64"]}
    for name in cc.FORBIDDEN_HULL:
        config[name] = "n"
    config.update(overrides)
    return config


def load(name):
    with open(KERNEL / name, encoding="utf-8") as f:
        return cc.parse(f)


class ParseTest(unittest.TestCase):
    def test_values_unset_and_noise(self):
        parsed = cc.parse([
            "# comment",
            "",
            "CONFIG_A=y",
            'CONFIG_LSM="landlock"',
            "# CONFIG_B is not set",
            "CONFIG_NR_CPUS=64",
            "NOT_A_CONFIG=y",
        ])
        self.assertEqual(parsed, {
            "CONFIG_A": "y",
            "CONFIG_LSM": '"landlock"',
            "CONFIG_B": "n",
            "CONFIG_NR_CPUS": "64",
        })


def card_config(arch="arm64", **overrides):
    """A resolved .config that satisfies every card rule, plus overrides."""
    config = {name: "y" for name in cc.REQUIRED_CARD + cc.REQUIRED_CARD_ARCH[arch]}
    for name in cc.FORBIDDEN_CARD:
        config[name] = "n"
    config.update(overrides)
    return config


class CheckTest(unittest.TestCase):
    def test_clean_config_passes_hull_variants(self):
        for variant in ("hull", "l1-debug"):
            self.assertEqual(cc.check(full_config(), [], variant, "x86_64"), [])

    def test_clean_card_config_passes_both_arches(self):
        for arch in ("arm64", "x86_64"):
            self.assertEqual(cc.check(card_config(arch), [], "card", arch), [])

    def test_card_forbids_modules_and_the_host_console(self):
        for name in ("CONFIG_MODULES", "CONFIG_MLXBF_TMFIFO", "CONFIG_BLK_DEV_INITRD"):
            problems = cc.check(card_config(**{name: "y"}), [], "card", "arm64")
            self.assertEqual(len(problems), 1, name)
            self.assertIn(f"{name}: forbidden on the card", problems[0])

    def test_card_requires_its_own_list(self):
        problems = cc.check(card_config(CONFIG_DM_VERITY="m"), [], "card", "arm64")
        self.assertEqual(len(problems), 1)
        self.assertIn("CONFIG_DM_VERITY: required built in (card)", problems[0])
        # hull's own requirements do not apply to the card.
        self.assertNotIn("CONFIG_VFIO_PCI", cc.REQUIRED_CARD)

    def test_installer_needs_an_initramfs_and_keeps_the_rest(self):
        # The installer kernel is the card kernel plus an initramfs
        # (task 7): what the card forbids it forbids, except the
        # initramfs, which it requires.
        cfg = card_config(CONFIG_BLK_DEV_INITRD="y", CONFIG_RD_GZIP="y")
        self.assertEqual(cc.check(cfg, [], "card-installer", "arm64"), [])
        problems = cc.check(card_config(), [], "card-installer", "arm64")
        self.assertEqual(len(problems), 2)
        self.assertIn("CONFIG_BLK_DEV_INITRD: required built in (card-installer)",
                      problems[0])
        problems = cc.check(card_config("x86_64", CONFIG_BLK_DEV_INITRD="y", CONFIG_RD_GZIP="y",
                                        CONFIG_MODULES="y"),
                            [], "card-installer", "x86_64")
        self.assertEqual(len(problems), 1)
        self.assertIn("CONFIG_MODULES: forbidden", problems[0])

    def test_host_installer_needs_the_helm_disk_controllers(self):
        # helm-kvm-guests task 10c: the x86_64 card installer plus NVMe,
        # AHCI, the ESP and UEFI variables; never for arm64.
        base = dict(CONFIG_BLK_DEV_INITRD="y", CONFIG_RD_GZIP="y")
        full = dict(base, **{name: "y" for name in cc.REQUIRED_HOST_INSTALLER})
        self.assertEqual(cc.check(card_config("x86_64", **full), [], "host-installer", "x86_64"),
                         [])
        problems = cc.check(card_config("x86_64", **base), [], "host-installer", "x86_64")
        self.assertIn("CONFIG_BLK_DEV_NVME: required built in (host-installer)", problems[0])
        with self.assertRaises(ValueError):
            cc.check(card_config(**full), [], "host-installer", "arm64")

    def test_helm_guest_needs_the_pvh_entry_vsock_and_tpm(self):
        # helm-kvm-guests task 12: the x86_64 card installer plus what a
        # Cloud Hypervisor guest needs; never for arm64.
        base = dict(CONFIG_BLK_DEV_INITRD="y", CONFIG_RD_GZIP="y")
        full = dict(base, **{name: "y" for name in cc.REQUIRED_HELM_GUEST})
        self.assertEqual(cc.check(card_config("x86_64", **full), [], "helm-guest", "x86_64"), [])
        problems = cc.check(card_config("x86_64", **dict(full, CONFIG_VIRTIO_VSOCKETS="n")), [],
                            "helm-guest", "x86_64")
        self.assertEqual(len(problems), 1)
        self.assertIn("CONFIG_VIRTIO_VSOCKETS: required built in (helm-guest)", problems[0])
        problems = cc.check(card_config("x86_64", **dict(full, CONFIG_MODULES="y")), [],
                            "helm-guest", "x86_64")
        self.assertIn("CONFIG_MODULES: forbidden", problems[0])
        with self.assertRaises(ValueError):
            cc.check(card_config(**full), [], "helm-guest", "arm64")

    def test_dropped_fragment_option_is_reported(self):
        problems = cc.check(full_config(), [{"CONFIG_NEW": "y"}], "hull",
                            "x86_64")
        self.assertEqual(len(problems), 1)
        self.assertIn("CONFIG_NEW: fragment sets y, resolved to n", problems[0])

    def test_unset_fragment_option_matches_absent(self):
        self.assertEqual(
            cc.check(full_config(), [{"CONFIG_GONE": "n"}], "hull", "x86_64"),
            [])

    def test_later_fragment_wins(self):
        frags = [{"CONFIG_INET": "n"}, {"CONFIG_INET": "y"}]
        problems = cc.check(full_config(CONFIG_INET="y"), frags, "l1-debug",
                            "x86_64")
        self.assertEqual(problems, [])

    def test_missing_required_is_reported_even_without_fragment(self):
        problems = cc.check(full_config(CONFIG_PCIE_DPC="n"), [], "hull",
                            "x86_64")
        self.assertEqual(len(problems), 1)
        self.assertIn("CONFIG_PCIE_DPC: required", problems[0])

    def test_module_does_not_count_as_built_in(self):
        problems = cc.check(full_config(CONFIG_VFIO_PCI="m"), [], "hull",
                            "x86_64")
        self.assertTrue(any("CONFIG_VFIO_PCI" in p for p in problems))

    def test_forbidden_only_in_hull(self):
        for name in ("CONFIG_INET", "CONFIG_BLOCK", "CONFIG_HOTPLUG_PCI_PCIE"):
            for value in ("y", "m"):
                config = full_config(**{name: value})
                hull = cc.check(config, [], "hull", "x86_64")
                self.assertEqual(len(hull), 1, name)
                self.assertIn(f"{name}: forbidden", hull[0])
                self.assertEqual(cc.check(config, [], "l1-debug", "x86_64"), [])

    def test_hull_packet_adds_only_ipv4_and_the_port(self):
        # dpu-profiles task 3: IPv4 code, AF_PACKET and mlx5, nothing more.
        extra = {name: "y" for name in cc.REQUIRED_HULL_PACKET + cc.HULL_PACKET_ALLOWED}
        self.assertEqual(cc.check(full_config(**extra), [], "hull-packet", "x86_64"), [])
        missing = cc.check(full_config(), [], "hull-packet", "x86_64")
        self.assertTrue(any("CONFIG_MLX5_CORE_EN: required" in p for p in missing))
        for name in ("CONFIG_IPV6", "CONFIG_NETFILTER", "CONFIG_BLOCK", "CONFIG_USB"):
            problems = cc.check(full_config(**extra, **{name: "y"}), [], "hull-packet", "x86_64")
            self.assertEqual(len(problems), 1, name)
            self.assertIn(f"{name}: forbidden in hull-packet", problems[0])

    def test_hull_xdp_adds_only_af_xdp_to_hull_packet(self):
        # helm-kvm-guests task 8: XdpUplink's socket and the BPF syscall.
        extra = {name: "y" for name in cc.REQUIRED_HULL_XDP + cc.HULL_PACKET_ALLOWED}
        self.assertEqual(cc.check(full_config(**extra), [], "hull-xdp", "x86_64"), [])
        packet_only = {name: "y" for name in cc.REQUIRED_HULL_PACKET + cc.HULL_PACKET_ALLOWED}
        missing = cc.check(full_config(**packet_only), [], "hull-xdp", "x86_64")
        self.assertTrue(any("CONFIG_XDP_SOCKETS: required" in p for p in missing))
        for name in ("CONFIG_IPV6", "CONFIG_TUN", "CONFIG_MODULES"):
            problems = cc.check(full_config(**extra, **{name: "y"}), [], "hull-xdp", "x86_64")
            self.assertEqual(len(problems), 1, name)
            self.assertIn(f"{name}: forbidden in hull-xdp", problems[0])

    def test_unknown_variant_or_arch(self):
        with self.assertRaises(ValueError):
            cc.check({}, [], "lax", "x86_64")
        with self.assertRaises(ValueError):
            cc.check({}, [], "hull", "sparc")
        with self.assertRaises(ValueError):
            cc.check({}, [], "hull", "arm64")


class FragmentTest(unittest.TestCase):
    def setUp(self):
        self.hull = {}
        self.hull.update(load("hull.config"))
        self.hull.update(load("x86_64.config"))
        self.l1 = dict(self.hull)
        self.l1.update(load("l1-debug.config"))

    def test_hull_requests_every_required_option(self):
        for name in cc.REQUIRED + cc.REQUIRED_ARCH["x86_64"]:
            if name in HIDDEN:
                continue
            self.assertEqual(self.hull.get(name), "y", name)

    def test_hull_turns_off_every_forbidden_option(self):
        for name in cc.FORBIDDEN_HULL:
            self.assertFalse(cc.is_enabled(self.hull, name), name)

    def test_hull_turns_off_top_level_forbidden_menus(self):
        # allnoconfig leaves some of these on (they default to y without
        # EXPERT), so the fragment must say so explicitly.
        for name in ("CONFIG_INET", "CONFIG_NETDEVICES", "CONFIG_USB_SUPPORT",
                     "CONFIG_SOUND", "CONFIG_DRM", "CONFIG_HOTPLUG_PCI_PCIE",
                     "CONFIG_BLOCK", "CONFIG_MODULES"):
            self.assertEqual(self.hull.get(name), "n", name)
        self.assertEqual(self.hull.get("CONFIG_EXPERT"), "y")

    def test_hull_packet_fragment_adds_the_port_and_no_ipv6(self):
        merged = dict(self.hull)
        merged.update(load("hull-packet.config"))
        for name in cc.REQUIRED_HULL_PACKET:
            self.assertEqual(merged.get(name), "y", name)
        for name in cc.FORBIDDEN_HULL_PACKET:
            self.assertEqual(merged.get(name, "n"), "n", name)
        for name in cc.REQUIRED + cc.REQUIRED_ARCH["x86_64"]:
            self.assertEqual(merged.get(name), self.hull.get(name), name)

    def test_hull_xdp_fragment_adds_af_xdp_and_no_ipv6(self):
        merged = dict(self.hull)
        merged.update(load("hull-packet.config"))
        merged.update(load("hull-xdp.config"))
        for name in cc.REQUIRED_HULL_XDP:
            self.assertEqual(merged.get(name), "y", name)
        for name in cc.FORBIDDEN_HULL_PACKET + ["CONFIG_MODULES"]:
            self.assertEqual(merged.get(name, "n"), "n", name)

    def test_l1_debug_keeps_hull_device_paths(self):
        for name in cc.REQUIRED + cc.REQUIRED_ARCH["x86_64"]:
            self.assertEqual(self.l1.get(name), self.hull.get(name), name)
        self.assertEqual(self.l1.get("CONFIG_INET"), "y")
        self.assertEqual(self.l1.get("CONFIG_HOTPLUG_PCI_PCIE"), "n")


class CardFragmentTest(unittest.TestCase):
    def test_installer_fragment_adds_the_initramfs(self):
        merged = load("card-installer.config")
        for name in cc.INSTALLER_CARD:
            self.assertEqual(merged.get(name), "y", name)

    def test_host_installer_fragment_adds_the_disk_controllers(self):
        merged = self.fragments("x86_64")
        merged.update(load("card-installer.config"))
        merged.update(load("host-installer.config"))
        for name in cc.REQUIRED_HOST_INSTALLER:
            self.assertEqual(merged.get(name), "y", name)

    def test_helm_guest_fragment_adds_the_guest_devices(self):
        merged = self.fragments("x86_64")
        merged.update(load("card-installer.config"))
        merged.update(load("helm-guest.config"))
        for name in cc.REQUIRED_HELM_GUEST + cc.INSTALLER_CARD:
            self.assertEqual(merged.get(name), "y", name)

    def fragments(self, arch):
        merged = {}
        merged.update(load("card.config"))
        merged.update(load(f"card-{arch}.config"))
        return merged

    def test_card_requests_every_required_option(self):
        for arch in ("arm64", "x86_64"):
            merged = self.fragments(arch)
            for name in cc.REQUIRED_CARD + cc.REQUIRED_CARD_ARCH[arch]:
                self.assertEqual(merged.get(name), "y", f"{arch} {name}")

    def test_card_turns_off_every_forbidden_option(self):
        for arch in ("arm64", "x86_64"):
            merged = self.fragments(arch)
            for name in cc.FORBIDDEN_CARD:
                if name == "CONFIG_MLXBF_TMFIFO" and arch == "x86_64":
                    continue  # not an x86_64 symbol
                self.assertEqual(merged.get(name), "n", f"{arch} {name}")


if __name__ == "__main__":
    unittest.main()
