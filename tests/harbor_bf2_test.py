#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for harbor/bf2/vm.sh's QEMU command lines (.kiro/specs/
bluefield2-control-card/ task 10).

The VMs themselves run only on a harbor host (harbor/bluefield2.sh smoke);
these pin what both command lines must hold so a change that breaks the
mode shows up on any machine: Secure Boot firmware for the card, its eMMC
ahead of install media, the function pairs on both sides with the host's
end behind the IOMMU, the host port first in boot order, and the spare
root ports and NICs that hot-plug uses.
"""

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
VM = REPO / "harbor" / "bf2" / "vm.sh"


class VmCmdlineTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(prefix="bf2-")
        self.addCleanup(self.dir.cleanup)
        d = pathlib.Path(self.dir.name)
        qemu = d / "qemu"
        qemu.write_text("#!/bin/sh\necho 'QEMU emulator version 10.2.4'\n")
        qemu.chmod(0o755)
        self.run_dir = d
        self.env = {
            "BF2_ARCH": "x86_64", "BF2_CARD_QEMU": str(qemu), "BF2_HOST_QEMU": str(qemu),
            "BF2_CARD_ACCEL": "kvm", "BF2_HOST_ACCEL": "kvm",
            "BF2_CARD_CPUS": "8", "BF2_CARD_MEM": "16G", "BF2_HOST_CPUS": "4",
            "BF2_HOST_MEM": "8G", "BF2_FW_CODE": "/fw/secboot.fd",
            "BF2_HOST_FW_CODE": "/fw/code.fd",
            "BF2_GUEST_NICS": "2", "BF2_ROOT_PORTS": "3", "BF2_WARM_RESET": "keep",
            "BF2_HOST_DISK": "", "BF2_OOB_BRIDGE": "br-dc",
        }

    def cmdline(self, vm, extra_env=None, **overrides):
        env = dict(self.env, **overrides)
        with open(self.run_dir / "bf2.env", "w", encoding="utf-8") as f:
            for k, v in env.items():
                f.write(f"{k}='{v}'\n")
        r = subprocess.run([str(VM), str(self.run_dir), vm, "cmdline"], capture_output=True,
                           text=True, check=True, env=dict(os.environ, **(extra_env or {})))
        return r.stdout.splitlines()

    def value_of(self, args, flag, contains):
        return [args[i + 1] for i, a in enumerate(args[:-1])
                if a == flag and contains in args[i + 1]]

    def test_the_card_boots_under_secure_boot_with_the_mode_size(self):
        args = self.cmdline("card")
        self.assertIn("q35,smm=on,accel=kvm", args)
        self.assertIn("driver=cfi.pflash01,property=secure,value=on", args)
        self.assertIn("if=pflash,format=raw,unit=0,readonly=on,file=/fw/secboot.fd", args)
        self.assertEqual(args[args.index("-smp") + 1], "8")
        self.assertEqual(args[args.index("-m") + 1], "16G")
        self.assertIn("-cpu", args)

    def test_the_emmc_comes_before_install_media(self):
        args = self.cmdline("card", {"BF2_CARD_EXTRA_DISK": "/tmp/install.img"})
        drives = self.value_of(args, "-drive", "id=")
        self.assertEqual([d.split("id=")[1] for d in drives], ["emmc", "install"])
        self.assertIn("virtio-blk-pci,drive=install,bootindex=0", args)
        self.assertNotIn("install", " ".join(self.cmdline("card")))

    def test_every_function_is_a_pair(self):
        card, host = self.cmdline("card"), self.cmdline("host")
        names = ["hostport", "mailbox", "guest0", "guest1"]
        for name in names:
            sock = f"addr.path={self.run_dir}/{name}.sock"
            (c,) = self.value_of(card, "-netdev", f"id={name},")
            (h,) = self.value_of(host, "-netdev", f"id={name},")
            self.assertIn("server=on", c)
            self.assertIn(sock, c)
            self.assertIn("server=off", h)
            self.assertIn("reconnect-ms=1000", h)
            self.assertIn(sock, h)
        devices = self.value_of(host, "-device", "virtio-net-pci")
        self.assertEqual(len(devices), 4)
        for d in devices:
            self.assertIn("iommu_platform=on", d)
            self.assertIn("disable-legacy=on", d)
        # Each host function on a root port of its own.
        buses = [d.split("bus=")[1].split(",")[0] for d in devices]
        self.assertEqual(len(set(buses)), 4)
        self.assertIn("bootindex=1", [d for d in devices if "id=hostport" in d][0])

    def test_old_qemu_reconnects_in_seconds(self):
        old = self.run_dir / "old-qemu"
        old.write_text("#!/bin/sh\necho 'QEMU emulator version 8.2.2'\n")
        old.chmod(0o755)
        host = self.cmdline("host", BF2_HOST_QEMU=str(old))
        (h,) = self.value_of(host, "-netdev", "id=mailbox,")
        self.assertIn("reconnect=1,", h)

    def test_spare_ports_and_nics_for_hot_plug(self):
        card, host = self.cmdline("card"), self.cmdline("host")
        self.assertEqual(len(self.value_of(host, "-device", "pcie-root-port,id=hp")), 3)
        spares = self.value_of(card, "-device", "id=spare")
        self.assertEqual(len(spares), 3)
        self.assertIn("bus=cp0", spares[0])
        # Spare MACs follow the boot functions: index 2 + 2 guests + port.
        self.assertIn("mac=52:54:bf:00:00:04", spares[0])

    def test_the_oob_port_uses_the_bridge_or_user_networking(self):
        self.assertIn("bridge,id=oob,br=br-dc", self.cmdline("card"))
        user = self.value_of(self.cmdline("card", BF2_OOB_BRIDGE=""), "-netdev", "user,id=oob")
        self.assertEqual(len(user), 1)
        # User networking forwards the card's BMC and controller addresses.
        self.assertTrue(user[0].startswith("user,id=oob,"))
        self.assertIn("guestfwd=tcp:10.0.2.100:443-cmd:", user[0])
        self.assertIn("guestfwd=tcp:10.0.2.101:7443-cmd:", user[0])
        # Both slots refused, the card falls back to the OOB port.
        oob = self.value_of(self.cmdline("card"), "-device", "netdev=oob")
        self.assertEqual(oob, ["virtio-net-pci,netdev=oob,mac=52:54:bf:00:ff:00,bootindex=2"])

    def test_an_arm64_card_uses_virt_and_tcg(self):
        args = self.cmdline("card", BF2_ARCH="arm64", BF2_CARD_ACCEL="tcg")
        self.assertIn("virt,gic-version=3,accel=tcg", args)
        self.assertNotIn("driver=cfi.pflash01,property=secure,value=on", args)

    def test_the_host_disk_is_optional(self):
        self.assertFalse(self.value_of(self.cmdline("host"), "-drive", "id=hostdisk"))
        args = self.cmdline("host", BF2_HOST_DISK="/img/l1.qcow2")
        self.assertTrue(self.value_of(args, "-drive", "file=/img/l1.qcow2"))


if __name__ == "__main__":
    unittest.main()
