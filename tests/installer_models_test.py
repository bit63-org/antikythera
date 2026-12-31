#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""release/installer_models.py (host-model-profiles task 14): which
models get a kvm installer, and the installer.args each one may carry.

Usage: installer_models_test.py INSTALLER_MODELS_PY MODELS_DIR [-v]
"""

import os
import subprocess
import sys
import tempfile
import unittest

TOOL = ""
MODELS = ""


def run(models_dir, out_dir):
    return subprocess.run([sys.executable, "-I", TOOL, models_dir, out_dir],
                          capture_output=True, text=True, check=False)


class InstallerModels(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.models = os.path.join(self.tmp.name, "models")
        self.out = os.path.join(self.tmp.name, "out")
        os.makedirs(self.models)

    def tearDown(self):
        self.tmp.cleanup()

    def model(self, name, profile, args=None):
        d = os.path.join(self.models, name)
        os.makedirs(d)
        with open(os.path.join(d, "hull.conf"), "w", encoding="ascii") as f:
            f.write(f"# a model\nserver-id partition\nprofile {profile}\n")
        if args is not None:
            with open(os.path.join(d, "installer.args"), "w", encoding="ascii") as f:
                f.write(args)

    def args_of(self, name):
        with open(os.path.join(self.out, name + ".args"), encoding="ascii") as f:
            return f.read().splitlines()

    def refused(self, needle):
        r = run(self.models, self.out)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(needle, r.stderr)

    def test_repository_models(self):
        # The checked-in models: harbor-kvm is the one kvm model.
        r = run(MODELS, self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["harbor-kvm"])
        self.assertEqual(self.args_of("harbor-kvm"), ["--disk", "/dev/vda"])

    def test_one_installer_per_kvm_model(self):
        self.model("b-kvm", "kvm", "--disk /dev/nvme0n1\n")
        self.model("a-kvm", "kvm",
                   "# comment\n\n--disk /dev/sda   # helm disk\n"
                   "--check-device 0000:00:03.0 --check-device 0000:3b:00.1\n")
        self.model("bf2", "bluefield2")
        r = run(self.models, self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["a-kvm", "b-kvm"])
        self.assertEqual(self.args_of("a-kvm"), ["--disk", "/dev/sda", "--check-device", "0000:00:03.0",
                                                 "--check-device", "0000:3b:00.1"])
        self.assertEqual(self.args_of("b-kvm"), ["--disk", "/dev/nvme0n1"])
        self.assertFalse(os.path.exists(os.path.join(self.out, "bf2.args")))

    def test_kvm_model_needs_args(self):
        self.model("k", "kvm")
        self.refused("needs installer.args")

    def test_disk_required(self):
        self.model("k", "kvm", "--check-device 0000:00:03.0\n")
        self.refused("--disk is required")

    def test_disk_once(self):
        self.model("k", "kvm", "--disk /dev/vda --disk /dev/vdb\n")
        self.refused("--disk given twice")

    def test_disk_must_be_dev_path(self):
        for bad in ("vda", "/tmp/x", "/dev/../etc/passwd", "/dev/./vda", "/dev/"):
            with self.subTest(disk=bad):
                self.tearDown()
                self.setUp()
                self.model("k", "kvm", f"--disk {bad}\n")
                self.refused("not a /dev path")

    def test_check_device_must_be_bdf(self):
        for bad in ("00:03.0", "0000:00:03.8", "0000:00:03.0x", "0000:3B:00.0"):
            with self.subTest(bdf=bad):
                self.tearDown()
                self.setUp()
                self.model("k", "kvm", f"--disk /dev/vda --check-device {bad}\n")
                self.refused("not a PCI address")

    def test_check_device_once(self):
        self.model("k", "kvm", "--disk /dev/vda --check-device 0000:00:03.0 --check-device 0000:00:03.0\n")
        self.refused("given twice")

    def test_only_model_options(self):
        for opt in ("--keep-store", "--no-poweroff", "--payload /x", "--no-mount", "/dev/vda"):
            with self.subTest(opt=opt):
                self.tearDown()
                self.setUp()
                self.model("k", "kvm", f"--disk /dev/vda {opt}\n")
                self.refused("only --disk and --check-device")

    def test_missing_value(self):
        self.model("k", "kvm", "--disk\n")
        self.refused("needs a value")

    def test_args_on_non_kvm_model(self):
        self.model("k", "kvm", "--disk /dev/vda\n")
        self.model("bf2", "bluefield2", "--disk /dev/vda\n")
        self.refused("not `profile kvm`")

    def test_no_kvm_model(self):
        self.model("bf2", "bluefield2")
        self.refused("no kvm model")

    def test_bad_model_name(self):
        self.model("Bad_Name", "kvm", "--disk /dev/vda\n")
        self.refused("not a model name")

    def test_non_ascii_args(self):
        d = os.path.join(self.models, "k")
        self.model("k", "kvm")
        with open(os.path.join(d, "installer.args"), "wb") as f:
            f.write("--disk /dev/v\u00e9a\n".encode())
        self.refused("k: ")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.stderr.write(__doc__)
        sys.exit(2)
    TOOL, MODELS = sys.argv[1], sys.argv[2]
    unittest.main(argv=[sys.argv[0]] + sys.argv[3:])
