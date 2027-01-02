#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""hull/build-image.sh's rules for one image per release
(.kiro/specs/host-model-profiles/ Requirement 1, task 9).

Only the argument checks, which run before any tool is needed: a release
image refuses everything per model or per test, and a tree configured
with AK_BAKED_HOST_CONFIG=ON; a --hull-conf is refused where hull-init
would ignore it. Argument: the path of hull/build-image.sh."""

import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(sys.argv.pop(1)).resolve()


class BuildImageArgs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.bin = self.dir / "build" / "src"
        self.bin.mkdir(parents=True)
        self.kernel = self.dir / "bzImage"
        self.kernel.write_bytes(b"\0")
        self.conf = self.dir / "hull.conf"
        self.conf.write_text("server-id cmdline\n")

    def tearDown(self):
        self.tmp.cleanup()

    def cache(self, value):
        (self.dir / "build" / "CMakeCache.txt").write_text(
            f"AK_BAKED_HOST_CONFIG:BOOL={value}\n")

    def run_script(self, *args):
        r = subprocess.run(
            [str(SCRIPT), "--bin-dir", str(self.bin), "--kernel", str(self.kernel),
             "--out", str(self.dir / "out"), *args],
            capture_output=True, text=True, check=False)
        self.assertNotEqual(r.returncode, 0)  # nothing here can finish a build
        return r.stderr

    def test_release_refuses_per_model_and_test_inputs(self):
        self.cache("OFF")
        for extra, word in [(["--hull-conf", str(self.conf)], "--hull-conf"),
                            (["--provisioning", str(self.conf)], "--provisioning"),
                            (["--guest-kernel", str(self.kernel)], "--guest-kernel"),
                            (["--unsigned"], "--unsigned"),
                            (["--vmm-stderr"], "--vmm-stderr"),
                            (["--cmdline-extra", "hugepages=1 hull.server_id=7"],
                             "hull.server_id"),
                            (["--cmdline-extra", "hugepages=1"], "hugepages="),
                            (["--cmdline-extra", "isolcpus=2-3"], "isolcpus=")]:
            with self.subTest(word=word):
                err = self.run_script("--release", *extra)
                self.assertIn("--release:", err)
                self.assertIn(word, err)

    def test_release_needs_a_tree_without_baked_config(self):
        self.cache("ON")
        self.assertIn("AK_BAKED_HOST_CONFIG=OFF", self.run_script("--release"))
        (self.dir / "build" / "CMakeCache.txt").unlink()
        self.assertIn("AK_BAKED_HOST_CONFIG=OFF", self.run_script("--release"))

    def test_release_with_nothing_per_model_passes_the_checks(self):
        self.cache("OFF")
        err = self.run_script("--release")
        self.assertNotIn("--release:", err)
        self.assertIn("--guest-firmware", err)  # the next thing it needs

    def test_a_baked_config_only_where_hull_init_reads_it(self):
        self.cache("OFF")
        self.assertIn("ignores a baked hull.conf",
                      self.run_script("--hull-conf", str(self.conf)))
        self.cache("ON")
        err = self.run_script("--hull-conf", str(self.conf))
        self.assertNotIn("hull.conf", err.split("error:")[-1].split("\n")[0])
        self.assertIn("--guest-firmware", err)
        self.assertIn("no such file",
                      self.run_script("--hull-conf", str(self.dir / "missing")))


if __name__ == "__main__":
    unittest.main()
