#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/kconfig/defaults.py.

A configure without kconfiglib takes its defaults from defaults.py, one
with kconfiglib from genconfig.py. They must agree, or "default" would
mean two feature sets (.kiro/specs/cardless-host-option/ Requirement
1.2). The comparison against kconfiglib is skipped when it is not
installed; the reader's own tests always run.
"""

import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts" / "kconfig"


def fragment(script, kconfig, *extra):
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d) / "out.cmake"
        subprocess.run([sys.executable, str(SCRIPTS / script), str(kconfig),
                        *extra, "--cmake-out", str(out)], check=True,
                       capture_output=True, text=True)
        return [l for l in out.read_text().splitlines()
                if not l.startswith("#")]


def run_defaults(text):
    with tempfile.TemporaryDirectory() as d:
        k = pathlib.Path(d) / "Kconfig"
        k.write_text(text)
        out = pathlib.Path(d) / "out.cmake"
        proc = subprocess.run([sys.executable, str(SCRIPTS / "defaults.py"),
                               str(k), "--cmake-out", str(out)],
                              capture_output=True, text=True)
        return proc, out.read_text() if out.exists() else ""


class DefaultsReader(unittest.TestCase):
    def test_root_kconfig_defaults_off(self):
        lines = fragment("defaults.py", REPO / "Kconfig")
        self.assertIn("set(KCONFIG_AK_CARDLESS_HOSTS OFF)", lines)
        self.assertIn("set(KCONFIG_AK_CARDLESS_HOSTS_ASSIGNED FALSE)", lines)
        self.assertIn("set(KCONFIG_AK_HOST_STORAGE_VM OFF)", lines)

    def test_depends_on_turns_a_default_off(self):
        proc, text = run_defaults(
            'config A\n\tbool "a"\n\tdefault n\n'
            'config B\n\tbool "b"\n\tdefault y\n\tdepends on A\n'
            'config C\n\tbool "c"\n\tdefault y\n\tdepends on !A\n')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("set(KCONFIG_B OFF)", text)
        self.assertIn("set(KCONFIG_C ON)", text)

    def test_unknown_syntax_is_an_error(self):
        proc, _ = run_defaults('config A\n\tbool "a"\n\tselect B\n')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot read: select B", proc.stderr)

    def test_non_bool_is_an_error(self):
        proc, _ = run_defaults('config A\n\tint "a"\n')
        self.assertNotEqual(proc.returncode, 0)


class MatchesKconfiglib(unittest.TestCase):
    def setUp(self):
        try:
            import kconfiglib  # noqa: F401
        except ImportError:
            self.skipTest("kconfiglib not installed")

    def test_same_defaults(self):
        self.assertEqual(fragment("defaults.py", REPO / "Kconfig"),
                         fragment("genconfig.py", REPO / "Kconfig"))

    def test_defconfigs_resolve(self):
        for cfg in sorted((REPO / "configs").glob("*_defconfig")):
            with self.subTest(cfg=cfg.name):
                fragment("genconfig.py", REPO / "Kconfig", str(cfg))


if __name__ == "__main__":
    unittest.main()
