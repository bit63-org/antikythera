#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for hull's image tools (hull task 10): hull/mkcpio.py and
hull/pcr11.py.

The image itself is checked by hull/boot-smoke.sh, which boots it under
Secure Boot and compares the PCR 11 hull-init reads from the TPM with
pcr11.py's prediction. These tests pin the two tools' formats without a
kernel, a firmware or a TPM.
"""

import hashlib
import importlib.util
import os
import pathlib
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parent.parent
HULL = REPO / "hull"


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HULL / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mkcpio = load("mkcpio", "mkcpio.py")
pcr11 = load("pcr11", "pcr11.py")


def parse_newc(data):
    """(name, mode, rdev major, minor, body) for each entry, trailer last."""
    out = []
    off = 0
    while True:
        assert data[off:off + 6] == b"070701", f"bad magic at {off}"
        f = [int(data[off + 6 + 8 * i:off + 14 + 8 * i], 16) for i in range(13)]
        mode, size, rmaj, rmin, namesize = f[1], f[6], f[9], f[10], f[11]
        name_off = off + 110
        name = data[name_off:name_off + namesize - 1].decode()
        body_off = name_off + namesize
        body_off += (4 - body_off % 4) % 4
        body = data[body_off:body_off + size]
        out.append((name, mode, rmaj, rmin, body))
        off = body_off + size
        off += (4 - off % 4) % 4
        if name == "TRAILER!!!":
            return out


class MkcpioTest(unittest.TestCase):
    def build(self, root, epoch="0"):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out.cpio")
            with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": epoch}):
                rc = mkcpio.main(["--root", root, "--out", out,
                                  "--node", "dev/console:0600:c:5:1"])
            self.assertEqual(rc, 0)
            return pathlib.Path(out).read_bytes()

    def test_entries_and_reproducibility(self):
        with tempfile.TemporaryDirectory() as root:
            r = pathlib.Path(root)
            (r / "usr/bin").mkdir(parents=True)
            (r / "dev").mkdir()
            (r / "usr/bin/hull-agent").write_bytes(b"\x7fELF agent")
            os.chmod(r / "usr/bin/hull-agent", 0o755)
            (r / "init").write_bytes(b"init!")
            os.chmod(r / "init", 0o700)
            os.symlink("usr/bin", r / "bin")
            first = self.build(root)
            os.utime(r / "init", (1, 1))  # mtimes on disk do not matter
            self.assertEqual(self.build(root), first)
            self.assertNotEqual(self.build(root, epoch="5"), first)

        entries = parse_newc(first)
        names = [e[0] for e in entries]
        self.assertEqual(names, ["bin", "dev", "dev/console", "init", "usr", "usr/bin",
                                 "usr/bin/hull-agent", "TRAILER!!!"])
        by_name = {e[0]: e for e in entries}
        self.assertEqual(by_name["dev/console"][1:4], (0o020600, 5, 1))
        self.assertEqual(by_name["init"][1], 0o100700)
        self.assertEqual(by_name["init"][4], b"init!")
        self.assertEqual(by_name["bin"][1], 0o120777)
        self.assertEqual(by_name["bin"][4], b"usr/bin")

    def test_cpio_tool_reads_it(self):
        if subprocess.run(["sh", "-c", "command -v cpio"], capture_output=True).returncode:
            self.skipTest("no cpio")
        with tempfile.TemporaryDirectory() as root:
            (pathlib.Path(root) / "etc").mkdir()
            (pathlib.Path(root) / "etc/hull.conf").write_text("mailbox 1af4:1110\n")
            data = self.build(root)
        listing = subprocess.run(["cpio", "-it", "--quiet"], input=data,
                                 capture_output=True, check=True).stdout.decode().split()
        self.assertEqual(listing, ["dev", "dev/console", "etc", "etc/hull.conf"])

    def test_bad_node(self):
        with self.assertRaises(SystemExit):
            mkcpio.main(["--root", "/nonexistent", "--out", "/dev/null", "--node", "x:1"])


def make_pe(sections):
    """A minimal PE32+ image with the given (name, bytes) sections."""
    pe_off = 0x40
    opt_size = 0xF0
    table = pe_off + 24 + opt_size
    data_off = (table + 40 * len(sections) + 0x1FF) & ~0x1FF
    head = bytearray(data_off)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, pe_off)
    head[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HH", head, pe_off + 4, 0x8664, len(sections))
    struct.pack_into("<H", head, pe_off + 20, opt_size)
    body = bytearray()
    for i, (name, content) in enumerate(sections):
        raw = content + b"\0" * ((-len(content)) % 0x200)  # file alignment
        off = table + 40 * i
        head[off:off + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", head, off + 8, len(content), 0x1000 * (i + 1), len(raw),
                         data_off + len(body))
        body += raw
    return bytes(head + body)


def extend(pcr, data):
    return hashlib.sha256(pcr + hashlib.sha256(data).digest()).digest()


class Pcr11Test(unittest.TestCase):
    def test_stub_order_names_and_virtual_size(self):
        # Out of the stub's order on disk, with a section it does not
        # measure (.text) and one whose signatures it must skip (.pcrsig).
        image = make_pe([(".text", b"code"), (".cmdline", b"console=ttyS0"),
                         (".linux", b"kernel"), (".pcrsig", b"{}"),
                         (".osrel", b"ID=hull\n")])
        want = b"\0" * 32
        for name, content in [(".linux", b"kernel"), (".osrel", b"ID=hull\n"),
                              (".cmdline", b"console=ttyS0")]:
            want = extend(want, name.encode() + b"\0")
            want = extend(want, content)  # VirtualSize bytes, not the padded raw size
        self.assertEqual(pcr11.predict(image), want.hex())

    def test_one_byte_moves_it(self):
        a = make_pe([(".linux", b"kernel"), (".cmdline", b"a")])
        b = make_pe([(".linux", b"kernel"), (".cmdline", b"b")])
        self.assertNotEqual(pcr11.predict(a), pcr11.predict(b))

    def test_refuses_what_is_not_a_uki(self):
        with self.assertRaises(ValueError):
            pcr11.predict(b"not a PE at all")
        with self.assertRaises(ValueError):
            pcr11.predict(make_pe([(".text", b"code")]))


if __name__ == "__main__":
    unittest.main()
