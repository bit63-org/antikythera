#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""ak-image-sign end to end (kythira .kiro/specs/image-release-pipeline/
task 5): ak-image-pack --host writes an image, ak-image-sign
--signed-bytes hands the signer exactly the bytes to sign, an external
Ed25519 signer (openssl pkeyutl, standing in for AWS KMS's
ED25519_SHA_512 RAW signing) signs them, and ak-image-sign writes the
signatures in and verifies. A wrong key leaves no signed record behind,
a re-run with the same signatures is harmless, and a different signed
record already in place is never overwritten.

Usage: image_sign_tool_test.py AK_IMAGE_PACK AK_IMAGE_SIGN [unittest args]
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

PACK = SIGN = None
ED25519_SPKI_PREFIX_LEN = 12  # DER SubjectPublicKeyInfo header before the raw key


def run(*args, ok=True, stdin=None):
    p = subprocess.run(list(map(str, args)), input=stdin, capture_output=True, check=False)
    if ok and p.returncode != 0:
        raise AssertionError(f"{args} failed ({p.returncode}): {p.stderr.decode()}")
    return p


class Key:
    def __init__(self, tmp, name):
        self.pem = tmp / f"{name}.pem"
        run("openssl", "genpkey", "-algorithm", "ed25519", "-out", self.pem)
        der = run("openssl", "pkey", "-in", self.pem, "-pubout", "-outform", "DER").stdout
        self.public_hex = der[ED25519_SPKI_PREFIX_LEN:].hex()
        assert len(self.public_hex) == 64

    def sign(self, message, out):
        msg = out.with_suffix(".msg")
        msg.write_bytes(message)
        run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.pem, "-in", msg, "-out", out)
        assert out.stat().st_size == 64


class ImageSignToolTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="ak-image-sign-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.key = Key(self.tmp, "image")
        self.keys = f"3:{self.key.public_hex}"
        image = self.tmp / "image.raw"
        image.write_bytes(os.urandom(3 * 1024 * 1024 + 77))
        out = self.tmp / "out"
        out.mkdir()
        digest = run(PACK, "--host", "--out", out, "--image-version", "9", "--signing-key-id", "3",
                     "--kind", "hull", "--channel", "1", image).stdout.decode().strip()
        self.dir = out / digest
        self.digest = digest

    def signatures(self, key):
        sd, sr = self.tmp / "d.sig", self.tmp / "r.sig"
        for which, path in (("descriptor", sd), ("release", sr)):
            part = run(SIGN, "--signed-bytes", which, self.dir).stdout
            self.assertEqual(len(part), {"descriptor": 0x40, "release": 0x60}[which])
            key.sign(part, path)
        return sd, sr

    def test_signs_and_verifies(self):
        sd, sr = self.signatures(self.key)
        p = run(SIGN, "--image-keys", self.keys, "--sig-descriptor", sd, "--sig-release", sr,
                self.dir)
        self.assertEqual(p.stdout.decode().strip(), self.digest)
        for name in ("descriptor", "release"):
            self.assertTrue((self.dir / name).is_file())
        # Verify-only, and a re-run with the same signatures, both pass.
        run(SIGN, "--image-keys", self.keys, self.dir)
        run(SIGN, "--image-keys", self.keys, "--sig-descriptor", sd, "--sig-release", sr, self.dir)

    def test_wrong_key_leaves_nothing_signed(self):
        other = Key(self.tmp, "other")
        sd, sr = self.signatures(other)
        p = run(SIGN, "--image-keys", self.keys, "--sig-descriptor", sd, "--sig-release", sr,
                self.dir, ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"does not verify", p.stderr)
        self.assertFalse((self.dir / "descriptor").exists())
        self.assertFalse((self.dir / "release").exists())

    def test_different_signed_record_is_not_overwritten(self):
        sd, sr = self.signatures(self.key)
        run(SIGN, "--image-keys", self.keys, "--sig-descriptor", sd, "--sig-release", sr, self.dir)
        before = (self.dir / "descriptor").read_bytes()
        # A second key in the set, and the image signed again with it:
        # both verify, but the descriptor in place is kept.
        other = Key(self.tmp, "other")
        sd2, sr2 = self.signatures(other)
        both = f"{self.keys};4:{other.public_hex}"
        p = run(SIGN, "--image-keys", both, "--sig-descriptor", sd2, "--sig-release", sr2,
                self.dir, ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertEqual((self.dir / "descriptor").read_bytes(), before)

    def test_tampered_data_fails_the_check(self):
        sd, sr = self.signatures(self.key)
        run(SIGN, "--image-keys", self.keys, "--sig-descriptor", sd, "--sig-release", sr, self.dir)
        data = bytearray((self.dir / "data").read_bytes())
        data[1 << 20] ^= 1
        (self.dir / "data").write_bytes(data)
        p = run(SIGN, "--image-keys", self.keys, self.dir, ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"SHA-256", p.stderr)

    def test_usage_errors(self):
        for args in (
            [],
            ["--signed-bytes", "descriptor"],
            ["--signed-bytes", "descriptor", "--image-keys", self.keys, self.dir],
            ["--image-keys", self.keys, "--sig-descriptor", "x", self.dir],
            [self.dir],
        ):
            self.assertEqual(run(SIGN, *args, ok=False).returncode, 2, args)
        p = run(SIGN, "--image-keys", "3:zz", self.dir, ok=False)
        self.assertEqual(p.returncode, 1)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    PACK, SIGN = sys.argv[1], sys.argv[2]
    unittest.main(argv=[sys.argv[0]] + sys.argv[3:])
