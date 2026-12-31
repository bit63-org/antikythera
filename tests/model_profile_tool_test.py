#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""ak-model-profile and ak-image-sign's profile mode end to end
(.kiro/specs/host-model-profiles/ task 4): every model under models/
builds, ak-image-sign --signed-bytes profile hands the signer exactly the
160 header bytes, an external Ed25519 signer (openssl pkeyutl, standing
in for AWS KMS) signs them, and ak-image-sign writes the signature in,
verifies, and prints the SHA-256 frame v4 names. A section its reader
would refuse never builds; a wrong key or a tampered section leaves no
signed profile behind.

A tree model of a kvm host builds only in a build with
CONFIG_AK_CARDLESS_HOSTS; without it the tool refuses it, naming the
option (.kiro/specs/cardless-host-option/ Requirement 2.3). CTest says
which build this is in AK_CARDLESS_HOSTS (0 or 1). A model with storage
VMs builds only with CONFIG_AK_HOST_STORAGE_VM (AK_HOST_STORAGE_VM), and
a kvm model with them needs both.

Usage: model_profile_tool_test.py AK_MODEL_PROFILE AK_IMAGE_SIGN MODELS_DIR [unittest args]
"""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

PROFILE = SIGN = MODELS = None
CARDLESS = os.environ.get("AK_CARDLESS_HOSTS", "1") == "1"
STORAGE_VM = os.environ.get("AK_HOST_STORAGE_VM", "1") == "1"


def lines(model):
    return [l.split() for l in (model / "hull.conf").read_text().splitlines()]


def is_kvm(model):
    return ["profile", "kvm"] in lines(model)


def has_storage_vms(model):
    return any(l[:1] == ["storage-vm"] for l in lines(model))
ED25519_SPKI_PREFIX_LEN = 12  # DER SubjectPublicKeyInfo header before the raw key
HEADER = 0xE0
SIGNED = 0xA0


def run(*args, ok=True):
    p = subprocess.run(list(map(str, args)), capture_output=True, check=False)
    if ok and p.returncode != 0:
        raise AssertionError(f"{args} failed ({p.returncode}): {p.stderr.decode()}")
    return p


class Key:
    def __init__(self, tmp, name):
        self.pem = tmp / f"{name}.pem"
        run("openssl", "genpkey", "-algorithm", "ed25519", "-out", self.pem)
        der = run("openssl", "pkey", "-in", self.pem, "-pubout", "-outform", "DER").stdout
        self.public_hex = der[ED25519_SPKI_PREFIX_LEN:].hex()

    def sign(self, message, out):
        msg = out.with_suffix(".msg")
        msg.write_bytes(message)
        run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.pem, "-in", msg, "-out", out)


class ModelProfileToolTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="ak-model-profile-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.key = Key(self.tmp, "image")
        self.keys = f"2:{self.key.public_hex}"

    def model(self, name, hull, card=None, helm=None):
        d = self.tmp / "models" / name
        d.mkdir(parents=True)
        (d / "hull.conf").write_text(hull)
        if card is not None:
            (d / "card-init.conf").write_text(card)
        if helm is not None:
            (d / "helm.conf").write_text(helm)
        return d

    def build(self, model, ok=True):
        out = self.tmp / "out" / model.name
        return out, run(PROFILE, "--release", "7", "--key-id", "2", model, out, ok=ok)

    def sign(self, out, key):
        part = run(SIGN, "--signed-bytes", "profile", out).stdout
        self.assertEqual(len(part), SIGNED)
        self.assertEqual(part, (out / "profile.unsigned").read_bytes()[:SIGNED])
        sig = self.tmp / f"{out.name}.sig"
        key.sign(part, sig)
        return sig

    def test_every_model_in_the_tree_builds_and_signs(self):
        models = sorted(p for p in pathlib.Path(MODELS).iterdir() if p.is_dir())
        self.assertTrue(models)
        for model in models:
            with self.subTest(model=model.name):
                if is_kvm(model) and not CARDLESS:
                    _, p = self.build(model, ok=False)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn(b"built without AK_CARDLESS_HOSTS", p.stderr)
                    continue
                if has_storage_vms(model) and not STORAGE_VM:
                    _, p = self.build(model, ok=False)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn(b"built without AK_HOST_STORAGE_VM", p.stderr)
                    continue
                out, _ = self.build(model)
                sig = self.sign(out, self.key)
                p = run(SIGN, "--image-keys", self.keys, "--sig-profile", sig, out)
                record = (out / "profile").read_bytes()
                self.assertEqual(p.stdout.decode().strip(), hashlib.sha256(record).hexdigest())
                self.assertEqual(record[0x10:0x10 + len(model.name)], model.name.encode())
                self.assertEqual(record[HEADER:HEADER + 3], (model / "hull.conf").read_bytes()[:3])
                # Verify-only and a re-run both pass.
                run(SIGN, "--image-keys", self.keys, out)
                run(SIGN, "--image-keys", self.keys, "--sig-profile", sig, out)

    def test_sections_are_checked_by_their_readers(self):
        good = "server-id partition\nslot 0 port 0000:00:02.0 type nic_vf id 1af4:1041\n"
        out, _ = self.build(self.model("good", good, card="link 02:00:00:00:00:01 oob\n"))
        self.assertTrue((out / "profile.unsigned").is_file())
        for name, hull, card in (
            ("bad-hull", "server-id partition\nmailbox nonsense\n", None),
            ("bad-card", good, "link nonsense\n"),
            ("tab", "server-id\tpartition\n", None),
            # host-model-profiles task 3: the mailbox comes from hull's table.
            ("mailbox", "server-id partition\nmailbox 1af4:1041\n", None),
        ):
            with self.subTest(name=name):
                out, p = self.build(self.model(name, hull, card=card), ok=False)
                self.assertEqual(p.returncode, 1)
                self.assertFalse((out / "profile.unsigned").exists())
        _, p = self.build(self.model("Upper", good), ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"a-z0-9", p.stderr)
        no_hull = self.tmp / "models" / "empty"
        no_hull.mkdir(parents=True)
        _, p = self.build(no_hull, ok=False)
        self.assertIn(b"missing", p.stderr)

    def test_the_helm_section_is_slot_lines_for_kvm_only(self):
        # host-model-profiles task 6: the helm guests' model lines.
        slot = "slot 1 vsock:1057 8 20 10 30\n"
        bf2 = "server-id mailbox\nslot 1 port 0000:00:18.0 type nic_vf id 1af4:1041\n"
        _, p = self.build(self.model("bf2-helm", bf2, helm=slot), ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"only a profile kvm model", p.stderr)
        if not CARDLESS:
            return
        kvm = ("server-id partition\nprofile kvm\nhelm-guest cpus 1 memory 1024\n"
               "helm-control-port pci 0000:00:03.0\nhelm-disk pci 0000:00:04.0\n")
        out, _ = self.build(self.model("kvm-helm", kvm, helm="# sidebands\n" + slot))
        self.assertTrue((out / "profile.unsigned").is_file())
        for name, helm in (("kvm-server", "server-id 8\n"),
                           ("kvm-controller", "controller 10.0.0.9:7443\n"),
                           ("kvm-bad-slot", "slot 1 vsock:1057 8\n"),
                           ("kvm-twice", slot + slot)):
            with self.subTest(name=name):
                out, p = self.build(self.model(name, kvm, helm=helm), ok=False)
                self.assertEqual(p.returncode, 1)
                self.assertIn(b"helm section line ", p.stderr)
                self.assertFalse((out / "profile.unsigned").exists())

    def test_wrong_key_or_tampering_leaves_nothing_signed(self):
        out, _ = self.build(self.model("m1", "server-id partition\nslot 0 port 0000:00:02.0 type nic_vf id 1af4:1041\n"))
        other = Key(self.tmp, "other")
        p = run(SIGN, "--image-keys", self.keys, "--sig-profile", self.sign(out, other), out,
                ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"does not verify", p.stderr)
        self.assertFalse((out / "profile").exists())
        # Signed properly, then a section byte changed: the header still
        # verifies, the section's digest does not.
        run(SIGN, "--image-keys", self.keys, "--sig-profile", self.sign(out, self.key), out)
        record = bytearray((out / "profile").read_bytes())
        record[HEADER] ^= 0x01
        (out / "profile").write_bytes(record)
        p = run(SIGN, "--image-keys", self.keys, out, ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"digest", p.stderr)

    def test_an_existing_different_profile_is_kept(self):
        model = self.model("m2", "server-id partition\nslot 0 port 0000:00:02.0 type nic_vf id 1af4:1041\n")
        out, _ = self.build(model)
        before = (out / "profile.unsigned").read_bytes()
        (model / "hull.conf").write_text("server-id partition\nslot 0 port 0000:00:02.0 type nic_vf id 1af4:1042\n")
        _, p = self.build(model, ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertEqual((out / "profile.unsigned").read_bytes(), before)

    def test_usage_errors(self):
        model = self.model("m3", "server-id partition\nslot 0 port 0000:00:02.0 type nic_vf id 1af4:1041\n")
        for args in (
            [],
            ["--release", "0", "--key-id", "2", model, self.tmp / "o"],
            ["--release", "1", "--key-id", "70000", model, self.tmp / "o"],
            ["--release", "1", model, self.tmp / "o"],
            ["--release", "1", "--key-id", "2", model],
        ):
            self.assertEqual(run(PROFILE, *args, ok=False).returncode, 2, args)
        out, _ = self.build(model)
        self.assertEqual(
            run(SIGN, "--image-keys", self.keys, "--sig-profile", "x", "--sig-descriptor", "y",
                "--sig-release", "z", out, ok=False).returncode, 2)


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    PROFILE, SIGN, MODELS = sys.argv[1], sys.argv[2], sys.argv[3]
    unittest.main(argv=[sys.argv[0]] + sys.argv[4:])
