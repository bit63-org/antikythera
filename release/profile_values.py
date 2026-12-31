#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Reads the values antikythera's images bake in out of a resolved fleet
profile (kythira's releases/fleet_profile.py resolve JSON), for
release/build-images.sh.

Writes into DIR:
  values.sh       shell assignments: fleet, profile_digest, image_keys,
                  controller_keys, signing_key_id, cardless (ON|OFF),
                  host_storage_vm (ON|OFF)
  storage-ca.pem  the storage CA ak-storage-vm trusts (AK_STORAGE_CA_FILE)
  helm-ca.pem     the CA helm checks its controller's certificate with: the
                  test fleet's stand-in is the boot CA (the profile has no
                  controller CA yet; docs/release-images.md)

Refuses a profile that lacks a value, a key list in another form than
hull's (<id>:<64 hex>;...), a signing key that is not among the image
keys, and a certificate that is not one PEM certificate.

Usage: profile_values.py PROFILE_JSON DIR
"""

import json
import re
import shlex
import sys

KEY_LIST = re.compile(r"^[0-9]{1,5}:[0-9a-f]{64}(;[0-9]{1,5}:[0-9a-f]{64})*$")
PEM = re.compile(r"^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?$")


def fail(msg):
    sys.stderr.write(f"profile_values: error: {msg}\n")
    sys.exit(1)


def main(argv):
    if len(argv) != 3:
        fail("usage: profile_values.py PROFILE_JSON DIR")
    try:
        with open(argv[1], encoding="utf-8") as f:
            p = json.load(f)
    except (OSError, ValueError) as e:
        fail(f"{argv[1]}: {e}")
    if not isinstance(p, dict):
        fail(f"{argv[1]}: not a resolved profile")

    def need(key, kind):
        if key not in p:
            fail(f"the profile has no {key}")
        if not isinstance(p[key], kind) or isinstance(p[key], bool) != (kind is bool):
            fail(f"the profile's {key} is not a {kind.__name__}")
        return p[key]

    fleet = need("fleet", str)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", fleet):
        fail(f"bad fleet name {fleet!r}")
    digest = need("digest", str)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        fail("the profile's digest is not a SHA-256")
    keys = {}
    for key in ("image-keys", "controller-keys"):
        value = need(key, str)
        if not KEY_LIST.fullmatch(value):
            fail(f"the profile's {key} is not <id>:<hex>;... (resolve it first)")
        ids = [int(e.split(":")[0]) for e in value.split(";")]
        if any(i == 0 or i > 0xFFFF for i in ids):
            fail(f"the profile's {key} has a key ID out of range")
        keys[key] = (value, ids)
    signing = need("signing-key-id", int)
    if signing not in keys["image-keys"][1]:
        fail(f"signing-key-id {signing} is not among the image keys")
    certs = {}
    for key in ("storage-ca", "boot-ca"):
        value = need(key, str)
        if not PEM.fullmatch(value) or "PRIVATE" in value:
            fail(f"the profile's {key} is not one PEM certificate")
        certs[key] = value if value.endswith("\n") else value + "\n"
    cardless = need("cardless-hosts", bool)
    storage = need("host-storage-vm", bool)

    out = argv[2]
    with open(f"{out}/storage-ca.pem", "w", encoding="ascii") as f:
        f.write(certs["storage-ca"])
    with open(f"{out}/helm-ca.pem", "w", encoding="ascii") as f:
        f.write(certs["boot-ca"])
    values = {
        "fleet": fleet,
        "profile_digest": digest,
        "image_keys": keys["image-keys"][0],
        "controller_keys": keys["controller-keys"][0],
        "signing_key_id": str(signing),
        "cardless": "ON" if cardless else "OFF",
        "host_storage_vm": "ON" if storage else "OFF",
    }
    with open(f"{out}/values.sh", "w", encoding="ascii") as f:
        for k, v in values.items():
            f.write(f"{k}={shlex.quote(v)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
