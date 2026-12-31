#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Checks that release/assemble.sh, run again over a build's parts, made
the same bytes as the build did (release/build-images.sh's "assemble"
entries). The sign stage depends on it: it assembles those images again
from signed parts, and only a deterministic assembly makes the build's
comparison of them mean anything.

Usage: check_assembly.py BUILD_DIR AGAIN_DIR
Exit 0 when every assembled image matches, 1 otherwise.
"""

import hashlib
import json
import os
import sys


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: check_assembly.py BUILD_DIR AGAIN_DIR\n")
        return 2
    build, again = argv[1], argv[2]
    with open(os.path.join(build, "build-manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    bad = 0
    checked = 0
    for image in manifest["images"]:
        if not image.get("assemble"):
            continue
        # The build writes OUT/assembled/<name>/<file>; the second run
        # AGAIN/<name>/<file>.
        rel = os.path.relpath(image["file"], "assembled")
        path = os.path.join(again, rel)
        try:
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
        except OSError as e:
            print(f"{image['name']}: {e}")
            bad += 1
            continue
        checked += 1
        if digest != image["sha256"]:
            print(f"{image['name']}: {digest}, the build made {image['sha256']}")
            bad += 1
        else:
            print(f"{image['name']}: {digest} (same)")
    if checked == 0 and not bad:
        print("nothing to check: the manifest lists no assembled image")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
