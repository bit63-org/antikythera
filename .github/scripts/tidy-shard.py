#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Print shard I of N of the clang-tidy translation units, as anchored
regular expressions for run-clang-tidy (one per line).

  tidy-shard.py BUILD_DIR SOURCE_DIR I N

Only units under SOURCE_DIR/{src,tests,fuzz} in BUILD_DIR's
compile_commands.json are taken, sorted by path and dealt round-robin, so
every unit is in exactly one shard and a shard's set changes only when
units are added or removed.
"""

import json
import os
import re
import sys


def shard(build_dir, source_dir, index, count):
    with open(os.path.join(build_dir, "compile_commands.json"), encoding="utf-8") as f:
        entries = json.load(f)
    roots = tuple(os.path.join(os.path.realpath(source_dir), d) + os.sep
                  for d in ("src", "tests", "fuzz"))
    files = sorted({os.path.realpath(os.path.join(e["directory"], e["file"])) for e in entries})
    files = [f for f in files if f.startswith(roots)]
    return files[index::count]


def main(argv):
    if len(argv) != 5:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    index, count = int(argv[3]), int(argv[4])
    if not 0 <= index < count:
        print("tidy-shard: need 0 <= I < N", file=sys.stderr)
        return 2
    for f in shard(argv[1], argv[2], index, count):
        print("^" + re.escape(f) + "$")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
