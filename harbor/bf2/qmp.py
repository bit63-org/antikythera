#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Runs QMP commands against one QEMU (harbor bluefield2 mode, task 10).

  qmp.py SOCKET COMMAND [JSON_ARGS] [COMMAND [JSON_ARGS]]...

Each COMMAND is a QMP command name; a following argument that starts with
'{' is its arguments. Prints each command's return value as one JSON line
and exits 1 on the first error QEMU reports.
"""

import json
import socket
import sys

TIMEOUT_S = 30


def main(argv):
    if len(argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    commands = []
    for a in argv[2:]:
        if a.startswith("{") and commands:
            commands[-1]["arguments"] = json.loads(a)
        else:
            commands.append({"execute": a})
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(TIMEOUT_S)
        s.connect(argv[1])
        f = s.makefile("rw")
        json.loads(f.readline())  # the greeting
        for cmd in [{"execute": "qmp_capabilities"}] + commands:
            f.write(json.dumps(cmd) + "\n")
            f.flush()
            while True:
                line = f.readline()
                if not line and cmd["execute"] == "quit":
                    return 0  # QEMU may close before it answers
                reply = json.loads(line)
                if "event" not in reply:
                    break
            if "error" in reply:
                print(f"qmp: {cmd['execute']}: {reply['error'].get('desc')}", file=sys.stderr)
                return 1
            if cmd["execute"] != "qmp_capabilities":
                print(json.dumps(reply.get("return")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
