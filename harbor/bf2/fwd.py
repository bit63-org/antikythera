#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Joins stdin and stdout to a TCP port on L0's loopback.

QEMU's user network runs this once per connection the card VM opens to a
guestfwd address (harbor/bf2/vm.sh): 10.0.2.100:443 reaches ak-bmc-sim,
10.0.2.101:7443 a controller. When nothing listens the connection is
closed at once, as a refused connection would be.

Usage: fwd.py PORT
"""

import os
import selectors
import socket
import sys


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    try:
        peer = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
    except OSError:
        return 1
    peer.settimeout(None)
    sel = selectors.DefaultSelector()
    stdin = sys.stdin.fileno()
    stdout = sys.stdout.fileno()
    sel.register(stdin, selectors.EVENT_READ, "in")
    sel.register(peer, selectors.EVENT_READ, "peer")
    open_ends = 2
    while open_ends:
        for key, _ in sel.select():
            if key.data == "in":
                data = os.read(stdin, 65536)
                if not data:
                    sel.unregister(stdin)
                    peer.shutdown(socket.SHUT_WR)
                    open_ends -= 1
                else:
                    peer.sendall(data)
            else:
                try:
                    data = peer.recv(65536)
                except OSError:
                    data = b""
                if not data:
                    sel.unregister(peer)
                    os.close(stdout)
                    open_ends -= 1
                    if stdin in sel.get_map():
                        return 0
                else:
                    view = memoryview(data)
                    while view:
                        view = view[os.write(stdout, view):]
    return 0


if __name__ == "__main__":
    sys.exit(main())
