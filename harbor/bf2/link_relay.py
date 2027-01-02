#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# A cable between two QEMU stream netdevs that drops frames instead of
# stalling: harbor's bluefield2 storage VM link (card pf0sv0 to the host's
# storage network function, harbor/bf2/vm.sh).
#
# A QEMU stream netdev whose peer stops reading blocks QEMU's main loop in
# its send (QEMU 8.2: QMP, the user network, every other NIC stop until the
# peer reads again). The host's storage function is drained by nothing
# until hull hands it to the storage VM, so with the two QEMUs joined
# directly, the frames the card's oar-net sends toward it (harbor/bf2/
# storage_net.py's ARP requests, flooded to the storage port) filled the
# socket in a couple of minutes and froze the whole card VM while the
# host's firmware waited for helm's HTTP Boot (harbor runs 2 to 6). A real
# port drops what its peer doesn't take, and so does this: each QEMU
# connects to its own socket (both with reconnect), every frame read from
# one is queued for the other, and a frame that finds the other's queue
# over QUEUE_BYTES, or the other unconnected, is dropped and counted.
#
# Frames are QEMU's stream framing: a 4-byte big-endian length, then the
# Ethernet frame. Logs connects, disconnects and, every 30 s while any
# were dropped, the drop counts.
#
# Usage: harbor/bf2/link_relay.py --a SOCKET --b SOCKET --log FILE

import argparse
import os
import selectors
import socket
import struct
import sys
import time

QUEUE_BYTES = 256 * 1024
MAX_FRAME = 65536 + 4


class Side:
    def __init__(self, name, path):
        self.name = name
        self.path = path
        self.listener = None
        self.conn = None
        self.inbuf = bytearray()
        self.outbuf = bytearray()
        self.dropped = 0
        self.passed = 0


def listen(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.listen(1)
    s.setblocking(False)
    return s


def main(argv):
    p = argparse.ArgumentParser()
    p.add_argument("--a", required=True)
    p.add_argument("--b", required=True)
    p.add_argument("--log", required=True)
    args = p.parse_args(argv[1:])
    log = open(args.log, "a", buffering=1)

    def say(text):
        log.write(f"{time.time():.3f} {text}\n")

    a, b = Side("a", args.a), Side("b", args.b)
    a.peer, b.peer = b, a
    sel = selectors.DefaultSelector()
    for side in (a, b):
        side.listener = listen(side.path)
        sel.register(side.listener, selectors.EVENT_READ, ("listen", side))
    say(f"relaying {a.path} <-> {b.path}")

    def update(side):
        if side.conn is None:
            return
        events = selectors.EVENT_READ | (selectors.EVENT_WRITE if side.outbuf else 0)
        sel.modify(side.conn, events, ("conn", side))

    def drop_conn(side):
        sel.unregister(side.conn)
        side.conn.close()
        side.conn = None
        side.inbuf.clear()
        side.outbuf.clear()
        say(f"{side.name} disconnected")

    def forward(side, frame):
        other = side.peer
        if other.conn is None or len(other.outbuf) + len(frame) > QUEUE_BYTES:
            other.dropped += 1
            return
        other.outbuf += frame
        other.passed += 1
        update(other)

    last_report = time.monotonic()
    reported = (0, 0)
    while True:
        for key, events in sel.select(timeout=1.0):
            kind, side = key.data
            if kind == "listen":
                conn, _ = side.listener.accept()
                conn.setblocking(False)
                if side.conn is not None:
                    drop_conn(side)
                side.conn = conn
                sel.register(conn, selectors.EVENT_READ, ("conn", side))
                say(f"{side.name} connected")
                continue
            if events & selectors.EVENT_READ:
                try:
                    data = side.conn.recv(65536)
                except (BlockingIOError, InterruptedError):
                    data = None
                except OSError:
                    data = b""
                if data == b"":
                    drop_conn(side)
                    continue
                if data:
                    side.inbuf += data
                    while len(side.inbuf) >= 4:
                        n = struct.unpack_from(">I", side.inbuf)[0]
                        if n + 4 > MAX_FRAME:
                            say(f"{side.name}: frame of {n} bytes, resyncing by reconnecting")
                            drop_conn(side)
                            break
                        if len(side.inbuf) < 4 + n:
                            break
                        forward(side, bytes(side.inbuf[: 4 + n]))
                        del side.inbuf[: 4 + n]
            if side.conn is not None and events & selectors.EVENT_WRITE and side.outbuf:
                try:
                    sent = side.conn.send(side.outbuf)
                    del side.outbuf[:sent]
                except (BlockingIOError, InterruptedError):
                    pass
                except OSError:
                    drop_conn(side)
                    continue
                update(side)
        now = time.monotonic()
        if now - last_report >= 30 and (a.dropped, b.dropped) != reported:
            reported = (a.dropped, b.dropped)
            last_report = now
            say(f"dropped toward a {a.dropped}, toward b {b.dropped}; passed toward a {a.passed}, toward b {b.passed}")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
