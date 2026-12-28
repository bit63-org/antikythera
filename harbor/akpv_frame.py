#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Writes a provisioning frame (src/proto/provisioning.hpp) for harbor.

    akpv_frame.py --server-id N --boot-epoch N [--sequence-floor N]
        [--cell-id N] [--layout FILE] --out FILE

With --layout (a host's service-vm lines, as kythira's metal registry
renders them) the frame is version 3, else version 1, or 2 with a cell.
harbor's kvm service VM case (hull-host-agent task 12f) bakes it into the
hull image, where hull-init measures it into PCR 15 and reads it, because
a kvm host has no boot function to carry helm's.
"""

import argparse
import struct
import sys

MAGIC = 0x56504B41  # "AKPV" as little-endian bytes
MAX_LAYOUT = 2048


def frame(server_id, boot_epoch, sequence_floor=0, cell_id=None, layout=b""):
    if server_id == 0 or boot_epoch == 0:
        raise ValueError("server ID and boot epoch must be non-zero")
    head = struct.pack("<IHBBQQQ", MAGIC, 1, 0, 0, server_id, boot_epoch, sequence_floor)
    if layout:
        if len(layout) > MAX_LAYOUT or not layout.endswith(b"\n"):
            raise ValueError("a layout is 1 to 2048 bytes of lines")
        if any(b != 0x0A and not 0x20 <= b < 0x7F for b in layout):
            raise ValueError("a layout is printable ASCII lines")
        head = head[:4] + struct.pack("<H", 3) + head[6:]
        flags = 1 if cell_id is not None else 0
        return head + struct.pack("<IHBB", cell_id or 0, len(layout), flags, 0) + layout
    if cell_id is not None:
        head = head[:4] + struct.pack("<H", 2) + head[6:]
        return head + struct.pack("<II", cell_id, 0)
    return head


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--server-id", type=int, required=True)
    p.add_argument("--boot-epoch", type=int, required=True)
    p.add_argument("--sequence-floor", type=int, default=0)
    p.add_argument("--cell-id", type=int)
    p.add_argument("--layout")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    layout = b""
    if a.layout:
        with open(a.layout, "rb") as f:
            layout = f.read()
    try:
        data = frame(a.server_id, a.boot_epoch, a.sequence_floor, a.cell_id, layout)
    except ValueError as e:
        print(f"akpv_frame: {e}", file=sys.stderr)
        return 2
    with open(a.out, "wb") as f:
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
