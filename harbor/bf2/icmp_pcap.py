#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Counts ICMP echoes between two IPv4 addresses in a pcap that QEMU's
# filter-dump wrote for one of harbor's bluefield2 host functions
# (harbor/bluefield2.sh guests). A guest's NIC is one end of the
# card-host link, so its pcap holds what the guest sent and what the
# card's oar-net delivered to it.
#
# Prints "REQUESTS REPLIES": echo requests from SRC to DST, and echo
# replies from DST to SRC. A truncated last record (the file is read
# while QEMU writes it) is ignored; anything else malformed is an error.
#
# Usage: harbor/bf2/icmp_pcap.py PCAP SRC DST

import ipaddress
import struct
import sys


def frames(data):
    if len(data) < 24:
        return
    magic = struct.unpack_from("<I", data)[0]
    if magic == 0xA1B2C3D4:
        endian = "<"
    elif magic == 0xD4C3B2A1:
        endian = ">"
    else:
        raise ValueError("not a pcap file")
    if struct.unpack_from(endian + "I", data, 20)[0] != 1:
        raise ValueError("not an Ethernet capture")
    pos = 24
    while pos + 16 <= len(data):
        incl = struct.unpack_from(endian + "I", data, pos + 8)[0]
        pos += 16
        if pos + incl > len(data):
            return
        yield data[pos:pos + incl]
        pos += incl


def count(data, src, dst):
    requests = replies = 0
    for f in frames(data):
        if len(f) < 14 + 20 + 8 or f[12:14] != b"\x08\x00":
            continue
        ip = f[14:]
        ihl = (ip[0] & 0x0F) * 4
        if ip[0] >> 4 != 4 or ihl < 20 or ip[9] != 1 or len(ip) < ihl + 8:
            continue
        s, d, kind = ip[12:16], ip[16:20], ip[ihl]
        if kind == 8 and (s, d) == (src, dst):
            requests += 1
        elif kind == 0 and (s, d) == (dst, src):
            replies += 1
    return requests, replies


def main(argv):
    if len(argv) != 4:
        print(__doc__ if __doc__ else "usage: icmp_pcap.py PCAP SRC DST", file=sys.stderr)
        return 2
    src = ipaddress.IPv4Address(argv[2]).packed
    dst = ipaddress.IPv4Address(argv[3]).packed
    try:
        with open(argv[1], "rb") as f:
            data = f.read()
    except FileNotFoundError:
        print("0 0")
        return 0
    try:
        requests, replies = count(data, src, dst)
    except ValueError as e:
        print(f"icmp_pcap.py: {argv[1]}: {e}", file=sys.stderr)
        return 1
    print(f"{requests} {replies}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
