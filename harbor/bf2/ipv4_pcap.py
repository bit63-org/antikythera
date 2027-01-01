#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Prints the IPv4 frames in a pcap that QEMU's filter-dump wrote for one
# of harbor's bluefield2 host functions, one line each: time, addresses
# and ports, protocol, TCP flags, payload bytes and, for a payload that
# starts with printable text (an HTTP request or status line), its first
# line. For reading a failed host boot in a job log: the host port's
# pcap shows the firmware's DHCP and HTTP with helm.
#
# Only the last LIMIT lines are printed (default 80), with a count of the
# frames before them. A truncated last record (the file is read while
# QEMU writes it) is ignored.
#
# Usage: harbor/bf2/ipv4_pcap.py PCAP [LIMIT]

import ipaddress
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from icmp_pcap import frames  # noqa: E402

PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}
FLAGS = "FSRPAU"


def describe(stamp, f):
    if len(f) < 14 + 20:
        return None
    ethertype = f[12:14]
    if ethertype == b"\x08\x06":
        return f"{stamp:.3f} arp"
    if ethertype != b"\x08\x00":
        return None
    ip = f[14:]
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack_from(">H", ip, 2)[0]
    proto = ip[9]
    src = ipaddress.IPv4Address(ip[12:16])
    dst = ipaddress.IPv4Address(ip[16:20])
    body = ip[ihl:total]
    name = PROTOCOLS.get(proto, str(proto))
    if proto in (6, 17) and len(body) >= 8:
        sport, dport = struct.unpack_from(">HH", body)
        line = f"{stamp:.3f} {src}:{sport} > {dst}:{dport} {name}"
        payload = body[8:]
        if proto == 6 and len(body) >= 20:
            offset = (body[12] >> 4) * 4
            flags = "".join(c for i, c in enumerate(FLAGS) if body[13] & (1 << i))
            window = struct.unpack_from(">H", body, 14)[0]
            payload = body[offset:]
            line += f" [{flags}] win {window}"
        line += f" len {len(payload)}"
        head = payload[:80].split(b"\r\n", 1)[0]
        if head and all(32 <= b < 127 for b in head):
            line += f" {head.decode()!r}"
        return line
    return f"{stamp:.3f} {src} > {dst} {name} len {len(body)}"


def main(argv):
    if len(argv) not in (2, 3):
        print("usage: ipv4_pcap.py PCAP [LIMIT]", file=sys.stderr)
        return 2
    limit = int(argv[2]) if len(argv) == 3 else 80
    with open(argv[1], "rb") as fh:
        data = fh.read()
    lines = [d for d in (describe(s, f) for s, f in frames(data)) if d]
    if len(lines) > limit:
        print(f"({len(lines) - limit} earlier frames)")
    for line in lines[-limit:]:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
