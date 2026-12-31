#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# The storage network's far end in harbor's bluefield2 storage VM case
# (harbor/bluefield2.sh storage-vm, storage-vm-nvme task 19f): a stand-in
# for the switch port behind the card's uplink. It plugs into the card's
# p1 (QEMU's stream netdev on run/dac.sock, whose frames each follow a
# 4-byte big-endian length), which the host_storage placement's oar-net
# runs as its uplink, and asks for --target on --vlan with an ARP request
# from --source every second. The card's oar-net bridges that VLAN to the
# representor of the storage VM's network function, so an answer means a
# frame crossed card and host both ways: uplink, VLAN, representor, the
# host function hull passed through, and the storage VM's own kernel.
#
# The first answer from each MAC on a connection is logged as "arp reply:
# TARGET is at MAC on vlan VLAN",
# and every frame's VLAN and source once as "seen: vlan V from MAC". The
# card restarts with each host power cycle, which closes the socket, so
# this reconnects until it is stopped. Nothing received is trusted: a
# frame too short for its headers is skipped.
#
# Usage: harbor/bf2/storage_net.py --socket PATH --log FILE --vlan N
#            --target ADDR --source ADDR

import argparse
import ipaddress
import os
import socket
import struct
import sys
import time

SOURCE_MAC = bytes.fromhex("020000003002")  # locally administered
BROADCAST = b"\xff" * 6
ETH_VLAN = 0x8100
ETH_ARP = 0x0806


def arp_request(vlan, source, target):
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, SOURCE_MAC, source,
                      b"\x00" * 6, target)
    return BROADCAST + SOURCE_MAC + struct.pack("!HHH", ETH_VLAN, vlan, ETH_ARP) + arp


def mac_text(b):
    return ":".join(f"{x:02x}" for x in b)


def parse(frame):
    """(vlan or None, source MAC, ethertype, payload), or None if short."""
    if len(frame) < 14:
        return None
    src = frame[6:12]
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    vlan = None
    payload = frame[14:]
    if ethertype == ETH_VLAN:
        if len(frame) < 18:
            return None
        vlan = struct.unpack_from("!H", frame, 14)[0] & 0x0FFF
        ethertype = struct.unpack_from("!H", frame, 16)[0]
        payload = frame[18:]
    return vlan, src, ethertype, payload


def arp_reply_from(payload, target):
    """The sender MAC of an ARP reply from target, else None."""
    if len(payload) < 28:
        return None
    op = struct.unpack_from("!H", payload, 6)[0]
    if op != 2 or payload[14:18] != target:
        return None
    return payload[8:14]


def serve(sock, args, log, seen):
    vlan = args.vlan
    source = ipaddress.IPv4Address(args.source).packed
    target = ipaddress.IPv4Address(args.target).packed
    request = arp_request(vlan, source, target)
    buf = b""
    answered = set()  # logged once a connection
    next_ask = 0.0
    sock.settimeout(0.2)
    while True:
        now = time.monotonic()
        if now >= next_ask:
            sock.sendall(struct.pack("!I", len(request)) + request)
            next_ask = now + 1.0
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            continue
        if not chunk:
            return
        buf += chunk
        while len(buf) >= 4:
            n = struct.unpack_from("!I", buf)[0]
            if len(buf) < 4 + n:
                break
            frame, buf = buf[4:4 + n], buf[4 + n:]
            parsed = parse(frame)
            if parsed is None:
                continue
            fvlan, src, ethertype, payload = parsed
            key = (fvlan, src)
            if key not in seen:
                seen.add(key)
                log(f"seen: vlan {fvlan if fvlan is not None else 'none'} from {mac_text(src)}")
            if fvlan == vlan and ethertype == ETH_ARP:
                mac = arp_reply_from(payload, target)
                if mac is not None and mac not in answered:
                    answered.add(mac)
                    log(f"arp reply: {args.target} is at {mac_text(mac)} on vlan {vlan}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--vlan", type=int, required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--source", required=True)
    args = p.parse_args()
    if not 1 <= args.vlan <= 4094:
        sys.exit("--vlan is 1 to 4094")

    out = open(args.log, "a", buffering=1)

    def log(line):
        out.write(f"{time.strftime('%H:%M:%S')} {line}\n")

    seen = set()
    while True:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(args.socket)
        except OSError:
            s.close()
            time.sleep(0.5)
            continue
        log(f"connected to {os.path.basename(args.socket)}")
        try:
            serve(s, args, log, seen)
        except OSError:
            pass
        finally:
            s.close()
        log("disconnected")


if __name__ == "__main__":
    main()
