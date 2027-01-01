#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Samples one host function's link in harbor's bluefield2 mode, both
# ends, every INTERVAL seconds until killed: for each QEMU (the card's
# and the host's), the function's virtio receive and transmit queues as
# x-query-virtio-queue-status reports them (the guest's available index,
# QEMU's last one taken, and the used index), and the card kernel's
# packet counters for the link, through the fault agent. One line per
# sample and side, so a job log shows where a frame waited: a receive
# queue whose available index stops moving is a guest that posts no
# buffers; one that moves while frames wait is QEMU holding them.
#
# A QEMU or an agent that doesn't answer gives "-" for its fields, and
# the sampler goes on.
#
# Usage: harbor/bf2/link_sampler.py --card-qmp SOCK --host-qmp SOCK
#        --device ID --link NAME [--agent-port PORT] [--interval S]
#        --log FILE

import argparse
import json
import socket
import sys
import time

TIMEOUT_S = 5


def qmp(path, commands):
    """Runs (name, arguments) pairs; returns each return value, or None."""
    out = []
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(TIMEOUT_S)
            s.connect(path)
            f = s.makefile("rw")
            json.loads(f.readline())
            for name, args in [("qmp_capabilities", None)] + commands:
                cmd = {"execute": name}
                if args is not None:
                    cmd["arguments"] = args
                f.write(json.dumps(cmd) + "\n")
                f.flush()
                while True:
                    reply = json.loads(f.readline())
                    if "return" in reply or "error" in reply:
                        break
                if name != "qmp_capabilities":
                    out.append(reply.get("return"))
    except (OSError, ValueError):
        return [None] * len(commands)
    return out


def queues(path, device):
    backend = f"/machine/peripheral/{device}/virtio-backend"
    replies = qmp(path, [("x-query-virtio-queue-status", {"path": backend, "queue": q}) for q in (0, 1)])
    fields = []
    for name, r in zip(("rx", "tx"), replies):
        if not isinstance(r, dict):
            fields.append(f"{name} -")
            continue
        fields.append(
            f"{name} avail {r.get('shadow-avail-idx', '-')} taken {r.get('last-avail-idx', '-')} "
            f"used {r.get('used-idx', '-')} signalled {r.get('signalled-used', '-')}"
        )
    return ", ".join(fields)


def agent(port, command):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT_S) as s:
            s.sendall(command.encode() + b"\n")
            return s.makefile().readline().strip()
    except OSError:
        return ""


def counters(port, link):
    if port is None:
        return "-"
    reply = agent(port, "proc net-dev")
    for row in reply.removeprefix("ok ").split(";"):
        name, _, values = row.strip().partition(":")
        if name == link:
            v = values.split()
            if len(v) >= 12:
                return f"rx {v[0]} B {v[1]} pkts {v[3]} drop, tx {v[8]} B {v[9]} pkts {v[11]} drop"
    return "-"


def main(argv):
    p = argparse.ArgumentParser()
    p.add_argument("--card-qmp", required=True)
    p.add_argument("--host-qmp", required=True)
    p.add_argument("--device", required=True)
    p.add_argument("--link", required=True)
    p.add_argument("--agent-port", type=int)
    p.add_argument("--interval", type=float, default=10.0)
    p.add_argument("--log", required=True)
    a = p.parse_args(argv[1:])
    with open(a.log, "a", buffering=1) as log:
        while True:
            stamp = f"{time.time():.3f}"
            log.write(f"{stamp} card {queues(a.card_qmp, a.device)}; {a.link} {counters(a.agent_port, a.link)}\n")
            log.write(f"{stamp} host {queues(a.host_qmp, a.device)}\n")
            time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
