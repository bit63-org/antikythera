#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Compares harbor/kvm.sh latency's two runs (storage-vm-nvme task 12).

Usage: harbor/latency_summary.py RELAY.txt DIRECT.txt

Each file holds one mode's ak-harbor-tenant lines:

    ak-harbor-tenant: latency round R PATTERN n=N errors=E irqs=I
        mean=M p50=A p90=B p99=C p999=D max=X us

(one line each). Prints a Markdown table, per pattern, of each figure's
median over the rounds in both modes and direct's change against relay,
with the I/O count, errors and interrupts per I/O behind it. Exits 1 if a
file has no rounds or a pattern is missing from either.
"""

import re
import statistics
import sys

LINE = re.compile(
    r"latency round (?P<round>\d+) (?P<pattern>[a-z-]+) n=(?P<n>\d+) errors=(?P<errors>\d+) "
    r"irqs=(?P<irqs>\d+) mean=(?P<mean>[\d.]+) p50=(?P<p50>[\d.]+) p90=(?P<p90>[\d.]+) "
    r"p99=(?P<p99>[\d.]+) p999=(?P<p999>[\d.]+) max=(?P<max>[\d.]+) us"
)
FIGURES = ("mean", "p50", "p90", "p99", "p999")


def load(path):
    """{pattern: [round dict, ...]} from one mode's file."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = LINE.search(line)
            if m:
                d = m.groupdict()
                out.setdefault(d["pattern"], []).append(d)
    return out


def median(rounds, key):
    return statistics.median(float(r[key]) for r in rounds)


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    relay, direct = load(argv[1]), load(argv[2])
    if not relay or not direct:
        print("latency_summary: a mode has no rounds", file=sys.stderr)
        return 1
    patterns = [p for p in ("read", "write", "read-unwritten") if p in relay or p in direct]
    patterns += sorted((set(relay) | set(direct)) - set(patterns))
    missing = [p for p in patterns if p not in relay or p not in direct]
    if missing:
        print(f"latency_summary: {', '.join(missing)} missing from a mode", file=sys.stderr)
        return 1
    print("| pattern | figure | relay (phase 1) | direct (phase 2) | change |")
    print("|---|---|---:|---:|---:|")
    for p in patterns:
        for fig in FIGURES:
            a, b = median(relay[p], fig), median(direct[p], fig)
            change = f"{(b - a) / a * 100:+.1f}%" if a > 0 else "n/a"
            print(f"| {p} | {fig} µs | {a:.1f} | {b:.1f} | {change} |")
    print()
    print("| pattern | mode | rounds | I/Os per round | errors | interrupts per I/O |")
    print("|---|---|---:|---:|---:|---:|")
    for p in patterns:
        for name, data in (("relay", relay), ("direct", direct)):
            rounds = data[p]
            ios = sum(int(r["n"]) for r in rounds)
            errors = sum(int(r["errors"]) for r in rounds)
            irqs = sum(int(r["irqs"]) for r in rounds)
            per = irqs / ios if ios else 0.0
            print(f"| {p} | {name} | {len(rounds)} | {rounds[0]['n']} | {errors} | {per:.2f} |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
