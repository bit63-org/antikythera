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
# With --card-pid and --stall-log, a card QEMU that doesn't answer QMP
# (harbor run 9: its main loop froze for minutes in each host boot) is
# examined from outside, once when the sampler starts (what healthy
# looks like) and then at most every STALL_GAP_S while it stays frozen:
# every thread's state, kernel wait channel, current syscall, kernel
# stack and CPU time used since the last sample; the process's sockets
# with their queues (ss) and its open files; the busiest processes; a
# gdb backtrace of every thread; and the machine's load and pressure. Whatever the runner doesn't allow (the
# kernel stack needs root, gdb needs ptrace) says so and the rest goes
# on; sudo -n is tried first.
#
# Usage: harbor/bf2/link_sampler.py --card-qmp SOCK --host-qmp SOCK
#        --device ID --link NAME [--agent-port PORT] [--interval S]
#        [--card-pid FILE --stall-log FILE] --log FILE

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time

TIMEOUT_S = 5
STALL_GAP_S = 30
STALL_DUMPS = 10
TICK = os.sysconf("SC_CLK_TCK")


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


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read().strip()
    except OSError as e:
        return f"({e.strerror})"


def run(cmd, timeout=60):
    """Runs cmd under sudo -n when that works, else as is; its output."""
    for prefix in (["sudo", "-n"], []):
        if prefix and not shutil.which("sudo"):
            continue
        try:
            r = subprocess.run(prefix + cmd, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            out = f"({cmd[0]}: {e})"
            continue
        out = (r.stdout + r.stderr).strip()
        if r.returncode == 0 or not prefix:
            return out
    return out


def thread_times(pid):
    """{tid: (comm, utime+stime ticks)} for every thread of pid."""
    out = {}
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return out
    for tid in tids:
        stat = read(f"/proc/{pid}/task/{tid}/stat")
        _, _, rest = stat.rpartition(")")
        f = rest.split()
        if len(f) > 13:
            out[tid] = (read(f"/proc/{pid}/task/{tid}/comm"), int(f[11]) + int(f[12]), f[0])
    return out


def stall_dump(log, pid, why, before, last_t):
    now = time.time()
    span = max(now - last_t, 0.001)
    log.write(f"==== {now:.3f} card QEMU pid {pid}: {why}\n")
    log.write(f"loadavg {read('/proc/loadavg')}\n")
    for res in ("cpu", "io", "memory"):
        log.write(f"pressure {res}: {read('/proc/pressure/' + res).replace(chr(10), ' | ')}\n")
    log.write(f"ptrace_scope {read('/proc/sys/kernel/yama/ptrace_scope')}, uid {os.getuid()}\n")
    log.write(f"process status: {read(f'/proc/{pid}/status').replace(chr(10), '; ')}\n")
    times = thread_times(pid)
    for tid, (comm, ticks, state) in sorted(times.items(), key=lambda kv: int(kv[0])):
        used = ticks - before.get(tid, (comm, ticks))[1]
        log.write(
            f"thread {tid} {comm} state {state} cpu {100.0 * used / TICK / span:.0f}% "
            f"wchan {read(f'/proc/{pid}/task/{tid}/wchan')} "
            f"syscall {read(f'/proc/{pid}/task/{tid}/syscall')}\n"
        )
        stack = run(["cat", f"/proc/{pid}/task/{tid}/stack"], timeout=10)
        for line in stack.splitlines()[:16]:
            log.write(f"  k {line}\n")
    # ss prints a socket's memory and TCP info on the lines after its own;
    # keep those with it.
    log.write("sockets (ss -anpmi, this process):\n")
    lines = run(["ss", "-anpmi"], timeout=20).splitlines()
    for i, line in enumerate(lines):
        if f"pid={pid}," in line:
            log.write(f"  {' '.join(line.split())}\n")
            for extra in lines[i + 1 : i + 3]:
                if not extra[:1].isspace():
                    break
                log.write(f"    {extra.strip()}\n")
    log.write("fds:\n")
    try:
        for fd in sorted(os.listdir(f"/proc/{pid}/fd"), key=int):
            try:
                target = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            log.write(f"  fd {fd} -> {target} pos/flags {read(f'/proc/{pid}/fdinfo/{fd}').split(chr(10))[:2]}\n")
    except OSError as e:
        log.write(f"  ({e.strerror})\n")
    log.write("busiest processes (ps):\n")
    for line in run(["ps", "-eo", "pid,ppid,stat,pcpu,rss,wchan:28,args", "--sort=-pcpu"], timeout=20).splitlines()[:40]:
        log.write(f"  {line[:200]}\n")
    if shutil.which("gdb"):
        bt = run(["gdb", "-batch", "-nx", "-p", str(pid), "-ex", "thread apply all bt 30"], timeout=90)
        log.write("gdb:\n")
        for line in bt.splitlines():
            if line.startswith(("#", "Thread")):
                log.write(f"  {line}\n")
    else:
        log.write("gdb: not installed\n")
    log.write(f"==== end ({time.time() - now:.1f} s)\n")
    return times, now


def card_pid(path):
    try:
        return int(read(path))
    except ValueError:
        return None


def main(argv):
    p = argparse.ArgumentParser()
    p.add_argument("--card-qmp", required=True)
    p.add_argument("--host-qmp", required=True)
    p.add_argument("--device", required=True)
    p.add_argument("--link", required=True)
    p.add_argument("--agent-port", type=int)
    p.add_argument("--interval", type=float, default=10.0)
    p.add_argument("--log", required=True)
    p.add_argument("--card-pid")
    p.add_argument("--stall-log")
    a = p.parse_args(argv[1:])
    stall = open(a.stall_log, "a", buffering=1) if a.card_pid and a.stall_log else None
    before, last_t, last_dump, dumps, baseline = {}, time.time(), 0.0, 0, False
    with open(a.log, "a", buffering=1) as log:
        while True:
            stamp = f"{time.time():.3f}"
            card = queues(a.card_qmp, a.device)
            log.write(f"{stamp} card {card}; {a.link} {counters(a.agent_port, a.link)}\n")
            log.write(f"{stamp} host {queues(a.host_qmp, a.device)}\n")
            pid = card_pid(a.card_pid) if stall else None
            if pid is not None:
                frozen = card.startswith("rx -, tx -")
                if not baseline and not frozen:
                    before, last_t = stall_dump(stall, pid, "baseline, answering QMP", before, last_t)
                    baseline = True
                elif frozen and dumps < STALL_DUMPS and time.time() - last_dump >= STALL_GAP_S:
                    before, last_t = stall_dump(stall, pid, "not answering QMP", before, last_t)
                    last_dump, dumps = time.time(), dumps + 1
                elif not frozen:
                    before, last_t = thread_times(pid), time.time()
            time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
