#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""harbor's slot wrapper for fault injection (harbor-virt-on-virt task 10).

    harbor/board.py --name NAME --dir DIR -- BOARD-ARGV...

`topology.py render --faults` starts every board process through this
wrapper. It stands in for the parts of a real slot that a bare process
lacks: the sideband cable, the board's reset timing and the PCIe slot's
hot-plug. helm holds the wrapper's PID; the board runs as its child and
dies with it.

Sideband. The board listens on DIR/NAME-board.sock; once it does, the
wrapper listens on DIR/NAME-sideband.sock, the path helm's `slot` line
names and its link-ready file, and relays each helm connection to the
board packet by packet (SOCK_SEQPACKET both ways). SIGUSR1 drops the
current connection, as a pulled cable: helm sees its end close and the
board sees helm go. If DIR/NAME.drop holds a number of seconds, new
connections are refused (accepted and closed) for that long afterwards.

Reset. If DIR/NAME.stall exists when the wrapper starts, the board is held
in reset: `once SECONDS` waits that long before starting it (and removes
the file), `always` never starts it.

Hot-plug. When the wrapper starts while L1's QEMU already runs (its QMP
socket DIR/qmp.sock answers), helm has power-cycled the slot: the board's
old vfio-user connections are gone, and QEMU cannot reconnect a
vfio-user-pci device. So, as a slot power cycle looks to a real host
(surprise removal, then presence), the wrapper removes the board's
functions (device_del of function 0, which takes the whole slot) and adds
them again from DIR/NAME.devices (one QEMU device JSON per line, function
0 last) once the new board listens on each function's socket.

Every step is logged on stderr (helm's log) as `harbor-board NAME: ...`.
"""

import argparse
import ctypes
import json
import os
import pathlib
import selectors
import signal
import socket
import subprocess
import sys
import threading
import time

PR_SET_PDEATHSIG = 1
ACCEPTCON = 0x10000
MAX_PACKET = 65536
LISTEN_TIMEOUT_S = 120
UNPLUG_TIMEOUT_S = 60


def log(name: str, msg: str) -> None:
    print(f"harbor-board {name}: {msg}", file=sys.stderr, flush=True)


def listening(path: pathlib.Path, proc_net_unix: str = "/proc/net/unix") -> bool:
    """True if a unix socket listens on `path` (in this network namespace).

    Read from /proc/net/unix rather than by connecting: a vfio-user server
    takes one client, and a probe would be that client.
    """
    want = str(path)
    try:
        lines = pathlib.Path(proc_net_unix).read_text().splitlines()[1:]
    except OSError:
        return False
    for line in lines:
        f = line.split()
        if len(f) >= 8 and f[7] == want and int(f[3], 16) & ACCEPTCON:
            return True
    return False


def wait_listening(path: pathlib.Path, alive, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if listening(path):
            return True
        if not alive():
            return False
        time.sleep(0.1)
    return False


class Qmp:
    """Just enough QMP: commands, and the events seen while waiting."""

    def __init__(self, path: pathlib.Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(str(path))
        self.buf = b""
        self.events: list[dict] = []
        self._read()  # greeting
        self.command("qmp_capabilities")

    def _read(self, timeout: float = 10) -> dict:
        self.sock.settimeout(timeout)
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("QMP closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def command(self, execute: str, **arguments) -> dict:
        msg = {"execute": execute}
        if arguments:
            msg["arguments"] = arguments
        self.sock.sendall(json.dumps(msg).encode() + b"\n")
        while True:
            r = self._read()
            if "event" in r:
                self.events.append(r)
                continue
            if "error" in r:
                raise RuntimeError(f"{execute}: {r['error'].get('desc', r['error'])}")
            return r.get("return", {})

    def wait_deleted(self, ids: set[str], timeout_s: float) -> set[str]:
        """Waits for DEVICE_DELETED of each id; returns those never seen."""
        left = set(ids)
        deadline = time.monotonic() + timeout_s
        while left:
            for e in self.events:
                if e.get("event") == "DEVICE_DELETED":
                    left.discard(e.get("data", {}).get("device"))
            self.events.clear()
            remaining = deadline - time.monotonic()
            if not left or remaining <= 0:
                break
            try:
                self.events.append(self._read(timeout=remaining))
            except (TimeoutError, socket.timeout):
                break
        return left

    def close(self) -> None:
        self.sock.close()


def replug(name: str, qmp_path: pathlib.Path, devices_path: pathlib.Path, alive) -> None:
    """The slot's functions go away in L1 and come back on the new board."""
    if not devices_path.exists():
        return
    devices = [json.loads(line) for line in devices_path.read_text().splitlines() if line.strip()]
    if not devices:
        return
    try:
        qmp = Qmp(qmp_path)
    except OSError:
        return  # no L1 yet: the board starts before the host, as at boot
    try:
        ids = {d["id"] for d in devices}
        fn0 = next(d["id"] for d in devices if d["addr"].endswith(".0"))
        qmp.command("device_del", id=fn0)
        missing = qmp.wait_deleted(ids, UNPLUG_TIMEOUT_S)
        if missing:
            log(name, f"replug failed: L1 never released {' '.join(sorted(missing))}")
            return
        for d in devices:
            sock = pathlib.Path(d["socket"]["path"])
            if not wait_listening(sock, alive, LISTEN_TIMEOUT_S):
                log(name, f"replug failed: nothing listens on {sock}")
                return
        # Function 0 last: QEMU presents a multifunction slot when it lands.
        for d in devices:
            qmp.command("device_add", **d)
        log(name, f"replugged {' '.join(d['id'] for d in devices)}")
    except (OSError, RuntimeError, ConnectionError, ValueError) as e:
        log(name, f"replug failed: {e}")
    finally:
        qmp.close()


def stall(name: str, path: pathlib.Path, stop) -> bool:
    """Holds the board in reset as DIR/NAME.stall says. False: stopped."""
    try:
        words = path.read_text().split()
    except OSError:
        return True
    if words[:1] == ["always"]:
        log(name, "held in reset (stall always)")
        while not stop():
            time.sleep(0.2)
        return False
    seconds = float(words[1]) if len(words) > 1 else 45.0
    path.unlink(missing_ok=True)
    log(name, f"held in reset for {seconds:g}s (stall once)")
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if stop():
            return False
        time.sleep(0.2)
    return True


class Relay:
    """helm's sideband connection, relayed to the board's, one at a time."""

    def __init__(self, name: str, front: pathlib.Path, back: pathlib.Path, drop_file: pathlib.Path):
        self.name, self.back, self.drop_file = name, back, drop_file
        self.sel = selectors.DefaultSelector()
        front.unlink(missing_ok=True)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.listener.bind(str(front))
        self.listener.listen(4)
        self.sel.register(self.listener, selectors.EVENT_READ, "accept")
        self.pair: tuple[socket.socket, socket.socket] | None = None
        self.refuse_until = 0.0
        self.connections = 0

    def drop(self) -> None:
        self._close_pair()
        try:
            seconds = float(self.drop_file.read_text().split()[0])
        except (OSError, ValueError, IndexError):
            seconds = 0.0
        self.refuse_until = time.monotonic() + seconds
        log(self.name, f"sideband dropped (refusing for {seconds:g}s)")

    def _close_pair(self) -> None:
        if self.pair is None:
            return
        for s in self.pair:
            self.sel.unregister(s)
            s.close()
        self.pair = None

    def _accept(self) -> None:
        helm, _ = self.listener.accept()
        if time.monotonic() < self.refuse_until:
            helm.close()
            return
        board = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            board.connect(str(self.back))
        except OSError as e:
            log(self.name, f"board refused the sideband: {e}")
            helm.close()
            board.close()
            return
        # The board serves one helm at a time: a new dial replaces the old.
        self._close_pair()
        self.pair = (helm, board)
        self.sel.register(helm, selectors.EVENT_READ, board)
        self.sel.register(board, selectors.EVENT_READ, helm)
        self.connections += 1
        log(self.name, f"sideband connection {self.connections}")

    def step(self, timeout: float) -> None:
        for key, _ in self.sel.select(timeout):
            if key.data == "accept":
                self._accept()
                continue
            src, dst = key.fileobj, key.data
            try:
                packet = src.recv(MAX_PACKET)
                if not packet:
                    raise ConnectionError
                dst.send(packet)
            except OSError:
                self._close_pair()  # one end closed: close the other

    def close(self) -> None:
        self._close_pair()
        self.listener.close()


def pdeathsig() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--name", required=True)
    p.add_argument("--dir", required=True, type=pathlib.Path)
    p.add_argument("board", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    board_argv = a.board[1:] if a.board[:1] == ["--"] else a.board
    if not board_argv:
        p.error("no board argv after --")
    name, d = a.name, a.dir
    front, back = d / f"{name}-sideband.sock", d / f"{name}-board.sock"

    stopping = {"signal": 0}
    dropping = {"now": False}
    child: subprocess.Popen | None = None

    def on_stop(signum, _frame):
        stopping["signal"] = signum
        if child is not None and child.poll() is None:
            child.send_signal(signum)

    def on_drop(_signum, _frame):
        dropping["now"] = True

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)
    signal.signal(signal.SIGUSR1, on_drop)
    front.unlink(missing_ok=True)

    if not stall(name, d / f"{name}.stall", lambda: stopping["signal"] != 0):
        return 0

    child = subprocess.Popen(board_argv, preexec_fn=pdeathsig)  # noqa: PLW1509 (prctl only)
    log(name, f"board started, pid {child.pid}")
    alive = lambda: child.poll() is None  # noqa: E731
    if not wait_listening(back, alive, LISTEN_TIMEOUT_S):
        log(name, "the board never listened on its sideband")
        if alive():
            child.terminate()
        return child.wait()

    relay = Relay(name, front, back, d / f"{name}.drop")
    # Beside the relay: helm dials as soon as the sideband listens, and L1
    # takes seconds to let the old functions go.
    threading.Thread(target=replug, args=(name, d / "qmp.sock", d / f"{name}.devices", alive),
                     daemon=True).start()
    try:
        while alive():
            if dropping["now"]:
                dropping["now"] = False
                relay.drop()
            relay.step(0.2)
    finally:
        relay.close()
        front.unlink(missing_ok=True)
    rc = child.wait()
    log(name, f"board exited ({rc})")
    return 128 - rc if rc < 0 else rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
