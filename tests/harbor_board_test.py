#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for harbor/board.py, the fault-injection slot wrapper (task 10).

A stand-in board (an echo server on SOCK_SEQPACKET) runs under the real
wrapper: the relay, a dropped sideband and its refusal window, a reset
held once and for good, the board dying, SIGTERM, and the hot-plug steps
against a stand-in QMP server.
"""

import importlib.util
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
BOARD_PY = REPO / "harbor" / "board.py"

_spec = importlib.util.spec_from_file_location("board", BOARD_PY)
board = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(board)

# Echoes every packet on its sideband; also listens on each --function
# path (a stand-in vfio-user server).
FAKE_BOARD = textwrap.dedent("""
    import socket, sys, os
    args = sys.argv[1:]
    side = args[args.index("--sideband") + 1]
    fns = [args[i + 1] for i, a in enumerate(args) if a == "--function"]
    keep = []
    for f in fns:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(f); s.listen(1); keep.append(s)
    l = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    l.bind(side); l.listen(1)
    while True:
        c, _ = l.accept()
        while True:
            p = c.recv(65536)
            if not p:
                break
            c.send(p)
        c.close()
""")


def wait(pred, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.05)
    return False


class Wrapper:
    def __init__(self, d: pathlib.Path, name="net1", functions=()):
        self.d, self.name = d, name
        argv = [sys.executable, "-I", "-c", FAKE_BOARD, "--sideband", str(d / f"{name}-board.sock")]
        for f in functions:
            argv += ["--function", str(f)]
        self.log = open(d / "wrapper.log", "w+")
        self.proc = subprocess.Popen([sys.executable, "-I", str(BOARD_PY), "--name", name, "--dir", str(d),
                                      "--", *argv], stderr=self.log)
        self.front = d / f"{name}-sideband.sock"

    def text(self) -> str:
        self.log.flush()
        return (self.d / "wrapper.log").read_text()

    def child(self) -> int | None:
        try:
            out = subprocess.run(["pgrep", "-P", str(self.proc.pid)], capture_output=True, text=True).stdout
        except FileNotFoundError:
            return None
        pids = out.split()
        return int(pids[0]) if pids else None

    def dial(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.settimeout(5)
        s.connect(str(self.front))
        return s

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()


class BoardWrapperTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = pathlib.Path(self.tmp.name)
        self.w = None

    def tearDown(self):
        if self.w is not None:
            self.w.stop()
        self.tmp.cleanup()

    def start(self, **kw) -> Wrapper:
        self.w = Wrapper(self.d, **kw)
        return self.w

    def test_relays_packets_whole(self):
        w = self.start()
        self.assertTrue(wait(w.front.exists))
        s = w.dial()
        for packet in (b"x", b"y" * 1500, bytes(range(256))):
            s.send(packet)
            self.assertEqual(s.recv(65536), packet)
        s.close()

    def test_drop_closes_helm_end_and_refuses_for_a_while(self):
        w = self.start()
        self.assertTrue(wait(w.front.exists))
        (self.d / "net1.drop").write_text("1.5\n")
        s = w.dial()
        s.send(b"a")
        self.assertEqual(s.recv(10), b"a")
        w.proc.send_signal(signal.SIGUSR1)
        self.assertEqual(s.recv(10), b"")  # helm sees its end close
        s.close()
        self.assertTrue(wait(lambda: "sideband dropped (refusing for 1.5s)" in w.text()))
        r = w.dial()  # accepted, then closed: refused
        self.assertEqual(r.recv(10), b"")
        r.close()
        time.sleep(1.6)
        s = w.dial()
        s.send(b"b")
        self.assertEqual(s.recv(10), b"b")
        s.close()
        self.assertIn("sideband connection 2", w.text())
        self.assertIsNone(w.proc.poll())

    def test_a_new_dial_replaces_the_old_connection(self):
        w = self.start()
        self.assertTrue(wait(w.front.exists))
        first = w.dial()
        first.send(b"1")
        self.assertEqual(first.recv(10), b"1")
        second = w.dial()
        second.send(b"2")
        self.assertEqual(second.recv(10), b"2")
        self.assertEqual(first.recv(10), b"")
        first.close()
        second.close()

    def test_stall_once_starts_the_board_late(self):
        (self.d / "net1.stall").write_text("once 1.5\n")
        w = self.start()
        time.sleep(0.8)
        self.assertFalse(w.front.exists())
        self.assertTrue(wait(w.front.exists, 10))
        self.assertFalse((self.d / "net1.stall").exists())
        self.assertIn("held in reset for 1.5s (stall once)", w.text())

    def test_stall_always_never_starts_it_and_stops_on_sigterm(self):
        (self.d / "net1.stall").write_text("always\n")
        w = self.start()
        time.sleep(1)
        self.assertFalse(w.front.exists())
        self.assertIsNone(w.child())
        w.proc.terminate()
        self.assertEqual(w.proc.wait(5), 0)

    def test_the_wrapper_exits_when_the_board_dies(self):
        w = self.start()
        self.assertTrue(wait(w.front.exists))
        child = w.child()
        self.assertIsNotNone(child)
        os.kill(child, signal.SIGKILL)
        self.assertEqual(w.proc.wait(10), 128 + signal.SIGKILL)
        self.assertFalse(w.front.exists())

    def test_sigterm_reaches_the_board(self):
        w = self.start()
        self.assertTrue(wait(w.front.exists))
        child = w.child()
        w.proc.terminate()
        self.assertEqual(w.proc.wait(10), 128 + signal.SIGTERM)
        self.assertTrue(wait(lambda: not os.path.exists(f"/proc/{child}"), 5))


class FakeQmp:
    """A QMP server that records device_del/device_add and answers
    device_del with DEVICE_DELETED for every function of the slot."""

    def __init__(self, path: pathlib.Path, slot_ids):
        self.path, self.slot_ids, self.calls = path, list(slot_ids), []
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        self.listener.listen(1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        c, _ = self.listener.accept()
        f = c.makefile("rwb")
        f.write(b'{"QMP": {"version": {}, "capabilities": []}}\n')
        f.flush()
        for line in f:
            msg = json.loads(line)
            self.calls.append(msg)
            f.write(b'{"return": {}}\n')
            if msg["execute"] == "device_del":
                for i in self.slot_ids:
                    f.write(json.dumps({"event": "DEVICE_DELETED", "data": {"device": i}}).encode() + b"\n")
            f.flush()
        f.close()
        c.close()
        self.listener.close()


class ReplugTest(unittest.TestCase):
    def test_a_restart_under_a_running_l1_replugs_function_0_last(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t)
            f0, f1 = d / "net0-f0.sock", d / "net0-f1.sock"
            devices = [
                {"driver": "vfio-user-pci", "id": "net0-f1", "bus": "slot1", "addr": "0.1",
                 "socket": {"type": "unix", "path": str(f1)}},
                {"driver": "vfio-user-pci", "id": "net0-f0", "bus": "slot1", "addr": "0.0",
                 "multifunction": True, "socket": {"type": "unix", "path": str(f0)}},
            ]
            (d / "net0.devices").write_text("".join(json.dumps(x) + "\n" for x in devices))
            qmp = FakeQmp(d / "qmp.sock", ["net0-f0", "net0-f1"])
            w = Wrapper(d, name="net0", functions=(f0, f1))
            try:
                self.assertTrue(wait(lambda: "replugged" in w.text(), 15), w.text())
                calls = [(c["execute"], c.get("arguments", {}).get("id")) for c in qmp.calls]
                self.assertEqual(calls, [("qmp_capabilities", None), ("device_del", "net0-f0"),
                                         ("device_add", "net0-f1"), ("device_add", "net0-f0")])
                self.assertEqual(qmp.calls[-1]["arguments"]["socket"]["path"], str(f0))
                self.assertIn("replugged net0-f1 net0-f0", w.text())
            finally:
                w.stop()

    def test_no_l1_means_no_replug(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t)
            (d / "net1.devices").write_text(json.dumps(
                {"driver": "vfio-user-pci", "id": "net1-f0", "bus": "slot2", "addr": "0.0",
                 "socket": {"type": "unix", "path": str(d / "x.sock")}}) + "\n")
            w = Wrapper(d)
            try:
                self.assertTrue(wait(w.front.exists))
                time.sleep(0.3)
                self.assertNotIn("replug", w.text())
            finally:
                w.stop()

    def test_listening_reads_proc_net_unix(self):
        with tempfile.TemporaryDirectory() as t:
            p = pathlib.Path(t) / "l.sock"
            self.assertFalse(board.listening(p))
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(str(p))
            self.assertFalse(board.listening(p))  # bound, not listening
            s.listen(1)
            self.assertTrue(board.listening(p))
            s.close()


if __name__ == "__main__":
    unittest.main()
