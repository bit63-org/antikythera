#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for harbor/topology.py (.kiro/specs/harbor-virt-on-virt/ tasks 6-7).

The parser and the placement rules against good and bad files, and the
render against what ak-helm, QEMU and hull expect. The rendered helm.conf
and hull.conf are also checked by the real parsers in the placement run
(ak-helm --check on L0, hull-init inside L1); these tests pin the shape.
"""

import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
HARBOR = REPO / "harbor"

_spec = importlib.util.spec_from_file_location("topology", HARBOR / "topology.py")
topology = importlib.util.module_from_spec(_spec)
# dataclasses resolve string annotations through sys.modules.
sys.modules[_spec.name] = topology
_spec.loader.exec_module(topology)

KEY = "1:" + "ab" * 32

COMBINED = """
placement combined
server srv1
board ctl slot 0
function mailbox ctl
function nic ctl
function nic ctl
board blk0 slot 1
function blk blk0
"""

SPLIT = """
placement split
server srv1 cpus 2 mem 2048M ssh-port 2300 server-id 0x2a
board ctl slot 0
function mailbox ctl
board net0 slot 1
function nic net0
function nic net0
board net1 slot 2
function nic net1
"""


def parse(text):
    return topology.parse(text)


class ParseTest(unittest.TestCase):
    def test_shipped_topologies_parse(self):
        for name in ("combined", "split"):
            with self.subTest(name=name):
                t = parse((HARBOR / "topologies" / f"{name}.topo").read_text())
                self.assertEqual(t.placement, name)
                self.assertEqual(len(t.servers), 1)

    def test_defaults_and_options(self):
        s = parse(COMBINED).servers[0]
        self.assertEqual((s.cpus, s.mem, s.ssh_port, s.server_id), (4, "4G", 2230, 1))
        s = parse(SPLIT).servers[0]
        self.assertEqual((s.cpus, s.mem, s.ssh_port, s.server_id), (2, "2048M", 2300, 42))

    def test_comments_and_blank_lines(self):
        t = parse("# header\n\n" + COMBINED.replace("board ctl slot 0", "board ctl slot 0  # control"))
        self.assertEqual(t.servers[0].control_board().name, "ctl")

    def test_three_servers_each_numbered(self):
        text = "placement split\n" + "".join(
            f"server s{i}\nboard ctl slot 0\nfunction mailbox ctl\nboard n slot 1\nfunction nic n\n"
            for i in range(3))
        t = parse(text)
        self.assertEqual([s.server_id for s in t.servers], [1, 2, 3])
        self.assertEqual([s.ssh_port for s in t.servers], [2230, 2231, 2232])

    def assertRefused(self, text, fragment):
        with self.assertRaises(topology.TopologyError) as cm:
            parse(text)
        self.assertIn(fragment, str(cm.exception))

    def test_refusals(self):
        cases = {
            "no placement": ("server s\n", "no placement"),
            "no server": ("placement split\n", "no server"),
            "bad placement": ("placement both\n", "combined or split"),
            "placement twice": ("placement split\nplacement split\n", "twice"),
            "unknown directive": ("placement split\nrack r1\n", "unknown directive"),
            "board first": ("placement split\nboard b slot 0\n", "before any server"),
            "bad server name": ("placement split\nserver Srv\n", "server takes a NAME"),
            "server twice": ("placement split\nserver s\nserver s\n", "defined twice"),
            "four servers": ("placement split\n" + "".join(f"server s{i}\n" for i in range(4)), "at most 3"),
            "unknown option": ("placement split\nserver s rack 1\n", "unknown option"),
            "option without value": ("placement split\nserver s cpus\n", "has no value"),
            "bad mem": ("placement split\nserver s mem 4T\n", "mem"),
            "slot out of range": ("placement split\nserver s\nboard b slot 8\n", "outside 0-7"),
            "slot reused": ("placement split\nserver s\nboard a slot 0\nboard b slot 0\n", "already has a board"),
            "board reused": ("placement split\nserver s\nboard a slot 0\nboard a slot 1\n", "defined twice"),
            "unknown kind": ("placement split\nserver s\nboard a slot 0\nfunction gpu a\n", "KIND one of"),
            "unknown board": ("placement split\nserver s\nfunction nic a\n", "no board"),
        }
        for name, (text, fragment) in cases.items():
            with self.subTest(name=name):
                self.assertRefused(text, fragment)

    def test_nine_functions_refused(self):
        text = "placement combined\nserver s\nboard a slot 0\nfunction mailbox a\n" + "function nic a\n" * 8
        self.assertRefused(text, "already has 8 functions")

    def test_placement_rules(self):
        base = "placement {p}\nserver s\nboard ctl slot 0\nfunction mailbox ctl\n"
        cases = {
            "combined nic off the control board": (
                base.format(p="combined") + "function nic ctl\nboard n slot 1\nfunction nic n\n",
                "nics off the control board"),
            "combined control without nics": (
                base.format(p="combined") + "board n slot 1\nfunction nic n\n", "must carry its nics"),
            "split control with a nic": (
                base.format(p="split") + "function nic ctl\n", "must carry only the mailbox"),
            "no mailbox": ("placement split\nserver s\nboard n slot 1\nfunction nic n\n",
                           "exactly one mailbox"),
            "two mailboxes": (base.format(p="split") + "board c2 slot 1\nfunction mailbox c2\n"
                              "board n slot 2\nfunction nic n\n", "exactly one mailbox"),
            "two mailboxes on a board": (base.format(p="split") + "function mailbox ctl\n"
                                         "board n slot 1\nfunction nic n\n", "more than one mailbox"),
            "no nic": (base.format(p="split") + "board b slot 1\nfunction blk b\n", "no nic"),
            "nic and blk on a board": (base.format(p="split") + "board n slot 1\nfunction nic n\n"
                                       "function blk n\n", "one data-plane role"),
            "empty board": (base.format(p="split") + "board n slot 1\nfunction nic n\nboard e slot 2\n",
                            "has no functions"),
        }
        for name, (text, fragment) in cases.items():
            with self.subTest(name=name):
                self.assertRefused(text, fragment)

    def test_servers_must_differ(self):
        one = "server {n} ssh-port {p} server-id {i}\nboard c slot 0\nfunction mailbox c\nboard n slot 1\nfunction nic n\n"
        self.assertRefused("placement split\n" + one.format(n="a", p=2300, i=1) + one.format(n="b", p=2300, i=2),
                           "share an ssh-port")
        self.assertRefused("placement split\n" + one.format(n="a", p=2300, i=1) + one.format(n="b", p=2301, i=1),
                           "share a server-id")


class DatacenterTest(unittest.TestCase):
    def test_each_server_and_network_role_has_an_address(self):
        text = "placement split\n" + "".join(
            f"server s{i}\nboard ctl slot 0\nfunction mailbox ctl\nboard n0 slot 1\nfunction nic n0\n"
            f"board n1 slot 3\nfunction nic n1\nboard b slot 4\nfunction blk b\n" for i in range(3))
        t = parse(text)
        self.assertEqual(topology.dc_plan(t), [
            f"s{i}=fd61:6b68:6172::{i + 1}:1,fd61:6b68:6172::{i + 1}:11,fd61:6b68:6172::{i + 1}:13"
            for i in range(3)])
        addrs = [a for s in t.servers for a in s.dc_addresses()]
        self.assertEqual(len(set(addrs)), len(addrs))

    def test_shipped_multi_server_topologies(self):
        for name, count, placement in (("two-server", 2, "combined"), ("three-server", 3, "split")):
            with self.subTest(name=name):
                t = parse((HARBOR / "topologies" / f"{name}.topo").read_text())
                self.assertEqual((len(t.servers), t.placement), (count, placement))
                # Requirement 1.3: three servers fit in 16 GiB and 8 cores.
                if count == 3:
                    self.assertLessEqual(sum(s.cpus for s in t.servers), 8)
                    self.assertLessEqual(sum(int(s.mem.rstrip("G")) for s in t.servers), 16)

    def test_every_server_renders_into_its_own_namespace(self):
        t = parse((HARBOR / "topologies" / "two-server.topo").read_text())
        for s in t.servers:
            files = topology.render(t, s.name, pathlib.Path(f"/tmp/r-{s.name}"), pathlib.Path("/b"), KEY,
                                    pathlib.Path("/r"), pathlib.Path("/h/dcnet.sh"))
            slots = [line for line in files["helm.conf"].splitlines() if line.startswith("slot ")]
            self.assertTrue(slots)
            for line in slots:
                self.assertIn(f" /h/dcnet.sh exec {s.name} -- /b/ak-oar-", line)
            self.assertIn(f"server-id {s.server_id}", files["helm.conf"])


class RenderTest(unittest.TestCase):
    def render(self, text, directory="/tmp/harbor-render"):
        return topology.render(parse(text), "srv1", pathlib.Path(directory), pathlib.Path("/opt/ak/bin"),
                               KEY, pathlib.Path("/opt/ak/harbor/l1/run.sh"),
                               pathlib.Path("/opt/ak/harbor/dcnet.sh"), pathlib.Path("/tmp/dc"))

    def devices(self, files):
        args = files["qemu.args"].rstrip("\0").split("\0")
        self.assertEqual(args[::2], ["-device"] * (len(args) // 2))
        return args[1::2]

    def test_combined_layout(self):
        files = self.render(COMBINED)
        devs = self.devices(files)
        self.assertEqual(devs[0], "pcie-root-port,id=slot0,chassis=2,slot=0,bus=pcie.0,addr=0x10.0")
        fns = [json.loads(d) for d in devs[1:4]]
        self.assertEqual([f["addr"] for f in fns], ["0.0", "0.1", "0.2"])
        self.assertEqual(fns[0]["socket"]["path"], "/tmp/harbor-render/mailbox.sock")
        self.assertTrue(fns[0]["multifunction"])
        self.assertNotIn("multifunction", fns[1])
        self.assertEqual(fns[1]["socket"]["path"], "/tmp/harbor-render/ctl-f0.sock")
        self.assertEqual(devs[4], "pcie-root-port,id=slot1,chassis=3,slot=0,bus=pcie.0,addr=0x11.0")
        blk = json.loads(devs[5])
        self.assertNotIn("multifunction", blk)
        self.assertEqual(files["expect"].splitlines(), [
            "0000:00:10.0 0 1de5:a010 mailbox ctl",
            "0000:00:10.0 1 1af4:1041 nic ctl",
            "0000:00:10.0 2 1af4:1041 nic ctl",
            "0000:00:11.0 0 1af4:1042 blk blk0",
        ])

    def test_mailbox_is_function_zero_wherever_it_is_listed(self):
        text = COMBINED.replace("function mailbox ctl\nfunction nic ctl\n", "function nic ctl\nfunction mailbox ctl\n")
        self.assertEqual(self.render(text)["expect"].splitlines()[0], "0000:00:10.0 0 1de5:a010 mailbox ctl")

    def test_combined_helm_conf(self):
        helm = self.render(COMBINED)["helm.conf"].splitlines()
        slots = [line for line in helm if line.startswith("slot ")]
        self.assertEqual(len(slots), 2)
        self.assertTrue(slots[0].startswith("slot 0 /tmp/harbor-render/ctl-sideband.sock 0x08 0x10 8 16 "
                                            "/opt/ak/harbor/dcnet.sh exec --dir /tmp/dc srv1 -- "
                                            "/opt/ak/bin/ak-oar-net --vtep fd61:6b68:6172::1:10 --port 6081 "
                                            "--server-id 1 "))
        self.assertIn(f"--controller-key {KEY}", slots[0])
        self.assertTrue(slots[0].endswith("--function /tmp/harbor-render/ctl-f0.sock "
                                          "--function /tmp/harbor-render/ctl-f1.sock"))
        self.assertIn("/opt/ak/harbor/dcnet.sh exec --dir /tmp/dc srv1 -- "
                      "/opt/ak/bin/ak-oar-blk --volumes /tmp/harbor-render/blk0-volumes", slots[1])
        self.assertIn("mailbox /tmp/harbor-render/mailbox.sock", helm)
        self.assertIn("host /opt/ak/harbor/l1/run.sh --rendered /tmp/harbor-render", helm)
        for required in ("server-id 1", "master-key ephemeral", "power-on-policy skip"):
            self.assertIn(required, helm)

    def test_controller(self):
        helm = self.render(COMBINED)["helm.conf"].splitlines()
        self.assertIn("controller 127.0.0.1:9", helm)
        files = topology.render(parse(COMBINED), "srv1", pathlib.Path("/tmp/r"), pathlib.Path("/b"), KEY,
                                pathlib.Path("/r"), pathlib.Path("/d"), controller="127.0.0.1:7441")
        helm = files["helm.conf"].splitlines()
        self.assertIn("controller 127.0.0.1:7441", helm)
        self.assertIn("controller-name controller", helm)
        with self.assertRaises(topology.TopologyError):
            topology.render(parse(COMBINED), "srv1", pathlib.Path("/tmp/r"), pathlib.Path("/b"), KEY,
                            pathlib.Path("/r"), pathlib.Path("/d"), controller="somewhere")

    def test_split_roles_get_their_own_vteps(self):
        helm = self.render(SPLIT)["helm.conf"].splitlines()
        nets = [line for line in helm if "/ak-oar-net " in line]
        self.assertEqual(len(nets), 2)
        vteps = [line.split("--vtep ")[1].split()[0] for line in nets]
        self.assertEqual(vteps, ["fd61:6b68:6172::1:11", "fd61:6b68:6172::1:12"])
        self.assertEqual({line.split("--port ")[1].split()[0] for line in nets}, {"6081"})
        self.assertIn("--server-id 42", nets[0])

    def test_faults_put_every_board_under_the_slot_wrapper(self):
        plain = topology.render(parse(SPLIT), "srv1", pathlib.Path("/tmp/r"), pathlib.Path("/b"), KEY,
                                pathlib.Path("/r"), pathlib.Path("/d"))
        self.assertFalse([n for n in plain if n.endswith(".devices")])
        files = topology.render(parse(SPLIT), "srv1", pathlib.Path("/tmp/r"), pathlib.Path("/b"), KEY,
                                pathlib.Path("/r"), pathlib.Path("/d"), faults=True)
        slots = [line.split() for line in files["helm.conf"].splitlines() if line.startswith("slot ")]
        self.assertEqual(len(slots), 2)
        for w in slots:
            name = pathlib.Path(w[2]).name.removesuffix("-sideband.sock")
            # helm dials the wrapper's socket; the board listens on its own.
            self.assertEqual(w[2], f"/tmp/r/{name}-sideband.sock")
            board = w.index(str(HARBOR / "board.py"))
            self.assertEqual(w[board + 1:board + 6], ["--name", name, "--dir", "/tmp/r", "--"])
            self.assertEqual(w[w.index("--sideband") + 1], f"/tmp/r/{name}-board.sock")
            # Still inside the server's namespace: dcnet exec comes first.
            self.assertLess(w.index("exec"), board)
        net0 = [json.loads(line) for line in files["net0.devices"].splitlines()]
        self.assertEqual([d["id"] for d in net0], ["net0-f1", "net0-f0"])  # function 0 last
        self.assertTrue(net0[1]["multifunction"])
        self.assertEqual(net0[1]["socket"]["path"], "/tmp/r/net0-f0.sock")
        self.assertEqual([json.loads(line)["id"] for line in files["net1.devices"].splitlines()], ["net1-f0"])

    def test_hull_conf(self):
        hull = self.render(SPLIT)["hull.conf"].splitlines()
        body = [line for line in hull if not line.startswith("#")]
        self.assertEqual(body, [
            "mailbox 1de5:a010",
            "slot 1 port 0000:00:11.0 type nic_vf id 1af4:1041",
            "slot 2 port 0000:00:12.0 type nic_vf id 1af4:1041",
            "server-id file /home/harbor/topology/server-id",
        ])

    def test_placement_summary(self):
        p = dict(line.split("=", 1) for line in self.render(SPLIT)["placement"].splitlines())
        self.assertEqual(p["placement"], "split")
        self.assertEqual((p["cpus"], p["mem"], p["ssh_port"]), ("2", "2048M", "2300"))
        self.assertEqual((p["control_board"], p["nic_roles"], p["functions"]), ("ctl", "2", "4"))
        self.assertEqual(p["address"], "fd61:6b68:6172::1:1")
        self.assertEqual(p["vteps"], "fd61:6b68:6172::1:11,fd61:6b68:6172::1:12")

    def test_refusals(self):
        with self.assertRaises(topology.TopologyError):
            self.render(COMBINED, directory="/tmp/has space")
        with self.assertRaises(topology.TopologyError):
            topology.render(parse(COMBINED), "srv1", pathlib.Path("/tmp/x"), pathlib.Path("/b"), "1:abc",
                            pathlib.Path("/r"), pathlib.Path("/d"))
        with self.assertRaises(topology.TopologyError):
            self.render(COMBINED.replace("server srv1", "server other"))

    def test_cli_render_writes_files(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d) / "t.topo"
            src.write_text(SPLIT)
            out = pathlib.Path(d) / "out"
            rc = topology.main(["render", str(src), "--server", "srv1", "--dir", str(out),
                                "--bin-dir", "/opt/ak/bin", "--controller-key", KEY])
            self.assertEqual(rc, 0)
            for name in ("qemu.args", "helm.conf", "hull.conf", "expect", "server-id", "placement", "topology"):
                self.assertTrue((out / name).is_file(), name)
            self.assertEqual((out / "topology").read_text(), SPLIT)

    def test_cli_dc_plan(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d) / "two.topo"
            src.write_text((HARBOR / "topologies" / "two-server.topo").read_text())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(topology.main(["dc-plan", str(src)]), 0)
            self.assertEqual([line.split("=")[0] for line in out.getvalue().split()], ["srv1", "srv2"])

    def test_cli_check_reports_line(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d) / "bad.topo"
            src.write_text("placement split\nserver s\nboard b slot 9\n")
            self.assertEqual(topology.main(["check", str(src)]), 1)


if __name__ == "__main__":
    unittest.main()
