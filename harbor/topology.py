#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""harbor topology files (.kiro/specs/harbor-virt-on-virt/ Requirement 4.1).

A topology file names harbor's servers, the boards in each server's slots,
the functions each board carries, and the placement: combined (helm and the
network role share one board) or split (a control board for helm, and each
network role on a board of its own). One file drives every layer of a run:
the board processes ak-helm powers, the L1 QEMU's PCIe devices, and the
allow-list hull's init checks inside L1.

Format: one directive per line, words separated by spaces or tabs, '#'
starts a comment. Order matters only in that `board` and `function` lines
belong to the `server` line above them.

    placement combined|split
    server NAME [cpus N] [mem SIZE] [ssh-port P] [server-id N]
    board NAME slot N
    function mailbox|nic|blk BOARD

Placement rules, per server:
  * exactly one `mailbox` function; its board is the control board;
  * combined: every `nic` sits on the control board, beside the mailbox;
  * split: the control board carries only the mailbox, and each `nic`
    board is its own network role (its own process and VTEP);
  * a board carries one data-plane role (nic or blk), plus the mailbox on
    the control board of a combined server; at least one `nic` per server;
  * slots 0-7, at most 8 functions per board (functions 0-7 of the device
    behind the slot's root port), 1-3 servers.

Datacenter addresses (Requirement 4.2, task 7): every server is a network
namespace on harbor's datacenter bridge (harbor/dcnet.sh), with ULA
addresses on DC_PREFIX/64. Server number n (its position in the file, from
1) has DC_PREFIX::n:1, and the network role on slot N of that server is
its own VTEP at DC_PREFIX::n:(0x10 + N), on the Geneve port. Every board
process of a server runs in its namespace; helm and the L1 QEMU stay on
L0's own network (the controller link and L1's SSH are scaffolding).

Commands:
    topology.py check FILE
    topology.py dc-plan FILE
    topology.py render FILE --server NAME --dir DIR --bin-dir DIR
                       --controller-key ID:HEX [--run-sh PATH]
                       [--dcnet PATH] [--dc-dir DIR] [--controller HOST:PORT]

`dc-plan` prints the `harbor/dcnet.sh up` words for the file's servers.
`render` writes, into DIR, the files a run needs (see render()).
"""

from __future__ import annotations

import argparse
import dataclasses
import ipaddress
import pathlib
import re
import sys

# PCI identities of the functions each kind of board process serves
# (src/helm/mailbox_vfu_server.hpp, src/oar/virtio/function.hpp).
IDS = {
    "mailbox": "1de5:a010",
    "nic": "1af4:1041",  # virtio-net, modern
    "blk": "1af4:1042",  # virtio-blk, modern
}
# hull.conf slot types (src/hull/host_setup.hpp).
HULL_TYPE = {"nic": "nic_vf", "blk": "blk_fn"}
# The process that serves each data-plane kind.
ROLE_BINARY = {"nic": "ak-oar-net", "blk": "ak-oar-blk"}

MAX_SERVERS = 3
MAX_SLOT = 7
MAX_FUNCTIONS = 8
# Slot N's root port sits at 00:(ROOT_PORT_BASE + N).0 in L1, so hull.conf
# can name its address before L1 boots.
ROOT_PORT_BASE = 0x10
# MCTP addressing on helm's sideband: helm, then one address per slot.
HELM_ADDR, HELM_EID = 0x08, 8
BOARD_ADDR_BASE, BOARD_EID_BASE = 0x10, 16
GENEVE_PORT = 6081
# harbor's datacenter /64 (a ULA prefix; "akhar" in ASCII after fd).
DC_PREFIX = ipaddress.IPv6Address("fd61:6b68:6172::")

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,15}$")
MEM_RE = re.compile(r"^[1-9][0-9]*[MG]$")


class TopologyError(Exception):
    """A topology file that cannot be used, with its line number if known."""

    def __init__(self, message: str, line: int | None = None):
        super().__init__(f"line {line}: {message}" if line else message)


@dataclasses.dataclass
class Function:
    kind: str
    line: int


@dataclasses.dataclass
class Board:
    name: str
    slot: int
    line: int
    functions: list[Function] = dataclasses.field(default_factory=list)

    def kinds(self) -> set[str]:
        return {f.kind for f in self.functions}

    def role(self) -> str | None:
        """The board's data-plane role (nic or blk), if it has one."""
        roles = self.kinds() - {"mailbox"}
        return next(iter(roles)) if roles else None

    def port_bdf(self) -> str:
        return f"0000:00:{ROOT_PORT_BASE + self.slot:02x}.0"


@dataclasses.dataclass
class Server:
    name: str
    index: int
    line: int
    cpus: int = 4
    mem: str = "4G"
    ssh_port: int = 0
    server_id: int = 0
    boards: list[Board] = dataclasses.field(default_factory=list)

    def board(self, name: str) -> Board | None:
        return next((b for b in self.boards if b.name == name), None)

    def address(self) -> str:
        """The server's own datacenter address."""
        return str(DC_PREFIX + (((self.index + 1) << 16) | 1))

    def vtep(self, board: Board) -> str:
        """The datacenter address of the network role on `board`."""
        return str(DC_PREFIX + (((self.index + 1) << 16) | (BOARD_ADDR_BASE + board.slot)))

    def dc_addresses(self) -> list[str]:
        """The server's address, then each network role's VTEP by slot."""
        return [self.address()] + [self.vtep(b) for b in sorted(self.boards, key=lambda b: b.slot)
                                   if b.role() == "nic"]

    def control_board(self) -> Board:
        return next(b for b in self.boards if "mailbox" in b.kinds())


@dataclasses.dataclass
class Topology:
    placement: str
    servers: list[Server]

    def server(self, name: str) -> Server:
        for s in self.servers:
            if s.name == name:
                return s
        raise TopologyError(f"no server named {name!r}")


def _int(word: str, line: int, what: str, lo: int, hi: int) -> int:
    try:
        value = int(word, 0)
    except ValueError:
        raise TopologyError(f"{what} {word!r} is not a number", line) from None
    if not lo <= value <= hi:
        raise TopologyError(f"{what} {value} is outside {lo}-{hi}", line)
    return value


def _options(words: list[str], line: int, allowed: set[str]) -> dict[str, str]:
    if len(words) % 2:
        raise TopologyError(f"option {words[-1]!r} has no value", line)
    opts: dict[str, str] = {}
    for key, value in zip(words[::2], words[1::2]):
        if key not in allowed:
            raise TopologyError(f"unknown option {key!r}", line)
        if key in opts:
            raise TopologyError(f"option {key!r} given twice", line)
        opts[key] = value
    return opts


def parse(text: str) -> Topology:
    placement: str | None = None
    servers: list[Server] = []
    for n, raw in enumerate(text.splitlines(), 1):
        words = raw.split("#", 1)[0].split()
        if not words:
            continue
        directive, args = words[0], words[1:]
        if directive == "placement":
            if placement is not None:
                raise TopologyError("placement given twice", n)
            if args not in (["combined"], ["split"]):
                raise TopologyError("placement takes combined or split", n)
            placement = args[0]
        elif directive == "server":
            if not args or not NAME_RE.match(args[0]):
                raise TopologyError("server takes a NAME ([a-z][a-z0-9-]*, at most 16)", n)
            if any(s.name == args[0] for s in servers):
                raise TopologyError(f"server {args[0]!r} defined twice", n)
            if len(servers) == MAX_SERVERS:
                raise TopologyError(f"at most {MAX_SERVERS} servers", n)
            s = Server(name=args[0], index=len(servers), line=n)
            opts = _options(args[1:], n, {"cpus", "mem", "ssh-port", "server-id"})
            if "cpus" in opts:
                s.cpus = _int(opts["cpus"], n, "cpus", 1, 64)
            if "mem" in opts:
                if not MEM_RE.match(opts["mem"]):
                    raise TopologyError(f"mem {opts['mem']!r} is not like 4G or 4096M", n)
                s.mem = opts["mem"]
            s.ssh_port = _int(opts.get("ssh-port", str(2230 + s.index)), n, "ssh-port", 1024, 65535)
            s.server_id = _int(opts.get("server-id", str(s.index + 1)), n, "server-id", 1, 2**32 - 1)
            servers.append(s)
        elif directive == "board":
            if not servers:
                raise TopologyError("board before any server", n)
            s = servers[-1]
            if len(args) != 3 or args[1] != "slot" or not NAME_RE.match(args[0]):
                raise TopologyError("board takes NAME slot N", n)
            if s.board(args[0]):
                raise TopologyError(f"board {args[0]!r} defined twice in server {s.name!r}", n)
            slot = _int(args[2], n, "slot", 0, MAX_SLOT)
            if any(b.slot == slot for b in s.boards):
                raise TopologyError(f"slot {slot} already has a board in server {s.name!r}", n)
            s.boards.append(Board(name=args[0], slot=slot, line=n))
        elif directive == "function":
            if not servers:
                raise TopologyError("function before any server", n)
            if len(args) != 2 or args[0] not in IDS:
                raise TopologyError(f"function takes KIND BOARD, KIND one of {', '.join(IDS)}", n)
            board = servers[-1].board(args[1])
            if board is None:
                raise TopologyError(f"no board {args[1]!r} in server {servers[-1].name!r}", n)
            if len(board.functions) == MAX_FUNCTIONS:
                raise TopologyError(f"board {board.name!r} already has {MAX_FUNCTIONS} functions", n)
            board.functions.append(Function(kind=args[0], line=n))
        else:
            raise TopologyError(f"unknown directive {directive!r}", n)

    if placement is None:
        raise TopologyError("no placement line")
    if not servers:
        raise TopologyError("no server line")
    topo = Topology(placement=placement, servers=servers)
    _validate(topo)
    return topo


def _validate(topo: Topology) -> None:
    ports = [s.ssh_port for s in topo.servers]
    if len(set(ports)) != len(ports):
        raise TopologyError("two servers share an ssh-port")
    ids = [s.server_id for s in topo.servers]
    if len(set(ids)) != len(ids):
        raise TopologyError("two servers share a server-id")
    for s in topo.servers:
        where = f"server {s.name!r}"
        for b in s.boards:
            if not b.functions:
                raise TopologyError(f"board {b.name!r} has no functions", b.line)
            data_roles = b.kinds() - {"mailbox"}
            if len(data_roles) > 1:
                raise TopologyError(f"board {b.name!r} carries both {' and '.join(sorted(data_roles))}; "
                                    "a board has one data-plane role", b.line)
            if sum(f.kind == "mailbox" for f in b.functions) > 1:
                raise TopologyError(f"board {b.name!r} has more than one mailbox", b.line)
        mailboxes = [b for b in s.boards if "mailbox" in b.kinds()]
        if len(mailboxes) != 1:
            raise TopologyError(f"{where} needs exactly one mailbox function (has {len(mailboxes)})", s.line)
        control = mailboxes[0]
        nic_boards = [b for b in s.boards if b.role() == "nic"]
        if not nic_boards:
            raise TopologyError(f"{where} has no nic function", s.line)
        if topo.placement == "combined":
            if control.role() != "nic":
                raise TopologyError(f"combined: {where}'s control board {control.name!r} must carry its nics",
                                    control.line)
            stray = [b.name for b in nic_boards if b is not control]
            if stray:
                raise TopologyError(f"combined: {where} has nics off the control board ({', '.join(stray)})",
                                    s.line)
        else:
            if control.role() is not None:
                raise TopologyError(f"split: {where}'s control board {control.name!r} must carry only the mailbox",
                                    control.line)


# ---- render -------------------------------------------------------------


def _check_word(path: str) -> str:
    """helm.conf words cannot contain whitespace; refuse such paths early."""
    if not path or any(c.isspace() for c in path):
        raise TopologyError(f"path {path!r} is empty or contains whitespace")
    return path


def function_socket(directory: pathlib.Path, board: Board, index: int) -> pathlib.Path:
    return directory / f"{board.name}-f{index}.sock"


def dc_plan(topo: Topology) -> list[str]:
    """`harbor/dcnet.sh up` words: SERVER=ADDR,VTEP... per server."""
    return [f"{s.name}={','.join(s.dc_addresses())}" for s in topo.servers]


def render(topo: Topology, server_name: str, directory: pathlib.Path, bin_dir: pathlib.Path,
           controller_key: str, run_sh: pathlib.Path, dcnet: pathlib.Path,
           dc_dir: pathlib.Path | None = None, controller: str | None = None,
           faults: bool = False) -> dict[str, str]:
    """Returns {file name: contents} for one server; write_render() saves them.

    qemu.args  NUL-separated QEMU arguments: a root port per board at
               00:(0x10 + slot).0 and a vfio-user-pci device per function,
               function i of the board at device 0 function i
    helm.conf  ak-helm's configuration (its controller `controller`, an
               ak-test-controller whose certificate names `controller`, or
               a port nothing listens on): one `slot` per data-plane board
               (its role's process, started in the server's namespace by
               `dcnet exec` and driven over helm's sideband), the
               mailbox socket, and run.sh as the host. The TLS files it
               names (ca.pem, cert.pem, key.pem) are the caller's to create
    hull.conf  hull's allow-list for this layout (server ID from a file)
    expect     one line per function: port BDF, function number, PCI ID,
               kind, board; what the in-L1 check looks for
    server-id  the server ID, for hull.conf's `server-id file`
    placement  the placement and the server's resources, as KEY=VALUE

    With `faults` (harbor-virt-on-virt task 10) every board runs under
    harbor/board.py, the slot wrapper: the board's own sideband moves to
    BOARD-board.sock, the wrapper relays helm's BOARD-sideband.sock to it,
    and BOARD.devices lists the board's QEMU devices (function 0 last) for
    the wrapper to hot-plug again after helm power-cycles the slot.
    """
    s = topo.server(server_name)
    if controller is not None and not re.match(r"^[0-9.]+:[0-9]{1,5}$", controller):
        raise TopologyError("controller must be IPV4:PORT")
    if not re.match(r"^[0-9]+:[0-9a-fA-F]{64}$", controller_key):
        raise TopologyError("controller key must be ID:<64 hex digits>")
    d = pathlib.Path(_check_word(str(directory.resolve())))
    run_sh = pathlib.Path(_check_word(str(run_sh.resolve())))
    # Board processes start in the server's namespace: dcnet.sh execs them
    # there, so the PID helm holds is the board's own.
    ns_exec = [_check_word(str(dcnet.resolve())), "exec"]
    if dc_dir is not None:
        ns_exec += ["--dir", _check_word(str(dc_dir.resolve()))]
    ns_exec += [s.name, "--"]
    board_py = _check_word(str((pathlib.Path(__file__).resolve().parent / "board.py")))

    qemu: list[str] = []
    expect: list[str] = []
    devices: dict[str, list[str]] = {}
    for b in sorted(s.boards, key=lambda b: b.slot):
        port = f"slot{b.slot}"
        qemu += ["-device", f"pcie-root-port,id={port},chassis={b.slot + 2},slot=0,"
                            f"bus=pcie.0,addr=0x{ROOT_PORT_BASE + b.slot:x}.0"]
        multi = len(b.functions) > 1
        # The mailbox, when present, is function 0: hull finds it by ID and
        # the data-plane functions follow it in PCI address order.
        ordered = sorted(b.functions, key=lambda f: f.kind != "mailbox")
        role_index = 0
        for fn, f in enumerate(ordered):
            if f.kind == "mailbox":
                sock = d / "mailbox.sock"
            else:
                sock = function_socket(d, b, role_index)
                role_index += 1
            dev = {"driver": "vfio-user-pci", "id": f"{b.name}-f{fn}", "bus": port,
                   "addr": f"0.{fn}", "socket": {"type": "unix", "path": str(sock)}}
            if multi and fn == 0:
                dev["multifunction"] = True
            qemu += ["-device", _json(dev)]
            # Function 0 last: QEMU presents a multifunction slot when it is added.
            devices.setdefault(b.name, []).insert(0, _json(dev))
            expect.append(f"{b.port_bdf()} {fn} {IDS[f.kind]} {f.kind} {b.name}")

    helm = [
        f"# ak-helm configuration rendered from a harbor topology ({topo.placement} placement,",
        f"# server {s.name}) by harbor/topology.py. Throwaway: regenerated every run.",
        f"server-id {s.server_id}",
        # Without a controller nothing listens here: the link only
        # retries, which leaves slot power, sideband attach and the
        # mailbox to test.
        f"controller {controller or '127.0.0.1:9'}",
        f"controller-name {'controller' if controller else 'localhost'}",
        f"ca {d}/ca.pem",
        f"cert {d}/cert.pem",
        f"key {d}/key.pem",
        f"audit-log {d}/helm-audit.log",
        "master-key ephemeral",
        "power-on-policy skip",
        f"power-marker {d}/helm-powered",
        f"mailbox {d}/mailbox.sock",
    ]
    for b in sorted(s.boards, key=lambda b: b.slot):
        role = b.role()
        if role is None:
            continue
        addr, eid = BOARD_ADDR_BASE + b.slot, BOARD_EID_BASE + b.slot
        sideband = d / f"{b.name}-sideband.sock"
        board_sideband = d / f"{b.name}-board.sock" if faults else sideband
        argv = list(ns_exec)
        if faults:
            argv += [board_py, "--name", b.name, "--dir", str(d), "--"]
        argv += [str(bin_dir / ROLE_BINARY[role])]
        if role == "nic":
            # Each network role is its own VTEP (oar-net Requirement 7.2),
            # at an address of its own on the server's datacenter link.
            # Geneve in the clear (--tunnel-overhead 0): with WireGuard
            # nothing crosses the underlay until each controller has
            # certified its VTEP's key and sent the other server's, and
            # phase 5 reads the tenants' pings inside the Geneve frames.
            argv += ["--vtep", s.vtep(b), "--port", str(GENEVE_PORT),
                     "--server-id", str(s.server_id), "--underlay-mtu", "1500",
                     "--tunnel-overhead", "0", "--controller-key", controller_key]
        else:
            argv += ["--volumes", str(d / f"{b.name}-volumes")]
        argv += ["--sideband", str(board_sideband), "--addr", f"0x{addr:02x}", "--helm-addr", f"0x{HELM_ADDR:02x}",
                 "--eid", str(eid), "--helm-eid", str(HELM_EID)]
        for i in range(sum(f.kind == role for f in b.functions)):
            argv += ["--function", str(function_socket(d, b, i))]
        helm.append(" ".join(["slot", str(b.slot), str(sideband), f"0x{HELM_ADDR:02x}", f"0x{addr:02x}",
                              str(HELM_EID), str(eid)] + [_check_word(a) for a in argv]))
    # run.sh boots L1 from this directory, in the foreground so helm's
    # host power is QEMU's life: holding the host stops it.
    helm.append(f"host {run_sh} --rendered {d}")

    hull = [
        f"# hull allow-list for harbor server {s.name} ({topo.placement} placement),",
        "# rendered by harbor/topology.py.",
        f"mailbox {IDS['mailbox']}",
    ]
    for b in sorted(s.boards, key=lambda b: b.slot):
        role = b.role()
        if role is not None:
            hull.append(f"slot {b.slot} port {b.port_bdf()} type {HULL_TYPE[role]} id {IDS[role]}")
    hull.append("server-id file /home/harbor/topology/server-id")

    resources = [
        f"placement={topo.placement}", f"server={s.name}", f"cpus={s.cpus}", f"mem={s.mem}",
        f"ssh_port={s.ssh_port}", f"server_id={s.server_id}",
        f"control_board={s.control_board().name}",
        f"nic_roles={sum(b.role() == 'nic' for b in s.boards)}",
        f"functions={len(expect)}",
        f"address={s.address()}",
        f"vteps={','.join(s.dc_addresses()[1:])}",
    ]
    files = {f"{name}.devices": "\n".join(lines) + "\n"
             for name, lines in devices.items()} if faults else {}
    return files | {
        "qemu.args": "\0".join(qemu) + "\0",
        "helm.conf": "\n".join(helm) + "\n",
        "hull.conf": "\n".join(hull) + "\n",
        "expect": "\n".join(expect) + "\n",
        "server-id": f"{s.server_id}\n",
        "placement": "\n".join(resources) + "\n",
    }


def _json(value: object) -> str:
    import json

    return json.dumps(value, separators=(",", ":"))


def volume_dirs(topo: Topology, server: str, directory: pathlib.Path) -> list[pathlib.Path]:
    """The directory each storage board of `server` keeps its volume files in.

    oar-blk makes none itself: without one every create-volume failed.
    """
    s = next(s for s in topo.servers if s.name == server)
    return [directory / f"{b.name}-volumes" for b in s.boards if b.role() == "blk"]


def write_render(files: dict[str, str], directory: pathlib.Path, source: pathlib.Path,
                 dirs: list[pathlib.Path] | None = None) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for d in dirs or []:
        d.mkdir(exist_ok=True)
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    # The source, kept beside what was rendered from it for the record.
    (directory / "topology").write_text(source.read_text(encoding="utf-8"), encoding="utf-8")


def summary(topo: Topology) -> str:
    out = [f"placement {topo.placement}"]
    for s in topo.servers:
        out.append(f"server {s.name}: id {s.server_id}, {s.cpus} cpus, {s.mem}, ssh {s.ssh_port}, "
                   f"datacenter {s.address()}")
        for b in sorted(s.boards, key=lambda b: b.slot):
            fns = ", ".join(f.kind for f in sorted(b.functions, key=lambda f: f.kind != "mailbox"))
            tag = " (control)" if "mailbox" in b.kinds() else ""
            vtep = f", VTEP {s.vtep(b)}" if b.role() == "nic" else ""
            out.append(f"  slot {b.slot} {b.port_bdf()}: board {b.name}{tag}: {fns}{vtep}")
    return "\n".join(out)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="validate a topology file and print what it describes")
    c.add_argument("file", type=pathlib.Path)
    r = sub.add_parser("render", help="write one server's run files")
    r.add_argument("file", type=pathlib.Path)
    r.add_argument("--server", required=True)
    r.add_argument("--dir", required=True, type=pathlib.Path)
    r.add_argument("--bin-dir", required=True, type=pathlib.Path)
    r.add_argument("--controller-key", required=True)
    r.add_argument("--run-sh", type=pathlib.Path,
                   default=pathlib.Path(__file__).resolve().parent / "l1" / "run.sh")
    r.add_argument("--dcnet", type=pathlib.Path,
                   default=pathlib.Path(__file__).resolve().parent / "dcnet.sh")
    r.add_argument("--dc-dir", type=pathlib.Path)
    r.add_argument("--controller")
    r.add_argument("--faults", action="store_true",
                   help="run every board under harbor/board.py, for harbor/faults.sh")
    p = sub.add_parser("dc-plan", help="print harbor/dcnet.sh up's words for the file's servers")
    p.add_argument("file", type=pathlib.Path)
    args = ap.parse_args(argv)
    try:
        topo = parse(args.file.read_text(encoding="utf-8"))
        if args.cmd == "check":
            print(summary(topo))
        elif args.cmd == "dc-plan":
            print("\n".join(dc_plan(topo)))
        else:
            files = render(topo, args.server, args.dir, args.bin_dir.resolve(), args.controller_key, args.run_sh,
                           args.dcnet, args.dc_dir, args.controller, args.faults)
            write_render(files, args.dir, args.file, volume_dirs(topo, args.server, args.dir))
    except (TopologyError, OSError) as e:
        print(f"topology: {args.file}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
