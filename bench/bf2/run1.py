#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Bench run 1 for the BlueField-2 control card: the hardware facts.

.kiro/specs/bluefield2-control-card/ task 13 (Requirement 10.1). Run it
from a workstation that reaches the R640's iDRAC, the card's out-of-band
port and the host OS, with the card on NVIDIA's stock BlueField OS. It
answers the design's open questions and writes OUT/report.md, with every
command's raw output beside it:

  facts        card: BFB release, Arm crypto extensions, mlxconfig, host
               restriction (mlxprivhost), virtio-net emulation version and
               its licence files, watchdog, eMMC; host: the card's PCI
               functions and BARs, rshim; iDRAC: system, BIOS attributes,
               the AC recovery user delay's range from the BIOS registry
  warm         a host warm reboot (Redfish ForceRestart): does the card's
               Arm side keep running (same boot_id)?
  s5           the host to S5 (GracefulShutdown, ForceOff after
               --off-wait): is the card still reachable? Then power on.
  restriction  restrict the host (mlxprivhost restrict), reboot the card
               alone, read it back; power-cycle the server, read it back;
               then put back what was there before

Every step that changes power or settings asks first, unless --yes.

  run1.py --idrac HOST[:PORT] --idrac-user USER (password in $IDRAC_PASSWORD)
          [--idrac-ca PEM | --idrac-pin sha256:HEX] --card SSH_TARGET
          --host SSH_TARGET --out DIR [--mst-device DEV] [--steps LIST]
          [--ssh CMD] [--yes] [--off-wait S] [--boot-wait S]

--ssh (default "ssh -o BatchMode=yes -o ConnectTimeout=5") is how a
command reaches the card and the host; both need passwordless sudo for
mlxconfig, mlxprivhost and lspci. --idrac-pin matches the iDRAC's
self-signed certificate exactly, like helm's bmc-pin.
"""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import shlex
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEFAULT_SSH = "ssh -o BatchMode=yes -o ConnectTimeout=5"
STEPS = ("facts", "warm", "s5", "restriction")

CARD_FACTS = {
    "bfb_release": "cat /etc/mlnx-release 2>/dev/null || cat /etc/bf-release 2>/dev/null; "
                   "bfver 2>/dev/null | head -20",
    "kernel": "uname -a",
    "cpu_features": "grep -m1 -i '^Features' /proc/cpuinfo",
    "mlxconfig": "sudo -n mlxconfig -d {mst} -e q",
    "privileges": "sudo -n mlxprivhost -d {mst} query",
    "virtio_net": "virtnet version 2>&1; systemctl status virtio-net-controller "
                  "--no-pager 2>&1 | head -5; dpkg -l | grep -i -E 'virtio|snap' ",
    "virtio_net_licence": "ls -l /usr/share/doc/*virtio-net*/ 2>&1; "
                          "cat /usr/share/doc/*virtio-net*/copyright 2>/dev/null | head -60",
    "watchdog": "ls -l /dev/watchdog* 2>&1; cat /sys/class/watchdog/*/identity 2>&1",
    "emmc": "lsblk -o NAME,SIZE,TYPE,MODEL 2>&1; cat /sys/block/mmcblk0/device/life_time "
            "/sys/block/mmcblk0/device/pre_eol_info 2>&1",
    "flint": "sudo -n flint -d {mst} q 2>&1",
}
HOST_FACTS = {
    "card_functions": "sudo -n lspci -vv -d 15b3: 2>&1",
    "rshim": "ls -l /dev/rshim* 2>&1; lsmod | grep -i rshim; "
             "systemctl is-active rshim 2>&1",
    "kernel": "uname -a",
}


class Bench:
    def __init__(self, args):
        self.args = args
        self.out = pathlib.Path(args.out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.ssh = shlex.split(args.ssh)
        self.answers = {}
        self.base = "https://" + (args.idrac if ":" in args.idrac else args.idrac + ":443")
        auth = f"{args.idrac_user}:{os.environ.get('IDRAC_PASSWORD', '')}".encode()
        self.auth = "Basic " + base64.b64encode(auth).decode()
        self.tls = self._tls()
        self.system = None

    # ---- plumbing ----------------------------------------------------------

    def _tls(self):
        ctx = ssl.create_default_context(cafile=self.args.idrac_ca)
        if self.args.idrac_pin:
            # The pin replaces chain and name checks; the certificate is
            # compared after the handshake (see _open).
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def log(self, msg):
        print(f"run1: {msg}", flush=True)

    def save(self, name, text):
        (self.out / name).write_text(text)

    def run(self, target, command, name=None, timeout=120):
        """One command over SSH; (exit status, output). 255 is SSH's own."""
        try:
            p = subprocess.run(self.ssh + [target, command], capture_output=True, text=True,
                               timeout=timeout)
            status, text = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            status, text = 255, "timed out\n"
        if name:
            self.save(name, f"$ {command}\n(exit {status})\n{text}")
        return status, text

    def reachable(self, target):
        return self.run(target, "true", timeout=20)[0] == 0

    def boot_id(self, target):
        status, text = self.run(target, "cat /proc/sys/kernel/random/boot_id", timeout=20)
        return text.strip() if status == 0 else None

    def check_pin(self):
        """With --idrac-pin, the iDRAC's certificate must be exactly that one."""
        if not self.args.idrac_pin:
            return
        host, port = self.base[len("https://"):].rsplit(":", 1)
        with socket.create_connection((host.strip("[]"), int(port)), timeout=30) as raw:
            with self.tls.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if "sha256:" + hashlib.sha256(der).hexdigest() != self.args.idrac_pin:
            raise SystemExit("run1: the iDRAC's certificate does not match --idrac-pin")

    def _open(self, req):
        return urllib.request.urlopen(req, context=self.tls, timeout=30)

    def redfish(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Authorization", self.auth)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self._open(req) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            return e.code, {}

    def get(self, path, name=None):
        status, doc = self.redfish("GET", path)
        if name:
            self.save(name, json.dumps(doc, indent=2, sort_keys=True) + "\n")
        return doc if status == 200 else None

    def find_system(self):
        coll = self.get("/redfish/v1/Systems") or {}
        members = coll.get("Members", [])
        if len(members) != 1:
            raise SystemExit(f"run1: the iDRAC lists {len(members)} systems; expected one")
        self.system = members[0]["@odata.id"]

    def power_state(self):
        return (self.get(self.system) or {}).get("PowerState")

    def reset(self, kind):
        status, _ = self.redfish("POST", self.system + "/Actions/ComputerSystem.Reset",
                                 {"ResetType": kind})
        if status not in (200, 202, 204):
            raise SystemExit(f"run1: Reset {kind} answered {status}")
        self.log(f"Redfish Reset {kind}")

    def wait(self, what, check, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if check():
                return True
            time.sleep(self.args.poll)
        self.log(f"gave up waiting for {what} after {seconds} s")
        return False

    def confirm(self, what):
        if self.args.yes:
            return True
        reply = input(f"run1: about to {what}. Go? [y/N] ")
        return reply.strip().lower() in ("y", "yes")

    # ---- steps -------------------------------------------------------------

    def facts(self):
        mst = shlex.quote(self.args.mst_device)
        for name, cmd in CARD_FACTS.items():
            self.run(self.args.card, cmd.format(mst=mst), f"card-{name}.txt")
        for name, cmd in HOST_FACTS.items():
            self.run(self.args.host, cmd, f"host-{name}.txt")
        _, features = self.run(self.args.card, CARD_FACTS["cpu_features"])
        flags = set(features.lower().split())
        self.answers["crypto"] = {f: f in flags for f in ("aes", "pmull", "sha1", "sha2")}
        _, rshim = self.run(self.args.host, "ls /dev/rshim* 2>/dev/null")
        self.answers["host_rshim"] = rshim.split()
        self.get(self.system, "idrac-system.json")
        bios = self.get(self.system + "/Bios", "idrac-bios.json") or {}
        attrs = bios.get("Attributes", {})
        self.answers["bios_attributes"] = sorted(attrs)
        self.answers["ac_recovery"] = {k: attrs.get(k) for k in
                                       ("AcPwrRcvry", "AcPwrRcvryDelay", "AcPwrRcvryUserDelay")}
        registry = self.get(self.system + "/Bios/BiosRegistry", "idrac-bios-registry.json") or {}
        for entry in registry.get("RegistryEntries", {}).get("Attributes", []):
            if entry.get("AttributeName") == "AcPwrRcvryUserDelay":
                self.answers["ac_user_delay_range"] = [entry.get("LowerBound"),
                                                       entry.get("UpperBound")]

    def warm(self):
        before = self.boot_id(self.args.card)
        if before is None:
            raise SystemExit("run1: the card does not answer before the warm reboot")
        if self.power_state() != "On":
            raise SystemExit("run1: the host is not on")
        if not self.confirm("warm-reboot the host (Redfish ForceRestart)"):
            return
        self.reset("ForceRestart")
        time.sleep(self.args.settle)
        self.wait("the host to be on", lambda: self.power_state() == "On", self.args.boot_wait)
        self.wait("the card to answer", lambda: self.boot_id(self.args.card) is not None,
                  self.args.boot_wait)
        after = self.boot_id(self.args.card)
        self.answers["warm_reboot"] = {"card_boot_id_before": before,
                                       "card_boot_id_after": after,
                                       "card_kept_running": after == before}

    def s5(self):
        if not self.confirm("shut the host down to S5, then power it on again"):
            return
        before = self.boot_id(self.args.card)
        self.reset("GracefulShutdown")
        if not self.wait("the host to power off", lambda: self.power_state() == "Off",
                         self.args.off_wait):
            self.reset("ForceOff")
            self.wait("the host to power off", lambda: self.power_state() == "Off", 120)
        time.sleep(self.args.settle)
        tries = [self.reachable(self.args.card) for _ in range(3)]
        self.reset("On")
        self.wait("the card to answer", lambda: self.boot_id(self.args.card) is not None,
                  self.args.boot_wait)
        after = self.boot_id(self.args.card)
        self.answers["s5"] = {"card_reachable_in_s5": any(tries),
                              "card_rebooted": before is not None and after != before}

    def privileges(self, name):
        mst = shlex.quote(self.args.mst_device)
        status, text = self.run(self.args.card, f"sudo -n mlxprivhost -d {mst} query", name)
        if status != 0:
            return None
        text = text.lower()
        if "restricted" in text:
            return "restricted"
        return "privileged" if "privileged" in text else "unknown"

    def restriction(self):
        mst = shlex.quote(self.args.mst_device)
        original = self.privileges("restriction-0-before.txt")
        if original is None:
            raise SystemExit("run1: mlxprivhost query failed on the card")
        if not self.confirm("restrict the host, reboot the card alone, then power-cycle the "
                            "server, and put the privileges back afterwards"):
            return
        self.run(self.args.card, f"sudo -n mlxprivhost -d {mst} r --disable_rshim "
                 "--disable_tracer --disable_counter_rd --disable_port_owner",
                 "restriction-1-set.txt")
        set_now = self.privileges("restriction-2-after-set.txt")
        # The card alone: the reboot command drops the SSH session.
        self.run(self.args.card, "sudo -n systemctl reboot", timeout=30)
        time.sleep(self.args.settle)
        self.wait("the card to answer", lambda: self.reachable(self.args.card),
                  self.args.boot_wait)
        after_card = self.privileges("restriction-3-after-card-reboot.txt")
        self.reset("ForceOff")
        self.wait("the host to power off", lambda: self.power_state() == "Off", 120)
        time.sleep(self.args.settle)
        self.reset("On")
        self.wait("the card to answer", lambda: self.reachable(self.args.card),
                  self.args.boot_wait)
        after_cycle = self.privileges("restriction-4-after-power-cycle.txt")
        if original == "privileged":
            self.run(self.args.card, f"sudo -n mlxprivhost -d {mst} p",
                     "restriction-5-restored.txt")
        self.answers["restriction"] = {"before": original, "after_set": set_now,
                                       "after_card_reboot": after_card,
                                       "after_power_cycle": after_cycle}

    # ---- report ------------------------------------------------------------

    def report(self):
        a = self.answers
        lines = ["# BlueField-2 bench run 1: hardware facts", "",
                 f"Written by bench/bf2/run1.py, {time.strftime('%Y-%m-%d %H:%M %Z')}.",
                 "Raw output of every command is in the files beside this one.", ""]

        def q(title, value):
            lines.extend([f"## {title}", "", f"{value}", ""])

        if "s5" in a:
            q("1. Does the card lose power in host S5?",
              "No: the card answered in S5." if a["s5"]["card_reachable_in_s5"]
              else "Yes: the card did not answer in S5.")
        if "warm_reboot" in a:
            q("1b. Does the card's Arm side survive a host warm reboot?",
              "Yes (same boot_id)." if a["warm_reboot"]["card_kept_running"]
              else "No: the card rebooted with the host.")
        if "restriction" in a:
            r = a["restriction"]
            q("2. Does host restriction persist?",
              f"after setting: {r['after_set']}; after a card reboot: "
              f"{r['after_card_reboot']}; after a server power cycle: "
              f"{r['after_power_cycle']} (it was {r['before']} before the run)")
        if "ac_user_delay_range" in a:
            q("3. iDRAC9 AC recovery user delay range (seconds)",
              f"{a['ac_user_delay_range'][0]} to {a['ac_user_delay_range'][1]}; "
              f"current: {a['ac_recovery']}")
        elif "ac_recovery" in a:
            q("3. iDRAC9 AC recovery", f"current: {a['ac_recovery']}; the BIOS registry gave "
              "no range (see idrac-bios-registry.json)")
        if "crypto" in a:
            q("Arm crypto extensions", ", ".join(f"{k}: {'yes' if v else 'NO'}"
                                                  for k, v in a["crypto"].items()))
            q("4. virtio-net emulation", "see card-virtio_net.txt and card-virtio_net_licence.txt "
              "(release and licence need a reading by hand)")
            q("rshim devices on the host", ", ".join(a["host_rshim"]) or "none")
            q("BIOS attribute names", "`" + "`, `".join(a["bios_attributes"]) + "`")
        self.save("report.md", "\n".join(lines))
        self.save("answers.json", json.dumps(a, indent=2, sort_keys=True) + "\n")
        self.log(f"report in {self.out / 'report.md'}")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--idrac", required=True)
    p.add_argument("--idrac-user", required=True)
    tls = p.add_mutually_exclusive_group()
    tls.add_argument("--idrac-ca")
    tls.add_argument("--idrac-pin")
    p.add_argument("--card", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--mst-device", default="/dev/mst/mt41686_pciconf0")
    p.add_argument("--steps", default=",".join(STEPS))
    p.add_argument("--ssh", default=DEFAULT_SSH)
    p.add_argument("--yes", action="store_true")
    p.add_argument("--off-wait", type=float, default=300)
    p.add_argument("--boot-wait", type=float, default=900)
    p.add_argument("--settle", type=float, default=30, help="seconds after each power change")
    p.add_argument("--poll", type=float, default=5)
    args = p.parse_args()
    steps = args.steps.split(",")
    unknown = [s for s in steps if s not in STEPS]
    if unknown:
        p.error(f"unknown steps: {', '.join(unknown)}")
    if args.idrac_pin and not args.idrac_pin.startswith("sha256:"):
        p.error("--idrac-pin takes sha256:HEX")
    if "IDRAC_PASSWORD" not in os.environ:
        p.error("set IDRAC_PASSWORD")
    bench = Bench(args)
    bench.check_pin()
    bench.find_system()
    try:
        for step in STEPS:
            if step in steps:
                bench.log(f"step {step}")
                getattr(bench, step)()
    finally:
        bench.report()
    return 0


if __name__ == "__main__":
    sys.exit(main())
