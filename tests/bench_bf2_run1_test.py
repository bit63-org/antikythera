#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for bench/bf2/run1.py (.kiro/specs/bluefield2-control-card/
task 13), the first bench run on the real R640.

The bench itself needs the hardware; this runs the script end to end
against ak-bmc-sim (harbor/bmc_sim.py) as the iDRAC and a fake ssh whose
card follows the simulated slot power, so the steps' order, the power
actions and the report's answers are checked before the bench run.
"""

import hashlib
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
RUN1 = REPO / "bench" / "bf2" / "run1.py"
BMC = REPO / "harbor" / "bmc_sim.py"

# The card: up while the file `up` exists; a boot writes a new boot_id.
CARD_CMD = """#!/bin/sh
d=$(dirname "$0")
case "$1" in
  start|restart) cat /proc/sys/kernel/random/uuid >"$d/boot_id"; touch "$d/up" ;;
  stop) rm -f "$d/up" ;;
esac
"""

# ssh TARGET COMMAND: the card answers only while it is up.
FAKE_SSH = """#!/bin/sh
d=$(dirname "$0")
target="$1"; shift; cmd="$*"
echo "$target $cmd" >>"$d/ssh.log"
if [ "$target" = card ]; then
  [ -f "$d/up" ] || exit 255
  case "$cmd" in
    *boot_id*) cat "$d/boot_id" ;;
    *"mlxprivhost"*" query"*) echo "Host configurations"; echo "level : $(cat "$d/priv")" ;;
    *"mlxprivhost"*" r "*) echo RESTRICTED >"$d/priv" ;;
    *"mlxprivhost"*" p") echo PRIVILEGED >"$d/priv" ;;
    *"systemctl reboot"*) cat /proc/sys/kernel/random/uuid >"$d/boot_id" ;;
    *Features*) echo "Features : fp asimd evtstrm aes pmull sha1 sha2 crc32 cpuid" ;;
    *) echo "fake card output" ;;
  esac
  exit 0
fi
case "$cmd" in
  "ls /dev/rshim* 2>/dev/null") exit 2 ;;
  *) echo "fake host output" ;;
esac
"""


class Run1Test(unittest.TestCase):
    def start_bmc(self, warm_reset):
        self.dir = tempfile.TemporaryDirectory(prefix="run1-")
        self.addCleanup(self.dir.cleanup)
        d = self.d = pathlib.Path(self.dir.name)
        for name, text in (("card.sh", CARD_CMD), ("ssh", FAKE_SSH)):
            (d / name).write_text(text)
            (d / name).chmod(0o755)
        (d / "priv").write_text("PRIVILEGED\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=idrac",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(d / "k.pem"),
                        "-out", str(d / "c.pem")], check=True, capture_output=True)
        self.bmc = subprocess.Popen(
            [sys.executable, "-I", str(BMC), "--cert", str(d / "c.pem"), "--key",
             str(d / "k.pem"), "--port-file", str(d / "port"), "--log", str(d / "bmc.log"),
             "--card-cmd", str(d / "card.sh"), "--host-cmd", "/bin/true", "--state", "On",
             "--warm-reset", warm_reset])
        self.addCleanup(self.bmc.wait)
        self.addCleanup(self.bmc.terminate)
        for _ in range(100):
            if (d / "port").exists() and (d / "port").read_text().strip():
                break
            time.sleep(0.05)
        self.port = int((d / "port").read_text())

    def run1(self, *extra, password="harbor-bmc"):
        env = dict(os.environ, IDRAC_PASSWORD=password)
        return subprocess.run(
            [sys.executable, "-I", str(RUN1), "--idrac", f"127.0.0.1:{self.port}",
             "--idrac-user", "admin", "--idrac-ca", str(self.d / "c.pem"), "--card", "card",
             "--host", "host", "--out", str(self.d / "out"), "--ssh", str(self.d / "ssh"),
             "--yes", "--settle", "0", "--poll", "0.05", "--boot-wait", "20",
             "--off-wait", "5", *extra],
            env=env, capture_output=True, text=True, timeout=120)

    def answers(self):
        return json.loads((self.d / "out" / "answers.json").read_text())

    def test_every_step_answers_the_open_questions(self):
        self.start_bmc("keep")
        r = self.run1()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        a = self.answers()
        self.assertEqual(a["crypto"], {"aes": True, "pmull": True, "sha1": True, "sha2": True})
        self.assertEqual(a["host_rshim"], [])
        self.assertIn("AcPwrRcvryUserDelay", a["bios_attributes"])
        self.assertEqual(a["ac_recovery"]["AcPwrRcvry"], "Last")
        self.assertTrue(a["warm_reboot"]["card_kept_running"])
        # The simulated slot drops the card in S5, as the design expects.
        self.assertEqual(a["s5"], {"card_reachable_in_s5": False, "card_rebooted": True})
        self.assertEqual(a["restriction"], {"before": "privileged", "after_set": "restricted",
                                            "after_card_reboot": "restricted",
                                            "after_power_cycle": "restricted"})
        # Put back as it was.
        self.assertEqual((self.d / "priv").read_text().strip(), "PRIVILEGED")
        report = (self.d / "out" / "report.md").read_text()
        self.assertIn("Yes: the card did not answer in S5.", report)
        self.assertIn("Yes (same boot_id).", report)
        for raw in ("card-mlxconfig.txt", "host-card_functions.txt", "idrac-bios.json",
                    "restriction-4-after-power-cycle.txt"):
            self.assertTrue((self.d / "out" / raw).exists(), raw)
        resets = [json.loads(line).get("type") for line in
                  (self.d / "bmc.log").read_text().splitlines()
                  if json.loads(line).get("event") == "reset"]
        self.assertEqual(resets, ["ForceRestart", "GracefulShutdown", "On", "ForceOff", "On"])

    def test_a_warm_reset_that_resets_the_card_is_reported(self):
        self.start_bmc("reset")
        r = self.run1("--steps", "warm")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(self.answers()["warm_reboot"]["card_kept_running"])
        self.assertIn("No: the card rebooted with the host.",
                      (self.d / "out" / "report.md").read_text())

    def test_the_pin_must_match(self):
        self.start_bmc("keep")
        der = ssl.PEM_cert_to_DER_cert((self.d / "c.pem").read_text())
        good = "sha256:" + hashlib.sha256(der).hexdigest()
        # --idrac-ca and --idrac-pin are one or the other.
        self.assertEqual(self.run1("--steps", "facts", "--idrac-pin", good).returncode, 2)
        env = dict(os.environ, IDRAC_PASSWORD="harbor-bmc")
        base = [sys.executable, "-I", str(RUN1), "--idrac", f"127.0.0.1:{self.port}",
                "--idrac-user", "admin", "--card", "card", "--host", "host",
                "--out", str(self.d / "out"), "--ssh", str(self.d / "ssh"), "--yes",
                "--steps", "facts"]
        ok = subprocess.run(base + ["--idrac-pin", good], env=env, capture_output=True,
                            text=True, timeout=60)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        bad = subprocess.run(base + ["--idrac-pin", "sha256:" + "0" * 64], env=env,
                             capture_output=True, text=True, timeout=60)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("does not match --idrac-pin", bad.stderr)

    def test_unknown_steps_and_a_missing_password_are_refused(self):
        self.start_bmc("keep")
        self.assertEqual(self.run1("--steps", "facts,bogus").returncode, 2)
        env = {k: v for k, v in os.environ.items() if k != "IDRAC_PASSWORD"}
        r = subprocess.run([sys.executable, "-I", str(RUN1), "--idrac", "x", "--idrac-user",
                            "u", "--card", "c", "--host", "h", "--out", str(self.d / "o")],
                           env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("IDRAC_PASSWORD", r.stderr)


if __name__ == "__main__":
    socket.setdefaulttimeout(30)
    unittest.main()
