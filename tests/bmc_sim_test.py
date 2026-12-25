#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Tests for harbor/bmc_sim.py, ak-bmc-sim (.kiro/specs/bluefield2-control-card/
task 10).

Runs the BMC over TLS on loopback with VM hooks that only record their
calls, and checks what harbor's scenarios rely on: the card's power
follows the host's, a warm reset keeps or resets the card as asked, a
staged BIOS job lands at the next boot, AC recovery powers the host on
after its delay with LastResetCause PowerRestorePolicy, and the faults
the control socket injects (drift, an unreachable BMC, a card reboot).
"""

import base64
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
SIM = REPO / "harbor" / "bmc_sim.py"
SYSTEM = "/redfish/v1/Systems/1"
RESET = SYSTEM + "/Actions/ComputerSystem.Reset"
SETTINGS = SYSTEM + "/Bios/Settings"
AUTH = "Basic " + base64.b64encode(b"admin:harbor-bmc").decode()
WAIT_S = 10


@unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
class BmcSimTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certs = tempfile.mkdtemp(prefix="bmc-sim-certs-")
        cls.cert = os.path.join(cls.certs, "bmc.crt")
        cls.key = os.path.join(cls.certs, "bmc.key")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-days", "1", "-subj", "/CN=harbor-bmc",
             "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", cls.key, "-out", cls.cert],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.certs, ignore_errors=True)

    def start(self, *extra, state="Off"):
        self.dir = tempfile.mkdtemp(prefix="bmc-sim-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.calls = os.path.join(self.dir, "calls")
        hook = os.path.join(self.dir, "hook.sh")
        with open(hook, "w", encoding="utf-8") as f:
            f.write(f'#!/bin/sh\necho "$1 $2" >> {self.calls}\n')
        os.chmod(hook, 0o755)
        self.log = os.path.join(self.dir, "events")
        self.control_path = os.path.join(self.dir, "control")
        port_file = os.path.join(self.dir, "port")
        self.proc = subprocess.Popen(
            [sys.executable, "-I", str(SIM), "--cert", self.cert, "--key", self.key,
             "--port-file", port_file, "--log", self.log, "--control", self.control_path,
             "--host-cmd", f"{hook} host", "--card-cmd", f"{hook} card",
             "--state", state, "--time-scale", "0.01", *extra])
        self.addCleanup(self.stop)
        deadline = time.monotonic() + WAIT_S
        while not (os.path.exists(port_file) and os.path.exists(self.control_path)):
            self.assertIsNone(self.proc.poll(), "bmc_sim exited")
            self.assertLess(time.monotonic(), deadline, "bmc_sim did not start")
            time.sleep(0.05)
        with open(port_file, encoding="utf-8") as f:
            self.port = int(f.read())
        self.ctx = ssl.create_default_context(cafile=self.cert)

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=WAIT_S)

    def call(self, method, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f"https://127.0.0.1:{self.port}{path}", data=data,
                                     method=method)
        req.add_header("Authorization", AUTH)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=WAIT_S) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None), r.headers
        except urllib.error.HTTPError as e:
            return e.code, None, e.headers

    def control(self, **req):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(WAIT_S)
            s.connect(self.control_path)
            s.sendall(json.dumps(req).encode() + b"\n")
            line = s.makefile().readline()
        return json.loads(line)

    def state(self):
        return self.control(op="state")["state"]

    def hook_calls(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls, encoding="utf-8") as f:
            return f.read().split("\n")[:-1]

    def reset(self, kind):
        return self.call("POST", RESET, {"ResetType": kind})[0]

    def wait_for(self, pred, what):
        deadline = time.monotonic() + WAIT_S
        while not pred():
            self.assertLess(time.monotonic(), deadline, what)
            time.sleep(0.05)

    def test_the_card_is_powered_with_the_host(self):
        self.start()
        self.assertEqual(self.state()["card"], "Off")
        self.assertEqual(self.reset("On"), 204)
        self.assertEqual(self.hook_calls(), ["card start", "host start"])
        s = self.state()
        self.assertEqual((s["host"], s["card"]), ("On", "On"))
        self.assertEqual(self.reset("On"), 409)
        self.assertEqual(self.reset("ForceOff"), 204)
        # The host stops before the card loses its slot power.
        self.assertEqual(self.hook_calls()[2:], ["host stop", "card stop"])
        self.assertEqual(self.state()["card"], "Off")

    def test_a_warm_reset_keeps_the_card_by_default(self):
        self.start(state="On")
        self.assertEqual(self.reset("ForceRestart"), 204)
        self.assertEqual(self.hook_calls(), ["card start", "host start", "host restart"])

    def test_a_warm_reset_can_reset_the_card(self):
        self.start("--warm-reset", "reset", state="On")
        self.assertEqual(self.reset("ForceRestart"), 204)
        self.assertEqual(self.hook_calls()[2:], ["card restart", "host restart"])

    def test_the_system_names_its_bios_and_reset_cause(self):
        self.start()
        status, doc, headers = self.call("GET", SYSTEM)
        self.assertEqual(status, 200)
        self.assertEqual(doc["Bios"]["@odata.id"], SYSTEM + "/Bios")
        self.assertEqual(doc["LastResetCause"], "Unknown")
        self.assertIn("UefiHttp", doc["Boot"]["BootSourceOverrideTarget@Redfish.AllowableValues"])
        self.assertTrue(headers["ETag"].startswith('W/"'))
        status, bios, _ = self.call("GET", SYSTEM + "/Bios")
        self.assertEqual(bios["@Redfish.Settings"]["SettingsObject"]["@odata.id"], SETTINGS)
        self.assertEqual(bios["Attributes"]["AcPwrRcvry"], "Last")

    def test_a_bios_job_lands_at_the_next_boot(self):
        self.start()
        body = {"@Redfish.SettingsApplyTime": {"ApplyTime": "OnReset"},
                "Attributes": {"AcPwrRcvry": "On", "AcPwrRcvryDelay": "User",
                               "AcPwrRcvryUserDelay": 90}}
        self.assertEqual(self.call("PATCH", SETTINGS, body)[0], 204)
        self.assertEqual(self.call("GET", SETTINGS)[1]["Attributes"]["AcPwrRcvry"], "On")
        self.assertEqual(self.call("GET", SYSTEM + "/Bios")[1]["Attributes"]["AcPwrRcvry"], "Last")
        self.reset("On")
        attrs = self.call("GET", SYSTEM + "/Bios")[1]["Attributes"]
        self.assertEqual((attrs["AcPwrRcvry"], attrs["AcPwrRcvryUserDelay"]), ("On", 90))
        self.assertEqual(self.call("GET", SETTINGS)[1]["Attributes"], {})

    def test_bios_settings_refuse_unknown_names_and_other_apply_times(self):
        self.start()
        self.assertEqual(self.call("PATCH", SETTINGS, {"Attributes": {"NoSuch": "x"}})[0], 400)
        self.assertEqual(self.call("PATCH", SETTINGS, {"Attributes": {}})[0], 400)
        now = {"@Redfish.SettingsApplyTime": {"ApplyTime": "Immediate"},
               "Attributes": {"AcPwrRcvry": "On"}}
        self.assertEqual(self.call("PATCH", SETTINGS, now)[0], 400)
        self.assertEqual(self.state()["pending"], {})

    def test_ac_returning_powers_the_host_on_after_the_user_delay(self):
        self.start("--attribute", "AcPwrRcvry=On", "--attribute", "AcPwrRcvryDelay=User",
                   "--attribute", "AcPwrRcvryUserDelay=100", state="On")
        self.control(op="ac", present=False)
        s = self.state()
        self.assertEqual((s["host"], s["card"], s["ac"]), ("Off", "Off", False))
        self.assertEqual(self.reset("On"), 409)
        self.control(op="ac", present=True)
        self.assertTrue(self.state()["restore_pending"])
        # 100 s scaled by 0.01: about a second.
        self.wait_for(lambda: self.state()["host"] == "On", "the host did not come back")
        self.assertEqual(self.call("GET", SYSTEM)[1]["LastResetCause"], "PowerRestorePolicy")
        with open(self.log, encoding="utf-8") as f:
            restore = [json.loads(line) for line in f if '"ac_restore"' in line]
        self.assertEqual(restore[-1]["delay_s"], 100)

    def test_ac_recovery_last_keeps_an_off_host_off(self):
        self.start()
        self.reset("On")
        self.reset("ForceOff")
        self.control(op="ac", present=False)
        self.control(op="ac", present=True)
        time.sleep(0.3)
        s = self.state()
        self.assertEqual((s["host"], s["restore_pending"]), ("Off", False))

    def test_ac_lost_again_cancels_a_pending_restore(self):
        self.start("--attribute", "AcPwrRcvry=On", "--attribute", "AcPwrRcvryDelay=User",
                   "--attribute", "AcPwrRcvryUserDelay=240", state="On")
        self.control(op="ac", present=False)
        self.control(op="ac", present=True)
        self.control(op="ac", present=False)
        time.sleep(3)
        self.assertEqual(self.state()["host"], "Off")

    def test_faults_from_the_control_socket(self):
        self.start(state="On")
        self.control(op="set_attribute", name="SriovGlobalEnable", value="Disabled")
        bios = self.call("GET", SYSTEM + "/Bios")[1]
        self.assertEqual(bios["Attributes"]["SriovGlobalEnable"], "Disabled")
        self.control(op="reachable", value=False)
        self.assertEqual(self.call("GET", SYSTEM)[0], 503)
        self.control(op="reachable", value=True)
        self.assertEqual(self.call("GET", SYSTEM)[0], 200)
        self.assertTrue(self.control(op="card", action="restart")["ok"])
        self.assertEqual(self.hook_calls()[-1], "card restart")
        self.assertFalse(self.control(op="nonsense")["ok"])

    def test_the_boot_override_needs_the_etag(self):
        self.start()
        _, _, headers = self.call("GET", SYSTEM)
        body = {"Boot": {"BootSourceOverrideEnabled": "Once",
                         "BootSourceOverrideTarget": "UefiHttp"}}
        self.assertEqual(self.call("PATCH", SYSTEM, body, {"If-Match": 'W/"0"'})[0], 412)
        self.assertEqual(self.call("PATCH", SYSTEM, body, {"If-Match": headers["ETag"]})[0], 204)
        self.reset("On")
        with open(self.log, encoding="utf-8") as f:
            boots = [json.loads(line) for line in f if '"boot"' in line]
        self.assertEqual(boots[-1]["source"], "UefiHttp")
        self.assertEqual(self.call("GET", SYSTEM)[1]["Boot"]["BootSourceOverrideEnabled"],
                         "Disabled")

    def test_a_wrong_password_is_refused(self):
        self.start()
        req = urllib.request.Request(f"https://127.0.0.1:{self.port}{SYSTEM}")
        req.add_header("Authorization", "Basic " + base64.b64encode(b"admin:no").decode())
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, context=self.ctx, timeout=WAIT_S)
        self.assertEqual(e.exception.code, 401)


if __name__ == "__main__":
    unittest.main()
