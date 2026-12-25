#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""ak-bmc-sim: the BMC of harbor's bluefield2 mode (.kiro/specs/
bluefield2-control-card/ Requirement 9.1, task 10).

A BlueField-2 is powered by its slot, so the card lives and dies with the
host. This BMC owns both VMs: it starts and stops the card VM with the
host VM, and on a host restart it either keeps the card running or resets
it too (--warm-reset=keep|reset), the two behaviours real servers show.

Redfish, over HTTPS with Basic authentication, the subset helm and
kythira's redfish driver use:

  GET   /redfish/v1/Systems                     the collection (sent chunked)
  GET   /redfish/v1/Systems/1                   PowerState, Boot, LastResetCause, Bios, an ETag
  PATCH /redfish/v1/Systems/1                   Boot override; If-Match must equal the ETag
  POST  .../Actions/ComputerSystem.Reset        On, ForceOff, ForceRestart, GracefulShutdown
  GET   /redfish/v1/Systems/1/Bios              current attributes and the settings object
  GET   /redfish/v1/Systems/1/Bios/Settings     the pending job's attributes
  PATCH /redfish/v1/Systems/1/Bios/Settings     stage attributes (applied at the next boot)

AC recovery follows the iDRAC attributes helm sets (helm/bmc_power_on):
AcPwrRcvry (On, Off, Last), AcPwrRcvryDelay (Immediate, User, Random)
and AcPwrRcvryUserDelay (seconds). When AC returns the host powers on
after that delay, with LastResetCause PowerRestorePolicy.

The test drives faults over a control socket (--control), one JSON object
per line, answered with one JSON line:

  {"op": "state"}                              everything below, as JSON
  {"op": "ac", "present": false|true}          pull or restore AC
  {"op": "set_attribute", "name": N, "value": V}  change a BIOS attribute
                                               behind helm's back (drift)
  {"op": "reachable", "value": false|true}     Redfish answers 503, or not
  {"op": "card", "action": "restart"}          reboot the card alone

VM control is two commands, each run as `CMD start|stop|restart`: harbor
passes its VM launcher, the tests a script that records the calls. Every
change is appended to --log as one JSON object per line.

  bmc_sim.py --cert C --key K --port-file F --log L [--control SOCK]
             [--host-cmd CMD] [--card-cmd CMD] [--warm-reset keep|reset]
             [--state On|Off] [--time-scale X] [--user U --password P]
             [--attribute NAME=VALUE ...] [--no-uefi-http]
"""

import argparse
import base64
import json
import os
import random
import shlex
import socketserver
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

SYSTEM = "/redfish/v1/Systems/1"
RESET = SYSTEM + "/Actions/ComputerSystem.Reset"
BIOS = SYSTEM + "/Bios"
SETTINGS = BIOS + "/Settings"

# The attributes a Dell R640/R740 shows that helm reads or sets; harbor
# starts from these and --attribute overrides them.
DEFAULT_ATTRIBUTES = {
    "AcPwrRcvry": "Last",
    "AcPwrRcvryDelay": "Immediate",
    "AcPwrRcvryUserDelay": 60,
    "BootMode": "Uefi",
    "SecureBoot": "Enabled",
    "HttpDev1EnDis": "Enabled",
    "PxeDev1EnDis": "Disabled",
    "SriovGlobalEnable": "Enabled",
    "ProcVirtualization": "Enabled",
}
# iDRAC's limits on the user delay.
MIN_USER_DELAY_S = 60
MAX_USER_DELAY_S = 240
RANDOM_DELAY_MAX_S = 120
HOOK_TIMEOUT_S = 120


class HookFailed(Exception):
    """A VM command failed: the BMC reports the power change as failed."""


class Bmc:
    def __init__(self, args):
        self.lock = threading.RLock()
        self.user = args.user
        self.password = args.password
        self.uefi_http = not args.no_uefi_http
        self.log_path = args.log
        self.host_cmd = args.host_cmd
        self.card_cmd = args.card_cmd
        self.warm_reset = args.warm_reset
        self.time_scale = args.time_scale
        self.host = "Off"
        self.card = "Off"
        self.ac = True
        self.reachable = True
        self.last_on = args.state == "On"
        self.reset_cause = "Unknown"
        self.etag = 1
        self.override_enabled = "Disabled"
        self.override_target = "None"
        self.attributes = dict(DEFAULT_ATTRIBUTES)
        for a in args.attribute:
            name, _, value = a.partition("=")
            self.attributes[name] = int(value) if value.isdigit() else value
        self.pending = {}
        self.restore_timer = None
        if args.state == "On":
            self.boot("Unknown")

    # -- events and VMs ------------------------------------------------------

    def log(self, **event):
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, sort_keys=True) + "\n")

    def run_hook(self, cmd, vm, action):
        """Runs `CMD action`; raises HookFailed when it fails."""
        if not cmd:
            return
        try:
            r = subprocess.run(shlex.split(cmd) + [action], timeout=HOOK_TIMEOUT_S,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, check=False)
            code = r.returncode
            err = r.stderr.decode(errors="replace")[-400:]
        except subprocess.TimeoutExpired:
            code, err = "timeout", ""
        if code != 0:
            self.log(event="hook_failed", vm=vm, action=action, code=code, stderr=err)
            raise HookFailed(f"{vm} {action}")

    def card_power(self, action):
        """start, stop or restart the card VM; its state follows."""
        if action == "start" and self.card == "On":
            return
        if action == "stop" and self.card == "Off":
            return
        if action == "restart" and self.card == "Off":
            action = "start"
        self.run_hook(self.card_cmd, "card", action)
        self.card = "Off" if action == "stop" else "On"
        self.log(event="card", action=action)

    def apply_pending(self):
        """A staged BIOS job runs at boot, like a real one."""
        if self.pending:
            self.attributes.update(self.pending)
            self.log(event="bios_applied", attributes=self.pending)
            self.pending = {}
            self.etag += 1

    def boot(self, cause, restart=False):
        """The host starts or restarts: card power first, then the host VM."""
        source = "Hdd"
        if self.override_enabled in ("Once", "Continuous"):
            source = self.override_target
        if self.override_enabled == "Once":
            self.override_enabled = "Disabled"
            self.override_target = "None"
        self.apply_pending()
        if restart:
            # The slot stays powered through a warm reset; whether the card
            # resets with the host is the server's choice.
            if self.warm_reset == "reset":
                self.card_power("restart")
            self.run_hook(self.host_cmd, "host", "restart")
        else:
            self.card_power("start")
            try:
                self.run_hook(self.host_cmd, "host", "start")
            except HookFailed:
                # No host, no slot power.
                self.card_power("stop")
                raise
        self.host = "On"
        self.last_on = True
        self.reset_cause = cause
        self.etag += 1
        self.log(event="boot", source=source, cause=cause, restart=restart)

    def power_off(self, why):
        if self.host == "Off":
            return
        self.run_hook(self.host_cmd, "host", "stop")
        self.card_power("stop")
        self.host = "Off"
        self.etag += 1
        self.log(event="off", why=why)

    # -- AC ------------------------------------------------------------------

    def restore_delay_s(self):
        kind = self.attributes.get("AcPwrRcvryDelay", "Immediate")
        if kind == "User":
            d = int(self.attributes.get("AcPwrRcvryUserDelay", MIN_USER_DELAY_S))
            return max(MIN_USER_DELAY_S, min(MAX_USER_DELAY_S, d))
        if kind == "Random":
            return random.randint(0, RANDOM_DELAY_MAX_S)
        return 0

    def set_ac(self, present):
        with self.lock:
            if present == self.ac:
                return
            self.ac = present
            self.log(event="ac", present=present)
            if not present:
                if self.restore_timer:
                    self.restore_timer.cancel()
                    self.restore_timer = None
                was_on = self.host == "On"
                self.power_off("ac_lost")
                self.last_on = was_on
                return
            policy = self.attributes.get("AcPwrRcvry", "Last")
            if policy == "Off" or (policy == "Last" and not self.last_on):
                self.log(event="ac_restore", action="stay_off")
                return
            delay = self.restore_delay_s()
            self.log(event="ac_restore", action="power_on", delay_s=delay)
            self.restore_timer = threading.Timer(delay * self.time_scale, self.restore_boot)
            self.restore_timer.daemon = True
            self.restore_timer.start()

    def restore_boot(self):
        with self.lock:
            self.restore_timer = None
            if self.ac and self.host == "Off":
                try:
                    self.boot("PowerRestorePolicy")
                except HookFailed:
                    pass  # logged; the host stays off

    # -- Redfish documents ---------------------------------------------------

    def system(self):
        targets = ["None", "Pxe", "Hdd"] + (["UefiHttp"] if self.uefi_http else [])
        return {
            "@odata.id": SYSTEM,
            "Id": "1",
            "PowerState": self.host,
            "LastResetCause": self.reset_cause,
            "Bios": {"@odata.id": BIOS},
            "Boot": {
                "BootSourceOverrideEnabled": self.override_enabled,
                "BootSourceOverrideTarget": self.override_target,
                "BootSourceOverrideTarget@Redfish.AllowableValues": targets,
            },
            "Actions": {
                "#ComputerSystem.Reset": {
                    "target": RESET,
                    "ResetType@Redfish.AllowableValues": [
                        "On", "ForceOff", "ForceRestart", "GracefulShutdown"],
                }
            },
        }

    def bios(self):
        return {
            "@odata.id": BIOS,
            "Attributes": dict(self.attributes),
            "@Redfish.Settings": {"SettingsObject": {"@odata.id": SETTINGS}},
        }

    def settings(self):
        return {"@odata.id": SETTINGS, "Attributes": dict(self.pending)}

    def snapshot(self):
        return {
            "host": self.host, "card": self.card, "ac": self.ac,
            "reachable": self.reachable, "last_reset_cause": self.reset_cause,
            "attributes": dict(self.attributes), "pending": dict(self.pending),
            "override": [self.override_enabled, self.override_target],
            "restore_pending": self.restore_timer is not None,
        }

    def control(self, req):
        try:
            return self.control_op(req)
        except HookFailed as e:
            return {"ok": False, "error": f"VM command failed: {e}"}

    def control_op(self, req):
        op = req.get("op")
        with self.lock:
            if op == "state":
                return {"ok": True, "state": self.snapshot()}
            if op == "ac" and isinstance(req.get("present"), bool):
                self.set_ac(req["present"])
                return {"ok": True}
            if op == "set_attribute" and isinstance(req.get("name"), str):
                self.attributes[req["name"]] = req.get("value")
                self.etag += 1
                self.log(event="drift", name=req["name"], value=req.get("value"))
                return {"ok": True}
            if op == "reachable" and isinstance(req.get("value"), bool):
                self.reachable = req["value"]
                self.log(event="reachable", value=self.reachable)
                return {"ok": True}
            if op == "card" and req.get("action") == "restart":
                if self.card != "On":
                    return {"ok": False, "error": "card is off"}
                try:
                    self.card_power("restart")
                except HookFailed:
                    return {"ok": False, "error": "the card command failed"}
                return {"ok": True}
        return {"ok": False, "error": "bad request"}


def make_handler(bmc):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # quiet
            pass

        def reply(self, status, body=None, chunked=False, etag=False):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            if etag:
                self.send_header("ETag", f'W/"{bmc.etag}"')
            if chunked and data:
                self.send_header("Transfer-Encoding", "chunked")
            elif status != 204:
                self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            if chunked and data:
                half = len(data) // 2
                for part in (data[:half], data[half:]):
                    self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            elif status != 204:
                self.wfile.write(data)
            self.close_connection = True

        def admitted(self):
            if not bmc.reachable:
                self.reply(503, {"error": {"code": "Base.1.0.ServiceTemporarilyUnavailable"}})
                return False
            want = base64.b64encode(f"{bmc.user}:{bmc.password}".encode()).decode()
            if self.headers.get("Authorization") == "Basic " + want:
                return True
            bmc.log(event="denied", path=self.path)
            self.reply(401, {"error": {"code": "Base.1.0.AccessDenied"}})
            return False

        def body(self):
            n = int(self.headers.get("Content-Length", "0"))
            try:
                doc = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return None
            return doc if isinstance(doc, dict) else None

        def do_GET(self):
            if not self.admitted():
                return
            with bmc.lock:
                if self.path == "/redfish/v1/Systems":
                    self.reply(200, {"Members": [{"@odata.id": SYSTEM}],
                                     "Members@odata.count": 1}, chunked=True)
                elif self.path == SYSTEM:
                    self.reply(200, bmc.system(), etag=True)
                elif self.path == BIOS:
                    self.reply(200, bmc.bios(), etag=True)
                elif self.path == SETTINGS:
                    self.reply(200, bmc.settings())
                else:
                    self.reply(404, {"error": {"code": "Base.1.0.ResourceMissingAtURI"}})

        def do_PATCH(self):
            if not self.admitted():
                return
            doc = self.body()
            if doc is None:
                self.reply(400, {"error": {"code": "Base.1.0.MalformedJSON"}})
                return
            with bmc.lock:
                if self.path == SYSTEM:
                    self.patch_system(doc)
                elif self.path == SETTINGS:
                    self.patch_settings(doc)
                else:
                    self.reply(405, {})

        def patch_system(self, doc):
            if self.headers.get("If-Match") != f'W/"{bmc.etag}"':
                bmc.log(event="precondition_failed")
                self.reply(412, {"error": {"code": "Base.1.0.PreconditionFailed"}})
                return
            boot = doc.get("Boot", {})
            target = boot.get("BootSourceOverrideTarget", bmc.override_target)
            if target == "UefiHttp" and not bmc.uefi_http:
                self.reply(400, {"error": {"code": "Base.1.0.PropertyValueNotInList"}})
                return
            bmc.override_enabled = boot.get("BootSourceOverrideEnabled", bmc.override_enabled)
            bmc.override_target = target
            bmc.etag += 1
            bmc.log(event="override", enabled=bmc.override_enabled, target=target)
            self.reply(204)

        def patch_settings(self, doc):
            attrs = doc.get("Attributes")
            if not isinstance(attrs, dict) or not attrs:
                self.reply(400, {"error": {"code": "Base.1.0.PropertyMissing"}})
                return
            unknown = sorted(n for n in attrs if n not in bmc.attributes)
            if unknown:
                bmc.log(event="bios_refused", unknown=unknown)
                self.reply(400, {"error": {"code": "Base.1.0.PropertyUnknown",
                                           "message": ", ".join(unknown)}})
                return
            apply_time = doc.get("@Redfish.SettingsApplyTime", {}).get("ApplyTime", "OnReset")
            if apply_time != "OnReset":
                self.reply(400, {"error": {"code": "Base.1.0.PropertyValueNotInList"}})
                return
            bmc.pending.update(attrs)
            bmc.log(event="bios_staged", attributes=attrs)
            self.reply(204)

        def do_POST(self):
            if not self.admitted():
                return
            if self.path != RESET:
                self.reply(404, {})
                return
            doc = self.body() or {}
            kind = doc.get("ResetType")
            try:
                self.reset(kind)
            except HookFailed as e:
                self.reply(500, {"error": {"code": "Base.1.0.InternalError", "message": str(e)}})

        def reset(self, kind):
            with bmc.lock:
                bmc.log(event="reset", type=kind)
                if kind == "On":
                    if bmc.host == "On":
                        self.reply(409, {"error": {"code": "Base.1.0.ResourceInStandby"}})
                        return
                    if not bmc.ac:
                        self.reply(409, {"error": {"code": "Base.1.0.NoPower"}})
                        return
                    bmc.boot("PowerButton")
                elif kind in ("ForceOff", "GracefulShutdown"):
                    bmc.power_off(kind)
                    bmc.last_on = False
                elif kind == "ForceRestart":
                    if bmc.host != "On":
                        self.reply(409, {})
                        return
                    bmc.boot("PowerButton", restart=True)
                else:
                    self.reply(400, {})
                    return
            self.reply(204)

    return Handler


class QuietServer(HTTPServer):
    """Clients that hang up mid-handshake (a wrong pin) are expected."""

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, ssl.SSLError)):
            super().handle_error(request, client_address)


def control_server(bmc, path):
    class ControlHandler(socketserver.StreamRequestHandler):
        def handle(self):
            for line in self.rfile:
                try:
                    req = json.loads(line)
                    answer = bmc.control(req if isinstance(req, dict) else {})
                except ValueError:
                    answer = {"ok": False, "error": "bad json"}
                self.wfile.write(json.dumps(answer, sort_keys=True).encode() + b"\n")

    if os.path.exists(path):
        os.unlink(path)
    server = socketserver.ThreadingUnixStreamServer(path, ControlHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--port-file", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--control")
    p.add_argument("--host-cmd", default="")
    p.add_argument("--card-cmd", default="")
    p.add_argument("--warm-reset", choices=["keep", "reset"], default="keep")
    p.add_argument("--state", choices=["On", "Off"], default="Off")
    p.add_argument("--time-scale", type=float, default=1.0,
                   help="multiply AC recovery delays (tests use a small value)")
    p.add_argument("--user", default="admin")
    p.add_argument("--password", default="harbor-bmc")
    p.add_argument("--attribute", action="append", default=[], metavar="NAME=VALUE")
    p.add_argument("--no-uefi-http", action="store_true")
    args = p.parse_args()
    for a in args.attribute:
        if "=" not in a or not a.split("=", 1)[0]:
            p.error(f"--attribute {a!r}: want NAME=VALUE")

    bmc = Bmc(args)
    if args.control:
        control_server(bmc, args.control)
    server = QuietServer(("127.0.0.1", 0), make_handler(bmc))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    with open(args.port_file + ".tmp", "w", encoding="utf-8") as f:
        f.write(str(server.server_address[1]))
    # Renamed into place so the reader never sees a half-written port.
    os.replace(args.port_file + ".tmp", args.port_file)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
