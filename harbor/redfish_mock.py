#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""A Redfish BMC stand-in for harbor (.kiro/specs/dpu-profiles/ Requirement
8.1, task 4).

Serves one ComputerSystem over HTTPS the way a server's BMC does, enough
for helm's RedfishPower and ak-bmc-power:

  GET   /redfish/v1/Systems                 the collection (sent chunked)
  GET   /redfish/v1/Systems/1               PowerState, Boot, the Reset target, an ETag
  PATCH /redfish/v1/Systems/1               Boot override; If-Match must equal the ETag
  POST  .../Actions/ComputerSystem.Reset    On, ForceOff, ForceRestart, GracefulShutdown

It behaves like the BMCs helm meets: HTTP Basic authentication, 409 for On
when already on (iDRAC does this), a one-shot override consumed by the next
boot, and every connection closed after one reply. Each state change is
appended to --log as one JSON object per line, so a test can check what
helm asked for and in which order.

  redfish_mock.py --cert C --key K --port-file F --log L [--user U --password P]
                  [--no-uefi-http] [--state On|Off]
"""

import argparse
import base64
import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

SYSTEM = "/redfish/v1/Systems/1"
RESET = SYSTEM + "/Actions/ComputerSystem.Reset"


class Bmc:
    def __init__(self, args):
        self.user = args.user
        self.password = args.password
        self.uefi_http = not args.no_uefi_http
        self.state = args.state
        self.etag = 1
        self.override_enabled = "Disabled"
        self.override_target = "None"
        self.log_path = args.log

    def log(self, **event):
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, sort_keys=True) + "\n")

    def boot(self):
        """The host starts: from the override if one is set, else its disk."""
        source = "Hdd"
        if self.override_enabled in ("Once", "Continuous"):
            source = self.override_target
        if self.override_enabled == "Once":
            self.override_enabled = "Disabled"
            self.override_target = "None"
            self.etag += 1
        self.state = "On"
        self.log(event="boot", source=source)

    def system(self):
        targets = ["None", "Pxe", "Hdd"] + (["UefiHttp"] if self.uefi_http else [])
        return {
            "@odata.id": SYSTEM,
            "Id": "1",
            "PowerState": self.state,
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

        def authorized(self):
            want = base64.b64encode(f"{bmc.user}:{bmc.password}".encode()).decode()
            if self.headers.get("Authorization") == "Basic " + want:
                return True
            bmc.log(event="denied", path=self.path)
            self.reply(401, {"error": {"code": "Base.1.0.AccessDenied"}})
            return False

        def body(self):
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            if not self.authorized():
                return
            if self.path == "/redfish/v1/Systems":
                self.reply(200, {"Members": [{"@odata.id": SYSTEM}],
                                 "Members@odata.count": 1}, chunked=True)
            elif self.path == SYSTEM:
                self.reply(200, bmc.system(), etag=True)
            else:
                self.reply(404, {"error": {"code": "Base.1.0.ResourceMissingAtURI"}})

        def do_PATCH(self):
            if not self.authorized():
                return
            if self.path != SYSTEM:
                self.reply(404, {})
                return
            if self.headers.get("If-Match") != f'W/"{bmc.etag}"':
                bmc.log(event="precondition_failed")
                self.reply(412, {"error": {"code": "Base.1.0.PreconditionFailed"}})
                return
            boot = self.body().get("Boot", {})
            target = boot.get("BootSourceOverrideTarget", bmc.override_target)
            if target == "UefiHttp" and not bmc.uefi_http:
                self.reply(400, {"error": {"code": "Base.1.0.PropertyValueNotInList"}})
                return
            bmc.override_enabled = boot.get("BootSourceOverrideEnabled", bmc.override_enabled)
            bmc.override_target = target
            bmc.etag += 1
            bmc.log(event="override", enabled=bmc.override_enabled, target=target)
            self.reply(204)

        def do_POST(self):
            if not self.authorized():
                return
            if self.path != RESET:
                self.reply(404, {})
                return
            kind = self.body().get("ResetType")
            bmc.log(event="reset", type=kind)
            if kind == "On":
                if bmc.state == "On":
                    self.reply(409, {"error": {"code": "Base.1.0.ResourceInStandby"}})
                    return
                bmc.boot()
            elif kind == "ForceOff":
                bmc.state = "Off"
            elif kind == "GracefulShutdown":
                bmc.state = "Off"
            elif kind == "ForceRestart":
                if bmc.state != "On":
                    self.reply(409, {})
                    return
                bmc.boot()
            else:
                self.reply(400, {})
                return
            self.reply(204)

    return Handler


class QuietServer(HTTPServer):
    """Clients that hang up mid-handshake (the wrong-pin case) are expected."""

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, ssl.SSLError)):
            super().handle_error(request, client_address)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--port-file", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--user", default="admin")
    p.add_argument("--password", default="harbor-bmc")
    p.add_argument("--no-uefi-http", action="store_true")
    p.add_argument("--state", choices=["On", "Off"], default="Off")
    args = p.parse_args()

    bmc = Bmc(args)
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
