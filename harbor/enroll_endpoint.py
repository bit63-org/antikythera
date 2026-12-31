#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""harbor's stand-in for kythira metal's enrollment endpoint.

hull-host-agent task 13e: harbor/kvm.sh's service VM case boots a kvm host
whose helm is not yet enrolled, so that hull starts with no server ID and
takes its frame later with no reboot (Requirement 12.4). helm enrolls here
as it would with kythira metal (helm/enrollment_wire.hpp):

  POST /v1/enroll/begin   helm's EK and AK; answered with a credential
                          only that EK can activate for that AK, made by
                          ak-harbor-enroll (the TPM half), and a nonce.
                          A begin as server 0 (a helm.conf with no
                          server-id, server-provisioning Requirement 2.5)
                          is taken as --server-id, the one server this
                          stand-in knows, and the challenge names it as
                          kythira metal's does ("host_id")
  POST /v1/enroll/finish  the activated credential and a CSR; answered
                          with a certificate the run's CA signs, naming
                          urn:antikythera:server:N and DNS:server-N, which
                          the test controller takes for helm's link
  POST /v1/enroll/renew/begin, /v1/enroll/renew/finish
                          an enrolled helm's renewal (it renews its
                          attestation when hull reports PROVISIONED): a
                          fresh nonce, then a new certificate for its CSR

Until --gate FILE exists every begin is refused (503, error
"enrollment_closed"), so harbor sees hull run unprovisioned first; helm
retries with its back-off. Renewal is refused: harbor's certificates
outlive a run. The quote and the TLS key's certification are not checked:
harbor's helm has a software attestation element, and kythira's own tests
check them.

Usage:
  enroll_endpoint.py --listen HOST:PORT --cert PEM --key PEM --ca PEM
      --ca-key PEM --tool ak-harbor-enroll --server-id N --gate FILE
      --work DIR

TLS with --cert/--key and no client certificate (helm has none yet). One
line per request on stdout, each starting "enroll: ".
"""

import argparse
import base64
import datetime
import http.server
import json
import os
import ssl
import subprocess
import sys
import threading

MAX_BODY = 64 * 1024


def log(line):
    print(f"enroll: {line}", flush=True)


class Endpoint:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.secrets = {}  # host_id -> the credential finish must carry
        self.issued = 0
        self.renewals = set()  # hosts with a renewal begun

    def refuse(self, status, error, message):
        log(f"refused: {error}: {message}")
        return status, {"error": error, "message": message}

    def begin(self, body):
        try:
            host = json.loads(body)["host_id"]
        except (ValueError, KeyError, TypeError):
            return self.refuse(400, "bad_request", "begin without host_id")
        found = host == 0
        if found:
            host = self.args.server_id
        if host != self.args.server_id:
            return self.refuse(403, "unknown_host", f"host {host} is not server {self.args.server_id}")
        if not os.path.exists(self.args.gate):
            return self.refuse(503, "enrollment_closed", f"server {host} is not admitted yet")
        secret_file = os.path.join(self.args.work, f"secret-{host}")
        r = subprocess.run([self.args.tool, "challenge", secret_file], input=body,
                           capture_output=True, timeout=30, check=False)
        if r.returncode != 0:
            return self.refuse(400, "bad_request", r.stderr.decode(errors="replace").strip())
        with open(secret_file, encoding="ascii") as f:
            secret = f.read().strip()
        with self.lock:
            self.secrets[host] = secret
        challenge = json.loads(r.stdout)
        if found:
            challenge["host_id"] = host
        log(f"begin from server {host}{' (found by its EK)' if found else ''}: challenge sent")
        return 200, challenge

    def finish(self, body):
        try:
            req = json.loads(body)
            host = req["host_id"]
            credential = req["credential"]
            csr = req["csr"]
        except (ValueError, KeyError, TypeError):
            return self.refuse(400, "bad_request", "finish without host_id, credential or csr")
        with self.lock:
            secret = self.secrets.pop(host, None)
        if secret is None:
            return self.refuse(409, "no_challenge", f"server {host} has no challenge outstanding")
        if credential != secret:
            return self.refuse(403, "bad_credential", f"server {host}'s credential is not the secret")
        cert = self.sign(host, csr)
        if cert is None:
            return self.refuse(400, "bad_csr", f"server {host}'s CSR could not be signed")
        with self.lock:
            self.issued += 1
        log(f"issued a certificate for server {host} (credential activated)")
        return 200, cert

    def renew_begin(self, body):
        """An enrolled helm's renewal (on PROVISIONED, say): no credential,
        only a fresh nonce for the quote."""
        try:
            host = json.loads(body)["host_id"]
        except (ValueError, KeyError, TypeError):
            return self.refuse(400, "bad_request", "renew begin without host_id")
        if host != self.args.server_id:
            return self.refuse(403, "unknown_host", f"host {host} is not server {self.args.server_id}")
        with self.lock:
            if self.issued == 0:
                return self.refuse(409, "not_enrolled", f"server {host} has not enrolled")
            self.renewals.add(host)
        log(f"renew begin from server {host}: nonce sent")
        return 200, {"nonce": base64.b64encode(os.urandom(32)).decode("ascii"),
                     "pcrs": [11], "expires_in": 600}

    def renew_finish(self, body):
        try:
            req = json.loads(body)
            host = req["host_id"]
            csr = req["csr"]
        except (ValueError, KeyError, TypeError):
            return self.refuse(400, "bad_request", "renew finish without host_id or csr")
        with self.lock:
            if host not in self.renewals:
                return self.refuse(409, "no_challenge", f"server {host} has no renewal outstanding")
            self.renewals.discard(host)
        cert = self.sign(host, csr)
        if cert is None:
            return self.refuse(400, "bad_csr", f"server {host}'s CSR could not be signed")
        log(f"renewed server {host}'s certificate")
        return 200, cert

    def sign(self, host, csr):
        work = self.args.work
        csr_path = os.path.join(work, f"server-{host}.csr")
        leaf_path = os.path.join(work, f"server-{host}.pem")
        ext_path = os.path.join(work, f"server-{host}.ext")
        with open(csr_path, "w", encoding="ascii") as f:
            f.write(csr)
        with open(ext_path, "w", encoding="ascii") as f:
            f.write(f"subjectAltName=URI:urn:antikythera:server:{host},DNS:server-{host}\n"
                    "extendedKeyUsage=clientAuth\n")
        r = subprocess.run(["openssl", "x509", "-req", "-in", csr_path, "-CA", self.args.ca,
                            "-CAkey", self.args.ca_key, "-CAcreateserial", "-days", "30",
                            "-out", leaf_path, "-extfile", ext_path],
                           capture_output=True, timeout=30, check=False)
        if r.returncode != 0:
            log(f"openssl x509 -req: {r.stderr.decode(errors='replace').strip()}")
            return None
        end = subprocess.run(["openssl", "x509", "-in", leaf_path, "-noout", "-enddate"],
                             capture_output=True, text=True, timeout=30, check=True).stdout
        not_after = datetime.datetime.strptime(end.strip().split("=", 1)[1],
                                               "%b %d %H:%M:%S %Y %Z")
        with open(leaf_path, encoding="ascii") as f:
            leaf = f.read()
        return {"certificate": leaf, "chain": "",
                "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ")}


def handler_for(endpoint):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002 (the base class's name)
            pass

        def reply(self, status, obj):
            data = json.dumps(obj, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def do_POST(self):  # noqa: N802 (the base class's name)
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self.reply(*endpoint.refuse(411, "bad_request", "no Content-Length"))
                return
            if length < 0 or length > MAX_BODY:
                self.reply(*endpoint.refuse(413, "bad_request", "body too large"))
                return
            body = self.rfile.read(length)
            if self.path == "/v1/enroll/begin":
                self.reply(*endpoint.begin(body))
            elif self.path == "/v1/enroll/finish":
                self.reply(*endpoint.finish(body))
            elif self.path == "/v1/enroll/renew/begin":
                self.reply(*endpoint.renew_begin(body))
            elif self.path == "/v1/enroll/renew/finish":
                self.reply(*endpoint.renew_finish(body))
            else:
                self.reply(*endpoint.refuse(404, "not_found", f"{self.path} is not served here"))

    return Handler


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("--listen", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--ca", required=True)
    p.add_argument("--ca-key", required=True)
    p.add_argument("--tool", required=True)
    p.add_argument("--server-id", type=int, required=True)
    p.add_argument("--gate", required=True)
    p.add_argument("--work", required=True)
    args = p.parse_args()
    host, _, port = args.listen.rpartition(":")
    os.makedirs(args.work, mode=0o700, exist_ok=True)
    endpoint = Endpoint(args)
    server = http.server.ThreadingHTTPServer((host, int(port)), handler_for(endpoint))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    log(f"listening on {host}:{server.server_address[1]} for server {args.server_id}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
