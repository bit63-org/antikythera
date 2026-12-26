#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""harbor's metal boot layer for the bluefield2 mode: a read-only object store.

The card's helm fetches the host image the controller assigned from its
boot stores (helm/release_fetch.hpp) with path-style S3 GETs, anonymous
when its store file has no keys. This serves ROOT the same way: a GET of
/BUCKET/KEY returns ROOT/BUCKET/KEY, anything missing is a 404 (helm then
reads the whole image instead of a release), and nothing can be written.
`harbor/bluefield2.sh hull-boot` puts the hull UKI at
ROOT/images/v1/images/<sha256>/data, where helm looks for the image the
controller's boot_image record names.

It listens on 127.0.0.1 at an ephemeral port, written to --port-file once
bound; the card reaches it through QEMU's user network at 10.0.2.102:80
(harbor/bf2/vm.sh and fwd.py). Each request is logged to --log.

Usage: boot_layer.py --root DIR --port-file FILE [--log FILE]
"""

import argparse
import functools
import http.server
import os
import sys


class Handler(http.server.SimpleHTTPRequestHandler):
    # Keep-alive with a Content-Length on every answer, as an S3 endpoint.
    protocol_version = "HTTP/1.1"

    def list_directory(self, path):
        self.send_error(404)
        return None

    def log_message(self, format, *args):  # noqa: A002 (the base class's name)
        log = self.server.log
        if log is not None:
            log.write("%s\n" % (format % args))
            log.flush()

    def do_PUT(self):  # noqa: N802 (http.server's naming)
        self.send_error(403)

    def do_POST(self):  # noqa: N802
        self.send_error(403)

    def do_DELETE(self):  # noqa: N802
        self.send_error(403)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--port-file", required=True)
    ap.add_argument("--log")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.root):
        print(f"{args.root}: not a directory", file=sys.stderr)
        return 2
    handler = functools.partial(Handler, directory=args.root)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.log = open(args.log, "a", encoding="utf-8") if args.log else None
    tmp = args.port_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(f"{server.server_address[1]}\n")
    os.replace(tmp, args.port_file)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
