#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Finds the server models that get a kvm installer, and checks the
arguments each one puts on its installer's command line
(.kiro/specs/host-model-profiles/ task 14).

A kvm host's installer UKI carries ak-host-install's arguments on its
command line, and those name one model's helm disk, so a release has one
installer per kvm model. A model is a kvm model when its hull.conf says
`profile kvm`; every kvm model must have models/<name>/installer.args.

installer.args holds ak-host-install's arguments, whitespace separated,
with `#` comments and blank lines allowed:

    --disk DEV          required, once: the helm disk, a /dev path
    --check-device BDF  optional, repeatable: a PCI function that must be
                        alone in its IOMMU group (the helm disk's
                        controller, the control port: hull.conf's
                        helm-disk and helm-control-port)

Nothing else: the other options (--payload, --keep-store, --no-mount,
--no-poweroff) belong to one install or to tests, not to a model, and
the command line is measured into PCR 11, so it holds only what the
model needs.

Usage: installer_models.py MODELS_DIR OUT_DIR
Writes OUT_DIR/<name>.args (one argument per line) for each kvm model
and prints the models' names, sorted, one per line. Exits 1, saying why,
when a kvm model has no installer.args or a bad one, or when there is no
kvm model at all.
"""

import os
import re
import sys

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")
DISK = re.compile(r"^/dev/[A-Za-z0-9][A-Za-z0-9/._:-]*$")
BDF = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")


class BadModel(Exception):
    pass


def tokens(path):
    out = []
    with open(path, encoding="ascii") as f:
        for line in f:
            line = line.split("#", 1)[0]
            out.extend(line.split())
    return out


def is_kvm(hull_conf):
    with open(hull_conf, encoding="ascii") as f:
        for line in f:
            words = line.split("#", 1)[0].split()
            if words == ["profile", "kvm"]:
                return True
    return False


def check_args(name, path):
    """ak-host-install's arguments from PATH, checked; BadModel if not."""
    try:
        words = tokens(path)
    except (OSError, UnicodeDecodeError) as e:
        raise BadModel(f"{name}: {path}: {e}") from e
    args = []
    disk = None
    devices = set()
    i = 0
    while i < len(words):
        opt = words[i]
        if opt not in ("--disk", "--check-device"):
            raise BadModel(f"{name}: installer.args: {opt}: only --disk and --check-device belong to a model")
        if i + 1 >= len(words):
            raise BadModel(f"{name}: installer.args: {opt} needs a value")
        value = words[i + 1]
        if opt == "--disk":
            if disk is not None:
                raise BadModel(f"{name}: installer.args: --disk given twice")
            if not DISK.match(value) or "/../" in value + "/" or "/./" in value + "/":
                raise BadModel(f"{name}: installer.args: --disk {value}: not a /dev path")
            disk = value
        else:
            if not BDF.match(value):
                raise BadModel(f"{name}: installer.args: --check-device {value}: not a PCI address "
                               "(dddd:bb:dd.f, lower case)")
            if value in devices:
                raise BadModel(f"{name}: installer.args: --check-device {value} given twice")
            devices.add(value)
        args += [opt, value]
        i += 2
    if disk is None:
        raise BadModel(f"{name}: installer.args: --disk is required (the model's helm disk)")
    return args


def kvm_models(models_dir):
    """{name: [arg, ...]} for every kvm model under MODELS_DIR."""
    found = {}
    for name in sorted(os.listdir(models_dir)):
        d = os.path.join(models_dir, name)
        hull_conf = os.path.join(d, "hull.conf")
        if not os.path.isfile(hull_conf):
            continue
        if not NAME.match(name):
            raise BadModel(f"{name}: not a model name (1 to 24 of [a-z0-9-], not starting with -)")
        args_file = os.path.join(d, "installer.args")
        if not is_kvm(hull_conf):
            if os.path.exists(args_file):
                raise BadModel(f"{name}: installer.args on a model that is not `profile kvm`: "
                               "only kvm hosts boot ak-host-install")
            continue
        if not os.path.isfile(args_file):
            raise BadModel(f"{name}: a kvm model needs installer.args (its helm disk for ak-host-install)")
        found[name] = check_args(name, args_file)
    if not found:
        raise BadModel(f"{models_dir}: no kvm model (hull.conf `profile kvm`), so no installer to build")
    return found


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: installer_models.py MODELS_DIR OUT_DIR\n")
        return 2
    try:
        found = kvm_models(argv[1])
    except BadModel as e:
        sys.stderr.write(f"installer_models: {e}\n")
        return 1
    os.makedirs(argv[2], exist_ok=True)
    for name, args in found.items():
        with open(os.path.join(argv[2], name + ".args"), "w", encoding="ascii") as f:
            f.write("".join(a + "\n" for a in args))
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
