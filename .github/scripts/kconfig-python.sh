#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Prints a Python with kconfiglib for -DPython3_EXECUTABLE=, so a CI job
# can configure with -DAK_KCONFIG=configs/<name>_defconfig
# (.kiro/specs/cardless-host-option/ task 3). A venv, not pip --user: the
# ARC runner image's Python is externally managed (PEP 668). Needs the
# python3-venv package. Reuses the venv when a step runs it twice.
set -euo pipefail

venv="${RUNNER_TEMP:-/tmp}/kconfig-venv"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ ! -x "${venv}/bin/python3" ]] || ! "${venv}/bin/python3" -c "import kconfiglib" 2>/dev/null; then
    python3 -m venv "${venv}" >&2
    "${venv}/bin/pip" install -q -r "${repo}/scripts/kconfig/requirements.txt" >&2
fi
echo "${venv}/bin/python3"
