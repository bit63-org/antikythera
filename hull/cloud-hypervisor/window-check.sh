#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Boots a small guest under the patched Cloud Hypervisor and checks the
# storage VM's memory windows (.kiro/specs/storage-vm-nvme/ task 2,
# docs/storage-vm-cloud-hypervisor.md):
#
#   1. two windows given at boot (--ivshmem twice) both appear, with their
#      sizes, and the guest reads and writes their backing files;
#   2. a third window is hot-added with ch-remote add-ivshmem;
#   3. a size that is not a power of two and a duplicate id are refused;
#   4. a window is removed (ch-remote remove-device), the guest sees it go,
#      and the same id is added again in its place;
#   5. the notify device given at boot (--notify, task 12) shows its BAR,
#      a store to a slot wired with ch-remote notify-set signals the
#      eventfd passed with it, an unwired slot and an unwired-again slot
#      signal nothing, and an out-of-range slot or unknown id is refused.
#
#   hull/cloud-hypervisor/window-check.sh [--bin DIR] [--kernel BZIMAGE]
#                                          [--work DIR]
#
# --bin     directory holding the patched cloud-hypervisor and ch-remote
#           (default: build.sh's output)
# --kernel  guest kernel bzImage (default: this host's /boot/vmlinuz)
# --work    scratch directory, kept for its logs (default: a new temporary
#           one, removed on success)
#
# Needs /dev/kvm, a static busybox (busybox-static), python3, cpio and
# gzip. Prints PASS/FAIL lines and exits non-zero on any failure.

# shellcheck disable=SC2015  # pass/fail always return 0

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=harbor/lib.sh
source "${here}/../../harbor/lib.sh"

bin="${CH_AK_DIR}"
kernel="/boot/vmlinuz-$(uname -r)"
work=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin) bin="$2"; shift 2 ;;
        --kernel) kernel="$2"; shift 2 ;;
        --work) work="$2"; shift 2 ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument '$1' (hull/cloud-hypervisor/window-check.sh --help)" ;;
    esac
done

boot_timeout_s=90
step_timeout_s=30
busybox="/bin/busybox"

[[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not usable by $(id -un)"
[[ -x "${bin}/cloud-hypervisor" && -x "${bin}/ch-remote" ]] ||
    die "no cloud-hypervisor and ch-remote in ${bin} (run hull/cloud-hypervisor/build.sh)"
[[ -r "${kernel}" ]] || die "cannot read the guest kernel ${kernel}"
[[ -x "${busybox}" ]] || die "${busybox} missing (apt install busybox-static)"
if ldd "${busybox}" >/dev/null 2>&1; then
    die "${busybox} is dynamically linked (apt install busybox-static)"
fi
for tool in python3 cpio gzip od; do
    command -v "${tool}" >/dev/null || die "${tool} not found"
done

keep_work=1
if [[ -z "${work}" ]]; then
    work="$(mktemp -d)"
    keep_work=0
fi
mkdir -p "${work}"
api="${work}/api.sock"
console="${work}/console.log"
ch_pid=""

passes=0
failures=0
pass() { echo "PASS  $*"; passes=$((passes + 1)); }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }

# shellcheck disable=SC2317,SC2329  # invoked by the EXIT trap
cleanup() {
    if [[ -n "${ch_pid}" ]] && kill -0 "${ch_pid}" 2>/dev/null; then
        kill "${ch_pid}" 2>/dev/null || true
        wait "${ch_pid}" 2>/dev/null || true
    fi
    if [[ "${keep_work}" -eq 0 && "${failures}" -eq 0 ]]; then
        rm -rf "${work}"
    else
        echo "window-check: logs kept in ${work}"
    fi
}
trap cleanup EXIT

finish() {
    echo "window-check: ${passes} passed, ${failures} failed"
    exit $((failures > 0))
}

# --- guest image ----------------------------------------------------------
# Cloud Hypervisor boots an uncompressed ELF vmlinux through PVH; find it
# in the bzImage the way scripts/extract-vmlinux does (as harbor/l1/
# l2-image.sh).
python3 -I - "${kernel}" "${work}/vmlinux" <<'PY' || die "could not extract an ELF vmlinux from ${kernel}"
import subprocess
import sys

data = open(sys.argv[1], "rb").read()
for magic, tool in [
    (b"\x28\xb5\x2f\xfd", ["zstd", "-q", "-d", "-c"]),
    (b"\x1f\x8b\x08", ["gzip", "-q", "-d", "-c"]),
    (b"\xfd7zXZ\x00", ["xz", "-q", "-d", "-c"]),
    (b"\x02\x21\x4c\x18", ["lz4", "-q", "-d", "-c"]),
]:
    pos = data.find(magic)
    while pos >= 0:
        try:
            out = subprocess.run(tool, input=data[pos:], capture_output=True).stdout
        except FileNotFoundError:
            break
        if out.startswith(b"\x7fELF"):
            open(sys.argv[2], "wb").write(out)
            sys.exit(0)
        pos = data.find(magic, pos + 1)
sys.exit(1)
PY

root="${work}/root"
rm -rf "${root}"
mkdir -p "${root}"/{bin,dev,proc,sys}
cp "${busybox}" "${root}/bin/busybox"
install -m 0755 "${here}/window-init.sh" "${root}/init"
(cd "${root}" && find . -print0 | cpio --null -o -H newc --quiet) | gzip -1 >"${work}/initramfs.cpio.gz"

# --- windows ----------------------------------------------------------------
# Each backing file starts with "AKWIN-<n>\0", which the guest reads as a
# little-endian u64 and writes back at offset 8.
make_window() {
    local file="$1" size="$2" n="$3"
    rm -f "${file}"
    truncate -s "${size}" "${file}"
    printf 'AKWIN-%d\0' "${n}" | dd of="${file}" conv=notrunc status=none
}
u64_at() { od -An -tx8 -j "$2" -N8 "$1" | tr -d ' '; }

make_window "${work}/w0" 2M 0
make_window "${work}/w1" 4M 1
make_window "${work}/w2" 2M 2
declare -A size_of=([w0]=$((2 << 20)) [w1]=$((4 << 20)) [w2]=$((2 << 20)))

# The marker lines after line $1 of the console that match $2, waiting up
# to $3 seconds for at least one.
wait_line() {
    local from="$1" pattern="$2" deadline=$((SECONDS + $3))
    while ((SECONDS < deadline)); do
        if tail -n "+$((from + 1))" "${console}" 2>/dev/null | grep -a -E "^GUEST: ${pattern}" | tr -d '\r'; then
            return 0
        fi
        kill -0 "${ch_pid}" 2>/dev/null || return 1
        sleep 0.2
    done
    return 1
}
lines() { wc -l <"${console}" 2>/dev/null || echo 0; }

declare -A bdf_of=()
# Checks the WINDOW lines after console line $1 for the windows named in
# the rest of the arguments: each one appears once with its size, shows
# its file's first u64, and its write-back reached the file.
check_windows() {
    local from="$1" name want got line bdf size value
    shift
    for name in "$@"; do
        want="$(u64_at "${work}/${name}" 0)"
        line=""
        while read -r line; do
            # GUEST: WINDOW <bdf> size=<n> value=<hex>
            value="${line##*value=}"
            [[ $((value)) -eq $((16#${want})) ]] && break
            line=""
        done < <(wait_line "${from}" "WINDOW " 1 || true)
        if [[ -z "${line}" ]]; then
            fail "${name}: the guest did not report a window holding its first u64 (${want})"
            continue
        fi
        bdf="$(awk '{print $3}' <<<"${line}")"
        size="$(sed -E 's/.* size=([0-9]+) .*/\1/' <<<"${line}")"
        bdf_of[${name}]="${bdf}"
        pass "${name}: guest sees it at ${bdf} and reads its backing file"
        [[ "${size}" -eq "${size_of[${name}]}" ]] &&
            pass "${name}: BAR2 is ${size} bytes" ||
            fail "${name}: BAR2 is ${size} bytes, want ${size_of[${name}]}"
        got="$(u64_at "${work}/${name}" 8)"
        [[ "${got}" == "${want}" ]] &&
            pass "${name}: the guest's store reached the backing file" ||
            fail "${name}: offset 8 of the file is ${got}, want ${want} (guest store lost)"
    done
}

# The ids in the running VM's ivshmem list, sorted, space separated.
ivshmem_ids() {
    "${bin}/ch-remote" --api-socket "${api}" info |
        python3 -I -c 'import json, sys; c = json.load(sys.stdin)["config"]; print(" ".join(sorted(d["id"] for d in (c.get("ivshmem") or []))))'
}

# --- 1. Boot with two windows ---------------------------------------------
"${bin}/cloud-hypervisor" \
    --api-socket "path=${api}" \
    --kernel "${work}/vmlinux" \
    --initramfs "${work}/initramfs.cpio.gz" \
    --cmdline "console=ttyS0 panic=-1 quiet" \
    --cpus boot=1 --memory size=512M \
    --serial "file=${console}" --console off \
    --ivshmem "path=${work}/w0,size=2M,id=win0" \
    --ivshmem "path=${work}/w1,size=4M,id=win1" \
    --notify "slots=8,id=ntf" \
    >"${work}/cloud-hypervisor.log" 2>&1 &
ch_pid=$!

if ! wait_line 0 "COUNT 2" "${boot_timeout_s}" >/dev/null; then
    fail "the guest did not report its two boot windows within ${boot_timeout_s}s"
    tail -n 30 "${console}" "${work}/cloud-hypervisor.log" 2>/dev/null || true
    finish
fi
pass "guest booted with two windows given at boot"
check_windows 0 w0 w1

# --- 2. Hot-add a third ---------------------------------------------------
from="$(lines)"
if "${bin}/ch-remote" --api-socket "${api}" add-ivshmem "path=${work}/w2,size=2M,id=win2" \
        >"${work}/add-win2.log" 2>&1; then
    pass "win2: add-ivshmem accepted"
    if wait_line "${from}" "COUNT 3" "${step_timeout_s}" >/dev/null; then
        pass "win2: the guest found the hot-added window"
        check_windows "${from}" w2
    else
        fail "win2: the guest did not see the hot-added window"
    fi
else
    fail "win2: add-ivshmem failed: $(cat "${work}/add-win2.log")"
fi

# --- 3. Refusals ------------------------------------------------------------
make_window "${work}/w3" 4M 3
if "${bin}/ch-remote" --api-socket "${api}" add-ivshmem "path=${work}/w3,size=3M,id=win3" \
        >"${work}/add-win3.log" 2>&1; then
    fail "a 3M window was accepted (sizes must be powers of two)"
else
    pass "a 3M window is refused"
fi
if "${bin}/ch-remote" --api-socket "${api}" add-ivshmem "path=${work}/w3,size=4M,id=win1" \
        >"${work}/add-dup.log" 2>&1; then
    fail "a second window with id win1 was accepted"
else
    pass "a duplicate id is refused"
fi
ids="$(ivshmem_ids)"
[[ "${ids}" == "win0 win1 win2" ]] && pass "the VM's config lists win0 win1 win2" ||
    fail "the VM's config lists '${ids}', want 'win0 win1 win2'"

# --- 4. Remove one and add it back --------------------------------------
from="$(lines)"
if "${bin}/ch-remote" --api-socket "${api}" remove-device win0 >"${work}/remove-win0.log" 2>&1; then
    pass "win0: remove-device accepted"
    if wait_line "${from}" "GONE ${bdf_of[w0]:-none}" "${step_timeout_s}" >/dev/null &&
        wait_line "${from}" "COUNT 2" 1 >/dev/null; then
        pass "win0: the guest saw it go"
    else
        fail "win0: the guest still has it after remove-device"
    fi
else
    fail "win0: remove-device failed: $(cat "${work}/remove-win0.log")"
fi
ids="$(ivshmem_ids)"
[[ "${ids}" == "win1 win2" ]] && pass "the VM's config lists win1 win2" ||
    fail "the VM's config lists '${ids}', want 'win1 win2'"

# The removed window gave back its guest address range and its mapping, so
# the same id and file go in again.
make_window "${work}/w0" 2M 4
from="$(lines)"
if "${bin}/ch-remote" --api-socket "${api}" add-ivshmem "path=${work}/w0,size=2M,id=win0" \
        >"${work}/readd-win0.log" 2>&1; then
    pass "win0: added again after removal"
    if wait_line "${from}" "COUNT 3" "${step_timeout_s}" >/dev/null; then
        check_windows "${from}" w0
    else
        fail "win0: the guest did not see it come back"
    fi
else
    fail "win0: add-ivshmem after removal failed: $(cat "${work}/readd-win0.log")"
fi

# --- 5. Notify slots -------------------------------------------------------
if notify_line="$(wait_line 0 "NOTIFY " 1)"; then
    size="${notify_line##*size=}"
    [[ "${size}" -eq 4096 ]] && pass "notify: the guest sees the device, BAR0 ${size} bytes" ||
        fail "notify: BAR0 is ${size} bytes, want 4096 (8 slots, at least a page)"
else
    fail "notify: the guest did not find the notify device"
fi
# One eventfd, kept across the steps; the guest is asked to ring through
# win1's offset-16 word. Prints PASS/FAIL lines of its own.
notify_result="$(python3 -I - "${bin}/ch-remote" "${api}" "${work}/w1" "${console}" \
    "${step_timeout_s}" 2>&1 <<'PY'
import os
import select
import struct
import subprocess
import sys
import time

ch_remote, api, window, console, step = sys.argv[1:6]
step = float(step)
efd = os.eventfd(0, os.EFD_NONBLOCK)


def notify_set(spec, fd=None):
    args = [ch_remote, "--api-socket", api, "notify-set", spec + (f",fd={fd}" if fd is not None else "")]
    return subprocess.run(args, pass_fds=[fd] if fd is not None else [], capture_output=True).returncode == 0


def ring(slot):
    seen = open(console, "rb").read().count(f"GUEST: RANG {slot}".encode())
    with open(window, "r+b") as f:
        f.seek(16)
        f.write(struct.pack("<Q", slot + 1))
    deadline = time.monotonic() + step
    while time.monotonic() < deadline:
        if open(console, "rb").read().count(f"GUEST: RANG {slot}".encode()) > seen:
            return True
        time.sleep(0.1)
    return False


def fired(wait):
    if not select.select([efd], [], [], wait)[0]:
        return False
    os.eventfd_read(efd)
    return True


def check(ok, what):
    print(("PASS  " if ok else "FAIL  ") + what)


check(notify_set("id=ntf,slot=3", efd), "notify: slot 3 wired to an eventfd")
check(ring(3) and fired(step), "notify: a store to slot 3 signals its eventfd")
check(ring(5) and not fired(1), "notify: a store to unwired slot 5 signals nothing")
check(notify_set("id=ntf,slot=3"), "notify: slot 3 unwired")
check(ring(3) and not fired(1), "notify: slot 3 signals nothing once unwired")
check(not notify_set("id=ntf,slot=8", efd), "notify: slot 8 of 8 is refused")
check(not notify_set("id=nope,slot=0", efd), "notify: an unknown id is refused")
PY
)" || true
while read -r line; do
    case "${line}" in
        PASS*) pass "${line#PASS  }" ;;
        FAIL*) fail "${line#FAIL  }" ;;
        *) [[ -n "${line}" ]] && fail "notify check: ${line}" ;;
    esac
done <<<"${notify_result}"

kill -0 "${ch_pid}" 2>/dev/null && pass "Cloud Hypervisor is still running" ||
    fail "Cloud Hypervisor exited: $(tail -n 5 "${work}/cloud-hypervisor.log")"
finish
