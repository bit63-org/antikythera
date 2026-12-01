#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# harbor's Redfish case (.kiro/specs/dpu-profiles/ Requirement 8.1, task 4):
# ak-bmc-power, which is helm's own RedfishPower and TlsTransport, against
# harbor/redfish_mock.py over real TLS on loopback. Checks that helm
#
#   - authenticates the BMC by certificate pin and by CA and IP SAN, and
#     refuses a wrong pin or CA;
#   - asks for a one-shot UEFI HTTP boot before every power-on and restart,
#     so the host boots from helm and nothing else;
#   - leaves a running host alone on power-on and an off host alone on
#     power-off;
#   - reports wrong credentials, and a BMC that cannot HTTP boot, as errors.
#
#   redfish_harbor.sh AK_BMC_POWER PYTHON MOCK

set -euo pipefail

tool="$1"
python="$2"
mock="$3"

work="$(mktemp -d)"
mock_pid=""
cleanup() {
    if [[ -n "$mock_pid" ]]; then
        kill "$mock_pid" 2>/dev/null || true
        wait "$mock_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# A CA, and a BMC certificate it issued for 127.0.0.1; a second, unrelated CA.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=harbor-bmc-ca -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=other-ca -keyout "$work/other.key" -out "$work/other.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=bmc -keyout "$work/bmc.key" -out "$work/bmc.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\n' >"$work/ext"
openssl x509 -req -in "$work/bmc.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
    -CAcreateserial -days 2 -extfile "$work/ext" -out "$work/bmc.pem" 2>/dev/null
pin="sha256:$(openssl x509 -in "$work/bmc.pem" -outform der | sha256sum | cut -d' ' -f1)"
wrong_pin="sha256:$(printf '%064d' 0)"

start_mock() {
    rm -f "$work/port" "$work/log"
    : >"$work/log"
    "$python" "$mock" --cert "$work/bmc.pem" --key "$work/bmc.key" \
        --port-file "$work/port" --log "$work/log" "$@" &
    mock_pid=$!
    for _ in $(seq 100); do
        [[ -s "$work/port" ]] && break
        sleep 0.1
    done
    [[ -s "$work/port" ]] || fail "the Redfish mock did not start"
    port="$(cat "$work/port")"
}

stop_mock() {
    kill "$mock_pid"
    wait "$mock_pid" 2>/dev/null || true
    mock_pid=""
}

export AK_BMC_USER=admin
export AK_BMC_PASSWORD=harbor-bmc

bmc() {
    "$tool" --redfish "127.0.0.1:$port" --timeout 10 "$@"
}

expect_status() {
    local got
    got="$(bmc --pin "$pin" status)"
    [[ "$got" == "$1" ]] || fail "status: want $1, got $got"
}

# The events the mock logged, one compact line each.
events() {
    "$python" -c '
import json, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    print(" ".join(str(e[k]) for k in sorted(e)))
' "$work/log"
}

start_mock

# Trust: pin, CA with the address checked, and refusals.
expect_status off
[[ "$(bmc --ca "$work/ca.pem" status)" == off ]] || fail "CA-verified status"
if bmc --pin "$wrong_pin" status 2>"$work/err"; then fail "a wrong pin was accepted"; fi
grep -q "TLS failure" "$work/err" || fail "wrong pin: $(cat "$work/err")"
if bmc --ca "$work/other.pem" status 2>"$work/err"; then fail "a wrong CA was accepted"; fi
grep -q "TLS failure" "$work/err" || fail "wrong CA: $(cat "$work/err")"
if bmc status 2>/dev/null; then fail "no trust anchor was accepted"; fi

# Power on: a one-shot UEFI HTTP override, then On; the host boots from it.
bmc --pin "$pin" on
expect_status on
[[ "$(events)" == "$(printf '%s\n' \
    'Once override UefiHttp' \
    'reset On' \
    'boot UefiHttp')" ]] || fail "power on: $(events)"

# Already on: nothing sent (the mock would answer On with 409).
: >"$work/log"
bmc --pin "$pin" on
[[ -z "$(events)" ]] || fail "power on of a running host: $(events)"

# Restart boots from helm again.
bmc --pin "$pin" restart
[[ "$(events)" == "$(printf '%s\n' \
    'Once override UefiHttp' \
    'reset ForceRestart' \
    'boot UefiHttp')" ]] || fail "restart: $(events)"

# Power off holds the host; a second power off sends nothing.
: >"$work/log"
bmc --pin "$pin" off
expect_status off
bmc --pin "$pin" off
[[ "$(events)" == "reset ForceOff" ]] || fail "power off: $(events)"

# Wrong password.
if AK_BMC_PASSWORD=wrong bmc --pin "$pin" status 2>"$work/err"; then
    fail "a wrong password was accepted"
fi
grep -q denied "$work/err" || fail "wrong password: $(cat "$work/err")"
stop_mock

# A BMC that cannot UEFI HTTP boot is refused before any reset.
start_mock --no-uefi-http
if bmc --pin "$pin" on 2>"$work/err"; then fail "powered on without HTTP boot"; fi
grep -q "no UEFI HTTP boot" "$work/err" || fail "no HTTP boot: $(cat "$work/err")"
[[ -z "$(events)" ]] || fail "no HTTP boot sent: $(events)"
# Unless the override is turned off on purpose.
bmc --pin "$pin" --no-http-boot on
[[ "$(events)" == "$(printf '%s\n' 'reset On' 'boot Hdd')" ]] || fail "no override: $(events)"
stop_mock

echo "redfish harbor case: ok"
