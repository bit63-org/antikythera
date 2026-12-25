#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# ak-helm on the bluefield2 profile (.kiro/specs/dpu-profiles/ tasks 3-5,
# bluefield2-control-card tasks 3-4), in a network namespace: the host
# port and the mailbox function are veth ends, the card's checks are
# harbor's files, and the BMC is harbor/redfish_mock.py over TLS. Checks
# that helm
#
#   - seals the operator's BMC credentials file into its store and removes
#     it, and on the next start runs from the stored credentials alone;
#   - opens the Ethernet mailbox and HTTP Boot on their interfaces;
#   - never powers the host off: with no hull image the host stays parked,
#     so the BMC sees no reset at all;
#   - on a card that fails its checks enrolls nothing, opens no mailbox
#     and does not serve HTTP Boot;
#   - refuses to start with no credentials anywhere;
#   - pets the card's watchdog, and refuses card images on a card whose
#     eMMC has none of the card's partitions (this machine's disks).
#
# The host's own boot by UEFI HTTP Boot is harbor's bluefield2 mode
# (harbor/bluefield2.sh), which needs QEMU.
#
#   helm_bluefield2_netns.sh AK_HELM PYTHON MOCK
#
# Needs root, iproute2 and openssl; ctest skips it otherwise (exit 77). CI
# runs it under sudo in the kernel-interop workflow.

set -euo pipefail

readonly skip=77
readonly helm=${1:?usage: helm_bluefield2_netns.sh AK_HELM PYTHON MOCK}
readonly python=${2:?usage: helm_bluefield2_netns.sh AK_HELM PYTHON MOCK}
readonly mock=${3:?usage: helm_bluefield2_netns.sh AK_HELM PYTHON MOCK}

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}
fail() {
    echo "FAIL: $*" >&2
    [[ -f ${work:-}/helm.log ]] && sed 's/^/  helm: /' "$work/helm.log" >&2
    exit 1
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
command -v ip >/dev/null || skip_test "ip not installed"
command -v openssl >/dev/null || skip_test "openssl not installed"
[[ -x $helm ]] || fail "$helm is not executable"

ns=akbf2-$$
work=$(mktemp -d)
mock_pid=""
helm_pid=""
cleanup() {
    for pid in "$helm_pid" "$mock_pid"; do
        if [[ -n $pid ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    ip netns del "$ns" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

ip netns add "$ns" || skip_test "cannot create a network namespace"
ip -n "$ns" link set lo up
# pf0hpf: the host port's representor; pf0mb: the mailbox function's.
ip -n "$ns" link add pf0hpf type veth peer name host-p0
ip -n "$ns" link add pf0mb type veth peer name host-mb
for dev in pf0hpf host-p0 pf0mb host-mb; do
    ip -n "$ns" link set "$dev" up
done

# The controller's CA and helm's certificate (no controller listens: helm
# keeps retrying its link, which this test does not need), and the BMC's.
gen() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -subj "/CN=$1" -keyout "$work/$1.key" -out "$work/$1.pem" 2>/dev/null
}
gen ca
gen server-7
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=bmc -addext subjectAltName=IP:127.0.0.1 \
    -keyout "$work/bmc.key" -out "$work/bmc.pem" 2>/dev/null
pin="sha256:$(openssl x509 -in "$work/bmc.pem" -outform der | sha256sum | cut -d' ' -f1)"

: >"$work/bmc.log"
ip netns exec "$ns" "$python" "$mock" --cert "$work/bmc.pem" --key "$work/bmc.key" \
    --port-file "$work/bmc.port" --log "$work/bmc.log" --state On &
mock_pid=$!
for _ in $(seq 100); do
    [[ -s $work/bmc.port ]] && break
    sleep 0.1
done
[[ -s $work/bmc.port ]] || fail "the Redfish mock did not start"
bmc_port=$(cat "$work/bmc.port")

printf 'mode dpu\ncrypto yes\nsecure_boot yes\nmodel MBF2M345A-HECOT\nserial MT2000X00000\n' \
    >"$work/card.facts"
printf 'restricted\n' >"$work/card.restriction"

cat >"$work/helm.conf" <<EOF
server-id 7
profile bluefield2
controller 127.0.0.1:1
ca $work/ca.pem
cert $work/server-7.pem
key $work/server-7.key
audit-log $work/audit.log
master-key ephemeral
store $work/store
store-anchor $work/anchor
power-marker $work/powered
power-on-policy skip
slot 1 $work/slot1.sock 0x08 0x11 8 17 /bin/sleep 600
link-timeout-ms 1000
mailbox-link pf0mb
http-boot pf0hpf
http-boot-mac 02:00:5e:10:00:0a
card-facts $work/card.facts
card-restriction $work/card.restriction
bmc-redfish 127.0.0.1:$bmc_port
bmc-pin $pin
bmc-credentials $work/bmc.credentials
bmc-timeout-ms 5000
card-efivars $work/efivars
card-slots $work/esp
card-watchdog $work/watchdog
card-status $work/emmc
EOF
mkdir -p "$work/efivars" "$work/esp" "$work/emmc"
: >"$work/watchdog"

"$helm" --check "$work/helm.conf" >/dev/null || fail "the configuration does not parse"

start_helm() {
    : >"$work/helm.log"
    rm -f "$work/powered"
    ip netns exec "$ns" "$helm" --config "$work/helm.conf" 2>"$work/helm.log" &
    helm_pid=$!
}
stop_helm() {
    kill -TERM "$helm_pid" 2>/dev/null || true
    wait "$helm_pid" 2>/dev/null || true
    helm_pid=""
}
# Waits for a line in helm's log, failing if helm exits first.
wait_log() {
    for _ in $(seq 300); do
        grep -q -- "$1" "$work/helm.log" && return 0
        kill -0 "$helm_pid" 2>/dev/null || fail "helm exited before '$1'"
        sleep 0.1
    done
    fail "no '$1' in helm's log"
}
resets() {
    grep -c '"reset"' "$work/bmc.log" || true
}

# 1. A first start: the credentials file goes into the store.
printf 'admin\nharbor-bmc\n' >"$work/bmc.credentials"
start_helm
wait_log "bmc-credentials: sealed into the store"
wait_log "mailbox: Ethernet on pf0mb"
wait_log "http-boot: serving on pf0hpf"
wait_log "ak-helm: boot: "
[[ ! -e $work/bmc.credentials ]] || fail "the credentials file was not removed"
wait_log "card slots: .*card images are refused"
for _ in $(seq 50); do
    [[ -s $work/watchdog ]] && break
    sleep 0.1
done
[[ -s $work/watchdog ]] || fail "the card's watchdog was not petted"
sleep 1
stop_helm
[[ $(resets) -eq 0 ]] || fail "the BMC was told to reset: $(cat "$work/bmc.log")"

# 2. Again, from the stored credentials alone.
start_helm
wait_log "http-boot: serving on pf0hpf"
wait_log "ak-helm: boot: "
grep -q "sealed into the store" "$work/helm.log" && fail "credentials sealed twice"
stop_helm
[[ $(resets) -eq 0 ]] || fail "the BMC was told to reset: $(cat "$work/bmc.log")"

# 3. A card whose host is not restricted: no enrollment, no mailbox, no
#    HTTP Boot, and still no reset.
printf 'unrestricted\n' >"$work/card.restriction"
start_helm
wait_log "card checks failed: not enrolling, host parked"
wait_log "ak-helm: boot: "
grep -q "http-boot: serving" "$work/helm.log" && fail "HTTP Boot served on a refused card"
grep -q "mailbox: Ethernet" "$work/helm.log" && fail "a mailbox opened on a refused card"
stop_helm
[[ $(resets) -eq 0 ]] || fail "the BMC was told to reset: $(cat "$work/bmc.log")"

# 4. No credentials stored and no file: helm refuses to start.
rm -f "$work/store" "$work/anchor"
printf 'restricted\n' >"$work/card.restriction"
if ip netns exec "$ns" "$helm" --config "$work/helm.conf" 2>"$work/helm.log"; then
    fail "helm started with no BMC credentials"
fi
grep -q "no credentials in the sealed store" "$work/helm.log" ||
    fail "no credentials: $(cat "$work/helm.log")"

echo "PASS: ak-helm on the bluefield2 profile"
