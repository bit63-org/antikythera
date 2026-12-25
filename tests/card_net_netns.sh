#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# ak-card-init's `link` and `address` lines (card/net_setup.hpp) on a veth
# pair in a network namespace: the card's out-of-band port is found by its
# MAC, renamed, given its address and the default route; a MAC no
# interface has is reported and the rest still set.
#
# Needs root and iproute2; ctest skips it otherwise (exit 77). CI runs it
# under sudo in the kernel-interop workflow.

set -euo pipefail

readonly skip=77
readonly peer_bin=${1:?usage: card_net_netns.sh PATH/TO/card_net_peer}

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}
fail() {
    echo "FAIL: $*" >&2
    exit 1
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
command -v ip >/dev/null || skip_test "ip not installed"
[[ -x $peer_bin ]] || fail "$peer_bin is not executable"

ns=akcn-$$
work=$(mktemp -d)
cleanup() {
    ip netns del "$ns" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

ip netns add "$ns" || skip_test "cannot create a network namespace"
ip -n "$ns" link add veth-a type veth peer name gw-side
ip -n "$ns" link set veth-a address 52:54:bf:00:00:01
ip -n "$ns" link set gw-side up

cat >"$work/init.conf" <<CONF
link 52:54:bf:00:00:01 oob0
address oob0 10.9.0.2/24 via 10.9.0.1
CONF
ip netns exec "$ns" "$peer_bin" "$work/init.conf" || fail "the set-up reported problems"

ip -n "$ns" -o link show oob0 | grep -q '[<,]UP[,>]' || fail "oob0 is not up"
ip -n "$ns" -o -4 addr show dev oob0 | grep -q 'inet 10.9.0.2/24' || fail "oob0 has no 10.9.0.2/24"
ip -n "$ns" route show default | grep -q 'via 10.9.0.1 dev oob0' || fail "no default route"
ip -n "$ns" -o link show lo | grep -q '[<,]UP[,>]' || fail "lo is not up"

# Again: already renamed and addressed, nothing fails.
ip netns exec "$ns" "$peer_bin" "$work/init.conf" || fail "a second run reported problems"

# A MAC no interface has is reported; the address line still applies.
cat >"$work/missing.conf" <<CONF
link 52:54:bf:00:00:99 nowhere
address gw-side 10.9.0.1/24
CONF
if ip netns exec "$ns" "$peer_bin" "$work/missing.conf" 2>"$work/err"; then
    fail "a missing MAC was not reported"
fi
grep -q "no interface with MAC 52:54:bf:00:00:99" "$work/err" || fail "$(cat "$work/err")"
ip -n "$ns" -o -4 addr show dev gw-side | grep -q 'inet 10.9.0.1/24' || fail "gw-side has no address"

echo "PASS: card links and addresses"
