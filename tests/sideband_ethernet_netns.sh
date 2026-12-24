#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The split placement's sideband on a veth pair (.kiro/specs/
# bluefield2-control-card/ task 9): the harbor stand-in for the direct
# cable between a control card and a data card. Both ends sit in one
# network namespace; tests/sideband_ethernet_peer runs the control end on
# aksb-ctl and the data end on aksb-data. Neither gets an address: the
# cable carries the sideband and nothing else (Requirement 7.4).
#
# Needs root and iproute2; ctest skips it otherwise (exit 77). CI runs it
# under sudo in the kernel-interop workflow.

set -euo pipefail

readonly skip=77
readonly peer_bin=${1:?usage: sideband_ethernet_netns.sh PATH/TO/sideband_ethernet_peer}

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
command -v ip >/dev/null || skip_test "ip not installed"
[[ -x $peer_bin ]] || { echo "FAIL: $peer_bin is not executable"; exit 1; }

ns=aksb-$$
cleanup() {
    ip netns del "$ns" 2>/dev/null || true
}
trap cleanup EXIT

ip netns add "$ns" || skip_test "cannot create a network namespace"
ip -n "$ns" link add aksb-ctl type veth peer name aksb-data
if [[ -d /proc/sys/net/ipv6 ]]; then
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.aksb-ctl.disable_ipv6=1
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.aksb-data.disable_ipv6=1
fi
ip -n "$ns" link set aksb-ctl up
ip -n "$ns" link set aksb-data up

# Neither end carries an address.
for dev in aksb-ctl aksb-data; do
    if ip -n "$ns" addr show dev "$dev" | grep -q 'inet'; then
        echo "FAIL: $dev has an address"
        exit 1
    fi
done

ip netns exec "$ns" "$peer_bin" aksb-ctl aksb-data
echo "PASS: card sideband on a veth pair"
