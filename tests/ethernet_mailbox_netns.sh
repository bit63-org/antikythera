#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The Ethernet mailbox on a veth pair (.kiro/specs/dpu-profiles/ task 3):
# the harbor stand-in for a BlueField-2's host port and its representor.
# Both ends sit in one network namespace; tests/ethernet_mailbox_peer runs
# helm's end on akmb-helm and hull's on akmb-hull. hull's end gets no
# address and no IPv6, as hull configures the host port (Requirement 2.3).
#
# Needs root and iproute2; ctest skips it otherwise (exit 77). CI runs it
# under sudo in the kernel-interop workflow.

set -euo pipefail

readonly skip=77
readonly peer_bin=${1:?usage: ethernet_mailbox_netns.sh PATH/TO/ethernet_mailbox_peer}

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
command -v ip >/dev/null || skip_test "ip not installed"
[[ -x $peer_bin ]] || { echo "FAIL: $peer_bin is not executable"; exit 1; }

ns=akmb-$$
cleanup() {
    ip netns del "$ns" 2>/dev/null || true
}
trap cleanup EXIT

ip netns add "$ns" || skip_test "cannot create a network namespace"
ip -n "$ns" link add akmb-helm type veth peer name akmb-hull
if [[ -d /proc/sys/net/ipv6 ]]; then
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.akmb-hull.disable_ipv6=1
fi
ip -n "$ns" link set akmb-helm up
ip -n "$ns" link set akmb-hull up

# hull's end must carry no address at all.
if ip -n "$ns" addr show dev akmb-hull | grep -q 'inet'; then
    echo "FAIL: akmb-hull has an address"
    exit 1
fi

ip netns exec "$ns" "$peer_bin" akmb-helm akmb-hull
echo "PASS: ethernet mailbox on a veth pair"
