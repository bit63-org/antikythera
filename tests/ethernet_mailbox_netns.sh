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
ip -n "$ns" link set akmb-helm up
# hull's end is left down: the peer prepares it as hull-init prepares a
# packet mailbox (up, IPv6 off, ARP ignored), and refuses one with an
# address.
ip -n "$ns" addr add 192.0.2.1/32 dev akmb-hull
if ip netns exec "$ns" "$peer_bin" akmb-helm akmb-hull 2>"/tmp/akmb-$$.err"; then
    echo "FAIL: a hull end with an address was accepted"
    exit 1
fi
grep -q "has an IPv4 address" "/tmp/akmb-$$.err" || { cat "/tmp/akmb-$$.err"; exit 1; }
rm -f "/tmp/akmb-$$.err"
ip -n "$ns" addr flush dev akmb-hull

ip netns exec "$ns" "$peer_bin" akmb-helm akmb-hull
ip -n "$ns" -o link show akmb-hull | grep -q '[<,]UP[,>]' || { echo "FAIL: akmb-hull is not up"; exit 1; }
[[ $(ip netns exec "$ns" cat /proc/sys/net/ipv4/conf/akmb-hull/arp_ignore) == 8 ]] ||
    { echo "FAIL: akmb-hull answers ARP"; exit 1; }
if [[ -d /proc/sys/net/ipv6 ]]; then
    [[ $(ip netns exec "$ns" cat /proc/sys/net/ipv6/conf/akmb-hull/disable_ipv6) == 1 ]] ||
        { echo "FAIL: akmb-hull has IPv6"; exit 1; }
fi
# hull's end must carry no address at all.
if ip -n "$ns" addr show dev akmb-hull | grep -q 'inet'; then
    echo "FAIL: akmb-hull has an address"
    exit 1
fi
echo "PASS: ethernet mailbox on a veth pair"
