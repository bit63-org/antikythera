#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Guest ports on representors, harbor's veth stand-in (dpu-profiles task
# 7, Requirement 6). On a BlueField-2 card a guest NIC is a host function
# whose representor oar-net reads; here a veth pair stands in for the
# function (the guest's end, in the guest's namespace) and its
# representor (the end the role opens). Two network roles
# (tests/vpc_netns_role) in namespaces r1 and r2 share an IPv6 underlay
# with WireGuard, as in tests/vpc_netns.sh:
#
#   ga  NIC 0x11 on role 1, subnet A, a guest port (rep_a / guest_a)
#   gc  NIC 0x33 on role 1, subnet B, a guest port (rep_c / guest_c)
#   gb  NIC 0x22 on role 2, subnet B, a TAP as in vpc_netns.sh
#
# Checks:
#   1. The role set each guest end's MAC from the "card" (Requirement 6.4):
#      the guest ends start with random MACs and end with their NICs'.
#   2. dhclient on each guest port gets its subnet's address, gateway and
#      the planned MTU from the role.
#   3. ping between the two guest ports (routed between subnets on one
#      role) and from a guest port to the TAP on the other role, and TCP
#      across roles.
#   4. The storage target (dpu-profiles task 8): role 1 makes its TUN in
#      namespace st, where a listener stands in for the card's oar-blk,
#      and opens it to ga on the iSCSI port only. ga reaches
#      169.254.169.252:3260 and the target sees an alias address, not
#      ga's; ga cannot reach port 4420, and gc, with no attachment, cannot
#      reach the target at all.
#   5. A guest that changes its own MAC is cut off: its pings stop (the
#      VSwitch drops a source MAC that is not the NIC's).
#
# Needs root, iproute2, dhclient, ping and python3. Exits 77 (ctest
# SKIP_RETURN_CODE) when any is missing or the kernel has no IPv6, so an
# unprivileged ctest run skips it; CI runs it under sudo.
#
# Usage: guest_port_netns.sh PATH/TO/vpc_netns_role

set -euo pipefail

readonly skip=77
readonly role_bin=${1:?usage: guest_port_netns.sh PATH/TO/vpc_netns_role}

# The VPC is fixed in tests/vpc_netns_role.cpp; these must match it.
readonly vtep1=fd5a:7600::1
readonly vtep2=fd5a:7600::2
readonly ip_a=10.0.1.17 ip_b=10.0.2.34 ip_c=10.0.2.51
readonly gw_a=10.0.1.1 gw_c=10.0.2.1
readonly mac_a=02:00:00:00:00:11 mac_c=02:00:00:00:00:33
readonly tcp_port=7000
readonly timeout_s=15

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
for tool in ip dhclient ping python3; do
    command -v "$tool" >/dev/null || skip_test "$tool not installed"
done
[[ -c /dev/net/tun ]] || skip_test "no /dev/net/tun"
[[ -d /proc/sys/net/ipv6 ]] || skip_test "the kernel has no IPv6"
[[ -x $role_bin ]] || { echo "FAIL: $role_bin is not executable"; exit 1; }

suffix=$$
r1=akgp-r1-$suffix
r2=akgp-r2-$suffix
ga=akgp-ga-$suffix
gb=akgp-gb-$suffix
gc=akgp-gc-$suffix
st=akgp-st-$suffix
workdir=$(mktemp -d)
role_pids=()

cleanup() {
    local status=$?
    set +e
    for pidfile in "$workdir"/*.pid; do
        [[ -f $pidfile ]] && kill "$(cat "$pidfile")" 2>/dev/null
    done
    for pid in "${role_pids[@]}"; do
        kill -TERM "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
    done
    if [[ $status -ne 0 ]]; then
        for ns in "$ga" "$gb" "$gc"; do
            echo "--- $ns"
            ip -n "$ns" addr show 2>&1
        done
        for log in "$workdir"/*.err "$workdir"/*.log "$workdir"/r*.out; do
            [[ -f $log ]] && { echo "--- $(basename "$log")"; cat "$log"; }
        done
    fi
    for ns in "$r1" "$r2" "$ga" "$gb" "$gc" "$st"; do
        ip netns del "$ns" 2>/dev/null
    done
    rm -rf "$workdir"
    exit "$status"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*"
    exit 1
}

in_ns() {
    local ns=$1
    shift
    ip netns exec "$ns" "$@"
}

retry() {
    local tries=$1
    shift
    for ((i = 0; i < tries; ++i)); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

for ns in "$r1" "$r2" "$ga" "$gb" "$gc" "$st"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done

ip link add akgp1 netns "$r1" type veth peer name akgp2 netns "$r2"
ip -n "$r1" addr add "$vtep1/64" dev akgp1 nodad
ip -n "$r2" addr add "$vtep2/64" dev akgp2 nodad
ip -n "$r1" link set akgp1 up
ip -n "$r2" link set akgp2 up

# The guest ports: the representor in role 1's namespace, the function in
# the guest's, with whatever MAC the kernel picked.
ip link add rep_a netns "$r1" type veth peer name guest_a netns "$ga"
ip link add rep_c netns "$r1" type veth peer name guest_c netns "$gc"
for g in "$ga:guest_a" "$gc:guest_c"; do
    ip -n "${g%%:*}" link set "${g#*:}" up
done
ip -n "$r2" tuntap add dev tapb mode tap

# The guest ends' TCP checksums are left for the "NIC" (veth offload); the
# role's port finishes them (packet_socket_port.hpp, xdp_port.hpp).
ip netns exec "$r1" "$role_bin" --role 1 --vtep1 "$vtep1" --vtep2 "$vtep2" \
    --guest-port "rep_a,veth,$ga:guest_a=0x11" --guest-port "rep_c,veth,$gc:guest_c=0x33" \
    --storage-target "$st" --storage-access 0x11=iscsi \
    >"$workdir/r1.out" 2>"$workdir/r1.err" &
role_pids+=($!)
ip netns exec "$r2" "$role_bin" --role 2 --vtep1 "$vtep1" --vtep2 "$vtep2" \
    --tap tapb=0x22,02:00:00:00:00:22 \
    >"$workdir/r2.out" 2>"$workdir/r2.err" &
role_pids+=($!)
for out in "$workdir/r1.out" "$workdir/r2.out"; do
    for ((i = 0; i < timeout_s * 10; ++i)); do
        grep -q '^ready' "$out" && break
        sleep 0.1
    done
    grep -q '^ready' "$out" || fail "role did not start ($out)"
done
mtu=$(awk '/^ready/ {print $2}' "$workdir/r1.out")
ip -n "$r2" link set tapb netns "$gb"
ip -n "$gb" link set tapb address 02:00:00:00:00:22 up

# 1. The function's MAC came from the card.
for g in "$ga:guest_a:$mac_a" "$gc:guest_c:$mac_c"; do
    IFS=: read -r ns dev want <<<"$g"
    have=$(ip -n "$ns" -o link show "$dev" | sed -nE 's/.*link\/ether ([0-9a-f:]+).*/\1/p')
    [[ $have == "$want" ]] || fail "$dev has MAC $have, the role set $want"
done
echo "PASS: the role set each guest port's MAC"

# 2. DHCP from the role on each guest port, and the TAP guest.
#
# dhclient runs with this script instead of dhclient-script, as in
# vpc_netns.sh. Ubuntu's dhclient-script runs its enter hooks, and the
# systemd-resolved one hands the lease's DNS server (the role, inside a
# namespace) to the host's resolver: from then on the host resolves
# nothing, and a CI runner that cannot resolve GitHub's hosts stops
# reporting, so its job hangs in a later step until the job timeout,
# with no log. It runs from a copy: AppArmor confines /sbin/dhclient by
# path, and its profile allows neither this script nor lease files in
# $workdir.
cp "$(command -v dhclient)" "$workdir/dhclient"
cat >"$workdir/dhclient-script" <<'EOF'
#!/bin/sh
case "$reason" in
    PREINIT)
        ip link set dev "$interface" up
        ;;
    BOUND | RENEW | REBIND | REBOOT)
        ip -4 addr replace "$new_ip_address/$new_subnet_mask" dev "$interface"
        [ -n "$new_interface_mtu" ] && ip link set dev "$interface" mtu "$new_interface_mtu"
        for router in $new_routers; do
            ip -4 route replace default via "$router" dev "$interface"
        done
        ;;
esac
exit 0
EOF
chmod +x "$workdir/dhclient-script"
printf 'timeout %s;\nretry 1;\nrequest subnet-mask, routers, interface-mtu;\n' "$timeout_s" \
    >"$workdir/dhclient.conf"
dhcp() {
    local ns=$1 dev=$2
    in_ns "$ns" "$workdir/dhclient" -4 -1 -v -cf "$workdir/dhclient.conf" \
        -sf "$workdir/dhclient-script" -pf "$workdir/$ns.pid" -lf "$workdir/$ns.lease" \
        "$dev" >"$workdir/$ns.log" 2>&1
}
dhcp "$ga" guest_a || fail "no DHCPv4 lease on guest_a"
dhcp "$gc" guest_c || fail "no DHCPv4 lease on guest_c"
dhcp "$gb" tapb || fail "no DHCPv4 lease on tapb"
in_ns "$ga" ip -4 -o addr show dev guest_a | grep -q "inet $ip_a/24" || fail "guest_a has no $ip_a"
in_ns "$gc" ip -4 -o addr show dev guest_c | grep -q "inet $ip_c/24" || fail "guest_c has no $ip_c"
in_ns "$ga" ip -4 route show default | grep -q "via $gw_a" || fail "guest_a has no gateway $gw_a"
in_ns "$gc" ip -4 route show default | grep -q "via $gw_c" || fail "guest_c has no gateway $gw_c"
in_ns "$ga" ip -o link show guest_a | grep -q "mtu $mtu " || fail "guest_a MTU is not $mtu"
echo "PASS: DHCP on the guest ports (MTU $mtu)"

# 3. Traffic: guest port to guest port (routed, one role), guest port to
# the other role's TAP, and TCP across.
retry "$timeout_s" in_ns "$ga" ping -c1 -W1 "$ip_c" || fail "a cannot ping c"
retry "$timeout_s" in_ns "$gc" ping -c1 -W1 "$ip_b" || fail "c cannot ping b across roles"
retry "$timeout_s" in_ns "$gb" ping -c1 -W1 "$ip_a" || fail "b cannot ping a across roles"
in_ns "$gb" python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('$ip_b', $tcp_port)); s.listen(1); c, _ = s.accept()
data = b''
while True:
    b = c.recv(65536)
    if not b: break
    data += b
open('$workdir/tcp.got', 'w').write(str(len(data)))
" &
echo $! >"$workdir/server.pid"
sleep 0.5
in_ns "$ga" python3 -c "
import socket
s = socket.create_connection(('$ip_b', $tcp_port), timeout=$timeout_s)
s.sendall(b'x' * 1048576); s.close()
" || fail "TCP from a to b failed"
wait "$(cat "$workdir/server.pid")" || true
[[ $(cat "$workdir/tcp.got" 2>/dev/null) == 1048576 ]] || fail "TCP from a to b lost data"
echo "PASS: traffic through the guest ports"

# 4. The storage target: a stand-in for oar-blk's targets in st, on both
# ports, echoing a line and recording who connected.
in_ns "$st" python3 -c "
import selectors, socket
sel = selectors.DefaultSelector()
for port in (3260, 4420):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port)); s.listen(4); sel.register(s, selectors.EVENT_READ)
while True:
    for key, _ in sel.select():
        c, peer = key.fileobj.accept()
        open('$workdir/target.peers', 'a').write(peer[0] + '\n')
        c.settimeout(5); c.sendall(c.recv(64)); c.close()
" &
echo $! >"$workdir/target.pid"
sleep 0.5
reach() {  # reach NS PORT: true if a line comes back from the target
    in_ns "$1" python3 -c "
import socket, sys
try:
    s = socket.create_connection(('169.254.169.252', $2), timeout=3)
    s.sendall(b'hello\n')
    sys.exit(0 if s.recv(64) == b'hello\n' else 1)
except OSError:
    sys.exit(1)
"
}
retry 5 reach "$ga" 3260 || fail "a cannot reach its iSCSI target"
peer=$(head -n1 "$workdir/target.peers" 2>/dev/null)
[[ $peer == 100.* ]] || fail "the target saw $peer, not an alias address"
[[ $peer != "$ip_a" ]] || fail "the target saw the guest's own address"
if reach "$ga" 4420; then
    fail "a reaches the NVMe/TCP port it has no attachment on"
fi
if reach "$gc" 3260; then
    fail "c, with no attachment, reaches the storage target"
fi
[[ $(wc -l <"$workdir/target.peers") -eq 1 ]] || fail "the target saw more than a's connection"
echo "PASS: the storage target, only on a's attachment's port"

# 5. The guest changes its MAC: its frames no longer pass the VSwitch.
in_ns "$ga" ip link set guest_a address 02:00:00:00:00:99
in_ns "$ga" ip neigh flush dev guest_a
if in_ns "$ga" ping -c3 -W1 "$ip_c" >/dev/null 2>&1; then
    fail "a guest with a changed MAC still reaches c"
fi
echo "PASS: a changed guest MAC is cut off"
echo "PASS"
