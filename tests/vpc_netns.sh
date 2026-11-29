#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Network-namespace VPC test (vpc-subnets-routing task 7, Requirement 8.3).
#
# Two network roles (tests/vpc_netns_role) in namespaces r1 and r2, joined
# by an IPv6 veth underlay and talking WireGuard over it. Their NICs are
# TAP devices moved into guest namespaces, where the kernel's own stack
# is the guest:
#
#   ga  NIC 0x11 on role 1, subnet A (10.0.1.0/24, fd10:0:0:1::/64)
#   gc  NIC 0x33 on role 1, subnet B (10.0.2.0/24, fd10:0:0:2::/64)
#   gb  NIC 0x22 on role 2, subnet B
#
# Checks:
#   1. dhclient (DHCPv4 and DHCPv6) and router advertisements give each
#      guest its subnet's address, gateway, on-link prefix and the
#      planned MTU.
#   2. ping across subnets in both families, on one role (a to c) and
#      across roles (a to b, b to a); TCP across subnets in both families.
#   3. traceroute from a to b: the VPC router is one hop (it lowers the
#      TTL and sends no time-exceeded, so hop 1 is silent) and b answers
#      at hop 2.
#   4. ARP from a for b's address and for subnet B's gateway goes
#      unanswered: another subnet is reached only through the router.
#   5. Full-size packets at the planned guest MTU cross with DF set, and
#      a bulk TCP transfer arrives intact.
#
# Then security groups (vpc-security-groups task 8, Requirements 2, 4 and
# 8.3): the roles restart with --security (vpc_netns_role.cpp holds the
# policy), every NIC enforcing, and IPv4 between subnets A and B steered
# through an appliance, NIC 0x55 (10.0.3.85) on role 1 in namespace gm,
# which forwards out of its one interface and whose route onward to
# subnet B has a 1200 byte MTU:
#
#   ga  clients               gc  clients and servers
#   gb  servers               gm  the appliance (TCP and UDP, no ICMP)
#
#   6. ping from c to b, not from b to c; TCP and UDP from a through the
#      appliance to b and c, and their replies; nothing unsolicited from
#      b, and nothing to a port no rule opens.
#   7. PMTU discovery through the appliance: its fragmentation-needed
#      errors pass as related though no rule allows ICMP, and a bulk TCP
#      transfer from a to b arrives intact over a path MTU of 1200.
#   8. A SYN flood from c to b while a streams to b: the stream arrives
#      intact, and b's and c's embryonic flows make way (flow limits 256
#      and 64).
#   9. A connection from c to b survives role 2's restart: the new role
#      picks its next segments up as established.
#  10. A TCP connection from a to c idle for 65 seconds, past every UDP
#      timeout (60 s at most), carries on, and a's UDP flow of the same
#      age has expired: c's late datagram back is refused.
#
# Needs root, iproute2, dhclient (isc-dhcp-client), busybox (arping,
# traceroute), ping and python3. Exits 77 (ctest SKIP_RETURN_CODE) when
# any of those is missing, so an unprivileged ctest run skips it; CI runs
# it under sudo.
#
# Usage: vpc_netns.sh PATH/TO/vpc_netns_role

set -euo pipefail

readonly skip=77
readonly role_bin=${1:?usage: vpc_netns.sh PATH/TO/vpc_netns_role}

# The VPC is fixed in tests/vpc_netns_role.cpp; these must match it.
readonly vtep1=fd5a:7600::1
readonly vtep2=fd5a:7600::2
readonly ip_a=10.0.1.17 ip_b=10.0.2.34 ip_c=10.0.2.51  # 10.0.SUBNET.NIC, NIC IDs in decimal
readonly ip6_a=fd10:0:0:1::11 ip6_b=fd10:0:0:2::22 ip6_c=fd10:0:0:2::33
readonly gw_a=10.0.1.1 gw_b=10.0.2.1
readonly tcp_port=7000
readonly bulk_bytes=2097152
readonly timeout_s=15
readonly closed_s=11  # tcp_closed_timeout (10 s) and a second of slack

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
for tool in ip dhclient busybox ping python3; do
    command -v "$tool" >/dev/null || skip_test "$tool not installed"
done
for applet in arping traceroute; do
    busybox --list | grep -qx "$applet" || skip_test "busybox has no $applet"
done
[[ -c /dev/net/tun ]] || skip_test "no /dev/net/tun"
[[ -d /proc/sys/net/ipv6 ]] || skip_test "the kernel has no IPv6"
[[ -x $role_bin ]] || { echo "FAIL: $role_bin is not executable"; exit 1; }

suffix=$$
r1=akvpc-r1-$suffix
r2=akvpc-r2-$suffix
ga=akvpc-ga-$suffix
gb=akvpc-gb-$suffix
gc=akvpc-gc-$suffix
gm=akvpc-gm-$suffix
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
        for log in "$workdir"/*.err "$workdir"/*.dhcp*; do
            [[ -f $log ]] && { echo "--- $(basename "$log")"; cat "$log"; }
        done
        for ns in "$ga" "$gb" "$gc" "$gm"; do
            echo "--- $ns"
            ip -n "$ns" addr show 2>&1
        done
        for log in "$workdir"/*.log "$workdir"/r*.out; do
            [[ -f $log ]] && { echo "--- $(basename "$log")"; cat "$log"; }
        done
    fi
    for ns in "$r1" "$r2" "$ga" "$gb" "$gc" "$gm"; do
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

# Runs a command until it succeeds, at most $1 times, a second apart.
retry() {
    local tries=$1
    shift
    for ((i = 0; i < tries; ++i)); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

for ns in "$r1" "$r2" "$ga" "$gb" "$gc" "$gm"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done

# The underlay: one IPv6 link between the two roles.
ip link add akvpc1 netns "$r1" type veth peer name akvpc2 netns "$r2"
ip -n "$r1" addr add "$vtep1/64" dev akvpc1 nodad
ip -n "$r2" addr add "$vtep2/64" dev akvpc2 nodad
ip -n "$r1" link set akvpc1 up
ip -n "$r2" link set akvpc2 up

# Guests take router advertisements and skip DAD, so DHCPv6 can start at
# once on the link-local address.
for ns in "$ga" "$gb" "$gc"; do
    for conf in all default; do
        in_ns "$ns" sysctl -qw "net.ipv6.conf.$conf.accept_dad=0"
        in_ns "$ns" sysctl -qw "net.ipv6.conf.$conf.accept_ra=1"
    done
done

# The TAPs start in the roles' namespaces, where the roles open them by
# name; they move to the guests once the roles hold them.
ip -n "$r1" tuntap add dev tapa mode tap
ip -n "$r1" tuntap add dev tapc mode tap
ip -n "$r2" tuntap add dev tapb mode tap

# The roles start with ip netns exec itself, not in_ns: a backgrounded
# shell function is a subshell, so $! would name it rather than the role,
# and SIGTERM would end the subshell and leave the role running.
ip netns exec "$r1" "$role_bin" --role 1 --vtep1 "$vtep1" --vtep2 "$vtep2" \
    --tap tapa=0x11,02:00:00:00:00:11 --tap tapc=0x33,02:00:00:00:00:33 \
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
echo "roles ready, guest MTU $mtu"

# dhclient runs with this script instead of dhclient-script, which would
# rewrite the host's /etc/resolv.conf from inside a namespace. It runs
# from a copy: AppArmor confines /sbin/dhclient by path, and its profile
# allows neither this script nor lease files in $workdir.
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
    BOUND6 | RENEW6 | REBIND6 | REBOOT6)
        ip -6 addr replace "$new_ip6_address/128" dev "$interface" nodad
        ;;
esac
exit 0
EOF
chmod +x "$workdir/dhclient-script"
printf 'timeout %s;\nretry 1;\nrequest subnet-mask, routers, interface-mtu;\n' "$timeout_s" \
    >"$workdir/dhclient.conf"

# The guest's interface takes its NIC's MAC: the VSwitch drops a frame
# whose source MAC is not the NIC's (oar-net Requirement 5), and a TAP
# starts with a random one. dhclient -1 exits 0 even when it gives up
# ("sleeping"), so a lease is checked by its lease file, and its log is
# kept for the failure dump.
guest() {  # ns tap
    local ns=$1 tap=$2
    ip -n "${role_ns[$tap]}" link set "$tap" netns "$ns"
    ip -n "$ns" link set "$tap" address "${nic_mac[$tap]}"
    ip -n "$ns" link set "$tap" up
    for family in 4 6; do
        in_ns "$ns" "$workdir/dhclient" "-$family" -1 -v -cf "$workdir/dhclient.conf" \
            -sf "$workdir/dhclient-script" -lf "$workdir/$tap.lease$family" \
            -pf "$workdir/$tap.dhclient$family.pid" "$tap" \
            >"$workdir/$tap.dhcp$family" 2>&1 || fail "DHCPv$family on $tap"
        grep -q lease "$workdir/$tap.lease$family" 2>/dev/null ||
            fail "DHCPv$family on $tap: no lease"
    done
}
declare -A role_ns=([tapa]=$r1 [tapc]=$r1 [tapb]=$r2)
declare -A nic_mac=([tapa]=02:00:00:00:00:11 [tapc]=02:00:00:00:00:33 [tapb]=02:00:00:00:00:22)
guest "$ga" tapa
guest "$gc" tapc
guest "$gb" tapb

# 1. Each guest configured itself for its subnet.
expect_config() {  # ns tap ipv4 gateway ipv6 prefix6
    local ns=$1 tap=$2 v4=$3 gw=$4 v6=$5 prefix=$6
    ip -n "$ns" -4 addr show dev "$tap" | grep -q "inet $v4/24" || fail "$tap has no $v4/24"
    ip -n "$ns" -4 route show default | grep -q "via $gw dev $tap" || fail "$tap: no default via $gw"
    ip -n "$ns" link show dev "$tap" | grep -q "mtu $mtu " || fail "$tap: MTU is not $mtu"
    ip -n "$ns" -6 addr show dev "$tap" | grep -q "inet6 $v6/128" || fail "$tap has no $v6"
    retry "$timeout_s" sh -c "ip -n $ns -6 route show default | grep -q 'via fe80'" ||
        fail "$tap: no IPv6 default route from a router advertisement"
    ip -n "$ns" -6 route show | grep -q "^$prefix dev $tap" || fail "$tap: $prefix not on-link"
}
expect_config "$ga" tapa "$ip_a" "$gw_a" "$ip6_a" fd10:0:0:1::/64
expect_config "$gc" tapc "$ip_c" "$gw_b" "$ip6_c" fd10:0:0:2::/64
expect_config "$gb" tapb "$ip_b" "$gw_b" "$ip6_b" fd10:0:0:2::/64
echo "ok: DHCP and RA configured every guest"

# 2. ping across subnets, on one role and across roles, both families.
# The first packets across roles may wait for the WireGuard handshake.
reach() {  # ns destination
    retry "$timeout_s" in_ns "$1" ping -c 1 -W 1 "$2" || fail "$1 cannot reach $2"
    in_ns "$1" ping -c 3 -i 0.2 -W 1 "$2" >/dev/null || fail "$1 loses packets to $2"
}
reach "$ga" "$ip_c"
reach "$ga" "$ip_b"
reach "$gb" "$ip_a"
reach "$ga" "$ip6_c"
reach "$ga" "$ip6_b"
reach "$gb" "$ip6_a"
echo "ok: ping across subnets, on one role and across roles, IPv4 and IPv6"

# 3. traceroute: the router is the one hop between subnets.
trace=$(in_ns "$ga" busybox traceroute -n -m 3 -q 1 -w 1 "$ip_b" 2>&1) || true
echo "$trace"
echo "$trace" | grep -Eq '^ *1 +\*' || fail "hop 1 answered: the router sends no time-exceeded"
echo "$trace" | grep -Eq "^ *2 +$ip_b " || fail "$ip_b is not at hop 2"
echo "ok: traceroute shows the router as one hop"

# 4. ARP for another subnet's address, or its gateway, goes unanswered.
in_ns "$ga" busybox arping -c 2 -w 3 -I tapa "$ip_b" >/dev/null 2>&1 &&
    fail "ARP for $ip_b (subnet B) was answered in subnet A"
in_ns "$ga" busybox arping -c 2 -w 3 -I tapa "$gw_b" >/dev/null 2>&1 &&
    fail "ARP for subnet B's gateway was answered in subnet A"
in_ns "$gc" busybox arping -c 2 -w 3 -I tapc "$ip_b" >/dev/null 2>&1 ||
    fail "ARP for $ip_b went unanswered in its own subnet"
echo "ok: no ARP answer across subnets"

# 5. Full-size packets at the planned MTU, then TCP in both families.
in_ns "$ga" ping -c 2 -W 2 -M "do" -s $((mtu - 28)) "$ip_b" >/dev/null ||
    fail "a full-size IPv4 packet ($mtu) did not cross"
in_ns "$ga" ping -c 2 -W 2 -M "do" -s $((mtu - 48)) "$ip6_b" >/dev/null ||
    fail "a full-size IPv6 packet ($mtu) did not cross"

cat >"$workdir/tcp.py" <<'EOF'
import hashlib, os, socket, sys
mode, family, host, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
af = socket.AF_INET6 if family == "6" else socket.AF_INET
if mode == "serve":
    s = socket.socket(af, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(1)
    print("listening", flush=True)
    s.settimeout(30)
    c, _ = s.accept()
    h, n = hashlib.sha256(), 0
    while True:
        b = c.recv(65536)
        if not b:
            break
        h.update(b)
        n += len(b)
    print(n, h.hexdigest(), flush=True)
else:
    data = os.urandom(int(sys.argv[5]))
    c = socket.create_connection((host, port), timeout=30)
    c.sendall(data)
    c.close()
    print(len(data), hashlib.sha256(data).hexdigest(), flush=True)
EOF
tcp() {  # family server-address
    local family=$1 addr=$2 any=0.0.0.0
    [[ $family == 6 ]] && any=::
    in_ns "$gb" python3 "$workdir/tcp.py" serve "$family" "$any" "$tcp_port" \
        >"$workdir/tcp$family.out" &
    local server=$!
    retry "$timeout_s" grep -q listening "$workdir/tcp$family.out" || fail "TCP server did not start"
    local sent
    sent=$(in_ns "$ga" python3 "$workdir/tcp.py" send "$family" "$addr" "$tcp_port" "$bulk_bytes") ||
        fail "TCP over IPv$family did not connect"
    wait "$server" || fail "TCP server over IPv$family failed"
    local got
    got=$(tail -n 1 "$workdir/tcp$family.out")
    [[ $got == "$sent" ]] || fail "TCP over IPv$family: sent $sent, received $got"
}
tcp 4 "$ip_b"
tcp 6 "$ip6_b"
echo "ok: full-size packets and $bulk_bytes bytes of TCP across roles in both families"

# The roles saw routed traffic; their counters go to the log.
for pid in "${role_pids[@]}"; do
    kill -TERM "$pid"
    wait "$pid" || fail "a role exited with an error"
done
role_pids=()
cat "$workdir/r1.err" "$workdir/r2.err"
grep -q 'tx_routed' "$workdir/r1.err" || fail "role 1 routed nothing"
echo "ok: the roles routed between subnets"

# ---- Security groups -------------------------------------------------------

readonly ip_m=10.0.3.85 gw_m=10.0.3.1 mac_m=02:00:00:00:00:55
readonly onward_mtu=1200 idle_s=65 udp_expired_s=62
readonly echo_port=7003 udp_port=7001 closed_port=7020

# The appliance's guest: forwards between A and B out of tapm, sends no
# redirects for it, and reaches subnet B over a route with a smaller MTU.
ip -n "$gm" tuntap add dev tapm mode tap
ip -n "$gm" link set tapm address "$mac_m" mtu "$mtu" up
ip -n "$gm" addr add "$ip_m/24" dev tapm
ip -n "$gm" route add default via "$gw_m" dev tapm
ip -n "$gm" route add 10.0.2.0/24 via "$gw_m" dev tapm mtu lock "$onward_mtu"
for conf in all tapm; do
    in_ns "$gm" sysctl -qw "net.ipv4.conf.$conf.send_redirects=0"
    in_ns "$gm" sysctl -qw "net.ipv4.conf.$conf.rp_filter=0"
done
in_ns "$gm" sysctl -qw net.ipv4.ip_forward=1

# Every TAP is now in its guest's namespace, configured, where a role
# (restarted or not) opens it. Output goes to r$N.$tag.{out,err}.
start_role() {  # N tag tap...
    local n=$1 tag=$2 ns=$r1
    shift 2
    [[ $n == 2 ]] && ns=$r2
    local taps=()
    for t in "$@"; do
        taps+=(--tap "$t")
    done
    local out="$workdir/r$n.$tag.out"
    ip netns exec "$ns" "$role_bin" --role "$n" --vtep1 "$vtep1" --vtep2 "$vtep2" \
        --security on "${taps[@]}" >"$out" 2>"$workdir/r$n.$tag.err" &
    role_pids[n]=$!
    retry "$timeout_s" grep -q '^ready' "$out" || fail "role $n ($tag) did not start"
}
stop_role() {  # N
    kill -TERM "${role_pids[$1]}"
    wait "${role_pids[$1]}" || fail "role $1 exited with an error"
    unset "role_pids[$1]"
}
start_role 1 sec "tapa=0x11,${nic_mac[tapa]}@$ga" "tapc=0x33,${nic_mac[tapc]}@$gc" \
    "tapm=0x55,$mac_m@$gm"
start_role 2 sec "tapb=0x22,${nic_mac[tapb]}@$gb"
echo "roles restarted with security groups"

cat >"$workdir/sg.py" <<'PYTHON'
import hashlib, os, random, socket, struct, sys, threading, time
mode, args = sys.argv[1], sys.argv[2:]

def echo(c):
    while True:
        b = c.recv(65536)
        if not b:
            return
        c.sendall(b)

def udp(src):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", src))
    return s

def exchange(c, tag):
    c.sendall(tag)
    got = b""
    while len(got) < len(tag):
        b = c.recv(64)
        if not b:
            raise SystemExit("closed")
        got += b
    if got != tag:
        raise SystemExit("echo mismatch")

def wait_for(path):
    while not os.path.exists(path):
        time.sleep(0.2)

def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

if mode == "echo-tcp":  # addr port: echoes every connection until killed
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((args[0], int(args[1])))
    s.listen(16)
    print("listening", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=echo, args=(c,), daemon=True).start()
elif mode == "echo-udp":  # addr port count: echoes count datagrams
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((args[0], int(args[1])))
    print("listening", flush=True)
    for _ in range(int(args[2])):
        b, peer = s.recvfrom(65536)
        s.sendto(b, peer)
elif mode == "udp-ask":  # host port src: one datagram, and its echo
    s = udp(int(args[2]))
    s.settimeout(5)
    s.sendto(b"ask", (args[0], int(args[1])))
    try:
        s.recvfrom(64)
        print("reply")
    except socket.timeout:
        print("none")
elif mode == "udp-send":  # host port src
    udp(int(args[2])).sendto(b"late", (args[0], int(args[1])))
elif mode == "udp-listen":  # port seconds
    s = udp(int(args[0]))
    s.settimeout(float(args[1]))
    print("listening", flush=True)
    try:
        s.recvfrom(64)
        print("got")
    except socket.timeout:
        print("none")
elif mode == "udp-late":  # host port src file: ask, then listen once file appears
    s = udp(int(args[2]))
    s.settimeout(5)
    s.sendto(b"ask", (args[0], int(args[1])))
    s.recvfrom(64)
    print("reply", flush=True)
    wait_for(args[3])
    s.settimeout(4)
    try:
        s.recvfrom(64)
        print("received")
    except socket.timeout:
        print("expired")
elif mode == "tcp-try":  # host port
    try:
        socket.create_connection((args[0], int(args[1])), timeout=3).close()
        print("open")
    except OSError:
        print("closed")
elif mode == "hold":  # host port seconds|file: exchange, idle, exchange
    c = socket.create_connection((args[0], int(args[1])), timeout=45)
    exchange(c, b"one\n")
    print("connected", flush=True)
    if args[2].isdigit():
        time.sleep(int(args[2]))
    else:
        wait_for(args[2])
    exchange(c, b"two\n")
    print("ok")
elif mode == "stream":  # host port seconds: paced random data, then its digest
    c = socket.create_connection((args[0], int(args[1])), timeout=30)
    h, n, end = hashlib.sha256(), 0, time.time() + float(args[2])
    while time.time() < end:
        b = os.urandom(16384)
        c.sendall(b)
        h.update(b)
        n += len(b)
        time.sleep(0.01)
    c.close()
    print(n, h.hexdigest(), flush=True)
elif mode == "flood":  # host port seconds: SYNs from random ports
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect((args[0], int(args[1])))
    src, dst = socket.inet_aton(probe.getsockname()[0]), socket.inet_aton(args[0])
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    n, end = 0, time.time() + float(args[2])
    while time.time() < end:
        sport = random.randint(20000, 60000)
        hdr = struct.pack("!HHIIBBHHH", sport, int(args[1]), random.getrandbits(32), 0,
                          0x50, 0x02, 0xFFFF, 0, 0)
        pseudo = src + dst + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(hdr))
        hdr = hdr[:16] + struct.pack("!H", checksum(pseudo + hdr)) + hdr[18:]
        raw.sendto(hdr, (args[0], 0))
        n += 1
    print("syns", n)
else:
    raise SystemExit("unknown mode " + mode)
PYTHON

sg() {  # ns mode args...
    local ns=$1
    shift
    in_ns "$ns" python3 "$workdir/sg.py" "$@"
}
# In the background with ip netns exec itself (see the roles above), its
# output in $name.log and its PID where cleanup finds it.
bg() {  # name ns command...
    local name=$1 ns=$2
    shift 2
    ip netns exec "$ns" "$@" >"$workdir/$name.log" 2>&1 &
    echo $! >"$workdir/$name.pid"
}
bg_wait() {  # name
    local status=0
    wait "$(cat "$workdir/$1.pid")" || status=$?
    rm -f "$workdir/$1.pid"
    return "$status"
}
started() {  # name word
    retry "$timeout_s" grep -q "$2" "$workdir/$1.log"
}

bg echo_c "$gc" python3 "$workdir/sg.py" echo-tcp 0.0.0.0 "$echo_port"
bg echo_b "$gb" python3 "$workdir/sg.py" echo-tcp 0.0.0.0 "$echo_port"
bg echo_udp_c "$gc" python3 "$workdir/sg.py" echo-udp 0.0.0.0 "$udp_port" 1
bg echo_udp_b "$gb" python3 "$workdir/sg.py" echo-udp 0.0.0.0 "$udp_port" 1
for server in echo_c echo_b echo_udp_c echo_udp_b; do
    started "$server" listening || fail "$server did not start"
done

# 6. ICMP: c (a client) pings b (a server) on the same subnet across roles,
# once the tunnel is up again; b may start nothing.
retry "$timeout_s" in_ns "$gc" ping -c 1 -W 1 "$ip_b" || fail "c cannot ping b"
in_ns "$gb" ping -c 2 -W 1 "$ip_c" >/dev/null 2>&1 && fail "b, a server only, pinged c"

# 10 (started now, checked last). TCP from a through the appliance to c,
# then idle; UDP from a to c the same way, its echo, and later its flow's
# expiry.
bg hold_idle "$ga" python3 "$workdir/sg.py" hold "$ip_c" "$echo_port" "$idle_s"
started hold_idle connected || fail "a could not connect to c through the appliance"
bg udp_late "$ga" python3 "$workdir/sg.py" udp-late "$ip_c" "$udp_port" 7101 "$workdir/udp_late.go"
started udp_late reply || fail "a's UDP to c through the appliance got no reply"
udp_at=$SECONDS

# 6, continued. UDP from a to b across roles and its reply; nothing from b
# to a unasked, nor from a to a port no rule opens.
[[ $(sg "$ga" udp-ask "$ip_b" "$udp_port" 7103) == reply ]] || fail "a's UDP to b got no reply"
bg udp_listen "$ga" python3 "$workdir/sg.py" udp-listen 7102 3
started udp_listen listening || fail "a's UDP listener did not start"
sg "$gb" udp-send "$ip_a" 7102 7005
bg_wait udp_listen || fail "a's UDP listener failed"
grep -q none "$workdir/udp_listen.log" || fail "b's unsolicited UDP reached a"
[[ $(sg "$ga" tcp-try "$ip_b" "$closed_port") == closed ]] ||
    fail "a reached b on a port no rule opens"
echo "ok: ICMP, TCP and UDP follow the groups, replies come back, nothing unasked does"

# 7. PMTU discovery through the appliance, which has no ICMP rule.
tcp 4 "$ip_b"
in_ns "$ga" ip route get "$ip_b" | grep -q "mtu $onward_mtu" ||
    fail "a learned no path MTU of $onward_mtu from the appliance"
echo "ok: the appliance's fragmentation-needed errors pass as related; PMTU $onward_mtu"

# 8. A SYN flood from c to b while a streams to b.
bg stream_server "$gb" python3 "$workdir/tcp.py" serve 4 0.0.0.0 "$tcp_port"
started stream_server listening || fail "the stream's server did not start"
bg stream "$ga" python3 "$workdir/sg.py" stream "$ip_b" "$tcp_port" 6
sleep 1
sg "$gc" flood "$ip_b" "$tcp_port" 4 >"$workdir/flood.log" || fail "the flood did not run"
bg_wait stream || fail "a's stream to b broke during the flood"
bg_wait stream_server || fail "b's stream server failed"
[[ $(tail -n 1 "$workdir/stream.log") == "$(tail -n 1 "$workdir/stream_server.log")" ]] ||
    fail "a's stream arrived damaged: sent $(tail -n 1 "$workdir/stream.log")"
echo "ok: $(cat "$workdir/flood.log") from c, and a's stream to b arrived intact"

# c's flood leaves its NIC at its flow limit with flows that b or c's own
# kernel reset. A closed flow is not embryonic, so nothing can evict it until
# its 10 s timeout (tcp_closed_timeout) and c's next SYN is refused
# (drop_flow_limit). That is the design: a flood only starves its own NIC.
# Wait those flows out so step 9 does not race them.
sleep "$closed_s"

# 9. Role 2 restarts under a connection from c to b.
bg hold_restart "$gc" python3 "$workdir/sg.py" hold "$ip_b" "$echo_port" "$workdir/restart.go"
started hold_restart connected || fail "c could not connect to b"
stop_role 2
start_role 2 restart "tapb=0x22,${nic_mac[tapb]}@$gb"
touch "$workdir/restart.go"
bg_wait hold_restart || fail "c's connection to b did not survive role 2's restart"
echo "ok: a connection survived role 2's restart (loose pickup)"

# 10. The idle connection carries on; the UDP flow of the same age is gone.
bg_wait hold_idle || fail "a's connection to c did not survive $idle_s idle seconds"
while ((SECONDS < udp_at + udp_expired_s)); do
    sleep 1
done
touch "$workdir/udp_late.go"
sleep 0.5
sg "$gc" udp-send "$ip_a" 7101 "$udp_port"
bg_wait udp_late || fail "a's late UDP listener failed"
grep -q expired "$workdir/udp_late.log" || fail "c's datagram reached a after its flow expired"
echo "ok: TCP idle for $idle_s s carries on; UDP of that age has expired"

stop_role 1
stop_role 2
cat "$workdir"/r*.sec.err "$workdir/r2.restart.err"
grep -q 'meter 0x22 flows_evicted' "$workdir/r2.sec.err" ||
    fail "b's embryonic flows never made way during the flood"
grep -q 'meter 0x33 flows_evicted' "$workdir/r1.sec.err" ||
    fail "c's embryonic flows never made way during the flood"
grep -q 'rx_drop_security' "$workdir/r1.sec.err" || fail "role 1 refused nothing"
echo "PASS"
