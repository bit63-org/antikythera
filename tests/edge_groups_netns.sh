#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Network-namespace edge group test (fleet-scale-networking task 15,
# Requirements 8.4, 8.6 and 10.3): one edge group to two and back with
# flows running.
#
# The topology of tests/vpc_netns_edge.sh in routed mode: two host roles
# (tests/vpc_netns_role) and two edge roles (tests/vpc_netns_edge) on one
# IPv6 underlay, WireGuard between them, the edges' outside ports on a
# LAN to namespace inet (the upstream router and the internet). ga (NIC
# 0x11 on host 1) has the Elastic IP 203.0.113.17; gc (host 1) and gb
# (host 2) use the NAT gateway. Every role takes its edge group from a
# signed EdgeGroup sent over its --control FIFO, as helm forwards the
# controller's record 34.
#
#   1. One group: both edges in group 1, both hosts in group 1; the
#      internet routes the pool to both edges (ECMP).
#   2. Two groups, forward mode, while the internet downloads from ga and
#      gb and gc fetch through the NAT gateway: edge 2 becomes group 2 and
#      host 1 moves to it; edge 1 stays group 1 with host 2. The pool stays
#      group 1's, so the internet routes it to edge 1 only, and edge 1's
#      slice forwards the Elastic IP to group 2 over the underlay (the
#      transit option), and host 1's NAT port block likewise (task 20),
#      so gc's NAT replies reach it. Each host leaves only through its own
#      group.
#   3. Re-home: the internet takes a host route for the Elastic IP to edge
#      2, where its address entry lives; edge 1 forwards nothing more.
#   4. Back to one group: edge 1 takes the address entry again, both
#      edges and hosts return to group 1, and the internet goes back to
#      ECMP. The download, started before step 2, arrives intact.
#
# Needs root, iproute2, dhclient, ping, curl, nc and python3, like
# tests/vpc_netns_edge.sh; exits 77 (ctest SKIP_RETURN_CODE) without them.
#
# Usage: edge_groups_netns.sh PATH/TO/vpc_netns_role PATH/TO/vpc_netns_edge

set -euo pipefail

readonly skip=77
readonly role_bin=${1:?usage: edge_groups_netns.sh PATH/TO/vpc_netns_role PATH/TO/vpc_netns_edge}
readonly edge_bin=${2:?usage: edge_groups_netns.sh PATH/TO/vpc_netns_role PATH/TO/vpc_netns_edge}
readonly edge_io=packet

# Fixed in tests/vpc_netns_role.cpp and tests/vpc_netns_edge.cpp.
readonly vtep1=fd5a:7700::1 vtep2=fd5a:7700::2 edge1=fd5a:7700::3 edge2=fd5a:7700::4
readonly ip6_a=2001:db8:ff00:101::11
readonly eip=203.0.113.17 nat=203.0.113.10
readonly internet=198.51.100.20 internet6=2400::1
readonly http_port=8080 whoami_port=8081
readonly big_bytes=4194304
readonly timeout_s=15

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
for tool in ip dhclient ping curl nc python3; do
    command -v "$tool" >/dev/null || skip_test "$tool not installed"
done
[[ -c /dev/net/tun ]] || skip_test "no /dev/net/tun"
[[ -d /proc/sys/net/ipv6 ]] || skip_test "the kernel has no IPv6"
for bin in "$role_bin" "$edge_bin"; do
    [[ -x $bin ]] || { echo "FAIL: $bin is not executable"; exit 1; }
done

suffix=$$
h1=akeg-h1-$suffix
h2=akeg-h2-$suffix
e1=akeg-e1-$suffix
e2=akeg-e2-$suffix
ul=akeg-ul-$suffix
inet=akeg-inet-$suffix
ga=akeg-ga-$suffix
gb=akeg-gb-$suffix
gc=akeg-gc-$suffix
all_ns=("$h1" "$h2" "$e1" "$e2" "$ul" "$inet" "$ga" "$gb" "$gc")
workdir=$(mktemp -d)
declare -A pids=()

cleanup() {
    local status=$?
    set +e
    for pidfile in "$workdir"/*.pid; do
        [[ -f $pidfile ]] && kill "$(cat "$pidfile")" 2>/dev/null
    done
    for name in "${!pids[@]}"; do
        kill -TERM "${pids[$name]}" 2>/dev/null && wait "${pids[$name]}" 2>/dev/null
    done
    if [[ $status -ne 0 ]]; then
        for log in "$workdir"/*.err "$workdir"/*.log "$workdir"/*.dhcp*; do
            [[ -f $log ]] && { echo "--- $(basename "$log")"; cat "$log"; }
        done
        for ns in "$ga" "$gb" "$gc" "$inet"; do
            echo "--- $ns"
            ip -n "$ns" addr show 2>&1
            ip -n "$ns" route show 2>&1
            ip -n "$ns" neigh show 2>&1
        done
    fi
    for ns in "${all_ns[@]}"; do
        ip netns del "$ns" 2>/dev/null
    done
    rm -rf "$workdir"
    exit "$status"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*"
    # The TCP state on both ends while the roles still run.
    for ns in "$inet" "$ga" "$gc"; do
        echo "--- ss $ns"
        ip netns exec "$ns" ss -tino 2>&1
    done
    for got in "$workdir"/*.got; do
        [[ -f $got ]] && echo "--- $(basename "$got"): $(stat -c %s "$got") bytes"
    done
    exit 1
}

in_ns() {
    local ns=$1
    shift
    ip netns exec "$ns" "$@"
}

retry() {  # tries command...
    local tries=$1
    shift
    for ((i = 0; i < tries; ++i)); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

for ns in "${all_ns[@]}"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done

# ---- The underlay: every role on one bridge ---------------------------------

ip -n "$ul" link add br0 type bridge
ip -n "$ul" link set br0 up
underlay() {  # ns vtep port
    ip link add u0 netns "$1" type veth peer name "$3" netns "$ul"
    ip -n "$ul" link set "$3" master br0 up
    ip -n "$1" addr add "$2/64" dev u0 nodad
    ip -n "$1" link set u0 up
}
underlay "$h1" "$vtep1" p1
underlay "$h2" "$vtep2" p2
underlay "$e1" "$edge1" p3
underlay "$e2" "$edge2" p4

# ---- The outside LAN and the internet ----------------------------------------

ip -n "$inet" link add lan0 type bridge
ip -n "$inet" link set lan0 up
ip -n "$inet" addr add "$internet/32" dev lo
ip -n "$inet" addr add "$internet6/128" dev lo nodad
in_ns "$inet" sysctl -qw net.ipv6.conf.all.accept_dad=0
outside() {  # ns mac port
    ip link add out0 netns "$1" type veth peer name "$3" netns "$inet"
    ip -n "$inet" link set "$3" master lan0 up
    # The edge role owns the interface: no address, no IPv6 stack, so the
    # namespace's kernel neither answers ARP nor sends ND on it.
    in_ns "$1" sysctl -qw net.ipv6.conf.out0.disable_ipv6=1 2>/dev/null ||
        in_ns "$1" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
    ip -n "$1" link set out0 address "$2" up
}
outside "$e1" 02:ed:00:00:00:01 o1
outside "$e2" 02:ed:00:00:00:02 o2

# Routed mode: the LAN is 192.0.2.0/24 and 2001:db8:1::/64; inet routes
# the pools to both edges.
lan_routed() {
    ip -n "$inet" addr flush dev lan0
    ip -n "$inet" addr add 192.0.2.1/24 dev lan0
    ip -n "$inet" addr add 2001:db8:1::1/64 dev lan0 nodad
    ip -n "$inet" route replace 203.0.113.0/24 \
        nexthop via 192.0.2.2 dev lan0 nexthop via 192.0.2.3 dev lan0
    ip -n "$inet" -6 route replace 2001:db8:ff00::/40 \
        nexthop via 2001:db8:1::2 dev lan0 nexthop via 2001:db8:1::3 dev lan0
}

# The edges' operator files.
edge_config() {  # n mode
    local n=$1 mode=$2 host=$(($1 + 1))
    {
        echo "interface out0"
        if [[ $mode == routed ]]; then
            echo "outside4 192.0.2.$host/24"
            echo "next-hop4 192.0.2.1"
        else
            echo "outside4 192.168.77.$host/24"
            echo "next-hop4 192.168.77.1"
            echo "mode on-link"
            echo "lan-edge $edge1"
            echo "lan-edge $edge2"
        fi
        echo "outside6 2001:db8:1::$host/64"
        echo "next-hop6 2001:db8:1::1"
        echo "io $edge_io"
    } >"$workdir/e$n.$mode.conf"
}

# ---- The roles --------------------------------------------------------------

# Roles start with ip netns exec itself (not in_ns) so $! is the role.
start_edge() {  # n mode
    local n=$1 mode=$2 ns=$e1
    [[ $n == 2 ]] && ns=$e2
    edge_config "$n" "$mode"
    local out="$workdir/e$n.out"
    mkfifo "$workdir/e$n.ctl"
    ip netns exec "$ns" "$edge_bin" --edge "$n" --config "$workdir/e$n.$mode.conf" \
        --host1 "$vtep1" --host2 "$vtep2" --edge1 "$edge1" --edge2 "$edge2" \
        --control "$workdir/e$n.ctl" >"$out" 2>"$workdir/e$n.err" &
    pids[e$n]=$!
    retry "$timeout_s" grep -q '^ready' "$out" || fail "edge $n ($mode) did not start"
}
stop() {  # name
    kill -TERM "${pids[$1]}"
    wait "${pids[$1]}" || fail "$1 exited with an error"
    unset "pids[$1]"
}
kill_edge() {  # n: as a crash, no clean exit
    kill -KILL "${pids[e$1]}"
    wait "${pids[e$1]}" 2>/dev/null || true
    unset "pids[e$1]"
}

ip -n "$h1" tuntap add dev tapa mode tap
ip -n "$h1" tuntap add dev tapc mode tap
ip -n "$h2" tuntap add dev tapb mode tap
mkfifo "$workdir/h1.ctl" "$workdir/h2.ctl"
ip netns exec "$h1" "$role_bin" --role 1 --vtep1 "$vtep1" --vtep2 "$vtep2" \
    --edge1 "$edge1" --edge2 "$edge2" --control "$workdir/h1.ctl" \
    --tap tapa=0x11,02:00:00:00:00:11 --tap tapc=0x33,02:00:00:00:00:33 \
    >"$workdir/h1.out" 2>"$workdir/h1.err" &
pids[h1]=$!
ip netns exec "$h2" "$role_bin" --role 2 --vtep1 "$vtep1" --vtep2 "$vtep2" \
    --edge1 "$edge1" --edge2 "$edge2" --control "$workdir/h2.ctl" \
    --tap tapb=0x22,02:00:00:00:00:22 \
    >"$workdir/h2.out" 2>"$workdir/h2.err" &
pids[h2]=$!
for out in "$workdir/h1.out" "$workdir/h2.out"; do
    retry "$timeout_s" grep -q '^ready' "$out" || fail "host role did not start ($out)"
done
mtu=$(awk '/^ready/ {print $2}' "$workdir/h1.out")
lan_routed
start_edge 1 routed
start_edge 2 routed
echo "roles ready, guest MTU $mtu"

# ---- The guests (as tests/vpc_netns.sh) ---------------------------------------

for ns in "$ga" "$gb" "$gc"; do
    for conf in all default; do
        in_ns "$ns" sysctl -qw "net.ipv6.conf.$conf.accept_dad=0"
        in_ns "$ns" sysctl -qw "net.ipv6.conf.$conf.accept_ra=1"
    done
done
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
guest() {  # ns tap role-ns mac families
    local ns=$1 tap=$2
    ip -n "$3" link set "$tap" netns "$ns"
    ip -n "$ns" link set "$tap" address "$4"
    ip -n "$ns" link set "$tap" up
    for family in $5; do
        in_ns "$ns" "$workdir/dhclient" "-$family" -1 -v -cf "$workdir/dhclient.conf" \
            -sf "$workdir/dhclient-script" -lf "$workdir/$tap.lease$family" \
            -pf "$workdir/$tap.dhclient$family.pid" "$tap" \
            >"$workdir/$tap.dhcp$family" 2>&1 || fail "DHCPv$family on $tap"
        grep -q lease "$workdir/$tap.lease$family" 2>/dev/null ||
            fail "DHCPv$family on $tap: no lease"
    done
}
guest "$ga" tapa "$h1" 02:00:00:00:00:11 "4 6"
guest "$gc" tapc "$h1" 02:00:00:00:00:33 4
guest "$gb" tapb "$h2" 02:00:00:00:00:22 4
grep -q "inet6 $ip6_a/128" <<<"$(in_ns "$ga" ip -6 addr show dev tapa)" || fail "ga has no $ip6_a"
retry "$timeout_s" sh -c "ip -n $ga -6 route show default | grep -q 'via fe80'" ||
    fail "ga: no IPv6 default route from a router advertisement"
echo "ok: guests configured"

# ---- Servers ------------------------------------------------------------------

# whoami answers every connection with the address and port it came from;
# http serves the directory it runs in, on IPv4 and IPv6 alike.
cat >"$workdir/srv.py" <<'EOF'
import http.server, os, socket, socketserver, sys, threading
mode, port, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class V6(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()
class Who(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.client_address[0].removeprefix("::ffff:")
        body = f"{host} {self.client_address[1]}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
class Files(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=root, **k)
    def log_message(self, *a):
        host = self.client_address[0].removeprefix("::ffff:")
        sys.stderr.write("%s %s\n" % (host, a[0] % a[1:]))
s = V6(("::", port), Who if mode == "whoami" else Files)
print("listening", flush=True)
s.serve_forever()
EOF
serve() {  # name ns mode port root
    in_ns "$2" python3 "$workdir/srv.py" "$3" "$4" "$5" >"$workdir/$1.out" 2>"$workdir/$1.log" &
    echo $! >"$workdir/$1.pid"
    retry "$timeout_s" grep -q listening "$workdir/$1.out" || fail "$1 did not start"
}
mkdir -p "$workdir/www-inet" "$workdir/www-ga"
for dir in www-inet www-ga; do
    echo hello >"$workdir/$dir/hello"
    head -c "$big_bytes" /dev/urandom >"$workdir/$dir/big"
done
serve inet_http "$inet" http "$http_port" "$workdir/www-inet"
serve inet_whoami "$inet" whoami "$whoami_port" "$workdir"
serve ga_http "$ga" http "$http_port" "$workdir/www-ga"

fetch() {  # ns url: the body, retried while the tunnels come up
    local ns=$1 url=$2
    for ((i = 0; i < timeout_s; ++i)); do
        if in_ns "$ns" curl -sf --max-time 3 "$url"; then
            return 0
        fi
        sleep 1
    done
    return 1
}
reach() {  # ns destination [ping options]
    local ns=$1 dst=$2
    shift 2
    retry "$timeout_s" in_ns "$ns" ping -c 1 -W 1 "$@" "$dst" || fail "$ns cannot reach $dst"
    in_ns "$ns" ping -c 3 -i 0.2 -W 1 "$@" "$dst" >/dev/null || fail "$ns loses packets to $dst"
}
# The NAT port a whoami answer shows is in the host's block.
expect_nat() {  # ns public-address first-port
    local got
    got=$(fetch "$1" "http://$internet:$whoami_port/") || fail "$1 cannot reach the internet"
    local addr=${got% *} port=${got#* }
    [[ $addr == "$2" ]] || fail "$1 came from $addr, not the NAT address $2"
    ((port >= $3 && port < $3 + 1024)) || fail "$1's NAT port $port is outside $3-$(($3 + 1023))"
}
# Which edge's outside port received the most bytes in a second.
busiest_inbound() {
    local before1 before2 after1 after2
    before1=$(in_ns "$e1" cat /sys/class/net/out0/statistics/rx_bytes)
    before2=$(in_ns "$e2" cat /sys/class/net/out0/statistics/rx_bytes)
    sleep 1
    after1=$(in_ns "$e1" cat /sys/class/net/out0/statistics/rx_bytes)
    after2=$(in_ns "$e2" cat /sys/class/net/out0/statistics/rx_bytes)
    if ((after1 - before1 >= after2 - before2)); then echo 1; else echo 2; fi
}
download() {  # name ns url: a rate-limited fetch of big in the background
    in_ns "$2" curl -sf --max-time 90 --limit-rate 400k -o "$workdir/$1.got" "$3" \
        >"$workdir/$1.log" 2>&1 &
    pids[$1]=$!
}
download_ok() {  # name
    wait "${pids[$1]}" || fail "download $1 broke"
    unset "pids[$1]"
    cmp -s "$workdir/$1.got" "$workdir/www-inet/big" || cmp -s "$workdir/$1.got" "$workdir/www-ga/big" ||
        fail "download $1 arrived damaged"
}
# ---- Control ------------------------------------------------------------------

# Sends "VERB ID ARGS..." to a role (h1, h2, e1, e2) and waits for its
# answer. The ID counter lives in a file: callers run this in $(...).
echo 0 >"$workdir/control_seq"
control() {  # role verb [args...]
    local role=$1 verb=$2
    shift 2
    local id
    id=$(($(<"$workdir/control_seq") + 1))
    echo "$id" >"$workdir/control_seq"
    echo "$verb $id $*" >"$workdir/$role.ctl"
    for ((i = 0; i < timeout_s * 10; ++i)); do
        if grep -Eq "^(done|refused|status|unknown) $id( |$)" "$workdir/$role.out"; then
            grep -E "^(done|refused|status|unknown) $id( |$)" "$workdir/$role.out"
            return 0
        fi
        sleep 0.1
    done
    fail "$role did not answer '$verb $id $*'"
}
expect_done() {  # role verb [args...]
    local answer
    answer=$(control "$@")
    [[ $answer == done* ]] || fail "$1: '$*' gave '$answer'"
}
forwarded() {  # edge: packets it forwarded to another group
    local answer
    answer=$(control "$1" status)
    answer=${answer#*forwarded=}
    echo "${answer%% *}"
}
transit() {  # edge: transit packets it delivered
    local answer
    answer=$(control "$1" status)
    answer=${answer#*transit=}
    echo "${answer%% *}"
}
# A download that must stay running while the groups change.
still_running() {  # name
    kill -0 "${pids[$1]}" 2>/dev/null || fail "download $1 ended early (it should span the moves)"
}

# ---- 1. One group --------------------------------------------------------------

expect_done e1 group 1 1 "$edge1" "$edge2"
expect_done e2 group 1 1 "$edge1" "$edge2"
expect_done h1 group 1 1 "$edge1" "$edge2"
expect_done h2 group 1 1 "$edge1" "$edge2"
reach "$inet" "$eip"
[[ $(fetch "$inet" "http://$eip:$http_port/hello") == hello ]] ||
    fail "the internet cannot fetch from ga's Elastic IP in one group"
expect_nat "$gc" "$nat" 5120
expect_nat "$gb" "$nat" 6144
echo "ok: one edge group"

# A download from the internet to ga's Elastic IP across every move, and
# one from gb out through the NAT gateway.
in_ns "$inet" curl -sf --max-time 120 --limit-rate 150k -o "$workdir/in_dl.got" \
    "http://$eip:$http_port/big" >"$workdir/in_dl.log" 2>&1 &
pids[in_dl]=$!
in_ns "$gb" curl -sf --max-time 120 --limit-rate 150k -o "$workdir/out_dl.got" \
    "http://$internet:$http_port/big" >"$workdir/out_dl.log" 2>&1 &
pids[out_dl]=$!
sleep 2

# ---- 2. Two groups, forward mode -------------------------------------------------

# The design's order: the new group's edge first (edge 2 already holds the
# Elastic IP's address entry), then the hosts, then the old group's slice.
expect_done e2 group 2 1 "$edge2"
expect_done e2 group 1 2 peer "$edge1"
expect_done e1 group 1 2 "$edge1"
expect_done e1 group 2 1 peer "$edge2"
expect_done h1 group 2 1 "$edge2"
expect_done h2 group 1 2 "$edge1"
expect_done e1 forward 2
# The pool is group 1's: the internet routes it to edge 1 only.
ip -n "$inet" route replace 203.0.113.0/24 via 192.0.2.2 dev lan0
before=$(forwarded e1)
sleep 3
still_running in_dl
after=$(forwarded e1)
((after > before)) || fail "edge 1 forwarded nothing to group 2 ($before -> $after)"
(($(transit e2) > 0)) || fail "edge 2 delivered no transit frame"
[[ $(fetch "$inet" "http://$eip:$http_port/hello") == hello ]] ||
    fail "the internet cannot fetch from ga's Elastic IP through forward mode"
# The NAT gateway's hosts now span the groups (task 20): gb (host 2)
# still leaves by edge 1, and gc (host 1) by edge 2, both from the NAT
# address. gc's replies come back to the pool's group, edge 1, which
# forwards host 1's port block to group 2 (forward_block), since host 1
# no longer takes edge 1's frames (rx_drop_not_edge).
before=$(forwarded e1)
expect_nat "$gc" "$nat" 5120
after=$(forwarded e1)
((after > before)) || fail "edge 1 forwarded none of gc's NAT replies to group 2"
expect_nat "$gb" "$nat" 6144
reach "$ga" "$internet"
echo "ok: two edge groups, the Elastic IP forwarded from group 1 to group 2 ($after packets)"

# ---- 3. Re-home ------------------------------------------------------------------

ip -n "$inet" route replace "$eip/32" via 192.0.2.3 dev lan0
sleep 1
before=$(forwarded e1)
sleep 2
still_running in_dl
after=$(forwarded e1)
((after == before)) || fail "edge 1 still forwards after the re-home ($before -> $after)"
[[ $(fetch "$inet" "http://$eip:$http_port/hello") == hello ]] ||
    fail "the internet cannot fetch from ga's re-homed Elastic IP"
echo "ok: the Elastic IP re-homed to group 2 by a host route"

# ---- 4. Back to one group ----------------------------------------------------------

expect_done e1 address
expect_done e1 group 1 3 "$edge1" "$edge2"
expect_done e2 group 1 3 "$edge1" "$edge2"
expect_done h1 group 1 2 "$edge1" "$edge2"
expect_done h2 group 1 3 "$edge1" "$edge2"
ip -n "$inet" route del "$eip/32"
lan_routed
sleep 2
expect_nat "$gc" "$nat" 5120
expect_nat "$gb" "$nat" 6144
for dl in in_dl out_dl; do
    wait "${pids[$dl]}" || fail "download $dl broke while the groups changed"
    unset "pids[$dl]"
done
cmp -s "$workdir/in_dl.got" "$workdir/www-ga/big" || fail "the inbound download arrived damaged"
cmp -s "$workdir/out_dl.got" "$workdir/www-inet/big" || fail "the outbound download arrived damaged"
[[ $(fetch "$inet" "http://$eip:$http_port/hello") == hello ]] ||
    fail "the internet cannot fetch from ga's Elastic IP back in one group"
echo "ok: back to one edge group; both downloads arrived intact"

# ---- Counters -----------------------------------------------------------------

stop e1
stop e2
stop h1
stop h2
cat "$workdir"/*.err
grep -q 'edge_forwarded' "$workdir/e1.err" || fail "edge 1 forwarded nothing"
grep -q 'edge_transit_in' "$workdir/e2.err" || fail "edge 2 took no transit frame"
grep -q 'edge_drop_loop' "$workdir"/e*.err && fail "an edge saw a forwarding loop"
echo "PASS"
