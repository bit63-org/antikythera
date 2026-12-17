#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Network-namespace internet gateway test (vpc-internet-gateways task 10,
# Requirements 1.5 and 13.4).
#
# Two host roles (tests/vpc_netns_role with --edge1/--edge2) and two edge
# roles (tests/vpc_netns_edge) on one IPv6 underlay bridge (namespace ul),
# all talking WireGuard. The hosts' NICs are TAPs in guest namespaces,
# where the kernel's own stack is the guest; the edges' outside ports are
# veths on a LAN bridge in namespace inet, which is the upstream router
# and the internet (198.51.100.20 and 2400::1 on its loopback):
#
#   ga  NIC 0x11 on host 1, subnet A, Elastic IP, public IPv6
#       2001:db8:ff00:101::11 behind the egress-only gateway
#   gc  NIC 0x33 on host 1, subnet B, NAT gateway (host 1's block 4)
#   gb  NIC 0x22 on host 2, subnet B, NAT gateway (host 2's block 5)
#
# Routed mode (the LAN is 192.0.2.0/24 and 2001:db8:1::/64; inet routes
# 203.0.113.0/24 and 2001:db8:ff00::/40 to both edges, ECMP):
#   1. ping and HTTP (curl) from the internet to ga's Elastic IP
#      203.0.113.17, and from ga to the internet.
#   2. NAT: gc's and gb's connections arrive from 203.0.113.10 with ports
#      in their host's block; nothing unsolicited reaches the NAT address
#      (nc).
#   3. Egress-only: ga reaches 2400::1 over IPv6 (ping, curl); the
#      internet cannot connect to ga's IPv6 address (nc), and host 1
#      counts rx_drop_eigw_unsolicited.
#   4. Hairpin: gc fetches from ga's Elastic IP and ga sees it come from
#      the NAT address; it never leaves the edge.
#   5. tracepath from the internet to the Elastic IP finds the guest MTU
#      (the edge's fragmentation-needed), from ga the internet.
#   6. Failover: the edge carrying a download from the internet to gc is
#      killed and its route withdrawn (what BGP will do, task 15); the
#      download completes through the other edge.
# On-link mode (edges restarted; the pool is 192.168.77.128/25 on the LAN
# 192.168.77.0/24, the edges answer ARP for it):
#   7. ping and curl from the internet to ga's 192.168.77.145, NAT from gc
#      as 192.168.77.138.
#   8. Failover: the edge answering ARP for 192.168.77.145 is killed during
#      a download from ga; the other announces it (gratuitous ARP) and
#      the download completes.
#
# Needs root, iproute2, dhclient (isc-dhcp-client), ping, curl, nc
# (netcat-openbsd), tracepath (iputils-tracepath) and python3. Exits 77
# (ctest SKIP_RETURN_CODE) when any is missing, so an unprivileged ctest
# run skips it; CI runs it under sudo.
#
# Usage: [EDGE_IO=packet|xdp|auto] vpc_netns_edge.sh PATH/TO/vpc_netns_role
#        PATH/TO/vpc_netns_edge
#
# EDGE_IO picks the edges' outside port (the operator file's `io`):
# packet (AF_PACKET, the default) or xdp (AF_XDP, task 16, which also
# puts the edges' underlay on AF_XDP; the edge drivers must be built with
# libbpf). CI runs the scenario with both.

set -euo pipefail

readonly skip=77
readonly role_bin=${1:?usage: vpc_netns_edge.sh PATH/TO/vpc_netns_role PATH/TO/vpc_netns_edge}
readonly edge_bin=${2:?usage: vpc_netns_edge.sh PATH/TO/vpc_netns_role PATH/TO/vpc_netns_edge}
readonly edge_io=${EDGE_IO:-packet}
# With AF_XDP the edges' underlay goes over AF_XDP too (task 16b); the
# hosts stay on kernel sockets, so each side checks the other's framing.
underlay_io=()
[[ $edge_io == xdp ]] && underlay_io=(--xdp-underlay u0)
readonly underlay_io

# Fixed in tests/vpc_netns_role.cpp and tests/vpc_netns_edge.cpp.
readonly vtep1=fd5a:7700::1 vtep2=fd5a:7700::2 edge1=fd5a:7700::3 edge2=fd5a:7700::4
readonly ip6_a=2001:db8:ff00:101::11
readonly eip=203.0.113.17 nat=203.0.113.10
readonly eip_lan=192.168.77.145 nat_lan=192.168.77.138
readonly internet=198.51.100.20 internet6=2400::1
readonly http_port=8080 whoami_port=8081
readonly big_bytes=4194304
readonly timeout_s=15

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
for tool in ip dhclient ping curl nc tracepath python3; do
    command -v "$tool" >/dev/null || skip_test "$tool not installed"
done
[[ -c /dev/net/tun ]] || skip_test "no /dev/net/tun"
[[ -d /proc/sys/net/ipv6 ]] || skip_test "the kernel has no IPv6"
for bin in "$role_bin" "$edge_bin"; do
    [[ -x $bin ]] || { echo "FAIL: $bin is not executable"; exit 1; }
done

suffix=$$
h1=akigw-h1-$suffix
h2=akigw-h2-$suffix
e1=akigw-e1-$suffix
e2=akigw-e2-$suffix
ul=akigw-ul-$suffix
inet=akigw-inet-$suffix
ga=akigw-ga-$suffix
gb=akigw-gb-$suffix
gc=akigw-gc-$suffix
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
    local out="$workdir/e$n.$mode.out"
    ip netns exec "$ns" "$edge_bin" --edge "$n" --config "$workdir/e$n.$mode.conf" \
        --host1 "$vtep1" --host2 "$vtep2" --edge1 "$edge1" --edge2 "$edge2" "${underlay_io[@]}" \
        >"$out" 2>"$workdir/e$n.$mode.err" &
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
ip netns exec "$h1" "$role_bin" --role 1 --vtep1 "$vtep1" --vtep2 "$vtep2" \
    --edge1 "$edge1" --edge2 "$edge2" \
    --tap tapa=0x11,02:00:00:00:00:11 --tap tapc=0x33,02:00:00:00:00:33 \
    >"$workdir/h1.out" 2>"$workdir/h1.err" &
pids[h1]=$!
ip netns exec "$h2" "$role_bin" --role 2 --vtep1 "$vtep1" --vtep2 "$vtep2" \
    --edge1 "$edge1" --edge2 "$edge2" --tap tapb=0x22,02:00:00:00:00:22 \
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

# ---- Routed mode --------------------------------------------------------------

# 1. Elastic IP in and out.
reach "$inet" "$eip"
[[ $(fetch "$inet" "http://$eip:$http_port/hello") == hello ]] ||
    fail "the internet cannot fetch from ga's Elastic IP"
reach "$ga" "$internet"
[[ $(fetch "$ga" "http://$internet:$whoami_port/") == "$eip "* ]] ||
    fail "ga does not reach the internet from its Elastic IP"
echo "ok: Elastic IP in and out (ping, curl)"

# 2. NAT out and back; nothing in unasked.
expect_nat "$gc" "$nat" 5120
expect_nat "$gb" "$nat" 6144
reach "$gc" "$internet"
in_ns "$inet" nc -z -w 2 "$nat" 5200 && fail "the internet connected to the NAT address"
echo "ok: NAT from both hosts' blocks, nothing unsolicited in"

# 3. Egress-only IPv6.
reach "$ga" "$internet6" -6
[[ $(fetch "$ga" "http://[$internet6]:$whoami_port/") == "$ip6_a "* ]] ||
    fail "ga does not reach the internet over IPv6 from its own address"
in_ns "$inet" nc -z -w 2 "$ip6_a" "$http_port" && fail "the internet connected to ga over IPv6"
echo "ok: egress-only IPv6 out, nothing in"

# 4. Hairpin: gc to ga's Elastic IP, seen from the NAT address.
[[ $(fetch "$gc" "http://$eip:$http_port/hello") == hello ]] ||
    fail "gc cannot reach ga's Elastic IP"
grep -q "^$nat " "$workdir/ga_http.log" || fail "ga did not see gc as the NAT address"
echo "ok: hairpin from a NAT guest to an Elastic IP"

# 5. tracepath: the internet learns the guest MTU from the edge.
trace=$(in_ns "$inet" tracepath -n -m 6 "$eip" 2>&1) || true
echo "$trace"
grep -q "pmtu $mtu" <<<"$trace" || fail "the internet did not learn the path MTU $mtu"
trace=$(in_ns "$ga" tracepath -n -m 6 "$internet" 2>&1) || true
grep -q "Resume: pmtu" <<<"$trace" || fail "tracepath from ga did not finish"
echo "ok: tracepath both ways, PMTU $mtu"

# 6. Failover: the edge carrying a download is killed and withdrawn.
download routed_dl "$gc" "http://$internet:$http_port/big"
sleep 1
victim=$(busiest_inbound)
survivor=$((3 - victim))
kill_edge "$victim"
ip -n "$inet" route replace 203.0.113.0/24 via "192.0.2.$((survivor + 1))" dev lan0
ip -n "$inet" -6 route replace 2001:db8:ff00::/40 via "2001:db8:1::$((survivor + 1))" dev lan0
download_ok routed_dl
[[ $(fetch "$inet" "http://$eip:$http_port/hello") == hello ]] ||
    fail "the Elastic IP is unreachable after edge $victim failed"
echo "ok: edge $victim killed mid-download; it finished through edge $survivor"
stop "e$survivor"

# ---- On-link mode -------------------------------------------------------------

ip -n "$inet" route del 203.0.113.0/24 2>/dev/null || true
ip -n "$inet" addr flush dev lan0 scope global
ip -n "$inet" addr add 192.168.77.1/24 dev lan0
ip -n "$inet" addr add 2001:db8:1::1/64 dev lan0 nodad
start_edge 1 on-link
start_edge 2 on-link

# 7. The Elastic IP is on the LAN.
reach "$inet" "$eip_lan"
[[ $(fetch "$inet" "http://$eip_lan:$http_port/hello") == hello ]] ||
    fail "the internet cannot fetch from ga's on-link Elastic IP"
expect_nat "$gc" "$nat_lan" 5120
echo "ok: on-link Elastic IP and NAT"

# 8. Failover: the edge answering ARP for the Elastic IP is killed.
download onlink_dl "$inet" "http://$eip_lan:$http_port/big"
sleep 1
owner=$(ip -n "$inet" neigh show "$eip_lan" | grep -o '02:ed:00:00:00:0[12]') ||
    fail "nobody answered ARP for $eip_lan"
victim=${owner: -1}
survivor=$((3 - victim))
kill_edge "$victim"
# A trace of the takeover, shown if the download breaks.
for ((i = 0; i < 45; ++i)); do
    echo "$(date +%T.%N | cut -c1-12) $(stat -c %s "$workdir/onlink_dl.got" 2>/dev/null)" \
        "$(ip -n "$inet" neigh show "$eip_lan")"
    sleep 2
done >"$workdir/onlink_trace.log" 2>&1 &
tracer=$!
download_ok onlink_dl
kill "$tracer" 2>/dev/null || true
grep -q "02:ed:00:00:00:0$survivor" <<<"$(ip -n "$inet" neigh show "$eip_lan")" ||
    fail "edge $survivor did not take $eip_lan over"
echo "ok: edge $victim killed mid-download; edge $survivor announced $eip_lan and it finished"
stop "e$survivor"

# ---- Counters -----------------------------------------------------------------

stop h1
stop h2
cat "$workdir"/*.err
grep -q 'rx_drop_eigw_unsolicited' "$workdir/h1.err" ||
    fail "host 1 dropped no unsolicited IPv6"
grep -q 'tx_nat' "$workdir/h2.err" || fail "host 2 translated nothing"
grep -q 'gratuitous_arp' "$workdir"/e*.on-link.err || fail "no edge announced an address"
echo "PASS"
