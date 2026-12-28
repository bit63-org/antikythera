#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Network-namespace test of the bulk channel's fallback (fleet-scale-
# networking task 12a, Requirements 6.3, 6.6 and 10.3).
#
# Two network roles (tests/vpc_netns_role) in namespaces r1 and r2, joined
# by an IPv6 underlay through a bridge namespace, carry a VPC as a stream.
# Role 1 runs a frame store in a third namespace on the same bridge and
# plays the controller for its stream: a delta over 16 KiB goes by notice
# while the role reports its bulk channel up, anything else inline (the
# SMBus path). ga (NIC 0x11 on role 1) pings gb (NIC 0x22 on role 2)
# throughout.
#
# Checks:
#   1. SMBus only: with no bulk channel, a large delta goes inline.
#   2. The channel comes up: a large delta goes by notice and is fetched;
#      a small one still goes inline.
#   3. The store cuts its answers mid transfer: the notice falls back,
#      the role reports its channel down, the next large delta goes
#      inline, and the controller's resend brings the role level with
#      the fallen-back delta let go.
#   4. The store mends: a probe finds the channel back, and large deltas
#      go by notice again.
#   5. The same with the store's link cut instead, and mended.
#   6. Traffic between the guests loses nothing beyond noise.
#
# Needs root, iproute2, ping and /dev/net/tun. Exits 77 (ctest
# SKIP_RETURN_CODE) when any of those is missing or the kernel has no
# IPv6, so an unprivileged ctest run skips it; CI runs it under sudo.
#
# Usage: bulk_netns.sh PATH/TO/vpc_netns_role

set -euo pipefail

readonly skip=77
readonly role_bin=${1:?usage: bulk_netns.sh PATH/TO/vpc_netns_role}

# The VPC is fixed in tests/vpc_netns_role.cpp; these must match it.
readonly vtep1=fd5a:7600::1 vtep2=fd5a:7600::2 store=fd5a:7600::9
readonly ip_b=10.0.2.34
readonly gw_a=10.0.1.1 gw_b=10.0.2.1 ip_a=10.0.1.17
readonly timeout_s=20
# Pings every 0.2 s for the whole run; a fallback or a probe never touches
# the data plane, so nothing should be lost beyond noise.
readonly ping_count=400 loss_max=4
# A pass takes about 85 s. Past this the watchdog prints what every
# process of the test is doing and kills them, so a stall fails with its
# stacks instead of running into the job's timeout with no log at all.
readonly watchdog_s=${BULK_NETNS_WATCHDOG:-240}

skip_test() {
    echo "SKIP: $*"
    exit "$skip"
}

[[ $(id -u) -eq 0 ]] || skip_test "needs root (CI runs it under sudo)"
for tool in ip ping; do
    command -v "$tool" >/dev/null || skip_test "$tool not installed"
done
[[ -c /dev/net/tun ]] || skip_test "no /dev/net/tun"
[[ -d /proc/sys/net/ipv6 ]] || skip_test "the kernel has no IPv6"
[[ -x $role_bin ]] || { echo "FAIL: $role_bin is not executable"; exit 1; }

suffix=$$
ul=akblk-ul-$suffix
r1=akblk-r1-$suffix
r2=akblk-r2-$suffix
st=akblk-st-$suffix
ga=akblk-ga-$suffix
gb=akblk-gb-$suffix
namespaces=("$ul" "$r1" "$r2" "$st" "$ga" "$gb")
workdir=$(mktemp -d)
role_pids=()
ping_pid=
watchdog_pid=

# One process's threads: state, kernel wait channel and kernel stack,
# and with gdb the user stacks of a debug build.
diagnose_pid() {  # pid
    local - pid=$1 task
    set +e
    [[ -d /proc/$pid ]] || { echo "--- pid $pid: gone"; return 0; }
    echo "--- pid $pid: $(tr '\0' ' ' <"/proc/$pid/cmdline")"
    for task in /proc/"$pid"/task/*; do
        echo "thread ${task##*/} $(<"$task/comm") state $(awk '{print $3}' "$task/stat")" \
            "wchan $(cat "$task/wchan" 2>/dev/null)"
        sed 's/^/    /' "$task/stack" 2>/dev/null
    done
    if command -v gdb >/dev/null; then
        timeout 60 gdb -p "$pid" -batch -ex 'thread apply all bt' </dev/null 2>&1 |
            grep -Ev '^\[(New LWP|Thread debugging|Inferior)' || true
    fi
}

# Every child of this script but `self`, the roles and ping above all.
diagnose() {  # self
    local - pid
    set +e
    echo "--- processes"
    ps -o pid,ppid,stat,wchan:30,etime,args --ppid "$$" 2>&1
    for pid in $(pgrep -P "$$"); do
        [[ $pid == "$1" ]] || diagnose_pid "$pid"
    done
}

# Its report goes to stderr as it is written, not only to cleanup: a
# process stuck in the kernel ignores SIGKILL and may keep cleanup from
# ever printing anything.
watchdog() {
    set +e
    local self=$BASHPID
    sleep "$watchdog_s"
    {
        echo "WATCHDOG: the test was still running after $watchdog_s s"
        date -u +%T.%N
        diagnose "$self"
        # A process in uninterruptible sleep anywhere on the host (an
        # ip command waiting on the RTNL, say) and the kernel's own
        # hung-task reports.
        echo "--- D-state processes"
        for pid in $(ps -eo pid=,stat= | awk '$2 ~ /^D/ {print $1}'); do
            diagnose_pid "$pid"
        done
        echo "--- dmesg"
        dmesg | tail -n 200
    } 2>&1 | tee "$workdir/watchdog.log" >&2
    for pid in $(pgrep -P "$$"); do
        [[ $pid == "$self" ]] || kill -KILL "$pid" 2>/dev/null
    done
}

# Stops a role: SIGTERM, five seconds to exit, then its stacks and
# SIGKILL, so a role that stalls on its way out cannot hang the test.
# Returns the role's exit status.
stop_role() {  # pid
    local - pid=$1
    set +e
    kill -TERM "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null; return; }
    for ((i = 0; i < 50; ++i)); do
        [[ $(ps -o stat= -p "$pid") == Z* ]] && break
        sleep 0.1
    done
    if [[ -n $(ps -o stat= -p "$pid") && $(ps -o stat= -p "$pid") != Z* ]]; then
        echo "role pid $pid still running 5 s after SIGTERM"
        diagnose_pid "$pid"
        kill -KILL "$pid"
    fi
    wait "$pid"
}

cleanup() {
    local status=$?
    set +e
    if [[ -n $watchdog_pid ]]; then
        # The watchdog first: killing its sleep first would wake it.
        kill "$watchdog_pid" 2>/dev/null
        pkill -P "$watchdog_pid" 2>/dev/null
        wait "$watchdog_pid" 2>/dev/null
    fi
    [[ -n $ping_pid ]] && kill "$ping_pid" 2>/dev/null
    for pid in "${role_pids[@]}"; do
        stop_role "$pid"
    done
    [[ -s $workdir/watchdog.log ]] && status=1
    if [[ $status -ne 0 ]]; then
        for log in "$workdir"/watchdog.log "$workdir"/trace "$workdir"/*.out "$workdir"/*.err \
            "$workdir"/*.ping; do
            [[ -f $log ]] && { echo "--- $(basename "$log")"; cat "$log"; }
        done
    fi
    for ns in "${namespaces[@]}"; do
        ip netns del "$ns" 2>/dev/null
    done
    rm -rf "$workdir"
    exit "$status"
}
trap cleanup EXIT
watchdog </dev/null >/dev/null &
watchdog_pid=$!

# To stderr: control() runs in $(...), which would swallow stdout.
fail() {
    echo "FAIL: $*" >&2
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

for ns in "${namespaces[@]}"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done

# The underlay: a bridge in its own namespace, one veth to each role and
# one to the frame store.
ip -n "$ul" link add br0 type bridge
ip -n "$ul" link set br0 up
n=0
for spec in "$r1=$vtep1" "$r2=$vtep2" "$st=$store"; do
    n=$((n + 1))
    ns=${spec%%=*}
    addr=${spec#*=}
    ip link add "akblk$n" netns "$ns" type veth peer name "port$n" netns "$ul"
    ip -n "$ul" link set "port$n" master br0 up
    ip -n "$ns" addr add "$addr/64" dev "akblk$n" nodad
    ip -n "$ns" link set "akblk$n" up
done

ip -n "$r1" tuntap add dev tapa mode tap
ip -n "$r2" tuntap add dev tapb mode tap

# The roles start with ip netns exec itself, not in_ns: a backgrounded
# shell function is a subshell, so $! would name it rather than the role.
start_role() {  # role ns tap nic mac [extra options]
    local role=$1 ns=$2 tap=$3 nic=$4 mac=$5
    shift 5
    mkfifo "$workdir/r$role.ctl"
    ip netns exec "$ns" "$role_bin" --role "$role" \
        --vtep1 "$vtep1" --vtep2 "$vtep2" \
        --control "$workdir/r$role.ctl" --tap "$tap=$nic,$mac" "$@" \
        >"$workdir/r$role.out" 2>"$workdir/r$role.err" &
    role_pids+=($!)
}
start_role 1 "$r1" tapa 0x11 02:00:00:00:00:11 --bulk-store "$st@$store"
start_role 2 "$r2" tapb 0x22 02:00:00:00:00:22
for role in 1 2; do
    out=$workdir/r$role.out
    for ((i = 0; i < timeout_s * 10; ++i)); do
        grep -q '^ready' "$out" && break
        sleep 0.1
    done
    grep -q '^ready' "$out" || fail "role $role did not start"
done
mtu=$(awk '/^ready/ {print $2}' "$workdir/r1.out")
echo "roles ready, guest MTU $mtu"

guest() {  # role-ns guest-ns tap mac address gateway
    local rns=$1 ns=$2 tap=$3 mac=$4 addr=$5 gw=$6
    ip -n "$rns" link set "$tap" netns "$ns"
    ip -n "$ns" link set "$tap" address "$mac" mtu "$mtu" up
    ip -n "$ns" addr add "$addr/24" dev "$tap"
    ip -n "$ns" route add default via "$gw" dev "$tap"
}
guest "$r1" "$ga" tapa 02:00:00:00:00:11 "$ip_a" "$gw_a"
guest "$r2" "$gb" tapb 02:00:00:00:00:22 "$ip_b" "$gw_b"

# Sends a control command to a role and prints its answer line. The
# command counter lives in a file, since callers run this in $(...).
echo 0 >"$workdir/control_seq"
control() {  # role verb [argument]
    local role=$1 verb=$2
    local id
    id=$(($(<"$workdir/control_seq") + 1))
    echo "$id" >"$workdir/control_seq"
    local out=$workdir/r$1.out
    echo "$(date -u +%T.%N) r$role <- $verb $id" >>"$workdir/trace"
    # Opening the fifo blocks until the role reads it: a role that has
    # exited would hang the job until its timeout, with no logs.
    # shellcheck disable=SC2016 # expanded by the inner shell
    timeout "$timeout_s" bash -c 'echo "$1" >"$2"' _ "$verb $id" "$workdir/r$role.ctl" ||
        fail "role $role is not reading its control fifo for '$verb $id' (exited?)"
    local answer="^(done|refused|mode|unknown|sent|resent|bulk) $id( |$)"
    for ((i = 0; i < timeout_s * 10; ++i)); do
        if grep -Eq "$answer" "$out"; then
            grep -E "$answer" "$out" | tee -a "$workdir/trace"
            return 0
        fi
        sleep 0.1
    done
    fail "role $role did not answer '$verb $id'"
}
expect_done() {  # role verb
    local answer
    answer=$(control "$1" "$2")
    [[ $answer == done* ]] || fail "role $1: '$2' gave '$answer'"
}
# Sends role 1 the next delta of `size` and checks the path it took.
send() {  # size notice|inline
    local answer
    answer=$(control 1 "send $1")
    [[ $answer == "sent "*" $2" ]] || fail "send $1: expected $2, got '$answer'"
}
# Waits until role 1's bulk line matches a regular expression.
bulk_until() {  # regex what
    local line
    for ((t = 0; t < timeout_s * 2; ++t)); do
        line=$(control 1 bulk)
        [[ $line =~ $1 ]] && { echo "  $line"; return 0; }
        sleep 0.5
    done
    fail "$2: last '$line'"
}
field() {  # name line
    [[ $2 =~ (^| )$1=([0-9]+) ]] && echo "${BASH_REMATCH[2]}"
}

# The VPC moves to its stream on both roles, then traffic starts.
for role in 1 2; do
    expect_done "$role" stream
done
retry "$timeout_s" in_ns "$ga" ping -c 1 -W 1 "$ip_b" || fail "ga cannot reach gb"
ip netns exec "$ga" ping -c "$ping_count" -i 0.2 -W 1 "$ip_b" >"$workdir/ga.ping" 2>&1 &
ping_pid=$!

# 1. SMBus only.
send big inline
bulk_until "up=0 seq=11 pending=0" "the inline delta did not apply"
echo "ok: with no bulk channel a large delta goes inline"

# 2. The channel comes up.
expect_done 1 bulk-on
send big notice
bulk_until "up=1 seq=12 pending=0 fetched=1 " "the notice was not fetched"
send small inline
bulk_until "up=1 seq=13 pending=0 fetched=1 " "the small delta did not apply"
echo "ok: a large delta goes by notice and is fetched; a small one goes inline"

# 3. The store cuts every answer mid transfer.
expect_done 1 "fault 1000"
send big notice
bulk_until "up=0 seq=13 pending=1 fetched=1 fallbacks=1 " "the notice did not fall back"
send big inline  # the role reported its channel down: inline, held behind 14
answer=$(control 1 resend)
[[ $answer == "resent "* ]] || fail "resend gave '$answer'"
bulk_until "up=0 seq=15 pending=0 .* superseded=1 " "the resend did not bring the role level"
echo "ok: a cut transfer falls back, and the resend brings the role level"

# 4. The store mends; a probe finds the channel back.
expect_done 1 "fault 0"
bulk_until "up=1 seq=15 " "no probe found the channel back"
send big notice
bulk_until "up=1 seq=16 pending=0 fetched=[3-9]" "the notice after the probe was not fetched"
echo "ok: a probe finds the channel back, and notices are fetched again"

# 5. The store's link goes down, then comes back. It is cut at the
# bridge, not by downing akblk3: an interface set down loses its IPv6
# addresses (keep_addr_on_down is 0), so the store would come back
# without the address it listens on. Here akblk3 only loses carrier.
ip -n "$ul" link set port3 down
send big notice
bulk_until "up=0 seq=16 pending=1 " "the cut link did not fall back"
answer=$(control 1 resend)
[[ $answer == "resent "*" 1" ]] || fail "resend gave '$answer'"
bulk_until "up=0 seq=17 pending=0 " "the resend after the link cut failed"
ip -n "$ul" link set port3 up
bulk_until "up=1 seq=17 " "no probe found the link back"
send big notice
bulk_until "up=1 seq=18 pending=0 " "the notice after the link came back was not fetched"
echo "ok: a cut link falls back and comes back"

# 6. Traffic.
wait "$ping_pid" || true
ping_pid=
got=$(awk '/packets transmitted/ {print $4}' "$workdir/ga.ping")
[[ -n $got ]] || fail "ping printed no summary"
echo "  $got of $ping_count answered"
sent=$(awk '/packets transmitted/ {print $1}' "$workdir/ga.ping")
((sent - got <= loss_max)) || fail "ping lost $((sent - got)) (at most $loss_max)"
echo "ok: traffic ran throughout"

for pid in "${role_pids[@]}"; do
    stop_role "$pid" || fail "a role exited with an error"
done
role_pids=()
cat "$workdir"/r*.err
echo "PASS"
