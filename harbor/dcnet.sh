#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor's datacenter network (.kiro/specs/harbor-virt-on-virt/
# Requirement 4.2, task 7): one network namespace per server, each joined
# to a bridge, br-dc, that stands in for the datacenter network. A server's
# namespace holds one veth, dc0, with the server's ULA IPv6 addresses: its
# own, and one per network role (each role is its own VTEP). Every board
# process of the server runs inside it, so VTEP traffic between servers
# crosses br-dc. The bridge sits in a namespace of its own too, with the
# datacenter's address, so nothing on the host's own network changes.
#
# Run as an ordinary user, the namespaces are owned by an unprivileged
# user namespace (the caller is root inside it, and only there); run as
# root, they are plain network namespaces. Either way each namespace is
# held by a `sleep` process, and `down` (or killing those) removes them.
#
# Usage:
#   harbor/dcnet.sh up [--dir DIR] SERVER=ADDR[,ADDR...] ...
#       create br-dc and one namespace per SERVER with those addresses
#       (the first is the server's own); `topology.py dc-plan FILE`
#       prints these words for a topology file
#   harbor/dcnet.sh exec [--dir DIR] SERVER|dc -- COMMAND [ARG...]
#       run COMMAND in SERVER's namespace (exec: COMMAND keeps this
#       process's PID, so whoever started it can signal it)
#   harbor/dcnet.sh check [--dir DIR]
#       from every server, ping every address of every other server and
#       of the datacenter; exits non-zero if one does not answer
#   harbor/dcnet.sh status [--dir DIR]     list the namespaces and addresses
#   harbor/dcnet.sh down [--dir DIR]       remove every namespace
#   harbor/dcnet.sh probe                  can this host make the namespaces?
#
# DIR defaults to $HARBOR_RUN_DIR/dcnet. Addresses are /64s on one prefix
# (topology.py picks them); they are added with `nodad`, so a board process
# can bind its VTEP the moment `up` returns.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

DC_BRIDGE="br-dc"
DC_IF="dc0"

cmd="${1:-}"
[[ $# -gt 0 ]] && shift
dir="${RUN_DIR}/dcnet"
if [[ "${1:-}" == "--dir" ]]; then
    dir="$2"
    shift 2
fi

# enter PID KINDS COMMAND...: exec COMMAND in the namespaces (KINDS: user,
# net or both, comma-separated) of process PID. In a user namespace it
# becomes that namespace's root. Not nsenter: util-linux before 2.40 calls
# setgroups() there, which an unprivileged user namespace refuses
# (setgroups is "deny" for it), so nsenter -U fails as an ordinary user.
enter() {
    exec python3 -I -c '
import os, sys
pid, kinds, argv = sys.argv[1], sys.argv[2].split(","), sys.argv[3:]
flags = {"user": os.CLONE_NEWUSER, "net": os.CLONE_NEWNET}
fds = {k: os.open(f"/proc/{pid}/ns/{k}", os.O_RDONLY) for k in kinds}
for k in ("user", "net"):  # the user namespace first: it grants the rest
    if k in fds:
        os.setns(fds[k], flags[k])
        os.close(fds[k])
if "user" in kinds:
    os.setresgid(0, 0, 0)
    os.setresuid(0, 0, 0)
os.execvp(argv[0], argv)
' "$@"
}

# The namespaces a command joins to run in one of this run's, from the
# mode `up` recorded: with a user namespace, that one too.
ns_kinds() {
    if [[ "$(cat "${dir}/mode")" == "userns" ]]; then
        echo "user,net"
    else
        echo "net"
    fi
}

holder_pid() {
    local f="${dir}/$1.pid" pid
    [[ -f "${f}" ]] || die "no namespace named $1 (harbor/dcnet.sh up)"
    pid="$(cat "${f}")"
    kill -0 "${pid}" 2>/dev/null || die "namespace $1's holder (pid ${pid}) is gone; harbor/dcnet.sh down, then up"
    printf '%s\n' "${pid}"
}

# in_ns NAME CMD...: run CMD in that namespace (a child process).
in_ns() {
    local name="$1" pid
    shift
    pid="$(holder_pid "${name}")"
    (enter "${pid}" "$(ns_kinds)" "$@")
}

# Starts `sleep infinity` in a new namespace and waits until it is in it:
# unshare execs sleep in place, so the PID is the holder's, but the switch
# happens a moment after the fork.
start_holder() {
    local name="$1" pid own
    shift
    own="$(readlink /proc/self/ns/net)"
    setsid "$@" sleep infinity </dev/null >/dev/null 2>"${dir}/${name}.err" &
    pid=$!
    for ((t = 0; t < 100; t++)); do
        kill -0 "${pid}" 2>/dev/null || die "could not make namespace ${name}: $(cat "${dir}/${name}.err")"
        if [[ "$(readlink "/proc/${pid}/ns/net" 2>/dev/null)" != "${own}" &&
              "$(readlink "/proc/${pid}/exe" 2>/dev/null)" == */sleep ]]; then
            echo "${pid}" >"${dir}/${name}.pid"
            return
        fi
        sleep 0.05
    done
    kill "${pid}" 2>/dev/null || true
    die "namespace ${name} did not come up"
}

do_down() {
    [[ -d "${dir}" ]] || return 0
    local f
    for f in "${dir}"/*.pid; do
        [[ -f "${f}" ]] || continue
        kill "$(cat "${f}")" 2>/dev/null || true
        rm -f "${f}"
    done
    rm -f "${dir}"/*.addrs "${dir}"/*.err "${dir}/mode" "${dir}/servers"
}

do_up() {
    [[ $# -gt 0 ]] || die "up: name at least one SERVER=ADDR[,ADDR...]"
    command -v ip >/dev/null || die "ip (iproute2) not found"
    command -v unshare >/dev/null || die "unshare (util-linux) not found"
    local spec name addrs servers=()
    for spec in "$@"; do
        [[ "${spec}" =~ ^([a-z][a-z0-9-]{0,15})=([0-9a-fA-F:,]+)$ ]] ||
            die "up: ${spec} is not SERVER=ADDR[,ADDR...]"
        [[ "${BASH_REMATCH[1]}" != "dc" ]] || die "up: dc is the datacenter's own namespace"
    done
    do_down
    mkdir -p "${dir}"
    if [[ "$(id -u)" -eq 0 ]]; then
        echo root >"${dir}/mode"
        start_holder dc unshare -n
    else
        echo userns >"${dir}/mode"
        start_holder dc unshare -U -r -n
    fi
    local dc_pid uns=()
    dc_pid="$(cat "${dir}/dc.pid")"
    # Servers' namespaces are made from inside the datacenter's user
    # namespace (when there is one), so one owner can wire them together.
    [[ "$(cat "${dir}/mode")" == "userns" ]] && uns=("${BASH_SOURCE[0]}" enter-user "${dc_pid}")

    local dc_addr=""
    for spec in "$@"; do
        name="${spec%%=*}"
        addrs="${spec#*=}"
        servers+=("${name}")
        start_holder "${name}" "${uns[@]}" unshare -n
        tr ',' '\n' <<<"${addrs}" >"${dir}/${name}.addrs"
        # The datacenter's address: the first server's prefix, interface ID
        # ::ff:1 (topology.py keeps server numbers below 0xff).
        [[ -n "${dc_addr}" ]] || dc_addr="$(dc_address "${addrs%%,*}")"
    done
    printf '%s\n' "${servers[@]}" >"${dir}/servers"
    echo "${dc_addr}" >"${dir}/dc.addrs"

    # Multicast snooping off: with no MLD querier on br-dc, neighbour
    # discovery must simply flood.
    in_ns dc ip link set lo up
    in_ns dc ip link add "${DC_BRIDGE}" type bridge mcast_snooping 0
    in_ns dc ip link set "${DC_BRIDGE}" up
    in_ns dc ip -6 addr add "${dc_addr}/64" dev "${DC_BRIDGE}" nodad
    local srv_pid a
    for name in "${servers[@]}"; do
        srv_pid="$(cat "${dir}/${name}.pid")"
        in_ns dc ip link add "dc-${name}" type veth peer name "${DC_IF}" netns "${srv_pid}"
        in_ns dc ip link set "dc-${name}" master "${DC_BRIDGE}" up
        in_ns "${name}" ip link set lo up
        in_ns "${name}" ip link set "${DC_IF}" up
        while read -r a; do
            in_ns "${name}" ip -6 addr add "${a}/64" dev "${DC_IF}" nodad
        done <"${dir}/${name}.addrs"
    done
    log "datacenter network up: ${DC_BRIDGE} (${dc_addr}) with ${servers[*]} ($(cat "${dir}/mode") namespaces)"
}

# dc_address ADDR: ADDR's /64 with interface ID ::ff:1.
dc_address() {
    python3 -I -c 'import ipaddress, sys
n = ipaddress.IPv6Network(sys.argv[1] + "/64", strict=False)
print(n.network_address + 0xff0001)' "$1"
}

do_check() {
    [[ -f "${dir}/servers" ]] || die "no datacenter network (harbor/dcnet.sh up)"
    local status=0 from to a out
    mapfile -t servers <"${dir}/servers"
    for from in "${servers[@]}"; do
        for to in "${servers[@]}" dc; do
            [[ "${to}" != "${from}" ]] || continue
            while read -r a; do
                if out="$(in_ns "${from}" ping -6 -c 1 -W 2 "${a}" 2>&1)"; then
                    echo "PASS  ${from} reaches ${to} at ${a} over ${DC_BRIDGE}"
                else
                    echo "FAIL  ${from} cannot reach ${to} at ${a}: $(tail -1 <<<"${out}")"
                    status=1
                fi
            done <"${dir}/${to}.addrs"
        done
    done
    return "${status}"
}

do_status() {
    [[ -f "${dir}/servers" ]] || { echo "no datacenter network"; return 0; }
    local name
    for name in dc $(cat "${dir}/servers"); do
        printf '%s (pid %s): %s\n' "${name}" "$(cat "${dir}/${name}.pid")" "$(tr '\n' ' ' <"${dir}/${name}.addrs")"
    done
}

# Can this host make the namespaces, as this user? check-host.sh asks.
do_probe() {
    command -v ip >/dev/null || { echo "ip (iproute2) not found"; return 1; }
    local opts=(-n)
    if [[ "$(id -u)" -ne 0 ]]; then
        opts=(-U -r -n)
        python3 -I -c 'import os; os.setns' 2>/dev/null ||
            { echo "python3 3.12 or later (os.setns) is needed to enter user namespaces"; return 1; }
    fi
    local err
    if err="$(unshare "${opts[@]}" sh -c 'ip link add hp0 type veth peer name hp1 &&
              ip link add hb0 type bridge && ip -6 addr add fd00::1/64 dev hb0 nodad' 2>&1)"; then
        [[ "$(id -u)" -eq 0 ]] && echo "network namespaces (as root)" || echo "unprivileged user and network namespaces"
        return 0
    fi
    echo "${err:-unshare failed}"
    return 1
}

case "${cmd}" in
    up) do_up "$@" ;;
    down) do_down ;;
    check) do_check ;;
    status) do_status ;;
    probe) do_probe ;;
    exec)
        [[ $# -ge 3 && "$2" == "--" ]] || die "exec: SERVER -- COMMAND [ARG...]"
        name="$1"
        shift 2
        enter "$(holder_pid "${name}")" "$(ns_kinds)" "$@"
        ;;
    # Internal: `up` starts the servers' holders inside the datacenter's
    # user namespace through this.
    enter-user) pid="$1"; shift; enter "${pid}" user "$@" ;;
    -h | --help | "") usage_from_header "${BASH_SOURCE[0]}"; [[ -n "${cmd}" ]] ;;
    *) die "unknown command: ${cmd} (--help)" ;;
esac
