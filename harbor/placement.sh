#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor's placement run (.kiro/specs/harbor-virt-on-virt/ Requirements 4.1
# and 4.2, tasks 6 and 7): for each topology file, bring up the datacenter
# network (harbor/dcnet.sh: br-dc and one namespace per server), render
# every server, run one ak-helm per render, which powers the board
# processes in their slots inside the server's namespace, serves the
# mailbox and releases L1, and check every layer against the topology:
#
#   L0  ak-helm boots every data-plane slot (none faulted) and releases the
#       host; one role process per data-plane board, each network role
#       with a VTEP of its own (helm-control-plane Requirement 7.3), every
#       board in its server's namespace, each VTEP bound at its address
#   DC  from every server, every other server's addresses and VTEPs answer
#       over br-dc (dcnet.sh check)
#   L1  the PCIe tree matches the topology, each function is alone in its
#       IOMMU group, and hull's init accepts the rendered allow-list and
#       inventories exactly the expected functions (l1/topology-check.sh)
#
# then stop every helm (which holds the host, stopping L1, and powers the
# slots off), check nothing it started is left running, and take the
# datacenter network down. Exits non-zero on any failure (Requirement 6.1).
#
# Usage: harbor/placement.sh [--keep] [--faults] [TOPOLOGY...]
#   TOPOLOGY  topology files (default: harbor/topologies/combined.topo,
#             split.topo and two-server.topo, one after the other); the
#             servers of one file run side by side
#   --keep    leave the last file's servers running for inspection
#   --faults  run every board under harbor/board.py and, once a file's
#             checks pass, inject faults on each server (harbor/faults.sh,
#             task 10: kill a board, drop a sideband, hang a reset)
#
# Needs: ak-helm, ak-oar-net, ak-oar-blk and hull-init built with
# -DAK_VFIO_USER=ON in $AK_BUILD_DIR, harbor/check-host.sh passing (with
# --servers N for N servers), and `harbor/dcnet.sh probe` passing.

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=harbor/faults.sh
source "$(dirname "${BASH_SOURCE[0]}")/faults.sh"

keep=0
faults=0
topologies=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep) keep=1; shift ;;
        --faults) faults=1; shift ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        -*) die "unknown argument: $1" ;;
        *) topologies+=("$1"); shift ;;
    esac
done
[[ "${#topologies[@]}" -gt 0 ]] ||
    topologies=("${HARBOR_DIR}/topologies/combined.topo" "${HARBOR_DIR}/topologies/split.topo"
                "${HARBOR_DIR}/topologies/two-server.topo")

bin_dir="${AK_BUILD_DIR}/src"
for b in ak-helm ak-oar-net ak-oar-blk hull-init; do
    [[ -x "${bin_dir}/${b}" ]] || die "${bin_dir}/${b} not built (cmake -DAK_VFIO_USER=ON)"
done
dcnet="${HARBOR_DIR}/dcnet.sh"
dc_dir="${RUN_DIR}/dcnet"
"${dcnet}" probe >/dev/null || die "cannot make network namespaces here: $("${dcnet}" probe || true)"

common_opts=(-i "${RUN_DIR}/id_ed25519" -o StrictHostKeyChecking=no
             -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
boot_timeout_s=900
stop_timeout_s=60
poll_s=5

# Per server of the topology being run: helm's PID, render directory.
declare -A helm_pids=() render_dirs=()
servers=()
status=0

# shellcheck disable=SC2317  # invoked by stop_servers
stop_server() {
    local server="$1" pid="${helm_pids[$1]:-}" children
    [[ -n "${pid}" ]] || return 0
    children="$(pgrep -P "${pid}" | tr '\n' ' ' || true)"
    kill -TERM "${pid}" 2>/dev/null || true
    for ((t = 0; t < stop_timeout_s * 10; t++)); do
        kill -0 "${pid}" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "${pid}" 2>/dev/null; then
        echo "FAIL  ${server}: ak-helm still running ${stop_timeout_s}s after SIGTERM; killing it and what it started"
        kill -KILL "${pid}" 2>/dev/null || true
        status=1
    fi
    wait "${pid}" 2>/dev/null || true
    # Only processes helm itself started: its slots and the host.
    local left=""
    for c in ${children}; do
        if kill -0 "${c}" 2>/dev/null; then
            left+=" ${c}"
            kill -KILL "${c}" 2>/dev/null || true
        fi
    done
    if [[ -n "${left}" ]]; then
        echo "FAIL  ${server}: processes ak-helm started were still running after it stopped:${left}"
        status=1
    else
        echo "PASS  ${server}: ak-helm stopped, and every slot process and the L1 QEMU it started are gone"
    fi
    unset "helm_pids[${server}]"
}

# shellcheck disable=SC2317  # invoked by the EXIT trap and the main loop
stop_servers() {
    local s
    for s in "${servers[@]}"; do
        stop_server "${s}"
    done
    "${dcnet}" down --dir "${dc_dir}" || true
}

# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
    if [[ "${keep}" -eq 1 && "${#helm_pids[@]}" -gt 0 ]]; then
        log "left ${servers[*]} running (ak-helm pids ${helm_pids[*]}); renders in ${RUN_DIR}/placement-*"
        log "reach a server's namespace with: harbor/dcnet.sh exec --dir ${dc_dir} SERVER -- COMMAND"
        return
    fi
    stop_servers
}
trap cleanup EXIT

# start_server TOPOLOGY NAME SERVER: render it and start its ak-helm.
start_server() {
    local topo="$1" name="$2" server="$3" dir
    dir="${RUN_DIR}/placement-${name}-${server}"
    render_dirs[${server}]="${dir}"
    rm -rf "${dir}"
    mkdir -p "${dir}"

    # Throwaway credentials: helm's TLS identity (no controller listens, so
    # nothing ever checks it) and the controller signing key the network
    # roles insist on.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj "/CN=harbor-${name}-${server}" -keyout "${dir}/key.pem" \
        -out "${dir}/cert.pem" 2>/dev/null
    cp "${dir}/cert.pem" "${dir}/ca.pem"
    openssl genpkey -algorithm ed25519 -out "${dir}/controller-ed25519.pem" 2>/dev/null
    local pub
    pub="$(openssl pkey -in "${dir}/controller-ed25519.pem" -pubout -outform DER |
           tail -c 32 | od -An -tx1 | tr -d ' \n')"

    local extra=()
    [[ "${faults}" -eq 1 ]] && extra=(--faults)
    "${HARBOR_DIR}/topology.py" render "${topo}" --server "${server}" --dir "${dir}" \
        --bin-dir "${bin_dir}" --controller-key "1:${pub}" --dcnet "${dcnet}" --dc-dir "${dc_dir}" \
        "${extra[@]}"
    if "${bin_dir}/ak-helm" --check "${dir}/helm.conf" >/dev/null 2>&1; then
        echo "PASS  ${server}: ak-helm --check accepts the rendered helm.conf"
    else
        echo "FAIL  ${server}: ak-helm --check refuses the rendered helm.conf:"
        "${bin_dir}/ak-helm" --check "${dir}/helm.conf" 2>&1 | sed 's/^/      /'
        status=1
        return 1
    fi
    log "${name}: starting ${server}'s ak-helm (it powers $(grep -c '^slot ' "${dir}/helm.conf") slot(s), then releases L1)"
    "${bin_dir}/ak-helm" --config "${dir}/helm.conf" >"${dir}/helm.log" 2>&1 &
    helm_pids[${server}]=$!
}

# placement_value SERVER KEY
placement_value() { sed -n "s/^$2=//p" "${render_dirs[$1]}/placement"; }

l1() {
    local port
    port="$(placement_value "$1" ssh_port)"
    shift
    ssh "${common_opts[@]}" -p "${port}" harbor@127.0.0.1 "$@"
}

# wait_server NAME SERVER: until L1 answers on SSH, runs on the IOMMU
# command line (the second boot), and cloud-init is done. `cloud-init
# status` exits 2 for "done, with recoverable errors" (a package mirror
# hiccup, say); that is still done. Each attempt's outcome is kept so a
# timeout says which step never passed.
wait_server() {
    local name="$1" server="$2" dir="${render_dirs[$2]}" pid="${helm_pids[$2]}"
    local deadline=$((SECONDS + boot_timeout_s)) waiting="no attempt yet" rc
    while :; do
        kill -0 "${pid}" 2>/dev/null || { echo "FAIL  ${server}: ak-helm exited; see ${dir}/helm.log"; status=1; return 1; }
        rc=0
        l1 "${server}" 'grep -q intel_iommu=on /proc/cmdline || exit 10; cloud-init status --wait >/dev/null 2>&1' \
            >/dev/null 2>"${dir}/probe.err" || rc=$?
        case "${rc}" in
            0) break ;;
            2) log "${name}: ${server}'s cloud-init finished with recoverable errors; continuing"; break ;;
            10) waiting="L1 is up but not yet on the IOMMU command line (first boot)" ;;
            255) waiting="SSH to 127.0.0.1:$(placement_value "${server}" ssh_port): $(tail -1 "${dir}/probe.err")" ;;
            *) waiting="cloud-init status exited ${rc}" ;;
        esac
        if [[ "${SECONDS}" -ge "${deadline}" ]]; then
            echo "FAIL  ${server}: L1 not ready after ${boot_timeout_s}s: ${waiting}; see ${dir}/console.log"
            l1 "${server}" 'cloud-init status --long' 2>/dev/null | sed 's/^/      /' || true
            status=1
            return 1
        fi
        sleep "${poll_s}"
    done
    log "${name}: ${server}'s L1 is up with the IOMMU enabled"
}

# check_l0 SERVER: what helm booted, and where its boards run.
check_l0() {
    local server="$1" dir="${render_dirs[$1]}" pid="${helm_pids[$1]}"
    local data_boards nic_roles
    data_boards="$(grep -c '^slot ' "${dir}/helm.conf")"
    nic_roles="$(placement_value "${server}" nic_roles)"
    local boot_line
    boot_line="$(grep -m1 ': boot: ' "${dir}/helm.log" || true)"
    if [[ "${boot_line}" == *": boot: ${data_boards} slot(s) ready, 0 faulted, host released"* ]]; then
        echo "PASS  ${server}: helm booted ${data_boards} data-plane slot(s), none faulted, and released the host"
    else
        echo "FAIL  ${server}: helm boot report: ${boot_line:-none}; want ${data_boards} ready, 0 faulted, host released"
        status=1
    fi
    if grep -q ': mailbox: serving ' "${dir}/helm.log"; then
        echo "PASS  ${server}: helm serves the mailbox function"
    else
        echo "FAIL  ${server}: helm is not serving the mailbox"
        status=1
    fi
    local procs net_procs vteps
    procs="$(pgrep -P "${pid}" -a || true)"
    net_procs="$(grep -c '/ak-oar-net ' <<<"${procs}" || true)"
    vteps="$(grep -o -- '--vtep [0-9a-f:]*' <<<"${procs}" | sort -u | wc -l)"
    if [[ "${net_procs}" -eq "${nic_roles}" && "${vteps}" -eq "${nic_roles}" ]]; then
        echo "PASS  ${server}: ${nic_roles} network role process(es), each its own VTEP ($(placement_value "${server}" placement) placement)"
    else
        echo "FAIL  ${server}: ${net_procs} ak-oar-net process(es) with ${vteps} VTEP address(es); topology has ${nic_roles} network role(s)"
        status=1
    fi
    if [[ "$(grep -c '/ak-oar-' <<<"${procs}" || true)" -eq "${data_boards}" ]]; then
        echo "PASS  ${server}: one board process per data-plane board (${data_boards}), all children of ak-helm"
    else
        echo "FAIL  ${server}: board processes under ak-helm: $(grep -c '/ak-oar-' <<<"${procs}" || true), want ${data_boards}"
        status=1
    fi
    # Every board in the server's namespace: the holder's netns is theirs.
    local want_ns c bad=0
    want_ns="$(readlink "/proc/$(cat "${dc_dir}/${server}.pid")/ns/net")"
    for c in $(pgrep -P "${pid}" -f '/ak-oar-' || true); do
        [[ "$(readlink "/proc/${c}/ns/net" 2>/dev/null)" == "${want_ns}" ]] || bad=$((bad + 1))
    done
    if [[ "${bad}" -eq 0 ]]; then
        echo "PASS  ${server}: every board process runs in ${server}'s datacenter namespace"
    else
        echo "FAIL  ${server}: ${bad} board process(es) outside ${server}'s namespace"
        status=1
    fi
    # Each VTEP is bound at its own address on the Geneve port.
    local listening v
    listening="$("${dcnet}" exec --dir "${dc_dir}" "${server}" -- ss -Hlun 2>/dev/null || true)"
    IFS=',' read -ra v <<<"$(placement_value "${server}" vteps)"
    for a in "${v[@]}"; do
        if grep -qF "[${a}]:6081" <<<"${listening}"; then
            echo "PASS  ${server}: a network role listens at its VTEP [${a}]:6081"
        else
            echo "FAIL  ${server}: nothing listens at VTEP [${a}]:6081 in ${server}'s namespace"
            status=1
        fi
    done
}

# check_l1 SERVER: the PCIe tree and hull's init.
check_l1() {
    local server="$1" dir="${render_dirs[$1]}"
    l1 "${server}" 'sudo rm -rf topology && mkdir -p topology'
    scp "${common_opts[@]}" -P "$(placement_value "${server}" ssh_port)" "${HARBOR_DIR}/l1/topology-check.sh" \
        "${dir}/expect" "${dir}/hull.conf" "${dir}/server-id" \
        "${bin_dir}/hull-init" harbor@127.0.0.1:topology/ >/dev/null
    # shellcheck disable=SC2016  # $HOME is L1's, expanded there
    l1 "${server}" 'sudo bash topology/topology-check.sh "$HOME/topology"' | sed "s/^\(PASS\|FAIL\)  /\1  ${server}: /" ||
        status=1
}

run_topology() {
    local topo="$1" name plan
    name="$(basename "${topo}" .topo)"
    "${HARBOR_DIR}/topology.py" check "${topo}" | sed 's/^/      /'
    mapfile -t plan < <("${HARBOR_DIR}/topology.py" dc-plan "${topo}")
    servers=("${plan[@]%%=*}")
    "${HARBOR_DIR}/check-host.sh" --servers "${#servers[@]}" >/dev/null ||
        { echo "FAIL  host check for ${#servers[@]} server(s) (harbor/check-host.sh --servers ${#servers[@]})"; status=1; return; }
    "${dcnet}" up --dir "${dc_dir}" "${plan[@]}"

    [[ -f "${RUN_DIR}/id_ed25519" ]] || ssh-keygen -q -t ed25519 -N '' -C harbor -f "${RUN_DIR}/id_ed25519"
    local s
    for s in "${servers[@]}"; do
        start_server "${topo}" "${name}" "${s}" || return
    done
    for s in "${servers[@]}"; do
        wait_server "${name}" "${s}" || return
    done
    for s in "${servers[@]}"; do
        check_l0 "${s}"
    done
    "${dcnet}" check --dir "${dc_dir}" || status=1
    for s in "${servers[@]}"; do
        check_l1 "${s}"
    done
    [[ "${faults}" -eq 1 ]] || return 0
    if [[ "${status}" -ne 0 ]]; then
        echo "FAIL  ${name}: no faults injected, the placement checks already failed"
        return
    fi
    for s in "${servers[@]}"; do
        faults_run "${s}"
    done
}

for topo in "${topologies[@]}"; do
    echo "=== $(basename "${topo}")"
    run_topology "${topo}"
    if [[ "${keep}" -eq 1 && "${topo}" == "${topologies[-1]}" ]]; then
        break
    fi
    stop_servers
    for s in "${servers[@]}"; do
        if [[ "${status}" -eq 0 ]]; then
            rm -rf "${render_dirs[${s}]}"   # the 20G sparse disk overlay; logs only matter on failure
        else
            log "logs kept in ${render_dirs[${s}]} (helm.log, console.log, qemu.cmdline)"
        fi
    done
done

if [[ "${status}" -eq 0 ]]; then
    log "placement run passed: ${topologies[*]##*/}"
else
    log "placement run FAILED"
fi
exit "${status}"
