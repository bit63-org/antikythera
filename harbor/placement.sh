#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor's placement run (.kiro/specs/harbor-virt-on-virt/ Requirement 4.1,
# task 6): for each topology file, render its server, run ak-helm on the
# render, which powers the board processes in their slots, serves the
# mailbox and releases L1, and check every layer against the topology:
#
#   L0  ak-helm boots every data-plane slot (none faulted) and releases the
#       host; one role process per data-plane board, each network role
#       with a VTEP of its own (helm-control-plane Requirement 7.3)
#   L1  the PCIe tree matches the topology, each function is alone in its
#       IOMMU group, and hull's init accepts the rendered allow-list and
#       inventories exactly the expected functions (l1/topology-check.sh)
#
# then stop helm (which holds the host, stopping L1, and powers the slots
# off) and check nothing it started is left running. Exits non-zero on any
# failure (Requirement 6.1).
#
# Usage: harbor/placement.sh [--keep] [TOPOLOGY...]
#   TOPOLOGY  topology files (default: harbor/topologies/combined.topo and
#             split.topo, run one after the other)
#   --keep    leave the last server running for inspection
#
# Needs: ak-helm, ak-oar-net, ak-oar-blk and hull-init built with
# -DAK_VFIO_USER=ON in $AK_BUILD_DIR, and harbor/check-host.sh passing.
# Only one server per topology is run (task 7 brings the namespaces that
# let several servers run side by side).

set -euo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

keep=0
topologies=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep) keep=1; shift ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        -*) die "unknown argument: $1" ;;
        *) topologies+=("$1"); shift ;;
    esac
done
[[ "${#topologies[@]}" -gt 0 ]] ||
    topologies=("${HARBOR_DIR}/topologies/combined.topo" "${HARBOR_DIR}/topologies/split.topo")

bin_dir="${AK_BUILD_DIR}/src"
for b in ak-helm ak-oar-net ak-oar-blk hull-init; do
    [[ -x "${bin_dir}/${b}" ]] || die "${bin_dir}/${b} not built (cmake -DAK_VFIO_USER=ON)"
done
"${HARBOR_DIR}/check-host.sh" >/dev/null || die "host check failed (harbor/check-host.sh)"

common_opts=(-i "${RUN_DIR}/id_ed25519" -o StrictHostKeyChecking=no
             -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
boot_timeout_s=900
stop_timeout_s=60
poll_s=5

helm_pid=""
render_dir=""
# shellcheck disable=SC2317  # invoked by the EXIT trap and stop_server
stop_server() {
    [[ -n "${helm_pid}" ]] || return 0
    local children
    children="$(pgrep -P "${helm_pid}" | tr '\n' ' ' || true)"
    kill -TERM "${helm_pid}" 2>/dev/null || true
    for ((t = 0; t < stop_timeout_s * 10; t++)); do
        kill -0 "${helm_pid}" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "${helm_pid}" 2>/dev/null; then
        echo "FAIL  ak-helm still running ${stop_timeout_s}s after SIGTERM; killing it and what it started"
        kill -KILL "${helm_pid}" 2>/dev/null || true
        status=1
    fi
    wait "${helm_pid}" 2>/dev/null || true
    # Only processes helm itself started: its slots and the host.
    local left=""
    for pid in ${children}; do
        if kill -0 "${pid}" 2>/dev/null; then
            left+=" ${pid}"
            kill -KILL "${pid}" 2>/dev/null || true
        fi
    done
    if [[ -n "${left}" ]]; then
        echo "FAIL  processes ak-helm started were still running after it stopped:${left}"
        status=1
    else
        echo "PASS  ak-helm stopped, and every slot process and the L1 QEMU it started are gone"
    fi
    helm_pid=""
}

status=0
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
    if [[ "${keep}" -eq 1 && -n "${helm_pid}" ]]; then
        log "left ak-helm (pid ${helm_pid}) and its L1 running; render in ${render_dir}"
        return
    fi
    stop_server
}
trap cleanup EXIT

run_topology() {
    local topo="$1" server name ssh_port
    "${HARBOR_DIR}/topology.py" check "${topo}" | sed 's/^/      /'
    server="$(awk '$1 == "server" {print $2; exit}' "${topo}")"
    name="$(basename "${topo}" .topo)"
    render_dir="${RUN_DIR}/placement-${name}-${server}"
    rm -rf "${render_dir}"
    mkdir -p "${render_dir}"

    # Throwaway credentials: helm's TLS identity (no controller listens, so
    # nothing ever checks it) and the controller signing key the network
    # roles insist on.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj "/CN=harbor-${name}-${server}" -keyout "${render_dir}/key.pem" \
        -out "${render_dir}/cert.pem" 2>/dev/null
    cp "${render_dir}/cert.pem" "${render_dir}/ca.pem"
    openssl genpkey -algorithm ed25519 -out "${render_dir}/controller-ed25519.pem" 2>/dev/null
    local pub
    pub="$(openssl pkey -in "${render_dir}/controller-ed25519.pem" -pubout -outform DER |
           tail -c 32 | od -An -tx1 | tr -d ' \n')"

    "${HARBOR_DIR}/topology.py" render "${topo}" --server "${server}" --dir "${render_dir}" \
        --bin-dir "${bin_dir}" --controller-key "1:${pub}"
    if "${bin_dir}/ak-helm" --check "${render_dir}/helm.conf" >/dev/null 2>&1; then
        echo "PASS  ak-helm --check accepts the rendered helm.conf"
    else
        echo "FAIL  ak-helm --check refuses the rendered helm.conf:"
        "${bin_dir}/ak-helm" --check "${render_dir}/helm.conf" 2>&1 | sed 's/^/      /'
        status=1
        return
    fi
    ssh_port="$(sed -n 's/^ssh_port=//p' "${render_dir}/placement")"
    local data_boards nic_roles
    data_boards="$(grep -c '^slot ' "${render_dir}/helm.conf")"
    nic_roles="$(sed -n 's/^nic_roles=//p' "${render_dir}/placement")"

    [[ -f "${RUN_DIR}/id_ed25519" ]] || ssh-keygen -q -t ed25519 -N '' -C harbor -f "${RUN_DIR}/id_ed25519"
    log "${name}: starting ak-helm (it powers ${data_boards} slot(s), then releases L1)"
    "${bin_dir}/ak-helm" --config "${render_dir}/helm.conf" >"${render_dir}/helm.log" 2>&1 &
    helm_pid=$!

    l1() { ssh "${common_opts[@]}" -p "${ssh_port}" harbor@127.0.0.1 "$@"; }
    # Ready: SSH answers, L1 runs on the IOMMU command line (the second
    # boot), and cloud-init is done. `cloud-init status` exits 2 for "done,
    # with recoverable errors" (a package mirror hiccup, say); that is
    # still done. Each attempt's outcome is kept so a timeout says which
    # step never passed.
    local deadline=$((SECONDS + boot_timeout_s)) waiting="no attempt yet" rc
    while :; do
        kill -0 "${helm_pid}" 2>/dev/null || { echo "FAIL  ak-helm exited; see ${render_dir}/helm.log"; status=1; return; }
        rc=0
        l1 'grep -q intel_iommu=on /proc/cmdline || exit 10; cloud-init status --wait >/dev/null 2>&1' \
            >/dev/null 2>"${render_dir}/probe.err" || rc=$?
        case "${rc}" in
            0) break ;;
            2) log "${name}: cloud-init finished with recoverable errors; continuing"; break ;;
            10) waiting="L1 is up but not yet on the IOMMU command line (first boot)" ;;
            255) waiting="SSH to 127.0.0.1:${ssh_port}: $(tail -1 "${render_dir}/probe.err")" ;;
            *) waiting="cloud-init status exited ${rc}" ;;
        esac
        if [[ "${SECONDS}" -ge "${deadline}" ]]; then
            echo "FAIL  L1 not ready after ${boot_timeout_s}s: ${waiting}; see ${render_dir}/console.log"
            l1 'cloud-init status --long' 2>/dev/null | sed 's/^/      /' || true
            status=1
            return
        fi
        sleep "${poll_s}"
    done
    log "${name}: L1 is up with the IOMMU enabled"

    # --- L0: what helm booted --------------------------------------------
    local boot_line
    boot_line="$(grep -m1 ': boot: ' "${render_dir}/helm.log" || true)"
    if [[ "${boot_line}" == *": boot: ${data_boards} slot(s) ready, 0 faulted, host released"* ]]; then
        echo "PASS  helm booted ${data_boards} data-plane slot(s), none faulted, and released the host"
    else
        echo "FAIL  helm boot report: ${boot_line:-none}; want ${data_boards} ready, 0 faulted, host released"
        status=1
    fi
    if grep -q ': mailbox: serving ' "${render_dir}/helm.log"; then
        echo "PASS  helm serves the mailbox function"
    else
        echo "FAIL  helm is not serving the mailbox"
        status=1
    fi
    local procs net_procs vteps
    procs="$(pgrep -P "${helm_pid}" -a || true)"
    net_procs="$(grep -c '/ak-oar-net ' <<<"${procs}" || true)"
    vteps="$(grep -o -- '--port [0-9]*' <<<"${procs}" | sort -u | wc -l)"
    if [[ "${net_procs}" -eq "${nic_roles}" && "${vteps}" -eq "${nic_roles}" ]]; then
        echo "PASS  ${nic_roles} network role process(es), each its own VTEP ($(sed -n 's/^placement=//p' "${render_dir}/placement") placement)"
    else
        echo "FAIL  ${net_procs} ak-oar-net process(es) with ${vteps} VTEP port(s); topology has ${nic_roles} network role(s)"
        status=1
    fi
    if [[ "$(grep -c '/ak-oar-' <<<"${procs}" || true)" -eq "${data_boards}" ]]; then
        echo "PASS  one board process per data-plane board (${data_boards}), all children of ak-helm"
    else
        echo "FAIL  board processes under ak-helm: $(grep -c '/ak-oar-' <<<"${procs}" || true), want ${data_boards}"
        status=1
    fi

    # --- L1: the PCIe tree and hull's init ------------------------------
    l1 'rm -rf topology && mkdir -p topology'
    scp "${common_opts[@]}" -P "${ssh_port}" "${HARBOR_DIR}/l1/topology-check.sh" \
        "${render_dir}/expect" "${render_dir}/hull.conf" "${render_dir}/server-id" \
        "${bin_dir}/hull-init" harbor@127.0.0.1:topology/ >/dev/null
    # shellcheck disable=SC2016  # $HOME is L1's, expanded there
    l1 'sudo bash topology/topology-check.sh "$HOME/topology"' || status=1
}

for topo in "${topologies[@]}"; do
    echo "=== $(basename "${topo}")"
    run_topology "${topo}"
    if [[ "${keep}" -eq 1 && "${topo}" == "${topologies[-1]}" ]]; then
        break
    fi
    stop_server
    if [[ "${status}" -eq 0 ]]; then
        rm -rf "${render_dir}"   # the 20G sparse disk overlay; logs only matter on failure
    else
        log "logs kept in ${render_dir} (helm.log, console.log, qemu.cmdline)"
    fi
done

if [[ "${status}" -eq 0 ]]; then
    log "placement run passed: ${topologies[*]##*/}"
else
    log "placement run FAILED"
fi
exit "${status}"
