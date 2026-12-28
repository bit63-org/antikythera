# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor's servers with hull and a controller, for phases 3-5
# (.kiro/specs/harbor-virt-on-virt/ Requirements 5.3 and 5.4, task 8).
# Sourced by phase3.sh, phase4.sh and phase5.sh, never executed.
#
# For every server of a topology file:
#
#   L0  the datacenter network (dcnet.sh), a throwaway PKI, the render with
#       its own ak-test-controller (127.0.0.1:7440+N) running the phase's
#       script, and ak-helm, which powers the boards in the server's
#       namespace, serves the mailbox and releases L1
#   L1  hull-init and hull-agent on the topology's functions, with
#       harbor's tenant payload (l1/hull-setup.sh)
#
# The phase writes each server's controller script into
# ${SV_DIR[server]}/controller.script before servers_up returns control:
# servers_up calls `phase_script SERVER` for it. hull-agent takes commands
# only under its compiled-in controller key, so the keys directory is the
# one the build used (servers_keys prints the cmake arguments).

# shellcheck shell=bash
# shellcheck disable=SC2034  # SV_* are read by the phases

SV_BOOT_TIMEOUT_S=900
SV_CONTROLLER_TIMEOUT_S=1800
SV_CONTROLLER_PORT_BASE=7440
# Cloud Hypervisor processes in L1, by executable: a process name is cut
# to 15 characters ("cloud-hypervis"), so pgrep -x cloud-hypervisor never
# matched one, and phase 3 counted no VMM under a running VM (harbor
# run 7).
SV_COUNT_VMMS='sudo find /proc -maxdepth 2 -name exe -lname "*/cloud-hypervisor" 2>/dev/null | wc -l'
declare -A SV_DIR=() SV_HELM=() SV_CTL=() SV_PORT=()
SV_SERVERS=()
SV_DC_DIR="${RUN_DIR}/dcnet"
SV_DCNET="${HARBOR_DIR}/dcnet.sh"
SV_SSH_OPTS=(-i "${RUN_DIR}/id_ed25519" -o StrictHostKeyChecking=no
             -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
sv_status=0

pass() { echo "PASS  $*"; }
fail() {
    echo "FAIL  $*"
    sv_status=1
}

# servers_keys DIR: makes harbor's controller signing key (if missing) and
# prints the cmake arguments that compile it into hull-agent.
servers_keys() {
    local keys="$1"
    mkdir -p "${keys}"
    [[ -f "${keys}/controller.pem" ]] ||
        openssl genpkey -algorithm ed25519 -out "${keys}/controller.pem" 2>/dev/null
    chmod 0600 "${keys}/controller.pem"
    printf -- '-DAK_HULL_CONTROLLER_KEYS=1:%s\n' "$(sv_pub "${keys}/controller.pem")"
}

sv_pub() {
    openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n'
}

sv_value() { sed -n "s/^$2=//p" "${SV_DIR[$1]}/placement"; }

sv_l1() {
    local port
    port="$(sv_value "$1" ssh_port)"
    shift
    ssh "${SV_SSH_OPTS[@]}" -p "${port}" harbor@127.0.0.1 "$@"
}

# sv_pki DIR: a CA, the controller's certificate (DNS:controller,
# IP:127.0.0.1) and one per server (CN server-ID), as bluefield2 mode.
sv_pki() {
    local pki="$1" who
    shift
    mkdir -p "${pki}"
    local ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2)
    openssl req -x509 "${ec[@]}" -subj "/CN=harbor CA" -keyout "${pki}/ca.key" -out "${pki}/ca.pem" 2>/dev/null
    for who in controller "$@"; do
        openssl req "${ec[@]}" -subj "/CN=${who}" -keyout "${pki}/${who}.key" -out "${pki}/${who}.csr" 2>/dev/null
        openssl x509 -req -in "${pki}/${who}.csr" -CA "${pki}/ca.pem" -CAkey "${pki}/ca.key" \
            -CAcreateserial -days 2 -out "${pki}/${who}.pem" \
            -extfile <(printf 'subjectAltName=IP:127.0.0.1,DNS:%s\n' "${who}") 2>/dev/null
        rm -f "${pki}/${who}.csr"
    done
    chmod 0600 "${pki}"/*.key
}

# servers_up TOPOLOGY KEYS_DIR BIN_DIR: everything above, then waits for
# each L1, starts hull in it and checks helm registered with its controller.
servers_up() {
    local topo="$1" keys="$2" bin_dir="$3" name plan s i=0 pub
    name="$(basename "${topo}" .topo)"
    mapfile -t plan < <("${HARBOR_DIR}/topology.py" dc-plan "${topo}")
    SV_SERVERS=("${plan[@]%%=*}")
    "${SV_DCNET}" up --dir "${SV_DC_DIR}" "${plan[@]}"
    [[ -f "${RUN_DIR}/id_ed25519" ]] || ssh-keygen -q -t ed25519 -N '' -C harbor -f "${RUN_DIR}/id_ed25519"
    pub="$(sv_pub "${keys}/controller.pem")"

    local pki="${RUN_DIR}/${name}-pki" ids=() dir port sid
    for s in "${SV_SERVERS[@]}"; do
        dir="${RUN_DIR}/${name}-${s}"
        port=$((SV_CONTROLLER_PORT_BASE + i))
        SV_DIR[${s}]="${dir}"
        SV_PORT[${s}]="${port}"
        rm -rf "${dir}"
        mkdir -p "${dir}"
        "${HARBOR_DIR}/topology.py" render "${topo}" --server "${s}" --dir "${dir}" --bin-dir "${bin_dir}" \
            --controller-key "1:${pub}" --dcnet "${SV_DCNET}" --dc-dir "${SV_DC_DIR}" \
            --controller "127.0.0.1:${port}"
        ids+=("server-$(sv_value "${s}" server_id)")
        i=$((i + 1))
    done
    rm -rf "${pki}"
    sv_pki "${pki}" "${ids[@]}"

    for s in "${SV_SERVERS[@]}"; do
        dir="${SV_DIR[${s}]}"
        port="${SV_PORT[${s}]}"
        sid="$(sv_value "${s}" server_id)"
        cp "${pki}/ca.pem" "${dir}/ca.pem"
        cp "${pki}/server-${sid}.pem" "${dir}/cert.pem"
        cp "${pki}/server-${sid}.key" "${dir}/key.pem"
        "${bin_dir}/ak-helm" --check "${dir}/helm.conf" >/dev/null 2>&1 ||
            { fail "${s}: ak-helm --check refuses the rendered helm.conf: $("${bin_dir}/ak-helm" --check "${dir}/helm.conf" 2>&1 | tail -1)"; return 1; }

        # helm registers as soon as its link is up, minutes before hull's
        # agent in L1 enables the mailbox's MSI-X vector: a command sent
        # then cannot be posted and comes back internal_error. The script
        # waits for hull.up, which sv_start_hull leaves once the agent
        # serves the mailbox.
        rm -f "${dir}/hull.up"
        { printf 'wait-file %s\n' "${dir}/hull.up"; phase_script "${s}"; } >"${dir}/controller.script"
        "${bin_dir}/ak-test-controller" --listen "127.0.0.1:${port}" --ca "${pki}/ca.pem" \
            --cert "${pki}/controller.pem" --key "${pki}/controller.key" \
            --signing-key "${keys}/controller.pem" --key-id 1 --server-id "${sid}" \
            --client-name "server-${sid}" --timeout "${SV_CONTROLLER_TIMEOUT_S}" \
            --script "${dir}/controller.script" >"${dir}/controller.log" 2>&1 &
        SV_CTL[${s}]=$!
        "${bin_dir}/ak-helm" --config "${dir}/helm.conf" >"${dir}/helm.log" 2>&1 &
        SV_HELM[${s}]=$!
        log "${name}: ${s} started (helm ${SV_HELM[${s}]}, controller on ${port})"
    done

    for s in "${SV_SERVERS[@]}"; do
        sv_wait_l1 "${s}" || return 1
    done
    for s in "${SV_SERVERS[@]}"; do
        sv_start_hull "${s}" "${bin_dir}" || return 1
    done
    for s in "${SV_SERVERS[@]}"; do
        if grep -q "registered" "${SV_DIR[${s}]}/controller.log"; then
            pass "${s}: helm registered with its controller over mTLS"
        else
            fail "${s}: helm never registered with its controller: $(tail -1 "${SV_DIR[${s}]}/controller.log")"
        fi
    done
}

# sv_wait_l1 SERVER: SSH answers, the IOMMU is on, cloud-init is done.
sv_wait_l1() {
    local s="$1" deadline=$((SECONDS + SV_BOOT_TIMEOUT_S)) rc
    while :; do
        kill -0 "${SV_HELM[${s}]}" 2>/dev/null || { fail "${s}: ak-helm exited; see ${SV_DIR[${s}]}/helm.log"; return 1; }
        rc=0
        sv_l1 "${s}" 'grep -q intel_iommu=on /proc/cmdline || exit 10; cloud-init status --wait >/dev/null 2>&1' \
            >/dev/null 2>&1 || rc=$?
        [[ "${rc}" -eq 0 || "${rc}" -eq 2 ]] && break
        if [[ "${SECONDS}" -ge "${deadline}" ]]; then
            fail "${s}: L1 not ready after ${SV_BOOT_TIMEOUT_S}s (last status ${rc}); see ${SV_DIR[${s}]}/console.log"
            return 1
        fi
        sleep 5
    done
    pass "${s}: L1 is up with the IOMMU on"
}

# sv_start_hull SERVER BIN_DIR: hull-init and hull-agent inside L1.
sv_start_hull() {
    local s="$1" bin_dir="$2" dir="${SV_DIR[$1]}" port
    port="$(sv_value "${s}" ssh_port)"
    local ch
    ch="${CH_DIR}/cloud-hypervisor"
    [[ -x "${ch}" ]] || { fail "Cloud Hypervisor not at ${ch} (harbor/deps.sh ch)"; return 1; }
    sv_l1 "${s}" 'sudo rm -rf topology && mkdir -p topology'
    scp "${SV_SSH_OPTS[@]}" -P "${port}" "${bin_dir}/hull-init" "${bin_dir}/hull-agent" \
        "${bin_dir}/ak-harbor-tenant" "${ch}" "${HARBOR_DIR}/l1/hull-setup.sh" \
        "${HARBOR_DIR}/l1/l2-image.sh" "${HARBOR_DIR}/l1/tenant-init.sh" \
        "${dir}/hull.conf" "${dir}/server-id" harbor@127.0.0.1:topology/ >/dev/null
    # shellcheck disable=SC2016  # $HOME is L1's
    sv_l1 "${s}" 'sudo bash topology/hull-setup.sh "$HOME/topology" 1' | sed "s/^\(PASS\|FAIL\)  /\1  ${s}: /"
    local rc="${PIPESTATUS[0]}"
    if [[ "${rc}" -ne 0 ]]; then
        sv_status=1
        sv_l1 "${s}" 'sudo tail -20 topology/hull.log' 2>/dev/null | sed 's/^/      /' || true
        return 1
    fi
    touch "${dir}/hull.up"
}

# sv_controller_wait SERVER SECONDS: waits for its controller to finish its
# script; fails with its last line if it did not, or exited non-zero.
sv_controller_wait() {
    local s="$1" pid="${SV_CTL[$1]}" rc=0
    for ((t = 0; t < $2; t++)); do
        kill -0 "${pid}" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "${pid}" 2>/dev/null; then
        fail "${s}: the controller script did not finish in $2s: $(tail -1 "${SV_DIR[${s}]}/controller.log")"
        return 1
    fi
    wait "${pid}" || rc=$?
    unset "SV_CTL[${s}]"
    if [[ "${rc}" -eq 0 ]]; then
        pass "${s}: every line of the controller script passed"
    else
        fail "${s}: the controller script failed (${rc}): $(grep -m1 -i 'line [0-9]' "${SV_DIR[${s}]}/controller.log" || tail -1 "${SV_DIR[${s}]}/controller.log")"
        return 1
    fi
}

# sv_hull_log SERVER: hull's log in L1, for a failure's record.
sv_hull_log() { sv_l1 "$1" 'sudo cat topology/hull.log' 2>/dev/null >"${SV_DIR[$1]}/hull.log" || true; }

# sv_dump SERVER: the last lines of its helm, hull and controller logs,
# into the job's own log: a CI job's log outlives the run directory.
sv_dump() {
    local f
    for f in helm.log hull.log controller.log; do
        [[ -s "${SV_DIR[$1]}/${f}" ]] || continue
        printf '  %s: last lines of %s\n' "$1" "${f}"
        tail -15 "${SV_DIR[$1]}/${f}" | sed 's/^/      /'
    done
}

# servers_down: controllers, helms (which stop L1 and the boards), dcnet.
# A failed run's logs go to the job log first (sv_dump).
servers_down() {
    local s pid
    for s in "${SV_SERVERS[@]}"; do
        [[ -n "${SV_DIR[${s}]:-}" ]] || continue
        sv_hull_log "${s}"
        [[ "${sv_status}" -eq 0 ]] || sv_dump "${s}"
        pid="${SV_CTL[${s}]:-}"
        [[ -n "${pid}" ]] && kill "${pid}" 2>/dev/null
        pid="${SV_HELM[${s}]:-}"
        if [[ -n "${pid}" ]]; then
            kill -TERM "${pid}" 2>/dev/null || true
            for ((t = 0; t < 600; t++)); do
                kill -0 "${pid}" 2>/dev/null || break
                sleep 0.1
            done
            kill -KILL "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    SV_HELM=()
    SV_CTL=()
    "${SV_DCNET}" down --dir "${SV_DC_DIR}" || true
}
