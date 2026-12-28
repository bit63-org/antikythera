# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# harbor's fault injection (.kiro/specs/harbor-virt-on-virt/ Requirement
# 5.4, task 10). Sourced by placement.sh --faults, never executed: it uses
# placement.sh's render_dirs, helm_pids, status, l1, check_l0 and check_l1.
#
# The render runs every board under harbor/board.py, the slot wrapper,
# which gives a bare process what a real slot has: a sideband cable that
# can be pulled, a reset that can hang, and PCIe hot-plug in L1 when helm
# power-cycles the slot. On one server, after the placement checks pass:
#
#   kill    SIGKILL a network role: helm power-cycles its slot, the new
#           board's functions are hot-plugged back into L1, and the L0
#           and L1 checks pass again
#   drop    pull a slot's sideband for 20 s: helm notices, dials it again
#           until it answers, and never power-cycles the slot
#   stall   kill a board whose next reset hangs 45 s, longer than helm's
#           link timeout: helm's second power cycle brings it back
#   stuck   kill a board whose reset never ends: after its recoveries helm
#           faults that slot alone; L1, helm and every other board go on
#
# Each case's slot is picked from the render: kill and stuck a network
# role without the mailbox (the mailbox function would go with it), drop
# a storage role if there is one, stall the board with most functions
# (the multifunction hot-plug).

# shellcheck shell=bash
# shellcheck disable=SC2154,SC2034  # render_dirs, helm_pids, status: placement.sh's

FAULT_RECOVER_S=120
FAULT_DROP_S=20
FAULT_STALL_S=45
# max_recoveries power cycles of the default 30 s link timeout, and slack.
FAULT_STUCK_S=180

# fault_slots SERVER: "SLOT NAME ROLE FUNCTIONS MAILBOX" per board slot.
fault_slots() {
    local dir="${render_dirs[$1]}" slot path name role fns mbx
    while read -r _ slot path _; do
        name="$(basename "${path}" -sideband.sock)"
        role=blk
        grep -q "^slot ${slot} .*/ak-oar-net " "${dir}/helm.conf" && role=net
        fns="$(grep -c . "${dir}/${name}.devices")"
        mbx=0
        grep -q '"path":"[^"]*/mailbox.sock"' "${dir}/${name}.devices" && mbx=1
        echo "${slot} ${name} ${role} ${fns} ${mbx}"
    done < <(grep '^slot ' "${dir}/helm.conf")
}

# fault_wrapper SERVER NAME: the wrapper's PID (helm's child for the slot).
fault_wrapper() { pgrep -P "${helm_pids[$1]}" -f "board.py --name $2 " | head -1; }
# fault_board WRAPPER: the board process under it.
fault_board() { pgrep -P "$1" | head -1; }
fault_count() { grep -c -- "$2" "${render_dirs[$1]}/helm.log" || true; }

# fault_wait SERVER PATTERN COUNT SECONDS: until helm.log holds COUNT lines
# matching PATTERN.
fault_wait() {
    local t
    for ((t = 0; t < $4; t++)); do
        [[ "$(fault_count "$1" "$2")" -ge "$3" ]] && return 0
        kill -0 "${helm_pids[$1]}" 2>/dev/null || return 1
        sleep 1
    done
    [[ "$(fault_count "$1" "$2")" -ge "$3" ]]
}

fault_pass() { echo "PASS  $1: fault $2"; }
fault_fail() {
    echo "FAIL  $1: fault $2"
    status=1
    fault_dump "$1"
}

# fault_dump SERVER: what helm, the wrappers, L1's QEMU (its stderr is
# helm's) and L1's console said last, into the job's own log: the
# run directory may not survive to the artifact.
fault_dump() {
    local dir="${render_dirs[$1]}"
    echo "      --- helm.log (helm, wrappers, QEMU), last lines:"
    grep -v '^ak-oar-' "${dir}/helm.log" 2>/dev/null | tail -25 | sed 's/^/      /'
    echo "      --- console.log, last lines:"
    tail -15 "${dir}/console.log" 2>/dev/null | sed 's/^/      /'
}

# fault_kill SERVER SLOT NAME [WHY]: kills the board, waits for helm to
# bring the slot back and the wrapper to hot-plug it into L1.
fault_kill() {
    local s="$1" slot="$2" name="$3" what="${4:-kill}" w b w2 rec plug
    w="$(fault_wrapper "${s}" "${name}")"
    b="$(fault_board "${w}")"
    [[ -n "${b}" ]] || { fault_fail "${s}" "${what}: no board process under ${name}'s wrapper"; return 1; }
    rec="$(fault_count "${s}" ": slot ${slot}: recovered")"
    plug="$(fault_count "${s}" "harbor-board ${name}: replugged")"
    kill -KILL "${b}"
    if ! fault_wait "${s}" ": slot ${slot}: recovered" $((rec + 1)) "${FAULT_RECOVER_S}"; then
        fault_fail "${s}" "${what}: helm did not recover slot ${slot} (${name}) in ${FAULT_RECOVER_S}s: $(grep -E "slot ${slot}:|harbor-board ${name}:" "${render_dirs[${s}]}/helm.log" | tail -1)"
        return 1
    fi
    w2="$(fault_wrapper "${s}" "${name}")"
    if [[ -n "${w2}" && "${w2}" != "${w}" ]]; then
        fault_pass "${s}" "${what}: helm power-cycled slot ${slot} (${name}) and its board came back (pid ${b} -> $(fault_board "${w2}"))"
    else
        fault_fail "${s}" "${what}: slot ${slot} reads recovered but ${name} has no new board process"
        return 1
    fi
    if fault_wait "${s}" "harbor-board ${name}: replugged" $((plug + 1)) "${FAULT_RECOVER_S}"; then
        fault_pass "${s}" "${what}: ${name}'s functions left L1 and were hot-plugged back"
    else
        fault_fail "${s}" "${what}: ${name}'s functions were not hot-plugged back: $(grep "harbor-board ${name}: replug" "${render_dirs[${s}]}/helm.log" | tail -1)"
        return 1
    fi
}

# fault_others SERVER NAME PIDS...: every other board kept its process.
fault_others() {
    local s="$1" skip="$2" before="$3" now="" n
    for n in ${FAULT_NAMES}; do
        [[ "${n}" == "${skip}" ]] && continue
        now+="${n}=$(fault_board "$(fault_wrapper "${s}" "${n}")") "
    done
    if [[ "${now}" == "${before}" ]]; then
        fault_pass "${s}" "$4: every other board kept running untouched"
    else
        fault_fail "${s}" "$4: other boards changed: was ${before}, now ${now}"
    fi
}

fault_snapshot() {
    local s="$1" skip="$2" out="" n
    for n in ${FAULT_NAMES}; do
        [[ "${n}" == "${skip}" ]] && continue
        out+="${n}=$(fault_board "$(fault_wrapper "${s}" "${n}")") "
    done
    echo "${out}"
}

fault_drop() {
    local s="$1" slot="$2" name="$3" dir="${render_dirs[$1]}" w b dropped conns rec
    w="$(fault_wrapper "${s}" "${name}")"
    b="$(fault_board "${w}")"
    dropped="$(fault_count "${s}" ": slot ${slot}: sideband dropped")"
    conns="$(fault_count "${s}" "harbor-board ${name}: sideband connection")"
    rec="$(fault_count "${s}" ": slot ${slot}: \(recovered\|faulted\)")"
    echo "${FAULT_DROP_S}" >"${dir}/${name}.drop"
    kill -USR1 "${w}"
    if fault_wait "${s}" ": slot ${slot}: sideband dropped" $((dropped + 1)) 30; then
        fault_pass "${s}" "drop: helm saw slot ${slot}'s (${name}) sideband go"
    else
        fault_fail "${s}" "drop: helm never noticed slot ${slot}'s sideband close"
        return 1
    fi
    if fault_wait "${s}" "harbor-board ${name}: sideband connection" $((conns + 1)) $((FAULT_DROP_S + 60)); then
        fault_pass "${s}" "drop: helm dialled ${name} again once the cable was back (${FAULT_DROP_S}s out)"
    else
        fault_fail "${s}" "drop: helm did not dial ${name} again within $((FAULT_DROP_S + 60))s"
        return 1
    fi
    if [[ "$(fault_wrapper "${s}" "${name}")" == "${w}" && "$(fault_board "${w}")" == "${b}" &&
          "$(fault_count "${s}" ": slot ${slot}: \(recovered\|faulted\)")" -eq "${rec}" ]]; then
        fault_pass "${s}" "drop: slot ${slot} was never power-cycled; ${name} kept its process"
    else
        fault_fail "${s}" "drop: slot ${slot} was power-cycled or its board replaced for a pulled sideband"
    fi
}

fault_stall() {
    local s="$1" slot="$2" name="$3" dir="${render_dirs[$1]}" held
    held="$(fault_count "${s}" "harbor-board ${name}: held in reset for")"
    echo "once ${FAULT_STALL_S}" >"${dir}/${name}.stall"
    fault_kill "${s}" "${slot}" "${name}" "stall" || return 1
    if [[ "$(fault_count "${s}" "harbor-board ${name}: held in reset for")" -eq $((held + 1)) ]]; then
        fault_pass "${s}" "stall: the first reset hung ${FAULT_STALL_S}s past helm's link timeout; the next one came up"
    else
        fault_fail "${s}" "stall: ${name}'s reset was not held exactly once"
    fi
}

fault_stuck() {
    local s="$1" slot="$2" name="$3" dir="${render_dirs[$1]}" w b faulted others
    others="$(fault_snapshot "${s}" "${name}")"
    faulted="$(fault_count "${s}" ": slot ${slot}: faulted")"
    echo always >"${dir}/${name}.stall"
    w="$(fault_wrapper "${s}" "${name}")"
    b="$(fault_board "${w}")"
    kill -KILL "${b}"
    if fault_wait "${s}" ": slot ${slot}: faulted" $((faulted + 1)) "${FAULT_STUCK_S}"; then
        fault_pass "${s}" "stuck: helm gave up on slot ${slot} (${name}) after $(fault_count "${s}" "harbor-board ${name}: held in reset (stall always)") hung reset(s) and faulted it"
    else
        fault_fail "${s}" "stuck: slot ${slot} not faulted within ${FAULT_STUCK_S}s: $(grep -E "slot ${slot}:|harbor-board ${name}:" "${dir}/helm.log" | tail -1)"
        return 1
    fi
    sleep 2
    if [[ -z "$(fault_wrapper "${s}" "${name}")" ]]; then
        fault_pass "${s}" "stuck: slot ${slot} is powered off"
    else
        fault_fail "${s}" "stuck: slot ${slot} faulted but its wrapper still runs"
    fi
    if kill -0 "${helm_pids[${s}]}" 2>/dev/null && l1 "${s}" true; then
        fault_pass "${s}" "stuck: ak-helm and L1 are still up"
    else
        fault_fail "${s}" "stuck: ak-helm or L1 went down with one faulted slot"
    fi
    fault_others "${s}" "${name}" "${others}" "stuck"
    rm -f "${dir}/${name}.stall"
}

# faults_run SERVER: every case, in an order that leaves the slot it
# breaks for good (stuck) last.
faults_run() {
    local s="$1" rows kill_slot="" kill_name="" drop_slot="" drop_name="" stall_slot="" stall_name=""
    local slot name role fns mbx most=0
    mapfile -t rows < <(fault_slots "${s}")
    FAULT_NAMES=""
    for r in "${rows[@]}"; do
        read -r slot name role fns mbx <<<"${r}"
        FAULT_NAMES+="${name} "
        if [[ "${role}" == net && "${mbx}" -eq 0 ]]; then
            kill_slot="${slot}"
            kill_name="${name}"
        fi
        if [[ "${role}" == blk && -z "${drop_name}" ]]; then
            drop_slot="${slot}"
            drop_name="${name}"
        fi
        if [[ "${mbx}" -eq 0 && "${fns}" -gt "${most}" ]]; then
            most="${fns}"
            stall_slot="${slot}"
            stall_name="${name}"
        fi
    done
    if [[ -z "${kill_name}" ]]; then
        fault_fail "${s}" "no network role without the mailbox to break (use split.topo)"
        return
    fi
    [[ -n "${drop_name}" ]] || { drop_slot="${kill_slot}"; drop_name="${kill_name}"; }
    log "${s}: faults: kill ${kill_name}, drop ${drop_name}, stall ${stall_name}, stuck ${kill_name}"

    local others
    others="$(fault_snapshot "${s}" "${kill_name}")"
    if fault_kill "${s}" "${kill_slot}" "${kill_name}"; then
        fault_others "${s}" "${kill_name}" "${others}" "kill"
        check_l0 "${s}"
        check_l1 "${s}"
    fi
    fault_drop "${s}" "${drop_slot}" "${drop_name}"
    if fault_stall "${s}" "${stall_slot}" "${stall_name}"; then
        check_l0 "${s}"
        check_l1 "${s}"
    fi
    fault_stuck "${s}" "${kill_slot}" "${kill_name}"
}
