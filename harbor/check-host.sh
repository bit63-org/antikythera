#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Read-only preflight for a harbor host
# (.kiro/specs/harbor-virt-on-virt/ Requirement 1). Checks everything,
# prints one PASS/WARN/FAIL table with a fix hint under it for every row
# that is not PASS, and exits non-zero on any FAIL. It never changes host
# state: no modprobe, no sysctl, no package installs, no sudo.
#
# Usage: harbor/check-host.sh [--servers N] [--report-only]
#
#   --servers N     size the RAM, disk and core checks for N servers
#                   (Requirement 1.3: 1 server 8 GiB / 4 cores, 3 servers
#                   16 GiB / 8 cores)
#   --report-only   print the table but always exit 0 (CI, where the
#                   runner is not expected to be a harbor host)

set -uo pipefail
# shellcheck source=harbor/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

servers=1
report_only=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --servers) servers="$2"; shift 2 ;;
        --report-only) report_only=1; shift ;;
        -h | --help) usage_from_header "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ "${servers}" =~ ^[1-9][0-9]*$ ]] || die "--servers takes a positive integer"

# Requirement 1.3. Disk: the pinned QEMU build (about 2 GiB with its
# source), the L1 image and each server's qcow2 overlay as it fills.
if [[ "${servers}" -le 1 ]]; then
    need_mem_gib=8; need_cores=4; need_disk_gib=10
else
    need_mem_gib=16; need_cores=8; need_disk_gib=20
fi

names=(); results=(); details=(); hints=()
row() { names+=("$1"); results+=("$2"); details+=("$3"); hints+=("${4:-}"); }
pass() { row "$1" PASS "$2"; }
warn() { row "$1" WARN "$2" "$3"; }
fail() { row "$1" FAIL "$2" "$3"; }

# --- CPU and KVM -----------------------------------------------------------

if [[ "$(uname -m)" == "x86_64" ]]; then
    pass "architecture" "x86_64"
else
    fail "architecture" "$(uname -m)" "harbor's L1 is x86-64 only for now"
fi

virt_flag=""
if grep -qw svm /proc/cpuinfo; then virt_flag=svm
elif grep -qw vmx /proc/cpuinfo; then virt_flag=vmx; fi
if [[ -n "${virt_flag}" ]]; then
    pass "cpu virtualization" "${virt_flag} on $(grep -cw "${virt_flag}" /proc/cpuinfo) CPUs"
else
    fail "cpu virtualization" "no svm or vmx flag" \
        "enable SVM (AMD) or VT-x (Intel) in firmware; inside a VM, expose it to the guest"
fi

nested=""; nested_mod=""
for mod in kvm_amd kvm_intel; do
    if [[ -r "/sys/module/${mod}/parameters/nested" ]]; then
        nested="$(<"/sys/module/${mod}/parameters/nested")"; nested_mod="${mod}"
    fi
done
case "${nested}" in
    Y | y | 1) pass "nested kvm" "${nested_mod} nested=${nested}" ;;
    "") fail "nested kvm" "neither kvm_amd nor kvm_intel is loaded" \
            "sudo modprobe kvm_amd (or kvm_intel); a missing module means no KVM support in this kernel" ;;
    *) fail "nested kvm" "${nested_mod} nested=${nested}" \
           "echo 'options ${nested_mod} nested=1' | sudo tee /etc/modprobe.d/${nested_mod}-nested.conf, then reload ${nested_mod} with no VMs running (or reboot)" ;;
esac

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    pass "/dev/kvm" "readable and writable by $(id -un)"
elif [[ -e /dev/kvm ]]; then
    fail "/dev/kvm" "$(stat -c '%A %U:%G' /dev/kvm), $(id -un) has no access" \
        "sudo usermod -aG $(stat -c %G /dev/kvm) $(id -un), then log in again"
else
    fail "/dev/kvm" "missing" "load kvm_amd or kvm_intel"
fi

# --- IOMMU, hugepages, kernel modules ----------------------------------------

iommus=()
if [[ -d /sys/class/iommu ]]; then
    mapfile -t iommus < <(ls /sys/class/iommu)
fi
if [[ "${#iommus[@]}" -gt 0 ]]; then
    pass "host iommu" "${#iommus[@]} unit(s): ${iommus[*]:0:4}"
else
    fail "host iommu" "no /sys/class/iommu units" \
        "enable AMD-Vi or VT-d in firmware and boot with amd_iommu=on or intel_iommu=on"
fi

thp="$(grep -o '\[[a-z]*\]' /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null | tr -d '[]')"
hp_total="$(awk '/^HugePages_Total:/ {print $2}' /proc/meminfo)"
hp_size="$(awk '/^Hugepagesize:/ {print $2 / 1024 " MiB"}' /proc/meminfo)"
# L1 memory is a shared memfd (l1/run.sh), so reserved hugepages are not
# needed; transparent hugepages only help performance.
if [[ "${thp}" == "always" || "${thp}" == "madvise" || "${hp_total:-0}" -gt 0 ]]; then
    pass "hugepages" "THP ${thp:-unknown}, ${hp_total:-0} reserved x ${hp_size}"
else
    warn "hugepages" "THP ${thp:-unknown}, none reserved" \
        "optional: echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled (performance only)"
fi

kver="$(uname -r)"
module_state() {
    # loaded | builtin | loadable | missing. Module file names use '-' or
    # '_' interchangeably, so match both.
    local name="$1" pat
    if [[ -d "/sys/module/${name}" ]]; then echo loaded; return; fi
    pat="/${name//_/[-_]}\\.ko"
    # A container (a CI runner pod) sees the host's /sys/module but not
    # its /lib/modules: a module that is not loaded cannot be judged there.
    if [[ ! -r "/lib/modules/${kver}/modules.dep" ]]; then echo unknown; return; fi
    if grep -qE "${pat}\$" "/lib/modules/${kver}/modules.builtin" 2>/dev/null; then
        echo builtin
    elif grep -qE "${pat}(\\.[a-z]+)?:" "/lib/modules/${kver}/modules.dep" 2>/dev/null; then
        echo loadable
    else
        echo missing
    fi
}
for mod in vhost vhost_net vfio vfio_iommu_type1 tun bridge veth; do
    state="$(module_state "${mod}")"
    case "${state}" in
        loaded | builtin) pass "module ${mod}" "${state}" ;;
        loadable) pass "module ${mod}" "loadable (loads on first use)" ;;
        unknown) warn "module ${mod}" "not loaded, and /lib/modules/${kver} is not here to say if it can be" \
                     "in a container: load it on the host (sudo modprobe ${mod})" ;;
        *) fail "module ${mod}" "not in this kernel (${kver})" \
               "install a kernel with ${mod} (CONFIG options for vhost, vfio, tun, bridge and veth)" ;;
    esac
done

# The datacenter network (task 7): harbor/dcnet.sh makes the namespaces in
# a throwaway namespace of its own, so this changes nothing on the host.
# The placement run needs it; phases 1 and 2 do not.
if dc="$("${HARBOR_DIR}/dcnet.sh" probe 2>&1)"; then
    pass "datacenter network" "${dc}"
else
    dc_hint="run as root, or let this user make user namespaces (Ubuntu 24.04: sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0)"
    if [[ "${servers}" -gt 1 ]]; then
        fail "datacenter network" "${dc%%$'\n'*}" "${dc_hint}"
    else
        warn "datacenter network" "${dc%%$'\n'*}" "${dc_hint}; needed by placement.sh"
    fi
fi

# --- Capacity: free RAM, disk, cores left by k3s ---------------------------

avail_gib=$(( $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) / 1024 / 1024 ))
if [[ "${avail_gib}" -ge "${need_mem_gib}" ]]; then
    pass "free memory" "${avail_gib} GiB available, ${need_mem_gib} GiB needed"
else
    fail "free memory" "${avail_gib} GiB available, ${need_mem_gib} GiB needed" \
        "free memory or run fewer servers (--servers)"
fi

disk_dir="${PREFIX}"
while [[ ! -d "${disk_dir}" ]]; do disk_dir="$(dirname "${disk_dir}")"; done
avail_disk_gib=$(( $(df -Pk "${disk_dir}" | awk 'NR == 2 {print $4}') / 1024 / 1024 ))
if [[ "${avail_disk_gib}" -ge "${need_disk_gib}" ]]; then
    pass "free disk" "${avail_disk_gib} GiB free at ${disk_dir}, ${need_disk_gib} GiB needed"
else
    fail "free disk" "${avail_disk_gib} GiB free at ${disk_dir}, ${need_disk_gib} GiB needed" \
        "free space, or point HARBOR_PREFIX at a larger filesystem"
fi

# CPU that k3s (or any kubelet) has promised to pods. Read from the pod
# cgroups so no kubectl or sudo is needed: kubelet sets each pod's
# cpu.weight from its CPU request (shares = millicores * 1024 / 1000, then
# runc's shares-to-weight mapping), so inverting it recovers the request
# to within a few millicores. Best-effort pods request nothing.
# The pod this check runs in (a harbor runner) is left out: what it
# requested is harbor's own to use.
cores="$(nproc --all)"
k8s_m=0; k8s_pods=0
own_cgroup="/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)"
if [[ -d /sys/fs/cgroup/kubepods.slice ]]; then
    for w in /sys/fs/cgroup/kubepods.slice/kubepods-pod*.slice/cpu.weight \
             /sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod*.slice/cpu.weight; do
        [[ -r "${w}" ]] || continue
        [[ "${own_cgroup}/" == "$(dirname "${w}")/"* ]] && continue
        weight="$(<"${w}")"
        shares=$(( (weight - 1) * 262142 / 9999 + 2 ))
        k8s_m=$(( k8s_m + shares * 1000 / 1024 ))
        k8s_pods=$((k8s_pods + 1))
    done
fi
free_cores=$(( (cores * 1000 - k8s_m) / 1000 ))
load="$(cut -d' ' -f1 /proc/loadavg)"
if [[ "${k8s_pods}" -gt 0 ]]; then
    cpu_detail="${free_cores} of ${cores} not requested by ${k8s_pods} k8s pods (~${k8s_m}m), ${need_cores} needed; load ${load}"
else
    cpu_detail="${cores} cores, no k8s pod requests, ${need_cores} needed; load ${load}"
fi
if [[ "${free_cores}" -ge "${need_cores}" ]]; then
    pass "cpu for harbor" "${cpu_detail}"
else
    fail "cpu for harbor" "${cpu_detail}" \
        "lower the runner scale set's CPU requests or maxRunners, or run fewer servers (--servers)"
fi

# --- harbor's own dependencies ----------------------------------------------

qemu="$(qemu_bin)"
if [[ -z "${qemu}" ]]; then
    fail "qemu" "qemu-system-x86_64 not found" "harbor/deps.sh qemu"
else
    version="$("${qemu}" --version | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
    major="${version%%.*}"; rest="${version#*.}"; minor="${rest%%.*}"
    if [[ "${major}" -gt "${QEMU_MIN_MAJOR}" ||
          ( "${major}" -eq "${QEMU_MIN_MAJOR}" && "${minor}" -ge "${QEMU_MIN_MINOR}" ) ]]; then
        pass "qemu" "${version} (${qemu})"
    else
        fail "qemu" "${version} (${qemu}), ${QEMU_MIN_MAJOR}.${QEMU_MIN_MINOR}+ needed" "harbor/deps.sh qemu"
    fi
    if "${qemu}" -device help 2>/dev/null | grep -q '"vfio-user-pci"'; then
        pass "qemu vfio-user-pci" "present"
    else
        fail "qemu vfio-user-pci" "missing from ${qemu}" "harbor/deps.sh qemu"
    fi
fi
if [[ -n "$(qemu_img_bin)" ]]; then
    pass "qemu-img" "$(qemu_img_bin)"
else
    fail "qemu-img" "not found" "harbor/deps.sh qemu"
fi

for tool in cloud-localds ssh ssh-keygen; do
    if command -v "${tool}" >/dev/null; then
        pass "${tool}" "$(command -v "${tool}")"
    else
        fail "${tool}" "not found" "harbor/deps.sh system"
    fi
done

if [[ -f "${L1_IMAGE}" ]]; then
    pass "l1 image" "${L1_IMAGE_NAME}"
else
    fail "l1 image" "not downloaded" "harbor/deps.sh image"
fi

if [[ -x "$(testdev_bin)" ]]; then
    pass "ak-testdev" "$(testdev_bin)"
else
    fail "ak-testdev" "not built" \
        "vcpkg install --x-feature=vfio-user, then cmake -B build -G Ninja -DAK_VFIO_USER=ON && cmake --build build"
fi

# Phase 2 on: L1 runs L2 guests with Cloud Hypervisor and the guest test
# program. Phase 1 does not need them, so these only warn.
if [[ -x "${CH_DIR}/cloud-hypervisor" && -x "${CH_DIR}/ch-remote" ]]; then
    pass "cloud hypervisor" "${CH_PIN_VERSION} (${CH_DIR})"
else
    warn "cloud hypervisor" "not downloaded; phase 2 needs it" "harbor/deps.sh ch"
fi
if [[ -x "$(guest_testdev_bin)" ]]; then
    pass "ak-guest-testdev" "$(guest_testdev_bin)"
else
    warn "ak-guest-testdev" "not built; phase 2 needs it" "build into ${AK_BUILD_DIR}"
fi

# --- Report ------------------------------------------------------------------

failed=0; warned=0
echo "harbor host check: $(hostname), ${servers} server(s)"
printf '%-24s %-6s %s\n' CHECK RESULT DETAIL
for i in "${!names[@]}"; do
    printf '%-24s %-6s %s\n' "${names[$i]}" "${results[$i]}" "${details[$i]}"
    case "${results[$i]}" in
        FAIL) failed=$((failed + 1)) ;;
        WARN) warned=$((warned + 1)) ;;
    esac
done
if [[ $((failed + warned)) -gt 0 ]]; then
    echo
    echo "fixes:"
    for i in "${!names[@]}"; do
        [[ "${results[$i]}" == PASS ]] && continue
        printf '  %-24s %s\n' "${names[$i]}" "${hints[$i]}"
    done
fi
echo
echo "${#names[@]} checks: $((${#names[@]} - failed - warned)) pass, ${warned} warn, ${failed} fail"
if [[ "${failed}" -gt 0 && "${report_only}" -eq 0 ]]; then
    exit 1
fi
exit 0
