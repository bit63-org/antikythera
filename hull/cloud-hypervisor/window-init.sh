#!/bin/busybox sh
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# shellcheck shell=dash
#
# /init of the memory window check's guest (.kiro/specs/storage-vm-nvme/
# task 2). window-check.sh packs it into an initramfs with a static busybox
# and boots it under the patched Cloud Hypervisor.
#
# Watches the ivshmem functions (1af4:1110) come and go. For each new one
# it reads the window's first eight bytes through BAR2 and writes them
# back at offset 8, so the host sees that guest stores reach the backing
# file, and prints one marker line:
#
#   GUEST: WINDOW <bdf> size=<BAR2 bytes> value=<u64 at offset 0>
#
# A function that disappears prints "GUEST: GONE <bdf>", and every change
# of the set prints "GUEST: COUNT <n>". Runs until the host shuts the VM
# down.

/bin/busybox --install -s /bin
export PATH=/bin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

say() { echo "GUEST: $*"; }

windows() {
    for d in /sys/bus/pci/devices/*; do
        [ "$(cat "${d}/vendor")" = "0x1af4" ] && [ "$(cat "${d}/device")" = "0x1110" ] &&
            basename "${d}"
    done
}

# BAR2 is line 3 of the resource file: start end flags. No driver claims
# an ivshmem function, so /dev/mem may reach it under STRICT_DEVMEM.
report() {
    bdf="$1"
    # shellcheck disable=SC2046  # split the line into start end flags
    set -- $(sed -n 3p "/sys/bus/pci/devices/${bdf}/resource")
    start="$1"
    size=$(($2 - $1 + 1))
    value="$(devmem "${start}" 64)"
    devmem "$((start + 8))" 64 "${value}"
    say "WINDOW ${bdf} size=${size} value=${value}"
}

known=""
first=1
say "READY"
while true; do
    now="$(windows | tr '\n' ' ')"
    for bdf in ${now}; do
        case " ${known} " in
            *" ${bdf} "*) ;;
            *) report "${bdf}" ;;
        esac
    done
    for bdf in ${known}; do
        case " ${now} " in
            *" ${bdf} "*) ;;
            *) say "GONE ${bdf}" ;;
        esac
    done
    if [ "${first}" -eq 1 ] || [ "${now}" != "${known}" ]; then
        # shellcheck disable=SC2086  # count the words
        set -- ${now}
        say "COUNT $#"
        first=0
    fi
    known="${now}"
    sleep 0.2
done
