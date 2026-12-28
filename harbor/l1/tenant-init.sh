#!/bin/busybox sh
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# shellcheck shell=dash
#
# /init of harbor's tenant guest for phases 3-5 (.kiro/specs/harbor-virt-on-virt/
# Requirements 5.3 and 5.4): packed into the initramfs by l2-image.sh with
# virtio-net and virtio-blk, booted by hull-agent under Cloud Hypervisor in
# L1 on the functions the controller attached. It loads the modules (L1's
# kernel has virtio-net as a module) and becomes ak-harbor-tenant, which
# takes 10.0.0.<last MAC byte>/24 and pings its peer for ever.

/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
while read -r module params; do
    # shellcheck disable=SC2086  # params is a list of module options
    insmod "/lib/modules/${module}" ${params} 2>/dev/null
done </modules.order
# The NIC's driver binds asynchronously.
nic_up() {
    for n in /sys/class/net/*; do
        [ "${n##*/}" != lo ] && return 0
    done
    return 1
}
for _ in $(seq 1 50); do
    nic_up && break
    sleep 0.1
done
exec /bin/ak-harbor-tenant
