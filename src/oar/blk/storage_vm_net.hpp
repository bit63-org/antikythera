// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The storage VM's network function (.kiro/specs/storage-vm-nvme/ task 10,
// design "Storage network"), set up by ak-storage-vm --boot before the
// role starts: the one network interface hull gave it (virtio-net from
// oar-net on the storage VLAN, or a passed-through port), brought up with
// loopback, given the addresses on hull's command line (ak.ip, ak.gw:
// proto/storage_vm_boot.hpp) and their default routes. khold and hold
// sessions then run over the storage VM's own kernel TCP; hull still has
// none. Without an IPv6 address the kernel autoconfigures one from router
// advertisements once the link is up.
//
// rtnetlink only: the image has no ip(8). An address or route already
// there (a restarted program in the same VM) counts as set.

#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>

#include "proto/storage_vm_boot.hpp"

namespace ak::oar::blk {

// The storage VM's one Ethernet interface under <sysfs>/class/net (type 1,
// not loopback), or none if it has none or more than one.
[[nodiscard]] auto storage_interface(const std::filesystem::path& sysfs = "/sys")
    -> std::optional<std::string>;

// Loopback and `ifname` up, then each address and its default route.
// What failed, for the log.
[[nodiscard]] auto configure_storage_network(const std::string& ifname,
                                             std::span<const proto::StorageVmIp> ips)
    -> std::expected<void, std::string>;

}  // namespace ak::oar::blk
