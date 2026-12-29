// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// StorageVmTarget: the storage target's endpoint on a kvm host
// (.kiro/specs/storage-vm-nvme/ Requirement 14.3, task 17). On a
// BlueField card the target runs in oar-blk's network namespace behind a
// TUN (MetadataTap with storage_service()); on a kvm host it runs in the
// storage VM hull names for it (ak.target=1), whose network function is a
// VLAN port of this role (ControlPort). This endpoint joins the two:
//
//   - deliver(), from the VSwitch intercept, rewrites a guest packet to
//     the storage target with to_kernel (the guest's address becomes an
//     alias in 100.64.0.0/10 or fd00:ec2:1::/96) and hands it to the
//     storage VM's function as an Ethernet frame from the target gateway
//     MAC;
//   - from_storage_vm(), first look at every frame the storage VM sends,
//     answers its ARP requests and neighbor solicitations for alias
//     addresses with the gateway MAC, and takes IP frames to that MAC back
//     through to_guest and VSwitch::inject_storage, which only delivers
//     TCP from the target address on a port the NIC may reach.
//
// Everything else the storage VM sends (its own traffic on its VLAN) is
// not this endpoint's and goes on to the uplink. The storage VM holds the
// target addresses itself and routes the alias prefixes on-link
// (storage_vm_net.hpp configure_storage_target).
//
// Not thread-safe: both halves run on the role's data-plane thread.

#include <chrono>
#include <cstdint>
#include <functional>
#include <span>

#include "oar/net/metadata_nat.hpp"
#include "oar/net/virtio_net.hpp"
#include "oar/net/vswitch.hpp"

namespace ak::oar::net {

struct StorageVmTargetCounters {
    std::uint64_t to_storage_vm{0};
    std::uint64_t to_guest{0};
    std::uint64_t neighbor_answers{0};
    std::uint64_t dropped_out{0};     // to_kernel refused it (see NatDrop)
    std::uint64_t dropped_in{0};      // to_guest refused it, or not IP
    std::uint64_t inject_refused{0};  // the VSwitch would not deliver it
    std::uint64_t not_ready{0};       // no storage VM function, or it took nothing
};

class StorageVmTarget final : public StorageEndpoint {
public:
    using Clock = AliasTable::Clock;
    // Delivers a reply to a NIC (VSwitch::inject_storage).
    using Inject = std::function<bool(geneve::NicId, std::span<const std::byte>)>;

    // `gateway` is the MAC the storage VM sees the guests behind;
    // `storage_vm` the storage VM function's own MAC. `aliases` outlives
    // the endpoint. `clock` empty: steady_clock.
    StorageVmTarget(const MacAddress& gateway, const MacAddress& storage_vm, AliasTable& aliases,
                    Inject inject, std::function<Clock::time_point()> clock = {});

    // The storage VM's function; until it is set, deliver() drops.
    auto attach(RxPort& storage_vm) noexcept -> void { _function = &storage_vm; }

    // StorageEndpoint: a guest packet the VSwitch let through.
    auto deliver(geneve::NicId nic, std::span<const std::byte> ip_packet) -> void override;

    // A frame the storage VM sent: true if it was this endpoint's
    // (answered, passed to a guest or dropped), false if it belongs on the
    // uplink.
    auto from_storage_vm(std::span<const std::byte> frame) -> bool;

    [[nodiscard]] auto gateway() const noexcept -> const MacAddress& { return _gateway; }
    [[nodiscard]] auto counters() const noexcept -> const StorageVmTargetCounters& {
        return _counters;
    }

private:
    auto send(std::span<const std::byte> frame) -> bool;

    MacAddress _gateway;
    MacAddress _storage_vm;
    AliasTable* _aliases;
    Inject _inject;
    std::function<Clock::time_point()> _clock;
    NatService _service;
    RxPort* _function{nullptr};
    StorageVmTargetCounters _counters;
};

// The target gateway MAC for a role whose VLAN ports derive from `base`
// (oar_net_main's control MAC): first byte 0x26, past the control port's
// 0x02 and the eight storage ports' 0x06-0x22, still locally administered
// unicast.
[[nodiscard]] auto storage_gateway_mac(const MacAddress& base) noexcept -> MacAddress;

}  // namespace ak::oar::net
