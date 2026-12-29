// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ControlPort: the helm guest's control port on a single-port kvm host
// (.kiro/specs/helm-kvm-guests/ Requirement 6.4-6.5, task 9b). oar-net
// serves it as a virtio-net function of its own and bridges it to one
// VLAN on its uplink: whatever the guest sends goes out tagged with that
// VLAN, and frames on the uplink tagged with it come back untagged.
//
// It is fixed when oar-net starts (hull passes --control-vlan from
// hull.conf), before helm has programmed anything, so the controller
// link and the metal boot layer work from the first boot. It is outside
// the VSwitch: helm's mappings, security groups and NIC identities never
// name it, so helm can neither remove it nor give it to a tenant. The
// guest cannot choose a VLAN: frames it sends already tagged (802.1Q or
// 802.1ad) are dropped, as are frames from any MAC but its own (the
// virtio-net function's own check).

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <utility>

#include "oar/net/uplink_endpoint.hpp"
#include "oar/net/virtio_net.hpp"

namespace ak::oar::net {

inline constexpr std::uint16_t ethertype_vlan = 0x8100;
inline constexpr std::uint16_t ethertype_qinq = 0x88A8;
inline constexpr std::uint16_t max_vlan = 4094;

// The VLAN ID of an 802.1Q-tagged frame; nullopt for an untagged or
// short frame.
[[nodiscard]] auto vlan_of(std::span<const std::byte> frame) noexcept
    -> std::optional<std::uint16_t>;

// `frame` with an 802.1Q tag for `vid` (priority 0) after its MACs,
// written to `out`; its length, or nullopt if `out` is too small or the
// frame is shorter than an Ethernet header.
[[nodiscard]] auto tag_vlan(std::span<const std::byte> frame, std::uint16_t vid,
                            std::span<std::byte> out) noexcept -> std::optional<std::size_t>;

// Removes a tagged frame's tag in place (the MACs move up four bytes) and
// returns the untagged frame, a subspan of `frame`.
[[nodiscard]] auto untag_vlan(std::span<std::byte> frame) noexcept -> std::span<std::byte>;

struct ControlPortCounters {
    std::uint64_t to_wire{0};
    std::uint64_t from_wire{0};
    std::uint64_t dropped_tagged{0};     // the guest sent a tagged frame
    std::uint64_t dropped_too_long{0};   // no room for the tag
    std::uint64_t dropped_uplink{0};     // the uplink refused it
    std::uint64_t dropped_not_ready{0};  // the guest could not take it
    std::uint64_t intercepted{0};        // the intercept took it
};

class ControlPort final : public FrameSink {
public:
    // Bridges to `vid` on `uplink`, which outlives the port. Taps the
    // uplink's frames for that VLAN at once.
    ControlPort(UplinkEndpoint& uplink, std::uint16_t vid);
    ControlPort(const ControlPort&) = delete;
    auto operator=(const ControlPort&) -> ControlPort& = delete;
    ControlPort(ControlPort&&) = delete;
    auto operator=(ControlPort&&) -> ControlPort& = delete;
    ~ControlPort() override;

    // The function frames from the wire go to; until it is set they are
    // dropped.
    auto attach(RxPort& function) noexcept -> void { _function = &function; }

    // Sees each frame the guest sends before the uplink does; a frame it
    // returns true for goes no further. The storage VM serving a kvm
    // host's storage target uses it (storage_vm_target.hpp).
    using Intercept = std::function<bool(std::span<const std::byte>)>;
    auto set_intercept(Intercept intercept) -> void { _intercept = std::move(intercept); }

    // FrameSink: the guest's frames, tagged onto the uplink.
    auto transmit(const TxFrame& frame) -> void override;

    [[nodiscard]] auto vid() const noexcept -> std::uint16_t { return _vid; }
    [[nodiscard]] auto counters() const noexcept -> const ControlPortCounters& { return _counters; }

private:
    auto from_wire(std::span<std::byte> tagged) -> void;

    UplinkEndpoint* _uplink;
    std::uint16_t _vid;
    RxPort* _function{nullptr};
    Intercept _intercept;
    std::array<std::byte, 9216 + vlan_tag_size> _out{};
    ControlPortCounters _counters;
};

}  // namespace ak::oar::net
