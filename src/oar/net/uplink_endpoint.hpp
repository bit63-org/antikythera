// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The underlay over an uplink that oar-net owns outright
// (.kiro/specs/helm-kvm-guests/ Requirement 6.2-6.3, design "Uplink",
// task 8).
//
// On a card the underlay is the card's kernel (UdpEndpoint, or
// XdpEndpoint with the kernel resolving neighbors). On a `kvm` host the
// uplink NIC is the oar-net software board's alone: hull's kernel has no
// network stack for it, so nobody else answers neighbor solicitations for
// the VTEP or finds the next hop. UplinkEndpoint does that job itself
// over any UplinkPort, a port that sends and receives whole Ethernet
// frames:
//
//   - send_to() frames the datagram (Ethernet, IPv6, UDP with its
//     checksum) and hands it to an edge OutsideLink, the edge role's
//     neighbor layer, run in on-link mode with the VTEP as its only
//     address: a destination inside the uplink prefix goes to its own MAC,
//     anything else to the gateway's. A frame whose neighbor is not known
//     yet is dropped and a solicitation goes out; the tunnel's own
//     retransmission covers the first packets.
//   - receive() gives each frame to the link first, which answers
//     solicitations for the VTEP and learns the neighbors it asked for,
//     then returns IPv6 UDP datagrams to the VTEP's port with a correct
//     checksum. Everything else (fragments, other addresses, other
//     protocols) is dropped and counted: the VTEP needs nothing more.
//
// The gateway must be an address inside the uplink prefix (its global or
// ULA address on the link, not its link-local one): the link learns only
// on-link neighbors. Source ports follow UdpEndpoint: `source_port_base +
// flow_port % source_ports`, or the Geneve port with no pool.
//
// Every received frame is untrusted and bounds-checked. Not thread-safe.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "oar/net/edge/frame_port.hpp"
#include "oar/net/edge/outside_link.hpp"
#include "oar/net/udp_endpoint.hpp"

namespace ak::oar::net {

// A port carrying whole Ethernet frames: the edge role's outside ports
// (AF_PACKET, AF_XDP) and, on `kvm`, the board's own NIC drivers.
using UplinkPort = edge::FramePort;

struct UplinkEndpointConfig {
    Ipv6Address vtep{};
    std::uint8_t prefix{64};               // the uplink LAN's prefix length
    std::optional<Ipv6Address> gateway{};  // the next hop off the LAN, inside the prefix
    std::uint16_t port{geneve::udp_port};
    std::uint16_t source_port_base{flow_port_base};
    std::uint16_t source_ports{0};
    std::size_t mtu{1500};  // the largest IPv6 packet sent
    // Neighbor timers, as the edge role's (OutsideLinkConfig).
    std::chrono::milliseconds reachable{std::chrono::seconds{30}};
    std::chrono::milliseconds stale{std::chrono::seconds{120}};
    std::chrono::milliseconds retry{std::chrono::seconds{1}};
};

struct UplinkEndpointCounters {
    std::uint64_t tx{0};
    std::uint64_t tx_too_big{0};
    std::uint64_t tx_unresolved{0};  // dropped while the neighbor resolves, or no route
    std::uint64_t rx{0};
    std::uint64_t rx_neighbor{0};  // ARP and ND, consumed by the link
    std::uint64_t rx_other{0};     // not IPv6 UDP to the VTEP's port
    std::uint64_t rx_checksum{0};  // UDP checksum missing or wrong
    std::uint64_t rx_vlan{0};      // tagged for the VLAN tap, handed to it
    std::uint64_t tx_frames{0};    // raw frames sent for the tap's owner
};

class UplinkEndpoint final : public DatagramEndpoint {
public:
    [[nodiscard]] static auto create(std::unique_ptr<UplinkPort> port,
                                     const UplinkEndpointConfig& config)
        -> std::expected<std::unique_ptr<UplinkEndpoint>, std::string>;

    UplinkEndpoint(const UplinkEndpoint&) = delete;
    auto operator=(const UplinkEndpoint&) -> UplinkEndpoint& = delete;
    UplinkEndpoint(UplinkEndpoint&&) = delete;
    auto operator=(UplinkEndpoint&&) -> UplinkEndpoint& = delete;
    ~UplinkEndpoint() override;

    auto send_to(const Ipv6Address& dst, std::uint16_t dst_port, std::uint16_t flow_port,
                 std::span<const std::byte> payload) -> bool override;
    auto receive(std::span<std::byte> buffer) -> std::optional<Datagram> override;
    [[nodiscard]] auto poll_fd() const noexcept -> int override { return _port->poll_fd(); }
    auto flush() -> void override { _port->flush(); }

    // Refreshes neighbors before they go stale; receive() and send_to()
    // call it too, at most every 100 ms.
    auto tick(edge::LinkClock::time_point now) -> void;

    [[nodiscard]] auto counters() const noexcept -> const UplinkEndpointCounters& {
        return _counters;
    }
    [[nodiscard]] auto link() const noexcept -> const edge::OutsideLink& { return *_link; }

    // A VLAN bridged to a function of the role's own (task 9b's control
    // port; a storage VM's port, storage-vm-nvme task 5): frames tagged
    // with `vid` go to `tap`, tag and all, instead of being dropped. One
    // tap per VLAN; setting one for a VLAN that has one replaces it.
    auto set_vlan_tap(std::uint16_t vid, std::function<void(std::span<std::byte>)> tap) -> void;
    auto clear_vlan_tap(std::uint16_t vid) -> void;
    // Sends one whole Ethernet frame as given, at once.
    [[nodiscard]] auto send_frame(std::span<const std::byte> frame) -> bool;
    [[nodiscard]] auto port() noexcept -> UplinkPort& { return *_port; }

private:
    UplinkEndpoint(std::unique_ptr<UplinkPort> port, const UplinkEndpointConfig& config);
    auto maybe_tick() -> void;

    UplinkEndpointConfig _config;
    std::unique_ptr<UplinkPort> _port;
    std::unique_ptr<edge::OutsideLink> _link;
    edge::LinkClock::time_point _last_tick{};
    UplinkEndpointCounters _counters{};
    std::vector<std::pair<std::uint16_t, std::function<void(std::span<std::byte>)>>> _taps;
};

}  // namespace ak::oar::net
