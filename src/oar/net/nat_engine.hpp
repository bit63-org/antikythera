// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// NatEngine: NAT gateways at the source VTEP
// (.kiro/specs/vpc-internet-gateways/ Requirement 5, design "NatEngine"
// and "Port block lifecycle", task 8).
//
// A NAT gateway's ports are split into blocks of 1,024; the controller
// gives this server some of them in each VpcConfig. A packet a NIC sends
// through a `nat` route has its source address and port translated to one
// of the gateway's private addresses and a port of a block this server
// owns; the edge then translates that private address to the gateway's
// Elastic IP like any other association. A reply comes back from an edge
// with the gateway's ID as destination and is translated back here.
//
//   - Flows live in the security engine's FlowTable with two keys: the
//     forward key (kind nat: the NIC's index, private address and port,
//     remote address and port) and the reverse key (kind nat_reverse: the
//     gateway's local index, NAT address and port, remote address and
//     port). They share the role's flow budget, the NIC's flow limit and
//     the timer wheel; established TCP times out after 350 s, UDP and ICMP
//     after 60 s (Requirement 5.7). A NIC that detaches, moves or changes
//     groups loses its NAT flows with its others (Requirement 5.8).
//   - Mappings are endpoint-dependent (Requirement 5.5): a NAT address and
//     port is reused for different (protocol, remote address, remote
//     port), never for two flows to the same one, since the reverse key
//     must be free. Port choice: up to 32 random probes over the owned
//     blocks, then a scan of every owned port from a random start; none
//     free is drop_nat_ports and a pressure mark for the next usage read.
//   - TCP, UDP and ICMP echo (its identifier is the port) are translated.
//     ICMP errors are translated through the packet they quote, so path
//     MTU discovery works both ways: inbound, an error quoting a packet
//     the NAT sent; outbound, an error a guest sends about a reply. Every
//     other protocol, and IPv6, is drop_nat_protocol.
//   - Fragments (Requirement 5.5): a first fragment translated in either
//     direction records the translation of its datagram, and later
//     fragments take it (address only: they have no ports). The security
//     engine's fragment cache records only that a datagram was allowed,
//     not where it was translated to, so the engine keeps its own, with
//     the same limits (65,536 entries, 30 s each, oldest out first).
//   - set_gateways() replaces a VNI's NAT gateways. A gateway that goes
//     loses its flows; an owned (address, block) that goes loses the
//     flows using it (design "Blocks taken away"). Both scan the table,
//     which the controller makes rare (ten minutes with no NIC routing to
//     the gateway here).
//   - usage() is the nat_usage meter per gateway (Requirement 10.2):
//     blocks held, flows in use, the busiest destination's ports in use
//     across the held blocks, and the cumulative drops. The FlowTable's
//     free hook keeps the per-destination counts exact however a flow
//     goes.
//
// Not thread-safe: the VSwitch's data-plane thread owns it, as it owns the
// security engine. The engine must outlive it.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include "oar/net/flow_table.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/security_engine.hpp"

namespace ak::oar::net::nat {

using packet::Ipv4Address;
using security::Seconds;

inline constexpr std::uint16_t block_ports = 1024;
inline constexpr std::uint16_t first_port = 1024;
inline constexpr std::uint8_t max_block = 62;
inline constexpr std::size_t max_addresses = 8;
inline constexpr std::size_t max_blocks = 16;
inline constexpr std::size_t port_probes = 32;
inline constexpr std::size_t max_fragments = 65'536;
inline constexpr Seconds fragment_timeout = 30;

// The first port of block `block`.
[[nodiscard]] constexpr auto block_first_port(std::uint8_t block) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>(first_port + (block_ports * block));
}

// A port block this server owns: the gateway address it belongs to (an
// index into NatGateway::addresses) and its number.
struct NatBlock {
    std::uint8_t address_index{0};
    std::uint8_t block{0};  // 0..max_block

    friend auto operator==(const NatBlock&, const NatBlock&) -> bool = default;
    friend auto operator<=>(const NatBlock&, const NatBlock&) = default;
};

// A NAT gateway as this server sees it (VpcConfig version 3).
struct NatGateway {
    std::uint64_t id{0};
    std::vector<Ipv4Address> addresses{};  // private, primary first
    std::vector<NatBlock> blocks{};        // the blocks this server owns

    friend auto operator==(const NatGateway&, const NatGateway&) -> bool = default;
};

enum class NatDrop : std::uint8_t {
    no_gateway,   // not a NAT gateway of the VNI held here
    protocol,     // drop_nat_protocol: not TCP, UDP or ICMP echo, or IPv6
    ports,        // drop_nat_ports: no free port for the destination
    no_flow,      // no NAT flow (rx_drop_nat_no_flow, or an unmatched error or fragment)
    flow_limit,   // the NIC's flow limit left nothing to evict
    flow_budget,  // the role's flow budget left nothing to evict
};

[[nodiscard]] auto to_string(NatDrop d) noexcept -> const char*;

// One gateway's nat_usage meter (Requirement 10.2).
struct NatMeter {
    std::uint16_t blocks_held{0};
    std::uint32_t flows_in_use{0};
    std::uint32_t busiest_ports{0};  // most ports in use for one destination
    std::uint64_t drop_nat_ports{0};
    std::uint64_t drop_nat_protocol{0};
    bool pressure{false};  // a port allocation failed since the last usage()

    friend auto operator==(const NatMeter&, const NatMeter&) -> bool = default;
};

struct NatUsage {
    std::uint32_t vni{0};
    std::uint64_t gateway_id{0};
    NatMeter meter{};

    friend auto operator==(const NatUsage&, const NatUsage&) -> bool = default;
};

class NatEngine {
public:
    // Shares `engine`'s flow table and NIC indexes; `seed` drives port
    // choice (the role passes a random one).
    NatEngine(security::SecurityEngine& engine, std::uint64_t seed);
    ~NatEngine();
    NatEngine(const NatEngine&) = delete;
    auto operator=(const NatEngine&) -> NatEngine& = delete;
    NatEngine(NatEngine&&) = delete;
    auto operator=(NatEngine&&) -> NatEngine& = delete;

    // Replaces `vni`'s NAT gateways (see above). The caller has validated
    // them (VpcConfig rules): addresses 1..8, blocks naming listed
    // addresses and blocks 0..62.
    auto set_gateways(std::uint32_t vni, std::span<const NatGateway> gateways) -> void;
    auto clear(std::uint32_t vni) -> void { set_gateways(vni, {}); }
    [[nodiscard]] auto gateway(std::uint64_t id) const -> const NatGateway*;

    // Translates `frame` (which `p` was parsed from), sent by attached NIC
    // `nic` of `vni` through a `nat` route to `gateway`: its source
    // becomes a NAT address and port.
    auto outbound(std::uint64_t nic, std::uint32_t vni, std::uint64_t gateway,
                  std::span<std::byte> frame, const packet::ParsedPacket& p, Seconds now)
        -> std::expected<void, NatDrop>;
    // Translates `frame`, which arrived from an edge for `gateway` of
    // `vni`, back to the NIC that owns its flow, and returns that NIC.
    auto inbound(std::uint32_t vni, std::uint64_t gateway, std::span<std::byte> frame,
                 const packet::ParsedPacket& p, Seconds now)
        -> std::expected<std::uint64_t, NatDrop>;

    // Every gateway's meter, ascending by (vni, gateway); clears the
    // pressure marks.
    auto usage() -> std::vector<NatUsage>;
    [[nodiscard]] auto meter(std::uint64_t gateway) const -> std::optional<NatMeter>;

private:
    struct Owned {
        Ipv4Address address{};
        std::uint16_t first{0};
    };
    struct Destination {
        std::uint8_t protocol{0};
        Ipv4Address remote{};
        std::uint16_t port{0};

        friend auto operator<=>(const Destination&, const Destination&) = default;
    };
    struct GatewayState {
        std::uint32_t vni{0};
        std::uint16_t index{0};
        NatGateway spec;
        std::vector<Owned> owned;
        std::uint32_t flows{0};
        std::uint64_t drop_ports{0};
        std::uint64_t drop_protocol{0};
        bool pressure{false};
        std::map<Destination, std::uint32_t> destinations;
    };
    struct FragmentKey {
        std::uint16_t owner{0};  // NIC index outbound, gateway index inbound
        bool inbound{false};
        std::uint8_t protocol{0};
        Ipv4Address src{};
        Ipv4Address dst{};
        std::uint32_t id{0};

        friend auto operator==(const FragmentKey&, const FragmentKey&) -> bool = default;
    };
    struct FragmentHash {
        auto operator()(const FragmentKey& k) const noexcept -> std::size_t;
    };
    struct FragmentValue {
        Ipv4Address to{};
        std::uint64_t nic{0};  // inbound: the NIC the datagram goes to
        Seconds expires{0};
    };

    [[nodiscard]] auto find(std::uint64_t id, std::uint32_t vni) -> GatewayState*;
    auto drop_gateway(std::uint64_t id) -> void;
    auto choose_port(const GatewayState& g, const security::FlowKey& reverse, Seconds now)
        -> std::optional<std::pair<Ipv4Address, std::uint16_t>>;
    auto freed(const security::FlowKey& key, const security::FlowKey& alias) -> void;
    auto note_fragment(const FragmentKey& key, const FragmentValue& value) -> void;
    [[nodiscard]] auto fragment(const FragmentKey& key, Seconds now)
        -> std::optional<FragmentValue>;
    auto next_random() -> std::uint64_t;

    security::SecurityEngine* _engine;
    std::uint64_t _rng;
    std::map<std::uint64_t, GatewayState> _gateways;
    std::unordered_map<std::uint16_t, std::uint64_t> _by_index;
    std::vector<std::uint16_t> _free_indexes;
    std::uint32_t _next_index{0};
    std::unordered_map<FragmentKey, FragmentValue, FragmentHash> _fragments;
    std::deque<std::pair<FragmentKey, Seconds>> _fragment_order;  // insertion order
};

}  // namespace ak::oar::net::nat
