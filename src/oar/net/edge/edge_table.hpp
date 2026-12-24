// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EdgeTable: an edge role's copy of the regional edge table
// (.kiro/specs/vpc-internet-gateways/ Requirement 7.2, design "The edge
// role", task 4).
//
// The controller sends the table as signed EdgeMapping frames: snapshots
// in parts, consistent at one regional sequence number, and deltas each
// covering the next contiguous range of sequence numbers. This class
// turns those frames into indexed state the forwarding path reads.
//
// Two threads touch it:
//
// - The control thread calls submit() with each decoded, signature-checked
//   frame. Snapshot parts are collected off to the side; once every part
//   of one snapshot has arrived the whole EdgeState is built there, so
//   the expensive work never runs on the data-plane thread. Deltas are
//   ordered here: one that follows the last accepted sequence is queued,
//   one that ends at or below it is a replay and ignored, and one that
//   starts past the next sequence is held (at most max_held_deltas, then
//   dropped) and the gap is flagged so the controller sends a snapshot.
//
// - The data-plane thread calls poll() between packet batches. It swaps
//   in a finished snapshot by pointer and applies queued deltas, whole,
//   up to max_apply_per_poll entries per call (always at least one delta),
//   so a large delta cannot stall forwarding. The lookups read the state
//   poll() last left and are for the data-plane thread only.
//
// The two meet only at a small mutex-guarded inbox that poll() empties
// with a pointer swap and a move, so neither side waits on the other's
// work. applied_sequence(), snapshot_id(), entries(), gap() and
// overflow() are atomics any thread may read for the edge_applied report.
//
// Capacity: the state holds at most `capacity` entries (Requirement 11.1:
// at least 1,048,576). A snapshot over it is abandoned and a delta's puts
// of new keys past it are refused; either sets overflow() for the report,
// and the controller refuses allocations past the measured figure.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include "oar/net/route_trie.hpp"
#include "oar/net/siphash.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/vpc_config.hpp"

namespace ak::oar::net {

inline constexpr std::size_t default_edge_capacity = 1'048'576;  // Requirement 11.1
inline constexpr std::size_t max_held_deltas = 64;               // design "EdgeMapping frame"
inline constexpr std::size_t max_apply_per_poll = 4096;          // design "The edge role"

// A public address with its family; IPv4 in the first four bytes and the
// rest zero, so an IPv4 key never equals an IPv6 one.
struct EdgeAddress {
    std::uint8_t family{proto::edge_family_ipv4};
    proto::Ipv6Address address{};

    friend auto operator==(const EdgeAddress&, const EdgeAddress&) -> bool = default;
    friend auto operator<=>(const EdgeAddress&, const EdgeAddress&) = default;
};

// An unkeyed hash of an EdgeAddress (FNV-1a), for maps whose keys come
// from the signed table rather than from packets: per-address meters.
struct EdgeAddressHash {
    auto operator()(const EdgeAddress& a) const noexcept -> std::size_t {
        std::uint64_t h = 0xcbf29ce484222325ULL;
        const auto mix = [&h](std::byte b) {
            h ^= std::to_integer<std::uint64_t>(b);
            h *= 0x100000001b3ULL;
        };
        mix(std::byte{a.family});
        for (const auto b : a.address) {
            mix(b);
        }
        return static_cast<std::size_t>(h);
    }
};

// The indexed table at one sequence number. Built and changed through
// apply(); immutable to readers between polls.
class EdgeState {
public:
    struct Counters {
        std::uint64_t puts{0};
        std::uint64_t removes{0};
        std::uint64_t removes_absent{0};    // a remove whose key was not present
        std::uint64_t private_replaced{0};  // a put took a (vni, private) from another address
        std::uint64_t full_refused{0};      // a put of a new key with the table full
    };

    explicit EdgeState(std::size_t capacity = default_edge_capacity, const SipKey& key = {});

    // Applies one entry (a put or a remove). False only for a put refused
    // because the table is full.
    auto apply(const proto::EdgeEntry& e) -> bool;

    // An address entry by public address: a NIC's (owner_vtep set) or a
    // NAT gateway's (owner_vtep zero, id the NAT gateway).
    [[nodiscard]] auto address(const EdgeAddress& public_address) const -> const proto::EdgeEntry*;
    // The IPv4 address entry whose private address in `vni` is `private_address`.
    [[nodiscard]] auto by_private(std::uint32_t vni,
                                  const proto::Ipv4Address& private_address) const
        -> const proto::EdgeEntry*;
    // The NAT block of the IPv4 `public_address` holding `port`, if any.
    [[nodiscard]] auto block(const proto::Ipv4Address& public_address, std::uint16_t port) const
        -> const proto::EdgeEntry*;
    // The ID of the VPC's gateway of `kind` (internet_gateway or
    // egress_only_gateway), if it has one.
    [[nodiscard]] auto gateway(std::uint32_t vni, proto::EdgeEntryKind kind) const
        -> std::optional<std::uint64_t>;
    // The edge group serving `public_address` (a forward entry, task 15),
    // if the table forwards it.
    [[nodiscard]] auto forward(const EdgeAddress& public_address) const
        -> std::optional<std::uint32_t>;
    // The edge group serving the owner of the NAT block of the IPv4
    // `public_address` holding `port` (a forward_block entry, task 20), if
    // the table forwards that block.
    [[nodiscard]] auto forward_block(const proto::Ipv4Address& public_address,
                                     std::uint16_t port) const -> std::optional<std::uint32_t>;
    // Whether `address` (4 or 16 bytes per family) is inside a public pool.
    [[nodiscard]] auto in_pool(const EdgeAddress& address) const -> bool;

    // Every entry, as puts, in key order (for tests, fuzzing and a future
    // snapshot replay); not for the data path.
    [[nodiscard]] auto entries() const -> std::vector<proto::EdgeEntry>;

    [[nodiscard]] auto size() const noexcept -> std::size_t;
    [[nodiscard]] auto capacity() const noexcept -> std::size_t { return _capacity; }
    [[nodiscard]] auto address_count() const noexcept -> std::size_t { return _addresses.size(); }
    [[nodiscard]] auto block_count() const noexcept -> std::size_t { return _blocks.size(); }
    [[nodiscard]] auto gateway_count() const noexcept -> std::size_t { return _gateways.size(); }
    [[nodiscard]] auto pool_count() const noexcept -> std::size_t { return _pools.size(); }
    [[nodiscard]] auto forward_count() const noexcept -> std::size_t { return _forwards.size(); }
    [[nodiscard]] auto forward_block_count() const noexcept -> std::size_t {
        return _forward_blocks.size();
    }
    [[nodiscard]] auto counters() const noexcept -> const Counters& { return _counters; }

private:
    struct PrivateKey {
        std::uint32_t vni{0};
        proto::Ipv4Address address{};
        friend auto operator==(const PrivateKey&, const PrivateKey&) -> bool = default;
    };
    struct BlockKey {
        proto::Ipv4Address address{};
        std::uint16_t port{0};  // the block's first port
        friend auto operator==(const BlockKey&, const BlockKey&) -> bool = default;
    };
    struct GatewayKey {
        std::uint32_t vni{0};
        proto::EdgeEntryKind kind{proto::EdgeEntryKind::internet_gateway};
        friend auto operator==(const GatewayKey&, const GatewayKey&) -> bool = default;
    };
    struct PoolKey {
        EdgeAddress prefix{};
        std::uint8_t length{0};
        friend auto operator<=>(const PoolKey&, const PoolKey&) = default;
    };

    // One keyed hash for every index; keys are packed into bytes first.
    struct Hash {
        SipKey key;
        auto operator()(const EdgeAddress& k) const noexcept -> std::size_t;
        auto operator()(const PrivateKey& k) const noexcept -> std::size_t;
        auto operator()(const BlockKey& k) const noexcept -> std::size_t;
        auto operator()(const GatewayKey& k) const noexcept -> std::size_t;
    };

    auto put_address(const proto::EdgeEntry& e) -> bool;
    auto remove_address(const EdgeAddress& key) -> bool;
    auto rebuild_pools() -> void;
    [[nodiscard]] auto full_for_new_key() const noexcept -> bool { return size() >= _capacity; }

    std::size_t _capacity;
    std::unordered_map<EdgeAddress, proto::EdgeEntry, Hash> _addresses;
    std::unordered_map<PrivateKey, EdgeAddress, Hash> _privates;  // IPv4 addresses only
    std::unordered_map<BlockKey, proto::EdgeEntry, Hash> _blocks;
    std::unordered_map<GatewayKey, std::uint64_t, Hash> _gateways;
    std::unordered_map<EdgeAddress, proto::EdgeEntry, Hash> _forwards;
    std::unordered_map<BlockKey, proto::EdgeEntry, Hash> _forward_blocks;
    std::map<PoolKey, proto::EdgeEntry> _pools;  // few; rebuilt into the tries on change
    RouteTrie _pools4{RouteTrie::ipv4_bits};
    RouteTrie _pools6{RouteTrie::ipv6_bits};
    Counters _counters{};
};

// What submit() did with a frame.
enum class EdgeSubmit : std::uint8_t {
    part_stored,     // a snapshot part kept; the snapshot is not complete yet
    snapshot_ready,  // the last part arrived; the snapshot waits for poll()
    snapshot_stale,  // complete, but older than the sequence already accepted
    delta_queued,    // follows the accepted sequence (and may release held deltas)
    delta_replay,    // ends at or below the accepted sequence; ignored
    delta_held,      // starts past the next sequence; held, gap flagged
    delta_dropped,   // past the next sequence with the hold full; gap flagged
};

enum class EdgeSubmitError : std::uint8_t {
    part_mismatch,  // a part disagrees with its snapshot's part_count or to_sequence
    over_capacity,  // the snapshot holds more entries than the table may; abandoned
};

[[nodiscard]] auto to_string(EdgeSubmit s) noexcept -> const char*;
[[nodiscard]] auto to_string(EdgeSubmitError e) noexcept -> const char*;

class EdgeTable {
public:
    struct Counters {
        std::uint64_t snapshots_installed{0};
        std::uint64_t deltas_applied{0};
        std::uint64_t entries_applied{0};
        std::uint64_t full_refused{0};
    };

    explicit EdgeTable(std::size_t capacity = default_edge_capacity, const SipKey& key = {});

    // Control thread: takes one decoded, signature-checked frame for this
    // server.
    auto submit(const proto::EdgeMapping& frame) -> std::expected<EdgeSubmit, EdgeSubmitError>;

    // Data-plane thread: installs a finished snapshot and applies queued
    // deltas within the per-poll budget. Returns the entries applied
    // (a snapshot counts as its size).
    auto poll() -> std::size_t;

    // Data-plane thread: the state as poll() last left it.
    [[nodiscard]] auto state() const noexcept -> const EdgeState& { return *_live; }
    [[nodiscard]] auto counters() const noexcept -> const Counters& { return _counters; }

    // Any thread. The sequence the live state is consistent at (0 before
    // anything was applied).
    [[nodiscard]] auto applied_sequence() const noexcept -> std::uint64_t {
        return _applied.load(std::memory_order_acquire);
    }
    // A delta was held or dropped for a gap since the last installed
    // snapshot: the controller should send a new one.
    [[nodiscard]] auto gap() const noexcept -> bool { return _gap.load(std::memory_order_acquire); }
    // A snapshot or a put did not fit the capacity since the last
    // installed snapshot.
    [[nodiscard]] auto overflow() const noexcept -> bool {
        return _overflow.load(std::memory_order_acquire);
    }
    // The snapshot the live state started from (0 before the first), and
    // the entries it holds as poll() last left it (edge_status).
    [[nodiscard]] auto snapshot_id() const noexcept -> std::uint64_t {
        return _snapshot_id.load(std::memory_order_acquire);
    }
    [[nodiscard]] auto entries() const noexcept -> std::size_t {
        return _entries.load(std::memory_order_acquire);
    }
    [[nodiscard]] auto capacity() const noexcept -> std::size_t { return _capacity; }

    // Control thread, for tests: deltas held for a gap, and the sequence
    // the next queued delta must start after.
    [[nodiscard]] auto held_count() const noexcept -> std::size_t { return _held.size(); }
    [[nodiscard]] auto accepted_sequence() const noexcept -> std::uint64_t { return _accepted; }

private:
    struct Assembly {
        std::uint64_t snapshot_id{0};
        std::uint16_t part_count{0};
        std::uint64_t to_sequence{0};
        std::size_t entries{0};
        std::vector<std::optional<std::vector<proto::EdgeEntry>>> parts;
        std::size_t received{0};
    };
    struct Delta {
        std::uint64_t from{0};
        std::uint64_t to{0};
        std::vector<proto::EdgeEntry> entries;
    };
    struct Inbox {
        std::unique_ptr<EdgeState> snapshot;  // replaces the live state, then the deltas
        std::uint64_t snapshot_sequence{0};
        std::uint64_t snapshot_id{0};
        std::deque<Delta> deltas;
    };

    auto submit_part(const proto::EdgeMapping& frame) -> std::expected<EdgeSubmit, EdgeSubmitError>;
    auto submit_delta(const proto::EdgeMapping& frame) -> EdgeSubmit;
    auto release_held() -> void;  // control thread, inbox locked by caller

    std::size_t _capacity;
    SipKey _key;

    // Control thread.
    std::optional<Assembly> _assembly;
    std::uint64_t _accepted{0};
    std::map<std::uint64_t, Delta> _held;  // by from_sequence

    // Shared, under _mutex.
    std::mutex _mutex;
    Inbox _inbox;

    // Data-plane thread.
    std::unique_ptr<EdgeState> _live;
    std::deque<Delta> _pending;
    Counters _counters{};

    std::atomic<std::uint64_t> _applied{0};
    std::atomic<std::uint64_t> _snapshot_id{0};
    std::atomic<std::size_t> _entries{0};
    std::atomic<bool> _gap{false};
    std::atomic<bool> _overflow{false};
};

}  // namespace ak::oar::net
