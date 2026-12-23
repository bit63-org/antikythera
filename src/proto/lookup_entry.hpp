// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// LookupEntry (the design's MapEntry, renamed beside MapUpdate's own
// MapEntry): one looked-up mapping for a `lookup` VNI (.kiro/specs/
// fleet-scale-networking/ Requirement 7, design "Lookups for very large
// VPCs", task 13). A role that holds only part of a very large VPC asks
// the frame store for any other destination on first use:
//
//   GET /v1/lookup/<vni>/<incarnation>/<ipv4|ipv6|mac|nic>/<address>
//
// and the answer is this signed record: the NIC that owns the address,
// with its addresses and security-group membership, current at a stream
// sequence. An answer with no records is negative: nothing owns it.
// The controller signs it with the stream's key, so neither the store
// nor the path needs to be trusted.
//
// Layout (little-endian):
//   0x00  magic          u32  'AKME'
//   0x04  version        u16  record format version (1)
//   0x06  key_id         u16  controller key that signed it; non-zero
//   0x08  vni            u32  the VPC's 24-bit Geneve VNI; non-zero
//   0x0C  incarnation    u32  the VNI's reuse count; non-zero
//   0x10  sequence       u64  the stream sequence it is current at; non-zero
//   0x18  not_after      u64  Unix milliseconds after which it is stale;
//                             non-zero (the role also caps its cache time)
//   0x20  query_kind     u8   1 ipv4, 2 ipv6, 3 mac, 4 nic
//   0x21  reserved       [7]  zero
//   0x28  query          [16] the address asked for: an IPv4 address in
//                             the first 4 bytes, a MAC in the first 6, a
//                             NIC ID as u64 in the first 8; the rest zero
//   0x38  record_count   u16  the records that follow (0: negative)
//   0x3A  reserved       u16  zero
//   0x3C  records_len    u32  their bytes, headers included
//   0x40  records        VpcStream records, puts only: type u8 | op u8 (1)
//                             | len u16 | body [len]
//   then  signature      64 bytes, Ed25519 over every byte before it
//
// Rules (check_lookup_entry):
//   - A positive answer holds exactly one NIC binding (type 1), first;
//     then up to max_lookup_entry_addresses IPv4 (type 2) and IPv6 (type 3)
//     addresses, each strictly ascending and each naming that NIC; then
//     at most one membership (type 12) naming that NIC. Bodies obey the
//     VpcStream rules for their types.
//   - The answer must answer the query: an IPv4 or IPv6 query is one of
//     its addresses, a MAC query the binding's MAC, a NIC query its ID.
//   - A negative answer holds no records; the query still names what is
//     unowned.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/vpc_stream.hpp"

namespace ak::proto {

inline constexpr std::uint32_t lookup_entry_magic = 0x454D'4B41;  // "AKME" as little-endian bytes
inline constexpr std::uint16_t lookup_entry_version = 1;
inline constexpr std::size_t lookup_entry_header_size = 0x40;
inline constexpr std::size_t lookup_entry_query_size = 16;
inline constexpr std::size_t max_lookup_entry_addresses = 32;  // per family
inline constexpr std::size_t max_lookup_entry_records = 1 + (2 * max_lookup_entry_addresses) + 1;
inline constexpr std::size_t min_lookup_entry_size =
    lookup_entry_header_size + ed25519_signature_size;
inline constexpr std::size_t max_lookup_entry_size =
    min_lookup_entry_size + stream_record_header_size + stream_nic_binding_size +
    (max_lookup_entry_addresses * (stream_record_header_size + stream_ipv4_address_size)) +
    (max_lookup_entry_addresses * (stream_record_header_size + stream_ipv6_address_size)) +
    stream_record_header_size + stream_membership_fixed_size + (max_stream_memberships * 8);

// Values are part of the wire protocol (and of the lookup path): never
// renumber.
enum class LookupKind : std::uint8_t {
    ipv4 = 1,
    ipv6 = 2,
    mac = 3,
    nic = 4,
};

[[nodiscard]] constexpr auto to_string(LookupKind k) noexcept -> const char* {
    switch (k) {
        case LookupKind::ipv4:
            return "ipv4";
        case LookupKind::ipv6:
            return "ipv6";
        case LookupKind::mac:
            return "mac";
        case LookupKind::nic:
            return "nic";
    }
    return "unknown";
}

// What a role asks for.
struct LookupQuery {
    LookupKind kind{LookupKind::ipv4};
    std::array<std::byte, lookup_entry_query_size> address{};

    friend auto operator==(const LookupQuery&, const LookupQuery&) -> bool = default;
    friend auto operator<=>(const LookupQuery&, const LookupQuery&) = default;
};

[[nodiscard]] inline auto lookup_ipv4(const Ipv4Address& a) noexcept -> LookupQuery {
    LookupQuery q{.kind = LookupKind::ipv4, .address = {}};
    std::ranges::copy(a, q.address.begin());
    return q;
}
[[nodiscard]] inline auto lookup_ipv6(const Ipv6Address& a) noexcept -> LookupQuery {
    LookupQuery q{.kind = LookupKind::ipv6, .address = {}};
    std::ranges::copy(a, q.address.begin());
    return q;
}
[[nodiscard]] inline auto lookup_mac(std::span<const std::byte, 6> mac) noexcept -> LookupQuery {
    LookupQuery q{.kind = LookupKind::mac, .address = {}};
    std::ranges::copy(mac, q.address.begin());
    return q;
}
[[nodiscard]] inline auto lookup_nic(std::uint64_t nic) noexcept -> LookupQuery {
    LookupQuery q{.kind = LookupKind::nic, .address = {}};
    for (std::size_t i = 0; i < 8; ++i) {
        q.address.at(i) = static_cast<std::byte>(nic >> (8U * i));
    }
    return q;
}

// Where a role asks: "/v1/lookup/<vni>/<incarnation>/<kind>/<address>",
// the VNI and incarnation in decimal, the kind's name, and the address
// in lowercase hex: an IPv4 address's 4 bytes, an IPv6 address's 16, a
// MAC's 6, as they stand on the wire, and a NIC ID as its 16-digit
// value. One spelling per question, so a store can cache by path.
struct LookupPath {
    std::uint32_t vni{0};
    std::uint32_t incarnation{0};
    LookupQuery query;
    friend auto operator==(const LookupPath&, const LookupPath&) -> bool = default;
};

inline constexpr std::string_view lookup_path_prefix = "/v1/lookup/";

namespace detail {

[[nodiscard]] constexpr auto lookup_address_size(LookupKind k) noexcept -> std::size_t {
    switch (k) {
        case LookupKind::ipv4:
            return 4;
        case LookupKind::ipv6:
            return 16;
        case LookupKind::mac:
            return 6;
        case LookupKind::nic:
            return 8;
    }
    return 0;
}

}  // namespace detail

[[nodiscard]] inline auto lookup_path(const LookupPath& p) -> std::string {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out{lookup_path_prefix};
    out += std::to_string(p.vni);
    out += '/';
    out += std::to_string(p.incarnation);
    out += '/';
    out += to_string(p.query.kind);
    out += '/';
    const std::size_t n = detail::lookup_address_size(p.query.kind);
    if (p.query.kind == LookupKind::nic) {
        for (std::size_t i = n; i-- > 0;) {  // the value, most significant first
            const auto b = std::to_integer<unsigned>(p.query.address.at(i));
            out += digits[b >> 4U];
            out += digits[b & 0xFU];
        }
        return out;
    }
    for (std::size_t i = 0; i < n; ++i) {
        const auto b = std::to_integer<unsigned>(p.query.address.at(i));
        out += digits[b >> 4U];
        out += digits[b & 0xFU];
    }
    return out;
}

// The inverse of lookup_path, accepting only its exact spelling.
[[nodiscard]] inline auto parse_lookup_path(std::string_view path) -> std::optional<LookupPath> {
    if (!path.starts_with(lookup_path_prefix)) {
        return std::nullopt;
    }
    path.remove_prefix(lookup_path_prefix.size());
    const auto next = [&path]() -> std::string_view {
        const auto slash = path.find('/');
        const auto part = path.substr(0, slash);
        path.remove_prefix(slash == std::string_view::npos ? path.size() : slash + 1);
        return part;
    };
    const auto decimal = [](std::string_view s) -> std::optional<std::uint32_t> {
        if (s.empty() || s.size() > 10 || (s.size() > 1 && s.front() == '0')) {
            return std::nullopt;
        }
        std::uint64_t v = 0;
        for (const char c : s) {
            if (c < '0' || c > '9') {
                return std::nullopt;
            }
            v = (v * 10) + static_cast<std::uint64_t>(c - '0');
        }
        if (v > UINT32_MAX) {
            return std::nullopt;
        }
        return static_cast<std::uint32_t>(v);
    };
    const auto vni = decimal(next());
    const auto incarnation = decimal(next());
    const auto kind_name = next();
    const auto address = path;
    if (!vni || !incarnation || address.find('/') != std::string_view::npos) {
        return std::nullopt;
    }
    LookupPath out{.vni = *vni, .incarnation = *incarnation, .query = {}};
    bool found = false;
    for (const auto k : {LookupKind::ipv4, LookupKind::ipv6, LookupKind::mac, LookupKind::nic}) {
        if (kind_name == to_string(k)) {
            out.query.kind = k;
            found = true;
        }
    }
    const std::size_t n = detail::lookup_address_size(out.query.kind);
    if (!found || address.size() != 2 * n) {
        return std::nullopt;
    }
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        return -1;
    };
    for (std::size_t i = 0; i < n; ++i) {
        const int hi = nibble(address[2 * i]);
        const int lo = nibble(address[(2 * i) + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        const std::size_t at = out.query.kind == LookupKind::nic ? n - 1 - i : i;
        out.query.address.at(at) = static_cast<std::byte>((hi << 4) | lo);
    }
    return out;
}

struct LookupEntry {
    KeyId key_id{no_key_id};
    std::uint32_t vni{0};
    std::uint32_t incarnation{0};
    std::uint64_t sequence{0};
    std::uint64_t not_after{0};
    LookupQuery query;
    std::vector<StreamRecord> records;  // empty: negative
    Ed25519Signature signature{};

    [[nodiscard]] auto negative() const noexcept -> bool { return records.empty(); }
    friend auto operator==(const LookupEntry&, const LookupEntry&) -> bool = default;
};

// The bytes a LookupEntry signature covers: all but the trailing 64.
[[nodiscard]] inline auto lookup_entry_signed_bytes(std::span<const std::byte> entry) noexcept
    -> std::span<const std::byte> {
    return entry.first(
        entry.size() >= ed25519_signature_size ? entry.size() - ed25519_signature_size : 0);
}

inline auto set_lookup_entry_signature(
    std::span<std::byte> entry,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (entry.size() >= min_lookup_entry_size) {
        std::ranges::copy(signature, entry.end() - ed25519_signature_size);
    }
}

namespace detail {

// The query's address bytes past its kind's length are zero, and the
// address itself is one a stream body could hold.
[[nodiscard]] inline auto check_lookup_query(const LookupQuery& q) noexcept
    -> std::expected<void, DecodeError> {
    std::size_t used = 0;
    switch (q.kind) {
        case LookupKind::ipv4:
            used = ipv4_address_size;
            break;
        case LookupKind::ipv6:
            used = ipv6_address_size;
            break;
        case LookupKind::mac:
            used = 6;
            if (!stream_mac(q.address, 0)) {
                return std::unexpected(DecodeError::bad_mac);
            }
            break;
        case LookupKind::nic:
            used = 8;
            if (!stream_nic(stream_le64(q.address, 0))) {
                return std::unexpected(DecodeError::bad_id);
            }
            break;
        default:
            return std::unexpected(DecodeError::unknown_value);
    }
    if (!all_zero(std::span{q.address}.subspan(used))) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    return {};
}

[[nodiscard]] inline auto check_lookup_entry(const LookupEntry& e)
    -> std::expected<void, DecodeError> {
    if (e.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (e.vni == 0 || e.vni > max_vni) {
        return std::unexpected(DecodeError::bad_vni);
    }
    if (e.incarnation == 0 || e.sequence == 0 || e.not_after == 0) {
        return std::unexpected(DecodeError::bad_id);
    }
    if (auto ok = check_lookup_query(e.query); !ok) {
        return ok;
    }
    if (e.records.empty()) {
        return {};  // negative
    }
    if (e.records.size() > max_lookup_entry_records) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    for (const auto& r : e.records) {
        if (r.op != StreamOp::put) {
            return std::unexpected(DecodeError::bad_stream_record);
        }
        if (auto ok = check_stream_put(r.type, r.body); !ok) {
            return ok;
        }
    }
    const auto& binding = e.records.front();
    if (binding.type != StreamRecordType::nic_binding) {
        return std::unexpected(DecodeError::bad_stream_record);
    }
    const std::uint64_t nic = stream_le64(binding.body, 0);
    // Then the IPv4 addresses, the IPv6 addresses and the membership, in
    // that order, each naming the NIC.
    StreamRecordType stage = StreamRecordType::nic_binding;
    std::size_t v4 = 0;
    std::size_t v6 = 0;
    bool answered = false;
    std::span<const std::byte> prev;
    for (std::size_t i = 1; i < e.records.size(); ++i) {
        const auto& r = e.records[i];
        const auto type = static_cast<std::uint8_t>(r.type);
        if (type < static_cast<std::uint8_t>(stage) ||
            (r.type != StreamRecordType::ipv4_address && r.type != StreamRecordType::ipv6_address &&
             r.type != StreamRecordType::membership) ||
            (r.type == StreamRecordType::membership && stage == StreamRecordType::membership)) {
            return std::unexpected(DecodeError::bad_stream_record);
        }
        const std::size_t key = stream_key_size(r.type);
        const auto body = std::span<const std::byte>{r.body};
        const std::uint64_t owner =
            r.type == StreamRecordType::membership ? stream_le64(body, 0) : stream_le64(body, key);
        if (owner != nic) {
            return std::unexpected(DecodeError::bad_stream_record);
        }
        if (r.type == stage && r.type != StreamRecordType::membership &&
            !std::ranges::lexicographical_compare(prev.first(key), body.first(key))) {
            return std::unexpected(DecodeError::not_ascending);
        }
        if (r.type == StreamRecordType::ipv4_address) {
            ++v4;
            answered = answered ||
                       (e.query.kind == LookupKind::ipv4 &&
                        std::ranges::equal(body.first(key), std::span{e.query.address}.first(key)));
        } else if (r.type == StreamRecordType::ipv6_address) {
            ++v6;
            answered = answered ||
                       (e.query.kind == LookupKind::ipv6 &&
                        std::ranges::equal(body.first(key), std::span{e.query.address}.first(key)));
        }
        if (v4 > max_lookup_entry_addresses || v6 > max_lookup_entry_addresses) {
            return std::unexpected(DecodeError::too_many_entries);
        }
        stage = r.type;
        prev = body;
    }
    if (e.query.kind == LookupKind::mac) {
        answered = std::ranges::equal(std::span{binding.body}.subspan(32, 6),
                                      std::span{e.query.address}.first(6));
    } else if (e.query.kind == LookupKind::nic) {
        answered = stream_le64(e.query.address, 0) == nic;
    }
    if (!answered) {
        return std::unexpected(DecodeError::bad_stream_record);
    }
    return {};
}

}  // namespace detail

// Strict decode. Does not verify the signature: the role verifies
// lookup_entry_signed_bytes(entry) against `signature` under `key_id`
// before using anything in the result.
[[nodiscard]] inline auto decode_lookup_entry(std::span<const std::byte> bytes)
    -> std::expected<LookupEntry, DecodeError> {
    if (bytes.size() > max_lookup_entry_size) {
        return std::unexpected(DecodeError::record_too_large);
    }
    wire::Reader r{bytes};
    auto magic = r.le32();
    auto version = r.le16();
    auto key_id = r.le16();
    auto vni = r.le32();
    auto incarnation = r.le32();
    auto sequence = r.le64();
    auto not_after = r.le64();
    auto kind = r.u8();
    auto reserved = r.bytes(7);
    auto query = r.bytes(lookup_entry_query_size);
    auto count = r.le16();
    auto reserved2 = r.le16();
    auto records_len = r.le32();
    if (!magic || !version || !key_id || !vni || !incarnation || !sequence || !not_after || !kind ||
        !reserved || !query || !count || !reserved2 || !records_len) {
        return std::unexpected(DecodeError::truncated);
    }
    if (*magic != lookup_entry_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (*version != lookup_entry_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (!detail::all_zero(*reserved) || *reserved2 != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (*count > max_lookup_entry_records || r.remaining() < ed25519_signature_size ||
        *records_len != r.remaining() - ed25519_signature_size) {
        return std::unexpected(*count > max_lookup_entry_records ? DecodeError::too_many_entries
                                                                 : DecodeError::bad_stream_header);
    }
    LookupEntry out{.key_id = *key_id,
                    .vni = *vni,
                    .incarnation = *incarnation,
                    .sequence = *sequence,
                    .not_after = *not_after,
                    .query = {.kind = static_cast<LookupKind>(*kind), .address = {}},
                    .records = {},
                    .signature = {}};
    std::ranges::copy(*query, out.query.address.begin());
    out.records.reserve(*count);
    for (std::uint16_t i = 0; i < *count; ++i) {
        auto type = r.u8();
        auto op = r.u8();
        auto len = r.le16();
        if (!type || !op || !len || r.remaining() < ed25519_signature_size + *len) {
            return std::unexpected(DecodeError::truncated);
        }
        auto body = r.bytes(*len);
        if (!body) {
            return std::unexpected(DecodeError::truncated);
        }
        const auto t = static_cast<StreamRecordType>(*type);
        if (!known(t)) {
            return std::unexpected(DecodeError::unknown_value);
        }
        out.records.push_back(
            {.type = t, .op = static_cast<StreamOp>(*op), .body = {body->begin(), body->end()}});
    }
    auto signature = r.bytes(ed25519_signature_size);
    if (!signature) {
        return std::unexpected(DecodeError::truncated);
    }
    if (r.remaining() != 0) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    std::ranges::copy(*signature, out.signature.begin());
    if (auto ok = detail::check_lookup_entry(out); !ok) {
        return std::unexpected(ok.error());
    }
    return out;
}

// Encodes a LookupEntry (with whatever is in `signature`), enforcing every
// rule decode_lookup_entry checks.
[[nodiscard]] inline auto encode_lookup_entry(const LookupEntry& e)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    for (const auto& rec : e.records) {
        if (!known(rec.type)) {
            return std::unexpected(DecodeError::unknown_value);
        }
    }
    if (auto ok = detail::check_lookup_entry(e); !ok) {
        return std::unexpected(ok.error());
    }
    std::size_t records_len = 0;
    for (const auto& rec : e.records) {
        records_len += stream_record_header_size + rec.body.size();
    }
    std::vector<std::byte> out;
    out.reserve(min_lookup_entry_size + records_len);
    wire::Writer w{out};
    w.le32(lookup_entry_magic);
    w.le16(lookup_entry_version);
    w.le16(e.key_id);
    w.le32(e.vni);
    w.le32(e.incarnation);
    w.le64(e.sequence);
    w.le64(e.not_after);
    w.u8(static_cast<std::uint8_t>(e.query.kind));
    w.bytes(std::array<std::byte, 7>{});
    w.bytes(e.query.address);
    w.le16(static_cast<std::uint16_t>(e.records.size()));
    w.le16(0);
    w.le32(static_cast<std::uint32_t>(records_len));
    for (const auto& rec : e.records) {
        w.u8(static_cast<std::uint8_t>(rec.type));
        w.u8(static_cast<std::uint8_t>(rec.op));
        w.le16(static_cast<std::uint16_t>(rec.body.size()));
        w.bytes(rec.body);
    }
    w.bytes(e.signature);
    return out;
}

}  // namespace ak::proto
