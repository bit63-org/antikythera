// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the master's committed-state decoders (hold/master/
// master_state.hpp): an accepted state or record must re-encode to the
// identical bytes, and a decoded state must either restore into an empty
// master and export back unchanged, or be refused as inconsistent.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "hold/master/master.hpp"
#include "hold/master/master_state.hpp"

namespace m = ak::hold::master;

namespace {

class Discard final : public m::Transport {
public:
    auto send_config(const ak::proto::ReplicaConfig& /*config*/) -> void override {}
    auto send_op(const ak::proto::VolumeOp& /*op*/) -> void override {}
    auto grant_lease(std::uint64_t /*server*/, std::uint64_t /*volume*/, std::uint64_t /*epoch*/)
        -> void override {}
    auto sweep_lineage(std::uint64_t /*lineage*/, std::span<const ak::proto::ManifestName> /*live*/)
        -> void override {}
    auto destroy_lineage_key(std::uint64_t /*lineage*/) -> void override {}
    auto send_volume_key(const m::KeyGrant& /*grant*/) -> void override {}
};

template<typename T, typename Encode>
auto same_bytes(const T& value, Encode encode, std::span<const std::byte> bytes) -> bool {
    const auto again = encode(value);
    return std::ranges::equal(again, bytes);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    if (auto s = m::decode_master_state(bytes)) {
        const auto again = m::encode_master_state(*s);
        if (!again || !std::ranges::equal(*again, bytes)) {
            std::abort();
        }
        Discard t;
        m::Master master{t};
        // The encoding carries no leader-only field, so what restores
        // exports back unchanged.
        if (master.restore(*s, s->taken) && !(master.export_state(s->taken) == *s)) {
            std::abort();
        }
    }
    if (auto r = m::decode_server_record(bytes);
        r && !same_bytes(*r, m::encode_server_record, bytes)) {
        std::abort();
    }
    if (auto r = m::decode_volume_record(bytes);
        r && !same_bytes(*r, m::encode_volume_record, bytes)) {
        std::abort();
    }
    if (auto r = m::decode_snapshot_record(bytes);
        r && !same_bytes(*r, m::encode_snapshot_record, bytes)) {
        std::abort();
    }
    if (auto r = m::decode_lineage_record(bytes);
        r && !same_bytes(*r, m::encode_lineage_record, bytes)) {
        std::abort();
    }
    if (auto r = m::decode_op_record(bytes)) {
        const auto again = m::encode_op_record(*r);
        if (!again || !std::ranges::equal(*again, bytes)) {
            std::abort();
        }
    }
    return 0;
}
