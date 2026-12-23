// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes Geneve decode plus ingress policy, and checks that anything decode
// accepts re-encodes to an equivalent packet.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <span>

#include "oar/net/geneve.hpp"
#include "oar/net/vtep_policy.hpp"

namespace {

namespace net = ak::oar::net;
namespace geneve = ak::oar::net::geneve;

// Synthetic mapping: about a third of NIC IDs are unknown, odd IDs are local,
// and the VNI and MAC are derived from the ID so policy checks can pass.
constexpr std::uint64_t unknown_every = 3;
constexpr std::uint64_t local_bit = 1;
constexpr std::uint64_t byte_mask = 0xFF;
constexpr std::size_t mac_last = 5;

class Table final : public net::MappingView {
public:
    [[nodiscard]] auto lookup(geneve::NicId id) const -> std::optional<net::NicBinding> override {
        if (id.value % unknown_every == 0) {
            return std::nullopt;
        }
        net::NicBinding b{};
        b.vni = static_cast<std::uint32_t>(id.value & geneve::vni_max);
        b.mac[mac_last] = static_cast<std::byte>(id.value & byte_mask);
        return b;
    }
    [[nodiscard]] auto is_local(geneve::NicId id) const -> bool override {
        return (id.value & local_bit) != 0;
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::byte> in{reinterpret_cast<const std::byte*>(data), size};
    auto pkt = geneve::decode(in);
    if (!pkt) {
        return 0;
    }
    const Table table;
    (void)net::check_ingress(*pkt, net::Ipv6Address{}, table);

    if (pkt->transit) {
        // A transit frame (task 15): VNI 0, no NIC pair, re-encodable.
        auto again = geneve::encode({.vni = 0, .nics = {}, .oam = false, .transit = pkt->transit},
                                    pkt->inner);
        auto round = again ? geneve::decode(*again) : std::unexpected(geneve::DecodeError{});
        if (pkt->vni != 0 || pkt->nics || !round || round->transit != pkt->transit ||
            round->inner.size() != pkt->inner.size()) {
            std::abort();
        }
        return 0;
    }
    if (!pkt->oam) {
        auto again =
            geneve::encode({.vni = pkt->vni, .nics = *pkt->nics, .oam = false}, pkt->inner);
        if (!again) {
            std::abort();  // decode accepted something encode refuses
        }
        auto round = geneve::decode(*again);
        if (!round || round->vni != pkt->vni || round->nics != pkt->nics ||
            round->inner.size() != pkt->inner.size()) {
            std::abort();
        }
    }
    return 0;
}
