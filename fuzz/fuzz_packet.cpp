// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the L3/L4 packet parser (oar-net Requirement 11.2, task 15).
//
// The input is one Ethernet frame. When it parses, every view the parser
// returns must lie inside the one before it (frame > IP packet > L4 data >
// payload), an L4 header only appears in an unfragmented packet or a first
// fragment, and addresses of the other family stay zero. An unfragmented
// packet carries no fragment identification or offset.
//
// When the frame is an ICMP or ICMPv6 error, the packet it quotes
// (vpc-security-groups task 1) must lie inside the error's payload, with
// the same view nesting, of the error's family, and with no TCP flags.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "oar/net/packet.hpp"

namespace {

namespace pk = ak::oar::net::packet;

auto inside(std::span<const std::byte> inner, std::span<const std::byte> outer) -> bool {
    if (inner.empty()) {
        return true;
    }
    return inner.data() >= outer.data() &&
           inner.data() + inner.size() <= outer.data() + outer.size();
}

auto check_views(const pk::ParsedPacket& p, std::span<const std::byte> outer) -> void {
    if (!inside(p.ip, outer) || !inside(p.l4_data, p.ip) || !inside(p.payload, p.l4_data)) {
        std::abort();
    }
    if (p.l4.has_value() != !p.l4_data.empty()) {
        std::abort();
    }
    if (p.l4 && !p.first_fragment) {
        std::abort();
    }
    if (!p.fragment && (p.fragment_id != 0 || p.fragment_offset != 0)) {
        std::abort();
    }
    if (p.first_fragment != (p.fragment_offset == 0)) {
        std::abort();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::byte> frame{reinterpret_cast<const std::byte*>(data), size};
    const auto p = pk::parse(frame);
    if (!p) {
        return 0;
    }
    check_views(*p, frame);
    if (p->family == pk::IpFamily::ipv4) {
        if (!pk::is_unspecified(p->src6) || !pk::is_unspecified(p->dst6) ||
            p->ip.size() < pk::ipv4_min_header_size) {
            std::abort();
        }
    } else if (!pk::is_unspecified(p->src4) || !pk::is_unspecified(p->dst4) ||
               p->ip.size() < pk::ipv6_header_size) {
        std::abort();
    }
    const auto q = pk::parse_quoted(*p);
    if (q && !pk::is_icmp_error(*p)) {
        std::abort();
    }
    if (q) {
        check_views(*q, p->l4_data.subspan(pk::icmp_error_header_size));
        if (q->family != p->family || (q->l4 && q->l4->tcp_flags != 0)) {
            std::abort();
        }
        if (q->l4 && q->l4_data.size() < pk::quoted_l4_size) {
            std::abort();
        }
    }
    return 0;
}
