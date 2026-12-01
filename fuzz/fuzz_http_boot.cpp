// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes what the host's firmware sends helm's HTTP Boot server
// (.kiro/specs/dpu-profiles/ Requirement 4): DHCPv4 requests and HTTP
// request heads, then the server's answers to them. An accepted head must
// lie inside the input, and no answer may serve a path but the two
// objects.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "helm/http_boot.hpp"

namespace helm = ak::helm;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto raw = std::as_bytes(std::span{data, size});
    static_cast<void>(helm::parse_boot_request(raw));

    static helm::HttpBootServer server = [] {
        helm::HttpBootServer s{helm::HttpBootConfig{.client_mac = {2, 0, 0, 0, 0, 42}}};
        const std::vector<std::byte> uki(16, std::byte{1});
        const std::vector<std::byte> prov(32, std::byte{2});
        s.arm(uki, prov);
        return s;
    }();
    if (auto reply = server.on_dhcp(raw); reply && reply->size() < helm::dhcp_min_message) {
        std::abort();
    }
    const auto req = helm::parse_boot_http_request(raw);
    if (req && (req->head_bytes > size || req->head_bytes > helm::max_boot_request_head)) {
        std::abort();
    }
    if (auto resp = server.on_http(req); resp && resp->body && req &&
                                         req->path != helm::boot_uki_path &&
                                         req->path != helm::boot_provisioning_path) {
        std::abort();
    }
    return 0;
}
