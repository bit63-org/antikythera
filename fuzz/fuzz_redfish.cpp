// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes helm's Redfish reader (.kiro/specs/dpu-profiles/ Requirement 3):
// whole HTTP replies from the BMC, the JSON reader and the ComputerSystem
// fields. Every path an accepted reply yields must be one helm may put in
// a request line, and an accepted body must fit its limit.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

#include "helm/redfish.hpp"

namespace helm = ak::helm;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto raw = std::as_bytes(std::span{data, size});
    const std::string_view text{reinterpret_cast<const char*>(data), size};

    if (const auto reply = helm::parse_http_reply(raw, 4096); reply) {
        if (reply->status < 200 || reply->status > 999 || reply->body.size() > 4096 ||
            reply->body.size() > size) {
            std::abort();
        }
    }
    if (const auto systems = helm::parse_systems(text); systems) {
        for (const auto& path : *systems) {
            if (!helm::valid_redfish_path(path)) {
                std::abort();
            }
        }
    }
    if (const auto sys = helm::parse_system(text); sys) {
        if (sys->reset_target && !helm::valid_redfish_path(*sys->reset_target)) {
            std::abort();
        }
    }
    // A path the reader accepts never yields a request that breaks framing.
    if (helm::valid_redfish_path(text)) {
        const auto req = helm::build_request({.verb = helm::HttpVerb::get,
                                              .host = "bmc",
                                              .path = text,
                                              .username = "u",
                                              .password = "p",
                                              .body = {},
                                              .if_match = {}});
        if (req.empty() || req.find("\r\n") != 4 + text.size() + 9) {
            std::abort();
        }
    }
    return 0;
}
