// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes helm's Redfish reader (.kiro/specs/dpu-profiles/ Requirement 3):
// whole HTTP replies from the BMC, the JSON reader, the ComputerSystem
// fields and boot options. Every path an accepted reply yields must be one helm may put in
// a request line, and an accepted body must fit its limit.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>
#include <vector>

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
    if (const auto sys = helm::parse_system(text);
        sys && sys->bios && !helm::valid_redfish_path(*sys->bios)) {
        std::abort();
    }
    // A Bios resource (bluefield2-control-card task 3): its settings path
    // is usable, and staging the attributes it read back (as strings)
    // gives a body that parses to the same values.
    if (const auto bios = helm::parse_bios(text); bios) {
        if (bios->settings && !helm::valid_redfish_path(*bios->settings)) {
            std::abort();
        }
        std::vector<helm::BiosSetting> settings;
        for (const auto& [name, value] : bios->attributes) {
            settings.push_back({.name = name, .value = value, .number = false});
        }
        const auto body = helm::bios_settings_body(settings);
        const bool clean = std::ranges::none_of(settings, [](const helm::BiosSetting& s) {
            return std::ranges::any_of(
                s.value, [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7F; });
        });
        if (clean) {
            auto doc = helm::parse_json(body);
            const auto* attrs = doc ? doc->find("Attributes") : nullptr;
            if (attrs == nullptr || attrs->keys.size() != settings.size()) {
                std::abort();
            }
            for (std::size_t i = 0; i < settings.size(); ++i) {
                if (attrs->keys[i] != settings[i].name ||
                    attrs->items[i].text != settings[i].value) {
                    std::abort();
                }
            }
        }
    }
    // The boot order (helm-kvm-guests task 10d): an accepted BootOrder
    // writes back as a body that parses to the same references, and its
    // BootOptions path is usable; an option's reference is a Boot####.
    if (const auto sys = helm::parse_system(text); sys) {
        if (sys->boot_options && !helm::valid_redfish_path(*sys->boot_options)) {
            std::abort();
        }
        if (sys->boot_order) {
            if (sys->boot_order->size() > helm::max_redfish_boot_order) {
                std::abort();
            }
            auto doc = helm::parse_json(helm::boot_order_body(*sys->boot_order));
            const auto* boot = doc ? doc->find("Boot") : nullptr;
            const auto* order = boot != nullptr ? boot->find("BootOrder") : nullptr;
            if (order == nullptr || order->items.size() != sys->boot_order->size()) {
                std::abort();
            }
            for (std::size_t i = 0; i < order->items.size(); ++i) {
                if (order->items[i].text != (*sys->boot_order)[i]) {
                    std::abort();
                }
            }
        }
    }
    if (const auto opt = helm::parse_boot_option(text); opt) {
        if (!helm::valid_boot_reference(opt->reference) ||
            opt->display_name.size() > helm::max_boot_display_name) {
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
