// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the parsers over the BlueField card tools' output and harbor's
// card files (.kiro/specs/bluefield2-control-card/ task 2): none may
// crash, a field value never holds a line break, and an accepted facts
// file's text fields are printable ASCII.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>

#include "helm/card_checks.hpp"

namespace {

auto check_field(const std::optional<std::string>& v) -> void {
    if (v && v->find('\n') != std::string::npos) {
        std::abort();
    }
}

auto printable(const ak::proto::IdentityText& t) -> bool {
    for (const auto c : ak::proto::identity_text_view(t)) {
        if (c < 0x20 || c > 0x7E) {
            return false;
        }
    }
    return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view text{reinterpret_cast<const char*>(data), size};
    (void)ak::helm::has_arm_crypto(text);
    (void)ak::helm::parse_cpu_model(text);
    (void)ak::helm::parse_privhost(text);
    check_field(ak::helm::colon_field(text, "PSID"));
    check_field(ak::helm::vpd_field(text, "SN"));
    if (auto f = ak::helm::parse_card_facts(text)) {
        for (const auto* t :
             {&f->model, &f->psid, &f->serial, &f->nic_firmware, &f->atf, &f->uefi}) {
            if (!printable(*t)) {
                std::abort();
            }
        }
    }
    return 0;
}
