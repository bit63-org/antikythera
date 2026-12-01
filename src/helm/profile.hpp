// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// helm's hardware profile (.kiro/specs/dpu-profiles/ Requirement 1, task
// 1): the board it runs on, from its `profile` directive. The profile
// picks the implementation behind each board-dependent interface (design
// "Profile interfaces"); this header holds what task 1 needs, the names,
// which profiles this build can run, and the mailbox transport hull is
// told to open in the provisioning frame.

#include <optional>
#include <string_view>

#include "proto/provisioning.hpp"
#include "proto/report.hpp"

namespace ak::helm {

// The name a `profile` directive uses.
[[nodiscard]] constexpr auto profile_name(proto::Profile p) noexcept -> std::string_view {
    switch (p) {
        case proto::Profile::harbor:
            return "harbor";
        case proto::Profile::backplane:
            return "backplane";
        case proto::Profile::bluefield2:
            return "bluefield2";
        case proto::Profile::bluefield3:
            return "bluefield3";
    }
    return "unknown";
}

[[nodiscard]] constexpr auto parse_profile(std::string_view name) noexcept
    -> std::optional<proto::Profile> {
    for (const auto p : {proto::Profile::harbor, proto::Profile::backplane,
                         proto::Profile::bluefield2, proto::Profile::bluefield3}) {
        if (profile_name(p) == name) {
            return p;
        }
    }
    return std::nullopt;
}

// Whether this build has every interface the profile needs. The DPU
// profiles wait for their mailbox transport, host power and boot delivery
// (dpu-profiles tasks 3-5), so helm refuses them rather than starting
// with pieces missing (Requirement 1.1).
[[nodiscard]] constexpr auto profile_supported(proto::Profile p) noexcept -> bool {
    return p == proto::Profile::harbor || p == proto::Profile::backplane;
}

// How hull reaches the mailbox on this profile, written into every boot's
// provisioning frame so hull knows before it can talk to helm. Only a
// BlueField-2, which cannot present a BAR-only function, uses frames.
[[nodiscard]] constexpr auto mailbox_transport(proto::Profile p) noexcept
    -> proto::MailboxTransport {
    return p == proto::Profile::bluefield2 ? proto::MailboxTransport::ethernet
                                           : proto::MailboxTransport::bar0;
}

}  // namespace ak::helm
