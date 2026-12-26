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
        case proto::Profile::kvm:
            return "kvm";
    }
    return "unknown";
}

[[nodiscard]] constexpr auto parse_profile(std::string_view name) noexcept
    -> std::optional<proto::Profile> {
    for (const auto p :
         {proto::Profile::harbor, proto::Profile::backplane, proto::Profile::bluefield2,
          proto::Profile::bluefield3, proto::Profile::kvm}) {
        if (profile_name(p) == name) {
            return p;
        }
    }
    return std::nullopt;
}

// Whether this build has every interface the profile needs (Requirement
// 1.1). bluefield2 has its Ethernet mailbox, BMC power and HTTP Boot
// (dpu-profiles tasks 3-5) and kvm its vsock mailbox, heartbeat, hull's
// boards and the host_power relay (.kiro/specs/helm-kvm-guests/ tasks 2,
// 4, 5 and 11); bluefield3 waits for its paper checks (task 9), so helm
// refuses it rather than starting with pieces missing. An allow-list, so
// a profile added later is refused until it is built.
[[nodiscard]] constexpr auto profile_supported(proto::Profile p) noexcept -> bool {
    return p == proto::Profile::harbor || p == proto::Profile::backplane ||
           p == proto::Profile::bluefield2 || p == proto::Profile::kvm;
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
