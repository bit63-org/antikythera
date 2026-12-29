// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The Kconfig build options (root Kconfig, cmake/Kconfig.cmake) as C++
// constants, and the words every refusal of a left-out feature uses
// (.kiro/specs/cardless-host-option/ Requirement 2.3).
//
// Code that calls into a gated library tests the macro with #if, since
// the library is not linked when the option is off; code that only
// branches on the setting can use the constant. Never include this from
// proto/: the wire formats do not depend on the build (Requirement 2.4),
// and kythira compiles those headers without antikythera's Kconfig.

#include "ak/autoconf.hpp"

#include <string_view>

namespace ak {

inline constexpr bool cardless_hosts_built = AK_CARDLESS_HOSTS != 0;

// The reason in every refusal of cardless configuration in a build
// without the option: hull.conf and helm.conf lines, image kinds.
inline constexpr std::string_view cardless_hosts_off = "built without AK_CARDLESS_HOSTS";

}  // namespace ak
