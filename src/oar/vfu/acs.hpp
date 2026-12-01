// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Access Control Services on a vfio-user function
// (.kiro/specs/harbor-virt-on-virt/ task 6; vcpkg-overlays/libvfio-user
// patch 0002).
//
// Linux puts every function of a multi-function endpoint into one IOMMU
// group unless each function carries an ACS extended capability, and hull
// refuses a function that shares its group (hull-host-agent Requirement
// 5.2). A board process that serves several functions behind one slot, as
// a combined control board does, therefore needs ACS on each of them.
//
// Our functions have no peer-to-peer path inside the board: every request
// a function makes goes upstream through the slot's port. So the
// capability advertises no ACS features, which PCIe allows and which
// Linux reads as isolated: a feature missing from the capability register
// is treated as hard-wired enabled (pci_acs_flags_enabled). Added to every
// function, single or not, so a board looks the same whatever else shares
// its slot.

#include <cstdint>

#include "oar/vfu/libvfio_user.hpp"

namespace ak::oar::vfu {

// The 8-byte ACS capability: header, then the capability and control
// registers, little-endian as config space is.
struct AcsCapability {
    std::uint16_t id{PCI_EXT_CAP_ID_ACS};
    std::uint16_t version_next{1};  // version 1; libvfio-user links `next`
    std::uint16_t capability{0};    // no features: no peer-to-peer path
    std::uint16_t control{0};
};
static_assert(sizeof(AcsCapability) == 8);

// Adds the capability to a context set up with VFU_PCI_TYPE_EXPRESS,
// before vfu_realize_ctx. Returns its config-space offset (0x100 if it is
// the first extended capability), or -1 with errno set.
inline auto add_isolating_acs(vfu_ctx_t* ctx) -> long {
    AcsCapability acs{};
    return static_cast<long>(vfu_pci_add_capability(ctx, 0, VFU_CAP_FLAG_EXTENDED, &acs));
}

}  // namespace ak::oar::vfu
