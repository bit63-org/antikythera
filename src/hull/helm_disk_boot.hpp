// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HELM_DISK_BOOT on `kvm` (.kiro/specs/helm-kvm-guests/ task 5b): the host's
// UEFI boot entries for the helm disk's two slots, set by hull on helm's
// request because a helm guest cannot reach the host's UEFI variables.
//
// helm writes both slots' images itself (helm/helm_disk.hpp); what it
// cannot do from its guest is the one-shot BootNext that tries a new slot
// once, or the BootOrder swap that keeps it once keep_image named both its
// digests. hull does exactly those, through helm::CardBootControl with the
// helm disk's entry names (`ak-helm-a`, `ak-helm-b`), and nothing else:
// any other variable, or any other entry in BootOrder, stays as it was.
// Every answer carries the entries as they are afterwards, so helm's view
// never drifts from the host's.

#include "helm/card_slots.hpp"
#include "helm/efi_vars.hpp"
#include "helm/mailbox.hpp"
#include "hull/mailbox_client.hpp"

#include <cstdint>

namespace ak::hull {

struct HelmDiskBootStats {
    std::uint64_t reads{0};
    std::uint64_t armed{0};
    std::uint64_t promoted{0};
    std::uint64_t failed{0};  // entries missing, or a variable unreadable or unwritable
};

class HelmDiskBoot final : public HelmDiskBootHandler {
public:
    // `vars` (the host's efivarfs, /sys/firmware/efi/efivars) is not owned.
    explicit HelmDiskBoot(helm::EfiVariables& vars) noexcept;

    [[nodiscard]] auto helm_disk_boot(const helm::mailbox::HelmDiskBoot& request)
        -> CommandOutcome override;

    [[nodiscard]] auto stats() const noexcept -> const HelmDiskBootStats& { return _stats; }

private:
    helm::EfiVariables* _vars;
    helm::CardBootControl _boot;
    HelmDiskBootStats _stats;
};

}  // namespace ak::hull
