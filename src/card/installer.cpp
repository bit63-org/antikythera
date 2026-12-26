// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/installer.hpp"

#include <algorithm>
#include <optional>
#include <vector>

#include "helm/card_slots.hpp"

namespace ak::card {

auto install_boot_entries(helm::EfiVariables& vars, const GptLayout& layout,
                          const InstallProfile& profile)
    -> std::expected<BootEntries, helm::EfiError> {
    std::vector<std::uint16_t> order;
    auto bytes = vars.read("BootOrder");
    if (!bytes) {
        return std::unexpected(bytes.error());
    }
    if (*bytes) {
        auto parsed = helm::parse_boot_order(**bytes);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        order = std::move(*parsed);
    }
    std::optional<std::uint16_t> a, b;
    std::vector<std::uint16_t> rest;
    for (const auto n : order) {
        auto opt = vars.read(helm::boot_option_name(n));
        if (!opt) {
            return std::unexpected(opt.error());
        }
        const auto o = *opt ? helm::parse_load_option(**opt)
                            : std::expected<helm::LoadOption, helm::EfiError>{
                                  std::unexpected(helm::EfiError::truncated)};
        if (o && o->description == profile.entry_a && !a) {
            a = n;
        } else if (o && o->description == profile.entry_b && !b) {
            b = n;
        } else if (std::ranges::find(rest, n) == rest.end()) {
            rest.push_back(n);
        }
    }
    auto free_number = [&]() -> std::expected<std::uint16_t, helm::EfiError> {
        for (std::uint32_t n = 0; n <= 0xFFFF; ++n) {
            const auto v = static_cast<std::uint16_t>(n);
            if (v == a || v == b) {
                continue;
            }
            auto opt = vars.read(helm::boot_option_name(v));
            if (!opt) {
                return std::unexpected(opt.error());
            }
            if (!*opt) {
                return v;
            }
        }
        return std::unexpected(helm::EfiError::too_long);
    };
    for (auto* slot : {&a, &b}) {
        if (!*slot) {
            auto n = free_number();
            if (!n) {
                return std::unexpected(n.error());
            }
            *slot = *n;
        }
    }
    const auto* esp = layout.find(profile.esp);
    if (esp == nullptr) {
        return std::unexpected(helm::EfiError::truncated);
    }
    const auto index = static_cast<std::uint32_t>(esp - layout.partitions.data()) + 1;
    const helm::HardDriveNode disk{.partition = index,
                                   .first_lba = esp->first_lba,
                                   .sectors = esp->sectors(),
                                   .unique = esp->unique};
    const std::pair<std::uint16_t, std::pair<std::string_view, std::string_view>> entries[] = {
        {*a, {profile.entry_a, profile.path_a}}, {*b, {profile.entry_b, profile.path_b}}};
    for (const auto& [n, what] : entries) {
        const auto option =
            helm::encode_load_option(helm::load_option_active, what.first, disk, what.second);
        if (auto ok = vars.write(helm::boot_option_name(n), option); !ok) {
            return std::unexpected(ok.error());
        }
    }
    std::vector<std::uint16_t> new_order{*a, *b};
    new_order.insert(new_order.end(), rest.begin(), rest.end());
    if (auto ok = vars.write("BootOrder", helm::encode_boot_order(new_order)); !ok) {
        return std::unexpected(ok.error());
    }
    return BootEntries{.a = *a, .b = *b};
}

auto to_string(KeepStoreError e) noexcept -> const char* {
    switch (e) {
        case KeepStoreError::no_table:
            return "no partition table to keep the store from";
        case KeepStoreError::no_store:
            return "the old table has no sealed store";
        case KeepStoreError::moved:
            return "the new sealed store would move";
        case KeepStoreError::no_state:
            return "the old table has no state partition";
        case KeepStoreError::state_moved:
            return "the new state partition would move";
    }
    return "unknown";
}

auto keep_store(GptLayout& plan, const GptLayout& old, const InstallProfile& profile)
    -> std::expected<void, KeepStoreError> {
    struct Kept {
        std::string_view label;
        KeepStoreError missing;
        KeepStoreError moved;
    };
    // Both are checked before either GUID is taken, so a refusal leaves
    // the plan as it was.
    const Kept kept[] = {
        {profile.store, KeepStoreError::no_store, KeepStoreError::moved},
        {profile.state, KeepStoreError::no_state, KeepStoreError::state_moved},
    };
    std::vector<std::pair<GptPartition*, Guid>> take;
    for (const auto& k : kept) {
        const auto* was = old.find(k.label);
        if (was == nullptr) {
            return std::unexpected(k.missing);
        }
        auto it = std::ranges::find(plan.partitions, k.label, &GptPartition::name);
        if (it == plan.partitions.end() || it->first_lba != was->first_lba ||
            it->last_lba != was->last_lba || plan.disk_sectors != old.disk_sectors) {
            return std::unexpected(k.moved);
        }
        take.emplace_back(&*it, was->unique);
    }
    for (auto& [p, guid] : take) {
        p->unique = guid;
    }
    return {};
}

}  // namespace ak::card
