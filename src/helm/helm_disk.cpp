// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/helm_disk.hpp"

#include <array>

#include "helm/sealed_store.hpp"
#include "objstore/image_manifest.hpp"

namespace ak::helm {

namespace {

auto hull_object(DiskSlot s) -> std::string_view {
    return s == DiskSlot::a ? helm_slot_hull_a : helm_slot_hull_b;
}

auto guest_object(DiskSlot s) -> std::string_view {
    return s == DiskSlot::a ? helm_slot_guest_a : helm_slot_guest_b;
}

auto decode_kind(std::span<const std::byte> descriptor, proto::HostImageKind kind)
    -> std::optional<proto::HostImage> {
    auto image = proto::decode_host_image(descriptor);
    if (!image || image->kind != kind) {
        return std::nullopt;
    }
    return *image;
}

}  // namespace

auto helm_slot_uki(DiskSlot s) -> std::filesystem::path {
    return s == DiskSlot::a ? helm_uki_a : helm_uki_b;
}

auto helm_slot_extra_dir(DiskSlot s) -> std::filesystem::path {
    return helm_slot_uki(s).string() + ".extra.d";
}

// ---- layout ------------------------------------------------------------------

auto find_helm_disk_layout(const std::filesystem::path& sys_block, const std::filesystem::path& dev)
    -> std::expected<HelmDiskLayout, LayoutProblem> {
    constexpr std::array labels{helm_esp_label, helm_store_label, helm_state_label,
                                helm_cache_label};
    auto found = find_partitions(labels, sys_block, dev);
    if (!found) {
        return std::unexpected(found.error());
    }
    HelmDiskLayout layout{.esp = found->find(helm_esp_label)->second,
                          .store = found->find(helm_store_label)->second,
                          .state = found->find(helm_state_label)->second,
                          .cache = found->find(helm_cache_label)->second};
    if (layout.store.size < min_helm_disk_store_size) {
        return std::unexpected(LayoutProblem{.error = LayoutError::store_too_small,
                                             .label = std::string{helm_store_label}});
    }
    return layout;
}

// ---- slot storage ------------------------------------------------------------

auto EspHelmDiskStorage::write_slot(DiskSlot slot, const SlotPair& pair)
    -> std::expected<void, SlotWriteError> {
    const auto extra = helm_slot_extra_dir(slot);
    // The UKI last: the extra files of a slot whose UKI is still the old
    // one are not read until the slot is armed, which follows this.
    const std::array files{
        EspFile{.path = extra / helm_guest_file, .data = pair.guest},
        EspFile{.path = extra / helm_guest_descriptor_file, .data = pair.guest_descriptor},
        EspFile{.path = helm_slot_uki(slot), .data = pair.uki},
    };
    return write_esp_files(_esp_device, _esp_dir, _mount_esp, files);
}

// ---- updates -----------------------------------------------------------------

auto to_string(DiskUpdateResult r) noexcept -> const char* {
    switch (r) {
        case DiskUpdateResult::written:
            return "written to the inactive slot";
        case DiskUpdateResult::rearmed:
            return "inactive slot armed again";
        case DiskUpdateResult::current:
            return "already running";
        case DiskUpdateResult::on_trial:
            return "running slot on trial";
        case DiskUpdateResult::not_booted:
            return "slots not read";
        case DiskUpdateResult::fetch_failed:
            return "fetch failed";
        case DiskUpdateResult::digest_mismatch:
            return "digest mismatch";
        case DiskUpdateResult::bad_image:
            return "not a hull and a helm guest image";
        case DiskUpdateResult::write_failed:
            return "slot write failed";
        case DiskUpdateResult::boot_control:
            return "BootNext not set";
        case DiskUpdateResult::store_failed:
            return "sealed store failed";
    }
    return "unknown";
}

auto HelmDiskUpdater::boot(Clock::time_point now) -> std::expected<void, BootControlError> {
    auto state = _boot->read();
    if (!state) {
        _state.reset();
        return std::unexpected(state.error());
    }
    _state = std::move(*state);
    _trial_end = now + _trial;
    _hull_kept = false;
    _guest_kept = false;
    // Without a store the descriptors live in memory only and are kept.
    if (_store != nullptr) {
        for (const auto s : {DiskSlot::a, DiskSlot::b}) {
            auto& images = s == DiskSlot::a ? _a : _b;
            images = {};
            auto hull = _store->get(hull_object(s));
            auto guest = _store->get(guest_object(s));
            // A slot is known only as a pair: one descriptor alone is a
            // write that did not finish.
            if (!hull || !*hull || !guest || !*guest) {
                continue;
            }
            images.hull = decode_kind(**hull, proto::HostImageKind::hull);
            images.guest = decode_kind(**guest, proto::HostImageKind::helm_guest);
            if (!images.hull || !images.guest) {
                images = {};
            }
        }
    }
    return {};
}

auto HelmDiskUpdater::slot_images(DiskSlot s) const -> const DiskSlotImages& {
    return s == DiskSlot::a ? _a : _b;
}

auto HelmDiskUpdater::record(DiskSlot slot, std::span<const std::byte> hull,
                             std::span<const std::byte> guest) -> bool {
    if (_store != nullptr &&
        (!_store->put(hull_object(slot), hull) || !_store->put(guest_object(slot), guest))) {
        return false;
    }
    auto& images = slot == DiskSlot::a ? _a : _b;
    images.hull = decode_kind(hull, proto::HostImageKind::hull);
    images.guest = decode_kind(guest, proto::HostImageKind::helm_guest);
    return true;
}

auto HelmDiskUpdater::forget(DiskSlot slot) -> bool {
    (slot == DiskSlot::a ? _a : _b) = {};
    if (_store == nullptr) {
        return true;
    }
    for (const auto name : {hull_object(slot), guest_object(slot)}) {
        if (_store->contains(name) && !_store->remove(name)) {
            return false;
        }
    }
    return true;
}

auto HelmDiskUpdater::fetch(const proto::HostImage& image,
                            objstore::ObjectStore::Clock::time_point deadline)
    -> std::expected<std::vector<std::byte>, DiskUpdateResult> {
    auto bytes = _fetch ? _fetch(image, deadline)
                        : std::expected<std::vector<std::byte>, objstore::FetchError>{
                              std::unexpected(objstore::FetchError::io)};
    if (!bytes) {
        return std::unexpected(DiskUpdateResult::fetch_failed);
    }
    const auto digest = objstore::sha256_digest(*bytes);
    if (!digest || bytes->size() != image.size || *digest != image.digest) {
        return std::unexpected(DiskUpdateResult::digest_mismatch);
    }
    return std::move(*bytes);
}

auto HelmDiskUpdater::apply(std::span<const std::byte> hull_descriptor,
                            std::span<const std::byte> guest_descriptor,
                            objstore::ObjectStore::Clock::time_point fetch_deadline)
    -> DiskUpdateResult {
    if (!_state) {
        return DiskUpdateResult::not_booted;
    }
    const auto hull = decode_kind(hull_descriptor, proto::HostImageKind::hull);
    const auto guest = decode_kind(guest_descriptor, proto::HostImageKind::helm_guest);
    if (!hull || !guest) {
        return DiskUpdateResult::bad_image;
    }
    const auto same = [&](const DiskSlotImages& s) {
        return s.hull && s.guest && s.hull->digest == hull->digest &&
               s.guest->digest == guest->digest;
    };
    const auto running = _state->running;
    const auto target = other_slot(running);
    if (same(slot_images(running))) {
        return DiskUpdateResult::current;
    }
    if (running != _state->primary) {
        return DiskUpdateResult::on_trial;
    }
    if (same(slot_images(target))) {
        return _boot->arm_next(*_state, target) ? DiskUpdateResult::rearmed
                                                : DiskUpdateResult::boot_control;
    }
    auto uki = fetch(*hull, fetch_deadline);
    if (!uki) {
        return uki.error();
    }
    auto image = fetch(*guest, fetch_deadline);
    if (!image) {
        return image.error();
    }
    // The slot's old descriptors go first: a slot half written is never
    // taken for the pair it held.
    if (!forget(target)) {
        return DiskUpdateResult::store_failed;
    }
    if (!_storage->write_slot(
            target, {.uki = *uki, .guest = *image, .guest_descriptor = guest_descriptor})) {
        return DiskUpdateResult::write_failed;
    }
    if (!record(target, hull_descriptor, guest_descriptor)) {
        return DiskUpdateResult::store_failed;
    }
    return _boot->arm_next(*_state, target) ? DiskUpdateResult::written
                                            : DiskUpdateResult::boot_control;
}

auto HelmDiskUpdater::keep(const proto::ImageDigest& digest, Clock::time_point now)
    -> std::optional<bool> {
    if (!_state) {
        return std::nullopt;
    }
    const auto running = _state->running;
    const auto& here = slot_images(running);
    if (!here.holds(digest)) {
        return std::nullopt;
    }
    if (_state->primary == running) {
        return true;  // re-sent: already promoted
    }
    if (now > _trial_end) {
        return false;  // Requirement 8.4: the next boot falls back
    }
    // Both digests could be one image only if a hull UKI were also a helm
    // guest image, which their kinds rule out.
    _hull_kept = _hull_kept || (here.hull && here.hull->digest == digest);
    _guest_kept = _guest_kept || (here.guest && here.guest->digest == digest);
    if (!_hull_kept || !_guest_kept) {
        return true;
    }
    return _boot->make_primary(*_state, running).has_value();
}

auto HelmDiskUpdater::status() const -> std::optional<DiskSlotStatus> {
    if (!_state) {
        return std::nullopt;
    }
    const bool trial = _state->running != _state->primary;
    DiskSlotStatus s{.running = _state->running,
                     .fallback = {},
                     .trial = trial,
                     .hull_kept = trial && _hull_kept,
                     .guest_kept = trial && _guest_kept};
    const auto& other = slot_images(other_slot(_state->running));
    if (other.hull && other.guest) {
        s.fallback = other_slot(_state->running);
    }
    return s;
}

}  // namespace ak::helm
