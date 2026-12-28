// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/helm_disk.hpp"

#include <array>
#include <string>
#include <vector>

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

auto storage_vm_object(DiskSlot s) -> std::string_view {
    return s == DiskSlot::a ? helm_slot_storage_vm_a : helm_slot_storage_vm_b;
}

auto decode_kind(std::span<const std::byte> descriptor, proto::HostImageKind kind)
    -> std::optional<proto::HostImage> {
    auto image = proto::decode_host_image(descriptor);
    if (!image || image->kind != kind) {
        return std::nullopt;
    }
    return *image;
}

// A service VM image's descriptor, which must name service `s`.
auto decode_service(std::span<const std::byte> descriptor, proto::ServiceKind s)
    -> std::optional<proto::HostImage> {
    auto image = decode_kind(descriptor, proto::HostImageKind::service_vm);
    if (!image || image->service != s) {
        return std::nullopt;
    }
    return image;
}

}  // namespace

auto service_vm_file(proto::ServiceKind s) -> std::string {
    return "service-vm-" + std::string{proto::to_string(s)} + ".raw";
}

auto service_vm_descriptor_file(proto::ServiceKind s) -> std::string {
    return service_vm_file(s) + ".akhi.raw";
}

auto helm_slot_service_vm_object(DiskSlot slot, proto::ServiceKind s) -> std::string {
    return std::string{slot == DiskSlot::a ? "helm.disk-slot-a" : "helm.disk-slot-b"} +
           ".service-vm-" + std::string{proto::to_string(s)};
}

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
    std::vector<EspFile> files{
        EspFile{.path = extra / helm_guest_file, .data = pair.guest},
        EspFile{.path = extra / helm_guest_descriptor_file, .data = pair.guest_descriptor},
    };
    std::vector<std::filesystem::path> remove;
    if (pair.storage_vm.empty()) {
        // An earlier write's storage VM image must not boot with this set.
        remove = {extra / storage_vm_file, extra / storage_vm_descriptor_file};
    } else {
        files.push_back(EspFile{.path = extra / storage_vm_file, .data = pair.storage_vm});
        files.push_back(EspFile{.path = extra / storage_vm_descriptor_file,
                                .data = pair.storage_vm_descriptor});
    }
    for (std::size_t i = 0; i < slot_services.size(); ++i) {
        const auto image = extra / service_vm_file(slot_services.at(i));
        const auto descriptor = extra / service_vm_descriptor_file(slot_services.at(i));
        if (pair.service_vm.at(i).empty()) {
            remove.push_back(image);
            remove.push_back(descriptor);
        } else {
            files.push_back(EspFile{.path = image, .data = pair.service_vm.at(i)});
            files.push_back(EspFile{.path = descriptor, .data = pair.service_vm_descriptor.at(i)});
        }
    }
    files.push_back(EspFile{.path = helm_slot_uki(slot), .data = pair.uki});
    return write_esp_files(_esp_device, _esp_dir, _mount_esp, files, remove);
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
            return "not a hull, helm guest, storage VM or service VM image";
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
    _storage_vm_kept = false;
    _service_vm_kept = {};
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
            // The storage VM's is recorded before the pair (record()), so a
            // slot known as a pair has it whenever it was written with one.
            if (auto sv = _store->get(storage_vm_object(s)); sv && *sv) {
                images.storage_vm = decode_kind(**sv, proto::HostImageKind::storage_vm);
                if (!images.storage_vm) {
                    images = {};
                    continue;
                }
            }
            bool service_ok = true;
            for (std::size_t i = 0; i < slot_services.size(); ++i) {
                const auto svc = slot_services.at(i);
                if (auto d = _store->get(helm_slot_service_vm_object(s, svc)); d && *d) {
                    images.service_vm.at(i) = decode_service(**d, svc);
                    service_ok = service_ok && images.service_vm.at(i).has_value();
                }
            }
            if (!service_ok || !images.hull || !images.guest) {
                images = {};
            }
        }
    }
    return {};
}

auto HelmDiskUpdater::slot_images(DiskSlot s) const -> const DiskSlotImages& {
    return s == DiskSlot::a ? _a : _b;
}

auto HelmDiskUpdater::record(DiskSlot slot, const SlotDescriptors& set) -> bool {
    if (_store != nullptr) {
        // The extra members first, the pair last: a slot is known only
        // once its pair is recorded, and then with all of its members.
        if (!set.storage_vm.empty() && !_store->put(storage_vm_object(slot), set.storage_vm)) {
            return false;
        }
        for (std::size_t i = 0; i < slot_services.size(); ++i) {
            if (!set.service_vm.at(i).empty() &&
                !_store->put(helm_slot_service_vm_object(slot, slot_services.at(i)),
                             set.service_vm.at(i))) {
                return false;
            }
        }
        if (!_store->put(hull_object(slot), set.hull) ||
            !_store->put(guest_object(slot), set.guest)) {
            return false;
        }
    }
    auto& images = slot == DiskSlot::a ? _a : _b;
    images.hull = decode_kind(set.hull, proto::HostImageKind::hull);
    images.guest = decode_kind(set.guest, proto::HostImageKind::helm_guest);
    images.storage_vm = set.storage_vm.empty()
                            ? std::nullopt
                            : decode_kind(set.storage_vm, proto::HostImageKind::storage_vm);
    for (std::size_t i = 0; i < slot_services.size(); ++i) {
        images.service_vm.at(i) = set.service_vm.at(i).empty()
                                      ? std::nullopt
                                      : decode_service(set.service_vm.at(i), slot_services.at(i));
    }
    return true;
}

auto HelmDiskUpdater::forget(DiskSlot slot) -> bool {
    (slot == DiskSlot::a ? _a : _b) = {};
    if (_store == nullptr) {
        return true;
    }
    std::vector<std::string> names{std::string{hull_object(slot)}, std::string{guest_object(slot)},
                                   std::string{storage_vm_object(slot)}};
    for (const auto svc : slot_services) {
        names.push_back(helm_slot_service_vm_object(slot, svc));
    }
    for (const auto& name : names) {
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

namespace {

auto same_member(const std::optional<proto::HostImage>& want,
                 const std::optional<proto::HostImage>& have) -> bool {
    return want ? have && have->digest == want->digest : !have;
}

}  // namespace

auto HelmDiskUpdater::apply(const SlotDescriptors& set,
                            objstore::ObjectStore::Clock::time_point fetch_deadline)
    -> DiskUpdateResult {
    if (!_state) {
        return DiskUpdateResult::not_booted;
    }
    const auto hull = decode_kind(set.hull, proto::HostImageKind::hull);
    const auto guest = decode_kind(set.guest, proto::HostImageKind::helm_guest);
    const auto storage_vm = set.storage_vm.empty()
                                ? std::nullopt
                                : decode_kind(set.storage_vm, proto::HostImageKind::storage_vm);
    if (!hull || !guest || (!set.storage_vm.empty() && !storage_vm)) {
        return DiskUpdateResult::bad_image;
    }
    std::array<std::optional<proto::HostImage>, proto::max_service_vms> service_vm{};
    for (std::size_t i = 0; i < slot_services.size(); ++i) {
        if (set.service_vm.at(i).empty()) {
            continue;
        }
        service_vm.at(i) = decode_service(set.service_vm.at(i), slot_services.at(i));
        if (!service_vm.at(i)) {
            return DiskUpdateResult::bad_image;
        }
    }
    const auto same = [&](const DiskSlotImages& s) {
        for (std::size_t i = 0; i < slot_services.size(); ++i) {
            if (!same_member(service_vm.at(i), s.service_vm.at(i))) {
                return false;
            }
        }
        return s.hull && s.guest && s.hull->digest == hull->digest &&
               s.guest->digest == guest->digest && same_member(storage_vm, s.storage_vm);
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
    std::vector<std::byte> storage_vm_image;
    if (storage_vm) {
        auto sv = fetch(*storage_vm, fetch_deadline);
        if (!sv) {
            return sv.error();
        }
        storage_vm_image = std::move(*sv);
    }
    std::array<std::vector<std::byte>, proto::max_service_vms> service_vm_images;
    for (std::size_t i = 0; i < slot_services.size(); ++i) {
        if (service_vm.at(i)) {
            auto bytes = fetch(*service_vm.at(i), fetch_deadline);
            if (!bytes) {
                return bytes.error();
            }
            service_vm_images.at(i) = std::move(*bytes);
        }
    }
    // The slot's old descriptors go first: a slot half written is never
    // taken for the pair it held.
    if (!forget(target)) {
        return DiskUpdateResult::store_failed;
    }
    SlotPair pair{.uki = *uki,
                  .guest = *image,
                  .guest_descriptor = set.guest,
                  .storage_vm = storage_vm_image,
                  .storage_vm_descriptor = set.storage_vm};
    for (std::size_t i = 0; i < slot_services.size(); ++i) {
        pair.service_vm.at(i) = service_vm_images.at(i);
        pair.service_vm_descriptor.at(i) = set.service_vm.at(i);
    }
    if (!_storage->write_slot(target, pair)) {
        return DiskUpdateResult::write_failed;
    }
    if (!record(target, set)) {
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
    // Two digests could be one image only if one image had two kinds,
    // which the descriptors rule out.
    _hull_kept = _hull_kept || (here.hull && here.hull->digest == digest);
    _guest_kept = _guest_kept || (here.guest && here.guest->digest == digest);
    _storage_vm_kept = _storage_vm_kept || !here.storage_vm || here.storage_vm->digest == digest;
    bool services_kept = true;
    for (std::size_t i = 0; i < slot_services.size(); ++i) {
        const auto& sv = here.service_vm.at(i);
        _service_vm_kept.at(i) = _service_vm_kept.at(i) || !sv || sv->digest == digest;
        services_kept = services_kept && _service_vm_kept.at(i);
    }
    if (!_hull_kept || !_guest_kept || !_storage_vm_kept || !services_kept) {
        return true;
    }
    return _boot->make_primary(*_state, running).has_value();
}

auto HelmDiskUpdater::status() const -> std::optional<DiskSlotStatus> {
    if (!_state) {
        return std::nullopt;
    }
    const bool trial = _state->running != _state->primary;
    DiskSlotStatus s{
        .running = _state->running,
        .fallback = {},
        .trial = trial,
        .hull_kept = trial && _hull_kept,
        .guest_kept = trial && _guest_kept,
        .storage_vm_kept =
            trial && (_storage_vm_kept || !slot_images(_state->running).storage_vm.has_value()),
        .service_vms_kept = false};
    if (trial) {
        const auto& here = slot_images(_state->running);
        s.service_vms_kept = true;
        for (std::size_t i = 0; i < slot_services.size(); ++i) {
            s.service_vms_kept =
                s.service_vms_kept && (_service_vm_kept.at(i) || !here.service_vm.at(i));
        }
    }
    const auto& other = slot_images(other_slot(_state->running));
    if (other.hull && other.guest) {
        s.fallback = other_slot(_state->running);
    }
    return s;
}

}  // namespace ak::helm
