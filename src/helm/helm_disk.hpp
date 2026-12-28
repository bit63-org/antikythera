// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The helm disk of a kvm host and its boot slots (.kiro/specs/
// helm-kvm-guests/ Requirement 8.1-8.5, design "Boot"; task 10).
//
// Layout (GPT partition names; the installer writes it):
//
//   ak-helm-esp    the host UEFI's ESP. Slot A is EFI/ak/hull-a.efi, the
//                  signed hull UKI, with the helm guest image beside it
//                  as hull-a.efi.extra.d/helm-guest.raw and its signed
//                  descriptor as helm-guest.raw.akhi.raw, and on a host
//                  with storage VMs the storage VM image as
//                  storage-vm.raw with storage-vm.raw.akhi.raw
//                  (storage-vm-nvme task 6), and on a storage host each
//                  service VM image as service-vm-<service>.raw with
//                  service-vm-<service>.raw.akhi.raw (hull-host-agent
//                  task 12e-2); slot B the same with "b".
//                  Boot entries "ak-helm-a" and "ak-helm-b".
//   ak-helm-store  helm's sealed store (raw, at least 2 GiB)
//   ak-helm-state  helm's files (ext4: master key, store anchor)
//   ak-helm-cache  the image cache (raw)
//
// systemd-stub copies a UKI's `<uki>.extra.d/*.raw` files into the
// initrd at /.extra/sysext/ and measures them into PCR 13, so hull-init
// finds the slot's helm guest image and descriptor there, measured
// before it runs, and checks the descriptor's signature against the helm
// image keys in the UKI before starting a guest. hull never touches this
// disk: it goes whole to the active helm guest, which runs this code.
//
// A slot is a pair, a hull image and a helm guest image, written
// together to the inactive slot and booted together: helm guest and hull
// are each other's mailbox peers, and a pair the controller has not
// named is never assembled from two slots. A host the controller has
// given a storage VM image (boot_image kind storage_vm) carries it in
// the slot too, as a third member of the same set: written, booted and
// kept with the pair, so a storage VM always runs the image its slot
// was written with. A storage host's service VM images (boot_image kind
// service_vm, one per service) are further members the same way. An
// update: helm writes the
// pair to the inactive slot and sets BootNext to it, so the slot boots
// once at the host's next power cycle and runs on trial; a keep_image
// for each of its two digests within the trial time (default 300 s)
// (and for the storage VM's and each service VM's image, when the slot
// has them) makes it the primary. Otherwise the following boot is the primary's.
// Boot control is the card's (helm/card_slots.hpp) with these entries.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "helm/card_slots.hpp"
#include "helm/host_boot.hpp"
#include "proto/host_image.hpp"
#include "proto/report.hpp"

namespace ak::helm {

class SealedStore;

using DiskSlot = proto::CardSlot;

inline constexpr std::string_view helm_esp_label = "ak-helm-esp";
inline constexpr std::string_view helm_store_label = "ak-helm-store";
inline constexpr std::string_view helm_state_label = "ak-helm-state";
inline constexpr std::string_view helm_cache_label = "ak-helm-cache";
inline constexpr std::string_view helm_entry_a = "ak-helm-a";
inline constexpr std::string_view helm_entry_b = "ak-helm-b";
inline constexpr SlotEntries helm_slot_entries{.a = helm_entry_a, .b = helm_entry_b};
inline constexpr std::string_view helm_uki_a = "EFI/ak/hull-a.efi";
inline constexpr std::string_view helm_uki_b = "EFI/ak/hull-b.efi";
// Inside the UKI's extra.d directory, and in the initrd at
// helm_guest_extra_dir, where hull's kvm config looks by default
// (hull/kvm_config.hpp default_helm_guest_image, the descriptor's name
// the image's with ".akhi.raw" appended).
inline constexpr std::string_view helm_guest_file = "helm-guest.raw";
inline constexpr std::string_view helm_guest_descriptor_file = "helm-guest.raw.akhi.raw";
inline constexpr std::string_view helm_guest_extra_dir = "/.extra/sysext";
// The storage VM image beside them (hull/kvm_config.hpp
// default_storage_vm_image).
inline constexpr std::string_view storage_vm_file = "storage-vm.raw";
inline constexpr std::string_view storage_vm_descriptor_file = "storage-vm.raw.akhi.raw";
// Each service VM image beside them, service-vm-<service>.raw
// (hull/kvm_config.hpp default_service_vm_image), and its descriptor.
[[nodiscard]] auto service_vm_file(proto::ServiceKind s) -> std::string;
[[nodiscard]] auto service_vm_descriptor_file(proto::ServiceKind s) -> std::string;
// Service VM images, indexed by service: khold 0, s3_storage 1.
inline constexpr std::array<proto::ServiceKind, proto::max_service_vms> slot_services{
    proto::ServiceKind::khold, proto::ServiceKind::s3_storage};
inline constexpr std::uint64_t min_helm_disk_store_size = std::uint64_t{2} << 30;
inline constexpr std::chrono::seconds default_helm_disk_trial{300};
// Sealed store objects: the descriptors of each slot's two images.
inline constexpr std::string_view helm_slot_hull_a = "helm.disk-slot-a.hull";
inline constexpr std::string_view helm_slot_guest_a = "helm.disk-slot-a.guest";
inline constexpr std::string_view helm_slot_hull_b = "helm.disk-slot-b.hull";
inline constexpr std::string_view helm_slot_guest_b = "helm.disk-slot-b.guest";
inline constexpr std::string_view helm_slot_storage_vm_a = "helm.disk-slot-a.storage-vm";
inline constexpr std::string_view helm_slot_storage_vm_b = "helm.disk-slot-b.storage-vm";
// helm.disk-slot-<a|b>.service-vm-<service>
[[nodiscard]] auto helm_slot_service_vm_object(DiskSlot slot, proto::ServiceKind s) -> std::string;

// A slot's UKI, relative to the ESP, and its extra files beside it.
[[nodiscard]] auto helm_slot_uki(DiskSlot s) -> std::filesystem::path;
[[nodiscard]] auto helm_slot_extra_dir(DiskSlot s) -> std::filesystem::path;

// ---- layout ------------------------------------------------------------------

struct HelmDiskLayout {
    CardPartition esp;
    CardPartition store;
    CardPartition state;
    CardPartition cache;
};

[[nodiscard]] auto find_helm_disk_layout(
    const std::filesystem::path& sys_block = "/sys/class/block",
    const std::filesystem::path& dev = "/dev") -> std::expected<HelmDiskLayout, LayoutProblem>;

// ---- slot storage ------------------------------------------------------------

// What one slot holds: the hull UKI, the helm guest image and the guest
// image's descriptor (which hull-init verifies), and the storage VM image
// with its descriptor or, both empty, none (a slot written without one
// has no storage VM files left from an earlier write); each service VM
// image (slot_services order) likewise.
struct SlotPair {
    using Spans = std::array<std::span<const std::byte>, proto::max_service_vms>;
    std::span<const std::byte> uki;
    std::span<const std::byte> guest;
    std::span<const std::byte> guest_descriptor;
    std::span<const std::byte> storage_vm{};
    std::span<const std::byte> storage_vm_descriptor{};
    Spans service_vm{};
    Spans service_vm_descriptor{};
};

class HelmDiskStorage {
public:
    HelmDiskStorage() = default;
    HelmDiskStorage(const HelmDiskStorage&) = delete;
    auto operator=(const HelmDiskStorage&) -> HelmDiskStorage& = delete;
    HelmDiskStorage(HelmDiskStorage&&) = delete;
    auto operator=(HelmDiskStorage&&) -> HelmDiskStorage& = delete;
    virtual ~HelmDiskStorage() = default;

    // Durable when it returns. The UKI is written last: until it is, the
    // slot's entry does not boot the new pair.
    virtual auto write_slot(DiskSlot slot, const SlotPair& pair)
        -> std::expected<void, SlotWriteError> = 0;
};

// The ESP on the helm disk, mounted (vfat) at `esp_dir` only for the
// write; with `mount_esp` false `esp_dir` already holds it.
class EspHelmDiskStorage final : public HelmDiskStorage {
public:
    EspHelmDiskStorage(std::filesystem::path esp_device, std::filesystem::path esp_dir,
                       bool mount_esp = true)
        : _esp_device{std::move(esp_device)}, _esp_dir{std::move(esp_dir)}, _mount_esp{mount_esp} {}
    auto write_slot(DiskSlot slot, const SlotPair& pair)
        -> std::expected<void, SlotWriteError> override;

private:
    std::filesystem::path _esp_device;
    std::filesystem::path _esp_dir;
    bool _mount_esp;
};

// ---- updates -----------------------------------------------------------------

enum class DiskUpdateResult : std::uint8_t {
    written,          // fetched, checked, written to the inactive slot, BootNext set
    rearmed,          // the inactive slot already held the pair: BootNext set again
    current,          // the running slot holds the pair: nothing to do
    on_trial,         // the running slot is on trial; the other is the only proven one
    not_booted,       // boot() has not succeeded
    fetch_failed,     // the boot layer did not deliver an image
    digest_mismatch,  // the bytes are not the descriptor's
    bad_image,        // a descriptor is not of the image it stands for
    write_failed,     // the slot could not be written
    boot_control,     // BootNext could not be set
    store_failed,     // the slot's descriptors could not be recorded
};

[[nodiscard]] auto to_string(DiskUpdateResult r) noexcept -> const char*;

struct DiskSlotImages {
    std::optional<proto::HostImage> hull;
    std::optional<proto::HostImage> guest;
    std::optional<proto::HostImage> storage_vm;  // none: the slot has no storage VM image
    // Each service's (slot_services order); none: the slot has none.
    std::array<std::optional<proto::HostImage>, proto::max_service_vms> service_vm{};
    [[nodiscard]] auto holds(const proto::ImageDigest& d) const noexcept -> bool {
        if ((hull && hull->digest == d) || (guest && guest->digest == d) ||
            (storage_vm && storage_vm->digest == d)) {
            return true;
        }
        return std::ranges::any_of(service_vm, [&](const auto& s) { return s && s->digest == d; });
    }
};

// The descriptor frames of one slot's set: the hull and helm guest
// images', and the storage VM's and each service VM's or, empty, none.
struct SlotDescriptors {
    std::span<const std::byte> hull;
    std::span<const std::byte> guest;
    std::span<const std::byte> storage_vm{};
    SlotPair::Spans service_vm{};
};

struct DiskSlotStatus {
    DiskSlot running{DiskSlot::a};
    std::optional<DiskSlot> fallback;  // the other slot, when it holds a known pair
    bool trial{false};
    bool hull_kept{false};   // on trial: keep_image named the running hull image
    bool guest_kept{false};  // on trial: keep_image named the running guest image
    // on trial: keep_image named the running storage VM image, or the
    // slot has none
    bool storage_vm_kept{false};
    // on trial: keep_image named each of the running slot's service VM
    // images (true when it has none)
    bool service_vms_kept{false};
};

class HelmDiskUpdater {
public:
    using Clock = std::chrono::steady_clock;

    // `store` may be null (descriptors then live in memory only). None of
    // the references is owned.
    HelmDiskUpdater(SealedStore* store, SlotBootControl& boot, HelmDiskStorage& storage,
                    ImageFetch fetch, std::chrono::seconds trial = default_helm_disk_trial)
        : _store{store},
          _boot{&boot},
          _storage{&storage},
          _fetch{std::move(fetch)},
          _trial{trial} {}

    // Reads the boot variables and both slots' descriptors. The running
    // slot is on trial when it is not the primary; its trial ends at
    // `now` + the trial time.
    auto boot(Clock::time_point now) -> std::expected<void, BootControlError>;

    // The HostImage frames of the verified hull and helm guest
    // assignments, and of the storage VM assignment or, empty, none.
    // Fetches only what the inactive slot needs.
    auto apply(std::span<const std::byte> hull_descriptor,
               std::span<const std::byte> guest_descriptor,
               std::span<const std::byte> storage_vm_descriptor,
               objstore::ObjectStore::Clock::time_point fetch_deadline) -> DiskUpdateResult {
        return apply(SlotDescriptors{.hull = hull_descriptor,
                                     .guest = guest_descriptor,
                                     .storage_vm = storage_vm_descriptor},
                     fetch_deadline);
    }
    // The whole set, service VM images included.
    auto apply(const SlotDescriptors& set, objstore::ObjectStore::Clock::time_point fetch_deadline)
        -> DiskUpdateResult;

    // keep_image: nullopt when `digest` is none of the running slot's
    // images; true when it is, and the slot is now (or already was) the
    // primary or waits for its other images' keep_image; false when the
    // trial has ended or BootOrder could not be written.
    auto keep(const proto::ImageDigest& digest, Clock::time_point now) -> std::optional<bool>;

    [[nodiscard]] auto status() const -> std::optional<DiskSlotStatus>;
    [[nodiscard]] auto slot_images(DiskSlot s) const -> const DiskSlotImages&;

private:
    auto record(DiskSlot slot, const SlotDescriptors& set) -> bool;
    auto forget(DiskSlot slot) -> bool;
    auto fetch(const proto::HostImage& image, objstore::ObjectStore::Clock::time_point deadline)
        -> std::expected<std::vector<std::byte>, DiskUpdateResult>;

    SealedStore* _store;
    SlotBootControl* _boot;
    HelmDiskStorage* _storage;
    ImageFetch _fetch;
    std::chrono::seconds _trial;
    std::optional<CardBootState> _state;
    Clock::time_point _trial_end{};
    DiskSlotImages _a;
    DiskSlotImages _b;
    bool _hull_kept{false};
    bool _guest_kept{false};
    bool _storage_vm_kept{false};
    std::array<bool, proto::max_service_vms> _service_vm_kept{};
};

}  // namespace ak::helm
