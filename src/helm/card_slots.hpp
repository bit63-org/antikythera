// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The BlueField card's eMMC slots and image updates (.kiro/specs/
// bluefield2-control-card/ Requirements 4.4-4.7, design "The card
// image" and "Updates"; task 6).
//
// Layout (GPT partition names; the factory installer, task 7, writes it):
//
//   ak-esp     the card UEFI's ESP: EFI/ak/card-a.efi and card-b.efi, the
//              signed UKIs, with boot entries "ak-card-a" and "ak-card-b"
//   ak-root-a  slot A's erofs root and dm-verity tree (raw)
//   ak-root-b  slot B's
//   ak-store   helm's sealed store (raw, at least 2 GiB)
//   ak-cache   the image cache (raw)
//
// Nothing else is writable: the roots are read-only to the running card
// (dm-verity), and the ESP is mounted only while a UKI is written.
//
// An update: the controller assigns a card image with boot_image kind
// card; helm fetches it, checks its digest, writes the inactive slot,
// then sets UEFI BootNext to that slot's entry. Nothing restarts: the
// card next boots at the host's next power cycle (Requirement 4.6),
// boots the new slot once (BootNext is consumed), and runs it on trial.
// keep_image naming its digest within the trial time (default 300 s)
// makes it the primary (first of the two in BootOrder); otherwise the
// following boot takes the primary again. Assigning the same image
// again re-arms BootNext without rewriting, which is how the
// controller retries a slot that did not reach it.
//
// While the running slot is on trial the other slot is the only proven
// one, so helm refuses to overwrite it until the trial slot is promoted
// or the card has fallen back.

#include <chrono>
#include <cstdint>
#include <map>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/efi_vars.hpp"
#include "helm/host_boot.hpp"
#include "proto/host_image.hpp"
#include "proto/report.hpp"

namespace ak::helm {

class SealedStore;

inline constexpr std::string_view card_esp_label = "ak-esp";
inline constexpr std::string_view card_root_label_a = "ak-root-a";
inline constexpr std::string_view card_root_label_b = "ak-root-b";
inline constexpr std::string_view card_store_label = "ak-store";
inline constexpr std::string_view card_cache_label = "ak-cache";
// helm's files (master key, store anchor, audit log): ext4, mounted by
// ak-card-init at /var/lib/ak and kept with the store on a reinstall.
inline constexpr std::string_view card_state_label = "ak-state";
// The card's model profile (host-model-profiles task 8,
// card/card_profile.hpp): written by the installer, read by ak-card-init.
inline constexpr std::string_view card_provisioning_label = "ak-provisioning";
inline constexpr std::uint64_t min_card_store_size = std::uint64_t{2} << 30;
inline constexpr std::string_view card_entry_a = "ak-card-a";
inline constexpr std::string_view card_entry_b = "ak-card-b";
inline constexpr std::string_view card_uki_a = "EFI/ak/card-a.efi";
inline constexpr std::string_view card_uki_b = "EFI/ak/card-b.efi";
inline constexpr std::chrono::seconds default_card_trial{300};
// Sealed store objects: the descriptor of the image each slot holds.
inline constexpr std::string_view card_slot_object_a = "helm.card-slot-a";
inline constexpr std::string_view card_slot_object_b = "helm.card-slot-b";

[[nodiscard]] constexpr auto other_slot(proto::CardSlot s) noexcept -> proto::CardSlot {
    return s == proto::CardSlot::a ? proto::CardSlot::b : proto::CardSlot::a;
}

// ---- layout ------------------------------------------------------------------

struct CardPartition {
    std::filesystem::path device;
    std::uint64_t size{0};  // bytes
};

struct CardLayout {
    CardPartition esp;
    CardPartition root_a;
    CardPartition root_b;
    CardPartition store;
    CardPartition state;
    CardPartition cache;
    [[nodiscard]] auto root(proto::CardSlot s) const -> const CardPartition& {
        return s == proto::CardSlot::a ? root_a : root_b;
    }
};

enum class LayoutError : std::uint8_t {
    unreadable,           // the sysfs directory could not be listed
    missing_partition,    // a label above is not on any block device
    duplicate_partition,  // a label is on two (a second card's eMMC, a stray disk)
    store_too_small,      // ak-store under min_card_store_size
};

struct LayoutProblem {
    LayoutError error{LayoutError::unreadable};
    std::string label;
};

[[nodiscard]] auto to_string(LayoutError e) noexcept -> const char*;

// Finds each of `labels` by the PARTNAME= of each SYS_BLOCK/*/uevent
// (the card and the helm guest have no udev, so no
// /dev/disk/by-partlabel); the device is DEV/<DEVNAME>, the size
// SYS_BLOCK/*/size sectors. Every label must be on exactly one device.
[[nodiscard]] auto find_partitions(std::span<const std::string_view> labels,
                                   const std::filesystem::path& sys_block,
                                   const std::filesystem::path& dev)
    -> std::expected<std::map<std::string, CardPartition, std::less<>>, LayoutProblem>;

// The card's layout, found as above; the store at least
// min_card_store_size.
[[nodiscard]] auto find_card_layout(const std::filesystem::path& sys_block = "/sys/class/block",
                                    const std::filesystem::path& dev = "/dev")
    -> std::expected<CardLayout, LayoutProblem>;

// ---- boot control ------------------------------------------------------------

struct CardBootState {
    std::uint16_t entry_a{0};
    std::uint16_t entry_b{0};
    proto::CardSlot running{proto::CardSlot::a};  // from BootCurrent
    proto::CardSlot primary{proto::CardSlot::a};  // the first of the two in BootOrder
    std::vector<std::uint16_t> order;
    [[nodiscard]] auto entry(proto::CardSlot s) const noexcept -> std::uint16_t {
        return s == proto::CardSlot::a ? entry_a : entry_b;
    }
};

enum class BootControlError : std::uint8_t {
    efi,           // a variable could not be read or written, or did not parse
    no_entries,    // BootOrder lacks an active ak-card-a or ak-card-b entry
    foreign_boot,  // BootCurrent is neither entry (booted from elsewhere)
};

[[nodiscard]] auto to_string(BootControlError e) noexcept -> const char*;

// The boot entries' descriptions that name the two slots.
struct SlotEntries {
    std::string_view a{card_entry_a};
    std::string_view b{card_entry_b};
};

// The two slots' boot entries, as an updater sees them: over the UEFI
// variables here (CardBootControl), or through hull on a kvm host, whose
// helm guest cannot reach them (helm/helm_disk_boot.hpp).
class SlotBootControl {
public:
    SlotBootControl() = default;
    SlotBootControl(const SlotBootControl&) = delete;
    auto operator=(const SlotBootControl&) -> SlotBootControl& = delete;
    SlotBootControl(SlotBootControl&&) = delete;
    auto operator=(SlotBootControl&&) -> SlotBootControl& = delete;
    virtual ~SlotBootControl() = default;

    [[nodiscard]] virtual auto read() -> std::expected<CardBootState, BootControlError> = 0;
    // BootNext: the slot boots once, at the next boot.
    virtual auto arm_next(const CardBootState& state, proto::CardSlot slot)
        -> std::expected<void, BootControlError> = 0;
    // Puts the slot's entry before the other's in BootOrder, leaving
    // every other entry where it was.
    virtual auto make_primary(CardBootState& state, proto::CardSlot slot)
        -> std::expected<void, BootControlError> = 0;
};

class CardBootControl final : public SlotBootControl {
public:
    // `vars` is not owned and must outlive this. The card's entries by
    // default; the helm disk's on a kvm host (helm/helm_disk.hpp).
    explicit CardBootControl(EfiVariables& vars, SlotEntries entries = {}) noexcept
        : _vars{&vars}, _entries{entries} {}

    [[nodiscard]] auto read() -> std::expected<CardBootState, BootControlError> override;
    auto arm_next(const CardBootState& state, proto::CardSlot slot)
        -> std::expected<void, BootControlError> override;
    auto make_primary(CardBootState& state, proto::CardSlot slot)
        -> std::expected<void, BootControlError> override;

private:
    EfiVariables* _vars;
    SlotEntries _entries;
};

// ---- slot storage ------------------------------------------------------------

enum class SlotWriteError : std::uint8_t {
    too_large,  // the root does not fit the slot's partition
    io,         // a write, sync or read-back failed
    mismatch,   // the read-back differs from what was written
    esp,        // the ESP could not be mounted or the UKI written
};

[[nodiscard]] auto to_string(SlotWriteError e) noexcept -> const char*;

// Writes `files` (paths relative to the ESP) whole and durably: each to
// a ".new" file, fsynced, renamed over the old one, the directory
// fsynced. The ESP (`esp_device`, vfat) is mounted at `esp_dir` for the
// writes only when `mount_esp`; otherwise `esp_dir` already holds it.
// `remove` (paths relative to the ESP; one that is not there is fine) go
// first, durably, before any file is written.
struct EspFile {
    std::filesystem::path path;
    std::span<const std::byte> data;
};
[[nodiscard]] auto write_esp_files(const std::filesystem::path& esp_device,
                                   const std::filesystem::path& esp_dir, bool mount_esp,
                                   std::span<const EspFile> files,
                                   std::span<const std::filesystem::path> remove = {})
    -> std::expected<void, SlotWriteError>;

class CardSlotStorage {
public:
    CardSlotStorage() = default;
    CardSlotStorage(const CardSlotStorage&) = delete;
    auto operator=(const CardSlotStorage&) -> CardSlotStorage& = delete;
    CardSlotStorage(CardSlotStorage&&) = delete;
    auto operator=(CardSlotStorage&&) -> CardSlotStorage& = delete;
    virtual ~CardSlotStorage() = default;

    // Durable and read back when it returns.
    virtual auto write_root(proto::CardSlot slot, std::span<const std::byte> root)
        -> std::expected<void, SlotWriteError> = 0;
    virtual auto write_uki(proto::CardSlot slot, std::span<const std::byte> uki)
        -> std::expected<void, SlotWriteError> = 0;
};

// The eMMC: roots written raw to their partitions, UKIs to the ESP, which
// is mounted (vfat) at `esp_dir` only for the write. With `mount_esp`
// false, `esp_dir` is taken as already holding the ESP (harbor, tests).
class EmmcSlotStorage final : public CardSlotStorage {
public:
    EmmcSlotStorage(CardLayout layout, std::filesystem::path esp_dir, bool mount_esp = true)
        : _layout{std::move(layout)}, _esp_dir{std::move(esp_dir)}, _mount_esp{mount_esp} {}
    auto write_root(proto::CardSlot slot, std::span<const std::byte> root)
        -> std::expected<void, SlotWriteError> override;
    auto write_uki(proto::CardSlot slot, std::span<const std::byte> uki)
        -> std::expected<void, SlotWriteError> override;

private:
    CardLayout _layout;
    std::filesystem::path _esp_dir;
    bool _mount_esp;
};

// ---- updates -----------------------------------------------------------------

enum class CardUpdateResult : std::uint8_t {
    written,          // fetched, checked, written to the inactive slot, BootNext set
    rearmed,          // the inactive slot already held it: BootNext set again
    current,          // the running slot holds it: nothing to do
    on_trial,         // the running slot is on trial; the other is the only proven one
    not_booted,       // boot() has not succeeded
    fetch_failed,     // the boot layer did not deliver it
    digest_mismatch,  // the bytes are not the descriptor's
    bad_image,        // the bytes are not a card image
    write_failed,     // the slot could not be written
    boot_control,     // BootNext could not be set
    store_failed,     // the slot's descriptor could not be recorded
};

[[nodiscard]] auto to_string(CardUpdateResult r) noexcept -> const char*;

struct CardSlotStatus {
    proto::CardSlot running{proto::CardSlot::a};
    std::optional<proto::CardSlot> fallback;  // the other slot, when it holds a known image
    bool trial{false};
};

class CardUpdater {
public:
    using Clock = std::chrono::steady_clock;

    // `store` may be null (slot descriptors then live in memory only).
    // None of the references is owned.
    CardUpdater(SealedStore* store, CardBootControl& boot, CardSlotStorage& storage,
                ImageFetch fetch, std::chrono::seconds trial = default_card_trial)
        : _store{store},
          _boot{&boot},
          _storage{&storage},
          _fetch{std::move(fetch)},
          _trial{trial} {}

    // Reads the boot variables and the slots' descriptors. The running
    // slot is on trial when it is not the primary; its trial ends at
    // `now` + the trial time.
    auto boot(Clock::time_point now) -> std::expected<void, BootControlError>;

    // `descriptor` is the HostImage frame of a verified card assignment.
    auto apply(std::span<const std::byte> descriptor,
               objstore::ObjectStore::Clock::time_point fetch_deadline) -> CardUpdateResult;

    // keep_image: nullopt when `digest` is no card slot's (it may be a
    // hull image's); true when the running slot holds it and is now (or
    // already was) the primary; false when its trial has ended or
    // BootOrder could not be written.
    auto keep(const proto::ImageDigest& digest, Clock::time_point now) -> std::optional<bool>;

    [[nodiscard]] auto status() const -> std::optional<CardSlotStatus>;
    [[nodiscard]] auto slot_image(proto::CardSlot s) const
        -> const std::optional<proto::HostImage>&;

private:
    auto record(proto::CardSlot slot, std::span<const std::byte> descriptor) -> bool;
    auto forget(proto::CardSlot slot) -> bool;

    SealedStore* _store;
    CardBootControl* _boot;
    CardSlotStorage* _storage;
    ImageFetch _fetch;
    std::chrono::seconds _trial;
    std::optional<CardBootState> _state;
    Clock::time_point _trial_end{};
    std::optional<proto::HostImage> _image_a;
    std::optional<proto::HostImage> _image_b;
};

}  // namespace ak::helm
