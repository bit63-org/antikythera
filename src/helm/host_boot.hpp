// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Choosing and writing the hull image a host boots
// (.kiro/specs/cold-start/ Requirement 2, task 4;
// .kiro/specs/server-provisioning/ Requirement 4, task 4).
//
//   BootImageKeeper  keeps the newest boot_image record (link type 25,
//                    proto/boot_image.hpp): the image the controller
//                    assigned this server. It checks the controller's
//                    signature and the image key's inside the descriptor
//                    and stores the frame in the sealed store. A store that
//                    opened rolled back or degraded loses it, as it loses
//                    the power policy (Requirement 1.5): an older copy may
//                    name a release the controller has moved off.
//
//   HostBooter       fills the boot function before helm releases the host
//                    (Requirement 2.1). It tries, in order:
//
//                      1. the assigned image: from the ImageCache if a slot
//                         holds it, else fetched from the metal boot layer
//                         within fetch_limit (30 s, Requirement 2.2) and
//                         staged, so the next boot needs no fetch;
//                      2. the LKG;
//                      3. the previous image;
//
//                    skipping an image the caller says failed to start
//                    (Requirement 2.4: the daemon passes the image that did
//                    not bring hull's agent up, once). Each candidate is
//                    read back from the store and checked again before it
//                    is booted (2.5); one that fails is skipped. A staged
//                    image with no assignment naming it is never booted:
//                    nothing vouches for it once its assignment is gone.
//
//                    Then begin_host_boot() advances the boot epoch and
//                    the disk is written with that provisioning frame.
//
//                    A version 2 assignment also names the host's model
//                    profile (.kiro/specs/host-model-profiles/
//                    Requirement 5, task 5). The profile is fetched by
//                    its digest (proto::model_profile_key()) with the
//                    image, checked by ImageCache::stage against the
//                    assignment's digest, the image keys and the image's
//                    release, and kept in the image's slot. Whatever slot
//                    is booted, its own profile (or none) goes into the
//                    frame (version 4) and beside it on the disk: an LKG
//                    boots with the profile it was kept with. An
//                    assigned image whose profile cannot be had is
//                    unavailable, as an image that cannot be fetched is.
//                    The epoch is taken after the image is chosen, so a
//                    server with no image to boot burns no epoch.
//
// The boot layer is reached through ImageFetch, which the daemon builds
// on its boot stores with release_fetch() (helm/release_fetch.hpp: rack
// caches, then the boot layer, chunk by chunk); object_store_fetch()
// reads one store's whole image. The image is fetched by its digest
// (host_image_data_key()) and checked by ImageCache::stage, so the boot
// stores are trusted with nothing.
//
// Not thread-safe: helm's loop thread owns both.

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/boot_function.hpp"
#include "helm/boot_state.hpp"
#include "helm/image_cache.hpp"
#include "helm/power_on.hpp"
#include "helm/sealed_store.hpp"
#include "helm/service_vm_layout_keeper.hpp"
#include "helm/store_anchor.hpp"
#include "objstore/object_store.hpp"
#include "proto/boot_image.hpp"
#include "proto/provisioning.hpp"
#include "proto/report.hpp"

namespace ak::helm {

inline constexpr std::string_view boot_image_object = "helm.boot-image";
// The card image assignment (bluefield2-control-card task 6), kept apart:
// the host's image and the card's change independently.
inline constexpr std::string_view card_image_object = "helm.card-image";
// The helm guest image assignment on a kvm host (helm-kvm-guests task
// 10), written with the hull image to the helm disk's inactive slot.
inline constexpr std::string_view helm_guest_image_object = "helm.helm-guest-image";
// The storage VM image assignment (storage-vm-nvme task 6), written to
// the same slot.
inline constexpr std::string_view storage_vm_image_object = "helm.storage-vm-image";
// The service VM image assignments (hull-host-agent task 12e-2), one per
// service, written to the same slot.
inline constexpr std::string_view khold_service_vm_image_object = "helm.service-vm-image.khold";
inline constexpr std::string_view s3_service_vm_image_object = "helm.service-vm-image.s3_storage";

// Where a keeper of `kind` keeps its assignment: one object per kind (per
// service for service VM images), so the host's, the card's, the helm
// guest's, the storage VM's and each service VM's never overwrite each
// other.
[[nodiscard]] constexpr auto image_assignment_object(proto::HostImageKind kind,
                                                     proto::ServiceKind service = {}) noexcept
    -> std::string_view {
    switch (kind) {
        case proto::HostImageKind::service_vm:
            return service == proto::ServiceKind::s3_storage ? s3_service_vm_image_object
                                                             : khold_service_vm_image_object;
        case proto::HostImageKind::card:
            return card_image_object;
        case proto::HostImageKind::helm_guest:
            return helm_guest_image_object;
        case proto::HostImageKind::storage_vm:
            return storage_vm_image_object;
        default:
            return boot_image_object;
    }
}
inline constexpr std::chrono::milliseconds default_image_fetch_limit{std::chrono::seconds{30}};

class BootImageKeeper {
public:
    // `store` may be null (the assignment then lives in memory only). A
    // null verifier refuses every record. None is owned. A keeper holds
    // assignments of one kind: hull (the host's, boot_image_object),
    // card (the BlueField card's own image, card_image_object), helm_guest,
    // storage_vm or service_vm (a kvm host's helm disk slot); records of
    // another kind, or a service VM image of another `service`, are
    // refused with wrong_kind.
    BootImageKeeper(std::uint64_t server_id, SealedStore* store,
                    const RecordVerifier* controller_keys, const RecordVerifier* image_keys,
                    proto::HostImageKind kind = proto::HostImageKind::hull,
                    proto::ServiceKind service = {}) noexcept
        : _server_id{server_id},
          _store{store},
          _controller{controller_keys},
          _images{image_keys},
          _kind{kind},
          _service{kind == proto::HostImageKind::service_vm ? service : proto::ServiceKind{}},
          _object{image_assignment_object(kind, service)} {}

    [[nodiscard]] auto kind() const noexcept -> proto::HostImageKind { return _kind; }
    [[nodiscard]] auto service() const noexcept -> proto::ServiceKind { return _service; }
    // True if `image` is of this keeper's kind (and service).
    [[nodiscard]] auto holds_kind_of(const proto::HostImage& image) const noexcept -> bool {
        return image.kind == _kind && image.service == _service;
    }

    // Loads the stored assignment, if any. Call once at start.
    auto load() -> PolicyVerdict;
    // A boot_image record from the controller and its exact encoding.
    auto offer(const proto::BootImage& assignment, std::span<const std::byte> frame)
        -> PolicyVerdict;

    [[nodiscard]] auto current() const noexcept -> const std::optional<proto::BootImage>& {
        return _current;
    }
    // The model profile the assignment names, if any.
    [[nodiscard]] auto profile() const noexcept -> std::optional<proto::ImageDigest> {
        return _current ? _current->profile_sha256 : std::nullopt;
    }
    // The assigned image's descriptor frame, as the image key signed it;
    // empty with no assignment.
    [[nodiscard]] auto descriptor() const noexcept -> std::span<const std::byte> {
        return proto::boot_image_descriptor(_frame);
    }

private:
    [[nodiscard]] auto verified(const proto::BootImage& b, std::span<const std::byte> frame) const
        -> bool;

    std::uint64_t _server_id;
    SealedStore* _store;
    const RecordVerifier* _controller;
    const RecordVerifier* _images;
    proto::HostImageKind _kind;
    proto::ServiceKind _service;
    std::string_view _object;
    std::optional<proto::BootImage> _current;
    std::vector<std::byte> _frame;
};

// The image bytes for `image` from the metal boot layer, by `deadline`.
using ImageFetch = std::function<std::expected<std::vector<std::byte>, objstore::FetchError>(
    const proto::HostImage& image, objstore::ObjectStore::Clock::time_point deadline)>;

// Fetches host_image_data_key(image.digest) from `store`, under
// `prefix` (an image store file's prefix) when it is not empty, refusing
// an object that is not exactly image.size bytes. `store` must outlive
// the returned function.
[[nodiscard]] auto object_store_fetch(objstore::ObjectStore& store, std::string prefix = {})
    -> ImageFetch;

// The model profile with `digest` from the metal boot layer, by
// `deadline` (host-model-profiles task 5).
using ProfileFetch = std::function<std::expected<std::vector<std::byte>, objstore::FetchError>(
    const proto::ImageDigest& digest, objstore::ObjectStore::Clock::time_point deadline)>;

// Fetches model_profile_key(digest) from `store`, under `prefix` when it
// is not empty, refusing an object larger than a profile can be. Checked
// by the caller (ImageCache::stage). `store` must outlive the function.
[[nodiscard]] auto object_store_profile_fetch(objstore::ObjectStore& store, std::string prefix = {})
    -> ProfileFetch;

// Writes the boot disk for `uki` with `provisioning` and, when the frame
// names one, the model profile (write_boot_disk_file on the boot
// function's backing file in production).
using BootDiskWriter = std::function<std::expected<void, BootDiskError>(
    std::span<const std::byte> uki, const proto::Provisioning& provisioning,
    std::span<const std::byte> profile)>;

enum class HostBootError : std::uint8_t {
    no_image,    // no slot holds an image that may be booted and passes its check
    boot_state,  // the boot epoch could not be advanced (boot_state says how)
    boot_disk,   // the boot function could not be written (boot_disk says how)
};

[[nodiscard]] auto to_string(HostBootError e) noexcept -> const char*;

struct HostBootFailure {
    HostBootError error{HostBootError::no_image};
    BootStateFailure boot_state{};
    BootDiskError boot_disk{BootDiskError::flash};
    // With no_image: why the assigned image was not there, if one was
    // (as HostBoot's, for helm's log).
    std::optional<objstore::FetchError> fetch_error;
    std::optional<ImageError> image_error;
};

struct HostBoot {
    proto::BootSource source{proto::BootSource::lkg};
    ImageSlot slot{ImageSlot::lkg};
    proto::ImageDigest digest{};
    std::uint64_t image_version{0};
    proto::Provisioning provisioning{};
    // An image was assigned but not booted: it could not be fetched in
    // time, did not pass its checks, or the store could not keep it
    // (Requirement 2.2: reported).
    bool assigned_unavailable{false};
    std::optional<objstore::FetchError> fetch_error;
    std::optional<ImageError> image_error;  // the last check or store failure seen
    // Taken by resume(): the boot an earlier helm made, not a new one.
    bool resumed{false};
    // The model profile the frame names (empty: none), as written beside
    // it; what an HTTP-booted hull-init fetches with the frame. Not in the
    // boot record: resume() reads it back from the slot.
    std::vector<std::byte> profile{};
};

struct HostBootConfig {
    std::uint64_t server_id{0};
    BootArch arch{BootArch::x86_64};
    // Written into every provisioning frame (dpu-profiles task 1).
    proto::MailboxTransport mailbox{proto::MailboxTransport::bar0};
    std::chrono::milliseconds fetch_limit{default_image_fetch_limit};
    // The cell written into the provisioning frame (version 2), so hull
    // trusts that cell's certified keys (kythira fleet-cells Requirement 5).
    std::optional<std::uint32_t> cell_id{};
    // Where prepare() keeps the boot it wrote, for a helm that restarts
    // in place (resume()). On a tmpfs (/run), so a card boot forgets it.
    // Empty: not kept, and resume() finds nothing.
    std::filesystem::path record{};
};

// The record prepare() keeps (HostBootConfig::record): u8 version 1, u8
// image slot, u8 boot source, u8 reserved 0, the image digest, le64 image
// version, then the provisioning frame (proto/provisioning.hpp) to the end.
// Only the fields a resumed boot needs; the fetch and check notes are not
// kept.
inline constexpr std::uint8_t host_boot_record_version = 1;

enum class HostBootRecordError : std::uint8_t {
    truncated,
    bad_version,
    bad_slot,
    bad_source,
    reserved_not_zero,
    bad_provisioning,
};

[[nodiscard]] auto to_string(HostBootRecordError e) noexcept -> const char*;
[[nodiscard]] auto encode_host_boot_record(const HostBoot& boot)
    -> std::expected<std::vector<std::byte>, HostBootRecordError>;
[[nodiscard]] auto decode_host_boot_record(std::span<const std::byte> bytes)
    -> std::expected<HostBoot, HostBootRecordError>;

class HostBooter {
public:
    using Clock = objstore::ObjectStore::Clock;

    // Every reference must outlive the booter. An empty `fetch` means no
    // boot layer: an assigned image not in the cache is unavailable. An
    // empty `fetch_profile` likewise for an assigned profile.
    HostBooter(HostBootConfig config, ImageCache& images, const BootImageKeeper& assignment,
               SealedStore& store, StoreAnchor& anchor, ImageFetch fetch, BootDiskWriter write,
               std::function<Clock::time_point()> clock = {}, ProfileFetch fetch_profile = {});

    // Chooses an image, advances the boot epoch and writes the boot
    // function. `failed`: an image that just failed to start, skipped
    // wherever it appears.
    auto prepare(const std::optional<proto::ImageDigest>& failed = std::nullopt)
        -> std::expected<HostBoot, HostBootFailure>;
    // The boot an earlier helm of this card boot prepared, if the host may
    // still be running it: helm restarted in place and the host was not
    // power cycled (bluefield2-control-card task 12, Requirement 8.4).
    // Taken only while it is the last boot helm made: its server, its
    // epoch the anchor's current one (no boot since), and its image still
    // in its slot. Nothing is written and no epoch is spent, so hull's
    // frames, which carry that epoch, are still this boot's.
    [[nodiscard]] auto resume() -> std::optional<HostBoot>;

    // The keeper whose service VM lines each new frame carries
    // (hull-host-agent task 13b); null (the default): no layout. Not
    // owned; outlives the booter.
    auto set_layout(const ServiceVmLayoutKeeper* layout) noexcept -> void { _layout = layout; }

private:
    struct Choice {
        ImageSlot slot{ImageSlot::lkg};
        proto::BootSource source{proto::BootSource::lkg};
        std::vector<std::byte> uki;
        std::vector<std::byte> profile;  // empty = none
    };
    // The assigned image's slot, fetching and staging it if no slot holds
    // it; empty (with `out` noting why) if it cannot be had.
    auto assigned_slot(HostBoot& out) -> std::optional<ImageSlot>;
    auto choose(const std::optional<proto::ImageDigest>& failed, HostBoot& out)
        -> std::optional<Choice>;

    HostBootConfig _config;
    ImageCache* _images;
    const BootImageKeeper* _assignment;
    SealedStore* _store;
    StoreAnchor* _anchor;
    ImageFetch _fetch;
    BootDiskWriter _write;
    std::function<Clock::time_point()> _clock;
    ProfileFetch _fetch_profile;
    const ServiceVmLayoutKeeper* _layout{nullptr};
};

}  // namespace ak::helm
