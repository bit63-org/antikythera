// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/host_boot.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <system_error>
#include <utility>

#include "common/wire.hpp"
#include "proto/model_profile.hpp"

namespace ak::helm {

namespace {

auto all_zero(const proto::ImageDigest& d) -> bool {
    return std::ranges::all_of(d, [](std::byte b) { return b == std::byte{0}; });
}

constexpr std::size_t record_head = 4 + sizeof(proto::ImageDigest) + 8;

// Written whole to a sibling and renamed over the record, so a helm that
// dies part way leaves the last one or none. Not synced: on a tmpfs.
auto write_record(const std::filesystem::path& path, std::span<const std::byte> bytes) -> bool {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    auto tmp = path;
    tmp += ".new";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    std::size_t done = 0;
    while (done < bytes.size()) {
        const auto n = ::write(fd, bytes.data() + done, bytes.size() - done);
        if (n <= 0) {
            (void)::close(fd);
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    if (::close(fd) != 0) {
        return false;
    }
    return std::rename(tmp.c_str(), path.c_str()) == 0;
}

auto read_record(const std::filesystem::path& path) -> std::optional<std::vector<std::byte>> {
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return std::nullopt;
    }
    // A record is a few dozen bytes; anything past a page is not one.
    constexpr std::size_t limit = 4096;
    std::vector<std::byte> out(limit + 1);
    std::size_t done = 0;
    while (done < out.size()) {
        const auto n = ::read(fd, out.data() + done, out.size() - done);
        if (n < 0) {
            (void)::close(fd);
            return std::nullopt;
        }
        if (n == 0) {
            break;
        }
        done += static_cast<std::size_t>(n);
    }
    (void)::close(fd);
    if (done > limit) {
        return std::nullopt;
    }
    out.resize(done);
    return out;
}

}  // namespace

auto to_string(HostBootRecordError e) noexcept -> const char* {
    switch (e) {
        case HostBootRecordError::truncated:
            return "truncated";
        case HostBootRecordError::bad_version:
            return "bad_version";
        case HostBootRecordError::bad_slot:
            return "bad_slot";
        case HostBootRecordError::bad_source:
            return "bad_source";
        case HostBootRecordError::reserved_not_zero:
            return "reserved_not_zero";
        case HostBootRecordError::bad_provisioning:
            return "bad_provisioning";
    }
    return "unknown";
}

auto encode_host_boot_record(const HostBoot& boot)
    -> std::expected<std::vector<std::byte>, HostBootRecordError> {
    auto frame = proto::encode_provisioning(boot.provisioning);
    if (!frame) {
        return std::unexpected(HostBootRecordError::bad_provisioning);
    }
    std::vector<std::byte> out;
    out.reserve(record_head + frame->size());
    wire::Writer w{out};
    w.u8(host_boot_record_version);
    w.u8(static_cast<std::uint8_t>(boot.slot));
    w.u8(static_cast<std::uint8_t>(boot.source));
    w.u8(0);
    w.bytes(boot.digest);
    w.le64(boot.image_version);
    w.bytes(*frame);
    return out;
}

auto decode_host_boot_record(std::span<const std::byte> bytes)
    -> std::expected<HostBoot, HostBootRecordError> {
    if (bytes.size() < record_head) {
        return std::unexpected(HostBootRecordError::truncated);
    }
    wire::Reader r{bytes};
    const auto version = r.u8().value_or(0);
    const auto slot = r.u8().value_or(0xFF);
    const auto source = r.u8().value_or(0);
    const auto reserved = r.u8().value_or(1);
    if (version != host_boot_record_version) {
        return std::unexpected(HostBootRecordError::bad_version);
    }
    if (slot > static_cast<std::uint8_t>(ImageSlot::previous)) {
        return std::unexpected(HostBootRecordError::bad_slot);
    }
    if (source < static_cast<std::uint8_t>(proto::BootSource::lkg) ||
        source > static_cast<std::uint8_t>(proto::BootSource::netboot)) {
        return std::unexpected(HostBootRecordError::bad_source);
    }
    if (reserved != 0) {
        return std::unexpected(HostBootRecordError::reserved_not_zero);
    }
    HostBoot out;
    out.slot = static_cast<ImageSlot>(slot);
    out.source = static_cast<proto::BootSource>(source);
    const auto digest = bytes.subspan(4, out.digest.size());
    std::ranges::copy(digest, out.digest.begin());
    wire::Reader v{bytes.subspan(4 + out.digest.size(), 8)};
    out.image_version = v.le64().value_or(0);
    auto p = proto::decode_provisioning(bytes.subspan(record_head));
    if (!p) {
        return std::unexpected(p.error() == proto::DecodeError::truncated
                                   ? HostBootRecordError::truncated
                                   : HostBootRecordError::bad_provisioning);
    }
    out.provisioning = *p;
    return out;
}

auto BootImageKeeper::verified(const proto::BootImage& b, std::span<const std::byte> frame) const
    -> bool {
    if (_controller == nullptr || _images == nullptr ||
        (frame.size() != proto::boot_image_size &&
         frame.size() != proto::boot_image_profile_size)) {
        return false;
    }
    if (!_controller->verify(proto::boot_image_signed_bytes(frame), b.signature, b.key_id)) {
        return false;
    }
    // The release pipeline's signature: a controller cannot assign an
    // image it built itself.
    return _images->verify(proto::host_image_signed_bytes(proto::boot_image_descriptor(frame)),
                           b.image.signature, b.image.key_id);
}

auto BootImageKeeper::load() -> PolicyVerdict {
    if (_store == nullptr) {
        return PolicyVerdict::none;
    }
    if (_store->rolled_back() || _store->degraded()) {
        // As for the power policy (cold-start Requirement 1.5): an older
        // copy may hold an assignment the controller has replaced.
        if (_store->contains(_object)) {
            (void)_store->remove(_object);
        }
        return PolicyVerdict::none;
    }
    auto data = _store->get(_object);
    if (!data) {
        return PolicyVerdict::store_failed;
    }
    if (!*data) {
        return PolicyVerdict::none;
    }
    const auto b = proto::decode_boot_image(**data);
    if (!b) {
        return PolicyVerdict::corrupt;
    }
    if (b->server_id != _server_id) {
        return PolicyVerdict::wrong_server;
    }
    if (!holds_kind_of(b->image)) {
        return PolicyVerdict::wrong_kind;
    }
    // Checked again: a key retired since it was stored no longer counts.
    if (!verified(*b, **data)) {
        return PolicyVerdict::bad_signature;
    }
    _current = *b;
    _frame = std::move(**data);
    return PolicyVerdict::kept;
}

auto BootImageKeeper::offer(const proto::BootImage& assignment, std::span<const std::byte> frame)
    -> PolicyVerdict {
    if (assignment.server_id != _server_id) {
        return PolicyVerdict::wrong_server;
    }
    if (!holds_kind_of(assignment.image)) {
        return PolicyVerdict::wrong_kind;
    }
    if (_current && assignment.assignment_version <= _current->assignment_version) {
        return PolicyVerdict::stale;
    }
    if (!verified(assignment, frame)) {
        return PolicyVerdict::bad_signature;
    }
    if (_store != nullptr && !_store->put(_object, frame)) {
        return PolicyVerdict::store_failed;
    }
    _current = assignment;
    _frame.assign(frame.begin(), frame.end());
    return PolicyVerdict::kept;
}

auto object_store_fetch(objstore::ObjectStore& store, std::string prefix) -> ImageFetch {
    return [&store, prefix = std::move(prefix)](const proto::HostImage& image,
                                                objstore::ObjectStore::Clock::time_point deadline)
               -> std::expected<std::vector<std::byte>, objstore::FetchError> {
        auto key = proto::host_image_data_key(image.digest);
        if (!prefix.empty()) {
            key = prefix + "/" + key;
        }
        auto bytes = store.get(key, static_cast<std::size_t>(image.size), deadline);
        if (!bytes) {
            return std::unexpected(bytes.error());
        }
        if (bytes->size() != image.size) {
            return std::unexpected(objstore::FetchError::bad_response);
        }
        return bytes;
    };
}

auto object_store_profile_fetch(objstore::ObjectStore& store, std::string prefix) -> ProfileFetch {
    return [&store, prefix = std::move(prefix)](const proto::ImageDigest& digest,
                                                objstore::ObjectStore::Clock::time_point deadline)
               -> std::expected<std::vector<std::byte>, objstore::FetchError> {
        auto key = proto::model_profile_key(digest);
        if (!prefix.empty()) {
            key = prefix + "/" + key;
        }
        return store.get(key, proto::max_model_profile_size, deadline);
    };
}

auto to_string(HostBootError e) noexcept -> const char* {
    switch (e) {
        case HostBootError::no_image:
            return "no image";
        case HostBootError::boot_state:
            return "boot state";
        case HostBootError::boot_disk:
            return "boot disk";
    }
    return "unknown";
}

HostBooter::HostBooter(HostBootConfig config, ImageCache& images, const BootImageKeeper& assignment,
                       SealedStore& store, StoreAnchor& anchor, ImageFetch fetch,
                       BootDiskWriter write, std::function<Clock::time_point()> clock,
                       ProfileFetch fetch_profile)
    : _config{std::move(config)},
      _images{&images},
      _assignment{&assignment},
      _store{&store},
      _anchor{&anchor},
      _fetch{std::move(fetch)},
      _write{std::move(write)},
      _clock{clock ? std::move(clock) : [] { return Clock::now(); }},
      _fetch_profile{std::move(fetch_profile)} {}

auto HostBooter::assigned_slot(HostBoot& out) -> std::optional<ImageSlot> {
    const auto& assigned = _assignment->current();
    if (auto held = _images->find(assigned->image.digest, assigned->profile_sha256)) {
        return held;
    }
    // Only a change of image or profile reaches the boot layer
    // (server-provisioning Requirement 4.4): everything else boots from
    // the store. One deadline covers both fetches.
    const auto deadline = _clock() + _config.fetch_limit;
    std::vector<std::byte> profile;
    if (assigned->profile_sha256) {
        if (!_fetch_profile) {
            return std::nullopt;
        }
        auto got = _fetch_profile(*assigned->profile_sha256, deadline);
        if (!got) {
            out.fetch_error = got.error();
            return std::nullopt;
        }
        profile = std::move(*got);
    }
    // An image a slot holds is not fetched again for a new profile.
    std::vector<std::byte> image;
    if (!_images->find(assigned->image.digest)) {
        if (!_fetch) {
            return std::nullopt;
        }
        auto bytes = _fetch(assigned->image, deadline);
        if (!bytes) {
            out.fetch_error = bytes.error();
            return std::nullopt;
        }
        image = std::move(*bytes);
    }
    if (auto ok =
            _images->stage(_assignment->descriptor(), image, profile, assigned->profile_sha256);
        !ok) {
        out.image_error = ok.error();
        return std::nullopt;
    }
    return _images->find(assigned->image.digest, assigned->profile_sha256);
}

auto HostBooter::choose(const std::optional<proto::ImageDigest>& failed, HostBoot& out)
    -> std::optional<Choice> {
    const auto usable = [&](ImageSlot s) {
        const auto d = _images->digest(s);
        return !all_zero(d) && (!failed || d != *failed);
    };
    // The slot's image and its profile, both checked again.
    const auto read = [&](ImageSlot s) -> std::optional<Choice> {
        auto bytes = _images->read(s);
        if (!bytes) {
            out.image_error = bytes.error();
            return std::nullopt;
        }
        auto profile = _images->read_profile(s);
        if (!profile) {
            out.image_error = profile.error();
            return std::nullopt;
        }
        return Choice{.slot = s,
                      .source = proto::BootSource::lkg,
                      .uki = std::move(*bytes),
                      .profile = std::move(*profile)};
    };

    if (_assignment->current() && (!failed || _assignment->current()->image.digest != *failed)) {
        if (auto slot = assigned_slot(out)) {
            if (auto c = read(*slot)) {
                c->source =
                    *slot == ImageSlot::lkg ? proto::BootSource::lkg : proto::BootSource::netboot;
                return c;
            }
        }
        out.assigned_unavailable = true;
    }
    for (const auto& [slot, source] :
         {std::pair{ImageSlot::lkg, proto::BootSource::lkg},
          std::pair{ImageSlot::previous, proto::BootSource::previous}}) {
        if (!usable(slot)) {
            continue;
        }
        if (auto c = read(slot)) {
            c->source = source;
            return c;
        }
    }
    return std::nullopt;
}

auto HostBooter::prepare(const std::optional<proto::ImageDigest>& failed)
    -> std::expected<HostBoot, HostBootFailure> {
    HostBoot out;
    auto choice = choose(failed, out);
    if (!choice) {
        return std::unexpected(HostBootFailure{.error = HostBootError::no_image,
                                               .fetch_error = out.fetch_error,
                                               .image_error = out.image_error});
    }
    auto provisioning = begin_host_boot(*_store, *_anchor, _config.server_id);
    if (!provisioning) {
        return std::unexpected(HostBootFailure{.error = HostBootError::boot_state,
                                               .boot_state = provisioning.error(),
                                               .fetch_error = {},
                                               .image_error = {}});
    }
    provisioning->mailbox = _config.mailbox;
    provisioning->cell_id = _config.cell_id;
    provisioning->profile_sha256 = _images->slot(choice->slot)->profile;
    if (_layout != nullptr) {
        provisioning->layout = _layout->layout();
    }
    if (auto ok = _write(choice->uki, *provisioning, choice->profile); !ok) {
        return std::unexpected(HostBootFailure{.error = HostBootError::boot_disk,
                                               .boot_disk = ok.error(),
                                               .fetch_error = {},
                                               .image_error = {}});
    }
    const auto& held = _images->slot(choice->slot);
    out.source = choice->source;
    out.slot = choice->slot;
    out.digest = held->descriptor.digest;
    out.image_version = held->descriptor.image_version;
    out.provisioning = *provisioning;
    out.profile = std::move(choice->profile);
    if (!_config.record.empty()) {
        // A record that cannot be kept only costs a restarted helm the
        // resume: it boots the host again, as before task 12.
        auto bytes = encode_host_boot_record(out);
        if (!bytes || !write_record(_config.record, *bytes)) {
            std::error_code ec;
            std::filesystem::remove(_config.record, ec);
        }
    }
    return out;
}

auto HostBooter::resume() -> std::optional<HostBoot> {
    if (_config.record.empty()) {
        return std::nullopt;
    }
    auto bytes = read_record(_config.record);
    if (!bytes) {
        return std::nullopt;
    }
    auto boot = decode_host_boot_record(*bytes);
    if (!boot || boot->provisioning.server_id != _config.server_id) {
        return std::nullopt;
    }
    const auto epoch = _anchor->counter(Counter::boot_epoch);
    if (!epoch || *epoch != boot->provisioning.boot_epoch) {
        return std::nullopt;
    }
    const auto& held = _images->slot(boot->slot);
    if (!held || held->descriptor.digest != boot->digest ||
        held->profile != boot->provisioning.profile_sha256) {
        return std::nullopt;
    }
    auto profile = _images->read_profile(boot->slot);
    if (!profile) {
        return std::nullopt;
    }
    boot->profile = std::move(*profile);
    boot->resumed = true;
    return *boot;
}

}  // namespace ak::helm
