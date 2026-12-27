// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/card_slots.hpp"

#include <fcntl.h>
#include <sys/mount.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <map>
#include <sstream>
#include <system_error>

#include "common/wire.hpp"
#include "helm/sealed_store.hpp"
#include "objstore/image_manifest.hpp"
#include "proto/card_image.hpp"

namespace ak::helm {

namespace {

auto slurp(const std::filesystem::path& p) -> std::optional<std::string> {
    std::ifstream in{p};
    if (!in) {
        return std::nullopt;
    }
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

auto uevent_field(std::string_view text, std::string_view key) -> std::optional<std::string> {
    std::size_t pos = 0;
    while (pos < text.size()) {
        auto end = text.find('\n', pos);
        if (end == std::string_view::npos) {
            end = text.size();
        }
        const auto line = text.substr(pos, end - pos);
        if (line.size() > key.size() && line.starts_with(key) && line[key.size()] == '=') {
            return std::string{line.substr(key.size() + 1)};
        }
        pos = end + 1;
    }
    return std::nullopt;
}

auto slot_object(proto::CardSlot s) -> std::string_view {
    return s == proto::CardSlot::a ? card_slot_object_a : card_slot_object_b;
}

class Fd {
public:
    explicit Fd(int fd) noexcept : _fd{fd} {}
    Fd(const Fd&) = delete;
    auto operator=(const Fd&) -> Fd& = delete;
    Fd(Fd&&) = delete;
    auto operator=(Fd&&) -> Fd& = delete;
    ~Fd() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }
    [[nodiscard]] auto get() const noexcept -> int { return _fd; }

private:
    int _fd;
};

auto write_all(int fd, std::span<const std::byte> data, off_t offset) -> bool {
    while (!data.empty()) {
        const auto n = ::pwrite(fd, data.data(), data.size(), offset);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        data = data.subspan(static_cast<std::size_t>(n));
        offset += n;
    }
    return true;
}

}  // namespace

// ---- layout ------------------------------------------------------------------

auto to_string(LayoutError e) noexcept -> const char* {
    switch (e) {
        case LayoutError::unreadable:
            return "block devices unreadable";
        case LayoutError::missing_partition:
            return "partition missing";
        case LayoutError::duplicate_partition:
            return "partition on two devices";
        case LayoutError::store_too_small:
            return "sealed store partition under 2 GiB";
    }
    return "unknown";
}

auto find_partitions(std::span<const std::string_view> labels,
                     const std::filesystem::path& sys_block, const std::filesystem::path& dev)
    -> std::expected<std::map<std::string, CardPartition, std::less<>>, LayoutProblem> {
    std::map<std::string, CardPartition, std::less<>> found;
    std::map<std::string, int, std::less<>> seen;
    std::error_code ec;
    std::filesystem::directory_iterator it{sys_block, ec};
    if (ec) {
        return std::unexpected(LayoutProblem{.error = LayoutError::unreadable, .label = {}});
    }
    for (const auto& entry : it) {
        const auto uevent = slurp(entry.path() / "uevent");
        if (!uevent) {
            continue;
        }
        const auto name = uevent_field(*uevent, "PARTNAME");
        const auto devname = uevent_field(*uevent, "DEVNAME");
        if (!name || !devname) {
            continue;
        }
        std::uint64_t sectors = 0;
        if (const auto size = slurp(entry.path() / "size")) {
            std::istringstream{*size} >> sectors;
        }
        ++seen[*name];
        found[*name] = CardPartition{.device = dev / *devname, .size = sectors * 512};
    }
    std::map<std::string, CardPartition, std::less<>> out;
    for (const auto label : labels) {
        const auto f = found.find(label);
        if (f == found.end()) {
            return std::unexpected(LayoutProblem{.error = LayoutError::missing_partition,
                                                 .label = std::string{label}});
        }
        if (seen.find(label)->second > 1) {
            return std::unexpected(LayoutProblem{.error = LayoutError::duplicate_partition,
                                                 .label = std::string{label}});
        }
        out.emplace(f->first, f->second);
    }
    return out;
}

auto find_card_layout(const std::filesystem::path& sys_block, const std::filesystem::path& dev)
    -> std::expected<CardLayout, LayoutProblem> {
    CardLayout layout;
    const std::pair<std::string_view, CardPartition*> wanted[] = {
        {card_esp_label, &layout.esp},       {card_root_label_a, &layout.root_a},
        {card_root_label_b, &layout.root_b}, {card_store_label, &layout.store},
        {card_state_label, &layout.state},   {card_cache_label, &layout.cache},
    };
    std::vector<std::string_view> labels;
    for (const auto& w : wanted) {
        labels.push_back(w.first);
    }
    auto found = find_partitions(labels, sys_block, dev);
    if (!found) {
        return std::unexpected(found.error());
    }
    for (const auto& [label, part] : wanted) {
        *part = found->find(label)->second;
    }
    if (layout.store.size < min_card_store_size) {
        return std::unexpected(LayoutProblem{.error = LayoutError::store_too_small,
                                             .label = std::string{card_store_label}});
    }
    return layout;
}

// ---- boot control ------------------------------------------------------------

auto to_string(BootControlError e) noexcept -> const char* {
    switch (e) {
        case BootControlError::efi:
            return "EFI variables unreadable or unwritable";
        case BootControlError::no_entries:
            return "no boot entry for each slot";
        case BootControlError::foreign_boot:
            return "booted from an entry that is not a slot";
    }
    return "unknown";
}

auto CardBootControl::read() -> std::expected<CardBootState, BootControlError> {
    auto order_bytes = _vars->read("BootOrder");
    if (!order_bytes || !*order_bytes) {
        return std::unexpected(order_bytes ? BootControlError::no_entries : BootControlError::efi);
    }
    auto order = parse_boot_order(**order_bytes);
    if (!order) {
        return std::unexpected(BootControlError::efi);
    }
    CardBootState state;
    std::optional<std::uint16_t> a, b;
    std::optional<proto::CardSlot> first;
    for (const auto n : *order) {
        auto bytes = _vars->read(boot_option_name(n));
        if (!bytes) {
            return std::unexpected(BootControlError::efi);
        }
        if (!*bytes) {
            continue;  // a stale BootOrder entry
        }
        const auto option = parse_load_option(**bytes);
        if (!option || !option->active()) {
            continue;
        }
        if (option->description == _entries.a && !a) {
            a = n;
            first = first.value_or(proto::CardSlot::a);
        } else if (option->description == _entries.b && !b) {
            b = n;
            first = first.value_or(proto::CardSlot::b);
        }
    }
    if (!a || !b) {
        return std::unexpected(BootControlError::no_entries);
    }
    auto current_bytes = _vars->read("BootCurrent");
    if (!current_bytes || !*current_bytes) {
        return std::unexpected(BootControlError::efi);
    }
    const auto current = parse_boot_number(**current_bytes);
    if (!current) {
        return std::unexpected(BootControlError::efi);
    }
    if (*current != *a && *current != *b) {
        return std::unexpected(BootControlError::foreign_boot);
    }
    state.entry_a = *a;
    state.entry_b = *b;
    state.running = *current == *a ? proto::CardSlot::a : proto::CardSlot::b;
    state.primary = *first;
    state.order = std::move(*order);
    return state;
}

auto CardBootControl::arm_next(const CardBootState& state, proto::CardSlot slot)
    -> std::expected<void, BootControlError> {
    std::vector<std::byte> bytes;
    wire::Writer w{bytes};
    w.le16(state.entry(slot));
    if (!_vars->write("BootNext", bytes)) {
        return std::unexpected(BootControlError::efi);
    }
    return {};
}

auto CardBootControl::make_primary(CardBootState& state, proto::CardSlot slot)
    -> std::expected<void, BootControlError> {
    if (state.primary == slot) {
        return {};
    }
    auto order = state.order;
    const auto mine = std::ranges::find(order, state.entry(slot));
    const auto theirs = std::ranges::find(order, state.entry(other_slot(slot)));
    if (mine == order.end() || theirs == order.end()) {
        return std::unexpected(BootControlError::no_entries);
    }
    std::iter_swap(mine, theirs);
    if (!_vars->write("BootOrder", encode_boot_order(order))) {
        return std::unexpected(BootControlError::efi);
    }
    state.order = std::move(order);
    state.primary = slot;
    return {};
}

// ---- slot storage ------------------------------------------------------------

auto to_string(SlotWriteError e) noexcept -> const char* {
    switch (e) {
        case SlotWriteError::too_large:
            return "root larger than its slot";
        case SlotWriteError::io:
            return "I/O error";
        case SlotWriteError::mismatch:
            return "read-back differs";
        case SlotWriteError::esp:
            return "ESP write failed";
    }
    return "unknown";
}

auto EmmcSlotStorage::write_root(proto::CardSlot slot, std::span<const std::byte> root)
    -> std::expected<void, SlotWriteError> {
    const auto& part = _layout.root(slot);
    if (root.size() > part.size) {
        return std::unexpected(SlotWriteError::too_large);
    }
    const Fd fd{::open(part.device.c_str(), O_RDWR | O_CLOEXEC)};
    if (fd.get() < 0 || !write_all(fd.get(), root, 0) || ::fsync(fd.get()) != 0) {
        return std::unexpected(SlotWriteError::io);
    }
    // Read back through the page cache is not proof the eMMC holds it;
    // drop the cache for the device first (fsync above made it clean).
    (void)::posix_fadvise(fd.get(), 0, 0, POSIX_FADV_DONTNEED);
    std::array<std::byte, 1 << 16> buf{};
    std::size_t done = 0;
    while (done < root.size()) {
        const auto want = std::min(buf.size(), root.size() - done);
        const auto n = ::pread(fd.get(), buf.data(), want, static_cast<off_t>(done));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return std::unexpected(SlotWriteError::io);
        }
        const auto got = static_cast<std::size_t>(n);
        if (!std::ranges::equal(std::span{buf}.first(got), root.subspan(done, got))) {
            return std::unexpected(SlotWriteError::mismatch);
        }
        done += got;
    }
    return {};
}

auto write_esp_files(const std::filesystem::path& esp_device, const std::filesystem::path& esp_dir,
                     bool mount_esp, std::span<const EspFile> files,
                     std::span<const std::filesystem::path> remove)
    -> std::expected<void, SlotWriteError> {
    if (mount_esp) {
        std::error_code ec;
        std::filesystem::create_directories(esp_dir, ec);
        if (::mount(esp_device.c_str(), esp_dir.c_str(), "vfat", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                    "umask=0077") != 0) {
            return std::unexpected(SlotWriteError::esp);
        }
    }
    bool ok = true;
    for (const auto& name : remove) {
        const auto target = esp_dir / name;
        std::error_code ec;
        if (!std::filesystem::remove(target, ec) && ec) {
            ok = false;
            break;
        }
        const Fd dir{::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        // A directory that is not there held nothing to remove.
        if (dir.get() >= 0 && ::fsync(dir.get()) != 0) {
            ok = false;
            break;
        }
    }
    for (const auto& file : ok ? files : std::span<const EspFile>{}) {
        const auto target = esp_dir / file.path;
        const auto tmp = std::filesystem::path{target.string() + ".new"};
        {
            std::error_code ec;
            std::filesystem::create_directories(target.parent_path(), ec);
            const Fd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)};
            ok =
                !ec && fd.get() >= 0 && write_all(fd.get(), file.data, 0) && ::fsync(fd.get()) == 0;
        }
        if (!ok) {
            break;
        }
        // vfat has no atomic replace, but rename within a directory is
        // the closest: the old file stays whole until the new one is
        // complete, and the slot is not armed until this returns.
        std::error_code ec;
        std::filesystem::rename(tmp, target, ec);
        ok = !ec;
        const Fd dir{::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        ok = ok && dir.get() >= 0 && ::fsync(dir.get()) == 0;
        if (!ok) {
            break;
        }
    }
    if (mount_esp && ::umount2(esp_dir.c_str(), 0) != 0) {
        ok = false;
    }
    if (!ok) {
        return std::unexpected(SlotWriteError::esp);
    }
    return {};
}

auto EmmcSlotStorage::write_uki(proto::CardSlot slot, std::span<const std::byte> uki)
    -> std::expected<void, SlotWriteError> {
    const std::array files{
        EspFile{.path = slot == proto::CardSlot::a ? card_uki_a : card_uki_b, .data = uki}};
    return write_esp_files(_layout.esp.device, _esp_dir, _mount_esp, files);
}

// ---- updates -----------------------------------------------------------------

auto to_string(CardUpdateResult r) noexcept -> const char* {
    switch (r) {
        case CardUpdateResult::written:
            return "written to the inactive slot";
        case CardUpdateResult::rearmed:
            return "inactive slot armed again";
        case CardUpdateResult::current:
            return "already running";
        case CardUpdateResult::on_trial:
            return "running slot on trial";
        case CardUpdateResult::not_booted:
            return "slots not read";
        case CardUpdateResult::fetch_failed:
            return "fetch failed";
        case CardUpdateResult::digest_mismatch:
            return "digest mismatch";
        case CardUpdateResult::bad_image:
            return "not a card image";
        case CardUpdateResult::write_failed:
            return "slot write failed";
        case CardUpdateResult::boot_control:
            return "BootNext not set";
        case CardUpdateResult::store_failed:
            return "sealed store failed";
    }
    return "unknown";
}

auto CardUpdater::boot(Clock::time_point now) -> std::expected<void, BootControlError> {
    auto state = _boot->read();
    if (!state) {
        _state.reset();
        return std::unexpected(state.error());
    }
    _state = std::move(*state);
    _trial_end = now + _trial;
    // Without a store the descriptors live in memory only and are kept.
    if (_store != nullptr) {
        _image_a.reset();
        _image_b.reset();
        for (const auto s : {proto::CardSlot::a, proto::CardSlot::b}) {
            auto bytes = _store->get(slot_object(s));
            if (!bytes || !*bytes) {
                continue;
            }
            auto image = proto::decode_host_image(**bytes);
            if (image && image->kind == proto::HostImageKind::card) {
                (s == proto::CardSlot::a ? _image_a : _image_b) = *image;
            }
        }
    }
    return {};
}

auto CardUpdater::slot_image(proto::CardSlot s) const -> const std::optional<proto::HostImage>& {
    return s == proto::CardSlot::a ? _image_a : _image_b;
}

auto CardUpdater::record(proto::CardSlot slot, std::span<const std::byte> descriptor) -> bool {
    if (_store != nullptr && !_store->put(slot_object(slot), descriptor)) {
        return false;
    }
    (slot == proto::CardSlot::a ? _image_a : _image_b) =
        proto::decode_host_image(descriptor).value();
    return true;
}

auto CardUpdater::forget(proto::CardSlot slot) -> bool {
    (slot == proto::CardSlot::a ? _image_a : _image_b).reset();
    return _store == nullptr || !_store->contains(slot_object(slot)) ||
           _store->remove(slot_object(slot)).has_value();
}

auto CardUpdater::apply(std::span<const std::byte> descriptor,
                        objstore::ObjectStore::Clock::time_point fetch_deadline)
    -> CardUpdateResult {
    if (!_state) {
        return CardUpdateResult::not_booted;
    }
    const auto image = proto::decode_host_image(descriptor);
    if (!image || image->kind != proto::HostImageKind::card) {
        return CardUpdateResult::bad_image;
    }
    const auto running = _state->running;
    const auto target = other_slot(running);
    const auto& here = slot_image(running);
    if (here && here->digest == image->digest) {
        return CardUpdateResult::current;
    }
    if (running != _state->primary) {
        return CardUpdateResult::on_trial;
    }
    const auto& there = slot_image(target);
    if (there && there->digest == image->digest) {
        return _boot->arm_next(*_state, target) ? CardUpdateResult::rearmed
                                                : CardUpdateResult::boot_control;
    }
    auto bytes = _fetch ? _fetch(*image, fetch_deadline)
                        : std::expected<std::vector<std::byte>, objstore::FetchError>{
                              std::unexpected(objstore::FetchError::io)};
    if (!bytes) {
        return CardUpdateResult::fetch_failed;
    }
    const auto digest = objstore::sha256_digest(*bytes);
    if (!digest || bytes->size() != image->size || *digest != image->digest) {
        return CardUpdateResult::digest_mismatch;
    }
    const auto card = proto::decode_card_image(*bytes);
    if (!card) {
        return CardUpdateResult::bad_image;
    }
    // The slot's old descriptor goes first: a slot half written is never
    // taken for the image it held.
    if (!forget(target)) {
        return CardUpdateResult::store_failed;
    }
    const auto uki = target == proto::CardSlot::a ? card->uki_a : card->uki_b;
    if (!_storage->write_root(target, card->root) || !_storage->write_uki(target, uki)) {
        return CardUpdateResult::write_failed;
    }
    if (!record(target, descriptor)) {
        return CardUpdateResult::store_failed;
    }
    return _boot->arm_next(*_state, target) ? CardUpdateResult::written
                                            : CardUpdateResult::boot_control;
}

auto CardUpdater::keep(const proto::ImageDigest& digest, Clock::time_point now)
    -> std::optional<bool> {
    if (!_state) {
        return std::nullopt;
    }
    const auto running = _state->running;
    const auto& here = slot_image(running);
    if (!here || here->digest != digest) {
        return std::nullopt;
    }
    if (_state->primary == running) {
        return true;  // re-sent: already promoted
    }
    if (now > _trial_end) {
        return false;  // Requirement 4.7: the next boot falls back
    }
    return _boot->make_primary(*_state, running).has_value();
}

auto CardUpdater::status() const -> std::optional<CardSlotStatus> {
    if (!_state) {
        return std::nullopt;
    }
    CardSlotStatus s{
        .running = _state->running, .fallback = {}, .trial = _state->running != _state->primary};
    const auto other = other_slot(_state->running);
    if (slot_image(other)) {
        s.fallback = other;
    }
    return s;
}

}  // namespace ak::helm
