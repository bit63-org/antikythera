// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/relay_session.hpp"

#include <unistd.h>

#include <algorithm>

#include "common/wire.hpp"
#include "hull/storage_relay/notify.hpp"

namespace ak::hull::storage_relay {

namespace {

constexpr std::size_t device_info_size = 16;
constexpr std::size_t irq_info_size = 16;
constexpr std::size_t irq_info_index_offset = 8;
constexpr std::size_t version_min_size = 4;
constexpr std::byte config_unread{0xFF};

// [offset, offset + count) against [base, base + size): the overlap's
// start in each, and its length.
struct Overlap {
    std::size_t in_access{};
    std::size_t in_range{};
    std::size_t length{};
};

auto overlap(std::uint64_t offset, std::size_t count, std::size_t base, std::size_t size)
    -> std::optional<Overlap> {
    const std::uint64_t end = offset + count;  // callers checked for wrap
    const std::uint64_t lo = std::max<std::uint64_t>(offset, base);
    const std::uint64_t hi = std::min<std::uint64_t>(end, base + size);
    if (lo >= hi) {
        return std::nullopt;
    }
    return Overlap{.in_access = static_cast<std::size_t>(lo - offset),
                   .in_range = static_cast<std::size_t>(lo - base),
                   .length = static_cast<std::size_t>(hi - lo)};
}

auto touches(std::uint64_t offset, std::size_t count, std::size_t reg, std::size_t width) -> bool {
    return overlap(offset, count, reg, width).has_value();
}

auto command_header(std::uint16_t msg_id, Command cmd) -> Header {
    return Header{
        .msg_id = msg_id, .cmd = static_cast<std::uint16_t>(cmd), .flags = flag_type_command};
}

auto le32_at(std::span<const std::byte> body, std::size_t offset) -> std::uint32_t {
    wire::Reader r{body.subspan(offset)};
    return r.le32().value_or(0);
}

}  // namespace

auto Fd::operator=(Fd&& other) noexcept -> Fd& {
    if (this != &other) {
        if (_fd >= 0) {
            (void)::close(_fd);
        }
        _fd = std::exchange(other._fd, -1);
    }
    return *this;
}

Fd::~Fd() {
    if (_fd >= 0) {
        (void)::close(_fd);
    }
}

auto to_string(Fault f) noexcept -> const char* {
    switch (f) {
        case Fault::foreign_dma_map:
            return "DMA map outside the tenant's memory windows";
        case Fault::bad_tenant_message:
            return "malformed message from the tenant";
        case Fault::bad_storage_message:
            return "malformed message from the storage VM";
        case Fault::replay_refused:
            return "storage VM refused a replayed message";
    }
    return "unknown";
}

RelaySession::RelaySession(SessionConfig config)
    : _config{std::move(config)}, _config_cache(config_space_size, config_unread) {}

// --- Tenant side ----------------------------------------------------------------

auto RelaySession::from_tenant(std::span<const std::byte> message, std::vector<ReceivedFd> fds)
    -> Output {
    Output out;
    auto m = decode_message(message);
    if (!m || m->header.is_reply()) {
        // No reply from a server's client is expected, and a bad header
        // leaves the stream out of step: nothing can be answered.
        out.faults.push_back(Fault::bad_tenant_message);
        out.drop_tenant = true;
        return out;
    }
    if (_state == State::replaying) {
        if (_held.size() >= max_held_tenant_messages) {
            refuse(m->header, err_again, out);
            return out;
        }
        _held.push_back(
            HeldMessage{.bytes = {message.begin(), message.end()}, .fds = std::move(fds)});
        return out;
    }
    handle_tenant(*m, std::move(fds), out);
    return out;
}

auto RelaySession::handle_tenant(const Message& m, std::vector<ReceivedFd> fds, Output& out)
    -> void {
    const auto& h = m.header;
    if (!h.no_reply() && _pending.contains(h.msg_id)) {
        refuse(h, err_inval, out);
        return;
    }
    if (_pending.size() >= max_pending_requests) {
        refuse(h, err_again, out);
        return;
    }
    const auto cmd = static_cast<Command>(h.cmd);
    if (cmd == Command::dma_map) {
        tenant_dma_map(m, std::move(fds), out);
        return;
    }
    if (cmd == Command::device_set_irqs) {
        tenant_set_irqs(m, std::move(fds), out);
        return;
    }
    if (!fds.empty()) {
        refuse(h, err_inval, out);
        return;
    }
    const Pending base{.cmd = h.cmd};
    switch (cmd) {
        case Command::dma_unmap:
            tenant_dma_unmap(m, out);
            return;
        case Command::region_read:
        case Command::region_write:
            tenant_region_access(m, out);
            return;
        case Command::version:
            if (_version_body || m.body.size() < version_min_size) {
                refuse(h, err_inval, out);
                return;
            }
            _version_body.emplace(m.body.begin(), m.body.end());
            if (_state == State::away) {
                // Before any storage VM: held until one is up.
                _held_version = build_message(h, m.body);
                return;
            }
            tenant_forward(m, {m.body.begin(), m.body.end()}, base, out);
            return;
        case Command::device_get_info:
            if (m.body.size() != device_info_size) {
                refuse(h, err_inval, out);
                return;
            }
            tenant_forward(m, {m.body.begin(), m.body.end()}, base, out);
            return;
        case Command::device_get_region_info: {
            auto req = decode_region_info_request(m.body);
            if (!req) {
                refuse(h, err_inval, out);
                return;
            }
            auto p = base;
            p.region = req->index;
            tenant_forward(m, {m.body.begin(), m.body.end()}, p, out);
            return;
        }
        case Command::device_get_irq_info: {
            if (m.body.size() != irq_info_size ||
                le32_at(m.body, irq_info_index_offset) >= irq_index_count) {
                refuse(h, err_inval, out);
                return;
            }
            auto p = base;
            p.region = le32_at(m.body, irq_info_index_offset);
            tenant_forward(m, {m.body.begin(), m.body.end()}, p, out);
            return;
        }
        case Command::device_reset:
            if (!m.body.empty()) {
                refuse(h, err_inval, out);
                return;
            }
            tenant_forward(m, {}, base, out);
            return;
        default:
            // IO fds (no ioeventfds in phase 1), migration and DMA logging (no
            // live migration of a tenant with emulated drives yet), multi-write,
            // and server-to-client commands.
            refuse(h, err_notsup, out);
            return;
    }
}

auto RelaySession::tenant_dma_map(const Message& m, std::vector<ReceivedFd> fds, Output& out)
    -> void {
    const auto& h = m.header;
    auto map = decode_dma_map(m.body);
    if (!map) {
        refuse(h, err_inval, out);
        return;
    }
    // The tenant's RAM is always file-backed: a map with no fd, or with an
    // fd that is not one of its windows, would point the storage VM at
    // memory that is not the tenant's.
    const auto hit = fds.size() == 1
                         ? _config.windows.resolve(fds.front().file, map->offset, map->size)
                         : std::nullopt;
    if (!hit) {
        out.faults.push_back(Fault::foreign_dma_map);
        refuse(h, err_perm, out);
        return;
    }
    const auto end = map->addr + map->size;
    auto next = _maps.lower_bound(map->addr);
    const bool overlaps_next = next != _maps.end() && next->first < end;
    const bool overlaps_prev =
        next != _maps.begin() &&
        std::prev(next)->first + std::prev(next)->second.map.size > map->addr;
    if (overlaps_next || overlaps_prev) {
        refuse(h, err_exist, out);
        return;
    }
    DmaMap rewritten = *map;
    rewritten.offset = hit->offset;
    _maps.emplace(map->addr, Mapping{.map = rewritten, .window = hit->window});
    // The fd itself is not needed past this point: the storage VM reaches
    // the memory through its window, so it closes when `fds` goes.
    tenant_forward(m, encode_dma_map_window(rewritten, hit->window),
                   Pending{.cmd = h.cmd, .offset = map->addr}, out);
}

auto RelaySession::tenant_dma_unmap(const Message& m, Output& out) -> void {
    const auto& h = m.header;
    auto unmap = decode_dma_unmap(m.body);
    if (!unmap) {
        refuse(h, err_inval, out);
        return;
    }
    const auto it = _maps.find(unmap->addr);
    if (it == _maps.end() || it->second.map.size != unmap->size) {
        refuse(h, err_noent, out);
        return;
    }
    _maps.erase(it);
    tenant_forward(m, encode_dma_unmap(*unmap), Pending{.cmd = h.cmd}, out);
}

auto RelaySession::tenant_set_irqs(const Message& m, std::vector<ReceivedFd> fds, Output& out)
    -> void {
    const auto& h = m.header;
    auto set = decode_irq_set(m.body);
    if (!set) {
        refuse(h, err_inval, out);
        return;
    }
    if (set->is_eventfd()) {
        if ((set->flags & irq_action_trigger) == 0 || fds.size() != set->count) {
            refuse(h, err_inval, out);
            return;
        }
        std::vector<std::uint32_t> slots;
        slots.reserve(set->count);
        auto& vectors = _irqs.at(set->index);
        for (std::uint32_t i = 0; i < set->count; ++i) {
            const auto vector = set->start + i;
            vectors.insert_or_assign(vector, std::move(fds[i].fd));
            slots.push_back(notify_slot(set->index, vector));
        }
        tenant_forward(m, encode_irq_set_slots(*set, slots), Pending{.cmd = h.cmd}, out);
        if (set->index == msix_index) {
            // The storage VM has these on notify frames now; the new
            // irqfds are offered for wiring. Away, storage_up offers them.
            forget_direct(set->start, set->count);
            if (_state == State::connected) {
                offer_direct(set->start, set->count, out);
            }
        }
        return;
    }
    if (!fds.empty()) {
        refuse(h, err_inval, out);
        return;
    }
    if ((set->flags & irq_data_none) != 0 && (set->flags & irq_action_trigger) != 0 &&
        set->count == 0) {
        _irqs.at(set->index).clear();  // the whole index disabled
        if (set->index == msix_index) {
            forget_direct(0, max_irq_vectors);
        }
    }
    tenant_forward(m, encode_irq_set(*set), Pending{.cmd = h.cmd}, out);
}

auto RelaySession::tenant_region_access(const Message& m, Output& out) -> void {
    const auto& h = m.header;
    const bool write = static_cast<Command>(h.cmd) == Command::region_write;
    auto access =
        decode_region_access(m.body, write ? AccessKind::write_request : AccessKind::read_request);
    if (!access) {
        refuse(h, err_inval, out);
        return;
    }
    if (write && access->region == bar0_region) {
        note_bar0(access->offset, access->data, true);
        if (_state == State::away) {
            away_bar0_write(access->offset, access->data);
        }
    }
    if (write && access->region == config_region && _state == State::away) {
        if (_queued_config.size() >= max_queued_config_writes) {
            refuse(h, err_again, out);
            return;
        }
        _queued_config.emplace_back(
            access->offset, std::vector<std::byte>{access->data.begin(), access->data.end()});
    }
    tenant_forward(m, {m.body.begin(), m.body.end()},
                   Pending{.cmd = h.cmd,
                           .offset = access->offset,
                           .region = access->region,
                           .count = access->count},
                   out);
}

auto RelaySession::tenant_forward(const Message& m, std::vector<std::byte> body, Pending p,
                                  Output& out) -> void {
    if (_state == State::away) {
        away_answer(m.header, p, out);
        return;
    }
    if (!m.header.no_reply()) {
        _pending.insert_or_assign(m.header.msg_id, p);
    }
    out.to_storage.push_back(build_message(m.header, body));
}

// --- Storage VM side --------------------------------------------------------------

auto RelaySession::from_storage(std::span<const std::byte> message) -> Output {
    Output out;
    if (_state == State::away) {
        return out;  // a connection the relay has already given up on
    }
    auto m = decode_message(message);
    if (!m) {
        bad_storage(out);
        return out;
    }
    if (!m->header.is_reply()) {
        const auto cmd = static_cast<Command>(m->header.cmd);
        if (cmd == Command::dma_read || cmd == Command::dma_write) {
            // Every DMA goes through a window; the relay never touches
            // tenant memory for the storage VM.
            if (!m->header.no_reply()) {
                out.to_storage.push_back(error_reply(m->header.msg_id, m->header.cmd, err_perm));
            }
            return out;
        }
        bad_storage(out);
        return out;
    }
    storage_reply(*m, out);
    return out;
}

auto RelaySession::storage_reply(const Message& m, Output& out) -> void {
    const auto& h = m.header;
    const auto it = _pending.find(h.msg_id);
    if (it == _pending.end() || it->second.cmd != h.cmd) {
        bad_storage(out);
        return;
    }
    const Pending p = it->second;
    if (h.is_error()) {
        if (!m.body.empty()) {
            bad_storage(out);
            return;
        }
        _pending.erase(it);
        if (p.internal) {
            out.faults.push_back(Fault::replay_refused);
            out.drop_storage = true;
            go_away(out);
            return;
        }
        if (static_cast<Command>(p.cmd) == Command::dma_map) {
            _maps.erase(p.offset);
        }
        out.to_tenant.push_back(TenantMessage{.bytes = error_reply(h.msg_id, h.cmd, h.error_no)});
        return;
    }

    std::vector<std::byte> body{m.body.begin(), m.body.end()};
    bool doorbell = false;
    bool ok = true;
    switch (static_cast<Command>(p.cmd)) {
        case Command::version:
            ok = m.body.size() >= version_min_size;
            break;
        case Command::dma_map:
        case Command::device_set_irqs:
        case Command::device_reset:
            ok = m.body.empty();
            break;
        case Command::dma_unmap:
            ok = m.body.empty() || decode_dma_unmap(m.body).has_value();
            break;
        case Command::device_get_info:
            ok = m.body.size() == device_info_size;
            if (ok) {
                _device_info = body;
            }
            break;
        case Command::device_get_irq_info:
            ok = m.body.size() == irq_info_size &&
                 le32_at(m.body, irq_info_index_offset) == p.region;
            if (ok) {
                _irq_info.insert_or_assign(p.region, body);
            }
            break;
        case Command::region_read: {
            auto a = decode_region_access(m.body, AccessKind::read_reply);
            ok = a && a->offset == p.offset && a->region == p.region && a->count == p.count;
            if (ok && a->region == bar0_region) {
                note_bar0(a->offset, a->data, false);
            } else if (ok && a->region == config_region) {
                note_config(a->offset, a->data);
            }
            break;
        }
        case Command::region_write: {
            auto a = decode_region_access(m.body, AccessKind::write_reply);
            ok = a && a->offset == p.offset && a->region == p.region && a->count == p.count;
            break;
        }
        case Command::device_get_region_info: {
            auto info = decode_region_info_reply(m.body);
            ok = info && info->index == p.region;
            if (!ok) {
                break;
            }
            const bool probe =
                m.body.size() == region_info_size && (info->flags & region_flag_caps) != 0;
            if (probe) {
                break;  // "argsz too small": no caps to rewrite, nothing to cache
            }
            const bool fits = std::ranges::all_of(info->sparse, [&](const SparseArea& a) {
                return a.offset + a.size <= _config.doorbell_size;
            });
            // NVMe's doorbells are in BAR0, virtio-blk's notification
            // area in BAR4; a controller is one or the other, so the
            // first of them offered is the doorbell region for good.
            const bool candidate = info->index == bar0_region || info->index == bar4_region;
            const bool region_ok =
                candidate && _doorbell_region.value_or(info->index) == info->index;
            if ((info->flags & region_flag_mmap) != 0 && region_ok && !info->sparse.empty() &&
                _config.doorbell_fd >= 0 && fits) {
                info->offset = 0;  // the doorbell file mirrors the region's layout
                _doorbell_region = info->index;
                doorbell = true;
            } else {
                // No fd crosses vsock: anything else the storage VM offers to
                // mmap is read and written through messages instead.
                info->flags &= ~(region_flag_mmap | region_flag_caps);
                info->cap_offset = 0;
                info->argsz = static_cast<std::uint32_t>(region_info_size);
                info->sparse.clear();
            }
            body = encode_region_info_reply(*info);
            _region_info.insert_or_assign(p.region, CachedInfo{.body = body, .doorbell = doorbell});
            break;
        }
        default:
            ok = false;
            break;
    }
    if (!ok) {
        bad_storage(out);
        return;
    }
    _pending.erase(h.msg_id);
    if (p.internal) {
        if (_state == State::replaying &&
            std::ranges::none_of(_pending, [](const auto& e) { return e.second.internal; })) {
            finish_replay(out);
        }
        return;
    }
    Header reply_header = h;
    reply_header.flags = flag_type_reply;
    out.to_tenant.push_back(TenantMessage{
        .bytes = build_message(reply_header, body),
        .fds = doorbell ? std::vector<int>{_config.doorbell_fd} : std::vector<int>{}});
}

auto RelaySession::bad_storage(Output& out) -> void {
    out.faults.push_back(Fault::bad_storage_message);
    out.drop_storage = true;
    go_away(out);
}

auto RelaySession::storage_down() -> Output {
    Output out;
    go_away(out);
    return out;
}

auto RelaySession::go_away(Output& out) -> void {
    _state = State::away;
    // The notify device went with the storage VM: storage_up offers every
    // vector again.
    forget_direct(0, max_irq_vectors);
    auto pending = std::exchange(_pending, {});
    for (const auto& [id, p] : pending) {
        if (!p.internal) {
            away_answer(command_header(id, static_cast<Command>(p.cmd)), p, out);
        }
    }
    // Messages held during a replay are answered as if the storage VM had
    // been away when they came.
    auto held = std::exchange(_held, {});
    for (auto& msg : held) {
        auto m = decode_message(msg.bytes);
        if (m) {
            handle_tenant(*m, std::move(msg.fds), out);
        }
    }
}

auto RelaySession::storage_up() -> Output {
    Output out;
    if (_state != State::away) {
        return out;
    }
    if (_held_version) {
        // The tenant's first VERSION came before any storage VM did.
        _state = State::connected;
        auto bytes = *std::exchange(_held_version, std::nullopt);
        auto m = decode_message(bytes);
        if (m) {
            tenant_forward(*m, {m->body.begin(), m->body.end()}, Pending{.cmd = m->header.cmd},
                           out);
        }
        return out;
    }
    if (!_version_body) {
        _state = State::connected;
        return out;
    }

    // A storage VM came back to a tenant that was already talking to one.
    // The storage VM must already have the volume's key (Requirement 7.3):
    // hull calls storage_up only once helm has re-prepared the function.
    _state = State::replaying;
    send_internal(Command::version, *_version_body, {}, out);
    for (const auto& [addr, mapping] : _maps) {
        send_internal(Command::dma_map, encode_dma_map_window(mapping.map, mapping.window),
                      {.offset = addr}, out);
    }
    for (std::uint32_t index = 0; index < irq_index_count; ++index) {
        const auto& vectors = _irqs.at(index);
        auto it = vectors.begin();
        while (it != vectors.end()) {
            const auto start = it->first;
            std::vector<std::uint32_t> slots;
            auto vector = start;
            while (it != vectors.end() && it->first == vector) {
                slots.push_back(notify_slot(index, vector));
                ++it;
                ++vector;
            }
            const IrqSet set{.flags = irq_data_eventfd | irq_action_trigger,
                             .index = index,
                             .start = start,
                             .count = static_cast<std::uint32_t>(slots.size())};
            send_internal(Command::device_set_irqs, encode_irq_set_slots(set, slots), {}, out);
        }
    }
    // A new storage VM's notify device has nothing wired.
    offer_direct(0, direct_vectors, out);
    for (const auto& [offset, data] : std::exchange(_queued_config, {})) {
        send_internal(Command::region_write,
                      encode_region_access(offset, config_region,
                                           static_cast<std::uint32_t>(data.size()), data),
                      {.offset = offset,
                       .region = config_region,
                       .count = static_cast<std::uint32_t>(data.size())},
                      out);
    }
    if ((shadow_register(nvme_cc, 4) & cc_enable) != 0) {
        constexpr std::array<std::pair<std::size_t, std::size_t>, 4> registers{
            {{nvme_aqa, 4}, {nvme_asq, 8}, {nvme_acq, 8}, {nvme_cc, 4}}};
        for (const auto& [offset, width] : registers) {
            const std::span<const std::byte> data{_shadow.data() + offset, width};
            send_internal(
                Command::region_write,
                encode_region_access(offset, bar0_region, static_cast<std::uint32_t>(width), data),
                {.offset = offset,
                 .region = bar0_region,
                 .count = static_cast<std::uint32_t>(width)},
                out);
        }
    }
    return out;
}

auto RelaySession::finish_replay(Output& out) -> void {
    _state = State::connected;
    auto held = std::exchange(_held, {});
    for (auto& msg : held) {
        auto m = decode_message(msg.bytes);
        if (m) {
            handle_tenant(*m, std::move(msg.fds), out);
        }
    }
}

auto RelaySession::send_internal(Command cmd, std::vector<std::byte> body, Pending p, Output& out)
    -> void {
    while (_pending.contains(_next_internal_id)) {
        ++_next_internal_id;
    }
    const auto id = _next_internal_id++;
    p.cmd = static_cast<std::uint16_t>(cmd);
    p.internal = true;
    _pending.insert_or_assign(id, p);
    out.to_storage.push_back(build_message(command_header(id, cmd), body));
}

// --- Direct interrupts -----------------------------------------------------------

auto RelaySession::offer_direct(std::uint32_t start, std::uint32_t count, Output& out) -> void {
    if (!_config.direct || start >= direct_vectors) {
        return;
    }
    const auto& vectors = _irqs.at(msix_index);
    const auto end = std::min(direct_vectors, start + std::min(count, direct_vectors));
    IrqWire wire;
    const auto flush = [&out, &wire] {
        if (!wire.fds.empty()) {
            out.irq_wires.push_back(std::move(wire));
        }
        wire = IrqWire{};
    };
    for (auto vector = start; vector < end; ++vector) {
        const auto it = vectors.find(vector);
        if (it == vectors.end() || it->second.get() < 0) {
            flush();
            continue;
        }
        if (wire.fds.empty()) {
            wire.generation = ++_next_generation;
            wire.start = vector;
        }
        _wire_generation.insert_or_assign(vector, wire.generation);
        wire.fds.push_back(it->second.get());
    }
    flush();
}

auto RelaySession::forget_direct(std::uint32_t start, std::uint32_t count) -> void {
    const auto end = start + std::min(count, max_irq_vectors);
    for (auto it = _wire_generation.lower_bound(start);
         it != _wire_generation.end() && it->first < end;) {
        _direct_on.erase(it->first);
        it = _wire_generation.erase(it);
    }
}

auto RelaySession::irqs_wired(std::uint32_t generation, bool ok) -> Output {
    Output out;
    if (!ok || _state == State::away) {
        return out;  // those vectors stay on notify frames
    }
    const auto& vectors = _irqs.at(msix_index);
    std::vector<std::uint32_t> ready;
    for (const auto& [vector, g] : _wire_generation) {
        if (g == generation && !_direct_on.contains(vector) && vectors.contains(vector)) {
            ready.push_back(vector);
        }
    }
    std::size_t i = 0;
    while (i < ready.size()) {
        const auto start = ready[i];
        std::vector<std::uint32_t> slots;
        while (i < ready.size() && ready[i] == start + slots.size()) {
            slots.push_back(notify_slot(msix_index, ready[i]) | irq_slot_direct);
            _direct_on.insert(ready[i]);
            ++i;
        }
        const IrqSet set{.flags = irq_data_eventfd | irq_action_trigger,
                         .index = msix_index,
                         .start = start,
                         .count = static_cast<std::uint32_t>(slots.size())};
        send_internal(Command::device_set_irqs, encode_irq_set_slots(set, slots), {}, out);
    }
    return out;
}

// --- Answers while away ---------------------------------------------------------

auto RelaySession::away_answer(const Header& h, const Pending& p, Output& out) -> void {
    if (h.no_reply()) {
        return;
    }
    switch (static_cast<Command>(p.cmd)) {
        case Command::dma_map:
        case Command::dma_unmap:
        case Command::device_set_irqs:
            reply(h, {}, out);  // the tables already hold it; replayed on return
            return;
        case Command::device_reset: {
            const auto csts = shadow_register(nvme_csts, 4) & ~(csts_ready | csts_shst_mask);
            set_shadow(nvme_cc, 4, 0);
            set_shadow(nvme_csts, 4, csts);
            reply(h, {}, out);
            return;
        }
        case Command::device_get_info:
            if (_device_info) {
                reply(h, *_device_info, out);
                return;
            }
            break;
        case Command::device_get_region_info:
            if (auto it = _region_info.find(p.region); it != _region_info.end()) {
                reply(h, it->second.body, out, it->second.doorbell);
                return;
            }
            break;
        case Command::device_get_irq_info:
            if (auto it = _irq_info.find(p.region); it != _irq_info.end()) {
                reply(h, it->second, out);
                return;
            }
            break;
        case Command::region_read: {
            std::vector<std::byte> data;
            if (p.region == bar0_region) {
                data = read_bar0(p.offset, p.count);
            } else if (p.region == config_region) {
                data = read_config(p.offset, p.count);
            } else {
                data.assign(p.count, std::byte{0});
            }
            reply(h, encode_region_access(p.offset, p.region, p.count, data), out);
            return;
        }
        case Command::region_write:
            reply(h, encode_region_access(p.offset, p.region, p.count, {}), out);
            return;
        default:
            break;
    }
    refuse(h, err_again, out);
}

auto RelaySession::reply(const Header& request, std::span<const std::byte> body, Output& out,
                         bool doorbell) -> void {
    if (request.no_reply()) {
        return;
    }
    const Header h{.msg_id = request.msg_id, .cmd = request.cmd, .flags = flag_type_reply};
    out.to_tenant.push_back(TenantMessage{
        .bytes = build_message(h, body),
        .fds = doorbell ? std::vector<int>{_config.doorbell_fd} : std::vector<int>{}});
}

auto RelaySession::refuse(const Header& request, std::uint32_t error_no, Output& out) -> void {
    if (request.no_reply()) {
        return;
    }
    out.to_tenant.push_back(
        TenantMessage{.bytes = error_reply(request.msg_id, request.cmd, error_no)});
}

// --- Shadow ---------------------------------------------------------------------

auto RelaySession::note_bar0(std::uint64_t offset, std::span<const std::byte> bytes,
                             bool tenant_write) -> void {
    const auto o = overlap(offset, bytes.size(), 0, shadow_size);
    if (!o) {
        return;
    }
    for (std::size_t i = 0; i < o->length; ++i) {
        const auto reg = o->in_range + i;
        // CAP and VS are read-only, and CSTS bits are status (NSSRO is
        // write-1-to-clear): a tenant's write does not set them.
        if (tenant_write && (reg < nvme_cc || (reg >= nvme_csts && reg < nvme_csts + 4))) {
            continue;
        }
        _shadow.at(reg) = bytes[o->in_access + i];
    }
}

auto RelaySession::note_config(std::uint64_t offset, std::span<const std::byte> bytes) -> void {
    const auto o = overlap(offset, bytes.size(), 0, config_space_size);
    if (!o) {
        return;
    }
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(o->in_access), o->length,
                _config_cache.begin() + static_cast<std::ptrdiff_t>(o->in_range));
}

auto RelaySession::away_bar0_write(std::uint64_t offset, std::span<const std::byte> bytes) -> void {
    if (!touches(offset, bytes.size(), nvme_cc, 4)) {
        return;
    }
    // Let a resetting or shutting-down driver see its controller go idle,
    // so it gets as far as re-enabling and waiting for ready.
    const auto cc = shadow_register(nvme_cc, 4);
    auto csts = shadow_register(nvme_csts, 4);
    if ((cc & cc_enable) == 0) {
        csts &= ~std::uint64_t{csts_ready};
    }
    if ((cc & cc_shn_mask) != 0) {
        csts = (csts & ~std::uint64_t{csts_shst_mask}) | csts_shst_complete;
    }
    set_shadow(nvme_csts, 4, csts);
}

auto RelaySession::read_bar0(std::uint64_t offset, std::uint32_t count) const
    -> std::vector<std::byte> {
    auto regs = _shadow;
    // Controller fatal status: the driver resets the controller.
    regs.at(nvme_csts) |= static_cast<std::byte>(csts_cfs);
    std::vector<std::byte> data(count, std::byte{0});
    if (const auto o = overlap(offset, count, 0, shadow_size)) {
        std::copy_n(regs.begin() + static_cast<std::ptrdiff_t>(o->in_range), o->length,
                    data.begin() + static_cast<std::ptrdiff_t>(o->in_access));
    }
    return data;
}

auto RelaySession::read_config(std::uint64_t offset, std::uint32_t count) const
    -> std::vector<std::byte> {
    std::vector<std::byte> data(count, config_unread);
    if (const auto o = overlap(offset, count, 0, config_space_size)) {
        std::copy_n(_config_cache.begin() + static_cast<std::ptrdiff_t>(o->in_range), o->length,
                    data.begin() + static_cast<std::ptrdiff_t>(o->in_access));
    }
    return data;
}

auto RelaySession::shadow_register(std::size_t offset, std::size_t width) const noexcept
    -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < width && offset + i < shadow_size; ++i) {
        v |= std::to_integer<std::uint64_t>(_shadow[offset + i]) << (8 * i);
    }
    return v;
}

auto RelaySession::set_shadow(std::size_t offset, std::size_t width, std::uint64_t value) -> void {
    for (std::size_t i = 0; i < width && offset + i < shadow_size; ++i) {
        _shadow[offset + i] = static_cast<std::byte>((value >> (8 * i)) & 0xFF);
    }
}

auto RelaySession::irq_fd(std::uint32_t slot) const noexcept -> int {
    slot &= ~irq_slot_direct;  // a frame for a direct slot: the storage VM had no doorbell
    const auto index = slot >> 16U;
    if (index >= irq_index_count) {
        return -1;
    }
    const auto& vectors = _irqs[index];
    const auto it = vectors.find(slot & 0xFFFFU);
    return it == vectors.end() ? -1 : it->second.get();
}

}  // namespace ak::hull::storage_relay
