// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/vfio_user_wire.hpp"

#include <limits>

#include "common/wire.hpp"

namespace ak::hull::storage_relay {

namespace {

using wire::Reader;
using wire::Writer;

constexpr std::uint32_t known_flags = flag_type_mask | flag_no_reply | flag_error;
constexpr std::uint32_t irq_data_mask = irq_data_none | irq_data_bool | irq_data_eventfd;
constexpr std::uint32_t irq_action_mask_all =
    irq_action_mask | irq_action_unmask | irq_action_trigger;
constexpr std::size_t sparse_cap_header_size = 16;  // id, version, next, nr_areas, reserved
constexpr std::size_t sparse_area_size = 16;

// Moves a read field into `out`; false if the reader ran out.
template<typename T> auto take(std::expected<T, wire::WireError> v, T& out) noexcept -> bool {
    if (!v) {
        return false;
    }
    out = *v;
    return true;
}

auto is_aligned(std::uint64_t v) noexcept -> bool {
    return v % page_size == 0;
}

auto wraps(std::uint64_t base, std::uint64_t size) noexcept -> bool {
    return size > std::numeric_limits<std::uint64_t>::max() - base;
}

auto single_bit(std::uint32_t v) noexcept -> bool {
    return v != 0 && (v & (v - 1)) == 0;
}

}  // namespace

auto to_string(WireError e) noexcept -> const char* {
    switch (e) {
        case WireError::truncated:
            return "truncated";
        case WireError::bad_size:
            return "bad size";
        case WireError::too_large:
            return "too large";
        case WireError::bad_flags:
            return "bad flags";
        case WireError::bad_argsz:
            return "bad argsz";
        case WireError::bad_body:
            return "bad body";
    }
    return "unknown";
}

auto decode_header(std::span<const std::byte> bytes) -> std::expected<Header, WireError> {
    Reader r{bytes};
    Header h;
    if (!(take(r.le16(), h.msg_id) && take(r.le16(), h.cmd) && take(r.le32(), h.size) &&
          take(r.le32(), h.flags) && take(r.le32(), h.error_no))) {
        return std::unexpected(WireError::truncated);
    }
    if (h.size < header_size) {
        return std::unexpected(WireError::bad_size);
    }
    if (h.size > max_message_size) {
        return std::unexpected(WireError::too_large);
    }
    const auto type = h.flags & flag_type_mask;
    if ((h.flags & ~known_flags) != 0 || (type != flag_type_command && type != flag_type_reply) ||
        (type == flag_type_command && (h.flags & flag_error) != 0) ||
        (type == flag_type_reply && (h.flags & flag_no_reply) != 0)) {
        return std::unexpected(WireError::bad_flags);
    }
    return h;
}

auto encode_header(const Header& h) -> std::array<std::byte, header_size> {
    std::array<std::byte, header_size> out{};
    wire::SpanWriter w{out};
    (void)w.write(h.msg_id, wire::Order::little);
    (void)w.write(h.cmd, wire::Order::little);
    (void)w.write(h.size, wire::Order::little);
    (void)w.write(h.flags, wire::Order::little);
    (void)w.write(h.error_no, wire::Order::little);
    return out;
}

auto message_size(std::span<const std::byte> stream) -> std::expected<std::size_t, WireError> {
    if (stream.size() < header_size) {
        return 0;
    }
    auto h = decode_header(stream.first(header_size));
    if (!h) {
        return std::unexpected(h.error());
    }
    return h->size;
}

auto decode_message(std::span<const std::byte> bytes) -> std::expected<Message, WireError> {
    auto h = decode_header(bytes);
    if (!h) {
        return std::unexpected(h.error());
    }
    if (h->size != bytes.size()) {
        return std::unexpected(WireError::bad_size);
    }
    return Message{.header = *h, .body = bytes.subspan(header_size)};
}

auto build_message(Header h, std::span<const std::byte> body) -> std::vector<std::byte> {
    h.size = static_cast<std::uint32_t>(header_size + body.size());
    const auto head = encode_header(h);
    std::vector<std::byte> out;
    out.reserve(h.size);
    out.insert(out.end(), head.begin(), head.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

auto error_reply(std::uint16_t msg_id, std::uint16_t cmd, std::uint32_t error_no)
    -> std::vector<std::byte> {
    return build_message(Header{.msg_id = msg_id,
                                .cmd = cmd,
                                .flags = flag_type_reply | flag_error,
                                .error_no = error_no},
                         {});
}

// --- DMA --------------------------------------------------------------------

auto decode_dma_map(std::span<const std::byte> body) -> std::expected<DmaMap, WireError> {
    if (body.size() != dma_map_size) {
        return std::unexpected(body.size() < dma_map_size ? WireError::truncated
                                                          : WireError::bad_argsz);
    }
    Reader r{body};
    std::uint32_t argsz{};
    DmaMap m;
    if (!(take(r.le32(), argsz) && take(r.le32(), m.flags) && take(r.le64(), m.offset) &&
          take(r.le64(), m.addr) && take(r.le64(), m.size))) {
        return std::unexpected(WireError::truncated);
    }
    if (argsz != dma_map_size) {
        return std::unexpected(WireError::bad_argsz);
    }
    if ((m.flags & ~(dma_flag_read | dma_flag_write)) != 0) {
        return std::unexpected(WireError::bad_flags);
    }
    if (m.size == 0 || !is_aligned(m.offset) || !is_aligned(m.addr) || !is_aligned(m.size) ||
        wraps(m.offset, m.size) || wraps(m.addr, m.size)) {
        return std::unexpected(WireError::bad_body);
    }
    return m;
}

auto encode_dma_map_window(const DmaMap& m, std::uint32_t window) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    Writer w{out};
    w.le32(static_cast<std::uint32_t>(dma_map_window_size));
    w.le32(m.flags | dma_flag_window);
    w.le64(m.offset);
    w.le64(m.addr);
    w.le64(m.size);
    w.le32(window);
    w.le32(0);
    return out;
}

auto decode_dma_unmap(std::span<const std::byte> body) -> std::expected<DmaUnmap, WireError> {
    if (body.size() != dma_unmap_size) {
        return std::unexpected(body.size() < dma_unmap_size ? WireError::truncated
                                                            : WireError::bad_argsz);
    }
    Reader r{body};
    std::uint32_t argsz{};
    DmaUnmap u;
    if (!(take(r.le32(), argsz) && take(r.le32(), u.flags) && take(r.le64(), u.addr) &&
          take(r.le64(), u.size))) {
        return std::unexpected(WireError::truncated);
    }
    if (argsz != dma_unmap_size) {
        return std::unexpected(WireError::bad_argsz);
    }
    if (u.flags != 0) {
        return std::unexpected(WireError::bad_flags);
    }
    if (u.size == 0 || wraps(u.addr, u.size)) {
        return std::unexpected(WireError::bad_body);
    }
    return u;
}

auto encode_dma_unmap(const DmaUnmap& u) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    Writer w{out};
    w.le32(static_cast<std::uint32_t>(dma_unmap_size));
    w.le32(u.flags);
    w.le64(u.addr);
    w.le64(u.size);
    return out;
}

// --- Interrupts ---------------------------------------------------------------

auto decode_irq_set(std::span<const std::byte> body) -> std::expected<IrqSet, WireError> {
    Reader r{body};
    std::uint32_t argsz{};
    IrqSet s;
    if (!(take(r.le32(), argsz) && take(r.le32(), s.flags) && take(r.le32(), s.index) &&
          take(r.le32(), s.start) && take(r.le32(), s.count))) {
        return std::unexpected(WireError::truncated);
    }
    if ((s.flags & ~(irq_data_mask | irq_action_mask_all)) != 0 ||
        !single_bit(s.flags & irq_data_mask) || !single_bit(s.flags & irq_action_mask_all)) {
        return std::unexpected(WireError::bad_flags);
    }
    if (s.index >= irq_index_count || s.start >= max_irq_vectors ||
        s.count > max_irq_vectors - s.start) {
        return std::unexpected(WireError::bad_body);
    }
    // Only DATA_BOOL carries data in vfio-user (a byte per vector).
    const std::size_t data_size = (s.flags & irq_data_bool) != 0 ? s.count : 0;
    if (argsz != irq_set_size + data_size || body.size() != argsz) {
        return std::unexpected(body.size() < irq_set_size + data_size ? WireError::truncated
                                                                      : WireError::bad_argsz);
    }
    if (s.is_eventfd() && s.count == 0) {
        return std::unexpected(WireError::bad_body);  // disabling is DATA_NONE, count 0
    }
    auto data = r.bytes(data_size);
    if (!data) {
        return std::unexpected(WireError::truncated);
    }
    s.data.assign(data->begin(), data->end());
    return s;
}

auto encode_irq_set_slots(const IrqSet& s, std::span<const std::uint32_t> slots)
    -> std::vector<std::byte> {
    std::vector<std::byte> out;
    Writer w{out};
    w.le32(static_cast<std::uint32_t>(irq_set_size + (slots.size() * sizeof(std::uint32_t))));
    w.le32(s.flags);
    w.le32(s.index);
    w.le32(s.start);
    w.le32(static_cast<std::uint32_t>(slots.size()));
    for (auto slot : slots) {
        w.le32(slot);
    }
    return out;
}

auto encode_irq_set(const IrqSet& s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    Writer w{out};
    w.le32(static_cast<std::uint32_t>(irq_set_size + s.data.size()));
    w.le32(s.flags);
    w.le32(s.index);
    w.le32(s.start);
    w.le32(s.count);
    w.bytes(s.data);
    return out;
}

// --- Region access ------------------------------------------------------------

auto decode_region_access(std::span<const std::byte> body, AccessKind kind)
    -> std::expected<RegionAccess, WireError> {
    Reader r{body};
    RegionAccess a;
    if (!(take(r.le64(), a.offset) && take(r.le32(), a.region) && take(r.le32(), a.count))) {
        return std::unexpected(WireError::truncated);
    }
    if (a.count == 0 || a.count > max_data_size || a.region >= max_region_index ||
        wraps(a.offset, a.count)) {
        return std::unexpected(WireError::bad_body);
    }
    const bool has_data = kind == AccessKind::write_request || kind == AccessKind::read_reply;
    const std::size_t want = region_access_size + (has_data ? a.count : 0);
    if (body.size() != want) {
        return std::unexpected(body.size() < want ? WireError::truncated : WireError::bad_size);
    }
    if (has_data) {
        a.data = r.rest();
    }
    return a;
}

auto encode_region_access(std::uint64_t offset, std::uint32_t region, std::uint32_t count,
                          std::span<const std::byte> data) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    Writer w{out};
    w.le64(offset);
    w.le32(region);
    w.le32(count);
    w.bytes(data);
    return out;
}

// --- Region info --------------------------------------------------------------

namespace {

auto decode_region_info_struct(Reader& r) -> std::expected<RegionInfo, WireError> {
    RegionInfo info;
    if (!(take(r.le32(), info.argsz) && take(r.le32(), info.flags) && take(r.le32(), info.index) &&
          take(r.le32(), info.cap_offset) && take(r.le64(), info.size) &&
          take(r.le64(), info.offset))) {
        return std::unexpected(WireError::truncated);
    }
    if (info.index >= max_region_index) {
        return std::unexpected(WireError::bad_body);
    }
    return info;
}

}  // namespace

auto decode_region_info_request(std::span<const std::byte> body)
    -> std::expected<RegionInfo, WireError> {
    if (body.size() != region_info_size) {
        return std::unexpected(body.size() < region_info_size ? WireError::truncated
                                                              : WireError::bad_size);
    }
    Reader r{body};
    auto info = decode_region_info_struct(r);
    if (!info) {
        return info;
    }
    if (info->argsz < region_info_size || info->argsz > max_data_size) {
        return std::unexpected(WireError::bad_argsz);
    }
    return info;
}

auto decode_region_info_reply(std::span<const std::byte> body)
    -> std::expected<RegionInfo, WireError> {
    Reader r{body};
    auto info = decode_region_info_struct(r);
    if (!info) {
        return info;
    }
    if (info->argsz < region_info_size || body.size() > info->argsz) {
        return std::unexpected(WireError::bad_argsz);
    }
    // A reply shorter than argsz says how big a buffer the caps need; it
    // carries no caps, and is passed on as it is.
    if ((info->flags & region_flag_caps) == 0 || body.size() == region_info_size) {
        if ((info->flags & region_flag_caps) == 0 && info->cap_offset != 0) {
            return std::unexpected(WireError::bad_body);
        }
        if (body.size() != region_info_size) {
            return std::unexpected(WireError::bad_size);
        }
        return info;
    }
    if (info->cap_offset < region_info_size ||
        info->cap_offset > body.size() - sparse_cap_header_size) {
        return std::unexpected(WireError::bad_body);
    }
    Reader cap{body.subspan(info->cap_offset)};
    std::uint16_t id{};
    std::uint16_t version{};
    std::uint32_t next{};
    std::uint32_t nr_areas{};
    std::uint32_t reserved{};
    if (!(take(cap.le16(), id) && take(cap.le16(), version) && take(cap.le32(), next) &&
          take(cap.le32(), nr_areas) && take(cap.le32(), reserved))) {
        return std::unexpected(WireError::truncated);
    }
    if (id != cap_sparse_mmap || next != 0 || reserved != 0 || nr_areas == 0 ||
        nr_areas > max_sparse_areas) {
        return std::unexpected(WireError::bad_body);
    }
    const std::size_t cap_end =
        info->cap_offset + sparse_cap_header_size + (std::size_t{nr_areas} * sparse_area_size);
    if (cap_end != body.size()) {
        return std::unexpected(body.size() < cap_end ? WireError::truncated : WireError::bad_size);
    }
    for (std::uint32_t i = 0; i < nr_areas; ++i) {
        SparseArea a;
        if (!(take(cap.le64(), a.offset) && take(cap.le64(), a.size))) {
            return std::unexpected(WireError::truncated);
        }
        if (a.size == 0 || wraps(a.offset, a.size) || a.offset + a.size > info->size) {
            return std::unexpected(WireError::bad_body);
        }
        info->sparse.push_back(a);
    }
    (void)version;
    return info;
}

auto encode_region_info_reply(const RegionInfo& info) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    Writer w{out};
    const bool caps = !info.sparse.empty();
    const auto argsz = caps ? static_cast<std::uint32_t>(region_info_size + sparse_cap_header_size +
                                                         (info.sparse.size() * sparse_area_size))
                            : info.argsz;
    w.le32(argsz);
    w.le32(caps ? (info.flags | region_flag_caps) : info.flags);
    w.le32(info.index);
    w.le32(caps ? static_cast<std::uint32_t>(region_info_size) : info.cap_offset);
    w.le64(info.size);
    w.le64(info.offset);
    if (caps) {
        w.le16(cap_sparse_mmap);
        w.le16(1);
        w.le32(0);
        w.le32(static_cast<std::uint32_t>(info.sparse.size()));
        w.le32(0);
        for (const auto& a : info.sparse) {
            w.le64(a.offset);
            w.le64(a.size);
        }
    }
    return out;
}

}  // namespace ak::hull::storage_relay
