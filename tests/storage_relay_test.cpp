// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ Requirements 3, 4.4, 7.2 and 12.1: the
// relay's vfio-user message checks and rewriting, the window table, the
// notify protocol, the register shadow and the replay after a storage VM
// restart.

#define BOOST_TEST_MODULE storage_relay_test
#include <sys/eventfd.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

#include "common/wire.hpp"
#include "hull/storage_relay/control.hpp"
#include "hull/storage_relay/notify.hpp"
#include "hull/storage_relay/relay_session.hpp"
#include "hull/storage_relay/vfio_user_wire.hpp"
#include "hull/storage_relay/window_table.hpp"
#include "test_support.hpp"

namespace sr = ak::hull::storage_relay;
using ak::test::unit_timeout_seconds;
using Bytes = std::vector<std::byte>;

namespace {

constexpr std::uint64_t mib = std::uint64_t{1} << 20;
constexpr sr::FileId tenant_file{.dev = 0x801, .ino = 42};
constexpr sr::FileId other_file{.dev = 0x801, .ino = 43};
constexpr std::uint32_t window_id = 7;
constexpr int doorbell_fd = 1000;                // borrowed: never closed by the session
constexpr std::uint64_t doorbell_size = 0x4000;  // ak::hull::storage_vm_doorbell_size

auto u32s(std::initializer_list<std::uint32_t> values) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    for (auto v : values) {
        w.le32(v);
    }
    return out;
}

auto command(std::uint16_t id, sr::Command cmd, const Bytes& body = {},
             std::uint32_t flags = sr::flag_type_command) -> Bytes {
    return sr::build_message(
        sr::Header{.msg_id = id, .cmd = static_cast<std::uint16_t>(cmd), .flags = flags}, body);
}

auto reply(std::uint16_t id, sr::Command cmd, const Bytes& body = {}) -> Bytes {
    return sr::build_message(
        sr::Header{
            .msg_id = id, .cmd = static_cast<std::uint16_t>(cmd), .flags = sr::flag_type_reply},
        body);
}

auto dma_map_body(std::uint64_t offset, std::uint64_t addr, std::uint64_t size) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    w.le32(32);
    w.le32(sr::dma_flag_read | sr::dma_flag_write);
    w.le64(offset);
    w.le64(addr);
    w.le64(size);
    return out;
}

auto region_read(std::uint64_t offset, std::uint32_t region, std::uint32_t count) -> Bytes {
    return sr::encode_region_access(offset, region, count, {});
}

auto le_bytes(std::uint64_t v, std::size_t width) -> Bytes {
    Bytes out(width);
    for (std::size_t i = 0; i < width; ++i) {
        out[i] = static_cast<std::byte>((v >> (8 * i)) & 0xFF);
    }
    return out;
}

auto value_of(std::span<const std::byte> bytes) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < bytes.size() && i < 8; ++i) {
        v |= std::to_integer<std::uint64_t>(bytes[i]) << (8 * i);
    }
    return v;
}

auto header_of(const Bytes& msg) -> sr::Header {
    return sr::decode_header(msg).value();
}
auto body_of(const Bytes& msg) -> std::span<const std::byte> {
    return std::span{msg}.subspan(sr::header_size);
}

auto windows() -> sr::WindowTable {
    return sr::WindowTable::make(
               {sr::Window{.file = tenant_file, .size = 64 * mib, .window = window_id}})
        .value();
}

auto make_session() -> sr::RelaySession {
    return sr::RelaySession{sr::SessionConfig{.controller = 3,
                                              .windows = windows(),
                                              .doorbell_fd = doorbell_fd,
                                              .doorbell_size = doorbell_size}};
}

auto one_fd(sr::FileId file, int fd = -1) -> std::vector<sr::ReceivedFd> {
    std::vector<sr::ReceivedFd> fds;
    fds.push_back(sr::ReceivedFd{.fd = sr::Fd{fd}, .file = file});
    return fds;
}

// Brings a session up with a storage VM and through VERSION.
auto connected_session() -> sr::RelaySession {
    auto s = make_session();
    BOOST_TEST(s.storage_up().to_storage.empty());
    const Bytes version = {std::byte{0}, std::byte{0}, std::byte{2}, std::byte{0}};
    auto out = s.from_tenant(command(1, sr::Command::version, version), {});
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    out = s.from_storage(reply(1, sr::Command::version, version));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    return s;
}

auto is_error(const sr::TenantMessage& m, std::uint32_t error_no) -> bool {
    const auto h = header_of(m.bytes);
    return h.is_reply() && h.is_error() && h.error_no == error_no;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(wire)

BOOST_AUTO_TEST_CASE(header_checks, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto msg = command(9, sr::Command::device_reset);
    const auto h = sr::decode_header(msg);
    BOOST_TEST_REQUIRE(h.has_value());
    BOOST_TEST(h->msg_id == 9U);
    BOOST_TEST(h->size == sr::header_size);
    BOOST_TEST(sr::message_size(std::span{msg}.first(10)).value() == 0U);
    BOOST_TEST(sr::message_size(msg).value() == sr::header_size);

    auto with = [](std::uint32_t size, std::uint32_t flags) {
        Bytes b;
        ak::wire::Writer w{b};
        w.le16(1);
        w.le16(13);
        w.le32(size);
        w.le32(flags);
        w.le32(0);
        return b;
    };
    BOOST_TEST((sr::decode_header(with(15, 0)).error() == sr::WireError::bad_size));
    BOOST_TEST(
        (sr::decode_header(with(sr::max_message_size + 1, 0)).error() == sr::WireError::too_large));
    BOOST_TEST((sr::decode_header(with(16, 0x40)).error() == sr::WireError::bad_flags));
    BOOST_TEST((sr::decode_header(with(16, 2)).error() == sr::WireError::bad_flags));
    BOOST_TEST((sr::decode_header(with(16, sr::flag_error)).error() == sr::WireError::bad_flags));
    BOOST_TEST((sr::decode_header(with(16, sr::flag_type_reply | sr::flag_no_reply)).error() ==
                sr::WireError::bad_flags));
    BOOST_TEST((sr::decode_header(Bytes(8)).error() == sr::WireError::truncated));
    // The buffer must be the message, no more.
    auto longer = msg;
    longer.push_back(std::byte{0});
    BOOST_TEST((sr::decode_message(longer).error() == sr::WireError::bad_size));
}

BOOST_AUTO_TEST_CASE(dma_map_checks, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto ok = sr::decode_dma_map(dma_map_body(0x1000, 0x100000, 0x2000));
    BOOST_TEST_REQUIRE(ok.has_value());
    BOOST_TEST(ok->addr == 0x100000U);

    BOOST_TEST(!sr::decode_dma_map(dma_map_body(0x1001, 0, 0x1000)).has_value());
    BOOST_TEST(!sr::decode_dma_map(dma_map_body(0, 0, 0)).has_value());
    BOOST_TEST(!sr::decode_dma_map(dma_map_body(0, 0xFFFFFFFFFFFFF000, 0x2000)).has_value());
    auto flags = dma_map_body(0, 0, 0x1000);
    flags[4] = std::byte{0x04};  // MMAP: not something a client sets
    BOOST_TEST((sr::decode_dma_map(flags).error() == sr::WireError::bad_flags));
    auto argsz = dma_map_body(0, 0, 0x1000);
    argsz[0] = std::byte{40};
    BOOST_TEST((sr::decode_dma_map(argsz).error() == sr::WireError::bad_argsz));

    const auto rewritten = sr::encode_dma_map_window(*ok, window_id);
    BOOST_TEST(rewritten.size() == sr::dma_map_window_size);
    const auto fields = u32s({40, sr::dma_flag_read | sr::dma_flag_write | sr::dma_flag_window});
    BOOST_TEST(std::equal(fields.begin(), fields.end(), rewritten.begin()));
    BOOST_TEST(value_of(std::span{rewritten}.subspan(32, 4)) == window_id);
    BOOST_TEST(value_of(std::span{rewritten}.subspan(36, 4)) == 0U);
}

BOOST_AUTO_TEST_CASE(irq_set_checks, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto eventfd_trigger = sr::irq_data_eventfd | sr::irq_action_trigger;
    BOOST_TEST(sr::decode_irq_set(u32s({20, eventfd_trigger, 2, 0, 4})).has_value());
    BOOST_TEST(!sr::decode_irq_set(u32s({20, eventfd_trigger, 2, 0, 0})).has_value());
    BOOST_TEST(
        !sr::decode_irq_set(u32s({20, eventfd_trigger | sr::irq_data_none, 2, 0, 1})).has_value());
    BOOST_TEST(!sr::decode_irq_set(u32s({20, sr::irq_data_eventfd, 2, 0, 1})).has_value());
    BOOST_TEST(!sr::decode_irq_set(u32s({20, eventfd_trigger, 5, 0, 1})).has_value());
    BOOST_TEST(!sr::decode_irq_set(u32s({20, eventfd_trigger, 2, 2047, 2})).has_value());
    // DATA_BOOL carries a byte per vector.
    auto boolean = u32s({23, sr::irq_data_bool | sr::irq_action_mask, 2, 0, 3});
    boolean.insert(boolean.end(), 3, std::byte{1});
    const auto b = sr::decode_irq_set(boolean);
    BOOST_TEST_REQUIRE(b.has_value());
    BOOST_TEST(b->data.size() == 3U);
    BOOST_TEST(sr::encode_irq_set(*b) == boolean);
    boolean.pop_back();
    BOOST_TEST(!sr::decode_irq_set(boolean).has_value());

    const std::vector<std::uint32_t> slots{sr::notify_slot(2, 0), sr::notify_slot(2, 1)};
    const auto rewritten = sr::encode_irq_set_slots(
        sr::IrqSet{.flags = eventfd_trigger, .index = 2, .count = 2}, slots);
    BOOST_TEST(rewritten == u32s({28, eventfd_trigger, 2, 0, 2, 0x20000, 0x20001}));
}

BOOST_AUTO_TEST_CASE(region_access_checks, *boost::unit_test::timeout(unit_timeout_seconds)) {
    using sr::AccessKind;
    const auto read = region_read(0x1C, 0, 4);
    BOOST_TEST(sr::decode_region_access(read, AccessKind::read_request).has_value());
    BOOST_TEST(!sr::decode_region_access(read, AccessKind::read_reply).has_value());
    BOOST_TEST(
        !sr::decode_region_access(region_read(0, 0, 0), AccessKind::read_request).has_value());
    BOOST_TEST(
        !sr::decode_region_access(region_read(0, 16, 4), AccessKind::read_request).has_value());
    BOOST_TEST(
        !sr::decode_region_access(region_read(0xFFFFFFFFFFFFFFFE, 0, 4), AccessKind::read_request)
             .has_value());
    const Bytes data(4, std::byte{0xAB});
    const auto write = sr::encode_region_access(0x14, 0, 4, data);
    const auto w = sr::decode_region_access(write, AccessKind::write_request);
    BOOST_TEST_REQUIRE(w.has_value());
    BOOST_TEST(w->data.size() == 4U);
    BOOST_TEST(!sr::decode_region_access(std::span{write}.first(19), AccessKind::write_request)
                    .has_value());
}

BOOST_AUTO_TEST_CASE(region_info_reply, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const sr::RegionInfo bar0{
        .argsz = 0,
        .flags = sr::region_flag_read | sr::region_flag_write | sr::region_flag_mmap,
        .index = 0,
        .size = 0x4000,
        .offset = 0x10000,
        .sparse = {{.offset = 0x1000, .size = 0x1000}}};
    const auto bytes = sr::encode_region_info_reply(bar0);
    BOOST_TEST(bytes.size() == 32U + 16U + 16U);
    const auto back = sr::decode_region_info_reply(bytes);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST(back->sparse == bar0.sparse);
    BOOST_TEST((back->flags & sr::region_flag_caps) != 0U);
    BOOST_TEST(sr::encode_region_info_reply(*back) == bytes);

    // An area past the region's end.
    auto beyond = bar0;
    beyond.sparse = {{.offset = 0x3000, .size = 0x2000}};
    BOOST_TEST(!sr::decode_region_info_reply(sr::encode_region_info_reply(beyond)).has_value());
    // A second capability in the chain.
    auto chained = bytes;
    chained[32 + 4] = std::byte{0x40};
    BOOST_TEST(!sr::decode_region_info_reply(chained).has_value());
    // A size probe: CAPS set, only the struct, argsz says how much is needed.
    auto probe = Bytes(bytes.begin(), bytes.begin() + 32);
    BOOST_TEST(sr::decode_region_info_reply(probe).has_value());
    // No caps, but a cap offset.
    sr::RegionInfo plain{.argsz = 32, .flags = sr::region_flag_read, .index = 7, .cap_offset = 32};
    BOOST_TEST(!sr::decode_region_info_reply(sr::encode_region_info_reply(plain)).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(window_table)

BOOST_AUTO_TEST_CASE(resolve_and_round_trip, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto table =
        sr::WindowTable::make({sr::Window{.file = tenant_file, .size = 64 * mib, .window = 7},
                               sr::Window{.file = other_file, .size = 2 * mib, .window = 8}})
            .value();
    const auto hit = table.resolve(other_file, mib, mib);
    BOOST_TEST_REQUIRE(hit.has_value());
    BOOST_TEST(hit->window == 8U);
    BOOST_TEST(hit->offset == mib);
    BOOST_TEST(!table.resolve(other_file, mib, mib + 4096).has_value());
    BOOST_TEST(!table.resolve(other_file, 3 * mib, 4096).has_value());
    BOOST_TEST(!table.resolve({.dev = 1, .ino = 42}, 0, 4096).has_value());

    const auto bytes = sr::encode_window_table(table);
    BOOST_TEST(bytes.size() == 8U + (2U * sr::window_entry_size));
    const auto back = sr::decode_window_table(bytes);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST(std::ranges::equal(back->windows(), table.windows()));
}

BOOST_AUTO_TEST_CASE(refusals, *boost::unit_test::timeout(unit_timeout_seconds)) {
    using sr::WindowError;
    const sr::Window w{.file = tenant_file, .size = mib, .window = 1};
    BOOST_TEST((sr::WindowTable::make({}).error() == WindowError::bad_count));
    BOOST_TEST((sr::WindowTable::make({w, w}).error() == WindowError::duplicate_file));
    BOOST_TEST(
        (sr::WindowTable::make({w, {.file = other_file, .size = mib, .window = 1}}).error() ==
         WindowError::duplicate_id));
    BOOST_TEST((sr::WindowTable::make({{.file = tenant_file, .size = 100, .window = 1}}).error() ==
                WindowError::bad_size));
    BOOST_TEST(
        (sr::WindowTable::make(std::vector<sr::Window>(17, w)).error() == WindowError::bad_count));

    const auto good = sr::encode_window_table(sr::WindowTable::make({w}).value());
    auto trailing = good;
    trailing.push_back(std::byte{0});
    BOOST_TEST((sr::decode_window_table(trailing).error() == WindowError::bad_count));
    BOOST_TEST((sr::decode_window_table(std::span{good}.first(good.size() - 1)).error() ==
                WindowError::truncated));
    auto reserved = good;
    reserved.back() = std::byte{1};
    BOOST_TEST((sr::decode_window_table(reserved).error() == WindowError::reserved_set));
    auto header = good;
    header[2] = std::byte{1};
    BOOST_TEST((sr::decode_window_table(header).error() == WindowError::reserved_set));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(notify)

BOOST_AUTO_TEST_CASE(frames_and_stream, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::vector<sr::NotifyRecord> a{{.controller = 3, .slot = sr::notify_slot(2, 1)},
                                          {.controller = 4, .slot = sr::notify_slot(2, 0)}};
    const std::vector<sr::NotifyRecord> b{{.controller = 3, .slot = sr::notify_slot(2, 5)}};
    const auto fa = sr::encode_notify_frame(a);
    const auto fb = sr::encode_notify_frame(b);
    BOOST_TEST(sr::decode_notify_frame(fa).value() == a);

    Bytes stream = fa;
    stream.insert(stream.end(), fb.begin(), fb.end());
    sr::NotifyReader reader;
    auto first = reader.feed(std::span{stream}.first(7));
    BOOST_TEST_REQUIRE(first.has_value());
    BOOST_TEST(first->empty());
    auto rest = reader.feed(std::span{stream}.subspan(7));
    BOOST_TEST_REQUIRE(rest.has_value());
    BOOST_TEST(rest->size() == 3U);
    BOOST_TEST(((*rest)[2] == b[0]));
    BOOST_TEST(reader.buffered() == 0U);
}

BOOST_AUTO_TEST_CASE(refusals, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST((sr::decode_notify_frame(Bytes(4)).error() == sr::NotifyError::bad_count));
    auto reserved = sr::encode_notify_frame(std::vector<sr::NotifyRecord>{{}});
    reserved[2] = std::byte{1};
    BOOST_TEST((sr::decode_notify_frame(reserved).error() == sr::NotifyError::reserved_set));
    Bytes too_many;
    ak::wire::Writer w{too_many};
    w.le16(static_cast<std::uint16_t>(sr::max_notify_records + 1));
    w.le16(0);
    sr::NotifyReader reader;
    BOOST_TEST(!reader.feed(too_many).has_value());
    // Out of step for good.
    BOOST_TEST(
        !reader.feed(sr::encode_notify_frame(std::vector<sr::NotifyRecord>{{}})).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(session)

BOOST_AUTO_TEST_CASE(dma_map_becomes_a_window, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    auto out = s.from_tenant(command(2, sr::Command::dma_map, dma_map_body(0x200000, 0, 2 * mib)),
                             one_fd(tenant_file));
    BOOST_TEST(out.faults.empty());
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    const auto body = body_of(out.to_storage[0]);
    BOOST_TEST(body.size() == sr::dma_map_window_size);
    BOOST_TEST(value_of(body.subspan(4, 4)) ==
               (sr::dma_flag_read | sr::dma_flag_write | sr::dma_flag_window));
    BOOST_TEST(value_of(body.subspan(8, 8)) == 0x200000U);
    BOOST_TEST(value_of(body.subspan(32, 4)) == window_id);
    BOOST_TEST(s.mapping_count() == 1U);
    out = s.from_storage(reply(2, sr::Command::dma_map));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    BOOST_TEST(!header_of(out.to_tenant[0].bytes).is_error());

    // An overlapping map is refused here.
    out = s.from_tenant(command(3, sr::Command::dma_map, dma_map_body(0, mib, mib)),
                        one_fd(tenant_file));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    BOOST_TEST(is_error(out.to_tenant[0], sr::err_exist));
    BOOST_TEST(out.to_storage.empty());

    // A storage VM's refusal takes the map back out.
    out = s.from_tenant(command(4, sr::Command::dma_map, dma_map_body(0, 4 * mib, mib)),
                        one_fd(tenant_file));
    BOOST_TEST(s.mapping_count() == 2U);
    out = s.from_storage(sr::error_reply(4, 2, 12));
    BOOST_TEST(s.mapping_count() == 1U);
    BOOST_TEST(is_error(out.to_tenant.at(0), 12));

    // Unmap must name a map exactly.
    out = s.from_tenant(
        command(5, sr::Command::dma_unmap, sr::encode_dma_unmap({.addr = 0, .size = mib})), {});
    BOOST_TEST(is_error(out.to_tenant.at(0), sr::err_noent));
    out = s.from_tenant(
        command(6, sr::Command::dma_unmap, sr::encode_dma_unmap({.addr = 0, .size = 2 * mib})), {});
    BOOST_TEST(out.to_storage.size() == 1U);
    BOOST_TEST(s.mapping_count() == 0U);
}

BOOST_AUTO_TEST_CASE(foreign_memory_is_refused, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    const auto body = dma_map_body(0, 0, mib);
    for (const bool with_fd : {true, false}) {
        auto fds = with_fd ? one_fd(other_file) : std::vector<sr::ReceivedFd>{};
        auto out = s.from_tenant(command(2, sr::Command::dma_map, body), std::move(fds));
        BOOST_TEST(out.to_storage.empty());
        BOOST_TEST_REQUIRE(out.faults.size() == 1U);
        BOOST_TEST((out.faults[0] == sr::Fault::foreign_dma_map));
        BOOST_TEST(is_error(out.to_tenant.at(0), sr::err_perm));
    }
    // Past the end of the tenant's own window.
    auto out = s.from_tenant(command(3, sr::Command::dma_map, dma_map_body(63 * mib, 0, 2 * mib)),
                             one_fd(tenant_file));
    BOOST_TEST((out.faults.at(0) == sr::Fault::foreign_dma_map));
    BOOST_TEST(s.mapping_count() == 0U);
}

BOOST_AUTO_TEST_CASE(irq_fds_become_slots, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    const auto flags = sr::irq_data_eventfd | sr::irq_action_trigger;
    std::vector<sr::ReceivedFd> fds;
    std::vector<int> raw;
    for (int i = 0; i < 2; ++i) {
        raw.push_back(::eventfd(0, EFD_CLOEXEC));
        fds.push_back(sr::ReceivedFd{.fd = sr::Fd{raw.back()}});
    }
    auto out = s.from_tenant(command(2, sr::Command::device_set_irqs, u32s({20, flags, 2, 4, 2})),
                             std::move(fds));
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    BOOST_TEST((std::vector<std::byte>(body_of(out.to_storage[0]).begin(),
                                       body_of(out.to_storage[0]).end()) ==
                u32s({28, flags, 2, 4, 2, sr::notify_slot(2, 4), sr::notify_slot(2, 5)})));
    BOOST_TEST(s.irq_fd(sr::notify_slot(2, 4)) == raw[0]);
    BOOST_TEST(s.irq_fd(sr::notify_slot(2, 5)) == raw[1]);
    BOOST_TEST(s.irq_fd(sr::notify_slot(2, 6)) == -1);
    BOOST_TEST(s.irq_fd(sr::notify_slot(9, 4)) == -1);

    // Fewer fds than vectors.
    out = s.from_tenant(command(3, sr::Command::device_set_irqs, u32s({20, flags, 2, 0, 2})), {});
    BOOST_TEST(is_error(out.to_tenant.at(0), sr::err_inval));
    // Disabling the index drops the fds.
    out = s.from_tenant(command(4, sr::Command::device_set_irqs,
                                u32s({20, sr::irq_data_none | sr::irq_action_trigger, 2, 0, 0})),
                        {});
    BOOST_TEST(out.to_storage.size() == 1U);
    BOOST_TEST(s.irq_fd(sr::notify_slot(2, 4)) == -1);
}

BOOST_AUTO_TEST_CASE(doorbells_come_from_hull, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    auto request = [](std::uint32_t index) {
        return sr::encode_region_info_reply({.argsz = 256, .index = index});
    };
    auto out = s.from_tenant(command(2, sr::Command::device_get_region_info, request(0)), {});
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    const sr::RegionInfo bar0{
        .flags = sr::region_flag_read | sr::region_flag_write | sr::region_flag_mmap,
        .index = 0,
        .size = 0x4000,
        .offset = 0x7000,
        .sparse = {{.offset = 0x1000, .size = 0x1000}}};
    out = s.from_storage(
        reply(2, sr::Command::device_get_region_info, sr::encode_region_info_reply(bar0)));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    BOOST_TEST(out.to_tenant[0].fds == std::vector<int>{doorbell_fd});
    auto info = sr::decode_region_info_reply(body_of(out.to_tenant[0].bytes)).value();
    BOOST_TEST(info.offset == 0U);
    BOOST_TEST(info.sparse == bar0.sparse);

    // Any other mmap offer is withdrawn: there is no fd to give. That
    // includes BAR4 once BAR0 has the doorbells.
    out = s.from_tenant(command(3, sr::Command::device_get_region_info, request(4)), {});
    auto bar4 = bar0;
    bar4.index = 4;
    out = s.from_storage(
        reply(3, sr::Command::device_get_region_info, sr::encode_region_info_reply(bar4)));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    BOOST_TEST(out.to_tenant[0].fds.empty());
    info = sr::decode_region_info_reply(body_of(out.to_tenant[0].bytes)).value();
    BOOST_TEST((info.flags & (sr::region_flag_mmap | sr::region_flag_caps)) == 0U);
    BOOST_TEST(info.sparse.empty());

    // A doorbell area bigger than hull's file is withdrawn too.
    out = s.from_tenant(command(4, sr::Command::device_get_region_info, request(0)), {});
    auto big = bar0;
    big.size = 0x8000;
    big.sparse = {{.offset = 0x1000, .size = 0x4000}};
    out = s.from_storage(
        reply(4, sr::Command::device_get_region_info, sr::encode_region_info_reply(big)));
    BOOST_TEST(out.to_tenant.at(0).fds.empty());
}

BOOST_AUTO_TEST_CASE(virtio_doorbells_are_bar4s, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    auto request = [](std::uint32_t index) {
        return sr::encode_region_info_reply({.argsz = 256, .index = index});
    };
    // SPDK's virtio-blk endpoint: BAR4 with its notification area mappable.
    const sr::RegionInfo bar4{
        .flags = sr::region_flag_read | sr::region_flag_write | sr::region_flag_mmap,
        .index = 4,
        .size = 0x4000,
        .offset = 0x9000,
        .sparse = {{.offset = 0x3000, .size = 0x1000}}};
    auto out = s.from_tenant(command(2, sr::Command::device_get_region_info, request(4)), {});
    out = s.from_storage(
        reply(2, sr::Command::device_get_region_info, sr::encode_region_info_reply(bar4)));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    BOOST_TEST(out.to_tenant[0].fds == std::vector<int>{doorbell_fd});
    auto info = sr::decode_region_info_reply(body_of(out.to_tenant[0].bytes)).value();
    BOOST_TEST(info.offset == 0U);
    BOOST_TEST(info.sparse == bar4.sparse);
    // Asked again (a guest driver reloads), the same answer.
    out = s.from_tenant(command(3, sr::Command::device_get_region_info, request(4)), {});
    out = s.from_storage(
        reply(3, sr::Command::device_get_region_info, sr::encode_region_info_reply(bar4)));
    BOOST_TEST(out.to_tenant.at(0).fds == std::vector<int>{doorbell_fd});
    // BAR0 is not a second doorbell region.
    auto bar0 = bar4;
    bar0.index = 0;
    bar0.sparse = {{.offset = 0x1000, .size = 0x1000}};
    out = s.from_tenant(command(4, sr::Command::device_get_region_info, request(0)), {});
    out = s.from_storage(
        reply(4, sr::Command::device_get_region_info, sr::encode_region_info_reply(bar0)));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    BOOST_TEST(out.to_tenant[0].fds.empty());
    info = sr::decode_region_info_reply(body_of(out.to_tenant[0].bytes)).value();
    BOOST_TEST((info.flags & (sr::region_flag_mmap | sr::region_flag_caps)) == 0U);
    // Nor is any other region.
    auto bar2 = bar4;
    bar2.index = 2;
    out = s.from_tenant(command(5, sr::Command::device_get_region_info, request(2)), {});
    out = s.from_storage(
        reply(5, sr::Command::device_get_region_info, sr::encode_region_info_reply(bar2)));
    BOOST_TEST(out.to_tenant.at(0).fds.empty());
}

BOOST_AUTO_TEST_CASE(away_answers_from_the_shadow,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    // CAP, then CSTS ready, as a driver reads them.
    auto out = s.from_tenant(command(2, sr::Command::region_read, region_read(0, 0, 8)), {});
    const auto cap = std::uint64_t{0x0020'0000'3C03'3FFF};
    out = s.from_storage(
        reply(2, sr::Command::region_read, sr::encode_region_access(0, 0, 8, le_bytes(cap, 8))));
    out = s.from_tenant(command(3, sr::Command::region_write,
                                sr::encode_region_access(0x14, 0, 4, le_bytes(0x460001, 4))),
                        {});
    out = s.from_storage(reply(3, sr::Command::region_write, region_read(0x14, 0, 4)));
    out = s.from_tenant(command(4, sr::Command::region_read, region_read(0x1C, 0, 4)), {});
    out = s.from_storage(
        reply(4, sr::Command::region_read, sr::encode_region_access(0x1C, 0, 4, le_bytes(1, 4))));
    // Config space as Cloud Hypervisor reads it at attach.
    out = s.from_tenant(command(5, sr::Command::region_read, region_read(0, 7, 4)), {});
    out = s.from_storage(reply(5, sr::Command::region_read,
                               sr::encode_region_access(0, 7, 4, le_bytes(0x0a541b36, 4))));
    BOOST_TEST(s.shadow_register(sr::nvme_cap, 8) == cap);
    BOOST_TEST(s.shadow_register(sr::nvme_cc, 4) == 0x460001U);

    // A read in flight when the storage VM goes is answered from the shadow.
    out = s.from_tenant(command(6, sr::Command::region_read, region_read(0x1C, 0, 4)), {});
    BOOST_TEST(out.to_storage.size() == 1U);
    out = s.storage_down();
    BOOST_TEST((s.state() == sr::RelaySession::State::away));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    auto access =
        sr::decode_region_access(body_of(out.to_tenant[0].bytes), sr::AccessKind::read_reply)
            .value();
    BOOST_TEST(value_of(access.data) == (sr::csts_ready | sr::csts_cfs));

    // The driver resets: CC.EN=0 clears ready, fatal status stays.
    out = s.from_tenant(command(7, sr::Command::region_write,
                                sr::encode_region_access(0x14, 0, 4, le_bytes(0x460000, 4))),
                        {});
    BOOST_TEST(out.to_storage.empty());
    BOOST_TEST(!header_of(out.to_tenant.at(0).bytes).is_error());
    out = s.from_tenant(command(8, sr::Command::region_read, region_read(0x1C, 0, 4)), {});
    access =
        sr::decode_region_access(body_of(out.to_tenant.at(0).bytes), sr::AccessKind::read_reply)
            .value();
    BOOST_TEST(value_of(access.data) == sr::csts_cfs);
    out = s.from_tenant(command(9, sr::Command::region_read, region_read(0, 0, 8)), {});
    access =
        sr::decode_region_access(body_of(out.to_tenant.at(0).bytes), sr::AccessKind::read_reply)
            .value();
    BOOST_TEST(value_of(access.data) == cap);
    out = s.from_tenant(command(10, sr::Command::region_read, region_read(0, 7, 4)), {});
    access =
        sr::decode_region_access(body_of(out.to_tenant.at(0).bytes), sr::AccessKind::read_reply)
            .value();
    BOOST_TEST(value_of(access.data) == 0x0a541b36U);
}

BOOST_AUTO_TEST_CASE(replay_after_a_restart, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    auto out = s.from_tenant(command(2, sr::Command::dma_map, dma_map_body(0, 0, 2 * mib)),
                             one_fd(tenant_file));
    out = s.from_storage(reply(2, sr::Command::dma_map));
    std::vector<sr::ReceivedFd> fds;
    fds.push_back(sr::ReceivedFd{.fd = sr::Fd{::eventfd(0, EFD_CLOEXEC)}});
    fds.push_back(sr::ReceivedFd{.fd = sr::Fd{::eventfd(0, EFD_CLOEXEC)}});
    const auto flags = sr::irq_data_eventfd | sr::irq_action_trigger;
    out = s.from_tenant(command(3, sr::Command::device_set_irqs, u32s({20, flags, 2, 0, 2})),
                        std::move(fds));
    out = s.from_storage(reply(3, sr::Command::device_set_irqs));
    for (auto [offset, value, width] :
         {std::tuple{0x24U, 0x001F001FULL, 4U}, std::tuple{0x28U, 0x1000000ULL, 8U},
          std::tuple{0x30U, 0x1001000ULL, 8U}, std::tuple{0x14U, 0x460001ULL, 4U}}) {
        out = s.from_tenant(
            command(4, sr::Command::region_write,
                    sr::encode_region_access(offset, 0, width, le_bytes(value, width))),
            {});
        out = s.from_storage(reply(4, sr::Command::region_write, region_read(offset, 0, width)));
    }

    out = s.storage_down();
    // A config write while away is queued for the new storage VM.
    out = s.from_tenant(command(5, sr::Command::region_write,
                                sr::encode_region_access(4, 7, 2, le_bytes(0x0406, 2))),
                        {});
    out = s.storage_up();
    BOOST_TEST((s.state() == sr::RelaySession::State::replaying));
    std::vector<std::uint16_t> cmds;
    for (const auto& m : out.to_storage) {
        cmds.push_back(header_of(m).cmd);
    }
    // VERSION, the map, the vectors, the config write, AQA, ASQ, ACQ, CC.
    BOOST_TEST(cmds == (std::vector<std::uint16_t>{1, 2, 8, 10, 10, 10, 10, 10}));
    BOOST_TEST(value_of(body_of(out.to_storage[1]).subspan(32, 4)) == window_id);
    BOOST_TEST((std::vector<std::byte>(body_of(out.to_storage[2]).begin(),
                                       body_of(out.to_storage[2]).end()) ==
                u32s({28, flags, 2, 0, 2, sr::notify_slot(2, 0), sr::notify_slot(2, 1)})));
    const auto cc =
        sr::decode_region_access(body_of(out.to_storage[7]), sr::AccessKind::write_request).value();
    BOOST_TEST(cc.offset == sr::nvme_cc);
    BOOST_TEST(value_of(cc.data) == 0x460001U);

    // The tenant's messages wait for the replay.
    auto held = s.from_tenant(command(6, sr::Command::region_read, region_read(0x1C, 0, 4)), {});
    BOOST_TEST(held.to_storage.empty());
    BOOST_TEST(held.to_tenant.empty());

    auto replayed = out.to_storage;
    sr::Output last;
    for (const auto& m : replayed) {
        const auto h = header_of(m);
        Bytes body;
        if (h.cmd == static_cast<std::uint16_t>(sr::Command::version)) {
            body = Bytes(body_of(m).begin(), body_of(m).end());
        } else if (h.cmd == static_cast<std::uint16_t>(sr::Command::region_write)) {
            body = Bytes(body_of(m).begin(), body_of(m).begin() + 16);
        }
        last = s.from_storage(reply(h.msg_id, static_cast<sr::Command>(h.cmd), body));
        BOOST_TEST(last.faults.empty());
        BOOST_TEST(last.to_tenant.empty());
    }
    BOOST_TEST((s.state() == sr::RelaySession::State::connected));
    BOOST_TEST_REQUIRE(last.to_storage.size() == 1U);
    BOOST_TEST(header_of(last.to_storage[0]).msg_id == 6U);
}

BOOST_AUTO_TEST_CASE(a_refused_replay_is_a_fault,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    auto out = s.storage_down();
    out = s.storage_up();
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    out = s.from_storage(sr::error_reply(header_of(out.to_storage[0]).msg_id, 1, 22));
    BOOST_TEST((out.faults.at(0) == sr::Fault::replay_refused));
    BOOST_TEST(out.drop_storage);
    BOOST_TEST((s.state() == sr::RelaySession::State::away));
}

BOOST_AUTO_TEST_CASE(version_waits_for_a_storage_vm,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = make_session();
    const Bytes version = {std::byte{0}, std::byte{0}, std::byte{2}, std::byte{0}};
    auto out = s.from_tenant(command(1, sr::Command::version, version), {});
    BOOST_TEST(out.to_storage.empty());
    BOOST_TEST(out.to_tenant.empty());
    out = s.storage_up();
    BOOST_TEST((s.state() == sr::RelaySession::State::connected));
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    out = s.from_storage(reply(1, sr::Command::version, version));
    BOOST_TEST(out.to_tenant.size() == 1U);
    // Only once.
    out = s.from_tenant(command(2, sr::Command::version, version), {});
    BOOST_TEST(is_error(out.to_tenant.at(0), sr::err_inval));
}

BOOST_AUTO_TEST_CASE(untrusted_peers, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = connected_session();
    // A reply nobody asked for.
    auto out = s.from_storage(reply(77, sr::Command::region_read));
    BOOST_TEST((out.faults.at(0) == sr::Fault::bad_storage_message));
    BOOST_TEST(out.drop_storage);

    s = connected_session();
    // A read reply of the wrong length.
    out = s.from_tenant(command(2, sr::Command::region_read, region_read(0, 0, 4)), {});
    out = s.from_storage(
        reply(2, sr::Command::region_read, sr::encode_region_access(0, 0, 8, Bytes(8))));
    BOOST_TEST(out.drop_storage);
    // ... and the tenant still gets an answer, from the shadow.
    BOOST_TEST(out.to_tenant.size() == 1U);

    s = connected_session();
    // The storage VM may not reach tenant memory through the relay.
    out = s.from_storage(command(9, sr::Command::dma_read, Bytes(16)));
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    BOOST_TEST(header_of(out.to_storage[0]).error_no == sr::err_perm);
    BOOST_TEST(!out.drop_storage);

    // A tenant: fds on a message that takes none, unknown commands, a
    // reply, a bad header.
    out = s.from_tenant(command(3, sr::Command::device_reset), one_fd(tenant_file));
    BOOST_TEST(is_error(out.to_tenant.at(0), sr::err_inval));
    out = s.from_tenant(command(4, sr::Command::device_feature, Bytes(8)), {});
    BOOST_TEST(is_error(out.to_tenant.at(0), sr::err_notsup));
    out = s.from_tenant(reply(5, sr::Command::device_reset), {});
    BOOST_TEST(out.drop_tenant);
    out = s.from_tenant(Bytes(16, std::byte{0xFF}), {});
    BOOST_TEST(out.drop_tenant);
    BOOST_TEST((out.faults.at(0) == sr::Fault::bad_tenant_message));
}

BOOST_AUTO_TEST_SUITE_END()

// Direct interrupts (task 12): MSI-X vectors offered to hull for wiring to
// the storage VM's notify device, upgraded to direct slots once wired.
BOOST_AUTO_TEST_SUITE(direct)

namespace {

constexpr auto eventfd_trigger = sr::irq_data_eventfd | sr::irq_action_trigger;

auto direct_session() -> sr::RelaySession {
    sr::RelaySession s{sr::SessionConfig{.controller = 3,
                                         .windows = windows(),
                                         .doorbell_fd = doorbell_fd,
                                         .doorbell_size = doorbell_size,
                                         .direct = true}};
    BOOST_TEST(s.storage_up().to_storage.empty());
    const Bytes version = {std::byte{0}, std::byte{0}, std::byte{2}, std::byte{0}};
    auto out = s.from_tenant(command(1, sr::Command::version, version), {});
    out = s.from_storage(reply(1, sr::Command::version, version));
    BOOST_TEST_REQUIRE(out.to_tenant.size() == 1U);
    return s;
}

// SET_IRQS for MSI-X [start, start + count), each with a new eventfd.
auto set_vectors(sr::RelaySession& s, std::uint16_t id, std::uint32_t start, std::uint32_t count,
                 std::vector<int>& raw) -> sr::Output {
    std::vector<sr::ReceivedFd> fds;
    for (std::uint32_t i = 0; i < count; ++i) {
        raw.push_back(::eventfd(0, EFD_CLOEXEC));
        fds.push_back(sr::ReceivedFd{.fd = sr::Fd{raw.back()}});
    }
    auto out = s.from_tenant(
        command(id, sr::Command::device_set_irqs, u32s({20, eventfd_trigger, 2, start, count})),
        std::move(fds));
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    BOOST_TEST(s.from_storage(reply(id, sr::Command::device_set_irqs)).to_tenant.size() == 1U);
    return out;
}

auto slots_of(const Bytes& msg) -> std::vector<std::uint32_t> {
    const auto body = body_of(msg);
    std::vector<std::uint32_t> slots;
    for (std::size_t at = 20; at + 4 <= body.size(); at += 4) {
        slots.push_back(static_cast<std::uint32_t>(value_of(body.subspan(at, 4))));
    }
    return slots;
}

// Answers every internal message in `out` as the storage VM would.
auto answer(sr::RelaySession& s, const sr::Output& out) -> void {
    for (const auto& m : out.to_storage) {
        const auto h = header_of(m);
        Bytes body;
        if (h.cmd == static_cast<std::uint16_t>(sr::Command::version)) {
            body = Bytes(body_of(m).begin(), body_of(m).end());
        }
        BOOST_TEST(
            s.from_storage(reply(h.msg_id, static_cast<sr::Command>(h.cmd), body)).faults.empty());
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(wired_vectors_become_direct,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = direct_session();
    std::vector<int> raw;
    auto out = set_vectors(s, 2, 0, 3, raw);
    // The storage VM gets plain slots first; hull is offered the irqfds.
    BOOST_TEST((slots_of(out.to_storage[0]) == std::vector<std::uint32_t>{sr::notify_slot(2, 0),
                                                                          sr::notify_slot(2, 1),
                                                                          sr::notify_slot(2, 2)}));
    BOOST_TEST_REQUIRE(out.irq_wires.size() == 1U);
    const auto wire = out.irq_wires[0];
    BOOST_TEST(wire.start == 0U);
    BOOST_TEST(wire.fds == raw);
    BOOST_TEST(s.direct_count() == 0U);

    // Not wired: nothing changes.
    BOOST_TEST(s.irqs_wired(wire.generation, false).to_storage.empty());
    // Wired: one SET_IRQS with the direct bit, the relay's own.
    out = s.irqs_wired(wire.generation, true);
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    BOOST_TEST(header_of(out.to_storage[0]).msg_id >= 0x8000U);
    BOOST_TEST((slots_of(out.to_storage[0]) ==
                std::vector<std::uint32_t>{sr::notify_slot(2, 0) | sr::irq_slot_direct,
                                           sr::notify_slot(2, 1) | sr::irq_slot_direct,
                                           sr::notify_slot(2, 2) | sr::irq_slot_direct}));
    BOOST_TEST(s.direct_count() == 3U);
    answer(s, out);
    // The same answer again upgrades nothing more.
    BOOST_TEST(s.irqs_wired(wire.generation, true).to_storage.empty());
    // A frame for a direct slot (a storage VM with no doorbells) still
    // finds the irqfd.
    BOOST_TEST(s.irq_fd(sr::notify_slot(2, 1) | sr::irq_slot_direct) == raw[1]);
}

BOOST_AUTO_TEST_CASE(a_late_answer_for_an_old_irqfd_is_ignored,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = direct_session();
    std::vector<int> raw;
    const auto first = set_vectors(s, 2, 0, 2, raw).irq_wires.at(0);
    // Vector 1 is set again before hull answers.
    const auto second = set_vectors(s, 3, 1, 1, raw).irq_wires.at(0);
    BOOST_TEST(second.generation != first.generation);
    BOOST_TEST(second.start == 1U);
    auto out = s.irqs_wired(first.generation, true);
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    BOOST_TEST((slots_of(out.to_storage[0]) ==
                std::vector<std::uint32_t>{sr::notify_slot(2, 0) | sr::irq_slot_direct}));
    answer(s, out);
    out = s.irqs_wired(second.generation, true);
    BOOST_TEST_REQUIRE(out.to_storage.size() == 1U);
    BOOST_TEST((slots_of(out.to_storage[0]) ==
                std::vector<std::uint32_t>{sr::notify_slot(2, 1) | sr::irq_slot_direct}));
    answer(s, out);
    BOOST_TEST(s.direct_count() == 2U);

    // Setting a direct vector again puts it back on frames until wired.
    const auto third = set_vectors(s, 4, 0, 1, raw).irq_wires.at(0);
    BOOST_TEST(s.direct_count() == 1U);
    // Disabling the index forgets every offer.
    out = s.from_tenant(command(5, sr::Command::device_set_irqs,
                                u32s({20, sr::irq_data_none | sr::irq_action_trigger, 2, 0, 0})),
                        {});
    BOOST_TEST(s.direct_count() == 0U);
    BOOST_TEST(s.irqs_wired(third.generation, true).to_storage.empty());
}

BOOST_AUTO_TEST_CASE(only_low_msix_vectors_are_offered,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = direct_session();
    std::vector<int> raw;
    auto out = set_vectors(s, 2, sr::direct_vectors - 1, 2, raw);
    BOOST_TEST_REQUIRE(out.irq_wires.size() == 1U);
    BOOST_TEST(out.irq_wires[0].start == sr::direct_vectors - 1);
    BOOST_TEST(out.irq_wires[0].fds.size() == 1U);

    // MSI (index 1) is never offered.
    std::vector<sr::ReceivedFd> fds;
    fds.push_back(sr::ReceivedFd{.fd = sr::Fd{::eventfd(0, EFD_CLOEXEC)}});
    out = s.from_tenant(
        command(3, sr::Command::device_set_irqs, u32s({20, eventfd_trigger, 1, 0, 1})),
        std::move(fds));
    BOOST_TEST(out.irq_wires.empty());

    // Nor anything without direct interrupts.
    auto plain = connected_session();
    raw.clear();
    out = set_vectors(plain, 2, 0, 2, raw);
    BOOST_TEST(out.irq_wires.empty());
}

BOOST_AUTO_TEST_CASE(a_new_storage_vm_is_offered_everything_again,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto s = direct_session();
    std::vector<int> raw;
    const auto wire = set_vectors(s, 2, 0, 2, raw).irq_wires.at(0);
    answer(s, s.irqs_wired(wire.generation, true));
    BOOST_TEST(s.direct_count() == 2U);

    auto out = s.storage_down();
    BOOST_TEST(s.direct_count() == 0U);
    // An answer for the old storage VM is ignored while away.
    BOOST_TEST(s.irqs_wired(wire.generation, true).to_storage.empty());
    out = s.storage_up();
    // The replay gives plain slots, and offers the vectors again.
    const auto set_irqs = std::ranges::find_if(out.to_storage, [](const Bytes& m) {
        return header_of(m).cmd == static_cast<std::uint16_t>(sr::Command::device_set_irqs);
    });
    BOOST_TEST_REQUIRE((set_irqs != out.to_storage.end()));
    BOOST_TEST((slots_of(*set_irqs) ==
                std::vector<std::uint32_t>{sr::notify_slot(2, 0), sr::notify_slot(2, 1)}));
    BOOST_TEST_REQUIRE(out.irq_wires.size() == 1U);
    BOOST_TEST(out.irq_wires[0].generation != wire.generation);
    BOOST_TEST(out.irq_wires[0].fds == raw);
    // Wired during the replay: the upgrade joins it.
    const auto upgrade = s.irqs_wired(out.irq_wires[0].generation, true);
    BOOST_TEST(upgrade.to_storage.size() == 1U);
    answer(s, out);
    BOOST_TEST((s.state() == sr::RelaySession::State::replaying));
    answer(s, upgrade);
    BOOST_TEST((s.state() == sr::RelaySession::State::connected));
    BOOST_TEST(s.direct_count() == 2U);
}

BOOST_AUTO_TEST_CASE(control_frames, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const sr::ControlFrame wire{.type = sr::ControlType::irq_wire,
                                .controller = 7,
                                .generation = 9,
                                .start = 60,
                                .count = 4};
    const auto bytes = sr::encode_control(wire);
    BOOST_TEST(sr::control_fd_count(wire) == 4U);
    BOOST_TEST((sr::decode_control(bytes, 4).value() == wire));
    BOOST_TEST((sr::decode_control(bytes, 3).error() == sr::ControlError::bad_fds));
    auto past = bytes;
    past[12] = std::byte{61};  // start 61 + 4 > 64
    BOOST_TEST((sr::decode_control(past, 4).error() == sr::ControlError::bad_body));
    auto none = bytes;
    none[12] = std::byte{0};
    none[14] = std::byte{0};
    BOOST_TEST((sr::decode_control(none, 0).error() == sr::ControlError::bad_body));

    const sr::ControlFrame wired{
        .type = sr::ControlType::irqs_wired, .controller = 7, .generation = 9, .ok = true};
    auto wb = sr::encode_control(wired);
    BOOST_TEST((sr::decode_control(wb, 0).value() == wired));
    wb[12] = std::byte{2};
    BOOST_TEST((sr::decode_control(wb, 0).error() == sr::ControlError::bad_body));

    const sr::ControlFrame add{.type = sr::ControlType::add_controller,
                               .controller = 2,
                               .doorbell_size = 0x4000,
                               .direct = true,
                               .windows = windows()};
    auto ab = sr::encode_control(add);
    BOOST_TEST((sr::decode_control(ab, 2).value() == add));
    ab[16] = std::byte{3};  // an unknown flag
    BOOST_TEST((sr::decode_control(ab, 2).error() == sr::ControlError::bad_body));
}

BOOST_AUTO_TEST_SUITE_END()
