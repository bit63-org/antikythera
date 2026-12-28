// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-control-plane/ Requirements 5 and 7: OarLink and
// OarEndpoint over both bindings (InProcessBinding, SocketBinding), with
// timeouts, stale responses, noise on the segment, and chunked map updates.

#define BOOST_TEST_MODULE oar_link_test
#include <boost/test/unit_test.hpp>

#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "helm/oar_link.hpp"
#include "proto/edge_group.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/volume_layout.hpp"
#include "test_support.hpp"

namespace ak::helm {

struct ScopedKeyTestAccess {
    static auto make(std::span<const std::byte, volume_key_size> key) -> ScopedKey {
        return ScopedKey{key};
    }
};

}  // namespace ak::helm

namespace mctp = ak::helm::mctp;
namespace oar = ak::helm::oar;
using ak::helm::Binding;
using ak::helm::BindingError;
using ak::helm::CleaningAction;
using ak::helm::FunctionType;
using ak::helm::InProcessBinding;
using ak::helm::LinkAddress;
using ak::helm::LinkConfig;
using ak::helm::LinkErrc;
using ak::helm::OarEndpoint;
using ak::helm::OarHandler;
using ak::helm::OarLink;
using ak::helm::ScopedKey;
using ak::helm::ScopedKeyTestAccess;
using ak::helm::SocketBinding;
using ak::helm::SocketListener;
using ak::test::bytes_of;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

constexpr LinkAddress helm_side{
    .local_addr = 0x08, .peer_addr = 0x10, .local_eid = 0x08, .peer_eid = 0x09};
constexpr std::uint8_t stranger_addr = 0x11;

constexpr auto short_timeout = 50ms;
constexpr auto long_timeout = 5s;
constexpr auto serve_poll = 10ms;

constexpr oar::FunctionNumber sample_fn = 3;
constexpr ak::helm::VmId sample_vm = 42;
constexpr ak::helm::VolumeId sample_volume = 77;
constexpr std::uint8_t key_fill = 0x5C;
constexpr std::uint16_t sample_fault = 12;
constexpr std::uint32_t sample_uptime = 3600;
constexpr std::size_t multi_chunk_frame = 10'000;  // three chunks
constexpr std::size_t big_mtu = mctp::max_packet_payload;
constexpr std::size_t tiny_capacity = 2;
constexpr std::size_t oversized_datagram = mctp::max_packet_size + 10;
constexpr std::uint64_t sample_sectors = 0x20'0000;
constexpr std::size_t wrapped_size = 95;
constexpr std::uint8_t rewrapped_fill = 0x7E;

auto config(std::chrono::milliseconds timeout = long_timeout, std::size_t mtu = mctp::baseline_mtu)
    -> LinkConfig {
    return {.address = helm_side, .mtu = mtu, .timeout = timeout};
}

auto oar_config(std::size_t mtu = mctp::baseline_mtu) -> LinkConfig {
    return {.address = helm_side.reversed(), .mtu = mtu, .timeout = long_timeout};
}

auto sample_key() -> std::array<std::byte, ak::helm::volume_key_size> {
    std::array<std::byte, ak::helm::volume_key_size> k{};
    for (std::size_t i = 0; i < k.size(); ++i) {
        k.at(i) = static_cast<std::byte>(key_fill ^ i);
    }
    return k;
}

auto pattern(std::size_t n) -> std::vector<std::byte> {
    std::vector<std::byte> v(n);
    for (std::size_t i = 0; i < n; ++i) {
        v[i] = static_cast<std::byte>((i * 7) & 0xFF);
    }
    return v;
}

// A data-plane role that records what it was asked and answers with
// `status` (ok unless a test changes it).
class FakeOar final : public OarHandler {
public:
    oar::Status status{oar::Status::ok};
    std::optional<oar::PrepareFunction> prepared;
    std::optional<oar::CleanFunction> cleaned;
    std::optional<oar::DropKey> dropped;
    std::vector<std::byte> key;
    ak::helm::VolumeId key_volume{0};
    std::vector<std::vector<std::byte>> frames;
    std::vector<std::vector<std::byte>> peer_frames;
    std::vector<std::vector<std::byte>> notices;
    std::optional<ak::helm::VolumeId> created;
    std::uint64_t created_sectors{0};
    std::vector<std::byte> created_key;
    std::optional<oar::DeleteVolume> deleted;
    ak::helm::VmId rewrapped_owner{0};
    std::vector<std::byte> rewrapped_key;

    auto frame_notice(std::span<const std::byte> n) -> oar::Status override {
        notices.emplace_back(n.begin(), n.end());
        return status;
    }
    auto create_volume(const oar::CreateVolume& r) -> oar::Status override {
        created = r.volume_id;
        created_sectors = r.capacity_sectors;
        created_key.assign(r.wrapped_key.begin(), r.wrapped_key.end());
        return status;
    }
    auto delete_volume(const oar::DeleteVolume& r) -> oar::Status override {
        deleted = r;
        return status;
    }
    auto rewrap_volume(const oar::RewrapVolume& r) -> oar::Status override {
        rewrapped_owner = r.owner_vm;
        rewrapped_key.assign(r.wrapped_key.begin(), r.wrapped_key.end());
        return status;
    }

    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        if (status != oar::Status::ok) {
            return std::unexpected(status);
        }
        return oar::Inventory{.role = oar::Role::blk,
                              .vtep = {},
                              .functions = {{.fn = 0, .type = FunctionType::blk_fn},
                                            {.fn = sample_fn, .type = FunctionType::blk_fn}}};
    }
    auto prepare_function(const oar::PrepareFunction& r) -> oar::Status override {
        prepared = r;
        return status;
    }
    auto clean_function(const oar::CleanFunction& r) -> oar::Status override {
        cleaned = r;
        return status;
    }
    auto deliver_key(const oar::DeliverKey& r) -> oar::Status override {
        key.assign(r.key.begin(), r.key.end());
        key_volume = r.volume_id;
        return status;
    }
    auto drop_key(const oar::DropKey& r) -> oar::Status override {
        dropped = r;
        return status;
    }
    auto map_update(std::span<const std::byte> frame) -> oar::Status override {
        frames.emplace_back(frame.begin(), frame.end());
        return status;
    }
    auto tunnel_peers(std::span<const std::byte> frame) -> oar::Status override {
        peer_frames.emplace_back(frame.begin(), frame.end());
        return status;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override {
        if (status != oar::Status::ok) {
            return std::unexpected(status);
        }
        return oar::Health{.state = oar::HealthState::degraded,
                           .fault_code = sample_fault,
                           .uptime_seconds = sample_uptime};
    }
};

// Serves `endpoint` on a thread until stopped or the peer disconnects.
class Server {
public:
    Server(OarEndpoint& endpoint, OarHandler& handler)
        : _thread{[&endpoint, &handler](const std::stop_token& stop) {
              while (!stop.stop_requested()) {
                  auto r = endpoint.serve_one(handler, serve_poll);
                  if (!r && r.error() != BindingError::timed_out) {
                      return;
                  }
              }
          }} {}

private:
    std::jthread _thread;
};

// Every operation once, against a FakeOar; the role's view is checked after
// the server stops so there is no race on the handler.
auto exercise(Binding& helm_binding, Binding& oar_binding, std::size_t mtu) -> void {
    FakeOar fake;
    OarEndpoint endpoint{oar_binding, oar_config(mtu)};
    OarLink link{helm_binding, config(long_timeout, mtu)};
    const auto key = sample_key();
    const auto frame = pattern(multi_chunk_frame);
    auto peer_frame = pattern(multi_chunk_frame + 1);
    peer_frame[0] = std::byte{0xEE};
    const auto wrapped = pattern(wrapped_size);
    const std::vector<std::byte> rewrapped(wrapped_size, std::byte{rewrapped_fill});
    const oar::PrepareFunction prep{.fn = sample_fn,
                                    .type = FunctionType::blk_fn,
                                    .vm_id = sample_vm,
                                    .config = oar::BlkConfig{.volume_id = sample_volume}};
    {
        const Server server{endpoint, fake};

        auto inv = link.function_inventory();
        BOOST_REQUIRE(inv.has_value());
        BOOST_TEST((inv->role == oar::Role::blk));
        BOOST_TEST(inv->functions.size() == 2U);

        BOOST_TEST(link.prepare_function(prep).has_value());
        BOOST_TEST(
            link.deliver_key(sample_fn, sample_volume, ScopedKeyTestAccess::make(key)).has_value());
        BOOST_TEST(link.drop_key({.fn = sample_fn, .volume_id = sample_volume}).has_value());
        BOOST_TEST(link.clean_function({.fn = sample_fn, .action = CleaningAction::drop_volume_key})
                       .has_value());
        BOOST_TEST(link.map_update(frame).has_value());
        BOOST_TEST(link.tunnel_peers(peer_frame).has_value());
        BOOST_TEST(link.create_volume({.volume_id = sample_volume,
                                       .owner_vm = sample_vm,
                                       .capacity_sectors = sample_sectors,
                                       .block_size = oar::sector_size,
                                       .wrapped_key = wrapped})
                       .has_value());
        BOOST_TEST(link.rewrap_volume({.volume_id = sample_volume,
                                       .owner_vm = sample_vm + 1,
                                       .wrapped_key = rewrapped})
                       .has_value());
        BOOST_TEST(link.delete_volume({.volume_id = sample_volume}).has_value());

        auto h = link.health();
        BOOST_REQUIRE(h.has_value());
        BOOST_TEST(h->fault_code == sample_fault);
        BOOST_TEST(h->uptime_seconds == sample_uptime);
    }
    BOOST_TEST((fake.prepared == prep));
    BOOST_TEST(std::ranges::equal(fake.key, key));
    BOOST_TEST(fake.key_volume == sample_volume);
    BOOST_TEST(fake.dropped.has_value());
    BOOST_TEST((fake.cleaned->action == CleaningAction::drop_volume_key));
    BOOST_REQUIRE(fake.frames.size() == 1U);
    BOOST_TEST((fake.frames[0] == frame));
    BOOST_REQUIRE(fake.peer_frames.size() == 1U);
    BOOST_TEST((fake.peer_frames[0] == peer_frame));
    BOOST_TEST((fake.created == sample_volume));
    BOOST_TEST(fake.created_sectors == sample_sectors);
    BOOST_TEST((fake.created_key == wrapped));
    BOOST_TEST(fake.rewrapped_owner == sample_vm + 1);
    BOOST_TEST((fake.rewrapped_key == rewrapped));
    BOOST_TEST(fake.deleted->volume_id == sample_volume);
    BOOST_TEST(link.stats().dropped_packets == 0U);
    BOOST_TEST(link.stats().dropped_messages == 0U);
}

// Sends one request message from helm's side by hand, for bodies OarLink
// would refuse to encode.
auto send_raw_request(Binding& b, mctp::VendorType type, std::span<const std::byte> body,
                      std::uint8_t tag) -> void {
    auto msg = mctp::encode_vendor({.type = type, .response = false}, body).value();
    const mctp::Route route{.dest_addr = helm_side.peer_addr,
                            .src_addr = helm_side.local_addr,
                            .dest_eid = helm_side.peer_eid,
                            .src_eid = helm_side.local_eid,
                            .tag_owner = true,
                            .tag = tag};
    const auto packets = mctp::fragment(route, msg).value();
    for (const auto& p : packets) {
        BOOST_REQUIRE(b.send(p).has_value());
    }
}

// Serves packets until one completes and answers a request.
auto serve_request(OarEndpoint& endpoint, OarHandler& handler) -> void {
    for (;;) {
        auto r = endpoint.serve_one(handler, long_timeout);
        BOOST_REQUIRE(r.has_value());
        if (*r) {
            return;
        }
    }
}

// Reads one single-packet response on helm's side and returns its status.
auto read_raw_status(Binding& b) -> oar::Status {
    auto raw = b.receive(long_timeout).value();
    auto packet = mctp::decode_packet(raw).value();
    auto vendor = mctp::decode_vendor(packet.payload()).value();
    BOOST_TEST(vendor.header.response);
    return oar::decode_response(vendor.body).value().status;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(oar_link, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(every_operation_in_process) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    exercise(*helm_b, *oar_b, mctp::baseline_mtu);
}

BOOST_AUTO_TEST_CASE(every_operation_over_socketpair) {
    auto pair = SocketBinding::make_pair();
    BOOST_REQUIRE(pair.has_value());
    exercise(*pair->first, *pair->second, mctp::baseline_mtu);
}

BOOST_AUTO_TEST_CASE(every_operation_large_mtu) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    exercise(*helm_b, *oar_b, big_mtu);
}

BOOST_AUTO_TEST_CASE(refusal_carries_status) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    fake.status = oar::Status::busy;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const Server server{endpoint, fake};

    auto r = link.drop_key({.fn = 1, .volume_id = sample_volume});
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().code == LinkErrc::refused));
    BOOST_TEST((r.error().status == oar::Status::busy));
    auto inv = link.function_inventory();
    BOOST_TEST((inv.error().status == oar::Status::busy));
    auto h = link.health();
    BOOST_TEST((h.error().status == oar::Status::busy));
}

BOOST_AUTO_TEST_CASE(invalid_arguments_never_reach_the_wire) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    OarLink link{*helm_b, config(short_timeout)};
    BOOST_TEST((link.drop_key({.fn = 1, .volume_id = 0}).error().code == LinkErrc::bad_request));
    BOOST_TEST((link.map_update({}).error().code == LinkErrc::bad_request));
    const std::vector<std::byte> too_big(oar::max_map_frame + 1);
    BOOST_TEST((link.map_update(too_big).error().code == LinkErrc::bad_request));
    BOOST_TEST((link.tunnel_peers({}).error().code == LinkErrc::bad_request));
    const std::vector<std::byte> too_many_peers(oar::max_tunnel_peers_frame + 1);
    BOOST_TEST((link.tunnel_peers(too_many_peers).error().code == LinkErrc::bad_request));

    // A moved-from key holds nothing to deliver. Using it after the move is
    // the point of the check.
    auto key = ScopedKeyTestAccess::make(sample_key());
    auto taken = std::move(key);
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    BOOST_TEST(!key.holds_key());
    BOOST_TEST(
        (link.deliver_key(1, sample_volume, std::move(key)).error().code == LinkErrc::bad_request));
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    BOOST_TEST((oar_b->receive(0ms).error() == BindingError::timed_out));
}

BOOST_AUTO_TEST_CASE(no_answer_times_out) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    OarLink link{*helm_b, config(short_timeout)};
    const auto start = std::chrono::steady_clock::now();
    BOOST_TEST((link.health().error().code == LinkErrc::timed_out));
    BOOST_TEST((std::chrono::steady_clock::now() - start >= short_timeout));
}

BOOST_AUTO_TEST_CASE(late_answer_is_not_taken_for_the_next) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config(short_timeout)};

    // Nobody serving: the drop_key request waits in the queue and times out.
    BOOST_TEST(
        (link.drop_key({.fn = 1, .volume_id = sample_volume}).error().code == LinkErrc::timed_out));
    // The role now answers it late, then answers health. health must see its
    // own answer, not drop_key's.
    {
        const Server server{endpoint, fake};
        auto h = link.health();
        BOOST_REQUIRE(h.has_value());
        BOOST_TEST(h->uptime_seconds == sample_uptime);
    }
    BOOST_TEST(link.stats().dropped_messages == 1U);
}

BOOST_AUTO_TEST_CASE(noise_on_the_segment_is_dropped) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    // Before the role starts, put junk in helm's receive queue: garbage, a
    // packet with a bad PEC, and a well-formed packet from another address.
    BOOST_REQUIRE(oar_b->send(bytes_of(1, 2, 3)).has_value());
    const mctp::TransportHeader h{.dest_eid = helm_side.local_eid,
                                  .src_eid = helm_side.peer_eid,
                                  .som = true,
                                  .eom = true,
                                  .seq = 0,
                                  .tag_owner = false,
                                  .tag = 0};
    auto pkt =
        mctp::encode_packet(helm_side.local_addr, helm_side.peer_addr, h, bytes_of(0x7E)).value();
    pkt.back() ^= std::byte{1};
    BOOST_REQUIRE(oar_b->send(pkt).has_value());
    auto stranger =
        mctp::encode_packet(helm_side.local_addr, stranger_addr, h, bytes_of(0x7E)).value();
    BOOST_REQUIRE(oar_b->send(stranger).has_value());

    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, fake};
        BOOST_TEST(link.health().has_value());
    }
    BOOST_TEST(link.stats().dropped_packets == 3U);
}

BOOST_AUTO_TEST_CASE(endpoint_refuses_malformed_requests) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config()};

    send_raw_request(*helm_b, mctp::VendorType::health, bytes_of(1), 0);
    BOOST_TEST(endpoint.serve_one(fake, long_timeout).value());
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));

    send_raw_request(*helm_b, mctp::VendorType::clean_function, bytes_of(0, 0, 9, 0), 1);
    BOOST_TEST(endpoint.serve_one(fake, long_timeout).value());
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));
    BOOST_TEST(!fake.cleaned.has_value());

    // A response sent to the role is not a request: dropped, not answered.
    auto msg = mctp::encode_vendor({.type = mctp::VendorType::health, .response = true},
                                   oar::encode_response(oar::Status::ok).value())
                   .value();
    const mctp::Route route{.dest_addr = helm_side.peer_addr,
                            .src_addr = helm_side.local_addr,
                            .dest_eid = helm_side.peer_eid,
                            .src_eid = helm_side.local_eid,
                            .tag_owner = true,
                            .tag = 2};
    BOOST_REQUIRE(helm_b->send(mctp::fragment(route, msg).value().front()).has_value());
    BOOST_TEST(!endpoint.serve_one(fake, long_timeout).value());
    BOOST_TEST(endpoint.stats().dropped_messages == 1U);
    BOOST_TEST((helm_b->receive(0ms).error() == BindingError::timed_out));
}

BOOST_AUTO_TEST_CASE(roles_without_a_volume_store_answer_unsupported) {
    // A handler that keeps the defaults (any role but storage).
    class NoStore final : public OarHandler {
    public:
        auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
            return std::unexpected(oar::Status::failed);
        }
        auto prepare_function(const oar::PrepareFunction&) -> oar::Status override {
            return oar::Status::ok;
        }
        auto clean_function(const oar::CleanFunction&) -> oar::Status override {
            return oar::Status::ok;
        }
        auto deliver_key(const oar::DeliverKey&) -> oar::Status override { return oar::Status::ok; }
        auto drop_key(const oar::DropKey&) -> oar::Status override { return oar::Status::ok; }
        auto map_update(std::span<const std::byte>) -> oar::Status override {
            return oar::Status::ok;
        }
        auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    };
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    NoStore role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    const auto body = oar::encode_delete_volume({.volume_id = sample_volume}).value();
    send_raw_request(*helm_b, mctp::VendorType::delete_volume, body, 0);
    serve_request(endpoint, role);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::unsupported));
    // Nor does it hold tunnel keys (only the network role does).
    std::array<std::byte, oar::set_tunnel_peer_size> peer{};
    peer.fill(std::byte{1});
    send_raw_request(*helm_b, mctp::VendorType::set_tunnel_peer, peer, 2);
    serve_request(endpoint, role);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::unsupported));
    send_raw_request(*helm_b, mctp::VendorType::set_tunnel_key,
                     std::span{peer}.first(oar::set_tunnel_key_size), 3);
    serve_request(endpoint, role);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::unsupported));
    send_raw_request(*helm_b, mctp::VendorType::remove_tunnel_peer,
                     std::span{peer}.first(oar::remove_tunnel_peer_size), 4);
    serve_request(endpoint, role);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::unsupported));
    const auto peers_body =
        oar::encode_map_chunk({.total = 3, .offset = 0, .chunk = std::span{peer}.first(3)}).value();
    send_raw_request(*helm_b, mctp::VendorType::tunnel_peers, peers_body, 5);
    serve_request(endpoint, role);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::unsupported));

    // A malformed volume body never reaches the handler.
    FakeOar fake;
    send_raw_request(*helm_b, mctp::VendorType::create_volume, bytes_of(1, 2, 3), 1);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));
    BOOST_TEST(!fake.created.has_value());
}

BOOST_AUTO_TEST_CASE(map_transfer_must_be_contiguous) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config(big_mtu)};
    const auto data = pattern(oar::max_map_chunk);
    constexpr std::uint32_t total = oar::max_map_chunk * 2;

    // A continuation with no transfer started.
    auto body = oar::encode_map_chunk({.total = total, .offset = oar::max_map_chunk, .chunk = data})
                    .value();
    send_raw_request(*helm_b, mctp::VendorType::map_update, body, 0);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));

    // First chunk, then a second that claims a different total.
    body = oar::encode_map_chunk({.total = total, .offset = 0, .chunk = data}).value();
    send_raw_request(*helm_b, mctp::VendorType::map_update, body, 1);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::ok));
    body = oar::encode_map_chunk({.total = total + 1, .offset = oar::max_map_chunk, .chunk = data})
               .value();
    send_raw_request(*helm_b, mctp::VendorType::map_update, body, 2);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));
    BOOST_TEST(fake.frames.empty());
}

// A map_update transfer and a tunnel_peers transfer share the endpoint's
// reassembly buffer: a chunk of one type never continues the other.
BOOST_AUTO_TEST_CASE(frame_transfers_do_not_mix) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config(big_mtu)};
    const auto data = pattern(oar::max_map_chunk);
    constexpr std::uint32_t total = oar::max_map_chunk * 2;

    auto body = oar::encode_map_chunk({.total = total, .offset = 0, .chunk = data}).value();
    send_raw_request(*helm_b, mctp::VendorType::map_update, body, 0);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::ok));
    body = oar::encode_map_chunk({.total = total, .offset = oar::max_map_chunk, .chunk = data})
               .value();
    send_raw_request(*helm_b, mctp::VendorType::tunnel_peers, body, 1);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));
    BOOST_TEST(fake.frames.empty());
    BOOST_TEST(fake.peer_frames.empty());

    // A tunnel_peers transfer may not announce more than its own limit,
    // even though a MapUpdate of that size would be fine.
    body =
        oar::encode_map_chunk({.total = static_cast<std::uint32_t>(oar::max_tunnel_peers_frame + 1),
                               .offset = 0,
                               .chunk = data})
            .value();
    send_raw_request(*helm_b, mctp::VendorType::tunnel_peers, body, 2);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));
    BOOST_TEST(fake.peer_frames.empty());
}

BOOST_AUTO_TEST_CASE(largest_tunnel_peers_frame) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config(big_mtu)};
    OarLink link{*helm_b, config(long_timeout, big_mtu)};
    const auto frame = pattern(oar::max_tunnel_peers_frame);
    {
        const Server server{endpoint, fake};
        BOOST_TEST(link.tunnel_peers(frame).has_value());
    }
    BOOST_REQUIRE(fake.peer_frames.size() == 1U);
    BOOST_TEST((fake.peer_frames[0] == frame));
}

BOOST_AUTO_TEST_CASE(largest_map_frame) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config(big_mtu)};
    OarLink link{*helm_b, config(long_timeout, big_mtu)};
    const auto frame = pattern(oar::max_map_frame);
    {
        const Server server{endpoint, fake};
        BOOST_TEST(link.map_update(frame).has_value());
    }
    BOOST_REQUIRE(fake.frames.size() == 1U);
    BOOST_TEST((fake.frames[0] == frame));
}

BOOST_AUTO_TEST_CASE(map_apply_failure_is_reported) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    fake.status = oar::Status::failed;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const Server server{endpoint, fake};
    auto r = link.map_update(pattern(multi_chunk_frame));
    BOOST_TEST((r.error().code == LinkErrc::refused));
    BOOST_TEST((r.error().status == oar::Status::failed));
}

// fleet-scale-networking task 11: a frame notice is one message, passed
// through undecoded; the wrong size never reaches the wire, and the role's
// endpoint refuses one that arrives anyway.
BOOST_AUTO_TEST_CASE(frame_notices_cross_whole) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config(long_timeout)};
    const auto notice = pattern(oar::frame_notice_body);
    {
        const Server server{endpoint, fake};
        BOOST_TEST(link.frame_notice(notice).has_value());
        BOOST_TEST((link.frame_notice(pattern(oar::frame_notice_body + 1)).error().code ==
                    LinkErrc::bad_request));
        BOOST_TEST((link.frame_notice({}).error().code == LinkErrc::bad_request));
    }
    BOOST_REQUIRE(fake.notices.size() == 1U);
    BOOST_TEST((fake.notices[0] == notice));
    BOOST_TEST(static_cast<int>(mctp::VendorType::frame_notice) == 0x33);

    const auto short_body = pattern(oar::frame_notice_body - 1);
    send_raw_request(*helm_b, mctp::VendorType::frame_notice, short_body, 0);
    serve_request(endpoint, fake);
    BOOST_TEST((read_raw_status(*helm_b) == oar::Status::bad_request));
    BOOST_TEST(fake.notices.size() == 1U);
}

// fleet-scale-networking task 11: a multi-chunk frame is bulk, sent a
// chunk per pump_bulk, and control requests and single-chunk frames of
// other types cross between its chunks without disturbing the transfer.
BOOST_AUTO_TEST_CASE(bulk_frames_yield_to_control_between_chunks) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config(long_timeout)};
    const auto big = pattern(multi_chunk_frame);
    auto small_peers = pattern(oar::max_map_chunk);
    small_peers[0] = std::byte{0xEE};
    auto small_map = pattern(64);
    small_map[0] = std::byte{0x55};
    const oar::PrepareFunction prep{.fn = sample_fn,
                                    .type = FunctionType::blk_fn,
                                    .vm_id = sample_vm,
                                    .config = oar::BlkConfig{.volume_id = sample_volume}};
    std::vector<std::string> done;
    const auto note = [&done](std::string what) {
        return [&done, what = std::move(what)](const std::expected<void, ak::helm::LinkError>& r) {
            done.push_back(what + (r ? ":ok" : ":failed"));
        };
    };
    {
        const Server server{endpoint, fake};
        link.send_frame(mctp::VendorType::map_update, big, note("big"));
        BOOST_TEST(link.bulk_pending());
        BOOST_TEST(done.empty());
        BOOST_TEST(link.pump_bulk());
        // Control, and a whole frame of another type, cross at once.
        BOOST_TEST(link.prepare_function(prep).has_value());
        link.send_frame(mctp::VendorType::tunnel_peers, small_peers, note("peers"));
        BOOST_REQUIRE(done.size() == 1U);
        BOOST_TEST(done[0] == "peers:ok");
        // A frame of the type in transfer waits its turn behind it.
        link.send_frame(mctp::VendorType::map_update, small_map, note("small"));
        BOOST_TEST(done.size() == 1U);
        // A frame outside its type's limits never queues.
        link.send_frame(mctp::VendorType::map_update, {}, note("empty"));
        link.send_frame(mctp::VendorType::health, small_map, note("not a frame"));
        BOOST_REQUIRE(done.size() == 3U);
        BOOST_TEST(done[1] == "empty:failed");
        BOOST_TEST(done[2] == "not a frame:failed");
        while (link.pump_bulk()) {
        }
        BOOST_TEST(!link.bulk_pending());
        BOOST_REQUIRE(done.size() == 5U);
        BOOST_TEST(done[3] == "big:ok");
        BOOST_TEST(done[4] == "small:ok");
        // Three chunks of the big frame, one of the small one behind it.
        BOOST_TEST(link.bulk_chunks() == 4U);
    }
    BOOST_TEST((fake.prepared == prep));
    BOOST_REQUIRE(fake.frames.size() == 2U);
    BOOST_TEST((fake.frames[0] == big));
    BOOST_TEST((fake.frames[1] == small_map));
    BOOST_REQUIRE(fake.peer_frames.size() == 1U);
    BOOST_TEST((fake.peer_frames[0] == small_peers));
}

BOOST_AUTO_TEST_CASE(a_refused_bulk_frame_reports_the_refusal) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    fake.status = oar::Status::failed;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config(long_timeout)};
    const Server server{endpoint, fake};
    std::optional<ak::helm::LinkError> error;
    link.send_frame(mctp::VendorType::map_update, pattern(multi_chunk_frame),
                    [&error](const std::expected<void, ak::helm::LinkError>& r) {
                        if (!r) {
                            error = r.error();
                        }
                    });
    while (link.pump_bulk()) {
    }
    BOOST_REQUIRE(error.has_value());
    BOOST_TEST((error->code == LinkErrc::refused));
    BOOST_TEST((error->status == oar::Status::failed));
}

BOOST_AUTO_TEST_CASE(peer_gone_is_disconnected) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    OarLink link{*helm_b, config()};
    oar_b.reset();
    BOOST_TEST((link.health().error().code == LinkErrc::disconnected));

    auto pair = SocketBinding::make_pair().value();
    OarLink socket_link{*pair.first, config()};
    pair.second.reset();
    BOOST_TEST((socket_link.health().error().code == LinkErrc::disconnected));
}

// gone() sees the peer's close without a request and without taking a
// packet that is still queued.
BOOST_AUTO_TEST_CASE(gone_sees_the_peer_close_between_requests) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    BOOST_TEST(!helm_b->gone());
    oar_b.reset();
    BOOST_TEST(helm_b->gone());

    auto pair = SocketBinding::make_pair().value();
    BOOST_TEST(!pair.first->gone());
    const std::array<std::byte, 4> packet{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    BOOST_REQUIRE(pair.second->send(packet).has_value());
    BOOST_TEST(!pair.first->gone());  // a waiting packet is not a close
    pair.second.reset();
    BOOST_TEST(pair.first->gone());
    BOOST_TEST(pair.first->receive(0ms).has_value());  // still there to read
}

BOOST_AUTO_TEST_CASE(peer_closing_mid_wait_is_disconnected) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    OarLink link{*helm_b, config()};
    std::jthread closer{[&oar_b] {
        // Wait for the request, then go away without answering.
        (void)oar_b->receive(long_timeout);
        oar_b.reset();
    }};
    BOOST_TEST((link.health().error().code == LinkErrc::disconnected));
}

BOOST_AUTO_TEST_CASE(in_process_queue_is_bounded) {
    auto [a, b] = InProcessBinding::make_pair(tiny_capacity);
    BOOST_TEST(a->send(bytes_of(1)).has_value());
    BOOST_TEST(a->send(bytes_of(2)).has_value());
    BOOST_TEST((a->send(bytes_of(3)).error() == BindingError::queue_full));
    BOOST_TEST((b->receive(0ms).value() == bytes_of(1)));
    BOOST_TEST(a->send(bytes_of(3)).has_value());
    const std::vector<std::byte> huge(mctp::max_packet_size + 1);
    BOOST_TEST((a->send(huge).error() == BindingError::oversized));
}

BOOST_AUTO_TEST_CASE(socket_drops_oversized_datagrams) {
    auto pair = SocketBinding::make_pair().value();
    const std::vector<std::byte> huge(oversized_datagram, std::byte{1});
    BOOST_REQUIRE(::send(pair.first->fd(), huge.data(), huge.size(), 0) ==
                  static_cast<ssize_t>(huge.size()));
    BOOST_TEST((pair.second->receive(long_timeout).error() == BindingError::oversized));
    BOOST_TEST((pair.first->send(huge).error() == BindingError::oversized));
    // The next datagram arrives intact.
    BOOST_REQUIRE(pair.first->send(bytes_of(9, 8)).has_value());
    BOOST_TEST((pair.second->receive(long_timeout).value() == bytes_of(9, 8)));
    BOOST_TEST((pair.second->receive(0ms).error() == BindingError::timed_out));
}

BOOST_AUTO_TEST_CASE(socket_listener_connects_a_slot) {
    char tmpl[] = "/tmp/ak-oar-link-XXXXXX";
    const char* dir = ::mkdtemp(tmpl);
    BOOST_REQUIRE(dir != nullptr);
    const std::filesystem::path path = std::filesystem::path{dir} / "slot0.sock";
    {
        auto listener = SocketListener::bind(path);
        BOOST_REQUIRE(listener.has_value());
        BOOST_TEST(std::filesystem::is_socket(path));
        // A path that exists is never replaced.
        BOOST_TEST((SocketListener::bind(path).error() == BindingError::io));
        BOOST_TEST(((*listener)->accept(0ms).error() == BindingError::timed_out));

        auto helm_b = SocketBinding::connect(path);
        BOOST_REQUIRE(helm_b.has_value());
        auto oar_b = (*listener)->accept(long_timeout);
        BOOST_REQUIRE(oar_b.has_value());

        FakeOar fake;
        OarEndpoint endpoint{**oar_b, oar_config()};
        OarLink link{**helm_b, config()};
        const Server server{endpoint, fake};
        BOOST_TEST(link.health().has_value());
    }
    BOOST_TEST(!std::filesystem::exists(path));
    BOOST_TEST((SocketBinding::connect(path).error() == BindingError::disconnected));
    std::filesystem::remove(dir);
}

// A network role's group policy and meters (oar-net Requirement 10).
class MeterRole final : public OarHandler {
public:
    std::vector<std::vector<std::byte>> policies;
    std::vector<oar::UsageEntry> attached;
    std::vector<oar::UsageEntry> retired;  // returned by the next snapshot only
    int snapshots{0};

    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return std::unexpected(oar::Status::failed);
    }
    auto prepare_function(const oar::PrepareFunction&) -> oar::Status override {
        return oar::Status::ok;
    }
    auto clean_function(const oar::CleanFunction&) -> oar::Status override {
        return oar::Status::ok;
    }
    auto deliver_key(const oar::DeliverKey&) -> oar::Status override { return oar::Status::ok; }
    auto drop_key(const oar::DropKey&) -> oar::Status override { return oar::Status::ok; }
    auto map_update(std::span<const std::byte>) -> oar::Status override { return oar::Status::ok; }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto group_policy(std::span<const std::byte> frame) -> oar::Status override {
        policies.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    std::vector<std::vector<std::byte>> vpc_configs;
    auto vpc_config(std::span<const std::byte> frame) -> oar::Status override {
        vpc_configs.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    std::vector<std::vector<std::byte>> vpc_streams;
    auto vpc_stream(std::span<const std::byte> frame) -> oar::Status override {
        vpc_streams.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    std::vector<std::vector<std::byte>> edge_groups;
    auto edge_group(std::span<const std::byte> frame) -> oar::Status override {
        edge_groups.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    auto group_usage(std::uint16_t cursor) -> std::expected<oar::UsagePage, oar::Status> override {
        return _pager.page(cursor, [this] {
            ++snapshots;
            auto all = attached;
            all.insert(all.end(), retired.begin(), retired.end());
            retired.clear();
            return all;
        });
    }
    std::vector<oar::SecurityUsageEntry> security_attached;
    std::vector<oar::SecurityUsageEntry> security_retired;
    int security_snapshots{0};
    auto security_usage(std::uint16_t cursor)
        -> std::expected<oar::SecurityUsagePage, oar::Status> override {
        return _security_pager.page(cursor, [this] {
            ++security_snapshots;
            auto all = security_attached;
            all.insert(all.end(), security_retired.begin(), security_retired.end());
            security_retired.clear();
            return all;
        });
    }
    std::vector<std::vector<std::byte>> records;
    auto instance_metadata(std::span<const std::byte> frame) -> oar::Status override {
        records.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    std::vector<std::vector<std::byte>> layouts;
    auto volume_layout(std::span<const std::byte> frame) -> oar::Status override {
        layouts.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    std::vector<std::vector<std::byte>> members;
    auto group_members(std::span<const std::byte> frame) -> oar::Status override {
        members.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    std::vector<std::vector<std::byte>> security;
    auto security_policy(std::span<const std::byte> frame) -> oar::Status override {
        security.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    std::vector<oar::MembershipEntry> joins;
    std::uint32_t generation{0};
    int membership_snapshots{0};
    bool torn{false};  // later pages claim another generation
    auto group_membership(const oar::MembershipRequest& request)
        -> std::expected<oar::MembershipPage, oar::Status> override {
        auto page = _memberships.page(request, generation, [this] {
            ++membership_snapshots;
            return joins;
        });
        if (page && torn && request.cursor != 0) {
            ++page->generation;
        }
        return page;
    }

private:
    oar::UsagePager _pager;
    oar::SecurityUsagePager _security_pager;
    oar::MembershipPager _memberships;
};

auto meter(std::uint64_t nic, std::uint64_t attachment, bool detached = false) -> oar::UsageEntry {
    return {.nic_id = nic,
            .vni = 5,
            .detached = detached,
            .attachment = attachment,
            .frames = nic,
            .bytes = nic * 100,
            .replicas_remote = nic * 2,
            .replica_bytes_remote = nic * 200};
}

BOOST_AUTO_TEST_CASE(group_usage_reads_every_page) {
    constexpr std::uint64_t nics = 100;  // three pages
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    for (std::uint64_t n = nics; n >= 1; --n) {  // any order; the pager sorts
        role.attached.push_back(meter(n, n));
    }
    role.retired.push_back(meter(nics + 1, 1, true));
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    std::vector<oar::UsageEntry> first;
    std::vector<oar::UsageEntry> second;
    {
        const Server server{endpoint, role};
        auto got = link.group_usage();
        BOOST_REQUIRE(got.has_value());
        first = *got;
        got = link.group_usage();
        BOOST_REQUIRE(got.has_value());
        second = *got;
    }
    BOOST_REQUIRE(first.size() == nics + 1);
    BOOST_TEST(first.front().nic_id == 1U);
    BOOST_TEST(first.back().detached);
    BOOST_TEST((first[41] == meter(42, 42)));
    BOOST_TEST(second.size() == nics);  // the final reading was delivered once
    BOOST_TEST(role.snapshots == 2);
}

auto security_meter(std::uint64_t nic, std::uint64_t attachment, bool detached = false)
    -> oar::SecurityUsageEntry {
    return {.nic_id = nic,
            .vni = 5,
            .detached = detached,
            .attachment = attachment,
            .allowed_out = nic,
            .allowed_in = nic * 2,
            .drop_out_rule = nic * 3,
            .drop_in_rule = nic * 4,
            .drop_no_group = nic * 5,
            .drop_fragment = nic * 6,
            .drop_flow_limit = nic * 7,
            .drop_flow_budget = nic * 8,
            .flows_evicted = nic * 9,
            .flows_in_use = static_cast<std::uint32_t>(nic)};
}

BOOST_AUTO_TEST_CASE(security_usage_reads_every_page) {
    constexpr std::uint64_t nics = 100;  // three pages of 39
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    for (std::uint64_t n = nics; n >= 1; --n) {
        role.security_attached.push_back(security_meter(n, n));
    }
    role.security_retired.push_back(security_meter(nics + 1, 1, true));
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    std::vector<oar::SecurityUsageEntry> first;
    std::vector<oar::SecurityUsageEntry> second;
    {
        const Server server{endpoint, role};
        auto got = link.security_usage();
        BOOST_REQUIRE(got.has_value());
        first = *got;
        got = link.security_usage();
        BOOST_REQUIRE(got.has_value());
        second = *got;
    }
    BOOST_REQUIRE(first.size() == nics + 1);
    BOOST_TEST(first.front().nic_id == 1U);
    BOOST_TEST(first.back().detached);
    BOOST_TEST((first[41] == security_meter(42, 42)));
    BOOST_TEST(second.size() == nics);
    BOOST_TEST(role.security_snapshots == 2);
    BOOST_TEST(role.snapshots == 0);  // the group meters were not touched
}

BOOST_AUTO_TEST_CASE(group_policy_is_forwarded_whole) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    // Version 1, and the largest version 2 frame, which takes several
    // chunks (vpc-subnets-routing task 12).
    const auto frame = pattern(oar::group_policy_frame_size);
    const auto largest = pattern(oar::max_group_policy_frame);
    BOOST_REQUIRE(largest.size() > oar::max_map_chunk);
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.group_policy(frame).has_value());
        BOOST_TEST(link.group_policy(largest).has_value());
        BOOST_TEST(link.group_policy(pattern(oar::min_group_policy_v2_frame)).has_value());
        // Any other length never reaches the wire.
        for (const std::size_t bad : {std::size_t{10}, oar::min_group_policy_v2_frame - 1,
                                      oar::max_group_policy_frame + 1}) {
            BOOST_TEST((link.group_policy(pattern(bad)).error().code == LinkErrc::bad_request));
        }
    }
    BOOST_REQUIRE(role.policies.size() == 3U);
    BOOST_TEST(role.policies[0] == frame);
    BOOST_TEST(role.policies[1] == largest);
}

BOOST_AUTO_TEST_CASE(group_members_are_forwarded_in_chunks) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto small = pattern(200);
    const auto largest = pattern(oar::max_group_members_frame);  // about 19 chunks
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.group_members(small).has_value());
        BOOST_TEST(link.group_members(largest).has_value());
        // Empty or too large never reaches the wire.
        BOOST_TEST((link.group_members({}).error().code == LinkErrc::bad_request));
        BOOST_TEST((link.group_members(pattern(oar::max_group_members_frame + 1)).error().code ==
                    LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.members.size() == 2U);
    BOOST_TEST(role.members[0] == small);
    BOOST_TEST(role.members[1] == largest);
}

// vpc-security-groups Requirement 5.4: helm relays a SecurityPolicy to
// the network role byte for byte, in chunks.
BOOST_AUTO_TEST_CASE(security_policies_are_forwarded_in_chunks) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto small = pattern(200);
    const auto largest = pattern(oar::max_security_policy_frame);  // about 90 chunks
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.security_policy(small).has_value());
        BOOST_TEST(link.security_policy(largest).has_value());
        BOOST_TEST((link.security_policy({}).error().code == LinkErrc::bad_request));
        BOOST_TEST(
            (link.security_policy(pattern(oar::max_security_policy_frame + 1)).error().code ==
             LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.security.size() == 2U);
    BOOST_TEST(role.security[0] == small);
    BOOST_TEST(role.security[1] == largest);

    // Roles other than the network role answer unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    const auto refused = other_link.security_policy(small);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().status == oar::Status::unsupported));
    const auto unmetered = other_link.security_usage();
    BOOST_REQUIRE(!unmetered.has_value());
    BOOST_TEST((unmetered.error().status == oar::Status::unsupported));
}

// vpc-internet-gateways task 6: an edge role's mapping frames, status and
// meters cross OarLink.
class EdgeFake final : public OarHandler {
public:
    std::vector<std::vector<std::byte>> mappings;
    std::vector<ak::proto::EdgeUsageEntry> meters;
    oar::EdgeStatus status{.epoch = 3, .capacity = 16};
    int snapshots{0};

    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return std::unexpected(oar::Status::failed);
    }
    auto prepare_function(const oar::PrepareFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto clean_function(const oar::CleanFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto deliver_key(const oar::DeliverKey&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto drop_key(const oar::DropKey&) -> oar::Status override { return oar::Status::unsupported; }
    auto map_update(std::span<const std::byte>) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto edge_mapping(std::span<const std::byte> frame) -> oar::Status override {
        mappings.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    auto edge_status() -> std::expected<oar::EdgeStatus, oar::Status> override { return status; }
    auto edge_usage(std::uint32_t cursor)
        -> std::expected<oar::EdgeUsagePage, oar::Status> override {
        return _pager.page(cursor, [this] {
            ++snapshots;
            return meters;
        });
    }

private:
    oar::EdgeUsagePager _pager;
};

BOOST_AUTO_TEST_CASE(edge_operations_cross) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    EdgeFake role;
    for (std::uint16_t n = 120; n >= 1; --n) {  // three pages
        ak::proto::EdgeUsageEntry e{.family = ak::proto::edge_usage_ipv4};
        e.address[0] = std::byte{203};
        e.address[2] = std::byte{static_cast<std::uint8_t>(n >> 8U)};
        e.address[3] = std::byte{static_cast<std::uint8_t>(n & 0xFFU)};
        e.bytes_out = n;
        role.meters.push_back(e);
    }
    role.status.snapshot_id = 77;
    role.status.applied_sequence = 1000;
    role.status.entries = 12;
    role.status.overflow = true;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto small = pattern(ak::proto::min_edge_mapping_size);
    const auto largest = pattern(oar::max_edge_mapping_frame);  // about 73 chunks
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.edge_mapping(small).has_value());
        BOOST_TEST(link.edge_mapping(largest).has_value());
        BOOST_TEST((link.edge_mapping({}).error().code == LinkErrc::bad_request));
        BOOST_TEST((link.edge_mapping(pattern(oar::max_edge_mapping_frame + 1)).error().code ==
                    LinkErrc::bad_request));
        auto st = link.edge_status();
        BOOST_REQUIRE(st.has_value());
        BOOST_TEST((*st == role.status));
        auto usage = link.edge_usage();
        BOOST_REQUIRE(usage.has_value());
        BOOST_REQUIRE(usage->size() == 120U);
        BOOST_TEST(usage->front().bytes_out == 1U);
        BOOST_TEST(usage->back().bytes_out == 120U);
        // A role whose status does not encode answers failed, never a
        // body helm would refuse.
        role.status.epoch = 0;
        BOOST_TEST((link.edge_status().error().status == oar::Status::failed));
    }
    BOOST_REQUIRE(role.mappings.size() == 2U);
    BOOST_TEST(role.mappings[0] == small);
    BOOST_TEST(role.mappings[1] == largest);
    BOOST_TEST(role.snapshots == 1);

    // Roles other than an edge role answer unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    BOOST_TEST((other_link.edge_mapping(small).error().status == oar::Status::unsupported));
    BOOST_TEST((other_link.edge_status().error().status == oar::Status::unsupported));
    BOOST_TEST((other_link.edge_usage().error().status == oar::Status::unsupported));
}

// vpc-internet-gateways task 8: a host role's NAT gateway meters cross
// OarLink in pages that agree on the total, the epoch and the order.
class NatFake final : public OarHandler {
public:
    std::vector<ak::proto::NatUsageEntry> meters;
    std::optional<std::uint64_t> later_epoch;  // pages after the first claim this epoch
    int snapshots{0};

    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return std::unexpected(oar::Status::failed);
    }
    auto prepare_function(const oar::PrepareFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto clean_function(const oar::CleanFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto deliver_key(const oar::DeliverKey&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto drop_key(const oar::DropKey&) -> oar::Status override { return oar::Status::unsupported; }
    auto map_update(std::span<const std::byte>) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto nat_usage(std::uint32_t cursor) -> std::expected<oar::NatUsagePage, oar::Status> override {
        auto page = _pager.page(cursor, [this] {
            ++snapshots;
            return meters;
        });
        if (page && cursor != 0 && later_epoch) {
            page->epoch = *later_epoch;
        }
        return page;
    }

private:
    oar::NatUsagePager _pager{0x5EED};
};

BOOST_AUTO_TEST_CASE(nat_usage_crosses) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    NatFake role;
    for (std::uint64_t n = 250; n >= 1; --n) {  // three pages
        role.meters.push_back({.gateway_id = n,
                               .vni = 9,
                               .blocks_held = 1,
                               .pressure = n == 7,
                               .flows_in_use = 3,
                               .busiest_ports = 1,
                               .drop_nat_ports = n,
                               .drop_nat_protocol = 0});
    }
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, role};
        auto usage = link.nat_usage();
        BOOST_REQUIRE(usage.has_value());
        BOOST_TEST(usage->epoch == 0x5EEDU);
        BOOST_REQUIRE(usage->entries.size() == 250U);
        BOOST_TEST(usage->entries.front().gateway_id == 1U);
        BOOST_TEST(usage->entries.back().drop_nat_ports == 250U);
        BOOST_TEST(usage->entries[6].pressure);
        BOOST_TEST(role.snapshots == 1);

        // A role whose epoch changes part way is a bad response.
        role.later_epoch = 0x1234;
        BOOST_TEST((link.nat_usage().error().code == LinkErrc::bad_response));

        // An empty role reads as no gateways.
        role.later_epoch.reset();
        role.meters.clear();
        auto none = link.nat_usage();
        BOOST_REQUIRE(none.has_value());
        BOOST_TEST(none->entries.empty());
        BOOST_TEST(none->epoch == 0x5EEDU);
    }

    // Roles without a NAT engine answer unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    BOOST_TEST((other_link.nat_usage().error().status == oar::Status::unsupported));
}

// kythira khold-block-service Requirement 11.5: helm relays a khold
// volume's layout to the blk role byte for byte.
BOOST_AUTO_TEST_CASE(volume_layouts_are_forwarded_in_chunks) {
    static_assert(oar::max_volume_layout_frame == ak::proto::max_volume_layout_size);
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto small = pattern(300);
    const auto largest = pattern(oar::max_volume_layout_frame);
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.volume_layout(small).has_value());
        BOOST_TEST(link.volume_layout(largest).has_value());
        BOOST_TEST((link.volume_layout({}).error().code == LinkErrc::bad_request));
        BOOST_TEST((link.volume_layout(pattern(oar::max_volume_layout_frame + 1)).error().code ==
                    LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.layouts.size() == 2U);
    BOOST_TEST(role.layouts[0] == small);
    BOOST_TEST(role.layouts[1] == largest);

    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    const auto refused = other_link.volume_layout(small);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().status == oar::Status::unsupported));
}

BOOST_AUTO_TEST_CASE(role_identity_is_answered_once_set) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const Server server{endpoint, role};
    // No identity configured: unsupported, which helm leaves out.
    const auto none = link.role_identity();
    BOOST_REQUIRE(!none.has_value());
    BOOST_TEST((none.error().code == LinkErrc::refused));
    BOOST_TEST((none.error().status == oar::Status::unsupported));

    oar::RoleIdentity id{.serial = ak::proto::identity_text("NET-0"),
                         .firmware = ak::proto::identity_text("fw"),
                         .drives = {}};
    id.drives.push_back({.serial = ak::proto::identity_text("D-1"), .size_bytes = 1U << 20});
    role.set_identity(id);
    const auto got = link.role_identity();
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == id));
}

BOOST_AUTO_TEST_CASE(sanitize_is_started_and_queried) {
    class Storage final : public OarHandler {
    public:
        auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
            return std::unexpected(oar::Status::failed);
        }
        auto prepare_function(const oar::PrepareFunction&) -> oar::Status override {
            return oar::Status::ok;
        }
        auto clean_function(const oar::CleanFunction&) -> oar::Status override {
            return oar::Status::ok;
        }
        auto deliver_key(const oar::DeliverKey&) -> oar::Status override { return oar::Status::ok; }
        auto drop_key(const oar::DropKey&) -> oar::Status override { return oar::Status::ok; }
        auto map_update(std::span<const std::byte>) -> oar::Status override {
            return oar::Status::ok;
        }
        auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
        auto sanitize(oar::SanitizeOp op)
            -> std::expected<oar::SanitizeStatus, oar::Status> override {
            ops.push_back(op);
            oar::SanitizeStatus st{.state = oar::SanitizeState::running, .drives = {}};
            if (op == oar::SanitizeOp::query) {
                st.state = oar::SanitizeState::done;
                st.drives.push_back({.serial = ak::proto::identity_text("D-1"),
                                     .result = ak::proto::SanitizeResult::sanitized_block});
            }
            return st;
        }
        std::vector<oar::SanitizeOp> ops;
    };
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    Storage role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, role};
        BOOST_TEST(
            (link.sanitize(oar::SanitizeOp::start).value().state == oar::SanitizeState::running));
        const auto done = link.sanitize(oar::SanitizeOp::query);
        BOOST_REQUIRE(done.has_value());
        BOOST_REQUIRE(done->drives.size() == 1U);
        BOOST_TEST((done->drives[0].result == ak::proto::SanitizeResult::sanitized_block));
    }
    BOOST_TEST(role.ops.size() == 2U);

    // Any other role: unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    const auto refused = other_link.sanitize(oar::SanitizeOp::start);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().status == oar::Status::unsupported));

    // A role given a sanitizer (--drive-device) answers through it.
    fake.set_sanitizer(std::make_shared<ak::helm::MediaSanitizer>(
        std::vector<ak::helm::SanitizeTarget>{
            {.serial = ak::proto::identity_text("D-9"), .device = {}}},
        [](const std::filesystem::path&, const std::stop_token&) {
            return ak::proto::SanitizeResult::sanitized_crypto;
        }));
    const auto started = other_link.sanitize(oar::SanitizeOp::start);
    BOOST_REQUIRE(started.has_value());
    BOOST_TEST((started->state == oar::SanitizeState::done));  // no device: failed at once
    BOOST_REQUIRE(started->drives.size() == 1U);
    BOOST_TEST((started->drives[0].result == ak::proto::SanitizeResult::failed));
    BOOST_TEST((other_link.sanitize(oar::SanitizeOp::query).value() == *started));
}

BOOST_AUTO_TEST_CASE(instance_metadata_is_forwarded_in_chunks) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto small = pattern(300);
    const auto largest = pattern(oar::max_instance_metadata_frame);  // five chunks
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.instance_metadata(small).has_value());
        BOOST_TEST(link.instance_metadata(largest).has_value());
        BOOST_TEST((link.instance_metadata({}).error().code == LinkErrc::bad_request));
        BOOST_TEST(
            (link.instance_metadata(pattern(oar::max_instance_metadata_frame + 1)).error().code ==
             LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.records.size() == 2U);
    BOOST_TEST(role.records[0] == small);
    BOOST_TEST(role.records[1] == largest);

    // A role that keeps no records (the default) answers unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    const auto refused = other_link.instance_metadata(small);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().status == oar::Status::unsupported));
}

namespace {

auto joined(std::uint64_t nic, std::uint8_t last) -> oar::MembershipEntry {
    oar::MembershipEntry e{.nic_id = nic, .vni = 5, .ipv6 = false, .group = {}};
    e.group[0] = std::byte{239};
    e.group[3] = std::byte{last};
    return e;
}

}  // namespace

BOOST_AUTO_TEST_CASE(group_membership_reads_on_change_only) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    for (std::uint64_t n = 1; n <= 300; ++n) {  // three pages
        role.joins.push_back(joined(n, 1));
    }
    role.generation = 7;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const Server server{endpoint, role};

    auto read = link.group_membership(std::nullopt);
    BOOST_REQUIRE(read.has_value());
    BOOST_REQUIRE(read->has_value());
    BOOST_TEST((*read)->generation == 7U);
    BOOST_REQUIRE((*read)->entries.size() == 300U);
    BOOST_TEST(((*read)->entries[150] == joined(151, 1)));
    BOOST_TEST(role.membership_snapshots == 1);

    // The same generation: one small answer, no snapshot.
    read = link.group_membership(7);
    BOOST_REQUIRE(read.has_value());
    BOOST_TEST(!read->has_value());
    BOOST_TEST(role.membership_snapshots == 1);

    // A change is read whole; an empty list is a list.
    role.joins.clear();
    role.generation = 8;
    read = link.group_membership(7);
    BOOST_REQUIRE(read.has_value());
    BOOST_REQUIRE(read->has_value());
    BOOST_TEST((*read)->generation == 8U);
    BOOST_TEST((*read)->entries.empty());

    // Pages from different snapshots are refused.
    for (std::uint64_t n = 1; n <= 200; ++n) {
        role.joins.push_back(joined(n, 2));
    }
    role.generation = 9;
    role.torn = true;
    read = link.group_membership(8);
    BOOST_REQUIRE(!read.has_value());
    BOOST_TEST((read.error().code == LinkErrc::bad_response));
}

BOOST_AUTO_TEST_CASE(vpc_config_is_forwarded_whole_in_chunks) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto smallest = pattern(oar::min_vpc_config_frame);
    const auto largest = pattern(oar::max_vpc_config_frame);  // 35 chunks
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.vpc_config(smallest).has_value());
        BOOST_TEST(link.vpc_config(largest).has_value());
        // Out of range never reaches the wire.
        BOOST_TEST(
            (link.vpc_config(std::span{smallest}.first(10)).error().code == LinkErrc::bad_request));
        BOOST_TEST((link.vpc_config(pattern(oar::max_vpc_config_frame + 1)).error().code ==
                    LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.vpc_configs.size() == 2U);
    BOOST_TEST(role.vpc_configs[0] == smallest);
    BOOST_TEST(role.vpc_configs[1] == largest);

    // A role that keeps no gateway (the default) answers unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    const auto refused = other_link.vpc_config(smallest);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().status == oar::Status::unsupported));
}

// fleet-scale-networking task 14: vendor type 0x35 carries an EdgeGroup
// whole, in chunks, from an empty group to the largest.
BOOST_AUTO_TEST_CASE(edge_groups_are_forwarded_whole_in_chunks) {
    BOOST_TEST(static_cast<int>(mctp::VendorType::edge_group) == 0x35);
    static_assert(oar::min_edge_group_frame == ak::proto::min_edge_group_size);
    static_assert(oar::max_edge_group_frame == ak::proto::max_edge_group_size);
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto smallest = pattern(oar::min_edge_group_frame);
    const auto largest = pattern(oar::max_edge_group_frame);
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.edge_group(smallest).has_value());
        BOOST_TEST(link.edge_group(largest).has_value());
        BOOST_TEST(
            (link.edge_group(std::span{smallest}.first(10)).error().code == LinkErrc::bad_request));
        BOOST_TEST((link.edge_group(pattern(oar::max_edge_group_frame + 1)).error().code ==
                    LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.edge_groups.size() == 2U);
    BOOST_TEST(role.edge_groups[0] == smallest);
    BOOST_TEST(role.edge_groups[1] == largest);

    // A role built before task 14 (the default) answers unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    const auto refused = other_link.edge_group(smallest);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().status == oar::Status::unsupported));
}

// fleet-scale-networking task 5: vendor type 0x30 carries a VPC stream
// frame whole, in chunks, from a header-only delta to the largest frame.
BOOST_AUTO_TEST_CASE(vpc_streams_are_forwarded_whole_in_chunks) {
    BOOST_TEST(static_cast<int>(mctp::VendorType::vpc_stream) == 0x30);
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    MeterRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto smallest = pattern(oar::min_vpc_stream_frame);
    const auto largest = pattern(oar::max_vpc_stream_frame);
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.vpc_stream(smallest).has_value());
        BOOST_TEST(link.vpc_stream(largest).has_value());
        BOOST_TEST(
            (link.vpc_stream(std::span{smallest}.first(10)).error().code == LinkErrc::bad_request));
        BOOST_TEST((link.vpc_stream(pattern(oar::max_vpc_stream_frame + 1)).error().code ==
                    LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.vpc_streams.size() == 2U);
    BOOST_TEST(role.vpc_streams[0] == smallest);
    BOOST_TEST(role.vpc_streams[1] == largest);

    // A role that applies no streams (the default) answers unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    const auto refused = other_link.vpc_stream(smallest);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().status == oar::Status::unsupported));
}

BOOST_AUTO_TEST_CASE(roles_without_group_meters_answer_unsupported) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;  // keeps the defaults
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const Server server{endpoint, fake};
    const auto policy = link.group_policy(pattern(oar::group_policy_frame_size));
    BOOST_REQUIRE(!policy.has_value());
    BOOST_TEST((policy.error().status == oar::Status::unsupported));
    const auto usage = link.group_usage();
    BOOST_REQUIRE(!usage.has_value());
    BOOST_TEST((usage.error().status == oar::Status::unsupported));
    const auto members = link.group_members(pattern(100));
    BOOST_REQUIRE(!members.has_value());
    BOOST_TEST((members.error().status == oar::Status::unsupported));
    const auto joins = link.group_membership(std::nullopt);
    BOOST_REQUIRE(!joins.has_value());
    BOOST_TEST((joins.error().status == oar::Status::unsupported));
}

// A hold role: configs, ops and lease grants in, reports out.
class HoldRole final : public OarHandler {
public:
    std::vector<std::vector<std::byte>> configs;
    std::vector<std::vector<std::byte>> ops;
    std::vector<oar::LeaseGrant> grants;
    oar::ReportQueue reports;

    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return oar::Inventory{.role = oar::Role::hold, .vtep = {}, .functions = {}};
    }
    auto prepare_function(const oar::PrepareFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto clean_function(const oar::CleanFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto deliver_key(const oar::DeliverKey&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto drop_key(const oar::DropKey&) -> oar::Status override { return oar::Status::unsupported; }
    auto map_update(std::span<const std::byte>) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto replica_config(std::span<const std::byte> frame) -> oar::Status override {
        configs.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    auto volume_op(std::span<const std::byte> frame) -> oar::Status override {
        ops.emplace_back(frame.begin(), frame.end());
        return oar::Status::ok;
    }
    auto lease_grant(const oar::LeaseGrant& g) -> oar::Status override {
        grants.push_back(g);
        return oar::Status::ok;
    }
    auto hold_reports(const oar::ReportRequest& r)
        -> std::expected<oar::ReportChunk, oar::Status> override {
        return reports.serve(r);
    }
    std::vector<std::byte> csr;
    std::vector<std::vector<std::byte>> chains;
    oar::Status install = oar::Status::ok;
    auto cert_request() -> std::expected<oar::CertAnswer, oar::Status> override {
        return oar::CertAnswer{.role = oar::Role::hold, .csr = csr};
    }
    auto role_certificate(std::span<const std::byte> chain) -> oar::Status override {
        chains.emplace_back(chain.begin(), chain.end());
        return install;
    }
};

BOOST_AUTO_TEST_CASE(hold_role_takes_configs_ops_and_grants) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    HoldRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto config_frame = pattern(oar::max_replica_config_frame);
    const auto op_frame = pattern(oar::volume_op_frame_size);
    {
        const Server server{endpoint, role};
        BOOST_TEST((link.function_inventory().value().role == oar::Role::hold));
        BOOST_TEST(link.replica_config(config_frame).has_value());
        BOOST_TEST(link.volume_op(op_frame).has_value());
        BOOST_TEST(link.lease_grant({.volume_id = 7, .epoch = 3}).has_value());
        BOOST_TEST((link.replica_config(std::span{config_frame}.first(10)).error().code ==
                    LinkErrc::bad_request));
        BOOST_TEST(
            (link.lease_grant({.volume_id = 7, .epoch = 0}).error().code == LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.configs.size() == 1U);
    BOOST_TEST(role.configs[0] == config_frame);
    BOOST_REQUIRE(role.ops.size() == 1U);
    BOOST_TEST(role.ops[0] == op_frame);
    BOOST_REQUIRE(role.grants.size() == 1U);
    BOOST_TEST((role.grants[0] == oar::LeaseGrant{.volume_id = 7, .epoch = 3}));
}

BOOST_AUTO_TEST_CASE(hold_reports_arrive_whole_and_once) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    HoldRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto big = pattern(3 * oar::max_report_chunk + 7);  // four chunks
    const auto small = pattern(40);
    BOOST_REQUIRE(role.reports.push(1000, big));
    BOOST_REQUIRE(role.reports.push(1001, small));
    BOOST_REQUIRE(role.reports.push(1002, small));
    {
        const Server server{endpoint, role};
        auto got = link.hold_reports(2);
        BOOST_REQUIRE(got.has_value());
        BOOST_REQUIRE(got->size() == 2U);
        BOOST_TEST((*got)[0] == big);
        BOOST_TEST((*got)[1] == small);
        got = link.hold_reports(8);  // acknowledges 1001, then takes 1002
        BOOST_REQUIRE(got.has_value());
        BOOST_TEST(got->size() == 1U);
        got = link.hold_reports(8);
        BOOST_REQUIRE(got.has_value());
        BOOST_TEST(got->empty());
    }
    BOOST_TEST(role.reports.size() == 0U);
}

BOOST_AUTO_TEST_CASE(enrollment_requests_and_certificates_cross_whole) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    HoldRole role;
    role.csr = pattern(oar::max_csr);
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto chain = pattern(oar::max_cert_chain);  // five chunks
    {
        const Server server{endpoint, role};
        auto asked = link.cert_request();
        BOOST_REQUIRE(asked.has_value());
        BOOST_TEST((asked->role == oar::Role::hold));
        BOOST_TEST(asked->csr == role.csr);
        BOOST_TEST(link.role_certificate(chain).has_value());
        BOOST_TEST(
            (link.role_certificate({}).error().code == LinkErrc::bad_request));  // never sent
        BOOST_TEST((link.role_certificate(pattern(oar::max_cert_chain + 1)).error().code ==
                    LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.chains.size() == 1U);
    BOOST_TEST(role.chains[0] == chain);

    // Nothing wanted, and a refused chain.
    role.csr.clear();
    role.install = oar::Status::failed;
    {
        const Server server{endpoint, role};
        auto asked = link.cert_request();
        BOOST_REQUIRE(asked.has_value());
        BOOST_TEST(asked->csr.empty());
        BOOST_TEST((link.role_certificate(pattern(10)).error().status == oar::Status::failed));
    }
}

// fleet-cells task 3c: cell key frames cross whole, in chunks, to the sink
// the role set; a role with none answers unsupported.
BOOST_AUTO_TEST_CASE(cell_key_frames_reach_the_role_s_sink_in_chunks) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;
    std::vector<std::vector<std::byte>> sunk;  // read after the server stops
    oar::Status answer = oar::Status::ok;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const auto largest = pattern(oar::max_cell_key_frame);
    const auto small = pattern(oar::max_map_chunk);  // one chunk
    {
        const Server server{endpoint, fake};
        BOOST_TEST((link.cell_key(small).error().status == oar::Status::unsupported));
    }
    fake.set_cell_key_sink([&](std::span<const std::byte> frame) {
        sunk.emplace_back(frame.begin(), frame.end());
        return answer;
    });
    {
        const Server server{endpoint, fake};
        BOOST_TEST(link.cell_key(largest).has_value());
        BOOST_TEST(link.cell_key(small).has_value());
        BOOST_TEST((link.cell_key({}).error().code == LinkErrc::bad_request));  // never sent
        BOOST_TEST((link.cell_key(pattern(oar::max_cell_key_frame + 1)).error().code ==
                    LinkErrc::bad_request));
    }
    BOOST_REQUIRE(sunk.size() == 2U);
    BOOST_TEST(sunk[0] == largest);
    BOOST_TEST(sunk[1] == small);
    answer = oar::Status::failed;
    {
        const Server server{endpoint, fake};
        BOOST_TEST((link.cell_key(small).error().status == oar::Status::failed));
    }
}

BOOST_AUTO_TEST_CASE(roles_without_replicas_answer_unsupported) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    FakeOar fake;  // keeps the defaults
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const Server server{endpoint, fake};
    BOOST_TEST((link.replica_config(pattern(oar::min_replica_config_frame)).error().status ==
                oar::Status::unsupported));
    BOOST_TEST((link.volume_op(pattern(oar::volume_op_frame_size)).error().status ==
                oar::Status::unsupported));
    BOOST_TEST((link.lease_grant({.volume_id = 1, .epoch = 1}).error().status ==
                oar::Status::unsupported));
    BOOST_TEST((link.hold_reports(1).error().status == oar::Status::unsupported));
    BOOST_TEST((link.cert_request().error().status == oar::Status::unsupported));
    BOOST_TEST((link.role_certificate(pattern(10)).error().status == oar::Status::unsupported));
    BOOST_TEST((link.eject({.fn = 0, .op = oar::EjectOp::query}).error().status ==
                oar::Status::unsupported));
    BOOST_TEST((link.copy_volume({.op = oar::CopyOp::query,
                                  .direction = oar::CopyDirection::to_network,
                                  .mib_per_s = 0,
                                  .local_volume_id = 1,
                                  .network_volume_id = 2,
                                  .attachment_id = 3,
                                  .generation = 1,
                                  .local_key = std::nullopt,
                                  .network_key = std::nullopt})
                    .error()
                    .status == oar::Status::unsupported));
    BOOST_TEST((link.self_test().error().status == oar::Status::unsupported));
}

namespace {

// A khold role's self-test trigger (kythira khold-block-service task 17).
class SelfTestingRole final : public ak::helm::OarHandler {
public:
    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return oar::Inventory{.role = oar::Role::khold, .vtep = {}, .functions = {}};
    }
    auto prepare_function(const oar::PrepareFunction& /*r*/) -> oar::Status override {
        return oar::Status::unknown_function;
    }
    auto clean_function(const oar::CleanFunction& /*r*/) -> oar::Status override {
        return oar::Status::unknown_function;
    }
    auto deliver_key(const oar::DeliverKey& /*r*/) -> oar::Status override {
        return oar::Status::unknown_function;
    }
    auto drop_key(const oar::DropKey& /*r*/) -> oar::Status override {
        return oar::Status::unknown_function;
    }
    auto map_update(std::span<const std::byte> /*f*/) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto self_test() -> oar::Status override {
        ++tests;
        return tests > 1 ? oar::Status::busy : oar::Status::ok;
    }
    int tests{0};
};

}  // namespace

BOOST_AUTO_TEST_CASE(self_test_requests_cross_and_carry_the_answer) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    SelfTestingRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, role};
        BOOST_TEST((link.function_inventory().value().role == oar::Role::khold));
        BOOST_TEST(link.self_test().has_value());
        BOOST_TEST((link.self_test().error().status == oar::Status::busy));
    }
    BOOST_TEST(role.tests == 2);
}

namespace {

// A storage role's half of cooperative detach: one function, which the
// guest releases at once.
class EjectingRole final : public ak::helm::OarHandler {
public:
    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return oar::Inventory{.role = oar::Role::blk, .vtep = {}, .functions = {}};
    }
    auto prepare_function(const oar::PrepareFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto clean_function(const oar::CleanFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto deliver_key(const oar::DeliverKey& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto drop_key(const oar::DropKey& /*r*/) -> oar::Status override { return oar::Status::ok; }
    auto map_update(std::span<const std::byte> /*f*/) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto eject(const oar::Eject& r) -> std::expected<oar::EjectState, oar::Status> override {
        seen.push_back(r);
        if (r.fn != 0) {
            return std::unexpected(oar::Status::unknown_function);
        }
        if (r.op == oar::EjectOp::request) {
            state = oar::EjectState::released;
        } else if (r.op == oar::EjectOp::cancel) {
            state = oar::EjectState::none;
        }
        return state;
    }
    oar::EjectState state{oar::EjectState::none};
    std::vector<oar::Eject> seen;
};

}  // namespace

namespace {

// A network role with a storage target (dpu-profiles task 8), as far as
// storage_access goes: function 0 is its one NIC.
struct StorageNetRole final : OarHandler {
    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return oar::Inventory{.role = oar::Role::net, .vtep = {}, .functions = {}};
    }
    auto prepare_function(const oar::PrepareFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto clean_function(const oar::CleanFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto deliver_key(const oar::DeliverKey& /*r*/) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto drop_key(const oar::DropKey& /*r*/) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto map_update(std::span<const std::byte> /*f*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto storage_access(const oar::StorageAccessRequest& r) -> oar::Status override {
        seen.push_back(r);
        return r.fn == 0 ? oar::Status::ok : oar::Status::unknown_function;
    }
    std::vector<oar::StorageAccessRequest> seen;
    // A blk role's target functions (storage-vm-nvme task 17), copied as
    // a role must: the request is wiped after the call.
    auto target_access(const oar::TargetAccess& a) -> oar::Status override {
        names.emplace_back(a.name);
        secrets.emplace_back(a.secret);
        return oar::target_index(a.fn) == 0 ? oar::Status::ok : oar::Status::unknown_function;
    }
    std::vector<std::string> names;
    std::vector<std::string> secrets;
};

}  // namespace

BOOST_AUTO_TEST_CASE(storage_access_reaches_the_net_role) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    StorageNetRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.storage_access({.fn = 0, .ports = 0x01}).has_value());
        BOOST_TEST(link.storage_access({.fn = 0, .ports = 0}).has_value());
        BOOST_TEST((link.storage_access({.fn = 4, .ports = 0x02}).error().status ==
                    oar::Status::unknown_function));
        BOOST_TEST((link.storage_access({.fn = 0, .ports = 0x04}).error().code ==
                    LinkErrc::bad_request));  // never sent
    }
    BOOST_REQUIRE(role.seen.size() == 3U);
    BOOST_TEST((role.seen[0] == oar::StorageAccessRequest{.fn = 0, .ports = 0x01}));
    BOOST_TEST((role.seen[2] == oar::StorageAccessRequest{.fn = 4, .ports = 0x02}));

    // A role that predates it (the default handler) says unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    EjectingRole old;
    OarEndpoint old_endpoint{*oar_c, oar_config()};
    OarLink old_link{*helm_c, config()};
    const Server server{old_endpoint, old};
    BOOST_TEST((old_link.storage_access({.fn = 0, .ports = 0x01}).error().status ==
                oar::Status::unsupported));
}

BOOST_AUTO_TEST_CASE(target_access_reaches_the_role) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    StorageNetRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const oar::TargetAccess access{.fn = oar::target_function_bit,
                                   .interface = ak::proto::GuestBlockInterface::nvme_tcp,
                                   .name = "nqn.2014-08.org.nvmexpress:uuid:guest",
                                   .secret = "DHHC-1:00:c2VjcmV0:"};
    {
        const Server server{endpoint, role};
        BOOST_TEST(link.target_access(access).has_value());
        auto other = access;
        other.fn = oar::target_function_bit | 1;
        BOOST_TEST((link.target_access(other).error().status == oar::Status::unknown_function));
        other.fn = 0;  // not a target function: never sent
        BOOST_TEST((link.target_access(other).error().code == LinkErrc::bad_request));
    }
    BOOST_REQUIRE(role.names.size() == 2U);
    BOOST_TEST(role.names[0] == access.name);
    BOOST_TEST(role.secrets[0] == access.secret);

    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    EjectingRole old;
    OarEndpoint old_endpoint{*oar_c, oar_config()};
    OarLink old_link{*helm_c, config()};
    const Server server{old_endpoint, old};
    BOOST_TEST((old_link.target_access(access).error().status == oar::Status::unsupported));
}

BOOST_AUTO_TEST_CASE(eject_requests_and_answers_cross) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    EjectingRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, role};
        BOOST_TEST(
            (link.eject({.fn = 0, .op = oar::EjectOp::query}).value() == oar::EjectState::none));
        BOOST_TEST((link.eject({.fn = 0, .op = oar::EjectOp::request}).value() ==
                    oar::EjectState::released));
        BOOST_TEST(
            (link.eject({.fn = 0, .op = oar::EjectOp::cancel}).value() == oar::EjectState::none));
        BOOST_TEST((link.eject({.fn = 9, .op = oar::EjectOp::query}).error().status ==
                    oar::Status::unknown_function));
        BOOST_TEST((link.eject({.fn = 0, .op = static_cast<oar::EjectOp>(7)}).error().code ==
                    LinkErrc::bad_request));  // never sent
    }
    BOOST_TEST(role.seen.size() == 4U);
}

namespace {

// A storage role's half of a conversion: remembers the keys of a start
// (copied, as the message is wiped after the call) and answers progress.
class CopyingRole final : public ak::helm::OarHandler {
public:
    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return oar::Inventory{.role = oar::Role::blk, .vtep = {}, .functions = {}};
    }
    auto prepare_function(const oar::PrepareFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto clean_function(const oar::CleanFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto deliver_key(const oar::DeliverKey& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto drop_key(const oar::DropKey& /*r*/) -> oar::Status override { return oar::Status::ok; }
    auto map_update(std::span<const std::byte> /*f*/) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto copy_volume(const oar::CopyVolume& r)
        -> std::expected<oar::CopyAnswer, oar::Status> override {
        ops.push_back(r.op);
        if (r.local_volume_id == 99) {
            return std::unexpected(oar::Status::busy);
        }
        if (r.op == oar::CopyOp::start) {
            local_key.assign(r.local_key->begin(), r.local_key->end());
            network_key.assign(r.network_key->begin(), r.network_key->end());
        }
        return oar::CopyAnswer{.state = oar::CopyVolumeState::copying,
                               .failure = oar::CopyVolumeFailure::none,
                               .total_bytes = 8,
                               .done_bytes = 4,
                               .written_bytes = 2};
    }
    std::vector<oar::CopyOp> ops;
    std::vector<std::byte> local_key;
    std::vector<std::byte> network_key;
};

auto test_scoped_key(std::byte fill) -> ak::helm::ScopedKey {
    std::array<std::byte, ak::helm::volume_key_size> raw{};
    raw.fill(fill);
    return ScopedKeyTestAccess::make(raw);
}

}  // namespace

BOOST_AUTO_TEST_CASE(copy_volume_requests_and_answers_cross) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    CopyingRole role;
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    const oar::CopyVolume head{.op = oar::CopyOp::start,
                               .direction = oar::CopyDirection::to_network,
                               .mib_per_s = 0,
                               .local_volume_id = 1,
                               .network_volume_id = 2,
                               .attachment_id = 3,
                               .generation = 1,
                               .local_key = std::nullopt,
                               .network_key = std::nullopt};
    {
        const Server server{endpoint, role};
        const auto started =
            link.copy_volume(head, test_scoped_key(std::byte{1}), test_scoped_key(std::byte{2}));
        BOOST_REQUIRE(started.has_value());
        BOOST_TEST(started->done_bytes == 4U);
        BOOST_TEST((role.local_key == std::vector<std::byte>(64, std::byte{1})));
        BOOST_TEST((role.network_key == std::vector<std::byte>(64, std::byte{2})));
        auto q = head;
        q.op = oar::CopyOp::query;
        BOOST_TEST((link.copy_volume(q).value().state == oar::CopyVolumeState::copying));
        q.op = oar::CopyOp::release;
        BOOST_TEST(link.copy_volume(q).has_value());
        // A refusal carries its status; bad arguments never reach the wire.
        q.local_volume_id = 99;
        BOOST_TEST((link.copy_volume(q).error().status == oar::Status::busy));
        BOOST_TEST((link.copy_volume(head).error().code == LinkErrc::bad_request));  // no keys
        BOOST_TEST(
            (link.copy_volume(q, test_scoped_key(std::byte{1}), test_scoped_key(std::byte{2}))
                 .error()
                 .code == LinkErrc::bad_request));  // keys on a release
    }
    BOOST_TEST(role.ops.size() == 4U);
}

BOOST_AUTO_TEST_CASE(names) {
    BOOST_TEST(std::string_view{ak::helm::to_string(LinkErrc::refused)} == "refused");
    BOOST_TEST(std::string_view{ak::helm::to_string(BindingError::queue_full)} == "queue_full");
    BOOST_TEST(helm_side.reversed().reversed().local_eid == helm_side.local_eid);
}

BOOST_AUTO_TEST_SUITE_END()

// fleet-scale-networking task 9: a network role's stream_status crosses
// OarLink in pages that agree on the total, the head and the order.
class StreamFake final : public OarHandler {
public:
    ak::proto::StreamRoleStatus role{.bulk_up = true,
                                     .nic_entries = {.use = 7, .budget = 1'048'576},
                                     .held_deltas = {.use = 2, .budget = 4096},
                                     .certified_peers = {},
                                     .credentials = {},
                                     .lookup_cache = {},
                                     .pending_notices = 1,
                                     .refused = 3,
                                     .over_budget = 0,
                                     .deltas_dropped = 4,
                                     .bulk_fallbacks = 5,
                                     .bulk_bytes = 1 << 20,
                                     .bulk_fetch_ms = 12,
                                     .bulk_failures = 2};
    std::vector<ak::proto::StreamVniStatus> vnis;
    bool change_head{false};  // pages after the first claim another head
    int snapshots{0};

    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return std::unexpected(oar::Status::failed);
    }
    auto prepare_function(const oar::PrepareFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto clean_function(const oar::CleanFunction&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto deliver_key(const oar::DeliverKey&) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto drop_key(const oar::DropKey&) -> oar::Status override { return oar::Status::unsupported; }
    auto map_update(std::span<const std::byte>) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto stream_status(std::uint32_t cursor)
        -> std::expected<oar::StreamStatusPage, oar::Status> override {
        auto page = _pager.page(cursor, [this] {
            ++snapshots;
            return oar::StreamStatusPager::Snapshot{.role = role, .vnis = vnis};
        });
        if (page && cursor != 0 && change_head) {
            ++page->role.refused;
        }
        return page;
    }

private:
    oar::StreamStatusPager _pager;
};

BOOST_AUTO_TEST_CASE(stream_status_crosses) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    StreamFake role;
    for (std::uint32_t v = 400; v >= 1; --v) {  // three pages, out of order
        role.vnis.push_back({.vni = v,
                             .incarnation = 1,
                             .sequence = v * 10ULL,
                             .flags = v == 9 ? ak::proto::stream_vni_gap : std::uint8_t{0},
                             .oldest_hold_ms = v == 9 ? 700U : 0U});
    }
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, role};
        auto status = link.stream_status();
        BOOST_REQUIRE(status.has_value());
        BOOST_TEST((status->role == role.role));
        BOOST_REQUIRE(status->vnis.size() == 400U);
        BOOST_TEST(status->vnis.front().vni == 1U);
        BOOST_TEST(status->vnis.back().sequence == 4000U);
        BOOST_TEST(status->vnis[8].oldest_hold_ms == 700U);
        BOOST_TEST(role.snapshots == 1);

        // A head that changes part way is a bad response.
        role.change_head = true;
        BOOST_TEST((link.stream_status().error().code == LinkErrc::bad_response));

        // A role with no stream VNIs still reports its head.
        role.change_head = false;
        role.vnis.clear();
        auto none = link.stream_status();
        BOOST_REQUIRE(none.has_value());
        BOOST_TEST(none->vnis.empty());
        BOOST_TEST(none->role.nic_entries.use == 7U);
    }

    // Roles built before task 9 answer unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    FakeOar fake;
    OarEndpoint other{*oar_c, oar_config()};
    OarLink other_link{*helm_c, config()};
    const Server server{other, fake};
    BOOST_TEST((other_link.stream_status().error().status == oar::Status::unsupported));
}

namespace {

// A network role serving `count` NICs (bluefield2-control-card task 12):
// held_functions takes more than one page.
struct HoldingRole final : OarHandler {
    explicit HoldingRole(std::uint16_t count) {
        for (std::uint16_t fn = 0; fn < count; ++fn) {
            held.push_back({.fn = fn, .type = ak::helm::FunctionType::nic_vf, .vm_id = 1000U + fn});
        }
    }
    auto function_inventory() -> std::expected<oar::Inventory, oar::Status> override {
        return oar::Inventory{.role = oar::Role::net, .vtep = {}, .functions = {}};
    }
    auto prepare_function(const oar::PrepareFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto clean_function(const oar::CleanFunction& /*r*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto deliver_key(const oar::DeliverKey& /*r*/) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto drop_key(const oar::DropKey& /*r*/) -> oar::Status override {
        return oar::Status::unsupported;
    }
    auto map_update(std::span<const std::byte> /*f*/) -> oar::Status override {
        return oar::Status::ok;
    }
    auto health() -> std::expected<oar::Health, oar::Status> override { return oar::Health{}; }
    auto held_functions() -> std::expected<std::vector<oar::HeldFunction>, oar::Status> override {
        ++asked;
        return held;
    }
    std::vector<oar::HeldFunction> held;
    int asked{0};
};

}  // namespace

BOOST_AUTO_TEST_CASE(held_functions_reach_helm_page_by_page) {
    auto [helm_b, oar_b] = InProcessBinding::make_pair();
    HoldingRole role{static_cast<std::uint16_t>(oar::max_held_functions + 3)};
    OarEndpoint endpoint{*oar_b, oar_config()};
    OarLink link{*helm_b, config()};
    {
        const Server server{endpoint, role};
        const auto got = link.held_functions();
        BOOST_REQUIRE(got.has_value());
        BOOST_TEST((*got == role.held));
        BOOST_TEST(role.asked == 2);
    }

    // A role that predates it (the default handler) says unsupported.
    auto [helm_c, oar_c] = InProcessBinding::make_pair();
    oar_link::StorageNetRole old;  // predates held_functions
    OarEndpoint old_endpoint{*oar_c, oar_config()};
    OarLink old_link{*helm_c, config()};
    const Server server{old_endpoint, old};
    BOOST_TEST((old_link.held_functions().error().status == oar::Status::unsupported));
}
