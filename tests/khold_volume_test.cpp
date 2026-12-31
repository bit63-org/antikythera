// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/khold-block-service/ task 16: the KholdVolumeBackend
// against fake khold nodes on loopback, over real TLS 1.3 with
// certificates from a throwaway CA and hold wire version 2. Each node
// leads the stripe groups the shared cluster state says it leads and
// redirects for the rest, so a striped write that starts at the wrong
// leader lands on the right one (Requirements 3.3, 11.3); discard frees
// blocks (4.2); and a node whose certificate names another server is
// never used (11.4, as hold's 13.1).

#define BOOST_TEST_MODULE khold_volume_test
#include <boost/test/unit_test.hpp>

#include <poll.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "common/crc32c.hpp"
#include "common/wire.hpp"
#include "khold_test_support.hpp"
#include "oar/blk/khold_volume_backend.hpp"
#include "proto/hold_stream.hpp"
#include "proto/hold_wire_v2.hpp"
#include "proto/server_identity.hpp"
#include "proto/volume_layout.hpp"
#include "test_support.hpp"
#include "tls/tls.hpp"
#include "tls_test_support.hpp"

namespace std {  // NOLINT(cert-dcl58-cpp): boost_test_print_type is found by ADL
auto boost_test_print_type(std::ostream& os, std::byte b) -> std::ostream& {
    return os << "0x" << std::hex << std::to_integer<unsigned>(b) << std::dec;
}
}  // namespace std

namespace {

namespace proto = ak::proto;
namespace tls = ak::tls;
namespace utf = boost::unit_test;
using namespace std::chrono_literals;
using namespace ak::oar::blk;
using Clock = std::chrono::steady_clock;
using Bytes = std::vector<std::byte>;
using proto::HoldV2Opcode;
using proto::HoldV2Status;

struct IgnoreSigpipe {
    IgnoreSigpipe() { static_cast<void>(std::signal(SIGPIPE, SIG_IGN)); }
};
const IgnoreSigpipe ignore_sigpipe;

constexpr std::uint64_t compute_id = 2;
constexpr std::uint64_t vol = 7;
constexpr std::uint64_t att = 100;
constexpr std::uint32_t bs = 512;
constexpr std::uint32_t su = 64 * 1024;  // 128 blocks
constexpr std::uint64_t capacity = 4096;
constexpr std::uint64_t group_base = 0x1000;

auto uri(std::uint64_t id) -> std::string {
    return "URI:" + proto::server_uri(id);
}

using Cluster = ak::test::KholdCluster;
using Node = ak::test::KholdNode;
using ak::test::loopback_endpoint;

auto blocks_of(std::uint64_t tag, std::size_t n) -> Bytes {
    Bytes b(n * bs);
    for (std::size_t i = 0; i < b.size(); ++i) {
        b[i] = static_cast<std::byte>((tag * 31) + (i * 7) + 1);
    }
    return b;
}

// Two groups, both with data members on servers 10 and 20 at their ports.
auto layout(const std::map<std::uint64_t, std::uint16_t>& ports) -> proto::VolumeLayout {
    proto::VolumeLayout l;
    l.key_id = 1;
    l.server_id = compute_id;
    l.volume_id = vol;
    l.epoch = 1;
    l.lineage_id = 9;
    l.capacity_blocks = capacity;
    l.block_size = bs;
    l.stripe_unit = su;
    l.commit_rule = proto::CommitRule::all_in_sync;
    l.qos = {.iops = 100000, .mib_per_s = 10000, .burst_iops = 100000, .burst_mib = 10000};
    l.timings = {.member_deadline_ms = 1000, .election_min_ms = 1000, .resync_window_s = 900};
    for (std::uint64_t i = 0; i < 2; ++i) {
        proto::StripeGroup g{.group_id = group_base + i, .members = {}};
        for (const auto& [server, port] : ports) {
            g.members.push_back({.server_id = server,
                                 .endpoint = loopback_endpoint(),
                                 .port = port,
                                 .kind = proto::MemberKind::data,
                                 .drive = 0});
        }
        l.groups.push_back(g);
    }
    l.attachments = {{.attachment_id = att,
                      .server_id = compute_id,
                      .generation = 1,
                      .mode = proto::AttachMode::rw}};
    return l;
}

auto backend(ak::test::TestCa& ca, std::chrono::milliseconds request_timeout = 30s)
    -> std::unique_ptr<KholdVolumeBackend> {
    const auto pem = ca.issue("compute", uri(compute_id));
    auto b = KholdVolumeBackend::create(
        {.initiator = {.attachment_id = att, .request_timeout = request_timeout},
         .tls = {.role = tls::Role::client,
                 .ca_pem = ca.cert_pem(),
                 .cert_pem = pem.cert,
                 .key_pem = pem.key,
                 .peer_name = {}},
         .connect_timeout = 2000ms,
         .write_timeout = 2000ms});
    BOOST_TEST_REQUIRE(b.has_value());
    return std::move(*b);
}

auto run(KholdVolumeBackend& b, const std::function<bool()>& done, Clock::duration limit = 10s)
    -> bool {
    const auto until = Clock::now() + limit;
    while (!done()) {
        if (Clock::now() >= until) {
            return false;
        }
        pollfd p{.fd = b.wake_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 50));
        static_cast<void>(b.poll());
    }
    return true;
}

struct Done {
    std::optional<BackendResult> result;
    auto fn() -> BackendCompletion {
        return [this](BackendResult r) { result = r; };
    }
    [[nodiscard]] auto ok() const -> bool { return result && result->has_value(); }
};

}  // namespace

BOOST_AUTO_TEST_CASE(stripes_a_volume_over_tls_and_follows_redirects,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    ak::test::TestCa ca{"storage CA"};
    Cluster cluster;
    Node n10{ca, cluster, 10, 10};
    Node n20{ca, cluster, 20, 20};
    {
        const std::scoped_lock lock{cluster.mutex};
        cluster.port = {{10, n10.port()}, {20, n20.port()}};
        cluster.l = layout(cluster.port);
        // The initiator first guesses server 10 for group 0: it redirects.
        cluster.leader = {{group_base, 20}, {group_base + 1, 20}};
    }
    auto b = backend(ca);
    BOOST_TEST(b->size_bytes() == 0U);

    // Submitted before the layout: held, not failed.
    const auto data = blocks_of(1, 300);  // stripe units 0, 1 and 2
    Done w;
    b->submit_write(64 * bs, data, w.fn());
    BOOST_TEST(!run(*b, [&] { return w.result.has_value(); }, 200ms));

    BOOST_TEST_REQUIRE(b->set_layout(cluster.l).has_value());
    BOOST_TEST(b->size_bytes() == capacity * bs);
    BOOST_TEST_REQUIRE(run(*b, [&] { return w.result.has_value(); }));
    BOOST_TEST(w.ok());
    {
        const std::scoped_lock lock{cluster.mutex};
        BOOST_TEST(cluster.blocks.size() == 300U);
        BOOST_TEST((cluster.blocks[64] == Bytes{data.begin(), data.begin() + bs}));
        BOOST_TEST((cluster.blocks[363] == Bytes{data.end() - bs, data.end()}));
    }

    Bytes back(data.size());
    Done r;
    b->submit_read(64 * bs, back, r.fn());
    BOOST_TEST_REQUIRE(run(*b, [&] { return r.result.has_value(); }));
    BOOST_TEST(r.ok());
    BOOST_TEST(back == data, boost::test_tools::per_element());

    // Discard the middle unit: it reads back as zeros, the rest stays.
    Done d;
    b->submit_discard(std::uint64_t{su}, su, d.fn());
    BOOST_TEST_REQUIRE(run(*b, [&] { return d.result.has_value(); }));
    BOOST_TEST(d.ok());
    Done r2;
    std::ranges::fill(back, std::byte{0xAA});
    b->submit_read(64 * bs, back, r2.fn());
    BOOST_TEST_REQUIRE(run(*b, [&] { return r2.result.has_value(); }));
    BOOST_TEST(r2.ok());
    const std::size_t before = su - (64 * bs);  // bytes of unit 0 written
    BOOST_TEST(std::ranges::equal(std::span{back}.first(before), std::span{data}.first(before)));
    BOOST_TEST(std::ranges::all_of(std::span{back}.subspan(before, su),
                                   [](std::byte x) { return x == std::byte{0}; }));
    BOOST_TEST(std::ranges::equal(std::span{back}.subspan(before + su),
                                  std::span{data}.subspan(before + su)));

    const std::scoped_lock lock{cluster.mutex};
    BOOST_TEST(cluster.redirects[10] >= 1U);
    BOOST_TEST(cluster.served[10] == 0U);
    BOOST_TEST(cluster.served[20] >= 4U);
    BOOST_TEST(b->take_faults().empty());
}

BOOST_AUTO_TEST_CASE(never_uses_a_node_whose_certificate_names_another_server,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    ak::test::TestCa ca{"storage CA"};
    Cluster cluster;
    Node impostor{ca, cluster, 10, 55};  // the layout's server 10, by a certificate for 55
    {
        const std::scoped_lock lock{cluster.mutex};
        cluster.port = {{10, impostor.port()}};
        cluster.l = layout(cluster.port);
        cluster.leader = {{group_base, 10}, {group_base + 1, 10}};
    }
    auto b = backend(ca, 1500ms);
    BOOST_TEST_REQUIRE(b->set_layout(cluster.l).has_value());
    const auto data = blocks_of(2, 8);
    Done w;
    b->submit_write(0, data, w.fn());
    BOOST_TEST_REQUIRE(run(*b, [&] { return w.result.has_value(); }));
    BOOST_TEST(!w.ok());
    BOOST_TEST(b->sessions_open() == 0U);
    const std::scoped_lock lock{cluster.mutex};
    BOOST_TEST(cluster.served[10] == 0U);
    BOOST_TEST(cluster.blocks.empty());
}
