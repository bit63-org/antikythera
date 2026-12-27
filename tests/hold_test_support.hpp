// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A hold primary on 127.0.0.1 for the network-volume tests of the blk
// roles (harbor's BlkRole and the storage VM's StorageRole): the
// ReplicaConfig the controller would sign for one volume, attached on the
// compute server, and the storage certificate that server presents.
// Signatures are a stand-in: every byte good_sig under controller_key.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <boost/test/unit_test.hpp>

#include "hold/server/node.hpp"
#include "hold/store/file_layer.hpp"
#include "proto/replica_config.hpp"
#include "proto/server_identity.hpp"
#include "tls/tls.hpp"
#include "tls_test_support.hpp"

namespace ak::test {

inline constexpr std::uint64_t compute_id = 2;  // the server under test
inline constexpr std::uint64_t hold_id = 5;
inline constexpr std::uint64_t net_attachment = 77;
inline constexpr std::uint16_t controller_key = 3;
inline constexpr auto good_sig = std::byte{0xA5};

// The stand-in for the controller-key check.
inline auto verify_good_sig(std::span<const std::byte> /*msg*/, std::span<const std::byte, 64> sig,
                            std::uint16_t key) -> bool {
    return key == controller_key &&
           std::ranges::all_of(sig, [](std::byte b) { return b == good_sig; });
}

// A hung-up hold must not end the test (the roles' mains ignore SIGPIPE).
struct IgnoreSigpipe {
    IgnoreSigpipe() { static_cast<void>(std::signal(SIGPIPE, SIG_IGN)); }
};
inline const IgnoreSigpipe ignore_sigpipe;

inline auto server_san(std::uint64_t id) -> std::string {
    return "URI:" + proto::server_uri(id);
}

struct NetVolume {
    std::uint64_t volume_id{0};
    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{512};
};

// The volume's ReplicaConfig as the controller signs it for `server`: one
// primary hold on 127.0.0.1:`port`, attached on compute_id.
inline auto net_config(const NetVolume& v, std::uint64_t server, std::uint16_t port,
                       std::uint64_t epoch = 1, proto::AttachMode mode = proto::AttachMode::rw)
    -> proto::ReplicaConfig {
    proto::ReplicaConfig c;
    c.key_id = controller_key;
    c.server_id = server;
    c.volume_id = v.volume_id;
    c.epoch = epoch;
    c.lineage_id = 9;
    c.capacity_blocks = v.capacity_blocks;
    c.block_size = v.block_size;
    c.qos = {.iops = 100000, .mib_per_s = 10000, .burst_iops = 100000, .burst_mib = 10000};
    c.lease_ms = 4000;
    proto::ReplicaMember m;
    m.server_id = hold_id;
    m.endpoint[10] = std::byte{0xFF};  // ::ffff:127.0.0.1
    m.endpoint[11] = std::byte{0xFF};
    m.endpoint[12] = std::byte{127};
    m.endpoint[15] = std::byte{1};
    m.port = port;
    m.role = proto::ReplicaRole::primary;
    m.replica_gen = 1;
    c.members = {m};
    c.attachments = {
        {.attachment_id = net_attachment, .server_id = compute_id, .generation = 1, .mode = mode}};
    c.signature.fill(good_sig);
    return c;
}

inline auto frame_of(const proto::ReplicaConfig& c) -> std::vector<std::byte> {
    auto f = proto::encode_replica_config(c);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

// A hold primary on 127.0.0.1, on its own thread.
class TestHold {
public:
    // With `source`, the volume is restored from it (block-volume task 23).
    TestHold(TestCa& ca, const NetVolume& volume,
             std::optional<proto::VolumeSource> source = std::nullopt) {
        const auto pem = ca.issue("hold", "IP:127.0.0.1, " + server_san(hold_id));
        auto node = hold::Node::create(
            _files, {.host = "127.0.0.1",
                     .port = 0,
                     .tls = {.role = tls::Role::server,
                             .ca_pem = ca.cert_pem(),
                             .cert_pem = pem.cert,
                             .key_pem = pem.key,
                             .peer_name = {}},
                     .server = {.server_id = hold_id, .data_dir = "/srv/hold", .leases = false},
                     .handshake_timeout = std::chrono::milliseconds{2000},
                     .write_timeout = std::chrono::milliseconds{2000}});
        BOOST_REQUIRE(node.has_value());
        _node = std::move(*node);
        auto first = net_config(volume, hold_id, port());
        if (source) {
            first.source = *source;
        }
        BOOST_REQUIRE(_node->server().apply_config(first, hold::Clock::now()).has_value());
        _thread = std::thread{[this] {
            while (!_stop.load()) {
                {
                    const std::scoped_lock lock{_mutex};
                    if (_pending) {
                        _applied =
                            _node->server().apply_config(*_pending, hold::Clock::now()).has_value();
                        _pending.reset();
                    }
                }
                _node->run_once(std::chrono::milliseconds{20});
            }
        }};
    }
    // Applies `c` on the node's thread (the server is single-threaded).
    auto apply(const proto::ReplicaConfig& c) -> bool {
        {
            const std::scoped_lock lock{_mutex};
            _applied.reset();
            _pending = c;
        }
        for (int i = 0; i < 200; ++i) {
            {
                const std::scoped_lock lock{_mutex};
                if (_applied) {
                    return *_applied;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
        return false;
    }
    TestHold(const TestHold&) = delete;
    auto operator=(const TestHold&) -> TestHold& = delete;
    TestHold(TestHold&&) = delete;
    auto operator=(TestHold&&) -> TestHold& = delete;
    ~TestHold() {
        _stop.store(true);
        _thread.join();
    }
    [[nodiscard]] auto port() const -> std::uint16_t { return _node->port(); }

private:
    hold::store::MemFiles _files;
    std::unique_ptr<hold::Node> _node;
    std::atomic<bool> _stop{false};
    std::mutex _mutex;
    std::optional<proto::ReplicaConfig> _pending;
    std::optional<bool> _applied;
    std::thread _thread;
};

// The storage certificate of the compute server.
inline auto compute_tls(TestCa& ca) -> tls::Config {
    const auto pem = ca.issue("compute", server_san(compute_id));
    return {.role = tls::Role::client,
            .ca_pem = ca.cert_pem(),
            .cert_pem = pem.cert,
            .key_pem = pem.key,
            .peer_name = {}};
}

}  // namespace ak::test
