// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Fake khold nodes on 127.0.0.1 for the tests of khold's initiator side
// (KholdVolumeBackend, and the blk roles that put one behind a guest):
// each node answers hold wire version 2 over real TLS 1.3, leads the
// stripe groups the shared cluster state says it leads and redirects for
// the rest, and keeps the volume's blocks in that shared state.

#include <poll.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <variant>
#include <vector>

#include <boost/test/unit_test.hpp>

#include "common/crc32c.hpp"
#include "common/wire.hpp"
#include "proto/hold_stream.hpp"
#include "proto/hold_wire_v2.hpp"
#include "proto/server_identity.hpp"
#include "proto/volume_layout.hpp"
#include "tls/tls.hpp"
#include "tls_test_support.hpp"

namespace ak::test {

namespace khold_detail {
using Bytes = std::vector<std::byte>;
using Clock = std::chrono::steady_clock;
}  // namespace khold_detail

inline auto loopback_endpoint() -> proto::StorageEndpoint {
    proto::StorageEndpoint e{};
    e[10] = std::byte{0xFF};  // ::ffff:127.0.0.1
    e[11] = std::byte{0xFF};
    e[12] = std::byte{127};
    e[15] = std::byte{1};
    return e;
}

// What the fake nodes share: who leads each group, the volume's blocks,
// and what each server was asked.
struct KholdCluster {
    std::mutex mutex;
    std::map<std::uint64_t, std::uint64_t> leader;        // by group ID
    std::map<std::uint64_t, std::uint16_t> port;          // by server
    std::map<std::uint64_t, khold_detail::Bytes> blocks;  // by lba; absent: zeros
    std::map<std::uint64_t, std::size_t> redirects;       // by server
    std::map<std::uint64_t, std::size_t> served;          // block requests, by server
    proto::VolumeLayout l;
    std::uint32_t bs{512};  // the volume's block size
    khold_detail::Bytes read_data;
    khold_detail::Bytes read_crcs;

    auto answer(std::uint64_t server, const proto::HoldV2Frame& req) -> khold_detail::Bytes {
        const std::scoped_lock lock{mutex};
        const auto& h = req.header;
        proto::HoldV2Header r = h;
        r.flags = proto::hold_flags::response;
        r.status = proto::HoldV2Status::ok;
        proto::HoldV2Payload p = std::monostate{};
        if (h.epoch != l.epoch) {
            r.status = proto::HoldV2Status::stale_epoch;
            r.epoch = l.epoch;
        } else if (h.opcode == proto::HoldV2Opcode::hello) {
            r.opcode = proto::HoldV2Opcode::hello_ok;
            p = proto::HoldV2HelloOk{.block_size = bs,
                                     .capacity_blocks = l.capacity_blocks,
                                     .stripe_unit = l.stripe_unit,
                                     .stripe_width = static_cast<std::uint16_t>(l.groups.size())};
        } else if (h.opcode == proto::HoldV2Opcode::ping) {
        } else if (leader[h.group_id] != server) {
            ++redirects[server];
            const auto to = leader[h.group_id];
            r.opcode = proto::HoldV2Opcode::redirect;
            r.status = proto::HoldV2Status::not_leader;
            r.lba = 0;
            r.blocks = 0;
            p = proto::HoldV2Redirect{.leader_server = to,
                                      .endpoint = loopback_endpoint(),
                                      .port = port[to],
                                      .leader_term = 1};
        } else {
            ++served[server];
            r.term = 1;
            p = serve(req);
        }
        auto f = proto::encode_hold_v2_frame({.header = r, .payload = p});
        BOOST_TEST_REQUIRE(f.has_value());
        return *f;
    }

    auto serve(const proto::HoldV2Frame& req) -> proto::HoldV2Payload {
        const auto& h = req.header;
        switch (h.opcode) {
            case proto::HoldV2Opcode::write: {
                const auto& d = std::get<proto::BlockData>(req.payload);
                for (std::uint32_t b = 0; b < h.blocks; ++b) {
                    const auto block = d.data.subspan(std::size_t{b} * bs, bs);
                    blocks[h.lba + b] = khold_detail::Bytes{block.begin(), block.end()};
                }
                return std::monostate{};
            }
            case proto::HoldV2Opcode::discard:
            case proto::HoldV2Opcode::write_zeroes:
                for (std::uint32_t b = 0; b < h.blocks; ++b) {
                    blocks.erase(h.lba + b);
                }
                return std::monostate{};
            case proto::HoldV2Opcode::read: {
                // BlockData holds spans: the buffers outlive the encode.
                auto& data = read_data;
                auto& crcs = read_crcs;
                data.assign(std::size_t{h.blocks} * bs, std::byte{0});
                crcs.clear();
                ak::wire::Writer w{crcs};
                for (std::uint32_t b = 0; b < h.blocks; ++b) {
                    const auto it = blocks.find(h.lba + b);
                    if (it == blocks.end()) {
                        w.le32(0);
                        continue;
                    }
                    std::ranges::copy(it->second, data.begin() + static_cast<std::ptrdiff_t>(
                                                                     std::size_t{b} * bs));
                    w.le32(ak::crc32c::of(it->second));
                }
                return proto::BlockData{.block_size = bs, .crcs = crcs, .data = data};
            }
            default:
                return std::monostate{};
        }
    }
};

// A fake khold node on 127.0.0.1 serving `server` from the cluster, with
// a certificate that names `cert_id`. One thread accepts, one thread per
// connection serves it.
class KholdNode {
public:
    KholdNode(TestCa& ca, KholdCluster& cluster, std::uint64_t server, std::uint64_t cert_id)
        : _cluster{cluster}, _server{server} {
        const auto pem = ca.issue("khold", "IP:127.0.0.1, URI:" + proto::server_uri(cert_id));
        auto ctx = tls::Context::create({.role = tls::Role::server,
                                         .ca_pem = ca.cert_pem(),
                                         .cert_pem = pem.cert,
                                         .key_pem = pem.key,
                                         .peer_name = {}});
        BOOST_TEST_REQUIRE(ctx.has_value());
        _ctx.emplace(std::move(*ctx));
        auto listener = tls::Listener::bind("127.0.0.1", 0);
        BOOST_TEST_REQUIRE(listener.has_value());
        _listener.emplace(std::move(*listener));
        _thread = std::thread{[this] { accept_loop(); }};
    }
    KholdNode(const KholdNode&) = delete;
    auto operator=(const KholdNode&) -> KholdNode& = delete;
    KholdNode(KholdNode&&) = delete;
    auto operator=(KholdNode&&) -> KholdNode& = delete;
    ~KholdNode() {
        _stop.store(true);
        _thread.join();
        for (auto& t : _conns) {
            t.join();
        }
    }

    [[nodiscard]] auto port() const -> std::uint16_t { return _listener->port(); }

private:
    auto accept_loop() -> void {
        while (!_stop.load()) {
            const auto fd =
                _listener->accept_fd(khold_detail::Clock::now() + std::chrono::milliseconds{50});
            if (!fd) {
                continue;
            }
            auto s = tls::Stream::accept(*_ctx, *fd,
                                         khold_detail::Clock::now() + std::chrono::seconds{2});
            if (!s) {
                continue;
            }
            _conns.emplace_back([this, st = std::move(*s)]() mutable { serve(st); });
        }
    }

    auto serve(tls::Stream& s) -> void {
        proto::FrameAssembler in{proto::hold_v2_version};
        khold_detail::Bytes buf(64 * 1024);
        while (!_stop.load()) {
            const auto got = s.read_some(buf);
            if (!got) {
                break;
            }
            if (*got == 0) {
                if (!s.pending()) {
                    pollfd p{.fd = s.fd(), .events = POLLIN, .revents = 0};
                    static_cast<void>(::poll(&p, 1, 50));
                }
                continue;
            }
            in.feed(std::span{buf}.first(*got));
            for (;;) {
                auto f = in.next();
                if (!f || !f->has_value()) {
                    break;
                }
                const auto req = proto::decode_hold_v2_frame(**f);
                if (!req) {
                    continue;
                }
                const auto reply = _cluster.answer(_server, *req);
                if (!s.write_all(reply, khold_detail::Clock::now() + std::chrono::seconds{2})) {
                    s.close();
                    return;
                }
            }
        }
        s.close();
    }

    KholdCluster& _cluster;
    std::uint64_t _server;
    std::optional<tls::Context> _ctx;
    std::optional<tls::Listener> _listener;
    std::atomic<bool> _stop{false};
    std::thread _thread;
    std::vector<std::thread> _conns;
};

}  // namespace ak::test
