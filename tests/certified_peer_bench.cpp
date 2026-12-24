// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Certified peer benchmark (.kiro/specs/fleet-scale-networking/ task 16,
// Requirement 10.4): 50,000 certified peers on one edge role's Tunnel,
// what they cost in memory, and how many certified handshakes per second
// the role answers.
//
//   certified_peer_bench [--peers N]
//
// The edge is a Tunnel with a CredentialStore, as an edge role runs it:
// no peer lists, only controller credentials, verified with Ed25519
// (hull's SignatureVerifier, the role's own). Each peer is a fresh
// initiator with its own key, address and credential: it sends its
// credential asking for the edge's, verifies the answer and runs
// WireGuard's handshake, then sends one payload, which must reach the
// edge. Initiators go away once connected; the edge keeps every peer
// with its session, as it would with that many hosts talking to it.
//
// Datagrams go through an in-memory queue, and both clocks are the
// bench's own: a new peer every millisecond (credentials stay valid
// throughout, and nothing idles out).
// The edge's verify limits are raised so the figures show what the CPU
// can do; with the default role_verify_rate a role verifies at most
// 2,000 new credentials a second, so a burst of new peers is paced by
// that, not by the CPU.
//
// It reports the edge's busy time per handshake (its receive() calls
// only: credential verify, the answer, the handshake response and the
// first payload), the handshakes per second that time allows on one
// core, the whole exchange's rate with both ends on this thread, the
// edge's resident memory per peer, and what one tick() costs with every
// peer live. The figures in .kiro/specs/fleet-scale-networking/design.md
// ("Benchmarks") come from a Release build with the defaults.

#include <malloc.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <memory>
#include <optional>
#include <print>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/net/credentials.hpp"
#include "oar/net/geneve.hpp"
#include "oar/net/tunnel.hpp"
#include "oar/net/wireguard.hpp"
#include "proto/vtep_credential.hpp"

namespace {

namespace net = ak::oar::net;
namespace wg = ak::oar::net::wg;
namespace geneve = ak::oar::net::geneve;
namespace proto = ak::proto;
using Clock = std::chrono::steady_clock;
using std::chrono::seconds;

constexpr std::size_t default_peers = 50'000;
constexpr std::uint16_t key_id = 1;
constexpr std::uint16_t flow = 50'000;
constexpr std::uint32_t cell = 7;
constexpr std::int64_t wall_start = 1'800'000'000;
constexpr std::uint64_t day = 86'400;
constexpr std::uint64_t edge_server = 1;

auto resident_bytes() -> std::size_t {
    std::ifstream statm{"/proc/self/statm"};
    std::size_t total = 0;
    std::size_t resident = 0;
    statm >> total >> resident;
    return resident * static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
}

auto mib(std::size_t bytes) -> double {
    return static_cast<double>(bytes) / (1024.0 * 1024.0);
}

auto signer() -> const ak::test::TestSigner& {
    static const ak::test::TestSigner s{ak::test::rfc_test1_secret};
    return s;
}

auto verifier() -> net::FrameVerifier {
    const std::array keys{ak::test::controller_key(key_id, ak::test::rfc_test1_public)};
    auto v = ak::hull::SignatureVerifier::create(keys);
    if (!v) {
        std::println(stderr, "certified_peer_bench: controller key refused");
        std::exit(EXIT_FAILURE);
    }
    auto shared = std::make_shared<ak::hull::SignatureVerifier>(std::move(*v));
    return [shared](std::span<const std::byte> msg,
                    std::span<const std::byte, net::frame_signature_size> sig,
                    std::uint16_t id) { return shared->verify(msg, sig, id).has_value(); };
}

// fd01::<n> for peers (n from 2), fd01::1 for the edge.
auto address(std::uint32_t n) -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0xFD};
    a[1] = std::byte{0x01};
    a[13] = static_cast<std::byte>(n >> 16U);
    a[14] = static_cast<std::byte>(n >> 8U);
    a[15] = static_cast<std::byte>(n);
    return a;
}

struct World {
    net::VtepClock::time_point now{seconds{1000}};
    std::chrono::system_clock::time_point wall{seconds{wall_start}};
    struct Datagram {
        net::Ipv6Address from{};
        net::Ipv6Address to{};
        std::vector<std::byte> bytes;
    };
    std::deque<Datagram> queue;
    std::uint64_t next_serial{1};

    [[nodiscard]] auto unix_now() const -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<seconds>(wall.time_since_epoch()).count());
    }
};

class QueueSender final : public net::DatagramSender {
public:
    QueueSender(World& world, const net::Ipv6Address& self) : _world{&world}, _self{self} {}
    auto send_to(const net::Ipv6Address& dst, std::uint16_t /*dst_port*/,
                 std::uint16_t /*flow_port*/, std::span<const std::byte> payload) -> bool override {
        _world->queue.push_back(
            {.from = _self, .to = dst, .bytes = {payload.begin(), payload.end()}});
        return true;
    }

private:
    World* _world;
    net::Ipv6Address _self;
};

// A credential for `key` at `addr`, signed like the controller signs it.
auto credential(World& world, const net::Ipv6Address& addr, const wg::Key& key,
                std::uint64_t server) -> std::vector<std::byte> {
    proto::VtepCredential c{.key_id = key_id,
                            .server_id = server,
                            .cell_id = cell,
                            .modes = proto::tunnel_mode_bit(proto::TunnelMode::wireguard),
                            .slot = 0,
                            .key_epoch = 1,
                            .vtep = addr,
                            .public_key = key,
                            .not_before = world.unix_now() - 60,
                            .not_after = world.unix_now() + day,
                            .serial = world.next_serial++,
                            .signature = {}};
    auto frame = proto::encode_vtep_credential(c).value();
    const auto sig = signer().sign(proto::credential_signed_bytes(frame));
    proto::set_credential_signature(frame, sig);
    return frame;
}

// One VTEP: a Tunnel with its own certified key.
struct Node {
    Node(World& w, const net::Ipv6Address& at, std::uint64_t server, net::TunnelConfig config)
        : addr{at},
          sender{w, addr},
          store{net::CredentialConfig{.server_id = server,
                                      .vtep = addr,
                                      .skew = seconds{300},
                                      .wall_clock = [&w] { return w.wall; }},
                verifier()} {
        config.clock = [&w] { return w.now; };
        config.wall_clock = [&w] { return w.wall; };
        auto t = net::Tunnel::create(sender, std::move(config));
        const auto k = wg::generate_private_key();
        if (!t || !k || !(*t)->set_private_key(k->span())) {
            std::println(stderr, "certified_peer_bench: tunnel setup failed");
            std::exit(EXIT_FAILURE);
        }
        tunnel = std::move(*t);
        const auto pub = *tunnel->public_key();
        if (!net::accepted(store.install_own(credential(w, addr, pub, server), pub))) {
            std::println(stderr, "certified_peer_bench: own credential refused");
            std::exit(EXIT_FAILURE);
        }
        tunnel->set_credentials(&store);
    }

    net::Ipv6Address addr;
    QueueSender sender;
    net::CredentialStore store;
    std::unique_ptr<net::Tunnel> tunnel;
};

struct Totals {
    Clock::duration edge{0};  // inside the edge's receive()
    std::size_t payloads{0};  // payloads the edge returned
};

// Delivers everything queued (and whatever that queues) between the edge
// and one initiator, timing the edge's receive() calls.
auto deliver(World& w, Node& edge, Node& peer, Totals& t) -> void {
    while (!w.queue.empty()) {
        auto d = std::move(w.queue.front());
        w.queue.pop_front();
        if (d.to == edge.addr) {
            const auto start = Clock::now();
            const auto got = edge.tunnel->receive(d.bytes, d.from);
            t.edge += Clock::now() - start;
            if (got) {
                ++t.payloads;
            }
        } else if (d.to == peer.addr) {
            static_cast<void>(peer.tunnel->receive(d.bytes, d.from));
        }
    }
}

auto bench(std::size_t peers) -> bool {
    World w;
    net::TunnelConfig edge_config{};
    edge_config.role_verify_rate = 1e9;  // the CPU, not the policy
    edge_config.source_verify_rate = 1e9;
    edge_config.credential_cache_size = std::max<std::size_t>(peers, 65'536);
    const auto rss_start = resident_bytes();
    auto edge = std::make_unique<Node>(w, address(1), edge_server, edge_config);
    malloc_trim(0);
    const auto rss_edge = resident_bytes();

    // Each peer's key and credential are made before its exchange, outside
    // both timed regions.
    Totals t;
    Clock::duration exchanges{0};
    for (std::size_t i = 0; i < peers; ++i) {
        const auto n = static_cast<std::uint32_t>(i + 2);
        // New peers arrive 1 ms apart on the bench's clock: the edge
        // tracks at most max_sources (4,096) sources seen in the last
        // second for its per-source limit and refuses new ones past that,
        // so a frozen clock would stop at peer 4,096.
        w.now += std::chrono::milliseconds{1};
        w.wall += std::chrono::milliseconds{1};
        Node peer{w, address(n), 100 + i, net::TunnelConfig{}};
        const auto start = Clock::now();
        // The first send asks for the edge's credential and starts the
        // handshake; the second carries the payload over the new session.
        static_cast<void>(
            peer.tunnel->send_to(edge->addr, geneve::udp_port, flow, std::vector<std::byte>(4)));
        deliver(w, *edge, peer, t);
        const bool sent =
            peer.tunnel->send_to(edge->addr, geneve::udp_port, flow, std::vector<std::byte>(4));
        deliver(w, *edge, peer, t);
        exchanges += Clock::now() - start;
        if (!sent || t.payloads != i + 1) {
            std::println(stderr, "certified_peer_bench: peer {} did not connect", i);
            return false;
        }
    }
    w.queue.clear();
    malloc_trim(0);
    const auto rss_peers = resident_bytes();

    const auto status = edge->tunnel->peers();
    const auto live = std::ranges::count_if(
        status, [](const net::TunnelPeerStatus& p) { return p.session && p.certified; });
    const auto& c = edge->tunnel->counters();
    const double edge_s = std::chrono::duration<double>(t.edge).count();
    const double all_s = std::chrono::duration<double>(exchanges).count();
    const auto held = rss_peers - rss_edge;
    std::println("edge: {} certified peers, {} with a live session ({} verified, {} sessions)",
                 status.size(), live, c.credentials_verified, c.sessions_established);
    std::println(
        "handshakes: edge busy {:.1f} us each, {:.0f} per second on one core; "
        "whole exchange (both ends) {:.0f} per second",
        edge_s * 1e6 / static_cast<double>(peers), static_cast<double>(peers) / edge_s,
        static_cast<double>(peers) / all_s);
    std::println(
        "memory: {:.1f} MiB resident for the peers ({:.0f} bytes each); edge alone "
        "{:.1f} MiB",
        mib(held), static_cast<double>(held) / static_cast<double>(peers),
        mib(rss_edge - rss_start));

    // One timer pass over every peer, as the role's loop runs it.
    w.now += std::chrono::milliseconds{100};
    constexpr int ticks = 20;
    const auto start = Clock::now();
    for (int i = 0; i < ticks; ++i) {
        static_cast<void>(edge->tunnel->tick());
    }
    const double tick_us =
        std::chrono::duration<double, std::micro>(Clock::now() - start).count() / ticks;
    std::println("tick: {:.0f} us with {} peers ({:.1f} ns per peer)", tick_us, status.size(),
                 tick_us * 1e3 / static_cast<double>(status.size()));
    return std::cmp_equal(live, peers) && c.credentials_verified == peers;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::size_t peers = default_peers;
    bool usage = argc % 2 == 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view flag{argv[i]};
        if (flag == "--peers") {
            peers = std::strtoull(argv[i + 1], nullptr, 10);
        } else {
            usage = true;
        }
    }
    if (usage || peers == 0 || peers > (std::size_t{1} << 23U)) {
        std::println(stderr, "usage: certified_peer_bench [--peers N]");
        return 2;
    }
    return bench(peers) ? EXIT_SUCCESS : EXIT_FAILURE;
}
