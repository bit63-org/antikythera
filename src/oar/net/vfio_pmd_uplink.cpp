// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/vfio_pmd_uplink.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <utility>

#if AK_HAS_DPDK
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#endif

namespace ak::oar::net {

namespace {

[[maybe_unused]] constexpr std::string_view not_built =
    "built without DPDK (AK_HAS_DPDK is 0): no poll-mode uplink";

#if AK_HAS_DPDK
constexpr std::uint16_t burst = 32;
constexpr unsigned mbuf_cache = 128;
constexpr std::uint16_t data_room = RTE_MBUF_DEFAULT_BUF_SIZE;
bool eal_up = false;  // NOLINT(cppcoreguidelines-avoid-non-const-global-variables): DPDK's EAL is
                      // process-wide
#endif

}  // namespace

auto dpdk_args_for(const std::string& pci) -> std::vector<std::string> {
    return {"ak-oar-net", "--in-memory", "-a", pci, "--log-level=*:notice"};
}

#if AK_HAS_DPDK

struct VfioPmdUplink::State {
    rte_mempool* pool{nullptr};
    std::array<rte_mbuf*, burst> tx{};
    std::uint16_t tx_count{0};
    bool started{false};
    std::uint16_t port{0};

    State() = default;
    State(const State&) = delete;
    auto operator=(const State&) -> State& = delete;
    State(State&&) = delete;
    auto operator=(State&&) -> State& = delete;
    ~State() {
        rte_pktmbuf_free_bulk(tx.data(), tx_count);
        if (started) {
            (void)rte_eth_dev_stop(port);
        }
        if (pool != nullptr) {
            rte_mempool_free(pool);
        }
    }
};

auto init_dpdk(const std::vector<std::string>& args) -> std::expected<void, std::string> {
    if (eal_up) {
        return std::unexpected(std::string{"DPDK is already started"});
    }
    std::vector<std::string> copy = args;
    std::vector<char*> argv;
    argv.reserve(copy.size() + 1);
    for (auto& a : copy) {
        argv.push_back(a.data());
    }
    argv.push_back(nullptr);
    if (rte_eal_init(static_cast<int>(copy.size()), argv.data()) < 0) {
        return std::unexpected(std::format("rte_eal_init: {}", rte_strerror(rte_errno)));
    }
    eal_up = true;
    return {};
}

VfioPmdUplink::VfioPmdUplink(std::unique_ptr<State> state)
    : _state{std::move(state)}, _port{_state->port} {
    rte_ether_addr addr{};
    if (rte_eth_macaddr_get(_port, &addr) == 0) {
        std::ranges::transform(addr.addr_bytes, _mac.begin(),
                               [](std::uint8_t b) { return static_cast<std::byte>(b); });
    }
}

VfioPmdUplink::~VfioPmdUplink() = default;

auto VfioPmdUplink::create(const VfioPmdConfig& config)
    -> std::expected<std::unique_ptr<VfioPmdUplink>, std::string> {
    if (!eal_up) {
        return std::unexpected(std::string{"DPDK is not started (init_dpdk)"});
    }
    if (config.ring_size == 0 || config.mbufs < 2U * config.ring_size) {
        return std::unexpected(
            std::string{"the pool needs at least two mbufs per descriptor of a ring"});
    }
    auto state = std::make_unique<State>();
    if (rte_eth_dev_get_port_by_name(config.device.c_str(), &state->port) != 0) {
        return std::unexpected(std::format("{}: no such DPDK port", config.device));
    }
    const std::uint16_t port = state->port;
    rte_eth_dev_info info{};
    if (const int rc = rte_eth_dev_info_get(port, &info); rc != 0) {
        return std::unexpected(
            std::format("{}: device info: {}", config.device, rte_strerror(-rc)));
    }
    const std::string pool_name = std::format("ak-uplink-{}", port);
    state->pool = rte_pktmbuf_pool_create(pool_name.c_str(), config.mbufs, mbuf_cache, 0, data_room,
                                          rte_eth_dev_socket_id(port));
    if (state->pool == nullptr) {
        return std::unexpected(
            std::format("{}: mbuf pool: {}", config.device, rte_strerror(rte_errno)));
    }
    rte_eth_conf conf{};  // one queue each way, no offloads
    if (const int rc = rte_eth_dev_configure(port, 1, 1, &conf); rc != 0) {
        return std::unexpected(std::format("{}: configure: {}", config.device, rte_strerror(-rc)));
    }
    std::uint16_t rx_ring = config.ring_size;
    std::uint16_t tx_ring = config.ring_size;
    if (const int rc = rte_eth_dev_adjust_nb_rx_tx_desc(port, &rx_ring, &tx_ring); rc != 0) {
        return std::unexpected(std::format("{}: ring sizes: {}", config.device, rte_strerror(-rc)));
    }
    const auto socket = static_cast<unsigned>(rte_eth_dev_socket_id(port));
    if (const int rc = rte_eth_rx_queue_setup(port, 0, rx_ring, socket, nullptr, state->pool);
        rc != 0) {
        return std::unexpected(
            std::format("{}: receive queue: {}", config.device, rte_strerror(-rc)));
    }
    if (const int rc = rte_eth_tx_queue_setup(port, 0, tx_ring, socket, nullptr); rc != 0) {
        return std::unexpected(
            std::format("{}: transmit queue: {}", config.device, rte_strerror(-rc)));
    }
    if (const int rc = rte_eth_dev_start(port); rc != 0) {
        return std::unexpected(std::format("{}: start: {}", config.device, rte_strerror(-rc)));
    }
    state->started = true;
    // Neighbor discovery arrives on solicited-node multicast groups.
    (void)rte_eth_allmulticast_enable(port);
    return std::unique_ptr<VfioPmdUplink>{new VfioPmdUplink(std::move(state))};
}

auto VfioPmdUplink::send(std::span<const std::byte> frame) -> bool {
    if (frame.size() > data_room - RTE_PKTMBUF_HEADROOM) {
        ++_counters.tx_too_long;
        return false;
    }
    if (_state->tx_count == burst) {
        flush();
    }
    rte_mbuf* m = rte_pktmbuf_alloc(_state->pool);
    if (m == nullptr) {
        ++_counters.tx_no_mbuf;
        return false;
    }
    char* data = rte_pktmbuf_append(m, static_cast<std::uint16_t>(frame.size()));
    if (data == nullptr) {
        rte_pktmbuf_free(m);
        ++_counters.tx_too_long;
        return false;
    }
    std::memcpy(data, frame.data(), frame.size());
    _state->tx.at(_state->tx_count++) = m;
    return true;
}

auto VfioPmdUplink::flush() -> void {
    if (_state->tx_count == 0) {
        return;
    }
    const std::uint16_t sent = rte_eth_tx_burst(_port, 0, _state->tx.data(), _state->tx_count);
    _counters.tx += sent;
    if (sent < _state->tx_count) {
        const auto left = static_cast<unsigned>(_state->tx_count - sent);
        _counters.tx_dropped += left;
        rte_pktmbuf_free_bulk(&_state->tx.at(sent), left);
    }
    _state->tx_count = 0;
}

auto VfioPmdUplink::receive(std::size_t budget,
                            const std::function<void(std::span<std::byte>)>& handle)
    -> std::size_t {
    std::size_t handled = 0;
    std::array<rte_mbuf*, burst> rx{};
    while (handled < budget) {
        const auto want =
            static_cast<std::uint16_t>(std::min<std::size_t>(burst, budget - handled));
        const std::uint16_t got = rte_eth_rx_burst(_port, 0, rx.data(), want);
        for (std::uint16_t i = 0; i < got; ++i) {
            rte_mbuf* m = rx.at(i);
            if (m->nb_segs != 1) {
                ++_counters.rx_multi_segment;
            } else {
                ++_counters.rx;
                ++handled;
                handle({rte_pktmbuf_mtod(m, std::byte*), m->data_len});
            }
            rte_pktmbuf_free(m);
        }
        if (got < want) {
            break;
        }
    }
    return handled;
}

#else  // !AK_HAS_DPDK

struct VfioPmdUplink::State {};

auto init_dpdk(const std::vector<std::string>& /*args*/) -> std::expected<void, std::string> {
    return std::unexpected(std::string{not_built});
}

VfioPmdUplink::VfioPmdUplink(std::unique_ptr<State> state) : _state{std::move(state)} {}

VfioPmdUplink::~VfioPmdUplink() = default;

auto VfioPmdUplink::create(const VfioPmdConfig& /*config*/)
    -> std::expected<std::unique_ptr<VfioPmdUplink>, std::string> {
    return std::unexpected(std::string{not_built});
}

auto VfioPmdUplink::send(std::span<const std::byte> /*frame*/) -> bool {
    return false;
}

auto VfioPmdUplink::flush() -> void {}

auto VfioPmdUplink::receive(std::size_t /*budget*/,
                            const std::function<void(std::span<std::byte>)>& /*handle*/)
    -> std::size_t {
    return 0;
}

#endif  // AK_HAS_DPDK

}  // namespace ak::oar::net
