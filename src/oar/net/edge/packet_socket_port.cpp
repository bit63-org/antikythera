// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/packet_socket_port.hpp"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <format>

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include "oar/net/packet.hpp"

namespace ak::oar::net::edge {

namespace {

#ifndef PACKET_IGNORE_OUTGOING
constexpr int packet_ignore_outgoing = 23;
#else
constexpr int packet_ignore_outgoing = PACKET_IGNORE_OUTGOING;
#endif

// The destination and source MACs, before which a VLAN tag goes back in,
// and the tag's size (TPID and TCI).
constexpr std::size_t macs_size = 12;
constexpr std::size_t vlan_tag_bytes = 4;

auto fail(std::string_view step) -> std::string {
    return std::format("{}: {}", step, std::strerror(errno));
}

// The ring's status words are shared with the kernel.
auto load_status(const std::uint32_t& status) -> std::uint32_t {
    return std::atomic_ref<const std::uint32_t>{status}.load(std::memory_order_acquire);
}

auto store_status(std::uint32_t& status, std::uint32_t value) -> void {
    std::atomic_ref<std::uint32_t>{status}.store(value, std::memory_order_release);
}

}  // namespace

auto PacketSocketPort::create(const PacketSocketConfig& config)
    -> std::expected<std::unique_ptr<PacketSocketPort>, std::string> {
    if (config.interface.empty() || config.interface.size() >= IFNAMSIZ) {
        return std::unexpected("bad interface name");
    }
    const auto page = static_cast<std::uint32_t>(::sysconf(_SC_PAGESIZE));
    if (config.block_size == 0 || config.block_size % page != 0 || config.block_count == 0 ||
        config.tx_frame_size < TPACKET_ALIGNMENT || config.tx_frame_size % TPACKET_ALIGNMENT != 0 ||
        config.block_size % config.tx_frame_size != 0 || config.tx_frames == 0) {
        return std::unexpected("bad ring geometry");
    }
    std::unique_ptr<PacketSocketPort> p{new PacketSocketPort{}};
    p->_fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, htons(ETH_P_ALL));
    if (p->_fd < 0) {
        return std::unexpected(fail("socket(AF_PACKET)"));
    }
    ifreq ifr{};
    std::memcpy(ifr.ifr_name, config.interface.data(), config.interface.size());
    if (::ioctl(p->_fd, SIOCGIFINDEX, &ifr) < 0) {
        return std::unexpected(fail(std::format("interface {}", config.interface)));
    }
    p->_ifindex = ifr.ifr_ifindex;
    if (::ioctl(p->_fd, SIOCGIFHWADDR, &ifr) < 0) {
        return std::unexpected(fail("SIOCGIFHWADDR"));
    }
    std::memcpy(p->_mac.data(), ifr.ifr_hwaddr.sa_data, p->_mac.size());

    int version = TPACKET_V3;
    if (::setsockopt(p->_fd, SOL_PACKET, PACKET_VERSION, &version, sizeof version) < 0) {
        return std::unexpected(fail("PACKET_VERSION"));
    }
    int one = 1;
    // Best effort: kernels before 4.20 deliver our own frames back, which
    // the forwarder then drops as coming from its own address.
    static_cast<void>(::setsockopt(p->_fd, SOL_PACKET, packet_ignore_outgoing, &one, sizeof one));

    tpacket_req3 rx{};
    rx.tp_block_size = config.block_size;
    rx.tp_block_nr = config.block_count;
    rx.tp_frame_size = config.tx_frame_size;  // unused by V3 receive, but checked
    rx.tp_frame_nr = (config.block_size / config.tx_frame_size) * config.block_count;
    rx.tp_retire_blk_tov = config.block_timeout_ms;
    if (::setsockopt(p->_fd, SOL_PACKET, PACKET_RX_RING, &rx, sizeof rx) < 0) {
        return std::unexpected(fail("PACKET_RX_RING"));
    }
    tpacket_req3 tx{};
    const std::uint32_t per_block = config.block_size / config.tx_frame_size;
    tx.tp_block_size = config.block_size;
    tx.tp_block_nr = (config.tx_frames + per_block - 1) / per_block;
    tx.tp_frame_size = config.tx_frame_size;
    tx.tp_frame_nr = tx.tp_block_nr * per_block;
    if (::setsockopt(p->_fd, SOL_PACKET, PACKET_TX_RING, &tx, sizeof tx) < 0) {
        return std::unexpected(fail("PACKET_TX_RING"));
    }
    const std::size_t rx_size = std::size_t{rx.tp_block_size} * rx.tp_block_nr;
    const std::size_t tx_size = std::size_t{tx.tp_block_size} * tx.tp_block_nr;
    p->_map_size = rx_size + tx_size;
    void* map =
        ::mmap(nullptr, p->_map_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED, p->_fd, 0);
    if (map == MAP_FAILED) {
        // MAP_LOCKED needs RLIMIT_MEMLOCK room; fall back without it.
        map = ::mmap(nullptr, p->_map_size, PROT_READ | PROT_WRITE, MAP_SHARED, p->_fd, 0);
    }
    if (map == MAP_FAILED) {
        p->_map_size = 0;
        return std::unexpected(fail("mmap"));
    }
    p->_rx_ring = static_cast<std::byte*>(map);
    p->_tx_ring = p->_rx_ring + rx_size;
    p->_block_size = rx.tp_block_size;
    p->_block_count = rx.tp_block_nr;
    p->_tx_frame_size = tx.tp_frame_size;
    p->_tx_frames = tx.tp_frame_nr;

    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = p->_ifindex;
    if (::bind(p->_fd, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) < 0) {
        return std::unexpected(fail("bind"));
    }
    if (config.fanout_group) {
        const int arg = *config.fanout_group | (PACKET_FANOUT_HASH << 16);
        if (::setsockopt(p->_fd, SOL_PACKET, PACKET_FANOUT, &arg, sizeof arg) < 0) {
            return std::unexpected(fail("PACKET_FANOUT"));
        }
    }
    return p;
}

PacketSocketPort::~PacketSocketPort() {
    if (_map_size != 0) {
        ::munmap(_rx_ring, _map_size);
    }
    if (_fd >= 0) {
        ::close(_fd);
    }
}

auto PacketSocketPort::send(std::span<const std::byte> frame) -> bool {
    constexpr std::size_t align = TPACKET_ALIGNMENT;
    constexpr std::size_t data_offset = (sizeof(tpacket3_hdr) + align - 1) / align * align;
    if (frame.size() + data_offset > _tx_frame_size) {
        ++_counters.tx_too_big;
        return false;
    }
    auto* slot = _tx_ring + (std::size_t{_tx_next} * _tx_frame_size);
    auto* hdr = reinterpret_cast<tpacket3_hdr*>(slot);
    if (load_status(hdr->tp_status) != TP_STATUS_AVAILABLE) {
        // The kernel has not sent it yet: push what is queued and look again.
        flush();
        if (load_status(hdr->tp_status) != TP_STATUS_AVAILABLE) {
            ++_counters.tx_ring_full;
            return false;
        }
    }
    std::memcpy(slot + data_offset, frame.data(), frame.size());
    hdr->tp_len = static_cast<std::uint32_t>(frame.size());
    hdr->tp_snaplen = static_cast<std::uint32_t>(frame.size());
    hdr->tp_next_offset = 0;
    store_status(hdr->tp_status, TP_STATUS_SEND_REQUEST);
    _tx_next = (_tx_next + 1) % _tx_frames;
    _tx_pending = true;
    ++_counters.tx_frames;
    _counters.tx_bytes += frame.size();
    return true;
}

auto PacketSocketPort::flush() -> void {
    if (!_tx_pending) {
        return;
    }
    _tx_pending = false;
    if (::sendto(_fd, nullptr, 0, MSG_DONTWAIT, nullptr, 0) < 0 && errno != EAGAIN &&
        errno != ENOBUFS) {
        ++_counters.tx_flush_failed;
    }
}

auto PacketSocketPort::retag(std::span<const std::byte> frame, std::uint16_t tci,
                             std::uint16_t tpid) -> std::span<std::byte> {
    _retagged.resize(frame.size() + vlan_tag_bytes);
    std::memcpy(_retagged.data(), frame.data(), macs_size);
    _retagged[macs_size] = std::byte(tpid >> 8U);
    _retagged[macs_size + 1] = std::byte(tpid & 0xFFU);
    _retagged[macs_size + 2] = std::byte(tci >> 8U);
    _retagged[macs_size + 3] = std::byte(tci & 0xFFU);
    std::memcpy(_retagged.data() + macs_size + vlan_tag_bytes, frame.data() + macs_size,
                frame.size() - macs_size);
    ++_counters.rx_vlan_restored;
    return _retagged;
}

auto PacketSocketPort::receive(std::size_t budget,
                               const std::function<void(std::span<std::byte>)>& handle)
    -> std::size_t {
    std::size_t handled = 0;
    while (handled < budget) {
        auto* block = _rx_ring + (std::size_t{_block} * _block_size);
        auto* desc = reinterpret_cast<tpacket_block_desc*>(block);
        if (_block_left == 0) {
            if ((load_status(desc->hdr.bh1.block_status) & TP_STATUS_USER) == 0) {
                break;  // the kernel still fills it
            }
            _block_left = desc->hdr.bh1.num_pkts;
            _block_offset = desc->hdr.bh1.offset_to_first_pkt;
            if (_block_left == 0) {
                store_status(desc->hdr.bh1.block_status, TP_STATUS_KERNEL);
                _block = (_block + 1) % _block_count;
                continue;
            }
        }
        auto* hdr = reinterpret_cast<tpacket3_hdr*>(block + _block_offset);
        if (hdr->tp_snaplen != hdr->tp_len) {
            ++_counters.rx_truncated;
        } else {
            ++_counters.rx_frames;
            _counters.rx_bytes += hdr->tp_snaplen;
            const std::span frame{reinterpret_cast<std::byte*>(hdr) + hdr->tp_mac, hdr->tp_snaplen};
            // A local sender's checksum the NIC was to finish: finish it
            // here, before a rewrite updates it incrementally.
            if ((hdr->tp_status & TP_STATUS_CSUMNOTREADY) != 0 &&
                packet::fill_transport_checksum(frame)) {
                ++_counters.rx_checksum_filled;
            }
            if ((hdr->tp_status & TP_STATUS_VLAN_VALID) != 0 && frame.size() >= macs_size) {
                const auto tpid = (hdr->tp_status & TP_STATUS_VLAN_TPID_VALID) != 0
                                      ? hdr->hv1.tp_vlan_tpid
                                      : std::uint32_t{ETH_P_8021Q};
                handle(retag(frame, static_cast<std::uint16_t>(hdr->hv1.tp_vlan_tci & 0xFFFFU),
                             static_cast<std::uint16_t>(tpid & 0xFFFFU)));
            } else {
                handle(frame);
            }
        }
        ++handled;
        --_block_left;
        _block_offset += hdr->tp_next_offset;
        if (_block_left == 0) {
            store_status(desc->hdr.bh1.block_status, TP_STATUS_KERNEL);
            _block = (_block + 1) % _block_count;
        }
    }
    return handled;
}

}  // namespace ak::oar::net::edge
