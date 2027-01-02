// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// AF_XDP sockets and the XDP program that feeds them
// (.kiro/specs/vpc-internet-gateways/ design "Packet I/O", task 16).
//
// XdpSocket is the ring code the outside port (XdpPort) and the underlay
// endpoint share: one AF_XDP socket on one queue of one netdev, with its
// own UMEM split in half, receive frames cycling through the fill and RX
// rings and transmit frames through the TX and completion rings. The
// rings are driven straight from the kernel UAPI (linux/if_xdp.h);
// libxdp's xsk helpers are a thin layer over the same thing and vcpkg
// has no port for it.
//
// XdpProgram loads the program that decides, per frame, what the role
// gets (XDP_REDIRECT into the queue's socket) and what the kernel keeps
// (XDP_PASS). It is assembled here from BPF instructions and loaded with
// libbpf, so the build needs no BPF compiler. Outside mode passes frames
// for the netdev's own addresses (management traffic, ARP for them,
// neighbor solicitations for them) and redirects every other IPv4, IPv6
// and ARP frame; anything else (LLDP, other ethertypes) stays with the
// kernel. A queue with no socket in the map passes too, so the kernel
// keeps the link until the role is up.
//
// Zero-copy where the driver has it, copy mode elsewhere (veth, TAP),
// with XdpMode::automatic trying zero-copy first; the program attaches in
// driver mode, or generic (SKB) mode where the driver has no XDP.
//
// Underlay mode (XdpEndpoint) redirects only unfragmented IPv6 UDP to the
// VTEP's address and Geneve port; the kernel keeps neighbor discovery,
// fragments and everything else.
//
// Built only with libbpf (AK_HAS_XDP); without it create() says so and
// the callers use AF_PACKET and UdpEndpoint. Needs CAP_NET_ADMIN, CAP_BPF
// (or CAP_SYS_ADMIN) and CAP_NET_RAW. Not thread-safe: one socket per
// data-plane thread.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "oar/net/neighbor.hpp"
#include "oar/net/vtep_policy.hpp"

namespace ak::oar::net {

#ifndef AK_HAS_XDP
#define AK_HAS_XDP 0
#endif

// True when this build can open AF_XDP sockets.
inline constexpr bool xdp_built = AK_HAS_XDP != 0;

enum class XdpMode : std::uint8_t {
    automatic,  // zero-copy if the driver allows it, else copy
    copy,
    zero_copy,
};

struct XdpSocketConfig {
    std::string interface;
    std::uint32_t queue{0};
    // UMEM: `frames` frames of `frame_size` bytes (a power of two, 2048 or
    // 4096), half for receive and half for transmit; each ring holds half.
    std::uint32_t frame_size{4096};
    std::uint32_t frames{4096};
    XdpMode mode{XdpMode::automatic};
};

struct XdpCounters {
    std::uint64_t rx_frames{0};
    std::uint64_t rx_bytes{0};
    std::uint64_t tx_frames{0};  // queued into the TX ring
    std::uint64_t tx_bytes{0};
    std::uint64_t tx_ring_full{0};  // no free transmit frame
    std::uint64_t tx_too_big{0};    // larger than a frame
    std::uint64_t tx_kick_failed{0};
    std::uint64_t rx_dropped{0};  // the kernel's count: no fill frame or RX slot
};

class XdpSocket {
public:
    static auto create(const XdpSocketConfig& config)
        -> std::expected<std::unique_ptr<XdpSocket>, std::string>;

    XdpSocket(const XdpSocket&) = delete;
    auto operator=(const XdpSocket&) -> XdpSocket& = delete;
    XdpSocket(XdpSocket&&) = delete;
    auto operator=(XdpSocket&&) -> XdpSocket& = delete;
    ~XdpSocket();

    // Copies the frame into a free transmit frame and queues it; false if
    // none is free (after reclaiming completions) or it does not fit.
    auto send(std::span<const std::byte> frame) -> bool;
    // Publishes the queued frames and wakes the kernel to send them.
    auto flush() -> void;
    // As FramePort::receive: frames are in the UMEM, valid during the call.
    auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t;

    [[nodiscard]] auto fd() const noexcept -> int { return _fd; }
    [[nodiscard]] auto ifindex() const noexcept -> int { return _ifindex; }
    [[nodiscard]] auto queue() const noexcept -> std::uint32_t { return _queue; }
    [[nodiscard]] auto mac() const noexcept -> const MacAddress& { return _mac; }
    [[nodiscard]] auto zero_copy() const noexcept -> bool { return _zero_copy; }
    // Reads the kernel's drop count into the counters first.
    [[nodiscard]] auto counters() -> const XdpCounters&;

    struct Ring;  // the mapped rings, opaque here

private:
    XdpSocket() = default;
    auto reclaim() -> void;

    int _fd{-1};
    int _ifindex{0};
    std::uint32_t _queue{0};
    MacAddress _mac{};
    bool _zero_copy{false};
    std::byte* _umem{nullptr};
    std::size_t _umem_size{0};
    std::uint32_t _frame_size{0};
    std::unique_ptr<Ring> _fill;
    std::unique_ptr<Ring> _completion;
    std::unique_ptr<Ring> _rx;
    std::unique_ptr<Ring> _tx;
    std::vector<std::uint64_t> _free_tx;  // transmit frame addresses not in flight
    std::uint32_t _tx_queued{0};          // written past the published producer
    XdpCounters _counters{};
};

// What an outside-mode program leaves to the kernel.
struct XdpPassList {
    std::vector<neighbor::Ipv4Address> ipv4;
    std::vector<Ipv6Address> ipv6;
    // 802.1Q-tagged frames (the outer EtherType 0x8100) go to the socket
    // as well, not to the kernel: an uplink whose role has VLAN ports
    // (helm's, the storage VMs') and no VLAN device for the kernel to hand
    // them to. Off, they stay with the kernel as any other EtherType does.
    bool take_tagged{false};
};

class XdpProgram {
public:
    // Loads the outside-mode program and attaches it to `ifindex`
    // (driver mode, else generic). Fails if another program is attached.
    static auto attach_outside(int ifindex, const XdpPassList& pass)
        -> std::expected<std::unique_ptr<XdpProgram>, std::string>;
    // Loads the underlay-mode program: IPv6 UDP to `vtep` port `port` (not
    // fragmented, no extension headers) to the socket, everything else to
    // the kernel.
    static auto attach_underlay(int ifindex, const Ipv6Address& vtep, std::uint16_t port)
        -> std::expected<std::unique_ptr<XdpProgram>, std::string>;

    XdpProgram(const XdpProgram&) = delete;
    auto operator=(const XdpProgram&) -> XdpProgram& = delete;
    XdpProgram(XdpProgram&&) = delete;
    auto operator=(XdpProgram&&) -> XdpProgram& = delete;
    // Detaches the program, so the kernel gets every frame again.
    ~XdpProgram();

    // Sends `queue`'s redirected frames to the socket.
    auto bind(const XdpSocket& socket) -> std::expected<void, std::string>;
    [[nodiscard]] auto driver_mode() const noexcept -> bool { return _driver_mode; }
    [[nodiscard]] auto program_fd() const noexcept -> int { return _prog; }

    // The most queues and pass-list addresses a program takes.
    static constexpr std::uint32_t max_queues = 64;
    static constexpr std::uint32_t max_pass = 64;

private:
    XdpProgram() = default;
    // Loads `code` (struct bpf_insn, eight bytes each) and attaches it.
    auto load_and_attach(int ifindex, const char* name, std::span<const std::uint64_t> code)
        -> std::expected<void, std::string>;

    int _ifindex{0};
    int _prog{-1};
    int _xsks{-1};
    int _pass4{-1};
    int _pass6{-1};
    bool _driver_mode{false};
    bool _attached{false};
};

// The netdev's own addresses (getifaddrs), IPv6 link-local included: what
// an outside-mode program passes by default.
[[nodiscard]] auto interface_addresses(const std::string& interface) -> XdpPassList;

}  // namespace ak::oar::net
