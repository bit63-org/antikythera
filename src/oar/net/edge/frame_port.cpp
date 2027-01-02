// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/frame_port.hpp"

#include <format>

#include "oar/net/edge/packet_socket_port.hpp"
#include "oar/net/edge/xdp_port.hpp"

namespace ak::oar::net::edge {

auto open_frame_port(const std::string& interface, EdgeIo io, std::uint32_t queue, bool take_tagged)
    -> std::expected<OpenedPort, std::string> {
    std::string fallback;
    if (io != EdgeIo::packet) {
        XdpPortConfig xdp;
        xdp.interface = interface;
        xdp.queue = queue;
        xdp.take_tagged = take_tagged;
        auto port = XdpPort::create(xdp);
        if (port) {
            auto description = std::format("AF_XDP, queue {}, {}, {} mode", queue,
                                           (*port)->zero_copy() ? "zero-copy" : "copy",
                                           (*port)->driver_mode() ? "driver" : "generic");
            return OpenedPort{.port = std::move(*port), .description = std::move(description)};
        }
        if (io == EdgeIo::xdp) {
            return std::unexpected(port.error());
        }
        fallback = std::format(" (AF_XDP unavailable: {})", port.error());
    }
    PacketSocketConfig packet;
    packet.interface = interface;
    auto port = PacketSocketPort::create(packet);
    if (!port) {
        return std::unexpected(port.error());
    }
    return OpenedPort{.port = std::move(*port), .description = "AF_PACKET" + fallback};
}

}  // namespace ak::oar::net::edge
