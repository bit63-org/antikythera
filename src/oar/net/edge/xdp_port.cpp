// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/xdp_port.hpp"

namespace ak::oar::net::edge {

auto XdpPort::create(const XdpPortConfig& config)
    -> std::expected<std::unique_ptr<XdpPort>, std::string> {
    auto socket = XdpSocket::create({.interface = config.interface,
                                     .queue = config.queue,
                                     .frame_size = config.frame_size,
                                     .frames = config.frames,
                                     .mode = config.mode});
    if (!socket) {
        return std::unexpected(socket.error());
    }
    auto pass = config.pass ? *config.pass : interface_addresses(config.interface);
    pass.take_tagged = pass.take_tagged || config.take_tagged;
    auto program = XdpProgram::attach_outside((*socket)->ifindex(), pass);
    if (!program) {
        return std::unexpected(program.error());
    }
    if (auto bound = (*program)->bind(**socket); !bound) {
        return std::unexpected(bound.error());
    }
    std::unique_ptr<XdpPort> p{new XdpPort{}};
    p->_socket = std::move(*socket);
    p->_program = std::move(*program);
    return p;
}

}  // namespace ak::oar::net::edge
