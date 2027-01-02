// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/image_stream.hpp"

#include <poll.h>

#include <algorithm>
#include <array>
#include <utility>

namespace ak::helm::image_stream {

Sender::Sender(std::unique_ptr<VsockLink> link, std::vector<std::byte> descriptor,
               std::vector<std::byte> image)
    : _link{std::move(link)}, _descriptor{std::move(descriptor)}, _image{std::move(image)} {}

auto Sender::pump() -> bool {
    if (_done) {
        return true;
    }
    if (_link->closed()) {
        return false;
    }
    if (!_descriptor_sent) {
        if (!_link->send(_descriptor)) {
            return false;  // the link's buffer is full, or it closed
        }
        _descriptor_sent = true;
    }
    while (_sent < _image.size()) {
        const auto n = std::min(chunk, _image.size() - _sent);
        if (!_link->send(std::span{_image}.subspan(_sent, n))) {
            return false;
        }
        _sent += n;
    }
    // Flush what the socket has not taken yet: a receive writes it. hull
    // sends nothing here, so anything read is ignored.
    std::array<std::byte, 64> ignored{};
    (void)_link->receive(ignored);
    if (_link->unsent() == 0 && !_link->closed()) {
        _done = true;
    }
    return _done;
}

auto send_all(std::unique_ptr<VsockLink> link, std::vector<std::byte> descriptor,
              std::vector<std::byte> image, std::chrono::steady_clock::time_point deadline)
    -> bool {
    Sender sender{std::move(link), std::move(descriptor), std::move(image)};
    while (!sender.pump()) {
        if (sender.failed() || std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        struct pollfd p{.fd = sender.fd(), .events = POLLOUT, .revents = 0};
        (void)::poll(&p, 1, 100);
    }
    return true;
}

}  // namespace ak::helm::image_stream
