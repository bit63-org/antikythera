// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The helm guest image stream (.kiro/specs/helm-kvm-guests/ Requirement
// 10.6, task 5b; design "Planned handover"). hull cannot read the helm
// disk, so when a helm_group record names a standby image hull does not
// hold, hull asks the active guest for it (mailbox event HANDOVER_ASKED
// send_image) and listens on that guest's vsock port `vsock_port`, and
// only that guest's. helm connects to the host (CID 2) there and sends,
// as VsockLink payloads:
//
//   1. the image's signed HostImage descriptor (proto/host_image.hpp),
//      exactly proto::host_image_size bytes, as the image key signed it;
//   2. the image bytes, descriptor.size of them, in payloads of up to
//      `chunk` bytes;
//
// then closes. Nothing is answered: hull checks the descriptor's kind
// and digest against what it asked for before it takes a byte of image,
// counts the bytes against the descriptor's size, and once they are all
// there verifies the signature and the digest as it does the boot image.
// The outcome shows in helm_group_status (the standbys' images).

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "helm/vsock_link.hpp"

namespace ak::helm::image_stream {

inline constexpr std::uint32_t vsock_port = 1023;
// Image bytes per payload: under the link's 1500-byte limit.
inline constexpr std::size_t chunk = 1024;

// helm's end: sends one descriptor and its image over `link`, as much
// per pump() as the link takes, then flushes. Owns the link and the
// bytes.
class Sender {
public:
    Sender(std::unique_ptr<VsockLink> link, std::vector<std::byte> descriptor,
           std::vector<std::byte> image);

    // Sends what the link takes now. True once everything has been sent
    // and flushed (the sender may then be dropped, which closes the link);
    // false while some is left or once failed().
    auto pump() -> bool;
    [[nodiscard]] auto failed() const noexcept -> bool { return _link->closed() && !_done; }
    [[nodiscard]] auto sent() const noexcept -> std::size_t { return _sent; }
    [[nodiscard]] auto fd() const noexcept -> int { return _link->fd(); }

private:
    std::unique_ptr<VsockLink> _link;
    std::vector<std::byte> _descriptor;
    std::vector<std::byte> _image;
    bool _descriptor_sent{false};
    std::size_t _sent{0};  // image bytes
    bool _done{false};
};

// Sends over `link` with a Sender, waiting for the socket between pumps,
// until all is sent (true), the link fails or `deadline` passes (false).
// For a thread of its own: it blocks.
[[nodiscard]] auto send_all(std::unique_ptr<VsockLink> link, std::vector<std::byte> descriptor,
                            std::vector<std::byte> image,
                            std::chrono::steady_clock::time_point deadline) -> bool;

}  // namespace ak::helm::image_stream
