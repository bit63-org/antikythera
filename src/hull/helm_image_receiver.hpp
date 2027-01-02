// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HelmImageReceiver: hull's end of the helm guest image stream
// (helm/image_stream.hpp; .kiro/specs/helm-kvm-guests/ task 5b, design
// "Planned handover"). One connection from the active guest on the image
// port, for one image hull asked for by digest. It takes the descriptor
// first and refuses it unless it decodes as a helm_guest image with
// exactly that digest and a size hull accepts, signed by a helm image
// key; then it writes the image
// bytes to `<dir>/<hex digest>.raw` (the descriptor beside it as
// `.akhi.raw`, where load_helm_guest_image looks), never more than the
// descriptor's size, and once they are all there checks the pair as the
// boot image is checked: the signature under the helm image keys, the
// size and the SHA-256. Only then is it done(); on any failure the files
// are removed and failed() says why.
//
// Not thread-safe: the agent's loop pumps it.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>

#include "helm/vsock_link.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/host_image.hpp"

namespace ak::hull {

class HelmImageReceiver {
public:
    // `keys` outlives the receiver.
    HelmImageReceiver(std::unique_ptr<helm::VsockLink> link, const proto::ImageDigest& wanted,
                      std::filesystem::path dir, const SignatureVerifier& keys);
    HelmImageReceiver(const HelmImageReceiver&) = delete;
    auto operator=(const HelmImageReceiver&) -> HelmImageReceiver& = delete;
    HelmImageReceiver(HelmImageReceiver&&) = delete;
    auto operator=(HelmImageReceiver&&) -> HelmImageReceiver& = delete;
    ~HelmImageReceiver();

    // Takes what has arrived. Returns true once done() or failed().
    auto pump() -> bool;

    [[nodiscard]] auto done() const noexcept -> bool { return _done; }
    // Why it failed; empty while it has not.
    [[nodiscard]] auto failed() const noexcept -> const std::string& { return _failure; }
    // The verified image, once done(): where its bytes are, and what it is.
    [[nodiscard]] auto path() const noexcept -> const std::filesystem::path& { return _path; }
    [[nodiscard]] auto image() const noexcept -> const std::optional<proto::HostImage>& {
        return _image;
    }
    [[nodiscard]] auto received() const noexcept -> std::uint64_t { return _received; }
    [[nodiscard]] auto fd() const noexcept -> int { return _link->fd(); }

private:
    auto fail(std::string why) -> void;
    auto take_descriptor(std::span<const std::byte> payload) -> bool;
    auto finish() -> void;

    std::unique_ptr<helm::VsockLink> _link;
    proto::ImageDigest _wanted;
    std::filesystem::path _dir;
    const SignatureVerifier* _keys;
    std::filesystem::path _path;  // the image's file
    std::ofstream _out;
    std::optional<proto::HostImage> _image;  // the descriptor, once taken
    std::uint64_t _received{0};
    bool _done{false};
    std::string _failure;
};

}  // namespace ak::hull
