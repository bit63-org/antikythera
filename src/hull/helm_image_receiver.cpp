// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/helm_image_receiver.hpp"

#include <sys/stat.h>

#include <array>
#include <system_error>
#include <utility>
#include <vector>

#include "hull/host_image.hpp"

namespace ak::hull {

namespace fs = std::filesystem;

HelmImageReceiver::HelmImageReceiver(std::unique_ptr<helm::VsockLink> link,
                                     const proto::ImageDigest& wanted, fs::path dir,
                                     const SignatureVerifier& keys)
    : _link{std::move(link)}, _wanted{wanted}, _dir{std::move(dir)}, _keys{&keys} {}

HelmImageReceiver::~HelmImageReceiver() {
    if (!_done && !_path.empty()) {
        _out.close();
        std::error_code ec;
        fs::remove(_path, ec);
        fs::remove(fs::path{_path.string() + ".akhi.raw"}, ec);
    }
}

auto HelmImageReceiver::fail(std::string why) -> void {
    _failure = std::move(why);
    _out.close();
    if (!_path.empty()) {
        std::error_code ec;
        fs::remove(_path, ec);
        fs::remove(fs::path{_path.string() + ".akhi.raw"}, ec);
    }
}

auto HelmImageReceiver::take_descriptor(std::span<const std::byte> payload) -> bool {
    auto d = proto::decode_host_image(payload);
    if (!d) {
        fail("the descriptor does not decode");
        return false;
    }
    if (d->kind != proto::HostImageKind::helm_guest) {
        fail("the descriptor is not of a helm guest image");
        return false;
    }
    if (d->digest != _wanted) {
        fail("the descriptor is of another image than the one asked for");
        return false;
    }
    if (d->size == 0 || d->size > proto::max_host_image_size) {
        fail("the image's size is out of range");
        return false;
    }
    // The signature now, so an unsigned descriptor costs no image bytes;
    // finish() checks the whole pair again.
    if (!_keys->verify(proto::host_image_signed_bytes(payload), Signature{d->signature},
                       d->key_id)) {
        fail("the descriptor's signature does not verify under the helm image keys");
        return false;
    }
    _image = *d;
    _path = _dir / (proto::digest_hex(_wanted) + ".raw");
    {
        std::ofstream desc{fs::path{_path.string() + ".akhi.raw"},
                           std::ios::binary | std::ios::trunc};
        desc.write(reinterpret_cast<const char*>(payload.data()),
                   static_cast<std::streamsize>(payload.size()));
        if (!desc) {
            fail("cannot write the descriptor");
            return false;
        }
    }
    _out.open(_path, std::ios::binary | std::ios::trunc);
    if (!_out) {
        fail("cannot write the image");
        return false;
    }
    return true;
}

auto HelmImageReceiver::finish() -> void {
    _out.close();
    if (!_out) {
        fail("cannot write the image");
        return;
    }
    // The guests' VMMs read it as their kernel.
    (void)::chmod(_path.c_str(), 0644);
    const auto checked = load_helm_guest_image(_path, *_keys);
    if (!checked) {
        fail(std::string{"the image does not verify: "} + to_string(checked.error()));
        return;
    }
    if (checked->digest != _wanted) {
        fail("the image verified, but is not the one asked for");
        return;
    }
    _image = *checked;
    _done = true;
}

auto HelmImageReceiver::pump() -> bool {
    if (_done || !_failure.empty()) {
        return true;
    }
    std::vector<std::byte> buf(helm::default_vsock_max_payload);
    while (auto n = _link->receive(buf)) {
        const auto payload = std::span{buf}.first(*n);
        if (!_image) {
            if (!take_descriptor(payload)) {
                return true;
            }
            continue;
        }
        if (payload.size() > _image->size - _received) {
            fail("more image bytes than the descriptor's size");
            return true;
        }
        _out.write(reinterpret_cast<const char*>(payload.data()),
                   static_cast<std::streamsize>(payload.size()));
        _received += payload.size();
        if (_received == _image->size) {
            finish();
            return true;
        }
    }
    if (_link->closed()) {
        fail(_image
                 ? "the stream ended " + std::to_string(_image->size - _received) + " bytes short"
                 : std::string{"the stream ended before the descriptor"});
        return true;
    }
    return false;
}

}  // namespace ak::hull
