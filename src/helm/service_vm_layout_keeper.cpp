// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/service_vm_layout_keeper.hpp"

#include <string>
#include <vector>

namespace ak::helm {

auto ServiceVmLayoutKeeper::load() -> PolicyVerdict {
    if (_store == nullptr) {
        return PolicyVerdict::none;
    }
    if (_store->rolled_back() || _store->degraded()) {
        return PolicyVerdict::none;
    }
    const auto data = _store->get(service_vm_layout_object);
    if (!data) {
        return PolicyVerdict::store_failed;
    }
    if (!*data) {
        return PolicyVerdict::none;
    }
    const auto l = proto::decode_service_vm_layout(**data);
    if (!l || l->server_id != _server_id) {
        return PolicyVerdict::corrupt;
    }
    _current = *l;
    return PolicyVerdict::kept;
}

auto ServiceVmLayoutKeeper::offer(const proto::ServiceVmLayout& layout,
                                  std::span<const std::byte> frame) -> PolicyVerdict {
    if (layout.server_id != _server_id) {
        return PolicyVerdict::wrong_server;
    }
    if (_current && layout.generation <= _current->generation) {
        return PolicyVerdict::stale;
    }
    // The frame must be the record decoded, byte for byte: the signature
    // covers the frame, and what is kept is the frame.
    const auto decoded = proto::decode_service_vm_layout(frame);
    if (_verifier == nullptr || !decoded || *decoded != layout ||
        !_verifier->verify(proto::service_vm_layout_signed_bytes(frame), layout.signature,
                           layout.key_id)) {
        return PolicyVerdict::bad_signature;
    }
    if (_store != nullptr && !_store->put(service_vm_layout_object, frame)) {
        return PolicyVerdict::store_failed;
    }
    _current = layout;
    return PolicyVerdict::kept;
}

}  // namespace ak::helm
