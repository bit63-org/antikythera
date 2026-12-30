// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ServiceVmLayoutKeeper: helm's copy of the host's service VM layout
// (.kiro/specs/hull-host-agent/ Requirement 12.5, task 13b; design "Where a
// cardless host's frame comes from"). It verifies a service_vm_layout
// record (link type 36, proto/service_vm_layout.hpp) with the controller
// keys, keeps the newest generation in the sealed store, and gives its
// lines to whatever writes the next host boot's provisioning frame: the
// card's HostBooter (boot function or HTTP Boot) or, on `kvm`, the frame
// helm answers hull's provision_request with. A layout never changes a
// boot that has begun: the record applies from the next frame on.
//
// A store that opened rolled back or degraded loses the record, as it
// loses the boot image assignment and the power policy: an older layout
// may name drives a later layout gave back and helm sanitized. The host
// then boots with no service VMs until the controller sends the record
// again, which fails closed.
//
// Not thread-safe: helm's loop thread owns it.

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "helm/power_on.hpp"
#include "helm/sealed_store.hpp"
#include "proto/service_vm_layout.hpp"

namespace ak::helm {

inline constexpr std::string_view service_vm_layout_object = "helm.service-vm-layout";

class ServiceVmLayoutKeeper {
public:
    // `store` may be null (the record then lives in memory only); a null
    // `verifier` refuses every record. Neither is owned.
    ServiceVmLayoutKeeper(std::uint64_t server_id, SealedStore* store,
                          const RecordVerifier* verifier) noexcept
        : _server_id{server_id}, _store{store}, _verifier{verifier} {}

    // Loads the stored record, if any. Call once at start.
    auto load() -> PolicyVerdict;
    // A service_vm_layout record from the controller and its exact
    // encoding.
    auto offer(const proto::ServiceVmLayout& layout, std::span<const std::byte> frame)
        -> PolicyVerdict;

    [[nodiscard]] auto current() const noexcept -> const std::optional<proto::ServiceVmLayout>& {
        return _current;
    }
    // The lines the next frame carries: empty with no record, or a record
    // of no service VMs.
    [[nodiscard]] auto layout() const -> std::string {
        return _current ? _current->layout : std::string{};
    }

private:
    std::uint64_t _server_id;
    SealedStore* _store;
    const RecordVerifier* _verifier;
    std::optional<proto::ServiceVmLayout> _current;
};

}  // namespace ak::helm
