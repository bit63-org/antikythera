// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "helm/oar_protocol.hpp"
#include "proto/report.hpp"
#include "proto/storage_target.hpp"

#include <cstdint>
#include <expected>
#include <functional>
#include <span>
#include <string>
#include <string_view>

namespace ak::helm {

// Who may log in to one NVMe/TCP or iSCSI attachment (.kiro/specs/
// storage-vm-nvme/ task 17, Requirement 14.2), as helm draws it at
// ATTACH_VOLUME: the storage role gets it as target_access, the guest the
// same through hull's launch parameters, and both drop it at detach.
//
//   nvme_tcp  name        host NQN, one per VM (a host has one NQN)
//             secret      DH-HMAC-CHAP host secret, DHHC-1:00:..: (32
//                         random bytes and their CRC-32)
//             peer_secret the controller's, for bidirectional
//                         authentication, the same shape
//   iscsi     name, user  initiator name, one per VM, which is also the
//                         CHAP name it sends
//             secret      16 random characters from [A-Za-z0-9]
//                         (Windows' and IScsiDxe's 12-16)
//             peer_user,  mutual CHAP: the target's name and secret, so
//             peer_secret the guest knows it reached the storage VM
//
// Every secret comes from getrandom, and the destructor wipes them all.
// Move-only: the one copy follows the attachment.
class TargetCredentials {
public:
    // A source of random bytes; false if it could not fill the span.
    using Random = std::function<bool(std::span<std::byte>)>;

    // Errors: false if the interface is not nvme_tcp or iscsi, or the
    // random source failed.
    [[nodiscard]] static auto draw(proto::GuestBlockInterface interface, std::uint64_t vm_id,
                                   const Random& random = {})
        -> std::expected<TargetCredentials, bool>;

    TargetCredentials(const TargetCredentials&) = delete;
    auto operator=(const TargetCredentials&) -> TargetCredentials& = delete;
    TargetCredentials(TargetCredentials&& other) noexcept;
    auto operator=(TargetCredentials&& other) noexcept -> TargetCredentials&;
    ~TargetCredentials();

    // The request for target function `fn`; the views point here.
    [[nodiscard]] auto access(oar::FunctionNumber fn) const noexcept -> oar::TargetAccess;

    [[nodiscard]] auto interface() const noexcept -> proto::GuestBlockInterface {
        return _interface;
    }
    [[nodiscard]] auto name() const noexcept -> std::string_view { return _name; }
    [[nodiscard]] auto user() const noexcept -> std::string_view { return _user; }
    [[nodiscard]] auto secret() const noexcept -> std::string_view { return _secret; }
    [[nodiscard]] auto peer_user() const noexcept -> std::string_view { return _peer_user; }
    [[nodiscard]] auto peer_secret() const noexcept -> std::string_view { return _peer_secret; }

private:
    TargetCredentials() = default;
    auto wipe() noexcept -> void;

    proto::GuestBlockInterface _interface{proto::GuestBlockInterface::nvme_tcp};
    std::string _name;
    std::string _user;
    std::string _secret;
    std::string _peer_user;
    std::string _peer_secret;
};

// The host NQN and iSCSI initiator name helm gives VM `vm_id`.
[[nodiscard]] auto host_nqn(std::uint64_t vm_id) -> std::string;
[[nodiscard]] auto initiator_name(std::uint64_t vm_id) -> std::string;
// The name the storage target answers mutual CHAP with.
inline constexpr std::string_view target_chap_name = proto::storage_target_chap_name;

// `key` in the NVMe DH-HMAC-CHAP secret representation, with no hash
// transformation: DHHC-1:00:base64(key | CRC-32(key), little-endian):.
// The key is 32, 48 or 64 bytes (NVMe Base 2.1 8.3.5.5.2).
[[nodiscard]] auto dhchap_secret(std::span<const std::byte> key) -> std::string;

}  // namespace ak::helm
