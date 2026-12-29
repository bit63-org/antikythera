// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// iSCSI front end for volume attachments (.kiro/specs/dpu-profiles/ task
// 8, Requirement 7.1; storage-vm-nvme task 17, Requirement 14): SPDK's
// iSCSI target serving one volume's AK bdev per attachment, so a guest
// boots from it through its firmware's iSCSI driver (EDK2 `IScsiDxe`,
// which has no NVMe/TCP counterpart) or attaches it with its own
// initiator.
//
// - A portal is one listening address, shared by every attachment that
//   reaches the target there: the card's target address, or the storage
//   VM's 169.254.169.252 / fd00:ec2::252 on port 3260. The network rule
//   in front of it (eswitch on a BlueField-2, oar-net on a storage VM
//   server) lets each guest NIC reach only that address and port.
// - A target is one attachment: one target node named by the volume
//   (volume_iqn), LUN 0 on the volume's AK bdev, one allowed initiator
//   name and CHAP required with the attachment's secret, optionally
//   mutual. helm draws the names and secrets per attachment and hands
//   the guest its side with the launch parameters.
//
// Both use SPDK patch 0006 (spdk/iscsi_target.h). Threads: everything
// runs on the SPDK app thread, after the iscsi subsystem has started;
// destroy()'s callback runs there too.

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "proto/storage_target.hpp"

namespace ak::oar::blk::spdk {

inline constexpr std::string_view volume_iqn_prefix = proto::storage_volume_iqn_prefix;
inline constexpr std::uint16_t iscsi_port = proto::storage_target_iscsi_port;

// The volume's target name: volume_iqn_prefix and the volume ID.
[[nodiscard]] auto volume_iqn(std::string_view volume_id) -> std::string;

// An iSCSI name an initiator may present: `iqn.`, `eui.` or `naa.`
// form, at most 223 bytes, no spaces or control characters.
[[nodiscard]] auto is_iscsi_name(std::string_view name) noexcept -> bool;

// A CHAP secret: 12 to 255 printable bytes. RFC 7143 asks for at least
// 96 bits; helm draws 32 random bytes and hex-encodes them.
[[nodiscard]] auto is_chap_secret(std::string_view secret) noexcept -> bool;

struct IscsiFailure {
    enum class Kind : std::uint8_t {
        bad_params,     // a field fails its check above, or a tag is not positive
        exists,         // the tag, portal tag or target name is taken
        no_portal,      // the target names a portal that does not exist
        listen_failed,  // the portal could not listen; see `rc`
        create_failed,  // the target refused the node (no such bdev, say); see `rc`
    };
    Kind kind{Kind::bad_params};
    int rc{0};
};

[[nodiscard]] auto to_string(IscsiFailure::Kind k) noexcept -> const char*;

struct IscsiPortalParams {
    int tag{0};  // > 0, unique among portals
    std::string host;
    std::uint16_t port{iscsi_port};
    // More addresses on the same port (SPDK patch 0009): the storage
    // target's IPv6 address in brackets beside its IPv4 one (task 17).
    std::vector<std::string> more_hosts{};
};

class IscsiPortal {
public:
    using Created = std::expected<std::unique_ptr<IscsiPortal>, IscsiFailure>;
    static auto create(IscsiPortalParams params) -> Created;

    IscsiPortal(const IscsiPortal&) = delete;
    auto operator=(const IscsiPortal&) -> IscsiPortal& = delete;
    IscsiPortal(IscsiPortal&&) = delete;
    auto operator=(IscsiPortal&&) -> IscsiPortal& = delete;
    // Stops listening. Targets through it stay, unreachable, until
    // destroyed.
    ~IscsiPortal();

    [[nodiscard]] auto tag() const noexcept -> int { return _params.tag; }

private:
    explicit IscsiPortal(IscsiPortalParams params) : _params{std::move(params)} {}
    IscsiPortalParams _params;
};

// The initiator's side of an attachment.
struct IscsiInitiatorAccess {
    std::string initiator_name;  // is_iscsi_name()
    std::string chap_user;       // CHAP_N the initiator sends; 1-255 printable bytes
    std::string chap_secret;     // is_chap_secret()
    // Mutual CHAP: what the target proves back. Both or neither.
    std::string mutual_user{};
    std::string mutual_secret{};
};

struct IscsiTargetParams {
    std::string volume_id;  // is_volume_id()
    std::string bdev_name;  // the volume's AK bdev
    int portal_tag{0};      // an IscsiPortal's tag
    int tag{0};             // > 0, unique among targets (the attachment's)
    IscsiInitiatorAccess initiator;
};

class IscsiTarget {
public:
    using Created = std::expected<std::unique_ptr<IscsiTarget>, IscsiFailure>;
    static auto create(IscsiTargetParams params) -> Created;

    // Logs out the guest's sessions and removes the target node and its
    // groups (CHAP secrets wiped), then runs `done`. The AK bdev stays.
    static auto destroy(std::unique_ptr<IscsiTarget> target, std::move_only_function<void()> done)
        -> void;

    IscsiTarget(const IscsiTarget&) = delete;
    auto operator=(const IscsiTarget&) -> IscsiTarget& = delete;
    IscsiTarget(IscsiTarget&&) = delete;
    auto operator=(IscsiTarget&&) -> IscsiTarget& = delete;
    ~IscsiTarget();

    [[nodiscard]] auto iqn() const -> std::string { return volume_iqn(_volume_id); }
    [[nodiscard]] auto tag() const noexcept -> int { return _tag; }

private:
    IscsiTarget(std::string volume_id, int tag) : _volume_id{std::move(volume_id)}, _tag{tag} {}
    std::string _volume_id;
    int _tag;
    bool _removed{false};
};

}  // namespace ak::oar::blk::spdk
