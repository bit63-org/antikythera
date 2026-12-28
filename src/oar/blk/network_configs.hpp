// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The network-volume half of a blk role, shared by harbor's BlkRole and
// the storage VM's StorageRole (.kiro/specs/storage-vm-nvme/ task 10,
// Requirement 5.3), so a network volume behaves the same behind a
// virtio-blk function and behind an emulated NVMe controller.
//
// NetworkConfigs keeps the newest signed ReplicaConfig (hold) and
// VolumeLayout (khold) per volume that helm sends for this server. A
// config is checked first (check_config, check_layout: decoded, signed
// under a controller key, naming this server, not older than the one
// kept, room for a new volume) and kept only after the role has applied
// it to a live attachment (keep), so a config a live backend refused is
// never the one the next attachment opens with.
//
// open_attachment() builds the backend for an attachment the kept config
// or layout lists for this server: a KholdVolumeBackend when the volume
// has a layout, otherwise a NetworkVolumeBackend, routed and ready for
// the engine or function in front of it. The role owns the result and
// drives it from its own thread, as each backend requires.
//
// FaultReports turns an attachment's initiator faults into the reports
// helm reads with hold_reports and relays to the controller: fencing as
// an attachment_status, a leader or primary timeout, checksum mismatch
// and media error as a volume_fault naming the suspect server. A report
// is evidence for the controller, never a membership change on its own.
//
// Not thread-safe: one thread of the role owns each object.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "helm/oar_protocol.hpp"
#include "oar/blk/khold_volume_backend.hpp"
#include "oar/blk/network_volume_backend.hpp"
#include "proto/replica_config.hpp"
#include "proto/report.hpp"
#include "proto/volume_layout.hpp"
#include "tls/tls.hpp"

namespace ak::oar::blk {

// One end of a mirror migration (kythira .kiro/specs/khold-block-service/
// task 19): a hold volume (its ReplicaConfig) or a khold one (its layout).
struct MirrorEnd {
    proto::MirrorBackend backend{proto::MirrorBackend::none};
    std::uint64_t volume_id{0};
    friend auto operator==(const MirrorEnd&, const MirrorEnd&) -> bool = default;
};

// What the kept layouts say of a running mirror.
enum class MirrorOutcome : std::uint8_t {
    mirroring,  // both ends serve
    cut_over,   // the target alone serves
    stop,       // the source alone serves
};

// Network volume configs (ReplicaConfigs and VolumeLayouts together) a
// role keeps at once.
inline constexpr std::size_t max_network_configs = 1024;

// Message, signature, key ID: true if a controller key signed it.
using VerifyConfig =
    std::function<bool(std::span<const std::byte>, std::span<const std::byte, 64>, std::uint16_t)>;

// One network attachment's backend, as open_attachment() made it.
struct NetworkAttachment {
    std::unique_ptr<BlockBackend> backend;
    AttachedVolume* volume{nullptr};         // the same object, for routes, TLS and faults
    NetworkVolumeBackend* network{nullptr};  // set for a hold volume
    KholdVolumeBackend* khold{nullptr};      // set for a khold volume
    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{0};
    bool read_only{false};
    bool trim{false};  // khold frees space: DISCARD and WRITE_ZEROES
};

class NetworkConfigs {
public:
    // Without `verify` the role takes no network volumes (enabled() false).
    NetworkConfigs(std::uint64_t server_id, VerifyConfig verify)
        : _server_id{server_id}, _verify{std::move(verify)} {}

    [[nodiscard]] auto enabled() const noexcept -> bool { return static_cast<bool>(_verify); }
    [[nodiscard]] auto server_id() const noexcept -> std::uint64_t { return _server_id; }

    // unsupported (not enabled), bad_request (undecodable), failed (a bad
    // signature, another server, an older epoch) or busy (no room).
    [[nodiscard]] auto check_config(std::span<const std::byte> frame) const
        -> std::expected<proto::ReplicaConfig, helm::oar::Status>;
    [[nodiscard]] auto check_layout(std::span<const std::byte> frame) const
        -> std::expected<proto::VolumeLayout, helm::oar::Status>;
    auto keep(proto::ReplicaConfig config) -> void;
    auto keep(proto::VolumeLayout layout) -> void;

    [[nodiscard]] auto config(std::uint64_t volume_id) const -> const proto::ReplicaConfig*;
    [[nodiscard]] auto layout(std::uint64_t volume_id) const -> const proto::VolumeLayout*;

    // The attachment `attachment_id` at `generation` of the kept config,
    // if it is this server's; null otherwise.
    [[nodiscard]] auto attachment(const proto::ReplicaConfig& c, std::uint64_t attachment_id,
                                  std::uint32_t generation) const -> const proto::VolumeAttachment*;
    [[nodiscard]] auto attachment(const proto::VolumeLayout& l, std::uint64_t attachment_id,
                                  std::uint32_t generation) const -> const proto::VolumeAttachment*;

    // The backend for the attachment helm prepares, its route applied:
    // failed if no kept config or layout lists it for this server, or the
    // backend cannot be made or routed.
    [[nodiscard]] auto open_attachment(std::uint64_t volume_id, std::uint64_t attachment_id,
                                       std::uint32_t generation, const tls::Config& tls,
                                       InitiatorConfig initiator,
                                       KholdInitiatorConfig khold_initiator) const
        -> std::expected<NetworkAttachment, helm::oar::Status>;

    // The backend for `end` (its kind picks the config or layout), for an
    // attachment it lists: a mirror migration's second end.
    [[nodiscard]] auto open_end(MirrorEnd end, std::uint64_t attachment_id,
                                std::uint32_t generation, const tls::Config& tls,
                                InitiatorConfig initiator,
                                KholdInitiatorConfig khold_initiator) const
        -> std::expected<NetworkAttachment, helm::oar::Status>;

    // Mirror migrations. One end is always khold, and its layout carries
    // the migration: the target's names the source as its peer
    // (mirror_target), the source's names the target (mirror_source).
    //
    // The end an attachment serving `serving` should add as its mirror
    // target: a kept layout in phase mirror or copy names it, and the
    // target's own config or layout lists the attachment at `generation`.
    [[nodiscard]] auto mirror_target(MirrorEnd serving, std::uint64_t attachment_id,
                                     std::uint32_t generation) const -> std::optional<MirrorEnd>;
    // Whether a running mirror goes on. The first khold end's layout that
    // drops its mirror flag decides: the target's lists the attachment at
    // cut-over and not at a stop, the source's the other way round
    // (kythira's Controller::wanted()).
    [[nodiscard]] auto mirror_outcome(MirrorEnd source, MirrorEnd target,
                                      std::uint64_t attachment_id, std::uint32_t generation) const
        -> MirrorOutcome;

private:
    [[nodiscard]] auto room_for(std::uint64_t volume_id) const -> bool;
    [[nodiscard]] auto open_khold(const proto::VolumeLayout& l, std::uint64_t attachment_id,
                                  std::uint32_t generation, const tls::Config& tls,
                                  KholdInitiatorConfig khold_initiator) const
        -> std::expected<NetworkAttachment, helm::oar::Status>;
    [[nodiscard]] auto open_hold(const proto::ReplicaConfig& c, std::uint64_t attachment_id,
                                 std::uint32_t generation, const tls::Config& tls,
                                 InitiatorConfig initiator) const
        -> std::expected<NetworkAttachment, helm::oar::Status>;
    [[nodiscard]] auto lists(MirrorEnd end, std::uint64_t attachment_id,
                             std::uint32_t generation) const -> bool;

    std::uint64_t _server_id;
    VerifyConfig _verify;
    std::map<std::uint64_t, proto::ReplicaConfig> _configs;  // hold volumes, newest
    std::map<std::uint64_t, proto::VolumeLayout> _layouts;   // khold volumes, newest
};

class FaultReports {
public:
    explicit FaultReports(std::uint64_t server_id) : _server_id{server_id} {}

    auto queue(proto::ReportBody body) -> void;
    // An attachment's initiator faults, as take_faults() returned them.
    auto faults(std::uint64_t attachment_id, std::uint64_t volume_id, std::uint32_t generation,
                const std::vector<FaultEvent>& faults) -> void;
    [[nodiscard]] auto serve(const helm::oar::ReportRequest& request)
        -> std::expected<helm::oar::ReportChunk, helm::oar::Status> {
        return _reports.serve(request);
    }

private:
    std::uint64_t _server_id;
    helm::oar::ReportQueue _reports;
    std::uint64_t _next{1};
};

}  // namespace ak::oar::blk
