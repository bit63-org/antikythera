// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/network_configs.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace ak::oar::blk {

namespace oar = helm::oar;

auto NetworkConfigs::room_for(std::uint64_t volume_id) const -> bool {
    return _configs.contains(volume_id) || _layouts.contains(volume_id) ||
           _configs.size() + _layouts.size() < max_network_configs;
}

auto NetworkConfigs::check_config(std::span<const std::byte> frame) const
    -> std::expected<proto::ReplicaConfig, oar::Status> {
    if (!_verify) {
        return std::unexpected(oar::Status::unsupported);
    }
    auto c = proto::decode_replica_config(frame);
    if (!c) {
        return std::unexpected(oar::Status::bad_request);
    }
    if (c->server_id != _server_id ||
        !_verify(proto::replica_config_signed_bytes(frame), c->signature, c->key_id)) {
        return std::unexpected(oar::Status::failed);
    }
    if (const auto* kept = config(c->volume_id); kept != nullptr && c->epoch < kept->epoch) {
        return std::unexpected(oar::Status::failed);
    }
    if (!room_for(c->volume_id)) {
        return std::unexpected(oar::Status::busy);
    }
    return std::move(*c);
}

auto NetworkConfigs::check_layout(std::span<const std::byte> frame) const
    -> std::expected<proto::VolumeLayout, oar::Status> {
    static_assert(oar::max_volume_layout_frame == proto::max_volume_layout_size);
    if (!_verify) {
        return std::unexpected(oar::Status::unsupported);
    }
    auto l = proto::decode_volume_layout(frame);
    if (!l) {
        return std::unexpected(oar::Status::bad_request);
    }
    if (l->server_id != _server_id ||
        !_verify(proto::volume_layout_signed_bytes(frame), l->signature, l->key_id)) {
        return std::unexpected(oar::Status::failed);
    }
    if (const auto* kept = layout(l->volume_id); kept != nullptr && l->epoch < kept->epoch) {
        return std::unexpected(oar::Status::failed);
    }
    if (!room_for(l->volume_id)) {
        return std::unexpected(oar::Status::busy);
    }
    return std::move(*l);
}

auto NetworkConfigs::keep(proto::ReplicaConfig config) -> void {
    const auto id = config.volume_id;
    _configs.insert_or_assign(id, std::move(config));
}

auto NetworkConfigs::keep(proto::VolumeLayout layout) -> void {
    const auto id = layout.volume_id;
    _layouts.insert_or_assign(id, std::move(layout));
}

auto NetworkConfigs::config(std::uint64_t volume_id) const -> const proto::ReplicaConfig* {
    const auto it = _configs.find(volume_id);
    return it == _configs.end() ? nullptr : &it->second;
}

auto NetworkConfigs::layout(std::uint64_t volume_id) const -> const proto::VolumeLayout* {
    const auto it = _layouts.find(volume_id);
    return it == _layouts.end() ? nullptr : &it->second;
}

namespace {

auto find_attachment(const std::vector<proto::VolumeAttachment>& list, std::uint64_t server_id,
                     std::uint64_t attachment_id, std::uint32_t generation)
    -> const proto::VolumeAttachment* {
    const auto att =
        std::ranges::find(list, attachment_id, &proto::VolumeAttachment::attachment_id);
    if (att == list.end() || att->generation != generation || att->server_id != server_id) {
        return nullptr;
    }
    return &*att;
}

}  // namespace

auto NetworkConfigs::attachment(const proto::ReplicaConfig& c, std::uint64_t attachment_id,
                                std::uint32_t generation) const -> const proto::VolumeAttachment* {
    return find_attachment(c.attachments, _server_id, attachment_id, generation);
}

auto NetworkConfigs::attachment(const proto::VolumeLayout& l, std::uint64_t attachment_id,
                                std::uint32_t generation) const -> const proto::VolumeAttachment* {
    return find_attachment(l.attachments, _server_id, attachment_id, generation);
}

auto NetworkConfigs::open_attachment(std::uint64_t volume_id, std::uint64_t attachment_id,
                                     std::uint32_t generation, const tls::Config& tls,
                                     InitiatorConfig initiator,
                                     KholdInitiatorConfig khold_initiator) const
    -> std::expected<NetworkAttachment, oar::Status> {
    if (const auto* l = layout(volume_id); l != nullptr) {
        const auto* att = attachment(*l, attachment_id, generation);
        if (att == nullptr) {
            return std::unexpected(oar::Status::failed);
        }
        khold_initiator.attachment_id = attachment_id;
        auto backend =
            KholdVolumeBackend::create({.initiator = khold_initiator,
                                        .tls = tls,
                                        .connect_timeout = KholdVolumeConfig{}.connect_timeout,
                                        .write_timeout = KholdVolumeConfig{}.write_timeout});
        if (!backend || !(*backend)->set_layout(*l)) {
            return std::unexpected(oar::Status::failed);
        }
        KholdVolumeBackend* khold = backend->get();
        return NetworkAttachment{.backend = std::move(*backend),
                                 .volume = khold,
                                 .network = nullptr,
                                 .khold = khold,
                                 .capacity_blocks = l->capacity_blocks,
                                 .block_size = l->block_size,
                                 .read_only = att->mode == proto::AttachMode::ro,
                                 .trim = true};
    }
    const auto* c = config(volume_id);
    if (c == nullptr) {
        return std::unexpected(oar::Status::failed);  // helm sends the config first
    }
    const auto* att = attachment(*c, attachment_id, generation);
    if (att == nullptr) {
        return std::unexpected(oar::Status::failed);
    }
    initiator.attachment_id = attachment_id;
    auto backend =
        NetworkVolumeBackend::create({.initiator = initiator,
                                      .tls = tls,
                                      .connect_timeout = NetworkVolumeConfig{}.connect_timeout,
                                      .write_timeout = NetworkVolumeConfig{}.write_timeout});
    if (!backend || !(*backend)->set_route(*c)) {
        return std::unexpected(oar::Status::failed);
    }
    NetworkVolumeBackend* network = backend->get();
    return NetworkAttachment{.backend = std::move(*backend),
                             .volume = network,
                             .network = network,
                             .khold = nullptr,
                             .capacity_blocks = c->capacity_blocks,
                             .block_size = c->block_size,
                             .read_only = att->mode == proto::AttachMode::ro,
                             .trim = false};
}

auto FaultReports::queue(proto::ReportBody body) -> void {
    const auto seq = _next;
    _next = _next == std::numeric_limits<std::uint64_t>::max() ? 1 : _next + 1;
    auto bytes =
        proto::encode_report({.server_id = _server_id, .report_seq = seq, .body = std::move(body)});
    if (bytes) {
        static_cast<void>(_reports.push(seq, std::move(*bytes)));
    }
}

auto FaultReports::faults(std::uint64_t attachment_id, std::uint64_t volume_id,
                          std::uint32_t generation, const std::vector<FaultEvent>& faults) -> void {
    for (const auto& f : faults) {
        // helm stamps the data-plane slot, which the role does not know.
        if (f.kind == InitiatorFault::fenced) {
            queue(proto::AttachmentStatus{.attachment_id = attachment_id,
                                          .volume_id = volume_id,
                                          .generation = generation,
                                          .state = proto::AttachmentState::fenced,
                                          .slot = 0,
                                          .in_flight = 0});
            continue;
        }
        if (f.server == 0 || f.epoch == 0) {
            continue;  // nothing to name: no route yet
        }
        proto::VolumeFaultKind kind = proto::VolumeFaultKind::primary_timeout;
        switch (f.kind) {
            case InitiatorFault::primary_timeout:
                kind = proto::VolumeFaultKind::primary_timeout;
                break;
            case InitiatorFault::checksum:
                kind = proto::VolumeFaultKind::checksum_mismatch;
                break;
            case InitiatorFault::media_error:
                kind = proto::VolumeFaultKind::media_error;
                break;
            case InitiatorFault::fenced:
                continue;
        }
        queue(proto::VolumeFault{.volume_id = volume_id,
                                 .epoch = f.epoch,
                                 .suspect = f.server,
                                 .kind = kind,
                                 .reporter = proto::FaultReporter::initiator,
                                 .slot = 0});
    }
}

}  // namespace ak::oar::blk
