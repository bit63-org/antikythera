// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/mailbox_client.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <utility>
#include <variant>

#include "common/wire.hpp"
#include "hull/cell_keys.hpp"
#include "hull/standing_starts.hpp"

namespace ak::hull {

namespace {

namespace mb = helm::mailbox;

constexpr std::size_t header_type_offset = 0x06;
constexpr std::size_t header_seq_offset = 0x08;

auto takes_payload(mb::Type t) -> bool {
    return t == mb::Type::list_vms || t == mb::Type::vm_status || t == mb::Type::helm_disk_boot ||
           t == mb::Type::vm_census || t == mb::Type::service_vm;
}

// The type and sequence number a slot claims, read straight from their fixed
// offsets: used only to address a `malformed` reply to a slot that did not
// decode, never to act on it. Empty if the type is not a known command.
struct Claimed {
    mb::Type type;
    std::uint64_t seq;
};

auto known_command(std::uint16_t raw) -> std::optional<mb::Type> {
    using enum mb::Type;
    static constexpr std::array commands{
        create_vm,     destroy_vm,      list_vms,       vm_status,      attach_device,
        detach_device, create_volume,   delete_volume,  attach_volume,  detach_volume,
        rewrap_volume, withdraw_detach, convert_volume, create_network, delete_network,
        gpu_vf_config, standing_chunk,  standing_start, cell_key_chunk, host_power,
        helm_group,    helm_disk_boot,  helm_handover};
    const auto* const it = std::ranges::find(commands, static_cast<mb::Type>(raw));
    if (it == commands.end()) {
        return std::nullopt;
    }
    return *it;
}

auto claimed(const mb::Slot& slot) -> std::optional<Claimed> {
    wire::Reader type_reader{std::span{slot}.subspan(header_type_offset)};
    wire::Reader seq_reader{std::span{slot}.subspan(header_seq_offset)};
    const auto raw_type = type_reader.le16();
    const auto seq = seq_reader.le64();
    if (!raw_type || !seq) {
        return std::nullopt;
    }
    const auto type = known_command(*raw_type);
    if (!type) {
        return std::nullopt;
    }
    return Claimed{.type = *type, .seq = *seq};
}

auto status_for(AuthFailure f) -> mb::Status {
    switch (f) {
        case AuthFailure::malformed:
        case AuthFailure::not_a_command:
            return mb::Status::malformed;
        case AuthFailure::unknown_key:
        case AuthFailure::bad_signature:
        case AuthFailure::key_not_valid:
            return mb::Status::bad_signature;
        case AuthFailure::crypto_failure:
            return mb::Status::internal_error;
        case AuthFailure::replayed:
            return mb::Status::stale_sequence;
        case AuthFailure::wrong_server:
            return mb::Status::wrong_server;
    }
    return mb::Status::internal_error;
}

// Every event type, by the protocol's range (0x02xx, helm/mailbox.hpp)
// rather than a list: a list here fell behind DRIVE_SANITIZED,
// SERVICE_VM_STATE and DIRECT_DRIVE, and send_event dropped them unsent.
auto is_event(mb::Type t) -> bool {
    return std::to_underlying(t) >= std::to_underlying(mb::Type::vm_exited);
}

}  // namespace

auto MailboxClient::attach() -> std::expected<void, AttachError> {
    if (auto ok = _transport->attach(); !ok) {
        return ok;
    }
    _last_doorbell = _transport->command_doorbell();
    return {};
}

auto MailboxClient::service() -> bool {
    const std::uint32_t doorbell = _transport->command_doorbell();
    if (doorbell == _last_doorbell) {
        ++_stats.spurious;
        return false;
    }
    _last_doorbell = doorbell;
    const mb::Slot slot = _transport->read_command();  // the only read of the slot

    if (const auto helm_msg = mb::decode(slot);
        helm_msg && mb::is_helm_command(helm_msg->header.type)) {
        service_helm_command(*helm_msg);
        return true;
    }

    const auto msg = authenticate(slot, _server_id, *_verifier, *_sequence);
    if (!msg) {
        const auto status = status_for(msg.error().failure);
        if (status == mb::Status::bad_signature) {
            ++_stats.bad_signature;
        } else if (status == mb::Status::stale_sequence) {
            ++_stats.replayed;
        } else if (status == mb::Status::wrong_server) {
            ++_stats.wrong_server;
        } else {
            ++_stats.malformed;
        }
        const auto who = claimed(slot);
        if (!who) {
            ++_stats.unanswerable;
            return true;
        }
        respond(who->seq, who->type, {.status = status, .payload = {}});
        return true;
    }

    // A signed command was accepted: this boot's standing starts are over
    // (cold-start Requirement 4.5). On kvm the agent also opens the tenant
    // start gate on it (helm-kvm-guests Requirement 3.1).
    ++_stats.signed_accepted;
    if (_standing != nullptr) {
        _standing->close();
    }

    const auto body = mb::decode_body(*msg);
    if (!body) {
        const bool reserved = body.error() == mb::BodyError::reserved_type;
        ++(reserved ? _stats.unsupported : _stats.malformed);
        respond(
            msg->header.seq, msg->header.type,
            {.status = reserved ? mb::Status::unsupported : mb::Status::malformed, .payload = {}});
        return true;
    }

    ++_stats.commands;
    respond(msg->header.seq, msg->header.type, _handler->handle(*msg, *body));
    return true;
}

auto MailboxClient::service_helm_command(const mb::Message& msg) -> void {
    const auto reply = [&](mb::Status status) {
        respond(msg.header.seq, msg.header.type, {.status = status, .payload = {}});
    };
    if (msg.header.server_id != _server_id) {
        ++_stats.wrong_server;
        reply(mb::Status::wrong_server);
        return;
    }
    const auto body = mb::decode_body(msg);
    if (!body) {
        ++_stats.malformed;
        reply(mb::Status::malformed);
        return;
    }
    if (const auto* key_chunk = std::get_if<mb::CellKeyChunk>(&*body)) {
        if (_cell_keys == nullptr) {
            ++_stats.unsupported;
            reply(mb::Status::unsupported);
            return;
        }
        ++_stats.commands;
        reply(_cell_keys->chunk(*key_chunk));
        return;
    }
    // HELM_GROUP (helm-kvm-guests task 5): helm relays the controller's
    // record, and hull trusts it only once the record itself names this
    // server and verifies under a controller key.
    if (const auto* relay = std::get_if<mb::HelmGroupRelay>(&*body)) {
        if (_helm_group == nullptr) {
            ++_stats.unsupported;
            reply(mb::Status::unsupported);
            return;
        }
        const auto group = proto::decode_helm_group(relay->frame);
        if (!group) {
            ++_stats.malformed;
            reply(mb::Status::malformed);
            return;
        }
        if (group->server_id != _server_id) {
            ++_stats.wrong_server;
            reply(mb::Status::wrong_server);
            return;
        }
        if (!_verifier->verify(proto::helm_group_signed_bytes(relay->frame),
                               Signature{group->signature}, group->key_id)) {
            ++_stats.bad_signature;
            reply(mb::Status::bad_signature);
            return;
        }
        ++_stats.commands;
        reply(_helm_group->apply_group(*group));
        return;
    }
    // HOST_POWER (helm-kvm-guests task 11): as HELM_GROUP, and the
    // record's seq must also clear the sequence floor, because it comes
    // from the envelope space: a replayed power order is refused like a
    // replayed command. The floor moves only once the signature verifies.
    if (const auto* relay = std::get_if<mb::HostPowerRelay>(&*body)) {
        if (_host_power == nullptr) {
            ++_stats.unsupported;
            reply(mb::Status::unsupported);
            return;
        }
        const auto power = proto::decode_host_power(relay->frame);
        if (!power) {
            ++_stats.malformed;
            reply(mb::Status::malformed);
            return;
        }
        if (power->server_id != _server_id) {
            ++_stats.wrong_server;
            reply(mb::Status::wrong_server);
            return;
        }
        if (!_verifier->verify(proto::host_lifecycle_signed_bytes(relay->frame),
                               Signature{power->signature}, power->key_id)) {
            ++_stats.bad_signature;
            reply(mb::Status::bad_signature);
            return;
        }
        if (!_sequence->accept(power->seq)) {
            ++_stats.replayed;
            reply(mb::Status::stale_sequence);
            return;
        }
        ++_stats.commands;
        reply(_host_power->apply_power(*power));
        return;
    }
    // VM_CENSUS (bluefield2-control-card task 12): helm's own question,
    // read-only, answered from the VMs this agent runs.
    if (std::holds_alternative<mb::VmCensus>(*body)) {
        ++_stats.commands;
        respond(msg.header.seq, msg.header.type, _handler->handle(msg, *body));
        return;
    }
    // ISCSI_BOOT (storage-vm-nvme task 17d): helm's logins for a VM's
    // iSCSI boot volume, which boots a VM the controller created and
    // attached (mailbox.hpp, IScsiBoot).
    if (std::holds_alternative<mb::IScsiBoot>(*body)) {
        ++_stats.commands;
        respond(msg.header.seq, msg.header.type, _handler->handle(msg, *body));
        return;
    }
    // HELM_HANDOVER (helm-kvm-guests task 5b): the active guest's word
    // that it handed over; it lets hull stop only that guest.
    if (const auto* handover = std::get_if<mb::HelmHandover>(&*body)) {
        if (_helm_group == nullptr) {
            ++_stats.unsupported;
            reply(mb::Status::unsupported);
            return;
        }
        ++_stats.commands;
        reply(_helm_group->handover_ready(handover->image));
        return;
    }
    // HELM_DISK_BOOT (helm-kvm-guests task 5b): helm's own request, which
    // touches only the helm disk's two boot entries.
    if (const auto* boot = std::get_if<mb::HelmDiskBoot>(&*body)) {
        if (_helm_disk_boot == nullptr) {
            ++_stats.unsupported;
            reply(mb::Status::unsupported);
            return;
        }
        ++_stats.commands;
        respond(msg.header.seq, msg.header.type, _helm_disk_boot->helm_disk_boot(*boot));
        return;
    }
    if (_standing == nullptr) {
        ++_stats.unsupported;
        reply(mb::Status::unsupported);
        return;
    }
    ++_stats.commands;
    if (const auto* chunk = std::get_if<mb::StandingChunk>(&*body)) {
        reply(_standing->chunk(*chunk));
    } else {
        reply(_standing->start(std::get<mb::StandingStart>(*body), *_handler));
    }
}

auto MailboxClient::respond(std::uint64_t in_reply_to, mb::Type command,
                            const CommandOutcome& outcome) -> void {
    mb::Response rsp{.in_reply_to = in_reply_to, .command = command, .status = outcome.status};
    if (!outcome.payload.empty()) {
        // A payload the protocol cannot carry is the handler's bug: report
        // it rather than send something helm would reject as a stray.
        if (outcome.status != mb::Status::ok || !takes_payload(command) ||
            outcome.payload.size() > mb::max_response_payload) {
            rsp.status = mb::Status::internal_error;
        } else {
            rsp.payload_len = static_cast<std::uint8_t>(outcome.payload.size());
            std::ranges::copy(outcome.payload, rsp.payload.begin());
        }
    }
    write_slot(HullSlot::response, rsp);
}

auto MailboxClient::send_event(const mb::Body& body) -> bool {
    if (!is_event(mb::type_of(body))) {
        return false;
    }
    ++_stats.events;
    write_slot(HullSlot::event, body);
    return true;
}

auto MailboxClient::write_slot(HullSlot which, const mb::Body& body) -> void {
    const auto bytes = mb::encode_body(body);
    const std::array<std::byte, mb::signature_size> unsigned_sig{};
    const auto slot = mb::encode({.type = mb::type_of(body),
                                  .seq = _next_seq++,
                                  .body_len = static_cast<std::uint16_t>(bytes.size()),
                                  .key_id = mb::no_key_id},
                                 bytes, unsigned_sig);
    if (!slot) {
        return;  // unreachable: every body we build fits a slot
    }
    // The transport writes every byte, so nothing from an earlier message
    // survives past body_len (helm Requirement 1.4), then rings.
    _transport->send(which, *slot);
}

}  // namespace ak::hull
