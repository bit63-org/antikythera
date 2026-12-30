// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/card_placement.hpp"

#include "common/build_options.hpp"

#include <optional>
#include <string>
#include <vector>

namespace ak::helm {

auto to_string(CardRunAs r) noexcept -> std::string_view {
    switch (r) {
        case CardRunAs::combined:
            return "combined";
        case CardRunAs::control:
            return "control";
        case CardRunAs::data:
            return "data";
        case CardRunAs::host_storage:
            return "host-storage";
    }
    return "unknown";
}

auto parse_run_as(std::string_view word) noexcept -> std::optional<CardRunAs> {
    for (const auto r :
         {CardRunAs::combined, CardRunAs::control, CardRunAs::data, CardRunAs::host_storage}) {
        if (word == to_string(r)) {
            return r;
        }
    }
    return std::nullopt;
}

auto read_run_as(EfiVariables& vars) -> std::optional<CardRunAs> {
    const auto v = vars.read(placement_variable);
    if (!v || !*v) {
        return std::nullopt;
    }
    const std::string_view word{reinterpret_cast<const char*>((*v)->data()), (*v)->size()};
    return parse_run_as(word);
}

auto write_run_as(EfiVariables& vars, CardRunAs r) -> bool {
    const auto word = to_string(r);
    const std::vector<std::byte> bytes{
        reinterpret_cast<const std::byte*>(word.data()),
        reinterpret_cast<const std::byte*>(word.data()) + word.size()};
    return vars.write(placement_variable, bytes).has_value();
}

auto run_as_for(const proto::CardPlacement& p, const proto::IdentityText& own_serial)
    -> std::optional<CardRunAs> {
    if (p.control_serial == own_serial) {
        switch (p.placement) {
            case proto::CardPlacementKind::split:
                return CardRunAs::control;
            case proto::CardPlacementKind::host_storage:
                return CardRunAs::host_storage;
            case proto::CardPlacementKind::combined:
                break;
        }
        return CardRunAs::combined;
    }
    if (p.placement == proto::CardPlacementKind::split && p.data_serial == own_serial) {
        return CardRunAs::data;
    }
    return std::nullopt;
}

CardPlacementKeeper::CardPlacementKeeper(std::uint64_t server_id, proto::IdentityText own_serial,
                                         SealedStore* store, const RecordVerifier* verifier,
                                         EfiVariables* vars) noexcept
    : _server_id{server_id},
      _own_serial{own_serial},
      _store{store},
      _verifier{verifier},
      _vars{vars} {}

auto CardPlacementKeeper::load() -> PolicyVerdict {
    if (_store == nullptr) {
        return PolicyVerdict::none;
    }
    // A rolled-back store may hold an older placement: the variable,
    // which the firmware keeps, stays as the last record set it.
    if (_store->rolled_back() || _store->degraded()) {
        return PolicyVerdict::none;
    }
    const auto data = _store->get(card_placement_object);
    if (!data) {
        return PolicyVerdict::store_failed;
    }
    if (!*data) {
        return PolicyVerdict::none;
    }
    const auto p = proto::decode_card_placement(**data);
    if (!p || p->server_id != _server_id) {
        return PolicyVerdict::corrupt;
    }
    _current = *p;
    _next = run_as_for(*p, _own_serial);
    // A write that failed when the record came is made again.
    if (_next && _vars != nullptr && read_run_as(*_vars) != _next &&
        !write_run_as(*_vars, *_next)) {
        ++_var_failures;
    }
    return PolicyVerdict::kept;
}

auto CardPlacementKeeper::offer(const proto::CardPlacement& p, std::span<const std::byte> frame)
    -> PolicyVerdict {
    if (p.server_id != _server_id) {
        return PolicyVerdict::wrong_server;
    }
    if (_current && p.placement_version <= _current->placement_version) {
        return PolicyVerdict::stale;
    }
    if (_verifier == nullptr || frame.size() != proto::card_placement_size ||
        !_verifier->verify(proto::card_placement_signed_bytes(frame), p.signature, p.key_id)) {
        return PolicyVerdict::bad_signature;
    }
    // Storage in host VMs needs the storage VM code (cardless-host-option
    // Requirement 5.4): without it oar-blk stays on the card.
    if (p.placement == proto::CardPlacementKind::host_storage && !host_storage_vm_built) {
        return PolicyVerdict::unsupported;
    }
    const auto part = run_as_for(p, _own_serial);
    if (!part) {
        return PolicyVerdict::wrong_card;
    }
    if (_store != nullptr) {
        // The record and, in the same commit, forgetting every pinned data
        // card key: a new placement may name a new data card, whose role
        // pins its own key when it first enrolls (task 12).
        std::vector<StoreWrite> writes{
            StoreWrite{.name = std::string{card_placement_object},
                       .data = std::vector<std::byte>{frame.begin(), frame.end()}}};
        for (auto& name : _store->names()) {
            if (name.starts_with(sideband_pin_prefix)) {
                writes.push_back(StoreWrite{.name = std::move(name), .data = std::nullopt});
            }
        }
        if (!_store->commit(writes)) {
            return PolicyVerdict::store_failed;
        }
    }
    _current = p;
    _next = part;
    if (_vars != nullptr && !write_run_as(*_vars, *part)) {
        ++_var_failures;
    }
    return PolicyVerdict::kept;
}

}  // namespace ak::helm
