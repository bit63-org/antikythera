// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/metadata_store.hpp"

#include <utility>

#include <openssl/crypto.h>

namespace ak::oar::net {

auto to_string(MetadataResult r) noexcept -> const char* {
    switch (r) {
        case MetadataResult::kept:
            return "kept";
        case MetadataResult::redelivered:
            return "redelivered";
        case MetadataResult::undecodable:
            return "undecodable";
        case MetadataResult::wrong_server:
            return "wrong_server";
        case MetadataResult::bad_signature:
            return "bad_signature";
        case MetadataResult::stale:
            return "stale";
        case MetadataResult::full:
            return "full";
    }
    return "unknown";
}

MetadataStore::MetadataStore(std::uint64_t server_id, std::size_t capacity,
                             MetadataVerifier verifier)
    : _server_id{server_id}, _capacity{capacity}, _verifier{std::move(verifier)} {}

auto MetadataStore::put(std::span<const std::byte> frame) -> MetadataResult {
    auto record = proto::decode_instance_metadata(frame);
    if (!record) {
        ++_counters.undecodable;
        return MetadataResult::undecodable;
    }
    if (record->server_id != _server_id) {
        ++_counters.wrong_server;
        return MetadataResult::wrong_server;
    }
    if (!_verifier || !_verifier(proto::instance_metadata_signed_bytes(frame), record->signature,
                                 record->key_id)) {
        ++_counters.bad_signature;
        return MetadataResult::bad_signature;
    }
    // Versions are looked at only after the signature, as for map_update.
    const auto it = _records.find(record->nic_id);
    if (it != _records.end()) {
        if (it->second.metadata_version == record->metadata_version) {
            ++_counters.redelivered;
            return MetadataResult::redelivered;
        }
        if (it->second.metadata_version > record->metadata_version) {
            ++_counters.stale;
            return MetadataResult::stale;
        }
        it->second = std::move(*record);
    } else {
        if (_records.size() >= _capacity) {
            ++_counters.full;
            return MetadataResult::full;
        }
        const auto nic = record->nic_id;
        _records.emplace(nic, std::move(*record));
    }
    ++_counters.kept;
    return MetadataResult::kept;
}

namespace {

auto wipe(std::vector<InstanceSecret>& secrets) noexcept -> void {
    for (auto& s : secrets) {
        if (!s.value.empty()) {
            OPENSSL_cleanse(s.value.data(), s.value.size());
        }
    }
    secrets.clear();
}

auto wipe(std::string& text) noexcept -> void {
    if (!text.empty()) {
        OPENSSL_cleanse(text.data(), text.size());
    }
    text.clear();
}

auto wipe(StorageLogins& logins) noexcept -> void {
    for (auto& [volume, text] : logins) {
        wipe(text);
    }
    logins.clear();
}

}  // namespace

MetadataStore::~MetadataStore() {
    for (auto& [nic, secrets] : _secrets) {
        wipe(secrets);
    }
    for (auto& [nic, logins] : _logins) {
        wipe(logins);
    }
}

auto MetadataStore::put_login(std::uint64_t nic_id, std::uint64_t volume_id, std::string text)
    -> bool {
    auto it = _logins.find(nic_id);
    const bool full = it == _logins.end() ? _logins.size() >= _capacity
                                          : !it->second.contains(volume_id) &&
                                                it->second.size() >= max_logins_per_nic;
    if (full || text.empty()) {
        wipe(text);
        return false;
    }
    if (it == _logins.end()) {
        it = _logins.emplace(nic_id, StorageLogins{}).first;
    }
    auto& slot = it->second[volume_id];
    wipe(slot);
    slot = std::move(text);
    return true;
}

auto MetadataStore::remove_login(std::uint64_t nic_id, std::uint64_t volume_id) -> void {
    const auto it = _logins.find(nic_id);
    if (it == _logins.end()) {
        return;
    }
    if (const auto v = it->second.find(volume_id); v != it->second.end()) {
        wipe(v->second);
        it->second.erase(v);
    }
    if (it->second.empty()) {
        _logins.erase(it);
    }
}

auto MetadataStore::logins(std::uint64_t nic_id) const -> const StorageLogins* {
    const auto it = _logins.find(nic_id);
    return it == _logins.end() ? nullptr : &it->second;
}

auto MetadataStore::put_secrets(std::uint64_t nic_id, std::vector<InstanceSecret> secrets) -> bool {
    auto it = _secrets.find(nic_id);
    if (it == _secrets.end() && !secrets.empty() && _secrets.size() >= _capacity) {
        wipe(secrets);
        return false;
    }
    if (it != _secrets.end()) {
        wipe(it->second);
        if (secrets.empty()) {
            _secrets.erase(it);
            return true;
        }
        it->second = std::move(secrets);
    } else if (!secrets.empty()) {
        _secrets.emplace(nic_id, std::move(secrets));
    }
    return true;
}

auto MetadataStore::secrets(std::uint64_t nic_id) const -> const std::vector<InstanceSecret>* {
    const auto it = _secrets.find(nic_id);
    return it == _secrets.end() ? nullptr : &it->second;
}

auto MetadataStore::drop(std::uint64_t nic_id) -> bool {
    if (const auto it = _secrets.find(nic_id); it != _secrets.end()) {
        wipe(it->second);
        _secrets.erase(it);
    }
    if (const auto it = _logins.find(nic_id); it != _logins.end()) {
        wipe(it->second);
        _logins.erase(it);
    }
    if (_records.erase(nic_id) == 0) {
        return false;
    }
    ++_counters.dropped;
    return true;
}

auto MetadataStore::find(std::uint64_t nic_id) const -> const proto::InstanceMetadata* {
    const auto it = _records.find(nic_id);
    return it == _records.end() ? nullptr : &it->second;
}

}  // namespace ak::oar::net
