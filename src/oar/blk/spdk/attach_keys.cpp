// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/attach_keys.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <utility>

#include <strings.h>

extern "C" {
#include <spdk/keyring.h>
#include <spdk/keyring_module.h>
}

namespace ak::oar::blk::spdk {

namespace {

constexpr std::string_view dhchap_prefix = "DHHC-1:";

// A key's material, in the context the keyring allocates per key.
struct Material {
    std::size_t size;
    std::array<char, attach_key_max> bytes;
};

// What add() passes to the module's add_key callback.
struct Pending {
    std::string_view secret;
};

auto ak_add_key(spdk_key* key, void* ctx) -> int {
    const auto* p = static_cast<const Pending*>(ctx);
    if (p == nullptr || p->secret.size() > attach_key_max) {
        return -EINVAL;
    }
    auto* m = static_cast<Material*>(spdk_key_get_ctx(key));
    m->size = p->secret.size();
    std::ranges::copy(p->secret, m->bytes.begin());
    return 0;
}

// Called when the key leaves the keyring; the context itself is freed
// with the key, after its last reference.
auto ak_remove_key(spdk_key* key) -> void {
    auto* m = static_cast<Material*>(spdk_key_get_ctx(key));
    ::explicit_bzero(m, sizeof(*m));
}

auto ak_get_key(spdk_key* key, void* buf, int len) -> int {
    const auto* m = static_cast<const Material*>(spdk_key_get_ctx(key));
    if (len < 0 || m->size > static_cast<std::size_t>(len)) {
        return -ENOBUFS;
    }
    std::memcpy(buf, m->bytes.data(), m->size);
    return static_cast<int>(m->size);
}

auto ak_ctx_size() -> std::size_t {
    return sizeof(Material);
}

// No dump_info or write_config: nothing about these keys is written out.
spdk_keyring_module g_module = [] {
    spdk_keyring_module m{};
    m.name = "ak";
    m.add_key = ak_add_key;
    m.remove_key = ak_remove_key;
    m.get_key = ak_get_key;
    m.get_ctx_size = ak_ctx_size;
    return m;
}();

// Before main, as SPDK's own modules register: the keyring's module list
// has no lock, and the app thread may already use it once main runs.
[[gnu::constructor]] auto register_module() -> void {
    spdk_keyring_register_module(&g_module);
}

auto valid_name(std::string_view name) noexcept -> bool {
    // A colon names a keyring; only the global one exists.
    return !name.empty() && name.size() <= 128 && !name.contains(':') &&
           std::ranges::all_of(name, [](char c) { return c > ' ' && c < 0x7f; });
}

}  // namespace

auto is_dhchap_secret(std::string_view secret) noexcept -> bool {
    if (secret.size() <= dhchap_prefix.size() + 4 || secret.size() > attach_key_max ||
        !secret.starts_with(dhchap_prefix) || !secret.ends_with(':')) {
        return false;
    }
    // `hh:`: the transformation hash, two hex digits.
    const auto hash = secret.substr(dhchap_prefix.size(), 3);
    const auto hex = [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    };
    if (!hex(hash[0]) || !hex(hash[1]) || hash[2] != ':') {
        return false;
    }
    const auto body = secret.substr(dhchap_prefix.size() + 3);
    return std::ranges::all_of(body.substr(0, body.size() - 1), [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '+' || c == '/' || c == '=';
    });
}

auto AttachKey::add(std::string name, std::string_view secret) -> std::expected<AttachKey, int> {
    if (!valid_name(name) || !is_dhchap_secret(secret)) {
        return std::unexpected(-EINVAL);
    }
    Pending pending{.secret = secret};
    spdk_key_opts opts{};
    opts.size = sizeof(opts);
    opts.name = name.c_str();
    opts.module = &g_module;
    opts.ctx = &pending;
    if (const int rc = spdk_keyring_add_key(&opts); rc != 0) {
        return std::unexpected(rc);
    }
    spdk_key* key = spdk_keyring_get_key(name.c_str());
    if (key == nullptr) {
        static_cast<void>(spdk_keyring_remove_key(name.c_str(), &g_module));
        return std::unexpected(-ENOKEY);
    }
    return AttachKey{std::move(name), key};
}

AttachKey::AttachKey(std::string name, spdk_key* key) noexcept
    : _name{std::move(name)}, _key{key} {}

AttachKey::AttachKey(AttachKey&& other) noexcept
    : _name{std::move(other._name)}, _key{std::exchange(other._key, nullptr)} {}

auto AttachKey::operator=(AttachKey&& other) noexcept -> AttachKey& {
    if (this != &other) {
        release();
        _name = std::move(other._name);
        _key = std::exchange(other._key, nullptr);
    }
    return *this;
}

AttachKey::~AttachKey() {
    release();
}

auto AttachKey::release() noexcept -> void {
    if (_key == nullptr) {
        return;
    }
    // Out of the keyring first, so no new user finds it; the material is
    // wiped then, and freed when a host entry drops its own reference.
    static_cast<void>(spdk_keyring_remove_key(_name.c_str(), &g_module));
    spdk_keyring_put_key(_key);
    _key = nullptr;
}

}  // namespace ak::oar::blk::spdk
