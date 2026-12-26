// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Per-attachment secrets in SPDK's keyring, held in memory only
// (.kiro/specs/dpu-profiles/ task 8, storage-vm-nvme Requirement 14.3).
//
// helm draws a DH-HMAC-CHAP secret for each NVMe/TCP attachment and hands
// it to oar-blk with the attach. SPDK's NVMe-oF target reads a host's
// secret through the keyring, and SPDK's own keyring modules keep keys in
// a file or in the kernel keyring. Neither suits a secret that must not
// outlive the attachment or touch the card's storage, so this is a
// keyring module of our own ("ak") whose keys live in the module's
// context, are wiped when removed, and are never written out: dump_info
// and write_config emit nothing, so `save_config` and `keyring_get_keys`
// cannot leak one.
//
// An AttachKey owns one key: it adds the key to the keyring, holds a
// reference for the subsystem host entry to duplicate, and removes it
// (wiping the material once the last reference goes) when destroyed.
// The keyring has its own lock, so any thread may create or destroy one;
// oar-blk does both on the SPDK app thread with the controller.

#include <cstddef>
#include <expected>
#include <string>
#include <string_view>

struct spdk_key;

namespace ak::oar::blk::spdk {

// Room for a secret, in bytes: SPDK's NVMe auth reads at most 256 and
// needs the terminator.
inline constexpr std::size_t attach_key_max = 255;

// A DH-HMAC-CHAP secret in the NVMe representation (`DHHC-1:hh:base64:`),
// printable ASCII and at most attach_key_max bytes. Only the shape is
// checked here: SPDK checks the hash, length and CRC when a host
// authenticates.
[[nodiscard]] auto is_dhchap_secret(std::string_view secret) noexcept -> bool;

class AttachKey {
public:
    // Adds `secret` under `name`. Errors: -EINVAL for a bad name or
    // secret, -EEXIST if the keyring already holds `name`, or what the
    // keyring returns.
    static auto add(std::string name, std::string_view secret) -> std::expected<AttachKey, int>;

    AttachKey(const AttachKey&) = delete;
    auto operator=(const AttachKey&) -> AttachKey& = delete;
    AttachKey(AttachKey&& other) noexcept;
    auto operator=(AttachKey&& other) noexcept -> AttachKey&;
    ~AttachKey();

    [[nodiscard]] auto key() const noexcept -> spdk_key* { return _key; }
    [[nodiscard]] auto name() const noexcept -> const std::string& { return _name; }

private:
    AttachKey(std::string name, spdk_key* key) noexcept;
    auto release() noexcept -> void;

    std::string _name;
    spdk_key* _key{nullptr};
};

}  // namespace ak::oar::blk::spdk
