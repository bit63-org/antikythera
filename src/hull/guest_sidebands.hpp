// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// GuestSidebands: the storage VMs' sidebands on `kvm`, to the active helm
// guest (.kiro/specs/storage-vm-nvme/ task 5). Split out of StorageVmHost
// with cardless-host-option task 6, since it needs the kvm profile
// (CONFIG_AK_CARDLESS_HOSTS) beside the storage VM
// (CONFIG_AK_HOST_STORAGE_VM).
//
// helm reaches storage VM n's oar-blk role through hull, as it reaches a
// software board: the active helm guest connects to vsock port
// storage_vm_sideband_vsock_port(n) on the host, and hull connects that
// stream to the storage VM's sideband port (proto::storage_vm_sideband_port,
// 2050). hull listens for the active guest only, as for the boards
// (on_promoted / drop_guest), so a standby reaches no storage VM. A
// connection made while the storage VM is down is closed at once; helm
// dials again, as after a board restart. The storage VM going down ends
// its relays.
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <vector>

#include "helm/vsock_link.hpp"
#include "hull/sideband_relay.hpp"
#include "hull/storage_vm_host.hpp"

namespace ak::hull {

// The helm guest's vsock port for storage VM n's oar-blk sideband (helm's
// `slot <n> vsock:<port>`): past the boards' ports from 1025.
inline constexpr std::uint32_t storage_vm_sideband_vsock_base = 1040;
[[nodiscard]] constexpr auto storage_vm_sideband_vsock_port(std::uint8_t number) noexcept
    -> std::uint32_t {
    return storage_vm_sideband_vsock_base + number;
}

struct GuestSidebandStats {
    std::uint64_t sideband_connections{0};
    std::uint64_t sideband_failures{0};  // the storage VM was down or did not answer
    std::uint64_t listen_failures{0};
};

class GuestSidebands final : public StorageSidebandEnd {
public:
    // `numbers`: the storage VMs in hull.conf. `connect_timeout` bounds
    // the CONNECT to a storage VM's sideband port.
    explicit GuestSidebands(std::vector<std::uint8_t> numbers,
                            std::chrono::milliseconds connect_timeout = std::chrono::seconds{2});

    // A helm guest is active: listen on its vsock socket (`<vsock>_<port>`)
    // for each storage VM's sideband.
    auto on_promoted(const std::filesystem::path& helm_vsock) -> void;
    // The active guest is gone: its listeners and relays close.
    auto drop_guest() -> void;

    auto storage_vm_up(std::uint8_t number, const std::filesystem::path& vsock) -> void override;
    auto storage_vm_down(std::uint8_t number) -> void override;
    auto step() -> void override;
    [[nodiscard]] auto fds() const -> std::vector<int> override;

    [[nodiscard]] auto relays() const noexcept -> std::size_t;
    [[nodiscard]] auto stats() const noexcept -> const GuestSidebandStats& { return _stats; }

private:
    struct Sideband {
        std::uint8_t number{0};
        std::unique_ptr<helm::VsockListener> listener;
        std::vector<std::unique_ptr<SidebandRelay>> relays;
    };

    auto accept(Sideband& s) -> void;

    std::vector<std::uint8_t> _numbers;
    std::chrono::milliseconds _connect_timeout;
    std::map<std::uint8_t, std::filesystem::path> _up;  // vsock socket by number
    std::vector<Sideband> _sidebands;                   // for the active guest only
    GuestSidebandStats _stats;
};

}  // namespace ak::hull
