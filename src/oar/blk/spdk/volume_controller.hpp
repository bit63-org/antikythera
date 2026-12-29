// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One guest-facing NVMe controller per attached volume (.kiro/specs/
// storage-vm-nvme/ task 9, Requirements 2.1, 2.3, 2.5 and 2.7): an NVMe-oF
// subsystem in the storage VM's SPDK target with one namespace, the
// volume's AK bdev, and one listener. For a tenant the listener is a
// vfio-user socket on the control channel that the relay forwards (the
// transport ID `trtype:VFIOUSER traddr:<dir>`); a test listens on TCP
// instead, since the subsystem is the same whatever the transport.
//
// Identify data, as the design gives it: the serial number is the volume
// ID, so a guest maps a device to its volume with no help from the
// hypervisor. The NVMe serial field is 20 bytes and `vol-` with 17 hex
// digits is 21, so the dash goes (`vol0123456789abcdef0`), as EC2's EBS
// NVMe devices show it and as udev rules written for those expect; the
// model is
// `Kythira Block Volume`, fixed per release, and the firmware revision
// is the oar-blk release (SPDK patch 0005; SPDK would report its own
// version). The logical block size is
// the AK bdev's, which is the volume's XTS data unit. A read-only
// attachment is an AK bdev created read_only: the target then reports
// the namespace write protected and fails writes with a status (SPDK
// patch 0004). The NQN is the volume's, so one storage VM has at most
// one controller per volume.
//
// Queue count, MSI-X and shadow doorbells (Doorbell Buffer Config) come
// from the vfio-user transport: its max_qpairs_per_ctrlr is the per-
// controller queue cap (Requirement 2.4: the cap plus the admin queue).
//
// Access: a tenant controller's listener is a socket only that tenant's
// VMM holds, so any host may connect. A controller on a network transport
// (NVMe/TCP to a guest's own initiator, dpu-profiles task 8 and
// storage-vm-nvme task 17) names the one host NQN that may connect and
// the DH-HMAC-CHAP secret that host must prove, both per attachment from
// helm; a controller secret as well makes authentication bidirectional.
// The secrets go to SPDK's keyring through attach_keys.hpp (memory only)
// and leave it when the controller is destroyed.
//
// Threads: create() and destroy() run on the SPDK app thread, which owns
// the target, and their callbacks run there.

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "proto/storage_target.hpp"

struct spdk_nvmf_subsystem;

namespace ak::oar::blk::spdk {

inline constexpr std::string_view volume_model = "Kythira Block Volume";
inline constexpr std::string_view volume_nqn_prefix = proto::storage_volume_nqn_prefix;

// `vol-` and 17 lowercase hex digits.
[[nodiscard]] auto is_volume_id(std::string_view id) noexcept -> bool;
[[nodiscard]] auto volume_nqn(std::string_view volume_id) -> std::string;
// The 20-character Identify serial number: the volume ID without its dash.
[[nodiscard]] auto volume_serial(std::string_view volume_id) -> std::string;
// Identify Controller FR: this build's release, at most 8 characters.
[[nodiscard]] auto firmware_revision() noexcept -> std::string_view;

// The one host allowed on a network listener.
struct HostAccess {
    std::string host_nqn;        // the guest initiator's NQN
    std::string secret;          // is_dhchap_secret(): the host proves it
    std::string ctrlr_secret{};  // empty, or the controller proves this one
};

struct ControllerParams {
    std::string volume_id;  // is_volume_id()
    std::string bdev_name;  // the volume's AK bdev
    std::string listen;     // an SPDK transport ID string
    // A second TCP listener, or empty: the storage target's IPv6 address
    // beside its IPv4 one (task 17), with the same host and secrets.
    std::string also_listen{};
    // None: any host (the listener is a private socket). Required on a
    // TCP listener, which anything on the network can reach.
    std::optional<HostAccess> host{};
    // The listener's transport-specific options, a JSON object (for the
    // vfio-user transport in the storage VM: SPDK patch 0007's vsock_port,
    // doorbells, dma_windows, irq_notify_fd and irq_notify_controller), or
    // empty for none.
    std::string listen_options{};
};

struct ControllerFailure {
    enum class Kind : std::uint8_t {
        bad_volume_id,
        bad_listen,        // `listen` does not parse as a transport ID, or
                           // `listen_options` as a JSON object
        no_target,         // the app has no NVMe-oF target (nvmf subsystem not started)
        exists,            // a controller for this volume is already up
        create_failed,     // the target refused the subsystem
        namespace_failed,  // no such bdev, or the target refused it
        listen_failed,     // see `rc`
        start_failed,      // see `rc`
        bad_host,          // a TCP listener without a host, or a bad NQN or secret
        host_failed,       // the target refused the host or its keys; see `rc`
    };
    Kind kind{Kind::bad_volume_id};
    int rc{0};
};

[[nodiscard]] auto to_string(ControllerFailure::Kind k) noexcept -> const char*;

class VolumeController {
public:
    using Created = std::expected<std::unique_ptr<VolumeController>, ControllerFailure>;

    static auto create(const ControllerParams& params, std::move_only_function<void(Created)> done)
        -> void;

    // Stops the controller (its queues are torn down, the guest sees the
    // device go), drops the listener and the subsystem, then runs `done`.
    // The AK bdev stays: detach destroys it after, once the key is gone.
    static auto destroy(std::unique_ptr<VolumeController> controller,
                        std::move_only_function<void()> done) -> void;

    VolumeController(const VolumeController&) = delete;
    auto operator=(const VolumeController&) -> VolumeController& = delete;
    VolumeController(VolumeController&&) = delete;
    auto operator=(VolumeController&&) -> VolumeController& = delete;
    ~VolumeController();

    [[nodiscard]] auto volume_id() const -> const std::string& { return _params.volume_id; }
    [[nodiscard]] auto nqn() const -> std::string { return volume_nqn(_params.volume_id); }

    struct Impl;  // public so the .cpp's SPDK callbacks can reach it

private:
    explicit VolumeController(ControllerParams params);

    ControllerParams _params;
    std::unique_ptr<Impl> _impl;
};

}  // namespace ak::oar::blk::spdk
