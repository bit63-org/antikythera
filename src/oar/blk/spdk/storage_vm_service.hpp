// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The storage VM's oar-blk as one service (.kiro/specs/storage-vm-nvme/
// task 9): what ak-storage-vm runs once SPDK's app is up.
//
//   start()   on a thread of its own, never the SPDK app thread: adds the
//             vfio-user transport with the queue cap (one already there is
//             kept, so a service can start again in one app), loads the volume
//             store on each --drive and makes a new one on each
//             --format-drive (the controller assigns a drive once, after
//             sanitizing it; a drive that should hold a store and does not
//             is an error, never silently formatted), loads the store
//             on each drive it was told it found (a found drive with no
//             store is left alone and listed in unassigned_drives(), or
//             with format_blank gets a new one if it has none), then
//             makes the endpoints and the StorageRole over them.
//   serve()   helm's sideband: accepts stream connections on a listening
//             socket (vsock port storage_vm_sideband_port in the storage
//             VM, which hull joins to the active helm guest), one at a
//             time, each packet a VsockLink frame (helm's VsockBinding),
//             and answers OarLink requests with the role until `stop` is
//             set. With ether_sideband (a BlueField-2 host, storage-vm-nvme
//             Requirement 19.3) each payload is instead one of helm's
//             Ethernet sideband frames, which hull copies to and from the
//             host port: the service runs the session's data end itself
//             (EthernetSidebandBinding, slot byte = this VM's number), with
//             a key fresh at each start, and takes any helm key (helm is on
//             the card; the host, which carries the frames, can read this
//             VM's memory anyway). `tick` runs at least once a second, for the caller's
//             upkeep (the notify connection).
//   destroy   the role cleans every function and unloads the stores, on
//             the app thread, which must still be running.

#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/oar_link.hpp"
#include "helm/role_enrollment.hpp"
#include "tls/role_identity.hpp"
#include "oar/blk/spdk/storage_role.hpp"
#include "oar/blk/spdk/storage_transport.hpp"
#include "oar/blk/spdk/storage_vm_endpoints.hpp"
#include "oar/blk/volume_engine.hpp"

struct spdk_thread;

namespace ak::oar::blk::spdk {

struct StorageVmServiceConfig {
    std::uint16_t functions{0};
    std::uint16_t queue_cap{default_queue_cap};
    std::vector<std::string> drives;         // bdevs holding a volume store
    std::vector<std::string> format_drives;  // bdevs to make a new store on
    // Bdevs the storage VM found on its own (ak-storage-vm --boot): each
    // store is loaded; a drive without one is left as it is, unassigned.
    std::vector<std::string> found_drives;
    // ak.format_blank (harbor and the bench): a found drive whose store
    // will not load because it has none (-EILSEQ: no ak-volumes blobstore)
    // gets a new one, as if the controller had assigned it.
    bool format_blank{false};
    StorageVmEndpointsConfig endpoints{};
    helm::LinkConfig link{};
    // Network volumes (task 10): this server, the controller-key check
    // (none: no network volumes) and the storage identity, which must
    // outlive the service. The service enrolls it through helm and hands
    // each certificate it installs to the role.
    std::uint64_t server_id{0};
    VerifyConfig verify_config;
    tls::RoleIdentity* identity{nullptr};
    // Image volumes (task 10): the stores and chunk cache, which must
    // outlive the service (no cache: none).
    ImageSources images{};
    // Target functions (task 17): how many, and the address they listen
    // on (the storage target, on the storage interface). With any, the
    // NVMe/TCP transport is added beside vfio-user's.
    std::uint16_t targets{0};
    std::string target_address{};
    std::string target_address6{};  // the IPv6 one too, or empty
    // ak.sideband=ether: helm's Ethernet sideband over the stream, as
    // session slot `ether_sideband` (the storage VM's number).
    std::optional<std::uint8_t> ether_sideband{};
};

class StorageVmService {
public:
    // What failed, for the log.
    using Started = std::expected<std::unique_ptr<StorageVmService>, std::string>;
    [[nodiscard]] static auto start(StorageVmServiceConfig config, spdk_thread* app) -> Started;

    StorageVmService(const StorageVmService&) = delete;
    auto operator=(const StorageVmService&) -> StorageVmService& = delete;
    StorageVmService(StorageVmService&&) = delete;
    auto operator=(StorageVmService&&) -> StorageVmService& = delete;
    ~StorageVmService();

    // `listen_fd`: a listening stream socket (vsock or, in tests, unix).
    auto serve(int listen_fd, const std::atomic<bool>& stop, const std::function<void()>& tick)
        -> void;

    [[nodiscard]] auto role() -> StorageRole& { return *_role; }
    [[nodiscard]] auto endpoints() -> StorageVmEndpoints& { return *_endpoints; }
    [[nodiscard]] auto connections() const noexcept -> std::uint64_t { return _connections; }
    // found_drives with no store, each with the load's error, for the log.
    [[nodiscard]] auto unassigned_drives() const -> const std::vector<std::string>& {
        return _unassigned;
    }
    // found_drives that format_blank gave a new store.
    [[nodiscard]] auto formatted_drives() const -> const std::vector<std::string>& {
        return _formatted;
    }
    // Drives with a volume store the role serves from.
    [[nodiscard]] auto store_count() const noexcept -> std::size_t { return _store_count; }

private:
    StorageVmService() = default;

    StorageVmServiceConfig _config;
    std::vector<std::string> _unassigned;
    std::vector<std::string> _formatted;
    std::size_t _store_count{0};
    std::unique_ptr<BackendWorker> _worker;
    std::unique_ptr<StorageVmEndpoints> _endpoints;
    std::unique_ptr<StorageRole> _role;
    std::optional<helm::RoleEnrollment> _enrollment;
    std::uint64_t _connections{0};
};

}  // namespace ak::oar::blk::spdk
