// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// StorageRole: the storage VM's oar-blk as helm sees it over the sideband
// (.kiro/specs/storage-vm-nvme/ task 9, Requirements 2 and 6). It is one
// more blk role (Requirement 6.2: the requests keep their meaning), with
// volumes on the storage VM's drives instead of in files and an NVMe
// controller per attachment instead of a virtio-blk function:
//
//   create_volume     a thin volume on the drive with the most free space,
//                     its header holding the wrapped key helm sent
//   prepare_function  open the volume for one VM (the header's owner) and
//                     register an AK bdev over it
//   deliver_key       load the volume key into the AK bdev's engine and,
//                     the first time, bring up the function's NVMe
//                     controller on its listener (task 11, Requirement
//                     7.3): a controller exists only with its key, so a
//                     restarted storage VM accepts no re-enable from the
//                     relay before helm has keyed the function again
//   drop_key          wipe it
//   clean_function    wipe the key, stop the controller, drop the AK bdev
//                     and close the volume: the function has no device
//   delete_volume     crypto-erase and release (closing it first if a
//                     function still has it)
//
// Functions. The storage VM's `functions` blk functions are numbered from
// 0; function f's controller listens on its vsock port with its doorbell
// page and windows (StorageVmEndpoints), or, without endpoints, in the
// vfio-user transport's directory for that function. A function has a controller only while it is
// prepared: unlike a virtio-blk board there is no placeholder, because the tenant's VMM only sees
// the function once helm has prepared it (hull attaches the relay socket after prepare: design
// "helm integration").
//
// Interfaces. `nvme` is an NVMe controller (volume_controller.hpp);
// `virtio_blk`, or none named (which means virtio-blk), is SPDK's
// virtio-blk over vfio-user (virtio_controller.hpp), served only with
// endpoints, since its listener is the storage VM's like the controller's.
// Target functions (task 17, Requirement 14): with `targets` and a
// `target_address`, functions target_function_bit | t (t below targets)
// serve an attachment as an NVMe/TCP controller (nvme_tcp: TCP listener
// on the address, port 4420, one host with its DH-HMAC-CHAP secret,
// optionally bidirectional) or an iSCSI target (iscsi: LUN 0 behind the
// role's one portal on the address, port 3260, one initiator with CHAP,
// with `target_address6` both also on that IPv6 address,
// optionally mutual), both over the volume's AK bdev, so the owner check,
// the key and every back end are an emulated function's. They follow the
// emulated functions in the inventory, so helm tracks them as it does any
// function, though no device stands behind them and the controller never
// plugs one. They need no endpoints or memory windows (Requirement 14.6). prepare_function names
// the interface, target_access gives who may log in (before the first key; busy once up),
// deliver_key brings the target up and clean_function takes it down with the secrets. A target
// function without target_access refuses its key. The storage network gives the address (oar-net
// routes 169.254.169.252 to the storage VM and lets a guest NIC reach only these ports, helm's
// storage_access).
//
// Network volumes (task 10, Requirement 5.3): helm sends each volume's
// ReplicaConfig (hold) or VolumeLayout (khold) naming this server, the
// role checks its signature under a controller key and keeps the newest
// (NetworkConfigs, shared with harbor's BlkRole), and prepare_function
// with an attachment puts the AK bdev over a NetworkVolumeBackend or a
// KholdVolumeBackend instead of a volume store. Their sessions run over
// the storage VM's own network function and kernel TCP, with the storage
// certificate the role enrolls for through helm (cert_request,
// role_certificate), so khold and hold see only ciphertext, as from any
// other oar-blk. A later config or layout re-routes the live attachment
// and grows it (AkBdev::grow: the guest gets a namespace attribute
// changed event); hold_reports takes each attachment's initiator faults
// first, so helm relays them on its next read. Without verify_config the
// role takes no network volumes.
//
// Image volumes (task 10, Requirement 5.4): create_volume with an image
// store writes a header naming the image on the drive with the most free
// space, as for a local volume; prepare_function opens the image from the
// configured stores (image_volumes.hpp, shared with BlkRole) and puts the
// AK bdev over a LazyImageBackend whose overlay is the volume's own data
// area (backend_overlay_storage over its LvolBackend). deliver_key loads
// the attachment's key into both the engine and the backend (with K_img
// for an encrypted image); drop_key and clean_function drop both, which
// discards the overlay. The overlay's I/O is synchronous on the engine's
// worker and runs on the SPDK app thread, so an image volume's engine has
// a worker of its own (one per function, kept for the role's life), the
// manifest fetch and the overlay's first discard happen on the sideband
// thread, and the key steps for every function wait for the worker from
// the sideband thread, never from the app thread.
//
// Image stores from helm (task 6d): image_stores replaces the stores
// helm gave (the storage VM image carries none), on top of any the role
// was started with, which a table entry of the same ID overrides. It needs
// the chunk cache, and is checked whole before anything changes: a table
// with a store that does not parse is refused and the old one stays.
// Volumes already open from a store the table changes or drops keep
// using it until they close; new prepares and create_volume see the new
// table. The role keeps each store's digest, not its text.
//
// Mirror migrations (kythira .kiro/specs/khold-block-service/ task 19a,
// Requirement 15.3): a network attachment's AK bdev sits on a
// MirrorBackend, as a BlkRole slot's function does, and follows a move
// between hold and khold by the same rules (NetworkConfigs::mirror_target
// and mirror_outcome). When a kept layout puts the volume in a mirror or
// copy phase and the target's config or layout lists the same attachment
// and generation, the role opens the target and starts the mirror, then
// reports attachment_status `mirroring` for the target, again with every
// config or layout it follows. The first khold end's layout that drops
// its mirror flag ends it: cut-over (the target serves on and becomes the
// function's volume, so later configs, layouts, keys and reports name it)
// or stop (the target goes). The target follows its own configs and
// layouts, and its faults are reported under its own volume. What the
// guest sees stays the source's: the namespace's size and trim, and the
// controller's serial, which names the volume first prepared.
//
// Threads. The handler's calls come from the sideband's thread; every
// SPDK step runs on the SPDK app thread through `run`, which blocks the
// caller until the step calls its `done`. The role's state is touched
// only inside those steps, so the app thread serialises it. Key delivery
// and drops go to the AK bdev's engine, which takes them from any thread:
// the role makes them on the sideband thread, which also serialises the
// handler's calls, so a function cannot be closed under them.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "helm/oar_link.hpp"
#include "helm/role_enrollment.hpp"
#include "oar/blk/image_volumes.hpp"
#include "oar/blk/lazy_image_backend.hpp"
#include "oar/blk/mirror_backend.hpp"
#include "oar/blk/network_configs.hpp"
#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/spdk/iscsi_target.hpp"
#include "oar/blk/spdk/lvol_backend.hpp"
#include "oar/blk/spdk/storage_vm_endpoints.hpp"
#include "oar/blk/spdk/virtio_controller.hpp"
#include "oar/blk/spdk/volume_controller.hpp"
#include "oar/blk/volume_engine.hpp"

struct spdk_thread;

namespace ak::oar::blk::spdk {

// Runs `step` on the SPDK app thread and returns once it called `done`.
using SpdkStep = std::move_only_function<void(std::move_only_function<void()> done)>;
using SpdkRun = std::function<void(SpdkStep step)>;

// An SpdkRun that sends each step to `thread` (spdk_thread_send_msg) and
// waits. Never call it from `thread` itself.
[[nodiscard]] auto run_on(spdk_thread* thread) -> SpdkRun;

// "vol-" and the ID as 17 hex digits, as kythira's EC2 API renders it.
[[nodiscard]] auto volume_id_text(std::uint64_t volume_id) -> std::string;

struct StorageRoleConfig {
    std::uint16_t functions{0};  // 1 to max_storage_functions
    // Function f's listener: "trtype:VFIOUSER traddr:<function_dir>/fn-<f>".
    std::filesystem::path function_dir;
    // In the storage VM: listeners on vsock with the doorbell pages and
    // windows (function_dir is then unused). Outlives the role.
    StorageVmEndpoints* endpoints{nullptr};
    // Network volumes: this server, the controller-key check for their
    // configs and layouts, and the storage certificate's client TLS
    // configuration (none until enrolled: attachments are refused).
    std::uint64_t server_id{0};
    VerifyConfig verify_config;
    std::optional<tls::Config> storage_tls;
    InitiatorConfig initiator;             // attachment_id is set per attachment
    KholdInitiatorConfig khold_initiator;  // likewise, for khold volumes
    // Image volumes: the stores and chunk cache (no cache: none). The
    // overlay always goes on the volume, so overlay limits are the
    // sources' and no directory is used.
    ImageSources images{};
    // Target functions (see the header): how many, and the IPv4 address
    // their listener and portal bind (the storage target address in the
    // storage VM). None: nvme_tcp and iscsi are unsupported.
    std::uint16_t targets{0};
    std::string target_address{};
    // The IPv6 address they also listen on (fd00:ec2::252 in the storage
    // VM, where the kernel has IPv6), unbracketed, or empty for IPv4 only.
    std::string target_address6{};
    std::uint16_t nvme_tcp_port{4420};
    std::uint16_t iscsi_port{3260};  // iscsi_target.hpp's iscsi_port
};

inline constexpr std::uint16_t max_storage_functions = 64;  // hull.conf's storage-vm functions
inline constexpr std::uint16_t max_storage_targets = 256;

// The listener of function `fn`: a directory under config.function_dir.
[[nodiscard]] auto function_listener(const StorageRoleConfig& config, std::uint16_t fn)
    -> std::filesystem::path;

class StorageRole final : public helm::OarHandler {
public:
    // Takes the storage VM's loaded volume stores (one per drive) and makes
    // each function's listener directory. Null for a bad config or a
    // directory that cannot be made.
    [[nodiscard]] static auto create(StorageRoleConfig config,
                                     std::vector<std::unique_ptr<VolumeStore>> stores,
                                     BackendWorker& worker, SpdkRun run)
        -> std::unique_ptr<StorageRole>;

    StorageRole(const StorageRole&) = delete;
    auto operator=(const StorageRole&) -> StorageRole& = delete;
    StorageRole(StorageRole&&) = delete;
    auto operator=(StorageRole&&) -> StorageRole& = delete;
    // Cleans every function and unloads the stores.
    ~StorageRole() override;

    auto function_inventory() -> std::expected<helm::oar::Inventory, helm::oar::Status> override;
    auto prepare_function(const helm::oar::PrepareFunction& request) -> helm::oar::Status override;
    auto clean_function(const helm::oar::CleanFunction& request) -> helm::oar::Status override;
    auto deliver_key(const helm::oar::DeliverKey& request) -> helm::oar::Status override;
    auto drop_key(const helm::oar::DropKey& request) -> helm::oar::Status override;
    auto map_update(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto health() -> std::expected<helm::oar::Health, helm::oar::Status> override;
    auto create_volume(const helm::oar::CreateVolume& request) -> helm::oar::Status override;
    auto delete_volume(const helm::oar::DeleteVolume& request) -> helm::oar::Status override;
    auto replica_config(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto volume_layout(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto cert_request() -> std::expected<helm::oar::CertAnswer, helm::oar::Status> override;
    auto role_certificate(std::span<const std::byte> chain) -> helm::oar::Status override;
    auto hold_reports(const helm::oar::ReportRequest& request)
        -> std::expected<helm::oar::ReportChunk, helm::oar::Status> override;
    auto target_access(const helm::oar::TargetAccess& access) -> helm::oar::Status override;
    auto image_stores(const helm::oar::ImageStores& stores) -> helm::oar::Status override;

    // Enrollment through `enrollment` (must outlive the role); its Apply
    // should call set_storage_tls.
    auto set_enrollment(helm::RoleEnrollment& enrollment) noexcept -> void {
        _enrollment = &enrollment;
    }
    // The storage certificate, first or renewed: new attachments use it,
    // and live ones on their next connection.
    auto set_storage_tls(const tls::Config& config) -> void;

    // For tests and the capacity report: volumes on each store.
    [[nodiscard]] auto volumes() -> std::vector<std::uint64_t>;

private:
    // Where a prepared function's controller listens.
    struct Exposure {
        bool virtio{false};
        StorageVmEndpoints::Listen listen;
        std::string also_listen{};  // a target's IPv6 listener (ControllerParams)
        VirtioParams virtio_params;
        // A target function's: nvme_tcp (listen is its TCP listener) or
        // iscsi, and who may log in once target_access said.
        std::optional<proto::GuestBlockInterface> target{};
        std::optional<HostAccess> host{};
        std::optional<IscsiInitiatorAccess> initiator{};
    };
    struct Function {
        helm::VmId vm{0};
        helm::VolumeId volume{0};
        std::string bdev;  // the AK bdev's name
        AkBdev* ak{nullptr};
        std::unique_ptr<VolumeController> controller;  // nvme
        std::unique_ptr<VirtioController> virtio;      // virtio_blk
        std::unique_ptr<IscsiTarget> iscsi{};          // a target function's iscsi
        // A network attachment: its backend (the engine's, touched on the
        // worker only), hold or khold, and what its reports name.
        AttachedVolume* network{nullptr};
        NetworkVolumeBackend* hold{nullptr};
        KholdVolumeBackend* khold{nullptr};
        std::uint64_t attachment_id{0};
        std::uint32_t generation{0};
        // A network attachment's mirror (the engine's backend, touched on
        // the worker only) and, during a migration, its target's end and
        // backend (kythira khold task 19a).
        MirrorBackend* mirror{nullptr};
        MirrorEnd target{};
        AttachedVolume* target_volume{nullptr};
        NetworkVolumeBackend* target_hold{nullptr};
        KholdVolumeBackend* target_khold{nullptr};
        // The volume the controller names (its serial): the one first
        // prepared, which a cut-over does not change.
        helm::VolumeId shown{0};
        // An image volume's backend (the engine's, on its own worker).
        LazyImageBackend* image{nullptr};
        // Where its controller will listen, until the first key brings it up.
        Exposure where{};
    };
    // What a key step needs of a prepared function.
    struct Keyed {
        AkBdev* ak{nullptr};
        LazyImageBackend* image{nullptr};
    };

    StorageRole(StorageRoleConfig config, std::vector<std::unique_ptr<VolumeStore>> stores,
                BackendWorker& worker, SpdkRun run);

    // Wipes and drops a target's secrets.
    static auto wipe_access(Exposure& where) noexcept -> void;
    // An emulated function, or a target function this role serves.
    [[nodiscard]] auto serves(std::uint16_t fn) const noexcept -> bool;
    // On the app thread: the iSCSI target of target function `fn`.
    auto bring_up_iscsi(std::uint16_t fn, Function& f) -> helm::oar::Status;

    // On the app thread: tear `f` down, then `done`.
    auto close(std::uint16_t fn, std::move_only_function<void()> done) -> void;
    [[nodiscard]] auto store_of(helm::VolumeId volume) -> VolumeStore*;
    [[nodiscard]] auto attached(helm::VolumeId volume) const -> bool;
    [[nodiscard]] auto function_of(helm::VolumeId volume) -> Function*;
    // On the app thread: registers the AK bdev for `f` over `backend` (its
    // engine on `worker`) and keeps the function, to be brought up at its
    // first key, then `finish`.
    auto expose(std::uint16_t fn, Function f, const AkBdevParams& params,
                std::unique_ptr<BlockBackend> backend, Exposure where, BackendWorker& worker,
                std::move_only_function<void(helm::oar::Status)> finish) -> void;
    // On the sideband thread: the image volume `m`, opened for `fn` as
    // `volume` (its overlay), behind an AK bdev.
    auto prepare_image(std::uint16_t fn, helm::VmId vm, const VolumeMetadata& m,
                       std::unique_ptr<LvolBackend> volume, Exposure where) -> helm::oar::Status;
    // On the app thread: function `fn`'s controller, if it has none yet.
    auto bring_up(std::uint16_t fn, std::move_only_function<void(helm::oar::Status)> finish)
        -> void;
    // On the sideband thread, after a key reached `engine`: brings `fn`'s
    // controller up, dropping the key again if it cannot.
    [[nodiscard]] auto keyed_up(std::uint16_t fn, VolumeEngine& engine) -> helm::oar::Status;
    // The prepared function `fn` with `volume`, or nothing.
    [[nodiscard]] auto keyed(std::uint16_t fn, helm::VolumeId volume) -> std::optional<Keyed>;
    // Drops an image volume's keys and overlay on `fn`, if it has one.
    auto drop_image_keys(std::uint16_t fn) -> void;
    // Function `fn`'s own worker for an image volume, made on first use.
    [[nodiscard]] auto image_worker(std::uint16_t fn) -> BackendWorker*;
    auto prepare_network(std::uint16_t fn, const helm::oar::PrepareFunction& request,
                         const helm::oar::BlkConfig& cfg, Exposure where) -> helm::oar::Status;
    // On the app thread: the live attachment of `volume` follows a new
    // route (`route` on its backend) and grows to `blocks`.
    [[nodiscard]] auto follow(helm::VolumeId volume, std::uint64_t blocks,
                              std::move_only_function<bool(Function&)> route) -> bool;
    // On the app thread: starts, cuts over or stops `f`'s mirror migration
    // as the kept configs and layouts say.
    auto follow_mirror(Function& f) -> void;
    // On the app thread: queues `f`'s mirroring report for its target.
    auto report_mirroring(const Function& f) -> void;
    // On the app thread: every mirror target of `volume` follows a new
    // route (`route` on its backend). False if one refused it.
    [[nodiscard]] auto route_targets(helm::VolumeId volume,
                                     const std::function<bool(Function&)>& route) -> bool;

    StorageRoleConfig _config;
    std::vector<std::unique_ptr<VolumeStore>> _stores;
    BackendWorker& _worker;
    SpdkRun _run;
    std::map<std::uint16_t, Function> _functions;  // prepared ones only
    NetworkConfigs _network;                       // app thread
    FaultReports _reports;                         // app thread
    helm::RoleEnrollment* _enrollment{nullptr};    // sideband thread
    // Image volumes' workers by function (sideband thread); they outlive
    // every engine, since the destructor closes the functions first.
    std::map<std::uint16_t, std::unique_ptr<BackendWorker>> _image_workers;
    // The iSCSI portal on target_address, from the first iscsi target on
    // (app thread).
    std::unique_ptr<IscsiPortal> _portal;
    // Image stores (sideband thread): those the role was started with,
    // helm's by ID with the digest of what helm sent, and the ones a newer
    // table replaced, kept because open image volumes still use their
    // fetchers. _config.images.stores is the two tables merged.
    struct HelmStore {
        LoadedImageStore loaded;
        std::array<std::byte, 32> digest{};
    };
    std::map<std::uint16_t, ImageStore> _started_stores;
    std::map<std::uint16_t, HelmStore> _helm_stores;
    std::vector<LoadedImageStore> _retired_stores;
};

}  // namespace ak::oar::blk::spdk
