// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Where the storage VM's NVMe controllers listen, and the windows each may
// map (.kiro/specs/storage-vm-nvme/ task 9, design "Windows and the
// relay"; proto/storage_vm_layout.hpp has what hull and the storage VM
// share).
//
// Function f's controller listens on vsock port
// storage_vm_controller_port(f), where hull connects for the relay. Its
// BAR0 memory is function f's doorbell page, the ivshmem device hull
// cold-plugs at storage_vm_doorbell_slot(f): the tenant's doorbell writes
// land there and SPDK polls them. Its interrupts go out as notify records
// on the storage VM's one notify connection (SPDK patch 0007 and
// libvfio-user patch 0005). Its DMA maps must name memory windows.
//
// StorageVmEndpoints adds the windows. Each time a client attaches to
// function f's controller (SPDK's attach callback, before any message),
// it reads f's window record from the record table (the ivshmem device
// at storage_vm_record_slot, which no tenant is given), drops the
// windows the context had and adds those named, each mapped once through
// its ivshmem device's sysfs `resource2` and shared by the controllers of
// one tenant. A record that is zero or bad leaves the context with no
// windows, so every DMA map fails: a controller never resolves another
// tenant's RAM. release(f), when the function is cleaned, drops its
// windows (a window no controller holds is unmapped) and then zeroes f's
// held word in the record table: hull unplugs a tenant's windows only
// once none of its functions is held, so no window is revoked under a
// controller still using it.
//
// Direct interrupts (task 12): if the storage VM has hull's notify device
// (storage_vm_notify_device, BAR0 through sysfs `resource0`), each attach
// gives the context function f's row of notify doorbells
// (vfu_setup_irq_direct, libvfio-user patch 0006). A vector the relay
// then sets with VFU_IRQ_SLOT_DIRECT is raised by one store there, which
// hull has wired to the tenant's irqfd; every other vector still goes out
// as a notify frame. Without the device, everything does.
//
// A virtio-blk function (virtio_controller.hpp) is served the same way:
// virtio_listen(f) gives its endpoint's name, vsock port, BAR4 file (the
// same doorbell page) and notify fd, and vfu_tgt's attach callback (SPDK
// patch 0008) adds its windows as nvmf's does.
//
// Threads: listen() from any thread. The attach callback runs on SPDK's
// accept thread, release() on the role's: a mutex guards the table.

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "oar/blk/spdk/virtio_controller.hpp"
#include "oar/blk/spdk/volume_controller.hpp"

namespace ak::oar::blk::spdk {

struct StorageVmEndpointsConfig {
    // Where PCI devices appear: /sys/bus/pci/devices in the storage VM.
    // Device <segment>:00:<device>.0's memory is `<pci_root>/<bdf>/resource2`.
    std::filesystem::path pci_root{"/sys/bus/pci/devices"};
    // The storage VM's notify connection to the host (storage_vm_host_cid,
    // storage_vm_notify_port); -1 leaves interrupts as eventfds, for tests.
    int notify_fd{-1};
    // Listen on vsock. Off for tests, which listen on
    // "<socket_dir>/fn-<f>/cntrl" instead (sandboxes have no vsock
    // loopback), with the same doorbell page and windows; a virtio-blk
    // endpoint on "<socket_dir>/virtio/fn-<f>".
    bool vsock{true};
    std::filesystem::path socket_dir{};
    // Each client's windows, or why one could not be added (the storage
    // VM's console). Empty: nothing is said.
    std::function<void(const std::string&)> log{};
};

// "SSSS:00:DD.0", the sysfs name of a storage VM slot.
[[nodiscard]] auto pci_device_name(std::uint16_t segment, std::uint8_t device) -> std::string;

class StorageVmEndpoints {
public:
    // Installs the process-wide attach callback: one instance at a time.
    // Null if another is installed.
    [[nodiscard]] static auto create(StorageVmEndpointsConfig config)
        -> std::unique_ptr<StorageVmEndpoints>;

    StorageVmEndpoints(const StorageVmEndpoints&) = delete;
    auto operator=(const StorageVmEndpoints&) -> StorageVmEndpoints& = delete;
    StorageVmEndpoints(StorageVmEndpoints&&) = delete;
    auto operator=(StorageVmEndpoints&&) -> StorageVmEndpoints& = delete;
    // Clears the callback and unmaps everything. Destroy every controller
    // first.
    ~StorageVmEndpoints();

    // The transport ID and listen options for function f's controller.
    struct Listen {
        std::string trid;
        std::string options;  // ControllerParams::listen_options
    };
    [[nodiscard]] auto listen(std::uint16_t function) const -> Listen;
    // The same for function f's virtio-blk endpoint.
    [[nodiscard]] auto virtio_listen(std::uint16_t function) const -> VirtioParams;

    [[nodiscard]] auto doorbell_path(std::uint16_t function) const -> std::filesystem::path;
    [[nodiscard]] auto window_path(std::uint32_t window) const -> std::filesystem::path;
    [[nodiscard]] auto records_path() const -> std::filesystem::path;
    [[nodiscard]] auto notify_path() const -> std::filesystem::path;

    // Drops the windows function f's context holds (the function was
    // cleaned and its controller destroyed), then zeroes f's held word in
    // the record table so hull may take the tenant's windows out.
    auto release(std::uint16_t function) -> void;

    struct Stats {
        std::uint64_t attaches{0};          // clients that attached
        std::uint64_t bad_records{0};       // attaches whose record was zero or bad
        std::uint64_t map_failures{0};      // windows that would not map or add
        std::uint64_t release_failures{0};  // releases that could not clear the held word
        std::size_t windows_mapped{0};      // windows mapped now
        std::uint64_t direct_attaches{0};   // attaches given notify doorbells
    };
    [[nodiscard]] auto stats() const -> Stats;
    // The windows function f's context holds now.
    [[nodiscard]] auto windows_of(std::uint16_t function) const -> std::vector<std::uint32_t>;

    // SPDK's attach callbacks: nvmf's gives the listener's traddr,
    // vfu_tgt's the endpoint's name; both end in "fn-<f>".
    auto on_attach(void* vfu_ctx, std::string_view traddr) -> void;

private:
    explicit StorageVmEndpoints(StorageVmEndpointsConfig config);

    struct Mapping {
        void* base{nullptr};
        std::size_t size{0};
        std::size_t holders{0};
    };
    struct Holder {
        void* vfu_ctx{nullptr};
        std::vector<std::uint32_t> windows;
    };

    auto drop(Holder& h) -> void;  // with _lock held
    auto map(std::uint32_t window) -> Mapping*;
    // Function f's notify doorbells, or null without the device (with
    // _lock held; the device is mapped at the first attach).
    auto notify_row(std::uint16_t function) -> volatile std::uint32_t*;

    StorageVmEndpointsConfig _config;
    mutable std::mutex _lock;
    std::map<std::uint32_t, Mapping> _mapped;    // by window ID
    std::map<std::uint16_t, Holder> _functions;  // by function
    Mapping _notify;                             // BAR0 of the notify device
    bool _notify_tried{false};
    Stats _stats;
};

}  // namespace ak::oar::blk::spdk
