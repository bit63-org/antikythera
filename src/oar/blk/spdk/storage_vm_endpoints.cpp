// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/storage_vm_endpoints.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <string>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

#include "oar/vfu/libvfio_user.hpp"
#include "proto/storage_vm_layout.hpp"

extern "C" {
#include <spdk/nvme.h>
#include <spdk/nvmf_vfio_user.h>
}

#include "oar/blk/spdk/spdk_vfu.hpp"

namespace ak::oar::blk::spdk {

namespace fs = std::filesystem;

namespace {

std::atomic<StorageVmEndpoints*> g_installed{nullptr};

extern "C" void on_attach_trampoline(void* vfu_ctx, const spdk_nvme_transport_id* trid, void* arg) {
    static_cast<StorageVmEndpoints*>(arg)->on_attach(vfu_ctx, trid->traddr);
}

extern "C" void on_vfu_attach_trampoline(vfu_ctx_t* vfu_ctx, const char* name, void* arg) {
    static_cast<StorageVmEndpoints*>(arg)->on_attach(vfu_ctx, name);
}

// "fn-<f>" as the last path component of a listener's traddr.
auto function_of(std::string_view traddr) -> std::optional<std::uint16_t> {
    const auto slash = traddr.rfind('/');
    const auto name = slash == std::string_view::npos ? traddr : traddr.substr(slash + 1);
    constexpr std::string_view prefix = "fn-";
    if (!name.starts_with(prefix)) {
        return std::nullopt;
    }
    const auto digits = name.substr(prefix.size());
    std::uint16_t f = 0;
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), f);
    if (ec != std::errc{} || end != digits.data() + digits.size() || digits.empty()) {
        return std::nullopt;
    }
    return f;
}

struct FileMap {
    void* base{nullptr};
    std::size_t size{0};
};

// Maps all of `path` shared, read-write or read-only. A window is mapped
// at a 2 MiB boundary: SPDK registers a DMA region with its memory map
// (spdk_mem_register) only when the region's address is 2 MiB aligned,
// and tenant RAM zones are 2 MiB multiples from offset 0.
auto map_file(const fs::path& path, bool writable, std::size_t align = 0) -> FileMap {
    const int fd = ::open(path.c_str(), (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (fd < 0) {
        return {};
    }
    struct stat st{};
    FileMap m;
    const int prot = writable ? PROT_READ | PROT_WRITE : PROT_READ;
    if (::fstat(fd, &st) == 0 && st.st_size > 0) {
        const auto size = static_cast<std::size_t>(st.st_size);
        void* p = MAP_FAILED;
        if (align == 0) {
            p = ::mmap(nullptr, size, prot, MAP_SHARED, fd, 0);
        } else {
            // Reserve size + align, map the file at the first aligned
            // address inside, and give back the reservation around it.
            const std::size_t reserved_size = size + align;
            void* reserved = ::mmap(nullptr, reserved_size, PROT_NONE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            if (reserved != MAP_FAILED) {
                auto* lo = static_cast<std::byte*>(reserved);
                const std::size_t skip =
                    (align - (reinterpret_cast<std::uintptr_t>(lo) % align)) % align;
                std::byte* start = lo + skip;
                p = ::mmap(start, size, prot, MAP_SHARED | MAP_FIXED, fd, 0);
                if (skip != 0) {
                    ::munmap(lo, skip);
                }
                if (const std::size_t tail = reserved_size - skip - size; tail != 0) {
                    ::munmap(start + size, tail);
                }
                if (p == MAP_FAILED) {
                    ::munmap(start, size);
                }
            }
        }
        if (p != MAP_FAILED) {
            m = {.base = p, .size = size};
        }
    }
    ::close(fd);
    return m;
}

constexpr std::size_t window_alignment = std::size_t{2} << 20U;

}  // namespace

auto pci_device_name(std::uint16_t segment, std::uint8_t device) -> std::string {
    std::array<char, 16> name{};
    std::snprintf(name.data(), name.size(), "%04x:00:%02x.0", static_cast<unsigned>(segment),
                  static_cast<unsigned>(device));
    return name.data();
}

auto StorageVmEndpoints::create(StorageVmEndpointsConfig config)
    -> std::unique_ptr<StorageVmEndpoints> {
    std::unique_ptr<StorageVmEndpoints> e{new StorageVmEndpoints(std::move(config))};
    StorageVmEndpoints* none = nullptr;
    if (!g_installed.compare_exchange_strong(none, e.get())) {
        return nullptr;
    }
    spdk_nvmf_vfio_user_set_attach_fn(&on_attach_trampoline, e.get());
    spdk_vfu_set_attach_fn(&on_vfu_attach_trampoline, e.get());
    if (!e->_config.vsock) {
        // vfu_tgt's UNIX sockets are "<basename><name>".
        const auto dir = e->_config.socket_dir / "virtio";
        std::error_code ec;
        fs::create_directories(dir, ec);
        static_cast<void>(spdk_vfu_set_socket_path((dir.native() + "/").c_str()));
    }
    return e;
}

StorageVmEndpoints::StorageVmEndpoints(StorageVmEndpointsConfig config)
    : _config(std::move(config)) {}

StorageVmEndpoints::~StorageVmEndpoints() {
    // Only the installed instance clears the callback (create() destroys
    // the one it could not install).
    StorageVmEndpoints* self = this;
    if (g_installed.compare_exchange_strong(self, nullptr)) {
        spdk_nvmf_vfio_user_set_attach_fn(nullptr, nullptr);
        spdk_vfu_set_attach_fn(nullptr, nullptr);
    }
    const std::scoped_lock lock{_lock};
    for (auto& [_, h] : _functions) {
        drop(h);
    }
    for (auto& [_, m] : _mapped) {
        ::munmap(m.base, m.size);
    }
    if (_notify.base != nullptr) {
        ::munmap(_notify.base, _notify.size);
    }
}

auto StorageVmEndpoints::notify_path() const -> fs::path {
    const auto slot = proto::storage_vm_notify_device;
    return _config.pci_root / pci_device_name(slot.segment, slot.device) / "resource0";
}

auto StorageVmEndpoints::notify_row(std::uint16_t function) -> volatile std::uint32_t* {
    if (!_notify_tried) {
        _notify_tried = true;
        const auto m = map_file(notify_path(), true);
        _notify = Mapping{.base = m.base, .size = m.size};
    }
    const auto row = std::size_t{function} * proto::storage_vm_notify_vectors;
    if (_notify.base == nullptr ||
        (row + proto::storage_vm_notify_vectors) * sizeof(std::uint32_t) > _notify.size) {
        return nullptr;
    }
    return static_cast<volatile std::uint32_t*>(_notify.base) + row;
}

auto StorageVmEndpoints::doorbell_path(std::uint16_t function) const -> fs::path {
    const auto slot = proto::storage_vm_doorbell_slot(function);
    return _config.pci_root / pci_device_name(slot.segment, slot.device) / "resource2";
}

auto StorageVmEndpoints::records_path() const -> fs::path {
    const auto slot = proto::storage_vm_record_slot;
    return _config.pci_root / pci_device_name(slot.segment, slot.device) / "resource2";
}

auto StorageVmEndpoints::window_path(std::uint32_t window) const -> fs::path {
    const auto slot = proto::storage_vm_window_slot(window);
    return _config.pci_root / pci_device_name(slot.segment, slot.device) / "resource2";
}

auto StorageVmEndpoints::listen(std::uint16_t function) const -> Listen {
    const std::string name = "fn-" + std::to_string(function);
    Listen l;
    std::string options =
        "{\"doorbells\":\"" + doorbell_path(function).native() + "\",\"dma_windows\":true";
    if (_config.vsock) {
        l.trid = "trtype:VFIOUSER traddr:" + name;
        options += ",\"vsock_port\":" + std::to_string(proto::storage_vm_controller_port(function));
    } else {
        l.trid = "trtype:VFIOUSER traddr:" + (_config.socket_dir / name).native();
    }
    if (_config.notify_fd >= 0) {
        // The relay names the controller by its function.
        options += ",\"irq_notify_fd\":" + std::to_string(_config.notify_fd) +
                   ",\"irq_notify_controller\":" + std::to_string(function);
    }
    l.options = options + "}";
    return l;
}

auto StorageVmEndpoints::virtio_listen(std::uint16_t function) const -> VirtioParams {
    VirtioParams p;
    p.name = "fn-" + std::to_string(function);
    p.bar4_file = doorbell_path(function).native();
    p.dma_windows = true;
    if (_config.vsock) {
        p.vsock_port = proto::storage_vm_controller_port(function);
    }
    if (_config.notify_fd >= 0) {
        p.notify_fd = _config.notify_fd;
        p.notify_controller = function;  // the relay names the controller by its function
    }
    return p;
}

auto StorageVmEndpoints::map(std::uint32_t window) -> Mapping* {
    if (auto it = _mapped.find(window); it != _mapped.end()) {
        return &it->second;
    }
    const auto m = map_file(window_path(window), true, window_alignment);
    if (m.base == nullptr) {
        return nullptr;
    }
    return &_mapped.emplace(window, Mapping{.base = m.base, .size = m.size}).first->second;
}

auto StorageVmEndpoints::drop(Holder& h) -> void {
    for (const auto w : h.windows) {
        if (h.vfu_ctx != nullptr) {
            static_cast<void>(vfu_remove_dma_window(static_cast<vfu_ctx_t*>(h.vfu_ctx), w));
        }
        auto it = _mapped.find(w);
        if (it != _mapped.end() && --it->second.holders == 0) {
            ::munmap(it->second.base, it->second.size);
            _mapped.erase(it);
        }
    }
    h.windows.clear();
}

auto StorageVmEndpoints::on_attach(void* vfu_ctx, std::string_view traddr) -> void {
    const auto function = function_of(traddr);
    const std::scoped_lock lock{_lock};
    ++_stats.attaches;
    if (!function) {
        ++_stats.bad_records;
        return;
    }
    Holder& h = _functions[*function];
    // A new client: the last one's regions went when it hung up, so its
    // windows can go too.
    drop(h);
    h.vfu_ctx = vfu_ctx;
#ifdef AK_HAS_VFU_DIRECT
    if (auto* row = notify_row(*function);
        row != nullptr && vfu_setup_irq_direct(static_cast<vfu_ctx_t*>(vfu_ctx), row,
                                               proto::storage_vm_notify_vectors) == 0) {
        ++_stats.direct_attaches;
    }
#endif
    // sysfs BAR files can only be mapped, not read.
    const auto table = map_file(records_path(), false);
    std::expected<std::vector<std::uint32_t>, proto::WindowRecordError> record =
        std::unexpected(proto::WindowRecordError::truncated);
    if (table.base != nullptr) {
        const auto offset = proto::storage_vm_record_offset(*function);
        if (*function < proto::max_storage_vm_functions &&
            offset + proto::storage_vm_record_stride <= table.size) {
            std::array<std::byte, proto::storage_vm_record_stride> slot{};
            std::memcpy(slot.data(), static_cast<const std::byte*>(table.base) + offset,
                        slot.size());
            record = proto::decode_window_record(slot);
        }
        ::munmap(table.base, table.size);
    }
    const auto say = [&](const std::string& line) {
        if (_config.log) {
            _config.log("function " + std::to_string(*function) + ": " + line);
        }
    };
    if (!record) {
        ++_stats.bad_records;
        say("no window record from hull");
        return;
    }
    for (const auto w : *record) {
        Mapping* m = map(w);
        if (m == nullptr) {
            ++_stats.map_failures;
            say("window " + std::to_string(w) + ": mapping " + window_path(w).string() +
                " failed: " + std::strerror(errno));
            continue;
        }
        if (vfu_add_dma_window(static_cast<vfu_ctx_t*>(vfu_ctx), w, m->base, m->size) != 0) {
            ++_stats.map_failures;
            say("window " + std::to_string(w) +
                ": vfu_add_dma_window failed: " + std::strerror(errno));
            if (m->holders == 0) {
                ::munmap(m->base, m->size);
                _mapped.erase(w);
            }
            continue;
        }
        ++m->holders;
        h.windows.push_back(w);
    }
    say(std::to_string(h.windows.size()) + " of " + std::to_string(record->size()) +
        " memory window(s) added");
}

auto StorageVmEndpoints::release(std::uint16_t function) -> void {
    const std::scoped_lock lock{_lock};
    if (auto it = _functions.find(function); it != _functions.end()) {
        // The controller is gone, and its vfu_ctx with it: nothing to
        // remove the windows from.
        it->second.vfu_ctx = nullptr;
        drop(it->second);
        _functions.erase(it);
    }
    // Tell hull this function no longer holds its tenant's windows, so it
    // may unplug them (proto/storage_vm_layout.hpp, the held word).
    if (function >= proto::max_storage_vm_functions) {
        return;
    }
    const auto table = map_file(records_path(), true);
    const auto at = proto::storage_vm_held_offset(function);
    if (table.base == nullptr || at + 4 > table.size) {
        ++_stats.release_failures;
    } else {
        std::memset(static_cast<std::byte*>(table.base) + at, 0, 4);
    }
    if (table.base != nullptr) {
        ::munmap(table.base, table.size);
    }
}

auto StorageVmEndpoints::stats() const -> Stats {
    const std::scoped_lock lock{_lock};
    Stats s = _stats;
    s.windows_mapped = _mapped.size();
    return s;
}

auto StorageVmEndpoints::windows_of(std::uint16_t function) const -> std::vector<std::uint32_t> {
    const std::scoped_lock lock{_lock};
    const auto it = _functions.find(function);
    return it == _functions.end() ? std::vector<std::uint32_t>{} : it->second.windows;
}

}  // namespace ak::oar::blk::spdk
