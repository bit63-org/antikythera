// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/nvme_admin.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <thread>

namespace ak::hull {

namespace {

constexpr std::size_t sq_offset = 0;
constexpr std::size_t cq_offset = nvme::page;
constexpr std::size_t data_offset = 2 * nvme::page;

// CAP fields.
[[nodiscard]] constexpr auto cap_timeout_500ms(std::uint64_t cap) -> std::uint64_t {
    return (cap >> 24U) & 0xFFU;
}
[[nodiscard]] constexpr auto cap_dstrd(std::uint64_t cap) -> std::uint32_t {
    return static_cast<std::uint32_t>((cap >> 32U) & 0xFU);
}
[[nodiscard]] constexpr auto cap_nvm(std::uint64_t cap) -> bool {
    return ((cap >> 37U) & 0x1U) != 0;  // CSS bit 0: NVM command set
}
[[nodiscard]] constexpr auto cap_mpsmin(std::uint64_t cap) -> std::uint32_t {
    return static_cast<std::uint32_t>((cap >> 48U) & 0xFU);
}
[[nodiscard]] constexpr auto cap_mqes(std::uint64_t cap) -> std::uint32_t {
    return static_cast<std::uint32_t>(cap & 0xFFFFU);  // zero-based
}

// CC with IOSQES 6 (64 B) and IOCQES 4 (16 B), as the spec asks before
// enabling even with no I/O queue; NVM command set, 4 KiB pages.
constexpr std::uint32_t cc_value = (6U << 16U) | (4U << 20U);

}  // namespace

auto to_string(NvmeAdminError e) noexcept -> const char* {
    switch (e) {
        case NvmeAdminError::window:
            return "DMA window too small or unaligned";
        case NvmeAdminError::registers:
            return "register access failed";
        case NvmeAdminError::not_nvme:
            return "not an NVMe controller hull can drive";
        case NvmeAdminError::timeout:
            return "controller timed out";
        case NvmeAdminError::fatal:
            return "controller fatal status";
        case NvmeAdminError::command:
            return "command failed";
        case NvmeAdminError::bad_data:
            return "controller data did not decode";
        case NvmeAdminError::not_enabled:
            return "admin queue not enabled";
    }
    return "unknown";
}

NvmeAdmin::NvmeAdmin(HostFunction& function, Options options)
    : _function{&function}, _options{options} {}

NvmeAdmin::~NvmeAdmin() {
    if (_enabled) {
        (void)disable();
    }
}

auto NvmeAdmin::read32(std::uint64_t reg) -> std::expected<std::uint32_t, NvmeAdminError> {
    const auto v = _function->bar_read(0, reg, 4);
    if (!v) {
        return std::unexpected(NvmeAdminError::registers);
    }
    return static_cast<std::uint32_t>(*v);
}

auto NvmeAdmin::write32(std::uint64_t reg, std::uint32_t v) -> std::expected<void, NvmeAdminError> {
    if (!_function->bar_write(0, reg, 4, v)) {
        return std::unexpected(NvmeAdminError::registers);
    }
    return {};
}

auto NvmeAdmin::write64(std::uint64_t reg, std::uint64_t v) -> std::expected<void, NvmeAdminError> {
    // Two dword writes, low first: every controller takes that, while not
    // every host bridge forwards a qword.
    if (auto lo = write32(reg, static_cast<std::uint32_t>(v)); !lo) {
        return lo;
    }
    return write32(reg + 4, static_cast<std::uint32_t>(v >> 32U));
}

auto NvmeAdmin::wait_ready(bool ready) -> std::expected<void, NvmeAdminError> {
    const auto until = Clock::now() + _ready_timeout;
    for (;;) {
        const auto csts = read32(nvme::reg_csts);
        if (!csts) {
            return std::unexpected(csts.error());
        }
        // All ones: the function fell off the bus (or was reset under us).
        if (*csts == 0xFFFF'FFFFU) {
            return std::unexpected(NvmeAdminError::registers);
        }
        if (ready && (*csts & nvme::csts_fatal) != 0) {
            return std::unexpected(NvmeAdminError::fatal);
        }
        if (((*csts & nvme::csts_ready) != 0) == ready) {
            return {};
        }
        if (Clock::now() >= until) {
            return std::unexpected(NvmeAdminError::timeout);
        }
        std::this_thread::sleep_for(_options.poll);
    }
}

auto NvmeAdmin::enable() -> std::expected<void, NvmeAdminError> {
    _dma = _function->dma();
    if (_dma.memory.size() < nvme::window_bytes || _dma.iova % nvme::page != 0) {
        return std::unexpected(NvmeAdminError::window);
    }
    const auto lo = _function->bar_read(0, nvme::reg_cap, 4);
    const auto hi = _function->bar_read(0, nvme::reg_cap + 4, 4);
    if (!lo || !hi) {
        return std::unexpected(NvmeAdminError::registers);
    }
    _cap = (*hi << 32U) | (*lo & 0xFFFF'FFFFU);
    if (_cap == ~std::uint64_t{0} || !cap_nvm(_cap) || cap_mpsmin(_cap) != 0 ||
        cap_mqes(_cap) + 1 < nvme::queue_depth) {
        return std::unexpected(NvmeAdminError::not_nvme);
    }
    _doorbell_stride = std::uint32_t{4} << cap_dstrd(_cap);
    const auto to =
        std::chrono::milliseconds{std::max<std::uint64_t>(1, cap_timeout_500ms(_cap)) * 500};
    _ready_timeout = std::min(to, _options.max_ready);

    // Reset: whatever ran on the drive before (firmware, an earlier boot's
    // service VM) leaves it enabled.
    if (auto w = write32(nvme::reg_cc, 0); !w) {
        return w;
    }
    if (auto w = wait_ready(false); !w) {
        return w;
    }
    std::ranges::fill(_dma.memory.first(nvme::window_bytes), std::byte{0});
    constexpr std::uint32_t size = nvme::queue_depth - 1U;
    if (auto w = write32(nvme::reg_aqa, (size << 16U) | size); !w) {
        return w;
    }
    if (auto w = write64(nvme::reg_asq, _dma.iova + sq_offset); !w) {
        return w;
    }
    if (auto w = write64(nvme::reg_acq, _dma.iova + cq_offset); !w) {
        return w;
    }
    // The queues are in memory before the controller may read them.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (auto w = write32(nvme::reg_cc, cc_value | nvme::cc_enable); !w) {
        return w;
    }
    _enabled = true;
    _sq_tail = 0;
    _cq_head = 0;
    _phase = true;
    if (auto w = wait_ready(true); !w) {
        (void)disable();
        return w;
    }
    return {};
}

auto NvmeAdmin::disable() -> std::expected<void, NvmeAdminError> {
    if (!_enabled) {
        return {};
    }
    _enabled = false;
    if (auto w = write32(nvme::reg_cc, cc_value); !w) {
        return w;
    }
    return wait_ready(false);
}

auto NvmeAdmin::data_page() const -> std::span<const std::byte> {
    return _dma.memory.subspan(data_offset, nvme::page);
}

auto NvmeAdmin::run(const Command& c) -> std::expected<void, NvmeAdminError> {
    if (!_enabled) {
        return std::unexpected(NvmeAdminError::not_enabled);
    }
    const auto cid = ++_cid;
    std::array<std::byte, nvme::sq_entry> sqe{};
    auto put32 = [&sqe](std::size_t at, std::uint32_t v) { std::memcpy(&sqe.at(at), &v, 4); };
    auto put64 = [&sqe](std::size_t at, std::uint64_t v) { std::memcpy(&sqe.at(at), &v, 8); };
    put32(0, std::uint32_t{c.opcode} | (std::uint32_t{cid} << 16U));
    put32(4, c.nsid);
    if (c.data) {
        put64(24, _dma.iova + data_offset);  // PRP1; one page, so no PRP2
        std::ranges::fill(_dma.memory.subspan(data_offset, nvme::page), std::byte{0});
    }
    put32(40, c.cdw10);
    put32(44, c.cdw11);
    std::memcpy(_dma.memory.data() + sq_offset + (std::size_t{_sq_tail} * nvme::sq_entry),
                sqe.data(), sqe.size());
    _sq_tail = static_cast<std::uint16_t>((_sq_tail + 1U) % nvme::queue_depth);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (auto w = write32(nvme::doorbell_base, _sq_tail); !w) {
        return w;
    }

    const auto until = Clock::now() + _options.command_timeout;
    const std::size_t at = cq_offset + (std::size_t{_cq_head} * nvme::cq_entry);
    for (;;) {
        // The controller writes the entry by DMA, its phase bit last: an
        // acquire load of DW3 orders the reads of the rest after it.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): shared queue memory
        auto* dw3p = reinterpret_cast<std::uint32_t*>(_dma.memory.data() + at + 12);
        const auto dw3 = std::atomic_ref<std::uint32_t>{*dw3p}.load(std::memory_order_acquire);
        if ((((dw3 >> 16U) & 1U) != 0) == _phase) {
            _cq_head = static_cast<std::uint16_t>((_cq_head + 1U) % nvme::queue_depth);
            if (_cq_head == 0) {
                _phase = !_phase;
            }
            if (auto w = write32(nvme::doorbell_base + _doorbell_stride, _cq_head); !w) {
                return w;
            }
            // One command at a time, so the entry is this command's; a
            // controller that answers with another CID is not one hull
            // can drive.
            if ((dw3 & 0xFFFFU) != cid) {
                return std::unexpected(NvmeAdminError::bad_data);
            }
            _status = static_cast<std::uint16_t>((dw3 >> 17U) & 0x7FFU);
            if (_status != 0) {
                return std::unexpected(NvmeAdminError::command);
            }
            return {};
        }
        const auto csts = read32(nvme::reg_csts);
        if (csts && (*csts & nvme::csts_fatal) != 0 && *csts != 0xFFFF'FFFFU) {
            return std::unexpected(NvmeAdminError::fatal);
        }
        if (Clock::now() >= until) {
            return std::unexpected(NvmeAdminError::timeout);
        }
        std::this_thread::sleep_for(_options.poll);
    }
}

auto NvmeAdmin::identify_controller()
    -> std::expected<oar::blk::ControllerIdentity, NvmeAdminError> {
    if (auto r = run({.opcode = nvme::opcode_identify, .data = true, .cdw10 = 1}); !r) {
        return std::unexpected(r.error());
    }
    auto id = oar::blk::decode_controller_identity(data_page());
    if (!id) {
        return std::unexpected(NvmeAdminError::bad_data);
    }
    return std::move(*id);
}

auto NvmeAdmin::start_sanitize(oar::blk::SanitizeAction action)
    -> std::expected<void, NvmeAdminError> {
    // SANACT in bits 2:0. For overwrite, OWPASS (bits 7:4) is set to one
    // pass: its 0 would mean sixteen.
    std::uint32_t cdw10 = static_cast<std::uint32_t>(action);
    if (action == oar::blk::SanitizeAction::overwrite) {
        cdw10 |= 1U << 4U;
    }
    return run({.opcode = nvme::opcode_sanitize, .cdw10 = cdw10});
}

auto NvmeAdmin::sanitize_status() -> std::expected<oar::blk::SanitizeStatus, NvmeAdminError> {
    // NUMDL = dwords - 1 of the 512-byte page, all namespaces.
    constexpr std::uint32_t numdl = (oar::blk::nvme_log_page_bytes / 4U) - 1U;
    if (auto r = run({.opcode = nvme::opcode_get_log_page,
                      .nsid = 0xFFFF'FFFFU,
                      .data = true,
                      .cdw10 = nvme::log_sanitize_status | (numdl << 16U)});
        !r) {
        return std::unexpected(r.error());
    }
    auto s = oar::blk::decode_sanitize_status(data_page().first(oar::blk::nvme_log_page_bytes));
    if (!s) {
        return std::unexpected(NvmeAdminError::bad_data);
    }
    return *s;
}

auto NvmeAdmin::active_firmware_slot() -> std::expected<std::uint8_t, NvmeAdminError> {
    // The log is 512 bytes: ask for exactly that, as older drives refuse
    // a read past a log's end with Invalid Field.
    constexpr std::uint32_t firmware_slot_log_bytes = 512;
    constexpr std::uint32_t numdl = (firmware_slot_log_bytes / 4U) - 1U;
    if (auto r = run({.opcode = nvme::opcode_get_log_page,
                      .nsid = 0xFFFF'FFFFU,
                      .data = true,
                      .cdw10 = nvme::log_firmware_slot | (numdl << 16U)});
        !r) {
        return std::unexpected(r.error());
    }
    const auto slot = static_cast<std::uint8_t>(data_page()[0]) & 0x7U;
    if (slot == 0) {
        return std::unexpected(NvmeAdminError::bad_data);
    }
    return static_cast<std::uint8_t>(slot);
}

auto read_drive_serial(HostFunction& function, NvmeAdmin::Options options)
    -> std::expected<std::string, NvmeAdminError> {
    NvmeAdmin admin{function, options};
    if (auto e = admin.enable(); !e) {
        return std::unexpected(e.error());
    }
    auto id = admin.identify_controller();
    (void)admin.disable();
    if (!id) {
        return std::unexpected(id.error());
    }
    return std::move(id->serial);
}

}  // namespace ak::hull
