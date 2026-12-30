// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A model NVMe controller behind the HostFunction seam, for hull's admin
// queue tests (nvme_admin_test, service_vm_commands_test): it reads
// submission entries from the DMA window, writes completions with the
// phase bit, and answers Identify, Get Log Page (Sanitize Status) and
// Sanitize as a drive does. One test TU includes it.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "hull/nvme_admin.hpp"
#include "hull/pci_function.hpp"

namespace ak::test::nvme_model {

using ak::hull::NvmeAdmin;
using ak::hull::NvmeAdminError;
namespace nvme = ak::hull::nvme;
namespace blk = ak::oar::blk;

constexpr std::uint64_t iova = 0x4000'0000;

class ModelNvme final : public ak::hull::HostFunction {
public:
    std::vector<std::byte> window = std::vector<std::byte>(nvme::window_bytes);
    // CAP: MQES 63, TO 1 (500 ms), DSTRD 0, CSS NVM, MPSMIN 0.
    std::uint64_t cap = 63U | (1ULL << 24U) | (1ULL << 37U);
    std::uint32_t cc = 0;
    std::uint32_t csts = 0;
    std::uint32_t aqa = 0;
    std::uint64_t asq = 0;
    std::uint64_t acq = 0;
    std::string serial = "SN-0042";
    std::string model = "AK Model NVMe";
    std::string firmware = "1.0";
    std::uint64_t tnvmcap = 0;
    std::uint8_t active_slot = 1;  // the firmware slot log's AFI bits 2:0
    // Before any sanitize here: Global Data Erased (nothing written since
    // manufacture or an earlier sanitize).
    bool data_erased = false;
    std::uint32_t sanicap = 0x3;  // crypto erase | block erase
    bool ignore_enable = false;
    bool drop_commands = false;
    bool wrong_cid = false;
    std::uint16_t fail_status = 0;
    // Sanitize: polls of the status page until it finishes.
    int sanitize_polls_left = -1;
    std::uint32_t sanitize_dw10 = 0;
    std::vector<std::uint8_t> opcodes;

    [[nodiscard]] auto config_read(std::uint32_t, std::size_t)
        -> std::optional<std::uint32_t> override {
        return 0;
    }
    [[nodiscard]] auto config_write(std::uint32_t, std::size_t, std::uint32_t) -> bool override {
        return true;
    }
    [[nodiscard]] auto bar_read(std::uint8_t bar, std::uint64_t off, std::size_t width)
        -> std::optional<std::uint64_t> override {
        if (bar != 0 || width != 4) {
            return std::nullopt;
        }
        switch (off) {
            case nvme::reg_cap:
                return cap & 0xFFFF'FFFFU;
            case nvme::reg_cap + 4:
                return cap >> 32U;
            case nvme::reg_cc:
                return cc;
            case nvme::reg_csts:
                return csts;
            default:
                return 0;
        }
    }
    [[nodiscard]] auto bar_write(std::uint8_t bar, std::uint64_t off, std::size_t width,
                                 std::uint64_t value) -> bool override {
        if (bar != 0 || width != 4) {
            return false;
        }
        const auto v = static_cast<std::uint32_t>(value);
        if (off == nvme::reg_cc) {
            cc = v;
            if ((v & 1U) == 0) {
                csts &= ~1U;
                sq_head = 0;
                cq_tail = 0;
                phase = true;
            } else if (!ignore_enable) {
                csts |= 1U;
            }
        } else if (off == nvme::reg_aqa) {
            aqa = v;
        } else if (off == nvme::reg_asq) {
            asq = (asq & ~0xFFFF'FFFFULL) | v;
        } else if (off == nvme::reg_asq + 4) {
            asq = (asq & 0xFFFF'FFFFULL) | (std::uint64_t{v} << 32U);
        } else if (off == nvme::reg_acq) {
            acq = (acq & ~0xFFFF'FFFFULL) | v;
        } else if (off == nvme::reg_acq + 4) {
            acq = (acq & 0xFFFF'FFFFULL) | (std::uint64_t{v} << 32U);
        } else if (off == nvme::doorbell_base) {
            process(v);
        }
        return true;
    }
    [[nodiscard]] auto dma() -> ak::hull::DmaWindow override {
        return {.memory = window, .iova = iova};
    }
    [[nodiscard]] auto irq_fd() const noexcept -> int override { return -1; }

private:
    std::uint16_t sq_head = 0;
    std::uint16_t cq_tail = 0;
    bool phase = true;

    auto at(std::uint64_t addr) -> std::byte* {
        BOOST_REQUIRE(addr >= iova && addr - iova < window.size());
        return window.data() + (addr - iova);
    }
    auto get32(std::byte* p, std::size_t off) -> std::uint32_t {
        std::uint32_t v = 0;
        std::memcpy(&v, p + off, 4);
        return v;
    }
    auto process(std::uint32_t tail) -> void {
        const std::uint16_t depth = static_cast<std::uint16_t>((aqa & 0xFFFU) + 1U);
        while (sq_head != tail) {
            auto* e = at(asq + (std::uint64_t{sq_head} * nvme::sq_entry));
            sq_head = static_cast<std::uint16_t>((sq_head + 1U) % depth);
            const auto dw0 = get32(e, 0);
            const auto opcode = static_cast<std::uint8_t>(dw0 & 0xFFU);
            auto cid = static_cast<std::uint16_t>(dw0 >> 16U);
            opcodes.push_back(opcode);
            std::uint64_t prp1 = 0;
            std::memcpy(&prp1, e + 24, 8);
            const auto cdw10 = get32(e, 40);
            std::uint16_t status = fail_status;
            if (status == 0 && opcode == nvme::opcode_identify && (cdw10 & 0xFFU) == 1) {
                auto* d = at(prp1);
                std::memset(d, 0, nvme::page);
                d[0] = std::byte{0x86};
                d[1] = std::byte{0x80};
                std::memset(d + 4, ' ', 20);
                std::memcpy(d + 4, serial.data(), std::min<std::size_t>(serial.size(), 20));
                std::memset(d + 24, ' ', 48);
                std::memcpy(d + 24, model.data(), std::min<std::size_t>(model.size(), 40));
                std::memcpy(d + 64, firmware.data(), std::min<std::size_t>(firmware.size(), 8));
                std::memcpy(d + 280, &tnvmcap, 8);
                std::memcpy(d + 328, &sanicap, 4);
            } else if (status == 0 && opcode == nvme::opcode_get_log_page &&
                       (cdw10 & 0xFFU) == nvme::log_sanitize_status) {
                auto* d = at(prp1);
                std::uint16_t progress = 0xFFFF;
                auto sstat = static_cast<std::uint16_t>(data_erased ? 0x100U : 0U);
                if (sanitize_polls_left > 0) {
                    --sanitize_polls_left;
                    progress = 0x8000;
                    sstat = 2;
                } else if (sanitize_polls_left == 0) {
                    sstat = 1 | (1U << 8U);
                }
                std::memcpy(d, &progress, 2);
                std::memcpy(d + 2, &sstat, 2);
                std::memcpy(d + 4, &sanitize_dw10, 4);
            } else if (status == 0 && opcode == nvme::opcode_get_log_page &&
                       (cdw10 & 0xFFU) == nvme::log_firmware_slot) {
                auto* d = at(prp1);
                std::memset(d, 0, 512);
                d[0] = std::byte{active_slot};
            } else if (status == 0 && opcode == nvme::opcode_sanitize) {
                sanitize_dw10 = cdw10;
                sanitize_polls_left = 2;
            } else if (status == 0) {
                status = 0x1;  // invalid opcode
            }
            if (drop_commands) {
                continue;
            }
            if (wrong_cid) {
                ++cid;
            }
            auto* c = at(acq + (std::uint64_t{cq_tail} * nvme::cq_entry));
            const std::uint32_t dw3 =
                cid | (phase ? 1U << 16U : 0U) | (std::uint32_t{status} << 17U);
            std::memset(c, 0, 12);
            std::memcpy(c + 12, &dw3, 4);
            cq_tail = static_cast<std::uint16_t>((cq_tail + 1U) % depth);
            if (cq_tail == 0) {
                phase = !phase;
            }
        }
    }
};

inline auto fast() -> NvmeAdmin::Options {
    return {.command_timeout = std::chrono::milliseconds{50},
            .max_ready = std::chrono::milliseconds{50},
            .poll = std::chrono::microseconds{0}};
}

}  // namespace ak::test::nvme_model
