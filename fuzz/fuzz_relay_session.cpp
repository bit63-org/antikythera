// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the storage VM relay's session (.kiro/specs/storage-vm-nvme/
// Requirement 12.1): an input is a script of tenant messages (with fds of
// the tenant's window, another file, or none), storage VM messages,
// storage VM restarts, and hull's answers to direct-interrupt offers.
// Whatever comes in, everything the session sends must be a well-formed
// vfio-user message, the tenant only ever gets the doorbell fd, every DMA
// map the storage VM sees is inside the tenant's window, and hull is only
// offered real irqfds for MSI-X vectors below direct_vectors.

#include <sys/eventfd.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <cstdlib>
#include <span>
#include <vector>

#include "common/wire.hpp"
#include "hull/storage_relay/relay_session.hpp"
#include "hull/storage_relay/vfio_user_wire.hpp"
#include "hull/storage_relay/window_table.hpp"

namespace sr = ak::hull::storage_relay;

namespace {

constexpr sr::FileId tenant_file{.dev = 1, .ino = 2};
constexpr sr::FileId other_file{.dev = 1, .ino = 3};
constexpr std::uint64_t window_size = std::uint64_t{1} << 30;
constexpr std::uint32_t window_id = 5;
constexpr int doorbell_fd = 1000;
constexpr std::size_t max_script_message = 4096;

auto irqfd() -> int {
    static const int fd = ::eventfd(0, EFD_CLOEXEC);
    return fd;
}

auto check(const sr::Output& out) -> void {
    // Direct interrupts: only MSI-X vectors below direct_vectors, each run
    // with real irqfds.
    for (const auto& w : out.irq_wires) {
        if (w.fds.empty() || w.start + w.fds.size() > sr::direct_vectors ||
            std::ranges::any_of(w.fds, [](int fd) { return fd < 0; })) {
            std::abort();
        }
    }
    for (const auto& m : out.to_tenant) {
        auto msg = sr::decode_message(m.bytes);
        if (!msg || !msg->header.is_reply()) {
            std::abort();
        }
        for (int fd : m.fds) {
            if (fd != doorbell_fd) {
                std::abort();
            }
        }
    }
    for (const auto& m : out.to_storage) {
        auto msg = sr::decode_message(m);
        if (!msg) {
            std::abort();
        }
        if (!msg->header.is_reply() &&
            msg->header.cmd == static_cast<std::uint16_t>(sr::Command::dma_map)) {
            ak::wire::Reader r{msg->body};
            const auto argsz = r.le32().value_or(0);
            const auto flags = r.le32().value_or(0);
            const auto offset = r.le64().value_or(0);
            (void)r.le64();
            const auto size = r.le64().value_or(0);
            const auto window = r.le32().value_or(0);
            if (argsz != sr::dma_map_window_size || msg->body.size() != argsz ||
                (flags & sr::dma_flag_window) == 0 || window != window_id || size == 0 ||
                offset > window_size || size > window_size - offset) {
                std::abort();
            }
        }
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    ak::wire::Reader script{std::span{reinterpret_cast<const std::byte*>(data), size}};
    sr::RelaySession session{sr::SessionConfig{
        .controller = 1,
        .windows = sr::WindowTable::make(
                       {sr::Window{.file = tenant_file, .size = window_size, .window = window_id}})
                       .value(),
        .doorbell_fd = doorbell_fd,
        .doorbell_size = 0x4000,
        .direct = true}};
    while (script.remaining() > 0) {
        const auto op = script.u8().value_or(0);
        sr::Output out;
        switch (op % 4) {
            case 0:
            case 1: {
                const auto len = script.le16().value_or(0) % max_script_message;
                auto bytes = script.bytes(std::min<std::size_t>(len, script.remaining()));
                if (!bytes) {
                    return 0;
                }
                if (op % 4 == 0) {
                    std::vector<sr::ReceivedFd> fds;
                    const unsigned kinds = (op >> 2U) & 0x7U;
                    for (unsigned i = 0; i < kinds % 4U; ++i) {
                        // A real fd (a dup of one eventfd), so vectors can be
                        // offered for wiring.
                        fds.push_back(
                            sr::ReceivedFd{.fd = sr::Fd{::dup(irqfd())},
                                           .file = (kinds & 0x4U) != 0 ? other_file : tenant_file});
                    }
                    out = session.from_tenant(*bytes, std::move(fds));
                } else {
                    out = session.from_storage(*bytes);
                }
                break;
            }
            case 2:
                out = (op & 0x80U) != 0
                          ? session.irqs_wired(script.u8().value_or(0) % 8U, (op & 0x40U) != 0)
                          : session.storage_down();
                break;
            default:
                out = session.storage_up();
                break;
        }
        check(out);
        if (session.pending_count() > sr::max_pending_requests + 64) {
            std::abort();
        }
    }
    return 0;
}
