// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One emulated controller's relay session (.kiro/specs/storage-vm-nvme/
// Requirements 3, 4.4, 7.2): the tenant's Cloud Hypervisor is the
// vfio-user client on one side, the storage VM's libvfio-user server is on
// the other, and the session decides what to forward, rewrite or answer.
// It does no I/O: the relay process feeds it whole messages and carries
// out its Output, so every rule here runs in unit tests and under the
// fuzzer.
//
// What it does:
//   - DMA_MAP's fd becomes (window, offset) from the tenant's window table;
//     an fd that is not one of the tenant's windows is refused and
//     reported (Requirement 3.5).
//   - DEVICE_SET_IRQS' eventfds stay here, numbered as notify slots; the
//     storage VM gets the slot numbers in their place.
//   - With direct interrupts (SessionConfig::direct, task 12), each MSI-X
//     vector below direct_vectors is also offered to hull (Output
//     irq_wires), which wires the tenant's irqfd to the vector's slot of
//     the storage VM's notify device. Once hull says it has (irqs_wired),
//     the storage VM is given the slot again with irq_slot_direct set,
//     and from then on raises the vector with one store to its notify
//     BAR, which KVM turns into the tenant's interrupt with no process
//     waking up. Until then, and for every other vector, interrupts come
//     as notify frames. A vector set again in the meantime is a new
//     generation, so a late answer for its old irqfd upgrades nothing.
//   - The doorbells' sparse-mmap is answered with hull's doorbell file:
//     BAR0's for NVMe, BAR4's (the notification area) for virtio-blk,
//     whichever the storage VM offers first, and only that one region per
//     session. Any other mmap offer is withdrawn, since no fd crosses
//     vsock.
//   - CAP, VS, CC, CSTS, AQA, ASQ and ACQ are shadowed from the traffic
//     already passing, with the config space the tenant has read. While
//     the storage VM is away, reads are answered from the shadow with
//     CSTS.CFS set, so the tenant's driver resets the controller.
//   - When a storage VM comes back, the session replays VERSION, the DMA
//     maps, the interrupts, queued config writes and an enabled
//     controller's admin queue registers and CC, then lets the tenant's
//     queued messages through.
//
// It never looks at a queue entry or tenant data (Requirement 3.3): the
// only payloads it reads are register and config-space bytes.

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <utility>
#include <vector>

#include "hull/storage_relay/vfio_user_wire.hpp"
#include "hull/storage_relay/window_table.hpp"

namespace ak::hull::storage_relay {

// An owned file descriptor; -1 is empty (and what the fuzzer passes).
class Fd {
public:
    Fd() noexcept = default;
    explicit Fd(int fd) noexcept : _fd{fd} {}
    Fd(const Fd&) = delete;
    auto operator=(const Fd&) -> Fd& = delete;
    Fd(Fd&& other) noexcept : _fd{std::exchange(other._fd, -1)} {}
    auto operator=(Fd&& other) noexcept -> Fd&;
    ~Fd();
    [[nodiscard]] auto get() const noexcept -> int { return _fd; }
    // Gives the descriptor up to the caller, who closes it.
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(_fd, -1); }

private:
    int _fd{-1};
};

// An fd that came with a tenant message, with its fstat identity.
struct ReceivedFd {
    Fd fd{};
    FileId file{};
};

enum class Fault : std::uint8_t {
    foreign_dma_map,      // a DMA map of a file that is not the tenant's window
    bad_tenant_message,   // the tenant's stream is out of step
    bad_storage_message,  // the storage VM sent something malformed
    replay_refused,       // the storage VM refused a replayed message
};

[[nodiscard]] auto to_string(Fault f) noexcept -> const char*;

struct TenantMessage {
    std::vector<std::byte> bytes{};
    std::vector<int> fds{};  // borrowed from the session's config
};

// A run of MSI-X vectors for hull to wire to the storage VM's notify
// device (task 12): the irqfd of vector start + i is fds[i].
struct IrqWire {
    std::uint32_t generation{};
    std::uint32_t start{};
    std::vector<int> fds{};  // borrowed from the session
    friend auto operator==(const IrqWire&, const IrqWire&) -> bool = default;
};

struct Output {
    std::vector<std::vector<std::byte>> to_storage{};
    std::vector<TenantMessage> to_tenant{};
    std::vector<Fault> faults{};
    bool drop_tenant{false};   // close the tenant's socket
    bool drop_storage{false};  // close the storage VM's connection (the session is away)
    std::vector<IrqWire> irq_wires{};
};

struct SessionConfig {
    std::uint32_t controller{};
    WindowTable windows{};
    int doorbell_fd{-1};            // hull's doorbell file for this controller
    std::uint64_t doorbell_size{};  // its size: the doorbell region's sparse areas must fit
    // hull can wire this controller's MSI-X vectors to the storage VM's
    // notify device: offer them (direct interrupts, task 12).
    bool direct{false};
};

// The MSI-X vectors a controller may have wired directly: the storage VM
// has this many notify slots per function (proto/storage_vm_layout.hpp).
inline constexpr std::uint32_t direct_vectors = 64;
// Set in a notify slot the storage VM is given: raise the vector with a
// store to its notify doorbell (libvfio-user patch 0006,
// VFU_IRQ_SLOT_DIRECT).
inline constexpr std::uint32_t irq_slot_direct = 1U << 31U;
inline constexpr std::uint32_t msix_index = 2;

// NVMe controller registers in BAR0 (NVMe base specification 3.1.4).
inline constexpr std::size_t nvme_cap = 0x00;
inline constexpr std::size_t nvme_vs = 0x08;
inline constexpr std::size_t nvme_cc = 0x14;
inline constexpr std::size_t nvme_csts = 0x1C;
inline constexpr std::size_t nvme_aqa = 0x24;
inline constexpr std::size_t nvme_asq = 0x28;
inline constexpr std::size_t nvme_acq = 0x30;
inline constexpr std::size_t shadow_size = 0x38;
inline constexpr std::uint32_t cc_enable = 1U << 0;
inline constexpr std::uint32_t cc_shn_mask = 3U << 14;
inline constexpr std::uint32_t csts_ready = 1U << 0;
inline constexpr std::uint32_t csts_cfs = 1U << 1;
inline constexpr std::uint32_t csts_shst_complete = 2U << 2;
inline constexpr std::uint32_t csts_shst_mask = 3U << 2;

inline constexpr std::size_t config_space_size = 4096;
inline constexpr std::size_t max_queued_config_writes = 64;
inline constexpr std::size_t max_held_tenant_messages = 64;
inline constexpr std::size_t max_pending_requests = 1024;

// errno values the session answers with (Linux).
inline constexpr std::uint32_t err_perm = 1;
inline constexpr std::uint32_t err_noent = 2;
inline constexpr std::uint32_t err_again = 11;
inline constexpr std::uint32_t err_exist = 17;
inline constexpr std::uint32_t err_inval = 22;
inline constexpr std::uint32_t err_notsup = 95;

class RelaySession {
public:
    enum class State : std::uint8_t {
        away,       // no storage VM: answer from the shadow
        replaying,  // a storage VM is back: replay, hold the tenant's messages
        connected,  // forward
    };

    explicit RelaySession(SessionConfig config);

    // One whole tenant message (exactly its header's size) and the fds
    // that came with it.
    [[nodiscard]] auto from_tenant(std::span<const std::byte> message, std::vector<ReceivedFd> fds)
        -> Output;
    // One whole message from the storage VM.
    [[nodiscard]] auto from_storage(std::span<const std::byte> message) -> Output;
    // The storage VM's connection closed: in-flight requests are answered
    // from the shadow.
    [[nodiscard]] auto storage_down() -> Output;
    // A storage VM's connection is open: replay, or forward a held VERSION.
    [[nodiscard]] auto storage_up() -> Output;
    // hull's answer to the irq_wires of `generation`: wired (`ok`), or not,
    // when those vectors stay on notify frames.
    [[nodiscard]] auto irqs_wired(std::uint32_t generation, bool ok) -> Output;

    // The tenant's irqfd for a notify slot, or -1.
    [[nodiscard]] auto irq_fd(std::uint32_t slot) const noexcept -> int;

    [[nodiscard]] auto state() const noexcept -> State { return _state; }
    [[nodiscard]] auto controller() const noexcept -> std::uint32_t { return _config.controller; }
    [[nodiscard]] auto shadow_register(std::size_t offset, std::size_t width) const noexcept
        -> std::uint64_t;
    [[nodiscard]] auto mapping_count() const noexcept -> std::size_t { return _maps.size(); }
    [[nodiscard]] auto pending_count() const noexcept -> std::size_t { return _pending.size(); }
    // MSI-X vectors the storage VM raises directly now.
    [[nodiscard]] auto direct_count() const noexcept -> std::size_t { return _direct_on.size(); }

private:
    struct Mapping {
        DmaMap map{};  // offset already the window offset
        std::uint32_t window{};
    };
    struct Pending {
        std::uint16_t cmd{};
        bool internal{false};
        std::uint64_t offset{};  // region access offset, or DMA map address
        std::uint32_t region{};  // region access region, or info index
        std::uint32_t count{};
        bool attach_doorbell{false};
    };
    struct CachedInfo {
        std::vector<std::byte> body{};
        bool doorbell{false};
    };
    struct HeldMessage {
        std::vector<std::byte> bytes{};
        std::vector<ReceivedFd> fds{};
    };

    auto handle_tenant(const Message& m, std::vector<ReceivedFd> fds, Output& out) -> void;
    auto tenant_dma_map(const Message& m, std::vector<ReceivedFd> fds, Output& out) -> void;
    auto tenant_dma_unmap(const Message& m, Output& out) -> void;
    auto tenant_set_irqs(const Message& m, std::vector<ReceivedFd> fds, Output& out) -> void;
    auto tenant_region_access(const Message& m, Output& out) -> void;
    auto tenant_forward(const Message& m, std::vector<std::byte> body, Pending p, Output& out)
        -> void;

    auto storage_reply(const Message& m, Output& out) -> void;
    auto bad_storage(Output& out) -> void;
    auto go_away(Output& out) -> void;
    auto finish_replay(Output& out) -> void;

    // The answer to a tenant request while the storage VM is away.
    auto away_answer(const Header& h, const Pending& p, Output& out) -> void;
    auto reply(const Header& request, std::span<const std::byte> body, Output& out,
               bool doorbell = false) -> void;
    auto refuse(const Header& request, std::uint32_t error_no, Output& out) -> void;
    auto send_internal(Command cmd, std::vector<std::byte> body, Pending p, Output& out) -> void;
    // Offers hull every MSI-X vector in [start, start + count) below
    // direct_vectors that has an irqfd, as one new generation per run.
    auto offer_direct(std::uint32_t start, std::uint32_t count, Output& out) -> void;
    auto forget_direct(std::uint32_t start, std::uint32_t count) -> void;

    auto note_bar0(std::uint64_t offset, std::span<const std::byte> bytes, bool tenant_write)
        -> void;
    auto note_config(std::uint64_t offset, std::span<const std::byte> bytes) -> void;
    auto away_bar0_write(std::uint64_t offset, std::span<const std::byte> bytes) -> void;
    [[nodiscard]] auto read_bar0(std::uint64_t offset, std::uint32_t count) const
        -> std::vector<std::byte>;
    [[nodiscard]] auto read_config(std::uint64_t offset, std::uint32_t count) const
        -> std::vector<std::byte>;
    auto set_shadow(std::size_t offset, std::size_t width, std::uint64_t value) -> void;

    SessionConfig _config;
    State _state{State::away};
    std::map<std::uint16_t, Pending> _pending;
    std::map<std::uint64_t, Mapping> _maps;  // by tenant address
    std::array<std::map<std::uint32_t, Fd>, irq_index_count> _irqs;
    std::array<std::byte, shadow_size> _shadow{};
    std::vector<std::byte> _config_cache{};
    std::vector<std::pair<std::uint64_t, std::vector<std::byte>>> _queued_config{};
    std::optional<std::vector<std::byte>> _device_info;
    std::map<std::uint32_t, CachedInfo> _region_info;
    std::optional<std::uint32_t> _doorbell_region;  // BAR0 or BAR4, once offered
    std::map<std::uint32_t, std::vector<std::byte>> _irq_info;
    std::optional<std::vector<std::byte>> _version_body;  // the tenant's, for replay
    std::optional<std::vector<std::byte>> _held_version;  // a VERSION before any storage VM
    std::deque<HeldMessage> _held;                        // tenant messages during replay
    std::uint16_t _next_internal_id{0x8000};
    std::map<std::uint32_t, std::uint32_t> _wire_generation;  // MSI-X vector -> generation offered
    std::set<std::uint32_t> _direct_on;  // MSI-X vectors the storage VM raises directly
    std::uint32_t _next_generation{0};
};

}  // namespace ak::hull::storage_relay
