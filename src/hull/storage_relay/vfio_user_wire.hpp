// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The vfio-user messages the storage VM's relay reads
// (.kiro/specs/storage-vm-nvme/ Requirement 3). Everything here arrives
// from a tenant's Cloud Hypervisor or from the storage VM, so every
// decoder checks lengths and ranges and returns std::expected; nothing is
// cast from a pointer. vfio-user is native-endian and every host and
// storage VM is x86-64, so the fields are little-endian.
//
// Only the fields the relay rewrites or checks are decoded. Other message
// bodies (VERSION's JSON, DEVICE_GET_INFO and so on) pass through as bytes
// after the header and length checks.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace ak::hull::storage_relay {

// --- Header -----------------------------------------------------------------

inline constexpr std::size_t header_size = 16;

// libvfio-user's default max_data_xfer_size, plus room for the access
// header; nothing the relay forwards may be larger.
inline constexpr std::size_t max_data_size = std::size_t{1} << 20;
inline constexpr std::size_t max_message_size = header_size + 64 + max_data_size;

enum class Command : std::uint16_t {
    version = 1,
    dma_map = 2,
    dma_unmap = 3,
    device_get_info = 4,
    device_get_region_info = 5,
    device_get_region_io_fds = 6,
    device_get_irq_info = 7,
    device_set_irqs = 8,
    region_read = 9,
    region_write = 10,
    dma_read = 11,
    dma_write = 12,
    device_reset = 13,
    region_write_multi = 15,
    device_feature = 16,
    mig_data_read = 17,
    mig_data_write = 18,
};

inline constexpr std::uint32_t flag_type_mask = 0xF;
inline constexpr std::uint32_t flag_type_command = 0x0;
inline constexpr std::uint32_t flag_type_reply = 0x1;
inline constexpr std::uint32_t flag_no_reply = 0x10;
inline constexpr std::uint32_t flag_error = 0x20;

struct Header {
    std::uint16_t msg_id{};
    std::uint16_t cmd{};
    std::uint32_t size{};  // whole message, header included
    std::uint32_t flags{};
    std::uint32_t error_no{};

    [[nodiscard]] auto is_reply() const noexcept -> bool {
        return (flags & flag_type_mask) == flag_type_reply;
    }
    [[nodiscard]] auto is_error() const noexcept -> bool { return (flags & flag_error) != 0; }
    [[nodiscard]] auto no_reply() const noexcept -> bool { return (flags & flag_no_reply) != 0; }

    auto operator==(const Header&) const -> bool = default;
};

enum class WireError : std::uint8_t {
    truncated,  // fewer bytes than a field or the header's size needs
    bad_size,   // header size below the header, or not the buffer's size
    too_large,  // over max_message_size
    bad_flags,  // unknown type or flag bits
    bad_argsz,  // argsz disagrees with the body
    bad_body,   // a field out of range or a reserved field set
};

[[nodiscard]] auto to_string(WireError e) noexcept -> const char*;

// Decodes the 16-byte header and checks its size against [header_size,
// max_message_size] and its flags. Does not need the body.
[[nodiscard]] auto decode_header(std::span<const std::byte> bytes)
    -> std::expected<Header, WireError>;
auto encode_header(const Header& h) -> std::array<std::byte, header_size>;

// The size of the message at the start of a stream buffer once its header
// is in, so a reader knows how many bytes to collect; an error if the
// header is bad. std::nullopt-like 0 while fewer than header_size bytes.
[[nodiscard]] auto message_size(std::span<const std::byte> stream)
    -> std::expected<std::size_t, WireError>;

// A whole message: header checked, body the rest. `bytes` must be exactly
// header.size long.
struct Message {
    Header header{};
    std::span<const std::byte> body{};
};
[[nodiscard]] auto decode_message(std::span<const std::byte> bytes)
    -> std::expected<Message, WireError>;

// Builds a message from a header (its size is filled in) and body.
auto build_message(Header h, std::span<const std::byte> body) -> std::vector<std::byte>;
// A reply carrying only an errno.
auto error_reply(std::uint16_t msg_id, std::uint16_t cmd, std::uint32_t error_no)
    -> std::vector<std::byte>;

// --- DMA --------------------------------------------------------------------

inline constexpr std::uint32_t dma_flag_read = 1U << 0;
inline constexpr std::uint32_t dma_flag_write = 1U << 1;
inline constexpr std::uint32_t dma_flag_window = 1U << 31;  // overlay patch 0004
inline constexpr std::size_t dma_map_size = 32;
inline constexpr std::size_t dma_map_window_size = dma_map_size + 8;
inline constexpr std::size_t dma_unmap_size = 24;
inline constexpr std::uint64_t page_size = 4096;

struct DmaMap {
    std::uint32_t flags{};
    std::uint64_t offset{};  // in the fd (or, rewritten, in the window)
    std::uint64_t addr{};    // tenant guest-physical address
    std::uint64_t size{};
    auto operator==(const DmaMap&) const -> bool = default;
};

// A tenant's DMA_MAP: argsz 32, only the read and write flags, size
// non-zero, offset, addr and size page-aligned, neither range wrapping.
[[nodiscard]] auto decode_dma_map(std::span<const std::byte> body)
    -> std::expected<DmaMap, WireError>;
// The rewritten form the storage VM's libvfio-user takes: the window flag
// and {u32 window, u32 0} after the struct.
auto encode_dma_map_window(const DmaMap& m, std::uint32_t window) -> std::vector<std::byte>;

struct DmaUnmap {
    std::uint32_t flags{};
    std::uint64_t addr{};
    std::uint64_t size{};
    auto operator==(const DmaUnmap&) const -> bool = default;
};
// argsz 24, flags 0 (no dirty bitmap: live migration is not offered).
[[nodiscard]] auto decode_dma_unmap(std::span<const std::byte> body)
    -> std::expected<DmaUnmap, WireError>;
auto encode_dma_unmap(const DmaUnmap& u) -> std::vector<std::byte>;

// --- Interrupts ---------------------------------------------------------------

inline constexpr std::uint32_t irq_data_none = 1U << 0;
inline constexpr std::uint32_t irq_data_bool = 1U << 1;
inline constexpr std::uint32_t irq_data_eventfd = 1U << 2;
inline constexpr std::uint32_t irq_action_mask = 1U << 3;
inline constexpr std::uint32_t irq_action_unmask = 1U << 4;
inline constexpr std::uint32_t irq_action_trigger = 1U << 5;
inline constexpr std::size_t irq_set_size = 20;
inline constexpr std::uint32_t irq_index_count = 5;     // INTx, MSI, MSI-X, ERR, REQ
inline constexpr std::uint32_t max_irq_vectors = 2048;  // MSI-X's limit

struct IrqSet {
    std::uint32_t flags{};
    std::uint32_t index{};
    std::uint32_t start{};
    std::uint32_t count{};
    std::vector<std::byte> data{};  // DATA_BOOL's bytes; empty otherwise
    auto operator==(const IrqSet&) const -> bool = default;

    [[nodiscard]] auto is_eventfd() const noexcept -> bool {
        return (flags & irq_data_eventfd) != 0;
    }
};
// argsz 20 (+count for DATA_BOOL), exactly one data type and one action,
// index below irq_index_count, start + count within max_irq_vectors.
// DATA_EVENTFD carries no data in vfio-user: the fds come out of band.
[[nodiscard]] auto decode_irq_set(std::span<const std::byte> body)
    -> std::expected<IrqSet, WireError>;
// Rewritten DATA_EVENTFD for the storage VM: count u32 notify slots as the
// data, where kernel VFIO would put the s32 eventfds.
auto encode_irq_set_slots(const IrqSet& s, std::span<const std::uint32_t> slots)
    -> std::vector<std::byte>;
auto encode_irq_set(const IrqSet& s) -> std::vector<std::byte>;

// --- Region access ------------------------------------------------------------

inline constexpr std::size_t region_access_size = 16;
inline constexpr std::uint32_t max_region_index = 16;
inline constexpr std::uint32_t bar0_region = 0;
// virtio-pci's BAR4 (SPDK's virtio-blk endpoint): its notification area.
inline constexpr std::uint32_t bar4_region = 4;
inline constexpr std::uint32_t config_region = 7;

struct RegionAccess {
    std::uint64_t offset{};
    std::uint32_t region{};
    std::uint32_t count{};
    std::span<const std::byte> data{};  // writes and read replies
};

enum class AccessKind : std::uint8_t {
    read_request,   // header only
    write_request,  // header + count bytes
    read_reply,     // header + count bytes
    write_reply,    // header only
};
// count 1..max_data_size, region below max_region_index, offset + count
// not wrapping, and the body exactly as long as `kind` says.
[[nodiscard]] auto decode_region_access(std::span<const std::byte> body, AccessKind kind)
    -> std::expected<RegionAccess, WireError>;
auto encode_region_access(std::uint64_t offset, std::uint32_t region, std::uint32_t count,
                          std::span<const std::byte> data) -> std::vector<std::byte>;

// --- Region info --------------------------------------------------------------

inline constexpr std::size_t region_info_size = 32;
inline constexpr std::uint32_t region_flag_read = 1U << 0;
inline constexpr std::uint32_t region_flag_write = 1U << 1;
inline constexpr std::uint32_t region_flag_mmap = 1U << 2;
inline constexpr std::uint32_t region_flag_caps = 1U << 3;
inline constexpr std::uint16_t cap_sparse_mmap = 1;
inline constexpr std::uint32_t max_sparse_areas = 16;

struct SparseArea {
    std::uint64_t offset{};
    std::uint64_t size{};
    auto operator==(const SparseArea&) const -> bool = default;
};

struct RegionInfo {
    std::uint32_t argsz{};
    std::uint32_t flags{};
    std::uint32_t index{};
    std::uint32_t cap_offset{};
    std::uint64_t size{};
    std::uint64_t offset{};
    std::vector<SparseArea> sparse{};  // from the sparse-mmap capability, if any
    auto operator==(const RegionInfo&) const -> bool = default;
};

// The request: argsz (the client's buffer) at least region_info_size,
// index below max_region_index.
[[nodiscard]] auto decode_region_info_request(std::span<const std::byte> body)
    -> std::expected<RegionInfo, WireError>;
// The reply: the struct, then a capability chain if CAPS is set. Only a
// single sparse-mmap capability is accepted, inside the body, with at most
// max_sparse_areas areas each inside the region.
[[nodiscard]] auto decode_region_info_reply(std::span<const std::byte> body)
    -> std::expected<RegionInfo, WireError>;
// Re-encodes a reply; with sparse areas, one capability right after the
// struct. argsz is the encoded length.
auto encode_region_info_reply(const RegionInfo& info) -> std::vector<std::byte>;

}  // namespace ak::hull::storage_relay
