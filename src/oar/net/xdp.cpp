// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/xdp.hpp"

#include <algorithm>
#include <cstring>
#include <format>

#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>

#if AK_HAS_XDP
#include <atomic>
#include <cerrno>
#include <chrono>
#include <thread>
#include <map>

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <linux/if_xdp.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace ak::oar::net {

auto interface_addresses(const std::string& interface) -> XdpPassList {
    XdpPassList out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) {
        return out;
    }
    for (const ifaddrs* a = list; a != nullptr; a = a->ifa_next) {
        if (a->ifa_addr == nullptr || a->ifa_name == nullptr || interface != a->ifa_name) {
            continue;
        }
        if (a->ifa_addr->sa_family == AF_INET) {
            neighbor::Ipv4Address v{};
            const auto* sin = reinterpret_cast<const sockaddr_in*>(a->ifa_addr);
            std::memcpy(v.data(), &sin->sin_addr, v.size());
            out.ipv4.push_back(v);
        } else if (a->ifa_addr->sa_family == AF_INET6) {
            Ipv6Address v{};
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(a->ifa_addr);
            std::memcpy(v.data(), &sin6->sin6_addr, v.size());
            out.ipv6.push_back(v);
        }
    }
    ::freeifaddrs(list);
    return out;
}

#if !AK_HAS_XDP

struct XdpSocket::Ring {};

auto XdpSocket::create(const XdpSocketConfig& /*config*/)
    -> std::expected<std::unique_ptr<XdpSocket>, std::string> {
    return std::unexpected("built without AF_XDP (libbpf not found)");
}
XdpSocket::~XdpSocket() = default;
auto XdpSocket::send(std::span<const std::byte> /*frame*/) -> bool {
    return false;
}
auto XdpSocket::flush() -> void {}
auto XdpSocket::receive(std::size_t /*budget*/,
                        const std::function<void(std::span<std::byte>)>& /*handle*/)
    -> std::size_t {
    return 0;
}
auto XdpSocket::counters() -> const XdpCounters& {
    return _counters;
}
auto XdpSocket::reclaim() -> void {}

auto XdpProgram::attach_outside(int /*ifindex*/, const XdpPassList& /*pass*/)
    -> std::expected<std::unique_ptr<XdpProgram>, std::string> {
    return std::unexpected("built without AF_XDP (libbpf not found)");
}
auto XdpProgram::attach_underlay(int /*ifindex*/, const Ipv6Address& /*vtep*/,
                                 std::uint16_t /*port*/)
    -> std::expected<std::unique_ptr<XdpProgram>, std::string> {
    return std::unexpected("built without AF_XDP (libbpf not found)");
}
auto XdpProgram::load_and_attach(int /*ifindex*/, const char* /*name*/,
                                 std::span<const std::uint64_t> /*code*/)
    -> std::expected<void, std::string> {
    return std::unexpected("built without AF_XDP (libbpf not found)");
}
XdpProgram::~XdpProgram() = default;
auto XdpProgram::bind(const XdpSocket& /*socket*/) -> std::expected<void, std::string> {
    return std::unexpected("built without AF_XDP (libbpf not found)");
}

#else

namespace {

auto fail(std::string_view step) -> std::string {
    return std::format("{}: {}", step, std::strerror(errno));
}

auto load_acquire(const std::uint32_t* p) -> std::uint32_t {
    return std::atomic_ref<const std::uint32_t>{*p}.load(std::memory_order_acquire);
}

auto store_release(std::uint32_t* p, std::uint32_t v) -> void {
    std::atomic_ref<std::uint32_t>{*p}.store(v, std::memory_order_release);
}

}  // namespace

// One mapped ring. The kernel and this process share producer and
// consumer; each side keeps its own index locally and publishes it.
struct XdpSocket::Ring {
    void* map{nullptr};
    std::size_t map_size{0};
    std::uint32_t* producer{nullptr};
    std::uint32_t* consumer{nullptr};
    std::uint32_t* flags{nullptr};
    void* descs{nullptr};
    std::uint32_t size{0};
    std::uint32_t mask{0};
    std::uint32_t local{0};  // our producer (fill, TX) or consumer (RX, completion)

    Ring() = default;
    Ring(const Ring&) = delete;
    auto operator=(const Ring&) -> Ring& = delete;
    Ring(Ring&&) = delete;
    auto operator=(Ring&&) -> Ring& = delete;
    ~Ring() {
        if (map != nullptr) {
            ::munmap(map, map_size);
        }
    }

    [[nodiscard]] auto addrs() const -> std::uint64_t* {
        return static_cast<std::uint64_t*>(descs);
    }
    [[nodiscard]] auto xdp() const -> xdp_desc* { return static_cast<xdp_desc*>(descs); }
    [[nodiscard]] auto needs_wakeup() const -> bool {
        return (std::atomic_ref<const std::uint32_t>{*flags}.load(std::memory_order_relaxed) &
                XDP_RING_NEED_WAKEUP) != 0;
    }
};

namespace {

auto map_ring(int fd, const xdp_ring_offset& off, std::uint32_t size, std::size_t desc_size,
              off_t pgoff, XdpSocket::Ring& r) -> bool {
    r.map_size = off.desc + (std::size_t{size} * desc_size);
    void* m =
        ::mmap(nullptr, r.map_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, pgoff);
    if (m == MAP_FAILED) {
        return false;
    }
    auto* base = static_cast<std::byte*>(m);
    r.map = m;
    r.producer = reinterpret_cast<std::uint32_t*>(base + off.producer);
    r.consumer = reinterpret_cast<std::uint32_t*>(base + off.consumer);
    r.flags = reinterpret_cast<std::uint32_t*>(base + off.flags);
    r.descs = base + off.desc;
    r.size = size;
    r.mask = size - 1;
    return true;
}

auto power_of_two(std::uint32_t v) -> bool {
    return v != 0 && (v & (v - 1)) == 0;
}

constexpr int bind_busy_attempts = 100;
constexpr std::chrono::milliseconds bind_busy_wait{10};

}  // namespace

auto XdpSocket::create(const XdpSocketConfig& config)
    -> std::expected<std::unique_ptr<XdpSocket>, std::string> {
    if (config.interface.empty() || config.interface.size() >= IFNAMSIZ) {
        return std::unexpected("bad interface name");
    }
    if ((config.frame_size != 2048 && config.frame_size != 4096) || config.frames < 4 ||
        !power_of_two(config.frames)) {
        return std::unexpected("bad UMEM geometry");
    }
    std::unique_ptr<XdpSocket> s{new XdpSocket{}};
    s->_queue = config.queue;
    s->_frame_size = config.frame_size;
    s->_ifindex = static_cast<int>(::if_nametoindex(config.interface.c_str()));
    if (s->_ifindex == 0) {
        return std::unexpected(fail(std::format("interface {}", config.interface)));
    }
    s->_fd = ::socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (s->_fd < 0) {
        return std::unexpected(fail("socket(AF_XDP)"));
    }
    {
        ifreq ifr{};
        std::memcpy(ifr.ifr_name, config.interface.data(), config.interface.size());
        const int probe = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (probe < 0 || ::ioctl(probe, SIOCGIFHWADDR, &ifr) < 0) {
            const auto err = fail("SIOCGIFHWADDR");
            if (probe >= 0) {
                ::close(probe);
            }
            return std::unexpected(err);
        }
        ::close(probe);
        std::memcpy(s->_mac.data(), ifr.ifr_hwaddr.sa_data, s->_mac.size());
    }

    s->_umem_size = std::size_t{config.frames} * config.frame_size;
    void* umem = ::mmap(nullptr, s->_umem_size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (umem == MAP_FAILED) {
        s->_umem_size = 0;
        return std::unexpected(fail("mmap UMEM"));
    }
    s->_umem = static_cast<std::byte*>(umem);
    xdp_umem_reg reg{};
    reg.addr = reinterpret_cast<std::uint64_t>(umem);
    reg.len = s->_umem_size;
    reg.chunk_size = config.frame_size;
    reg.headroom = 0;
    if (::setsockopt(s->_fd, SOL_XDP, XDP_UMEM_REG, &reg, sizeof reg) < 0) {
        return std::unexpected(fail("XDP_UMEM_REG"));
    }
    const std::uint32_t half = config.frames / 2;
    for (const int opt : {XDP_UMEM_FILL_RING, XDP_UMEM_COMPLETION_RING, XDP_RX_RING, XDP_TX_RING}) {
        if (::setsockopt(s->_fd, SOL_XDP, opt, &half, sizeof half) < 0) {
            return std::unexpected(fail("XDP ring size"));
        }
    }
    xdp_mmap_offsets off{};
    socklen_t len = sizeof off;
    if (::getsockopt(s->_fd, SOL_XDP, XDP_MMAP_OFFSETS, &off, &len) < 0) {
        return std::unexpected(fail("XDP_MMAP_OFFSETS"));
    }
    s->_fill = std::make_unique<Ring>();
    s->_completion = std::make_unique<Ring>();
    s->_rx = std::make_unique<Ring>();
    s->_tx = std::make_unique<Ring>();
    if (!map_ring(s->_fd, off.fr, half, sizeof(std::uint64_t), XDP_UMEM_PGOFF_FILL_RING,
                  *s->_fill) ||
        !map_ring(s->_fd, off.cr, half, sizeof(std::uint64_t), XDP_UMEM_PGOFF_COMPLETION_RING,
                  *s->_completion) ||
        !map_ring(s->_fd, off.rx, half, sizeof(xdp_desc), XDP_PGOFF_RX_RING, *s->_rx) ||
        !map_ring(s->_fd, off.tx, half, sizeof(xdp_desc), XDP_PGOFF_TX_RING, *s->_tx)) {
        return std::unexpected(fail("mmap XDP rings"));
    }
    // Receive frames: the first half of the UMEM, all in the fill ring.
    for (std::uint32_t i = 0; i < half; ++i) {
        s->_fill->addrs()[i] = std::uint64_t{i} * config.frame_size;
    }
    s->_fill->local = half;
    store_release(s->_fill->producer, half);
    s->_free_tx.reserve(half);
    for (std::uint32_t i = half; i < config.frames; ++i) {
        s->_free_tx.push_back(std::uint64_t{i} * config.frame_size);
    }

    sockaddr_xdp addr{};
    addr.sxdp_family = AF_XDP;
    addr.sxdp_ifindex = static_cast<std::uint32_t>(s->_ifindex);
    addr.sxdp_queue_id = config.queue;
    // A socket closed on this queue a moment ago releases it from a
    // kernel work item: EBUSY for a little while after, so wait it out.
    const auto try_bind = [&](std::uint16_t flags) {
        addr.sxdp_flags = static_cast<std::uint16_t>(flags | XDP_USE_NEED_WAKEUP);
        for (int attempt = 0;; ++attempt) {
            if (::bind(s->_fd, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) == 0) {
                return true;
            }
            if (errno != EBUSY || attempt == bind_busy_attempts) {
                return false;
            }
            std::this_thread::sleep_for(bind_busy_wait);
        }
    };
    switch (config.mode) {
        case XdpMode::zero_copy:
            if (!try_bind(XDP_ZEROCOPY)) {
                return std::unexpected(fail("bind AF_XDP (zero-copy)"));
            }
            s->_zero_copy = true;
            break;
        case XdpMode::copy:
            if (!try_bind(XDP_COPY)) {
                return std::unexpected(fail("bind AF_XDP (copy)"));
            }
            break;
        case XdpMode::automatic:
            if (try_bind(XDP_ZEROCOPY)) {
                s->_zero_copy = true;
            } else if (!try_bind(XDP_COPY)) {
                return std::unexpected(fail("bind AF_XDP"));
            }
            break;
    }
    return s;
}

XdpSocket::~XdpSocket() {
    // The rings unmap themselves; the socket goes before the UMEM.
    _fill.reset();
    _completion.reset();
    _rx.reset();
    _tx.reset();
    if (_fd >= 0) {
        ::close(_fd);
    }
    if (_umem != nullptr) {
        ::munmap(_umem, _umem_size);
    }
}

auto XdpSocket::reclaim() -> void {
    auto& c = *_completion;
    const std::uint32_t produced = load_acquire(c.producer);
    while (c.local != produced) {
        _free_tx.push_back(c.addrs()[c.local & c.mask]);
        ++c.local;
    }
    store_release(c.consumer, c.local);
}

auto XdpSocket::send(std::span<const std::byte> frame) -> bool {
    if (frame.size() > _frame_size) {
        ++_counters.tx_too_big;
        return false;
    }
    if (_free_tx.empty()) {
        reclaim();
        if (_free_tx.empty()) {
            // Everything is in flight: push what is queued and look again.
            flush();
            reclaim();
            if (_free_tx.empty()) {
                ++_counters.tx_ring_full;
                return false;
            }
        }
    }
    const std::uint64_t at = _free_tx.back();
    _free_tx.pop_back();
    std::memcpy(_umem + at, frame.data(), frame.size());
    auto& t = *_tx;
    auto& d = t.xdp()[t.local & t.mask];
    d.addr = at;
    d.len = static_cast<std::uint32_t>(frame.size());
    d.options = 0;
    ++t.local;
    ++_tx_queued;
    ++_counters.tx_frames;
    _counters.tx_bytes += frame.size();
    return true;
}

auto XdpSocket::flush() -> void {
    if (_tx_queued == 0) {
        return;
    }
    _tx_queued = 0;
    store_release(_tx->producer, _tx->local);
    // Copy mode sends inside this call; zero-copy only when the driver
    // asks to be woken.
    if (!_zero_copy || _tx->needs_wakeup()) {
        if (::sendto(_fd, nullptr, 0, MSG_DONTWAIT, nullptr, 0) < 0 && errno != EAGAIN &&
            errno != EBUSY && errno != ENOBUFS && errno != ENETDOWN) {
            ++_counters.tx_kick_failed;
        }
    }
}

auto XdpSocket::receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
    -> std::size_t {
    auto& r = *_rx;
    auto& f = *_fill;
    const std::uint32_t produced = load_acquire(r.producer);
    const auto n = static_cast<std::uint32_t>(
        std::min<std::size_t>(budget, static_cast<std::uint32_t>(produced - r.local)));
    for (std::uint32_t i = 0; i < n; ++i) {
        const auto& d = r.xdp()[r.local & r.mask];
        ++r.local;
        handle(std::span{_umem + d.addr, d.len});
        ++_counters.rx_frames;
        _counters.rx_bytes += d.len;
        // Back to the fill ring: the frame's base (aligned mode).
        f.addrs()[f.local & f.mask] = d.addr - (d.addr % _frame_size);
        ++f.local;
    }
    if (n != 0) {
        store_release(r.consumer, r.local);
        store_release(f.producer, f.local);
    }
    if (f.needs_wakeup()) {
        static_cast<void>(::recvfrom(_fd, nullptr, 0, MSG_DONTWAIT, nullptr, nullptr));
    }
    return n;
}

auto XdpSocket::counters() -> const XdpCounters& {
    xdp_statistics st{};
    socklen_t len = sizeof st;
    if (::getsockopt(_fd, SOL_XDP, XDP_STATISTICS, &st, &len) == 0) {
        _counters.rx_dropped = st.rx_dropped + st.rx_ring_full + st.rx_fill_ring_empty_descs;
    }
    return _counters;
}

// ---- The program -------------------------------------------------------------

namespace {

// A tiny BPF assembler: instructions with symbolic jump targets.
class Assembler {
public:
    using Label = std::size_t;

    auto label() -> Label {
        _labels.push_back(-1);
        return _labels.size() - 1;
    }
    auto bind(Label l) -> void { _labels.at(l) = static_cast<std::ptrdiff_t>(_code.size()); }

    auto mov_reg(std::uint8_t dst, std::uint8_t src) -> void {
        emit(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0);
    }
    auto mov_imm(std::uint8_t dst, std::int32_t imm) -> void {
        emit(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm);
    }
    auto add_imm(std::uint8_t dst, std::int32_t imm) -> void {
        emit(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm);
    }
    auto load(std::uint8_t size, std::uint8_t dst, std::uint8_t src, std::int16_t off) -> void {
        emit(BPF_LDX | size | BPF_MEM, dst, src, off, 0);
    }
    auto store(std::uint8_t size, std::uint8_t dst, std::uint8_t src, std::int16_t off) -> void {
        emit(BPF_STX | size | BPF_MEM, dst, src, off, 0);
    }
    auto load_imm64(std::uint8_t dst, std::uint64_t value) -> void {
        emit(BPF_LD | BPF_DW | BPF_IMM, dst, 0, 0, static_cast<std::int32_t>(value & 0xFFFFFFFFU));
        emit(0, 0, 0, 0, static_cast<std::int32_t>(value >> 32U));
    }
    auto map_fd(std::uint8_t dst, int fd) -> void {
        emit(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, fd);
        emit(0, 0, 0, 0, 0);
    }
    auto jump_reg(std::uint8_t op, std::uint8_t dst, std::uint8_t src, Label to) -> void {
        _fixups.emplace(_code.size(), to);
        emit(BPF_JMP | op | BPF_X, dst, src, 0, 0);
    }
    auto jump_imm(std::uint8_t op, std::uint8_t dst, std::int32_t imm, Label to) -> void {
        _fixups.emplace(_code.size(), to);
        emit(BPF_JMP | op | BPF_K, dst, 0, 0, imm);
    }
    auto jump(Label to) -> void {
        _fixups.emplace(_code.size(), to);
        emit(BPF_JMP | BPF_JA, 0, 0, 0, 0);
    }
    auto call(std::int32_t helper) -> void { emit(BPF_JMP | BPF_CALL, 0, 0, 0, helper); }
    auto exit() -> void { emit(BPF_JMP | BPF_EXIT, 0, 0, 0, 0); }

    auto finish() -> std::vector<bpf_insn> {
        for (const auto& [at, l] : _fixups) {
            _code.at(at).off =
                static_cast<std::int16_t>(_labels.at(l) - static_cast<std::ptrdiff_t>(at) - 1);
        }
        return std::move(_code);
    }

private:
    auto emit(std::uint8_t code, std::uint8_t dst, std::uint8_t src, std::int16_t off,
              std::int32_t imm) -> void {
        bpf_insn i{};
        i.code = code;
        i.dst_reg = dst & 0x0FU;
        i.src_reg = src & 0x0FU;
        i.off = off;
        i.imm = imm;
        _code.push_back(i);
    }

    std::vector<bpf_insn> _code;
    std::vector<std::ptrdiff_t> _labels;
    std::map<std::size_t, Label> _fixups;
};

// Register names.
constexpr std::uint8_t r0 = 0;
constexpr std::uint8_t r1 = 1;
constexpr std::uint8_t r2 = 2;
constexpr std::uint8_t r3 = 3;
constexpr std::uint8_t r4 = 4;
constexpr std::uint8_t r5 = 5;
constexpr std::uint8_t r6 = 6;
constexpr std::uint8_t r7 = 7;
constexpr std::uint8_t r8 = 8;
constexpr std::uint8_t fp = 10;

// Frame offsets.
constexpr std::int16_t eth_type = 12;
constexpr std::int32_t eth_size = 14;
constexpr std::int16_t ipv4_dst = eth_size + 16;
constexpr std::int16_t arp_target = eth_size + 24;
constexpr std::int16_t ipv6_next = eth_size + 6;
constexpr std::int16_t ipv6_dst = eth_size + 24;
constexpr std::int16_t icmp6_type = eth_size + 40;
constexpr std::int16_t ns_target = eth_size + 40 + 8;
constexpr std::uint8_t ipproto_icmpv6 = 58;
constexpr std::uint8_t nd_solicit = 135;

// An ethertype as a native 16-bit load of its network-order bytes reads it.
auto wire16(std::uint16_t v) -> std::int32_t {
    return htons(v);
}

// Outside mode (see the header):
//   r6 ctx, r7 data, r8 data_end
//   IPv4: pass if the destination is in pass4, else redirect
//   ARP: pass if the target address is in pass4, else redirect
//   IPv6: pass if the destination, or a neighbor solicitation's target,
//         is in pass6, else redirect
//   802.1Q-tagged, when take_tagged: redirect
//   anything else, or too short: pass
auto outside_program(int xsks, int pass4, int pass6, bool take_tagged) -> std::vector<bpf_insn> {
    Assembler a;
    const auto pass = a.label();
    const auto redirect = a.label();
    const auto ipv4 = a.label();
    const auto arp = a.label();
    const auto ipv6 = a.label();
    const auto lookup4 = a.label();
    const auto v6_dst = a.label();
    const auto lookup6 = a.label();

    a.mov_reg(r6, r1);
    a.load(BPF_W, r7, r6, static_cast<std::int16_t>(offsetof(xdp_md, data)));
    a.load(BPF_W, r8, r6, static_cast<std::int16_t>(offsetof(xdp_md, data_end)));
    a.mov_reg(r4, r7);
    a.add_imm(r4, eth_size);
    a.jump_reg(BPF_JGT, r4, r8, pass);
    a.load(BPF_H, r5, r7, eth_type);
    a.jump_imm(BPF_JEQ, r5, wire16(0x0800), ipv4);
    a.jump_imm(BPF_JEQ, r5, wire16(0x0806), arp);
    a.jump_imm(BPF_JEQ, r5, wire16(0x86DD), ipv6);
    if (take_tagged) {
        a.jump_imm(BPF_JEQ, r5, wire16(0x8100), redirect);
    }
    a.jump(pass);

    a.bind(ipv4);
    a.mov_reg(r4, r7);
    a.add_imm(r4, ipv4_dst + 4);
    a.jump_reg(BPF_JGT, r4, r8, pass);
    a.load(BPF_W, r5, r7, ipv4_dst);
    a.jump(lookup4);

    a.bind(arp);
    a.mov_reg(r4, r7);
    a.add_imm(r4, arp_target + 4);
    a.jump_reg(BPF_JGT, r4, r8, pass);
    a.load(BPF_W, r5, r7, arp_target);

    a.bind(lookup4);
    a.store(BPF_W, fp, r5, -4);
    a.map_fd(r1, pass4);
    a.mov_reg(r2, fp);
    a.add_imm(r2, -4);
    a.call(BPF_FUNC_map_lookup_elem);
    a.jump_imm(BPF_JNE, r0, 0, pass);
    a.jump(redirect);

    a.bind(ipv6);
    a.mov_reg(r4, r7);
    a.add_imm(r4, ipv6_dst + 16);
    a.jump_reg(BPF_JGT, r4, r8, pass);
    a.load(BPF_B, r5, r7, ipv6_next);
    a.jump_imm(BPF_JNE, r5, ipproto_icmpv6, v6_dst);
    a.mov_reg(r4, r7);
    a.add_imm(r4, ns_target + 16);
    a.jump_reg(BPF_JGT, r4, r8, v6_dst);
    a.load(BPF_B, r5, r7, icmp6_type);
    a.jump_imm(BPF_JNE, r5, nd_solicit, v6_dst);
    a.load(BPF_DW, r5, r7, ns_target);
    a.store(BPF_DW, fp, r5, -16);
    a.load(BPF_DW, r5, r7, ns_target + 8);
    a.store(BPF_DW, fp, r5, -8);
    a.jump(lookup6);

    a.bind(v6_dst);
    a.load(BPF_DW, r5, r7, ipv6_dst);
    a.store(BPF_DW, fp, r5, -16);
    a.load(BPF_DW, r5, r7, ipv6_dst + 8);
    a.store(BPF_DW, fp, r5, -8);

    a.bind(lookup6);
    a.map_fd(r1, pass6);
    a.mov_reg(r2, fp);
    a.add_imm(r2, -16);
    a.call(BPF_FUNC_map_lookup_elem);
    a.jump_imm(BPF_JNE, r0, 0, pass);

    a.bind(redirect);
    a.map_fd(r1, xsks);
    a.load(BPF_W, r2, r6, static_cast<std::int16_t>(offsetof(xdp_md, rx_queue_index)));
    a.mov_imm(r3, XDP_PASS);  // no socket on the queue: the kernel keeps it
    a.call(BPF_FUNC_redirect_map);
    a.exit();

    a.bind(pass);
    a.mov_imm(r0, XDP_PASS);
    a.exit();
    return a.finish();
}

constexpr std::int32_t udp_end = eth_size + 40 + 8;
constexpr std::int16_t udp_dport = eth_size + 40 + 2;
constexpr std::uint8_t ipproto_udp = 17;

// Underlay mode (see the header): IPv6, next header UDP, the VTEP's
// address and port; anything else passes. The address is compared as two
// native 64-bit loads against the same loads of the configured bytes.
auto underlay_program(int xsks, const Ipv6Address& vtep, std::uint16_t port)
    -> std::vector<bpf_insn> {
    std::uint64_t hi = 0;
    std::uint64_t lo = 0;
    std::memcpy(&hi, vtep.data(), sizeof hi);
    std::memcpy(&lo, vtep.data() + sizeof hi, sizeof lo);
    Assembler a;
    const auto pass = a.label();
    a.mov_reg(r6, r1);
    a.load(BPF_W, r7, r6, static_cast<std::int16_t>(offsetof(xdp_md, data)));
    a.load(BPF_W, r8, r6, static_cast<std::int16_t>(offsetof(xdp_md, data_end)));
    a.mov_reg(r4, r7);
    a.add_imm(r4, udp_end);
    a.jump_reg(BPF_JGT, r4, r8, pass);
    a.load(BPF_H, r5, r7, eth_type);
    a.jump_imm(BPF_JNE, r5, wire16(0x86DD), pass);
    a.load(BPF_B, r5, r7, ipv6_next);
    a.jump_imm(BPF_JNE, r5, ipproto_udp, pass);
    a.load(BPF_DW, r5, r7, ipv6_dst);
    a.load_imm64(r4, hi);
    a.jump_reg(BPF_JNE, r5, r4, pass);
    a.load(BPF_DW, r5, r7, ipv6_dst + 8);
    a.load_imm64(r4, lo);
    a.jump_reg(BPF_JNE, r5, r4, pass);
    a.load(BPF_H, r5, r7, udp_dport);
    a.jump_imm(BPF_JNE, r5, wire16(port), pass);
    a.map_fd(r1, xsks);
    a.load(BPF_W, r2, r6, static_cast<std::int16_t>(offsetof(xdp_md, rx_queue_index)));
    a.mov_imm(r3, XDP_PASS);
    a.call(BPF_FUNC_redirect_map);
    a.exit();
    a.bind(pass);
    a.mov_imm(r0, XDP_PASS);
    a.exit();
    return a.finish();
}

auto as_words(const std::vector<bpf_insn>& code) -> std::vector<std::uint64_t> {
    static_assert(sizeof(bpf_insn) == sizeof(std::uint64_t));
    std::vector<std::uint64_t> out(code.size());
    std::memcpy(out.data(), code.data(), code.size() * sizeof(bpf_insn));
    return out;
}

// The program attached to `ifindex` in `mode`, as a new fd, if it is one
// of ours (its name starts "ak_"); -1 otherwise.
auto stale_program(int ifindex, std::uint32_t mode) -> int {
    std::uint32_t id = 0;
    if (bpf_xdp_query_id(ifindex, static_cast<int>(mode), &id) != 0 || id == 0) {
        return -1;
    }
    const int fd = bpf_prog_get_fd_by_id(id);
    if (fd < 0) {
        return -1;
    }
    bpf_prog_info info{};
    std::uint32_t len = sizeof info;
    if (bpf_prog_get_info_by_fd(fd, &info, &len) != 0 ||
        !std::string_view{info.name}.starts_with("ak_")) {
        ::close(fd);
        return -1;
    }
    return fd;
}

auto close_fd(int& fd) -> void {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

}  // namespace

auto XdpProgram::attach_outside(int ifindex, const XdpPassList& pass)
    -> std::expected<std::unique_ptr<XdpProgram>, std::string> {
    if (pass.ipv4.size() > max_pass || pass.ipv6.size() > max_pass) {
        return std::unexpected("too many pass-list addresses");
    }
    std::unique_ptr<XdpProgram> p{new XdpProgram{}};
    p->_ifindex = ifindex;
    p->_xsks = bpf_map_create(BPF_MAP_TYPE_XSKMAP, "ak_xsks", sizeof(std::uint32_t),
                              sizeof(std::uint32_t), max_queues, nullptr);
    p->_pass4 = bpf_map_create(BPF_MAP_TYPE_HASH, "ak_pass4", 4, 1, max_pass, nullptr);
    p->_pass6 = bpf_map_create(BPF_MAP_TYPE_HASH, "ak_pass6", 16, 1, max_pass, nullptr);
    if (p->_xsks < 0 || p->_pass4 < 0 || p->_pass6 < 0) {
        errno = -std::min({p->_xsks, p->_pass4, p->_pass6});
        return std::unexpected(fail("bpf_map_create"));
    }
    const std::uint8_t one = 1;
    for (const auto& a : pass.ipv4) {
        if (bpf_map_update_elem(p->_pass4, a.data(), &one, BPF_ANY) != 0) {
            return std::unexpected(fail("pass4 map"));
        }
    }
    for (const auto& a : pass.ipv6) {
        if (bpf_map_update_elem(p->_pass6, a.data(), &one, BPF_ANY) != 0) {
            return std::unexpected(fail("pass6 map"));
        }
    }
    if (auto loaded = p->load_and_attach(
            ifindex, "ak_outside",
            as_words(outside_program(p->_xsks, p->_pass4, p->_pass6, pass.take_tagged)));
        !loaded) {
        return std::unexpected(loaded.error());
    }
    return p;
}

auto XdpProgram::attach_underlay(int ifindex, const Ipv6Address& vtep, std::uint16_t port)
    -> std::expected<std::unique_ptr<XdpProgram>, std::string> {
    std::unique_ptr<XdpProgram> p{new XdpProgram{}};
    p->_ifindex = ifindex;
    p->_xsks = bpf_map_create(BPF_MAP_TYPE_XSKMAP, "ak_xsks", sizeof(std::uint32_t),
                              sizeof(std::uint32_t), max_queues, nullptr);
    if (p->_xsks < 0) {
        errno = -p->_xsks;
        return std::unexpected(fail("bpf_map_create"));
    }
    if (auto loaded = p->load_and_attach(ifindex, "ak_underlay",
                                         as_words(underlay_program(p->_xsks, vtep, port)));
        !loaded) {
        return std::unexpected(loaded.error());
    }
    return p;
}

auto XdpProgram::load_and_attach(int ifindex, const char* name, std::span<const std::uint64_t> code)
    -> std::expected<void, std::string> {
    // Errors come back in our own messages, with the verifier's log.
    static_cast<void>(libbpf_set_print(nullptr));
    std::vector<bpf_insn> insns(code.size());
    std::memcpy(insns.data(), code.data(), code.size_bytes());
    std::vector<char> log(1U << 16U);
    bpf_prog_load_opts opts{};
    opts.sz = sizeof opts;
    opts.log_level = 1;
    opts.log_size = static_cast<std::uint32_t>(log.size());
    opts.log_buf = log.data();
    _prog =
        bpf_prog_load(BPF_PROG_TYPE_XDP, name, "Dual BSD/GPL", insns.data(), insns.size(), &opts);
    if (_prog < 0) {
        const int err = -_prog;
        return std::unexpected(std::format("load XDP program: {}: {}", std::strerror(err),
                                           std::string_view{log.data()}));
    }
    // Driver mode where the netdev has it, generic otherwise; never replace
    // a program someone else attached. One of ours left by a role that
    // crashed (no detach) is replaced: the caller's socket already holds
    // the queue, so no live role is using that program on it.
    if (bpf_xdp_attach(ifindex, _prog, XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_DRV_MODE, nullptr) ==
        0) {
        _driver_mode = true;
    } else if (const int err = bpf_xdp_attach(
                   ifindex, _prog, XDP_FLAGS_UPDATE_IF_NOEXIST | XDP_FLAGS_SKB_MODE, nullptr);
               err != 0) {
        bool replaced = false;
        for (const std::uint32_t mode :
             {std::uint32_t{XDP_FLAGS_DRV_MODE}, std::uint32_t{XDP_FLAGS_SKB_MODE}}) {
            const int old = stale_program(ifindex, mode);
            if (old < 0) {
                continue;
            }
            bpf_xdp_attach_opts replace{};
            replace.sz = sizeof replace;
            replace.old_prog_fd = old;
            replaced = bpf_xdp_attach(ifindex, _prog, mode | XDP_FLAGS_REPLACE, &replace) == 0;
            ::close(old);
            if (replaced) {
                _driver_mode = mode == XDP_FLAGS_DRV_MODE;
                break;
            }
        }
        if (!replaced) {
            errno = -err;
            return std::unexpected(fail("attach XDP program"));
        }
    }
    _attached = true;
    return {};
}

XdpProgram::~XdpProgram() {
    if (_attached) {
        const std::uint32_t mode = _driver_mode ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
        bpf_xdp_attach_opts opts{};
        opts.sz = sizeof opts;
        opts.old_prog_fd = _prog;
        static_cast<void>(bpf_xdp_detach(_ifindex, mode | XDP_FLAGS_REPLACE, &opts));
    }
    close_fd(_prog);
    close_fd(_xsks);
    close_fd(_pass4);
    close_fd(_pass6);
}

auto XdpProgram::bind(const XdpSocket& socket) -> std::expected<void, std::string> {
    if (socket.ifindex() != _ifindex || socket.queue() >= max_queues) {
        return std::unexpected("socket is on another netdev or queue");
    }
    const std::uint32_t key = socket.queue();
    const int fd = socket.fd();
    if (bpf_map_update_elem(_xsks, &key, &fd, BPF_ANY) != 0) {
        return std::unexpected(fail("xsks map"));
    }
    return {};
}

#endif  // AK_HAS_XDP

}  // namespace ak::oar::net
