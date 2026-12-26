// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 3: the two libvfio-user patches the
// storage VM needs (vcpkg-overlays/libvfio-user/0003 and 0004), driven by
// a hand-written vfio-user client on a loopback pair:
//
// - memory windows: a context in window mode accepts only DMA maps that
//   name one of its windows, lie inside it and carry no fd; the region
//   points into the window's own mapping (Requirement 4.3);
// - the vsock transport: the same protocol on an AF_VSOCK port, replies
//   without file descriptors. Needs vsock loopback (vsock_loopback); the
//   cases skip without it unless AK_REQUIRE_VSOCK_LOOPBACK is set, as CI
//   sets it.
//
// The server runs non-blocking in the test's own thread: the client
// sends, the test runs vfu_run_ctx() once, the client reads the reply.

#define BOOST_TEST_MODULE vfu_storage_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "oar/vfu/libvfio_user.hpp"

#ifdef AK_HAS_VFU_NOTIFY
#include <sys/eventfd.h>

#include "hull/storage_relay/notify.hpp"
#include "hull/storage_relay/relay_session.hpp"
#include "hull/storage_relay/vfio_user_wire.hpp"
#include "hull/storage_relay/window_table.hpp"
#endif

namespace {

// One vfio-user reply: the header's error (0 on success), the body and
// how many fds came with it.
struct Reply {
    std::uint32_t error{0};
    bool is_error{false};
    std::vector<std::byte> body;
    std::size_t fds{0};
};

class Client {
public:
    explicit Client(int fd) : fd_(fd) {
        timeval tv{.tv_sec = 5, .tv_usec = 0};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    Client(const Client&) = delete;
    auto operator=(const Client&) -> Client& = delete;
    Client(Client&&) = delete;
    auto operator=(Client&&) -> Client& = delete;
    ~Client() { ::close(fd_); }

    static auto unix(const std::string& path) -> std::unique_ptr<Client> {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            throw std::runtime_error("socket(AF_UNIX) failed");
        }
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
        BOOST_REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        return std::make_unique<Client>(fd);
    }

    static auto vsock(std::uint32_t port) -> std::unique_ptr<Client> {
        const int fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return nullptr;
        }
        sockaddr_vm addr{};
        addr.svm_family = AF_VSOCK;
        addr.svm_cid = VMADDR_CID_LOCAL;
        addr.svm_port = port;
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            return nullptr;
        }
        return std::make_unique<Client>(fd);
    }

    // Sends one command, with fds as SCM_RIGHTS when given.
    auto send(std::uint16_t cmd, std::span<const std::byte> body, std::span<const int> fds = {})
        -> void {
        vfio_user_header hdr{};
        hdr.msg_id = ++msg_id_;
        hdr.cmd = cmd;
        hdr.msg_size = static_cast<std::uint32_t>(sizeof(hdr) + body.size());
        hdr.flags = VFIO_USER_F_TYPE_COMMAND;
        std::array<iovec, 2> iov{iovec{&hdr, sizeof(hdr)},
                                 iovec{const_cast<std::byte*>(body.data()), body.size()}};
        msghdr msg{};
        msg.msg_iov = iov.data();
        msg.msg_iovlen = body.empty() ? 1 : 2;
        std::vector<std::byte> control;
        if (!fds.empty()) {
            control.resize(CMSG_SPACE(fds.size_bytes()));
            msg.msg_control = control.data();
            msg.msg_controllen = control.size();
            cmsghdr* c = CMSG_FIRSTHDR(&msg);
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type = SCM_RIGHTS;
            c->cmsg_len = CMSG_LEN(fds.size_bytes());
            std::memcpy(CMSG_DATA(c), fds.data(), fds.size_bytes());
        }
        BOOST_REQUIRE(::sendmsg(fd_, &msg, MSG_NOSIGNAL) == static_cast<ssize_t>(hdr.msg_size));
    }

    // Reads one reply; fds that came with it are counted and closed.
    auto recv() -> Reply {
        vfio_user_header hdr{};
        std::array<std::byte, CMSG_SPACE(sizeof(int) * 8)> control{};
        iovec iov{&hdr, sizeof(hdr)};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.data();
        msg.msg_controllen = control.size();
        BOOST_REQUIRE(::recvmsg(fd_, &msg, MSG_WAITALL) == static_cast<ssize_t>(sizeof(hdr)));
        Reply r;
        for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                const auto n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                for (std::size_t i = 0; i < n; ++i) {
                    int fd = -1;
                    std::memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof(int));
                    ::close(fd);
                }
                r.fds += n;
            }
        }
        BOOST_REQUIRE(hdr.msg_size >= sizeof(hdr));
        BOOST_REQUIRE(hdr.msg_id == msg_id_);
        r.body.resize(hdr.msg_size - sizeof(hdr));
        if (!r.body.empty()) {
            BOOST_REQUIRE(::recv(fd_, r.body.data(), r.body.size(), MSG_WAITALL) ==
                          static_cast<ssize_t>(r.body.size()));
        }
        r.is_error = (hdr.flags & VFIO_USER_F_ERROR) != 0;
        r.error = hdr.error_no;
        return r;
    }

    auto send_version() -> void {
        vfio_user_version v{};
        v.major = LIB_VFIO_USER_MAJOR;
        v.minor = LIB_VFIO_USER_MINOR;
        send(VFIO_USER_VERSION, std::as_bytes(std::span{&v, 1}));
    }

private:
    int fd_;
    std::uint16_t msg_id_{0};
};

// A DMA map message: the protocol's struct, then the window part when
// `window` is set.
struct MapArgs {
    std::uint64_t addr{0x100000};
    std::uint64_t size{0x2000};
    std::uint64_t offset{0x1000};
    std::uint32_t flags{VFIO_USER_F_DMA_REGION_READ | VFIO_USER_F_DMA_REGION_WRITE |
                        VFIO_USER_F_DMA_REGION_WINDOW};
    std::optional<std::uint32_t> window{7};
    std::uint32_t reserved{0};
    std::optional<std::uint32_t> argsz{};
};

auto dma_map_body(const MapArgs& a) -> std::vector<std::byte> {
    vfio_user_dma_map m{};
    m.flags = a.flags;
    m.offset = a.offset;
    m.addr = a.addr;
    m.size = a.size;
    std::vector<std::byte> out(sizeof(m));
    if (a.window) {
        vfio_user_dma_map_window w{};
        w.window = *a.window;
        w.reserved = a.reserved;
        out.resize(sizeof(m) + sizeof(w));
        std::memcpy(out.data() + sizeof(m), &w, sizeof(w));
    }
    m.argsz = a.argsz.value_or(static_cast<std::uint32_t>(out.size()));
    std::memcpy(out.data(), &m, sizeof(m));
    return out;
}

// struct vfio_user_dma_unmap without its (here unused) bitmap: argsz,
// flags, addr, size.
auto dma_unmap_body(std::uint64_t addr, std::uint64_t size) -> std::vector<std::byte> {
    constexpr std::uint32_t argsz = 24;
    constexpr std::uint32_t flags = 0;
    std::vector<std::byte> out(argsz);
    std::memcpy(out.data(), &argsz, 4);
    std::memcpy(out.data() + 4, &flags, 4);
    std::memcpy(out.data() + 8, &addr, 8);
    std::memcpy(out.data() + 16, &size, 8);
    return out;
}

// What the DMA callbacks saw. The register callback also reads and writes
// the new region through vfu_addr_to_sgl()/vfu_sgl_get(), as SPDK does.
struct Seen {
    int registered{0};
    int unregistered{0};
    void* vaddr{nullptr};
    std::uint64_t iova{0};
    std::size_t len{0};
    int sgl_get{-1};
    std::uint8_t first{0};
};

Seen* g_seen = nullptr;

void on_register(vfu_ctx_t* ctx, vfu_dma_info_t* info) {
    Seen& s = *g_seen;
    ++s.registered;
    s.vaddr = info->vaddr;
    s.iova = reinterpret_cast<std::uintptr_t>(info->iova.iov_base);
    s.len = info->iova.iov_len;
    std::vector<std::byte> sg(dma_sg_size());
    auto* sgp = reinterpret_cast<dma_sg_t*>(sg.data());
    if (vfu_addr_to_sgl(ctx, info->iova.iov_base, 16, sgp, 1, PROT_READ | PROT_WRITE) != 1) {
        return;
    }
    iovec iov{};
    s.sgl_get = vfu_sgl_get(ctx, sgp, &iov, 1, 0);
    if (s.sgl_get == 0) {
        s.first = *static_cast<std::uint8_t*>(iov.iov_base);
        *static_cast<std::uint8_t*>(iov.iov_base) = 0xEE;
        vfu_sgl_put(ctx, sgp, &iov, 1);
    }
}

void on_unregister(vfu_ctx_t* /*ctx*/, vfu_dma_info_t* /*info*/) {
    ++g_seen->unregistered;
}

auto unique_path() -> std::string {
    std::random_device rd;
    return (std::filesystem::temp_directory_path() /
            ("ak-vfu-storage-" + std::to_string(::getpid()) + "-" + std::to_string(rd())))
        .string();
}

// A realized non-blocking server context with BAR0 backed by a memfd (so
// region info replies carry an fd), DMA callbacks, and window mode on.
struct Server {
    vfu_ctx_t* ctx{nullptr};
    std::string path;
    int bar_fd{-1};
    Seen seen;

    // msix: MSI-X vectors to set up before realize (0 for none).
    Server(vfu_trans_t trans, std::string where, std::uint32_t msix = 0) : path(std::move(where)) {
        g_seen = &seen;
        ctx = vfu_create_ctx(trans, path.c_str(), LIBVFIO_USER_FLAG_ATTACH_NB, nullptr,
                             VFU_DEV_TYPE_PCI);
        BOOST_REQUIRE_MESSAGE(ctx != nullptr, "vfu_create_ctx: " << std::strerror(errno));
        BOOST_REQUIRE(vfu_pci_init(ctx, VFU_PCI_TYPE_CONVENTIONAL, PCI_HEADER_TYPE_NORMAL, 0) == 0);
        bar_fd = ::memfd_create("ak-vfu-bar0", MFD_CLOEXEC);
        BOOST_REQUIRE(bar_fd >= 0);
        BOOST_REQUIRE(::ftruncate(bar_fd, 4096) == 0);
        std::array<iovec, 1> areas{iovec{nullptr, 4096}};
        BOOST_REQUIRE(vfu_setup_region(ctx, VFU_PCI_DEV_BAR0_REGION_IDX, 4096, nullptr,
                                       VFU_REGION_FLAG_RW | VFU_REGION_FLAG_MEM, areas.data(),
                                       areas.size(), bar_fd, 0) == 0);
        BOOST_REQUIRE(vfu_setup_device_dma(ctx, 64, on_register, on_unregister) == 0);
        BOOST_REQUIRE(vfu_setup_dma_windows(ctx) == 0);
        if (msix != 0) {
            BOOST_REQUIRE(vfu_setup_device_nr_irqs(ctx, VFU_DEV_MSIX_IRQ, msix) == 0);
        }
        BOOST_REQUIRE(vfu_realize_ctx(ctx) == 0);
    }
    Server(const Server&) = delete;
    auto operator=(const Server&) -> Server& = delete;
    Server(Server&&) = delete;
    auto operator=(Server&&) -> Server& = delete;
    ~Server() {
        vfu_destroy_ctx(ctx);
        ::close(bar_fd);
        g_seen = nullptr;
    }

    // Accepts the client and answers its VERSION.
    auto attach(Client& c) -> void {
        c.send_version();
        int rc = -1;
        for (int i = 0; i < 500; ++i) {
            rc = vfu_attach_ctx(ctx);
            if (rc == 0 || errno != EAGAIN) {
                break;
            }
            ::usleep(10000);
        }
        BOOST_REQUIRE_MESSAGE(rc == 0, "vfu_attach_ctx: " << std::strerror(errno));
        BOOST_REQUIRE(!c.recv().is_error);
    }

    // One request and its reply.
    auto request(Client& c, std::uint16_t cmd, std::span<const std::byte> body,
                 std::span<const int> fds = {}) -> Reply {
        c.send(cmd, body, fds);
        int rc = -1;
        for (int i = 0; i < 500; ++i) {
            rc = vfu_run_ctx(ctx);
            if (rc > 0 || (rc < 0 && errno != EAGAIN)) {
                break;
            }
            ::usleep(10000);
        }
        BOOST_REQUIRE_MESSAGE(rc > 0, "vfu_run_ctx: " << std::strerror(errno));
        return c.recv();
    }
};

// 64 KiB of page-aligned memory standing in for a window BAR.
struct Window {
    void* base{nullptr};
    std::size_t len{0x10000};
    Window() {
        base = ::mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        BOOST_REQUIRE(base != MAP_FAILED);
        auto* b = static_cast<std::uint8_t*>(base);
        for (std::size_t i = 0; i < len; ++i) {
            b[i] = static_cast<std::uint8_t>(i / 0x1000 + 0x40);
        }
    }
    Window(const Window&) = delete;
    auto operator=(const Window&) -> Window& = delete;
    Window(Window&&) = delete;
    auto operator=(Window&&) -> Window& = delete;
    ~Window() { ::munmap(base, len); }
    [[nodiscard]] auto at(std::size_t off) const -> std::uint8_t* {
        return static_cast<std::uint8_t*>(base) + off;
    }
};

// A region info request for BAR0 with room for its sparse mmap capability,
// so the reply describes the mmap-able area (and carries its fd).
auto region_info_body() -> std::vector<std::byte> {
    vfio_region_info ri{};
    ri.argsz = 256;
    ri.index = VFU_PCI_DEV_BAR0_REGION_IDX;
    std::vector<std::byte> out(sizeof(ri));
    std::memcpy(out.data(), &ri, sizeof(ri));
    return out;
}

auto vsock_loopback() -> bool {
    const int l = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (l < 0) {
        return false;
    }
    sockaddr_vm addr{};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = VMADDR_PORT_ANY;
    socklen_t len = sizeof(addr);
    bool ok = ::bind(l, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
              ::listen(l, 1) == 0 &&
              ::getsockname(l, reinterpret_cast<sockaddr*>(&addr), &len) == 0;
    if (ok) {
        const int c = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
        timeval tv{.tv_sec = 1, .tv_usec = 0};
        ::setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        sockaddr_vm to = addr;
        to.svm_cid = VMADDR_CID_LOCAL;
        ok = c >= 0 && ::connect(c, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0;
        if (c >= 0) {
            ::close(c);
        }
    }
    ::close(l);
    return ok;
}

// Whether to run the vsock cases; fails instead of skipping when CI asks.
auto want_vsock() -> bool {
    if (vsock_loopback()) {
        return true;
    }
    BOOST_REQUIRE_MESSAGE(std::getenv("AK_REQUIRE_VSOCK_LOOPBACK") == nullptr,
                          "AK_REQUIRE_VSOCK_LOOPBACK is set but vsock loopback does not work "
                          "(modprobe vsock_loopback)");
    BOOST_TEST_MESSAGE("skipped: no vsock loopback (modprobe vsock_loopback)");
    return false;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(windows)

BOOST_AUTO_TEST_CASE(map_in_a_window_points_into_it) {
    Server s(VFU_TRANS_SOCK, unique_path());
    Window w;
    BOOST_REQUIRE(vfu_add_dma_window(s.ctx, 7, w.base, w.len) == 0);
    auto c = Client::unix(s.path);
    s.attach(*c);

    const auto r = s.request(*c, VFIO_USER_DMA_MAP, dma_map_body({}));
    BOOST_TEST(!r.is_error);
    BOOST_TEST(s.seen.registered == 1);
    BOOST_TEST(s.seen.vaddr == static_cast<void*>(w.at(0x1000)));
    BOOST_TEST(s.seen.iova == 0x100000U);
    BOOST_TEST(s.seen.len == 0x2000U);
    // Mapped for vfu_sgl_get() with no mmap: the read saw the window's
    // byte and the write landed in it.
    BOOST_TEST(s.seen.sgl_get == 0);
    BOOST_TEST(s.seen.first == 0x41);
    BOOST_TEST(*w.at(0x1000) == 0xEE);

    // The same region again in the same window is a no-op.
    BOOST_TEST(!s.request(*c, VFIO_USER_DMA_MAP, dma_map_body({})).is_error);
    BOOST_TEST(s.seen.registered == 1);
}

BOOST_AUTO_TEST_CASE(maps_outside_the_rules_are_refused) {
    Server s(VFU_TRANS_SOCK, unique_path());
    Window w;
    BOOST_REQUIRE(vfu_add_dma_window(s.ctx, 7, w.base, w.len) == 0);
    auto c = Client::unix(s.path);
    s.attach(*c);

    const auto refused = [&](const MapArgs& a, std::span<const int> fds = {}) {
        const auto r = s.request(*c, VFIO_USER_DMA_MAP, dma_map_body(a), fds);
        return r.is_error && r.error == EINVAL;
    };
    MapArgs a;
    a.flags = VFIO_USER_F_DMA_REGION_READ;
    a.window.reset();
    BOOST_TEST(refused(a));  // no window named

    a = {};
    a.window = 8;
    BOOST_TEST(refused(a));  // not this context's window

    a = {};
    a.offset = 0xF000;
    BOOST_TEST(refused(a));  // runs past the end

    a = {};
    a.offset = UINT64_MAX - 0xFFF;
    BOOST_TEST(refused(a));  // offset + size wraps

    a = {};
    a.offset = 0x20000;
    a.size = 0x1000;
    BOOST_TEST(refused(a));  // starts past the end

    a = {};
    a.size = 0;
    BOOST_TEST(refused(a));

    a = {};
    a.reserved = 1;
    BOOST_TEST(refused(a));

    a = {};
    a.argsz = sizeof(vfio_user_dma_map);
    BOOST_TEST(refused(a));  // argsz does not cover the window part

    a = {};
    a.flags |= VFIO_USER_F_DMA_REGION_MMAP;
    BOOST_TEST(refused(a));

    // A file the client chose is never mapped, even with a valid window.
    const int fd = ::memfd_create("ak-vfu-dma", MFD_CLOEXEC);
    BOOST_REQUIRE(fd >= 0);
    BOOST_REQUIRE(::ftruncate(fd, 0x10000) == 0);
    const std::array<int, 1> fds{fd};
    BOOST_TEST(refused({}, fds));
    ::close(fd);

    BOOST_TEST(s.seen.registered == 0);

    // The region still goes in once asked properly, and the same range
    // cannot then be claimed for another window.
    BOOST_REQUIRE(vfu_add_dma_window(s.ctx, 8, w.base, w.len) == 0);
    BOOST_TEST(!s.request(*c, VFIO_USER_DMA_MAP, dma_map_body({})).is_error);
    a = {};
    a.window = 8;
    BOOST_TEST(refused(a));
    BOOST_TEST(s.seen.registered == 1);
}

BOOST_AUTO_TEST_CASE(a_window_in_use_stays) {
    Server s(VFU_TRANS_SOCK, unique_path());
    Window w;
    BOOST_REQUIRE(vfu_add_dma_window(s.ctx, 7, w.base, w.len) == 0);
    errno = 0;
    BOOST_TEST(vfu_add_dma_window(s.ctx, 7, w.base, w.len) == -1);
    BOOST_TEST(errno == EEXIST);
    BOOST_TEST(vfu_add_dma_window(s.ctx, 9, w.base, 0) == -1);
    auto c = Client::unix(s.path);
    s.attach(*c);

    BOOST_REQUIRE(!s.request(*c, VFIO_USER_DMA_MAP, dma_map_body({})).is_error);
    errno = 0;
    BOOST_TEST(vfu_remove_dma_window(s.ctx, 7) == -1);
    BOOST_TEST(errno == EBUSY);

    BOOST_TEST(!s.request(*c, VFIO_USER_DMA_UNMAP, dma_unmap_body(0x100000, 0x2000)).is_error);
    BOOST_TEST(s.seen.unregistered == 1);
    // Unmapping never touched the window's own mapping.
    BOOST_TEST(*w.at(0x1000) == 0xEE);
    BOOST_TEST(vfu_remove_dma_window(s.ctx, 7) == 0);
    errno = 0;
    BOOST_TEST(vfu_remove_dma_window(s.ctx, 7) == -1);
    BOOST_TEST(errno == ENOENT);

    // Gone: a map naming it is refused.
    const auto r = s.request(*c, VFIO_USER_DMA_MAP, dma_map_body({}));
    BOOST_TEST((r.is_error && r.error == EINVAL));
}

BOOST_AUTO_TEST_CASE(window_mode_is_set_up_before_realize) {
    vfu_ctx_t* ctx =
        vfu_create_ctx(VFU_TRANS_SOCK, unique_path().c_str(), 0, nullptr, VFU_DEV_TYPE_PCI);
    BOOST_REQUIRE(ctx != nullptr);
    BOOST_REQUIRE(vfu_pci_init(ctx, VFU_PCI_TYPE_CONVENTIONAL, PCI_HEADER_TYPE_NORMAL, 0) == 0);
    std::array<std::byte, 4096> mem{};
    // Not without a DMA controller, and windows only in window mode.
    BOOST_TEST(vfu_setup_dma_windows(ctx) == -1);
    BOOST_REQUIRE(vfu_setup_device_dma(ctx, 64, nullptr, nullptr) == 0);
    BOOST_TEST(vfu_add_dma_window(ctx, 1, mem.data(), mem.size()) == -1);
    BOOST_REQUIRE(vfu_realize_ctx(ctx) == 0);
    BOOST_TEST(vfu_setup_dma_windows(ctx) == -1);
    vfu_destroy_ctx(ctx);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(vsock)

BOOST_AUTO_TEST_CASE(bad_ports_are_refused) {
    for (const char* port : {"", "abc", "12x", "4294967295", "99999999999"}) {
        errno = 0;
        vfu_ctx_t* ctx = vfu_create_ctx(VFU_TRANS_VSOCK, port, 0, nullptr, VFU_DEV_TYPE_PCI);
        BOOST_TEST(ctx == nullptr, "port '" << port << "'");
        BOOST_TEST(errno == EINVAL, "port '" << port << "'");
        vfu_destroy_ctx(ctx);
    }
}

BOOST_AUTO_TEST_CASE(serves_over_vsock_without_fds) {
    if (!want_vsock()) {
        return;
    }
    std::random_device rd;
    const auto port = 20000U + (rd() % 20000U);
    Server s(VFU_TRANS_VSOCK, std::to_string(port));
    Window w;
    BOOST_REQUIRE(vfu_add_dma_window(s.ctx, 7, w.base, w.len) == 0);
    auto c = Client::vsock(port);
    BOOST_REQUIRE(c != nullptr);
    s.attach(*c);

    // BAR0 is mmap-able from a memfd: over a Unix socket its region info
    // reply carries the fd; over vsock it comes back without it.
    const auto r = s.request(*c, VFIO_USER_DEVICE_GET_REGION_INFO, region_info_body());
    BOOST_TEST(!r.is_error);
    BOOST_TEST(r.fds == 0U);
    BOOST_REQUIRE(r.body.size() > sizeof(vfio_region_info));
    vfio_region_info got{};
    std::memcpy(&got, r.body.data(), sizeof(got));
    BOOST_TEST(got.size == 4096U);

    BOOST_TEST(!s.request(*c, VFIO_USER_DMA_MAP, dma_map_body({})).is_error);
    BOOST_TEST(s.seen.vaddr == static_cast<void*>(w.at(0x1000)));
    BOOST_TEST(s.seen.first == 0x41);
}

BOOST_AUTO_TEST_CASE(region_info_over_unix_still_has_its_fd) {
    Server s(VFU_TRANS_SOCK, unique_path());
    auto c = Client::unix(s.path);
    s.attach(*c);
    const auto r = s.request(*c, VFIO_USER_DEVICE_GET_REGION_INFO, region_info_body());
    BOOST_TEST(!r.is_error);
    BOOST_TEST(r.fds == 1U);
    BOOST_TEST(r.body.size() > sizeof(vfio_region_info));
}

BOOST_AUTO_TEST_SUITE_END()

#ifdef AK_HAS_VFU_NOTIFY
// Patch 0005: the relay keeps the tenant's irqfds and sends notify slots in
// their place; the storage VM's libvfio-user writes a slot back as a notify
// frame when it raises the vector.
BOOST_AUTO_TEST_SUITE(notify)

namespace sr = ak::hull::storage_relay;

namespace {

constexpr std::uint32_t controller = 3;

// A relay session through VERSION, as the relay process holds one.
auto connected_session() -> sr::RelaySession {
    auto windows = sr::WindowTable::make(
                       {sr::Window{.file = {.dev = 1, .ino = 2}, .size = 0x10000, .window = 7}})
                       .value();
    sr::RelaySession s{sr::SessionConfig{.controller = controller,
                                         .windows = std::move(windows),
                                         .doorbell_fd = -1,
                                         .doorbell_size = 0x1000}};
    BOOST_REQUIRE(s.storage_up().to_storage.empty());
    vfio_user_version v{};
    v.major = LIB_VFIO_USER_MAJOR;
    v.minor = LIB_VFIO_USER_MINOR;
    const auto vb = std::as_bytes(std::span{&v, 1});
    const std::vector<std::byte> version(vb.begin(), vb.end());
    auto out = s.from_tenant(
        sr::build_message(sr::Header{.msg_id = 1,
                                     .cmd = static_cast<std::uint16_t>(sr::Command::version),
                                     .flags = sr::flag_type_command},
                          version),
        {});
    BOOST_REQUIRE(out.to_storage.size() == 1U);
    out = s.from_storage(
        sr::build_message(sr::Header{.msg_id = 1,
                                     .cmd = static_cast<std::uint16_t>(sr::Command::version),
                                     .flags = sr::flag_type_reply},
                          version));
    BOOST_REQUIRE(out.to_tenant.size() == 1U);
    return s;
}

// A tenant's SET_IRQS for MSI-X vectors [start, start + fds.size()) with
// one eventfd each, as the relay rewrites it for the storage VM: the body.
auto relayed_set_irqs(sr::RelaySession& s, std::uint32_t start, std::span<const int> efds)
    -> std::vector<std::byte> {
    vfio_irq_set set{};
    set.argsz = sizeof(set);
    set.flags = VFIO_IRQ_SET_DATA_EVENTFD | VFIO_IRQ_SET_ACTION_TRIGGER;
    set.index = VFIO_PCI_MSIX_IRQ_INDEX;
    set.start = start;
    set.count = static_cast<std::uint32_t>(efds.size());
    const auto sb = std::as_bytes(std::span{&set, 1});
    std::vector<sr::ReceivedFd> fds;
    for (int fd : efds) {
        fds.push_back(sr::ReceivedFd{.fd = sr::Fd{fd}});
    }
    auto out = s.from_tenant(
        sr::build_message(
            sr::Header{.msg_id = 2,
                       .cmd = static_cast<std::uint16_t>(sr::Command::device_set_irqs),
                       .flags = sr::flag_type_command},
            std::vector<std::byte>(sb.begin(), sb.end())),
        std::move(fds));
    BOOST_REQUIRE(out.faults.empty());
    BOOST_REQUIRE(out.to_storage.size() == 1U);
    const auto body = std::span{out.to_storage[0]}.subspan(sr::header_size);
    return {body.begin(), body.end()};
}

// A stream pair: [0] is libvfio-user's notify fd, [1] the relay's end.
struct NotifyPair {
    std::array<int, 2> fds{-1, -1};
    NotifyPair() {
        BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
        timeval tv{.tv_sec = 5, .tv_usec = 0};
        ::setsockopt(fds[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    NotifyPair(const NotifyPair&) = delete;
    auto operator=(const NotifyPair&) -> NotifyPair& = delete;
    NotifyPair(NotifyPair&&) = delete;
    auto operator=(NotifyPair&&) -> NotifyPair& = delete;
    ~NotifyPair() {
        ::close(fds[0]);
        ::close(fds[1]);
    }

    // Reads frames until `want` records have come.
    auto records(std::size_t want) -> std::vector<sr::NotifyRecord> {
        sr::NotifyReader reader;
        std::vector<sr::NotifyRecord> got;
        std::array<std::byte, 64> buf{};
        while (got.size() < want) {
            const auto n = ::read(fds[1], buf.data(), buf.size());
            BOOST_REQUIRE_MESSAGE(n > 0, "no notify frame");
            auto r = reader.feed(std::span{buf}.first(static_cast<std::size_t>(n)));
            BOOST_REQUIRE(r.has_value());
            got.insert(got.end(), r->begin(), r->end());
        }
        return got;
    }

    [[nodiscard]] auto pending() const -> bool {
        std::array<std::byte, 1> b{};
        return ::recv(fds[1], b.data(), b.size(), MSG_DONTWAIT | MSG_PEEK) > 0;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(relayed_vectors_raise_their_slots) {
    Server server(VFU_TRANS_SOCK, unique_path(), 4);
    NotifyPair notify;
    BOOST_REQUIRE(vfu_setup_irq_notify(server.ctx, notify.fds[0], controller) == 0);
    auto client = Client::unix(server.path);
    server.attach(*client);

    auto session = connected_session();
    const std::array<int, 2> efds{::eventfd(0, EFD_CLOEXEC), ::eventfd(0, EFD_CLOEXEC)};
    const auto body = relayed_set_irqs(session, 1, efds);
    BOOST_TEST(!server.request(*client, VFIO_USER_DEVICE_SET_IRQS, body).is_error);

    BOOST_TEST(vfu_irq_trigger(server.ctx, 2) == 0);
    BOOST_TEST(vfu_irq_trigger(server.ctx, 1) == 0);
    const auto got = notify.records(2);
    const auto slot2 = sr::notify_slot(VFIO_PCI_MSIX_IRQ_INDEX, 2);
    const auto slot1 = sr::notify_slot(VFIO_PCI_MSIX_IRQ_INDEX, 1);
    BOOST_TEST((got[0] == sr::NotifyRecord{.controller = controller, .slot = slot2}));
    BOOST_TEST((got[1] == sr::NotifyRecord{.controller = controller, .slot = slot1}));
    // The relay's session resolves each slot to the tenant's own eventfd.
    BOOST_TEST(session.irq_fd(slot2) == efds[1]);
    BOOST_TEST(session.irq_fd(slot1) == efds[0]);

    // A vector the relay never set has no slot.
    errno = 0;
    BOOST_TEST(vfu_irq_trigger(server.ctx, 0) == -1);
    BOOST_TEST(errno == ENOENT);

    // The client's DATA_BOOL trigger goes the same way.
    vfio_irq_set set{};
    set.argsz = sizeof(set) + 1;
    set.flags = VFIO_IRQ_SET_DATA_BOOL | VFIO_IRQ_SET_ACTION_TRIGGER;
    set.index = VFIO_PCI_MSIX_IRQ_INDEX;
    set.start = 1;
    set.count = 1;
    std::vector<std::byte> trigger(sizeof(set) + 1);
    std::memcpy(trigger.data(), &set, sizeof(set));
    trigger.back() = std::byte{1};
    BOOST_TEST(!server.request(*client, VFIO_USER_DEVICE_SET_IRQS, trigger).is_error);
    BOOST_TEST((notify.records(1)[0] == sr::NotifyRecord{.controller = controller, .slot = slot1}));

    // Disabling the index clears the slots.
    set.argsz = sizeof(set);
    set.flags = VFIO_IRQ_SET_DATA_NONE | VFIO_IRQ_SET_ACTION_TRIGGER;
    set.start = 0;
    set.count = 0;
    BOOST_TEST(
        !server.request(*client, VFIO_USER_DEVICE_SET_IRQS, std::as_bytes(std::span{&set, 1}))
             .is_error);
    BOOST_TEST(vfu_irq_trigger(server.ctx, 1) == -1);
    BOOST_TEST(!notify.pending());
}

BOOST_AUTO_TEST_CASE(slot_data_outside_the_rules_is_refused) {
    Server server(VFU_TRANS_SOCK, unique_path(), 4);
    NotifyPair notify;
    BOOST_REQUIRE(vfu_setup_irq_notify(server.ctx, notify.fds[0], controller) == 0);
    auto client = Client::unix(server.path);
    server.attach(*client);

    auto set_irqs = [](std::uint32_t argsz_extra, std::uint32_t count,
                       std::initializer_list<std::uint32_t> slots) {
        vfio_irq_set set{};
        set.flags = VFIO_IRQ_SET_DATA_EVENTFD | VFIO_IRQ_SET_ACTION_TRIGGER;
        set.index = VFIO_PCI_MSIX_IRQ_INDEX;
        set.start = 0;
        set.count = count;
        std::vector<std::byte> out(sizeof(set) + 4 * slots.size());
        set.argsz = static_cast<std::uint32_t>(out.size()) + argsz_extra;
        std::memcpy(out.data(), &set, sizeof(set));
        std::size_t at = sizeof(set);
        for (auto v : slots) {
            std::memcpy(out.data() + at, &v, 4);
            at += 4;
        }
        return out;
    };
    // Fewer slots than vectors, a stray byte of argsz, and the reserved
    // slot value: each refused, and no vector is left half set.
    for (const auto& body : {set_irqs(0, 2, {0x20000}), set_irqs(4, 1, {0x20000}),
                             set_irqs(0, 2, {0x20000, 0xFFFFFFFFU})}) {
        const auto r = server.request(*client, VFIO_USER_DEVICE_SET_IRQS, body);
        BOOST_TEST(r.is_error);
        BOOST_TEST(r.error == static_cast<std::uint32_t>(EINVAL));
    }
    BOOST_TEST(vfu_irq_trigger(server.ctx, 0) == -1);
    BOOST_TEST(!notify.pending());
}

BOOST_AUTO_TEST_CASE(without_notify_fdless_eventfds_disable) {
    // Upstream's behaviour stays when notify is off: DATA_EVENTFD with no
    // fds is a disable, and its data is not read as slots.
    Server server(VFU_TRANS_SOCK, unique_path(), 4);
    auto client = Client::unix(server.path);
    server.attach(*client);
    vfio_irq_set set{};
    set.argsz = sizeof(set) + 4;
    set.flags = VFIO_IRQ_SET_DATA_EVENTFD | VFIO_IRQ_SET_ACTION_TRIGGER;
    set.index = VFIO_PCI_MSIX_IRQ_INDEX;
    set.count = 1;
    std::vector<std::byte> body(sizeof(set) + 4);
    std::memcpy(body.data(), &set, sizeof(set));
    const std::uint32_t slot = 0x20000;
    std::memcpy(body.data() + sizeof(set), &slot, 4);
    static_cast<void>(server.request(*client, VFIO_USER_DEVICE_SET_IRQS, body));
    errno = 0;
    BOOST_TEST(vfu_irq_trigger(server.ctx, 0) == -1);
    BOOST_TEST(errno == ENOENT);
}

BOOST_AUTO_TEST_SUITE_END()
#endif
