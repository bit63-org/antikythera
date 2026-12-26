// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A hand-written vfio-user client for tests of the storage VM's
// libvfio-user and SPDK parts (.kiro/specs/storage-vm-nvme/ tasks 3 and
// 9): one command at a time over a unix or vsock stream.

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <linux/vm_sockets.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "oar/vfu/libvfio_user.hpp"

namespace ak::test::vfu {

// One vfio-user reply: the header's error (0 on success), the body and
// how many fds came with it.
struct Reply {
    std::uint32_t error{0};
    bool is_error{false};
    std::vector<std::byte> body;
    std::size_t fds{0};
    // Each fd's file (device and inode), taken before it is closed.
    std::vector<std::pair<dev_t, ino_t>> files;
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
                    struct stat st{};
                    if (::fstat(fd, &st) == 0) {
                        r.files.emplace_back(st.st_dev, st.st_ino);
                    }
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

inline auto dma_map_body(const MapArgs& a) -> std::vector<std::byte> {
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
inline auto dma_unmap_body(std::uint64_t addr, std::uint64_t size) -> std::vector<std::byte> {
    constexpr std::uint32_t argsz = 24;
    constexpr std::uint32_t flags = 0;
    std::vector<std::byte> out(argsz);
    std::memcpy(out.data(), &argsz, 4);
    std::memcpy(out.data() + 4, &flags, 4);
    std::memcpy(out.data() + 8, &addr, 8);
    std::memcpy(out.data() + 16, &size, 8);
    return out;
}

// Whether this host has vsock loopback (CID 1).
inline auto vsock_loopback() -> bool {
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
inline auto want_vsock() -> bool {
    if (vsock_loopback()) {
        return true;
    }
    BOOST_REQUIRE_MESSAGE(std::getenv("AK_REQUIRE_VSOCK_LOOPBACK") == nullptr,
                          "AK_REQUIRE_VSOCK_LOOPBACK is set but vsock loopback does not work "
                          "(modprobe vsock_loopback)");
    BOOST_TEST_MESSAGE("skipped: no vsock loopback (modprobe vsock_loopback)");
    return false;
}

}  // namespace ak::test::vfu
