// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
// ak-harbor-card-agent: harbor's fault agent in the bluefield2 card VM
// (harbor/card_agent.hpp). Only harbor's card image carries it.
//
//   ak-harbor-card-agent --port N [--roles FILE] [--cgroup-root DIR]
//
// Listens on TCP port N on every address, one command per connection.
// harbor/bluefield2.sh reaches it through QEMU's user network
// (hostfwd to the card's 10.0.2.15).

#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>

#include "harbor/card_agent.hpp"

namespace {

constexpr int exit_usage = 2;
constexpr int read_timeout_ms = 5000;

auto parse_port(std::string_view s) -> std::optional<std::uint16_t> {
    unsigned v = 0;
    if (s.empty() || s.size() > 5) {
        return std::nullopt;
    }
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        v = v * 10 + static_cast<unsigned>(c - '0');
    }
    if (v == 0 || v > UINT16_MAX) {
        return std::nullopt;
    }
    return static_cast<std::uint16_t>(v);
}

// One line, up to max_agent_line plus its newline, within the timeout.
auto read_line(int fd) -> std::optional<std::string> {
    std::string line;
    while (line.size() <= ak::harbor::max_agent_line + 1) {
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        if (::poll(&p, 1, read_timeout_ms) <= 0) {
            return std::nullopt;
        }
        char c = 0;
        if (::read(fd, &c, 1) != 1) {
            return std::nullopt;
        }
        if (c == '\n') {
            return line;
        }
        line.push_back(c);
    }
    return std::nullopt;
}

auto answer(int fd, std::string text) -> void {
    text.push_back('\n');
    std::string_view rest{text};
    while (!rest.empty()) {
        const auto n = ::write(fd, rest.data(), rest.size());
        if (n <= 0) {
            return;
        }
        rest.remove_prefix(static_cast<std::size_t>(n));
    }
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::optional<std::uint16_t> port;
    ak::harbor::AgentPaths paths;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view flag{argv[i]};
        const std::string_view value{argv[i + 1]};
        if (flag == "--port") {
            port = parse_port(value);
        } else if (flag == "--roles") {
            paths.roles = value;
        } else if (flag == "--cgroup-root") {
            paths.cgroup_root = value;
        } else {
            port.reset();
            break;
        }
    }
    if (!port || argc % 2 == 0) {
        std::fputs("usage: ak-harbor-card-agent --port N [--roles FILE] [--cgroup-root DIR]\n",
                   stderr);
        return exit_usage;
    }
    // Hogs are children: never left as zombies.
    std::signal(SIGCHLD, SIG_IGN);
    std::signal(SIGPIPE, SIG_IGN);

    const int listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const int one = 1;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(*port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (listener < 0 || ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
        ::bind(listener, reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0 ||
        ::listen(listener, 4) != 0) {
        std::fprintf(stderr, "ak-harbor-card-agent: port %u: %s\n", unsigned{*port},
                     std::strerror(errno));
        return 1;
    }
    std::fprintf(stderr, "ak-harbor-card-agent: listening on port %u\n", unsigned{*port});
    for (;;) {
        const int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        if (auto line = read_line(fd)) {
            auto command = ak::harbor::parse_agent_command(*line);
            const auto reply = command ? ak::harbor::run_agent_command(*command, paths)
                                       : "error " + command.error();
            std::fprintf(stderr, "ak-harbor-card-agent: %s: %s\n", line->c_str(), reply.c_str());
            answer(fd, reply);
        }
        ::close(fd);
    }
}
