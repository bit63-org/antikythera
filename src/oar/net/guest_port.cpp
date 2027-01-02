// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/guest_port.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <format>
#include <fstream>
#include <memory>
#include <system_error>
#include <utility>

#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "oar/net/edge/packet_socket_port.hpp"
#include "oar/net/edge/xdp_port.hpp"

namespace ak::oar::net {

namespace {

constexpr std::size_t ethernet_header = 14;

auto run_tool(helm::CommandRunner& runner, const std::vector<std::string>& argv)
    -> std::expected<std::string, std::string> {
    auto r = runner.run(argv, {}, guest_control_timeout);
    if (!r) {
        return std::unexpected(std::format("{}: {}", argv.front(), helm::to_string(r.error())));
    }
    if (r->exit_code != 0) {
        return std::unexpected(std::format("{} exited {}", argv.front(), r->exit_code));
    }
    return std::move(r->output);
}

auto parse_u16(std::string_view text) -> std::optional<std::uint16_t> {
    std::uint16_t v{0};
    const char* begin = std::to_address(text.begin());
    const char* end = std::to_address(text.end());
    auto [p, ec] = std::from_chars(begin, end, v);
    if (text.empty() || ec != std::errc{} || p != end) {
        return std::nullopt;
    }
    return v;
}

auto valid_ifname(std::string_view name) -> bool {
    return !name.empty() && name.size() < IFNAMSIZ && name.find('/') == std::string_view::npos &&
           name.find(',') == std::string_view::npos && name != "." && name != "..";
}

// A netns name `ip netns` would make: letters, digits, '-', '_' and '.'.
auto valid_netns(std::string_view name) -> bool {
    if (name.empty() || name.size() > 64 || name.front() == '.') {
        return false;
    }
    for (const char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

auto write_sysctl(const std::filesystem::path& path, std::string_view value) -> int {
    std::ofstream out{path};
    if (!out) {
        return errno != 0 ? errno : EIO;
    }
    out << value;
    out.flush();
    return out ? 0 : EIO;
}

auto make_control(const GuestPortSpec& spec, helm::CommandRunner& runner)
    -> std::unique_ptr<GuestFunctionControl> {
    if (spec.kind == GuestNicKind::connectx_vf) {
        return std::make_unique<DevlinkVfControl>(spec.representor, runner);
    }
    if (spec.kind == GuestNicKind::virtio_emulation) {
        return std::make_unique<VirtnetControl>(spec.virtnet, runner);
    }
    return std::make_unique<LinkAddressControl>(spec.netns, spec.interface, runner);
}

}  // namespace

auto to_string(GuestNicKind k) noexcept -> std::string_view {
    switch (k) {
        case GuestNicKind::virtio_emulation:
            return "virtio-net";
        case GuestNicKind::connectx_vf:
            return "vf";
        case GuestNicKind::veth:
            return "veth";
    }
    return "unknown";
}

auto format_mac(const MacAddress& mac) -> std::string {
    return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                       std::to_integer<unsigned>(mac[0]), std::to_integer<unsigned>(mac[1]),
                       std::to_integer<unsigned>(mac[2]), std::to_integer<unsigned>(mac[3]),
                       std::to_integer<unsigned>(mac[4]), std::to_integer<unsigned>(mac[5]));
}

// `{"port":{"pci/0000:03:00.0/229409":{"type":"eth","netdev":"pf1vf0",...}}}`:
// the first key inside "port". iproute2 prints exactly one for a netdev.
auto parse_devlink_port(std::string_view json) -> std::expected<std::string, std::string> {
    constexpr std::string_view head = "\"port\"";
    const auto at = json.find(head);
    if (at == std::string_view::npos) {
        return std::unexpected("devlink: no port object");
    }
    auto rest = json.substr(at + head.size());
    const auto brace = rest.find('{');
    if (brace == std::string_view::npos ||
        rest.substr(0, brace).find_first_not_of(" \t\r\n:") != std::string_view::npos) {
        return std::unexpected("devlink: malformed port object");
    }
    rest = rest.substr(brace + 1);
    const auto open = rest.find_first_not_of(" \t\r\n");
    if (open == std::string_view::npos || rest[open] != '"') {
        return std::unexpected("devlink: the port object is empty");
    }
    rest = rest.substr(open + 1);
    const auto close = rest.find('"');
    if (close == std::string_view::npos) {
        return std::unexpected("devlink: unterminated port handle");
    }
    const auto handle = rest.substr(0, close);
    // DEV/PORT_INDEX: bus/device/index, printable, no spaces or escapes.
    const auto slash = handle.rfind('/');
    if (handle.empty() || slash == std::string_view::npos || slash + 1 == handle.size() ||
        handle.find_first_of(" \\\t") != std::string_view::npos ||
        handle.substr(slash + 1).find_first_not_of("0123456789") != std::string_view::npos) {
        return std::unexpected("devlink: unexpected port handle");
    }
    return std::string{handle};
}

auto DevlinkVfControl::set_mac(const MacAddress& mac) -> std::expected<void, std::string> {
    if (_port.empty()) {
        auto shown = run_tool(*_runner, {"devlink", "-j", "port", "show", _representor});
        if (!shown) {
            return std::unexpected(shown.error());
        }
        auto port = parse_devlink_port(*shown);
        if (!port) {
            return std::unexpected(port.error());
        }
        _port = std::move(*port);
    }
    auto set = run_tool(*_runner,
                        {"devlink", "port", "function", "set", _port, "hw_addr", format_mac(mac)});
    if (!set) {
        return std::unexpected(set.error());
    }
    return {};
}

auto VirtnetControl::set_mac(const MacAddress& mac) -> std::expected<void, std::string> {
    std::vector<std::string> argv{"virtnet", "modify", "-p", std::to_string(_function.pf)};
    if (_function.vf) {
        argv.emplace_back("-v");
        argv.push_back(std::to_string(*_function.vf));
    }
    argv.insert(argv.end(), {"device", "-m", format_mac(mac)});
    auto r = run_tool(*_runner, argv);
    if (!r) {
        return std::unexpected(r.error());
    }
    return {};
}

auto LinkAddressControl::set_mac(const MacAddress& mac) -> std::expected<void, std::string> {
    if (_netns.empty()) {
        // In this namespace, by ioctl: harbor's card VM has no `ip`.
        if (_interface.empty() || _interface.size() >= IFNAMSIZ) {
            return std::unexpected("bad interface name " + _interface);
        }
        const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return std::unexpected(std::string{"socket: "} + std::strerror(errno));
        }
        ifreq req{};
        std::memcpy(req.ifr_name, _interface.data(), _interface.size());
        req.ifr_hwaddr.sa_family = ARPHRD_ETHER;
        std::memcpy(req.ifr_hwaddr.sa_data, mac.data(), mac.size());
        const int r = ::ioctl(fd, SIOCSIFHWADDR, &req);
        const int err = errno;
        ::close(fd);
        if (r != 0) {
            return std::unexpected("set " + _interface + " address: " + std::strerror(err));
        }
        return {};
    }
    std::vector<std::string> argv{"ip"};
    if (!_netns.empty()) {
        argv.insert(argv.end(), {"-n", _netns});
    }
    argv.insert(argv.end(), {"link", "set", "dev", _interface, "address", format_mac(mac)});
    auto r = run_tool(*_runner, argv);
    if (!r) {
        return std::unexpected(r.error());
    }
    return {};
}

GuestPort::GuestPort(std::unique_ptr<edge::FramePort> io,
                     std::unique_ptr<GuestFunctionControl> control, std::uint16_t mtu)
    : _io{std::move(io)}, _control{std::move(control)}, _mtu{mtu} {}

auto GuestPort::deliver(std::span<const std::byte> frame) -> RxResult {
    if (frame.size() < ethernet_header) {
        ++_counters.tx_too_short;
        return RxResult::frame_too_short;
    }
    if (frame.size() > std::size_t{_mtu} + ethernet_header) {
        ++_counters.tx_too_large;
        return RxResult::frame_too_large;
    }
    if (!_io->send(frame)) {
        ++_counters.tx_queue_full;
        return RxResult::no_buffer;
    }
    ++_counters.tx_frames;
    return RxResult::delivered;
}

auto GuestPort::pump(FrameSink& sink, std::optional<geneve::NicId> source, std::size_t budget)
    -> std::size_t {
    return _io->receive(budget, [&](std::span<std::byte> frame) {
        if (!source) {
            ++_counters.rx_unattached;
            return;
        }
        ++_counters.rx_frames;
        sink.transmit({.source = *source, .frame = frame});
    });
}

auto parse_guest_port_spec(std::string_view text) -> std::expected<GuestPortSpec, std::string> {
    std::vector<std::string_view> parts;
    for (std::size_t start = 0;;) {
        const auto comma = text.find(',', start);
        parts.push_back(text.substr(start, comma - start));
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
    if (parts.size() < 2 || !valid_ifname(parts[0])) {
        return std::unexpected(std::format("'{}': want REP,KIND[,ARG]", text));
    }
    GuestPortSpec spec;
    spec.representor = std::string{parts[0]};
    const auto kind = parts[1];
    if (kind == "vf") {
        if (parts.size() != 2) {
            return std::unexpected(std::format("'{}': vf takes no argument", text));
        }
        spec.kind = GuestNicKind::connectx_vf;
        return spec;
    }
    if (parts.size() != 3) {
        return std::unexpected(std::format("'{}': {} needs an argument", text, kind));
    }
    const auto arg = parts[2];
    if (kind == "virtio-net") {
        const auto dot = arg.find('.');
        const auto pf = parse_u16(arg.substr(0, dot));
        std::optional<std::uint16_t> vf;
        if (dot != std::string_view::npos) {
            vf = parse_u16(arg.substr(dot + 1));
            if (!vf) {
                return std::unexpected(std::format("'{}': bad virtio-net VF", text));
            }
        }
        if (!pf) {
            return std::unexpected(std::format("'{}': bad virtio-net PF", text));
        }
        spec.kind = GuestNicKind::virtio_emulation;
        spec.virtnet = {.pf = *pf, .vf = vf};
        return spec;
    }
    if (kind == "veth") {
        const auto colon = arg.find(':');
        const auto netns =
            colon == std::string_view::npos ? std::string_view{} : arg.substr(0, colon);
        const auto ifname = colon == std::string_view::npos ? arg : arg.substr(colon + 1);
        if ((colon != std::string_view::npos && !valid_netns(netns)) || !valid_ifname(ifname)) {
            return std::unexpected(std::format("'{}': want veth,[NS:]IF", text));
        }
        spec.kind = GuestNicKind::veth;
        spec.netns = std::string{netns};
        spec.interface = std::string{ifname};
        return spec;
    }
    return std::unexpected(std::format("'{}': kind must be vf, virtio-net or veth", text));
}

auto prepare_representor(const std::string& interface, std::uint16_t mtu,
                         const std::filesystem::path& procfs) -> std::expected<void, std::string> {
    if (!valid_ifname(interface)) {
        return std::unexpected(std::format("bad interface name '{}'", interface));
    }
    std::error_code ec;
    if (const auto v6 = procfs / "sys" / "net" / "ipv6" / "conf" / interface / "disable_ipv6";
        std::filesystem::exists(v6, ec)) {
        if (const int err = write_sysctl(v6, "1\n"); err != 0) {
            return std::unexpected(std::format("{}: {}", v6.string(), std::strerror(err)));
        }
    }
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return std::unexpected(std::format("socket: {}", std::strerror(errno)));
    }
    auto fail = [&](std::string_view step) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(std::format("{} {}: {}", step, interface, std::strerror(err)));
    };
    ifreq req{};
    std::memcpy(static_cast<char*>(req.ifr_name), interface.data(), interface.size());
    if (::ioctl(fd, SIOCGIFMTU, &req) != 0) {
        return fail("mtu");
    }
    if (req.ifr_mtu != mtu) {
        req.ifr_mtu = mtu;
        if (::ioctl(fd, SIOCSIFMTU, &req) != 0) {
            return fail("set mtu");
        }
    }
    if (::ioctl(fd, SIOCGIFFLAGS, &req) != 0) {
        return fail("flags");
    }
    // Promiscuous: every frame the guest sends is the role's whatever its
    // destination MAC. A real representor delivers them all anyway; a
    // stand-in NIC (harbor's virtio-net) filters on its own MAC and would
    // drop a guest's frames for another guest.
    constexpr auto wanted = static_cast<short>(IFF_UP | IFF_PROMISC);
    if ((req.ifr_flags & wanted) != wanted) {
        req.ifr_flags = static_cast<short>(req.ifr_flags | wanted);
        if (::ioctl(fd, SIOCSIFFLAGS, &req) != 0) {
            return fail("up");
        }
    }
    ::close(fd);
    return {};
}

auto set_promiscuous(const std::string& interface) -> std::expected<void, std::string> {
    if (!valid_ifname(interface)) {
        return std::unexpected(std::format("bad interface name '{}'", interface));
    }
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return std::unexpected(std::format("socket: {}", std::strerror(errno)));
    }
    ifreq req{};
    std::memcpy(static_cast<char*>(req.ifr_name), interface.data(), interface.size());
    auto fail = [&](std::string_view step) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(std::format("{} {}: {}", step, interface, std::strerror(err)));
    };
    if (::ioctl(fd, SIOCGIFFLAGS, &req) != 0) {
        return fail("flags");
    }
    if ((req.ifr_flags & IFF_PROMISC) == 0) {
        req.ifr_flags = static_cast<short>(req.ifr_flags | IFF_PROMISC);
        if (::ioctl(fd, SIOCSIFFLAGS, &req) != 0) {
            return fail("promiscuous");
        }
    }
    ::close(fd);
    return {};
}

auto open_guest_port(const GuestPortSpec& spec, edge::EdgeIo io, std::uint16_t mtu,
                     helm::CommandRunner& runner) -> std::expected<OpenedGuestPort, std::string> {
    if (auto ok = prepare_representor(spec.representor, mtu); !ok) {
        return std::unexpected(ok.error());
    }
    std::unique_ptr<edge::FramePort> port;
    std::string description;
    std::string fallback;
    if (io != edge::EdgeIo::packet) {
        // Everything the guest sends is the role's: the representor has
        // no address of its own for the kernel to keep frames for.
        edge::XdpPortConfig xdp{.interface = spec.representor,
                                .queue = 0,
                                .mode = XdpMode::automatic,
                                .frame_size = 4096,
                                .frames = 4096,
                                .pass = XdpPassList{}};
        auto x = edge::XdpPort::create(xdp);
        if (x) {
            description =
                std::format("AF_XDP, {}, {} mode", (*x)->zero_copy() ? "zero-copy" : "copy",
                            (*x)->driver_mode() ? "driver" : "generic");
            port = std::move(*x);
        } else if (io == edge::EdgeIo::xdp) {
            return std::unexpected(x.error());
        } else {
            fallback = std::format(" (AF_XDP unavailable: {})", x.error());
        }
    }
    if (!port) {
        edge::PacketSocketConfig packet;
        packet.interface = spec.representor;
        auto p = edge::PacketSocketPort::create(packet);
        if (!p) {
            return std::unexpected(p.error());
        }
        port = std::move(*p);
        description = "AF_PACKET" + fallback;
    }
    OpenedGuestPort opened;
    opened.description =
        std::format("{} {}, {}", to_string(spec.kind), spec.representor, description);
    opened.port = std::make_unique<GuestPort>(std::move(port), make_control(spec, runner), mtu);
    return opened;
}

}  // namespace ak::oar::net
