// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-oar-net: the network role for harbor (.kiro/specs/oar-net-data-plane/
// tasks 6, 9 and 11). virtio-net functions served over vfio-user, switched
// by the VSwitch and carried between servers by the Vtep over IPv6/UDP,
// driven by helm over its sideband socket.
//
//   ak-oar-net --vtep ADDR --server-id N --underlay-mtu N [--tunnel-overhead N]
//              [--identity FILE]
//              --controller-key ID:HEX [--controller-key ID:HEX ...]
//              --sideband PATH --addr A --helm-addr A --eid E --helm-eid E
//              --function SOCKET [--function SOCKET ...]
//              [--port P] [--source-ports N] [--scope IFINDEX] [--metadata TUN]
//              [--control-addr ADDR --role-ca FILE --role-cert FILE --role-key FILE
//               [--frame-store HOST:PORT ...]]
//
// --identity FILE (server-provisioning Requirement 2.7) waits for the file
// helm writes once it knows its server, /run/ak/identity on a card, and
// takes --server-id and, when the file has one, --vtep from it; given on
// the command line too, they must agree with it.
//
// --control-addr and the --role-* files are the role's identity for its
// bulk channel (fleet-scale-networking Requirement 6.1, task 10), all of
// them or none. --control-addr is the role's control address on its
// underlay port (IPv6, from the server's configuration like --vtep); the
// role enrolls with helm's cert_request flow as role kind net, and the
// certificate the controller's CA issues must carry that address as an IP
// SAN and this server's URI. --role-key is the role's own ECDSA key,
// created (0600) if the file does not exist, --role-cert where it keeps
// the certificate, and --role-ca the CA it checks the chain against. A
// --role-cert that already passes is used at once. Without them the role
// answers cert_request unsupported and never uses the bulk channel.
//
// Each --frame-store is a frame store the bulk channel fetches announced
// frames from (task 12; HOST an address or name, [ADDR]:PORT for IPv6),
// tried in turn with backoff; a frame that every attempt fails to fetch
// is kept for OarLink delivery. It needs the identity options above.
//
// --metadata serves the instance metadata service (oar-net Requirement 13,
// metadata_tap.hpp): it makes the TUN device of that name (usually akmd0)
// holding 169.254.169.254 and fd00:ec2::254, and listens on port 80 in this
// process's network namespace, which needs CAP_NET_ADMIN there. Without it
// guests' metadata requests are dropped.
//
// --storage-target NETNS (dpu-profiles task 8, metadata_tap.hpp) makes the
// storage target's TUN (akst0, 169.254.169.252 and fd00:ec2::252) in the
// network namespace at path NETNS, where the card's oar-blk serves its
// iSCSI and NVMe/TCP targets, and reads and writes it here. A guest NIC
// reaches it only on the ports its attachments open. Without it guests'
// storage packets are dropped.
//
// --storage-target-port N (storage-vm-nvme task 17, storage_vm_target.hpp)
// is the kvm host's form: the storage VM on the Nth --storage-port serves
// the target itself, and the role carries guests' packets to it and back
// on that port, answering its neighbor lookups for the guests' aliases.
// Not with --storage-target.
//
// --storage-rep VLAN:REP,KIND[,...] (storage-vm-nvme task 19d) is the
// BlueField-2 form of --storage-port, for a host whose oar-blk runs in a
// storage VM on the host: the VM's network function is a host function
// of the card, and REP (in --guest-port's syntax) is its representor
// here. The role sets the function's MAC, bridges the representor to
// VLAN on the uplink and never offers it to a tenant, as for a storage
// port; --storage-target-port counts both kinds in the order given.
//
// --vtep is this board's underlay IPv6 address; the Vtep listens on it at
// --port (6081) and sends from --source-ports sockets (0: the listening one)
// so ECMP sees flows apart (udp_endpoint.hpp). --scope is the interface
// index for a link-local --vtep. --server-id is the server the controller's
// map_updates must name. Each --controller-key is a controller key ID and
// its Ed25519 public key in 64 hex digits; a map_update must verify under
// one of them, and so must the controller's tunnel_peers frames. With
// --cell-id N (kythira fleet-cells Requirement 5) the keys they certify
// for cell N verify too, delivered by helm as cell key frames
// (hull/cell_keys.hpp); 0 is the cell of a deployment with no cells.
// --underlay-mtu and --tunnel-overhead (default 48, the larger of WireGuard
// and PSP, so a pair's tunnel can change without changing a guest MTU) give
// the MTU plan (mtu.hpp): every function advertises the guest MTU, and the
// Vtep neither sends more than the plan allows nor stops probing that size.
//
// The underlay runs WireGuard (tunnel.hpp, oar-net Requirement 5): helm
// delivers this VTEP's private key over the sideband from its
// TunnelKeyring, the controller's signed peer set follows, and nothing
// crosses the underlay until both have arrived. --tunnel-overhead 0 runs
// without the tunnel (Geneve in the clear), for rigs that test the Vtep on
// its own; any other value must leave room for WireGuard's 32 bytes.
//
// On a BlueField-2 card (dpu-profiles task 7, guest_port.hpp) a guest NIC
// is a host function whose representor this process reads:
//
//   --guest-port REP,vf | REP,virtio-net,PF[.VF] | REP,veth,[NS:]IF
//   --guest-port-io automatic|packet|xdp
//
// Each --guest-port is one more function, numbered after the --function
// ones (a card has none of those): REP is the representor netdev, and the
// rest says how the host function's MAC is set from the card (devlink for
// a ConnectX VF, virtnet for a function of the virtio-net emulation, `ip
// link` on the guest's end of harbor's veth stand-in). The representor is
// read with AF_XDP, or AF_PACKET where AF_XDP will not attach
// (--guest-port-io, default automatic); it needs CAP_NET_ADMIN and
// CAP_NET_RAW, and devlink and virtnet on PATH.
//
// Function i is the i-th --function: L0 QEMU attaches to its socket with
// vfio-user-pci when the L1 host boots, the L1 host binds it to vfio-pci
// and Cloud Hypervisor hands it to an L2 guest. Until helm prepares it the
// function carries a placeholder identity in the dead VPC (net_role.hpp).
//
// The sideband is helm's, exactly as for ak-oar-blk: this process listens
// on PATH (SOCK_SEQPACKET; a stale socket there is removed) and serves one
// helm connection at a time. --addr/--eid are this board's bus address and
// EID, --helm-addr/--helm-eid helm's.
//
// On the data card of the split placement (bluefield2-control-card
// Requirement 7.4, task 12) PATH is ether:IFNAME, the card port the
// direct cable to the control card joins, with --sideband-slot N (helm's
// slot number for this role), --sideband-key FILE (this card's static
// X25519 key, made when missing) and --sideband-pin FILE (helm's key,
// pinned when the first session opens; remove the file to pair with
// another control card). The sideband is then a session of sideband
// frames (helm/sideband_ethernet.hpp) that helm opens; nothing listens.
//
// Edge mode (.kiro/specs/vpc-internet-gateways/ task 6, edge_role.hpp):
//
//   ak-oar-net --edge CONFIG --vtep ADDR --server-id N --underlay-mtu N
//              [--tunnel-overhead N] --controller-key ID:HEX [...]
//              --sideband PATH --addr A --helm-addr A --eid E --helm-eid E
//              [--port P] [--source-ports N] [--scope IFINDEX]
//              [--control-addr ADDR --role-ca FILE --role-cert FILE --role-key FILE
//               [--frame-store HOST:PORT ...]]
//
// runs the role as an edge server's: no functions, the EdgeTable fed by
// helm's edge_mapping frames, and the outside interface CONFIG names
// (edge_config.hpp) opened with AF_PACKET (needs CAP_NET_RAW). The guest
// MTU of the plan is the largest inner packet it sends to hosts. The
// identity and --frame-store options mean what they do for a host role
// (fleet-scale-networking task 19): the edge role enrolls as role kind
// edge and fetches the edge_mapping frames helm announces.
//
// Standalone mode, for a single NIC without helm (harbor/oar_net_smoke.py):
//
//   ak-oar-net --socket PATH --nic-id ID --mac MAC
//              (--mtu N | --underlay-mtu N [--tunnel-overhead N]) [--tap IFNAME]
//
// --mtu sets the guest MTU directly; --underlay-mtu derives it as above and
// prints the plan. Frames go to an optional TAP device in this process's
// network namespace: the guest's transmitted frames are written to it and
// frames read from it are delivered to the guest. Without --tap,
// transmitted frames are counted and dropped.

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <limits>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <print>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "common/build_options.hpp"
#include "common/identity_file.hpp"
#include "helm/oar_link.hpp"
#include "helm/sideband_binding.hpp"
#include "helm/sideband_port.hpp"
#include "hull/cell_keys.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/net/edge/edge_config.hpp"
#include "oar/net/edge/edge_role.hpp"
#include "oar/net/edge/packet_socket_port.hpp"
#include "oar/net/edge/frame_port.hpp"
#include "oar/net/uplink_endpoint.hpp"
#include "oar/net/control_port.hpp"
#include "oar/net/vfio_pmd_uplink.hpp"
#include "oar/net/vfio_virtio_uplink.hpp"
#include "oar/net/xdp_endpoint.hpp"
#include "oar/net/mtu.hpp"
#include "oar/net/guest_port.hpp"
#include "oar/net/net_role.hpp"
#include "oar/net/udp_endpoint.hpp"
#include "oar/net/virtio_net.hpp"
#include "oar/vfu/virtio_binding.hpp"

namespace {

namespace net = ak::oar::net;

constexpr std::string_view arg_socket = "--socket";
constexpr std::string_view arg_nic_id = "--nic-id";
constexpr std::string_view arg_mac = "--mac";
constexpr std::string_view arg_mtu = "--mtu";
constexpr std::string_view arg_underlay_mtu = "--underlay-mtu";
constexpr std::string_view arg_tunnel_overhead = "--tunnel-overhead";
constexpr std::string_view arg_tap = "--tap";
constexpr std::string_view tun_device = "/dev/net/tun";
constexpr int base_auto = 0;
constexpr int base_hex = 16;
constexpr std::size_t mac_text_size = 17;  // xx:xx:xx:xx:xx:xx
constexpr std::size_t mac_stride = 3;
constexpr int poll_forever = -1;
constexpr int poll_now = 0;
constexpr std::size_t poll_vfu = 0;
constexpr std::size_t poll_tap = 1;
constexpr int exit_usage = 2;

auto usage() -> int {
    std::println(stderr, "usage: ak-oar-net {} PATH {} ID {} MAC ({} N | {} N [{} N]) [{} IFNAME]",
                 arg_socket, arg_nic_id, arg_mac, arg_mtu, arg_underlay_mtu, arg_tunnel_overhead,
                 arg_tap);
    return exit_usage;
}

auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    const std::string text{s};
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(text.c_str(), &end, base_auto);
    if (errno != 0 || end == text.c_str() || *end != '\0') {
        return std::nullopt;
    }
    return v;
}

auto parse_mac(std::string_view s) -> std::optional<net::MacAddress> {
    if (s.size() != mac_text_size) {
        return std::nullopt;
    }
    net::MacAddress mac{};
    for (std::size_t i = 0; i < mac.size(); ++i) {
        const std::string_view part = s.substr(i * mac_stride, 2);
        if (i + 1 < mac.size() && s[(i * mac_stride) + 2] != ':') {
            return std::nullopt;
        }
        std::uint8_t b = 0;
        const auto [p, ec] = std::from_chars(part.data(), part.data() + part.size(), b, base_hex);
        if (ec != std::errc{} || p != part.data() + part.size()) {
            return std::nullopt;
        }
        mac[i] = std::byte{b};
    }
    return mac;
}

// Opens (or creates) a TAP interface; -1 on failure with errno set.
auto open_tap(const std::string& name) -> int {
    const int fd = ::open(std::string{tun_device}.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ifreq ifr{};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    name.copy(ifr.ifr_name, IFNAMSIZ - 1);
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

class TapSink final : public net::FrameSink {
public:
    explicit TapSink(int fd) : _fd{fd} {}
    auto transmit(const net::TxFrame& f) -> void override {
        if (_fd < 0) {
            return;  // no backend: counted by the function, dropped here
        }
        // A full TAP queue drops the frame, as a congested link would.
        // (A cast to void does not quiet GCC's warn_unused_result under
        // _FORTIFY_SOURCE, which optimized Ubuntu builds turn on.)
        if (::write(_fd, f.frame.data(), f.frame.size()) < 0) {
            return;
        }
    }

private:
    int _fd;
};

auto run_standalone(int argc, char** argv) -> int {
    std::string socket_path;
    std::string tap_name;
    std::optional<std::uint64_t> nic_id;
    std::optional<net::MacAddress> mac;
    std::optional<std::uint64_t> mtu;
    std::optional<std::uint64_t> underlay_mtu;
    std::optional<std::uint64_t> tunnel_overhead = net::tunnel_overhead_budget;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (i + 1 >= argc) {
            return usage();
        }
        const std::string_view value{argv[++i]};
        if (arg == arg_socket) {
            socket_path = value;
        } else if (arg == arg_nic_id) {
            nic_id = parse_u64(value);
        } else if (arg == arg_mac) {
            mac = parse_mac(value);
        } else if (arg == arg_mtu) {
            mtu = parse_u64(value);
        } else if (arg == arg_underlay_mtu) {
            underlay_mtu = parse_u64(value);
        } else if (arg == arg_tunnel_overhead) {
            tunnel_overhead = parse_u64(value);
        } else if (arg == arg_tap) {
            tap_name = value;
        } else {
            return usage();
        }
    }
    if (underlay_mtu) {
        if (mtu || !tunnel_overhead || *underlay_mtu > UINT32_MAX ||
            *tunnel_overhead > UINT32_MAX) {
            return usage();
        }
        auto plan = net::plan_mtu(static_cast<std::uint32_t>(*underlay_mtu),
                                  static_cast<std::uint32_t>(*tunnel_overhead));
        if (!plan) {
            std::println(stderr, "ak-oar-net: underlay MTU {} with tunnel overhead {}: {}",
                         *underlay_mtu, *tunnel_overhead, net::to_string(plan.error()));
            return exit_usage;
        }
        std::println(stderr, "ak-oar-net: underlay MTU {}, tunnel {}: guest MTU {}",
                     plan->underlay_mtu, plan->tunnel_overhead, plan->guest_mtu);
        mtu = plan->guest_mtu;
    }
    if (socket_path.empty() || !nic_id || !mac || !mtu || *mtu > UINT16_MAX) {
        return usage();
    }
    const net::NicIdentity identity{.nic_id = net::geneve::NicId{*nic_id},
                                    .mac = *mac,
                                    .mtu = static_cast<std::uint16_t>(*mtu)};
    if (auto ok = net::validate(identity); !ok) {
        std::println(stderr, "ak-oar-net: bad identity: {}", net::to_string(ok.error()));
        return exit_usage;
    }

    const int tap_fd = tap_name.empty() ? -1 : open_tap(tap_name);
    if (!tap_name.empty() && tap_fd < 0) {
        std::println(stderr, "ak-oar-net: open TAP {}: {}", tap_name, std::strerror(errno));
        return EXIT_FAILURE;
    }
    const std::string log_name = "ak-oar-net[" + std::to_string(*nic_id) + "]";
    auto binding = ak::oar::vfu::VirtioBinding::create(socket_path, log_name);
    if (!binding) {
        std::println(stderr, "ak-oar-net: {}", binding.error());
        return EXIT_FAILURE;
    }
    TapSink sink{tap_fd};
    auto function = net::VirtioNetFunction::create({.identity = identity}, (*binding)->memory(),
                                                   **binding, sink);
    if (!function) {
        std::println(stderr, "ak-oar-net: {}", net::to_string(function.error()));
        return EXIT_FAILURE;
    }
    if (auto ok = (*binding)->bind((*function)->pci()); !ok) {
        std::println(stderr, "ak-oar-net: {}", ok.error());
        return EXIT_FAILURE;
    }

    std::println(stderr, "{}: waiting for client on {}", log_name, socket_path);
    // One byte spare, so an oversized TAP frame is refused rather than cut.
    std::vector<std::byte> rx((*function)->max_frame() + 1);
    bool attached = false;
    bool tx_pending = false;
    for (;;) {
        std::array<pollfd, 2> fds{};
        fds[poll_vfu] = {.fd = (*binding)->poll_fd(), .events = POLLIN, .revents = 0};
        fds[poll_tap] = {.fd = attached ? tap_fd : -1, .events = POLLIN, .revents = 0};
        if (::poll(fds.data(), fds.size(), tx_pending ? poll_now : poll_forever) < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::println(stderr, "{}: poll: {}", log_name, std::strerror(errno));
            return EXIT_FAILURE;
        }
        if (!attached) {
            auto a = (*binding)->attach();
            if (!a) {
                std::println(stderr, "{}: {}", log_name, a.error());
                return EXIT_FAILURE;
            }
            attached = *a;
            if (attached) {
                std::println(stderr, "{}: client attached", log_name);
            }
            continue;
        }
        if ((fds[poll_vfu].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            auto r = (*binding)->run();
            if (!r) {
                std::println(stderr, "{}: {}", log_name, r.error());
                return EXIT_FAILURE;
            }
            if (!*r) {
                std::println(stderr, "{}: client disconnected", log_name);
                attached = false;
                tx_pending = false;
                continue;
            }
        }
        if ((fds[poll_tap].revents & POLLIN) != 0) {
            // Drain what the TAP has; the guest takes what it has room for.
            for (;;) {
                const ssize_t n = ::read(tap_fd, rx.data(), rx.size());
                if (n <= 0) {
                    break;
                }
                static_cast<void>((*function)->deliver(
                    std::span<const std::byte>{rx}.first(static_cast<std::size_t>(n))));
            }
        }
        tx_pending = (*function)->pci().poll();
    }
}

// ---- Role mode ------------------------------------------------------------

namespace helm = ak::helm;

constexpr std::string_view arg_vtep = "--vtep";
constexpr std::string_view arg_server_id = "--server-id";
constexpr std::string_view arg_controller_key = "--controller-key";
constexpr std::string_view arg_sideband = "--sideband";
constexpr std::string_view arg_sideband_slot = "--sideband-slot";
constexpr std::string_view arg_sideband_key = "--sideband-key";
constexpr std::string_view arg_sideband_pin = "--sideband-pin";
constexpr std::string_view ether_prefix = "ether:";
constexpr std::string_view arg_addr = "--addr";
constexpr std::string_view arg_helm_addr = "--helm-addr";
constexpr std::string_view arg_eid = "--eid";
constexpr std::string_view arg_helm_eid = "--helm-eid";
constexpr std::string_view arg_function = "--function";
constexpr std::string_view arg_port = "--port";
constexpr std::string_view arg_source_ports = "--source-ports";
constexpr std::string_view arg_scope = "--scope";
constexpr std::string_view arg_metadata = "--metadata";
constexpr std::string_view arg_storage_target = "--storage-target";
constexpr std::string_view arg_edge = "--edge";
constexpr std::string_view arg_xdp_underlay = "--xdp-underlay";
constexpr std::string_view arg_uplink = "--uplink";
constexpr std::string_view arg_uplink_prefix = "--uplink-prefix";
constexpr std::string_view arg_uplink_gateway = "--uplink-gateway";
constexpr std::string_view arg_control_vlan = "--control-vlan";
constexpr std::string_view arg_control_function = "--control-function";
constexpr std::string_view arg_control_mac = "--control-mac";
constexpr std::string_view arg_control_addr = "--control-addr";
constexpr std::string_view arg_storage_port = "--storage-port";
constexpr std::string_view arg_storage_target_port = "--storage-target-port";
constexpr std::string_view arg_storage_rep = "--storage-rep";
constexpr std::string_view arg_guest_port = "--guest-port";
constexpr std::string_view arg_guest_port_io = "--guest-port-io";
constexpr std::size_t max_storage_ports = 8;  // hull's storage VMs
constexpr std::string_view arg_role_ca = "--role-ca";
constexpr std::string_view arg_role_cert = "--role-cert";
constexpr std::string_view arg_role_key = "--role-key";
constexpr std::string_view arg_frame_store = "--frame-store";
constexpr std::string_view role_log = "ak-oar-net";
constexpr std::size_t max_bdf_size = 12;  // dddd:bb:dd.f
constexpr std::uint64_t max_bus_addr = 0x7F;
constexpr std::uint64_t max_eid = 0xFE;
constexpr std::size_t key_hex_digits = 2 * ak::hull::ed25519_public_key_size;
constexpr std::size_t udp_budget = 64;
constexpr std::size_t outside_budget = 256;
constexpr std::size_t rep_budget = 64;          // a storage representor's frames a pass
constexpr std::size_t udp_buffer_size = 65536;  // any UDP payload, so none is cut
constexpr auto no_wait = std::chrono::milliseconds{0};

auto role_usage() -> int {
    std::println(
        stderr,
        "usage: {} {} ADDR {} N {} N [{} N] {} ID:HEX [...] {} PATH {} A {} A {} E {} E "
        "{} SOCKET [...] [{} P] [{} N] [{} IFINDEX] [{} TUN]\n"
        "       [--serial TEXT [--firmware TEXT]] [--cell-id N]\n"
        "       [--identity FILE: --server-id and --vtep from helm's identity file]\n"
        "       [--xdp-underlay IFNAME | --uplink IFNAME|vfio:BDF|dpdk:BDF [--uplink-prefix N]\n"
        "        [--uplink-gateway ADDR]\n"
        "        [--control-vlan N --control-function SOCKET [--control-mac MAC]]\n"
        "        [--storage-port VLAN:SOCKET | --storage-rep VLAN:REP,KIND[,...] ...\n"
        "         [--storage-target-port N]]]\n"
        "       [--guest-port REP,vf|REP,virtio-net,PF[.VF]|REP,veth,[NS:]IF ...\n"
        "        [--guest-port-io automatic|packet|xdp]] [--storage-target NETNS]\n"
        "       [{} ADDR {} FILE {} FILE {} FILE [{} HOST:PORT ...]]\n"
        "       (PATH may be ether:IFNAME with --sideband-slot N --sideband-key FILE\n"
        "        --sideband-pin FILE: the split placement's data card)\n"
        "       (or --edge CONFIG for the functions)\n"
        "   or: {} {} PATH {} ID {} MAC ({} N | {} N [{} N]) [{} IFNAME]",
        role_log, arg_vtep, arg_server_id, arg_underlay_mtu, arg_tunnel_overhead,
        arg_controller_key, arg_sideband, arg_addr, arg_helm_addr, arg_eid, arg_helm_eid,
        arg_function, arg_port, arg_source_ports, arg_scope, arg_metadata, arg_control_addr,
        arg_role_ca, arg_role_cert, arg_role_key, arg_frame_store, role_log, arg_socket, arg_nic_id,
        arg_mac, arg_mtu, arg_underlay_mtu, arg_tunnel_overhead, arg_tap);
    return exit_usage;
}

auto parse_bounded(std::string_view s, std::uint64_t max) -> std::optional<std::uint64_t> {
    auto v = parse_u64(s);
    return v && *v <= max ? v : std::nullopt;
}

auto parse_ipv6(std::string_view s) -> std::optional<net::Ipv6Address> {
    const std::string text{s};
    in6_addr a{};
    if (::inet_pton(AF_INET6, text.c_str(), &a) != 1) {
        return std::nullopt;
    }
    net::Ipv6Address out{};
    std::memcpy(out.data(), &a, out.size());
    return out;
}

// ID:HEX, the key in 64 hex digits.
auto parse_controller_key(std::string_view s) -> std::optional<ak::hull::ControllerKey> {
    const auto colon = s.find(':');
    if (colon == std::string_view::npos) {
        return std::nullopt;
    }
    auto id = parse_bounded(s.substr(0, colon), UINT16_MAX);
    const std::string_view hex = s.substr(colon + 1);
    if (!id || hex.size() != key_hex_digits) {
        return std::nullopt;
    }
    ak::hull::ControllerKey key{.id = static_cast<ak::hull::KeyId>(*id), .key = {}};
    for (std::size_t i = 0; i < key.key.size(); ++i) {
        const std::string_view pair = hex.substr(2 * i, 2);
        std::uint8_t b = 0;
        const auto [p, ec] = std::from_chars(pair.data(), pair.data() + pair.size(), b, base_hex);
        if (ec != std::errc{} || p != pair.data() + pair.size()) {
            return std::nullopt;
        }
        key.key[i] = std::byte{b};
    }
    return key;
}

// HOST:PORT, or [ADDR]:PORT for an IPv6 address.
auto parse_endpoint(std::string_view s) -> std::optional<net::FrameEndpoint> {
    const auto colon = s.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::nullopt;
    }
    auto host = s.substr(0, colon);
    if (host.front() == '[') {
        if (host.size() < 3 || host.back() != ']') {
            return std::nullopt;
        }
        host = host.substr(1, host.size() - 2);
    } else if (host.find(':') != std::string_view::npos) {
        return std::nullopt;  // an IPv6 address needs its brackets
    }
    auto port = parse_bounded(s.substr(colon + 1), UINT16_MAX);
    if (!port || *port == 0) {
        return std::nullopt;
    }
    return net::FrameEndpoint{.host = std::string{host}, .port = static_cast<std::uint16_t>(*port)};
}

// Parses `s` into `out` if it is a number no larger than `max`.
auto assign(std::uint64_t& out, std::string_view s, std::uint64_t max) -> bool {
    auto v = parse_bounded(s, max);
    if (v) {
        out = *v;
    }
    return v.has_value();
}

struct RoleOptions {
    std::optional<net::Ipv6Address> vtep;
    std::optional<std::uint64_t> server_id;
    std::optional<std::uint64_t> underlay_mtu;
    std::uint64_t tunnel_overhead{net::tunnel_overhead_budget};
    std::vector<ak::hull::ControllerKey> keys;
    std::optional<std::uint32_t> cell;  // --cell-id: trust this cell's keys
    std::string sideband;
    std::optional<std::uint64_t> sideband_slot;  // ether: helm's slot number
    std::string sideband_key;
    std::string sideband_pin;
    std::optional<std::uint64_t> addr;
    std::optional<std::uint64_t> helm_addr;
    std::optional<std::uint64_t> eid;
    std::optional<std::uint64_t> helm_eid;
    std::vector<std::string> functions;
    std::uint64_t port{net::geneve::udp_port};
    std::uint64_t source_ports{0};
    std::uint64_t scope{0};
    std::optional<std::string> metadata;        // the TUN's name
    std::optional<std::string> storage_target;  // a network namespace path
    std::optional<std::string> edge;            // the edge config file: edge mode
    std::optional<std::string> xdp_underlay;    // the underlay netdev for AF_XDP
    // --uplink: a netdev the role owns outright, with no kernel address,
    // vfio:BDF, a virtio-net function it drives through VFIO, or dpdk:BDF,
    // a NIC with a DPDK poll-mode driver: the role
    // answers neighbor discovery for the VTEP itself (kvm boards,
    // helm-kvm-guests task 8).
    std::optional<std::string> uplink;
    std::uint64_t uplink_prefix{64};
    std::optional<net::Ipv6Address> uplink_gateway;
    // --control-vlan: the helm guest's control port on a single-port host,
    // a function of the role's own bridged to that VLAN on the uplink
    // (task 9b).
    std::optional<std::uint16_t> control_vlan;
    std::optional<std::string> control_function;
    std::optional<net::MacAddress> control_mac;
    // --storage-port: a storage VM's network function on a VLAN of the
    // uplink (storage-vm-nvme task 5), served like the control port.
    // --storage-rep: on a BlueField-2 card, a host storage VM's network
    // function is a host function of the card's own (storage-vm-nvme task
    // 19d); its representor takes the place of the vfio-user socket.
    // Either way the port counts among the storage ports, in order given.
    struct StoragePort {
        std::uint16_t vlan{0};
        std::string socket;                             // --storage-port
        std::optional<net::GuestPortSpec> representor;  // --storage-rep
    };
    std::vector<StoragePort> storage_ports;
    // --storage-target-port: the storage port (1-based) whose storage VM
    // serves the storage target (storage-vm-nvme task 17).
    std::optional<std::size_t> storage_target_port;
    // --guest-port: guest NICs on card representors (dpu-profiles task 7).
    std::vector<net::GuestPortSpec> guest_ports;
    std::optional<net::edge::EdgeIo> guest_port_io;
    ak::helm::oar::RoleIdentity identity;  // --serial, --firmware, --drive-serial
    bool has_identity{false};
    // The bulk channel's identity (task 10): all or none.
    std::optional<net::Ipv6Address> control_addr;
    std::string control_text;  // as given, for the certificate's IP SAN
    std::string role_ca;
    std::string role_cert;
    std::string role_key;
    std::vector<net::FrameEndpoint> frame_stores;  // the bulk channel's (task 12)
};

auto read_text(const std::string& path) -> std::optional<std::string> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

auto parse_role(int argc, char** argv) -> std::optional<RoleOptions> {
    RoleOptions o;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (i + 1 >= argc) {
            return std::nullopt;
        }
        const std::string_view value{argv[++i]};
        if (arg == arg_vtep) {
            o.vtep = parse_ipv6(value);
        } else if (arg == arg_server_id) {
            o.server_id = parse_u64(value);
        } else if (arg == arg_underlay_mtu) {
            o.underlay_mtu = parse_bounded(value, UINT32_MAX);
        } else if (arg == arg_tunnel_overhead) {
            if (!assign(o.tunnel_overhead, value, UINT32_MAX)) {
                return std::nullopt;
            }
        } else if (const auto cell = ak::hull::parse_cell_option(arg, value, o.cell)) {
            if (!*cell) {
                return std::nullopt;
            }
        } else if (arg == arg_controller_key) {
            auto key = parse_controller_key(value);
            if (!key) {
                return std::nullopt;
            }
            o.keys.push_back(*key);
        } else if (arg == arg_sideband) {
            o.sideband = value;
        } else if (arg == arg_sideband_slot) {
            o.sideband_slot = parse_bounded(value, std::numeric_limits<std::uint8_t>::max());
        } else if (arg == arg_sideband_key) {
            o.sideband_key = value;
        } else if (arg == arg_sideband_pin) {
            o.sideband_pin = value;
        } else if (arg == arg_addr) {
            o.addr = parse_bounded(value, max_bus_addr);
        } else if (arg == arg_helm_addr) {
            o.helm_addr = parse_bounded(value, max_bus_addr);
        } else if (arg == arg_eid) {
            o.eid = parse_bounded(value, max_eid);
        } else if (arg == arg_helm_eid) {
            o.helm_eid = parse_bounded(value, max_eid);
        } else if (arg == arg_function) {
            o.functions.emplace_back(value);
        } else if (arg == arg_port) {
            if (!assign(o.port, value, UINT16_MAX)) {
                return std::nullopt;
            }
        } else if (arg == arg_source_ports) {
            if (!assign(o.source_ports, value, UINT16_MAX)) {
                return std::nullopt;
            }
        } else if (arg == arg_scope) {
            if (!assign(o.scope, value, UINT32_MAX)) {
                return std::nullopt;
            }
        } else if (arg == arg_edge) {
            if (value.empty()) {
                return std::nullopt;
            }
            o.edge = value;
        } else if (arg == arg_xdp_underlay) {
            if (value.empty() || value.size() >= IFNAMSIZ) {
                return std::nullopt;
            }
            o.xdp_underlay = value;
        } else if (arg == arg_uplink) {
            // A netdev name, or vfio:BDF / dpdk:BDF (tasks 8b, 8c).
            const bool pci = value.starts_with("vfio:") || value.starts_with("dpdk:");
            if (pci ? value.size() > 5 + max_bdf_size || value.size() == 5
                    : value.empty() || value.size() >= IFNAMSIZ) {
                return std::nullopt;
            }
            o.uplink = value;
        } else if (arg == arg_uplink_prefix) {
            auto v = parse_bounded(value, 128);
            if (!v || *v == 0) {
                return std::nullopt;
            }
            o.uplink_prefix = *v;
        } else if (arg == arg_uplink_gateway) {
            o.uplink_gateway = parse_ipv6(value);
            if (!o.uplink_gateway) {
                return std::nullopt;
            }
        } else if (arg == arg_control_vlan) {
            auto v = parse_bounded(value, net::max_vlan);
            if (!v || *v == 0) {
                return std::nullopt;
            }
            o.control_vlan = static_cast<std::uint16_t>(*v);
        } else if (arg == arg_control_function) {
            if (value.empty()) {
                return std::nullopt;
            }
            o.control_function = value;
        } else if (arg == arg_control_mac) {
            o.control_mac = parse_mac(value);
            if (!o.control_mac) {
                return std::nullopt;
            }
        } else if (arg == arg_storage_port) {
            const auto colon = value.find(':');
            if (colon == std::string::npos || colon + 1 == value.size() ||
                o.storage_ports.size() == max_storage_ports) {
                return std::nullopt;
            }
            auto v = parse_bounded(value.substr(0, colon), net::max_vlan);
            if (!v || *v == 0) {
                return std::nullopt;
            }
            o.storage_ports.push_back({.vlan = static_cast<std::uint16_t>(*v),
                                       .socket = std::string{value.substr(colon + 1)},
                                       .representor = std::nullopt});
        } else if (arg == arg_storage_rep) {
            if (!ak::host_storage_vm_built) {
                std::println(stderr, "{}: {}: {}", role_log, arg_storage_rep,
                             ak::host_storage_vm_off);
                return std::nullopt;
            }
            const auto colon = value.find(':');
            if (colon == std::string::npos || o.storage_ports.size() == max_storage_ports) {
                return std::nullopt;
            }
            auto v = parse_bounded(value.substr(0, colon), net::max_vlan);
            if (!v || *v == 0) {
                return std::nullopt;
            }
            auto spec = net::parse_guest_port_spec(value.substr(colon + 1));
            if (!spec) {
                std::println(stderr, "{}: {}: {}", role_log, arg_storage_rep, spec.error());
                return std::nullopt;
            }
            o.storage_ports.push_back(
                {.vlan = static_cast<std::uint16_t>(*v), .socket = {}, .representor = *spec});
        } else if (arg == arg_storage_target_port) {
            if (!ak::cardless_hosts_built && !ak::host_storage_vm_built) {
                // The target is a kvm host's storage VM, or a BlueField-2
                // host's (task 19d).
                std::println(stderr, "{}: {}: {} and {}", role_log, arg_storage_target_port,
                             ak::cardless_hosts_off, ak::host_storage_vm_off);
                return std::nullopt;
            }
            auto v = parse_bounded(value, max_storage_ports);
            if (!v || *v == 0) {
                return std::nullopt;
            }
            o.storage_target_port = static_cast<std::size_t>(*v);
        } else if (arg == arg_guest_port) {
            auto spec = net::parse_guest_port_spec(value);
            if (!spec) {
                std::println(stderr, "{}: {}: {}", role_log, arg_guest_port, spec.error());
                return std::nullopt;
            }
            o.guest_ports.push_back(std::move(*spec));
        } else if (arg == arg_guest_port_io) {
            if (value == "automatic") {
                o.guest_port_io = net::edge::EdgeIo::automatic;
            } else if (value == "packet") {
                o.guest_port_io = net::edge::EdgeIo::packet;
            } else if (value == "xdp") {
                o.guest_port_io = net::edge::EdgeIo::xdp;
            } else {
                return std::nullopt;
            }
        } else if (arg == arg_metadata) {
            if (value.empty() || value.size() >= IFNAMSIZ) {
                return std::nullopt;
            }
            o.metadata = value;
        } else if (arg == arg_storage_target) {
            if (value.empty() || !value.starts_with('/')) {
                return std::nullopt;
            }
            o.storage_target = value;
        } else if (const auto taken =
                       ak::helm::oar::parse_identity_option(arg, value, o.identity)) {
            if (!*taken) {
                return std::nullopt;
            }
            o.has_identity = true;
        } else if (arg == arg_control_addr) {
            o.control_addr = parse_ipv6(value);
            if (!o.control_addr) {
                return std::nullopt;
            }
            o.control_text = value;
        } else if (arg == arg_role_ca) {
            o.role_ca = value;
        } else if (arg == arg_role_cert) {
            o.role_cert = value;
        } else if (arg == arg_role_key) {
            o.role_key = value;
        } else if (arg == arg_frame_store) {
            auto e = parse_endpoint(value);
            if (!e) {
                return std::nullopt;
            }
            o.frame_stores.push_back(std::move(*e));
        } else {
            return std::nullopt;
        }
    }
    // An identity needs at least --serial.
    if (o.has_identity && !ak::helm::oar::valid_role_identity(o.identity)) {
        return std::nullopt;
    }
    const bool any_identity =
        o.control_addr || !o.role_ca.empty() || !o.role_cert.empty() || !o.role_key.empty();
    const bool all_identity =
        o.control_addr && !o.role_ca.empty() && !o.role_cert.empty() && !o.role_key.empty();
    if ((any_identity && !all_identity) || (!o.frame_stores.empty() && !all_identity)) {
        return std::nullopt;
    }
    if (!o.vtep || !o.server_id || *o.server_id == 0 || !o.underlay_mtu || o.keys.empty() ||
        o.sideband.empty() || !o.addr || !o.helm_addr || !o.eid || !o.helm_eid) {
        return std::nullopt;
    }
    // The card sideband: all three with ether:, none without; host roles
    // only (an edge server has no data card).
    const bool ether = o.sideband.starts_with(ether_prefix);
    const bool ether_opts = o.sideband_slot || !o.sideband_key.empty() || !o.sideband_pin.empty();
    if (ether ? (!o.sideband_slot || o.sideband_key.empty() || o.sideband_pin.empty() ||
                 o.sideband.size() == ether_prefix.size() || o.edge)
              : ether_opts) {
        return std::nullopt;
    }
    // A host role serves functions; an edge role serves none and no
    // metadata.
    if (o.edge ? (!o.functions.empty() || !o.guest_ports.empty() || o.metadata.has_value() ||
                  o.storage_target.has_value())
               : o.functions.empty() && o.guest_ports.empty()) {
        return std::nullopt;
    }
    if (o.guest_port_io && o.guest_ports.empty()) {
        return std::nullopt;
    }
    // Cell keys need root keys to certify them.
    if (o.cell && o.keys.empty()) {
        return std::nullopt;
    }
    // One underlay; the uplink's settings only with an uplink.
    if ((o.uplink && o.xdp_underlay) ||
        (!o.uplink && (o.uplink_gateway || o.uplink_prefix != 64))) {
        return std::nullopt;
    }
    // The control port is a VLAN on the uplink, and needs both halves.
    if (o.control_vlan.has_value() != o.control_function.has_value() ||
        (o.control_vlan && (!o.uplink || o.edge)) || (o.control_mac && !o.control_vlan)) {
        return std::nullopt;
    }
    // Storage ports too, each on a VLAN of its own.
    if (!o.storage_ports.empty() && (!o.uplink || o.edge)) {
        return std::nullopt;
    }
    // One storage target: the card's namespace or a storage VM.
    if (o.storage_target_port &&
        (*o.storage_target_port > o.storage_ports.size() || o.storage_target)) {
        return std::nullopt;
    }
    std::set<std::uint16_t> vlans;
    if (o.control_vlan) {
        vlans.insert(*o.control_vlan);
    }
    for (const auto& port : o.storage_ports) {
        if (!vlans.insert(port.vlan).second) {
            return std::nullopt;
        }
    }
    return o;
}

// One function's vfio-user context, bound once for the life of the role.
class VfuTransport final : public net::NetTransport {
public:
    explicit VfuTransport(std::unique_ptr<ak::oar::vfu::VirtioBinding> binding)
        : _binding{std::move(binding)} {}

    [[nodiscard]] auto memory() -> const ak::oar::virtio::GuestMemory& override {
        return _binding->memory();
    }
    [[nodiscard]] auto interrupts() -> ak::oar::virtio::InterruptSink& override {
        return *_binding;
    }
    [[nodiscard]] auto bind(ak::oar::virtio::PciFunction& function)
        -> std::expected<void, std::string> override {
        return _binding->bind(function);
    }

    [[nodiscard]] auto binding() -> ak::oar::vfu::VirtioBinding& { return *_binding; }
    bool attached{false};

private:
    std::unique_ptr<ak::oar::vfu::VirtioBinding> _binding;
};

class PeerLog final : public net::PeerObserver {
public:
    auto peer_changed(const net::Ipv6Address& vtep, net::PeerState state) -> void override {
        std::array<char, INET6_ADDRSTRLEN> text{};
        ::inet_ntop(AF_INET6, vtep.data(), text.data(), text.size());
        std::println(stderr, "{}: peer {} {}", role_log, text.data(), net::to_string(state));
    }
};

// The helm guest's control port (task 9b), and a storage VM's port
// (storage-vm-nvme task 5): a virtio-net function of the role's own,
// bridged by ControlPort to one VLAN on the uplink. It never joins the
// VSwitch, so nothing helm programs reaches it.
struct VlanPortSpec {
    std::uint16_t vlan{0};
    std::string socket;
    // A storage VM's function on a BlueField-2 host (task 19d): the
    // card's representor of it, opened as a guest port is. The card sets
    // the function's MAC, so the VM cannot choose one.
    std::optional<net::GuestPortSpec> representor;
    net::MacAddress mac{};
    std::string label;  // for logs: "control", "storage 1"
};

struct ControlFunction {
    std::unique_ptr<ak::oar::vfu::VirtioBinding> binding;
    std::unique_ptr<net::ControlPort> port;
    std::unique_ptr<net::VirtioNetFunction> function;
    std::unique_ptr<net::GuestPort> representor;  // in place of the three above
    bool attached{false};

    // Where frames for the VM go: the function, or the representor.
    [[nodiscard]] auto rx() noexcept -> net::RxPort& {
        if (representor) {
            return *representor;
        }
        return *function;
    }
};

// Its NIC ID only labels its frames inside oar-net; no tenant NIC has it.
constexpr net::geneve::NicId control_nic_id{0xFFFF'FFFF'FFFF'FFFEULL};

// A locally administered unicast MAC from the VTEP's last five bytes.
[[nodiscard]] auto control_mac_for(const net::Ipv6Address& vtep) -> net::MacAddress {
    net::MacAddress mac{};
    mac[0] = std::byte{0x02};
    constexpr std::size_t tail = 5;
    std::copy_n(vtep.end() - tail, tail, mac.begin() + 1);
    return mac;
}

// The ports the options name: the control port first, then the storage
// VMs', whose MACs differ from the control port's in their first byte
// (still locally administered unicast).
auto vlan_port_specs(const RoleOptions& opts) -> std::vector<VlanPortSpec> {
    std::vector<VlanPortSpec> out;
    const auto base = control_mac_for(*opts.vtep);
    if (opts.control_vlan) {
        out.push_back({.vlan = *opts.control_vlan,
                       .socket = *opts.control_function,
                       .representor = std::nullopt,
                       .mac = opts.control_mac.value_or(base),
                       .label = "control"});
    }
    for (std::size_t i = 0; i < opts.storage_ports.size(); ++i) {
        auto mac = base;
        mac[0] = std::byte{static_cast<std::uint8_t>(0x02U + (4U * (i + 1)))};
        const auto& port = opts.storage_ports[i];
        out.push_back({.vlan = port.vlan,
                       .socket = port.socket.empty() ? port.representor->representor : port.socket,
                       .representor = port.representor,
                       .mac = mac,
                       .label = std::format("storage {}", i + 1)});
    }
    return out;
}

auto open_control_function(const RoleOptions& opts, const VlanPortSpec& spec,
                           net::DatagramEndpoint& underlay, ak::helm::CommandRunner& runner)
    -> std::expected<std::unique_ptr<ControlFunction>, std::string> {
    auto* uplink = dynamic_cast<net::UplinkEndpoint*>(&underlay);
    if (uplink == nullptr) {
        return std::unexpected("a VLAN port needs --uplink");
    }
    auto c = std::make_unique<ControlFunction>();
    if (spec.representor) {
        // The storage VM's own MAC, set from the card before its first
        // frame, then the representor bridged to the VLAN like a function.
        const auto mtu = static_cast<std::uint16_t>(*opts.underlay_mtu);
        auto opened = net::open_guest_port(
            *spec.representor, opts.guest_port_io.value_or(net::edge::EdgeIo::automatic), mtu,
            runner);
        if (!opened) {
            return std::unexpected(opened.error());
        }
        c->representor = std::move(opened->port);
        if (auto ok = c->representor->control().set_mac(spec.mac); !ok) {
            return std::unexpected(
                std::format("MAC {}: {}", net::format_mac(spec.mac), ok.error()));
        }
        c->port = std::make_unique<net::ControlPort>(*uplink, spec.vlan);
        c->port->attach(*c->representor);
        c->attached = true;
        return c;
    }
    auto b = ak::oar::vfu::VirtioBinding::create(spec.socket,
                                                 std::format("{}[{}]", role_log, spec.label));
    if (!b) {
        return std::unexpected(b.error());
    }
    c->binding = std::move(*b);
    c->port = std::make_unique<net::ControlPort>(*uplink, spec.vlan);
    auto fn = net::VirtioNetFunction::create(
        {.identity = {.nic_id = control_nic_id,
                      .mac = spec.mac,
                      .mtu = static_cast<std::uint16_t>(*opts.underlay_mtu)}},
        c->binding->memory(), *c->binding, *c->port);
    if (!fn) {
        return std::unexpected(std::string{net::to_string(fn.error())});
    }
    c->function = std::move(*fn);
    c->port->attach(*c->function);
    if (auto ok = c->binding->bind(c->function->pci()); !ok) {
        return std::unexpected(ok.error());
    }
    return c;
}

// The role's underlay (design "Packet I/O"): kernel UDP sockets, or with
// --xdp-underlay AF_XDP on that netdev, the sockets kept as its fallback
// for neighbors the kernel has not resolved yet.
auto open_underlay(const RoleOptions& opts)
    -> std::expected<std::unique_ptr<net::DatagramEndpoint>, std::string> {
    if (opts.uplink) {
        // vfio:BDF is a virtio-net function the role drives itself
        // (task 8b), dpdk:BDF a NIC with a DPDK poll-mode driver (8c);
        // anything else is a netdev, AF_XDP else AF_PACKET.
        constexpr std::string_view dpdk_prefix = "dpdk:";
        constexpr std::string_view vfio_prefix = "vfio:";
        std::unique_ptr<net::UplinkPort> port;
        std::string description;
        if (opts.uplink->starts_with(vfio_prefix)) {
            auto up = net::open_vfio_virtio_uplink(opts.uplink->substr(vfio_prefix.size()));
            if (!up) {
                return std::unexpected(std::format("uplink {}: {}", *opts.uplink, up.error()));
            }
            description =
                std::format("virtio-net over VFIO, {} entries a ring", (*up)->queue_size());
            port = std::move(*up);
        } else if (opts.uplink->starts_with(dpdk_prefix)) {
            const std::string pci = opts.uplink->substr(dpdk_prefix.size());
            if (auto eal = net::init_dpdk(net::dpdk_args_for(pci)); !eal) {
                return std::unexpected(std::format("uplink {}: {}", *opts.uplink, eal.error()));
            }
            auto up = net::VfioPmdUplink::create({.device = pci});
            if (!up) {
                return std::unexpected(std::format("uplink {}: {}", *opts.uplink, up.error()));
            }
            description = "DPDK poll-mode driver, polled every pass";
            port = std::move(*up);
        } else {
            // helm's and the storage VMs' VLANs arrive tagged on the
            // uplink, and no VLAN device registers their VIDs with the NIC
            // (net::set_promiscuous). A BlueField's uplink representor
            // filters no VLANs; a NIC that does passes them all this way.
            // AF_XDP's program must hand them to the role as well: by
            // default it leaves tagged frames to the kernel, which has no
            // VLAN device to take them (harbor run 12).
            const bool vlan_ports = opts.control_vlan || !opts.storage_ports.empty();
            if (vlan_ports) {
                if (auto ok = net::set_promiscuous(*opts.uplink); !ok) {
                    return std::unexpected(std::format("uplink {}: {}", *opts.uplink, ok.error()));
                }
            }
            auto opened = net::edge::open_frame_port(*opts.uplink, net::edge::EdgeIo::automatic, 0,
                                                     vlan_ports);
            if (!opened) {
                return std::unexpected(std::format("uplink {}: {}", *opts.uplink, opened.error()));
            }
            description = std::move(opened->description);
            port = std::move(opened->port);
        }
        auto ep = net::UplinkEndpoint::create(
            std::move(port), {.vtep = *opts.vtep,
                              .prefix = static_cast<std::uint8_t>(opts.uplink_prefix),
                              .gateway = opts.uplink_gateway,
                              .port = static_cast<std::uint16_t>(opts.port),
                              .source_port_base = net::flow_port_base,
                              .source_ports = static_cast<std::uint16_t>(opts.source_ports),
                              .mtu = static_cast<std::size_t>(*opts.underlay_mtu)});
        if (!ep) {
            return std::unexpected(std::format("uplink {}: {}", *opts.uplink, ep.error()));
        }
        std::println(stderr, "{}: underlay on uplink {} ({}), neighbors answered here", role_log,
                     *opts.uplink, description);
        return std::unique_ptr<net::DatagramEndpoint>{std::move(*ep)};
    }
    auto udp =
        net::UdpEndpoint::create({.bind = *opts.vtep,
                                  .port = static_cast<std::uint16_t>(opts.port),
                                  .scope_id = static_cast<std::uint32_t>(opts.scope),
                                  .source_port_base = net::flow_port_base,
                                  .source_ports = static_cast<std::uint16_t>(opts.source_ports)});
    if (!udp) {
        return std::unexpected(udp.error());
    }
    if (!opts.xdp_underlay) {
        return std::unique_ptr<net::DatagramEndpoint>{std::move(*udp)};
    }
    net::XdpEndpointConfig config;
    config.interface = *opts.xdp_underlay;
    config.vtep = *opts.vtep;
    config.port = static_cast<std::uint16_t>(opts.port);
    config.source_port_base = net::flow_port_base;
    config.source_ports = static_cast<std::uint16_t>(opts.source_ports);
    auto xdp = net::XdpEndpoint::create(config, std::move(*udp));
    if (!xdp) {
        return std::unexpected(std::format("AF_XDP on {}: {}", *opts.xdp_underlay, xdp.error()));
    }
    std::println(stderr, "{}: underlay AF_XDP on {}, {}, {} mode", role_log, *opts.xdp_underlay,
                 (*xdp)->socket().zero_copy() ? "zero-copy" : "copy",
                 (*xdp)->driver_mode() ? "driver" : "generic");
    return std::unique_ptr<net::DatagramEndpoint>{std::move(*xdp)};
}

auto remove_stale_socket(const std::string& path) -> void {
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
        std::filesystem::remove(path);
    }
}

// The bulk channel's identity and frame stores (fleet-scale-networking
// tasks 10, 12 and 19), for a host role (NetRole) or an edge role
// (EdgeRole): opens the role identity, hands the role a certificate that
// already passes, and installs the enrollment that renews it. `identity`
// and `enrollment` must outlive the role. False (and a message) if the
// identity cannot be opened.
template<typename BulkRole>
auto start_bulk_channel(const RoleOptions& opts, BulkRole& role, helm::oar::Role kind,
                        std::optional<ak::tls::RoleIdentity>& identity,
                        std::optional<helm::RoleEnrollment>& enrollment) -> bool {
    if (!opts.control_addr) {
        return true;
    }
    const auto ca = read_text(opts.role_ca);
    if (!ca) {
        std::println(stderr, "{}: cannot read {}", role_log, opts.role_ca);
        return false;
    }
    auto opened = ak::tls::RoleIdentity::open({.key_path = opts.role_key,
                                               .cert_path = opts.role_cert,
                                               .ca_pem = *ca,
                                               .server_id = *opts.server_id,
                                               .common_name = "oar-net",
                                               .addresses = {opts.control_text}});
    if (!opened) {
        std::println(stderr, "{}: role identity: {}", role_log, ak::tls::to_string(opened.error()));
        return false;
    }
    identity = std::move(*opened);
    if (auto cfg = identity->config(ak::tls::Role::client)) {
        role.set_bulk_tls(*cfg);
    } else {
        std::println(stderr, "{}: no role certificate yet: waiting for enrollment", role_log);
    }
    enrollment.emplace(*identity, kind, ak::tls::Role::client, [&role](const ak::tls::Config& cfg) {
        role.set_bulk_tls(cfg);
        std::println(stderr, "{}: role certificate installed", role_log);
        return true;
    });
    role.set_enrollment(*enrollment);
    if (!opts.frame_stores.empty()) {
        net::BulkFetchConfig bulk;
        bulk.endpoints = opts.frame_stores;
        role.set_bulk_channel(std::move(bulk));
        std::println(stderr, "{}: bulk channel: {} frame store(s)", role_log,
                     opts.frame_stores.size());
    }
    return true;
}

auto run_role(const RoleOptions& opts) -> int {
    auto plan = net::plan_mtu(static_cast<std::uint32_t>(*opts.underlay_mtu),
                              static_cast<std::uint32_t>(opts.tunnel_overhead));
    if (!plan) {
        std::println(stderr, "{}: underlay MTU {} with tunnel overhead {}: {}", role_log,
                     *opts.underlay_mtu, opts.tunnel_overhead, net::to_string(plan.error()));
        return exit_usage;
    }
    auto keys = ak::hull::make_controller_verifier(opts.keys, opts.cell);
    if (!keys) {
        std::println(stderr, "{}: controller keys: {}", role_log,
                     ak::hull::to_string(keys.error()));
        return exit_usage;
    }
    auto verifier = std::make_shared<ak::hull::SignatureVerifier>(std::move(*keys));

    auto opened_underlay = open_underlay(opts);
    if (!opened_underlay) {
        std::println(stderr, "{}: underlay: {}", role_log, opened_underlay.error());
        return EXIT_FAILURE;
    }
    auto udp = std::move(*opened_underlay);
    const auto specs = vlan_port_specs(opts);
    std::vector<std::unique_ptr<ControlFunction>> vlan_ports;
    ak::helm::SpawnRunner runner;
    for (const auto& spec : specs) {
        auto c = open_control_function(opts, spec, *udp, runner);
        if (!c) {
            std::println(stderr, "{}: {} port: {}", role_log, spec.label, c.error());
            return EXIT_FAILURE;
        }
        vlan_ports.push_back(std::move(*c));
        std::println(stderr, "{}: {} port on VLAN {} at {}{}", role_log, spec.label, spec.vlan,
                     spec.socket, spec.representor ? " (representor)" : "");
    }

    std::vector<std::unique_ptr<VfuTransport>> transports;
    std::vector<net::NetTransport*> raw;
    for (std::size_t i = 0; i < opts.functions.size(); ++i) {
        auto b = ak::oar::vfu::VirtioBinding::create(opts.functions[i],
                                                     std::format("{}[fn {}]", role_log, i));
        if (!b) {
            std::println(stderr, "{}: function {}: {}", role_log, i, b.error());
            return EXIT_FAILURE;
        }
        transports.push_back(std::make_unique<VfuTransport>(std::move(*b)));
        raw.push_back(transports.back().get());
    }
    // Guest ports on representors (dpu-profiles task 7), after the
    // functions in number.
    std::vector<std::unique_ptr<net::GuestPort>> guest_ports;
    std::vector<net::GuestPort*> raw_ports;
    for (const auto& spec : opts.guest_ports) {
        auto p =
            net::open_guest_port(spec, opts.guest_port_io.value_or(net::edge::EdgeIo::automatic),
                                 plan->guest_mtu, runner);
        if (!p) {
            std::println(stderr, "{}: guest port {}: {}", role_log, spec.representor, p.error());
            return EXIT_FAILURE;
        }
        std::println(stderr, "{}: function {}: {}", role_log, transports.size() + raw_ports.size(),
                     p->description);
        guest_ports.push_back(std::move(p->port));
        raw_ports.push_back(guest_ports.back().get());
    }
    PeerLog peer_log;
    const bool tunnel = opts.tunnel_overhead != 0;
    std::optional<net::NetRoleConfig::Metadata> metadata;
    if (opts.metadata) {
        auto tun = net::open_metadata_tun(*opts.metadata);
        if (!tun) {
            std::println(stderr, "{}: metadata TUN {}: {}", role_log, *opts.metadata, tun.error());
            return EXIT_FAILURE;
        }
        auto listener = net::open_metadata_listener();
        if (!listener) {
            ::close(tun->fd);
            std::println(stderr, "{}: metadata listener: {}", role_log, listener.error());
            return EXIT_FAILURE;
        }
        metadata = net::NetRoleConfig::Metadata{.tun_fd = tun->fd, .listen_fd = *listener};
        std::println(stderr, "{}: metadata service on {}{}", role_log, *opts.metadata,
                     tun->ipv6 ? "" : " (IPv4 only)");
    }
    int storage_tun = -1;
    if (opts.storage_target) {
        auto tun = net::open_storage_tun(*opts.storage_target);
        if (!tun) {
            std::println(stderr, "{}: storage target in {}: {}", role_log, *opts.storage_target,
                         tun.error());
            return EXIT_FAILURE;
        }
        storage_tun = tun->fd;
        std::println(stderr, "{}: storage target in {}{}", role_log, *opts.storage_target,
                     tun->ipv6 ? "" : " (IPv4 only)");
    }
    // A storage port's VM serving the target (storage-vm-nvme task 17):
    // its port comes after the control port among the VLAN ports.
    std::optional<net::NetRoleConfig::StorageVm> storage_vm;
    ControlFunction* target_port = nullptr;
    if (opts.storage_target_port) {
        const std::size_t at = (opts.control_vlan ? 1U : 0U) + *opts.storage_target_port - 1;
        target_port = vlan_ports[at].get();
        storage_vm = net::NetRoleConfig::StorageVm{
            .gateway = net::storage_gateway_mac(control_mac_for(*opts.vtep)),
            .function = specs[at].mac};
    }
    auto role = net::NetRole::create(
        {.vtep = *opts.vtep,
         .server_id = *opts.server_id,
         // The sideband EID is unique among this server's boards, so
         // placeholder MACs are too (net_role.hpp).
         .placeholder_board = static_cast<std::uint8_t>(*opts.eid),
         .mtu = *plan,
         .queue_size = net::NetParams{}.queue_size,
         .tx_budget = net::NetParams{}.tx_budget,
         .vtep_config = {},
         .tunnel = tunnel ? std::optional<net::TunnelConfig>{net::TunnelConfig{}} : std::nullopt,
         .mtu_grace = {},
         .clock = {},
         .metadata = metadata,
         .storage_tun_fd = storage_tun,
         .storage_vm = storage_vm},
        raw,
        [verifier](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                   std::uint16_t key_id) { return verifier->verify(msg, sig, key_id).has_value(); },
        *udp, &peer_log, raw_ports);
    if (!role) {
        std::println(stderr, "{}: {}", role_log, role.error());
        return EXIT_FAILURE;
    }
    if (target_port != nullptr) {
        auto* target = (*role)->storage_vm_target();
        target->attach(target_port->rx());
        target_port->port->set_intercept(
            [target](std::span<const std::byte> frame) { return target->from_storage_vm(frame); });
        std::println(stderr, "{}: storage target in storage VM {}", role_log,
                     *opts.storage_target_port);
    }
    if (opts.has_identity) {
        (*role)->set_identity(opts.identity);
    }
    if (verifier && opts.cell) {
        (*role)->set_cell_key_sink(ak::hull::cell_key_sink(verifier));
    }
    // The bulk channel's client identity (task 10).
    std::optional<ak::tls::RoleIdentity> identity;
    std::optional<helm::RoleEnrollment> enrollment;
    if (!start_bulk_channel(opts, **role, helm::oar::Role::net, identity, enrollment)) {
        return EXIT_FAILURE;
    }

    const helm::LinkConfig link{.address = {.local_addr = static_cast<std::uint8_t>(*opts.addr),
                                            .peer_addr = static_cast<std::uint8_t>(*opts.helm_addr),
                                            .local_eid = static_cast<std::uint8_t>(*opts.eid),
                                            .peer_eid = static_cast<std::uint8_t>(*opts.helm_eid)},
                                .mtu = helm::mctp::baseline_mtu,
                                .timeout = {}};
    std::unique_ptr<helm::SocketBinding> sideband;
    std::unique_ptr<helm::OarEndpoint> endpoint;
    // The split placement's data card (task 12): one session over the
    // card port for the life of the process, which re-keys by itself.
    std::unique_ptr<helm::EthernetSideband> ether;
    std::optional<helm::FilePin> pin;
    std::unique_ptr<helm::SocketListener> listener;
    if (opts.sideband.starts_with(ether_prefix)) {
        auto key = helm::load_sideband_key(opts.sideband_key);
        if (!key) {
            std::println(stderr, "{}: {}: {}", role_log, arg_sideband_key, key.error());
            return EXIT_FAILURE;
        }
        pin.emplace(opts.sideband_pin);
        auto e = helm::EthernetSideband::open(
            opts.sideband.substr(ether_prefix.size()), helm::sideband_frame::Role::data,
            static_cast<std::uint8_t>(*opts.sideband_slot), *key,
            [&pin](const helm::sideband_frame::PublicKey& k) { return pin->accept(k); });
        if (!e) {
            std::println(stderr, "{}: {}: {}", role_log, opts.sideband, helm::to_string(e.error()));
            return EXIT_FAILURE;
        }
        ether = std::move(*e);
        endpoint = std::make_unique<helm::OarEndpoint>(*ether, link);
    } else {
        remove_stale_socket(opts.sideband);
        auto bound = helm::SocketListener::bind(opts.sideband);
        if (!bound) {
            std::println(stderr, "{}: listen on {}: {}", role_log, opts.sideband,
                         helm::to_string(bound.error()));
            return EXIT_FAILURE;
        }
        listener = std::move(*bound);
    }
    bool ether_open = false;
    std::println(stderr,
                 "{}: {} function(s), guest MTU {} (underlay {}, tunnel {}), {}, sideband {}",
                 role_log, transports.size() + raw_ports.size(), plan->guest_mtu,
                 plan->underlay_mtu, plan->tunnel_overhead,
                 tunnel ? "WireGuard, waiting for keys from helm" : "no tunnel", opts.sideband);

    std::vector<std::byte> datagram(udp_buffer_size);
    auto next_tick = net::VtepClock::now();
    bool more = false;
    for (;;) {
        // [0] the sideband (or its listener), [1] the underlay, then one
        // entry per VLAN port and one per function.
        const std::size_t fixed = 2 + vlan_ports.size();
        std::vector<pollfd> fds(fixed + transports.size());
        for (std::size_t i = 0; i < vlan_ports.size(); ++i) {
            const auto& c = *vlan_ports[i];
            fds[2 + i] = {.fd = c.representor ? c.representor->poll_fd() : c.binding->poll_fd(),
                          .events = POLLIN,
                          .revents = 0};
        }
        fds[0] = {.fd = ether      ? ether->fd()
                        : sideband ? sideband->fd()
                                   : listener->fd(),
                  .events = POLLIN,
                  .revents = 0};
        fds[1] = {.fd = udp->poll_fd(), .events = POLLIN, .revents = 0};
        for (std::size_t i = 0; i < transports.size(); ++i) {
            fds[i + fixed] = {
                .fd = transports[i]->binding().poll_fd(), .events = POLLIN, .revents = 0};
        }
        (*role)->guest_poll_fds(fds);  // after the rest: read by poll() below
        (*role)->metadata_poll_fds(fds);
        (*role)->bulk_poll_fds(fds);
        const auto wait =
            std::chrono::ceil<std::chrono::milliseconds>(next_tick - net::VtepClock::now());
        int timeout = more || udp->poll_fd() < 0
                          ? poll_now
                          : static_cast<int>(std::max<std::int64_t>(0, wait.count()));
        if (ether && !ether->binding().open()) {
            // Hellos go out on time until helm answers.
            timeout = std::min<int>(
                timeout,
                static_cast<int>(helm::EthernetSidebandBinding::default_hello_interval.count()));
        }
        if (::poll(fds.data(), fds.size(), timeout) < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::println(stderr, "{}: poll: {}", role_log, std::strerror(errno));
            return EXIT_FAILURE;
        }
        const auto now = net::VtepClock::now();

        if (ether) {
            // Every pass: frames, and the hello while no session is open.
            while (endpoint->serve_one(**role, no_wait)) {
            }
            if (ether->binding().open() != ether_open) {
                ether_open = ether->binding().open();
                std::println(stderr, "{}: helm sideband on {}: {}", role_log, opts.sideband,
                             ether_open ? "session open" : "session closed");
            }
        } else if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (!sideband) {
                auto accepted = listener->accept(no_wait);
                if (accepted) {
                    sideband = std::move(*accepted);
                    endpoint = std::make_unique<helm::OarEndpoint>(*sideband, link);
                    std::println(stderr, "{}: helm connected", role_log);
                }
            } else {
                for (;;) {
                    auto r = endpoint->serve_one(**role, no_wait);
                    if (r) {
                        continue;
                    }
                    if (r.error() != helm::BindingError::timed_out) {
                        std::println(stderr, "{}: helm sideband: {}", role_log,
                                     helm::to_string(r.error()));
                        endpoint.reset();
                        sideband.reset();
                    }
                    break;
                }
            }
        }

        bool underlay_more = false;
        // A poll-mode underlay (task 8c) has no fd: it is read every pass.
        if (udp->poll_fd() < 0 || (fds[1].revents & POLLIN) != 0) {
            underlay_more = (*role)->pump(*udp, datagram, udp_budget, now) == udp_budget;
        }

        bool control_more = false;
        for (std::size_t i = 0; i < vlan_ports.size(); ++i) {
            auto& control = vlan_ports[i];
            const auto& label = specs[i].label;
            if (control->representor) {
                // What the storage VM sent, onto its VLAN; the uplink's
                // frames for it reach the representor through the port.
                control_more = control->representor->pump(*control->port, control_nic_id,
                                                          rep_budget) == rep_budget ||
                               control_more;
                continue;
            }
            if (!control->attached) {
                auto at = control->binding->attach();
                if (!at) {
                    std::println(stderr, "{}: {} port: {}", role_log, label, at.error());
                    return EXIT_FAILURE;
                }
                control->attached = *at;
                continue;
            }
            if ((fds[2 + i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                auto ran = control->binding->run();
                if (!ran) {
                    std::println(stderr, "{}: {} port: {}", role_log, label, ran.error());
                    return EXIT_FAILURE;
                }
                control->attached = *ran;
            }
            control_more = (control->attached && control->function->pci().poll()) || control_more;
        }

        for (std::size_t i = 0; i < transports.size(); ++i) {
            VfuTransport& t = *transports[i];
            if (!t.attached) {
                auto a = t.binding().attach();
                if (!a) {
                    std::println(stderr, "{}: function {}: {}", role_log, i, a.error());
                    return EXIT_FAILURE;
                }
                t.attached = *a;
                continue;
            }
            if ((fds[i + fixed].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                auto r = t.binding().run();
                if (!r) {
                    std::println(stderr, "{}: function {}: {}", role_log, i, r.error());
                    return EXIT_FAILURE;
                }
                t.attached = *r;
            }
        }
        if (now >= next_tick) {
            next_tick = (*role)->tick(now);
        }
        udp->flush();
        more = (*role)->poll() || underlay_more || control_more;
        for (auto& c : vlan_ports) {
            if (c->representor) {
                c->representor->flush();
            }
        }
    }
}

// Edge mode: the sideband, the underlay and the outside port on one thread.
auto run_edge(const RoleOptions& opts) -> int {
    auto edge_config = net::edge::load_edge_config(*opts.edge);
    if (!edge_config) {
        std::println(stderr, "{}: {}", role_log, edge_config.error());
        return exit_usage;
    }
    auto plan = net::plan_mtu(static_cast<std::uint32_t>(*opts.underlay_mtu),
                              static_cast<std::uint32_t>(opts.tunnel_overhead));
    if (!plan) {
        std::println(stderr, "{}: underlay MTU {} with tunnel overhead {}: {}", role_log,
                     *opts.underlay_mtu, opts.tunnel_overhead, net::to_string(plan.error()));
        return exit_usage;
    }
    auto keys = ak::hull::SignatureVerifier::create(opts.keys);
    if (!keys) {
        std::println(stderr, "{}: controller keys: {}", role_log,
                     ak::hull::to_string(keys.error()));
        return exit_usage;
    }
    auto verifier = std::make_shared<ak::hull::SignatureVerifier>(std::move(*keys));
    auto opened_underlay = open_underlay(opts);
    if (!opened_underlay) {
        std::println(stderr, "{}: underlay: {}", role_log, opened_underlay.error());
        return EXIT_FAILURE;
    }
    auto udp = std::move(*opened_underlay);
    auto opened =
        net::edge::open_frame_port(edge_config->interface, edge_config->io, edge_config->queue);
    if (!opened) {
        std::println(stderr, "{}: outside port {}: {}", role_log, edge_config->interface,
                     opened.error());
        return EXIT_FAILURE;
    }
    std::println(stderr, "{}: outside port {}: {}", role_log, edge_config->interface,
                 opened->description);
    auto port = std::move(opened->port);
    PeerLog peer_log;
    const bool tunnel = opts.tunnel_overhead != 0;
    const auto interface = edge_config->interface;
    auto role = net::edge::EdgeRole::create(
        {.vtep = *opts.vtep,
         .server_id = *opts.server_id,
         .mtu = *plan,
         .vtep_config = {},
         .tunnel = tunnel ? std::optional<net::TunnelConfig>{net::TunnelConfig{}} : std::nullopt,
         .edge = std::move(*edge_config),
         .outside_mac = port->mac(),
         .clock = {},
         .epoch = 0},
        [verifier](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                   std::uint16_t key_id) { return verifier->verify(msg, sig, key_id).has_value(); },
        *udp, *port, &peer_log);
    if (!role) {
        std::println(stderr, "{}: {}", role_log, role.error());
        return EXIT_FAILURE;
    }
    if (opts.has_identity) {
        (*role)->set_identity(opts.identity);
    }
    std::optional<ak::tls::RoleIdentity> identity;
    std::optional<helm::RoleEnrollment> enrollment;
    if (!start_bulk_channel(opts, **role, helm::oar::Role::edge, identity, enrollment)) {
        return EXIT_FAILURE;
    }
    remove_stale_socket(opts.sideband);
    auto listener = helm::SocketListener::bind(opts.sideband);
    if (!listener) {
        std::println(stderr, "{}: listen on {}: {}", role_log, opts.sideband,
                     helm::to_string(listener.error()));
        return EXIT_FAILURE;
    }
    const helm::LinkConfig link{.address = {.local_addr = static_cast<std::uint8_t>(*opts.addr),
                                            .peer_addr = static_cast<std::uint8_t>(*opts.helm_addr),
                                            .local_eid = static_cast<std::uint8_t>(*opts.eid),
                                            .peer_eid = static_cast<std::uint8_t>(*opts.helm_eid)},
                                .mtu = helm::mctp::baseline_mtu,
                                .timeout = {}};
    std::unique_ptr<helm::SocketBinding> sideband;
    std::unique_ptr<helm::OarEndpoint> endpoint;
    std::println(stderr, "{}: edge on {}, inner MTU {} (underlay {}, tunnel {}), {}, sideband {}",
                 role_log, interface, plan->guest_mtu, plan->underlay_mtu, plan->tunnel_overhead,
                 tunnel ? "WireGuard, waiting for keys from helm" : "no tunnel", opts.sideband);

    std::vector<std::byte> datagram(udp_buffer_size);
    auto next_tick = net::VtepClock::now();
    bool more = false;
    for (;;) {
        std::vector<pollfd> fds{pollfd{.fd = sideband ? sideband->fd() : (*listener)->fd(),
                                       .events = POLLIN,
                                       .revents = 0},
                                pollfd{.fd = udp->poll_fd(), .events = POLLIN, .revents = 0},
                                pollfd{.fd = port->poll_fd(), .events = POLLIN, .revents = 0}};
        (*role)->bulk_poll_fds(fds);  // after the rest: served by poll() below
        const auto wait =
            std::chrono::ceil<std::chrono::milliseconds>(next_tick - net::VtepClock::now());
        const int timeout = more || udp->poll_fd() < 0
                                ? poll_now
                                : static_cast<int>(std::max<std::int64_t>(0, wait.count()));
        if (::poll(fds.data(), fds.size(), timeout) < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::println(stderr, "{}: poll: {}", role_log, std::strerror(errno));
            return EXIT_FAILURE;
        }
        const auto now = net::VtepClock::now();
        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (!sideband) {
                auto accepted = (*listener)->accept(no_wait);
                if (accepted) {
                    sideband = std::move(*accepted);
                    endpoint = std::make_unique<helm::OarEndpoint>(*sideband, link);
                    std::println(stderr, "{}: helm connected", role_log);
                }
            } else {
                for (;;) {
                    auto r = endpoint->serve_one(**role, no_wait);
                    if (r) {
                        continue;
                    }
                    if (r.error() != helm::BindingError::timed_out) {
                        std::println(stderr, "{}: helm sideband: {}", role_log,
                                     helm::to_string(r.error()));
                        endpoint.reset();
                        sideband.reset();
                    }
                    break;
                }
            }
        }
        bool busy = false;
        if (udp->poll_fd() < 0 || (fds[1].revents & POLLIN) != 0) {
            busy = (*role)->pump(*udp, datagram, udp_budget, now) == udp_budget;
        }
        // The kernel hands receive blocks over on its own timer, so walk
        // the ring every pass, not only when poll says so.
        const auto outside = port->receive(
            outside_budget, [&](std::span<std::byte> frame) { (*role)->outside(frame, now); });
        busy = busy || outside == outside_budget;
        port->flush();
        if (now >= next_tick) {
            next_tick = (*role)->tick(now);
            port->flush();
        }
        busy = (*role)->poll() != 0 || busy;
        udp->flush();
        more = busy;
    }
}

}  // namespace

auto main(int argc, char** argv) -> int {
    // --socket selects the standalone single-NIC mode; anything else is the role.
    for (int i = 1; i < argc; ++i) {
        if (std::string_view{argv[i]} == arg_socket) {
            return run_standalone(argc, argv);
        }
    }
    // A fleet's shared card image names no server: --identity FILE takes
    // --server-id and --vtep from what helm wrote once it knew
    // (common/identity_file.hpp).
    auto args = ak::identity_argv({argv, static_cast<std::size_t>(argc)}, role_log, arg_server_id,
                                  arg_vtep);
    if (!args) {
        std::println(stderr, "{}: {}", role_log, args.error());
        return exit_usage;
    }
    auto av = ak::argv_of(*args);
    const auto opts = parse_role(static_cast<int>(args->size()), av.data());
    if (!opts) {
        return role_usage();
    }
    return opts->edge ? run_edge(*opts) : run_role(*opts);
}
