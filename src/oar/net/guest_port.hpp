// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// GuestPort: a guest NIC that is a representor on the card
// (.kiro/specs/dpu-profiles/ Requirement 6, task 7, design "Guest
// networking on a BlueField-2").
//
// On a BlueField-2 in DPU mode every frame a host function sends goes to
// that function's representor on the card's Arm side, and every frame
// written to the representor reaches the function. So a guest NIC that is
// a host function (a virtio-net function of the card's emulation, or a
// ConnectX VF of PF1) is, to oar-net, just a netdev: GuestPort opens it as
// a FramePort (AF_XDP, or AF_PACKET where AF_XDP will not attach; mlx5
// representors have no native XDP, so AF_XDP runs in generic mode there)
// and is the NIC's RxPort in the VSwitch. Nothing else changes: mappings,
// security groups, DHCP, the metadata service and Geneve all apply to it
// as to a virtio-net function oar-net serves itself.
//
// The function's MAC is set from the card, never by the guest
// (Requirement 6.4), through a GuestFunctionControl:
//
//   DevlinkVfControl  a ConnectX VF: `devlink port function set PORT
//                     hw_addr MAC` on the representor's devlink port
//   VirtnetControl    a virtio-net function of the card's emulation:
//                     `virtnet modify -p PF [-v VF] device -m MAC`
//   LinkAddressControl harbor's stand-in, a veth pair: `ip [-n NS] link
//                     set dev IF address MAC` on the guest's end
//
// Spoof checking needs no setting of its own: with no flow offloaded to
// the eswitch, every frame the function sends reaches oar-net through the
// representor, and the VSwitch drops a source MAC that is not the NIC's
// (tx_drop_spoofed) or an IP source that is not one of its addresses, as
// for its own functions. When established flows are offloaded later, the
// offload rule matches the NIC's MAC and addresses.
//
// Between attachments the function carries a placeholder MAC (the same
// placeholder_identity a virtio-net function carries) and what it sends is
// dropped here, counted, before the VSwitch sees it.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/host_power.hpp"
#include "oar/net/edge/frame_port.hpp"
#include "oar/net/geneve.hpp"
#include "oar/net/virtio_net.hpp"

namespace ak::oar::net {

// What a guest NIC is (Requirement 6.5): reported per function in the
// role's inventory, so helm can tell the controller which kind a server
// offers.
enum class GuestNicKind : std::uint8_t {
    virtio_emulation = 1,  // a virtio-net function of the card's emulation
    connectx_vf = 2,       // a ConnectX VF of PF1
    veth = 3,              // harbor's stand-in
};

[[nodiscard]] auto to_string(GuestNicKind k) noexcept -> std::string_view;

// Sets the host function's MAC from the card.
class GuestFunctionControl {
public:
    GuestFunctionControl() = default;
    GuestFunctionControl(const GuestFunctionControl&) = delete;
    auto operator=(const GuestFunctionControl&) -> GuestFunctionControl& = delete;
    GuestFunctionControl(GuestFunctionControl&&) = delete;
    auto operator=(GuestFunctionControl&&) -> GuestFunctionControl& = delete;
    virtual ~GuestFunctionControl() = default;

    [[nodiscard]] virtual auto kind() const noexcept -> GuestNicKind = 0;
    [[nodiscard]] virtual auto set_mac(const MacAddress& mac)
        -> std::expected<void, std::string> = 0;
};

inline constexpr std::chrono::milliseconds guest_control_timeout{10'000};

// `aa:bb:cc:dd:ee:ff`, lowercase.
[[nodiscard]] auto format_mac(const MacAddress& mac) -> std::string;

// The devlink port handle (`pci/0000:03:00.0/229409`) in the output of
// `devlink -j port show NETDEV`: the one key of its "port" object.
[[nodiscard]] auto parse_devlink_port(std::string_view json)
    -> std::expected<std::string, std::string>;

class DevlinkVfControl final : public GuestFunctionControl {
public:
    // `representor` is the VF's representor netdev (pf1vf0 and so on).
    DevlinkVfControl(std::string representor, helm::CommandRunner& runner)
        : _representor{std::move(representor)}, _runner{&runner} {}

    [[nodiscard]] auto kind() const noexcept -> GuestNicKind override {
        return GuestNicKind::connectx_vf;
    }
    [[nodiscard]] auto set_mac(const MacAddress& mac) -> std::expected<void, std::string> override;

private:
    std::string _representor;
    std::string _port;  // looked up once
    helm::CommandRunner* _runner;
};

// The virtio-net function as virtnet names it: a static PF, or a VF of
// one (`virtnet list` shows both).
struct VirtnetFunction {
    std::uint16_t pf{0};
    std::optional<std::uint16_t> vf;
};

class VirtnetControl final : public GuestFunctionControl {
public:
    VirtnetControl(VirtnetFunction function, helm::CommandRunner& runner)
        : _function{function}, _runner{&runner} {}

    [[nodiscard]] auto kind() const noexcept -> GuestNicKind override {
        return GuestNicKind::virtio_emulation;
    }
    [[nodiscard]] auto set_mac(const MacAddress& mac) -> std::expected<void, std::string> override;

private:
    VirtnetFunction _function;
    helm::CommandRunner* _runner;
};

class LinkAddressControl final : public GuestFunctionControl {
public:
    // The guest's end `interface`, in network namespace `netns` (`ip -n`),
    // or, with `netns` empty, in this one (SIOCSIFHWADDR, no tool).
    LinkAddressControl(std::string netns, std::string interface, helm::CommandRunner& runner)
        : _netns{std::move(netns)}, _interface{std::move(interface)}, _runner{&runner} {}

    [[nodiscard]] auto kind() const noexcept -> GuestNicKind override { return GuestNicKind::veth; }
    [[nodiscard]] auto set_mac(const MacAddress& mac) -> std::expected<void, std::string> override;

private:
    std::string _netns;
    std::string _interface;
    helm::CommandRunner* _runner;
};

struct GuestPortCounters {
    std::uint64_t rx_frames{0};      // from the guest, handed to the VSwitch
    std::uint64_t rx_unattached{0};  // from the guest between attachments: dropped
    std::uint64_t tx_frames{0};      // to the guest
    std::uint64_t tx_too_short{0};
    std::uint64_t tx_too_large{0};   // over the guest MTU plus the Ethernet header
    std::uint64_t tx_queue_full{0};  // the port refused it
};

class GuestPort final : public RxPort {
public:
    // `mtu` is the guest MTU: the largest frame delivered is mtu + 14.
    GuestPort(std::unique_ptr<edge::FramePort> io, std::unique_ptr<GuestFunctionControl> control,
              std::uint16_t mtu);

    auto deliver(std::span<const std::byte> frame) -> RxResult override;

    // Hands up to `budget` received frames to `sink` as `source`'s, or
    // drops them when `source` is empty. Returns how many it read.
    auto pump(FrameSink& sink, std::optional<geneve::NicId> source, std::size_t budget)
        -> std::size_t;
    auto flush() -> void { _io->flush(); }

    [[nodiscard]] auto poll_fd() const noexcept -> int { return _io->poll_fd(); }
    [[nodiscard]] auto control() noexcept -> GuestFunctionControl& { return *_control; }
    [[nodiscard]] auto kind() const noexcept -> GuestNicKind { return _control->kind(); }
    [[nodiscard]] auto counters() const noexcept -> const GuestPortCounters& { return _counters; }

private:
    std::unique_ptr<edge::FramePort> _io;
    std::unique_ptr<GuestFunctionControl> _control;
    std::uint16_t _mtu;
    GuestPortCounters _counters{};
};

// One --guest-port of ak-oar-net:
//
//   REP,vf                  a ConnectX VF whose representor is REP
//   REP,virtio-net,PF[.VF]  a virtio-net function of the emulation
//   REP,veth,[NS:]IF        harbor: the guest's end IF of a veth pair
//                           whose other end is REP
struct GuestPortSpec {
    std::string representor;
    GuestNicKind kind{GuestNicKind::connectx_vf};
    VirtnetFunction virtnet{};
    std::string netns;      // veth
    std::string interface;  // veth
};

[[nodiscard]] auto parse_guest_port_spec(std::string_view text)
    -> std::expected<GuestPortSpec, std::string>;

// Brings the representor up for a guest port: IPv6 off where the kernel
// has it (no link-local address, so nothing of the kernel's own answers a
// guest), MTU set to the guest MTU so a full-size frame fits, and the link
// up and promiscuous (a stand-in NIC would filter on its own MAC).
[[nodiscard]] auto prepare_representor(const std::string& interface, std::uint16_t mtu,
                                       const std::filesystem::path& procfs = "/proc")
    -> std::expected<void, std::string>;

// Sets a netdev promiscuous, leaving its other flags as they are. The
// role's uplink needs it when it carries VLAN ports: a NIC that filters
// received VLANs (virtio-net once its driver takes VIRTIO_NET_F_CTRL_VLAN,
// mlx5e in NIC mode) drops tagged frames for any VID no VLAN device
// registered, and the role reads the raw port with none. Both pass every
// VID while promiscuous.
[[nodiscard]] auto set_promiscuous(const std::string& interface)
    -> std::expected<void, std::string>;

struct OpenedGuestPort {
    std::unique_ptr<GuestPort> port;
    std::string description;
};

// Prepares the representor, opens it with `io` and makes the spec's
// control. The function's MAC is not touched until the role cleans or
// prepares it.
[[nodiscard]] auto open_guest_port(const GuestPortSpec& spec, edge::EdgeIo io, std::uint16_t mtu,
                                   helm::CommandRunner& runner)
    -> std::expected<OpenedGuestPort, std::string>;

}  // namespace ak::oar::net
