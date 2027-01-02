// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Guest ports on card representors (.kiro/specs/dpu-profiles/ task 7,
// oar/net/guest_port.hpp): the --guest-port syntax, the commands each
// GuestFunctionControl runs to set a host function's MAC from the card,
// and a NetRole whose functions are guest ports, switching frames between
// two of them as helm prepares and cleans them.

#define BOOST_TEST_MODULE guest_port_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ed25519_test_support.hpp"
#include "hull/signature_verifier.hpp"
#include "net_frames.hpp"
#include "oar/net/control_port.hpp"
#include "oar/net/guest_port.hpp"
#include "oar/net/net_role.hpp"
#include "oar/net/uplink_endpoint.hpp"
#include "proto/map_update.hpp"
#include "test_support.hpp"

namespace {

namespace oar = ak::helm::oar;
namespace net = ak::oar::net;
using ak::test::unit_timeout_seconds;
using net::GuestNicKind;
using oar::Status;

constexpr std::uint64_t server = 7;
constexpr std::uint16_t key_id = 1;
constexpr std::uint32_t vpc = 0x1234;
constexpr std::uint64_t vpc_subnet = 1;
constexpr std::uint64_t nic_a = 0x11;
constexpr std::uint64_t nic_b = 0x22;
constexpr std::uint16_t udp_port = 4789;
constexpr std::uint8_t ipproto_udp = 17;
constexpr std::uint16_t underlay_mtu = 1500;

auto join(const std::vector<std::string>& argv) -> std::string {
    std::string s;
    for (const auto& a : argv) {
        s += (s.empty() ? "" : " ") + a;
    }
    return s;
}

// Answers each command line from a script; anything unscripted succeeds
// with no output, unless `strict`.
class ScriptedRunner final : public ak::helm::CommandRunner {
public:
    auto on(std::string argv, std::string output, int exit_code = 0) -> ScriptedRunner& {
        _script[std::move(argv)] = {.exit_code = exit_code, .output = std::move(output)};
        return *this;
    }
    auto run(const std::vector<std::string>& argv,
             const std::vector<std::pair<std::string, std::string>>& /*env*/,
             std::chrono::milliseconds /*timeout*/)
        -> std::expected<ak::helm::ToolResult, ak::helm::PowerError> override {
        calls.push_back(join(argv));
        const auto it = _script.find(calls.back());
        if (it == _script.end()) {
            if (strict) {
                return std::unexpected(ak::helm::PowerError::tool_failed);
            }
            return ak::helm::ToolResult{};
        }
        return it->second;
    }
    std::vector<std::string> calls;
    bool strict{true};

private:
    std::map<std::string, ak::helm::ToolResult> _script;
};

// The representor: frames queued for the role to read, frames it sent.
class FakeFramePort final : public net::edge::FramePort {
public:
    auto send(std::span<const std::byte> frame) -> bool override {
        if (full) {
            return false;
        }
        queued.emplace_back(frame.begin(), frame.end());
        return true;
    }
    auto flush() -> void override {
        for (auto& f : queued) {
            sent.push_back(std::move(f));
        }
        queued.clear();
        ++flushes;
    }
    auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t override {
        std::size_t n = 0;
        while (n < budget && !inbound.empty()) {
            auto f = std::move(inbound.front());
            inbound.pop_front();
            handle(f);
            ++n;
        }
        return n;
    }
    [[nodiscard]] auto poll_fd() const noexcept -> int override { return 42; }
    [[nodiscard]] auto mac() const noexcept -> const net::MacAddress& override { return _mac; }

    std::deque<std::vector<std::byte>> inbound;
    std::vector<std::vector<std::byte>> queued;
    std::vector<std::vector<std::byte>> sent;
    std::size_t flushes{0};
    bool full{false};

private:
    net::MacAddress _mac{};
};

// Records every MAC set on the host function.
class RecordingControl final : public net::GuestFunctionControl {
public:
    [[nodiscard]] auto kind() const noexcept -> GuestNicKind override {
        return GuestNicKind::connectx_vf;
    }
    [[nodiscard]] auto set_mac(const net::MacAddress& mac)
        -> std::expected<void, std::string> override {
        if (fail) {
            fail = false;  // once
            return std::unexpected("devlink refused");
        }
        macs.push_back(mac);
        return {};
    }
    std::vector<net::MacAddress> macs;
    bool fail{false};
};

auto mac_of(std::uint64_t nic) -> net::MacAddress {
    net::MacAddress m{};
    m[0] = std::byte{0x02};
    m[5] = static_cast<std::byte>(nic);
    return m;
}

auto guest_ip(std::uint64_t nic) -> ak::proto::Ipv4Address {
    return {std::byte{10}, std::byte{0}, std::byte{0}, static_cast<std::byte>(nic)};
}

auto frame(std::uint64_t dst, std::uint64_t src, net::MacAddress src_mac)
    -> std::vector<std::byte> {
    const std::vector<std::byte> payload(32, std::byte{0x5A});
    return ak::test::frames::ipv4(mac_of(dst), src_mac, guest_ip(src), guest_ip(dst), ipproto_udp,
                                  ak::test::frames::udp(udp_port, udp_port, payload));
}

auto vtep() -> net::Ipv6Address;

auto config() -> net::NetRoleConfig;

auto vtep() -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0xfd};
    a[15] = std::byte{1};
    return a;
}

auto signed_map(std::uint64_t version) -> std::vector<std::byte> {
    ak::proto::MapUpdate m{};
    m.server_id = server;
    m.key_id = key_id;
    m.vni = vpc;
    m.map_version = version;
    for (const std::uint64_t nic : {nic_a, nic_b}) {
        m.entries.push_back({.nic_id = nic,
                             .mac = mac_of(nic),
                             .owner_vtep = vtep(),
                             .security_groups_enforced = false,
                             .subnet_id = vpc_subnet});
        m.ipv4.push_back({.nic_id = nic, .address = guest_ip(nic)});
    }
    auto bytes = ak::proto::encode_map_update(m);
    BOOST_REQUIRE(bytes.has_value());
    static const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    ak::proto::set_map_update_signature(*bytes,
                                        signer.sign(ak::proto::map_update_signed_bytes(*bytes)));
    return *bytes;
}

auto verifier() -> net::MapVerifier {
    const std::array keys{ak::test::controller_key(key_id, ak::test::rfc_test1_public)};
    auto v = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(v.has_value());
    auto shared = std::make_shared<ak::hull::SignatureVerifier>(std::move(*v));
    return [shared](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                    std::uint16_t id) { return shared->verify(msg, sig, id).has_value(); };
}

auto config() -> net::NetRoleConfig {
    net::NetRoleConfig c;
    c.vtep = vtep();
    c.server_id = server;
    auto p = net::plan_mtu(underlay_mtu, 0);
    BOOST_REQUIRE(p.has_value());
    c.mtu = *p;
    return c;
}

class NullWire final : public net::DatagramSender {
public:
    auto send_to(const net::Ipv6Address& /*dst*/, std::uint16_t /*dst_port*/,
                 std::uint16_t /*flow_port*/, std::span<const std::byte> /*payload*/)
        -> bool override {
        return true;
    }
};

// A card's network role with two guest ports and no virtio-net functions.
struct Card {
    Card() {
        for (std::size_t i = 0; i < 2; ++i) {
            auto io = std::make_unique<FakeFramePort>();
            auto control = std::make_unique<RecordingControl>();
            io_of[i] = io.get();
            control_of[i] = control.get();
            ports[i] = std::make_unique<net::GuestPort>(std::move(io), std::move(control), mtu());
        }
        auto r = net::NetRole::create(config(), {}, verifier(), wire, nullptr,
                                      {ports[0].get(), ports[1].get()});
        BOOST_REQUIRE_MESSAGE(r.has_value(), r.error());
        role = std::move(*r);
    }

    static auto plan() -> net::MtuPlan {
        auto p = net::plan_mtu(underlay_mtu, 0);
        BOOST_REQUIRE(p.has_value());
        return *p;
    }
    static auto mtu() -> std::uint16_t { return plan().guest_mtu; }

    auto prepare(oar::FunctionNumber fn, std::uint64_t nic) -> Status {
        return role->prepare_function(
            {.fn = fn,
             .type = ak::helm::FunctionType::nic_vf,
             .vm_id = 9,
             .config = oar::NicConfig{.nic_id = nic, .vni = vpc, .mac = mac_of(nic)}});
    }

    NullWire wire;
    std::array<FakeFramePort*, 2> io_of{};
    std::array<RecordingControl*, 2> control_of{};
    std::array<std::unique_ptr<net::GuestPort>, 2> ports;
    std::unique_ptr<net::NetRole> role;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(guest_port, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(guest_port_specs_name_the_function_kind) {
    const auto vf = net::parse_guest_port_spec("pf1vf0,vf");
    BOOST_REQUIRE(vf.has_value());
    BOOST_TEST(vf->representor == "pf1vf0");
    BOOST_TEST((vf->kind == GuestNicKind::connectx_vf));

    const auto pf = net::parse_guest_port_spec("en3f0pf0sf1000,virtio-net,1");
    BOOST_REQUIRE(pf.has_value());
    BOOST_TEST((pf->kind == GuestNicKind::virtio_emulation));
    BOOST_TEST(pf->virtnet.pf == 1U);
    BOOST_TEST(!pf->virtnet.vf.has_value());
    const auto pfvf = net::parse_guest_port_spec("en3f0pf0sf1001,virtio-net,0.3");
    BOOST_REQUIRE(pfvf.has_value());
    BOOST_TEST(pfvf->virtnet.vf.value_or(0) == 3U);

    const auto veth = net::parse_guest_port_spec("rep0,veth,g1:guest0");
    BOOST_REQUIRE(veth.has_value());
    BOOST_TEST((veth->kind == GuestNicKind::veth));
    BOOST_TEST(veth->netns == "g1");
    BOOST_TEST(veth->interface == "guest0");
    const auto here = net::parse_guest_port_spec("rep0,veth,guest0");
    BOOST_REQUIRE(here.has_value());
    BOOST_TEST(here->netns.empty());

    for (const char* bad :
         {"", "pf1vf0", "pf1vf0,vf,1", "pf1vf0,sriov", "rep,virtio-net", "rep,virtio-net,x",
          "rep,virtio-net,1.", "rep,virtio-net,70000", "rep,veth,ns:", "rep,veth,bad ns:if",
          "rep,veth,ns:a/b", "a-name-far-too-long,vf", "../x,vf"}) {
        BOOST_TEST(!net::parse_guest_port_spec(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(devlink_names_the_representors_port) {
    const auto port = net::parse_devlink_port(
        R"({"port":{"pci/0000:03:00.0/229409":{"type":"eth","netdev":"pf1vf0","flavour":"pcivf","controller":1,"pfnum":1,"vfnum":0,"external":true,"splittable":false,"function":{"hw_addr":"00:00:00:00:00:00"}}}})");
    BOOST_TEST(port.value_or("") == "pci/0000:03:00.0/229409");
    BOOST_TEST(
        net::parse_devlink_port("{\"port\": {\n  \"pci/0000:03:00.1/3\" : {}}}").value_or("") ==
        "pci/0000:03:00.1/3");
    for (const char* bad : {"", "{}", R"({"port":{}})", R"({"port":["x"]})",
                            R"({"port":{"pci/0000:03:00.0/abc":{}}})", R"({"port":{"nope":{}}})",
                            R"({"port":{"pci/0000:03:00.0/1)"}) {
        BOOST_TEST(!net::parse_devlink_port(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(a_vf_takes_its_mac_through_its_devlink_port) {
    ScriptedRunner runner;
    runner.on("devlink -j port show pf1vf2", R"({"port":{"pci/0000:03:00.1/229411":{}}})");
    runner.on("devlink port function set pci/0000:03:00.1/229411 hw_addr 02:00:00:00:00:11", "");
    runner.on("devlink port function set pci/0000:03:00.1/229411 hw_addr 02:ff:ff:ff:00:00", "");
    net::DevlinkVfControl vf{"pf1vf2", runner};
    BOOST_TEST((vf.kind() == GuestNicKind::connectx_vf));
    BOOST_TEST(vf.set_mac(mac_of(nic_a)).has_value());
    BOOST_TEST(vf.set_mac(net::placeholder_identity(0, 1500).mac).has_value());
    // The port is looked up once.
    BOOST_REQUIRE(runner.calls.size() == 3U);
    BOOST_TEST(runner.calls[0] == "devlink -j port show pf1vf2");

    ScriptedRunner refused;
    refused.on("devlink -j port show pf1vf2", R"({"port":{"pci/0000:03:00.1/229411":{}}})");
    refused.on("devlink port function set pci/0000:03:00.1/229411 hw_addr 02:00:00:00:00:11", "",
               1);
    net::DevlinkVfControl no{"pf1vf2", refused};
    BOOST_TEST(!no.set_mac(mac_of(nic_a)).has_value());
}

BOOST_AUTO_TEST_CASE(an_emulated_function_takes_its_mac_through_virtnet) {
    ScriptedRunner runner;
    runner.strict = false;
    net::VirtnetControl pf{{.pf = 1, .vf = std::nullopt}, runner};
    net::VirtnetControl vf{{.pf = 0, .vf = 3}, runner};
    BOOST_TEST((pf.kind() == GuestNicKind::virtio_emulation));
    BOOST_TEST(pf.set_mac(mac_of(nic_a)).has_value());
    BOOST_TEST(vf.set_mac(mac_of(nic_b)).has_value());
    BOOST_REQUIRE(runner.calls.size() == 2U);
    BOOST_TEST(runner.calls[0] == "virtnet modify -p 1 device -m 02:00:00:00:00:11");
    BOOST_TEST(runner.calls[1] == "virtnet modify -p 0 -v 3 device -m 02:00:00:00:00:22");

    ScriptedRunner missing;  // no virtnet: the tool fails
    net::VirtnetControl gone{{.pf = 1, .vf = std::nullopt}, missing};
    BOOST_TEST(!gone.set_mac(mac_of(nic_a)).has_value());
}

BOOST_AUTO_TEST_CASE(harbors_veth_takes_its_mac_on_the_guests_end) {
    ScriptedRunner runner;
    runner.strict = false;
    net::LinkAddressControl ns{"g1", "guest0", runner};
    // In this namespace it is an ioctl, not a tool: an interface that is
    // not there fails without running anything.
    net::LinkAddressControl here{"", "ak-no-such0", runner};
    BOOST_TEST(ns.set_mac(mac_of(nic_a)).has_value());
    BOOST_TEST(!here.set_mac(mac_of(nic_a)).has_value());
    BOOST_REQUIRE(runner.calls.size() == 1U);
    BOOST_TEST(runner.calls[0] == "ip -n g1 link set dev guest0 address 02:00:00:00:00:11");
}

BOOST_AUTO_TEST_CASE(a_guest_port_bounds_what_it_delivers) {
    auto io = std::make_unique<FakeFramePort>();
    auto* raw = io.get();
    net::GuestPort port{std::move(io), std::make_unique<RecordingControl>(), 1500};
    BOOST_TEST((port.deliver(std::vector<std::byte>(13)) == net::RxResult::frame_too_short));
    BOOST_TEST((port.deliver(std::vector<std::byte>(1515)) == net::RxResult::frame_too_large));
    BOOST_TEST((port.deliver(std::vector<std::byte>(1514)) == net::RxResult::delivered));
    raw->full = true;
    BOOST_TEST((port.deliver(std::vector<std::byte>(60)) == net::RxResult::no_buffer));
    BOOST_TEST(port.counters().tx_frames == 1U);
    BOOST_TEST(port.counters().tx_too_short == 1U);
    BOOST_TEST(port.counters().tx_too_large == 1U);
    BOOST_TEST(port.counters().tx_queue_full == 1U);
    BOOST_TEST(raw->sent.empty());  // queued until flushed
    port.flush();
    BOOST_TEST(raw->sent.size() == 1U);
}

// A storage VM's function on a BlueField-2 host (storage-vm-nvme task
// 19d, ak-oar-net --storage-rep): its representor is a guest port that
// oar-net bridges to the storage VLAN with a ControlPort, as it bridges a
// kvm host's vfio-user storage port. What the VM sends leaves tagged; what
// the uplink has on that VLAN reaches the VM untagged once flushed.
BOOST_AUTO_TEST_CASE(a_storage_representor_bridges_to_its_vlan) {
    class Uplink final : public net::UplinkPort {
    public:
        auto send(std::span<const std::byte> frame) -> bool override {
            sent.emplace_back(frame.begin(), frame.end());
            return true;
        }
        auto flush() -> void override {}
        auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
            -> std::size_t override {
            std::size_t n = 0;
            while (n < budget && !inbox.empty()) {
                auto f = std::move(inbox.front());
                inbox.pop_front();
                handle(f);
                ++n;
            }
            return n;
        }
        [[nodiscard]] auto poll_fd() const noexcept -> int override { return -1; }
        [[nodiscard]] auto mac() const noexcept -> const net::MacAddress& override { return _mac; }
        std::deque<std::vector<std::byte>> inbox;
        std::vector<std::vector<std::byte>> sent;

    private:
        net::MacAddress _mac{std::byte{0x02}, std::byte{0}, std::byte{0},
                             std::byte{0},    std::byte{0}, std::byte{1}};
    };
    constexpr std::uint16_t storage_vlan = 300;
    auto up = std::make_unique<Uplink>();
    auto* wire = up.get();
    net::Ipv6Address vtep{};
    vtep[0] = std::byte{0x20};
    vtep[15] = std::byte{1};
    auto uplink = net::UplinkEndpoint::create(std::move(up), {.vtep = vtep, .mtu = 1500});
    BOOST_TEST_REQUIRE(uplink.has_value());

    auto io = std::make_unique<FakeFramePort>();
    auto* rep = io.get();
    auto control = std::make_unique<RecordingControl>();
    auto* macs = control.get();
    net::GuestPort port{std::move(io), std::move(control), 1500};
    BOOST_TEST_REQUIRE(port.control().set_mac(mac_of(0x52)).has_value());
    BOOST_TEST((macs->macs == std::vector<net::MacAddress>{mac_of(0x52)}));
    net::ControlPort bridge{**uplink, storage_vlan};
    bridge.attach(port);

    std::vector<std::byte> f(60, std::byte{0xA5});
    std::copy_n(mac_of(0x52).begin(), 6, f.begin() + 6);
    f[12] = std::byte{0x08};
    f[13] = std::byte{0x00};
    rep->inbound.push_back(f);
    BOOST_TEST(port.pump(bridge, net::geneve::NicId{1}, 8) == 1U);
    BOOST_TEST_REQUIRE(wire->sent.size() == 1U);
    BOOST_TEST((net::vlan_of(wire->sent[0]) == std::optional<std::uint16_t>{storage_vlan}));

    std::vector<std::byte> tagged(f.size() + net::vlan_tag_size);
    BOOST_TEST_REQUIRE(net::tag_vlan(f, storage_vlan, tagged).has_value());
    wire->inbox.push_back(tagged);
    std::vector<std::byte> other(f.size() + net::vlan_tag_size);
    BOOST_TEST_REQUIRE(net::tag_vlan(f, storage_vlan + 1, other).has_value());
    wire->inbox.push_back(other);
    std::vector<std::byte> buffer(2048);
    BOOST_TEST(!(*uplink)->receive(buffer).has_value());
    BOOST_TEST(rep->sent.empty());  // queued until the pass flushes
    port.flush();
    BOOST_TEST_REQUIRE(rep->sent.size() == 1U);
    BOOST_TEST((rep->sent[0] == f));
    BOOST_TEST(bridge.counters().from_wire == 1U);
    BOOST_TEST(bridge.counters().to_wire == 1U);
}

BOOST_FIXTURE_TEST_CASE(guest_ports_are_the_roles_functions, Card) {
    // Placeholder MACs first, so nothing a previous run set survives.
    for (std::size_t i = 0; i < 2; ++i) {
        BOOST_REQUIRE(control_of[i]->macs.size() == 1U);
        BOOST_TEST((control_of[i]->macs[0] ==
                    net::placeholder_identity(static_cast<oar::FunctionNumber>(i), mtu()).mac));
    }
    const auto inv = role->function_inventory();
    BOOST_REQUIRE(inv.has_value());
    BOOST_REQUIRE(inv->functions.size() == 2U);
    BOOST_TEST(inv->functions[1].fn == 1U);
    BOOST_TEST((inv->functions[1].type == ak::helm::FunctionType::nic_vf));
    BOOST_TEST(role->guest_port(0) == ports[0].get());
    BOOST_TEST(role->function(0) == nullptr);
    std::vector<pollfd> fds;
    role->guest_poll_fds(fds);
    BOOST_TEST(fds.size() == 2U);
}

BOOST_FIXTURE_TEST_CASE(prepared_guest_ports_switch_frames, Card) {
    // Unattached: what the function sends never reaches the VSwitch.
    io_of[0]->inbound.push_back(frame(nic_b, nic_a, mac_of(nic_a)));
    static_cast<void>(role->poll());
    BOOST_TEST(ports[0]->counters().rx_unattached == 1U);
    BOOST_TEST(role->vswitch().counters().tx_frames == 0U);

    BOOST_REQUIRE(role->map_update(signed_map(1)) == Status::ok);
    BOOST_REQUIRE(prepare(0, nic_a) == Status::ok);
    BOOST_REQUIRE(prepare(1, nic_b) == Status::ok);
    BOOST_TEST((control_of[0]->macs.back() == mac_of(nic_a)));
    BOOST_TEST((control_of[1]->macs.back() == mac_of(nic_b)));
    BOOST_TEST((role->attached(1) == net::geneve::NicId{nic_b}));

    const auto f = frame(nic_b, nic_a, mac_of(nic_a));
    io_of[0]->inbound.push_back(f);
    static_cast<void>(role->poll());
    BOOST_TEST(role->vswitch().counters().tx_local == 1U);
    BOOST_REQUIRE(io_of[1]->sent.size() == 1U);  // flushed by poll()
    BOOST_TEST((io_of[1]->sent[0] == f));

    // A guest that changes its MAC is caught by the VSwitch.
    net::MacAddress forged = mac_of(nic_a);
    forged[4] = std::byte{0x77};
    io_of[0]->inbound.push_back(frame(nic_b, nic_a, forged));
    static_cast<void>(role->poll());
    BOOST_TEST(role->vswitch().counters().tx_drop_spoofed == 1U);
    BOOST_TEST(io_of[1]->sent.size() == 1U);

    // Clean: detached, placeholder MAC back on the function.
    BOOST_TEST((role->clean_function({.fn = 1, .action = ak::helm::CleaningAction::reset_nic_vf}) ==
                Status::ok));
    BOOST_TEST(!role->attached(1).has_value());
    BOOST_TEST((control_of[1]->macs.back() == net::placeholder_identity(1, mtu()).mac));
    io_of[0]->inbound.push_back(f);
    static_cast<void>(role->poll());
    BOOST_TEST(io_of[1]->sent.size() == 1U);
    BOOST_TEST(role->vswitch().counters().tx_drop_unattached +
                   role->vswitch().counters().tx_drop_unknown_unicast >=
               1U);
}

BOOST_FIXTURE_TEST_CASE(a_function_that_refuses_its_mac_is_not_attached, Card) {
    BOOST_REQUIRE(role->map_update(signed_map(1)) == Status::ok);
    control_of[0]->fail = true;
    BOOST_TEST((prepare(0, nic_a) == Status::failed));
    BOOST_TEST(!role->attached(0).has_value());
    BOOST_TEST(!role->vswitch().attached(net::geneve::NicId{nic_a}));
    // The placeholder went back on.
    BOOST_TEST((control_of[0]->macs.back() == net::placeholder_identity(0, mtu()).mac));
    BOOST_TEST((prepare(0, nic_a) == Status::ok));
}

BOOST_AUTO_TEST_CASE(a_role_with_a_port_that_refuses_its_placeholder_does_not_start) {
    auto control = std::make_unique<RecordingControl>();
    control->fail = true;
    net::GuestPort port{std::make_unique<FakeFramePort>(), std::move(control), Card::mtu()};
    NullWire wire;
    auto r = net::NetRole::create(config(), {}, verifier(), wire, nullptr, {&port});
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST(r.error().find("placeholder MAC") != std::string::npos);
    BOOST_TEST(
        !net::NetRole::create(config(), {}, verifier(), wire, nullptr, {nullptr}).has_value());
}

// The role's uplink goes promiscuous so a NIC's VLAN filter passes its
// VLAN ports' frames (net::set_promiscuous): the flag is set, setting it
// again is a no-op, and a bad name is refused before any ioctl. Changing
// a flag needs CAP_NET_ADMIN, so without it only the refusal is checked.
BOOST_AUTO_TEST_CASE(the_uplink_goes_promiscuous) {
    BOOST_TEST(!net::set_promiscuous("not/a name").has_value());
    BOOST_TEST(!net::set_promiscuous("").has_value());
    auto first = net::set_promiscuous("lo");
    if (!first) {
        BOOST_TEST_MESSAGE("no CAP_NET_ADMIN here: " << first.error());
        return;
    }
    BOOST_TEST(net::set_promiscuous("lo").has_value());
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    BOOST_REQUIRE(fd >= 0);
    ifreq req{};
    std::memcpy(static_cast<char*>(req.ifr_name), "lo", 3);
    BOOST_REQUIRE(::ioctl(fd, SIOCGIFFLAGS, &req) == 0);
    BOOST_TEST((req.ifr_flags & IFF_PROMISC) != 0);
    // Leave lo as it was for the tests after this one.
    req.ifr_flags = static_cast<short>(req.ifr_flags & ~IFF_PROMISC);
    BOOST_TEST(::ioctl(fd, SIOCSIFFLAGS, &req) == 0);
    ::close(fd);
}

BOOST_AUTO_TEST_SUITE_END()
