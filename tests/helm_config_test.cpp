// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-helm's configuration file (src/helm/helm_config.hpp): every directive
// parses to its field, and mistakes are refused with the line they are on.

#define BOOST_TEST_MODULE helm_config_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <format>
#include <string>
#include <string_view>

#include "common/build_options.hpp"
#include "helm/helm_config.hpp"
#include "helm/image_store_table.hpp"
#include "helm/profile.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace oar = ak::helm::oar;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

constexpr std::uint64_t server_id = 7;
constexpr std::uint16_t controller_port = 7443;
constexpr std::uint8_t helm_addr = 0x08;
constexpr std::uint8_t board_addr = 0x10;
constexpr std::uint8_t helm_eid = 8;
constexpr std::uint8_t board_eid = 9;

const std::string base = R"(# harbor server 7
server-id 7
controller 10.0.0.1:7443
ca /etc/ak/ca.pem
cert /etc/ak/helm.pem
key /etc/ak/helm-key.pem      # PEM
audit-log /var/lib/helm/audit.log
master-key ephemeral
slot 1 /run/harbor/slot1.sock 0x08 0x10 8 9 /usr/bin/ak-board --slot 1
)";

auto error_of(std::string_view text) -> std::string {
    auto c = helm::parse_helm_config(text);
    BOOST_REQUIRE_MESSAGE(!c.has_value(), "parsed: " + std::string{text});
    return c.error();
}

auto contains(const std::string& s, std::string_view what) -> bool {
    return s.find(what) != std::string::npos;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(helm_config, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(minimal_file_parses) {
    auto c = helm::parse_helm_config(base);
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->server_id == server_id);
    BOOST_TEST(c->controller_host == "10.0.0.1");
    BOOST_TEST(c->controller_port == controller_port);
    BOOST_TEST(c->controller_name == "10.0.0.1");  // defaults to the host
    BOOST_TEST(c->key.string() == "/etc/ak/helm-key.pem");
    BOOST_TEST(!c->master_key.has_value());
    BOOST_TEST(!c->key_epochs.has_value());
    BOOST_TEST(c->host_argv.empty());
    BOOST_REQUIRE(c->slots.size() == 1U);
    const auto& slot = c->slots.at(1);
    BOOST_TEST(slot.address.local_addr == helm_addr);
    BOOST_TEST(slot.address.peer_addr == board_addr);
    BOOST_TEST(slot.address.local_eid == helm_eid);
    BOOST_TEST(slot.address.peer_eid == board_eid);
    BOOST_TEST(slot.process.ready_path.string() == "/run/harbor/slot1.sock");
    BOOST_TEST((slot.process.argv == std::vector<std::string>{"/usr/bin/ak-board", "--slot", "1"}));
    BOOST_TEST(!c->command_timeout.has_value());
}

BOOST_AUTO_TEST_CASE(optional_directives_parse) {
    std::string text = base;
    text.erase(text.find("master-key ephemeral\n"),
               std::string_view{"master-key ephemeral\n"}.size());
    auto c = helm::parse_helm_config(text + R"(
controller-name controller.example
master-key /var/lib/helm/master.key
key-epochs /var/lib/helm/key-epochs
host /usr/bin/qemu-system-x86_64 -m 4096
slot 2 /run/harbor/slot2.sock 0x08 0x11 8 10 /usr/bin/ak-board --slot 2
command-timeout-ms 5000
release-timeout-ms 6000
clean-timeout-ms 7000
link-timeout-ms 8000
sideband-timeout-ms 900
check-interval-ms 250
)");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->controller_name == "controller.example");
    BOOST_REQUIRE(c->master_key.has_value());
    BOOST_TEST(c->master_key->string() == "/var/lib/helm/master.key");
    BOOST_REQUIRE(c->key_epochs.has_value());
    BOOST_TEST(c->key_epochs->string() == "/var/lib/helm/key-epochs");
    BOOST_TEST(c->host_argv.size() == 3U);
    BOOST_TEST(c->slots.size() == 2U);
    BOOST_TEST((c->command_timeout == 5000ms));
    BOOST_TEST((c->release_timeout == 6000ms));
    BOOST_TEST((c->clean_timeout == 7000ms));
    BOOST_TEST((c->link_timeout == 8000ms));
    BOOST_TEST((c->sideband_timeout == 900ms));
    BOOST_TEST((c->check_interval == 250ms));
}

// cold-start Requirements 1 and 6.3: the optional sealed store.
BOOST_AUTO_TEST_CASE(store_directives_parse_and_go_together) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->store.has_value());

    auto c = helm::parse_helm_config(base +
                                     "store /var/lib/helm/store\nstore-size 0x20000\n"
                                     "store-anchor /var/lib/helm/anchor\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->store->string() == "/var/lib/helm/store");
    BOOST_TEST(c->store_size == 0x20000U);
    BOOST_TEST(c->store_anchor->string() == "/var/lib/helm/anchor");

    auto e = helm::parse_helm_config(base + "store /s\nstore-anchor ephemeral\n");
    BOOST_REQUIRE(e.has_value());
    BOOST_TEST(!e->store_anchor.has_value());
    BOOST_TEST(e->store_size == std::uint64_t{1} << 20);

    BOOST_TEST(contains(error_of(base + "store /s\n"), "store and store-anchor go together"));
    BOOST_TEST(contains(error_of(base + "store-anchor /a\n"), "go together"));
    BOOST_TEST(contains(error_of(base + "store-size 65536\n"), "store-size without store"));
    BOOST_TEST(contains(error_of(base + "store /s\nstore-anchor /a\nstore-size 4096\n"),
                        "store-size must be"));
    BOOST_TEST(contains(error_of(base + "store /s\nstore-anchor /a\nstore-size 20000\n"),
                        "store-size must be"));
}

// cold-start Requirement 3: power-on directives.
BOOST_AUTO_TEST_CASE(power_on_directives_parse) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(plain->apply_power_policy);
    BOOST_TEST(plain->power_marker.string() == "/run/ak-helm/powered");
    BOOST_TEST(plain->controller_keys.empty());

    auto c = helm::parse_helm_config(base +
                                     "power-on-policy skip\npower-marker /run/x/m\n"
                                     "controller-keys 1:abcd\nimage-keys 2:ef01\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(!c->apply_power_policy);
    BOOST_TEST(c->power_marker.string() == "/run/x/m");
    BOOST_TEST(c->controller_keys == "1:abcd");  // checked by ak-helm with hull's parser
    BOOST_TEST(c->image_keys == "2:ef01");
    BOOST_TEST(plain->image_keys.empty());

    BOOST_TEST(contains(error_of(base + "power-on-policy maybe\n"), "apply or skip"));
    BOOST_TEST(contains(error_of(base + "power-marker relative\n"), "absolute path"));
}

// fleet-cells task 3c: the cell whose certified keys helm trusts.
BOOST_AUTO_TEST_CASE(cell_directive_parses) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->cell_id.has_value());
    auto c = helm::parse_helm_config(base + "cell 0\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->cell_id.value_or(1) == 0U);
    auto big = helm::parse_helm_config(base + "cell 4294967295\n");
    BOOST_REQUIRE(big.has_value());
    BOOST_TEST(big->cell_id.value_or(0) == 4294967295U);
    BOOST_TEST(contains(error_of(base + "cell 4294967296\n"), "32-bit"));
    BOOST_TEST(contains(error_of(base + "cell three\n"), "32-bit"));
}

// server-provisioning Requirement 4: the boot function and the boot layer.
BOOST_AUTO_TEST_CASE(boot_function_directives_parse) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->boot_function.has_value());
    BOOST_TEST(!plain->boot_layer.has_value());
    BOOST_TEST(!plain->host_start_timeout.has_value());

    const std::string store = "store /s\nstore-anchor /a\n";
    auto c = helm::parse_helm_config(base + store +
                                     "boot-function /run/helm/boot.img\n"
                                     "boot-layer /etc/ak/boot-layer.conf\n"
                                     "host-start-timeout-ms 30000\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->boot_function->string() == "/run/helm/boot.img");
    BOOST_TEST(c->boot_layer->string() == "/etc/ak/boot-layer.conf");
    BOOST_TEST(c->host_start_timeout->count() == 30000);
    BOOST_TEST(c->boot_caches.empty());

    // Rack caches repeat, in order.
    c = helm::parse_helm_config(base + store +
                                "boot-function /b\n"
                                "boot-cache /etc/ak/rack-a.conf\n"
                                "boot-cache /etc/ak/rack-b.conf\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_REQUIRE(c->boot_caches.size() == 2U);
    BOOST_TEST(c->boot_caches[0].string() == "/etc/ak/rack-a.conf");
    BOOST_TEST(c->boot_caches[1].string() == "/etc/ak/rack-b.conf");
    BOOST_TEST(!c->boot_layer.has_value());
    BOOST_TEST(
        contains(error_of(base + store + "boot-cache /c\n"), "boot-cache without boot-function"));

    // Images come from the sealed store, and a boot layer only feeds it.
    BOOST_TEST(contains(error_of(base + "boot-function /b\n"), "boot-function without store"));
    BOOST_TEST(
        contains(error_of(base + store + "boot-layer /l\n"), "boot-layer without boot-function"));
    BOOST_TEST(contains(error_of(base + "host-start-timeout-ms 0\n"), "bad milliseconds"));
}

// helm task 8: the mailbox function served over vfio-user.
BOOST_AUTO_TEST_CASE(mailbox_directive_parses) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->mailbox.has_value());

    auto c = helm::parse_helm_config(base + "mailbox /run/helm/mailbox.sock\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->mailbox->string() == "/run/helm/mailbox.sock");
    BOOST_TEST(contains(error_of(base + "mailbox /a\nmailbox /b\n"), "duplicate mailbox"));
}

// dpu-profiles Requirement 1.1: the profile comes from the configuration,
// and one that is unknown or not built is refused.
BOOST_AUTO_TEST_CASE(profile_directive_parses) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST((plain->profile == proto::Profile::harbor));

    auto c = helm::parse_helm_config(base + "profile backplane\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST((c->profile == proto::Profile::backplane));
    BOOST_TEST(
        (helm::parse_helm_config(base + "profile harbor\n")->profile == proto::Profile::harbor));

    BOOST_TEST(contains(error_of(base + "profile bluefield1\n"), "unknown profile 'bluefield1'"));
    BOOST_TEST(contains(error_of(base + "profile bluefield3\n"),
                        "profile bluefield3 is not supported by this build"));
    // bluefield2 runs, with every piece it needs (bmc_directives_parse).
    BOOST_TEST(contains(error_of(base + "profile bluefield2\n"),
                        "profile bluefield2 without bmc-redfish or bmc-ipmi"));
    BOOST_TEST(contains(error_of(base + "profile harbor\nprofile harbor\n"), "duplicate profile"));
    // The vfio-user mailbox is harbor's transport.
    BOOST_TEST(contains(error_of(base + "profile backplane\nmailbox /m\n"),
                        "mailbox with profile backplane"));
    BOOST_TEST(helm::parse_helm_config(base + "profile harbor\nmailbox /m\n").has_value());
}

// dpu-profiles task 3: the Ethernet mailbox on a representor, or a veth
// end in harbor, and hull told to open it.
BOOST_AUTO_TEST_CASE(mailbox_link_directive_parses) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->mailbox_link.has_value());
    BOOST_TEST((helm::mailbox_transport(*plain) == proto::MailboxTransport::bar0));

    auto c = helm::parse_helm_config(base + "mailbox-link akmb-helm\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(*c->mailbox_link == "akmb-helm");
    BOOST_TEST((helm::mailbox_transport(*c) == proto::MailboxTransport::ethernet));

    BOOST_TEST(
        contains(error_of(base + "mailbox-link a\nmailbox-link b\n"), "duplicate mailbox-link"));
    BOOST_TEST(contains(error_of(base + "mailbox /m\nmailbox-link eth1\n"),
                        "mailbox and mailbox-link together"));
    BOOST_TEST(contains(error_of(base + "profile backplane\nmailbox-link eth1\n"),
                        "mailbox-link with profile backplane"));
    for (const auto* bad : {"a/b", "..", "sixteen-chars-xx"}) {
        BOOST_TEST(contains(error_of(base + "mailbox-link " + bad + "\n"),
                            "mailbox-link needs an interface name"));
    }
    BOOST_TEST(helm::parse_helm_config(base + "mailbox-link fifteen-chars-x\n").has_value());
}

// dpu-profiles Requirement 4, kythira fleet-cells task 9: HTTP Boot from
// helm delivers the image in place of the boot function.
BOOST_AUTO_TEST_CASE(http_boot_directives_parse) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->http_boot.has_value());
    BOOST_TEST(!plain->http_boot_mac.has_value());

    const std::string store = "store /s\nstore-anchor /a\n";
    const std::string http = "http-boot pf0hpf\nhttp-boot-mac 02:00:5E:10:00:0a\n";
    // Harbor's stand-in for the host port; bluefield2 builds take the same.
    auto c = helm::parse_helm_config(base + store + http + "boot-cache /c\nboot-layer /l\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(*c->http_boot == "pf0hpf");
    BOOST_TEST(
        (*c->http_boot_mac == std::array<std::uint8_t, 6>{0x02, 0x00, 0x5E, 0x10, 0x00, 0x0A}));
    BOOST_TEST(!c->boot_function.has_value());

    BOOST_TEST(contains(error_of(base + store + "http-boot pf0hpf\n"),
                        "http-boot and http-boot-mac go together"));
    BOOST_TEST(contains(error_of(base + store + "http-boot-mac 02:00:00:00:00:01\n"),
                        "http-boot and http-boot-mac go together"));
    BOOST_TEST(contains(error_of(base + http), "http-boot without store"));
    BOOST_TEST(contains(error_of(base + store + http + "boot-function /b\n"),
                        "http-boot and boot-function together"));
    BOOST_TEST(contains(error_of(base + store + "profile backplane\n" + http),
                        "http-boot with profile backplane"));
    for (const auto* bad : {"01:00:5e:00:00:01", "00:00:00:00:00:00", "02:00:5e:10:00",
                            "02-00-5e-10-00-0a", "02:00:5e:10:00:0g", "02:00:5e:10:00:0a:"}) {
        BOOST_TEST(
            contains(error_of(base + store + "http-boot pf0hpf\nhttp-boot-mac " + bad + "\n"),
                     "http-boot-mac needs a unicast MAC"));
    }
    BOOST_TEST(contains(error_of(base + store + "http-boot a/b\nhttp-boot-mac 02:00:00:00:00:01\n"),
                        "http-boot needs an interface name"));
}

BOOST_AUTO_TEST_CASE(profile_names_and_transports) {
    for (const auto p :
         {proto::Profile::harbor, proto::Profile::backplane, proto::Profile::bluefield2,
          proto::Profile::bluefield3, proto::Profile::kvm}) {
        BOOST_TEST((helm::parse_profile(helm::profile_name(p)) == p));
    }
    BOOST_TEST(!helm::parse_profile("").has_value());
    BOOST_TEST(!helm::parse_profile("Harbor").has_value());
    BOOST_TEST(
        (helm::mailbox_transport(proto::Profile::bluefield2) == proto::MailboxTransport::ethernet));
    for (const auto p :
         {proto::Profile::harbor, proto::Profile::backplane, proto::Profile::bluefield3}) {
        BOOST_TEST((helm::mailbox_transport(p) == proto::MailboxTransport::bar0));
    }
}

// helm-kvm-guests task 5b: helm runs as hull's guest, with its mailbox
// on a vsock port and each board's sideband on another; hull runs the
// boards and the host.
const std::string kvm_base = R"(server-id 7
controller 10.0.0.1:7443
ca /etc/ak/ca.pem
cert /etc/ak/helm.pem
key /etc/ak/helm-key.pem
audit-log /var/lib/helm/audit.log
master-key ephemeral
profile kvm
)";

#if AK_CARDLESS_HOSTS  // cardless_off_test checks the refusal
BOOST_AUTO_TEST_CASE(kvm_profile_parses_vsock_mailbox_and_slots) {
    BOOST_TEST(static_cast<int>(proto::Profile::kvm) == 5);
    BOOST_TEST((helm::parse_profile("kvm") == proto::Profile::kvm));
    BOOST_TEST(helm::profile_supported(proto::Profile::kvm));
    const auto c = helm::parse_helm_config(kvm_base +
                                           "mailbox-vsock 1024\n"
                                           "slot 1 vsock:1025 0x08 0x10 8 9\n"
                                           "slot 2 vsock:1026 0x08 0x11 8 10\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), c.error());
    BOOST_TEST((c->profile == proto::Profile::kvm));
    BOOST_TEST((c->mailbox_vsock == std::optional<std::uint32_t>{1024}));
    BOOST_TEST(c->slots.size() == 2U);
    BOOST_TEST((c->slots.at(1).vsock_port == std::optional<std::uint32_t>{1025}));
    BOOST_TEST((c->slots.at(2).vsock_port == std::optional<std::uint32_t>{1026}));
    BOOST_TEST(c->slots.at(1).process.argv.empty());
    BOOST_TEST(c->slots.at(1).process.ready_path.empty());
    BOOST_TEST(contains(error_of(base + "profile kvm1\n"), "bluefield3 or kvm)"));
    // The rack caches and the boot layer feed the helm disk on kvm.
    const auto cached = helm::parse_helm_config(
        kvm_base + "mailbox-vsock 1024\nslot 1 vsock:1025 0x08 0x10 8 9\nboot-cache /c.conf\n");
    BOOST_REQUIRE_MESSAGE(cached.has_value(), cached.error());
    BOOST_TEST(cached->boot_caches.size() == 1U);
    // hull runs a kvm host's boards: a host with none still runs helm.
    const auto boardless = helm::parse_helm_config(kvm_base + "mailbox-vsock 1024\n");
    BOOST_REQUIRE_MESSAGE(boardless.has_value(), boardless.error());
    BOOST_TEST(boardless->slots.empty());
}

BOOST_AUTO_TEST_CASE(kvm_profile_refuses_what_drives_a_host) {
    const std::string mb = "mailbox-vsock 1024\n";
    const std::string slot = "slot 1 vsock:1025 0x08 0x10 8 9\n";
    BOOST_TEST(contains(error_of(kvm_base + slot), "profile kvm without mailbox-vsock"));
    BOOST_TEST(contains(error_of(kvm_base + mb + "slot 1 /run/s.sock 0x08 0x10 8 9 /bin/b\n"),
                        "slot that is not vsock"));
    BOOST_TEST(contains(error_of(kvm_base + mb + "slot 1 vsock:1024 0x08 0x10 8 9\n"),
                        "reuses vsock port 1024"));
    BOOST_TEST(contains(error_of(kvm_base + mb + slot + "slot 2 vsock:1025 0x08 0x11 8 10\n"),
                        "reuses vsock port 1025"));
    BOOST_TEST(contains(error_of(kvm_base + mb + "slot 1 vsock:1025 0x08 0x10 8 9 /bin/b\n"),
                        "a vsock slot takes no ARGV"));
    BOOST_TEST(contains(error_of(kvm_base + mb + "slot 1 vsock:0 0x08 0x10 8 9\n"),
                        "bad sideband vsock port"));
    BOOST_TEST(contains(error_of(kvm_base + mb + "slot 1 vsock:x 0x08 0x10 8 9\n"),
                        "bad sideband vsock port"));
    BOOST_TEST(contains(error_of(kvm_base + mb + "slot 1 vsock:4294967295 0x08 0x10 8 9\n"),
                        "bad sideband vsock port"));
    BOOST_TEST(
        contains(error_of(kvm_base + mb + slot + "host /usr/bin/qemu\n"), "host with profile kvm"));
    BOOST_TEST(contains(error_of(kvm_base + mb + slot + "mailbox /run/mb.sock\n"),
                        "mailbox with profile kvm"));
    BOOST_TEST(contains(error_of(kvm_base + mb + slot + "mailbox-link eth0\n"),
                        "mailbox-link with profile kvm"));
    BOOST_TEST(contains(error_of(kvm_base + "mailbox-vsock 0\n" + slot),
                        "mailbox-vsock needs a port number"));
    BOOST_TEST(contains(error_of(base + mb), "mailbox-vsock without profile kvm"));
    BOOST_TEST(contains(error_of(base + "slot 2 vsock:1025 0x08 0x11 8 10\n"),
                        "a vsock slot without profile kvm"));
}

// helm-kvm-guests Requirement 9.3: a kvm host's BMC, when it has one, is
// the power relay's fallback. It needs the store for its credentials, and
// the card's host firmware policy stays a BlueField-2's.
BOOST_AUTO_TEST_CASE(a_kvm_host_may_name_its_bmc_for_the_power_fallback) {
    const std::string mb = "mailbox-vsock 1024\n";
    const std::string store = "store /s\nstore-anchor /a\n";
    const std::string redfish = "bmc-redfish 10.0.0.2:443\nbmc-ca /etc/ak/bmc.pem\n";
    const auto c = helm::parse_helm_config(kvm_base + mb + store + redfish);
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST((c->bmc_protocol == helm::HelmConfig::BmcProtocol::redfish));
    BOOST_TEST(c->bmc_host == "10.0.0.2");
    BOOST_TEST(
        helm::parse_helm_config(kvm_base + mb + store + "bmc-ipmi 10.0.0.2:623\n").has_value());
    BOOST_TEST(contains(error_of(kvm_base + mb + redfish), "a BMC without store"));
    BOOST_TEST(contains(error_of(kvm_base + mb + store + "bmc-redfish 10.0.0.2:443\n"),
                        "bmc-redfish without bmc-ca or bmc-pin"));
    BOOST_TEST(contains(
        error_of(kvm_base + mb + store + redfish + "host-firmware-http N\nhost-firmware-boot B\n"),
        "host-firmware-http with profile kvm"));
}

// host-model-profiles task 6: a helm guest's model lines, from the model
// profile's helm section, join the image's generic helm.conf.
BOOST_AUTO_TEST_CASE(a_helm_guest_takes_its_slots_from_the_model_section) {
    const std::string image = kvm_base + "mailbox-vsock 1024\n";
    const std::string model = "# harbor-kvm\nslot 1 vsock:1057 8 20 10 30\n\n";
    const auto c = helm::parse_helm_config(image, model);
    BOOST_REQUIRE_MESSAGE(c.has_value(), c.error());
    BOOST_TEST(c->slots.size() == 1U);
    BOOST_TEST((c->slots.at(1).vsock_port == std::optional<std::uint32_t>{1057}));
    BOOST_TEST(c->server_id == server_id);
    BOOST_TEST(helm::check_helm_model_section(model).has_value());
    BOOST_TEST(helm::check_helm_model_section("").has_value());

    // Only slot lines are the model's: the fleet's and the host's stay in
    // the image.
    for (const auto* line :
         {"server-id 8\n", "controller 10.9.9.9:7443\n", "key /tmp/k.pem\n", "profile kvm\n"}) {
        const auto bad = helm::check_helm_model_section(line);
        BOOST_REQUIRE(!bad.has_value());
        BOOST_TEST(bad.error().starts_with("line 1: "));
        BOOST_TEST(contains(bad.error(), "not a model line"));
        const auto merged = helm::parse_helm_config(image, line);
        BOOST_REQUIRE(!merged.has_value());
        BOOST_TEST(contains(merged.error(), "not a model line"));
    }
    // A malformed slot, and one the image already has, are the model's.
    const auto malformed = helm::check_helm_model_section("slot 1 vsock:1057 8\n");
    BOOST_REQUIRE(!malformed.has_value());
    BOOST_TEST(malformed.error().starts_with("line 1: "));
    const auto twice = helm::parse_helm_config(image + "slot 1 vsock:1025 0x08 0x10 8 9\n",
                                               "slot 1 vsock:1057 8 20 10 30\n");
    BOOST_REQUIRE(!twice.has_value());
    BOOST_TEST(contains(twice.error(), "model section line 1: duplicate slot 1"));
    // The merged file is still checked whole: a vsock port the image's
    // mailbox already uses.
    BOOST_TEST(!helm::parse_helm_config(image, "slot 2 vsock:1024 8 20 10 30\n").has_value());
}
#endif  // AK_CARDLESS_HOSTS

// server-provisioning Requirement 2: helm enrolls itself.
BOOST_AUTO_TEST_CASE(enrollment_directives_parse) {
    const auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(plain->enroll_host.empty());
    BOOST_TEST(!plain->attestation.has_value());

    const std::string store = "store /s\nstore-anchor /a\n";
    auto c = helm::parse_helm_config(base + store +
                                     "enroll metal.example:8443\n"
                                     "attestation /var/lib/helm/tpm\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->enroll_host == "metal.example");
    BOOST_TEST(c->enroll_port == 8443U);
    BOOST_TEST(c->enroll_name == "metal.example");          // default HOST
    BOOST_TEST(c->enroll_ca.string() == "/etc/ak/ca.pem");  // default ca
    BOOST_TEST(c->attestation->string() == "/var/lib/helm/tpm");

    // A fleet's shared image names no server: with enroll, helm learns its
    // ID when it enrolls (server-provisioning Requirement 2.5).
    std::string shared = base;
    shared.erase(shared.find("server-id 7\n"), std::string_view{"server-id 7\n"}.size());
    const auto learned = helm::parse_helm_config(shared + store +
                                                 "enroll metal.example:8443\n"
                                                 "attestation /var/lib/helm/tpm\n");
    BOOST_REQUIRE_MESSAGE(learned.has_value(), (learned ? std::string{} : learned.error()));
    BOOST_TEST(learned->server_id == 0U);

    c = helm::parse_helm_config(base + store +
                                "enroll 10.0.0.2:8443\nenroll-name metal\n"
                                "enroll-ca /etc/ak/metal-ca.pem\nattestation /t\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->enroll_name == "metal");
    BOOST_TEST(c->enroll_ca.string() == "/etc/ak/metal-ca.pem");

    BOOST_TEST(contains(error_of(base + store + "enroll m:1\n"), "enroll without attestation"));
    BOOST_TEST(contains(error_of(base + "enroll m:1\nattestation /t\n"), "enroll without store"));
    BOOST_TEST(contains(error_of(base + "attestation /t\n"), "attestation without enroll"));
    BOOST_TEST(contains(error_of(base + "enroll-name m\n"), "enroll-name without enroll"));
    BOOST_TEST(contains(error_of(base + "enroll-ca /c\n"), "enroll-ca without enroll"));
    BOOST_TEST(contains(error_of(base + store + "enroll nowhere\nattestation /t\n"),
                        "enroll must be HOST:PORT"));
}

// server-provisioning Requirement 6: the board's own identity.
BOOST_AUTO_TEST_CASE(board_identity_directives) {
    const auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(plain->board_serial.empty());  // no identity reported

    auto c = helm::parse_helm_config(base + "board-serial HELM-0042\nboard-firmware 1.4.2\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->board_serial == "HELM-0042");
    BOOST_TEST(c->board_firmware == "1.4.2");

    BOOST_TEST(
        contains(error_of(base + "board-firmware 1.0\n"), "board-firmware without board-serial"));
    BOOST_TEST(contains(error_of(base + "board-serial " + std::string(33, 'x') + "\n"),
                        "at most 32 printable"));
}

BOOST_AUTO_TEST_CASE(ipv6_controllers_use_brackets) {
    std::string text = base;
    text.replace(text.find("10.0.0.1:7443"), std::string_view{"10.0.0.1:7443"}.size(),
                 "[fd00::1]:7443");
    auto c = helm::parse_helm_config(text);
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->controller_host == "fd00::1");
    BOOST_TEST(c->controller_port == controller_port);
}

BOOST_AUTO_TEST_CASE(missing_directives_are_named) {
    BOOST_TEST(contains(error_of(""), "missing controller"));
    std::string no_id = base;
    no_id.erase(no_id.find("server-id 7\n"), std::string_view{"server-id 7\n"}.size());
    BOOST_TEST(contains(error_of(no_id), "missing server-id (or enroll, to learn it)"));
    std::string no_slot = base.substr(0, base.find("slot 1"));
    BOOST_TEST(contains(error_of(no_slot), "missing slot"));
    std::string no_audit = base;
    no_audit.erase(no_audit.find("audit-log"), no_audit.find('\n', no_audit.find("audit-log")) -
                                                   no_audit.find("audit-log") + 1);
    BOOST_TEST(contains(error_of(no_audit), "missing audit-log"));
}

BOOST_AUTO_TEST_CASE(mistakes_name_their_line) {
    const auto at_end = [](std::string_view line) { return base + std::string{line} + "\n"; };
    const std::string end_line = "line 10: ";  // base has 9 lines and ends in a newline
    BOOST_TEST(contains(error_of(at_end("bogus 1")), end_line + "unknown directive"));
    BOOST_TEST(contains(error_of(at_end("server-id 8")), "duplicate server-id"));
    BOOST_TEST(contains(error_of(at_end("ca a b")), "takes one value"));
    BOOST_TEST(contains(error_of(at_end("command-timeout-ms 0")), "bad milliseconds"));
    BOOST_TEST(contains(error_of(at_end("command-timeout-ms 5s")), "bad milliseconds"));
    BOOST_TEST(contains(error_of(at_end("host")), "host needs ARGV"));
    BOOST_TEST(contains(error_of(at_end("slot 1 /s 0x08 0x12 8 11 /bin/b")), "duplicate slot 1"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x08 0x12 8")), "slot needs"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x08 0x12 8 11")), "init runs boards"));
    BOOST_TEST(contains(error_of(at_end("slot 256 /s 0x08 0x12 8 11 /bin/b")), "bad slot number"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x80 0x12 8 11 /bin/b")), "bus addresses"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x08 0x08 8 11 /bin/b")), "bus addresses"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x08 0x12 7 11 /bin/b")), "EIDs"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x08 0x12 8 255 /bin/b")), "EIDs"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x08 0x12 9 9 /bin/b")), "EIDs"));
    BOOST_TEST(contains(error_of(at_end("slot 2 /s 0x08 0x12 8 11 bin/b")), "absolute path"));

    std::string bad = base;
    bad.replace(bad.find("server-id 7"), std::string_view{"server-id 7"}.size(), "server-id 0");
    BOOST_TEST(contains(error_of(bad), "line 2: bad server-id"));
    for (const auto* endpoint :
         {"10.0.0.1", "10.0.0.1:0", "10.0.0.1:65536", ":7443", "fd00::1:7443", "[fd00::1]7443"}) {
        std::string e = base;
        e.replace(e.find("10.0.0.1:7443"), std::string_view{"10.0.0.1:7443"}.size(), endpoint);
        BOOST_TEST_CONTEXT(endpoint) {
            BOOST_TEST(contains(error_of(e), "line 3: controller must be HOST:PORT"));
        }
    }
}

// bluefield2-control-card task 2: the card's checks, the tools on a
// BlueField-2 or harbor's file stand-ins.
BOOST_AUTO_TEST_CASE(card_directives_parse) {
    auto plain = helm::parse_helm_config(base);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->card_device.has_value());
    BOOST_TEST(!plain->card_facts.has_value());
    BOOST_TEST((plain->card_use == proto::CardUse::combined));

    const std::string files = "card-facts /run/card/facts\ncard-restriction /run/card/priv\n";
    auto c = helm::parse_helm_config(base + files + "card-use control\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), c.error());
    BOOST_TEST(c->card_facts->string() == "/run/card/facts");
    BOOST_TEST(c->card_restriction->string() == "/run/card/priv");
    BOOST_TEST((c->card_use == proto::CardUse::control));

    BOOST_TEST(contains(error_of(base + "card-facts /f\n"),
                        "card-facts and card-restriction go together"));
    BOOST_TEST(contains(error_of(base + "card-restriction /r\n"),
                        "card-facts and card-restriction go together"));
    BOOST_TEST(contains(error_of(base + "card-device /dev/mst/mt41686_pciconf0\n"),
                        "card-device with profile harbor"));
    BOOST_TEST(contains(error_of(base + "card-device mt41686\n"), "absolute device path"));
    BOOST_TEST(contains(error_of(base + files + "card-device /dev/mst/x\n"),
                        "card-device and card-facts together"));
    BOOST_TEST(contains(error_of(base + files + "profile backplane\n"),
                        "card-facts with profile backplane"));
    BOOST_TEST(contains(error_of(base + "card-use control\n"),
                        "card-use without card-device or card-facts"));
    BOOST_TEST(contains(error_of(base + files + "card-use data\n"),
                        "card-use must be combined or control"));

    // The card's own image, placement, watchdog and status (tasks 6, 8, 9).
    const std::string store = "store /s\nstore-anchor /a\n";
    auto full = helm::parse_helm_config(
        base + files + store +
        "card-efivars /sys/firmware/efi/efivars\ncard-slots /run/ak-esp\n"
        "card-watchdog /dev/watchdog0\ncard-status /sys/block/mmcblk0/device\n");
    BOOST_REQUIRE_MESSAGE(full.has_value(), (full ? std::string{} : full.error()));
    BOOST_TEST(full->card_efivars->string() == "/sys/firmware/efi/efivars");
    BOOST_TEST(full->card_slots->string() == "/run/ak-esp");
    BOOST_TEST(full->card_watchdog->string() == "/dev/watchdog0");
    BOOST_TEST(full->card_status->string() == "/sys/block/mmcblk0/device");
    for (const auto* d : {"card-efivars", "card-slots", "card-watchdog", "card-status"}) {
        BOOST_TEST(contains(error_of(base + std::string{d} + " /x\n"),
                            std::string{d} + " without card-device or card-facts"));
        BOOST_TEST(contains(error_of(base + files + std::string{d} + " x\n"),
                            std::string{d} + " must be an absolute path"));
    }
    BOOST_TEST(contains(error_of(base + files + store + "card-slots /e\n"),
                        "card-slots without card-efivars and store"));
    BOOST_TEST(contains(error_of(base + files + "card-efivars /v\ncard-slots /e\n"),
                        "card-slots without card-efivars and store"));
}

// Task 12: the split placement's card port and this card's sideband key.
BOOST_AUTO_TEST_CASE(split_sideband_parses) {
    const std::string bf2 =
        "profile bluefield2\nstore /s\nstore-anchor /a\nmailbox-link pf0vf0\n"
        "http-boot pf0hpf\nhttp-boot-mac 02:00:5e:10:00:0a\ncard-facts /etc/ak/card.facts\n"
        "card-restriction /etc/ak/card.restriction\n"
        "bmc-redfish 10.0.0.2:443\n"
        "bmc-pin sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    const std::string efi = "card-efivars /sys/firmware/efi/efivars\n";
    auto c = helm::parse_helm_config(base + bf2 + efi +
                                     "split-sideband p1\nsideband-key /var/lib/ak/sideband.key\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(*c->split_sideband == "p1");
    BOOST_TEST(c->sideband_key->string() == "/var/lib/ak/sideband.key");
    const auto plain = helm::parse_helm_config(base + bf2);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->split_sideband.has_value());
    BOOST_TEST(contains(error_of(base + bf2 + efi + "split-sideband p1\n"),
                        "split-sideband without card-efivars and sideband-key"));
    BOOST_TEST(contains(error_of(base + bf2 + "split-sideband p1\nsideband-key /k\n"),
                        "split-sideband without card-efivars and sideband-key"));
    BOOST_TEST(contains(error_of(base + bf2 + efi + "sideband-key /k\n"),
                        "sideband-key without split-sideband"));
    BOOST_TEST(contains(error_of(base + bf2 + efi + "split-sideband p1\nsideband-key k\n"),
                        "sideband-key must be an absolute path"));
    BOOST_TEST(contains(error_of(base + "split-sideband p1\nsideband-key /k\n"),
                        "split-sideband with profile harbor"));
}

// storage-vm-nvme task 19a: a host_storage slot names a storage VM in the
// host's hull.conf, whose sideband crosses the host port.
BOOST_AUTO_TEST_CASE(host_storage_slots_parse) {
    const std::string bf2 =
        "profile bluefield2\nstore /s\nstore-anchor /a\nmailbox-link pf0hpf\n"
        "http-boot pf0hpf\nhttp-boot-mac 02:00:5e:10:00:0a\ncard-facts /etc/ak/card.facts\n"
        "card-restriction /etc/ak/card.restriction\n"
        "bmc-redfish 10.0.0.2:443\n"
        "bmc-pin sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    const std::string efi = "card-efivars /sys/firmware/efi/efivars\n";
    const std::string slot = "slot 4 host-storage-vm:1 0x08 0x14 8 20\n";
    if (!ak::host_storage_vm_built) {
        BOOST_TEST(contains(error_of(base + bf2 + efi + slot), ak::host_storage_vm_off));
        return;
    }
    auto c = helm::parse_helm_config(base + bf2 + efi + slot +
                                     "slot 5 host-storage-vm:2 0x08 0x16 8 22\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(*c->slots.at(4).host_storage_vm == 1U);
    BOOST_TEST(*c->slots.at(5).host_storage_vm == 2U);
    BOOST_TEST(c->slots.at(4).process.argv.empty());
    BOOST_TEST(c->slots.at(4).process.ready_path.empty());
    BOOST_TEST(!c->slots.at(4).vsock_port.has_value());
    BOOST_TEST(contains(error_of(base + bf2 + efi + "slot 4 host-storage-vm:0 0x08 0x14 8 20\n"),
                        "bad host-storage-vm number"));
    BOOST_TEST(contains(error_of(base + bf2 + efi + "slot 4 host-storage-vm:9 0x08 0x14 8 20\n"),
                        "bad host-storage-vm number"));
    BOOST_TEST(contains(
        error_of(base + bf2 + efi + "slot 4 host-storage-vm:1 0x08 0x14 8 20 /usr/bin/x\n"),
        "takes no ARGV"));
    BOOST_TEST(
        contains(error_of(base + bf2 + efi + slot + "slot 5 host-storage-vm:1 0x08 0x16 8 22\n"),
                 "reuses host-storage-vm 1"));
    BOOST_TEST(contains(error_of(base + bf2 + slot), "without mailbox-link and card-efivars"));
    BOOST_TEST(contains(error_of(base + slot), "host-storage-vm without profile bluefield2"));
}

// host-model-profiles task 3: helm gives the emulated mailbox function
// the mailbox MAC, so hull's table can tell it from guest NICs.
BOOST_AUTO_TEST_CASE(mailbox_virtnet_parses) {
    const std::string bf2 =
        "profile bluefield2\nstore /s\nstore-anchor /a\nmailbox-link pf0vf0\n"
        "http-boot pf0hpf\nhttp-boot-mac 02:00:5e:10:00:0a\n"
        "bmc-redfish 10.0.0.2:443\n"
        "bmc-pin sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    auto c = helm::parse_helm_config(base + bf2 + "card-device /dev/mst/x\nmailbox-virtnet 0\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(*c->mailbox_virtnet == 0U);
    BOOST_TEST((helm::mailbox_mac_command(0) == std::vector<std::string>{"virtnet", "modify", "-p",
                                                                         "0", "device", "-m",
                                                                         "02:41:4b:4d:42:01"}));
    BOOST_TEST(
        contains(error_of(base + bf2 + "card-facts /f\ncard-restriction /r\nmailbox-virtnet 0\n"),
                 "mailbox-virtnet without card-device"));
    BOOST_TEST(
        contains(error_of(base + "mailbox-virtnet 0\n"), "mailbox-virtnet with profile harbor"));
    BOOST_TEST(contains(error_of(base + bf2 + "card-device /d\nmailbox-virtnet x\n"),
                        "mailbox-virtnet needs an emulated PF number"));
}

// dpu-profiles tasks 3-5 and bluefield2-control-card tasks 3-4: a
// BlueField-2's host is powered through its BMC, talks to helm in frames
// and boots by HTTP Boot from helm; each piece is required.
BOOST_AUTO_TEST_CASE(bmc_directives_parse) {
    const std::string bf2 =
        "profile bluefield2\nstore /s\nstore-anchor /a\nmailbox-link pf0vf0\n"
        "http-boot pf0hpf\nhttp-boot-mac 02:00:5e:10:00:0a\ncard-device /dev/mst/x\n";
    const std::string pin =
        "bmc-pin sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    auto c = helm::parse_helm_config(
        base + bf2 + "bmc-redfish 10.0.0.2:443\n" + pin +
        "bmc-system /redfish/v1/Systems/System.Embedded.1\nbmc-credentials /boot/bmc\n"
        "bmc-timeout-ms 5000\nhost-firmware-http NIC.Slot.3-1-1\n"
        "host-firmware-boot NIC.HttpDevice.1-1\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST((c->profile == proto::Profile::bluefield2));
    BOOST_TEST((c->bmc_protocol == helm::HelmConfig::BmcProtocol::redfish));
    BOOST_TEST(c->bmc_host == "10.0.0.2");
    BOOST_TEST(c->bmc_port == 443);
    BOOST_REQUIRE(c->bmc_pin.has_value());
    BOOST_TEST((c->bmc_pin->front() == std::byte{0x01}));
    BOOST_TEST(c->bmc_system == "/redfish/v1/Systems/System.Embedded.1");
    BOOST_TEST(c->bmc_credentials->string() == "/boot/bmc");
    BOOST_TEST(c->bmc_timeout->count() == 5000);
    BOOST_TEST(c->host_firmware_http == "NIC.Slot.3-1-1");
    BOOST_TEST(c->host_firmware_boot == "NIC.HttpDevice.1-1");
    BOOST_TEST((helm::mailbox_transport(*c) == proto::MailboxTransport::ethernet));

    auto ipmi = helm::parse_helm_config(base + bf2 + "bmc-ipmi 10.0.0.2:623\n");
    BOOST_REQUIRE_MESSAGE(ipmi.has_value(), (ipmi ? std::string{} : ipmi.error()));
    BOOST_TEST((ipmi->bmc_protocol == helm::HelmConfig::BmcProtocol::ipmi));
    BOOST_TEST(!ipmi->bmc_ca.has_value());

    const std::string redfish = "bmc-redfish 10.0.0.2:443\nbmc-ca /etc/ak/bmc.pem\n";
    BOOST_TEST(helm::parse_helm_config(base + bf2 + redfish).has_value());
    // A board the card's init runs: a socket and no ARGV, on a card only.
    const std::string init_board = "slot 2 /run/ak/oar-net.sock 0x08 0x11 8 10\n";
    auto boards = helm::parse_helm_config(base + bf2 + redfish + init_board);
    BOOST_REQUIRE_MESSAGE(boards.has_value(), (boards ? std::string{} : boards.error()));
    BOOST_TEST(boards->slots.at(2).process.argv.empty());
    BOOST_TEST(boards->slots.at(2).process.ready_path == "/run/ak/oar-net.sock");
    BOOST_TEST(contains(error_of(base + init_board), "only profile bluefield2's init runs boards"));
    BOOST_TEST(contains(error_of(base + bf2 + redfish + "slot 2 run/x.sock 0x08 0x11 8 10\n"),
                        "slot SOCKET must be an absolute path"));
    BOOST_TEST(contains(error_of(base + bf2 + "bmc-redfish 10.0.0.2:443\n"),
                        "bmc-redfish without bmc-ca or bmc-pin"));
    BOOST_TEST(contains(error_of(base + bf2 + "bmc-redfish 10.0.0.2:443\nbmc-ipmi 10.0.0.2:623\n"),
                        "bmc-redfish and bmc-ipmi together"));
    BOOST_TEST(
        contains(error_of(base + bf2 + "bmc-redfish 10.0.0.2\n"), "bmc-redfish must be HOST:PORT"));
    BOOST_TEST(contains(error_of(base + bf2 + redfish + "bmc-pin sha256:12\n"),
                        "bmc-pin must be sha256:"));
    BOOST_TEST(contains(error_of(base + bf2 + redfish + "bmc-system Systems/1\n"),
                        "bmc-system must be a Redfish path"));
    BOOST_TEST(contains(error_of(base + bf2 + "bmc-ipmi 10.0.0.2:623\nbmc-ca /c\n"),
                        "bmc-ca with bmc-ipmi"));
    BOOST_TEST(contains(error_of(base + bf2 +
                                 "bmc-ipmi 10.0.0.2:623\nhost-firmware-http N\n"
                                 "host-firmware-boot B\n"),
                        "host-firmware-http with bmc-ipmi"));
    BOOST_TEST(contains(error_of(base + bf2 + redfish + "host-firmware-http N\n"),
                        "host-firmware-http and host-firmware-boot go together"));
    BOOST_TEST(contains(error_of(base + bf2 + redfish + "host /usr/bin/qemu\n"),
                        "host and a BMC together"));
    BOOST_TEST(contains(error_of(base + "bmc-ca /c\n"), "bmc-ca without bmc-redfish or bmc-ipmi"));
    BOOST_TEST(contains(error_of(base + "store /s\nstore-anchor /a\nbmc-ipmi 10.0.0.2:623\n"),
                        "a BMC with profile harbor"));

    // Each piece the profile needs, taken away in turn.
    const auto without = [&](std::string_view line) {
        std::string text = base + bf2 + redfish;
        const auto at = text.find(line);
        BOOST_REQUIRE(at != std::string::npos);
        text.erase(at, line.size());
        return error_of(text);
    };
    BOOST_TEST(contains(without("store /s\nstore-anchor /a\n"), "without store"));
    BOOST_TEST(
        contains(without("mailbox-link pf0vf0\n"), "profile bluefield2 without mailbox-link"));
    BOOST_TEST(contains(without("http-boot pf0hpf\nhttp-boot-mac 02:00:5e:10:00:0a\n"),
                        "profile bluefield2 without http-boot"));
    BOOST_TEST(contains(without("card-device /dev/mst/x\n"),
                        "profile bluefield2 without card-device or card-facts"));
    BOOST_TEST(contains(without("bmc-redfish 10.0.0.2:443\n"), "bmc-ca without bmc-redfish"));

    // A card with no data-plane board of its own (the split placement's
    // control card) needs no slot; every other profile still does.
    std::string slotless = base + bf2 + redfish;
    const auto slot = slotless.find("slot 1 ");
    slotless.erase(slot, slotless.find('\n', slot) + 1 - slot);
    const auto card = helm::parse_helm_config(slotless);
    BOOST_REQUIRE_MESSAGE(card.has_value(), (card ? std::string{} : card.error()));
    BOOST_TEST(card->slots.empty());
}

BOOST_AUTO_TEST_SUITE_END()

// server-provisioning Requirement 2.6: a card's host section carries the
// values that differ from card to card (its BMC, its host port's MAC, its
// board identity) outside the shared image, and nothing that would move
// helm to another controller or identity.
BOOST_AUTO_TEST_CASE(a_cards_host_section_carries_its_own_bmc_and_identity) {
    std::string image = base;
    image.erase(image.find("server-id 7\n"), std::string_view{"server-id 7\n"}.size());
    image +=
        "profile bluefield2\nstore /s\nstore-anchor /a\nmailbox-link pf0vf0\n"
        "http-boot pf0hpf\ncard-facts /etc/ak/card.facts\n"
        "card-restriction /etc/ak/card.restriction\n"
        "enroll metal.example:8443\nattestation /var/lib/ak/attestation\n";
    const std::string host =
        "# card SN-1\n"
        "bmc-redfish 10.0.0.2:443\n"
        "bmc-pin sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "http-boot-mac 02:00:5e:10:00:0a\n"
        "board-serial MT2042X01234\n"
        "board-firmware 24.35.1000\n";
    const auto c = helm::parse_helm_config(image, std::nullopt, host);
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_TEST(c->server_id == 0U);  // learned at enrollment
    BOOST_TEST(c->bmc_host == "10.0.0.2");
    BOOST_TEST(c->bmc_pin.has_value());
    BOOST_TEST(c->http_boot_mac.has_value());
    BOOST_TEST(c->board_serial == "MT2042X01234");

    // Without its host section the card does not start, and says why.
    BOOST_TEST(contains(error_of(image), "http-boot and http-boot-mac go together"));
    BOOST_TEST(contains(error_of(image + "http-boot-mac 02:00:5e:10:00:0a\n"),
                        "profile bluefield2 without bmc-redfish or bmc-ipmi"));

    const auto host_error = [&](std::string_view extra) {
        const auto r = helm::parse_helm_config(image, std::nullopt, host + std::string{extra});
        return r ? std::string{} : r.error();
    };
    // Nothing that names the controller, a trust anchor or the server.
    for (const std::string_view line :
         {"server-id 8\n", "controller 10.9.9.9:7443\n", "ca /var/lib/ak/ca.pem\n",
          "controller-keys 1:00\n", "image-keys 1:00\n", "bmc-ca /var/lib/ak/bmc.pem\n",
          "enroll evil.example:1\n", "slot 2 /run/x.sock 0x08 0x10 8 9 /bin/x\n"}) {
        BOOST_TEST(contains(host_error(line), "host section line 7: '"), host_error(line));
        BOOST_TEST(contains(host_error(line), "is not a host line"), host_error(line));
    }
    // A host value the image already gives is given twice.
    const auto both = helm::parse_helm_config(image + "board-serial X\n", std::nullopt, host);
    BOOST_REQUIRE(!both.has_value());
    BOOST_TEST(contains(both.error(), "host section line 5: duplicate board-serial"), both.error());
    // Its lines are checked as the image's are.
    BOOST_TEST(contains(host_error("bmc-system nope\n"), "host section line 7:"),
               host_error("bmc-system nope\n"));
}

BOOST_AUTO_TEST_CASE(the_image_names_an_identity_file_and_the_host_its_vtep) {
    // server-provisioning Requirement 2.7: the image says where helm
    // writes its identity for the roles, the card's host section its VTEP.
    const auto c = helm::parse_helm_config(base + "identity-file /run/ak/identity\n", std::nullopt,
                                           std::string{"vtep fd00::7\n"});
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_REQUIRE(c->identity_file.has_value());
    BOOST_TEST(c->identity_file->string() == "/run/ak/identity");
    BOOST_TEST(c->vtep == "fd00::7");
    const auto none = helm::parse_helm_config(base);
    BOOST_REQUIRE(none.has_value());
    BOOST_TEST(!none->identity_file.has_value());
    BOOST_TEST(none->vtep.empty());

    BOOST_TEST(contains(error_of(base + "identity-file run/ak/identity\n"),
                        "identity-file must be an absolute path"));
    BOOST_TEST(contains(error_of(base + "vtep 10.0.0.7\n"), "vtep must be an IPv6 address"));
    BOOST_TEST(contains(error_of(base + "vtep ::1\nvtep ::1\n"), "duplicate vtep"));
    // The identity file's place is the image's, not a host line.
    const auto moved =
        helm::parse_helm_config(base, std::nullopt, std::string{"identity-file /tmp/x\n"});
    BOOST_REQUIRE(!moved.has_value());
    BOOST_TEST(contains(moved.error(), "is not a host line"), moved.error());
}

// storage-vm-nvme task 6d: the image stores helm sends blk roles.
BOOST_AUTO_TEST_CASE(image_stores_by_id) {
    auto c = helm::parse_helm_config(base +
                                     "image-store 7 /var/lib/ak/images-b.conf\n"
                                     "image-store 1 /var/lib/ak/images-a.conf\n");
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? std::string{} : c.error()));
    BOOST_REQUIRE(c->image_stores.size() == 2U);
    BOOST_TEST(c->image_stores.at(1).string() == "/var/lib/ak/images-a.conf");
    BOOST_TEST(c->image_stores.at(7).string() == "/var/lib/ak/images-b.conf");
    BOOST_TEST(helm::parse_helm_config(base)->image_stores.empty());

    BOOST_TEST(contains(error_of(base + "image-store 1 /a\nimage-store 1 /b\n"),
                        "duplicate image-store 1"));
    BOOST_TEST(contains(error_of(base + "image-store 0 /a\n"), "1 to 65535"));
    BOOST_TEST(contains(error_of(base + "image-store 65536 /a\n"), "1 to 65535"));
    BOOST_TEST(contains(error_of(base + "image-store /a\n"), "an ID and a PATH"));
    BOOST_TEST(contains(error_of(base + "image-store 1 /a b\n"), "an ID and a PATH"));
    std::string many = base;
    for (std::size_t id = 1; id <= helm::oar::max_image_stores + 1; ++id) {
        many += std::format("image-store {} /s{}\n", id, id);
    }
    BOOST_TEST(contains(error_of(many), "at most 16 image stores"));
}

// load_image_stores: each file's text as it is, its CA file's certificates,
// and the checks ak-oar-blk makes of its own store files.
BOOST_AUTO_TEST_CASE(image_store_files_load_into_the_table) {
    namespace fs = std::filesystem;
    const auto dir = fs::temp_directory_path() / ("ak-image-stores-" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto write = [&dir](const std::string& name, const std::string& text, fs::perms perms) {
        const auto p = dir / name;
        std::ofstream{p} << text;
        fs::permissions(p, perms);
        return p;
    };
    const auto owner = fs::perms::owner_read | fs::perms::owner_write;
    const auto ca = write("ca.pem", "-----BEGIN CERTIFICATE-----\nAA==\n", owner);
    const std::string keyed =
        "endpoint = https://s3.example\nbucket = images\nca_file = " + ca.string() +
        "\naccess_key = AK\nsecret_key = SK\n";
    const std::string open = "endpoint = http://10.0.0.5:9000\nbucket = pub\n";
    auto t = helm::load_image_stores(
        {{2, write("a.conf", keyed, owner)}, {9, write("b.conf", open, fs::perms::all)}});
    BOOST_REQUIRE_MESSAGE(t.has_value(), (t ? std::string{} : t.error()));
    BOOST_REQUIRE(t->stores.size() == 2U);
    BOOST_TEST(t->stores[0].id == 2U);
    BOOST_TEST(t->stores[0].text == keyed);
    BOOST_TEST(t->stores[0].ca_pem == "-----BEGIN CERTIFICATE-----\nAA==\n");
    BOOST_TEST(t->stores[1].id == 9U);
    BOOST_TEST(t->stores[1].text == open);
    BOOST_TEST(t->stores[1].ca_pem.empty());
    BOOST_TEST(oar::encode_image_stores(*t).has_value());
    oar::wipe(*t);
    BOOST_TEST(helm::load_image_stores({})->stores.empty());

    const auto error = [](const std::map<std::uint16_t, fs::path>& files) {
        auto r = helm::load_image_stores(files);
        return r ? std::string{} : r.error();
    };
    // A key others can read, a file that does not parse or is missing, a
    // CA file that is missing, and a file over the frame's limit.
    BOOST_TEST(contains(error({{1, write("c.conf", keyed, fs::perms::all)}}),
                        "readable by group or others"));
    BOOST_TEST(contains(error({{1, write("d.conf", "nonsense\n", owner)}}), "image-store 1"));
    BOOST_TEST(contains(error({{1, dir / "none.conf"}}), "cannot stat"));
    BOOST_TEST(contains(
        error({{1,
                write("e.conf", open + "ca_file = " + (dir / "none.pem").string() + "\n", owner)}}),
        "ca_file"));
    BOOST_TEST(contains(
        error({{1, write("f.conf", open + "# " + std::string(oar::max_image_store_text, 'x'),
                         owner)}}),
        "1 to 4096 bytes"));
    fs::remove_all(dir);
}
