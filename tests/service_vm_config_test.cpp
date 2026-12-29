// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// A storage host's service VM layout and its hull.conf allow-list
// (.kiro/specs/hull-host-agent/ Requirement 11.1, task 12): the lines
// kythira's metal registry renders into the provisioning frame, and the
// service-vm-* lines that bound them.

#define BOOST_TEST_MODULE service_vm_config_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "helm/mailbox.hpp"
#include "hull/host_setup.hpp"
#include "hull/kvm_config.hpp"
#include "hull/service_vm_config.hpp"
#include "test_support.hpp"

namespace {

using ak::hull::format_service_layout;
using ak::hull::parse_service_layout;
using ak::hull::ServiceNetKind;
using ak::proto::ServiceKind;

// kythira's service_layout.hpp example, memory in MiB as it renders it.
constexpr std::string_view kythira_example =
    "service-vm khold cpus 8-10 mem 8192M drives S1,S2 net vf 0000:41:00.0/3\n"
    "service-vm s3_storage cpus 11-12 mem 6144M drives S3,S4 net port 0000:42:00.1\n"
    "service-vm-mixed\n";

auto reason(std::string_view text) -> std::string {
    const auto l = parse_service_layout(text);
    return l ? std::string{} : l.error().reason;
}

#if AK_CARDLESS_HOSTS
constexpr std::string_view minimal = R"(server-id cmdline
profile kvm
helm-guest cpus 0,48 memory 2048
helm-control-port pci 0000:19:00.1
helm-disk pci 0000:3b:00.0
)";

auto with(std::string_view extra) -> std::string {
    return std::string{minimal} + std::string{extra};
}

auto refusal(std::string_view text) -> std::string {
    const auto c = ak::hull::parse_host_config(text);
    return c ? std::string{} : c.error().reason;
}

#endif

}  // namespace

BOOST_AUTO_TEST_SUITE(service_layout, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(reads_kythiras_rendering) {
    const auto l = parse_service_layout(kythira_example);
    BOOST_TEST_REQUIRE(l.has_value(), (l ? "" : l.error().reason));
    BOOST_TEST(l->mixed);
    BOOST_TEST_REQUIRE(l->vms.size() == 2U);
    const auto& k = l->vms[0];
    BOOST_TEST((k.service == ServiceKind::khold));
    BOOST_TEST((k.cpus == std::vector<ak::hull::CpuId>{8, 9, 10}));
    BOOST_TEST(k.memory_mib == 8192U);
    BOOST_TEST((k.drives == std::vector<std::string>{"S1", "S2"}));
    BOOST_TEST((k.net.kind == ServiceNetKind::vf));
    BOOST_TEST(k.net.bdf == "0000:41:00.0");
    BOOST_TEST(k.net.vf_index == 3U);
    const auto* s = l->find(ServiceKind::s3_storage);
    BOOST_TEST_REQUIRE(s != nullptr);
    BOOST_TEST((s->net.kind == ServiceNetKind::port));
    BOOST_TEST(s->net.bdf == "0000:42:00.1");
    BOOST_TEST(format_service_layout(*l) == kythira_example);
    BOOST_TEST((*parse_service_layout(format_service_layout(*l)) == *l));
}

BOOST_AUTO_TEST_CASE(no_layout_is_no_service_vms) {
    const auto l = parse_service_layout("");
    BOOST_TEST_REQUIRE(l.has_value());
    BOOST_TEST(l->empty());
    BOOST_TEST(!l->mixed);
    BOOST_TEST(format_service_layout(*l).empty());
}

BOOST_AUTO_TEST_CASE(refuses_what_kythira_would_refuse) {
    const std::string k =
        "service-vm khold cpus 8-10 mem 8192M drives S1,S2 net vf 0000:41:00.0/3\n";
    BOOST_TEST(reason(k + k).find("second khold") != std::string::npos);
    BOOST_TEST(reason(k + "service-vm s3_storage cpus 11 mem 512M drives S2 net port "
                          "0000:42:00.1\n")
                   .find("drive S2 is named twice") != std::string::npos);
    BOOST_TEST(reason(k + "service-vm s3_storage cpus 10-11 mem 512M drives S3 net port "
                          "0000:42:00.1\n")
                   .find("CPU 10") != std::string::npos);
    BOOST_TEST(reason(k + "service-vm s3_storage cpus 11 mem 512M drives S3 net vf "
                          "0000:41:00.0/3\n")
                   .find("share one storage network function") != std::string::npos);
    BOOST_TEST(reason(k + "service-vm s3_storage cpus 11 mem 512M drives S3 net port "
                          "0000:41:00.0\n")
                   .find("VF parent") != std::string::npos);
    BOOST_TEST(reason("service-vm-mixed\n").find("only a host with service VMs") !=
               std::string::npos);
    // Another VF of the same parent is another function.
    BOOST_TEST(reason(k + "service-vm s3_storage cpus 11 mem 512M drives S3 net vf "
                          "0000:41:00.0/4\n")
                   .empty());
}

BOOST_AUTO_TEST_CASE(refuses_malformed_lines) {
    const std::string_view ok =
        "service-vm khold cpus 8-10 mem 8192M drives S1,S2 net vf 0000:41:00.0/3\n";
    BOOST_TEST(reason(ok).empty());
    for (const std::string_view bad : {
             "service-vm khold cpus 8-10 mem 8192M drives S1,S2 net vf 0000:41:00.0/3",  // no \n
             "service-vm khold  cpus 8-10 mem 8192M drives S1 net port 0000:41:00.0\n",
             " service-vm khold cpus 8-10 mem 8192M drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1 net port 0000:41:00.0 \n",
             "service-vm ebs cpus 8-10 mem 8192M drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 10-8 mem 8192M drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8,8 mem 8192M drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 8192 drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 511M drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 08192M drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 16777217M drives S1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1,,S2 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1, net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 8192M drives S/1 net port 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1 net port 0000:41:00.8\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1 net port 0000:41:00.A\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1 net vf 0000:41:00.0\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1 net vf 0000:41:00.0/256\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1 net vf 0000:41:00.0/03\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1 net vlan 10\n",
             "service-vm khold cpus 8-10 mem 8192M drives S1\n",
             "service-vm khold memory 8192M cpus 8-10 drives S1 net port 0000:41:00.0\n",
             "\n",
             "# comment\n",
             "service-vm-mixed extra\n",
         }) {
        BOOST_TEST(!reason(bad).empty(), bad);
    }
    // mixed comes last, once.
    BOOST_TEST(reason(std::string{ok} + "service-vm-mixed\nservice-vm-mixed\n")
                   .find("second service-vm-mixed") != std::string::npos);
    BOOST_TEST(reason(std::string{"service-vm-mixed\n"} + std::string{ok}).find("comes after") !=
               std::string::npos);
    // 32 drives and no more; a 128-character serial and no longer.
    std::string drives = "D0";
    for (int i = 1; i < 32; ++i) {
        drives += ",D" + std::to_string(i);
    }
    const auto line = [](const std::string& d) {
        return "service-vm khold cpus 8 mem 512M drives " + d + " net port 0000:41:00.0\n";
    };
    BOOST_TEST(reason(line(drives)).empty());
    BOOST_TEST(!reason(line(drives + ",D32")).empty());
    BOOST_TEST(reason(line(std::string(128, 'x'))).empty());
    BOOST_TEST(!reason(line(std::string(129, 'x'))).empty());
}

BOOST_AUTO_TEST_SUITE_END()

#if AK_CARDLESS_HOSTS  // the allow-list is part of profile kvm
BOOST_AUTO_TEST_SUITE(service_vm_allow_list,
                      *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(reads_the_allow_list) {
    const auto c =
        ak::hull::parse_host_config(with("tpm-proxy /dev/tpmrm0 nv-range 0x01c10000-0x01c100ff\n"
                                         "service-vm-drive pci 0000:5e:00.0\n"
                                         "service-vm-drive pci 0000:5f:00.0\n"
                                         "service-vm-net vf 0000:41:00.0\n"
                                         "service-vm-net port 0000:42:00.1\n"
                                         "service-vm-tpm nv-range 0x01c20000-0x01c200ff\n"
                                         "service-vm-image s3_storage /.extra/sysext/sv.raw\n"));
    BOOST_TEST_REQUIRE(c.has_value(), (c ? "" : c.error().reason));
    const auto& a = c->kvm->service_vms;
    BOOST_TEST((a.drives == std::vector<std::string>{"0000:5e:00.0", "0000:5f:00.0"}));
    BOOST_TEST((a.vf_parents == std::vector<std::string>{"0000:41:00.0"}));
    BOOST_TEST((a.ports == std::vector<std::string>{"0000:42:00.1"}));
    BOOST_TEST_REQUIRE(a.tpm_nv.has_value());
    BOOST_TEST(a.tpm_nv->first == 0x01c20000U);
    BOOST_TEST(a.tpm_nv->second == 0x01c200ffU);
    BOOST_TEST(a.image(ak::proto::ServiceKind::s3_storage) == "/.extra/sysext/sv.raw");
    BOOST_TEST(a.image(ak::proto::ServiceKind::khold) == "/.extra/sysext/service-vm-khold.raw");

    const auto plain = ak::hull::parse_host_config(minimal);
    BOOST_TEST_REQUIRE(plain.has_value());
    BOOST_TEST(plain->kvm->service_vms.empty());
    BOOST_TEST(plain->kvm->service_vms.image(ak::proto::ServiceKind::s3_storage) ==
               "/.extra/sysext/service-vm-s3_storage.raw");
}

BOOST_AUTO_TEST_CASE(refuses_bad_allow_lists) {
    BOOST_TEST(refusal(with("service-vm-drive pci 0000:3b:00.0\n")).find("already in use") !=
               std::string::npos);  // the helm disk
    BOOST_TEST(refusal(with("service-vm-drive pci 0000:5e:00.0\nservice-vm-drive pci "
                            "0000:5e:00.0\n"))
                   .find("listed twice") != std::string::npos);
    BOOST_TEST(refusal(with("service-vm-drive pci 0000:5e:00.0\nservice-vm-net port "
                            "0000:19:00.1\n"))
                   .find("already in use") != std::string::npos);  // the control port
    BOOST_TEST(refusal(with("service-vm-net port 0000:42:00.1\n")).find("needs service-vm-drive") !=
               std::string::npos);
    BOOST_TEST(refusal(with("service-vm-image khold /x.raw\n")).find("needs service-vm-drive") !=
               std::string::npos);
    BOOST_TEST(refusal(with("service-vm-drive pci 0000:5e:00.0\nservice-vm-tpm nv-range "
                            "0x01c20000-0x01c200ff\n"))
                   .find("needs tpm-proxy") != std::string::npos);
    BOOST_TEST(refusal(with("tpm-proxy /dev/tpmrm0 nv-range 0x01c10000-0x01c100ff\n"
                            "service-vm-drive pci 0000:5e:00.0\n"
                            "service-vm-tpm nv-range 0x01c100f0-0x01c200ff\n"))
                   .find("overlaps") != std::string::npos);
    for (const std::string_view bad :
         {"service-vm-drive 0000:5e:00.0\n", "service-vm-drive pci 0000:5e:00\n",
          "service-vm-net vlan 10\n", "service-vm-net vf 0000:41:00.0/3\n",
          "service-vm-tpm nv-range 0x00c20000-0x01c200ff\n", "service-vm-tpm nv-range 0x01c20000\n",
          "service-vm-image khold relative.raw\n", "service-vm-image khold /a/../b.raw\n",
          "service-vm-image /x.raw\n", "service-vm-image ebs /x.raw\n"}) {
        BOOST_TEST(!refusal(with(bad)).empty(), bad);
    }
    const std::string twice = "service-vm-drive pci 0000:5e:00.0\nservice-vm-image khold /a.raw\n";
    BOOST_TEST(refusal(with(twice + "service-vm-image khold /b.raw\n")).find("second") !=
               std::string::npos);
    BOOST_TEST(refusal("server-id cmdline\nservice-vm-drive pci 0000:5e:00.0\n")
                   .find("need profile kvm") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
#endif  // AK_CARDLESS_HOSTS

// The mailbox command and event (Requirement 11.6).
namespace {

namespace mb = ak::helm::mailbox;

auto message(mb::Type type, std::initializer_list<std::uint8_t> bytes, bool signed_command)
    -> mb::Message {
    mb::Message m;
    m.header = {.type = type,
                .seq = signed_command ? 5U : 0U,
                .body_len = static_cast<std::uint16_t>(bytes.size()),
                .key_id = signed_command ? mb::KeyId{3} : mb::no_key_id,
                .server_id = signed_command ? mb::ServerId{7} : mb::no_server_id};
    std::size_t i = 0;
    for (const auto b : bytes) {
        m.body.at(i++) = std::byte{b};
    }
    return m;
}

auto message_of(const mb::Body& body, bool signed_command) -> mb::Message {
    const auto bytes = mb::encode_body(body);
    mb::Message m = message(mb::type_of(body), {}, signed_command);
    m.header.body_len = static_cast<std::uint16_t>(bytes.size());
    std::ranges::copy(bytes, m.body.begin());
    return m;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(service_vm_mailbox,
                      *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_command_is_signed_and_round_trips) {
    BOOST_TEST(std::to_underlying(mb::Type::service_vm) == 0x0062U);
    BOOST_TEST(std::to_underlying(mb::Type::drive_sanitized) == 0x0205U);
    BOOST_TEST(mb::is_command(mb::Type::service_vm));
    BOOST_TEST(!mb::is_helm_command(mb::Type::service_vm));
    for (const auto op : {mb::ServiceVmOp::status, mb::ServiceVmOp::stop, mb::ServiceVmOp::start,
                          mb::ServiceVmOp::sanitize}) {
        for (const std::uint8_t service : {std::uint8_t{1}, std::uint8_t{2}}) {
            const mb::ServiceVmCommand c{.op = op, .service = service};
            const auto m = message_of(c, true);
            BOOST_TEST(m.header.body_len == mb::service_vm_body_len);
            const auto back = mb::decode_body(m);
            BOOST_TEST_REQUIRE(back.has_value());
            BOOST_TEST((std::get<mb::ServiceVmCommand>(*back) == c));
        }
    }
    for (const auto& bad : {message(mb::Type::service_vm, {4, 1, 0, 0, 0, 0, 0, 0}, true),
                            message(mb::Type::service_vm, {0, 0, 0, 0, 0, 0, 0, 0}, true),
                            message(mb::Type::service_vm, {0, 3, 0, 0, 0, 0, 0, 0}, true),
                            message(mb::Type::service_vm, {0, 1, 0, 0, 0, 0, 0, 1}, true)}) {
        BOOST_TEST((mb::decode_body(bad).error() == mb::BodyError::invalid_field));
    }
    BOOST_TEST(
        (mb::decode_body(message(mb::Type::service_vm, {0, 1, 0, 0, 0, 0, 0}, true)).error() ==
         mb::BodyError::wrong_length));
}

BOOST_AUTO_TEST_CASE(the_state_answer_round_trips) {
    const mb::ServiceVmState s{
        .service = 2, .state = mb::ServiceVmRunState::sanitizing, .restarts = 0x0102, .drives = 4};
    const auto bytes = mb::encode_service_vm_state(s);
    BOOST_TEST((bytes == std::array<std::byte, 8>{std::byte{2}, std::byte{4}, std::byte{2},
                                                  std::byte{1}, std::byte{4}, std::byte{0},
                                                  std::byte{0}, std::byte{0}}));
    BOOST_TEST((mb::decode_service_vm_state(bytes).value() == s));
    for (const auto& [at, v] : {std::pair{0, 0}, {0, 3}, {1, 0}, {1, 5}, {7, 1}}) {
        auto bad = bytes;
        bad.at(static_cast<std::size_t>(at)) = static_cast<std::byte>(v);
        BOOST_TEST(!mb::decode_service_vm_state(bad).has_value());
    }
    BOOST_TEST(!mb::decode_service_vm_state(std::span{bytes}.first(7)).has_value());

    // An ok answer to SERVICE_VM may carry it.
    mb::Response rsp{.in_reply_to = 5, .command = mb::Type::service_vm, .status = mb::Status::ok};
    rsp.payload_len = static_cast<std::uint8_t>(bytes.size());
    std::ranges::copy(bytes, rsp.payload.begin());
    const auto back = mb::decode_body(message_of(rsp, false));
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST(std::get<mb::Response>(*back).payload_len == 8U);
}

BOOST_AUTO_TEST_CASE(the_state_event_round_trips) {
    BOOST_TEST(std::to_underlying(mb::Type::service_vm_state) == 0x0206U);
    const mb::ServiceVmStateEvent e{.service = 2,
                                    .state = mb::ServiceVmRunState::running,
                                    .restarts = 3,
                                    .drives = 4,
                                    .split = 0x83,
                                    .cpus = 8,
                                    .memory_mib = 65536,
                                    .network = mb::service_vm_network_field("0000:43:00.2")};
    const auto m = message_of(e, false);
    BOOST_TEST(m.header.body_len == mb::service_vm_state_event_len);
    BOOST_TEST(m.header.body_len == 32U);
    BOOST_TEST((m.body.at(16) == std::byte{'0'}));
    BOOST_TEST((m.body.at(28) == std::byte{0}));
    const auto back = mb::decode_body(m);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST((std::get<mb::ServiceVmStateEvent>(*back) == e));
    // Each field that breaks its rule.
    for (const auto& [at, v] : {std::pair{0, 0},
                                {1, 0},
                                {1, 5},
                                {5, 2},
                                {5, 0x80},
                                {5, 0x87},
                                {6, 0},
                                {7, 1},
                                {12, 1},
                                {16, 0},
                                {16, 1},
                                {30, 'x'}}) {
        auto bad = m;
        bad.body.at(static_cast<std::size_t>(at)) = static_cast<std::byte>(v);
        BOOST_TEST(!mb::decode_body(bad).has_value(), "byte " << at);
    }
    auto zero_memory = m;
    std::fill_n(zero_memory.body.begin() + 8, 4, std::byte{0});
    BOOST_TEST(!mb::decode_body(zero_memory).has_value());
    // The split bytes that are valid.
    for (const auto b : std::array<std::uint8_t, 4>{0x00, 0x01, 0x81, 0x86}) {
        BOOST_TEST(ak::proto::split_byte_valid(b));
    }
}

BOOST_AUTO_TEST_CASE(the_sanitize_event_round_trips) {
    const mb::DriveSanitized e{.service = 1,
                               .result = mb::SanitizeResult::ok,
                               .action = 4,
                               .serial = mb::drive_serial_field("SN-0042")};
    const auto m = message_of(e, false);
    BOOST_TEST(m.header.body_len == mb::drive_sanitized_body_len);
    BOOST_TEST((m.body.at(4) == std::byte{'S'}));
    BOOST_TEST((m.body.at(4 + 7) == std::byte{' '}));
    const auto back = mb::decode_body(m);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST((std::get<mb::DriveSanitized>(*back) == e));

    // A serial longer than the field is cut; a byte that is not printable
    // becomes '?', so the field always decodes.
    const auto f = mb::drive_serial_field(std::string(25, 'x') + "\x01");
    BOOST_TEST((f.back() == std::byte{'x'}));
    BOOST_TEST((mb::drive_serial_field(std::string{"a\x01"}).at(1) == std::byte{'?'}));

    const auto bad_with = [&](std::size_t at, std::uint8_t v) {
        auto b = m;
        b.body.at(at) = std::byte{v};
        return mb::decode_body(b);
    };
    BOOST_TEST(!bad_with(0, 3).has_value());   // no such service
    BOOST_TEST(!bad_with(1, 4).has_value());   // no such result
    BOOST_TEST(!bad_with(2, 1).has_value());   // no such action
    BOOST_TEST(!bad_with(2, 0).has_value());   // ok with no action
    BOOST_TEST(!bad_with(3, 1).has_value());   // reserved
    BOOST_TEST(!bad_with(10, 0).has_value());  // a NUL in the serial
    auto failed = m;
    failed.body.at(1) = std::byte{3};  // unreachable, no action ran
    failed.body.at(2) = std::byte{0};
    BOOST_TEST(mb::decode_body(failed).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
