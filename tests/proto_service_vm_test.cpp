// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 12e: what helm tells the controller
// about a storage host's service VMs. The service_vm_state and
// drive_sanitized reports, the service VM count and socket split in
// hardware_identity, their rules both ways and their enums pinned to the
// mailbox's.

#define BOOST_TEST_MODULE proto_service_vm_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <vector>

#include "helm/mailbox.hpp"
#include "proto/report.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace mb = ak::helm::mailbox;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;
using proto::identity_text;

BOOST_TEST_DONT_PRINT_LOG_VALUE(DecodeError)

namespace {

constexpr std::uint64_t server = 7;

auto round_trip(const proto::ReportBody& body) -> proto::ReportBody {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(b.has_value());
    auto r = proto::decode_report(*b);
    BOOST_REQUIRE(r.has_value());
    return r->body;
}

auto encode_error(const proto::ReportBody& body) -> DecodeError {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(!b.has_value());
    return b.error();
}

auto bytes_of(const proto::ReportBody& body) -> std::vector<std::byte> {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto state() -> proto::ServiceVmStateReport {
    proto::ServiceVmStateReport s{.service = proto::ServiceKind::khold,
                                  .state = proto::ServiceVmState::running,
                                  .restarts = 2,
                                  .drives = 4,
                                  .split = proto::split_held,
                                  .cpus = 8,
                                  .memory_mib = 32768,
                                  .network = {}};
    std::ranges::copy(std::string_view{"0000:43:00.2"}, s.network.begin());
    return s;
}

auto sanitized() -> proto::DriveSanitizedReport {
    return {.service = proto::ServiceKind::s3_storage,
            .result = proto::ServiceVmSanitize::ok,
            .action = 4,
            .serial = identity_text("S6EWNX0T812345")};
}

auto identity() -> proto::HardwareIdentity {
    proto::HardwareIdentity h{};
    h.ek_hash.fill(std::byte{0xE9});
    h.board_serial = identity_text("R740XD-7HQ2");
    h.firmware = identity_text("helm 1.8.0");
    h.profile = proto::Profile::kvm;
    h.key_custody = proto::KeyCustody::tpm;
    h.service_vms = 2;
    h.split = proto::split_refused | 3;  // cores
    return h;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(service_vm_reports, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(are_pinned) {
    BOOST_TEST(std::to_underlying(proto::ReportKind::service_vm_state) == 43U);
    BOOST_TEST(std::to_underlying(proto::ReportKind::drive_sanitized) == 44U);
    BOOST_TEST(proto::service_vm_state_size == mb::service_vm_state_event_len);
    for (const auto s : {mb::ServiceVmRunState::running, mb::ServiceVmRunState::restarting,
                         mb::ServiceVmRunState::stopped, mb::ServiceVmRunState::sanitizing}) {
        BOOST_TEST(std::to_underlying(s) ==
                   std::to_underlying(static_cast<proto::ServiceVmState>(s)));
    }
    BOOST_TEST(std::to_underlying(proto::ServiceVmSanitize::ok) ==
               std::to_underlying(mb::SanitizeResult::ok));
    BOOST_TEST(std::to_underlying(proto::ServiceVmSanitize::unreachable) ==
               std::to_underlying(mb::SanitizeResult::unreachable));
}

BOOST_AUTO_TEST_CASE(round_trip_in_their_layouts) {
    const auto s = state();
    BOOST_TEST((std::get<proto::ServiceVmStateReport>(round_trip(s)) == s));
    auto b = bytes_of(s);
    BOOST_REQUIRE(b.size() == proto::report_header_size + 32U);
    const auto* body = b.data() + proto::report_header_size;
    BOOST_TEST(int(body[0]) == 1);  // khold
    BOOST_TEST(int(body[5]) == 1);  // split held
    BOOST_TEST(int(body[6]) == 8);
    BOOST_TEST(int(body[16]) == '0');

    const auto d = sanitized();
    BOOST_TEST((std::get<proto::DriveSanitizedReport>(round_trip(d)) == d));
    b = bytes_of(d);
    BOOST_REQUIRE(b.size() == proto::report_header_size + 40U);
    BOOST_TEST(int(b[proto::report_header_size + 8]) == 'S');

    const auto h = identity();
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
}

BOOST_AUTO_TEST_CASE(encode_refuses_what_decode_refuses) {
    auto s = state();
    s.cpus = 0;
    BOOST_TEST((encode_error(s) == DecodeError::bad_service_vm));
    s = state();
    s.split = 0x87;
    BOOST_TEST((encode_error(s) == DecodeError::bad_service_vm));
    s = state();
    s.network = {};
    BOOST_TEST((encode_error(s) == DecodeError::bad_service_vm));
    s = state();
    s.state = static_cast<proto::ServiceVmState>(5);
    BOOST_TEST((encode_error(s) == DecodeError::bad_service_vm));

    auto d = sanitized();
    d.action = 0;  // ok must say what it ran
    BOOST_TEST((encode_error(d) == DecodeError::bad_service_vm));
    d = sanitized();
    d.serial = {};
    BOOST_TEST((encode_error(d) == DecodeError::bad_service_vm));
    d = sanitized();
    d.result = proto::ServiceVmSanitize::unreachable;
    d.action = 0;
    BOOST_TEST((std::get<proto::DriveSanitizedReport>(round_trip(d)) == d));

    // Service VMs only on kvm, at most two, a split only with them.
    auto h = identity();
    h.service_vms = 3;
    BOOST_TEST((encode_error(h) == DecodeError::bad_service_vm));
    h = identity();
    h.service_vms = 0;
    BOOST_TEST((encode_error(h) == DecodeError::bad_service_vm));
    h.split = proto::split_not_mixed;
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    h = identity();
    h.profile = proto::Profile::harbor;
    h.key_custody.reset();
    BOOST_TEST((encode_error(h) == DecodeError::bad_service_vm));
}

BOOST_AUTO_TEST_CASE(decode_refuses_reserved_bytes_and_lengths) {
    auto b = bytes_of(state());
    b.at(proto::report_header_size + 7) = std::byte{1};
    BOOST_TEST((proto::decode_report(b).error() == DecodeError::reserved_not_zero));
    b = bytes_of(sanitized());
    b.at(proto::report_header_size + 3) = std::byte{1};
    BOOST_TEST((proto::decode_report(b).error() == DecodeError::reserved_not_zero));
    // One byte short: the header's body_len says 31.
    b = bytes_of(state());
    b.pop_back();
    b.at(0x18) = std::byte{31};
    BOOST_TEST((proto::decode_report(b).error() == DecodeError::truncated));
}

BOOST_AUTO_TEST_SUITE_END()
