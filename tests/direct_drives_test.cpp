// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 20b (Requirement 20.3-20.5): hull's
// direct-attached drives. Each drive's states (sanitizing, ready, in_use,
// held) and the events they send helm, over a scripted sanitizer and
// identity probe; that boot never wipes a drive and holds one with data;
// the firmware check after a VM; the periodic resend; and identify_over()
// on the model controller.

#define BOOST_TEST_MODULE direct_drives_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/direct_drives.hpp"
#include "nvme_model.hpp"
#include "test_support.hpp"

namespace mb = ak::helm::mailbox;
using ak::hull::DirectDrives;
using ak::hull::DriveIdentity;
using ak::hull::DriveOutcome;
using ak::hull::InventoryEntry;

BOOST_TEST_DONT_PRINT_LOG_VALUE(mb::DirectDriveState)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<mb::DirectDriveState>)

namespace {

// A sanitize that finishes with `outcome` on its `polls`-th poll.
class ScriptedSanitize final : public ak::hull::DriveSanitize {
public:
    ScriptedSanitize(DriveOutcome outcome, int polls) : _outcome{outcome}, _left{polls} {}
    [[nodiscard]] auto poll() -> std::optional<DriveOutcome> override {
        if (--_left > 0) {
            return std::nullopt;
        }
        return _outcome;
    }

private:
    DriveOutcome _outcome;
    int _left;
};

class ScriptedSanitizer final : public ak::hull::DriveSanitizer {
public:
    DriveOutcome outcome{.result = mb::SanitizeResult::ok, .action = 4};
    int polls = 1;
    std::vector<std::string> begun;

    [[nodiscard]] auto begin(const std::string& bdf)
        -> std::unique_ptr<ak::hull::DriveSanitize> override {
        begun.push_back(bdf);
        return std::make_unique<ScriptedSanitize>(outcome, polls);
    }
};

class ScriptedProbe final : public ak::hull::DriveProbe {
public:
    std::map<std::string, DriveIdentity> drives;

    [[nodiscard]] auto identify(const std::string& bdf)
        -> std::expected<DriveIdentity, std::string> override {
        const auto it = drives.find(bdf);
        if (it == drives.end()) {
            return std::unexpected("no drive at " + bdf);
        }
        return it->second;
    }
};

constexpr std::uint8_t slot = 4;
constexpr std::uint64_t vm = 0x0102'0304'0506'0708ULL;
constexpr std::uint64_t tib = 1ULL << 40U;

auto drive(std::uint16_t function, std::string bdf) -> InventoryEntry {
    return InventoryEntry{
        .ref = {.slot = slot, .type = mb::DeviceType::nvme_drive, .function = function},
        .bdf = std::move(bdf)};
}

auto identity(std::string serial) -> DriveIdentity {
    return {.serial = std::move(serial),
            .model = "Samsung PM9A3",
            .firmware = "GDC5602Q",
            .firmware_slot = 1,
            .size_bytes = 4 * tib,
            .erased = true};
}

template<typename T> auto all_of(const std::vector<mb::Body>& events) -> std::vector<T> {
    std::vector<T> out;
    for (const auto& e : events) {
        if (const auto* t = std::get_if<T>(&e)) {
            out.push_back(*t);
        }
    }
    return out;
}

// Two drives on slot 4, a sanitizer and a probe that know both, and a
// clock the test moves.
struct Host {
    ScriptedSanitizer sanitizer;
    ScriptedProbe probe;
    DirectDrives::Clock::time_point clock{};
    DirectDrives drives;

    Host()
        : drives{{drive(0, "0000:04:00.0"), drive(1, "0000:05:00.0")},
                 sanitizer,
                 probe,
                 DirectDrives::Options{.resend = std::chrono::seconds{60},
                                       .now = [this] { return clock; }}} {
        probe.drives["0000:04:00.0"] = identity("S64DNE0R100001");
        probe.drives["0000:05:00.0"] = identity("S64DNE0R100002");
    }

    // start(), then polls until nothing is left to finish.
    auto boot() -> std::vector<mb::Body> {
        drives.start();
        while (drives.poll()) {
        }
        return drives.take_events();
    }
};

auto state_of(const Host& h, std::uint16_t function) -> std::optional<mb::DirectDriveState> {
    return h.drives.state({.slot = slot, .type = mb::DeviceType::nvme_drive, .function = function});
}

}  // namespace

BOOST_AUTO_TEST_SUITE(direct_drives, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(an_empty_drive_is_ready_at_boot_without_a_wipe) {
    Host h;
    // Only the drives: other entries are not hull's direct drives.
    BOOST_TEST(h.drives.count() == 2U);
    BOOST_TEST(!h.drives.ready(drive(0, "0000:04:00.0")));
    h.drives.start();
    BOOST_TEST(h.sanitizer.begun.empty());
    BOOST_TEST(h.drives.ready(drive(0, "0000:04:00.0")));
    const auto e = h.drives.take_events();
    const auto first = all_of<mb::DirectDriveEvent>(e);
    BOOST_TEST_REQUIRE(first.size() == 2U);
    BOOST_TEST(first[0].state == mb::DirectDriveState::ready);
    BOOST_TEST(first[0].slot == slot);
    BOOST_TEST(first[1].function == 1U);
    BOOST_TEST(first[0].size_bytes == 4 * tib);
    BOOST_TEST(first[0].serial == mb::drive_text_field<mb::drive_serial_size>("S64DNE0R100001"));
    BOOST_TEST(first[0].firmware == mb::drive_text_field<mb::drive_firmware_size>("GDC5602Q"));
    BOOST_TEST(first[0].model == mb::drive_text_field<mb::drive_model_size>("Samsung PM9A3"));
    BOOST_TEST(all_of<mb::DriveSanitized>(e).empty());
    BOOST_TEST(all_of<mb::DeviceReleased>(e).empty());
    BOOST_TEST(all_of<mb::HostFault>(e).empty());
    BOOST_TEST(!h.drives.poll());
}

// A drive with data at boot may be a tenant's from before a crash, or a
// storage VM's, khold's or the boot disk named by mistake: held, never
// wiped, never handed out.
BOOST_AUTO_TEST_CASE(a_drive_holding_data_at_boot_is_held_not_wiped) {
    Host h;
    h.probe.drives["0000:05:00.0"].erased = false;
    const auto e = h.boot();
    BOOST_TEST(h.sanitizer.begun.empty());
    BOOST_TEST(state_of(h, 1) == mb::DirectDriveState::held);
    BOOST_TEST(state_of(h, 0) == mb::DirectDriveState::ready);
    BOOST_TEST(!h.drives.ready(drive(1, "0000:05:00.0")));
    const auto faults = all_of<mb::HostFault>(e);
    BOOST_TEST_REQUIRE(faults.size() == 1U);
    BOOST_TEST((faults[0].code == mb::FaultCode::device_lost));
    BOOST_TEST(faults[0].detail == (1U | (5U << 16U)));
    BOOST_TEST(all_of<mb::DriveSanitized>(e).empty());
    BOOST_TEST(all_of<mb::DeviceReleased>(e).empty());
    // The pool never takes it, so a VM's end can never wipe it either.
    h.drives.taken(drive(1, "0000:05:00.0"), vm);
    BOOST_TEST(state_of(h, 1) == mb::DirectDriveState::held);
}

BOOST_AUTO_TEST_CASE(a_drive_it_cannot_read_is_held_and_never_sanitized) {
    Host h;
    h.probe.drives.erase("0000:05:00.0");
    const auto e = h.boot();
    BOOST_TEST(h.sanitizer.begun.empty());
    BOOST_TEST(state_of(h, 1) == mb::DirectDriveState::held);
    BOOST_TEST(state_of(h, 0) == mb::DirectDriveState::ready);
    const auto faults = all_of<mb::HostFault>(e);
    BOOST_TEST_REQUIRE(faults.size() == 1U);
    BOOST_TEST((faults[0].code == mb::FaultCode::device_lost));
    BOOST_TEST(faults[0].slot == slot);
    BOOST_TEST(faults[0].detail == (1U | (1U << 16U)));
    BOOST_TEST(!h.drives.ready(drive(1, "0000:05:00.0")));
}

BOOST_AUTO_TEST_CASE(a_failed_sanitize_holds_the_drive) {
    Host h;
    (void)h.boot();
    const auto d0 = drive(0, "0000:04:00.0");
    h.drives.taken(d0, vm);
    (void)h.drives.take_events();
    h.sanitizer.outcome = {.result = mb::SanitizeResult::failed, .action = 2};
    h.drives.released(d0, vm, true);
    BOOST_TEST(h.drives.poll());
    const auto e = h.drives.take_events();
    const auto done = all_of<mb::DriveSanitized>(e);
    BOOST_TEST_REQUIRE(done.size() == 1U);
    BOOST_TEST((done[0].result == mb::SanitizeResult::failed));
    BOOST_TEST(state_of(h, 0) == mb::DirectDriveState::held);
    const auto faults = all_of<mb::HostFault>(e);
    BOOST_TEST_REQUIRE(faults.size() == 1U);
    BOOST_TEST(faults[0].detail == (0U | (2U << 16U)));
    const auto released = all_of<mb::DeviceReleased>(e);
    BOOST_TEST_REQUIRE(released.size() == 1U);
    BOOST_TEST((released[0].reset == mb::ResetResult::failed));
}

BOOST_AUTO_TEST_CASE(a_vm_holds_a_drive_then_hull_sanitizes_it_again) {
    Host h;
    (void)h.boot();
    const auto d0 = drive(0, "0000:04:00.0");
    h.drives.taken(d0, vm);
    BOOST_TEST(state_of(h, 0) == mb::DirectDriveState::in_use);
    BOOST_TEST(!h.drives.ready(d0));
    auto e = h.drives.take_events();
    BOOST_TEST_REQUIRE(all_of<mb::DirectDriveEvent>(e).size() == 1U);
    BOOST_TEST(all_of<mb::DirectDriveEvent>(e)[0].state == mb::DirectDriveState::in_use);
    // Taking a drive that is not ready changes nothing.
    h.drives.taken(d0, vm + 1);
    BOOST_TEST(h.drives.take_events().empty());

    h.sanitizer.polls = 3;
    h.drives.released(d0, vm, true);
    BOOST_TEST(h.sanitizer.begun == std::vector<std::string>{"0000:04:00.0"});
    BOOST_TEST(state_of(h, 0) == mb::DirectDriveState::sanitizing);
    BOOST_TEST(!h.drives.poll());
    BOOST_TEST(!h.drives.poll());
    // DEVICE_RELEASED waits for the sanitize.
    BOOST_TEST(all_of<mb::DeviceReleased>(h.drives.take_events()).empty());
    BOOST_TEST(h.drives.poll());
    e = h.drives.take_events();
    BOOST_TEST_REQUIRE(all_of<mb::DriveSanitized>(e).size() == 1U);
    const auto released = all_of<mb::DeviceReleased>(e);
    BOOST_TEST_REQUIRE(released.size() == 1U);
    BOOST_TEST(released[0].vm_id == vm);
    BOOST_TEST((released[0].device == d0.ref));
    BOOST_TEST((released[0].reset == mb::ResetResult::ok));
    BOOST_TEST(state_of(h, 0) == mb::DirectDriveState::ready);
    // In order: the sanitize's result, the state, then the release.
    BOOST_TEST_REQUIRE(e.size() == 3U);
    BOOST_TEST(std::holds_alternative<mb::DriveSanitized>(e[0]));
    BOOST_TEST(std::holds_alternative<mb::DirectDriveEvent>(e[1]));
    BOOST_TEST(std::holds_alternative<mb::DeviceReleased>(e[2]));
}

BOOST_AUTO_TEST_CASE(new_firmware_after_a_vm_holds_the_drive) {
    for (const bool revision : {true, false}) {
        BOOST_TEST_CONTEXT((revision ? "revision" : "active slot")) {
            Host h;
            (void)h.boot();
            const auto d0 = drive(0, "0000:04:00.0");
            h.drives.taken(d0, vm);
            (void)h.drives.take_events();
            auto& now = h.probe.drives["0000:04:00.0"];
            if (revision) {
                now.firmware = "GDC5603Q";
            } else {
                now.firmware_slot = 2;
            }
            h.drives.released(d0, vm, true);
            BOOST_TEST(h.drives.poll());
            const auto e = h.drives.take_events();
            BOOST_TEST(state_of(h, 0) == mb::DirectDriveState::held);
            const auto faults = all_of<mb::HostFault>(e);
            BOOST_TEST_REQUIRE(faults.size() == 1U);
            BOOST_TEST(faults[0].detail == (3U << 16U));
            const auto released = all_of<mb::DeviceReleased>(e);
            BOOST_TEST_REQUIRE(released.size() == 1U);
            BOOST_TEST((released[0].reset == mb::ResetResult::failed));
            BOOST_TEST(!h.drives.ready(d0));
        }
    }
}

BOOST_AUTO_TEST_CASE(a_failed_reset_holds_the_drive_without_a_sanitize) {
    Host h;
    (void)h.boot();
    const auto d1 = drive(1, "0000:05:00.0");
    h.drives.taken(d1, vm);
    (void)h.drives.take_events();
    h.drives.released(d1, vm, false);
    BOOST_TEST(h.sanitizer.begun.empty());
    const auto e = h.drives.take_events();
    BOOST_TEST(state_of(h, 1) == mb::DirectDriveState::held);
    const auto faults = all_of<mb::HostFault>(e);
    BOOST_TEST_REQUIRE(faults.size() == 1U);
    BOOST_TEST(faults[0].detail == (1U | (4U << 16U)));
    const auto released = all_of<mb::DeviceReleased>(e);
    BOOST_TEST_REQUIRE(released.size() == 1U);
    BOOST_TEST(released[0].vm_id == vm);
    BOOST_TEST((released[0].reset == mb::ResetResult::failed));
    BOOST_TEST(!h.drives.poll());
}

BOOST_AUTO_TEST_CASE(every_state_goes_again_on_connect_and_each_interval) {
    Host h;
    (void)h.boot();
    h.drives.resend_states();
    auto states = all_of<mb::DirectDriveEvent>(h.drives.take_events());
    BOOST_TEST_REQUIRE(states.size() == 2U);
    BOOST_TEST(states[1].state == mb::DirectDriveState::ready);

    h.clock += std::chrono::seconds{59};
    (void)h.drives.poll();
    BOOST_TEST(h.drives.take_events().empty());
    h.clock += std::chrono::seconds{1};
    (void)h.drives.poll();
    states = all_of<mb::DirectDriveEvent>(h.drives.take_events());
    BOOST_TEST(states.size() == 2U);
    (void)h.drives.poll();
    BOOST_TEST(h.drives.take_events().empty());
}

BOOST_AUTO_TEST_CASE(every_event_encodes) {
    Host h;
    h.probe.drives.erase("0000:05:00.0");
    auto e = h.boot();
    h.drives.taken(drive(0, "0000:04:00.0"), vm);
    h.drives.released(drive(0, "0000:04:00.0"), vm, true);
    while (h.drives.poll()) {
    }
    for (auto& b : h.drives.take_events()) {
        e.push_back(std::move(b));
    }
    BOOST_TEST(e.size() > 5U);
    for (const auto& b : e) {
        // Events carry no key and no server.
        mb::Header head;
        head.type = mb::type_of(b);
        head.seq = 1;
        const auto body = mb::encode_body(b);
        head.body_len = static_cast<std::uint16_t>(body.size());
        const auto slot = mb::encode(head, body, std::array<std::byte, mb::signature_size>{});
        BOOST_TEST_REQUIRE(slot.has_value());
        const auto msg = mb::decode(*slot);
        BOOST_TEST_REQUIRE(msg.has_value());
        const auto back = mb::decode_body(*msg);
        BOOST_TEST_REQUIRE(back.has_value(), std::to_underlying(head.type));
        BOOST_TEST((*back == b));
    }
}

BOOST_AUTO_TEST_CASE(identify_over_reads_what_the_drive_says) {
    using namespace ak::test::nvme_model;  // NOLINT(google-build-using-namespace)
    ModelNvme m;
    m.serial = "S64DNE0R100001";
    m.firmware = "GDC5602Q";
    m.tnvmcap = 4 * tib;
    m.active_slot = 3;
    m.data_erased = true;
    const auto id = ak::hull::identify_over(m, fast());
    BOOST_TEST_REQUIRE(id.has_value(), id.error());
    BOOST_TEST(id->serial == "S64DNE0R100001");
    BOOST_TEST(id->model == "AK Model NVMe");
    BOOST_TEST(id->firmware == "GDC5602Q");
    BOOST_TEST(id->firmware_slot == 3U);
    BOOST_TEST(id->size_bytes == 4 * tib);
    BOOST_TEST(id->erased);
    BOOST_TEST((m.cc & 1U) == 0U);  // left disabled for the sanitize
    m.data_erased = false;          // written since: not erased
    BOOST_TEST(!ak::hull::identify_over(m, fast())->erased);
    m.data_erased = true;

    m.serial.clear();
    m.serial = std::string(20, ' ');
    BOOST_TEST(!ak::hull::identify_over(m, fast()).has_value());
    m.serial = "S64DNE0R100001";
    m.active_slot = 0;
    const auto bad = ak::hull::identify_over(m, fast());
    BOOST_TEST_REQUIRE(!bad.has_value());
    BOOST_TEST(bad.error().starts_with("firmware slot log"));
}

BOOST_AUTO_TEST_SUITE_END()
