// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/service_vm_commands.hpp"

#include <algorithm>
#include <utility>

namespace ak::hull {

namespace {

namespace mb = helm::mailbox;

}  // namespace

ServiceVmCommands::ServiceVmCommands(ServiceVmSupervisor& vms, DriveSanitizer& sanitizer,
                                     std::vector<ServiceDrive> serials)
    : _vms{&vms}, _sanitizer{&sanitizer}, _serials{std::move(serials)} {}

auto ServiceVmCommands::running(proto::ServiceKind s) const -> bool {
    return std::ranges::any_of(_runs, [s](const Run& r) { return r.service == s; });
}

auto ServiceVmCommands::state_of(proto::ServiceKind s) const -> mb::ServiceVmState {
    const auto* plan = _vms->plan(s);
    return mb::ServiceVmState{
        .service = static_cast<std::uint8_t>(s),
        .state = running(s) ? mb::ServiceVmRunState::sanitizing
                            : _vms->state(s).value_or(mb::ServiceVmRunState::stopped),
        .restarts = _vms->restarts(s),
        .drives = static_cast<std::uint8_t>(plan == nullptr ? 0 : plan->line.drives.size())};
}

auto ServiceVmCommands::serial_of(const std::string& bdf) const -> std::string {
    const auto it =
        std::ranges::find_if(_serials, [&](const ServiceDrive& d) { return d.bdf == bdf; });
    return it == _serials.end() ? std::string{} : it->serial;
}

auto ServiceVmCommands::command(const mb::ServiceVmCommand& cmd) -> CommandOutcome {
    const auto s = static_cast<proto::ServiceKind>(cmd.service);
    const auto* plan = proto::known(s) ? _vms->plan(s) : nullptr;
    if (plan == nullptr) {
        return {.status = mb::Status::unknown_device, .payload = {}};
    }
    const auto answer = [&] {
        const auto body = mb::encode_service_vm_state(state_of(s));
        return CommandOutcome{.status = mb::Status::ok,
                              .payload = std::vector<std::byte>{body.begin(), body.end()}};
    };
    if (cmd.op == mb::ServiceVmOp::status) {
        return answer();
    }
    if (running(s)) {
        return {.status = mb::Status::conflict, .payload = {}};
    }
    switch (cmd.op) {
        case mb::ServiceVmOp::stop:
            (void)_vms->stop(s);
            break;
        case mb::ServiceVmOp::start:
            (void)_vms->start(s);
            break;
        case mb::ServiceVmOp::sanitize: {
            // Reaped before stop() returns: the drives' groups are root's.
            (void)_vms->stop(s);
            Run run{.service = s, .drives = {}};
            for (std::size_t i = 0; i < plan->line.drives.size(); ++i) {
                const auto& bdf = plan->functions[i].bdf;
                run.drives.push_back(Drive{.bdf = bdf, .run = _sanitizer->begin(bdf)});
            }
            _runs.push_back(std::move(run));
            (void)poll();
            break;
        }
        case mb::ServiceVmOp::status:
            break;
    }
    return answer();
}

auto ServiceVmCommands::poll() -> bool {
    bool any = false;
    for (auto& r : _runs) {
        for (auto& d : r.drives) {
            if (!d.run) {
                continue;
            }
            if (const auto outcome = d.run->poll()) {
                _events.push_back(
                    mb::DriveSanitized{.service = static_cast<std::uint8_t>(r.service),
                                       .result = outcome->result,
                                       .action = outcome->action,
                                       .serial = mb::drive_serial_field(serial_of(d.bdf))});
                d.run.reset();  // closes the drive's VFIO function
                any = true;
            }
        }
    }
    std::erase_if(_runs, [](const Run& r) {
        return std::ranges::none_of(r.drives, [](const Drive& d) { return d.run != nullptr; });
    });
    return any;
}

auto ServiceVmCommands::take_events() -> std::vector<mb::DriveSanitized> {
    std::vector<mb::DriveSanitized> out{std::make_move_iterator(_events.begin()),
                                        std::make_move_iterator(_events.end())};
    _events.clear();
    return out;
}

}  // namespace ak::hull
