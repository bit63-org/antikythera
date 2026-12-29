// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/agent_handler.hpp"

#include <cstdio>
#include <print>
#include <variant>

#include "helm/oar_protocol.hpp"
#include "common/build_options.hpp"
#include "hull/service_vm_commands.hpp"

namespace ak::hull {

namespace mb = helm::mailbox;

namespace {

template<class... Ts> struct Overloaded : Ts... {
    using Ts::operator()...;
};

auto just(mb::Status s) -> CommandOutcome {
    return {.status = s, .payload = {}};
}

}  // namespace

auto AgentHandler::target_function(std::uint64_t vm_id) const -> mb::Status {
    return _supervisor->contains(vm_id) ? mb::Status::ok : mb::Status::unknown_vm;
}

auto AgentHandler::handle(const mb::Message& /*msg*/, const mb::Body& body) -> CommandOutcome {
    auto outcome = dispatch(body);
    // internal_error tells helm and the controller nothing more; the
    // console (or journal) gets the step that failed and the VMM's reason.
    if (const auto why = _supervisor->take_failure(); !why.empty()) {
        std::println(stderr, "hull-agent: {}", why);
    }
    return outcome;
}

auto AgentHandler::dispatch(const mb::Body& body) -> CommandOutcome {
    return std::visit(
        Overloaded{
            [&](const mb::CreateVm& c) { return just(_supervisor->create(c)); },
            [&](const mb::DestroyVm& c) { return just(_supervisor->destroy(c)); },
            [&](const mb::ListVms&) { return _supervisor->list(); },
            [&](const mb::VmStatus& c) { return _supervisor->status(c); },
            [&](const mb::VmCensus& c) { return _supervisor->census(c); },
            [&](const mb::AttachDevice& c) { return just(_supervisor->attach(c.vm_id, c.device)); },
            [&](const mb::AttachVolume& c) {
                if (helm::oar::is_target_function(c.device.function)) {
                    return just(target_function(c.vm_id));
                }
                return just(_supervisor->attach(c.vm_id, c.device));
            },
            [&](const mb::DetachDevice& c) {
                return just(_supervisor->detach(c.vm_id, c.device, c.timeout_s, c.policy));
            },
            [&](const mb::DetachVolume& c) {
                if (helm::oar::is_target_function(c.device.function)) {
                    return just(target_function(c.vm_id));
                }
                return just(_supervisor->detach(c.vm_id, c.device, c.timeout_s, c.policy));
            },
            [](const mb::CreateVolume&) { return just(mb::Status::ok); },
            [](const mb::DeleteVolume&) { return just(mb::Status::ok); },
            [](const mb::RewrapVolume&) { return just(mb::Status::ok); },
            // helm withdraws a busy cooperative detach itself and never
            // relays the command: there is nothing here to withdraw.
            [](const mb::WithdrawDetach&) { return just(mb::Status::unsupported); },
            // helm runs the copy on its storage role once hull has
            // checked the signature: hull has nothing to do.
            [](const mb::ConvertVolume&) { return just(mb::Status::ok); },
            [](const mb::CreateNetwork&) { return just(mb::Status::ok); },
            [](const mb::DeleteNetwork&) { return just(mb::Status::ok); },
            [&](const mb::ServiceVmCommand& c) {
#if AK_CARDLESS_HOSTS
                return _service != nullptr ? _service->command(c) : just(mb::Status::unsupported);
#else
                // No service VMs in this build (cardless-host-option
                // Requirement 2.4).
                (void)c;
                return just(mb::Status::unsupported);
#endif
            },
            // Responses and events never reach a handler (the client only
            // passes commands); answer defensively all the same.
            [](const auto&) { return just(mb::Status::malformed); },
        },
        body);
}

}  // namespace ak::hull
