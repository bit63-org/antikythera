// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// AgentHandler: what hull does with each authenticated command
// (.kiro/specs/hull-host-agent/ tasks 8 and 9; design.md "Error handling").
//
//   CREATE_VM, DESTROY_VM, LIST_VMS, VM_STATUS   the VmSupervisor
//   ATTACH_DEVICE, DETACH_DEVICE,
//   ATTACH_VOLUME, DETACH_VOLUME                 the VmSupervisor (task 9); the
//                                                volume key and the network
//                                                identity are helm's, so hull
//                                                sees only the function. A
//                                                target function (NVMe/TCP or
//                                                iSCSI, storage-vm-nvme task
//                                                17) has no device: the guest
//                                                reaches it over its NIC, so
//                                                hull plugs nothing and
//                                                answers ok for a known VM
//   CREATE_VOLUME, DELETE_VOLUME, REWRAP_VOLUME,
//   CREATE_NETWORK, DELETE_NETWORK               ok: the work is helm's and
//                                                the data-plane roles'. hull's
//                                                part is the check the mailbox
//                                                client already made: helm
//                                                commits these only on hull's
//                                                ok, i.e. once the controller's
//                                                signature has verified here.
//
// Every command gets exactly one outcome; nothing here throws.

#include "hull/mailbox_client.hpp"
#include "hull/vm_supervisor.hpp"

namespace ak::hull {

class ServiceVmCommands;

class AgentHandler final : public CommandHandler {
public:
    explicit AgentHandler(VmSupervisor& supervisor) noexcept : _supervisor{&supervisor} {}

    // SERVICE_VM goes here on a storage host (hull-host-agent task 12c);
    // without it the command answers unsupported.
    auto set_service_vms(ServiceVmCommands* commands) noexcept -> void { _service = commands; }

    auto handle(const helm::mailbox::Message& msg, const helm::mailbox::Body& body)
        -> CommandOutcome override;

private:
    [[nodiscard]] auto target_function(std::uint64_t vm_id) const -> helm::mailbox::Status;
    auto dispatch(const helm::mailbox::Body& body) -> CommandOutcome;

    VmSupervisor* _supervisor;
    ServiceVmCommands* _service{nullptr};
};

}  // namespace ak::hull
