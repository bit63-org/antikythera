// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the text hull's init and agent read (.kiro/specs/hull-host-agent/
// task 3): the allow-list, the inventory file, the server ID sources and
// the controller key list. None may crash; an accepted inventory must
// survive a format/parse round trip unchanged; an accepted config must
// name valid ports, no slot or SR-IOV port twice, and no SR-IOV PF a
// slot could hand out; a kvm config must hold its CPUs apart.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <set>
#include <string_view>

#include "hull/host_setup.hpp"

using namespace ak::hull;

extern "C" auto LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) -> int {
    const std::string_view text{reinterpret_cast<const char*>(data), size};

    if (const auto c = parse_host_config(text)) {
        // host-model-profiles Requirement 7: bounded page counts, and a
        // guest CPU list that is non-empty and strictly ascending.
        if (c->hugepages &&
            ((c->hugepages->kind == HugepageRule::Kind::count &&
              (c->hugepages->value == 0 || c->hugepages->value > max_hugepage_count)) ||
             (c->hugepages->kind == HugepageRule::Kind::keep &&
              c->hugepages->value > max_hugepage_keep_gib))) {
            std::abort();
        }
        if (c->guest_cpus) {
            if (c->guest_cpus->empty()) {
                std::abort();
            }
            for (std::size_t i = 1; i < c->guest_cpus->size(); ++i) {
                if ((*c->guest_cpus)[i - 1] >= (*c->guest_cpus)[i]) {
                    std::abort();
                }
            }
        }
        std::set<unsigned> slots;
        for (const auto& s : c->slots) {
            if (!valid_bdf(s.port) || s.slot == 0xFF || !slots.insert(s.slot).second) {
                std::abort();
            }
        }
        std::set<std::string_view> ports;
        for (const auto& r : c->sriov) {
            if (!valid_bdf(r.port) || r.vfs == 0 || !ports.insert(r.port).second) {
                std::abort();
            }
            for (const auto& s : c->slots) {
                if (s.port == r.port && s.id == r.pf) {
                    std::abort();
                }
            }
        }
        // helm-kvm-guests task 3: a kvm config has no mailbox line, between
        // one and three seats, no CPU in two places, and no tenant CPU among
        // the ones it holds back.
        if (c->kvm) {
            const auto& k = *c->kvm;
            const auto seats = kvm_seats(k);
            if (seats.empty() || seats.size() > ak::proto::max_helm_group_guests ||
                c->mailbox != PciId{}) {
                std::abort();
            }
            std::size_t listed = 0;
            for (const auto& s : seats) {
                listed += s.cpus.size();
                if (s.cpus.empty() || s.memory_mib == 0) {
                    std::abort();
                }
            }
            for (const auto& b : k.boards) {
                listed += b.cpus.size();
            }
            // storage-vm-nvme task 5: at most eight storage VMs, by
            // number, each with at least three CPUs and some controllers,
            // never beside board oar-blk.
            unsigned last = 0;
            for (const auto& v : k.storage_vms) {
                listed += v.cpus.size();
                if (v.number <= last || v.number > max_storage_vms ||
                    v.cpus.size() < min_storage_vm_cpus || v.functions == 0 || v.memory_mib == 0) {
                    std::abort();
                }
                last = v.number;
                for (const auto& b : k.boards) {
                    if (b.board == ak::proto::SoftwareBoard::oar_blk || b.slot == v.slot) {
                        std::abort();
                    }
                }
            }
            const auto reserved = kvm_reserved_cpus(k);
            if (reserved.size() != listed) {
                std::abort();
            }
            for (const auto t : kvm_tenant_cpus(reserved, k)) {
                static_cast<void>(t);
                std::abort();
            }
        }
    }

    if (const auto inv = parse_inventory(text)) {
        const auto again = parse_inventory(format_inventory(*inv));
        if (!again || *again != *inv) {
            std::abort();
        }
    }

    if (const auto id = server_id_from_cmdline(text); id && *id == 0) {
        std::abort();
    }
    if (const auto id = server_id_from_text(text); id && *id == 0) {
        std::abort();
    }

    if (const auto keys = parse_controller_keys(text)) {
        for (const auto& k : *keys) {
            if (k.id == 0) {
                std::abort();
            }
        }
    }
    return 0;
}
