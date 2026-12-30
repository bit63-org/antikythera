// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_vm_config.hpp"

#include <algorithm>
#include <charconv>
#include <set>

#include "hull/host_setup.hpp"
#include "hull/resource_allocator.hpp"

namespace ak::hull {

namespace {

using Result = std::expected<void, std::string>;

auto bad(std::string why) -> Result {
    return std::unexpected(std::move(why));
}

template<typename T> auto decimal(std::string_view s, T max) -> std::optional<T> {
    if (s.empty() || s.size() > 20 ||
        !std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; }) ||
        (s.size() > 1 && s[0] == '0')) {
        return std::nullopt;
    }
    T v{};
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v > max) {
        return std::nullopt;
    }
    return v;
}

// A non-empty strict cpulist.
auto cpus(std::string_view s) -> std::optional<std::vector<CpuId>> {
    auto l = parse_cpu_list(s);
    if (!l || l->empty()) {
        return std::nullopt;
    }
    return std::move(*l);
}

auto memory(std::string_view s) -> std::optional<std::uint32_t> {
    const auto m = decimal<std::uint32_t>(s, max_storage_vm_memory_mib);
    if (!m || *m == 0) {
        return std::nullopt;
    }
    return m;
}

auto absolute_normal(std::string_view s) -> bool {
    const std::filesystem::path p{s};
    return s.starts_with('/') && p.lexically_normal() == p && p.has_filename();
}

auto storage_vm_number(std::string_view s) -> std::optional<std::uint8_t> {
    const auto n = decimal<unsigned>(s, max_storage_vms);
    if (!n || *n == 0) {
        return std::nullopt;
    }
    return static_cast<std::uint8_t>(*n);
}

}  // namespace

auto StorageVmLines::line(std::span<const std::string_view> w)
    -> std::optional<std::expected<void, std::string>> {
    if (w[0] == "storage-vm") {
        return storage_vm(w);
    }
    if (w[0] == "storage-vm-drive") {
        return storage_vm_drive(w);
    }
    if (w[0] == "storage-vm-net") {
        return storage_vm_net(w);
    }
    return std::nullopt;
}

auto StorageVmLines::storage_vm(std::span<const std::string_view> w) -> Result {
    if (w.size() < 2 || w.size() % 2 != 0) {
        return bad(
            "storage-vm <n> cpus <list> [memory <MiB>] slot <n> functions <n> [image <path>] "
            "[interrupts relay|direct] [blank-drives leave|format]");
    }
    StorageVmRule rule;
    const auto number = storage_vm_number(w[1]);
    if (!number) {
        return bad("storage-vm number is 1 to 8");
    }
    rule.number = *number;
    bool have_cpus = false;
    bool have_memory = false;
    bool have_slot = false;
    bool have_functions = false;
    bool have_image = false;
    bool have_interrupts = false;
    bool have_blank = false;
    for (std::size_t i = 2; i + 1 < w.size(); i += 2) {
        const auto key = w[i];
        const auto value = w[i + 1];
        if (key == "cpus" && !have_cpus) {
            auto c = cpus(value);
            if (!c || c->size() < min_storage_vm_cpus) {
                return bad("storage-vm cpus is a list of at least three");
            }
            rule.cpus = std::move(*c);
            have_cpus = true;
        } else if (key == "memory" && !have_memory) {
            const auto m = memory(value);
            if (!m) {
                return bad("bad storage-vm memory");
            }
            rule.memory_mib = *m;
            have_memory = true;
        } else if (key == "slot" && !have_slot) {
            // Its sideband addresses are 0x10 + slot (proto/storage_vm_boot.hpp).
            const auto slot = decimal<unsigned>(value, proto::max_storage_vm_slot);
            if (!slot) {
                return bad("storage-vm slot is 0 to 111");
            }
            rule.slot = static_cast<std::uint8_t>(*slot);
            have_slot = true;
        } else if (key == "functions" && !have_functions) {
            const auto f = decimal<unsigned>(value, max_storage_vm_functions);
            if (!f || *f == 0) {
                return bad("storage-vm functions is 1 to 64");
            }
            rule.functions = static_cast<std::uint16_t>(*f);
            have_functions = true;
        } else if (key == "image" && !have_image) {
            if (!absolute_normal(value)) {
                return bad("storage-vm image is not an absolute normal path");
            }
            rule.image = std::filesystem::path{value};
            have_image = true;
        } else if (key == "interrupts" && !have_interrupts) {
            if (value != "relay" && value != "direct") {
                return bad("storage-vm interrupts is relay or direct");
            }
            rule.direct_interrupts = value == "direct";
            have_interrupts = true;
        } else if (key == "blank-drives" && !have_blank) {
            if (value != "leave" && value != "format") {
                return bad("storage-vm blank-drives is leave or format");
            }
            rule.format_blank_drives = value == "format";
            have_blank = true;
        } else {
            return bad("unknown or repeated storage-vm key");
        }
    }
    if (!have_cpus || !have_slot || !have_functions) {
        return bad("storage-vm needs cpus, slot and functions");
    }
    for (const auto& v : _vms) {
        if (v.number == rule.number) {
            return bad("storage-vm listed twice");
        }
    }
    _vms.push_back(std::move(rule));
    return {};
}

auto StorageVmLines::storage_vm_drive(std::span<const std::string_view> w) -> Result {
    if (w.size() != 4 || w[2] != "pci") {
        return bad("storage-vm-drive <n> pci <bdf>");
    }
    const auto number = storage_vm_number(w[1]);
    if (!number) {
        return bad("storage-vm number is 1 to 8");
    }
    if (!valid_bdf(w[3])) {
        return bad("bad storage-vm-drive address");
    }
    _drives.emplace_back(*number, std::string{w[3]});
    return {};
}

auto StorageVmLines::storage_vm_net(std::span<const std::string_view> w) -> Result {
    if (w.size() < 2) {
        return bad("storage-vm-net <n> pci <bdf> | storage-vm-net <n> oar-net vlan <n>");
    }
    const auto number = storage_vm_number(w[1]);
    if (!number) {
        return bad("storage-vm number is 1 to 8");
    }
    for (const auto& [n, _] : _nets) {
        if (n == *number) {
            return bad("second storage-vm-net line for one storage VM");
        }
    }
    StorageNetRule rule;
    std::size_t next = 0;
    if (w.size() >= 4 && w[2] == "pci") {
        if (!valid_bdf(w[3])) {
            return bad("bad storage-vm-net address");
        }
        rule.kind = StorageNetKind::pci;
        rule.bdf = std::string{w[3]};
        next = 4;
    } else if (w.size() >= 5 && w[2] == "oar-net" && w[3] == "vlan") {
        const auto vlan = decimal<unsigned>(w[4], 4094);
        if (!vlan || *vlan == 0) {
            return bad("storage-vm-net vlan is 1 to 4094");
        }
        rule.kind = StorageNetKind::oar_net_vlan;
        rule.vlan = static_cast<std::uint16_t>(*vlan);
        next = 5;
    } else {
        return bad("storage-vm-net <n> pci <bdf> | storage-vm-net <n> oar-net vlan <n>");
    }
    // address <ADDR/LEN> [gateway <ADDR>], at most one per family.
    if ((w.size() - next) % 2 != 0) {
        return bad("storage-vm-net takes address <ADDR/LEN> [gateway <ADDR>] pairs");
    }
    for (std::size_t i = next; i + 1 < w.size(); i += 2) {
        if (w[i] == "address") {
            auto ip = proto::parse_storage_vm_ip(w[i + 1]);
            if (!ip) {
                return bad("storage-vm-net address is ADDR/LEN");
            }
            if (std::ranges::any_of(rule.ips, [&](const proto::StorageVmIp& x) {
                    return x.family == ip->family;
                })) {
                return bad("storage-vm-net: one address per family");
            }
            rule.ips.push_back(*ip);
        } else if (w[i] == "gateway") {
            // The gateway of the last address, which must be its family's
            // and not have one yet.
            if (rule.ips.empty() || rule.ips.back().gateway ||
                !proto::set_storage_vm_gateway(rule.ips.back(), w[i + 1])) {
                return bad("storage-vm-net gateway follows an address of its family");
            }
        } else {
            return bad("storage-vm-net takes address <ADDR/LEN> [gateway <ADDR>] pairs");
        }
    }
    _nets.emplace_back(*number, std::move(rule));
    return {};
}

auto StorageVmLines::finish() const -> std::expected<std::vector<StorageVmRule>, std::string> {
    auto vms = _vms;
    std::ranges::sort(vms, {}, &StorageVmRule::number);
    if (vms.empty()) {
        if (!_drives.empty() || !_nets.empty()) {
            return std::unexpected(
                "storage-vm-drive and storage-vm-net need their storage-vm line");
        }
        return vms;
    }
    std::set<std::uint8_t> slots;
    for (const auto& v : vms) {
        if (!slots.insert(v.slot).second) {
            return std::unexpected("two storage VMs in one slot");
        }
    }
    auto find = [&vms](std::uint8_t n) -> StorageVmRule* {
        for (auto& v : vms) {
            if (v.number == n) {
                return &v;
            }
        }
        return nullptr;
    };
    for (const auto& [n, bdf] : _drives) {
        auto* v = find(n);
        if (v == nullptr) {
            return std::unexpected("storage-vm-drive names a storage VM with no storage-vm line");
        }
        v->drives.push_back(bdf);
    }
    std::set<std::uint8_t> netted;
    for (const auto& [n, rule] : _nets) {
        auto* v = find(n);
        if (v == nullptr) {
            return std::unexpected("storage-vm-net names a storage VM with no storage-vm line");
        }
        v->net = rule;
        netted.insert(n);
    }
    for (const auto& v : vms) {
        if (!netted.contains(v.number)) {
            return std::unexpected("every storage VM needs a storage-vm-net line");
        }
    }
    // No PCI function in two places among them; the profile checks them
    // against its own functions.
    std::set<std::string_view> functions;
    for (const auto& v : vms) {
        for (const auto& d : v.drives) {
            if (!functions.insert(d).second) {
                return std::unexpected("a storage-vm-drive names a function already in use");
            }
        }
        if (v.net.kind == StorageNetKind::pci && !functions.insert(v.net.bdf).second) {
            return std::unexpected("a storage-vm-net names a function already in use");
        }
    }
    // No CPU in two storage VMs.
    std::set<CpuId> seen;
    std::size_t listed = 0;
    for (const auto& v : vms) {
        listed += v.cpus.size();
        seen.insert(v.cpus.begin(), v.cpus.end());
    }
    if (seen.size() != listed) {
        return std::unexpected("a CPU is in two storage VMs");
    }
    return vms;
}

auto storage_vm_hugepages(std::span<const StorageVmRule> vms) -> std::uint32_t {
    std::uint32_t pages = 0;
    for (const auto& v : vms) {
        pages += (v.memory_mib + mib_per_hugepage - 1) / mib_per_hugepage;
    }
    return pages;
}

auto storage_vm_cpus(std::span<const StorageVmRule> vms) -> std::vector<CpuId> {
    std::set<CpuId> all;
    for (const auto& v : vms) {
        all.insert(v.cpus.begin(), v.cpus.end());
    }
    return {all.begin(), all.end()};
}

auto storage_vm_inventory(std::span<const StorageVmRule> vms) -> std::vector<InventoryEntry> {
    std::vector<InventoryEntry> out;
    for (const auto& v : vms) {
        for (std::uint16_t f = 0; f < v.functions; ++f) {
            InventoryEntry e;
            e.ref = {.slot = v.slot, .type = helm::mailbox::DeviceType::blk_fn, .function = f};
            e.kind = FunctionKind::storage_vm;
            e.storage_vm = v.number;
            out.push_back(std::move(e));
        }
    }
    return out;
}

auto find_storage_vm(std::span<const StorageVmRule> vms, std::uint8_t number)
    -> const StorageVmRule* {
    for (const auto& v : vms) {
        if (v.number == number) {
            return &v;
        }
    }
    return nullptr;
}

}  // namespace ak::hull
