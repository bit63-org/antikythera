// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/service_vm_config.hpp"

#include <algorithm>
#include <charconv>
#include <set>
#include <span>

#include "hull/host_setup.hpp"

namespace ak::hull {

namespace {

namespace limits = service_layout_limits;

auto fail(std::size_t line, std::string reason) -> std::unexpected<LayoutFailure> {
    return std::unexpected(LayoutFailure{.line = line, .reason = std::move(reason)});
}

// Decimal, no sign, no leading zero, at most `max`.
auto decimal(std::string_view s, std::uint64_t max) -> std::optional<std::uint64_t> {
    if (s.empty() || s.size() > 20 || (s.size() > 1 && s.front() == '0')) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v > max) {
        return std::nullopt;
    }
    return v;
}

auto serial_ok(std::string_view s) -> bool {
    return !s.empty() && s.size() <= limits::serial && std::ranges::all_of(s, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               c == '-' || c == '_' || c == '.';
    });
}

auto split(std::string_view s, char sep) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    for (;;) {
        const auto at = s.find(sep);
        out.push_back(s.substr(0, at));
        if (at == std::string_view::npos) {
            return out;
        }
        s.remove_prefix(at + 1);
    }
}

// service-vm <service> cpus <list> mem <MiB>M drives <serials> net <kind> <function>
auto vm_line(std::span<const std::string_view> w) -> std::expected<ServiceVmLine, std::string> {
    if (w.size() != 11 || w[2] != "cpus" || w[4] != "mem" || w[6] != "drives" || w[8] != "net") {
        return std::unexpected(
            "service-vm <khold|s3_storage> cpus <list> mem <MiB>M drives <serial>[,...] "
            "net vf <bdf>/<index> | net port <bdf>");
    }
    ServiceVmLine vm;
    const auto service = proto::parse_service_kind(w[1]);
    if (!service) {
        return std::unexpected("a service VM runs khold or s3_storage");
    }
    vm.service = *service;
    auto cpus = parse_cpu_list(w[3]);
    // A trailing newline is the kernel's; a word never has one.
    if (!cpus || cpus->empty() || w[3].back() == '\n') {
        return std::unexpected("the cpus are not a CPU list (8-10,12)");
    }
    vm.cpus = std::move(*cpus);
    const auto mem = w[5].ends_with('M')
                         ? decimal(w[5].substr(0, w[5].size() - 1), limits::max_memory_mib)
                         : std::nullopt;
    if (!mem || *mem < limits::min_memory_mib) {
        return std::unexpected("mem is <MiB>M, 512 MiB to 16 TiB");
    }
    vm.memory_mib = *mem;
    const auto drives = split(w[7], ',');
    if (drives.size() > limits::drives) {
        return std::unexpected("more than 32 drives");
    }
    for (const auto d : drives) {
        if (!serial_ok(d)) {
            return std::unexpected("a drive serial is 1-128 letters, digits, '-', '_' and '.'");
        }
        vm.drives.emplace_back(d);
    }
    if (w[9] == "port" && valid_bdf(w[10])) {
        vm.net = {.kind = ServiceNetKind::port, .bdf = std::string{w[10]}};
    } else if (w[9] == "vf") {
        const auto slash = w[10].find('/');
        const auto pf = w[10].substr(0, slash);
        const auto index = slash == std::string_view::npos
                               ? std::nullopt
                               : decimal(w[10].substr(slash + 1), limits::max_vf_index);
        if (!index || !valid_bdf(pf)) {
            return std::unexpected("net vf is <physical function bdf>/<index 0-255>");
        }
        vm.net = {.kind = ServiceNetKind::vf,
                  .bdf = std::string{pf},
                  .vf_index = static_cast<std::uint16_t>(*index)};
    } else {
        return std::unexpected("net is vf <bdf>/<index> or port <bdf>");
    }
    return vm;
}

}  // namespace

auto ServiceLayout::find(proto::ServiceKind s) const -> const ServiceVmLine* {
    const auto it = std::ranges::find(vms, s, &ServiceVmLine::service);
    return it == vms.end() ? nullptr : &*it;
}

auto parse_service_layout(std::string_view text) -> std::expected<ServiceLayout, LayoutFailure> {
    ServiceLayout out;
    if (text.empty()) {
        return out;
    }
    if (text.back() != '\n') {
        return fail(0, "the last line does not end");
    }
    text.remove_suffix(1);
    std::size_t n = 0;
    bool mixed_line = false;
    std::set<std::string> drives;
    std::set<CpuId> cpus;
    std::set<std::pair<std::string, int>> functions;
    for (const auto line : split(text, '\n')) {
        ++n;
        // Single spaces between words, none at the ends: the registry's
        // rendering, and nothing else.
        const auto words = split(line, ' ');
        if (std::ranges::any_of(words, &std::string_view::empty)) {
            return fail(n, "words are separated by one space");
        }
        if (words.size() == 1 && words[0] == "service-vm-mixed") {
            if (mixed_line) {
                return fail(n, "second service-vm-mixed line");
            }
            mixed_line = true;
            continue;
        }
        if (words[0] != "service-vm") {
            return fail(n, "not a service-vm line");
        }
        if (mixed_line) {
            return fail(n, "service-vm-mixed comes after the service-vm lines");
        }
        auto vm = vm_line(words);
        if (!vm) {
            return fail(n, std::move(vm.error()));
        }
        const auto name = std::string{proto::to_string(vm->service)};
        if (out.find(vm->service) != nullptr) {
            return fail(n, "a second " + name + " service VM");
        }
        for (const auto& d : vm->drives) {
            if (!drives.insert(d).second) {
                return fail(n, "drive " + d + " is named twice");
            }
        }
        for (const auto c : vm->cpus) {
            if (!cpus.insert(c).second) {
                return fail(n, "CPU " + std::to_string(c) + " is in two service VMs");
            }
        }
        const int vf = vm->net.kind == ServiceNetKind::vf ? int{vm->net.vf_index} : -1;
        if (!functions.insert({vm->net.bdf, vf}).second) {
            return fail(n, "two service VMs share one storage network function");
        }
        out.vms.push_back(std::move(*vm));
    }
    if (mixed_line && out.vms.empty()) {
        return fail(0, "only a host with service VMs can be mixed");
    }
    // A port and one of its own VFs are one function to the host.
    for (const auto& vm : out.vms) {
        if (vm.net.kind == ServiceNetKind::port &&
            std::ranges::any_of(out.vms, [&](const ServiceVmLine& o) {
                return o.net.kind == ServiceNetKind::vf && o.net.bdf == vm.net.bdf;
            })) {
            return fail(0, "a service VM's port is another's VF parent");
        }
    }
    out.mixed = mixed_line;
    return out;
}

auto format_service_layout(const ServiceLayout& layout) -> std::string {
    std::string out;
    for (const auto& vm : layout.vms) {
        out += "service-vm ";
        out += proto::to_string(vm.service);
        out += " cpus " + format_cpu_list(vm.cpus).value_or("") + " mem " +
               std::to_string(vm.memory_mib) + "M drives ";
        for (std::size_t i = 0; i < vm.drives.size(); ++i) {
            out += (i == 0 ? "" : ",") + vm.drives[i];
        }
        out += vm.net.kind == ServiceNetKind::port
                   ? " net port " + vm.net.bdf
                   : " net vf " + vm.net.bdf + "/" + std::to_string(vm.net.vf_index);
        out += "\n";
    }
    if (layout.mixed) {
        out += "service-vm-mixed\n";
    }
    return out;
}

}  // namespace ak::hull
