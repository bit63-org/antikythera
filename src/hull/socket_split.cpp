// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/socket_split.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <iterator>
#include <optional>
#include <set>
#include <sstream>

namespace ak::hull {

namespace fs = std::filesystem;

auto to_string(SplitCheck c) noexcept -> const char* {
    switch (c) {
        case SplitCheck::none:
            return "none";
        case SplitCheck::numa_nodes:
            return "numa_nodes";
        case SplitCheck::drive_node:
            return "drive_node";
        case SplitCheck::cores:
            return "cores";
        case SplitCheck::memory:
            return "memory";
        case SplitCheck::iommu:
            return "iommu";
        case SplitCheck::tenant_node:
            return "tenant_node";
    }
    return "unknown";
}

namespace {

auto read_text(const fs::path& p) -> std::optional<std::string> {
    std::ifstream in{p};
    if (!in) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

auto trim(std::string_view s) -> std::string_view {
    while (!s.empty() && (s.back() == '\n' || s.back() == ' ')) {
        s.remove_suffix(1);
    }
    return s;
}

template<typename T> auto parse_int(std::string_view s) -> std::optional<T> {
    s = trim(s);
    T v{};
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

auto refuse(SplitCheck c, std::string detail) -> std::unexpected<SplitRefusal> {
    return std::unexpected(SplitRefusal{.check = c, .detail = std::move(detail)});
}

auto drive_count(const ServiceVmPlan& p) -> std::size_t {
    return std::min(p.line.drives.size(), p.functions.size());
}

}  // namespace

auto load_host_numa(const fs::path& sysfs, std::span<const std::string> bdfs,
                    const fs::path& cmdline) -> std::expected<HostNuma, std::string> {
    HostNuma out;
    const auto root = sysfs / "devices/system/node";
    std::error_code ec;
    for (const auto& e : fs::directory_iterator{root, ec}) {
        const auto name = e.path().filename().string();
        if (!name.starts_with("node")) {
            continue;
        }
        const auto id = parse_int<std::uint32_t>(std::string_view{name}.substr(4));
        if (!id) {
            continue;
        }
        const auto list = read_text(e.path() / "cpulist");
        if (!list) {
            return std::unexpected(e.path().string() + "/cpulist: unreadable");
        }
        auto cpus = parse_cpu_list(*list);
        if (!cpus) {
            return std::unexpected(e.path().string() + "/cpulist: " + to_string(cpus.error()));
        }
        std::uint32_t pages = 0;
        if (const auto text =
                read_text(e.path() / "hugepages/hugepages-1048576kB/free_hugepages")) {
            const auto n = parse_int<std::uint32_t>(*text);
            if (!n) {
                return std::unexpected(e.path().string() + ": free_hugepages does not parse");
            }
            pages = *n;
        }
        out.nodes.push_back({.id = *id, .cpus = std::move(*cpus), .free_1g_pages = pages});
    }
    if (ec) {
        return std::unexpected(root.string() + ": " + ec.message());
    }
    std::ranges::sort(out.nodes, {}, &NumaNode::id);
    for (const auto& bdf : bdfs) {
        const auto text = read_text(sysfs / "bus/pci/devices" / bdf / "numa_node");
        const auto node = text ? parse_int<int>(*text) : std::nullopt;
        out.functions[bdf] = node.value_or(-1);
    }
    const auto line = read_text(cmdline);
    if (!line) {
        return std::unexpected(cmdline.string() + ": unreadable");
    }
    out.cmdline = std::string{trim(*line)};
    return out;
}

auto strict_iommu(std::string_view cmdline) noexcept -> bool {
    std::optional<bool> strict;
    bool off = false;
    bool passthrough = false;
    std::size_t at = 0;
    while (at < cmdline.size()) {
        const auto end = std::min(cmdline.find(' ', at), cmdline.size());
        const auto word = cmdline.substr(at, end - at);
        at = end + 1;
        if (word == "iommu.strict=1") {
            strict = true;
        } else if (word.starts_with("iommu.strict=")) {
            strict = false;
        } else if (word == "iommu=pt" || word == "iommu.passthrough=1") {
            passthrough = true;
        } else if (word == "iommu.passthrough=0" || word == "iommu=nopt") {
            passthrough = false;
        } else if (word == "iommu=off" || word == "intel_iommu=off" || word == "amd_iommu=off") {
            off = true;
        } else if (word == "intel_iommu=on" || word == "amd_iommu=on") {
            off = false;
        }
    }
    return strict.value_or(false) && !off && !passthrough;
}

auto format_node_list(std::span<const std::uint32_t> nodes) -> std::string {
    std::string out;
    for (const auto n : nodes) {
        if (!out.empty()) {
            out += ',';
        }
        out += std::to_string(n);
    }
    return out;
}

auto check_socket_split(const HostNuma& host, const CpuTopology& topology,
                        std::span<const ServiceVmPlan> plans, std::span<const CpuId> tenant_cpus)
    -> std::expected<SocketSplit, SplitRefusal> {
    if (host.nodes.size() < 2) {
        return refuse(SplitCheck::numa_nodes,
                      std::to_string(host.nodes.size()) + " NUMA node(s), not two or more");
    }
    // One service node, from the drives.
    std::optional<int> node;
    for (const auto& p : plans) {
        for (std::size_t i = 0; i < drive_count(p); ++i) {
            const auto& bdf = p.functions[i].bdf;
            const auto it = host.functions.find(bdf);
            const int n = it == host.functions.end() ? -1 : it->second;
            if (n < 0) {
                return refuse(SplitCheck::drive_node, bdf + " reports no NUMA node");
            }
            if (node && *node != n) {
                return refuse(SplitCheck::drive_node, bdf + " is on node " + std::to_string(n) +
                                                          ", another drive on node " +
                                                          std::to_string(*node));
            }
            node = n;
        }
    }
    if (!node) {
        return refuse(SplitCheck::drive_node, "no service VM drive");
    }
    const auto service = static_cast<std::uint32_t>(*node);
    const auto home = std::ranges::find(host.nodes, service, &NumaNode::id);
    if (home == host.nodes.end()) {
        return refuse(SplitCheck::drive_node,
                      "drives on node " + std::to_string(service) + ", which sysfs does not list");
    }
    const std::set<CpuId> home_cpus{home->cpus.begin(), home->cpus.end()};

    // Whole cores on that node.
    std::uint32_t pages = 0;
    for (const auto& p : plans) {
        const std::set<CpuId> mine{p.line.cpus.begin(), p.line.cpus.end()};
        for (const auto c : p.line.cpus) {
            if (!home_cpus.contains(c)) {
                return refuse(SplitCheck::cores, std::string{proto::to_string(p.service())} +
                                                     " CPU " + std::to_string(c) +
                                                     " is not on node " + std::to_string(service));
            }
            const auto core = std::ranges::find_if(topology.cores(), [c](const PhysicalCore& k) {
                return std::ranges::find(k.cpus, c) != k.cpus.end();
            });
            if (core == topology.cores().end()) {
                return refuse(SplitCheck::cores, "CPU " + std::to_string(c) + " is not online");
            }
            for (const auto s : core->cpus) {
                if (!mine.contains(s)) {
                    return refuse(SplitCheck::cores, std::string{proto::to_string(p.service())} +
                                                         " has CPU " + std::to_string(c) +
                                                         " but not its sibling " +
                                                         std::to_string(s));
                }
            }
        }
        pages += service_vm_allocation(p).hugepages;
    }
    if (pages > home->free_1g_pages) {
        return refuse(SplitCheck::memory, "the service VMs need " + std::to_string(pages) +
                                              " 1 GiB pages, node " + std::to_string(service) +
                                              " has " + std::to_string(home->free_1g_pages));
    }
    if (!strict_iommu(host.cmdline)) {
        return refuse(SplitCheck::iommu, "the kernel command line does not keep the IOMMU strict");
    }

    SocketSplit out{
        .service_node = service, .tenant_nodes = {}, .tenant_cpus = {}, .tenant_pages = 0};
    std::set<CpuId> other;
    for (const auto& n : host.nodes) {
        if (n.id != service) {
            out.tenant_nodes.push_back(n.id);
            out.tenant_pages += n.free_1g_pages;
            other.insert(n.cpus.begin(), n.cpus.end());
        }
    }
    for (const auto c : tenant_cpus) {
        if (other.contains(c)) {
            out.tenant_cpus.push_back(c);
        }
    }
    if (out.tenant_cpus.empty()) {
        return refuse(SplitCheck::tenant_node,
                      "no tenant CPU is left off node " + std::to_string(service));
    }
    return out;
}

}  // namespace ak::hull
