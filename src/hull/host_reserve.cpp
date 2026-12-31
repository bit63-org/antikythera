// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/host_reserve.hpp"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

namespace ak::hull {

namespace fs = std::filesystem;

namespace {

constexpr std::string_view pool_dir = "hugepages/hugepages-1048576kB";

auto fail(std::string step, std::string detail, int err = 0) -> std::unexpected<SetupFailure> {
    return std::unexpected(
        SetupFailure{.step = std::move(step), .detail = std::move(detail), .sys_errno = err});
}

auto read_text(const fs::path& p) -> std::optional<std::string> {
    std::ifstream in{p};
    if (!in) {
        return std::nullopt;
    }
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

// A decimal number, optionally followed by one newline (a sysfs value).
auto read_number(const fs::path& p) -> std::optional<std::uint64_t> {
    auto text = read_text(p);
    if (!text) {
        return std::nullopt;
    }
    std::string_view v{*text};
    if (v.ends_with('\n')) {
        v.remove_suffix(1);
    }
    std::uint64_t n = 0;
    const auto [ptr, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
    if (v.empty() || ec != std::errc{} || ptr != v.data() + v.size()) {
        return std::nullopt;
    }
    return n;
}

// Writes `text` to an existing sysfs, procfs or cgroupfs file (no
// O_CREAT on the real ones: ofstream's create is harmless there, since
// the files always exist, and lets tests use plain files).
auto write_text(const fs::path& p, const std::string& text) -> std::expected<void, int> {
    std::ofstream out{p, std::ios::trunc};
    if (!out) {
        return std::unexpected(errno != 0 ? errno : EIO);
    }
    out << text;
    out.flush();
    if (!out) {
        return std::unexpected(errno != 0 ? errno : EIO);
    }
    return {};
}

// The value in kB of `key` ("MemTotal", "MemFree") in a meminfo file: the
// global one ("MemFree:   123 kB") or a node's ("Node 0 MemFree:   123 kB").
auto meminfo_kib(std::string_view text, std::string_view key) -> std::optional<std::uint64_t> {
    std::size_t pos = 0;
    while (pos < text.size()) {
        auto eol = text.find('\n', pos);
        if (eol == std::string_view::npos) {
            eol = text.size();
        }
        auto line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.starts_with("Node ")) {
            const auto sp = line.find(' ', 5);
            if (sp == std::string_view::npos) {
                continue;
            }
            line.remove_prefix(sp + 1);
        }
        if (!line.starts_with(key) || line.size() <= key.size() || line[key.size()] != ':') {
            continue;
        }
        line.remove_prefix(key.size() + 1);
        const auto first = line.find_first_not_of(' ');
        if (first == std::string_view::npos) {
            return std::nullopt;
        }
        line.remove_prefix(first);
        std::uint64_t n = 0;
        const auto [ptr, ec] = std::from_chars(line.data(), line.data() + line.size(), n);
        if (ec != std::errc{} || std::string_view{ptr, line.data() + line.size()} != " kB") {
            return std::nullopt;
        }
        return n;
    }
    return std::nullopt;
}

// The node number in "node<N>", or nullopt.
auto node_number(std::string_view name) -> std::optional<std::uint32_t> {
    if (!name.starts_with("node") || name.size() == 4 || name.size() > 8) {
        return std::nullopt;
    }
    name.remove_prefix(4);
    std::uint32_t n = 0;
    const auto [ptr, ec] = std::from_chars(name.data(), name.data() + name.size(), n);
    if (ec != std::errc{} || ptr != name.data() + name.size()) {
        return std::nullopt;
    }
    return n;
}

auto global_pool(const fs::path& sysfs) -> fs::path {
    return sysfs / "kernel/mm" / pool_dir;
}

auto node_pool(const fs::path& sysfs, std::uint32_t node) -> fs::path {
    return sysfs / "devices/system/node" / ("node" + std::to_string(node)) / pool_dir;
}

auto read_cpus(const fs::path& p) -> std::expected<std::vector<CpuId>, SetupFailure> {
    const auto text = read_text(p);
    if (!text) {
        return fail("cpus", p.string() + " unreadable");
    }
    auto cpus = parse_cpu_list(*text);
    if (!cpus) {
        return fail("cpus", p.string() + ": " + to_string(cpus.error()));
    }
    return std::move(*cpus);
}

}  // namespace

auto plan_hugepages(const HugepageRule& rule, std::span<const NodeMemory> nodes)
    -> std::expected<std::vector<std::uint32_t>, std::string> {
    const auto with_memory = static_cast<std::uint32_t>(
        std::ranges::count_if(nodes, [](const NodeMemory& n) { return n.total_kib != 0; }));
    if (with_memory == 0) {
        return std::unexpected("no NUMA node has memory");
    }
    std::vector<std::uint32_t> out;
    out.reserve(nodes.size());
    if (rule.kind == HugepageRule::Kind::count) {
        const auto share = rule.value / with_memory;
        auto extra = rule.value % with_memory;
        // The lowest-numbered nodes take the remainder.
        std::vector<std::size_t> order(nodes.size());
        for (std::size_t i = 0; i < order.size(); ++i) {
            order[i] = i;
        }
        std::ranges::sort(
            order, [&](std::size_t a, std::size_t b) { return nodes[a].node < nodes[b].node; });
        out.assign(nodes.size(), 0);
        for (const auto i : order) {
            if (nodes[i].total_kib == 0) {
                continue;
            }
            out[i] = share + (extra != 0 ? 1U : 0U);
            if (extra != 0) {
                --extra;
            }
        }
        return out;
    }
    for (const auto& n : nodes) {
        if (n.total_kib == 0) {
            out.push_back(0);
            continue;
        }
        const std::uint64_t have = (n.free_kib / kib_per_hugepage) + n.pages;
        const std::uint64_t want = have > rule.value ? have - rule.value : 0;
        out.push_back(
            static_cast<std::uint32_t>(std::min<std::uint64_t>(want, max_hugepage_count)));
    }
    return out;
}

auto load_node_memory(const fs::path& sysfs, const fs::path& procfs)
    -> std::expected<std::vector<NodeMemory>, SetupFailure> {
    std::map<std::uint32_t, NodeMemory> found;
    const auto node_root = sysfs / "devices/system/node";
    std::error_code ec;
    if (fs::is_directory(node_root, ec)) {
        for (const auto& e : fs::directory_iterator{node_root, ec}) {
            const auto n = node_number(e.path().filename().string());
            if (!n) {
                continue;
            }
            if (!fs::is_directory(node_pool(sysfs, *n), ec)) {
                return fail("hugepages", "node " + std::to_string(*n) +
                                             " has no 1 GiB page pool (hugepagesz=1G missing "
                                             "from the command line?)");
            }
            const auto info = read_text(e.path() / "meminfo");
            const auto total = info ? meminfo_kib(*info, "MemTotal") : std::nullopt;
            const auto free = info ? meminfo_kib(*info, "MemFree") : std::nullopt;
            const auto pages = read_number(node_pool(sysfs, *n) / "nr_hugepages");
            if (!total || !free || !pages) {
                return fail("hugepages", "node " + std::to_string(*n) +
                                             ": unreadable meminfo or "
                                             "nr_hugepages");
            }
            found[*n] = NodeMemory{.node = *n,
                                   .total_kib = *total,
                                   .free_kib = *free,
                                   .pages = static_cast<std::uint32_t>(
                                       std::min<std::uint64_t>(*pages, max_hugepage_count))};
        }
    }
    std::vector<NodeMemory> out;
    for (auto& [_, n] : found) {
        out.push_back(n);
    }
    if (!out.empty()) {
        return out;
    }
    // No NUMA: the global pool.
    if (!fs::is_directory(global_pool(sysfs), ec)) {
        return fail("hugepages",
                    "no 1 GiB page pool (hugepagesz=1G missing from the command line?)");
    }
    const auto info = read_text(procfs / "meminfo");
    const auto total = info ? meminfo_kib(*info, "MemTotal") : std::nullopt;
    const auto free = info ? meminfo_kib(*info, "MemFree") : std::nullopt;
    const auto pages = read_number(global_pool(sysfs) / "nr_hugepages");
    if (!total || !free || !pages) {
        return fail("hugepages", "unreadable meminfo or nr_hugepages");
    }
    out.push_back(NodeMemory{
        .node = 0,
        .total_kib = *total,
        .free_kib = *free,
        .pages = static_cast<std::uint32_t>(std::min<std::uint64_t>(*pages, max_hugepage_count))});
    return out;
}

auto reserve_hugepages(const HugepageRule& rule, const fs::path& sysfs, const fs::path& procfs)
    -> std::expected<std::vector<NodeReservation>, SetupFailure> {
    const auto nodes = load_node_memory(sysfs, procfs);
    if (!nodes) {
        return std::unexpected(nodes.error());
    }
    const auto plan = plan_hugepages(rule, *nodes);
    if (!plan) {
        return fail("hugepages", plan.error());
    }
    std::vector<NodeReservation> out;
    for (std::size_t i = 0; i < nodes->size(); ++i) {
        const auto& n = (*nodes)[i];
        // load_node_memory fell back to the global pool when no node has one.
        std::error_code ec;
        auto pool = node_pool(sysfs, n.node);
        if (!fs::is_directory(pool, ec)) {
            pool = global_pool(sysfs);
        }
        const auto file = pool / "nr_hugepages";
        // The kernel gives as many as it can and returns success, so the
        // read-back below is the answer, not the write's result.
        if (auto w = write_text(file, std::to_string((*plan)[i]) + "\n"); !w) {
            return fail("hugepages", file.string(), w.error());
        }
        const auto got = read_number(file);
        if (!got) {
            return fail("hugepages", file.string() + " unreadable");
        }
        const auto g =
            static_cast<std::uint32_t>(std::min<std::uint64_t>(*got, max_hugepage_count));
        if (rule.kind == HugepageRule::Kind::count && g < (*plan)[i]) {
            return fail("hugepages", "node " + std::to_string(n.node) + " gave " +
                                         std::to_string(g) + " of " + std::to_string((*plan)[i]) +
                                         " 1 GiB pages");
        }
        out.push_back(NodeReservation{.node = n.node, .asked = (*plan)[i], .got = g});
    }
    return out;
}

auto format_cpu_mask(std::span<const CpuId> cpus) -> std::string {
    const std::size_t groups = cpus.empty() ? 1 : (cpus.back() / 32U) + 1U;
    std::vector<std::uint32_t> words(groups, 0);
    for (const auto c : cpus) {
        words[c / 32U] |= std::uint32_t{1} << (c % 32U);
    }
    std::string out;
    for (std::size_t i = groups; i-- > 0;) {
        std::array<char, 9> buf{};
        std::snprintf(buf.data(), buf.size(), "%08x", static_cast<unsigned>(words[i]));
        out += buf.data();
        if (i != 0) {
            out += ',';
        }
    }
    return out;
}

auto host_cpus(std::span<const CpuId> guest_cpus, const fs::path& sysfs)
    -> std::expected<std::vector<CpuId>, SetupFailure> {
    const auto online = read_cpus(sysfs / "devices/system/cpu/online");
    if (!online) {
        return std::unexpected(online.error());
    }
    for (const auto c : guest_cpus) {
        if (!std::ranges::binary_search(*online, c)) {
            return fail("guest-cpus", "CPU " + std::to_string(c) + " is not online");
        }
    }
    std::vector<CpuId> host;
    std::ranges::set_difference(*online, guest_cpus, std::back_inserter(host));
    if (host.empty()) {
        return fail("guest-cpus", "leaves no online CPU to the host");
    }
    const auto isolated = read_cpus(sysfs / "devices/system/cpu/isolated");
    if (!isolated) {
        return std::unexpected(isolated.error());
    }
    if (!isolated->empty() && !std::ranges::equal(*isolated, guest_cpus)) {
        return fail("guest-cpus",
                    "the command line isolated other CPUs (isolcpus=) than guest-cpus names");
    }
    return host;
}

auto confine_host(std::span<const CpuId> host, const fs::path& sysfs, const fs::path& procfs,
                  const fs::path& cgroup_root) -> std::expected<void, SetupFailure> {
    const auto list = format_cpu_list(host);
    if (!list || host.empty()) {
        return fail("host-cpus", "no host CPUs");
    }
    const auto dir = cgroup_root / "host";
    std::error_code ec;
    fs::create_directory(dir, ec);
    if (ec) {
        return fail("host-cpus", dir.string(), ec.value());
    }
    if (auto w = write_text(dir / "cpuset.cpus", *list + "\n"); !w) {
        return fail("host-cpus", (dir / "cpuset.cpus").string(), w.error());
    }
    if (auto w = write_text(dir / "cgroup.procs", std::to_string(::getpid()) + "\n"); !w) {
        return fail("host-cpus", (dir / "cgroup.procs").string(), w.error());
    }
    const auto mask = format_cpu_mask(host) + "\n";
    const auto wq = sysfs / "devices/virtual/workqueue/cpumask";
    if (auto w = write_text(wq, mask); !w) {
        return fail("host-cpus", wq.string(), w.error());
    }
    const auto irq = procfs / "irq/default_smp_affinity";
    if (auto w = write_text(irq, mask); !w) {
        return fail("host-cpus", irq.string(), w.error());
    }
    return {};
}

}  // namespace ak::hull
