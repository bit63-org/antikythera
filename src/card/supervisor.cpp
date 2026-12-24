// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/supervisor.hpp"

#include <algorithm>
#include <fstream>
#include <system_error>

namespace ak::card {

namespace {

auto write_file(const std::filesystem::path& p, std::string_view value)
    -> std::expected<void, std::string> {
    std::ofstream out{p, std::ios::binary};
    out << value;
    out.flush();
    if (!out) {
        return std::unexpected("cannot write " + p.string());
    }
    return {};
}

}  // namespace

auto apply_budgets(const std::filesystem::path& root, const InitConfig& config)
    -> std::expected<void, std::string> {
    if (auto ok = write_file(root / "cgroup.subtree_control", card_controllers); !ok) {
        return ok;
    }
    for (const auto& c : config.cgroups) {
        const auto dir = root / c.name;
        std::error_code ec;
        std::filesystem::create_directory(dir, ec);
        if (ec) {
            return std::unexpected("cannot create " + dir.string() + ": " + ec.message());
        }
        if (!c.cpus.empty()) {
            if (auto ok = write_file(dir / "cpuset.cpus", c.cpus); !ok) {
                return ok;
            }
        }
        if (!c.mems.empty()) {
            if (auto ok = write_file(dir / "cpuset.mems", c.mems); !ok) {
                return ok;
            }
        }
        if (c.memory_min) {
            if (auto ok = write_file(dir / "memory.min", std::to_string(*c.memory_min)); !ok) {
                return ok;
            }
        }
        if (c.memory_max) {
            if (auto ok = write_file(dir / "memory.max", std::to_string(*c.memory_max)); !ok) {
                return ok;
            }
            if (auto ok = write_file(dir / "memory.oom.group", "1"); !ok) {
                return ok;
            }
        }
        if (c.cpu_weight) {
            if (auto ok = write_file(dir / "cpu.weight", std::to_string(*c.cpu_weight)); !ok) {
                return ok;
            }
        }
        if (c.pids_max) {
            if (auto ok = write_file(dir / "pids.max", std::to_string(*c.pids_max)); !ok) {
                return ok;
            }
        }
    }
    return {};
}

auto procs_file(const std::filesystem::path& root, const Program& p) -> std::filesystem::path {
    return root / p.cgroup / "cgroup.procs";
}

auto next_restart_delay(const Backoff& b, std::chrono::milliseconds previous,
                        std::chrono::milliseconds ran) noexcept -> std::chrono::milliseconds {
    if (ran >= b.healthy || previous <= std::chrono::milliseconds::zero()) {
        return b.initial;
    }
    if (previous >= b.max / 2) {
        return b.max;
    }
    return std::min(previous * 2, b.max);
}

}  // namespace ak::card
