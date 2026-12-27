// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/storage_vm_drives.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <format>
#include <fstream>
#include <system_error>

namespace ak::oar::blk {

namespace fs = std::filesystem;

namespace {

auto read_line(const fs::path& p) -> std::string {
    std::ifstream in{p};
    std::string line;
    std::getline(in, line);
    return line;
}

auto write_text(const fs::path& p, const std::string& text) -> std::expected<void, std::string> {
    std::ofstream out{p};
    out << text;
    out.flush();
    if (!out) {
        return std::unexpected(std::format("{}: {}", p.string(), std::strerror(errno)));
    }
    return {};
}

}  // namespace

auto find_nvme_drives(const fs::path& pci_root) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::error_code ec;
    for (fs::directory_iterator it{pci_root, ec}, end; !ec && it != end; it.increment(ec)) {
        if (read_line(it->path() / "class") == nvme_class_code) {
            out.push_back(it->path().filename().string());
        }
    }
    std::ranges::sort(out);
    return out;
}

auto bind_to_vfio(const fs::path& pci_root, const fs::path& drivers_probe, const std::string& bdf)
    -> std::expected<void, std::string> {
    const auto dev = pci_root / bdf;
    std::error_code ec;
    if (const auto bound = fs::read_symlink(dev / "driver", ec); !ec) {
        if (bound.filename() == vfio_pci_driver) {
            return {};
        }
        return std::unexpected(
            std::format("{}: bound to {}, not taken", bdf, bound.filename().string()));
    }
    if (auto ok = write_text(dev / "driver_override", std::string{vfio_pci_driver}); !ok) {
        return ok;
    }
    return write_text(drivers_probe, bdf);
}

auto drive_bdev(std::size_t index) -> std::string {
    return std::format("nvme{}n1", index);
}

auto spdk_drive_config(const std::vector<std::string>& drives) -> std::string {
    std::string attach;
    for (std::size_t i = 0; i < drives.size(); ++i) {
        attach += std::format(
            R"({}{{"method": "bdev_nvme_attach_controller", "params": {{"name": "nvme{}", )"
            R"("trtype": "PCIe", "traddr": "{}"}}}})",
            i == 0 ? "" : ",\n      ", i, drives[i]);
    }
    return std::format(R"({{"subsystems": [{{"subsystem": "bdev", "config": [{}]}}]}})", attach) +
           "\n";
}

}  // namespace ak::oar::blk
