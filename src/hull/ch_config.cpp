// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/ch_config.hpp"

#include "hull/json.hpp"
#include "proto/iscsi_boot.hpp"

namespace ak::hull {

auto vm_config_json(const Allocation& allocation, const BootPayload& payload) -> std::string {
    return vm_config_json(allocation, payload, VmExtras{});
}

auto vm_config_json(const Allocation& allocation, const BootPayload& payload,
                    const VmExtras& extras) -> std::string {
    std::string j = "{\"cpus\":{\"boot_vcpus\":";
    j += std::to_string(allocation.vcpus);
    j += ",\"max_vcpus\":";
    j += std::to_string(allocation.vcpus);
    j += ",\"affinity\":[";
    for (std::size_t i = 0; i < allocation.vcpus && i < allocation.cpus.size(); ++i) {
        if (i != 0) {
            j += ',';
        }
        j += "{\"vcpu\":" + std::to_string(i) + ",\"host_cpus\":[" +
             std::to_string(allocation.cpus[i]) + "]}";
    }
    if (extras.memory_zones.empty()) {
        j += "]},\"memory\":{\"size\":";
        j += std::to_string(allocation.memory_bytes());
        j += ",\"hugepages\":true,\"hugepage_size\":";
        j += std::to_string(hugepage_bytes);
        j += extras.shared_memory ? ",\"shared\":true" : ",\"shared\":false";
        if (extras.prefault) {
            j += ",\"prefault\":true";
        }
        j += "}";
    } else {
        // All RAM in the zones, each a file on hull's hugetlbfs memory mount
        // (the pages are the file system's; hugepage_size only aligns).
        j += "]},\"memory\":{\"size\":0,\"shared\":true,\"zones\":[";
        for (std::size_t i = 0; i < extras.memory_zones.size(); ++i) {
            const auto& z = extras.memory_zones[i];
            j += i == 0 ? "" : ",";
            j += "{\"id\":" + json::quote(z.id) + ",\"size\":" + std::to_string(z.size) +
                 ",\"file\":" + json::quote(z.file.native()) +
                 ",\"shared\":true,\"hugepages\":true,\"hugepage_size\":" +
                 std::to_string(hugepage_bytes) + (extras.prefault ? ",\"prefault\":true" : "") +
                 "}";
        }
        j += "]}";
    }
    if (extras.pci_segments > 1) {
        j += ",\"platform\":{\"num_pci_segments\":" + std::to_string(extras.pci_segments) + "}";
    }
    // A guest that may boot from iSCSI gets a virtio RNG: the firmware's
    // network stack will not start without an RNG protocol, and
    // CloudHvX64's only source is VirtioRngDxe. The jail already lets the
    // VMM read /dev/urandom.
    if (!payload.firmware.empty() && extras.iscsi_boot_file) {
        j += ",\"rng\":{\"src\":\"/dev/urandom\"}";
    }
    j += ",\"payload\":{";
    if (!payload.firmware.empty()) {
        j += "\"firmware\":" + json::quote(payload.firmware.native());
        // The guest firmware's iSCSI boot settings (storage-vm-nvme task
        // 17d): one fw_cfg file and nothing else the device could carry,
        // since the firmware finds its ACPI tables and memory map where
        // Cloud Hypervisor puts them without fw_cfg.
        if (extras.iscsi_boot_file) {
            j += ",\"fw_cfg_config\":{\"e820\":false,\"kernel\":false,\"cmdline\":false,"
                 "\"initramfs\":false,\"acpi_tables\":false,\"items\":{\"item_list\":[{\"name\":" +
                 json::quote(proto::iscsi_boot_fw_cfg_name) +
                 ",\"file\":" + json::quote(extras.iscsi_boot_file->native()) + "}]}}";
        }
    } else {
        j += "\"kernel\":" + json::quote(payload.kernel.native());
        if (!payload.cmdline.empty()) {
            j += ",\"cmdline\":" + json::quote(payload.cmdline);
        }
        if (!payload.initramfs.empty()) {
            j += ",\"initramfs\":" + json::quote(payload.initramfs.native());
        }
    }
    j += extras.serial_tty ? "},\"serial\":{\"mode\":\"Tty\"}" : "},\"serial\":{\"mode\":\"Off\"}";
    j += ",\"console\":{\"mode\":\"Off\"}";
    if (!extras.ivshmem.empty()) {
        j += ",\"ivshmem\":[";
        for (std::size_t i = 0; i < extras.ivshmem.size(); ++i) {
            const auto& d = extras.ivshmem[i];
            j += i == 0 ? "{" : ",{";
            j += "\"path\":" + json::quote(d.file.native()) +
                 ",\"size\":" + std::to_string(d.size) + ",\"id\":" + json::quote(d.id) +
                 ",\"pci_segment\":" + std::to_string(d.segment) +
                 ",\"pci_device_id\":" + std::to_string(d.device) + "}";
        }
        j += "]";
    }
    if (extras.notify) {
        const auto& n = *extras.notify;
        j += ",\"notify\":[{\"id\":" + json::quote(n.id) + ",\"slots\":" + std::to_string(n.slots) +
             ",\"pci_segment\":" + std::to_string(n.segment) +
             ",\"pci_device_id\":" + std::to_string(n.device) + "}]";
    }
    if (extras.tpm) {
        j += ",\"tpm\":{\"socket\":" + json::quote(extras.tpm->native()) + "}";
    }
    if (extras.vsock) {
        j += ",\"vsock\":{\"cid\":" + std::to_string(extras.vsock->cid) +
             ",\"socket\":" + json::quote(extras.vsock->socket.native()) + "}";
    }
    j += "}";
    return j;
}

auto ch_argv(const std::filesystem::path& binary) -> std::vector<std::string> {
    return {binary.native(), "--api-socket", "fd=" + std::to_string(ch_api_socket_fd), "--seccomp",
            "true"};
}

auto device_id(const helm::mailbox::DeviceRef& ref) -> std::string {
    using helm::mailbox::DeviceType;
    const char* type = "unknown";
    switch (ref.type) {
        case DeviceType::nic_vf:
            type = "nic";
            break;
        case DeviceType::blk_fn:
            type = "blk";
            break;
        case DeviceType::gpu_whole:
            type = "gpu";
            break;
        case DeviceType::gpu_vf:
            type = "gpuvf";
            break;
        case DeviceType::nvme_drive:
            type = "nvme";
            break;
    }
    return "ak-s" + std::to_string(ref.slot) + "-" + type + "-f" + std::to_string(ref.function);
}

}  // namespace ak::hull
