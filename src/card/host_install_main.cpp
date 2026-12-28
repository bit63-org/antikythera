// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-host-install: /init of a kvm host's installer (.kiro/specs/
// helm-kvm-guests/ Requirement 8.6-8.7, design "Boot"; task 10b). The
// host's UEFI HTTP-boots the installer UKI over the control port's NIC
// from kythira metal's boot layer, which serves it only to a host the
// controller marked for install. Its initramfs carries the slot payload,
// so the installer needs no network.
//
//   1. mount /proc, /sys, /dev and, under UEFI, efivarfs;
//   2. with --check-device, check each named PCI function (the helm
//      disk's controller, the control port) is alone in its IOMMU group,
//      as hull will require (hull/host_setup.hpp isolated_group): a host
//      that fails is told so before anything is written;
//   3. plan the helm disk's layout (card/gpt.hpp plan_helm_disk_layout)
//      for the disk's size; with --keep-store take the old table's
//      ak-helm-store and ak-helm-state extents, else wipe both;
//   4. write the partition table and have the kernel read it;
//   5. format the ESP and, unless kept, ak-helm-state (ext4), and write
//      both slots: the hull UKI with the helm guest image and its
//      descriptor beside it, and the storage VM image with its
//      descriptor when the payload has one (helm/helm_disk.hpp);
//   6. under UEFI, the ak-helm-a and ak-helm-b boot entries first in
//      BootOrder, the firmware's own entries (its HTTP Boot among them)
//      after them, so a host whose slots both fail comes back here;
//   7. sync and power the host down for the operator's next step
//      (Secure Boot key enrollment).
//
// Any failure stops the install, says why on the console and powers
// down without the boot entries.
//
// Options (after "--" on the kernel command line): --disk DEV (required:
// a host's helm disk has no fixed name), --payload DIR (default
// /payload: hull.efi, helm-guest.raw, helm-guest.raw.akhi.raw, and
// storage-vm.raw with storage-vm.raw.akhi.raw for a host with storage
// VMs, and service-vm-<service>.raw with its .akhi.raw descriptor for each
// service VM of a storage host, hull-host-agent task 12e-2),
// --check-device BDF (repeatable), --keep-store, --no-mount,
// --no-poweroff.

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "card/gpt.hpp"
#include "card/install_support.hpp"
#include "card/installer.hpp"
#include "helm/efi_vars.hpp"
#include "helm/helm_disk.hpp"
#include "hull/host_setup.hpp"

namespace fs = std::filesystem;
using namespace ak;
using namespace ak::card;

namespace {

constexpr std::string_view name = "ak-host-install";

struct Options {
    fs::path disk;
    fs::path payload{"/payload"};
    std::vector<std::string> check_devices;
    bool keep_store{false};
    bool mount{true};
    bool poweroff{true};
};

auto parse_args(int argc, char** argv) -> Options {
    Options o;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a{argv[i]};
        auto value = [&]() -> std::string {
            if (i + 1 >= argc) {
                die("missing value for " + std::string{a});
            }
            return argv[++i];
        };
        if (a == "--disk") {
            o.disk = value();
        } else if (a == "--payload") {
            o.payload = value();
        } else if (a == "--check-device") {
            o.check_devices.push_back(value());
        } else if (a == "--keep-store") {
            o.keep_store = true;
        } else if (a == "--no-mount") {
            o.mount = false;
        } else if (a == "--no-poweroff") {
            o.poweroff = false;
        } else if (getpid() != 1) {
            die("unknown argument " + std::string{a});
        }
    }
    if (o.disk.empty()) {
        die("--disk is required");
    }
    return o;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    set_installer(name, true);
    const auto o = parse_args(argc, argv);
    set_installer(name, o.poweroff);
    if (o.mount) {
        mount_all();
    }

    // --- 2. IOMMU groups -----------------------------------------------------
    for (const auto& bdf : o.check_devices) {
        const auto group = hull::isolated_group(bdf, "/sys");
        if (!group) {
            die(bdf + ": " + group.error().detail);
        }
        log(bdf + " is alone in IOMMU group " + std::to_string(*group));
    }
    log("installing to " + o.disk.string());

    // --- 3. the plan ---------------------------------------------------------
    const int disk = ::open(o.disk.c_str(), O_RDWR | O_CLOEXEC);
    if (disk < 0) {
        die("cannot open " + o.disk.string() + ": " + std::strerror(errno));
    }
    auto plan = plan_helm_disk_layout(disk_bytes(disk, o.disk), {}, random_guid);
    if (!plan) {
        die(std::string{"layout: "} + to_string(plan.error()));
    }
    if (o.keep_store) {
        std::vector<std::byte> old(gpt_primary_sectors * sector_size);
        if (::pread(disk, old.data(), old.size(), 0) != static_cast<ssize_t>(old.size())) {
            die("cannot read the old partition table");
        }
        const auto table = decode_gpt(old);
        if (!table) {
            die(std::string{"keep-store: "} + to_string(KeepStoreError::no_table) + " (" +
                to_string(table.error()) + ")");
        }
        if (auto ok = keep_store(*plan, *table, helm_disk_profile); !ok) {
            die(std::string{"keep-store: "} + to_string(ok.error()));
        }
        log("keeping the sealed store");
    }
    // Read the payload before the disk is touched: a missing file must
    // not leave a host with a fresh table and empty slots.
    const auto uki = read_all(o.payload / "hull.efi");
    const auto guest = read_all(o.payload / helm::helm_guest_file);
    const auto descriptor = read_all(o.payload / helm::helm_guest_descriptor_file);
    // The storage VM image is optional, but never half there.
    const bool has_storage_vm = std::filesystem::exists(o.payload / helm::storage_vm_file);
    if (has_storage_vm != std::filesystem::exists(o.payload / helm::storage_vm_descriptor_file)) {
        die("payload: storage-vm.raw and its descriptor go together");
    }
    const auto storage_vm =
        has_storage_vm ? read_all(o.payload / helm::storage_vm_file) : std::vector<std::byte>{};
    const auto storage_vm_descriptor = has_storage_vm
                                           ? read_all(o.payload / helm::storage_vm_descriptor_file)
                                           : std::vector<std::byte>{};
    // Each service VM image likewise (slot_services order).
    std::array<std::vector<std::byte>, ak::proto::max_service_vms> service_vm{};
    std::array<std::vector<std::byte>, ak::proto::max_service_vms> service_vm_descriptor{};
    std::size_t service_vms = 0;
    for (std::size_t i = 0; i < helm::slot_services.size(); ++i) {
        const auto image = o.payload / helm::service_vm_file(helm::slot_services.at(i));
        const auto image_descriptor =
            o.payload / helm::service_vm_descriptor_file(helm::slot_services.at(i));
        if (std::filesystem::exists(image) != std::filesystem::exists(image_descriptor)) {
            die("payload: " + image.filename().string() + " and its descriptor go together");
        }
        if (std::filesystem::exists(image)) {
            service_vm.at(i) = read_all(image);
            service_vm_descriptor.at(i) = read_all(image_descriptor);
            ++service_vms;
        }
    }

    // --- 4. the table --------------------------------------------------------
    const auto gpt = encode_gpt(*plan);
    if (!gpt) {
        die(std::string{"partition table: "} + to_string(gpt.error()));
    }
    if (!pwrite_all(disk, gpt->primary, 0) ||
        !pwrite_all(disk, gpt->backup, gpt->backup_lba * sector_size) || ::fsync(disk) != 0) {
        die("cannot write the partition table");
    }
    const std::vector<std::byte> zeros(std::size_t{16} << 20);
    for (const auto label :
         {helm::helm_store_label, helm::helm_state_label, helm::helm_cache_label}) {
        if (label != helm::helm_cache_label && o.keep_store) {
            continue;
        }
        const auto* p = plan->find(label);
        std::array<std::uint64_t, 2> range{p->first_lba * sector_size, p->sectors() * sector_size};
        (void)::ioctl(disk, BLKDISCARD, range.data());
        if (!pwrite_all(disk, std::span{zeros}.first(std::min<std::size_t>(zeros.size(), range[1])),
                        range[0])) {
            die("cannot wipe " + std::string{label});
        }
    }
    if (::fsync(disk) != 0) {
        die("cannot sync " + o.disk.string());
    }
    if (::ioctl(disk, BLKRRPART) != 0) {
        die(std::string{"the kernel did not reread the table: "} + std::strerror(errno));
    }
    ::close(disk);
    log("partition table written");

    // --- 5. the slots --------------------------------------------------------
    std::optional<helm::HelmDiskLayout> layout;
    for (int tries = 0; tries < 50 && !layout; ++tries) {
        auto l = helm::find_helm_disk_layout();
        if (l) {
            layout = std::move(*l);
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
        }
    }
    if (!layout) {
        die("the new partitions did not appear");
    }
    if (!run({"/usr/sbin/mkfs.fat", "-F", "32", "-n", "AK-HELM", layout->esp.device.string()})) {
        die("cannot format the ESP");
    }
    if (!o.keep_store && !run({"/usr/sbin/mke2fs", "-q", "-F", "-t", "ext4", "-L",
                               std::string{helm::helm_state_label}, "-E",
                               "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0", "-m", "0",
                               layout->state.device.string()})) {
        die("cannot format ak-helm-state");
    }
    helm::EspHelmDiskStorage storage{layout->esp.device, "/run/ak-esp"};
    helm::SlotPair pair{.uki = uki,
                        .guest = guest,
                        .guest_descriptor = descriptor,
                        .storage_vm = storage_vm,
                        .storage_vm_descriptor = storage_vm_descriptor};
    for (std::size_t i = 0; i < service_vm.size(); ++i) {
        pair.service_vm.at(i) = service_vm.at(i);
        pair.service_vm_descriptor.at(i) = service_vm_descriptor.at(i);
    }
    for (const auto slot : {helm::DiskSlot::a, helm::DiskSlot::b}) {
        if (auto ok = storage.write_slot(slot, pair); !ok) {
            die(std::string{"slot: "} + helm::to_string(ok.error()));
        }
    }
    log(std::string{has_storage_vm ? "slots A and B written, with the storage VM image"
                                   : "slots A and B written"} +
        (service_vms > 0 ? " and " + std::to_string(service_vms) + " service VM image(s)" : ""));

    // --- 6. the boot entries -------------------------------------------------
    if (::access("/sys/firmware/efi/efivars", F_OK) == 0) {
        helm::EfivarfsVariables vars{"/sys/firmware/efi/efivars"};
        const auto entries = install_boot_entries(vars, *plan, helm_disk_profile);
        if (!entries) {
            die(std::string{"boot entries: "} + helm::to_string(entries.error()));
        }
        log("boot entries " + helm::boot_option_name(entries->a) + " and " +
            helm::boot_option_name(entries->b) + " first in BootOrder");
    } else {
        log("no UEFI variables: boot entries not written");
    }
    log("done; powering down");
    finish(0);
}
