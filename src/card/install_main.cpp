// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-card-install: /init of the BlueField card's factory installer
// (.kiro/specs/bluefield2-control-card/ Requirement 5, design "Factory
// install and recovery"; task 7). The card UEFI HTTP-boots the installer
// UKI over its out-of-band port from kythira metal's boot layer, never
// by rshim from the host. Its initramfs carries the card image's parts
// (card/build-installer.sh), so the installer needs no network.
//
//   1. mount /proc, /sys, /dev and, under UEFI, efivarfs;
//   2. plan the eMMC layout (card/gpt.hpp) for the disk's size; with
//      --keep-store (a reinstall the controller asked to keep the sealed
//      store) take the old table's ak-store and ak-state extents, else
//      wipe both (the controller decommissioned the server first,
//      Requirement 5.5);
//   3. write the partition table and have the kernel read it;
//   4. format the ESP (mkfs.fat) and, unless kept, ak-state (mke2fs -t
//      ext4: helm's master key, store anchor and audit log), and write
//      both slots: the same root to
//      ak-root-a and ak-root-b and each slot's UKI, read back;
//   5. under UEFI, the ak-card-a and ak-card-b boot entries first in
//      BootOrder, the card UEFI's own HTTP Boot after them;
//   6. with --mst-device, set DPU mode (INTERNAL_CPU_MODEL=EMBEDDED_CPU)
//      and the host restriction, read both back;
//   7. sync and power the card down for the operator's next step
//      (Secure Boot key enrollment, docs/card-install.md).
//
// Any failure stops the install, says why on the console and powers
// down without the boot entries, so the card falls back to HTTP Boot.
//
// Options (after "--" on the kernel command line): --disk DEV (default
// /dev/mmcblk0), --payload DIR (default /payload: uki-a.efi, uki-b.efi,
// root.img), --keep-store, --mst-device DEV, --no-mount, --no-poweroff.

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "card/gpt.hpp"
#include "card/installer.hpp"
#include "helm/card_checks.hpp"
#include "helm/card_slots.hpp"
#include "helm/efi_vars.hpp"
#include "helm/host_power.hpp"

namespace fs = std::filesystem;
using namespace ak;
using namespace ak::card;

namespace {

struct Options {
    fs::path disk{"/dev/mmcblk0"};
    fs::path payload{"/payload"};
    bool keep_store{false};
    std::string mst_device;
    bool mount{true};
    bool poweroff{true};
};

bool g_poweroff = true;

[[noreturn]] auto finish(int status) -> void {
    ::sync();
    std::fflush(stdout);
    std::fflush(stderr);
    if (g_poweroff) {
        ::reboot(RB_POWER_OFF);
    }
    std::_Exit(status);
}

[[noreturn]] auto die(const std::string& what) -> void {
    std::fprintf(stderr, "ak-card-install: FAILED: %s\n", what.c_str());
    finish(1);
}

auto log(const std::string& what) -> void {
    std::printf("ak-card-install: %s\n", what.c_str());
    std::fflush(stdout);
}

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
        } else if (a == "--keep-store") {
            o.keep_store = true;
        } else if (a == "--mst-device") {
            o.mst_device = value();
        } else if (a == "--no-mount") {
            o.mount = false;
        } else if (a == "--no-poweroff") {
            o.poweroff = false;
        } else if (getpid() != 1) {
            die("unknown argument " + std::string{a});
        }
    }
    return o;
}

auto mount_all() -> void {
    const auto m = [](const char* src, const char* dst, const char* type) {
        ::mkdir(dst, 0755);
        if (::mount(src, dst, type, MS_NOSUID | MS_NOEXEC, nullptr) != 0 && errno != EBUSY) {
            die(std::string{"mount "} + dst + ": " + std::strerror(errno));
        }
    };
    m("proc", "/proc", "proc");
    m("sysfs", "/sys", "sysfs");
    m("devtmpfs", "/dev", "devtmpfs");
    m("tmpfs", "/run", "tmpfs");
    if (::access("/sys/firmware/efi", F_OK) == 0) {
        m("efivarfs", "/sys/firmware/efi/efivars", "efivarfs");
    }
}

auto read_all(const fs::path& p) -> std::vector<std::byte> {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        die("cannot read " + p.string());
    }
    std::vector<char> raw{std::istreambuf_iterator<char>{in}, {}};
    std::vector<std::byte> out(raw.size());
    std::ranges::transform(raw, out.begin(), [](char c) { return static_cast<std::byte>(c); });
    return out;
}

auto pwrite_all(int fd, std::span<const std::byte> data, std::uint64_t offset) -> bool {
    while (!data.empty()) {
        const auto n = ::pwrite(fd, data.data(), data.size(), static_cast<off_t>(offset));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        data = data.subspan(static_cast<std::size_t>(n));
        offset += static_cast<std::uint64_t>(n);
    }
    return true;
}

auto random_guid() -> Guid {
    std::random_device rd;
    Guid g{};
    for (auto& b : g) {
        b = static_cast<std::byte>(rd() & 0xFF);
    }
    // RFC 4122 version 4, variant 1, in on-disk order.
    g[7] = static_cast<std::byte>((static_cast<unsigned>(g[7]) & 0x0FU) | 0x40U);
    g[8] = static_cast<std::byte>((static_cast<unsigned>(g[8]) & 0x3FU) | 0x80U);
    return g;
}

// Runs a tool with the console as its stdout and stderr, so whatever it
// says about a failure reaches the operator.
auto run(const std::vector<std::string>& argv) -> bool {
    std::vector<char*> args;
    for (const auto& a : argv) {
        args.push_back(const_cast<char*>(a.c_str()));
    }
    args.push_back(nullptr);
    char* const envp[] = {const_cast<char*>("PATH=/usr/sbin:/usr/bin:/sbin:/bin"), nullptr};
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execve(args[0], args.data(), envp);
        std::fprintf(stderr, "ak-card-install: cannot run %s: %s\n", args[0], std::strerror(errno));
        ::_exit(127);
    }
    int status = 0;
    if (pid < 0 || ::waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        log(argv.front() + " failed");
        return false;
    }
    return true;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const auto o = parse_args(argc, argv);
    g_poweroff = o.poweroff;
    if (o.mount) {
        mount_all();
    }
    log("installing to " + o.disk.string());

    // --- 2. the plan ---------------------------------------------------------
    const int disk = ::open(o.disk.c_str(), O_RDWR | O_CLOEXEC);
    if (disk < 0) {
        die("cannot open " + o.disk.string() + ": " + std::strerror(errno));
    }
    std::uint64_t bytes = 0;
    if (::ioctl(disk, BLKGETSIZE64, &bytes) != 0) {
        struct stat st{};
        if (::fstat(disk, &st) != 0) {
            die("cannot size " + o.disk.string());
        }
        bytes = static_cast<std::uint64_t>(st.st_size);
    }
    auto plan = plan_card_layout(bytes, {}, random_guid);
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
        if (auto ok = keep_store(*plan, *table); !ok) {
            die(std::string{"keep-store: "} + to_string(ok.error()));
        }
        log("keeping the sealed store");
    }

    // --- 3. the table --------------------------------------------------------
    const auto gpt = encode_gpt(*plan);
    if (!gpt) {
        die(std::string{"partition table: "} + to_string(gpt.error()));
    }
    if (!pwrite_all(disk, gpt->primary, 0) ||
        !pwrite_all(disk, gpt->backup, gpt->backup_lba * sector_size) || ::fsync(disk) != 0) {
        die("cannot write the partition table");
    }
    // Wipe what must not survive: the store and helm's files (unless
    // kept) and the cache.
    const std::vector<std::byte> zeros(std::size_t{16} << 20);
    for (const auto label :
         {helm::card_store_label, helm::card_state_label, helm::card_cache_label}) {
        if (label != helm::card_cache_label && o.keep_store) {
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

    // --- 4. the slots --------------------------------------------------------
    std::optional<helm::CardLayout> layout;
    for (int tries = 0; tries < 50 && !layout; ++tries) {
        auto l = helm::find_card_layout();
        if (l) {
            layout = std::move(*l);
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
        }
    }
    if (!layout) {
        die("the new partitions did not appear");
    }
    if (!run({"/usr/sbin/mkfs.fat", "-F", "32", "-n", "AK-ESP", layout->esp.device.string()})) {
        die("cannot format the ESP");
    }
    // Lazy init off: the card may lose power any time after the install,
    // and nothing should still be writing the inode tables then.
    if (!o.keep_store && !run({"/usr/sbin/mke2fs", "-q", "-F", "-t", "ext4", "-L", "ak-state", "-E",
                               "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0", "-m", "0",
                               layout->state.device.string()})) {
        die("cannot format ak-state");
    }
    const auto root = read_all(o.payload / "root.img");
    const auto uki_a = read_all(o.payload / "uki-a.efi");
    const auto uki_b = read_all(o.payload / "uki-b.efi");
    helm::EmmcSlotStorage storage{*layout, "/run/ak-esp"};
    for (const auto slot : {proto::CardSlot::a, proto::CardSlot::b}) {
        if (auto ok = storage.write_root(slot, root); !ok) {
            die(std::string{"root: "} + helm::to_string(ok.error()));
        }
        if (auto ok = storage.write_uki(slot, slot == proto::CardSlot::a ? uki_a : uki_b); !ok) {
            die(std::string{"UKI: "} + helm::to_string(ok.error()));
        }
    }
    log("slots A and B written");

    // --- 6. DPU mode and host restriction (before the entries: a card
    // that cannot be restricted must not boot our image) -----------------------
    if (!o.mst_device.empty()) {
        if (!run({"/usr/bin/mlxconfig", "-d", o.mst_device, "-y", "s", "INTERNAL_CPU_MODEL=1"})) {
            die("cannot set DPU mode");
        }
        helm::SpawnRunner runner;
        helm::MlxHostRestriction restriction{{.device = o.mst_device}, runner};
        if (!restriction.apply() || restriction.read_back() != proto::HostRestriction::restricted) {
            die("cannot restrict the host");
        }
        log("DPU mode and host restriction set");
    } else {
        log("no --mst-device: DPU mode and host restriction left to the card checks");
    }

    // --- 5. the boot entries -------------------------------------------------
    if (::access("/sys/firmware/efi/efivars", F_OK) == 0) {
        helm::EfivarfsVariables vars{"/sys/firmware/efi/efivars"};
        const auto entries = install_boot_entries(vars, *plan);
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
