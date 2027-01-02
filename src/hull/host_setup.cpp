// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/host_setup.hpp"
#include "common/build_options.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <system_error>

namespace ak::hull {

namespace mb = helm::mailbox;
namespace fs = std::filesystem;

namespace {

auto split_ws(std::string_view line) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
            ++i;
        }
        const std::size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
            ++i;
        }
        if (i > start) {
            out.push_back(line.substr(start, i - start));
        }
    }
    return out;
}

auto lower_hex(char c) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

auto hex16(std::string_view s) -> std::optional<std::uint16_t> {
    if (s.size() != 4 || !std::ranges::all_of(s, lower_hex)) {
        return std::nullopt;
    }
    std::uint16_t v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v, 16);
    return v;
}

auto parse_pci_id(std::string_view s) -> std::optional<PciId> {
    if (s.size() != 9 || s[4] != ':') {
        return std::nullopt;
    }
    const auto v = hex16(s.substr(0, 4));
    const auto d = hex16(s.substr(5, 4));
    if (!v || !d) {
        return std::nullopt;
    }
    return PciId{.vendor = *v, .device = *d};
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

auto device_type(std::string_view s) -> std::optional<mb::DeviceType> {
    if (s == "nic_vf") {
        return mb::DeviceType::nic_vf;
    }
    if (s == "blk_fn") {
        return mb::DeviceType::blk_fn;
    }
    if (s == "gpu_whole") {
        return mb::DeviceType::gpu_whole;
    }
    if (s == "gpu_vf") {
        return mb::DeviceType::gpu_vf;
    }
    if (s == "nvme_drive") {
        return mb::DeviceType::nvme_drive;
    }
    return std::nullopt;
}

// Iterates the lines of `text`, handing each (without comment and trailing
// CR-free) to `fn(line_no, words)`; refuses NUL and CR anywhere.
template<typename Fn>
auto each_line(std::string_view text, Fn fn) -> std::expected<void, ParseFailure> {
    if (text.size() > max_config_bytes) {
        return std::unexpected(ParseFailure{.line = 0, .reason = "file too large"});
    }
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos < text.size()) {
        ++line_no;
        auto eol = text.find('\n', pos);
        if (eol == std::string_view::npos) {
            eol = text.size();
        }
        auto line = text.substr(pos, eol - pos);
        pos = eol + 1;
        for (const char c : line) {
            const auto u = static_cast<unsigned char>(c);
            if ((u < 0x20 && c != '\t') || u >= 0x7F) {
                return std::unexpected(
                    ParseFailure{.line = line_no, .reason = "control or non-ASCII byte"});
            }
        }
        if (const auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0, hash);
        }
        const auto words = split_ws(line);
        if (words.empty()) {
            continue;
        }
        if (auto r = fn(line_no, words); !r) {
            return r;
        }
    }
    return {};
}

auto read_small(const fs::path& p) -> std::optional<std::string> {
    std::ifstream in{p};
    if (!in) {
        return std::nullopt;
    }
    std::string s;
    std::getline(in, s);
    return s;
}

auto sysfs_hex16(const fs::path& p) -> std::optional<std::uint16_t> {
    auto s = read_small(p);
    if (!s || !s->starts_with("0x")) {
        return std::nullopt;
    }
    return hex16(std::string_view{*s}.substr(2));
}

// Whether the device is a PCI-to-PCI bridge (class 0x0604, or 0x0609
// semi-transparent): a port, which does no DMA of its own.
auto is_bridge(const fs::path& device) -> bool {
    const auto s = read_small(device / "class");
    return s && (s->starts_with("0x0604") || s->starts_with("0x0609"));
}

auto write_attr(const fs::path& file, std::string_view value) -> int {
    // O_TRUNC as a shell's `echo value > file` does; sysfs ignores it.
    const int fd = ::open(file.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) {
        return errno;
    }
    ssize_t n = -1;
    do {
        n = ::write(fd, value.data(), value.size());
    } while (n < 0 && errno == EINTR);
    const int err = n == static_cast<ssize_t>(value.size()) ? 0 : (n < 0 ? errno : EIO);
    ::close(fd);
    return err;
}

auto sysfs_decimal(const fs::path& p) -> std::optional<unsigned> {
    const auto s = read_small(p);
    if (!s) {
        return std::nullopt;
    }
    return decimal<unsigned>(*s, 0xFFFF);
}

// Whether the device at the real (canonical) path `real` sits below the
// port `port`: one of its ancestor directories is named after the port.
auto below_port(const fs::path& real, const std::string& port) -> bool {
    for (auto p = real.parent_path(); p.has_relative_path() && p != p.parent_path();
         p = p.parent_path()) {
        if (p.filename() == port) {
            return true;
        }
    }
    return false;
}

// The canonical PCI addresses under <sysfs>/bus/pci/devices, sorted.
auto pci_devices(const fs::path& sysfs, std::error_code& ec) -> std::vector<std::string> {
    std::vector<std::string> bdfs;
    for (const auto& e : fs::directory_iterator{sysfs / "bus" / "pci" / "devices", ec}) {
        const auto name = e.path().filename().string();
        if (valid_bdf(name)) {
            bdfs.push_back(name);
        }
    }
    std::ranges::sort(bdfs);
    return bdfs;
}

auto fail(std::string step, std::string detail, int err = 0) -> std::unexpected<SetupFailure> {
    return std::unexpected(
        SetupFailure{.step = std::move(step), .detail = std::move(detail), .sys_errno = err});
}

}  // namespace

auto to_string(mb::DeviceType t) noexcept -> const char* {
    switch (t) {
        case mb::DeviceType::nic_vf:
            return "nic_vf";
        case mb::DeviceType::blk_fn:
            return "blk_fn";
        case mb::DeviceType::gpu_whole:
            return "gpu_whole";
        case mb::DeviceType::gpu_vf:
            return "gpu_vf";
        case mb::DeviceType::nvme_drive:
            return "nvme_drive";
    }
    return "unknown";
}

auto valid_bdf(std::string_view bdf) noexcept -> bool {
    // dddd:bb:dd.f
    if (bdf.size() != 12 || bdf[4] != ':' || bdf[7] != ':' || bdf[10] != '.') {
        return false;
    }
    for (const std::size_t i : {0U, 1U, 2U, 3U, 5U, 6U, 8U, 9U}) {
        if (!lower_hex(bdf[i])) {
            return false;
        }
    }
    // Device numbers go to 0x1f, functions to 7.
    return (bdf[8] == '0' || bdf[8] == '1') && bdf[11] >= '0' && bdf[11] <= '7';
}

namespace {

// Storage VMs on a BlueField-2 host (storage-vm-nvme Requirement 19): each
// storage VM's network a host function of the card (there is no oar-net
// board here), nothing in a slot line's slot or on a slot line's port, and
// the first VM serving the storage target (Requirements 19.4, 19.5).
// hull-init checks the mailbox is the card's Ethernet one.
auto check_bluefield2_storage_vms(const HostConfig& cfg, std::vector<StorageVmRule>& vms)
    -> std::expected<void, std::string> {
    for (const auto& v : vms) {
        if (v.net.kind != StorageNetKind::pci) {
            return std::unexpected(
                "on profile bluefield2 storage-vm-net is pci <bdf>, a host function of the card");
        }
        for (const auto& s : cfg.slots) {
            if (s.slot == v.slot) {
                return std::unexpected("a storage VM's slot is also a slot line's");
            }
            if (s.port == v.net.bdf || std::ranges::find(v.drives, s.port) != v.drives.end()) {
                return std::unexpected("a storage VM's function is also a slot line's port");
            }
        }
    }
    vms.front().target = true;
    for (auto& v : vms) {
        v.ether_sideband = true;
    }
    return {};
}

}  // namespace

namespace {

// One slot or direct-drive line. A slot may span several ports, one line
// each, when every line names the same kind of function.
auto add_slot_rule(HostConfig& cfg, unsigned slot, std::string_view port, mb::DeviceType type,
                   PciId id) -> std::expected<void, std::string> {
    for (const auto& s : cfg.slots) {
        if (s.slot == slot && (s.type != type || s.id != id)) {
            return std::unexpected("a slot's lines name different functions");
        }
        if (s.port == port) {
            return std::unexpected("port listed twice");
        }
    }
    cfg.slots.push_back(SlotRule{.slot = static_cast<std::uint8_t>(slot),
                                 .port = std::string{port},
                                 .type = type,
                                 .id = id});
    return {};
}

// A direct drive is no other part's function (storage-vm-nvme Requirement
// 20.1): its port names none of the storage VMs' or service VMs'
// functions nor the kvm profile's own. The functions found below the
// port are checked against them again once discovered
// (check_direct_drives).
auto direct_drive_functions(const HostConfig& cfg) -> std::set<std::string> {
    std::set<std::string> taken;
    const auto add_vms = [&](const std::vector<StorageVmRule>& vms) {
        for (const auto& v : vms) {
            taken.insert(v.drives.begin(), v.drives.end());
            if (v.net.kind == StorageNetKind::pci) {
                taken.insert(v.net.bdf);
            }
        }
    };
    add_vms(cfg.storage_vms);
    if (cfg.kvm) {
        add_vms(cfg.kvm->storage_vms);
        taken.insert(cfg.kvm->helm_disk);
        if (cfg.kvm->control_port.kind == ControlPortKind::pci) {
            taken.insert(cfg.kvm->control_port.bdf);
        }
        for (const auto& b : cfg.kvm->boards) {
            if (!b.uplink_bdf.empty()) {
                taken.insert(b.uplink_bdf);
            }
        }
        const auto& s = cfg.kvm->service_vms;
        taken.insert(s.drives.begin(), s.drives.end());
        taken.insert(s.ports.begin(), s.ports.end());
        taken.insert(s.vf_parents.begin(), s.vf_parents.end());
    }
    return taken;
}

}  // namespace

auto check_direct_drives(const HostConfig& cfg, const HostDiscovery& found)
    -> std::expected<void, std::string> {
    const auto taken = direct_drive_functions(cfg);
    for (const auto& f : found.functions) {
        if (f.ref.type == mb::DeviceType::nvme_drive &&
            (taken.contains(f.bdf) || f.bdf == found.mailbox_bdf)) {
            return std::unexpected("direct drive " + f.bdf + " is also another part's function");
        }
    }
    return {};
}

auto parse_host_config(std::string_view text) -> std::expected<HostConfig, ParseFailure> {
    HostConfig cfg;
#if AK_CARDLESS_HOSTS
    KvmConfigParser kvm;
#endif
    StorageVmLines storage;
    bool have_mailbox = false;
    bool have_server_id = false;
    auto bad = [](std::size_t n, std::string why) {
        return std::expected<void, ParseFailure>{std::unexpect,
                                                 ParseFailure{.line = n, .reason = std::move(why)}};
    };
    auto r = each_line(
        text,
        [&](std::size_t n,
            const std::vector<std::string_view>& w) -> std::expected<void, ParseFailure> {
            if (w[0] == "mailbox") {
                if (w.size() != 2 && (w.size() != 3 || w[2] != "packet")) {
                    return bad(n, "mailbox takes one <vendor>:<device>, then optionally packet");
                }
                if (have_mailbox) {
                    return bad(n, "second mailbox line");
                }
                const auto id = parse_pci_id(w[1]);
                if (!id) {
                    return bad(n, "bad PCI ID");
                }
                cfg.mailbox = *id;
                cfg.mailbox_packet = w.size() == 3;
                have_mailbox = true;
                return {};
            }
            if (w[0] == "slot") {
                if (w.size() != 8 || w[2] != "port" || w[4] != "type" || w[6] != "id") {
                    return bad(n, "slot <n> port <bdf> type <type> id <vendor>:<device>");
                }
                const auto slot = decimal<unsigned>(w[1], 0xFE);  // 0xFF means "no slot"
                const auto type = device_type(w[5]);
                const auto id = parse_pci_id(w[7]);
                if (!slot) {
                    return bad(n, "bad slot number");
                }
                if (!valid_bdf(w[3])) {
                    return bad(n, "bad port address");
                }
                if (!type) {
                    return bad(n, "unknown function type");
                }
                if (*type == mb::DeviceType::nvme_drive) {
                    return bad(n, "a direct drive takes a direct-drive line");
                }
                if (!id) {
                    return bad(n, "bad PCI ID");
                }
                if (auto a = add_slot_rule(cfg, *slot, w[3], *type, *id); !a) {
                    return bad(n, std::move(a.error()));
                }
                return {};
            }
            if (w[0] == "direct-drive") {
#if AK_DIRECT_DRIVES
                // storage-vm-nvme Requirement 20.1: a slot line whose
                // functions are whole NVMe drives for CREATE_VM alone.
                if (w.size() != 6 || w[2] != "port" || w[4] != "id") {
                    return bad(n, "direct-drive <n> port <bdf> id <vendor>:<device>");
                }
                const auto slot = decimal<unsigned>(w[1], 0xFE);
                const auto id = parse_pci_id(w[5]);
                if (!slot) {
                    return bad(n, "bad slot number");
                }
                if (!valid_bdf(w[3])) {
                    return bad(n, "bad port address");
                }
                if (!id) {
                    return bad(n, "bad PCI ID");
                }
                if (auto a = add_slot_rule(cfg, *slot, w[3], mb::DeviceType::nvme_drive, *id); !a) {
                    return bad(n, std::move(a.error()));
                }
                return {};
#else
                // cardless-host-option Requirement 6.2.
                return bad(n, "direct-drive: " + std::string{direct_drives_off});
#endif
            }
            if (w[0] == "sriov") {
                if (w.size() != 7 || w[1] != "port" || w[3] != "pf" || w[5] != "vfs") {
                    return bad(n, "sriov port <bdf> pf <vendor>:<device> vfs <n>");
                }
                const auto id = parse_pci_id(w[4]);
                const auto vfs = decimal<unsigned>(w[6], 0xFFFF);
                if (!valid_bdf(w[2])) {
                    return bad(n, "bad port address");
                }
                if (!id) {
                    return bad(n, "bad PCI ID");
                }
                if (!vfs || *vfs == 0) {
                    return bad(n, "bad VF count");
                }
                for (const auto& other : cfg.sriov) {
                    if (other.port == w[2]) {
                        return bad(n, "sriov port listed twice");
                    }
                }
                cfg.sriov.push_back(SriovRule{
                    .port = std::string{w[2]}, .pf = *id, .vfs = static_cast<std::uint16_t>(*vfs)});
                return {};
            }
            if (w[0] == "server-id") {
                if (have_server_id) {
                    return bad(n, "second server-id line");
                }
                if (w.size() == 2 && w[1] == "cmdline") {
                    cfg.server_id_source = ServerIdSource::cmdline;
                } else if (w.size() == 2 && w[1] == "partition") {
                    cfg.server_id_source = ServerIdSource::partition;
                } else if (w.size() == 2 && w[1] == "mailbox") {
                    cfg.server_id_source = ServerIdSource::mailbox;
                } else if (w.size() == 3 && w[1] == "file" && w[2].starts_with('/')) {
                    const fs::path p{w[2]};
                    if (p.lexically_normal() != p) {
                        return bad(n, "server-id file path is not normal");
                    }
                    cfg.server_id_source = ServerIdSource::file;
                    cfg.server_id_file = p;
                } else {
                    return bad(n,
                               "server-id cmdline | server-id file <absolute path> | "
                               "server-id partition | server-id mailbox");
                }
                have_server_id = true;
                return {};
            }
            if (w[0] == "hugepages") {
                if (cfg.hugepages) {
                    return bad(n, "second hugepages line");
                }
                if (w.size() == 2) {
                    const auto count = decimal<std::uint32_t>(w[1], max_hugepage_count);
                    if (!count || *count == 0) {
                        return bad(n, "bad 1 GiB page count");
                    }
                    cfg.hugepages =
                        HugepageRule{.kind = HugepageRule::Kind::count, .value = *count};
                    return {};
                }
                if (w.size() == 3 && w[1] == "keep") {
                    const auto keep = decimal<std::uint32_t>(w[2], max_hugepage_keep_gib);
                    if (!keep) {
                        return bad(n, "bad GiB to keep");
                    }
                    cfg.hugepages = HugepageRule{.kind = HugepageRule::Kind::keep, .value = *keep};
                    return {};
                }
                return bad(n, "hugepages <n> | hugepages keep <GiB>");
            }
            if (w[0] == "guest-cpus") {
                if (cfg.guest_cpus) {
                    return bad(n, "second guest-cpus line");
                }
                if (w.size() != 2) {
                    return bad(n, "guest-cpus <cpulist>");
                }
                auto cpus = parse_cpu_list(w[1]);
                if (!cpus) {
                    return bad(n, std::string{"guest-cpus: "} + to_string(cpus.error()));
                }
                if (cpus->empty()) {
                    return bad(n, "guest-cpus names no CPU");
                }
                cfg.guest_cpus = std::move(*cpus);
                return {};
            }
            if (w[0] == "profile" && w.size() == 2 && w[1] == "bluefield2") {
                if (cfg.bluefield2) {
                    return bad(n, "second profile line");
                }
                cfg.bluefield2 = true;
                return {};
            }
            if (is_storage_vm_keyword(w[0])) {
#if AK_HOST_STORAGE_VM
                if (auto s = storage.line(w); s && !*s) {
                    return bad(n, std::move(s->error()));
                }
                return {};
#else
                // cardless-host-option Requirement 5.4.
                return bad(n, std::string{w[0]} + ": " + std::string{host_storage_vm_off});
#endif
            }
#if AK_CARDLESS_HOSTS
            if (auto k = kvm.line(w)) {
                if (!*k) {
                    return bad(n, std::move(k->error()));
                }
                return {};
            }
#else
            // profile kvm and its lines need the cardless host code
            // (.kiro/specs/cardless-host-option/ Requirement 2.3).
            if (is_kvm_keyword(w[0])) {
                return bad(n, std::string{w[0]} + ": " + std::string{cardless_hosts_off});
            }
#endif
            return bad(n, "unknown keyword");
        });
    if (!r) {
        return std::unexpected(r.error());
    }
    auto storage_vms = storage.finish();
    if (!storage_vms) {
        return std::unexpected(ParseFailure{.line = 0, .reason = std::move(storage_vms.error())});
    }
    // Whether kvm took the storage VMs (moved into its config).
    bool kvm_profile = false;
#if AK_CARDLESS_HOSTS
    if (cfg.bluefield2 && kvm.profile()) {
        return std::unexpected(ParseFailure{.line = 0, .reason = "second profile line"});
    }
    if (kvm.profile()) {
        kvm_profile = true;
        auto k = kvm.finish(std::move(*storage_vms));
        if (!k) {
            return std::unexpected(ParseFailure{.line = 0, .reason = std::move(k.error())});
        }
        cfg.kvm = std::move(*k);
    } else if (auto k = kvm.finish(); !k) {
        return std::unexpected(ParseFailure{.line = 0, .reason = std::move(k.error())});
    }
#endif
    if (!kvm_profile && !storage_vms->empty()) {
        if (!cfg.bluefield2) {
            return std::unexpected(ParseFailure{
                .line = 0, .reason = "storage-vm lines need profile kvm or profile bluefield2"});
        }
        if (auto b = check_bluefield2_storage_vms(cfg, *storage_vms); !b) {
            return std::unexpected(ParseFailure{.line = 0, .reason = std::move(b.error())});
        }
        cfg.storage_vms = std::move(*storage_vms);
    }
    // On kvm helm is a guest of this host and the mailbox is its vsock
    // (helm-kvm-guests task 3), so there is no function to name.
    if (cfg.kvm && have_mailbox) {
        return std::unexpected(
            ParseFailure{.line = 0, .reason = "profile kvm has no mailbox line"});
    }
    if (cfg.kvm) {
        for (const auto& b : cfg.kvm->boards) {
            for (const auto& s : cfg.slots) {
                if (s.slot == b.slot) {
                    return std::unexpected(
                        ParseFailure{.line = 0, .reason = "a board's slot is also a slot line's"});
                }
            }
        }
    }
    if (!have_server_id) {
        return std::unexpected(ParseFailure{.line = 0, .reason = "no server-id line"});
    }
    // Requirement 7.2: the helm seats' and storage VMs' CPUs come out of
    // the guest pool, so none of them may be a host CPU.
    if (cfg.guest_cpus) {
        std::vector<CpuId> held = storage_vm_cpus(cfg.storage_vms);
#if AK_CARDLESS_HOSTS
        if (cfg.kvm) {
            const auto k = kvm_reserved_cpus(*cfg.kvm);
            held.insert(held.end(), k.begin(), k.end());
        }
#endif
        for (const auto c : held) {
            if (!std::ranges::binary_search(*cfg.guest_cpus, c)) {
                return std::unexpected(ParseFailure{
                    .line = 0,
                    .reason = "CPU " + std::to_string(c) +
                              " is a helm seat's or storage VM's but not in guest-cpus"});
            }
        }
    }
    // storage-vm-nvme Requirement 20.1: a direct drive's port is no other
    // part's function.
    if (const auto taken = direct_drive_functions(cfg); !taken.empty()) {
        for (const auto& s : cfg.slots) {
            if (s.type == mb::DeviceType::nvme_drive && taken.contains(s.port)) {
                return std::unexpected(ParseFailure{
                    .line = 0, .reason = "a direct-drive port is also another part's function"});
            }
        }
    }
    // A PF is never handed out (Requirement 5.3), so no slot below the same
    // port may claim functions with its ID.
    for (const auto& board : cfg.sriov) {
        for (const auto& s : cfg.slots) {
            if (s.port == board.port && s.id == board.pf) {
                return std::unexpected(ParseFailure{
                    .line = 0, .reason = "sriov PF ID is also a slot's ID on its port"});
            }
        }
    }
    return cfg;
}

auto server_id_from_text(std::string_view text) -> std::optional<mb::ServerId> {
    if (text.ends_with('\n')) {
        text.remove_suffix(1);
    }
    const auto v = decimal<std::uint64_t>(text, UINT64_MAX);
    if (v == mb::no_server_id) {
        return std::nullopt;
    }
    return v;
}

auto provisioning_from_file(std::span<const std::byte> bytes)
    -> std::optional<proto::Provisioning> {
    if (proto::is_provisioning_frame(bytes)) {
        auto p = proto::decode_provisioning(bytes);
        if (!p) {
            return std::nullopt;
        }
        return *p;
    }
    const auto id = server_id_from_text(
        std::string_view{reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    if (!id) {
        return std::nullopt;
    }
    return proto::Provisioning{.server_id = *id, .boot_epoch = 0, .sequence_floor = 0};
}

auto server_id_from_cmdline(std::string_view cmdline) -> std::optional<mb::ServerId> {
    std::optional<std::string_view> last;
    for (const auto word :
         split_ws(cmdline.ends_with('\n') ? cmdline.substr(0, cmdline.size() - 1) : cmdline)) {
        if (word.starts_with("hull.server_id=")) {
            last = word.substr(15);
        }
    }
    if (!last) {
        return std::nullopt;
    }
    return server_id_from_text(*last);
}

auto discover(const HostConfig& config, const fs::path& sysfs, const std::string& mailbox_bdf)
    -> std::expected<HostDiscovery, SetupFailure> {
    const auto devices = sysfs / "bus" / "pci" / "devices";
    std::error_code ec;
    const auto bdfs = pci_devices(sysfs, ec);
    if (ec) {
        return fail("enumerate", devices.string(), ec.value());
    }

    HostDiscovery out;
    if (!config.mailbox) {
        out.mailbox_bdf = mailbox_bdf;
    }
    std::map<std::uint8_t, std::uint16_t> next_function;
    for (const auto& bdf : bdfs) {
        const auto dir = devices / bdf;
        const auto vendor = sysfs_hex16(dir / "vendor");
        const auto device = sysfs_hex16(dir / "device");
        if (!vendor || !device) {
            continue;
        }
        const PciId id{.vendor = *vendor, .device = *device};
        if (!config.mailbox && bdf == mailbox_bdf) {
            continue;
        }
        if (id == config.mailbox) {
            if (!out.mailbox_bdf.empty()) {
                return fail("mailbox", "two mailbox functions: " + out.mailbox_bdf + " and " + bdf);
            }
            out.mailbox_bdf = bdf;
            continue;
        }
        const auto real = fs::canonical(dir, ec);
        if (ec) {
            continue;
        }
        for (const auto& rule : config.slots) {
            if (id != rule.id) {
                continue;
            }
            if (!below_port(real, rule.port)) {
                continue;
            }
            const auto fn = next_function[rule.slot]++;
            out.functions.push_back(InventoryEntry{
                .ref = {.slot = rule.slot, .type = rule.type, .function = fn},
                .bdf = bdf,
                .iommu_group = 0,
                .reset = fs::is_symlink(dir / "physfn") ? ResetMethod::flr : ResetMethod::bus,
            });
            break;
        }
    }
    // On kvm the mailbox is the active helm guest's vsock: no function.
    if (out.mailbox_bdf.empty() && !config.kvm) {
        return fail("mailbox", "no function with the mailbox's ID");
    }
    return out;
}

auto to_string(MailboxKind k) noexcept -> const char* {
    switch (k) {
        case MailboxKind::bar0:
            return "bar0";
        case MailboxKind::ethernet:
            return "ethernet";
        case MailboxKind::packet:
            return "packet";
    }
    return "unknown";
}

auto find_mailbox(proto::MailboxTransport transport, const fs::path& sysfs, const MacProbe& probe)
    -> std::expected<FoundMailbox, SetupFailure> {
    const auto devices = sysfs / "bus" / "pci" / "devices";
    std::error_code ec;
    const auto bdfs = pci_devices(sysfs, ec);
    if (ec) {
        return fail("enumerate", devices.string(), ec.value());
    }
    const auto id_of = [&](const std::string& bdf) -> std::optional<PciId> {
        const auto vendor = sysfs_hex16(devices / bdf / "vendor");
        const auto device = sysfs_hex16(devices / bdf / "device");
        if (!vendor || !device) {
            return std::nullopt;
        }
        return PciId{.vendor = *vendor, .device = *device};
    };
    // Exactly one, or why not.
    const auto one = [](const std::vector<std::string>& found, MailboxKind kind,
                        const std::string& what) -> std::expected<FoundMailbox, SetupFailure> {
        if (found.empty()) {
            return fail("mailbox", "no " + what);
        }
        if (found.size() > 1) {
            return fail("mailbox", "several " + what + ": " + found[0] + " and " + found[1]);
        }
        return FoundMailbox{.bdf = found[0], .kind = kind};
    };

    if (transport == proto::MailboxTransport::bar0) {
        std::vector<std::string> found;
        for (const auto& bdf : bdfs) {
            if (id_of(bdf) == bar0_mailbox_id) {
                found.push_back(bdf);
            }
        }
        return one(found, MailboxKind::bar0, "BAR0 mailbox function (1de5:a010)");
    }

    std::vector<std::string> with_mac;
    std::vector<std::string> host_ports;
    for (const auto& bdf : bdfs) {
        const auto id = id_of(bdf);
        if (!id) {
            continue;
        }
        if (std::ranges::find(virtio_net_mailbox_ids, *id) != virtio_net_mailbox_ids.end()) {
            // Fail closed: a function whose MAC cannot be read may be the
            // mailbox, and guessing past it could pick the fallback.
            auto mac = probe ? probe(bdf)
                             : std::expected<std::optional<std::array<std::byte, 6>>, std::string>{
                                   std::nullopt};
            if (!mac) {
                return fail("mailbox", "cannot read the MAC of virtio-net function " + bdf + ": " +
                                           mac.error());
            }
            if (*mac && proto::is_mailbox_function_mac(**mac)) {
                with_mac.push_back(bdf);
            }
        } else if (*id == bluefield2_host_port_id && bdf.ends_with(".0")) {
            host_ports.push_back(bdf);
        }
    }
    if (!with_mac.empty()) {
        return one(with_mac, MailboxKind::ethernet, "virtio-net function with the mailbox MAC");
    }
    return one(host_ports, MailboxKind::packet,
               "virtio-net function with the mailbox MAC, nor BlueField-2 host port "
               "(15b3:a2d6, function 0)");
}

auto find_sriov_pf(const SriovRule& rule, const fs::path& sysfs)
    -> std::expected<std::string, SetupFailure> {
    const auto devices = sysfs / "bus" / "pci" / "devices";
    std::error_code ec;
    const auto bdfs = pci_devices(sysfs, ec);
    if (ec) {
        return fail("enumerate", devices.string(), ec.value());
    }
    std::string found;
    for (const auto& bdf : bdfs) {
        const auto dir = devices / bdf;
        const auto vendor = sysfs_hex16(dir / "vendor");
        const auto device = sysfs_hex16(dir / "device");
        if (!vendor || !device || PciId{.vendor = *vendor, .device = *device} != rule.pf) {
            continue;
        }
        const auto real = fs::canonical(dir, ec);
        if (ec || !below_port(real, rule.port)) {
            continue;
        }
        if (!found.empty()) {
            return fail("sriov", "two PFs below " + rule.port + ": " + found + " and " + bdf);
        }
        found = bdf;
    }
    if (found.empty()) {
        return fail("sriov", "no PF with the rule's ID below " + rule.port);
    }
    return found;
}

auto create_vfs(const std::string& pf, std::uint16_t count, const fs::path& sysfs)
    -> std::expected<void, SetupFailure> {
    if (!valid_bdf(pf) || count == 0) {
        return fail("sriov", pf, EINVAL);
    }
    const auto dir = sysfs / "bus" / "pci" / "devices" / pf;
    const auto total = sysfs_decimal(dir / "sriov_totalvfs");
    if (!total) {
        return fail("sriov", pf + ": not SR-IOV capable (no sriov_totalvfs)");
    }
    if (count > *total) {
        return fail("sriov", pf + ": " + std::to_string(count) + " VFs asked, " +
                                 std::to_string(*total) + " supported");
    }
    const auto numvfs = dir / "sriov_numvfs";
    const auto current = sysfs_decimal(numvfs);
    if (!current) {
        return fail("sriov", numvfs.string() + " unreadable");
    }
    if (*current == count) {
        return {};
    }
    // vfio-pci refuses sriov_configure unless this parameter is on; it is
    // writable at run time, so the image needs no extra command-line word.
    const auto param = sysfs / "module" / "vfio_pci" / "parameters" / "enable_sriov";
    if (const int err = write_attr(param, "1"); err != 0) {
        return fail("sriov", param.string(), err);
    }
    if (*current != 0) {
        if (const int err = write_attr(numvfs, "0"); err != 0) {
            return fail("sriov", numvfs.string() + " = 0", err);
        }
    }
    if (const int err = write_attr(numvfs, std::to_string(count)); err != 0) {
        return fail("sriov", numvfs.string() + " = " + std::to_string(count), err);
    }
    if (sysfs_decimal(numvfs) != std::optional<unsigned>{count}) {
        return fail("sriov", pf + ": sriov_numvfs did not take " + std::to_string(count));
    }
    return {};
}

auto bind_to_vfio(const std::string& bdf, const fs::path& sysfs)
    -> std::expected<void, SetupFailure> {
    if (!valid_bdf(bdf)) {
        return fail("bind", bdf, EINVAL);
    }
    const auto dir = sysfs / "bus" / "pci" / "devices" / bdf;
    if (const int err = write_attr(dir / "driver_override", "vfio-pci"); err != 0) {
        return fail("bind", (dir / "driver_override").string(), err);
    }
    if (fs::is_symlink(dir / "driver") && !bound_to_vfio(bdf, sysfs)) {
        if (const int err = write_attr(dir / "driver" / "unbind", bdf); err != 0) {
            return fail("unbind", bdf, err);
        }
    }
    if (!bound_to_vfio(bdf, sysfs)) {
        if (const int err = write_attr(sysfs / "bus" / "pci" / "drivers_probe", bdf); err != 0) {
            return fail("probe", bdf, err);
        }
    }
    return {};
}

auto bound_to_vfio(const std::string& bdf, const fs::path& sysfs) -> bool {
    std::error_code ec;
    const auto target = fs::read_symlink(sysfs / "bus" / "pci" / "devices" / bdf / "driver", ec);
    return !ec && target.filename() == "vfio-pci";
}

auto bind_to_kernel(const std::string& bdf, const fs::path& sysfs)
    -> std::expected<void, SetupFailure> {
    if (!valid_bdf(bdf)) {
        return fail("bind", bdf, EINVAL);
    }
    const auto dir = sysfs / "bus" / "pci" / "devices" / bdf;
    // A newline clears the override (an empty write is refused).
    if (const int err = write_attr(dir / "driver_override", "\n"); err != 0) {
        return fail("bind", (dir / "driver_override").string(), err);
    }
    if (bound_to_vfio(bdf, sysfs)) {
        if (const int err = write_attr(dir / "driver" / "unbind", bdf); err != 0) {
            return fail("unbind", bdf, err);
        }
    }
    if (!fs::is_symlink(dir / "driver")) {
        if (const int err = write_attr(sysfs / "bus" / "pci" / "drivers_probe", bdf); err != 0) {
            return fail("probe", bdf, err);
        }
    }
    return {};
}

auto netdev_of(const std::string& bdf, const fs::path& sysfs)
    -> std::expected<std::string, SetupFailure> {
    if (!valid_bdf(bdf)) {
        return fail("netdev", bdf, EINVAL);
    }
    std::error_code ec;
    std::vector<std::string> names;
    for (const auto& e :
         fs::directory_iterator(sysfs / "bus" / "pci" / "devices" / bdf / "net", ec)) {
        names.push_back(e.path().filename().string());
    }
    if (ec || names.empty()) {
        return fail("netdev", bdf + ": no network interface");
    }
    if (names.size() != 1) {
        return fail("netdev", bdf + ": " + std::to_string(names.size()) + " network interfaces");
    }
    return names.front();
}

auto isolated_group(const std::string& bdf, const fs::path& sysfs)
    -> std::expected<std::uint32_t, SetupFailure> {
    std::error_code ec;
    const auto link = fs::read_symlink(sysfs / "bus" / "pci" / "devices" / bdf / "iommu_group", ec);
    if (ec) {
        return fail("iommu", bdf + ": no IOMMU group", ec.value());
    }
    const auto name = link.filename().string();
    const auto group = decimal<std::uint32_t>(name, UINT32_MAX);
    if (!group) {
        return fail("iommu", bdf + ": bad group " + name);
    }
    std::vector<std::string> members;
    for (const auto& e :
         fs::directory_iterator{sysfs / "kernel" / "iommu_groups" / name / "devices", ec}) {
        members.push_back(e.path().filename().string());
    }
    if (ec) {
        return fail("iommu", bdf + ": group " + name + " unreadable", ec.value());
    }
    // The function and nothing else that can do DMA: the ports above it
    // may share its group (a root port without ACS isolation shares its
    // device's), as VFIO itself allows, since a bridge masters no DMA.
    const auto devices = sysfs / "bus" / "pci" / "devices";
    const bool alone = std::ranges::find(members, bdf) != members.end() &&
                       std::ranges::all_of(members, [&](const std::string& m) {
                           return m == bdf || is_bridge(devices / m);
                       });
    if (!alone) {
        std::string list;
        for (const auto& m : members) {
            list += (list.empty() ? "" : " ") + m;
        }
        return fail("iommu", bdf + ": group " + name + " is shared: " + list);
    }
    return *group;
}

auto format_inventory(const std::vector<InventoryEntry>& entries) -> std::string {
    std::ostringstream out;
    for (const auto& e : entries) {
        out << unsigned{e.ref.slot} << ' ' << to_string(e.ref.type) << ' ' << e.ref.function << ' ';
        if (e.kind == FunctionKind::vfio_user) {
            out << "vfio-user " << board_name(e.board) << ' ' << e.board_function << '\n';
            continue;
        }
        if (e.kind == FunctionKind::storage_vm) {
            out << "vfio-user storage-vm " << unsigned{e.storage_vm} << '\n';
            continue;
        }
        out << e.bdf << ' ' << e.iommu_group << ' ' << (e.reset == ResetMethod::flr ? "flr" : "bus")
            << '\n';
    }
    return out.str();
}

auto parse_inventory(std::string_view text)
    -> std::expected<std::vector<InventoryEntry>, ParseFailure> {
    std::vector<InventoryEntry> out;
    auto bad = [](std::size_t n, std::string why) {
        return std::expected<void, ParseFailure>{std::unexpect,
                                                 ParseFailure{.line = n, .reason = std::move(why)}};
    };
    auto r = each_line(
        text,
        [&](std::size_t n,
            const std::vector<std::string_view>& w) -> std::expected<void, ParseFailure> {
            if (w.size() != 6) {
                return bad(n,
                           "<slot> <type> <function> <bdf> <group> <reset> | "
                           "<slot> <type> <function> vfio-user <board> <n> | "
                           "<slot> blk_fn <function> vfio-user storage-vm <n>");
            }
            const auto slot = decimal<unsigned>(w[0], 0xFE);
            const auto type = device_type(w[1]);
            const auto fn = decimal<unsigned>(w[2], 0xFFFF);
            if (!slot || !type || !fn) {
                return bad(n, "bad field");
            }
            InventoryEntry e;
            e.ref = {.slot = static_cast<std::uint8_t>(*slot),
                     .type = *type,
                     .function = static_cast<std::uint16_t>(*fn)};
            if (w[3] == "vfio-user" && w[4] == "storage-vm") {
                const auto vm = decimal<unsigned>(w[5], max_storage_vms);
                if (!vm || *vm == 0 || *type != helm::mailbox::DeviceType::blk_fn) {
                    return bad(n, "bad field");
                }
                e.kind = FunctionKind::storage_vm;
                e.storage_vm = static_cast<std::uint8_t>(*vm);
            } else if (w[3] == "vfio-user") {
                const auto board = w[4] == "oar-net" ? std::optional{proto::SoftwareBoard::oar_net}
                                   : w[4] == "oar-blk"
                                       ? std::optional{proto::SoftwareBoard::oar_blk}
                                       : std::nullopt;
                const auto bfn = decimal<unsigned>(w[5], 0xFFFF);
                if (!board || !bfn) {
                    return bad(n, "bad field");
                }
                e.kind = FunctionKind::vfio_user;
                e.board = *board;
                e.board_function = static_cast<std::uint16_t>(*bfn);
            } else {
                const auto group = decimal<std::uint32_t>(w[4], UINT32_MAX);
                if (!valid_bdf(w[3]) || !group || (w[5] != "bus" && w[5] != "flr")) {
                    return bad(n, "bad field");
                }
                e.bdf = std::string{w[3]};
                e.iommu_group = *group;
                e.reset = w[5] == "flr" ? ResetMethod::flr : ResetMethod::bus;
            }
            for (const auto& x : out) {
                const bool same_pci = e.kind == FunctionKind::pci && x.kind == FunctionKind::pci &&
                                      (x.bdf == e.bdf || x.iommu_group == e.iommu_group);
                const bool same_board_fn =
                    e.kind == FunctionKind::vfio_user && x.kind == FunctionKind::vfio_user &&
                    x.board == e.board && x.board_function == e.board_function;
                // A storage VM's controllers are told apart by their
                // backplane name alone (slot, function), checked below.
                if (same_pci || same_board_fn ||
                    (x.ref.slot == e.ref.slot && x.ref.function == e.ref.function)) {
                    return bad(n, "function, address or group listed twice");
                }
            }
            out.push_back(std::move(e));
            return {};
        });
    if (!r) {
        return std::unexpected(r.error());
    }
    return out;
}

auto parse_controller_keys(std::string_view text)
    -> std::expected<std::vector<ControllerKey>, ParseFailure> {
    std::vector<ControllerKey> out;
    std::size_t n = 0;
    while (!text.empty()) {
        ++n;
        const auto end = text.find(';');
        const auto entry = text.substr(0, end);
        text = end == std::string_view::npos ? std::string_view{} : text.substr(end + 1);
        const auto colon = entry.find(':');
        if (colon == std::string_view::npos) {
            return std::unexpected(ParseFailure{.line = n, .reason = "<id>:<hex key>"});
        }
        const auto id = decimal<unsigned>(entry.substr(0, colon), 0xFFFF);
        const auto hex = entry.substr(colon + 1);
        if (!id || *id == 0 || hex.size() != 2 * ed25519_public_key_size ||
            !std::ranges::all_of(hex, lower_hex)) {
            return std::unexpected(ParseFailure{.line = n, .reason = "bad key ID or key"});
        }
        ControllerKey key{.id = static_cast<KeyId>(*id), .key = {}};
        for (std::size_t i = 0; i < ed25519_public_key_size; ++i) {
            unsigned b = 0;
            std::from_chars(hex.data() + 2 * i, hex.data() + 2 * i + 2, b, 16);
            key.key[i] = static_cast<std::byte>(b);
        }
        out.push_back(key);
    }
    return out;
}

}  // namespace ak::hull
