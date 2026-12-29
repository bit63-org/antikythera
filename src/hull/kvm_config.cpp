// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/kvm_config.hpp"

#include <algorithm>
#include <charconv>
#include <set>

#include "hull/host_setup.hpp"
#include "proto/storage_vm_boot.hpp"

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

// "0x" and one to eight lower-case hex digits.
auto hex32(std::string_view s) -> std::optional<std::uint32_t> {
    if (s.size() < 3 || s.size() > 10 || !s.starts_with("0x")) {
        return std::nullopt;
    }
    s.remove_prefix(2);
    if (!std::ranges::all_of(
            s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })) {
        return std::nullopt;
    }
    std::uint32_t v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v, 16);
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
    const auto m = decimal<std::uint32_t>(s, max_kvm_memory_mib);
    if (!m || *m == 0) {
        return std::nullopt;
    }
    return m;
}

auto absolute_normal(std::string_view s) -> bool {
    const std::filesystem::path p{s};
    return s.starts_with('/') && p.lexically_normal() == p && p.has_filename();
}

// "0x<first>-0x<last>": NV index handles, first <= last.
auto nv_range(std::string_view s) -> std::optional<std::pair<std::uint32_t, std::uint32_t>> {
    const auto dash = s.find('-');
    if (dash == std::string_view::npos) {
        return std::nullopt;
    }
    const auto first = hex32(s.substr(0, dash));
    const auto last = hex32(s.substr(dash + 1));
    if (!first || !last || *first > *last || *first < tpm_nv_index_first ||
        *last > tpm_nv_index_last) {
        return std::nullopt;
    }
    return std::pair{*first, *last};
}

auto pages_for(std::uint32_t mib) -> std::uint32_t {
    return (mib + mib_per_hugepage - 1) / mib_per_hugepage;
}

}  // namespace

auto KvmConfigParser::line(std::span<const std::string_view> w)
    -> std::optional<std::expected<void, std::string>> {
    const auto keyword = w[0];
    if (keyword == "profile") {
        if (w.size() != 2) {
            return bad("profile takes one name");
        }
        if (w[1] != "kvm") {
            // The other profiles need no line: their mailbox line says
            // where helm is.
            return bad("hull.conf names only profile kvm");
        }
        if (_profile) {
            return bad("second profile line");
        }
        _profile = true;
        return Result{};
    }
    std::optional<Result> r;
    if (keyword == "helm-guest") {
        r = helm_guest(w);
    } else if (keyword == "helm-control-port") {
        r = control_port(w);
    } else if (keyword == "helm-disk") {
        r = helm_disk(w);
    } else if (keyword == "board") {
        r = board(w);
    } else if (keyword == "tpm-proxy") {
        r = tpm_proxy(w);
    } else if (keyword == "storage-vm") {
        r = storage_vm(w);
    } else if (keyword == "storage-vm-drive") {
        r = storage_vm_drive(w);
    } else if (keyword == "storage-vm-net") {
        r = storage_vm_net(w);
    } else if (keyword == "service-vm-drive" || keyword == "service-vm-net" ||
               keyword == "service-vm-tpm" || keyword == "service-vm-image") {
        r = service_vm_line(w);
    } else {
        return std::nullopt;
    }
    _any = true;
    return r;
}

auto KvmConfigParser::helm_guest(std::span<const std::string_view> w) -> Result {
    if (_helm) {
        return bad("second helm-guest line");
    }
    HelmGuestRule rule;
    std::optional<std::uint8_t> max;
    std::optional<std::vector<HelmSeat>> standby_cpus;
    std::optional<std::uint32_t> standby_memory;
    bool have_cpus = false;
    bool have_memory = false;
    bool have_image = false;
    if (w.size() % 2 != 1) {
        return bad("helm-guest takes <key> <value> pairs");
    }
    for (std::size_t i = 1; i + 1 < w.size(); i += 2) {
        const auto key = w[i];
        const auto value = w[i + 1];
        if (key == "cpus" && !have_cpus) {
            auto c = cpus(value);
            if (!c) {
                return bad("bad helm-guest cpus");
            }
            rule.active.cpus = std::move(*c);
            have_cpus = true;
        } else if (key == "memory" && !have_memory) {
            const auto m = memory(value);
            if (!m) {
                return bad("bad helm-guest memory");
            }
            rule.active.memory_mib = *m;
            have_memory = true;
        } else if (key == "max" && !max) {
            const auto m = decimal<unsigned>(value, proto::max_helm_group_guests);
            if (!m || *m == 0) {
                return bad("helm-guest max is 1 to 3");
            }
            max = static_cast<std::uint8_t>(*m);
        } else if (key == "standby-cpus" && !standby_cpus) {
            std::vector<HelmSeat> seats;
            std::string_view rest = value;
            while (true) {
                const auto slash = rest.find('/');
                auto c = cpus(rest.substr(0, slash));
                if (!c) {
                    return bad("bad helm-guest standby-cpus");
                }
                seats.push_back(HelmSeat{.cpus = std::move(*c), .memory_mib = 0});
                if (slash == std::string_view::npos) {
                    break;
                }
                rest.remove_prefix(slash + 1);
            }
            standby_cpus = std::move(seats);
        } else if (key == "standby-memory" && !standby_memory) {
            const auto m = memory(value);
            if (!m) {
                return bad("bad helm-guest standby-memory");
            }
            standby_memory = m;
        } else if (key == "image" && !have_image) {
            if (!absolute_normal(value)) {
                return bad("helm-guest image is not an absolute normal path");
            }
            rule.image = std::filesystem::path{value};
            have_image = true;
        } else {
            return bad("unknown or repeated helm-guest key");
        }
    }
    if (!have_cpus || !have_memory) {
        return bad("helm-guest needs cpus and memory");
    }
    const std::uint8_t n = max.value_or(1);
    if (n == 1) {
        if (standby_cpus || standby_memory) {
            return bad("standby-cpus and standby-memory need max 2 or 3");
        }
    } else {
        if (!standby_cpus || !standby_memory) {
            return bad("max 2 or 3 needs standby-cpus and standby-memory");
        }
        if (standby_cpus->size() != n - 1U) {
            return bad("standby-cpus needs one list per standby (max - 1)");
        }
        for (auto& s : *standby_cpus) {
            s.memory_mib = *standby_memory;
        }
        rule.standbys = std::move(*standby_cpus);
    }
    _helm = std::move(rule);
    return {};
}

auto KvmConfigParser::control_port(std::span<const std::string_view> w) -> Result {
    if (_control_port) {
        return bad("second helm-control-port line");
    }
    if (w.size() == 3 && w[1] == "pci") {
        if (!valid_bdf(w[2])) {
            return bad("bad helm-control-port address");
        }
        _control_port =
            ControlPortRule{.kind = ControlPortKind::pci, .bdf = std::string{w[2]}, .vlan = 0};
        return {};
    }
    if (w.size() == 4 && w[1] == "oar-net" && w[2] == "vlan") {
        const auto vlan = decimal<unsigned>(w[3], 4094);
        if (!vlan || *vlan == 0) {
            return bad("helm-control-port vlan is 1 to 4094");
        }
        _control_port = ControlPortRule{.kind = ControlPortKind::oar_net_vlan,
                                        .bdf = {},
                                        .vlan = static_cast<std::uint16_t>(*vlan)};
        return {};
    }
    return bad("helm-control-port pci <bdf> | helm-control-port oar-net vlan <n>");
}

auto KvmConfigParser::helm_disk(std::span<const std::string_view> w) -> Result {
    if (_helm_disk) {
        return bad("second helm-disk line");
    }
    if (w.size() != 3 || w[1] != "pci") {
        return bad("helm-disk pci <bdf>");
    }
    if (!valid_bdf(w[2])) {
        return bad("bad helm-disk address");
    }
    _helm_disk = std::string{w[2]};
    return {};
}

auto default_service_vm_image(proto::ServiceKind s) -> std::filesystem::path {
    return "/.extra/sysext/service-vm-" + std::string{proto::to_string(s)} + ".raw";
}

auto ServiceVmAllowList::image(proto::ServiceKind s) const -> std::filesystem::path {
    const auto it = images.find(s);
    return it != images.end() ? it->second : default_service_vm_image(s);
}

auto KvmConfigParser::service_vm_line(std::span<const std::string_view> w) -> Result {
    auto& a = _service_vms;
    if (w[0] == "service-vm-drive") {
        if (w.size() != 3 || w[1] != "pci" || !valid_bdf(w[2])) {
            return bad("service-vm-drive pci <bdf>");
        }
        a.drives.emplace_back(w[2]);
        return {};
    }
    if (w[0] == "service-vm-net") {
        if (w.size() != 3 || (w[1] != "port" && w[1] != "vf") || !valid_bdf(w[2])) {
            return bad("service-vm-net port <bdf> | service-vm-net vf <physical function bdf>");
        }
        (w[1] == "port" ? a.ports : a.vf_parents).emplace_back(w[2]);
        return {};
    }
    if (w[0] == "service-vm-tpm") {
        if (a.tpm_nv) {
            return bad("second service-vm-tpm line");
        }
        const auto range = w.size() == 3 && w[1] == "nv-range" ? nv_range(w[2]) : std::nullopt;
        if (!range) {
            return bad(
                "service-vm-tpm nv-range 0x<first>-0x<last>, NV indices 0x01000000 to "
                "0x01ffffff");
        }
        a.tpm_nv = *range;
        return {};
    }
    // service-vm-image
    const auto service = w.size() == 3 ? proto::parse_service_kind(w[1]) : std::nullopt;
    if (!service || !absolute_normal(w[2])) {
        return bad("service-vm-image <khold|s3_storage> <absolute path>");
    }
    if (!a.images.emplace(*service, std::string{w[2]}).second) {
        return bad("second service-vm-image line for " + std::string{proto::to_string(*service)});
    }
    return {};
}

auto KvmConfigParser::board(std::span<const std::string_view> w) -> Result {
    if (w.size() < 2) {
        return bad("board oar-net ... | board oar-blk ...");
    }
    BoardRule rule;
    // board oar-net cpus L memory M uplink pci BDF driver D <tail>  (11 words)
    // board oar-blk cpus L memory M <tail>                          (6 words)
    // <tail> = slot N functions N [args ARG...]
    std::size_t fixed = 0;
    if (w[1] == "oar-net") {
        fixed = 11;
        if (w.size() < fixed || w[2] != "cpus" || w[4] != "memory" || w[6] != "uplink" ||
            w[7] != "pci" || w[9] != "driver") {
            return bad(
                "board oar-net cpus <list> memory <MiB> uplink pci <bdf> driver vfio|xdp "
                "slot <n> functions <n> [args ...]");
        }
        rule.board = proto::SoftwareBoard::oar_net;
        if (!valid_bdf(w[8])) {
            return bad("bad oar-net uplink address");
        }
        rule.uplink_bdf = std::string{w[8]};
        if (w[10] == "vfio") {
            rule.driver = UplinkDriver::vfio;
        } else if (w[10] == "xdp") {
            rule.driver = UplinkDriver::xdp;
        } else {
            return bad("oar-net uplink driver is vfio or xdp");
        }
    } else if (w[1] == "oar-blk") {
        fixed = 6;
        if (w.size() < fixed || w[2] != "cpus" || w[4] != "memory") {
            return bad("board oar-blk cpus <list> memory <MiB> slot <n> functions <n> [args ...]");
        }
        rule.board = proto::SoftwareBoard::oar_blk;
    } else {
        return bad("unknown board");
    }
    auto c = cpus(w[3]);
    if (!c) {
        return bad("bad board cpus");
    }
    rule.cpus = std::move(*c);
    const auto m = memory(w[5]);
    if (!m) {
        return bad("bad board memory");
    }
    rule.memory_mib = *m;
    const auto tail = w.subspan(fixed);
    if (tail.size() < 4 || tail[0] != "slot" || tail[2] != "functions" ||
        (tail.size() > 4 && (tail[4] != "args" || tail.size() == 5))) {
        return bad("a board line ends slot <n> functions <n> [args ARG...]");
    }
    const auto slot = decimal<unsigned>(tail[1], 0xFE);  // 0xFF means "no slot"
    const auto functions = decimal<unsigned>(tail[3], max_board_functions);
    if (!slot) {
        return bad("bad board slot");
    }
    if (!functions || *functions == 0) {
        return bad("board functions is 1 to 64");
    }
    rule.slot = static_cast<std::uint8_t>(*slot);
    rule.functions = static_cast<std::uint16_t>(*functions);
    for (std::size_t i = 5; i < tail.size(); ++i) {
        rule.args.emplace_back(tail[i]);
    }
    for (const auto& b : _boards) {
        if (b.board == rule.board) {
            return bad("board listed twice");
        }
        if (b.slot == rule.slot) {
            return bad("two boards in one slot");
        }
    }
    _boards.push_back(std::move(rule));
    return {};
}

auto KvmConfigParser::tpm_proxy(std::span<const std::string_view> w) -> Result {
    if (_tpm) {
        return bad("second tpm-proxy line");
    }
    if (w.size() != 4 || w[2] != "nv-range") {
        return bad("tpm-proxy <device> nv-range 0x<first>-0x<last>");
    }
    if (!absolute_normal(w[1])) {
        return bad("tpm-proxy device is not an absolute normal path");
    }
    const auto dash = w[3].find('-');
    if (dash == std::string_view::npos) {
        return bad("bad tpm-proxy nv-range");
    }
    const auto first = hex32(w[3].substr(0, dash));
    const auto last = hex32(w[3].substr(dash + 1));
    if (!first || !last || *first > *last || *first < tpm_nv_index_first ||
        *last > tpm_nv_index_last) {
        return bad("tpm-proxy nv-range is NV index handles 0x01000000-0x01ffffff, first <= last");
    }
    _tpm =
        TpmProxyRule{.device = std::filesystem::path{w[1]}, .nv_first = *first, .nv_last = *last};
    return {};
}

namespace {

auto storage_vm_number(std::string_view s) -> std::optional<std::uint8_t> {
    const auto n = decimal<unsigned>(s, max_storage_vms);
    if (!n || *n == 0) {
        return std::nullopt;
    }
    return static_cast<std::uint8_t>(*n);
}

}  // namespace

auto KvmConfigParser::storage_vm(std::span<const std::string_view> w) -> Result {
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
            const auto f = decimal<unsigned>(value, max_board_functions);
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
    for (const auto& v : _storage_vms) {
        if (v.number == rule.number) {
            return bad("storage-vm listed twice");
        }
    }
    _storage_vms.push_back(std::move(rule));
    return {};
}

auto KvmConfigParser::storage_vm_drive(std::span<const std::string_view> w) -> Result {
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

auto KvmConfigParser::storage_vm_net(std::span<const std::string_view> w) -> Result {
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

auto KvmConfigParser::finish() const -> std::expected<std::optional<KvmConfig>, std::string> {
    if (!_profile) {
        if (_any) {
            return std::unexpected(
                "helm-guest, helm-control-port, helm-disk, board, tpm-proxy, "
                "storage-vm and service-vm lines need profile kvm");
        }
        return std::optional<KvmConfig>{};
    }
    if (!_helm || !_control_port || !_helm_disk) {
        return std::unexpected("profile kvm needs helm-guest, helm-control-port and helm-disk");
    }
    KvmConfig cfg{.helm = *_helm,
                  .control_port = *_control_port,
                  .helm_disk = *_helm_disk,
                  .boards = _boards,
                  .tpm = _tpm,
                  .storage_vms = _storage_vms,
                  .service_vms = _service_vms};
    std::ranges::sort(cfg.boards, {}, &BoardRule::board);
    std::ranges::sort(cfg.storage_vms, {}, &StorageVmRule::number);
    if (auto r = attach_storage_lines(cfg); !r) {
        return std::unexpected(std::move(r.error()));
    }
    auto* net = [&]() -> BoardRule* {
        for (auto& b : cfg.boards) {
            if (b.board == proto::SoftwareBoard::oar_net) {
                return &b;
            }
        }
        return nullptr;
    }();
    if (cfg.control_port.kind == ControlPortKind::oar_net_vlan) {
        if (net == nullptr) {
            return std::unexpected("helm-control-port oar-net needs board oar-net");
        }
        net->control_vlan = cfg.control_port.vlan;
    }
    // No CPU in two places.
    std::set<CpuId> seen;
    std::size_t listed = 0;
    auto take = [&](const std::vector<CpuId>& l) {
        listed += l.size();
        seen.insert(l.begin(), l.end());
    };
    for (const auto& s : kvm_seats(cfg)) {
        take(s.cpus);
    }
    for (const auto& b : cfg.boards) {
        take(b.cpus);
    }
    for (const auto& v : cfg.storage_vms) {
        take(v.cpus);
    }
    if (seen.size() != listed) {
        return std::unexpected("a CPU is in two helm seats, boards or storage VMs");
    }
    // No PCI function in two places.
    std::set<std::string_view> functions{cfg.helm_disk};
    if (cfg.control_port.kind == ControlPortKind::pci &&
        !functions.insert(cfg.control_port.bdf).second) {
        return std::unexpected("helm-control-port and helm-disk name the same function");
    }
    if (net != nullptr && !functions.insert(net->uplink_bdf).second) {
        return std::unexpected("oar-net's uplink is also the control port or the helm disk");
    }
    std::set<std::uint16_t> storage_vlans;
    for (auto& v : cfg.storage_vms) {
        for (const auto& d : v.drives) {
            if (!functions.insert(d).second) {
                return std::unexpected("a storage-vm-drive names a function already in use");
            }
        }
        if (v.net.kind == StorageNetKind::pci && !functions.insert(v.net.bdf).second) {
            return std::unexpected("a storage-vm-net names a function already in use");
        }
        if (v.net.kind == StorageNetKind::oar_net_vlan) {
            if (net == nullptr) {
                return std::unexpected("storage-vm-net oar-net needs board oar-net");
            }
            if (cfg.control_port.kind == ControlPortKind::oar_net_vlan &&
                cfg.control_port.vlan == v.net.vlan) {
                return std::unexpected("a storage VM's VLAN is helm's control VLAN");
            }
            if (!storage_vlans.insert(v.net.vlan).second) {
                return std::unexpected("two storage VMs on one VLAN");
            }
            net->storage_vlans.push_back({.number = v.number, .vlan = v.net.vlan});
            // The first such storage VM serves the host's storage target
            // (storage-vm-nvme task 17): oar-net carries guests' NVMe/TCP
            // and iSCSI to its port, and it listens on the target address.
            if (!net->storage_target_port) {
                net->storage_target_port = net->storage_vlans.size();
                v.target = true;
            }
        }
    }
    // The service VM allow-list (Requirement 11.1, 11.3): functions of
    // their own, and a TPM range beside helm's.
    const auto& sv = cfg.service_vms;
    for (const auto* list : {&sv.drives, &sv.ports, &sv.vf_parents}) {
        for (const auto& bdf : *list) {
            if (!functions.insert(bdf).second) {
                return std::unexpected("service-vm function " + bdf +
                                       " is listed twice or is already in use");
            }
        }
    }
    if (sv.tpm_nv) {
        if (!cfg.tpm) {
            return std::unexpected("service-vm-tpm needs tpm-proxy");
        }
        if (sv.tpm_nv->first <= cfg.tpm->nv_last && cfg.tpm->nv_first <= sv.tpm_nv->second) {
            return std::unexpected("service-vm-tpm's nv-range overlaps helm's tpm-proxy range");
        }
    }
    if (!sv.images.empty() && sv.empty()) {
        return std::unexpected("service-vm-image needs service-vm-drive lines");
    }
    if (!sv.empty() && sv.drives.empty()) {
        return std::unexpected("service-vm-net needs service-vm-drive lines");
    }
    return std::optional<KvmConfig>{std::move(cfg)};
}

auto KvmConfigParser::attach_storage_lines(KvmConfig& cfg) const -> Result {
    if (cfg.storage_vms.empty()) {
        if (!_drives.empty() || !_nets.empty()) {
            return bad("storage-vm-drive and storage-vm-net need their storage-vm line");
        }
        return {};
    }
    // Requirement 1.1: the storage VM is oar-blk's placement on this host.
    for (const auto& b : cfg.boards) {
        if (b.board == proto::SoftwareBoard::oar_blk) {
            return bad("a host runs board oar-blk or storage VMs, not both");
        }
    }
    std::set<std::uint8_t> slots;
    for (const auto& b : cfg.boards) {
        slots.insert(b.slot);
    }
    for (const auto& v : cfg.storage_vms) {
        if (!slots.insert(v.slot).second) {
            return bad("a storage VM's slot is another board's or storage VM's");
        }
    }
    auto find = [&cfg](std::uint8_t n) -> StorageVmRule* {
        for (auto& v : cfg.storage_vms) {
            if (v.number == n) {
                return &v;
            }
        }
        return nullptr;
    };
    for (const auto& [n, bdf] : _drives) {
        auto* v = find(n);
        if (v == nullptr) {
            return bad("storage-vm-drive names a storage VM with no storage-vm line");
        }
        v->drives.push_back(bdf);
    }
    std::set<std::uint8_t> netted;
    for (const auto& [n, rule] : _nets) {
        auto* v = find(n);
        if (v == nullptr) {
            return bad("storage-vm-net names a storage VM with no storage-vm line");
        }
        v->net = rule;
        netted.insert(n);
    }
    for (const auto& v : cfg.storage_vms) {
        if (!netted.contains(v.number)) {
            return bad("every storage VM needs a storage-vm-net line");
        }
    }
    return {};
}

auto kvm_seats(const KvmConfig& config) -> std::vector<HelmSeat> {
    std::vector<HelmSeat> seats{config.helm.active};
    seats.insert(seats.end(), config.helm.standbys.begin(), config.helm.standbys.end());
    return seats;
}

auto kvm_reserved_cpus(const KvmConfig& config) -> std::vector<CpuId> {
    std::set<CpuId> all;
    for (const auto& s : kvm_seats(config)) {
        all.insert(s.cpus.begin(), s.cpus.end());
    }
    for (const auto& b : config.boards) {
        all.insert(b.cpus.begin(), b.cpus.end());
    }
    for (const auto& v : config.storage_vms) {
        all.insert(v.cpus.begin(), v.cpus.end());
    }
    return {all.begin(), all.end()};
}

auto kvm_tenant_cpus(std::span<const CpuId> guest_cpus, const KvmConfig& config)
    -> std::vector<CpuId> {
    const auto reserved = kvm_reserved_cpus(config);
    std::vector<CpuId> out;
    for (const auto c : guest_cpus) {
        if (!std::ranges::binary_search(reserved, c)) {
            out.push_back(c);
        }
    }
    return out;
}

auto kvm_helm_hugepages(const KvmConfig& config) -> std::uint32_t {
    std::uint32_t pages = 0;
    for (const auto& s : kvm_seats(config)) {
        pages += pages_for(s.memory_mib);
    }
    return pages;
}

auto kvm_storage_vm_hugepages(const KvmConfig& config) -> std::uint32_t {
    std::uint32_t pages = 0;
    for (const auto& v : config.storage_vms) {
        pages += pages_for(v.memory_mib);
    }
    return pages;
}

auto find_storage_vm(const KvmConfig& config, std::uint8_t number) -> const StorageVmRule* {
    for (const auto& v : config.storage_vms) {
        if (v.number == number) {
            return &v;
        }
    }
    return nullptr;
}

auto kvm_board_inventory(const KvmConfig& config) -> std::vector<InventoryEntry> {
    std::vector<InventoryEntry> out;
    for (const auto& b : config.boards) {
        const auto type = b.board == proto::SoftwareBoard::oar_net
                              ? helm::mailbox::DeviceType::nic_vf
                              : helm::mailbox::DeviceType::blk_fn;
        for (std::uint16_t f = 0; f < b.functions; ++f) {
            InventoryEntry e;
            e.ref = {.slot = b.slot, .type = type, .function = f};
            e.kind = FunctionKind::vfio_user;
            e.board = b.board;
            e.board_function = f;
            out.push_back(std::move(e));
        }
    }
    for (const auto& v : config.storage_vms) {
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

}  // namespace ak::hull
