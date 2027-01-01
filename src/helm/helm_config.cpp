// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/helm_config.hpp"
#include "common/build_options.hpp"
#include "common/identity_file.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <format>
#include <limits>
#include <set>
#include <system_error>

#include <net/if.h>

#include "helm/host_power.hpp"
#include "helm/mctp.hpp"
#include "helm/profile.hpp"
#include "helm/sealed_store.hpp"
#include "proto/report.hpp"

namespace ak::helm {

namespace {

constexpr int hex_base = 16;
constexpr int dec_base = 10;
constexpr std::size_t slot_fixed_words = 7;  // slot N SOCKET ADDR PEER EID PEER_EID
constexpr std::string_view vsock_prefix = "vsock:";
constexpr std::string_view host_storage_prefix = "host-storage-vm:";
// hull's limit on storage VMs per host (hull/storage_vm_config.hpp).
constexpr std::uint8_t max_host_storage_vm = 8;
// VMADDR_PORT_ANY (0xFFFFFFFF) is never a port to connect to.
constexpr std::uint32_t max_vsock_port = 0xFFFF'FFFEU;

// A non-empty identity text field: at most identity_text_size printable
// characters.
auto identity_text_ok(std::string_view v) -> bool {
    return !v.empty() && v.size() <= proto::identity_text_size &&
           proto::detail::valid_text(proto::identity_text(v));
}

// A Linux interface name: 1 to 15 bytes, not "." or "..", no '/'.
auto interface_name_ok(std::string_view v) -> bool {
    return !v.empty() && v.size() < IF_NAMESIZE && v != "." && v != ".." &&
           v.find('/') == std::string_view::npos;
}

// "aa:bb:cc:dd:ee:ff", unicast and not all zero.
auto parse_mac(std::string_view v) -> std::optional<std::array<std::uint8_t, 6>> {
    constexpr std::size_t mac_text = 17;
    std::array<std::uint8_t, 6> mac{};
    if (v.size() != mac_text) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < mac.size(); ++i) {
        if (i + 1 < mac.size() && v[(3 * i) + 2] != ':') {
            return std::nullopt;
        }
        const char* first = v.data() + (3 * i);
        const char* end = first + 2;
        const auto [ptr, ec] = std::from_chars(first, end, mac.at(i), hex_base);
        if (ec != std::errc{} || ptr != end) {
            return std::nullopt;
        }
    }
    if ((mac[0] & 1U) != 0 || mac == std::array<std::uint8_t, 6>{}) {
        return std::nullopt;
    }
    return mac;
}

auto split(std::string_view line) -> std::vector<std::string_view> {
    if (const auto hash = line.find('#'); hash != std::string_view::npos) {
        line = line.substr(0, hash);
    }
    std::vector<std::string_view> words;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) {
            ++i;
        }
        const auto start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t' && line[i] != '\r') {
            ++i;
        }
        if (i > start) {
            words.push_back(line.substr(start, i - start));
        }
    }
    return words;
}

auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    int base = dec_base;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s.remove_prefix(2);
        base = hex_base;
    }
    if (s.empty()) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
    if (ec != std::errc{} || end != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

template<typename T> auto parse_uint(std::string_view s, T max) -> std::optional<T> {
    const auto v = parse_u64(s);
    if (!v || *v > max) {
        return std::nullopt;
    }
    return static_cast<T>(*v);
}

auto parse_endpoint(std::string_view s) -> std::optional<std::pair<std::string, std::uint16_t>> {
    std::string_view host;
    std::string_view port;
    if (s.starts_with('[')) {
        const auto close = s.find("]:");
        if (close == std::string_view::npos) {
            return std::nullopt;
        }
        host = s.substr(1, close - 1);
        port = s.substr(close + 2);
    } else {
        const auto colon = s.find(':');
        if (colon == std::string_view::npos || s.find(':', colon + 1) != std::string_view::npos) {
            return std::nullopt;
        }
        host = s.substr(0, colon);
        port = s.substr(colon + 1);
    }
    const auto p = parse_uint<std::uint16_t>(port, std::numeric_limits<std::uint16_t>::max());
    if (host.empty() || !p || *p == 0) {
        return std::nullopt;
    }
    return std::pair{std::string{host}, *p};
}

auto valid_eid(std::uint8_t eid) -> bool {
    return eid >= mctp::first_assignable_eid && eid != mctp::broadcast_eid;
}

class Parser {
public:
    auto line(std::size_t number, std::string_view text) -> std::expected<void, std::string> {
        _number = number;
        const auto w = split(text);
        if (w.empty()) {
            return {};
        }
        const auto name = w[0];
        if (name == "slot") {
            return slot(w);
        }
        if (name == "host") {
            if (w.size() < 2) {
                return fail("host needs ARGV");
            }
            if (!once(name)) {
                return fail("duplicate host");
            }
            for (std::size_t i = 1; i < w.size(); ++i) {
                _config.host_argv.emplace_back(w[i]);
            }
            return {};
        }
        if (name == "image-store") {
            return image_store(w);
        }
        if (w.size() != 2) {
            return fail(std::string{name} + " takes one value");
        }
        // Repeatable: rack caches in the order helm asks them.
        if (name == "boot-cache") {
            _seen.emplace(name);
            _config.boot_caches.emplace_back(w[1]);
            return {};
        }
        if (!once(name)) {
            return fail("duplicate " + std::string{name});
        }
        return single(name, w[1]);
    }

    auto finish() -> std::expected<HelmConfig, std::string> {
        for (const auto* required :
             {"controller", "ca", "cert", "key", "audit-log", "master-key"}) {
            if (!_seen.contains(required)) {
                return std::unexpected(std::string{"missing "} + required);
            }
        }
        // A fleet's shared image names no server: helm learns its ID when it
        // enrolls (server-provisioning Requirement 2.5), so server-id may be
        // left out only with an enrollment endpoint to learn it from.
        if (!_seen.contains("server-id") && _config.enroll_host.empty()) {
            return std::unexpected("missing server-id (or enroll, to learn it)");
        }
        // A BlueField-2 card may have no data-plane board of its own: the
        // split placement's control card, and any card until oar-net and
        // oar-blk run there (dpu-profiles tasks 7 and 8). Nor may a kvm
        // host: its boards are hull's (hull.conf), and a host with none,
        // such as harbor's kvm smoke, still runs helm.
        if (_config.slots.empty() && _config.profile != proto::Profile::bluefield2 &&
            _config.profile != proto::Profile::kvm) {
            return std::unexpected("missing slot");
        }
        if (_config.store.has_value() != _seen.contains("store-anchor")) {
            return std::unexpected("store and store-anchor go together");
        }
        if (!_config.store && _seen.contains("store-size")) {
            return std::unexpected("store-size without store");
        }
        if (_config.boot_function && !_config.store) {
            return std::unexpected("boot-function without store");
        }
        if (!_config.board_firmware.empty() && _config.board_serial.empty()) {
            return std::unexpected("board-firmware without board-serial");
        }
        // HTTP Boot on the host port (dpu-profiles Requirement 4) delivers
        // the image in place of the boot function.
        if (_config.http_boot.has_value() != _config.http_boot_mac.has_value()) {
            return std::unexpected("http-boot and http-boot-mac go together");
        }
        if (_config.http_boot) {
            if (_config.boot_function) {
                return std::unexpected("http-boot and boot-function together");
            }
            if (!_config.store) {
                return std::unexpected("http-boot without store");
            }
            if (_config.profile != proto::Profile::harbor &&
                _config.profile != proto::Profile::bluefield2) {
                return std::unexpected("http-boot with profile " +
                                       std::string{profile_name(_config.profile)} +
                                       " (it boots from the boot function)");
            }
        }
        // The card's checks (bluefield2-control-card task 2): the tools on
        // a BlueField-2, or harbor's files.
        if (_config.card_facts.has_value() != _config.card_restriction.has_value()) {
            return std::unexpected("card-facts and card-restriction go together");
        }
        if (_config.card_device && _config.card_facts) {
            return std::unexpected("card-device and card-facts together");
        }
        if (_config.card_device && _config.profile != proto::Profile::bluefield2) {
            return std::unexpected("card-device with profile " +
                                   std::string{profile_name(_config.profile)} +
                                   " (it is a BlueField-2's)");
        }
        if (_config.card_facts && _config.profile != proto::Profile::harbor &&
            _config.profile != proto::Profile::bluefield2) {
            return std::unexpected("card-facts with profile " +
                                   std::string{profile_name(_config.profile)});
        }
        for (const auto* needs :
             {"card-use", "card-efivars", "card-slots", "card-watchdog", "card-status"}) {
            if (_seen.contains(needs) && !_config.card_device && !_config.card_facts) {
                return std::unexpected(std::string{needs} + " without card-device or card-facts");
            }
        }
        if (_config.split_sideband) {
            if (_config.profile != proto::Profile::bluefield2) {
                return std::unexpected("split-sideband with profile " +
                                       std::string{profile_name(_config.profile)} +
                                       " (the split placement is a BlueField-2's)");
            }
            if (!_config.card_efivars || !_config.sideband_key) {
                return std::unexpected("split-sideband without card-efivars and sideband-key");
            }
        } else if (_config.sideband_key) {
            return std::unexpected("sideband-key without split-sideband");
        }
        if (_config.card_slots && (!_config.card_efivars || !_config.store)) {
            return std::unexpected("card-slots without card-efivars and store");
        }
        // On kvm the rack caches and the boot layer feed the helm disk.
        const bool delivers =
            _config.boot_function || _config.http_boot || _config.profile == proto::Profile::kvm;
        if (_config.boot_layer && !delivers) {
            return std::unexpected("boot-layer without boot-function or http-boot");
        }
        if (!_config.boot_caches.empty() && !delivers) {
            return std::unexpected("boot-cache without boot-function or http-boot");
        }
        // The vfio-user mailbox is harbor's transport; the backplane's is
        // its own BAR0 and the DPUs' come with their profiles.
        if (_config.mailbox && _config.profile != proto::Profile::harbor) {
            return std::unexpected("mailbox with profile " +
                                   std::string{profile_name(_config.profile)} +
                                   " (the vfio-user mailbox is harbor's)");
        }
        // The Ethernet mailbox is a BlueField-2's (dpu-profiles Requirement
        // 2.1) and harbor's stand-in for it on a veth pair.
        if (_config.mailbox_virtnet && _config.profile != proto::Profile::bluefield2) {
            return std::unexpected("mailbox-virtnet with profile " +
                                   std::string{profile_name(_config.profile)} +
                                   " (the emulated function is a BlueField-2's)");
        }
        if (_config.mailbox_link) {
            if (_config.mailbox) {
                return std::unexpected("mailbox and mailbox-link together");
            }
            if (_config.profile != proto::Profile::harbor &&
                _config.profile != proto::Profile::bluefield2) {
                return std::unexpected("mailbox-link with profile " +
                                       std::string{profile_name(_config.profile)} +
                                       " (its mailbox is BAR0)");
            }
        }
        if (auto kvm = check_kvm(); !kvm) {
            return std::unexpected(kvm.error());
        }
        if (auto bmc = check_bmc(); !bmc) {
            return std::unexpected(bmc.error());
        }
        if (auto boards = check_init_boards(); !boards) {
            return std::unexpected(boards.error());
        }
        if (auto storage = check_host_storage(); !storage) {
            return std::unexpected(storage.error());
        }
        if (_config.controller_name.empty()) {
            _config.controller_name = _config.controller_host;
        }
        if (_config.enroll_host.empty()) {
            for (const auto* needs : {"enroll-name", "enroll-ca", "attestation"}) {
                if (_seen.contains(needs)) {
                    return std::unexpected(std::string{needs} + " without enroll");
                }
            }
        } else {
            if (!_config.attestation) {
                return std::unexpected("enroll without attestation");
            }
            if (!_config.store) {
                return std::unexpected("enroll without store");
            }
            if (_config.enroll_name.empty()) {
                _config.enroll_name = _config.enroll_host;
            }
            if (_config.enroll_ca.empty()) {
                _config.enroll_ca = _config.ca;
            }
        }
        return std::move(_config);
    }

private:
    // The BMC and the bluefield2 profile (dpu-profiles Requirements 2-4):
    // a BlueField-2's host has no process to release, its power is the
    // BMC's, its mailbox is frames and its boot is HTTP Boot from helm.
    // On kvm a BMC is optional and only the power relay's fallback
    // (helm-kvm-guests Requirement 9.3): hull powers the host, and the
    // BMC cycles or stops it when hull does not answer.
    [[nodiscard]] auto check_bmc() const -> std::expected<void, std::string> {
        const bool bf2 = _config.profile == proto::Profile::bluefield2;
        const bool kvm = _config.profile == proto::Profile::kvm;
        if (!_config.bmc_protocol) {
            for (const auto* needs :
                 {"bmc-ca", "bmc-pin", "bmc-system", "bmc-credentials", "bmc-timeout-ms",
                  "host-firmware-http", "host-firmware-boot"}) {
                if (_seen.contains(needs)) {
                    return std::unexpected(std::string{needs} + " without bmc-redfish or bmc-ipmi");
                }
            }
            if (bf2) {
                return std::unexpected("profile bluefield2 without bmc-redfish or bmc-ipmi");
            }
            return {};
        }
        if (!bf2 && !kvm) {
            return std::unexpected("a BMC with profile " +
                                   std::string{profile_name(_config.profile)} +
                                   " (it is a BlueField-2's or a kvm host's)");
        }
        if (!_config.store) {
            return std::unexpected("a BMC without store (its credentials are sealed there)");
        }
        if (!_config.host_argv.empty()) {
            return std::unexpected("host and a BMC together (the BMC powers the host)");
        }
        const bool redfish = *_config.bmc_protocol == HelmConfig::BmcProtocol::redfish;
        if (redfish && !_config.bmc_ca && !_config.bmc_pin) {
            return std::unexpected("bmc-redfish without bmc-ca or bmc-pin");
        }
        if (!redfish) {
            for (const auto* redfish_only :
                 {"bmc-ca", "bmc-pin", "bmc-system", "host-firmware-http", "host-firmware-boot"}) {
                if (_seen.contains(redfish_only)) {
                    return std::unexpected(std::string{redfish_only} + " with bmc-ipmi");
                }
            }
        }
        if (kvm) {
            // The firmware policy boots a card's host over HTTP from helm;
            // a kvm host boots its own helm disk.
            for (const auto* card_only : {"host-firmware-http", "host-firmware-boot"}) {
                if (_seen.contains(card_only)) {
                    return std::unexpected(std::string{card_only} + " with profile kvm");
                }
            }
            return {};
        }
        if (_config.host_firmware_http.empty() != _config.host_firmware_boot.empty()) {
            return std::unexpected("host-firmware-http and host-firmware-boot go together");
        }
        if (!_config.mailbox_link) {
            return std::unexpected("profile bluefield2 without mailbox-link");
        }
        if (_config.mailbox_virtnet && !_config.card_device) {
            return std::unexpected("mailbox-virtnet without card-device");
        }
        if (!_config.http_boot) {
            return std::unexpected("profile bluefield2 without http-boot");
        }
        if (!_config.card_device && !_config.card_facts) {
            return std::unexpected("profile bluefield2 without card-device or card-facts");
        }
        return {};
    }

    // A slot with no ARGV is a board ak-card-init runs in its own cgroup
    // (bluefield2-control-card design "Budgets"): only a card has one.
    [[nodiscard]] auto check_init_boards() const -> std::expected<void, std::string> {
        for (const auto& [n, entry] : _config.slots) {
            if (!entry.vsock_port && !entry.host_storage_vm && entry.process.argv.empty() &&
                _config.profile != proto::Profile::bluefield2) {
                return std::unexpected("slot " + std::to_string(n) +
                                       " has no ARGV: only profile bluefield2's init runs boards");
            }
        }
        return {};
    }

    // The host_storage placement's slots (storage-vm-nvme Requirement 19):
    // each a storage VM hull runs on the host, whose sideband crosses the
    // host port, so they need the Ethernet mailbox's link and the card's
    // UEFI variables (where the placement this boot runs is read).
    [[nodiscard]] auto check_host_storage() const -> std::expected<void, std::string> {
        std::set<std::uint8_t> vms;
        for (const auto& [n, entry] : _config.slots) {
            if (!entry.host_storage_vm) {
                continue;
            }
            if (!host_storage_vm_built) {
                // cardless-host-option Requirement 5.4.
                return std::unexpected("slot " + std::to_string(n) +
                                       " host-storage-vm: " + std::string{host_storage_vm_off});
            }
            if (_config.profile != proto::Profile::bluefield2) {
                return std::unexpected("slot " + std::to_string(n) +
                                       " host-storage-vm without profile bluefield2");
            }
            if (!_config.mailbox_link || !_config.card_efivars) {
                return std::unexpected("slot " + std::to_string(n) +
                                       " host-storage-vm without mailbox-link and card-efivars");
            }
            if (!vms.insert(*entry.host_storage_vm).second) {
                return std::unexpected("slot " + std::to_string(n) + " reuses host-storage-vm " +
                                       std::to_string(*entry.host_storage_vm));
            }
        }
        return {};
    }

    // The kvm profile (helm-kvm-guests Requirements 4 and 5): helm is a
    // guest of hull's, so its mailbox is the vsock, its boards are hull's
    // and it boots no host. Everything else that drives a host (a host
    // process, a boot function, HTTP Boot, a card's checks) is refused.
    [[nodiscard]] auto check_kvm() const -> std::expected<void, std::string> {
        const bool kvm = _config.profile == proto::Profile::kvm;
        const bool vsock_slots = std::ranges::any_of(
            _config.slots, [](const auto& s) { return s.second.vsock_port.has_value(); });
        if (kvm && !cardless_hosts_built) {
            // .kiro/specs/cardless-host-option/ Requirement 2.3.
            return std::unexpected("profile kvm: " + std::string{cardless_hosts_off});
        }
        if (!kvm) {
            if (_config.mailbox_vsock) {
                return std::unexpected("mailbox-vsock without profile kvm");
            }
            if (vsock_slots) {
                return std::unexpected("a vsock slot without profile kvm");
            }
            return {};
        }
        if (!_config.mailbox_vsock) {
            return std::unexpected("profile kvm without mailbox-vsock");
        }
        if (!std::ranges::all_of(_config.slots,
                                 [](const auto& s) { return s.second.vsock_port.has_value(); })) {
            return std::unexpected("profile kvm with a slot that is not vsock (hull runs them)");
        }
        std::set<std::uint32_t> ports{*_config.mailbox_vsock};
        for (const auto& [n, entry] : _config.slots) {
            if (!ports.insert(*entry.vsock_port).second) {
                return std::unexpected("slot " + std::to_string(n) + " reuses vsock port " +
                                       std::to_string(*entry.vsock_port));
            }
        }
        if (!_config.host_argv.empty()) {
            return std::unexpected("host with profile kvm (helm runs on the host)");
        }
        if (_config.boot_function) {
            return std::unexpected(
                "boot-function with profile kvm (hull boots from the helm disk)");
        }
        return {};
    }

    [[nodiscard]] auto fail(const std::string& what) const -> std::unexpected<std::string> {
        return std::unexpected("line " + std::to_string(_number) + ": " + what);
    }

    auto once(std::string_view name) -> bool { return _seen.emplace(name).second; }

    // image-store ID PATH: repeatable, one per ID (storage-vm-nvme task 6d).
    auto image_store(const std::vector<std::string_view>& w) -> std::expected<void, std::string> {
        if (w.size() != 3) {
            return fail("image-store takes an ID and a PATH");
        }
        const auto id = parse_u64(w[1]);
        if (!id || *id == 0 || *id > std::numeric_limits<std::uint16_t>::max()) {
            return fail("image-store ID must be 1 to 65535");
        }
        if (_config.image_stores.size() >= oar::max_image_stores &&
            !_config.image_stores.contains(static_cast<std::uint16_t>(*id))) {
            return fail(std::format("at most {} image stores", oar::max_image_stores));
        }
        if (!_config.image_stores
                 .emplace(static_cast<std::uint16_t>(*id), std::filesystem::path{w[2]})
                 .second) {
            return fail("duplicate image-store " + std::string{w[1]});
        }
        _seen.emplace("image-store");
        return {};
    }

    auto millis(std::string_view value, std::optional<std::chrono::milliseconds>& out)
        -> std::expected<void, std::string> {
        const auto v = parse_uint<std::uint32_t>(value, std::numeric_limits<std::uint32_t>::max());
        if (!v || *v == 0) {
            return fail("bad milliseconds '" + std::string{value} + "'");
        }
        out = std::chrono::milliseconds{*v};
        return {};
    }

    auto single(std::string_view name, std::string_view value) -> std::expected<void, std::string> {
        if (name == "server-id") {
            const auto v = parse_u64(value);
            if (!v || *v == 0) {
                return fail("bad server-id '" + std::string{value} + "'");
            }
            _config.server_id = *v;
        } else if (name == "controller") {
            auto ep = parse_endpoint(value);
            if (!ep) {
                return fail("controller must be HOST:PORT, got '" + std::string{value} + "'");
            }
            _config.controller_host = std::move(ep->first);
            _config.controller_port = ep->second;
        } else if (name == "controller-name") {
            _config.controller_name = value;
        } else if (name == "enroll") {
            auto ep = parse_endpoint(value);
            if (!ep) {
                return fail("enroll must be HOST:PORT, got '" + std::string{value} + "'");
            }
            _config.enroll_host = std::move(ep->first);
            _config.enroll_port = ep->second;
        } else if (name == "enroll-name") {
            _config.enroll_name = value;
        } else if (name == "enroll-ca") {
            _config.enroll_ca = value;
        } else if (name == "attestation") {
            _config.attestation = std::filesystem::path{value};
        } else if (name == "ca") {
            _config.ca = value;
        } else if (name == "cert") {
            _config.cert = value;
        } else if (name == "key") {
            _config.key = value;
        } else if (name == "audit-log") {
            _config.audit_log = value;
        } else if (name == "master-key") {
            if (value != "ephemeral") {
                _config.master_key = std::filesystem::path{value};
            }
        } else if (name == "store") {
            _config.store = std::filesystem::path{value};
        } else if (name == "store-size") {
            const auto v = parse_u64(value);
            if (!v || *v < min_store_size || *v % store_page_size != 0) {
                return fail("store-size must be a multiple of 4096, at least " +
                            std::to_string(min_store_size));
            }
            _config.store_size = *v;
        } else if (name == "store-anchor") {
            if (value != "ephemeral") {
                _config.store_anchor = std::filesystem::path{value};
            }
        } else if (name == "controller-keys") {
            _config.controller_keys = value;
        } else if (name == "cell") {
            const auto v = parse_u64(value);
            if (!v || *v > std::numeric_limits<std::uint32_t>::max()) {
                return fail("cell must be a 32-bit number");
            }
            _config.cell_id = static_cast<std::uint32_t>(*v);
        } else if (name == "image-keys") {
            _config.image_keys = value;
        } else if (name == "boot-function") {
            _config.boot_function = std::filesystem::path{value};
        } else if (name == "boot-layer") {
            _config.boot_layer = std::filesystem::path{value};
        } else if (name == "profile") {
            const auto p = parse_profile(value);
            if (!p) {
                return fail("unknown profile '" + std::string{value} +
                            "' (harbor, backplane, bluefield2, bluefield3 or kvm)");
            }
            if (!profile_supported(*p)) {
                return fail("profile " + std::string{value} + " is not supported by this build");
            }
            _config.profile = *p;
        } else if (name == "mailbox") {
            _config.mailbox = std::filesystem::path{value};
        } else if (name == "mailbox-link") {
            if (!interface_name_ok(value)) {
                return fail("mailbox-link needs an interface name");
            }
            _config.mailbox_link = std::string{value};
        } else if (name == "mailbox-virtnet") {
            const auto pf = parse_uint<std::uint32_t>(value, 0xFFFF);
            if (!pf) {
                return fail("mailbox-virtnet needs an emulated PF number");
            }
            _config.mailbox_virtnet = pf;
        } else if (name == "mailbox-vsock") {
            const auto port = parse_uint<std::uint32_t>(value, max_vsock_port);
            if (!port || *port == 0) {
                return fail("mailbox-vsock needs a port number");
            }
            _config.mailbox_vsock = port;
        } else if (name == "http-boot") {
            if (!interface_name_ok(value)) {
                return fail("http-boot needs an interface name");
            }
            _config.http_boot = std::string{value};
        } else if (name == "http-boot-mac") {
            const auto mac = parse_mac(value);
            if (!mac) {
                return fail("http-boot-mac needs a unicast MAC as six hex pairs");
            }
            _config.http_boot_mac = *mac;
        } else if (name == "card-device") {
            if (!value.starts_with('/')) {
                return fail("card-device must be an absolute device path");
            }
            _config.card_device = std::string{value};
        } else if (name == "split-sideband") {
            if (!interface_name_ok(value)) {
                return fail("split-sideband needs an interface name");
            }
            _config.split_sideband = std::string{value};
        } else if (name == "sideband-key") {
            if (!value.starts_with('/')) {
                return fail("sideband-key must be an absolute path");
            }
            _config.sideband_key = std::filesystem::path{value};
        } else if (name == "card-facts") {
            _config.card_facts = std::filesystem::path{value};
        } else if (name == "card-restriction") {
            _config.card_restriction = std::filesystem::path{value};
        } else if (name == "card-use") {
            if (value != "combined" && value != "control") {
                return fail("card-use must be combined or control");
            }
            _config.card_use =
                value == "combined" ? proto::CardUse::combined : proto::CardUse::control;
        } else if (name == "card-efivars" || name == "card-slots" || name == "card-watchdog" ||
                   name == "card-status") {
            if (!value.starts_with('/')) {
                return fail(std::string{name} + " must be an absolute path");
            }
            auto& field = name == "card-efivars"    ? _config.card_efivars
                          : name == "card-slots"    ? _config.card_slots
                          : name == "card-watchdog" ? _config.card_watchdog
                                                    : _config.card_status;
            field = std::filesystem::path{value};
        } else if (name == "bmc-redfish" || name == "bmc-ipmi") {
            if (_config.bmc_protocol) {
                return fail("bmc-redfish and bmc-ipmi together");
            }
            auto ep = parse_endpoint(value);
            if (!ep) {
                return fail(std::string{name} + " must be HOST:PORT, got '" + std::string{value} +
                            "'");
            }
            _config.bmc_protocol = name == "bmc-redfish" ? HelmConfig::BmcProtocol::redfish
                                                         : HelmConfig::BmcProtocol::ipmi;
            _config.bmc_host = std::move(ep->first);
            _config.bmc_port = ep->second;
        } else if (name == "bmc-ca") {
            _config.bmc_ca = std::filesystem::path{value};
        } else if (name == "bmc-pin") {
            const auto pin = parse_certificate_pin(value);
            if (!pin) {
                return fail("bmc-pin must be sha256: and 64 hex digits");
            }
            _config.bmc_pin = *pin;
        } else if (name == "bmc-system") {
            if (!value.starts_with("/redfish/")) {
                return fail("bmc-system must be a Redfish path (/redfish/v1/Systems/...)");
            }
            _config.bmc_system = value;
        } else if (name == "bmc-credentials") {
            _config.bmc_credentials = std::filesystem::path{value};
        } else if (name == "bmc-timeout-ms") {
            return millis(value, _config.bmc_timeout);
        } else if (name == "host-firmware-http") {
            _config.host_firmware_http = value;
        } else if (name == "host-firmware-boot") {
            _config.host_firmware_boot = value;
        } else if (name == "host-start-timeout-ms") {
            return millis(value, _config.host_start_timeout);
        } else if (name == "board-serial" || name == "board-firmware") {
            if (!identity_text_ok(value)) {
                return fail(std::string{name} + " must be at most 32 printable characters");
            }
            (name == "board-serial" ? _config.board_serial : _config.board_firmware) = value;
        } else if (name == "power-on-policy") {
            if (value != "apply" && value != "skip") {
                return fail("power-on-policy must be apply or skip");
            }
            _config.apply_power_policy = value == "apply";
        } else if (name == "identity-file") {
            if (!value.starts_with('/')) {
                return fail("identity-file must be an absolute path");
            }
            _config.identity_file = std::filesystem::path{value};
        } else if (name == "vtep") {
            if (!ak::detail::identity_ipv6_ok(value)) {
                return fail("vtep must be an IPv6 address");
            }
            _config.vtep = value;
        } else if (name == "power-marker") {
            if (!value.starts_with('/')) {
                return fail("power-marker must be an absolute path");
            }
            _config.power_marker = value;
        } else if (name == "key-epochs") {
            _config.key_epochs = std::filesystem::path{value};
        } else if (name == "command-timeout-ms") {
            return millis(value, _config.command_timeout);
        } else if (name == "release-timeout-ms") {
            return millis(value, _config.release_timeout);
        } else if (name == "clean-timeout-ms") {
            return millis(value, _config.clean_timeout);
        } else if (name == "link-timeout-ms") {
            return millis(value, _config.link_timeout);
        } else if (name == "sideband-timeout-ms") {
            return millis(value, _config.sideband_timeout);
        } else if (name == "check-interval-ms") {
            return millis(value, _config.check_interval);
        } else {
            _seen.erase(std::string{name});
            return fail("unknown directive '" + std::string{name} + "'");
        }
        return {};
    }

    auto slot(const std::vector<std::string_view>& w) -> std::expected<void, std::string> {
        // kvm: the sideband is a vsock port and hull runs the board. A
        // socket path with no ARGV is a board the card's init runs
        // (bluefield2 only, checked once the profile is known).
        const bool vsock = w.size() >= 3 && w[2].starts_with(vsock_prefix);
        const bool host_storage = w.size() >= 3 && w[2].starts_with(host_storage_prefix);
        if (w.size() < slot_fixed_words) {
            return fail("slot needs N SOCKET ADDR PEER_ADDR EID PEER_EID [ARGV...]");
        }
        if (vsock && w.size() != slot_fixed_words) {
            return fail("a vsock slot takes no ARGV (hull runs the board)");
        }
        if (host_storage && w.size() != slot_fixed_words) {
            return fail("a host-storage-vm slot takes no ARGV (hull runs the storage VM)");
        }
        const auto n = parse_uint<SlotNumber>(w[1], std::numeric_limits<SlotNumber>::max());
        if (!n) {
            return fail("bad slot number '" + std::string{w[1]} + "'");
        }
        if (_config.slots.contains(*n)) {
            return fail("duplicate slot " + std::to_string(*n));
        }
        const auto addr = parse_uint<std::uint8_t>(w[3], mctp::max_smbus_address);
        const auto peer_addr = parse_uint<std::uint8_t>(w[4], mctp::max_smbus_address);
        if (!addr || !peer_addr || *addr == *peer_addr) {
            return fail("slot bus addresses must be distinct 7-bit numbers");
        }
        const auto eid = parse_uint<std::uint8_t>(w[5], std::numeric_limits<std::uint8_t>::max());
        const auto peer_eid =
            parse_uint<std::uint8_t>(w[6], std::numeric_limits<std::uint8_t>::max());
        if (!eid || !peer_eid || !valid_eid(*eid) || !valid_eid(*peer_eid) || *eid == *peer_eid) {
            return fail("slot EIDs must be distinct, assignable (8-254)");
        }
        std::optional<std::uint32_t> port;
        std::optional<std::uint8_t> storage_vm;
        if (host_storage) {
            storage_vm = parse_uint<std::uint8_t>(w[2].substr(host_storage_prefix.size()),
                                                  max_host_storage_vm);
            if (!storage_vm || *storage_vm == 0) {
                return fail("bad host-storage-vm number '" + std::string{w[2]} + "' (1-8)");
            }
        } else if (vsock) {
            port = parse_uint<std::uint32_t>(w[2].substr(vsock_prefix.size()), max_vsock_port);
            if (!port || *port == 0) {
                return fail("bad sideband vsock port '" + std::string{w[2]} + "'");
            }
        } else if (!w[2].starts_with('/')) {
            return fail("slot SOCKET must be an absolute path or vsock:PORT");
        } else if (w.size() > slot_fixed_words && !w[slot_fixed_words].starts_with('/')) {
            return fail("slot ARGV[0] must be an absolute path");
        }
        SlotEntry entry{
            .address = {.local_addr = *addr,
                        .peer_addr = *peer_addr,
                        .local_eid = *eid,
                        .peer_eid = *peer_eid},
            .process = {.argv = {},
                        .ready_path = vsock || host_storage ? std::filesystem::path{}
                                                            : std::filesystem::path{w[2]}},
            .vsock_port = port,
            .host_storage_vm = storage_vm};
        for (std::size_t i = slot_fixed_words; i < w.size(); ++i) {
            entry.process.argv.emplace_back(w[i]);
        }
        _config.slots.emplace(*n, std::move(entry));
        return {};
    }

    HelmConfig _config;
    std::set<std::string, std::less<>> _seen;
    std::size_t _number{0};
};

}  // namespace

namespace {

// The directives a host section may hold (server-provisioning Requirement
// 2.6): the values that differ from host to host and that no controller
// record carries yet. None of them is a trust anchor helm checks the
// controller or its images with, and none moves helm to another
// controller.
constexpr std::array<std::string_view, 8> host_directives = {
    "bmc-redfish",   "bmc-ipmi",     "bmc-pin",        "bmc-system",
    "http-boot-mac", "board-serial", "board-firmware", "vtep"};

enum class Section : std::uint8_t {
    image,
    model,  // slot lines only
    host,   // host_directives only
};

// Each line of `text` through `parser`, an error prefixed with `where`.
auto feed(Parser& parser, std::string_view text, std::string_view where, Section section)
    -> std::expected<void, std::string> {
    std::size_t number = 0;
    while (!text.empty()) {
        ++number;
        const auto nl = text.find('\n');
        const auto line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        const auto w = split(line);
        if (section == Section::model && !w.empty() && w[0] != "slot") {
            return std::unexpected(std::string{where} + "line " + std::to_string(number) + ": '" +
                                   std::string{w[0]} + "' is not a model line (only slot)");
        }
        if (section == Section::host && !w.empty() &&
            std::ranges::find(host_directives, w[0]) == host_directives.end()) {
            return std::unexpected(std::string{where} + "line " + std::to_string(number) + ": '" +
                                   std::string{w[0]} +
                                   "' is not a host line (only the BMC, http-boot-mac and "
                                   "board identity)");
        }
        if (auto ok = parser.line(number, line); !ok) {
            return std::unexpected(std::string{where} + ok.error());
        }
    }
    return {};
}

}  // namespace

auto parse_helm_config(std::string_view text) -> std::expected<HelmConfig, std::string> {
    return parse_helm_config(text, std::nullopt, std::nullopt);
}

auto parse_helm_config(std::string_view text, std::string_view model)
    -> std::expected<HelmConfig, std::string> {
    return parse_helm_config(text, model, std::nullopt);
}

auto parse_helm_config(std::string_view text, std::optional<std::string_view> model,
                       std::optional<std::string_view> host)
    -> std::expected<HelmConfig, std::string> {
    Parser parser;
    if (auto ok = feed(parser, text, {}, Section::image); !ok) {
        return std::unexpected(ok.error());
    }
    if (model) {
        if (auto ok = feed(parser, *model, "model section ", Section::model); !ok) {
            return std::unexpected(ok.error());
        }
    }
    if (host) {
        if (auto ok = feed(parser, *host, "host section ", Section::host); !ok) {
            return std::unexpected(ok.error());
        }
    }
    return parser.finish();
}

auto check_helm_model_section(std::string_view model) -> std::expected<void, std::string> {
    Parser parser;
    return feed(parser, model, {}, Section::model);
}

auto mailbox_mac_command(std::uint32_t pf) -> std::vector<std::string> {
    std::string mac;
    for (const auto b : proto::mailbox_function_mac) {
        if (!mac.empty()) {
            mac += ':';
        }
        mac += std::format("{:02x}", std::to_integer<unsigned>(b));
    }
    return {"virtnet", "modify", "-p", std::to_string(pf), "device", "-m", mac};
}

auto mailbox_transport(const HelmConfig& config) -> proto::MailboxTransport {
    return config.mailbox_link ? proto::MailboxTransport::ethernet
                               : mailbox_transport(config.profile);
}

}  // namespace ak::helm
