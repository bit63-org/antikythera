// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/host_firmware_policy.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace ak::helm {

namespace {

auto one(std::string name, std::string value) -> ExpectedAttribute {
    return {.name = std::move(name), .accepted = {value}, .stage = value};
}

auto r640(const HostFirmwareConfig& c) -> HostFirmwarePolicy {
    HostFirmwarePolicy p{.model = proto::HostFirmwareModel::r640, .attributes = {}};
    auto& a = p.attributes;
    // UEFI only, HTTP boot on the card's PF0 the only boot source.
    a.push_back(one("BootMode", "Uefi"));
    // A parked host keeps retrying its boot sequence, so it boots as soon
    // as helm serves it with no reset (BmcBackplane's park).
    a.push_back(one("BootSeqRetry", "Enabled"));
    a.push_back(one("HttpDev1EnDis", "Enabled"));
    a.push_back(one("HttpDev1Interface", c.http_interface));
    a.push_back(one("UefiBootSeq", c.boot_entry));
    for (const char* pxe : {"PxeDev1EnDis", "PxeDev2EnDis", "PxeDev3EnDis", "PxeDev4EnDis"}) {
        a.push_back(one(pxe, "Disabled"));
    }
    // No removable boot: the front ports off (the back ones stay for a
    // crash cart behind the setup password).
    a.push_back({.name = "UsbPorts",
                 .accepted = {"OnlyBackPortsOn", "AllOff"},
                 .stage = "OnlyBackPortsOn"});
    a.push_back(one("SecureBoot", "Enabled"));
    a.push_back(one("SecureBootPolicy", "Custom"));
    // Power returns with the AC; the delay itself is the power policy's.
    a.push_back(one("AcPwrRcvry", "On"));
    a.push_back(one("AcPwrRcvryDelay", "User"));
    std::ranges::sort(a, {}, &ExpectedAttribute::name);
    return p;
}

}  // namespace

auto host_firmware_policy(const HostFirmwareConfig& config) -> std::optional<HostFirmwarePolicy> {
    if (!proto::known(config.model) || config.http_interface.empty() || config.boot_entry.empty()) {
        return std::nullopt;
    }
    return r640(config);
}

auto policy_differences(const HostFirmwarePolicy& policy, const RedfishBios& bios)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& e : policy.attributes) {
        const auto it = bios.attributes.find(e.name);
        if (it == bios.attributes.end() ||
            std::ranges::find(e.accepted, it->second) == e.accepted.end()) {
            out.push_back(e.name);
        }
    }
    std::ranges::sort(out);
    return out;
}

namespace {

auto names_report(proto::HostFirmwareModel model, proto::HostFirmwareState state,
                  const std::vector<std::string>& names) -> proto::HostFirmwareReport {
    proto::HostFirmwareReport r{.model = model, .state = state, .names = {}};
    for (const auto& n : names) {
        if (r.names.size() == proto::max_firmware_attributes) {
            break;
        }
        // Names are at most max_bios_name bytes and the report's text is
        // 32: a longer one is cut, which can only make two names equal
        // when they share 32 bytes; keep the order strict.
        const auto t = proto::identity_text(n);
        if (r.names.empty() || r.names.back() < t) {
            r.names.push_back(t);
        }
    }
    return r;
}

}  // namespace

auto FirmwareCheck::report() const -> proto::HostFirmwareReport {
    if (error) {
        return {.model = model, .state = proto::HostFirmwareState::unreadable, .names = {}};
    }
    if (differences.empty()) {
        return {.model = model, .state = proto::HostFirmwareState::matches, .names = {}};
    }
    return names_report(model, proto::HostFirmwareState::differs, differences);
}

auto FirmwareCheck::fault() const -> std::optional<proto::HostFaultReport> {
    if (ok()) {
        return std::nullopt;
    }
    constexpr std::uint8_t helm_board = 0xFF;
    return proto::HostFaultReport{.code = proto::FaultCode::host_firmware_policy,
                                  .slot = helm_board,
                                  .detail = differences.size()};
}

auto check_host_firmware(HostBios& bios, const HostFirmwarePolicy& policy) -> FirmwareCheck {
    FirmwareCheck c{.model = policy.model, .error = std::nullopt, .differences = {}};
    auto read = bios.read_bios();
    if (!read) {
        c.error = read.error();
        return c;
    }
    c.differences = policy_differences(policy, *read);
    return c;
}

auto stage_host_firmware(HostBios& bios, const HostFirmwarePolicy& policy,
                         const FirmwareCheck& check)
    -> std::expected<proto::HostFirmwareReport, PowerError> {
    if (check.error) {
        return std::unexpected(*check.error);
    }
    if (check.differences.empty()) {
        return proto::HostFirmwareReport{
            .model = policy.model, .state = proto::HostFirmwareState::matches, .names = {}};
    }
    std::vector<BiosSetting> settings;
    for (const auto& e : policy.attributes) {
        if (std::ranges::binary_search(check.differences, e.name)) {
            settings.push_back({.name = e.name, .value = e.stage, .number = false});
        }
    }
    if (auto ok = bios.stage_bios(settings); !ok) {
        return std::unexpected(ok.error());
    }
    return names_report(policy.model, proto::HostFirmwareState::staged, check.differences);
}

}  // namespace ak::helm
