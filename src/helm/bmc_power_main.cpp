// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-bmc-power: drives a server's power through its BMC with helm's own
// HostPower code (.kiro/specs/dpu-profiles/ task 4). harbor's Redfish case
// runs it against tests/redfish_mock.py, and the bench run (task 10) uses
// it to check a BMC before ak-helm is given its credentials. ak-helm
// itself reads the credentials from its sealed store, never from here.
//
//   ak-bmc-power (--redfish | --ipmi) HOST[:PORT] [options] ACTION
//
//   ACTION        status | on | off | restart | shutdown
//   --ca FILE     Redfish: verify the BMC's chain and name against FILE
//   --pin PIN     Redfish: match the BMC's certificate (sha256:<hex>)
//   --system PATH Redfish: the ComputerSystem (default: the only one)
//   --user NAME   the BMC user (default: $AK_BMC_USER)
//   --no-http-boot  power on without the one-shot UEFI HTTP boot override
//   --timeout S   per request (default 20)
//
// The password comes from $AK_BMC_PASSWORD only, so it never appears in
// a process listing. Exit status: 0 done, 1 the BMC refused or failed,
// 2 usage.

#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <print>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "helm/host_power.hpp"

namespace helm = ak::helm;

namespace {

auto usage() -> int {
    std::println(stderr,
                 "usage: ak-bmc-power (--redfish | --ipmi) HOST[:PORT] [--ca FILE | --pin PIN]\n"
                 "                    [--system PATH] [--user NAME] [--no-http-boot]\n"
                 "                    [--timeout SECONDS] status|on|off|restart|shutdown\n"
                 "password: $AK_BMC_PASSWORD");
    return 2;
}

auto split_host_port(std::string_view text, std::uint16_t default_port)
    -> std::optional<std::pair<std::string, std::uint16_t>> {
    std::string_view host = text;
    std::string_view port;
    if (text.starts_with('[')) {
        const auto close = text.find(']');
        if (close == std::string_view::npos) {
            return std::nullopt;
        }
        host = text.substr(1, close - 1);
        const auto rest = text.substr(close + 1);
        if (!rest.empty()) {
            if (!rest.starts_with(':')) {
                return std::nullopt;
            }
            port = rest.substr(1);
        }
    } else if (const auto colon = text.rfind(':');
               colon != std::string_view::npos && text.find(':') == colon) {
        host = text.substr(0, colon);
        port = text.substr(colon + 1);
    }
    std::uint16_t p = default_port;
    if (!port.empty()) {
        const auto [end, ec] = std::from_chars(port.data(), port.data() + port.size(), p);
        if (ec != std::errc{} || end != port.data() + port.size() || p == 0) {
            return std::nullopt;
        }
    }
    if (host.empty()) {
        return std::nullopt;
    }
    return std::pair{std::string{host}, p};
}

auto env_or(const char* name) -> std::string {
    const char* v = std::getenv(name);  // NOLINT(concurrency-mt-unsafe): read once at start
    return v == nullptr ? std::string{} : std::string{v};
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::vector<std::string_view> args(argv + 1, argv + argc);
    enum class Kind : std::uint8_t {
        none,
        redfish,
        ipmi
    };
    Kind kind = Kind::none;
    std::string target;
    std::string ca;
    std::string pin_text;
    std::string system;
    std::string user = env_or("AK_BMC_USER");
    bool http_boot = true;
    long timeout_s = 20;
    std::string action;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto a = args[i];
        const auto value = [&]() -> std::optional<std::string> {
            if (i + 1 >= args.size()) {
                return std::nullopt;
            }
            return std::string{args[++i]};
        };
        if (a == "--redfish" || a == "--ipmi") {
            kind = a == "--redfish" ? Kind::redfish : Kind::ipmi;
            auto v = value();
            if (!v) {
                return usage();
            }
            target = *v;
        } else if (a == "--ca" || a == "--pin" || a == "--system" || a == "--user" ||
                   a == "--timeout") {
            auto v = value();
            if (!v) {
                return usage();
            }
            if (a == "--ca") {
                ca = *v;
            } else if (a == "--pin") {
                pin_text = *v;
            } else if (a == "--system") {
                system = *v;
            } else if (a == "--user") {
                user = *v;
            } else {
                timeout_s = std::strtol(v->c_str(), nullptr, 10);
                if (timeout_s <= 0 || timeout_s > 600) {
                    return usage();
                }
            }
        } else if (a == "--no-http-boot") {
            http_boot = false;
        } else if (a == "status" || a == "on" || a == "off" || a == "restart" || a == "shutdown") {
            action = std::string{a};
        } else {
            return usage();
        }
    }
    if (kind == Kind::none || action.empty() || user.empty()) {
        return usage();
    }
    auto hp = split_host_port(target, kind == Kind::redfish ? 443 : 623);
    if (!hp) {
        return usage();
    }
    std::string password = env_or("AK_BMC_PASSWORD");
    helm::BmcCredentials creds{user, password};
    helm::wipe_string(password);
    const auto timeout = std::chrono::milliseconds{timeout_s * 1000};

    std::unique_ptr<helm::HostPower> power;
    if (kind == Kind::redfish) {
        helm::BmcEndpoint ep{
            .host = hp->first, .port = hp->second, .ca_file = ca, .pin = {}, .timeout = timeout};
        if (!pin_text.empty()) {
            ep.pin = helm::parse_certificate_pin(pin_text);
            if (!ep.pin) {
                std::println(stderr, "ak-bmc-power: bad --pin (want sha256:<64 hex digits>)");
                return 2;
            }
        }
        const auto host = helm::host_header(ep);
        auto transport = helm::TlsTransport::create(std::move(ep));
        if (!transport) {
            std::println(stderr, "ak-bmc-power: {} (give --ca or --pin)",
                         helm::to_string(transport.error()));
            return 2;
        }
        power = std::make_unique<helm::RedfishPower>(
            helm::RedfishConfig{.host = host, .system = system, .http_boot = http_boot},
            std::move(creds), std::move(*transport));
    } else {
        power = std::make_unique<helm::IpmiPower>(helm::IpmiConfig{.host = hp->first,
                                                                   .port = hp->second,
                                                                   .tool = "ipmitool",
                                                                   .timeout = timeout,
                                                                   .http_boot = http_boot},
                                                  std::move(creds),
                                                  std::make_unique<helm::SpawnRunner>());
    }

    if (action == "status") {
        auto s = power->state();
        if (!s) {
            std::println(stderr, "ak-bmc-power: {}", helm::to_string(s.error()));
            return 1;
        }
        std::println("{}", helm::to_string(*s));
        return 0;
    }
    std::expected<void, helm::PowerError> r;
    if (action == "on") {
        r = power->power_on();
    } else if (action == "off") {
        r = power->power_off();
    } else if (action == "restart") {
        r = power->restart();
    } else {
        r = power->shutdown();
    }
    if (!r) {
        std::println(stderr, "ak-bmc-power: {} failed: {}", action, helm::to_string(r.error()));
        return 1;
    }
    return 0;
}
