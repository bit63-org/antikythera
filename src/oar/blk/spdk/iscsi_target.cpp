// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/iscsi_target.hpp"

#include <algorithm>
#include <cerrno>
#include <string>
#include <utility>
#include <vector>

#include "oar/blk/spdk/volume_controller.hpp"

extern "C" {
#include <spdk/iscsi_target.h>
}

namespace ak::oar::blk::spdk {

namespace {

using Kind = IscsiFailure::Kind;

constexpr std::size_t max_iscsi_name = 223;
constexpr std::size_t max_chap = 255;
constexpr std::size_t min_chap_secret = 12;

auto failure(Kind kind, int rc = 0) -> std::unexpected<IscsiFailure> {
    return std::unexpected(IscsiFailure{.kind = kind, .rc = rc});
}

auto printable(std::string_view s) noexcept -> bool {
    return std::ranges::all_of(s, [](char c) { return c > ' ' && c < 0x7f; });
}

auto valid_chap_user(std::string_view user) noexcept -> bool {
    return !user.empty() && user.size() <= max_chap && printable(user);
}

auto valid_access(const IscsiInitiatorAccess& a) noexcept -> bool {
    if (!is_iscsi_name(a.initiator_name) || !valid_chap_user(a.chap_user) ||
        !is_chap_secret(a.chap_secret)) {
        return false;
    }
    if (a.mutual_user.empty() && a.mutual_secret.empty()) {
        return true;
    }
    // RFC 7143 12.1.3: the two directions must not share a secret.
    return valid_chap_user(a.mutual_user) && is_chap_secret(a.mutual_secret) &&
           a.mutual_secret != a.chap_secret;
}

}  // namespace

auto volume_iqn(std::string_view volume_id) -> std::string {
    std::string iqn{volume_iqn_prefix};
    iqn += volume_id;
    return iqn;
}

auto is_iscsi_name(std::string_view name) noexcept -> bool {
    return name.size() > 4 && name.size() <= max_iscsi_name &&
           (name.starts_with("iqn.") || name.starts_with("eui.") || name.starts_with("naa.")) &&
           printable(name);
}

auto is_chap_secret(std::string_view secret) noexcept -> bool {
    return secret.size() >= min_chap_secret && secret.size() <= max_chap && printable(secret);
}

auto to_string(IscsiFailure::Kind k) noexcept -> const char* {
    switch (k) {
        case Kind::bad_params:
            return "bad_params";
        case Kind::exists:
            return "exists";
        case Kind::no_portal:
            return "no_portal";
        case Kind::listen_failed:
            return "listen_failed";
        case Kind::create_failed:
            return "create_failed";
    }
    return "unknown";
}

auto IscsiPortal::create(IscsiPortalParams params) -> Created {
    if (params.tag <= 0 || params.host.empty() || params.port == 0 ||
        std::ranges::any_of(params.more_hosts, &std::string::empty)) {
        return failure(Kind::bad_params);
    }
    const std::string port = std::to_string(params.port);
    std::vector<const char*> hosts{params.host.c_str()};
    for (const auto& h : params.more_hosts) {
        hosts.push_back(h.c_str());
    }
    const int rc = spdk_iscsi_target_add_portal_group_hosts(params.tag, hosts.data(), hosts.size(),
                                                            port.c_str());
    if (rc == -EEXIST) {
        return failure(Kind::exists);
    }
    if (rc != 0) {
        return failure(Kind::listen_failed, rc);
    }
    return std::unique_ptr<IscsiPortal>{new IscsiPortal(std::move(params))};
}

IscsiPortal::~IscsiPortal() {
    static_cast<void>(spdk_iscsi_target_remove_portal_group(_params.tag));
}

auto IscsiTarget::create(IscsiTargetParams params) -> Created {
    if (!is_volume_id(params.volume_id) || params.bdev_name.empty() || params.tag <= 0 ||
        params.portal_tag <= 0 || !valid_access(params.initiator)) {
        return failure(Kind::bad_params);
    }
    const std::string name = volume_iqn(params.volume_id);
    const IscsiInitiatorAccess& a = params.initiator;
    const bool mutual = !a.mutual_user.empty();
    spdk_iscsi_target_opts opts{};
    opts.size = sizeof(opts);
    opts.name = name.c_str();
    opts.bdev_name = params.bdev_name.c_str();
    opts.tag = params.tag;
    opts.portal_group_tag = params.portal_tag;
    opts.initiator_name = a.initiator_name.c_str();
    opts.chap_user = a.chap_user.c_str();
    opts.chap_secret = a.chap_secret.c_str();
    opts.mutual_user = mutual ? a.mutual_user.c_str() : nullptr;
    opts.mutual_secret = mutual ? a.mutual_secret.c_str() : nullptr;
    const int rc = spdk_iscsi_target_add(&opts);
    switch (rc) {
        case 0:
            return std::unique_ptr<IscsiTarget>{new IscsiTarget(params.volume_id, params.tag)};
        case -EEXIST:
            return failure(Kind::exists);
        case -ENOENT:
            return failure(Kind::no_portal);
        default:
            return failure(Kind::create_failed, rc);
    }
}

auto IscsiTarget::destroy(std::unique_ptr<IscsiTarget> target, std::move_only_function<void()> done)
    -> void {
    struct Ctx {
        std::move_only_function<void()> done;
    };
    target->_removed = true;
    const std::string name = target->iqn();
    const int tag = target->_tag;
    target.reset();
    spdk_iscsi_target_remove(
        name.c_str(), tag,
        [](void* arg, int /*rc*/) {
            std::unique_ptr<Ctx> ctx{static_cast<Ctx*>(arg)};
            ctx->done();
        },
        new Ctx{.done = std::move(done)});
}

IscsiTarget::~IscsiTarget() {
    if (!_removed) {
        // Dropped without destroy(): remove it anyway, unobserved.
        const std::string name = iqn();
        spdk_iscsi_target_remove(name.c_str(), _tag, nullptr, nullptr);
    }
}

}  // namespace ak::oar::blk::spdk
