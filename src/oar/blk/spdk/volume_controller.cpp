// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/volume_controller.hpp"

#include "oar/blk/spdk/attach_keys.hpp"

#include <cerrno>
#include <cstring>
#include <format>
#include <optional>
#include <string>
#include <utility>
#include <vector>

extern "C" {
#include <spdk/json.h>
#include <spdk/nvme.h>
#include <spdk/nvmf.h>
}

namespace ak::oar::blk::spdk {

namespace {

using Kind = ControllerFailure::Kind;

constexpr std::string_view volume_id_prefix = "vol-";
constexpr std::size_t volume_id_hex = 17;

auto failure(Kind kind, int rc = 0) -> std::unexpected<ControllerFailure> {
    return std::unexpected(ControllerFailure{.kind = kind, .rc = rc});
}

}  // namespace

auto is_volume_id(std::string_view id) noexcept -> bool {
    if (id.size() != volume_id_prefix.size() + volume_id_hex || !id.starts_with(volume_id_prefix)) {
        return false;
    }
    for (const char c : id.substr(volume_id_prefix.size())) {
        if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
            return false;
        }
    }
    return true;
}

auto volume_nqn(std::string_view volume_id) -> std::string {
    std::string nqn{volume_nqn_prefix};
    nqn += volume_id;
    return nqn;
}

auto firmware_revision() noexcept -> std::string_view {
    constexpr std::string_view release = AK_RELEASE;
    static_assert(!release.empty() && release.size() <= SPDK_NVME_CTRLR_FR_LEN);
    return release;
}

auto volume_serial(std::string_view volume_id) -> std::string {
    std::string sn{"vol"};
    sn += volume_id.substr(volume_id_prefix.size());
    return sn;
}

auto to_string(ControllerFailure::Kind k) noexcept -> const char* {
    switch (k) {
        case Kind::bad_volume_id:
            return "bad_volume_id";
        case Kind::bad_listen:
            return "bad_listen";
        case Kind::no_target:
            return "no_target";
        case Kind::exists:
            return "exists";
        case Kind::create_failed:
            return "create_failed";
        case Kind::namespace_failed:
            return "namespace_failed";
        case Kind::listen_failed:
            return "listen_failed";
        case Kind::start_failed:
            return "start_failed";
        case Kind::bad_host:
            return "bad_host";
        case Kind::host_failed:
            return "host_failed";
    }
    return "unknown";
}

struct VolumeController::Impl {
    spdk_nvmf_tgt* target{nullptr};
    spdk_nvmf_subsystem* subsystem{nullptr};
    spdk_nvme_transport_id trid{};
    bool listening{false};                        // the target listens on trid for this controller
    std::optional<spdk_nvme_transport_id> trid2;  // ControllerParams::also_listen
    bool listening2{false};
    bool second_added{false};  // add_listener has been asked for trid2
    std::optional<AttachKey> host_key;
    std::optional<AttachKey> ctrlr_key;
    std::move_only_function<void(Created)> created;
    std::move_only_function<void()> destroyed;
    std::unique_ptr<VolumeController> self;  // held while create/destroy runs

    static auto add_host(Impl& impl, std::string_view volume_id, const HostAccess& host) -> int;
    // The subsystem's listeners in turn (trid, then trid2), then start.
    static auto add_listener(Impl& impl, bool second) -> void;
    static auto start(Impl& impl) -> void;

    // Undoes what create() got to, then reports `why`.
    static auto fail(std::unique_ptr<VolumeController> c, ControllerFailure why) -> void {
        auto done = std::move(c->_impl->created);
        teardown(std::move(c),
                 [done = std::move(done), why]() mutable { done(std::unexpected(why)); });
    }

    // Listener and subsystem away (the subsystem must be inactive).
    static auto teardown(std::unique_ptr<VolumeController> c, std::move_only_function<void()> then)
        -> void {
        Impl& impl = *c->_impl;
        if (impl.subsystem != nullptr && c->_params.host) {
            static_cast<void>(
                spdk_nvmf_subsystem_remove_host(impl.subsystem, c->_params.host->host_nqn.c_str()));
        }
        // The host entry dropped its references; this drops the keyring's
        // and wipes the material.
        impl.host_key.reset();
        impl.ctrlr_key.reset();
        if (impl.listening) {
            static_cast<void>(spdk_nvmf_subsystem_remove_listener(impl.subsystem, &impl.trid));
            static_cast<void>(spdk_nvmf_tgt_stop_listen(impl.target, &impl.trid));
            impl.listening = false;
        }
        if (impl.listening2) {
            static_cast<void>(spdk_nvmf_subsystem_remove_listener(impl.subsystem, &*impl.trid2));
            static_cast<void>(spdk_nvmf_tgt_stop_listen(impl.target, &*impl.trid2));
            impl.listening2 = false;
        }
        if (impl.subsystem == nullptr) {
            then();
            return;
        }
        impl.destroyed = std::move(then);
        impl.self = std::move(c);
        const int rc = spdk_nvmf_subsystem_destroy(
            impl.subsystem,
            [](void* arg) {
                auto* i = static_cast<Impl*>(arg);
                i->subsystem = nullptr;
                auto next = std::move(i->destroyed);
                i->self.reset();  // frees `i`
                next();
            },
            &impl);
        if (rc != -EINPROGRESS) {
            // Destroyed at once (0), or it could not be (nothing more to do).
            impl.subsystem = nullptr;
            auto t = std::move(impl.destroyed);
            impl.self.reset();
            t();
        }
    }
};

VolumeController::VolumeController(ControllerParams params)
    : _params(std::move(params)), _impl(std::make_unique<Impl>()) {}

VolumeController::~VolumeController() = default;

namespace {

// A network listener needs a host to allow; the host needs a valid NQN
// and secrets.
auto check_host(const ControllerParams& p, const spdk_nvme_transport_id& trid)
    -> std::expected<void, ControllerFailure> {
    if (!p.host) {
        if (trid.trtype == SPDK_NVME_TRANSPORT_TCP || trid.trtype == SPDK_NVME_TRANSPORT_RDMA) {
            return failure(Kind::bad_host);
        }
        return {};
    }
    const HostAccess& h = *p.host;
    if (h.host_nqn.empty() || h.host_nqn.size() > SPDK_NVMF_NQN_MAX_LEN ||
        !h.host_nqn.starts_with("nqn.") || !is_dhchap_secret(h.secret) ||
        (!h.ctrlr_secret.empty() && !is_dhchap_secret(h.ctrlr_secret)) ||
        (!h.ctrlr_secret.empty() && h.ctrlr_secret == h.secret)) {
        return failure(Kind::bad_host);
    }
    return {};
}

// `text` parsed in place as one JSON object, or nothing.
auto parse_json_object(std::string& text) -> std::vector<spdk_json_val> {
    void* end = nullptr;
    const ssize_t n = spdk_json_parse(text.data(), text.size(), nullptr, 0, &end, 0);
    if (n <= 0) {
        return {};
    }
    std::vector<spdk_json_val> values(static_cast<std::size_t>(n));
    if (spdk_json_parse(text.data(), text.size(), values.data(), values.size(), &end, 0) != n ||
        values.front().type != SPDK_JSON_VAL_OBJECT_BEGIN) {
        return {};
    }
    return values;
}

}  // namespace

// Keys first (named by volume, so one controller per volume means one
// name per key), then the host entry, which takes its own references.
auto VolumeController::Impl::add_host(Impl& impl, std::string_view volume_id,
                                      const HostAccess& host) -> int {
    auto hk = AttachKey::add(std::format("ak-dhchap-{}-host", volume_id), host.secret);
    if (!hk) {
        return hk.error();
    }
    impl.host_key = std::move(*hk);
    if (!host.ctrlr_secret.empty()) {
        auto ck = AttachKey::add(std::format("ak-dhchap-{}-ctrlr", volume_id), host.ctrlr_secret);
        if (!ck) {
            return ck.error();
        }
        impl.ctrlr_key = std::move(*ck);
    }
    spdk_nvmf_host_opts opts{};
    opts.size = sizeof(opts);
    opts.dhchap_key = impl.host_key->key();
    opts.dhchap_ctrlr_key = impl.ctrlr_key ? impl.ctrlr_key->key() : nullptr;
    return spdk_nvmf_subsystem_add_host_ext(impl.subsystem, host.host_nqn.c_str(), &opts);
}

auto VolumeController::create(const ControllerParams& params,
                              std::move_only_function<void(Created)> done) -> void {
    if (!is_volume_id(params.volume_id)) {
        done(failure(Kind::bad_volume_id));
        return;
    }
    std::unique_ptr<VolumeController> c{new VolumeController(params)};
    Impl& impl = *c->_impl;
    if (spdk_nvme_transport_id_parse(&impl.trid, params.listen.c_str()) != 0) {
        done(failure(Kind::bad_listen));
        return;
    }
    if (auto ok = check_host(params, impl.trid); !ok) {
        done(std::unexpected(ok.error()));
        return;
    }
    if (!params.also_listen.empty()) {
        spdk_nvme_transport_id t2{};
        if (spdk_nvme_transport_id_parse(&t2, params.also_listen.c_str()) != 0 ||
            t2.trtype != SPDK_NVME_TRANSPORT_TCP || impl.trid.trtype != SPDK_NVME_TRANSPORT_TCP) {
            done(failure(Kind::bad_listen));
            return;
        }
        impl.trid2 = t2;
    }
    impl.target = spdk_nvmf_get_tgt(nullptr);
    if (impl.target == nullptr) {
        done(failure(Kind::no_target));
        return;
    }
    const std::string nqn = volume_nqn(params.volume_id);
    if (spdk_nvmf_tgt_find_subsystem(impl.target, nqn.c_str()) != nullptr) {
        done(failure(Kind::exists));
        return;
    }
    impl.created = std::move(done);

    spdk_nvmf_subsystem_opts opts{};
    spdk_nvmf_subsystem_opts_init(SPDK_NVMF_SUBTYPE_NVME, &opts, sizeof(opts));
    opts.max_namespaces = 1;
    static_assert(volume_model.size() <= SPDK_NVME_CTRLR_MN_LEN);
    const std::string sn = volume_serial(params.volume_id);
    static_assert(3 + volume_id_hex == SPDK_NVME_CTRLR_SN_LEN);
    std::memcpy(opts.sn, sn.data(), sn.size());
    std::memcpy(opts.mn, volume_model.data(), volume_model.size());
    const auto fr = firmware_revision();
    std::memcpy(opts.fr, fr.data(), fr.size());
    impl.subsystem =
        spdk_nvmf_subsystem_create_ext(impl.target, nqn.c_str(), SPDK_NVMF_SUBTYPE_NVME, &opts);
    if (impl.subsystem == nullptr) {
        Impl::fail(std::move(c), {.kind = Kind::create_failed});
        return;
    }
    if (params.host) {
        if (const int rc = Impl::add_host(impl, params.volume_id, *params.host); rc != 0) {
            Impl::fail(std::move(c), {.kind = Kind::host_failed, .rc = rc});
            return;
        }
    } else {
        // The listener is the only way in: hull gives the vfio-user socket
        // to one tenant's VMM, through the relay.
        static_cast<void>(spdk_nvmf_subsystem_set_allow_any_host(impl.subsystem, true));
    }

    spdk_nvmf_ns_opts ns{};
    spdk_nvmf_ns_opts_get_defaults(&ns, sizeof(ns));
    ns.nsid = 1;
    if (spdk_nvmf_subsystem_add_ns_ext(impl.subsystem, params.bdev_name.c_str(), &ns, sizeof(ns),
                                       nullptr) == 0) {
        Impl::fail(std::move(c), {.kind = Kind::namespace_failed});
        return;
    }

    spdk_nvmf_listen_opts lopts{};
    spdk_nvmf_listen_opts_init(&lopts, sizeof(lopts));
    // SPDK decodes the options inside the listen call, so they need to
    // live only until it returns.
    std::string json = params.listen_options;
    std::vector<spdk_json_val> values;
    if (!json.empty()) {
        values = parse_json_object(json);
        if (values.empty()) {
            Impl::fail(std::move(c), {.kind = Kind::bad_listen});
            return;
        }
        lopts.transport_specific = values.data();
    }
    if (const int rc = spdk_nvmf_tgt_listen_ext(impl.target, &impl.trid, &lopts); rc != 0) {
        Impl::fail(std::move(c), {.kind = Kind::listen_failed, .rc = rc});
        return;
    }
    impl.listening = true;
    if (impl.trid2) {
        if (const int rc = spdk_nvmf_tgt_listen_ext(impl.target, &*impl.trid2, &lopts); rc != 0) {
            Impl::fail(std::move(c), {.kind = Kind::listen_failed, .rc = rc});
            return;
        }
        impl.listening2 = true;
    }
    impl.self = std::move(c);
    Impl::add_listener(impl, false);
}

auto VolumeController::Impl::add_listener(Impl& impl, bool second) -> void {
    // Each listener's callback adds the next, the last starts the subsystem.
    spdk_nvmf_tgt_subsystem_listen_done_fn added = [](void* arg, int status) {
        auto* i = static_cast<Impl*>(arg);
        if (status != 0) {
            Impl::fail(std::move(i->self), {.kind = Kind::listen_failed, .rc = status});
            return;
        }
        if (i->trid2 && !i->second_added) {
            i->second_added = true;
            Impl::add_listener(*i, true);
            return;
        }
        Impl::start(*i);
    };
    spdk_nvmf_subsystem_add_listener(impl.subsystem, second ? &*impl.trid2 : &impl.trid, added,
                                     &impl);
}

auto VolumeController::Impl::start(Impl& impl) -> void {
    const int rc = spdk_nvmf_subsystem_start(
        impl.subsystem,
        [](spdk_nvmf_subsystem* /*s*/, void* arg2, int st) {
            auto* j = static_cast<Impl*>(arg2);
            auto c2 = std::move(j->self);
            if (st != 0) {
                Impl::fail(std::move(c2), {.kind = Kind::start_failed, .rc = st});
                return;
            }
            auto done2 = std::move(j->created);
            done2(std::move(c2));
        },
        &impl);
    if (rc != 0) {
        Impl::fail(std::move(impl.self), {.kind = Kind::start_failed, .rc = rc});
    }
}

auto VolumeController::destroy(std::unique_ptr<VolumeController> controller,
                               std::move_only_function<void()> done) -> void {
    Impl& impl = *controller->_impl;
    impl.destroyed = std::move(done);
    impl.self = std::move(controller);
    const int rc = spdk_nvmf_subsystem_stop(
        impl.subsystem,
        [](spdk_nvmf_subsystem* /*s*/, void* arg, int /*status*/) {
            auto* i = static_cast<Impl*>(arg);
            auto c = std::move(i->self);
            auto then = std::move(i->destroyed);
            Impl::teardown(std::move(c), std::move(then));
        },
        &impl);
    if (rc != 0) {
        // Not running (a stop already in progress, say): tear down as is.
        auto c = std::move(impl.self);
        auto then = std::move(impl.destroyed);
        Impl::teardown(std::move(c), std::move(then));
    }
}

}  // namespace ak::oar::blk::spdk
