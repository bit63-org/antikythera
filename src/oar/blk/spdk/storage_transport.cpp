// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/storage_transport.hpp"

#include <spdk/nvmf.h>

#include <memory>
#include <string>
#include <utility>

namespace ak::oar::blk::spdk {

namespace {

using Kind = TransportFailure::Kind;

struct Pending {
    spdk_nvmf_tgt* target{nullptr};
    std::move_only_function<void(TransportAdded)> done;
};

}  // namespace

auto to_string(TransportFailure::Kind k) noexcept -> const char* {
    switch (k) {
        case Kind::bad_queue_cap:
            return "bad_queue_cap";
        case Kind::no_target:
            return "no_target";
        case Kind::exists:
            return "exists";
        case Kind::create_failed:
            return "create_failed";
        case Kind::add_failed:
            return "add_failed";
    }
    return "unknown";
}

auto add_vfio_user_transport(std::uint16_t queue_cap,
                             std::move_only_function<void(TransportAdded)> done) -> void {
    const std::string name{vfio_user_transport};
    if (queue_cap == 0 || queue_cap > max_queue_cap) {
        done(std::unexpected(TransportFailure{.kind = Kind::bad_queue_cap}));
        return;
    }
    auto* target = spdk_nvmf_get_tgt(nullptr);
    if (target == nullptr) {
        done(std::unexpected(TransportFailure{.kind = Kind::no_target}));
        return;
    }
    if (spdk_nvmf_tgt_get_transport(target, name.c_str()) != nullptr) {
        done(std::unexpected(TransportFailure{.kind = Kind::exists}));
        return;
    }
    spdk_nvmf_transport_opts opts{};
    if (!spdk_nvmf_transport_opts_init(name.c_str(), &opts, sizeof(opts))) {
        done(std::unexpected(TransportFailure{.kind = Kind::create_failed}));
        return;
    }
    opts.max_qpairs_per_ctrlr = static_cast<std::uint16_t>(queue_cap + 1);
    // No transport_specific: BAR0 stays mappable (the doorbell file), so
    // SPDK keeps shadow doorbells off; see the header.
    auto pending = std::make_unique<Pending>(Pending{.target = target, .done = std::move(done)});
    auto* raw = pending.get();
    const int rc = spdk_nvmf_transport_create_async(
        name.c_str(), &opts,
        [](void* arg, spdk_nvmf_transport* transport) {
            std::unique_ptr<Pending> p{static_cast<Pending*>(arg)};
            if (transport == nullptr) {
                p->done(std::unexpected(TransportFailure{.kind = Kind::create_failed}));
                return;
            }
            auto* tgt = p->target;
            spdk_nvmf_tgt_add_transport(
                tgt, transport,
                [](void* a, int status) {
                    std::unique_ptr<Pending> q{static_cast<Pending*>(a)};
                    if (status != 0) {
                        q->done(std::unexpected(
                            TransportFailure{.kind = Kind::add_failed, .rc = status}));
                        return;
                    }
                    q->done({});
                },
                p.release());
        },
        raw);
    if (rc != 0) {
        pending->done(std::unexpected(TransportFailure{.kind = Kind::create_failed, .rc = rc}));
        return;
    }
    static_cast<void>(pending.release());  // the callback owns it now
}

}  // namespace ak::oar::blk::spdk
