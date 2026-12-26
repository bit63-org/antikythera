// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/drive_admin.hpp"

#include <cassert>
#include <cerrno>
#include <cstring>
#include <span>
#include <utility>
#include <vector>

extern "C" {
#include <spdk/bdev.h>
#include <spdk/env.h>
#include <spdk/nvme_spec.h>
#include <spdk/thread.h>
}

namespace ak::oar::blk::spdk {

namespace {

using Kind = DriveAdminFailure::Kind;

constexpr std::uint32_t whole_controller = 0xFFFFFFFFU;  // NSID for controller-scope pages
constexpr std::uint32_t cns_controller = 1;              // Identify CNS 01h
constexpr unsigned numd_shift = 16;                      // Get Log Page CDW10 NUMDL
constexpr unsigned owpass_shift = 4;                     // Sanitize CDW10 OWPASS
constexpr std::uint32_t one_overwrite_pass = 1;
constexpr std::uint64_t us_per_ms = 1000;

auto failure(Kind kind, int rc = 0) -> std::unexpected<DriveAdminFailure> {
    return std::unexpected(DriveAdminFailure{.kind = kind, .rc = rc});
}

auto get_log_page(std::uint8_t lid, std::size_t bytes) -> spdk_nvme_cmd {
    spdk_nvme_cmd cmd{};
    cmd.opc = SPDK_NVME_OPC_GET_LOG_PAGE;
    cmd.nsid = whole_controller;
    // NUMDL is the number of dwords minus one.
    cmd.cdw10 = lid | (static_cast<std::uint32_t>(bytes / 4 - 1) << numd_shift);
    return cmd;
}

}  // namespace

struct DriveAdmin::Impl {
    using Answer = std::expected<std::span<const std::byte>, DriveAdminFailure>;

    spdk_bdev_desc* desc{nullptr};
    spdk_io_channel* channel{nullptr};
    void* buffer{nullptr};  // DMA memory for the command's data
    bool busy{false};       // a public call is running
    bool in_flight{false};  // a command is at the drive
    bool removed{false};
    std::move_only_function<void(Answer)> answer;

    // sanitize()
    std::vector<SanitizeAction> plan;
    std::size_t step{0};
    std::move_only_function<void(const SanitizeProgress&)> progress;
    Callback<void> sanitized;
    std::chrono::milliseconds poll{default_poll};
    spdk_poller* poller{nullptr};

    Impl() = default;
    Impl(const Impl&) = delete;
    auto operator=(const Impl&) -> Impl& = delete;
    Impl(Impl&&) = delete;
    auto operator=(Impl&&) -> Impl& = delete;
    ~Impl() {
        assert(!in_flight);
        if (poller != nullptr) {
            spdk_poller_unregister(&poller);
        }
        release();
        if (buffer != nullptr) {
            spdk_dma_free(buffer);
        }
    }

    // Lets go of the drive: on removal (SPDK waits for the descriptor to
    // close before the bdev goes) or at destruction.
    auto release() -> void {
        if (channel != nullptr) {
            spdk_put_io_channel(channel);
            channel = nullptr;
        }
        if (desc != nullptr) {
            spdk_bdev_close(desc);
            desc = nullptr;
        }
    }

    static auto on_event(spdk_bdev_event_type type, spdk_bdev* /*bdev*/, void* ctx) -> void {
        auto* self = static_cast<Impl*>(ctx);
        if (type != SPDK_BDEV_EVENT_REMOVE) {
            return;
        }
        self->removed = true;
        if (!self->in_flight) {
            self->release();
        }
    }

    // Sends `cmd` with `bytes` of data to or from `buffer`; `then` gets
    // the data on success.
    auto admin(const spdk_nvme_cmd& cmd, std::size_t bytes,
               std::move_only_function<void(Answer)> then) -> void {
        if (removed) {
            then(failure(Kind::removed));
            return;
        }
        std::memset(buffer, 0, nvme_identify_bytes);
        answer = std::move(then);
        in_flight = true;
        const int rc =
            spdk_bdev_nvme_admin_passthru(desc, channel, &cmd, buffer, bytes, completed, this);
        if (rc != 0) {
            in_flight = false;
            std::exchange(answer, {})(failure(Kind::submit_failed, rc));
        }
    }

    static auto completed(spdk_bdev_io* io, bool success, void* ctx) -> void {
        auto* self = static_cast<Impl*>(ctx);
        std::uint32_t cdw0 = 0;
        int sct = 0;
        int sc = 0;
        spdk_bdev_io_get_nvme_status(io, &cdw0, &sct, &sc);
        spdk_bdev_free_io(io);
        self->in_flight = false;
        if (self->removed) {
            self->release();
        }
        auto then = std::exchange(self->answer, {});
        if (!success) {
            then(std::unexpected(DriveAdminFailure{.kind = Kind::command_failed,
                                                   .sct = static_cast<std::uint8_t>(sct),
                                                   .sc = static_cast<std::uint8_t>(sc)}));
            return;
        }
        then(std::span{static_cast<const std::byte*>(self->buffer), nvme_identify_bytes});
    }

    auto identify(std::move_only_function<void(Result<ControllerIdentity>)> then) -> void {
        spdk_nvme_cmd cmd{};
        cmd.opc = SPDK_NVME_OPC_IDENTIFY;
        cmd.cdw10 = cns_controller;
        admin(cmd, nvme_identify_bytes, [then = std::move(then)](Answer a) mutable {
            if (!a) {
                then(std::unexpected(a.error()));
                return;
            }
            auto id = decode_controller_identity(*a);
            then(id ? Result<ControllerIdentity>{std::move(*id)} : failure(Kind::bad_data));
        });
    }

    auto sanitize_status(std::move_only_function<void(Result<SanitizeStatus>)> then) -> void {
        admin(get_log_page(SPDK_NVME_LOG_SANITIZE_STATUS, nvme_log_page_bytes), nvme_log_page_bytes,
              [then = std::move(then)](Answer a) mutable {
                  if (!a) {
                      then(std::unexpected(a.error()));
                      return;
                  }
                  auto s = decode_sanitize_status(a->first(nvme_log_page_bytes));
                  then(s ? Result<SanitizeStatus>{*s} : failure(Kind::bad_data));
              });
    }

    // --- sanitize ---------------------------------------------------------

    auto finish_sanitize(Result<void> r) -> void {
        busy = false;
        progress = {};
        plan.clear();
        std::exchange(sanitized, {})(std::move(r));
    }

    auto start_step() -> void {
        const auto action = plan[step];
        spdk_nvme_cmd cmd{};
        cmd.opc = SPDK_NVME_OPC_SANITIZE;
        // AUSE stays 0: a failed sanitize leaves the drive refusing all
        // but another sanitize, which is what decommission wants.
        cmd.cdw10 = static_cast<std::uint32_t>(action);
        if (action == SanitizeAction::overwrite) {
            cmd.cdw10 |= one_overwrite_pass << owpass_shift;
        }
        admin(cmd, 0, [this](Answer a) {
            if (!a) {
                finish_sanitize(std::unexpected(a.error()));
                return;
            }
            wait();
        });
    }

    auto wait() -> void {
        poller = spdk_poller_register(
            [](void* ctx) -> int {
                auto* self = static_cast<Impl*>(ctx);
                spdk_poller_unregister(&self->poller);
                self->check();
                return SPDK_POLLER_BUSY;
            },
            this, static_cast<std::uint64_t>(poll.count()) * us_per_ms);
        if (poller == nullptr) {
            finish_sanitize(failure(Kind::submit_failed, -ENOMEM));
        }
    }

    auto check() -> void {
        sanitize_status([this](Result<SanitizeStatus> s) {
            if (!s) {
                finish_sanitize(std::unexpected(s.error()));
                return;
            }
            const auto action = plan[step];
            if (s->state == SanitizeState::in_progress) {
                if (progress) {
                    progress(SanitizeProgress{.action = action,
                                              .step = step,
                                              .steps = plan.size(),
                                              .fraction = s->progress});
                }
                wait();
                return;
            }
            // Once our Sanitize command completed, the page describes our
            // run; anything else is a drive that lost track of it.
            if (s->action() != static_cast<std::uint8_t>(action) ||
                s->state == SanitizeState::never) {
                finish_sanitize(failure(Kind::bad_data));
                return;
            }
            if (s->state == SanitizeState::failed) {
                finish_sanitize(failure(Kind::sanitize_failed));
                return;
            }
            if (++step < plan.size()) {
                start_step();
                return;
            }
            finish_sanitize({});
        });
    }
};

DriveAdmin::DriveAdmin(std::unique_ptr<Impl> impl, std::string name, std::uint64_t size_bytes)
    : _impl(std::move(impl)), _name(std::move(name)), _size_bytes(size_bytes) {}

DriveAdmin::~DriveAdmin() = default;

auto DriveAdmin::open(std::string_view bdev_name) -> Result<std::unique_ptr<DriveAdmin>> {
    auto impl = std::make_unique<Impl>();
    const std::string name{bdev_name};
    // Write access: SPDK takes admin passthrough only on a writable
    // descriptor, as an admin command can change the drive.
    const int rc = spdk_bdev_open_ext(name.c_str(), true, Impl::on_event, impl.get(), &impl->desc);
    if (rc == -ENODEV) {
        return failure(Kind::not_found);
    }
    if (rc != 0) {
        return failure(Kind::open_failed, rc);
    }
    auto* bdev = spdk_bdev_desc_get_bdev(impl->desc);
    if (!spdk_bdev_io_type_supported(bdev, SPDK_BDEV_IO_TYPE_NVME_ADMIN)) {
        return failure(Kind::not_nvme);
    }
    impl->channel = spdk_bdev_get_io_channel(impl->desc);
    impl->buffer = spdk_dma_zmalloc(nvme_identify_bytes, nvme_identify_bytes, nullptr);
    if (impl->channel == nullptr || impl->buffer == nullptr) {
        return failure(Kind::open_failed, -ENOMEM);
    }
    const auto size = spdk_bdev_get_num_blocks(bdev) * spdk_bdev_get_block_size(bdev);
    return std::unique_ptr<DriveAdmin>(new DriveAdmin(std::move(impl), name, size));
}

auto DriveAdmin::identify(Callback<ControllerIdentity> done) -> void {
    if (_impl->busy) {
        done(failure(Kind::busy));
        return;
    }
    _impl->busy = true;
    _impl->identify([this, done = std::move(done)](Result<ControllerIdentity> r) mutable {
        _impl->busy = false;
        done(std::move(r));
    });
}

auto DriveAdmin::health(Callback<SmartLog> done) -> void {
    if (_impl->busy) {
        done(failure(Kind::busy));
        return;
    }
    _impl->busy = true;
    _impl->admin(get_log_page(SPDK_NVME_LOG_HEALTH_INFORMATION, nvme_log_page_bytes),
                 nvme_log_page_bytes, [this, done = std::move(done)](Impl::Answer a) mutable {
                     _impl->busy = false;
                     if (!a) {
                         done(std::unexpected(a.error()));
                         return;
                     }
                     auto log = decode_smart_log(a->first(nvme_log_page_bytes));
                     done(log ? Result<SmartLog>{*log} : failure(Kind::bad_data));
                 });
}

auto DriveAdmin::sanitize_status(Callback<SanitizeStatus> done) -> void {
    if (_impl->busy) {
        done(failure(Kind::busy));
        return;
    }
    _impl->busy = true;
    _impl->sanitize_status([this, done = std::move(done)](Result<SanitizeStatus> r) mutable {
        _impl->busy = false;
        done(std::move(r));
    });
}

auto DriveAdmin::sanitize(std::move_only_function<void(const SanitizeProgress&)> progress,
                          Callback<void> done, std::chrono::milliseconds poll) -> void {
    if (_impl->busy) {
        done(failure(Kind::busy));
        return;
    }
    _impl->busy = true;
    _impl->progress = std::move(progress);
    _impl->sanitized = std::move(done);
    _impl->poll = poll;
    _impl->identify([this](Result<ControllerIdentity> id) {
        if (!id) {
            _impl->finish_sanitize(std::unexpected(id.error()));
            return;
        }
        _impl->plan = sanitize_plan(id->sanitize);
        _impl->step = 0;
        if (_impl->plan.empty()) {
            _impl->finish_sanitize(failure(Kind::unsupported));
            return;
        }
        _impl->start_step();
    });
}

}  // namespace ak::oar::blk::spdk
