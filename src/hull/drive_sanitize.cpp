// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/drive_sanitize.hpp"

#include <utility>
#include <vector>

#include "hull/vfio_pci_function.hpp"
#include "oar/blk/drive_health.hpp"

namespace ak::hull {

namespace {

namespace mb = helm::mailbox;
using Clock = std::chrono::steady_clock;

auto finished(mb::SanitizeResult r, std::uint8_t action = 0) -> std::optional<DriveOutcome> {
    return DriveOutcome{.result = r, .action = action};
}

// A drive whose admin queue never came up.
class Unreachable final : public DriveSanitize {
public:
    [[nodiscard]] auto poll() -> std::optional<DriveOutcome> override {
        return finished(mb::SanitizeResult::unreachable);
    }
};

class NvmeSanitize final : public DriveSanitize {
public:
    NvmeSanitize(std::unique_ptr<HostFunction> function, NvmeAdmin::Options admin,
                 std::chrono::milliseconds deadline, std::function<Clock::time_point()> now)
        : _function{std::move(function)},
          _admin{*_function, admin},
          _now{std::move(now)},
          _deadline{_now() + deadline} {
        if (!_admin.enable()) {
            _outcome = finished(mb::SanitizeResult::unreachable);
            return;
        }
        const auto id = _admin.identify_controller();
        if (!id) {
            _outcome = finished(mb::SanitizeResult::unreachable);
            return;
        }
        _plan = oar::blk::sanitize_plan(id->sanitize);
        if (_plan.empty()) {
            _outcome = finished(mb::SanitizeResult::unsupported);
        }
    }

    [[nodiscard]] auto poll() -> std::optional<DriveOutcome> override {
        if (_outcome) {
            return _outcome;
        }
        const auto action = static_cast<std::uint8_t>(_plan[_next]);
        if (!_started) {
            if (!_admin.start_sanitize(_plan[_next])) {
                return done(mb::SanitizeResult::failed, action);
            }
            _started = true;
            return std::nullopt;
        }
        const auto status = _admin.sanitize_status();
        if (!status) {
            return done(mb::SanitizeResult::failed, action);
        }
        using oar::blk::SanitizeState;
        if (status->action() == action &&
            (status->state == SanitizeState::succeeded ||
             status->state == SanitizeState::succeeded_no_deallocate)) {
            _last = action;
            _started = false;
            if (++_next == _plan.size()) {
                return done(mb::SanitizeResult::ok, action);
            }
            return std::nullopt;
        }
        if (status->action() == action && status->state == SanitizeState::failed) {
            return done(mb::SanitizeResult::failed, action);
        }
        if (_now() >= _deadline) {
            return done(mb::SanitizeResult::failed, action);
        }
        return std::nullopt;  // running, or the log still shows an earlier run
    }

private:
    auto done(mb::SanitizeResult r, std::uint8_t action) -> std::optional<DriveOutcome> {
        (void)_admin.disable();
        _outcome = finished(r, r == mb::SanitizeResult::ok ? _last : action);
        return _outcome;
    }

    std::unique_ptr<HostFunction> _function;
    NvmeAdmin _admin;
    std::function<Clock::time_point()> _now;
    Clock::time_point _deadline;
    std::vector<oar::blk::SanitizeAction> _plan;
    std::size_t _next{0};
    bool _started{false};
    std::uint8_t _last{0};
    std::optional<DriveOutcome> _outcome;
};

}  // namespace

auto sanitize_over(std::unique_ptr<HostFunction> function, NvmeAdmin::Options admin,
                   std::chrono::milliseconds deadline, std::function<Clock::time_point()> now)
    -> std::unique_ptr<DriveSanitize> {
    return std::make_unique<NvmeSanitize>(std::move(function), admin, deadline, std::move(now));
}

auto NvmeDriveSanitizer::begin(const std::string& bdf) -> std::unique_ptr<DriveSanitize> {
    auto fn = VfioPciFunction::open(bdf, _options.sysfs, _options.dev, nvme::window_bytes);
    if (!fn) {
        return std::make_unique<Unreachable>();
    }
    return sanitize_over(std::move(*fn), _options.admin, _options.deadline,
                         [] { return Clock::now(); });
}

}  // namespace ak::hull
