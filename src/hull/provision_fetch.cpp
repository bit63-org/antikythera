// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/provision_fetch.hpp"

#include <poll.h>

#include <array>
#include <cerrno>

#include "helm/mailbox_frame.hpp"

namespace ak::hull {

namespace mf = helm::mailbox_frame;

auto fetch_provisioning(helm::FrameLink& link, std::chrono::milliseconds timeout,
                        std::chrono::milliseconds resend, ProvisionFetchStats* stats)
    -> std::expected<std::vector<std::byte>, std::string> {
    using Clock = std::chrono::steady_clock;
    ProvisionFetchStats local;
    auto& s = stats != nullptr ? *stats : local;
    const auto deadline = Clock::now() + timeout;
    std::uint32_t sent = 0;
    auto next_send = Clock::now();
    mf::ProvisionAssembly assembly;
    std::array<std::byte, mf::max_frame_size> buffer{};
    for (;;) {
        const auto t = Clock::now();
        if (t >= deadline) {
            break;
        }
        if (t >= next_send) {
            ++sent;
            ++s.requests;
            (void)link.send(mf::encode({.kind = mf::FrameKind::provision_request,
                                        .doorbell = sent,
                                        .chunk = assembly.next_chunk()}));
            next_send = t + resend;
        }
        const auto wait = std::min(next_send, deadline) - Clock::now();
        const auto ms = std::max<std::int64_t>(
            0, std::chrono::duration_cast<std::chrono::milliseconds>(wait).count());
        // A link with no fd (tests) is looked at every millisecond.
        pollfd p{.fd = link.fd(), .events = POLLIN, .revents = 0};
        if (::poll(&p, link.fd() >= 0 ? 1 : 0,
                   static_cast<int>(link.fd() >= 0 ? ms : std::min<std::int64_t>(ms, 1))) < 0 &&
            errno != EINTR) {
            return std::unexpected(std::string{"poll the mailbox link failed"});
        }
        while (const auto n = link.receive(buffer)) {
            if (*n > buffer.size()) {
                ++s.ignored;
                continue;
            }
            const auto f = mf::decode(std::span{buffer}.first(*n));
            // An answer to any request sent so far: the frame is the
            // boot's, whichever request it answers.
            if (!f || f->kind != mf::FrameKind::provision || f->doorbell == 0 ||
                f->doorbell > sent) {
                ++s.ignored;
                continue;
            }
            switch (assembly.offer(*f)) {
                case mf::ProvisionAssembly::Step::waiting:
                    ++s.empty_answers;
                    break;
                case mf::ProvisionAssembly::Step::unprovisioned:
                    // An HTTP-booted host has a card that enrolled it:
                    // waited out like an empty answer.
                    ++s.unprovisioned;
                    break;
                case mf::ProvisionAssembly::Step::ignored:
                    ++s.ignored;
                    break;
                case mf::ProvisionAssembly::Step::restarted:
                case mf::ProvisionAssembly::Step::too_large:
                    ++s.restarts;
                    next_send = Clock::now();  // ask for chunk 0 at once
                    break;
                case mf::ProvisionAssembly::Step::more:
                    ++s.chunks;
                    next_send = Clock::now();  // the next chunk at once
                    break;
                case mf::ProvisionAssembly::Step::done:
                    ++s.chunks;
                    return assembly.content();
            }
        }
    }
    return std::unexpected("no provisioning frame from helm in " + std::to_string(timeout.count()) +
                           " ms (" + std::to_string(sent) + " requests, " +
                           std::to_string(s.empty_answers) + " empty answers)");
}

}  // namespace ak::hull
