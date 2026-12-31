// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/kvm_provisioning.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <utility>

namespace ak::helm {

namespace {

auto digest_of(std::span<const std::byte> bytes) -> std::optional<std::array<std::byte, 32>> {
    std::array<std::byte, 32> out{};
    unsigned int len = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), reinterpret_cast<unsigned char*>(out.data()), &len,
                   EVP_sha256(), nullptr) != 1 ||
        len != out.size()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

auto to_string(ProvisionedVerdict v) noexcept -> const char* {
    switch (v) {
        case ProvisionedVerdict::matched:
            return "matched";
        case ProvisionedVerdict::unverified:
            return "unverified";
        case ProvisionedVerdict::mismatched:
            return "mismatched";
    }
    return "unknown";
}

KvmProvisioner::KvmProvisioner(KvmProvisionerConfig config, SealedStore* store, StoreAnchor* anchor,
                               const ServiceVmLayoutKeeper* layouts, EthernetMailbox& mailbox)
    : _config{config}, _store{store}, _anchor{anchor}, _layouts{layouts}, _mailbox{&mailbox} {
    _mailbox->set_unprovisioned(_config.server_id == 0);
}

auto KvmProvisioner::step() -> void {
    if (!_mailbox->take_provision_asked() || _frame || _config.server_id == 0) {
        return;
    }
    if (_store == nullptr || _anchor == nullptr) {
        ++_stats.boot_failures;
        _failure = BootStateFailure{.error = BootStateError::store};
        return;
    }
    auto p = begin_host_boot(*_store, *_anchor, _config.server_id);
    if (!p) {
        ++_stats.boot_failures;
        _failure = p.error();
        return;
    }
    // The frames hull reads on kvm cross the Ethernet mailbox's framing
    // (on vsock); hull's agent takes the link from hull.conf, not here.
    p->mailbox = proto::MailboxTransport::ethernet;
    p->cell_id = _config.cell_id;
    if (_layouts != nullptr) {
        p->layout = _layouts->layout();
    }
    auto bytes = proto::encode_provisioning(*p);
    const auto digest = bytes ? digest_of(*bytes) : std::nullopt;
    if (!bytes || !digest) {
        // The epoch is spent, which is harmless: epochs need only rise.
        ++_stats.boot_failures;
        _failure = BootStateFailure{.error = BootStateError::corrupt};
        return;
    }
    ++_stats.boots_begun;
    _failure.reset();
    _frame = std::move(*p);
    _sha256 = *digest;
    _mailbox->set_provisioning(std::move(*bytes));
}

auto KvmProvisioner::on_provisioned(const mailbox::Provisioned& p) -> ProvisionedVerdict {
    ++_stats.provisioned;
    if (!_frame) {
        return ProvisionedVerdict::unverified;
    }
    if (p.boot_epoch != _frame->boot_epoch || p.sha256 != _sha256) {
        ++_stats.mismatches;
        return ProvisionedVerdict::mismatched;
    }
    return ProvisionedVerdict::matched;
}

UnenrolledMailbox::UnenrolledMailbox(FrameLink& link, std::chrono::milliseconds heartbeat,
                                     std::function<EthernetMailbox::Clock::time_point()> clock)
    : _mailbox{link, 0,
               [this](HostSlotKind /*kind*/, const mailbox::Slot& /*slot*/) { ++_dropped; },
               EthernetMailbox::default_resend, std::move(clock)} {
    // As the daemon's mailbox on kvm: hull's hello names the epoch.
    _mailbox.follow_hello_epoch();
    _mailbox.set_unprovisioned(true);
    _mailbox.enable_heartbeat(heartbeat);
}

auto UnenrolledMailbox::step() -> void {
    _mailbox.pump();
    _mailbox.tick();
}

}  // namespace ak::helm
