// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// KvmProvisioner: helm's half of provisioning a `kvm` host from the helm
// guest (.kiro/specs/hull-host-agent/ Requirement 12, task 13b; design
// "Where a cardless host's frame comes from"). Built only with
// CONFIG_AK_CARDLESS_HOSTS.
//
// On a card helm boots first and writes the host's frame before it
// releases the host. On `kvm` hull boots first and asks the active helm
// guest for this boot's frame over the vsock mailbox
// (helm/mailbox_frame.hpp provision_request). helm answers "not yet" until
// its loop has the frame, then in chunks:
//
//   step()  on helm's loop thread: the first provision_request of this
//           helm's life with no content makes helm begin the host boot,
//           once: begin_host_boot() advances the boot epoch and reads the
//           sequence floor, the frame gets the cell and the newest
//           service_vm_layout record's lines (ServiceVmLayoutKeeper), and
//           the encoded frame becomes the mailbox's content. A hull that
//           already has its frame says its epoch in its hello and never
//           asks, so a helm restarted or promoted after hull measured its
//           frame spends no epoch.
//
//           A helm with no server ID (not enrolled) cannot write a frame:
//           the mailbox answers "unprovisioned" and hull runs with server
//           ID 0 until a later helm has one. A begin_host_boot() that
//           fails (store, anchor) leaves the mailbox answering "not yet",
//           and the next request tries again.
//
//   on_provisioned()  hull's PROVISIONED event: the epoch and SHA-256 of
//           the frame hull extended PCR 15 with. When this helm wrote the
//           frame they must be its own: a mismatch means hull measured
//           something helm did not send, which is counted and not acted
//           on. When another helm wrote it (this one was promoted, or
//           restarted in place, after hull had its frame) helm can only
//           take hull's word, which the quote then proves or refutes.
//           Either way, a PROVISIONED that is not a mismatch says PCR 15
//           is final for this boot, so the caller renews helm's
//           attestation and metal records this boot's PCR 15.
//
// The same frame goes to every request of this helm's life, so hull's
// chunks of one transfer always agree. A new helm (another guest, or this
// one restarted) is a new vsock connection, and hull starts its transfer
// over on each connection, so it never mixes two helms' frames.
//
// Not thread-safe: helm's loop thread owns it. The mailbox it feeds is
// itself thread-safe.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

#include "helm/boot_state.hpp"
#include "helm/ethernet_mailbox.hpp"
#include "helm/frame_link.hpp"
#include "helm/mailbox.hpp"
#include "helm/sealed_store.hpp"
#include "helm/service_vm_layout_keeper.hpp"
#include "helm/store_anchor.hpp"
#include "proto/provisioning.hpp"

namespace ak::helm {

struct KvmProvisionerConfig {
    // This server; 0: not enrolled, so hull is told "unprovisioned".
    std::uint64_t server_id{0};
    // The cell written into the frame (kythira fleet-cells Requirement 5).
    std::optional<std::uint32_t> cell_id{};
};

enum class ProvisionedVerdict : std::uint8_t {
    matched,     // the frame this helm sent: PCR 15 is final, renew
    unverified,  // another helm's frame: hull's word is taken, renew
    mismatched,  // not the frame this helm sent: counted, nothing done
};

[[nodiscard]] auto to_string(ProvisionedVerdict v) noexcept -> const char*;

struct KvmProvisionerStats {
    std::uint64_t boots_begun{0};    // frames written (each advanced the epoch)
    std::uint64_t boot_failures{0};  // begin_host_boot() or the encoding failed
    std::uint64_t provisioned{0};    // PROVISIONED events, any verdict
    std::uint64_t mismatches{0};
};

class KvmProvisioner {
public:
    // `store`, `anchor` and `layouts` may be null: without a store and an
    // anchor no frame can be written (every boot fails and is counted);
    // without layouts the frame has none. None is owned; all outlive it.
    KvmProvisioner(KvmProvisionerConfig config, SealedStore* store, StoreAnchor* anchor,
                   const ServiceVmLayoutKeeper* layouts, EthernetMailbox& mailbox);

    // Begins the host boot once hull has asked (see above). Call on every
    // pass of helm's loop.
    auto step() -> void;
    // hull's PROVISIONED event.
    auto on_provisioned(const mailbox::Provisioned& p) -> ProvisionedVerdict;

    // The frame this helm wrote, once it has.
    [[nodiscard]] auto frame() const noexcept -> const std::optional<proto::Provisioning>& {
        return _frame;
    }
    // The last failure of begin_host_boot(), for helm's log.
    [[nodiscard]] auto last_failure() const noexcept -> const std::optional<BootStateFailure>& {
        return _failure;
    }
    [[nodiscard]] auto stats() const noexcept -> const KvmProvisionerStats& { return _stats; }

private:
    KvmProvisionerConfig _config;
    SealedStore* _store;
    StoreAnchor* _anchor;
    const ServiceVmLayoutKeeper* _layouts;
    EthernetMailbox* _mailbox;
    std::optional<proto::Provisioning> _frame;
    std::array<std::byte, 32> _sha256{};
    std::optional<BootStateFailure> _failure;
    KvmProvisionerStats _stats;
};

// UnenrolledMailbox: hull's mailbox while helm enrolls (task 13e). On
// `kvm` hull asks for its frame as soon as it has promoted this guest, but
// an unenrolled helm first enrolls with kythira metal, which can take
// minutes (or wait for an operator), and only then builds its daemon and
// the mailbox KvmProvisioner feeds. Meanwhile this mailbox, on its own
// connection, answers every provision_request "unprovisioned", so hull
// runs with server ID 0 (no command, no service VM, no tenant) and asks
// again every few seconds, and sends helm's heartbeat, so the helm
// supervisor does not fence a guest that is only enrolling. Every slot
// hull sends is dropped: a hull with no server ID sends only its own
// events, and they say nothing helm needs before it is enrolled.
//
// The owner closes the connection once enrolled. The daemon's mailbox is a
// new connection, on which hull starts its transfer over (HelmFrameFetch)
// and is given the frame: the late frame of Requirement 12.4, with no
// reboot.
//
// step() runs on one thread: the owner's while it enrolls.
class UnenrolledMailbox {
public:
    // `link` outlives the mailbox. `clock` stands in for the steady clock
    // in tests.
    explicit UnenrolledMailbox(
        FrameLink& link, std::chrono::milliseconds heartbeat = EthernetMailbox::default_heartbeat,
        std::function<EthernetMailbox::Clock::time_point()> clock = {});

    // Handles what hull sent and sends a heartbeat when one is due.
    auto step() -> void;

    [[nodiscard]] auto fd() const noexcept -> int { return _mailbox.fd(); }
    [[nodiscard]] auto stats() const -> EthernetMailboxStats { return _mailbox.stats(); }
    // Slots hull sent that were dropped.
    [[nodiscard]] auto dropped() const noexcept -> std::uint64_t { return _dropped; }

private:
    std::uint64_t _dropped{0};
    EthernetMailbox _mailbox;
};

}  // namespace ak::helm
