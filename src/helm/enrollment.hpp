// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// helm's enrollment state (.kiro/specs/server-provisioning/ design "helm
// states", task 2):
//
//   unenrolled       holds nothing; the host stays in reset and helm
//                    accepts no envelope, frame or key record (1.1)
//   enrolling        an attestation and TLS key exist; enrollment replies
//                    only
//   enrolled         a server ID and certificate: everything helm accepts
//   decommissioning  a decommission in progress, and nothing else
//
// Every transition is an event; next_state() is the whole table, and
// any pair it does not list is refused with the state left as it was:
//
//   unenrolled       begin            -> enrolling
//   enrolling        complete(id)     -> enrolled
//   enrolling        abort            -> unenrolled
//   enrolled         renew            -> enrolled
//   enrolled         decommission     -> decommissioning
//   decommissioning  decommissioned   -> unenrolled
//
// The state is kept in the sealed store (`helm.enrollment`):
//
//   0  magic u32 ('AKEN') | 4  version u16 (1) | 6  state u8 | 7  reserved u8
//   8  server_id u64 (non-zero exactly when enrolled or decommissioning)
//
// A store that opened rolled back keeps it: decommission erases the store,
// so no older copy can bring back an enrollment that was taken away.
//
// Not thread-safe: helm's loop thread owns it.

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "helm/sealed_store.hpp"

namespace ak::helm {

inline constexpr std::string_view enrollment_object = "helm.enrollment";
inline constexpr std::uint32_t enrollment_magic = 0x4E45'4B41;  // "AKEN" as LE bytes
inline constexpr std::uint16_t enrollment_version = 1;
inline constexpr std::size_t enrollment_record_size = 16;

enum class EnrollmentState : std::uint8_t {
    unenrolled = 1,
    enrolling = 2,
    enrolled = 3,
    decommissioning = 4,
};

enum class EnrollmentEvent : std::uint8_t {
    begin = 1,
    complete = 2,
    abort = 3,
    renew = 4,
    decommission = 5,
    decommissioned = 6,
};

enum class EnrollmentError : std::uint8_t {
    illegal_transition,  // not in the table: the state is unchanged
    zero_server_id,      // complete without a server ID
    store_failed,        // the new state could not be kept: unchanged
    corrupt,             // the stored record does not decode
};

[[nodiscard]] auto to_string(EnrollmentState s) noexcept -> const char*;
[[nodiscard]] auto to_string(EnrollmentEvent e) noexcept -> const char*;
[[nodiscard]] auto to_string(EnrollmentError e) noexcept -> const char*;

// The transition table above; empty for a pair it does not list.
[[nodiscard]] auto next_state(EnrollmentState from, EnrollmentEvent event) noexcept
    -> std::optional<EnrollmentState>;

struct EnrollmentRecord {
    EnrollmentState state{EnrollmentState::unenrolled};
    std::uint64_t server_id{0};
    friend auto operator==(const EnrollmentRecord&, const EnrollmentRecord&) -> bool = default;
};

[[nodiscard]] auto encode_enrollment(const EnrollmentRecord& r)
    -> std::expected<std::vector<std::byte>, EnrollmentError>;
[[nodiscard]] auto decode_enrollment(std::span<const std::byte> bytes)
    -> std::expected<EnrollmentRecord, EnrollmentError>;

class Enrollment {
public:
    // `store` may be null (the state then lives in memory only). Not owned.
    explicit Enrollment(SealedStore* store) noexcept : _store{store} {}

    // Reads the stored state; none stored is unenrolled. A corrupt record
    // leaves helm unenrolled and is reported.
    auto load() -> std::expected<void, EnrollmentError>;
    // Applies `event` (`server_id` for complete), keeping the new state
    // before it takes effect.
    auto apply(EnrollmentEvent event, std::uint64_t server_id = 0)
        -> std::expected<EnrollmentState, EnrollmentError>;

    [[nodiscard]] auto state() const noexcept -> EnrollmentState { return _record.state; }
    [[nodiscard]] auto server_id() const noexcept -> std::uint64_t { return _record.server_id; }
    [[nodiscard]] auto enrolled() const noexcept -> bool {
        return _record.state == EnrollmentState::enrolled;
    }

private:
    SealedStore* _store;
    EnrollmentRecord _record;
};

}  // namespace ak::helm
