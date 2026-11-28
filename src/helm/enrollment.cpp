// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/enrollment.hpp"

#include "common/wire.hpp"

namespace ak::helm {

namespace {

auto known(EnrollmentState s) noexcept -> bool {
    return s >= EnrollmentState::unenrolled && s <= EnrollmentState::decommissioning;
}

// A server ID exactly while helm has one.
auto holds_id(EnrollmentState s) noexcept -> bool {
    return s == EnrollmentState::enrolled || s == EnrollmentState::decommissioning;
}

}  // namespace

auto to_string(EnrollmentState s) noexcept -> const char* {
    switch (s) {
        case EnrollmentState::unenrolled:
            return "unenrolled";
        case EnrollmentState::enrolling:
            return "enrolling";
        case EnrollmentState::enrolled:
            return "enrolled";
        case EnrollmentState::decommissioning:
            return "decommissioning";
    }
    return "unknown";
}

auto to_string(EnrollmentEvent e) noexcept -> const char* {
    switch (e) {
        case EnrollmentEvent::begin:
            return "begin";
        case EnrollmentEvent::complete:
            return "complete";
        case EnrollmentEvent::abort:
            return "abort";
        case EnrollmentEvent::renew:
            return "renew";
        case EnrollmentEvent::decommission:
            return "decommission";
        case EnrollmentEvent::decommissioned:
            return "decommissioned";
    }
    return "unknown";
}

auto to_string(EnrollmentError e) noexcept -> const char* {
    switch (e) {
        case EnrollmentError::illegal_transition:
            return "illegal transition";
        case EnrollmentError::zero_server_id:
            return "zero server id";
        case EnrollmentError::store_failed:
            return "store failed";
        case EnrollmentError::corrupt:
            return "corrupt";
    }
    return "unknown";
}

auto next_state(EnrollmentState from, EnrollmentEvent event) noexcept
    -> std::optional<EnrollmentState> {
    using enum EnrollmentState;
    switch (event) {
        case EnrollmentEvent::begin:
            return from == unenrolled ? std::optional{enrolling} : std::nullopt;
        case EnrollmentEvent::complete:
            return from == enrolling ? std::optional{enrolled} : std::nullopt;
        case EnrollmentEvent::abort:
            return from == enrolling ? std::optional{unenrolled} : std::nullopt;
        case EnrollmentEvent::renew:
            return from == enrolled ? std::optional{enrolled} : std::nullopt;
        case EnrollmentEvent::decommission:
            return from == enrolled ? std::optional{decommissioning} : std::nullopt;
        case EnrollmentEvent::decommissioned:
            return from == decommissioning ? std::optional{unenrolled} : std::nullopt;
    }
    return std::nullopt;
}

auto encode_enrollment(const EnrollmentRecord& r)
    -> std::expected<std::vector<std::byte>, EnrollmentError> {
    if (!known(r.state) || holds_id(r.state) != (r.server_id != 0)) {
        return std::unexpected(EnrollmentError::corrupt);
    }
    std::vector<std::byte> out;
    out.reserve(enrollment_record_size);
    wire::Writer w{out};
    w.le32(enrollment_magic);
    w.le16(enrollment_version);
    w.u8(static_cast<std::uint8_t>(r.state));
    w.u8(0);
    w.le64(r.server_id);
    return out;
}

auto decode_enrollment(std::span<const std::byte> bytes)
    -> std::expected<EnrollmentRecord, EnrollmentError> {
    if (bytes.size() != enrollment_record_size) {
        return std::unexpected(EnrollmentError::corrupt);
    }
    wire::Reader r{bytes};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    EnrollmentRecord rec;
    rec.state = static_cast<EnrollmentState>(r.u8().value_or(0));
    const auto reserved = r.u8().value_or(1);
    rec.server_id = r.le64().value_or(0);
    if (magic != enrollment_magic || version != enrollment_version || reserved != 0 ||
        !known(rec.state) || holds_id(rec.state) != (rec.server_id != 0)) {
        return std::unexpected(EnrollmentError::corrupt);
    }
    return rec;
}

auto Enrollment::load() -> std::expected<void, EnrollmentError> {
    _record = {};
    if (_store == nullptr) {
        return {};
    }
    const auto bytes = _store->get(enrollment_object);
    if (!bytes) {
        return std::unexpected(EnrollmentError::store_failed);
    }
    if (!*bytes) {
        return {};
    }
    const auto rec = decode_enrollment(**bytes);
    if (!rec) {
        return std::unexpected(rec.error());
    }
    _record = *rec;
    return {};
}

auto Enrollment::apply(EnrollmentEvent event, std::uint64_t server_id)
    -> std::expected<EnrollmentState, EnrollmentError> {
    const auto next = next_state(_record.state, event);
    if (!next) {
        return std::unexpected(EnrollmentError::illegal_transition);
    }
    EnrollmentRecord rec{.state = *next, .server_id = _record.server_id};
    if (event == EnrollmentEvent::complete) {
        if (server_id == 0) {
            return std::unexpected(EnrollmentError::zero_server_id);
        }
        rec.server_id = server_id;
    }
    if (!holds_id(rec.state)) {
        rec.server_id = 0;
    }
    if (_store != nullptr) {
        const auto bytes = encode_enrollment(rec);
        if (!bytes || !_store->put(enrollment_object, *bytes)) {
            return std::unexpected(EnrollmentError::store_failed);
        }
    }
    _record = rec;
    return rec.state;
}

}  // namespace ak::helm
