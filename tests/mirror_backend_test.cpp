// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/khold-block-service/ task 19: oar-blk's mirror
// backend. Writes go to both ends and complete when both have; reads go to
// the source; a write in flight when the mirror starts reaches the target
// too; overlapping writes keep their order on each end; cut-over and stop
// destroy the end that goes and finish what waited on it in the next
// poll(); an end that cannot free space takes discards as zeros.

#define BOOST_TEST_MODULE mirror_backend_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "oar/blk/mirror_backend.hpp"
#include "test_support.hpp"

namespace {

namespace blk = ak::oar::blk;
namespace utf = boost::unit_test;
using Bytes = std::vector<std::byte>;
using blk::BackendError;
using blk::BackendResult;

constexpr std::size_t volume_bytes = 8U << 20U;

// An end whose operations wait until the test completes them (or finish
// at once when `sync`). Writes take effect when they complete, so the
// order of completion is the order on the "disk".
class FakeEnd final : public blk::BlockBackend {
public:
    struct Pending {
        enum class Kind : std::uint8_t {
            read,
            write,
            flush,
            discard,
            zeroes
        } kind;
        std::uint64_t offset;
        std::span<std::byte> out;
        Bytes in;
        std::uint64_t length;
        blk::BackendCompletion done;
    };

    FakeEnd(bool trim, bool* destroyed = nullptr, std::size_t size = volume_bytes)
        : data(size), _trim{trim}, _destroyed{destroyed} {}
    FakeEnd(const FakeEnd&) = delete;
    auto operator=(const FakeEnd&) -> FakeEnd& = delete;
    FakeEnd(FakeEnd&&) = delete;
    auto operator=(FakeEnd&&) -> FakeEnd& = delete;
    ~FakeEnd() override {
        if (_destroyed != nullptr) {
            *_destroyed = true;
        }
    }

    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override { return data.size(); }
    auto submit_read(std::uint64_t offset, std::span<std::byte> out, blk::BackendCompletion done)
        -> void override {
        add({Pending::Kind::read, offset, out, {}, out.size(), std::move(done)});
    }
    auto submit_write(std::uint64_t offset, std::span<const std::byte> in,
                      blk::BackendCompletion done) -> void override {
        add({Pending::Kind::write,
             offset,
             {},
             Bytes(in.begin(), in.end()),
             in.size(),
             std::move(done)});
    }
    auto submit_flush(blk::BackendCompletion done) -> void override {
        add({Pending::Kind::flush, 0, {}, {}, 0, std::move(done)});
    }
    [[nodiscard]] auto supports_trim() const noexcept -> bool override { return _trim; }
    auto submit_discard(std::uint64_t offset, std::uint64_t length, blk::BackendCompletion done)
        -> void override {
        add({Pending::Kind::discard, offset, {}, {}, length, std::move(done)});
    }
    auto submit_write_zeroes(std::uint64_t offset, std::uint64_t length,
                             blk::BackendCompletion done) -> void override {
        add({Pending::Kind::zeroes, offset, {}, {}, length, std::move(done)});
    }

    // Completes the i-th pending operation.
    auto complete(std::size_t i = 0, BackendResult r = {}) -> void {
        BOOST_TEST_REQUIRE(i < pending.size());
        auto p = std::move(pending[i]);
        pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(i));
        run(p, r);
    }
    auto complete_all() -> void {
        while (!pending.empty()) {
            complete(0);
        }
    }

    bool sync{false};
    BackendResult fail_with{};  // a sync end's result
    Bytes data;
    std::deque<Pending> pending;
    std::size_t submitted{0};
    std::size_t writes{0};

private:
    auto add(Pending p) -> void {
        ++submitted;
        if (p.kind == Pending::Kind::write) {
            ++writes;
        }
        if (sync) {
            run(p, fail_with);
            return;
        }
        pending.push_back(std::move(p));
    }
    auto run(Pending& p, BackendResult r) -> void {
        if (r) {
            switch (p.kind) {
                case Pending::Kind::read:
                    std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(p.offset), p.out.size(),
                                p.out.begin());
                    break;
                case Pending::Kind::write:
                    std::ranges::copy(p.in, data.begin() + static_cast<std::ptrdiff_t>(p.offset));
                    break;
                case Pending::Kind::discard:
                case Pending::Kind::zeroes:
                    std::fill_n(data.begin() + static_cast<std::ptrdiff_t>(p.offset), p.length,
                                std::byte{0});
                    break;
                case Pending::Kind::flush:
                    break;
            }
        }
        p.done(r);
    }

    bool _trim;
    bool* _destroyed;
};

auto pattern(std::uint8_t tag, std::size_t n) -> Bytes {
    Bytes b(n);
    for (std::size_t i = 0; i < n; ++i) {
        b[i] = static_cast<std::byte>(tag + i);
    }
    return b;
}

struct Rig {
    FakeEnd* source{nullptr};
    FakeEnd* target{nullptr};
    bool source_gone{false};
    bool target_gone{false};
    std::unique_ptr<blk::MirrorBackend> m;

    explicit Rig(bool trim = false, bool target_trim = false) {
        auto s = std::make_unique<FakeEnd>(trim, &source_gone);
        source = s.get();
        m = blk::MirrorBackend::create(std::move(s), trim);
        BOOST_TEST_REQUIRE(m != nullptr);
        _target_trim = target_trim;
    }
    auto mirror() -> void {
        auto t = std::make_unique<FakeEnd>(_target_trim, &target_gone);
        target = t.get();
        BOOST_TEST_REQUIRE(m->add_target(std::move(t)));
        BOOST_TEST(m->mirroring());
    }

private:
    bool _target_trim{false};
};

// Where a completion's result lands.
struct Result {
    std::optional<BackendResult> r;
    auto cb() -> blk::BackendCompletion {
        return [this](BackendResult x) { r = x; };
    }
    [[nodiscard]] auto ok() const -> bool { return r.has_value() && r->has_value(); }
};

}  // namespace

BOOST_AUTO_TEST_CASE(single_passes_through, *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    const auto d = pattern(1, 4096);
    Result w;
    rig.m->submit_write(4096, d, w.cb());
    BOOST_TEST(!w.r.has_value());
    rig.source->complete();
    BOOST_TEST(w.ok());
    Bytes out(4096);
    Result r;
    rig.m->submit_read(4096, out, r.cb());
    rig.source->complete();
    BOOST_TEST(r.ok());
    BOOST_TEST((out == d));
    BOOST_TEST(rig.m->size_bytes() == volume_bytes);
    BOOST_TEST(rig.m->wake_fd() >= 0);
    BOOST_TEST(!rig.m->supports_trim());
    Result trim;
    rig.m->submit_discard(0, 4096, trim.cb());  // the function never offers it
    BOOST_TEST((trim.r.has_value() && !trim.r->has_value()));
}

BOOST_AUTO_TEST_CASE(writes_go_to_both_reads_to_the_source,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    rig.mirror();
    const auto d = pattern(2, 8192);
    Result w;
    rig.m->submit_write(0, d, w.cb());
    BOOST_TEST(rig.source->pending.size() == 1U);
    BOOST_TEST(rig.target->pending.size() == 1U);
    rig.source->complete();
    BOOST_TEST(!w.r.has_value());  // the target has not yet
    rig.target->complete();
    BOOST_TEST(w.ok());
    BOOST_TEST((Bytes(rig.target->data.begin(), rig.target->data.begin() + 8192) == d));
    Bytes out(8192);
    Result r;
    rig.m->submit_read(0, out, r.cb());
    BOOST_TEST(rig.source->pending.size() == 1U);
    BOOST_TEST(rig.target->pending.empty());
    rig.source->complete();
    BOOST_TEST(r.ok());
    Result f;
    rig.m->submit_flush(f.cb());
    rig.source->complete();
    BOOST_TEST(!f.r.has_value());
    rig.target->complete();
    BOOST_TEST(f.ok());
    BOOST_TEST(rig.m->counters().mirrored == 2U);
}

BOOST_AUTO_TEST_CASE(either_end_failing_fails_the_write,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    rig.mirror();
    Result w;
    const auto d = pattern(3, 4096);
    rig.m->submit_write(0, d, w.cb());
    rig.target->complete(0, std::unexpected(BackendError::io));
    BOOST_TEST(!w.r.has_value());  // waits for the source too
    rig.source->complete();
    BOOST_TEST_REQUIRE(w.r.has_value());
    BOOST_TEST((!w.r->has_value() && w.r->error() == BackendError::io));
}

BOOST_AUTO_TEST_CASE(a_write_in_flight_at_the_start_reaches_the_target,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    const auto d = pattern(4, 4096);
    Result w;
    rig.m->submit_write(12288, d, w.cb());
    Bytes out(4096);
    Result r;
    rig.m->submit_read(0, out, r.cb());  // a read stays with the source
    rig.mirror();
    BOOST_TEST(rig.target->pending.size() == 1U);
    BOOST_TEST(rig.m->counters().resent == 1U);
    rig.source->complete_all();
    BOOST_TEST(!w.r.has_value());
    BOOST_TEST(r.ok());
    rig.target->complete();
    BOOST_TEST(w.ok());
    BOOST_TEST((Bytes(rig.target->data.begin() + 12288, rig.target->data.begin() + 16384) == d));
}

BOOST_AUTO_TEST_CASE(overlapping_writes_keep_their_order_on_each_end,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    rig.mirror();
    const auto a = pattern(10, 8192);
    const auto b = pattern(20, 4096);
    const auto c = pattern(30, 4096);
    Result wa;
    Result wb;
    Result wc;
    rig.m->submit_write(0, a, wa.cb());      // blocks 0-1
    rig.m->submit_write(4096, b, wb.cb());   // block 1: waits for a
    rig.m->submit_write(16384, c, wc.cb());  // elsewhere: goes at once
    BOOST_TEST(rig.source->pending.size() == 2U);
    BOOST_TEST(rig.target->pending.size() == 2U);
    BOOST_TEST(rig.m->counters().ordered == 2U);  // b, once per end
    // The target finishes c, then a; only then does b go there.
    rig.target->complete(1);
    rig.target->complete(0);
    BOOST_TEST(rig.target->pending.size() == 1U);
    rig.target->complete();
    rig.source->complete(0);                       // a
    BOOST_TEST(rig.source->pending.size() == 2U);  // c, then b
    rig.source->complete_all();
    BOOST_TEST((wa.ok() && wb.ok() && wc.ok()));
    // Both ends hold a then b over block 1.
    BOOST_TEST((rig.source->data == rig.target->data));
    BOOST_TEST((Bytes(rig.source->data.begin() + 4096, rig.source->data.begin() + 8192) == b));
}

BOOST_AUTO_TEST_CASE(cut_over_reads_again_from_the_target,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    rig.mirror();
    const auto d = pattern(5, 4096);
    Result w;
    rig.m->submit_write(0, d, w.cb());
    rig.target->complete();  // on the target; the source never answers
    rig.target->data[8192] = std::byte{0x77};
    Bytes out(4096);
    Result r;
    rig.m->submit_read(8192, out, r.cb());
    FakeEnd* const old_target = rig.target;
    rig.m->cut_over();
    BOOST_TEST(rig.source_gone);
    BOOST_TEST(!rig.m->mirroring());
    BOOST_TEST((&rig.m->source() == old_target));
    BOOST_TEST(!w.r.has_value());  // never inside the call
    BOOST_TEST(!r.r.has_value());
    BOOST_TEST(rig.m->poll());  // the read is in flight again
    BOOST_TEST(w.ok());
    BOOST_TEST(rig.m->counters().reread == 1U);
    old_target->complete();
    BOOST_TEST(r.ok());
    BOOST_TEST(std::to_integer<int>(out[0]) == 0x77);
    BOOST_TEST(!rig.m->poll());
    // From here on writes go to the one end left.
    Result w2;
    rig.m->submit_write(0, d, w2.cb());
    old_target->complete();
    BOOST_TEST(w2.ok());
}

BOOST_AUTO_TEST_CASE(a_stop_keeps_the_source_alone, *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    rig.mirror();
    const auto d = pattern(6, 4096);
    Result w;
    rig.m->submit_write(0, d, w.cb());
    rig.source->complete();
    rig.m->drop_target();
    BOOST_TEST(rig.target_gone);
    BOOST_TEST(!rig.m->mirroring());
    BOOST_TEST(!w.r.has_value());
    static_cast<void>(rig.m->poll());
    BOOST_TEST(w.ok());
    rig.m->cut_over();  // nothing to cut over to
    BOOST_TEST(!rig.source_gone);
}

BOOST_AUTO_TEST_CASE(an_end_without_trim_takes_zeros,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    // A khold source (trim) mirrored to a hold target (none).
    Rig rig{true, false};
    rig.mirror();
    std::ranges::fill(rig.target->data, std::byte{0xAA});
    const std::uint64_t len = (2 * blk::zero_piece_bytes) + 4096;
    Result d;
    rig.m->submit_discard(4096, len, d.cb());
    BOOST_TEST(rig.source->pending.size() == 1U);  // one discard
    BOOST_TEST(rig.target->writes == 1U);          // the first piece
    rig.source->complete();
    rig.target->complete();
    rig.target->complete();
    BOOST_TEST(!d.r.has_value());
    rig.target->complete();
    BOOST_TEST(d.ok());
    BOOST_TEST(rig.target->writes == 3U);
    BOOST_TEST(std::to_integer<int>(rig.target->data[4095]) == 0xAA);
    BOOST_TEST(std::ranges::all_of(std::span{rig.target->data}.subspan(4096, len),
                                   [](std::byte x) { return x == std::byte{0}; }));
    BOOST_TEST(std::to_integer<int>(rig.target->data[4096 + len]) == 0xAA);
    BOOST_TEST(rig.m->counters().zero_filled == 1U);
}

BOOST_AUTO_TEST_CASE(a_synchronous_zero_fill_does_not_recurse,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig{true, false};
    rig.mirror();
    rig.target->sync = true;
    Result z;
    rig.m->submit_write_zeroes(0, volume_bytes, z.cb());
    rig.source->complete();
    BOOST_TEST(z.ok());
    BOOST_TEST(rig.target->writes == volume_bytes / blk::zero_piece_bytes);
    // A failed piece fails the operation and stops the fill.
    rig.target->fail_with = std::unexpected(BackendError::io);
    const auto before = rig.target->writes;
    Result z2;
    rig.m->submit_write_zeroes(0, volume_bytes, z2.cb());
    rig.source->complete();
    BOOST_TEST_REQUIRE(z2.r.has_value());
    BOOST_TEST(!z2.r->has_value());
    BOOST_TEST(rig.target->writes == before + 1);
}

BOOST_AUTO_TEST_CASE(refuses_a_second_or_smaller_target,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    BOOST_TEST(!rig.m->add_target(nullptr));
    BOOST_TEST(!rig.m->add_target(std::make_unique<FakeEnd>(false, nullptr, volume_bytes / 2)));
    BOOST_TEST(!rig.m->mirroring());
    rig.mirror();
    BOOST_TEST(!rig.m->add_target(std::make_unique<FakeEnd>(false)));
    BOOST_TEST(blk::MirrorBackend::create(nullptr, false) == nullptr);
}

BOOST_AUTO_TEST_CASE(a_synchronous_mirror_completes_inside_submit,
                     *utf::timeout(ak::test::unit_timeout_seconds)) {
    Rig rig;
    rig.source->sync = true;
    rig.mirror();
    rig.target->sync = true;
    const auto d = pattern(7, 4096);
    Result w;
    rig.m->submit_write(0, d, w.cb());
    BOOST_TEST(w.ok());
    BOOST_TEST((rig.source->data == rig.target->data));
    BOOST_TEST(!rig.m->poll());
}
