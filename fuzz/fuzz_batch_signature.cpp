// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the batch trailer decoder and the proof walk (kythira
// ec2-controller-scale Requirement 2). Whatever decodes must re-encode to
// identical bytes, carry at most 12 proof hashes and an index inside its
// depth. The first input byte splits the rest into a frame and a trailer,
// and verify_signed_frame runs on them with a stand-in hash (no crypto is
// linked into ak::proto) and a verifier that accepts every signature: it
// must accept only when the proof really walks to the root, and must never
// read past either span.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <span>

#include "proto/batch_signature.hpp"

namespace {

namespace proto = ak::proto;

// Not a cryptographic hash: FNV-1a spread over 32 bytes. Enough to make
// every input byte matter to the result.
struct StandInHash {
    auto operator()(std::initializer_list<std::span<const std::byte>> parts) const
        -> proto::BatchHash {
        std::uint64_t h = 0xcbf2'9ce4'8422'2325ULL;
        for (const auto& p : parts) {
            for (const auto b : p) {
                h = (h ^ std::to_integer<std::uint64_t>(b)) * 0x0000'0100'0000'01b3ULL;
            }
        }
        proto::BatchHash out{};
        for (std::size_t i = 0; i < out.size(); ++i) {
            h = (h ^ i) * 0x0000'0100'0000'01b3ULL;
            out[i] = static_cast<std::byte>(h >> 56U);
        }
        return out;
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): libFuzzer's byte API
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};

    if (auto t = proto::decode_batch_trailer(bytes); t) {
        std::vector<std::byte> again;
        if (!proto::encode_batch_trailer(*t, again) || !std::ranges::equal(again, bytes) ||
            t->proof.size() > proto::max_batch_depth ||
            t->leaf_index >= (std::size_t{1} << t->proof.size())) {
            std::abort();
        }
    }

    if (bytes.empty()) {
        return 0;
    }
    const std::size_t split =
        std::min<std::size_t>(std::to_integer<std::size_t>(bytes[0]), bytes.size() - 1);
    const auto frame = bytes.subspan(1, split);
    const auto tail = bytes.subspan(1 + split);
    const StandInHash hash;
    const auto accept_all = [](auto /*message*/, auto /*signature*/, auto /*key_id*/) {
        return true;
    };
    const bool ok =
        proto::verify_signed_frame(hash, accept_all, proto::SignatureForm::batch, frame, tail, 1);
    auto t = proto::decode_batch_trailer(tail);
    const bool expect = t && proto::batch_root_from_proof(hash, proto::batch_leaf_hash(hash, frame),
                                                          t->leaf_index, t->proof) == t->root;
    if (ok != expect) {
        std::abort();
    }
    return 0;
}
