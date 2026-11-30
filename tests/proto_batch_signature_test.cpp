// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/ec2-controller-scale/ Requirement 2, design "Batch
// signing": the batch trailer codec, the Merkle tree both sides share,
// verification of a frame in either form, and signing vectors 100-101.

#define BOOST_TEST_MODULE proto_batch_signature_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <vector>

#include <openssl/evp.h>

#include "ed25519_test_support.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/batch_signature.hpp"
#include "proto/test_vectors.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace vec = ak::proto::vectors;
using ak::test::from_hex;
using ak::test::TestSigner;
using proto::DecodeError;

namespace {

struct Sha256 {
    auto operator()(std::initializer_list<std::span<const std::byte>> parts) const
        -> proto::BatchHash {
        proto::BatchHash out{};
        const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(),
                                                                          &EVP_MD_CTX_free};
        unsigned len = 0;
        bool ok = ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1;
        for (const auto& p : parts) {
            ok = ok && EVP_DigestUpdate(ctx.get(), p.data(), p.size()) == 1;
        }
        ok = ok &&
             EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(out.data()), &len) ==
                 1 &&
             len == out.size();
        if (!ok) {
            throw std::runtime_error("sha256 failed");
        }
        return out;
    }
};
static_assert(proto::BatchHasher<Sha256>);

auto to_hex(std::span<const std::byte> b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string s;
    for (auto x : b) {
        const auto v = std::to_integer<unsigned>(x);
        s.push_back(digits[v >> 4U]);
        s.push_back(digits[v & 0xFU]);
    }
    return s;
}

// Frames for a batch: frame i is "frame-<i>" padded with i bytes of 0xA5,
// so lengths differ.
auto frames(std::size_t n) -> std::vector<std::vector<std::byte>> {
    std::vector<std::vector<std::byte>> out;
    for (std::size_t i = 0; i < n; ++i) {
        std::vector<std::byte> f;
        for (char c : "frame-" + std::to_string(i)) {
            f.push_back(static_cast<std::byte>(c));
        }
        f.insert(f.end(), i, std::byte{0xA5});
        out.push_back(std::move(f));
    }
    return out;
}

auto tree_over(const std::vector<std::vector<std::byte>>& fs) -> proto::BatchTree<Sha256> {
    std::vector<proto::BatchHash> leaves;
    for (const auto& f : fs) {
        leaves.push_back(proto::batch_leaf_hash(Sha256{}, f));
    }
    auto t = proto::BatchTree<Sha256>::build(Sha256{}, std::move(leaves));
    BOOST_REQUIRE(t.has_value());
    return std::move(*t);
}

auto verifier() -> ak::hull::SignatureVerifier {
    const std::array keys{ak::test::controller_key(1, vec::key1_public),
                          ak::test::controller_key(2, vec::key2_public)};
    auto v = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(v.has_value());
    return std::move(*v);
}

auto verify_with(const ak::hull::SignatureVerifier& v) {
    return [&v](std::span<const std::byte> message,
                std::span<const std::byte, proto::ed25519_signature_size> sig,
                proto::KeyId key_id) { return v.verify(message, sig, key_id).has_value(); };
}

// A batch-signed frame: its bytes and its encoded trailer.
struct Signed {
    std::vector<std::byte> frame;
    std::vector<std::byte> tail;
};

auto sign_batch(const std::vector<std::vector<std::byte>>& fs, const TestSigner& signer,
                proto::KeyId key_id) -> std::vector<Signed> {
    const auto tree = tree_over(fs);
    const auto message = proto::batch_signed_message(key_id, tree.root());
    const auto sig = signer.sign(message);
    std::vector<Signed> out;
    for (std::size_t i = 0; i < fs.size(); ++i) {
        Signed s{.frame = fs[i], .tail = {}};
        BOOST_REQUIRE(proto::encode_batch_trailer(tree.trailer(i, sig), s.tail).has_value());
        out.push_back(std::move(s));
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(batch_signature, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(signed_message_layout) {
    proto::BatchHash root{};
    root.fill(std::byte{0x77});
    const auto m = proto::batch_signed_message(0x0102, root);
    BOOST_TEST(m.size() == 45U);
    BOOST_TEST(std::string(reinterpret_cast<const char*>(m.data()), 11) == "ak batch v1");
    BOOST_TEST(std::to_integer<int>(m[11]) == 0x02);  // key_id little-endian
    BOOST_TEST(std::to_integer<int>(m[12]) == 0x01);
    BOOST_TEST(std::to_integer<int>(m[13]) == 0x77);
    BOOST_TEST(std::to_integer<int>(m[44]) == 0x77);
}

BOOST_AUTO_TEST_CASE(depth_is_ceil_log2) {
    BOOST_TEST(proto::batch_depth(1) == 0U);
    BOOST_TEST(proto::batch_depth(2) == 1U);
    BOOST_TEST(proto::batch_depth(3) == 2U);
    BOOST_TEST(proto::batch_depth(4) == 2U);
    BOOST_TEST(proto::batch_depth(5) == 3U);
    BOOST_TEST(proto::batch_depth(4096) == 12U);
    BOOST_TEST(proto::batch_trailer_size(0) == 100U);
    BOOST_TEST(proto::batch_trailer_size(12) == 484U);
    for (std::size_t n : {1U, 2U, 3U, 5U, 7U, 8U, 9U, 33U}) {
        BOOST_TEST(tree_over(frames(n)).depth() == proto::batch_depth(n));
    }
}

BOOST_AUTO_TEST_CASE(single_leaf_root_is_the_leaf) {
    const auto fs = frames(1);
    const auto tree = tree_over(fs);
    BOOST_TEST(tree.root() == proto::batch_leaf_hash(Sha256{}, fs[0]));
    BOOST_TEST(tree.proof(0).empty());
}

BOOST_AUTO_TEST_CASE(every_leaf_reaches_the_root_for_every_size) {
    for (std::size_t n = 1; n <= 70; ++n) {
        const auto fs = frames(n);
        const auto tree = tree_over(fs);
        for (std::size_t i = 0; i < n; ++i) {
            const auto t = tree.trailer(i, {});
            BOOST_TEST_REQUIRE(proto::proof_reaches_root(Sha256{}, fs[i], t),
                               "n=" << n << " i=" << i);
            // Another leaf's frame never reaches the root through this proof.
            const auto& other = fs[(i + 1) % n];
            if (n > 1) {
                BOOST_TEST(!proto::proof_reaches_root(Sha256{}, other, t));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(odd_level_pairs_last_node_with_itself) {
    const auto fs = frames(3);
    const auto tree = tree_over(fs);
    const Sha256 h;
    const auto l0 = proto::batch_leaf_hash(h, fs[0]);
    const auto l1 = proto::batch_leaf_hash(h, fs[1]);
    const auto l2 = proto::batch_leaf_hash(h, fs[2]);
    const auto n01 = proto::batch_node_hash(h, l0, l1);
    const auto n22 = proto::batch_node_hash(h, l2, l2);
    BOOST_TEST(tree.root() == proto::batch_node_hash(h, n01, n22));
    const auto p = tree.proof(2);
    BOOST_TEST_REQUIRE(p.size() == 2U);
    BOOST_TEST(p[0] == l2);
    BOOST_TEST(p[1] == n01);
}

BOOST_AUTO_TEST_CASE(leaf_and_node_hashes_are_separated) {
    // A node's 64 child bytes presented as a frame must not hash to the
    // node: the leaf prefix differs.
    const auto fs = frames(2);
    const Sha256 h;
    const auto l0 = proto::batch_leaf_hash(h, fs[0]);
    const auto l1 = proto::batch_leaf_hash(h, fs[1]);
    std::vector<std::byte> joined(l0.begin(), l0.end());
    joined.insert(joined.end(), l1.begin(), l1.end());
    BOOST_TEST(proto::batch_leaf_hash(h, joined) != proto::batch_node_hash(h, l0, l1));
}

BOOST_AUTO_TEST_CASE(trailer_round_trips) {
    const auto fs = frames(9);
    const auto tree = tree_over(fs);
    proto::Ed25519Signature sig{};
    sig.fill(std::byte{0x5A});
    for (std::size_t i = 0; i < fs.size(); ++i) {
        const auto t = tree.trailer(i, sig);
        std::vector<std::byte> bytes;
        BOOST_REQUIRE(proto::encode_batch_trailer(t, bytes).has_value());
        BOOST_TEST(bytes.size() == proto::batch_trailer_size(4));
        auto back = proto::decode_batch_trailer(bytes);
        BOOST_TEST_REQUIRE(back.has_value());
        BOOST_TEST((*back == t));
    }
}

BOOST_AUTO_TEST_CASE(trailer_decode_is_strict) {
    const auto tree = tree_over(frames(4));
    std::vector<std::byte> good;
    BOOST_REQUIRE(proto::encode_batch_trailer(tree.trailer(3, {}), good).has_value());

    auto truncated = good;
    truncated.pop_back();
    BOOST_TEST((proto::decode_batch_trailer(truncated).error() == DecodeError::truncated));
    BOOST_TEST((proto::decode_batch_trailer(std::span{good}.first(0x23)).error() ==
                DecodeError::truncated));

    auto trailing = good;
    trailing.push_back(std::byte{0});
    BOOST_TEST((proto::decode_batch_trailer(trailing).error() == DecodeError::trailing_bytes));

    auto reserved = good;
    reserved[0x23] = std::byte{1};
    BOOST_TEST((proto::decode_batch_trailer(reserved).error() == DecodeError::reserved_not_zero));

    auto deep = good;
    deep[0x22] = std::byte{13};
    BOOST_TEST((proto::decode_batch_trailer(deep).error() == DecodeError::bad_batch_proof));

    // Index 4 does not fit a depth-2 proof.
    auto index = good;
    index[0x20] = std::byte{4};
    BOOST_TEST((proto::decode_batch_trailer(index).error() == DecodeError::bad_batch_proof));

    proto::BatchTrailer bad{.root = {}, .leaf_index = 1, .proof = {}, .signature = {}};
    std::vector<std::byte> sink;
    BOOST_TEST((proto::encode_batch_trailer(bad, sink).error() == DecodeError::bad_batch_proof));
}

BOOST_AUTO_TEST_CASE(build_refuses_empty_and_oversized_batches) {
    BOOST_TEST(
        (proto::BatchTree<Sha256>::build(Sha256{}, {}).error() == DecodeError::bad_batch_proof));
    const auto oversized = proto::BatchTree<Sha256>::build(
        Sha256{}, std::vector<proto::BatchHash>(proto::max_batch_leaves + 1));
    BOOST_TEST((oversized.error() == DecodeError::bad_batch_proof));
    std::vector<proto::BatchHash> full(proto::max_batch_leaves);
    for (std::size_t i = 0; i < full.size(); ++i) {
        full[i][0] = static_cast<std::byte>(i & 0xFFU);
        full[i][1] = static_cast<std::byte>(i >> 8U);
    }
    auto t = proto::BatchTree<Sha256>::build(Sha256{}, full);
    BOOST_TEST_REQUIRE(t.has_value());
    BOOST_TEST(t->depth() == proto::max_batch_depth);
    const std::size_t last = proto::max_batch_leaves - 1;
    BOOST_TEST(proto::batch_root_from_proof(Sha256{}, full[last], static_cast<std::uint16_t>(last),
                                            t->proof(last)) == t->root());
}

BOOST_AUTO_TEST_CASE(verify_accepts_either_form) {
    const auto v = verifier();
    const TestSigner signer{vec::key1_secret};
    const auto fs = frames(5);
    for (const auto& s : sign_batch(fs, signer, 1)) {
        BOOST_TEST(proto::verify_signed_frame(Sha256{}, verify_with(v), proto::SignatureForm::batch,
                                              s.frame, s.tail, 1));
    }
    // A singly signed frame stays valid.
    const auto single = signer.sign(fs[0]);
    BOOST_TEST(proto::verify_signed_frame(Sha256{}, verify_with(v), proto::SignatureForm::single,
                                          fs[0], single, 1));
    // ...but not read as the other form.
    BOOST_TEST(!proto::verify_signed_frame(Sha256{}, verify_with(v), proto::SignatureForm::batch,
                                           fs[0], single, 1));
}

BOOST_AUTO_TEST_CASE(verify_refuses_tampering) {
    const auto v = verifier();
    const auto fs = frames(6);
    const auto batch = sign_batch(fs, TestSigner{vec::key1_secret}, 1);
    const auto ok = [&](const Signed& s, proto::KeyId key_id) {
        return proto::verify_signed_frame(Sha256{}, verify_with(v), proto::SignatureForm::batch,
                                          s.frame, s.tail, key_id);
    };
    BOOST_TEST(ok(batch[2], 1));

    // Under another key ID (key 2 exists, but did not sign this root).
    BOOST_TEST(!ok(batch[2], 2));
    BOOST_TEST(!ok(batch[2], proto::no_key_id));

    // Every byte of the frame, root, index, proof and signature matters.
    for (std::size_t i = 0; i < batch[2].frame.size(); ++i) {
        auto s = batch[2];
        s.frame[i] ^= std::byte{1};
        BOOST_TEST(!ok(s, 1));
    }
    for (std::size_t i = 0; i < batch[2].tail.size(); ++i) {
        if (i == 0x22) {
            continue;  // depth: a change makes the length wrong (refused below)
        }
        auto s = batch[2];
        s.tail[i] ^= std::byte{1};
        BOOST_TEST(!ok(s, 1), "tail byte " << i);
    }
    auto shallow = batch[2];
    shallow.tail[0x22] = std::byte{2};
    BOOST_TEST(!ok(shallow, 1));

    // One frame's trailer on another frame.
    auto swapped = batch[2];
    swapped.tail = batch[3].tail;
    BOOST_TEST(!ok(swapped, 1));
}

BOOST_AUTO_TEST_CASE(vector100_batch_reproduces_and_verifies) {
    // Three frames, so the last leaf is paired with itself.
    const std::vector<std::vector<std::byte>> fs{from_hex(vec::batch100_frame0),
                                                 from_hex(vec::batch100_frame1),
                                                 from_hex(vec::batch100_frame2)};
    const auto tree = tree_over(fs);
    BOOST_TEST(to_hex(tree.root()) == vec::batch100_root);
    const auto message = proto::batch_signed_message(vec::batch100_key_id, tree.root());
    const auto sig = TestSigner{vec::key1_secret}.sign(message);
    BOOST_TEST(to_hex(sig) == vec::batch100_signature);

    std::vector<std::byte> tail2;
    BOOST_REQUIRE(proto::encode_batch_trailer(tree.trailer(2, sig), tail2).has_value());
    BOOST_TEST(to_hex(tail2) == vec::batch100_trailer2);

    const auto v = verifier();
    for (std::size_t i = 0; i < fs.size(); ++i) {
        std::vector<std::byte> tail;
        BOOST_REQUIRE(proto::encode_batch_trailer(tree.trailer(i, sig), tail).has_value());
        BOOST_TEST(proto::verify_signed_frame(Sha256{}, verify_with(v), proto::SignatureForm::batch,
                                              fs[i], tail, vec::batch100_key_id));
    }
}

BOOST_AUTO_TEST_CASE(vector101_single_leaf_batch) {
    const auto frame = from_hex(vec::batch101_frame);
    const auto tree = tree_over({frame});
    BOOST_TEST(to_hex(tree.root()) == vec::batch101_root);
    const auto sig = TestSigner{vec::key2_secret}.sign(
        proto::batch_signed_message(vec::batch101_key_id, tree.root()));
    std::vector<std::byte> tail;
    BOOST_REQUIRE(proto::encode_batch_trailer(tree.trailer(0, sig), tail).has_value());
    BOOST_TEST(to_hex(tail) == vec::batch101_trailer);
    const auto v = verifier();
    BOOST_TEST(proto::verify_signed_frame(Sha256{}, verify_with(v), proto::SignatureForm::batch,
                                          frame, tail, vec::batch101_key_id));
}

BOOST_AUTO_TEST_SUITE_END()
