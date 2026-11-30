// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Batch signatures: one Ed25519 signature over a Merkle root of many
// per-server frames, each frame carrying the root, its leaf index and its
// proof (kythira .kiro/specs/ec2-controller-scale/ Requirement 2, design
// "Batch signing").
//
// The controller's signer collects the per-server frames its data-node
// leader commits (InstanceMetadata, VolumeLayout, VtepCredential, MapEntry
// lookup records), closes a batch at 4,096 frames or 20 ms, signs the root
// once with KMS and appends a trailer to each frame. The signer's rate then
// no longer caps how fast the fleet can be told things. Mailbox envelopes
// stay singly signed: a 256-byte slot has no room for a proof.
//
// Tree:
//   leaf_i = SHA-256(0x00 | frame_i bytes up to the trailer)
//   node   = SHA-256(0x01 | left | right)
//   A level with an odd number of nodes pairs its last node with itself,
//   so every leaf of a batch of n frames has a proof of exactly
//   depth = ceil(log2(n)) hashes (0 for a batch of one, where the root is
//   the leaf), and the leaf index's bits say at each level whether the
//   sibling is on the left (bit set) or the right (bit clear). The design
//   first said "odd node promoted"; a promoted node has no sibling at that
//   level, so a verifier holding only the index and the depth could not
//   tell which levels to skip. Pairing with itself keeps the trailer's
//   fields as designed and makes the walk unambiguous. Its known
//   consequence (a batch [a, b, c] has the same root as [a, b, c, c]) lets
//   nobody forge anything: the extra leaf is a copy of a signed frame.
//   The 0x00 / 0x01 prefixes keep a leaf from being read as a node.
//
// Trailer layout (little-endian, 100 + 32 x depth bytes):
//   0x00  batch_root  [32]
//   0x20  leaf_index  u16  below 2^depth
//   0x22  depth       u8   at most max_batch_depth (12: 4,096 leaves)
//   0x23  reserved    u8   zero
//   0x24  proof       depth x [32], from the leaf's level upward
//   then  signature   [64] Ed25519 over batch_signed_message(key_id, root)
//
// The signed message is the 11 ASCII bytes "ak batch v1", the frame's
// key_id (u16, little-endian) and the root: 45 bytes. Binding the key ID
// stops a root signed under one key from being presented under another,
// and the label keeps a batch signature from being read as a signature
// over any other frame.
//
// Each frame format says for itself which form a frame uses (its version
// field or a flag bit) and where its trailer starts; this header only
// knows the trailer. Like the rest of src/proto/ it never signs or
// verifies a signature: the receiver supplies SHA-256 (a callable taking
// the parts to hash in order) and its own Ed25519 verifier. A receiver
// that accepts a frame in batch form checks, in order: the trailer
// decodes, the proof walks from the frame's leaf to batch_root, and the
// signature verifies over batch_signed_message under the frame's key_id.
// A frame signed singly stays valid; verify_signed_frame accepts either.

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"

namespace ak::proto {

inline constexpr std::size_t batch_hash_size = 32;
inline constexpr std::size_t max_batch_depth = 12;
inline constexpr std::size_t max_batch_leaves = std::size_t{1} << max_batch_depth;      // 4,096
inline constexpr std::size_t batch_trailer_fixed_size = 0x24 + ed25519_signature_size;  // 100
inline constexpr std::size_t max_batch_trailer_size =
    batch_trailer_fixed_size + (max_batch_depth * batch_hash_size);  // 484
inline constexpr std::string_view batch_signature_label = "ak batch v1";
inline constexpr std::size_t batch_signed_message_size =
    batch_signature_label.size() + sizeof(KeyId) + batch_hash_size;  // 45
static_assert(batch_signed_message_size == 45);

inline constexpr std::byte batch_leaf_prefix{0x00};
inline constexpr std::byte batch_node_prefix{0x01};

using BatchHash = std::array<std::byte, batch_hash_size>;
using Ed25519Signature = std::array<std::byte, ed25519_signature_size>;

// SHA-256 over `parts` concatenated in order. Receivers wrap their own
// implementation (OpenSSL's EVP_sha256 in antikythera).
template<class H>
concept BatchHasher =
    requires(const H& h, std::initializer_list<std::span<const std::byte>> parts) {
        { h(parts) } -> std::convertible_to<BatchHash>;
    };

struct BatchTrailer {
    BatchHash root{};
    std::uint16_t leaf_index{0};
    std::vector<BatchHash> proof;  // depth = proof.size()
    Ed25519Signature signature{};

    friend auto operator==(const BatchTrailer&, const BatchTrailer&) -> bool = default;
};

// Which form a frame was signed in.
enum class SignatureForm : std::uint8_t {
    single,  // a 64-byte Ed25519 signature over the frame's signed bytes
    batch,   // a BatchTrailer
};

[[nodiscard]] inline constexpr auto batch_trailer_size(std::size_t depth) noexcept -> std::size_t {
    return batch_trailer_fixed_size + (depth * batch_hash_size);
}

// The depth of every proof in a batch of `leaves` frames: ceil(log2(n)).
// 0 for an empty batch or a batch of one.
[[nodiscard]] inline constexpr auto batch_depth(std::size_t leaves) noexcept -> std::size_t {
    std::size_t depth = 0;
    while ((std::size_t{1} << depth) < leaves) {
        ++depth;
    }
    return depth;
}

namespace detail {

[[nodiscard]] inline auto check_batch_trailer(const BatchTrailer& t) noexcept
    -> std::expected<void, DecodeError> {
    if (t.proof.size() > max_batch_depth) {
        return std::unexpected(DecodeError::bad_batch_proof);
    }
    if (t.leaf_index >= (std::size_t{1} << t.proof.size())) {
        return std::unexpected(DecodeError::bad_batch_proof);
    }
    return {};
}

}  // namespace detail

// Decodes a trailer that fills `bytes` exactly. The depth byte fixes the
// length, so a frame format that knows where its trailer starts passes the
// rest of the frame here.
[[nodiscard]] inline auto decode_batch_trailer(std::span<const std::byte> bytes)
    -> std::expected<BatchTrailer, DecodeError> {
    wire::Reader r{bytes};
    auto root = r.bytes(batch_hash_size);
    auto leaf_index = r.le16();
    auto depth = r.u8();
    auto reserved = r.u8();
    if (!root || !leaf_index || !depth || !reserved) {
        return std::unexpected(DecodeError::truncated);
    }
    if (*reserved != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (*depth > max_batch_depth) {
        return std::unexpected(DecodeError::bad_batch_proof);
    }
    const std::size_t want = batch_trailer_size(*depth) - 0x24;
    if (r.remaining() < want) {
        return std::unexpected(DecodeError::truncated);
    }
    if (r.remaining() > want) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    BatchTrailer out{.root = {}, .leaf_index = *leaf_index, .proof = {}, .signature = {}};
    std::ranges::copy(*root, out.root.begin());
    out.proof.resize(*depth);
    for (auto& h : out.proof) {
        // Length was checked above; these reads cannot fail.
        std::ranges::copy(r.bytes(batch_hash_size).value_or(std::span<const std::byte>{}),
                          h.begin());
    }
    std::ranges::copy(r.bytes(ed25519_signature_size).value_or(std::span<const std::byte>{}),
                      out.signature.begin());
    if (auto ok = detail::check_batch_trailer(out); !ok) {
        return std::unexpected(ok.error());
    }
    return out;
}

// Appends the encoded trailer to `out`, enforcing every rule
// decode_batch_trailer checks.
[[nodiscard]] inline auto encode_batch_trailer(const BatchTrailer& t, std::vector<std::byte>& out)
    -> std::expected<void, DecodeError> {
    if (auto ok = detail::check_batch_trailer(t); !ok) {
        return std::unexpected(ok.error());
    }
    out.reserve(out.size() + batch_trailer_size(t.proof.size()));
    wire::Writer w{out};
    w.bytes(t.root);
    w.le16(t.leaf_index);
    w.u8(static_cast<std::uint8_t>(t.proof.size()));
    w.u8(0);
    for (const auto& h : t.proof) {
        w.bytes(h);
    }
    w.bytes(t.signature);
    return {};
}

// The 45 bytes a batch signature covers.
[[nodiscard]] inline auto batch_signed_message(KeyId key_id, const BatchHash& root)
    -> std::array<std::byte, batch_signed_message_size> {
    std::array<std::byte, batch_signed_message_size> out{};
    std::size_t at = 0;
    for (const char c : batch_signature_label) {
        out[at++] = static_cast<std::byte>(c);
    }
    out[at++] = static_cast<std::byte>(key_id & 0xFFU);
    out[at++] = static_cast<std::byte>(key_id >> 8U);
    std::ranges::copy(root, out.begin() + static_cast<std::ptrdiff_t>(at));
    return out;
}

template<BatchHasher H>
[[nodiscard]] auto batch_leaf_hash(const H& hash, std::span<const std::byte> frame) -> BatchHash {
    const std::array<std::byte, 1> prefix{batch_leaf_prefix};
    return hash({std::span<const std::byte>{prefix}, frame});
}

template<BatchHasher H>
[[nodiscard]] auto batch_node_hash(const H& hash, const BatchHash& left, const BatchHash& right)
    -> BatchHash {
    const std::array<std::byte, 1> prefix{batch_node_prefix};
    return hash({std::span<const std::byte>{prefix}, std::span<const std::byte>{left},
                 std::span<const std::byte>{right}});
}

// The root a proof leads to from `leaf`. The caller compares it with the
// trailer's batch_root (proof_reaches_root does both).
template<BatchHasher H>
[[nodiscard]] auto batch_root_from_proof(const H& hash, const BatchHash& leaf,
                                         std::uint16_t leaf_index, std::span<const BatchHash> proof)
    -> BatchHash {
    BatchHash node = leaf;
    for (std::size_t level = 0; level < proof.size(); ++level) {
        const bool right_child = ((leaf_index >> level) & 1U) != 0;
        node = right_child ? batch_node_hash(hash, proof[level], node)
                           : batch_node_hash(hash, node, proof[level]);
    }
    return node;
}

// Whether `trailer`'s proof leads from `frame` (the bytes before the
// trailer) to its batch_root. Constant time is not needed: the root is
// public.
template<BatchHasher H>
[[nodiscard]] auto proof_reaches_root(const H& hash, std::span<const std::byte> frame,
                                      const BatchTrailer& trailer) -> bool {
    if (!detail::check_batch_trailer(trailer)) {
        return false;
    }
    return batch_root_from_proof(hash, batch_leaf_hash(hash, frame), trailer.leaf_index,
                                 trailer.proof) == trailer.root;
}

// An Ed25519 verifier: (message, signature, key_id) -> verified.
template<class V>
concept BatchSignatureVerifier =
    requires(const V& v, std::span<const std::byte> message,
             std::span<const std::byte, ed25519_signature_size> sig, KeyId key_id) {
        { v(message, sig, key_id) } -> std::convertible_to<bool>;
    };

// Verifies a frame in either form. `signed_bytes` are the frame's bytes up
// to its signature (single) or its trailer (batch); `tail` is the rest of
// the frame: the 64-byte signature or the encoded trailer.
template<BatchHasher H, BatchSignatureVerifier V>
[[nodiscard]] auto verify_signed_frame(const H& hash, const V& verify, SignatureForm form,
                                       std::span<const std::byte> signed_bytes,
                                       std::span<const std::byte> tail, KeyId key_id) -> bool {
    if (key_id == no_key_id) {
        return false;
    }
    if (form == SignatureForm::single) {
        if (tail.size() != ed25519_signature_size) {
            return false;
        }
        return verify(signed_bytes, tail.first<ed25519_signature_size>(), key_id);
    }
    auto trailer = decode_batch_trailer(tail);
    if (!trailer || !proof_reaches_root(hash, signed_bytes, *trailer)) {
        return false;
    }
    const auto message = batch_signed_message(key_id, trailer->root);
    return verify(std::span<const std::byte>{message},
                  std::span<const std::byte, ed25519_signature_size>{trailer->signature}, key_id);
}

// The controller's side: builds the tree over one batch's leaf hashes and
// hands out each leaf's proof. kythira's signer worker does this; it lives
// here so both sides share one definition of the tree, and the tests and
// vectors use it.
template<BatchHasher H> class BatchTree {
public:
    // `leaves` holds 1 to max_batch_leaves leaf hashes (batch_leaf_hash of
    // each frame), in leaf-index order.
    [[nodiscard]] static auto build(const H& hash, std::vector<BatchHash> leaves)
        -> std::expected<BatchTree, DecodeError> {
        if (leaves.empty() || leaves.size() > max_batch_leaves) {
            return std::unexpected(DecodeError::bad_batch_proof);
        }
        BatchTree tree;
        tree._levels.push_back(std::move(leaves));
        while (tree._levels.back().size() > 1) {
            const auto& below = tree._levels.back();
            std::vector<BatchHash> up;
            up.reserve((below.size() + 1) / 2);
            for (std::size_t i = 0; i < below.size(); i += 2) {
                const auto& left = below[i];
                const auto& right = i + 1 < below.size() ? below[i + 1] : below[i];
                up.push_back(batch_node_hash(hash, left, right));
            }
            tree._levels.push_back(std::move(up));
        }
        return tree;
    }

    [[nodiscard]] auto root() const -> const BatchHash& { return _levels.back().front(); }
    [[nodiscard]] auto leaves() const noexcept -> std::size_t { return _levels.front().size(); }
    [[nodiscard]] auto depth() const noexcept -> std::size_t { return _levels.size() - 1; }

    // The proof for leaf `index` (below leaves()), from the leaf upward.
    [[nodiscard]] auto proof(std::size_t index) const -> std::vector<BatchHash> {
        std::vector<BatchHash> out;
        out.reserve(depth());
        for (std::size_t level = 0; level + 1 < _levels.size(); ++level) {
            const auto& nodes = _levels[level];
            const std::size_t sibling = index ^ 1U;
            out.push_back(sibling < nodes.size() ? nodes[sibling] : nodes[index]);
            index >>= 1U;
        }
        return out;
    }

    // The trailer for leaf `index`, given the signature over
    // batch_signed_message(key_id, root()).
    [[nodiscard]] auto trailer(std::size_t index, const Ed25519Signature& signature) const
        -> BatchTrailer {
        return BatchTrailer{.root = root(),
                            .leaf_index = static_cast<std::uint16_t>(index),
                            .proof = proof(index),
                            .signature = signature};
    }

private:
    BatchTree() = default;
    std::vector<std::vector<BatchHash>> _levels;  // [0] leaves, back() the root
};

}  // namespace ak::proto
