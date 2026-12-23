// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// PersistentMap: an immutable hash array mapped trie (32-way, path
// copying) for the network role's per-VNI stream tables
// (.kiro/specs/fleet-scale-networking/ design "Persistent tables", task 6).
//
// A VNI of a million NICs cannot be copied for every delta, yet forwarding
// must see a delta whole or not at all. A PersistentMap is a value: copying
// one copies a pointer, and set() or erase() on a copy rebuilds only the
// nodes on the path to the changed key (at most 13 for a 64-bit hash), so a
// delta of k records costs O(k log32 n) new nodes and every earlier copy
// still reads exactly what it read before. The role builds a new VniState
// from the old one record by record and swaps one pointer when the delta is
// whole.
//
// Layout (the CHAMP variant of Bagwell's HAMT): a node holds a bitmap of
// the 5-bit hash slices that end in an entry here and a bitmap of those
// that continue in a child, with the entries and children packed in slice
// order. Below the hash's last bit, keys whose 64-bit hashes are equal
// share a collision node searched linearly. An erase that leaves a child
// holding one entry and no children pulls the entry up, so a map's shape
// depends only on its keys and not on its history.
//
// Hashes come from Hash (PersistentHash by default, which mixes integers
// and byte arrays with splitmix64). Keys come from the controller's signed
// frames, not from traffic, so no keyed hash is needed against collision
// floods; a collision costs a linear scan, never correctness.
//
// Nodes are shared between threads through std::shared_ptr's atomic count;
// a map value itself is not safe to assign from two threads at once.

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace ak::oar::net {

namespace detail {

[[nodiscard]] constexpr auto splitmix64(std::uint64_t x) noexcept -> std::uint64_t {
    x += 0x9E37'79B9'7F4A'7C15ULL;
    x = (x ^ (x >> 30U)) * 0xBF58'476D'1CE4'E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D0'49BB'1331'11EBULL;
    return x ^ (x >> 31U);
}

[[nodiscard]] inline auto hash_bytes(std::span<const std::byte> b) noexcept -> std::uint64_t {
    std::uint64_t h = splitmix64(b.size());
    std::size_t i = 0;
    for (; i + 8 <= b.size(); i += 8) {
        std::uint64_t w = 0;
        for (std::size_t j = 0; j < 8; ++j) {
            w |= static_cast<std::uint64_t>(b[i + j]) << (8U * j);
        }
        h = splitmix64(h ^ w);
    }
    if (i < b.size()) {
        std::uint64_t w = 0;
        for (std::size_t j = 0; i + j < b.size(); ++j) {
            w |= static_cast<std::uint64_t>(b[i + j]) << (8U * j);
        }
        h = splitmix64(h ^ w ^ 0xFFU);
    }
    return h;
}

}  // namespace detail

// The default hash: integers and enums by value, std::array<std::byte, N>
// and std::vector<std::byte> by their bytes.
template<class K> struct PersistentHash;

template<class K>
requires std::is_integral_v<K> || std::is_enum_v<K>
struct PersistentHash<K> {
    auto operator()(K k) const noexcept -> std::uint64_t {
        return detail::splitmix64(static_cast<std::uint64_t>(k));
    }
};

template<std::size_t N> struct PersistentHash<std::array<std::byte, N>> {
    auto operator()(const std::array<std::byte, N>& k) const noexcept -> std::uint64_t {
        return detail::hash_bytes(k);
    }
};

template<> struct PersistentHash<std::vector<std::byte>> {
    auto operator()(const std::vector<std::byte>& k) const noexcept -> std::uint64_t {
        return detail::hash_bytes(k);
    }
};

template<class K, class V, class Hash = PersistentHash<K>> class PersistentMap {
public:
    PersistentMap() = default;

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _size; }
    [[nodiscard]] auto empty() const noexcept -> bool { return _size == 0; }

    // The value held for `key`, or null. Valid while this map (or any copy
    // sharing the node) lives.
    [[nodiscard]] auto find(const K& key) const -> const V* {
        const Node* n = _root.get();
        const std::uint64_t h = Hash{}(key);
        for (unsigned shift = 0; n != nullptr; shift += bits) {
            if (shift >= hash_bits) {
                for (const Entry& e : n->data) {
                    if (e.first == key) {
                        return &e.second;
                    }
                }
                return nullptr;
            }
            const std::uint32_t bit = slice_bit(h, shift);
            if ((n->datamap & bit) != 0) {
                const Entry& e = n->data[index(n->datamap, bit)];
                return e.first == key ? &e.second : nullptr;
            }
            if ((n->nodemap & bit) == 0) {
                return nullptr;
            }
            n = n->children[index(n->nodemap, bit)].get();
        }
        return nullptr;
    }
    [[nodiscard]] auto contains(const K& key) const -> bool { return find(key) != nullptr; }

    // Puts `value` under `key` in this map, replacing any value there.
    // Other copies are untouched. True if the key is new.
    auto set(const K& key, V value) -> bool {
        bool added = false;
        _root = insert(_root.get(), key, Hash{}(key), std::move(value), 0, added);
        if (added) {
            ++_size;
        }
        return added;
    }
    // Removes `key` from this map; false if it was not there.
    auto erase(const K& key) -> bool {
        if (_root == nullptr) {
            return false;
        }
        bool removed = false;
        NodePtr next = remove(_root, key, Hash{}(key), 0, removed);
        if (!removed) {
            return false;
        }
        _root = std::move(next);
        if (--_size == 0) {
            _root.reset();
        }
        return true;
    }

    // Calls fn(key, value) for every entry, in no particular order (the
    // same order for maps with the same keys). Stops early if fn returns
    // false, when it returns bool.
    template<class Fn> auto for_each(Fn&& fn) const -> void {
        if (_root != nullptr) {
            static_cast<void>(walk(*_root, fn));
        }
    }

    // Whether two maps share their root: same contents for certain, cheaply.
    [[nodiscard]] auto same_as(const PersistentMap& other) const noexcept -> bool {
        return _root == other._root;
    }

private:
    static constexpr unsigned bits = 5;
    static constexpr unsigned hash_bits = 64;

    using Entry = std::pair<K, V>;
    struct Node;
    using NodePtr = std::shared_ptr<const Node>;
    struct Node {
        std::uint32_t datamap{0};
        std::uint32_t nodemap{0};
        std::vector<Entry> data;  // slice order; every entry at collision depth
        std::vector<NodePtr> children;
    };

    [[nodiscard]] static constexpr auto slice_bit(std::uint64_t h, unsigned shift) noexcept
        -> std::uint32_t {
        return std::uint32_t{1} << static_cast<unsigned>((h >> shift) & 31U);
    }
    [[nodiscard]] static constexpr auto index(std::uint32_t map, std::uint32_t bit) noexcept
        -> std::size_t {
        return static_cast<std::size_t>(std::popcount(map & (bit - 1)));
    }

    // A node holding two entries whose keys differ, from `shift` down.
    static auto pair(Entry a, std::uint64_t ha, Entry b, std::uint64_t hb, unsigned shift)
        -> NodePtr {
        auto n = std::make_shared<Node>();
        if (shift >= hash_bits) {
            n->data.push_back(std::move(a));
            n->data.push_back(std::move(b));
            return n;
        }
        const std::uint32_t ba = slice_bit(ha, shift);
        const std::uint32_t bb = slice_bit(hb, shift);
        if (ba == bb) {
            n->nodemap = ba;
            n->children.push_back(pair(std::move(a), ha, std::move(b), hb, shift + bits));
            return n;
        }
        n->datamap = ba | bb;
        if (ba < bb) {
            n->data.push_back(std::move(a));
            n->data.push_back(std::move(b));
        } else {
            n->data.push_back(std::move(b));
            n->data.push_back(std::move(a));
        }
        return n;
    }

    static auto insert(const Node* n, const K& key, std::uint64_t h, V value, unsigned shift,
                       bool& added) -> NodePtr {
        if (n == nullptr) {
            auto fresh = std::make_shared<Node>();
            if (shift >= hash_bits) {
                fresh->data.emplace_back(key, std::move(value));
            } else {
                fresh->datamap = slice_bit(h, shift);
                fresh->data.emplace_back(key, std::move(value));
            }
            added = true;
            return fresh;
        }
        auto next = std::make_shared<Node>(*n);
        if (shift >= hash_bits) {
            for (Entry& e : next->data) {
                if (e.first == key) {
                    e.second = std::move(value);
                    return next;
                }
            }
            next->data.emplace_back(key, std::move(value));
            added = true;
            return next;
        }
        const std::uint32_t bit = slice_bit(h, shift);
        if ((n->datamap & bit) != 0) {
            const std::size_t at = index(n->datamap, bit);
            if (n->data[at].first == key) {
                next->data[at].second = std::move(value);
                return next;
            }
            Entry old = std::move(next->data[at]);
            const std::uint64_t old_hash = Hash{}(old.first);
            next->data.erase(next->data.begin() + static_cast<std::ptrdiff_t>(at));
            next->datamap &= ~bit;
            const std::size_t child_at = index(next->nodemap, bit);
            next->nodemap |= bit;
            next->children.insert(
                next->children.begin() + static_cast<std::ptrdiff_t>(child_at),
                pair(std::move(old), old_hash, Entry{key, std::move(value)}, h, shift + bits));
            added = true;
            return next;
        }
        if ((n->nodemap & bit) != 0) {
            const std::size_t at = index(n->nodemap, bit);
            next->children[at] =
                insert(n->children[at].get(), key, h, std::move(value), shift + bits, added);
            return next;
        }
        const std::size_t at = index(n->datamap, bit);
        next->datamap |= bit;
        next->data.insert(next->data.begin() + static_cast<std::ptrdiff_t>(at),
                          Entry{key, std::move(value)});
        added = true;
        return next;
    }

    // The node without `key`; `n` itself (unchanged) if it was not there.
    static auto remove(const NodePtr& n, const K& key, std::uint64_t h, unsigned shift,
                       bool& removed) -> NodePtr {
        if (shift >= hash_bits) {
            for (std::size_t i = 0; i < n->data.size(); ++i) {
                if (n->data[i].first == key) {
                    auto next = std::make_shared<Node>(*n);
                    next->data.erase(next->data.begin() + static_cast<std::ptrdiff_t>(i));
                    removed = true;
                    return next;
                }
            }
            return n;
        }
        const std::uint32_t bit = slice_bit(h, shift);
        if ((n->datamap & bit) != 0) {
            const std::size_t at = index(n->datamap, bit);
            if (!(n->data[at].first == key)) {
                return n;
            }
            auto next = std::make_shared<Node>(*n);
            next->data.erase(next->data.begin() + static_cast<std::ptrdiff_t>(at));
            next->datamap &= ~bit;
            removed = true;
            return next;
        }
        if ((n->nodemap & bit) == 0) {
            return n;
        }
        const std::size_t at = index(n->nodemap, bit);
        NodePtr child = remove(n->children[at], key, h, shift + bits, removed);
        if (!removed) {
            return n;
        }
        auto next = std::make_shared<Node>(*n);
        if (child->children.empty() && child->data.size() <= 1) {
            // Pull a lone entry up (or drop an empty child), so the shape
            // depends only on the keys.
            next->children.erase(next->children.begin() + static_cast<std::ptrdiff_t>(at));
            next->nodemap &= ~bit;
            if (child->data.size() == 1) {
                const std::size_t data_at = index(next->datamap, bit);
                next->datamap |= bit;
                next->data.insert(next->data.begin() + static_cast<std::ptrdiff_t>(data_at),
                                  child->data.front());
            }
        } else {
            next->children[at] = std::move(child);
        }
        return next;
    }

    template<class Fn> static auto walk(const Node& n, Fn& fn) -> bool {
        for (const Entry& e : n.data) {
            if constexpr (std::is_same_v<std::invoke_result_t<Fn&, const K&, const V&>, bool>) {
                if (!fn(e.first, e.second)) {
                    return false;
                }
            } else {
                fn(e.first, e.second);
            }
        }
        for (const NodePtr& c : n.children) {
            if (!walk(*c, fn)) {
                return false;
            }
        }
        return true;
    }

    NodePtr _root;
    std::size_t _size{0};
};

}  // namespace ak::oar::net
