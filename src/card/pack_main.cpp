// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-card-pack: writes a card image (proto/card_image.hpp; .kiro/specs/
// bluefield2-control-card/ task 5) from its parts. card/build-image.sh
// runs it last, after the root, its dm-verity tree and the two signed
// UKIs exist; the release pipeline then signs a HostImage descriptor of
// kind `card` over the output.
//
// Usage: ak-card-pack --uki-a FILE --uki-b FILE --root FILE
//                     --hash-offset BYTES --root-hash HEX [--debug]
//                     --out FILE
//
// The output is checked by decoding it again before it is renamed into
// place, so a malformed image never appears under --out.

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "proto/card_image.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;

namespace {

[[noreturn]] auto die(const std::string& what) -> void {
    std::fprintf(stderr, "ak-card-pack: %s\n", what.c_str());
    std::exit(1);
}

auto read_all(const fs::path& p) -> std::vector<std::byte> {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        die("cannot read " + p.string());
    }
    std::vector<char> raw{std::istreambuf_iterator<char>{in}, {}};
    std::vector<std::byte> out(raw.size());
    std::ranges::transform(raw, out.begin(), [](char c) { return static_cast<std::byte>(c); });
    return out;
}

auto hex_digit(char c) -> std::optional<unsigned> {
    if (c >= '0' && c <= '9') {
        return static_cast<unsigned>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<unsigned>(c - 'a' + 10);
    }
    return std::nullopt;
}

auto parse_root_hash(std::string_view hex) -> proto::VerityRootHash {
    proto::VerityRootHash out{};
    if (hex.size() != out.size() * 2) {
        die("--root-hash must be 64 lowercase hex digits");
    }
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto hi = hex_digit(hex[2 * i]);
        const auto lo = hex_digit(hex[2 * i + 1]);
        if (!hi || !lo) {
            die("--root-hash must be 64 lowercase hex digits");
        }
        out[i] = static_cast<std::byte>((*hi << 4) | *lo);
    }
    return out;
}

auto parse_u64(const std::string& s) -> std::uint64_t {
    std::size_t used = 0;
    unsigned long long v = 0;
    try {
        v = std::stoull(s, &used, 10);
    } catch (const std::exception&) {
        used = 0;
    }
    if (used != s.size() || s.empty() || s.front() == '-') {
        die("not a byte count: " + s);
    }
    return v;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::optional<fs::path> uki_a, uki_b, root, out;
    std::optional<std::uint64_t> hash_offset;
    std::optional<proto::VerityRootHash> root_hash;
    bool debug = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a{argv[i]};
        auto value = [&]() -> std::string {
            if (i + 1 >= argc) {
                die("missing value for " + std::string{a});
            }
            return argv[++i];
        };
        if (a == "--uki-a") {
            uki_a = value();
        } else if (a == "--uki-b") {
            uki_b = value();
        } else if (a == "--root") {
            root = value();
        } else if (a == "--out") {
            out = value();
        } else if (a == "--hash-offset") {
            hash_offset = parse_u64(value());
        } else if (a == "--root-hash") {
            root_hash = parse_root_hash(value());
        } else if (a == "--debug") {
            debug = true;
        } else {
            die("unknown argument " + std::string{a});
        }
    }
    if (!uki_a || !uki_b || !root || !out || !hash_offset || !root_hash) {
        die("usage: ak-card-pack --uki-a FILE --uki-b FILE --root FILE --hash-offset BYTES "
            "--root-hash HEX [--debug] --out FILE");
    }
    const auto a = read_all(*uki_a);
    const auto b = read_all(*uki_b);
    const auto r = read_all(*root);
    proto::CardImageHeader h{.flags = debug ? proto::card_image_debug : std::uint16_t{0},
                             .uki_a_size = a.size(),
                             .uki_b_size = b.size(),
                             .root_size = r.size(),
                             .hash_offset = *hash_offset,
                             .root_hash = *root_hash};
    auto image = proto::encode_card_image_header(h);
    if (!image) {
        die("the parts do not make a card image (" +
            std::to_string(static_cast<int>(image.error())) + ")");
    }
    image->insert(image->end(), a.begin(), a.end());
    image->insert(image->end(), b.begin(), b.end());
    image->insert(image->end(), r.begin(), r.end());
    if (!proto::decode_card_image(*image)) {
        die("the packed image does not decode");
    }
    const auto tmp = fs::path{out->string() + ".tmp"};
    {
        std::ofstream f{tmp, std::ios::binary | std::ios::trunc};
        f.write(reinterpret_cast<const char*>(image->data()),
                static_cast<std::streamsize>(image->size()));
        f.flush();
        if (!f) {
            die("cannot write " + tmp.string());
        }
    }
    fs::rename(tmp, *out);
    std::printf("%s: %zu bytes%s\n", out->c_str(), image->size(), debug ? " (debug)" : "");
    return 0;
}
