// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-model-profile: builds an unsigned model profile from a model
// directory (.kiro/specs/host-model-profiles/ task 4, design "Build and
// release").
//
//   ak-model-profile --release N --key-id K MODEL-DIR OUT-DIR
//
// MODEL-DIR is models/<name>/ (the model's name is its last component):
// hull.conf (required), helm.conf and card-init.conf (each optional).
// Each section is checked with the reader that will read it (hull.conf
// with hull's own parser, the card lines with ak-card-init's), so a
// release never signs a profile hull would refuse at boot. N is the
// release's image_version, K the image key ID the profile will be
// signed under.
//
// Writes OUT-DIR/profile.unsigned (zero signature), which
// `ak-image-sign --signed-bytes profile OUT-DIR` hands the signer and
// `ak-image-sign --image-keys KEYS --sig-profile FILE OUT-DIR` signs and
// checks. An existing file with other bytes is never overwritten.

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "hull/image_sign.hpp"
#include "hull/model_profile.hpp"
#include "proto/model_profile.hpp"

namespace {

namespace fs = std::filesystem;
namespace proto = ak::proto;

constexpr std::string_view log_name = "ak-model-profile";
constexpr int exit_usage = 2;

auto usage() -> int {
    std::println(stderr, "usage: {} --release N --key-id K MODEL-DIR OUT-DIR", log_name);
    return exit_usage;
}

template<typename T> auto parse_number(std::string_view text) -> std::optional<T> {
    T v{};
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (ec != std::errc{} || end != text.data() + text.size() || v == 0) {
        return std::nullopt;
    }
    return v;
}

// The section file's text: "" when it is absent and optional, nullopt
// (after saying why) when it cannot be read or is too long.
auto read_section(const fs::path& path, bool required) -> std::optional<std::string> {
    std::error_code ec;
    if (!fs::exists(path, ec)) {
        if (required) {
            std::println(stderr, "{}: {}: missing", log_name, path.string());
            return std::nullopt;
        }
        return std::string{};
    }
    const auto size = fs::file_size(path, ec);
    if (ec || !fs::is_regular_file(path, ec) || size > proto::max_model_section_size) {
        std::println(stderr, "{}: {}: not a regular file of at most {} bytes", log_name,
                     path.string(), proto::max_model_section_size);
        return std::nullopt;
    }
    std::ifstream in{path, std::ios::binary};
    std::string text{std::istreambuf_iterator<char>{in}, {}};
    if (!in.eof() && in.fail()) {
        std::println(stderr, "{}: {}: cannot read", log_name, path.string());
        return std::nullopt;
    }
    return text;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::span args{argv, static_cast<std::size_t>(argc)};
    std::optional<std::uint64_t> release;
    std::optional<std::uint16_t> key_id;
    std::vector<std::string> paths;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        const bool has_value = i + 1 < args.size();
        if (a == "--release" && has_value) {
            release = parse_number<std::uint64_t>(args[++i]);
            if (!release) {
                return usage();
            }
        } else if (a == "--key-id" && has_value) {
            key_id = parse_number<std::uint16_t>(args[++i]);
            if (!key_id) {
                return usage();
            }
        } else if (!a.starts_with("-")) {
            paths.emplace_back(a);
        } else {
            return usage();
        }
    }
    if (!release || !key_id || paths.size() != 2) {
        return usage();
    }
    const fs::path model_dir = fs::path{paths[0]}.lexically_normal();
    const fs::path out_dir{paths[1]};
    auto model = model_dir.filename().string();
    if (model.empty()) {
        model = model_dir.parent_path().filename().string();
    }
    if (!proto::valid_model_name(model)) {
        std::println(stderr, "{}: {}: a model name is 1-24 of [a-z0-9-], not starting with '-'",
                     log_name, model);
        return EXIT_FAILURE;
    }
    const auto hull = read_section(model_dir / "hull.conf", true);
    const auto helm = read_section(model_dir / "helm.conf", false);
    const auto card = read_section(model_dir / "card-init.conf", false);
    if (!hull || !helm || !card) {
        return EXIT_FAILURE;
    }
    const auto record = ak::hull::build_model_profile({.model = model,
                                                       .release = *release,
                                                       .key_id = *key_id,
                                                       .hull = *hull,
                                                       .helm = *helm,
                                                       .card = *card});
    if (!record) {
        std::println(stderr, "{}: {}: {}", log_name, model_dir.string(),
                     proto::to_string(record.error()));
        return EXIT_FAILURE;
    }
    const auto decoded = proto::decode_model_profile(*record);
    if (!decoded) {
        std::println(stderr, "{}: {}: {}", log_name, model_dir.string(),
                     proto::to_string(decoded.error()));
        return EXIT_FAILURE;
    }
    if (auto ok = ak::hull::image_sign::check_profile_sections(*decoded); !ok) {
        std::println(stderr, "{}: {}: {}", log_name, model_dir.string(), ok.error());
        return EXIT_FAILURE;
    }
    std::error_code ec;
    fs::create_directories(out_dir, ec);
    const auto out = out_dir / "profile.unsigned";
    if (fs::exists(out, ec)) {
        std::ifstream in{out, std::ios::binary};
        const std::string held{std::istreambuf_iterator<char>{in}, {}};
        const auto bytes = std::as_bytes(std::span{held});
        if (std::ranges::equal(bytes, *record)) {
            return EXIT_SUCCESS;
        }
        std::println(stderr, "{}: {} already exists with other bytes; not overwritten", log_name,
                     out.string());
        return EXIT_FAILURE;
    }
    auto tmp = out;
    tmp += ".tmp";
    {
        std::ofstream o{tmp, std::ios::binary | std::ios::trunc};
        o.write(reinterpret_cast<const char*>(record->data()),
                static_cast<std::streamsize>(record->size()));
        o.flush();
        if (!o) {
            std::println(stderr, "{}: cannot write {}", log_name, tmp.string());
            return EXIT_FAILURE;
        }
    }
    fs::rename(tmp, out, ec);
    if (ec) {
        std::println(stderr, "{}: {}: {}", log_name, out.string(), ec.message());
        return EXIT_FAILURE;
    }
    std::println(stderr, "{}: {}: model {}, release {}, key {}, {} bytes", log_name, out.string(),
                 model, *release, *key_id, record->size());
    return EXIT_SUCCESS;
}
