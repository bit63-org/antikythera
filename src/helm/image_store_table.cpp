// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/image_store_table.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <format>
#include <fstream>
#include <optional>
#include <utility>

#include "objstore/image_store_config.hpp"

namespace ak::helm {

namespace {

auto read_text(const std::filesystem::path& path, std::size_t limit) -> std::optional<std::string> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    std::string text;
    text.resize(limit + 1);
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (in.bad()) {
        return std::nullopt;
    }
    text.resize(static_cast<std::size_t>(in.gcount()));
    return text;
}

}  // namespace

auto load_image_stores(const std::map<std::uint16_t, std::filesystem::path>& files)
    -> std::expected<oar::ImageStores, std::string> {
    oar::ImageStores table;
    auto fail = [&table](std::string why) -> std::expected<oar::ImageStores, std::string> {
        oar::wipe(table);
        return std::unexpected(std::move(why));
    };
    if (files.size() > oar::max_image_stores) {
        return fail(std::format("more than {} image stores", oar::max_image_stores));
    }
    for (const auto& [id, path] : files) {
        const auto where = std::format("image-store {} {}", id, path.string());
        struct stat st{};
        if (::stat(path.c_str(), &st) != 0) {
            return fail(where + ": cannot stat");
        }
        oar::ImageStoreEntry e{.id = id, .text = {}, .ca_pem = {}};
        auto text = read_text(path, oar::max_image_store_text);
        if (!text) {
            return fail(where + ": cannot read");
        }
        e.text = std::move(*text);
        // Pushed now so that fail() wipes it.
        table.stores.push_back(std::move(e));
        auto& entry = table.stores.back();
        if (entry.text.empty() || entry.text.size() > oar::max_image_store_text) {
            return fail(std::format("{}: must be 1 to {} bytes", where, oar::max_image_store_text));
        }
        auto cfg = objstore::parse_image_store_config(entry.text);
        if (!cfg) {
            return fail(where + ": " + cfg.error());
        }
        const bool secret = cfg->s3.credentials.has_value();
        if (secret && (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
            return fail(where + ": holds a secret key but is readable by group or others");
        }
        if (!cfg->s3.ca_file.empty()) {
            auto ca = read_text(cfg->s3.ca_file, oar::max_image_store_ca);
            if (!ca || ca->empty() || ca->size() > oar::max_image_store_ca) {
                return fail(std::format("{}: ca_file {} cannot be read or is over {} bytes", where,
                                        cfg->s3.ca_file, oar::max_image_store_ca));
            }
            entry.ca_pem = std::move(*ca);
        }
        if (cfg->s3.credentials) {
            // The parsed copy holds the key too.
            auto& c = *cfg->s3.credentials;
            std::fill(c.secret_key.begin(), c.secret_key.end(), '\0');
        }
    }
    return table;
}

}  // namespace ak::helm
