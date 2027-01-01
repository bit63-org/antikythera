// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The image stores helm gives blk roles (.kiro/specs/storage-vm-nvme/
// task 6d): helm.conf's image-store lines, read once at start. Each file
// is an image store file (objstore/image_store_config.hpp), checked the
// way ak-oar-blk checks its own: it must parse, and one that holds a
// secret key must not be readable by group or others. The table carries
// the file's text as it is and, when it names a ca_file, that file's
// certificates, because the storage VM has no such file to open.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <string>

#include "helm/oar_protocol.hpp"

namespace ak::helm {

// The table, or what failed, naming the ID and file. The caller wipes
// the table (oar::wipe) when it is done with it.
[[nodiscard]] auto load_image_stores(const std::map<std::uint16_t, std::filesystem::path>& files)
    -> std::expected<oar::ImageStores, std::string>;

}  // namespace ak::helm
