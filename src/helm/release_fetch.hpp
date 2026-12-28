// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Fetching the assigned host image from boot stores, chunk by chunk
// (kythira .kiro/specs/fleet-cells/ Requirement 8, design "Host boot",
// task 9, option A: hosts boot through helm).
//
// A cell's hosts boot from rack boot caches, which fetch each chunk once
// from the cell boot servers and serve it to their rack. helm reaches them
// as an ordered list of BootStores, rack caches first and the cell boot
// servers (or the metal boot layer) last, and trusts none of them:
//
//   1. the HostRelease (proto/host_release.hpp) from the first store that
//      has one which verifies under an image key and names exactly the
//      assigned descriptor's image;
//   2. the AKIMAGE manifest that release names, from the first store
//      whose copy hashes to that name and describes a plain host image of
//      the right size (objstore/host_image_pack.hpp);
//   3. every chunk that is not a hole, by ranged GET of the image's data
//      object, from the first store whose bytes match the manifest; a
//      chunk that fails is asked of the next store at once, so one bad or
//      missing cache costs one chunk, not the image;
//   4. the SHA-256 of the whole image against the descriptor.
//
// A store set with no usable release or manifest anywhere (a boot layer
// that predates releases) is read the old way instead: the whole data
// object from each store in turn until one hashes to the descriptor's
// digest. Either way HostBooter stages the result through ImageCache,
// which checks the descriptor and the digest once more.
//
// One deadline covers the whole fetch (HostBootConfig::fetch_limit); a
// store that times out ends it, because every later store would face the
// same spent deadline.

#include <cstdint>
#include <string>
#include <vector>

#include "helm/host_boot.hpp"
#include "helm/power_on.hpp"
#include "objstore/object_store.hpp"

namespace ak::helm {

struct BootStore {
    objstore::ObjectStore* store{nullptr};  // not owned; must outlive the fetch
    std::string prefix;                     // key prefix, or empty
};

// What the last fetches did, for helm's log and reports. Shared by every
// call of one fetch function.
struct ReleaseFetchStats {
    std::uint64_t releases{0};       // images fetched chunk by chunk
    std::uint64_t whole_images{0};   // images fetched as one object
    std::uint64_t chunks{0};         // chunks fetched and matched
    std::uint64_t chunk_retries{0};  // chunks asked of a later store
    std::uint64_t bad_releases{0};   // releases refused (signature, match)
    std::uint64_t bad_manifests{0};  // manifests refused (name, form)
};

// The ImageFetch over `stores`, in order. `image_keys` verifies releases;
// null refuses every release, so only whole images are fetched. `stats`
// may be null; neither is owned.
[[nodiscard]] auto release_fetch(std::vector<BootStore> stores, const RecordVerifier* image_keys,
                                 ReleaseFetchStats* stats = nullptr) -> ImageFetch;

// The ProfileFetch over `stores`, in order (host-model-profiles task 5):
// the first object at model_profile_key(digest) whose SHA-256 is
// `digest`. A profile is a few KiB and never chunked; a store that times
// out ends the fetch, as for images.
[[nodiscard]] auto profile_fetch(std::vector<BootStore> stores) -> ProfileFetch;

}  // namespace ak::helm
