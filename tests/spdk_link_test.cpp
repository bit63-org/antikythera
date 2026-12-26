// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 3: SPDK from vcpkg-overlays/spdk/
// links into antikythera with what the storage VM needs, and SPDK's
// vfio-user transport is the one built against the patched libvfio-user.
// Needs no hugepages or devices: transports register from constructors
// when their archives link whole, and asking for one's defaults touches
// no environment.

#define BOOST_TEST_MODULE spdk_link_test
#include <boost/test/unit_test.hpp>

#include <cstring>

#include "oar/vfu/libvfio_user.hpp"

extern "C" {
#include <spdk/nvmf.h>
#include <spdk/version.h>
}

namespace {

auto transport(const char* name) -> bool {
    spdk_nvmf_transport_opts opts{};
    return spdk_nvmf_transport_opts_init(name, &opts, sizeof(opts));
}

}  // namespace

BOOST_AUTO_TEST_CASE(pinned_release) {
    BOOST_TEST(SPDK_VERSION_MAJOR == 26);
    BOOST_TEST(SPDK_VERSION_MINOR == 9);
}

BOOST_AUTO_TEST_CASE(transports_are_registered) {
    BOOST_TEST(transport("VFIOUSER"));
    BOOST_TEST(transport("TCP"));
    // Left out of the build.
    BOOST_TEST(!transport("RDMA"));
}

BOOST_AUTO_TEST_CASE(libvfio_user_has_the_storage_vm_patches) {
    // The same library SPDK's transport links: window mode is there.
    vfu_ctx_t* ctx =
        vfu_create_ctx(VFU_TRANS_SOCK, "/nonexistent/ak-spdk-link", 0, nullptr, VFU_DEV_TYPE_PCI);
    if (ctx != nullptr) {
        BOOST_TEST(vfu_setup_dma_windows(ctx) == -1);  // no DMA controller yet
        vfu_destroy_ctx(ctx);
    }
    BOOST_TEST(VFIO_USER_F_DMA_REGION_WINDOW == (1U << 31));
}
