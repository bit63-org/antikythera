// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The one place C++ code includes SPDK's vfu_tgt headers.
//
// spdk/vfu_target.h is C: struct spdk_vfu_pci_device has a member named
// `class`, a C++ keyword. Everything it includes is included first
// (SPDK's stdinc and libvfio-user through its own shim, both guarded), so
// the rename below touches only SPDK's own declarations; the member is
// spdk_class in C++. Nothing here uses it.

#include "oar/vfu/libvfio_user.hpp"

extern "C" {
#include <spdk/stdinc.h>
#include <vfio-user/pci_defs.h>
}

#ifdef class
#error "class is already a macro; spdk_vfu.hpp cannot rename SPDK's member safely"
#endif
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wkeyword-macro"
#endif
#define class spdk_class  // NOLINT(cppcoreguidelines-macro-usage)

extern "C" {
#include <spdk/vfu_target.h>
#include <spdk/vfu_virtio_blk.h>
}

#undef class
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
