// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A small initramfs writer: the kernel's "newc" cpio format
// (Documentation/driver-api/early-userspace/buffer-format.rst), for the
// initrds hull hands its own VMs. A service VM's image is a kernel with
// its root built in; the kernel unpacks an initrd over that root, so a
// one-file archive is how hull gives the VM a file the image cannot carry
// (hull-host-agent task 12: the host's provisioning frame at
// /kythira/host-provisioning, kythira metal's service_vm_provisioning).
//
// Only what hull needs: directories and regular files, owned by root,
// mtime 0, so an archive's bytes depend on nothing but its entries.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ak::hull {

struct CpioEntry {
    std::string path;          // relative, '/'-separated, no "." or ".." parts
    std::uint32_t mode{0644};  // permission bits only
    bool directory{false};
    std::vector<std::byte> data{};  // files only
};

// The archive: each entry in order, then the trailer. Entries are not
// checked: hull writes only fixed paths.
[[nodiscard]] auto newc_archive(std::span<const CpioEntry> entries) -> std::vector<std::byte>;

// Where a service VM finds the host's provisioning frame.
inline constexpr std::string_view service_vm_provisioning_path = "kythira/host-provisioning";

// A service VM's initrd: the directory "kythira" and, in it, the frame
// the host measured into PCR 15, read-only.
[[nodiscard]] auto service_vm_initrd(std::span<const std::byte> provisioning_frame)
    -> std::vector<std::byte>;

// Where a helm guest finds its model's helm.conf lines: beside the
// image's /etc/ak/helm.conf (helm/helm_config.hpp helm_model_section_path).
inline constexpr std::string_view helm_guest_model_path = "etc/ak/helm.conf.d/model.conf";

// A kvm host's helm guest's initrd (host-model-profiles task 6): the
// directories down to /etc/ak/helm.conf.d, which the image's root already
// has up to /etc/ak (the kernel keeps an existing directory, setting only
// its mode, root's 0755), and in it the model profile's helm section,
// read-only.
[[nodiscard]] auto helm_guest_initrd(std::span<const std::byte> model_section)
    -> std::vector<std::byte>;

}  // namespace ak::hull
