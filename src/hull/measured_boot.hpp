// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The provisioning partition and its measurement
// (.kiro/specs/server-provisioning/ Requirement 4, design "The boot
// function"; kythira .kiro/specs/metal-host-lifecycle/ design "Per-host
// settings in a measured provisioning file").
//
// helm's boot function carries hull's Provisioning frame in a GPT
// partition named "ak-provisioning". hull-init finds that partition by its
// name in sysfs (exactly one may exist), reads the frame, and extends PCR
// provisioning_pcr with its SHA-256 before it decodes or uses a byte of
// it, so the quote at enrollment covers the server ID, boot epoch and
// sequence floor as well as the image. A boot that cannot measure the
// frame does not start: a server ID the TPM never saw would be one helm
// could change without the controller noticing.
//
// PCR 15 is the one systemd uses for the system's identity; hull runs no
// systemd, so nothing else extends it.
//
// The TPM is spoken to directly: one TPM2_PCR_Extend command with a
// password session (the PCR has no auth value) through the kernel's
// resource manager, /dev/tpmrm0. The command and response framing are
// separate functions so tests can check them byte for byte.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "hull/host_setup.hpp"

namespace ak::hull {

inline constexpr std::uint32_t provisioning_pcr = 15;
inline constexpr std::string_view provisioning_partition = "ak-provisioning";

using Sha256Digest = std::array<std::byte, 32>;

// The block device (its DEVNAME, e.g. "vda2") whose sysfs uevent under
// <sysfs>/class/block names the partition `partname`. Fails if none or
// more than one does.
[[nodiscard]] auto find_partition(const std::filesystem::path& sysfs, std::string_view partname)
    -> std::expected<std::string, SetupFailure>;

// TPM2_PCR_Extend(pcr, SHA-256 digest) with a password session.
[[nodiscard]] auto pcr_extend_command(std::uint32_t pcr, const Sha256Digest& digest)
    -> std::vector<std::byte>;

// The response code of a complete TPM response (0 is success), or nullopt
// if it is not a well-formed response header of exactly its stated size.
[[nodiscard]] auto tpm_response_code(std::span<const std::byte> response)
    -> std::optional<std::uint32_t>;

[[nodiscard]] auto sha256(std::span<const std::byte> data) -> std::optional<Sha256Digest>;

// Sends the extend to the TPM at `device` and checks its answer.
[[nodiscard]] auto extend_pcr(const std::filesystem::path& device, std::uint32_t pcr,
                              const Sha256Digest& digest) -> std::expected<void, SetupFailure>;

// Extends provisioning_pcr with the SHA-256 of `frame` through `tpm`,
// then decodes it: the same measurement whichever way the frame came (the
// boot function's partition, or helm over the mailbox link on an HTTP
// Boot). `frame` must be exactly one frame (provisioning_frame_size).
[[nodiscard]] auto measure_provisioning(std::span<const std::byte> frame,
                                        const std::filesystem::path& tpm)
    -> std::expected<proto::Provisioning, SetupFailure>;

// Finds the provisioning partition, reads its first
// proto::provisioning_size bytes from <dev>/<DEVNAME>, extends
// provisioning_pcr with their digest through `tpm`, then decodes them.
// With `frame_out`, the measured bytes are left there too (a service VM's
// initrd carries them, hull-host-agent task 12b). A version 4 frame is
// followed in the partition by the model profile it names
// (.kiro/specs/host-model-profiles/ design "Partition layout"); with
// `profile_out` its bytes are read into it, by the length its header
// gives, and left unchecked (hull/model_profile.hpp checks them). The
// profile is not measured: the frame's digest of it is.
[[nodiscard]] auto read_measured_provisioning(const std::filesystem::path& sysfs,
                                              const std::filesystem::path& dev,
                                              const std::filesystem::path& tpm,
                                              std::vector<std::byte>* frame_out = nullptr,
                                              std::vector<std::byte>* profile_out = nullptr)
    -> std::expected<proto::Provisioning, SetupFailure>;

// Releasing the boot function (server-provisioning Requirement 4.2, design
// "Releasing the boot function"). Once the frame is read the host has no
// further use for the function: hull-init unbinds it from its driver and
// pins its driver_override to "none" (no driver has that name), so nothing
// on the host binds it again this boot, and the agent tells helm with
// BOOT_RELEASED. It is never in the inventory, so never passed to a guest.

// The PCI function (its address) the block device `devname` belongs to:
// the deepest PCI address on <sysfs>/class/block/<devname>'s real path.
[[nodiscard]] auto block_device_function(const std::filesystem::path& sysfs,
                                         std::string_view devname)
    -> std::expected<std::string, SetupFailure>;

// Pins `bdf`'s driver_override to "none" and unbinds it from its driver,
// then checks it has none.
[[nodiscard]] auto release_boot_function(const std::filesystem::path& sysfs, const std::string& bdf)
    -> std::expected<void, SetupFailure>;

// The UKI's measurement (hull task 10, Requirement 1.1). systemd's EFI
// stub extends PCR 11 with the UKI's sections before the kernel starts,
// and nothing else extends it, so its value names the image. hull-init
// prints it on the console, where hull/boot-smoke.sh (and anyone reading a
// host's boot log) compares it with the value hull/build-image.sh
// predicted at build time.
inline constexpr std::uint32_t uki_pcr = 11;
// On a kvm host, systemd-stub measures the boot slot's extra files (the
// helm guest image and its descriptor, helm-kvm-guests task 10) into PCR
// 13; hull-init prints it beside the image it found.
inline constexpr std::uint32_t helm_guest_pcr = 13;

// The SHA-256 bank value of `pcr` as the kernel shows it in
// <sysfs>/class/tpm/tpm0/pcr-sha256/<pcr>, in lower case; nullopt when
// there is no TPM (or no SHA-256 bank) or the file is not 64 hex digits.
[[nodiscard]] auto read_pcr_sha256(const std::filesystem::path& sysfs, std::uint32_t pcr)
    -> std::optional<std::string>;

}  // namespace ak::hull
