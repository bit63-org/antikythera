// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ak-card-init's configuration (.kiro/specs/bluefield2-control-card/
// Requirements 2.3, 4.1 and 6.1, design "The card image"; task 5): the
// cgroups the card's roles run in and the programs init starts. It lives
// in the card image's dm-verity root (/etc/ak-card/init.conf), so it is
// signed with the image; it is still parsed strictly, because a mistake
// in it must stop the card before helm runs, not halfway through.
//
// One directive per line; `#` starts a comment; fields are separated by
// spaces or tabs and are never quoted:
//
//   cgroup NAME [cpus=LIST] [mems=LIST] [memory-min=SIZE]
//               [memory-max=SIZE] [weight=N] [pids=N]
//       a child of the cgroup v2 root with these limits: cpuset.cpus,
//       cpuset.mems, memory.min (the guarantee: helm and the system's
//       2 GiB), memory.max, cpu.weight (1-10000, the kernel's default
//       100; task 8) and pids.max. LIST is a CPU list (0-1,4); SIZE is
//       bytes with an optional K, M or G (powers of 1024). A cgroup with
//       memory-max also gets memory.oom.group, so a role over its limit
//       is killed whole and restarted alone (Requirement 6.3). Declared
//       before any program names it.
//   oneshot NAME CGROUP PATH [ARG...]
//       runs to completion, in file order, before any service starts:
//       the host restriction unit is one (task 2's CardChecks then read
//       it back from helm).
//   service NAME CGROUP PATH [ARG...]
//       started after the oneshots, in file order, and restarted with a
//       back-off whenever it exits.
//   console NAME CGROUP PATH [ARG...]
//       a service on /dev/console as its controlling terminal; the debug
//       image's shell. At most one.
//
//   roles PART [NAME...]
//       in the card's PART (combined, control or data; helm's
//       card_placement sets it for the next boot, helm/card_placement.hpp),
//       start only the services NAME..., or none (task 9). Each NAME is a
//       service declared above; one line per PART. A PART with no line
//       starts every service; oneshots and the console always run.
//
//   link MAC NAME
//       before anything starts, the interface with MAC (aa:bb:cc:dd:ee:ff)
//       is renamed NAME (1-15 of [a-z0-9_-]) and brought up: the card
//       image has no udev, and helm.conf names interfaces. At most 16.
//   address NAME A.B.C.D/PREFIX [via GW]
//       then gives the interface NAME (one renamed above, or a kernel
//       name) one IPv4 address, and with `via` the default route through
//       GW: the out-of-band port's address for the controller link and
//       the BMC. At most one per interface and one `via` in all.
//
//   hotplug-wait PARTNAME
//       a kvm host's helm guest (.kiro/specs/helm-kvm-guests/ design
//       "Active, standby and fencing"): hull hot-plugs the helm disk and
//       the control port only when it promotes the guest, and a standby
//       gets neither. So before the partitions are linked, ak-state is
//       mounted and the links are made, init waits, with no limit, until
//       a partition named PARTNAME and every `link` MAC are present. A
//       standby waits there until it is promoted. At most one.
//
// PATH is absolute. Names are 1-32 of [a-z0-9_-] and unique among
// cgroups and among programs.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ak::card {

inline constexpr std::size_t max_init_config_size = 64 * 1024;
inline constexpr std::size_t max_init_cgroups = 32;
inline constexpr std::size_t max_init_programs = 32;
inline constexpr std::size_t max_program_args = 64;
inline constexpr std::size_t max_init_name = 32;
inline constexpr std::uint64_t max_pids = 4'194'304;     // the kernel's PID_MAX_LIMIT
inline constexpr std::uint64_t max_cpu_weight = 10'000;  // cgroup v2 cpu.weight

struct CgroupBudget {
    std::string name;
    std::string cpus;  // canonical CPU list, empty for "inherit"
    std::string mems;
    std::optional<std::uint64_t> memory_min;
    std::optional<std::uint64_t> memory_max;
    std::optional<std::uint64_t> cpu_weight;
    std::optional<std::uint64_t> pids_max;
    friend auto operator==(const CgroupBudget&, const CgroupBudget&) -> bool = default;
};

enum class RunKind : std::uint8_t {
    oneshot,
    service,
    console
};

struct Program {
    RunKind kind{RunKind::service};
    std::string name;
    std::string cgroup;
    std::vector<std::string> argv;  // argv[0] is the absolute path
    friend auto operator==(const Program&, const Program&) -> bool = default;
};

// host-storage: the card's storage runs in host VMs (storage-vm-nvme
// Requirement 19), so its roles line never names oar-blk.
inline constexpr std::array<std::string_view, 4> card_parts = {"combined", "control", "data",
                                                               "host-storage"};

struct RoleSet {
    std::string part;                // one of card_parts
    std::vector<std::string> names;  // services
    friend auto operator==(const RoleSet&, const RoleSet&) -> bool = default;
};

inline constexpr std::size_t max_init_links = 16;

struct NetLink {
    std::array<std::uint8_t, 6> mac{};
    std::string name;
    friend auto operator==(const NetLink&, const NetLink&) -> bool = default;
};

struct NetAddress {
    std::string interface;
    std::array<std::uint8_t, 4> address{};
    std::uint8_t prefix{0};  // 1-32
    std::optional<std::array<std::uint8_t, 4>> gateway;
    friend auto operator==(const NetAddress&, const NetAddress&) -> bool = default;
};

struct InitConfig {
    std::vector<CgroupBudget> cgroups;
    std::vector<Program> programs;  // in file order
    std::vector<RoleSet> roles;     // at most one per part
    std::vector<NetLink> links;
    std::vector<NetAddress> addresses;
    std::optional<std::string> hotplug_partition;  // hotplug-wait
};

// Whether init starts `p` when the card runs as `part`.
[[nodiscard]] auto starts_in(const InitConfig& config, std::string_view part, const Program& p)
    -> bool;

enum class InitConfigError : std::uint8_t {
    too_large,
    unknown_directive,
    missing_field,
    bad_name,
    duplicate_name,
    unknown_cgroup,
    bad_path,
    bad_option,
    bad_cpus,
    bad_size,
    bad_count,
    too_many,
    second_console,
    unknown_part,     // roles: not combined, control or data, or a second line
    unknown_program,  // roles: not a service declared above
    bad_address,      // link or address: a MAC, name, address, prefix or gateway
};

struct InitConfigProblem {
    std::size_t line{0};  // 1-based; 0 for the whole text
    InitConfigError error{InitConfigError::too_large};
    friend auto operator==(const InitConfigProblem&, const InitConfigProblem&) -> bool = default;
};

[[nodiscard]] auto to_string(InitConfigError e) -> std::string_view;

// Bytes with an optional K, M or G suffix (powers of 1024); 1 or more, no
// overflow.
[[nodiscard]] auto parse_size(std::string_view text) -> std::optional<std::uint64_t>;

[[nodiscard]] auto parse_init_config(std::string_view text)
    -> std::expected<InitConfig, InitConfigProblem>;

// A model profile's card section (.kiro/specs/host-model-profiles/
// Requirement 6.1, task 8): the lines that differ between the machines one
// card image runs on, and nothing else. Only `link`, `address` and
// `roles` lines are allowed (and comments); every cgroup and program stays
// in the image's init.conf, covered by its dm-verity root.
//
// check_card_section checks the section alone: each directive, the link
// and address lines in full, and each roles line's part and names (that
// the names are services is only known against the image's text).
[[nodiscard]] auto check_card_section(std::string_view section)
    -> std::expected<void, InitConfigProblem>;

// The image's init.conf with `section` applied: the image's roles line
// for each part the section names is dropped (init takes one per part),
// then the section is appended. A problem's line is the section's.
// parse_init_config then checks the whole.
[[nodiscard]] auto with_card_section(std::string_view image_text, std::string_view section)
    -> std::expected<std::string, InitConfigProblem>;

}  // namespace ak::card
