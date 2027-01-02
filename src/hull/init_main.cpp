// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// hull-init: /init in hull's initramfs (.kiro/specs/hull-host-agent/
// task 3, Requirements 3.1, 4.4, 5.1, 5.2, 5.3; design.md "Init"). A C++
// program, because the image has no shell.
//
//   1. mount /proc, /sys, /dev, /run, /dev/hugepages and /run/hull/mem (1 GiB
//      pages) and the cgroup v2 hierarchy, and enable the controllers the
//      per-VM cgroups use at its root; print PCR 11, the UKI's measurement (task 10);
//   2. read the allow-list (host_setup.hpp): from the signed model profile
//      the measured provisioning frame names (.kiro/specs/host-model-
//      profiles/), or in a build with AK_BAKED_HOST_CONFIG from the
//      image's /etc/hull/hull.conf when it has one; reserve its 1 GiB
//      pages and keep hull's own work off its guest CPUs (host-model-
//      profiles Requirement 7, hull/host_reserve.hpp); then for each SR-IOV
//      board bind its PF to vfio-pci and set its VF count (Requirement
//      5.3), so the VFs exist before step 3 looks for them;
//   3. find the mailbox and every slot's functions, bind each to vfio-pci
//      and check the binding took; a `packet` mailbox goes to its own
//      kernel driver instead, its interface up with no address;
//   4. check every one is alone in its IOMMU group;
//   5. read the server ID from where the allow-list says; from helm's boot
//      function, then unbind that function (measured_boot.hpp);
//   6. write /run/hull/inventory and exec the agent with the mailbox
//      address, the inventory and the server ID.
//
// Any failure is fatal: init prints why and exits, which as PID 1 panics
// the kernel, so a host that cannot be set up safely does not run guests.
//
// For harbor and tests, --no-mount skips step 1 and the paths can be moved
// with --sysfs, --procfs, --config, --cmdline, --dev (where the provisioning
// partition's device node is), --tpm (the TPM, default /dev/tpmrm0),
// --run-dir, --cgroup (the cgroup v2 root `guest-cpus` makes its host
// cgroup in) and --agent; --provision-timeout-ms (default 30000) bounds the
// wait for helm's answer with `server-id mailbox`; arguments after "--" go
// to the agent unchanged, and so do --firmware, --kernel, --initramfs and
// --vmm-stderr, which a UKI's command line can carry.

#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "common/build_options.hpp"
#include "helm/frame_link.hpp"
#include "helm/image_keys.hpp"
#include "helm/mailbox_frame.hpp"
#include "hull/cell_keys.hpp"
#include "hull/helm_supervisor.hpp"
#include "hull/host_reserve.hpp"
#include "hull/host_setup.hpp"
#include "hull/kvm_config.hpp"
#include "hull/measured_boot.hpp"
#include "hull/model_profile.hpp"
#include "hull/packet_port.hpp"
#include "hull/provision_fetch.hpp"
#include "hull/service_vm_config.hpp"
#include "hull/service_vm_supervisor.hpp"
#include "hull/vfio_pci_function.hpp"
#include "hull/virtio_net_driver.hpp"

namespace fs = std::filesystem;
using namespace ak::hull;

namespace {

struct Options {
    bool mount{true};
    fs::path sysfs{"/sys"};
    fs::path procfs{"/proc"};
    fs::path config{"/etc/hull/hull.conf"};
    fs::path cmdline{"/proc/cmdline"};
    fs::path dev{"/dev"};
    fs::path tpm{"/dev/tpmrm0"};
    fs::path run_dir{"/run/hull"};
    fs::path cgroup{"/sys/fs/cgroup"};
    fs::path agent{"/usr/bin/hull-agent"};
    // server-id mailbox: how long helm has to answer (it answers once it
    // has chosen this boot's image, before releasing the host).
    std::chrono::milliseconds provision_timeout{30'000};
    std::vector<std::string> agent_args;
};

[[noreturn]] auto die(const std::string& what) -> void {
    std::fprintf(stderr, "hull-init: %s\n", what.c_str());
    std::fflush(stderr);
    std::_Exit(1);
}

[[noreturn]] auto die(const SetupFailure& f) -> void {
    die(f.step + ": " + f.detail +
        (f.sys_errno != 0 ? std::string{": "} + std::strerror(f.sys_errno) : std::string{}));
}

auto slurp(const fs::path& p) -> std::string {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        die("cannot read " + p.string());
    }
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

auto mount_or_die(const char* source, const char* target, const char* type, unsigned long flags,
                  const char* data) -> void {
    ::mkdir(target, 0755);
    if (::mount(source, target, type, flags, data) != 0 && errno != EBUSY) {
        die(std::string{"mount "} + target + ": " + std::strerror(errno));
    }
}

// The host's UEFI variables, for the helm disk's boot entries on kvm
// (helm-kvm-guests task 5b): hull-agent sets BootNext and BootOrder for
// helm. Not fatal: a host booted without UEFI variables keeps running,
// and helm's image updates are refused instead.
[[maybe_unused]] auto mount_efivars(const std::filesystem::path& sysfs) -> void {
    const auto dir = sysfs / "firmware/efi/efivars";
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) {
        std::printf("hull-init: no UEFI variables; helm disk updates are refused\n");
        return;
    }
    constexpr unsigned long secure = MS_NOSUID | MS_NOEXEC | MS_NODEV;
    if (::mount("efivarfs", dir.c_str(), "efivarfs", secure, nullptr) != 0 && errno != EBUSY) {
        std::printf("hull-init: mount %s: %s; helm disk updates are refused\n", dir.c_str(),
                    std::strerror(errno));
    }
}

auto mount_all() -> void {
    constexpr unsigned long secure = MS_NOSUID | MS_NOEXEC | MS_NODEV;
    mount_or_die("proc", "/proc", "proc", secure, "hidepid=2");
    mount_or_die("sysfs", "/sys", "sysfs", secure, nullptr);
    mount_or_die("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755");
    // devtmpfs makes /dev/kvm root's and 0600, and with no udev here
    // nothing widens it: every VMM runs as a UID of its own, so none could
    // open it. 0666, as udev's default rule has it: a KVM file descriptor
    // reaches only the VMs made through it, and the jail decides which
    // processes may open the node at all. Absent without KVM (a test VM
    // on TCG): the agent's launches fail and say so.
    if (::chmod("/dev/kvm", 0666) != 0 && errno != ENOENT) {
        std::printf("hull-init: chmod /dev/kvm: %s\n", std::strerror(errno));
    }
    mount_or_die("tmpfs", "/run", "tmpfs", secure, "mode=0755");
    mount_or_die("hugetlbfs", "/dev/hugepages", "hugetlbfs", secure, "pagesize=1G,mode=0700");
    // Tenants' RAM as files a storage VM's VMM maps too (hull/tenant_memory.hpp):
    // 0711, so a VMM can open a file it is told of but list nothing.
    ::mkdir("/run/hull", 0755);
    mount_or_die("hugetlbfs", "/run/hull/mem", "hugetlbfs", secure, "pagesize=1G,mode=0711");
    // Storage VMs' doorbell pages (hull/storage_vm_supervisor.hpp), on /run's tmpfs.
    ::mkdir("/run/hull/doorbell", 0711);
    mount_or_die("cgroup2", "/sys/fs/cgroup", "cgroup2", secure, nullptr);
    std::ofstream ctl{"/sys/fs/cgroup/cgroup.subtree_control"};
    ctl << "+cpuset +hugetlb +pids +memory";
    ctl.flush();
    if (!ctl) {
        die("cannot enable cgroup controllers at the root");
    }
}

auto parse_args(int argc, char** argv) -> Options {
    Options o;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a{argv[i]};
        auto value = [&]() -> std::string {
            if (i + 1 >= argc) {
                die(std::string{"missing value for "} + std::string{a});
            }
            return argv[++i];
        };
        if (a == "--no-mount") {
            o.mount = false;
        } else if (a == "--sysfs") {
            o.sysfs = value();
        } else if (a == "--procfs") {
            o.procfs = value();
        } else if (a == "--config") {
            o.config = value();
        } else if (a == "--cmdline") {
            o.cmdline = value();
        } else if (a == "--dev") {
            o.dev = value();
        } else if (a == "--tpm") {
            o.tpm = value();
        } else if (a == "--run-dir") {
            o.run_dir = value();
        } else if (a == "--cgroup") {
            o.cgroup = value();
        } else if (a == "--agent") {
            o.agent = value();
        } else if (a == "--provision-timeout-ms") {
            const std::string v = value();
            unsigned ms = 0;
            const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), ms);
            if (ec != std::errc{} || end != v.data() + v.size() || ms == 0) {
                die("--provision-timeout-ms takes a positive number");
            }
            o.provision_timeout = std::chrono::milliseconds{ms};
        } else if (a == "--firmware") {
            // The agent's tenant firmware. Its own option, not after a
            // second "--": the kernel stops handing init its arguments at
            // a "--" of their own, so a UKI command line cannot reach the
            // agent that way.
            o.agent_args.emplace_back("--firmware");
            o.agent_args.push_back(value());
        } else if (a == "--kernel" || a == "--initramfs") {
            // Or a tenant kernel and initramfs (harbor), the same way.
            // Their command line is the kernel's built-in one: --cmdline
            // is init's own option.
            o.agent_args.emplace_back(a);
            o.agent_args.push_back(value());
        } else if (a == "--vmm-stderr") {
            o.agent_args.emplace_back("--vmm-stderr");
        } else if (a == "--") {
            for (++i; i < argc; ++i) {
                o.agent_args.emplace_back(argv[i]);
            }
        } else {
            die("unknown argument " + std::string{a});
        }
    }
    return o;
}

}  // namespace

// The provisioning frame from helm, over the mailbox link: AF_PACKET on
// the host port's interface, or hull's virtio-net driver on the mailbox
// function (closed again before the agent opens it).
auto ask_helm_for_provisioning(const std::string& bdf, const std::string& interface,
                               const Options& opt) -> std::vector<std::byte> {
    // The function before the link: a VirtioNetDriver resets its function
    // when it goes, so the function must outlive it (locals go in reverse
    // order of declaration).
    std::unique_ptr<VfioPciFunction> function;
    std::unique_ptr<ak::helm::FrameLink> link;
    if (!interface.empty()) {
        auto opened = ak::helm::PacketLink::open(interface);
        if (!opened) {
            die("mailbox " + interface + ": " + ak::helm::to_string(opened.error()));
        }
        link = std::move(*opened);
    } else {
        auto opened = VfioPciFunction::open(bdf, opt.sysfs.string());
        if (!opened) {
            die("mailbox " + bdf + ": " + to_string(opened.error()));
        }
        function = std::move(*opened);
        auto created = VirtioNetDriver::create(*function, ak::helm::mailbox_frame::ethertype);
        if (!created) {
            die("mailbox " + bdf + ": virtio-net: " + to_string(created.error()));
        }
        link = std::move(*created);
    }
    auto frame = fetch_provisioning(*link, opt.provision_timeout);
    if (!frame) {
        die(frame.error());
    }
    std::printf("hull-init: provisioning frame from helm over the mailbox (%zu bytes)\n",
                frame->size());
    return std::move(*frame);
}

// Reads a virtio-net candidate's MAC for the mailbox table
// (host-model-profiles task 3): bound to vfio-pci, opened, probed and
// closed again, so the agent opens it afresh.
auto mac_probe(const Options& opt) -> MacProbe {
    return [&opt](const std::string& bdf)
               -> std::expected<std::optional<std::array<std::byte, 6>>, std::string> {
        if (auto b = bind_to_vfio(bdf, opt.sysfs); !b || !bound_to_vfio(bdf, opt.sysfs)) {
            return std::unexpected("vfio-pci did not take it");
        }
        auto fn = VfioPciFunction::open(bdf, opt.sysfs.string(), opt.dev.string());
        if (!fn) {
            return std::unexpected(to_string(fn.error()));
        }
        auto mac = VirtioNetDriver::probe_mac(**fn);
        if (!mac) {
            return std::unexpected(std::string{"virtio-net: "} + to_string(mac.error()));
        }
        if (!*mac) {
            return std::optional<std::array<std::byte, 6>>{};
        }
        std::array<std::byte, 6> out{};
        std::ranges::transform(**mac, out.begin(), [](std::uint8_t b) { return std::byte{b}; });
        return out;
    };
}

// A `packet` mailbox is the host port under its own kernel driver
// (dpu-profiles Requirement 2, fallback): bound to it, its interface
// waited for and readied (no address, nothing but the mailbox).
auto packet_mailbox_interface(const std::string& bdf, const Options& opt) -> std::string {
    if (auto b = bind_to_kernel(bdf, opt.sysfs); !b) {
        die(b.error().step + " " + b.error().detail + ": " + std::strerror(b.error().sys_errno));
    }
    // The driver makes its interface asynchronously after the probe.
    auto name = netdev_of(bdf, opt.sysfs);
    for (int i = 0; !name && i < 100; ++i) {
        ::usleep(50'000);
        name = netdev_of(bdf, opt.sysfs);
    }
    if (!name) {
        die(name.error().step + ": " + name.error().detail);
    }
    if (auto p = ak::hull::prepare_packet_port(*name, opt.procfs); !p) {
        die("mailbox " + *name + ": " + p.error().step + " " + p.error().detail +
            (p.error().sys_errno != 0 ? std::string{": "} + std::strerror(p.error().sys_errno)
                                      : std::string{}));
    }
    return std::move(*name);
}

// What helm answered over the mailbox: the ak-provisioning partition's
// content (host-model-profiles task 7), split as the partition is, the
// frame measured into PCR 15 before it is decoded and the profile only
// returned, for the caller to check against the frame's digest.
struct MeasuredContent {
    ak::proto::Provisioning provisioning;
    std::vector<std::byte> frame;
    std::vector<std::byte> profile;  // empty unless the frame is version 4
};

auto measure_content(std::span<const std::byte> content, const Options& opt) -> MeasuredContent {
    const auto parts = ak::helm::split_provisioning_content(content);
    // Exactly the frame and the profile: anything after them was not
    // asked for.
    if (!parts || parts->frame.size() + parts->profile.size() != content.size()) {
        die("helm's answer over the mailbox is not a provisioning frame and its profile (" +
            std::to_string(content.size()) + " bytes)");
    }
    auto p = measure_provisioning(parts->frame, opt.tpm);
    if (!p) {
        die(p.error().step + ": " + p.error().detail +
            (p.error().sys_errno != 0 ? std::string{": "} + std::strerror(p.error().sys_errno)
                                      : std::string{}));
    }
    // For the boot log, as PCR 11: the frame's digest and what the extend
    // left, so harbor (or an operator) can check that the frame hull read
    // is the one the TPM measured.
    if (const auto digest = sha256(parts->frame)) {
        const auto pcr = read_pcr_sha256(opt.sysfs, provisioning_pcr);
        std::printf("hull-init: provisioning sha256 %s, PCR %u sha256 %s\n",
                    ak::proto::digest_hex(*digest).c_str(), unsigned{provisioning_pcr},
                    pcr ? pcr->c_str() : "unreadable");
        std::fflush(stdout);
    }
    if (p->mailbox != ak::proto::MailboxTransport::ethernet) {
        die("helm's provisioning frame names a BAR0 mailbox, but it came over frames");
    }
    return {.provisioning = *p,
            .frame = {parts->frame.begin(), parts->frame.end()},
            .profile = {parts->profile.begin(), parts->profile.end()}};
}

// The allow-list and, when it came with one, the measured frame
// (.kiro/specs/host-model-profiles/ task 2), and the mailbox it was
// fetched over (task 7: an HTTP-booted host).
struct AllowList {
    HostConfig config;
    fs::path file;          // the hull.conf the agent reads on kvm
    fs::path helm_model{};  // the profile's helm section, for the helm guests (kvm)
    std::optional<ak::proto::Provisioning> provisioning;
    std::vector<std::byte> frame;
    std::optional<FoundMailbox> mailbox{};
    std::string mailbox_interface{};  // a packet mailbox's, already readied
};

// From the image's own hull.conf, when this build allows one and the
// image has it (harbor, development: AK_BAKED_HOST_CONFIG); otherwise from
// the model profile the measured frame in the ak-provisioning partition
// names, checked before a line of it is parsed (hull/model_profile.hpp),
// and written to <run-dir>/hull.conf for the agent.
auto load_allow_list(const Options& opt) -> AllowList {
    std::error_code ec;
    if (baked_host_config_allowed() && fs::exists(opt.config, ec)) {
        auto config = parse_host_config(slurp(opt.config));
        if (!config) {
            die(opt.config.string() + ":" + std::to_string(config.error().line) + ": " +
                config.error().reason);
        }
        return {.config = std::move(*config),
                .file = opt.config,
                .helm_model = {},
                .provisioning = {},
                .frame = {},
                .mailbox = {},
                .mailbox_interface = {}};
    }
    // The frame first: it is measured before anything reads it, and it
    // names the profile. An HTTP-booted host has no partition: the same
    // content comes from helm over the mailbox, in chunks (task 7), on the
    // function the table's Ethernet row finds (only a BlueField-2
    // HTTP-boots, and there is no frame yet to pick a row).
    std::vector<std::byte> frame;
    std::vector<std::byte> record;
    std::optional<ak::proto::Provisioning> p;
    std::optional<FoundMailbox> mailbox;
    std::string mailbox_interface;
    if (find_partition(opt.sysfs, provisioning_partition)) {
        auto read = read_measured_provisioning(opt.sysfs, opt.dev, opt.tpm, &frame, &record);
        if (!read) {
            die(read.error());
        }
        p = *read;
    } else {
        auto m = find_mailbox(ak::proto::MailboxTransport::ethernet, opt.sysfs, mac_probe(opt));
        if (!m) {
            die(m.error().step + ": " + m.error().detail +
                " (no hull.conf in this image and no ak-provisioning partition: the model "
                "profile must come over the mailbox)");
        }
        if (m->kind == MailboxKind::packet) {
            mailbox_interface = packet_mailbox_interface(m->bdf, opt);
        }
        auto measured =
            measure_content(ask_helm_for_provisioning(m->bdf, mailbox_interface, opt), opt);
        p = measured.provisioning;
        frame = std::move(measured.frame);
        record = std::move(measured.profile);
        mailbox = std::move(*m);
    }
    if (!p->profile_sha256) {
        die("the provisioning frame names no model profile, and this image has no hull.conf");
    }
    const auto keys = parse_controller_keys(ak::helm::compiled_image_keys());
    if (!keys || keys->empty()) {
        die("no image keys compiled in (AK_HELM_IMAGE_KEYS) to check the model profile with");
    }
    const auto verifier = SignatureVerifier::create(*keys);
    if (!verifier) {
        die(std::string{"image keys: "} + to_string(verifier.error()));
    }
    const auto checked = verify_model_profile(record, *verifier, p->profile_sha256);
    if (!checked) {
        die(to_string(checked.error()));
    }
    const auto& profile = checked->profile;
    std::printf("hull-init: model %s, release %llu, profile sha256 %s\n", profile.model.c_str(),
                static_cast<unsigned long long>(profile.release),
                ak::proto::digest_hex(checked->digest).c_str());
    std::fflush(stdout);
    auto config = parse_host_config(profile.hull);
    if (!config) {
        die("model profile " + profile.model +
            ": hull section:" + std::to_string(config.error().line) + ": " + config.error().reason);
    }
    // The mailbox is found from the frame's transport and the compiled
    // table (task 3): a profile cannot name the function hull needs before
    // it can fetch a profile over the mailbox.
    if (config->mailbox) {
        die("model profile " + profile.model +
            ": its hull section has a mailbox line; a profile has none (hull-init finds the "
            "mailbox from the provisioning frame's transport)");
    }
    // The profile must name where the frame came from: one naming another
    // source would have the agent run on a server ID hull did not read.
    const auto source = mailbox ? ServerIdSource::mailbox : ServerIdSource::partition;
    if (config->server_id_source != source) {
        die("model profile " + profile.model + ": its hull section must say `server-id " +
            (mailbox ? "mailbox` (the frame came over the mailbox)"
                     : "partition` (the frame came from the ak-provisioning partition)"));
    }
    // The helm guests' model lines (task 6): only a kvm host has helm
    // guests to give them to.
    if (!profile.helm.empty() && !config->kvm) {
        die("model profile " + profile.model +
            ": a helm section is only for a profile kvm model's helm guests");
    }
    fs::create_directories(opt.run_dir, ec);
    const auto write = [](const fs::path& path, const std::string& text) {
        std::ofstream out{path, std::ios::trunc};
        out << text;
        out.flush();
        if (!out) {
            die("cannot write " + path.string());
        }
    };
    const auto file = opt.run_dir / "hull.conf";
    write(file, profile.hull);
    fs::path helm_model;
    if (!profile.helm.empty()) {
        helm_model = opt.run_dir / "helm-model.conf";
        write(helm_model, profile.helm);
    }
    return {.config = std::move(*config),
            .file = file,
            .helm_model = std::move(helm_model),
            .provisioning = std::move(p),
            .frame = std::move(frame),
            .mailbox = std::move(mailbox),
            .mailbox_interface = std::move(mailbox_interface)};
}

auto main(int argc, char** argv) -> int {
    const auto opt = parse_args(argc, argv);
    if (opt.mount) {
        mount_all();
    }
    // The UKI's measurement (hull task 10), for the boot log: what the
    // stub put in PCR 11, to compare with the build's pcr11 file.
    if (const auto pcr = read_pcr_sha256(opt.sysfs, uki_pcr)) {
        std::printf("hull-init: PCR %u sha256 %s\n", unsigned{uki_pcr}, pcr->c_str());
    } else {
        std::printf("hull-init: no TPM: the boot is not measured\n");
    }
    std::fflush(stdout);

    const auto allow_list = load_allow_list(opt);
    const auto* const config = &allow_list.config;

    // Guest memory and cores (host-model-profiles Requirement 7, task 12):
    // a release hull's command line has no per-machine hugepages= or
    // isolcpus=, so the profile's lines do it here, before the agent
    // starts any VM, and the pages first, while memory is least
    // fragmented.
    if (config->hugepages) {
        auto got = reserve_hugepages(*config->hugepages, opt.sysfs, opt.procfs);
        if (!got) {
            die(got.error());
        }
        for (const auto& n : *got) {
            std::printf("hull-init: node %u: %u of %u 1 GiB pages reserved\n", unsigned{n.node},
                        unsigned{n.got}, unsigned{n.asked});
        }
    }
    std::string guest_cpu_list;
    if (config->guest_cpus) {
        const auto host = host_cpus(*config->guest_cpus, opt.sysfs);
        if (!host) {
            die(host.error());
        }
        if (auto c = confine_host(*host, opt.sysfs, opt.procfs, opt.cgroup); !c) {
            die(c.error());
        }
        guest_cpu_list = format_cpu_list(*config->guest_cpus).value_or("");
        std::printf("hull-init: guest CPUs %s, host CPUs %s\n", guest_cpu_list.c_str(),
                    format_cpu_list(*host).value_or("").c_str());
    }
    std::fflush(stdout);
#if AK_CARDLESS_HOSTS
    if (config->kvm) {
        // The slot's helm guest image (helm-kvm-guests task 10c): the boot
        // loader's extra file, measured into PCR 13 by systemd-stub. Its
        // signature is checked when the supervisor starts a guest from it.
        const auto image = inspect_helm_guest_image(config->kvm->helm.image);
        if (!image) {
            die(config->kvm->helm.image.string() + ": " + to_string(image.error()));
        }
        std::printf(
            "hull-init: helm guest image version %llu, %llu bytes, matches its descriptor\n",
            static_cast<unsigned long long>(image->image_version),
            static_cast<unsigned long long>(image->size));
        // The slot's storage VM image, measured with it (storage-vm-nvme
        // task 6); hull-agent checks its signature before a storage VM
        // boots from it.
        for (const auto& rule : config->kvm->storage_vms) {
            const auto sv = inspect_host_image(ak::proto::HostImageKind::storage_vm, rule.image);
            if (!sv) {
                die(rule.image.string() + ": " + to_string(sv.error()));
            }
            std::printf(
                "hull-init: storage VM %u image version %llu, %llu bytes, matches its "
                "descriptor\n",
                unsigned{rule.number}, static_cast<unsigned long long>(sv->image_version),
                static_cast<unsigned long long>(sv->size));
        }
        if (const auto pcr = read_pcr_sha256(opt.sysfs, helm_guest_pcr)) {
            std::printf("hull-init: PCR %u sha256 %s\n", unsigned{helm_guest_pcr}, pcr->c_str());
        }
        std::fflush(stdout);
        // hull-agent checks the signature before it boots a guest from it
        // (task 5b); without a key to check it with there is no helm.
        const auto keys = parse_controller_keys(ak::helm::compiled_image_keys());
        if (!keys || keys->empty()) {
            die("profile kvm: no helm image keys compiled in (AK_HELM_IMAGE_KEYS)");
        }
        // server-id mailbox (hull-host-agent task 13c): the mailbox is a
        // helm guest's vsock, which only the agent opens, after it has
        // started the helm group. So the agent asks helm for the frame and
        // measures it; hull-init passes --provision-from-helm.
        if (opt.mount) {
            mount_efivars(opt.sysfs);
        }
    }
#endif  // AK_CARDLESS_HOSTS: a build without it has no kvm lines to read

    // A BlueField-2 host's storage VMs (storage-vm-nvme Requirement 19):
    // the image is in this hull UKI's initramfs (the hull-storage variant),
    // so it was measured into PCR 11 with hull; hull-agent checks its
    // signature before a storage VM boots from it. parse_host_config only
    // gives them with AK_HOST_STORAGE_VM.
    for (const auto& rule : config->storage_vms) {
        const auto sv = inspect_host_image(ak::proto::HostImageKind::storage_vm, rule.image);
        if (!sv) {
            die(rule.image.string() + ": " + to_string(sv.error()));
        }
        std::printf(
            "hull-init: storage VM %u image version %llu, %llu bytes, matches its descriptor\n",
            unsigned{rule.number}, static_cast<unsigned long long>(sv->image_version),
            static_cast<unsigned long long>(sv->size));
    }
    if (!config->storage_vms.empty()) {
        const auto keys = parse_controller_keys(ak::helm::compiled_image_keys());
        if (!keys || keys->empty()) {
            die("storage-vm: no image keys compiled in (AK_HELM_IMAGE_KEYS)");
        }
        std::fflush(stdout);
    }

    for (const auto& rule : config->sriov) {
        const auto pf = find_sriov_pf(rule, opt.sysfs);
        if (!pf) {
            die(pf.error().step + ": " + pf.error().detail);
        }
        if (auto b = bind_to_vfio(*pf, opt.sysfs); !b) {
            die(b.error().step + " " + b.error().detail + ": " +
                std::strerror(b.error().sys_errno));
        }
        if (!bound_to_vfio(*pf, opt.sysfs)) {
            die("bind " + *pf + ": vfio-pci did not take it");
        }
        if (auto v = create_vfs(*pf, rule.vfs, opt.sysfs); !v) {
            die(v.error().step + ": " + v.error().detail +
                (v.error().sys_errno != 0 ? std::string{": "} + std::strerror(v.error().sys_errno)
                                          : std::string{}));
        }
        std::printf("hull-init: PF %s has %u VF(s)\n", pf->c_str(), unsigned{rule.vfs});
    }

    // The mailbox: the baked configuration's `mailbox` line, or the
    // compiled table, whose row the measured frame's transport picks
    // (host-model-profiles task 3). An HTTP-booted host has no frame yet,
    // and only a BlueField-2 HTTP-boots, so its row is Ethernet.
    bool packet = config->mailbox_packet;
    std::string table_mailbox;
    if (allow_list.mailbox) {
        // Found already, to fetch the profile over (task 7).
        table_mailbox = allow_list.mailbox->bdf;
        packet = allow_list.mailbox->kind == MailboxKind::packet;
    } else if (!config->mailbox && !config->kvm) {
        std::optional<ak::proto::MailboxTransport> row;
        if (allow_list.provisioning) {
            row = allow_list.provisioning->mailbox;
        } else if (config->server_id_source == ServerIdSource::mailbox) {
            row = ak::proto::MailboxTransport::ethernet;
        }
        if (!row) {
            die("hull.conf has no mailbox line, and no frame read yet to pick the mailbox table's "
                "row (use server-id partition with a model profile, or add a mailbox line)");
        }
        auto m = find_mailbox(*row, opt.sysfs, mac_probe(opt));
        if (!m) {
            die(m.error().step + ": " + m.error().detail);
        }
        std::printf("hull-init: mailbox table: %s (%s)\n", m->bdf.c_str(), to_string(m->kind));
        std::fflush(stdout);
        table_mailbox = m->bdf;
        packet = m->kind == MailboxKind::packet;
    }

    auto found = discover(*config, opt.sysfs, table_mailbox);
    if (!found) {
        die(found.error().step + ": " + found.error().detail);
    }
    // Direct drives (storage-vm-nvme Requirement 20.1): each one's own,
    // bound and checked alone in its IOMMU group below with the slots'.
    if (auto d = check_direct_drives(*config, *found); !d) {
        die(d.error());
    }

    // A `packet` mailbox is the host port under its own kernel driver
    // (dpu-profiles Requirement 2, fallback): not vfio-pci's, and not in
    // the inventory, so its IOMMU group is the kernel's business.
    std::vector<std::string> all;
    if (!packet && !config->kvm) {
        all.push_back(found->mailbox_bdf);
    }
    for (const auto& f : found->functions) {
        all.push_back(f.bdf);
    }
    // On kvm, the helm group's functions and a VFIO uplink go to vfio-pci
    // too: hull hands them to the active guest and oar-net (task 5b).
    if (config->kvm) {
        all.push_back(config->kvm->helm_disk);
        if (config->kvm->control_port.kind == ak::hull::ControlPortKind::pci) {
            all.push_back(config->kvm->control_port.bdf);
        }
        for (const auto& b : config->kvm->boards) {
            if (!b.uplink_bdf.empty() && b.driver == ak::hull::UplinkDriver::vfio) {
                all.push_back(b.uplink_bdf);
            }
        }
        // Each storage VM's drives and PCI network function, which hull
        // cold-plugs into it by their VFIO groups (storage-vm-nvme task 5):
        // without vfio-pci there is no group node to grant.
        for (const auto& sv : config->kvm->storage_vms) {
            all.insert(all.end(), sv.drives.begin(), sv.drives.end());
            if (sv.net.kind == ak::hull::StorageNetKind::pci) {
                all.push_back(sv.net.bdf);
            }
        }
        // Every drive and whole port a service VM may own (hull-host-agent
        // task 12): the agent reads each drive's serial over VFIO to match
        // the layout, and hands the layout's to the VMs by group. The VFs
        // a layout names are bound once the frame is read, below.
        const auto& allow = config->kvm->service_vms;
        all.insert(all.end(), allow.drives.begin(), allow.drives.end());
        all.insert(all.end(), allow.ports.begin(), allow.ports.end());
    }
    // A BlueField-2 host's storage VMs: their drives and the card's host
    // function each takes for its storage network, as on kvm.
    for (const auto& sv : config->storage_vms) {
        all.insert(all.end(), sv.drives.begin(), sv.drives.end());
        all.push_back(sv.net.bdf);
    }
    for (const auto& bdf : all) {
        if (auto b = bind_to_vfio(bdf, opt.sysfs); !b) {
            die(b.error().step + " " + b.error().detail + ": " +
                std::strerror(b.error().sys_errno));
        }
        if (!bound_to_vfio(bdf, opt.sysfs)) {
            die("bind " + bdf + ": vfio-pci did not take it");
        }
    }
    for (auto& f : found->functions) {
        auto g = isolated_group(f.bdf, opt.sysfs);
        if (!g) {
            die(g.error().detail);
        }
        f.iommu_group = *g;
    }
    std::string mailbox_interface = allow_list.mailbox_interface;
    if (packet && mailbox_interface.empty()) {
        mailbox_interface = packet_mailbox_interface(found->mailbox_bdf, opt);
    } else if (!packet && !config->kvm) {
        if (auto g = isolated_group(found->mailbox_bdf, opt.sysfs); !g) {
            die(g.error().detail);
        }
    }

    // The server ID, and with helm's provisioning frame the boot epoch and
    // the sequence floor (.kiro/specs/cold-start/ Requirement 6). A server
    // ID from the command line comes with neither.
    std::optional<ak::proto::Provisioning> provisioning;
    std::vector<std::byte> frame_bytes;  // the measured frame, when there is one
    std::string boot_function;           // the released boot function, if read from one
    // kvm with server-id mailbox: the agent gets the frame from helm.
    const bool from_helm = config->kvm && config->server_id_source == ServerIdSource::mailbox &&
                           !allow_list.provisioning;
    if (from_helm) {
        // Nothing read yet: the agent asks the active helm guest.
    } else if (config->server_id_source == ServerIdSource::cmdline) {
        if (const auto id = server_id_from_cmdline(slurp(opt.cmdline))) {
            provisioning = ak::proto::Provisioning{.server_id = *id};
        }
    } else if (config->server_id_source == ServerIdSource::partition) {
        // Measured into the TPM before it is read (server-provisioning
        // Requirement 4); a frame that cannot be measured stops the boot.
        // With a model profile it was read (and measured) first, with it.
        if (allow_list.provisioning) {
            provisioning = allow_list.provisioning;
            frame_bytes = allow_list.frame;
        } else {
            auto p = read_measured_provisioning(opt.sysfs, opt.dev, opt.tpm, &frame_bytes);
            if (!p) {
                die(p.error());
            }
            provisioning = *p;
        }
        // Done with the boot function: unbind it so nothing on the host
        // holds it, and tell the agent, which tells helm (Requirement 4.2).
        const auto part = find_partition(opt.sysfs, provisioning_partition);
        if (!part) {
            die(part.error().step + ": " + part.error().detail);
        }
        const auto fn = block_device_function(opt.sysfs, *part);
        if (!fn) {
            die(fn.error().step + ": " + fn.error().detail);
        }
        if (auto r = release_boot_function(opt.sysfs, *fn); !r) {
            die(r.error().step + ": " + r.error().detail +
                (r.error().sys_errno != 0 ? std::string{": "} + std::strerror(r.error().sys_errno)
                                          : std::string{}));
        }
        boot_function = *fn;
    } else if (config->server_id_source == ServerIdSource::mailbox) {
        // HTTP Boot fetched only the UKI: ask helm on the link the agent
        // will use, then measure the frame into the TPM before reading
        // it, as for the partition (Clark's choice, 2026-12-25). With a
        // model profile that was done already, to read the allow-list.
        if (allow_list.provisioning) {
            provisioning = allow_list.provisioning;
            frame_bytes = allow_list.frame;
        } else {
            auto measured = measure_content(
                ask_helm_for_provisioning(found->mailbox_bdf, mailbox_interface, opt), opt);
            provisioning = measured.provisioning;
            frame_bytes = std::move(measured.frame);
        }
    } else {
        const auto text = slurp(config->server_id_file);
        const auto bytes = std::as_bytes(std::span{text});
        std::error_code tpm_error;
        const bool have_tpm = fs::exists(opt.tpm, tpm_error);
        if (ak::proto::is_provisioning_frame(bytes) && !have_tpm) {
            // No TPM, as the boot itself said above: nothing to measure
            // into, so the frame is decoded unmeasured (it still fails
            // closed) and kept for the agent.
            provisioning = provisioning_from_file(bytes);
            if (provisioning) {
                frame_bytes.assign(bytes.begin(), bytes.end());
            }
        } else if (ak::proto::is_provisioning_frame(bytes)) {
            // A frame in a file (hull-host-agent task 12f: a kvm host has
            // no boot function, so harbor bakes the frame into the image)
            // is measured into PCR 15 as the partition's and the mailbox's
            // are, and kept: a service layout in it is handed to the agent
            // and to each service VM byte for byte, and the S3 VM's quote
            // covers it. A decimal server ID stays unmeasured, as before.
            auto p = measure_provisioning(bytes, opt.tpm);
            if (!p) {
                die(p.error().step + ": " + p.error().detail +
                    (p.error().sys_errno != 0
                         ? std::string{": "} + std::strerror(p.error().sys_errno)
                         : std::string{}));
            }
            if (const auto digest = sha256(bytes)) {
                const auto pcr = read_pcr_sha256(opt.sysfs, provisioning_pcr);
                std::printf("hull-init: provisioning sha256 %s, PCR %u sha256 %s\n",
                            ak::proto::digest_hex(*digest).c_str(), unsigned{provisioning_pcr},
                            pcr ? pcr->c_str() : "unreadable");
                std::fflush(stdout);
            }
            provisioning = *p;
            frame_bytes.assign(bytes.begin(), bytes.end());
        } else {
            provisioning = provisioning_from_file(bytes);
        }
    }
    if (from_helm) {
        // The agent learns all of this from helm's frame; nothing is
        // decided here, so nothing here can disagree with it.
        provisioning = ak::proto::Provisioning{};
    } else if (!provisioning) {
        die("no valid server ID");
    }
    // A baked hull.conf and a profile would be two allow-lists: a build
    // that reads its own file refuses a frame naming a profile.
    if (provisioning->profile_sha256 && !allow_list.provisioning) {
        die("the provisioning frame names a model profile, but this image has its own hull.conf "
            "(AK_BAKED_HOST_CONFIG)");
    }
    // The transport helm uses for the mailbox (dpu-profiles task 1). The
    // host configuration's mailbox ID names the function either way: the
    // BAR0 mailbox, or on a BlueField-2 the virtio-net function the
    // Ethernet mailbox runs on (task 3); both are vfio-pci's by now.
    // A `packet` mailbox carries the same frames over the kernel's NIC.
    const bool frames =
        config->kvm || provisioning->mailbox == ak::proto::MailboxTransport::ethernet;
    if (packet && !frames) {
        die("mailbox " + found->mailbox_bdf + " is a packet port, but helm's mailbox is BAR0");
    }
    const char* const transport = config->kvm ? "vsock"
                                  : packet    ? "packet"
                                  : frames    ? "ethernet"
                                              : "bar0";
    const auto server_id = provisioning->server_id;

    std::error_code ec;
    fs::create_directories(opt.run_dir, ec);
    const auto inventory = opt.run_dir / "inventory";
    {
        std::ofstream out{inventory, std::ios::trunc};
        out << format_inventory(found->functions);
        out.flush();
        if (!out) {
            die("cannot write " + inventory.string());
        }
    }
    if (from_helm) {
        std::printf(
            "hull-init: mailbox %s (%s), %zu function(s), server ID, boot epoch and sequence "
            "floor from helm (the agent asks it)\n",
            found->mailbox_bdf.c_str(), transport, found->functions.size());
    } else {
        std::printf(
            "hull-init: mailbox %s (%s), %zu function(s), server %llu, boot epoch %llu, "
            "sequence floor %llu\n",
            found->mailbox_bdf.c_str(), transport, found->functions.size(),
            static_cast<unsigned long long>(server_id),
            static_cast<unsigned long long>(provisioning->boot_epoch),
            static_cast<unsigned long long>(provisioning->sequence_floor));
    }
    std::fflush(stdout);

    // A service layout (hull-host-agent task 12): the agent plans and starts
    // the VMs from the frame itself, which each VM also gets as its initrd,
    // so it is handed over byte for byte. The VFs the layout names go to
    // vfio-pci now; whatever else does not fit, the agent refuses.
    fs::path frame_file;
#if !AK_CARDLESS_HOSTS
    // Service VMs run only on kvm hosts today (cardless-host-option
    // Requirement 2.3).
    if (!provisioning->layout.empty()) {
        die("the provisioning frame has a service VM layout: " +
            std::string{ak::cardless_hosts_off});
    }
#else
    if (!provisioning->layout.empty()) {
        if (!config->kvm || config->kvm->service_vms.empty()) {
            die("the provisioning frame has service-vm lines, but hull.conf has no service-vm "
                "allow-list (profile kvm)");
        }
        const auto layout = ak::hull::parse_service_layout(provisioning->layout);
        if (!layout) {
            die("service layout line " + std::to_string(layout.error().line) + ": " +
                layout.error().reason);
        }
        for (const auto& vm : layout->vms) {
            if (vm.net.kind != ak::hull::ServiceNetKind::vf) {
                continue;
            }
            const auto vf = ak::hull::vf_function(vm.net.bdf, vm.net.vf_index, opt.sysfs);
            if (!vf) {
                die(vf.error());
            }
            if (auto b = bind_to_vfio(*vf, opt.sysfs); !b || !bound_to_vfio(*vf, opt.sysfs)) {
                die("bind " + *vf + ": vfio-pci did not take it");
            }
        }
        frame_file = opt.run_dir / "provisioning-frame";
        std::ofstream out{frame_file, std::ios::binary | std::ios::trunc};
        out.write(reinterpret_cast<const char*>(frame_bytes.data()),
                  static_cast<std::streamsize>(frame_bytes.size()));
        out.flush();
        if (!out || ::chmod(frame_file.c_str(), 0600) != 0) {
            die("cannot write " + frame_file.string());
        }
        std::printf("hull-init: %zu service VM(s)%s\n", layout->vms.size(),
                    layout->mixed ? ", mixed" : "");
        std::fflush(stdout);
    }
#endif  // AK_CARDLESS_HOSTS

    std::vector<std::string> args{opt.agent.string()};
    if (config->kvm) {
        // The agent reads the kvm lines itself, from the same file.
        args.insert(args.end(), {"--hull-conf", allow_list.file.string()});
        if (!allow_list.helm_model.empty()) {
            args.insert(args.end(), {"--helm-model", allow_list.helm_model.string()});
        }
    } else {
        args.insert(args.end(),
                    {"--mailbox", found->mailbox_bdf, "--mailbox-transport", transport});
        // bluefield2's storage VMs: the agent reads their lines itself.
        if (!config->storage_vms.empty()) {
            args.insert(args.end(), {"--storage-conf", allow_list.file.string()});
        }
    }
    if (from_helm) {
        args.insert(args.end(), {"--inventory", inventory.string(), "--provision-from-helm",
                                 "--tpm", opt.tpm.string()});
    } else {
        args.insert(args.end(),
                    {"--inventory", inventory.string(), "--server-id", std::to_string(server_id),
                     "--boot-epoch", std::to_string(provisioning->boot_epoch), "--sequence-floor",
                     std::to_string(provisioning->sequence_floor)});
    }
    if (!mailbox_interface.empty()) {
        args.insert(args.end(), {"--mailbox-interface", mailbox_interface});
    }
    if (!guest_cpu_list.empty()) {
        args.insert(args.end(), {"--guest-cpus", guest_cpu_list});
    }
    if (!boot_function.empty()) {
        args.insert(args.end(), {"--boot-function", boot_function});
    }
    if (!frame_file.empty()) {
        args.insert(args.end(), {"--provisioning-frame", frame_file.string()});
    }
    if (provisioning->cell_id) {
        args.emplace_back(ak::hull::cell_id_option);
        args.push_back(std::to_string(*provisioning->cell_id));
    }
    args.insert(args.end(), opt.agent_args.begin(), opt.agent_args.end());
    std::vector<char*> cargs;
    for (auto& a : args) {
        cargs.push_back(a.data());
    }
    cargs.push_back(nullptr);
    char* const envp[] = {nullptr};
    ::execve(opt.agent.c_str(), cargs.data(), envp);
    die("exec " + opt.agent.string() + ": " + std::strerror(errno));
}
