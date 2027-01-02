// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// hull-agent: the host's one privileged process (.kiro/specs/hull-host-agent/
// tasks 3, 4, 8, 9; design.md "Overview"). hull-init execs it with the
// mailbox's address, the inventory it recorded and the server ID.
//
// Setup, while it still has every capability:
//   - the compiled-in controller keys (controller_keys.hpp, Requirement 4.1);
//   - the inventory file; the CPU topology, isolated CPUs and free 1 GiB
//     pages from sysfs;
//   - the parent cgroup for VMs (<cgroup>/hull, controllers enabled);
//   - the mailbox through VFIO: BAR0 mapped, MSI-X on an eventfd, no DMA;
//     or, with --mailbox-transport ethernet (a BlueField-2, dpu-profiles
//     task 3), the virtio-net function under hull's userspace driver, its
//     rings the only memory the function can reach, carrying the Ethernet
//     mailbox numbered with this boot's epoch; or, with
//     --mailbox-transport packet, the same frames on an AF_PACKET socket
//     bound to --mailbox-interface, the host port hull-init left to its
//     kernel driver (the fallback without the emulation).
// Then it drops every capability it does not need (capabilities.hpp,
// Requirement 9.1), tells helm it (re)started with HOST_FAULT
// agent_restarted (followed by BOOT_RELEASED when hull-init read its
// provisioning frame from helm's boot function and unbound it), and runs
// one loop:
//   - poll the MSI-X eventfd and every VMM's pidfd;
//   - on an interrupt, take commands until the doorbell is quiet;
//   - handle VMM exits and pending detaches;
//   - send the events those produced, after the responses they follow.
//
// Usage:
//   hull-agent --mailbox <bdf> [--mailbox-transport bar0|ethernet|packet]
//              [--mailbox-interface <name>]
//              --inventory <file> --server-id <n>
//              [--boot-epoch <n>] [--sequence-floor <n>] [--boot-function <bdf>]
//              [--cloud-hypervisor <path>] (--firmware <path> |
//              --kernel <path> [--cmdline <text>] [--initramfs <path>])
//              [--run-dir <dir>] [--cgroup <dir>] [--uid-base <n>]
//              [--uid-count <n>] [--sysfs <dir>] [--vmm-stderr] [--cell-id <n>]
//              [--guest-cpus <cpulist>]
//
// --guest-cpus (hull-init passes the allow-list's guest-cpus line: host-
// model-profiles Requirement 7.2) is the tenant pool in place of the
// command line's isolated CPUs, which a release hull has none of.
//
// With --hull-conf naming a hull.conf with `profile kvm` (helm-kvm-guests
// task 5b) there is no --mailbox: the agent starts the helm group from
// the helm guest image it verifies against the compiled-in helm image
// keys (AK_HELM_IMAGE_KEYS), the software boards beside it, and runs
// KvmHost, whose mailbox is the active guest's vsock. --board-dir,
// --oar-net and --oar-blk say where the boards' sockets and programs are.
// hull.conf's storage VMs (storage-vm-nvme task 5) start from their images,
// verified against the same keys, each with an ak-storage-relay
// (--storage-relay names it); tenants' `vfio-user storage-vm` functions
// attach through them. With --provisioning-frame (hull-init's copy of the
// measured frame, when it has a service layout: hull-host-agent task 12)
// the agent reads each allow-listed drive's serial, plans the service VMs,
// starts them from their images with the frame as their initrd, keeps
// what they hold from tenants, and takes no tenants itself (dedicated).
// A mixed layout runs tenants only when the socket split passes (task 12d,
// hull/socket_split.hpp): tenants on the other node(s), else dedicated.
//
// With --provision-from-helm (hull.conf's `server-id mailbox` on kvm,
// hull-host-agent task 13c) there is no --server-id: the agent starts the
// helm group alone and asks the active guest for this boot's frame over
// its mailbox (HelmFrameFetch, hull/kvm_host.hpp), running with server ID
// 0 meanwhile. It extends PCR 15 with the frame's SHA-256 through --tpm
// (default /dev/tpmrm0) before it decodes it, binds the layout's VFs to
// vfio-pci as hull-init does for a frame it read, and only then plans
// everything else from the frame: server ID, epoch, floor, cell and
// service VMs.
//
// With --storage-conf naming a hull.conf with `profile bluefield2` and
// storage-vm lines (storage-vm-nvme Requirement 19, task 19b; a build with
// AK_HOST_STORAGE_VM) the agent also runs those storage VMs beside its
// tenants, verified against the helm image keys as on kvm, with their
// CPUs and pages kept from tenants. Their sidebands are helm's Ethernet
// sideband frames on the mailbox's link, which HostPortSidebands copies to
// and from each VM's vsock port 2050 (so the mailbox must be ethernet or
// packet).
//
// An inventory with nvme_drive entries (direct-drive lines, storage-vm-
// nvme Requirement 20; a build with AK_DIRECT_DRIVES) gives the agent its
// direct drives: it reads each one's identity and sanitizes it before
// CREATE_VM may name it, and again after each VM (hull/direct_drives.hpp).
//
// --cell-id (kythira fleet-cells Requirement 5; hull-init passes the one in
// helm's provisioning file) also trusts the keys the compiled-in root keys
// certify for that cell, which helm sends with CELL_KEY_CHUNK. Without it
// only the root keys verify, and CELL_KEY_CHUNK is answered unsupported.

#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "common/build_options.hpp"
#include "helm/efi_vars.hpp"
#include "helm/mailbox_frame.hpp"
#include "hull/agent_handler.hpp"
#include "hull/capabilities.hpp"
#include "hull/cell_keys.hpp"
#include "hull/controller_keys.hpp"
#include "hull/cpu_topology.hpp"
#include "hull/ethernet_transport.hpp"
#include "helm/image_keys.hpp"
#include "hull/helm_disk_boot.hpp"
#include "hull/helm_supervisor.hpp"
#include "hull/host_setup.hpp"
#include "hull/hull_power.hpp"
#include "hull/kvm_config.hpp"
#include "hull/kvm_host.hpp"
#include "hull/software_board.hpp"
#include "hull/jail.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/mailbox_transport.hpp"
#include "hull/measured_boot.hpp"
#include "hull/resource_allocator.hpp"
#include "hull/sequence_tracker.hpp"
#include "hull/standing_starts.hpp"
#include "hull/initrd_cpio.hpp"
#include "hull/nvme_admin.hpp"
#include "hull/service_vm_commands.hpp"
#include "hull/service_vm_config.hpp"
#include "hull/socket_split.hpp"
#include "hull/service_vm_host.hpp"
#include "hull/service_vm_supervisor.hpp"
#if AK_HOST_STORAGE_VM
#include "hull/storage_attach.hpp"
#include "hull/storage_vm_host.hpp"
#include "hull/storage_vm_supervisor.hpp"
#if AK_CARDLESS_HOSTS
#include "hull/guest_sidebands.hpp"
#endif
#include "hull/host_port_sidebands.hpp"
#endif
#if AK_DIRECT_DRIVES
#include "hull/direct_drives.hpp"
#endif
#include "hull/drive_notes.hpp"
#include "hull/drive_sanitize.hpp"
#include "hull/signature_verifier.hpp"
#include "hull/vfio_mailbox.hpp"
#include "hull/vfio_pci_function.hpp"
#include "proto/provisioning.hpp"
#include "hull/virtio_net_driver.hpp"
#include "hull/vm_cgroup.hpp"
#include "hull/vm_supervisor.hpp"
#include "hull/vmm_launcher.hpp"

namespace fs = std::filesystem;
namespace mb = ak::helm::mailbox;
using namespace ak::hull;

namespace {

struct Options {
    std::string mailbox;
    bool ethernet{false};  // --mailbox-transport ethernet
    bool packet{false};    // --mailbox-transport packet
    std::string mailbox_interface;
    fs::path inventory;
    mb::ServerId server_id{mb::no_server_id};
    // From helm's provisioning file (.kiro/specs/cold-start/ Requirement 6):
    // this boot's number and the last sequence number helm relayed before
    // it, below which every command is a replay.
    std::uint64_t boot_epoch{0};
    std::uint64_t sequence_floor{0};
    // The boot function hull-init read the provisioning frame from and then
    // unbound (server-provisioning Requirement 4.2); empty when the server
    // ID came from elsewhere.
    std::string boot_function;
    fs::path cloud_hypervisor{"/usr/bin/cloud-hypervisor"};
    BootPayload payload;
    fs::path run_dir{"/run/hull"};
    fs::path cgroup{"/sys/fs/cgroup"};
    uid_t uid_base{100'000};
    std::uint32_t uid_count{4096};
    fs::path sysfs{"/sys"};
    // The guest CPUs from the allow-list's guest-cpus line (host-model-
    // profiles Requirement 7.2), which hull-init kept its own work off;
    // unset = the command line's isolated CPUs.
    std::optional<std::vector<CpuId>> guest_cpus;
    bool vmm_stderr{false};
    std::optional<std::uint32_t> cell_id;
    fs::path hull_conf;     // kvm
    fs::path helm_model;    // kvm: the model profile's helm section (hull-init's copy)
    fs::path storage_conf;  // bluefield2 with storage VMs
    BoardLaunchConfig boards;
    fs::path storage_relay{"/usr/sbin/ak-storage-relay"};  // kvm with storage VMs
    fs::path provisioning_frame;        // kvm with a service layout (hull-init's copy)
    bool provision_from_helm{false};    // kvm with server-id mailbox (task 13c)
    fs::path tpm{"/dev/tpmrm0"};        // where --provision-from-helm measures the frame
    fs::path cmdline{"/proc/cmdline"};  // the measured kernel command line (task 12d)
};

[[noreturn]] auto die(const std::string& what) -> void {
    std::fprintf(stderr, "hull-agent: %s\n", what.c_str());
    std::fflush(stderr);
    std::_Exit(1);
}

template<typename T> auto number(std::string_view s, const char* what) -> T {
    T v{};
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size()) {
        die(std::string{"bad "} + what);
    }
    return v;
}

auto parse_args(int argc, char** argv) -> Options {
    Options o;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a{argv[i]};
        auto value = [&]() -> std::string_view {
            if (i + 1 >= argc) {
                die("missing value for " + std::string{a});
            }
            return argv[++i];
        };
        if (a == "--mailbox") {
            o.mailbox = value();
        } else if (a == "--mailbox-transport") {
            const auto t = value();
            if (t != "bar0" && t != "ethernet" && t != "packet") {
                die("--mailbox-transport is bar0, ethernet or packet");
            }
            o.ethernet = t == "ethernet";
            o.packet = t == "packet";
        } else if (a == "--mailbox-interface") {
            o.mailbox_interface = value();
        } else if (a == "--inventory") {
            o.inventory = value();
        } else if (a == "--server-id") {
            o.server_id = number<mb::ServerId>(value(), "--server-id");
        } else if (a == "--boot-epoch") {
            o.boot_epoch = number<std::uint64_t>(value(), "--boot-epoch");
        } else if (a == "--sequence-floor") {
            o.sequence_floor = number<std::uint64_t>(value(), "--sequence-floor");
        } else if (a == "--boot-function") {
            o.boot_function = value();
            if (!valid_bdf(o.boot_function)) {
                die("bad --boot-function");
            }
        } else if (a == "--cloud-hypervisor") {
            o.cloud_hypervisor = value();
        } else if (a == "--firmware") {
            o.payload.firmware = value();
        } else if (a == "--kernel") {
            o.payload.kernel = value();
        } else if (a == "--cmdline") {
            o.payload.cmdline = value();
        } else if (a == "--initramfs") {
            o.payload.initramfs = value();
        } else if (a == "--run-dir") {
            o.run_dir = value();
        } else if (a == "--cgroup") {
            o.cgroup = value();
        } else if (a == "--uid-base") {
            o.uid_base = number<uid_t>(value(), "--uid-base");
        } else if (a == "--uid-count") {
            o.uid_count = number<std::uint32_t>(value(), "--uid-count");
        } else if (a == "--sysfs") {
            o.sysfs = value();
        } else if (a == "--guest-cpus") {
            auto cpus = parse_cpu_list(value());
            if (!cpus || cpus->empty()) {
                die("--guest-cpus takes a non-empty cpulist");
            }
            o.guest_cpus = std::move(*cpus);
        } else if (a == "--hull-conf") {
            o.hull_conf = value();
        } else if (a == "--helm-model") {
            o.helm_model = value();
        } else if (a == "--storage-conf") {
            o.storage_conf = value();
        } else if (a == "--board-dir") {
            o.boards.dir = value();
        } else if (a == "--oar-net") {
            o.boards.oar_net = value();
        } else if (a == "--oar-blk") {
            o.boards.oar_blk = value();
        } else if (a == "--storage-relay") {
            o.storage_relay = value();
        } else if (a == "--provisioning-frame") {
            o.provisioning_frame = value();
        } else if (a == "--provision-from-helm") {
            o.provision_from_helm = true;
        } else if (a == "--tpm") {
            o.tpm = value();
        } else if (a == "--vmm-stderr") {
            o.vmm_stderr = true;
        } else if (a == cell_id_option) {
            if (!parse_cell_option(a, value(), o.cell_id).value_or(false)) {
                die("bad --cell-id");
            }
        } else {
            die("unknown argument " + std::string{a});
        }
    }
    if (o.inventory.empty()) {
        die("--inventory is required");
    }
    // From helm, the frame gives the server ID and the rest (task 13c).
    if (o.provision_from_helm) {
        if (o.hull_conf.empty() || o.server_id != mb::no_server_id || o.boot_epoch != 0 ||
            o.sequence_floor != 0 || o.cell_id || !o.provisioning_frame.empty()) {
            die("--provision-from-helm goes with --hull-conf, and without --server-id, "
                "--boot-epoch, --sequence-floor, --cell-id and --provisioning-frame");
        }
    } else if (o.server_id == mb::no_server_id) {
        die("--server-id is required");
    }
    // A kvm host's mailbox is a guest's vsock: hull.conf instead.
    if (o.hull_conf.empty() == !valid_bdf(o.mailbox)) {
        die("exactly one of --mailbox and --hull-conf");
    }
    if (!o.provisioning_frame.empty() && o.hull_conf.empty()) {
        die("--provisioning-frame goes with --hull-conf");
    }
    if (!o.helm_model.empty() && o.hull_conf.empty()) {
        die("--helm-model goes with --hull-conf");
    }
    if (!o.storage_conf.empty() && (!o.hull_conf.empty() || (!o.ethernet && !o.packet))) {
        die("--storage-conf goes with --mailbox-transport ethernet or packet (kvm's storage VMs "
            "are in --hull-conf)");
    }
    if (o.packet == o.mailbox_interface.empty()) {
        die("--mailbox-interface goes with --mailbox-transport packet, and only with it");
    }
    if (o.payload.firmware.empty() == o.payload.kernel.empty()) {
        die("exactly one of --firmware and --kernel");
    }
    if (o.uid_base == 0 || o.uid_count == 0) {
        die("the VM UID range must be non-root and non-empty");
    }
    return o;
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

// The CPUs guests may run on: hull-init's --guest-cpus, else the ones the
// command line isolated.
auto guest_cpu_pool(const Options& opt) -> std::expected<std::vector<CpuId>, TopologyError> {
    if (opt.guest_cpus) {
        return *opt.guest_cpus;
    }
    return load_isolated_cpus(opt.sysfs);
}

// The agent's own cgroup for VMs: <root>/hull with the VM controllers on.
auto vm_cgroup_parent(const fs::path& root) -> int {
    const auto dir = root / "hull";
    if (::mkdir(dir.c_str(), 0755) != 0 && errno != EEXIST) {
        die("mkdir " + dir.string() + ": " + std::strerror(errno));
    }
    const int fd = ::open(dir.c_str(), O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        die("open " + dir.string() + ": " + std::strerror(errno));
    }
    if (auto r = enable_vm_controllers(fd); !r) {
        die("enable controllers in " + dir.string() + ": " + to_string(r.error().error));
    }
    return fd;
}

#if AK_DIRECT_DRIVES
// The direct drives (storage-vm-nvme Requirement 20): the inventory's
// nvme_drive functions, sanitized and checked over hull's admin queue.
struct DirectDriveStack {
    // Neither sanitizer nor probe moves, so the stack is made in place.
    explicit DirectDriveStack(const std::string& sysfs)
        : sanitizer{
              {.sysfs = sysfs, .dev = "/dev", .admin = {}, .deadline = std::chrono::hours{12}}},
          probe{{.sysfs = sysfs, .dev = "/dev", .admin = {}}} {}

    NvmeDriveSanitizer sanitizer;
    NvmeDriveProbe probe;
    std::optional<DirectDrives> drives;
};

auto make_direct_drives(const DeviceInventory& inventory, const Options& opt)
    -> std::unique_ptr<DirectDriveStack> {
    std::vector<InventoryEntry> entries;
    for (const auto& e : inventory.entries()) {
        if (e.ref.type == mb::DeviceType::nvme_drive) {
            entries.push_back(e);
        }
    }
    if (entries.empty()) {
        return nullptr;
    }
    auto stack = std::make_unique<DirectDriveStack>(opt.sysfs.string());
    stack->drives.emplace(std::move(entries), stack->sanitizer, stack->probe);
    return stack;
}
#endif

#if AK_HOST_STORAGE_VM
// The storage VMs and what serves them (storage-vm-nvme tasks 5 and 19),
// on kvm or bluefield2: each VM from its verified image as a kernel (their
// VMMs may read every one), its supervisor, the relays that join tenants'
// controllers to it, and the host loop that steps them. Each member is
// made once and never moved, since the later ones keep references to the
// earlier.
struct StorageStack {
    std::vector<std::uint8_t> numbers;
    std::unique_ptr<JailedVmmLauncher> vmms;
    std::unique_ptr<JailedStorageVmLauncher> launcher;
    std::unique_ptr<StorageVmSupervisor> vms;
    std::unique_ptr<JailedRelayLauncher> relay_launcher;
    std::unique_ptr<StorageAttach> attach;
    std::unique_ptr<StorageVmHost> host;
};

auto make_storage_stack(std::span<const StorageVmRule> rules, const Options& opt,
                        const VmmLaunchConfig& tenant_launch, UidPool& uids,
                        SignatureVerifier& image_verifier, mb::ServerId server_id)
    -> std::unique_ptr<StorageStack> {
    auto plans = storage_vm_plans(rules, opt.sysfs, opt.boards.dir);
    if (!plans) {
        die(plans.error());
    }
    auto s = std::make_unique<StorageStack>();
    std::map<std::uint8_t, BootPayload> payloads;
    VmmLaunchConfig launch = tenant_launch;
    launch.payload = {};
    launch.mems = "0";  // as the helm group and boards
    // A debug build's storage VM console, as the helm guests'.
    launch.stdout_fd = opt.vmm_stderr ? STDERR_FILENO : -1;
    std::set<std::uint8_t> relay_interrupts;
    for (const auto& rule : rules) {
        if (const auto img = load_storage_vm_image(rule.image, image_verifier); !img) {
            die(rule.image.string() + ": " + to_string(img.error()));
        }
        payloads[rule.number] = storage_vm_payload(rule, server_id);
        launch.extra_paths.push_back({.path = rule.image, .access = PathAccess::read_only});
        s->numbers.push_back(rule.number);
        if (!rule.direct_interrupts) {
            relay_interrupts.insert(rule.number);
        }
    }
    const auto log = [](const std::string& line) {
        std::fprintf(stderr, "hull-agent: %s\n", line.c_str());
    };
    s->vmms = std::make_unique<JailedVmmLauncher>(launch, uids);
    s->launcher = std::make_unique<JailedStorageVmLauncher>(
        *s->vmms, std::move(payloads), opt.run_dir, default_doorbell_dir, opt.vmm_stderr);
    s->vms = std::make_unique<StorageVmSupervisor>(
        StorageVmSupervisorConfig{.vms = std::move(*plans)}, *s->launcher);
    s->relay_launcher = std::make_unique<JailedRelayLauncher>(uids, opt.storage_relay,
                                                              opt.vmm_stderr ? STDERR_FILENO : -1);
    s->attach = std::make_unique<StorageAttach>(
        StorageAttachConfig{.run_dir = opt.run_dir / "storage",
                            .relay_interrupts = std::move(relay_interrupts),
                            .log = log},
        *s->vms, *s->relay_launcher, s->numbers);
    s->host = std::make_unique<StorageVmHost>(
        StorageVmHostConfig{.numbers = s->numbers, .log = log}, *s->vms, *s->attach);
    return s;
}
#endif  // AK_HOST_STORAGE_VM

#if AK_CARDLESS_HOSTS
auto say(const std::string& line) -> void {
    std::fprintf(stderr, "hull-agent: %s\n", line.c_str());
}

// A storage host's service VMs (hull-host-agent task 12b): the layout in
// hull-init's copy of the measured frame, each allow-listed drive's
// serial read over VFIO, and the plans those make. A layout that does not
// fit is logged and runs nothing; the host stays dedicated either way.
struct ServicePlan {
    std::vector<ServiceVmPlan> plans;
    std::vector<ServiceDrive> drives;  // the allow-listed drives' serials
    std::vector<std::byte> frame;
    bool dedicated{false};
    std::uint32_t hugepages{0};
    // service-vm-mixed (task 12d): the split when every check passed, else
    // the check that failed (none when the host is not mixed).
    std::optional<SocketSplit> split;
    SplitRefusal refusal;
};

auto plan_services(const Options& opt, const KvmConfig& kvm, const CpuTopology& topology,
                   const std::vector<CpuId>& cpus, std::span<const std::byte> measured)
    -> ServicePlan {
    ServicePlan out;
    if (measured.empty()) {
        return out;
    }
    out.frame.assign(measured.begin(), measured.end());
    const auto frame = ak::proto::decode_provisioning(out.frame);
    if (!frame) {
        die("provisioning frame: " + std::string{ak::proto::to_string(frame.error())});
    }
    const auto layout = parse_service_layout(frame->layout);
    if (!layout) {
        die("service layout line " + std::to_string(layout.error().line) + ": " +
            layout.error().reason);
    }
    if (layout->empty()) {
        return out;
    }
    out.dedicated = true;
    std::vector<ServiceDrive> drives;
    for (const auto& bdf : kvm.service_vms.drives) {
        auto fn = VfioPciFunction::open(bdf, opt.sysfs.string(), "/dev", nvme::window_bytes);
        if (!fn) {
            say("service VM drive " + bdf + ": cannot open it over VFIO");
            continue;
        }
        const auto serial = read_drive_serial(**fn);
        if (!serial) {
            say("service VM drive " + bdf + ": no serial (" + to_string(serial.error()) + ")");
            continue;
        }
        drives.push_back({.bdf = bdf, .serial = *serial});
    }
    out.drives = drives;
    auto plans = plan_service_vms(*layout, kvm.service_vms, drives, cpus, opt.sysfs);
    if (!plans) {
        say("service layout line " + std::to_string(plans.error().line) +
            " refused: " + plans.error().reason + "; no service VM runs");
        return out;
    }
    out.plans = std::move(*plans);
    for (const auto& p : out.plans) {
        out.hugepages += service_vm_allocation(p).hugepages;
    }
    if (!layout->mixed) {
        return out;
    }
    // Mixed: tenants only with the socket split (Requirement 11.10),
    // checked before anything starts; else dedicated, with the check.
    const auto host = load_host_numa(opt.sysfs, held_functions(out.plans), opt.cmdline);
    if (!host) {
        out.refusal = {.check = SplitCheck::numa_nodes, .detail = host.error()};
    } else if (auto split = check_socket_split(*host, topology, out.plans, cpus); !split) {
        out.refusal = std::move(split.error());
    } else {
        out.split = std::move(*split);
        out.dedicated = false;
        say("service-vm-mixed: service VMs on node " + std::to_string(out.split->service_node) +
            ", tenants on node(s) " + format_node_list(out.split->tenant_nodes));
        return out;
    }
    say(std::string{"service-vm-mixed refused, check "} + to_string(out.refusal.check) + ": " +
        out.refusal.detail + "; dedicated");
    return out;
}

// Who this boot is: from hull-init's arguments, or from helm's frame.
struct Identity {
    mb::ServerId server_id{mb::no_server_id};
    std::uint64_t boot_epoch{0};
    std::uint64_t sequence_floor{0};
    std::optional<std::uint32_t> cell_id;
    std::optional<mb::Provisioned> provisioned;  // from helm: what each helm is told
};

// The first phase of a host provisioned from helm (task 13c): the helm
// group alone, until the active guest has given this boot's content.
auto fetch_from_helm(HelmSupervisor& helm, const SignatureVerifier& verifier) -> FetchedFrame {
    HelmFrameFetch fetch{{.resend = std::chrono::milliseconds{250},
                          .unprovisioned_retry = std::chrono::seconds{5},
                          .log = say},
                         helm,
                         verifier};
    say("server-id mailbox: starting the helm group to ask it for this boot's frame");
    while (!fetch.done()) {
        fetch.step();
        if (fetch.done()) {
            break;
        }
        std::vector<pollfd> fds;
        for (const int fd : fetch.fds()) {
            fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
        }
        const int r = ::poll(fds.data(), fds.size(), static_cast<int>(fetch.timeout().count()));
        if (r < 0 && errno != EINTR) {
            die(std::string{"poll: "} + std::strerror(errno));
        }
    }
    return fetch.take();
}

// helm's content, measured before a byte of it is read: PCR 15 is
// extended with the frame's SHA-256 (as hull-init does for the partition,
// the mailbox and a frame in a file), then the frame is decoded, then the
// VFs its layout names go to vfio-pci, as hull-init binds them for a
// frame it read. A model profile cannot come this way: hull.conf was read
// before the agent started (host-model-profiles task 6 is left).
auto take_helm_frame(const Options& opt, const KvmConfig& kvm, std::span<const std::byte> content)
    -> Identity {
    const auto digest = sha256(content);
    if (!digest) {
        die("helm's provisioning frame: cannot hash it");
    }
    std::expected<ak::proto::Provisioning, std::string> p = std::unexpected(std::string{});
    std::error_code tpm_error;
    if (fs::exists(opt.tpm, tpm_error)) {
        auto m = measure_provisioning(content, opt.tpm);
        if (!m) {
            die("helm's provisioning frame: " + m.error().step + ": " + m.error().detail +
                (m.error().sys_errno != 0 ? std::string{": "} + std::strerror(m.error().sys_errno)
                                          : std::string{}));
        }
        p = *m;
        const auto pcr = read_pcr_sha256(opt.sysfs, provisioning_pcr);
        say("provisioning sha256 " + ak::proto::digest_hex(*digest) + ", PCR " +
            std::to_string(provisioning_pcr) + " sha256 " + (pcr ? *pcr : "unreadable"));
    } else {
        // No TPM (a test host, as hull-init's frame-in-a-file case): the
        // frame is decoded unmeasured, which still fails closed.
        auto d = ak::proto::decode_provisioning(content);
        if (!d) {
            die("helm's provisioning frame: " + std::string{ak::proto::to_string(d.error())});
        }
        p = *d;
        say("no TPM at " + opt.tpm.string() + ": helm's provisioning frame is not measured");
    }
    if (p->profile_sha256) {
        die("helm's provisioning frame names a model profile; on kvm hull.conf was read before "
            "the frame, so a profile cannot come from helm yet");
    }
    if (!p->layout.empty()) {
        if (kvm.service_vms.empty()) {
            die("helm's provisioning frame has service-vm lines, but hull.conf has no service-vm "
                "allow-list");
        }
        const auto layout = parse_service_layout(p->layout);
        if (!layout) {
            die("service layout line " + std::to_string(layout.error().line) + ": " +
                layout.error().reason);
        }
        for (const auto& vm : layout->vms) {
            if (vm.net.kind != ServiceNetKind::vf) {
                continue;
            }
            const auto vf = vf_function(vm.net.bdf, vm.net.vf_index, opt.sysfs);
            if (!vf) {
                die(vf.error());
            }
            if (auto b = bind_to_vfio(*vf, opt.sysfs); !b || !bound_to_vfio(*vf, opt.sysfs)) {
                die("bind " + *vf + ": vfio-pci did not take it");
            }
        }
    }
    say("from helm: server " + std::to_string(p->server_id) + ", boot epoch " +
        std::to_string(p->boot_epoch) + ", sequence floor " + std::to_string(p->sequence_floor));
    return {.server_id = p->server_id,
            .boot_epoch = p->boot_epoch,
            .sequence_floor = p->sequence_floor,
            .cell_id = p->cell_id,
            .provisioned = mb::Provisioned{.boot_epoch = p->boot_epoch, .sha256 = *digest}};
}

// The kvm host (helm-kvm-guests task 5b): the helm group, the boards and
// the tenants, with the mailbox following the active guest. Never returns.
[[noreturn]] auto run_kvm(const Options& opt, std::span<const ControllerKey> controller_keys,
                          SignatureVerifier& given_verifier) -> void {
    const auto config = parse_host_config(slurp(opt.hull_conf));
    if (!config) {
        die(opt.hull_conf.string() + ":" + std::to_string(config.error().line) + ": " +
            config.error().reason);
    }
    if (!config->kvm) {
        die(opt.hull_conf.string() + " is not profile kvm");
    }
    const auto& kvm = *config->kvm;

    // The image the helm group boots: the slot's, measured into PCR 13 by
    // the boot loader, and signed by a helm image key.
    const auto image_keys = parse_controller_keys(ak::helm::compiled_image_keys());
    if (!image_keys || image_keys->empty()) {
        die("no helm image keys compiled in (AK_HELM_IMAGE_KEYS): the helm guest image "
            "cannot be verified");
    }
    auto image_verifier = SignatureVerifier::create(*image_keys);
    if (!image_verifier) {
        die(std::string{"helm image keys: "} + to_string(image_verifier.error()));
    }
    const auto image = load_helm_guest_image(kvm.helm.image, *image_verifier);
    if (!image) {
        die(kvm.helm.image.string() + ": " + to_string(image.error()));
    }

    auto entries = parse_inventory(slurp(opt.inventory));
    if (!entries) {
        die(opt.inventory.string() + ":" + std::to_string(entries.error().line) + ": " +
            entries.error().reason);
    }
    for (auto& e : kvm_board_inventory(kvm)) {
        entries->push_back(std::move(e));
    }

    // Tenants get what the helm seats and boards leave.
    const auto topology = load_cpu_topology(opt.sysfs);
    const auto isolated = guest_cpu_pool(opt);
    const auto pages = load_free_1g_hugepages(opt.sysfs);
    if (!topology || !isolated || !pages) {
        die("cannot read the CPU topology, isolated CPUs or 1 GiB pages from sysfs");
    }
    const int cgroup_parent = vm_cgroup_parent(opt.cgroup);
    std::error_code ec;
    fs::create_directories(opt.run_dir, ec);
    fs::create_directories(opt.boards.dir, ec);

    UidPool uids{opt.uid_base, opt.uid_count};
    VmmLaunchConfig tenant_launch;
    tenant_launch.cloud_hypervisor = opt.cloud_hypervisor;
    tenant_launch.payload = opt.payload;
    tenant_launch.run_dir = opt.run_dir;
    tenant_launch.cgroup_parent_fd = cgroup_parent;
    tenant_launch.stderr_fd = opt.vmm_stderr ? STDERR_FILENO : -1;
    tenant_launch.stdout_fd = opt.vmm_stderr ? STDERR_FILENO : -1;
    // The helm group: the image as each guest's kernel, and with a model
    // profile its helm section as an initrd (host-model-profiles task 6),
    // which the guest's kernel unpacks over the image's own root, so the
    // guest finds it at /etc/ak/helm.conf.d/model.conf beside the image's
    // generic helm.conf. hull-init checked it with the profile.
    BootPayload helm_payload{
        .firmware = {}, .kernel = kvm.helm.image, .cmdline = {}, .initramfs = {}};
    VmmLaunchConfig helm_launch = tenant_launch;
    if (!opt.helm_model.empty()) {
        const auto text = slurp(opt.helm_model);
        const auto bytes = std::as_bytes(std::span{text});
        const auto initrd = opt.run_dir / "helm-guest-initrd";
        const auto archive = helm_guest_initrd(bytes);
        std::ofstream out{initrd, std::ios::binary | std::ios::trunc};
        out.write(reinterpret_cast<const char*>(archive.data()),
                  static_cast<std::streamsize>(archive.size()));
        out.close();
        if (!out || ::chmod(initrd.c_str(), 0644) != 0) {
            die("cannot write " + initrd.string());
        }
        helm_payload.initramfs = initrd;
        helm_launch.extra_paths.push_back({.path = initrd, .access = PathAccess::read_only});
        say("helm guests: the model profile's helm section as their initrd (" +
            std::to_string(text.size()) + " bytes)");
    }
    // Helm guest images taken by the image stream for a planned handover
    // (task 5b): a root-owned directory the helm VMMs may only read, whose
    // files hull writes only once they verify under the helm image keys.
    const auto helm_images = opt.run_dir / "helm-images";
    if (std::error_code dir_ec;
        !std::filesystem::create_directories(helm_images, dir_ec) && dir_ec) {
        die("cannot make " + helm_images.string() + ": " + dir_ec.message());
    }
    if (::chmod(helm_images.c_str(), 0755) != 0) {
        die("cannot open " + helm_images.string() + " to the helm guests' VMMs");
    }
    helm_launch.extra_paths.push_back({.path = helm_images, .access = PathAccess::read_only});
    helm_launch.mems = "0";
    helm_launch.payload = helm_payload;
    // --vmm-stderr (a debug image): each helm guest's serial console too
    // (tenant_launch's stdout), so the host's console shows the guest
    // boot and helm's own lines.
    JailedVmmLauncher helm_vmms{helm_launch, uids};
    JailedHelmGuestLauncher guests{helm_vmms, helm_payload, opt.run_dir, helm_tpm(kvm),
                                   opt.vmm_stderr};
    auto functions = helm_functions(kvm, opt.sysfs, opt.boards.dir);
    if (!functions) {
        die(functions.error());
    }
    HelmSupervisor helm{{.seats = kvm_seats(kvm),
                         .functions = std::move(*functions),
                         .measured_image = image->digest},
                        guests};

    // The frame: hull-init's copy of the one it measured, or, provisioned
    // from helm (task 13c), the active helm guest's, asked for before
    // anything that needs the server ID, the epoch or the layout.
    Identity id{.server_id = opt.server_id,
                .boot_epoch = opt.boot_epoch,
                .sequence_floor = opt.sequence_floor,
                .cell_id = opt.cell_id,
                .provisioned = std::nullopt};
    std::vector<std::byte> measured;
    std::optional<FetchedFrame> fetched;
    if (!opt.provisioning_frame.empty()) {
        const auto text = slurp(opt.provisioning_frame);
        const auto bytes = std::as_bytes(std::span{text});
        measured.assign(bytes.begin(), bytes.end());
    }
    if (opt.provision_from_helm) {
        fetched = fetch_from_helm(helm, given_verifier);
        measured = fetched->content;
        id = take_helm_frame(opt, kvm, measured);
    }
    // A cell in helm's frame: its certified keys verify too, as with
    // hull-init's --cell-id.
    std::optional<SignatureVerifier> cell_verifier;
    if (fetched && id.cell_id) {
        auto v = make_controller_verifier(controller_keys, id.cell_id);
        if (!v) {
            die(std::string{"controller keys: "} + to_string(v.error()));
        }
        cell_verifier.emplace(std::move(*v));
    }
    SignatureVerifier& verifier = cell_verifier ? *cell_verifier : given_verifier;

    // The service VMs (hull-host-agent task 12): the frame's layout,
    // planned against the allow-list and the serials read here.
    const auto service =
        plan_services(opt, kvm, *topology, kvm_tenant_cpus(*isolated, kvm), measured);
    const auto reserved_pages =
        kvm_helm_hugepages(kvm) + kvm_storage_vm_hugepages(kvm) + service.hugepages;
    if (*pages < reserved_pages) {
        die("fewer free 1 GiB pages than the helm seats, storage VMs and service VMs need");
    }
    // A host with service VMs is dedicated (Requirement 11.9): no tenant
    // CPUs or pages, so every CREATE_VM is refused and capacity is zero.
    // A mixed one that passed the split gives tenants only the other
    // nodes' CPUs and pages, counting the helm seats', boards' and storage
    // VMs' pages as if all came from there.
    auto tenant_cpus = kvm_tenant_cpus(*isolated, kvm);
    auto tenant_pages = *pages - reserved_pages;
    if (service.split) {
        tenant_cpus = service.split->tenant_cpus;
        const auto others = reserved_pages - service.hugepages;
        tenant_pages = std::min(tenant_pages, service.split->tenant_pages > others
                                                  ? service.split->tenant_pages - others
                                                  : 0U);
    } else if (service.dedicated) {
        tenant_cpus.clear();
        tenant_pages = 0;
    }
    ResourceAllocator allocator{*topology, tenant_cpus, tenant_pages};
    // What a service VM holds is no tenant's (Requirement 11.4): a command
    // naming it finds no such device.
    const auto held = held_functions(service.plans);
    std::erase_if(*entries, [&held](const InventoryEntry& e) {
        return !e.bdf.empty() && std::ranges::find(held, e.bdf) != held.end();
    });
    const DeviceInventory inventory{*entries};

    if (service.split) {
        tenant_launch.mems = format_node_list(service.split->tenant_nodes);
    }
    JailedVmmLauncher tenant_vmms{tenant_launch, uids};
    tenant_launch.mems = "0";  // what the helm group, boards and storage VMs copy
    SysfsFunctionResetter resetter{opt.sysfs};
    VmSupervisor tenants{allocator, tenant_vmms, resetter, inventory, opt.payload};
    AgentHandler handler{tenants};
#if AK_DIRECT_DRIVES
    // Started now: their events wait in the supervisor for helm's mailbox.
    const auto direct = make_direct_drives(inventory, opt);
    if (direct) {
        tenants.set_direct_drives(&*direct->drives);
        direct->drives->start();
        (void)tenants.poll_drives();
    }
#endif
    // --vmm-stderr (a debug image): tenants' serial consoles go to the VMM's
    // stdout, the host's console, as the helm guests' and storage VMs' do,
    // so harbor reads what its tenant program prints (the latency numbers).
    if (opt.vmm_stderr) {
        tenants.set_vm_extras({.serial_tty = true});
    }

    // The software boards.
    auto rules = kvm.boards;
    if (auto r = resolve_board_uplinks(rules, opt.sysfs); !r) {
        die(r.error());
    }
    std::vector<fs::path> sidebands;
    sidebands.reserve(rules.size());
    for (const auto& b : rules) {
        sidebands.push_back(board_sideband(opt.boards.dir, b.board));
    }
    BoardLaunchConfig board_launch = opt.boards;
    board_launch.cgroup_parent_fd = cgroup_parent;
    board_launch.stderr_fd = opt.vmm_stderr ? STDERR_FILENO : -1;
    JailedBoardLauncher board_launcher{board_launch, uids};
    BoardSupervisor boards{std::move(rules), board_launcher};

#if AK_HOST_STORAGE_VM
    // The storage VMs (CONFIG_AK_HOST_STORAGE_VM too). None configured:
    // nothing is made and tenants' memory stays as it is.
    auto storage = make_storage_stack(kvm.storage_vms, opt, tenant_launch, uids, *image_verifier,
                                      id.server_id);
    std::optional<GuestSidebands> storage_sidebands;
    if (!storage->numbers.empty()) {
        tenants.set_storage_functions(storage->attach.get());
        storage_sidebands.emplace(storage->numbers);
        storage->host->set_sidebands(&*storage_sidebands);
    }
#endif

    // The service VMs, each from its service's verified image as a kernel
    // and the measured frame as its initrd.
    std::vector<ServiceVmPlan> service_plans;
    std::map<ak::proto::ServiceKind, BootPayload> service_payloads;
    VmmLaunchConfig service_launch = tenant_launch;
    service_launch.payload = {};
    if (service.split) {
        service_launch.mems = std::to_string(service.split->service_node);
    }
    service_launch.stdout_fd = opt.vmm_stderr ? STDERR_FILENO : -1;
    if (!service.plans.empty()) {
        const auto initrd = opt.run_dir / "service-vm-initrd";
        const auto archive = service_vm_initrd(service.frame);
        std::ofstream out{initrd, std::ios::binary | std::ios::trunc};
        out.write(reinterpret_cast<const char*>(archive.data()),
                  static_cast<std::streamsize>(archive.size()));
        out.flush();
        if (!out || ::chmod(initrd.c_str(), 0644) != 0) {
            die("cannot write " + initrd.string());
        }
        service_launch.extra_paths.push_back({.path = initrd, .access = PathAccess::read_only});
        for (const auto& p : service.plans) {
            const std::string name{ak::proto::to_string(p.service())};
            if (const auto img = load_service_vm_image(p.image, *image_verifier, p.service());
                !img) {
                say(name + " service VM image " + p.image.string() + ": " + to_string(img.error()) +
                    "; it does not run");
                continue;
            }
            service_payloads[p.service()] = service_vm_payload(p, initrd);
            service_launch.extra_paths.push_back(
                {.path = p.image, .access = PathAccess::read_only});
            service_plans.push_back(p);
        }
    }
    JailedVmmLauncher service_vmms{service_launch, uids};
    JailedServiceVmLauncher service_launcher{
        service_vmms, std::move(service_payloads), opt.run_dir,
        kvm.tpm ? kvm.tpm->device : std::filesystem::path{"/dev/tpmrm0"}, opt.vmm_stderr};
    const auto service_count = service_plans.size();
    ServiceVmSupervisor service_vms{{.vms = std::move(service_plans)}, service_launcher};
    // The split as helm reports it (task 12e): held, refused with its
    // check, or not asked for.
    std::uint8_t split = ak::proto::split_not_mixed;
    if (service.split) {
        split = ak::proto::split_held;
    } else if (service.refusal.check != SplitCheck::none) {
        split = static_cast<std::uint8_t>(ak::proto::split_refused |
                                          std::to_underlying(service.refusal.check));
    }
    ServiceVmHost service_host{{.log = say, .split = split}, service_vms};
    // SERVICE_VM (task 12c): sanitize over hull's own admin queue.
    NvmeDriveSanitizer sanitizer{{.sysfs = opt.sysfs.string(),
                                  .dev = "/dev",
                                  .admin = {},
                                  .deadline = std::chrono::hours{12}}};
    ServiceVmCommands service_commands{service_vms, sanitizer, service.drives};
    if (service_count > 0) {
        handler.set_service_vms(&service_commands);
        service_host.set_commands(&service_commands);
    }

    SequenceTracker sequence{id.sequence_floor};
    SupervisorPowerTargets targets{&tenants, &boards, &helm};
    SystemPowerSwitch power_switch;
    HullPower power{{}, targets, power_switch};
    std::optional<CellKeyReceiver> cell_keys;
    if (id.cell_id) {
        cell_keys.emplace(verifier);
    }
    KvmHost host{{.server_id = id.server_id,
                  .board_sidebands = std::move(sidebands),
                  .log =
                      [](const std::string& line) {
                          std::fprintf(stderr, "hull-agent: %s\n", line.c_str());
                      },
                  .boot_epoch = fetched ? std::optional{id.boot_epoch} : std::nullopt,
                  .provisioned = fetched ? id.provisioned : std::nullopt,
                  .image_dir = helm_images,
                  .image_keys = &*image_verifier},
                 helm,
                 tenants,
                 handler,
                 verifier,
                 sequence,
                 &boards,
                 &power,
                 cell_keys ? &*cell_keys : nullptr};
    // The helm disk's boot entries, which helm cannot reach from its
    // guest (task 5b); hull-init mounted efivarfs where the host has it.
    const std::filesystem::path efivars{"/sys/firmware/efi/efivars"};
    std::optional<ak::helm::EfivarfsVariables> vars;
    std::optional<HelmDiskBoot> disk_boot;
    const auto boot_order = efivars / ("BootOrder-" + std::string{ak::helm::efi_global_guid});
    if (std::error_code vars_ec; std::filesystem::exists(boot_order, vars_ec)) {
        vars.emplace(efivars);
        disk_boot.emplace(*vars);
        host.set_helm_disk_boot(&*disk_boot);
    }
#if AK_HOST_STORAGE_VM
    if (!storage->numbers.empty()) {
        host.set_storage_vms(storage->host.get(), &*storage_sidebands);
    }
#endif
    if (service_count > 0) {
        host.set_service_vms(&service_host);
    }
    // The guest that gave the frame keeps its connection (task 13c).
    if (fetched) {
        host.adopt(fetched->promotion_epoch, fetched->vsock, std::move(fetched->listener),
                   std::move(fetched->link));
    }

    if (auto d = drop_capabilities_except(kvm_agent_capabilities()); !d) {
        die(std::string{"dropping capabilities: "} + std::strerror(d.error()));
    }
    std::printf(
        "hull-agent: kvm, server %llu, helm guest image version %llu, %u seat(s), %zu board(s), "
        "%zu storage VM(s), %zu service VM(s)%s, %zu guest core(s), %u page(s)\n",
        static_cast<unsigned long long>(id.server_id),
        static_cast<unsigned long long>(image->image_version), unsigned{kvm.helm.max()},
        kvm.boards.size(), kvm.storage_vms.size(), service_count,
        service.dedicated ? " (dedicated)" : (service.split ? " (mixed)" : ""),
        allocator.guest_cores(), allocator.total_hugepages());
    std::fflush(stdout);

    for (;;) {
        host.step();
        std::vector<pollfd> fds;
        for (const int fd : host.fds()) {
            fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
        }
        const int r = ::poll(fds.data(), fds.size(), static_cast<int>(host.timeout().count()));
        if (r < 0 && errno != EINTR) {
            die(std::string{"poll: "} + std::strerror(errno));
        }
    }
}
#endif  // AK_CARDLESS_HOSTS

// Sends every queued event (after the responses they follow), and prints
// the direct drives' lines.
auto flush(VmSupervisor& sup, MailboxClient& client, DriveNotes& notes) -> void {
    for (const auto& e : sup.take_events()) {
        if (auto line = notes.note(e)) {
            std::printf("hull-agent: %s\n", line->c_str());
            std::fflush(stdout);
        }
        (void)client.send_event(e);
    }
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const auto opt = parse_args(argc, argv);

    const auto keys = parse_controller_keys(compiled_controller_keys());
    if (!keys || keys->empty()) {
        die("no valid controller keys compiled in (AK_HULL_CONTROLLER_KEYS)");
    }
    auto verifier = make_controller_verifier(*keys, opt.cell_id);
    if (!verifier) {
        die(std::string{"controller keys: "} + to_string(verifier.error()));
    }

    if (!opt.hull_conf.empty()) {
#if AK_CARDLESS_HOSTS
        run_kvm(opt, *keys, *verifier);
#else
        // A kvm host (.kiro/specs/cardless-host-option/ Requirement 2.3).
        die("--hull-conf (profile kvm): " + std::string{ak::cardless_hosts_off});
#endif
    }

    const auto inventory_entries = parse_inventory(slurp(opt.inventory));
    if (!inventory_entries) {
        die(opt.inventory.string() + ":" + std::to_string(inventory_entries.error().line) + ": " +
            inventory_entries.error().reason);
    }
    const DeviceInventory inventory{*inventory_entries};

    const auto topology = load_cpu_topology(opt.sysfs);
    const auto isolated = guest_cpu_pool(opt);
    const auto pages = load_free_1g_hugepages(opt.sysfs);
    if (!topology || !isolated || !pages) {
        die("cannot read the CPU topology, isolated CPUs or 1 GiB pages from sysfs");
    }
    // A BlueField-2 host's storage VMs (Requirement 19): tenants get the
    // CPUs and pages they leave.
    std::vector<StorageVmRule> storage_rules;
    if (!opt.storage_conf.empty()) {
#if AK_HOST_STORAGE_VM
        const auto c = parse_host_config(slurp(opt.storage_conf));
        if (!c) {
            die(opt.storage_conf.string() + ":" + std::to_string(c.error().line) + ": " +
                c.error().reason);
        }
        if (!c->bluefield2 || c->storage_vms.empty()) {
            die(opt.storage_conf.string() + " has no profile bluefield2 storage VMs");
        }
        storage_rules = c->storage_vms;
#else
        die("--storage-conf: " + std::string{ak::host_storage_vm_off});
#endif
    }
    auto tenant_cpus = *isolated;
    std::erase_if(tenant_cpus, [held = storage_vm_cpus(storage_rules)](CpuId c) {
        return std::ranges::find(held, c) != held.end();
    });
    const auto storage_pages = storage_vm_hugepages(storage_rules);
    if (*pages < storage_pages) {
        die("fewer free 1 GiB pages than the storage VMs need");
    }
    ResourceAllocator allocator{*topology, tenant_cpus, *pages - storage_pages};

    const int cgroup_parent = vm_cgroup_parent(opt.cgroup);
    std::error_code ec;
    fs::create_directories(opt.run_dir, ec);

    // The mailbox and the fd that wakes the loop for it.
    std::unique_ptr<VfioMailbox> bar0;
    std::optional<MmioTransport> mmio;
    std::unique_ptr<VfioPciFunction> function;
    std::unique_ptr<VirtioNetDriver> driver;
    std::unique_ptr<ak::helm::PacketLink> packet;
    std::optional<EthernetTransport> ethernet;
    MailboxTransport* transport = nullptr;
    int mailbox_fd = -1;
    if (opt.packet) {
        auto opened = ak::helm::PacketLink::open(opt.mailbox_interface);
        if (!opened) {
            die("mailbox " + opt.mailbox_interface + ": " + ak::helm::to_string(opened.error()));
        }
        packet = std::move(*opened);
        ethernet.emplace(*packet, opt.boot_epoch);
        transport = &*ethernet;
        mailbox_fd = packet->fd();
    } else if (opt.ethernet) {
        auto opened = VfioPciFunction::open(opt.mailbox, opt.sysfs.string());
        if (!opened) {
            die("mailbox " + opt.mailbox + ": " + to_string(opened.error()));
        }
        function = std::move(*opened);
        auto created = VirtioNetDriver::create(*function, ak::helm::mailbox_frame::ethertype);
        if (!created) {
            die("mailbox " + opt.mailbox + ": virtio-net: " + to_string(created.error()));
        }
        driver = std::move(*created);
        ethernet.emplace(*driver, opt.boot_epoch);
        transport = &*ethernet;
        mailbox_fd = driver->fd();
    } else {
        auto opened = VfioMailbox::open(opt.mailbox, opt.sysfs.string());
        if (!opened) {
            die("mailbox " + opt.mailbox + ": " + to_string(opened.error()));
        }
        bar0 = std::move(*opened);
        mmio.emplace(*bar0);
        transport = &*mmio;
        mailbox_fd = bar0->irq_fd();
    }

    UidPool uids{opt.uid_base, opt.uid_count};
    VmmLaunchConfig launch;
    launch.cloud_hypervisor = opt.cloud_hypervisor;
    launch.payload = opt.payload;
    launch.run_dir = opt.run_dir;
    launch.cgroup_parent_fd = cgroup_parent;
    launch.stderr_fd = opt.vmm_stderr ? STDERR_FILENO : -1;
    JailedVmmLauncher launcher{launch, uids};
    SysfsFunctionResetter resetter{opt.sysfs};
    VmSupervisor supervisor{allocator, launcher, resetter, inventory, opt.payload};
    AgentHandler handler{supervisor};
    DriveNotes drive_notes;
#if AK_DIRECT_DRIVES
    const auto direct = make_direct_drives(inventory, opt);
    if (direct) {
        supervisor.set_direct_drives(&*direct->drives);
    }
#endif
#if AK_HOST_STORAGE_VM
    std::unique_ptr<StorageStack> storage;
    std::optional<HostPortSidebands> storage_sidebands;
    if (!storage_rules.empty()) {
        const auto image_keys = parse_controller_keys(ak::helm::compiled_image_keys());
        if (!image_keys || image_keys->empty()) {
            die("no helm image keys compiled in (AK_HELM_IMAGE_KEYS): the storage VM image "
                "cannot be verified");
        }
        auto image_verifier = SignatureVerifier::create(*image_keys);
        if (!image_verifier) {
            die(std::string{"helm image keys: "} + to_string(image_verifier.error()));
        }
        storage =
            make_storage_stack(storage_rules, opt, launch, uids, *image_verifier, opt.server_id);
        supervisor.set_storage_functions(storage->attach.get());
        storage_sidebands.emplace(storage->numbers, [&ethernet](std::span<const std::byte> f) {
            return ethernet->send_sideband(f);
        });
        ethernet->set_sideband_sink([&storage_sidebands](std::span<const std::byte> f) {
            storage_sidebands->from_port(f);
        });
        storage->host->set_sidebands(&*storage_sidebands);
    }
#endif
    // A command at or below the floor was relayed before this boot (or is
    // a replay of one), so it is refused (cold-start Requirement 6.2).
    SequenceTracker sequence{opt.sequence_floor};
    MailboxClient client{*transport, opt.server_id, *verifier, sequence, handler};
    // Standing starts (cold-start Requirement 4.5) are for the first run
    // of the agent in a boot only. The run directory is a tmpfs that a
    // boot clears, so a marker left there says this run is a restart and
    // the controller may already be talking to the server.
    StandingStarts standing{opt.server_id, *verifier};
    // "x" creates the marker only if it is absent: an existing marker, or
    // one that cannot be made (so a restart cannot be told from a first
    // run), closes standing starts.
    if (FILE* f = std::fopen((opt.run_dir / "agent-started").c_str(), "wx"); f != nullptr) {
        std::fclose(f);
    } else {
        standing.close();
    }
    client.set_standing_starts(&standing);
    // Certified cell keys, which helm sends again after every restart of
    // this agent (they are held in memory only).
    std::optional<CellKeyReceiver> cell_keys;
    if (opt.cell_id) {
        cell_keys.emplace(*verifier);
        client.set_cell_keys(&*cell_keys);
    }
    if (auto a = client.attach(); !a) {
        die(std::string{"mailbox attach: "} + to_string(a.error()));
    }

    if (auto d = drop_capabilities_except(agent_capabilities()); !d) {
        die(std::string{"dropping capabilities: "} + std::strerror(d.error()));
    }

    std::printf(
        "hull-agent: server %llu, boot epoch %llu, sequence floor %llu, %zu function(s), "
        "%zu guest core(s), %u page(s)\n",
        static_cast<unsigned long long>(opt.server_id),
        static_cast<unsigned long long>(opt.boot_epoch),
        static_cast<unsigned long long>(opt.sequence_floor), inventory.entries().size(),
        allocator.guest_cores(), allocator.total_hugepages());
    std::fflush(stdout);
    // helm cannot know what a previous run of the agent left behind.
    (void)client.send_event(
        mb::HostFault{.code = mb::FaultCode::agent_restarted, .slot = mb::no_slot, .detail = 0});
    // hull-init is done with the boot function: helm may hide it. Sent
    // after agent_restarted so helm has started watching this boot first.
    // A restarted agent sends it again; helm takes a repeat for the same
    // epoch as a no-op.
    if (!opt.boot_function.empty() && opt.boot_epoch != 0) {
        (void)client.send_event(mb::BootReleased{.boot_epoch = opt.boot_epoch});
    }
#if AK_DIRECT_DRIVES
    // Each drive's identity, then its boot sanitize: a crash may have left
    // a tenant's data on it (storage-vm-nvme Requirement 20.3).
    if (direct) {
        direct->drives->start();
        flush(supervisor, client, drive_notes);
    }
#endif

    for (;;) {
        std::vector<pollfd> fds{{.fd = mailbox_fd, .events = POLLIN, .revents = 0}};
        for (const int fd : supervisor.exit_fds()) {
            fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
        }
        // The Ethernet mailbox resends what helm has not acknowledged, so
        // its loop wakes at the resend interval.
        int timeout_ms = ethernet ? static_cast<int>(EthernetTransport::default_resend.count())
                         : supervisor.has_pending_detaches() ? 250
                                                             : 1000;
#if AK_HOST_STORAGE_VM
        if (storage) {
            for (const int fd : storage->host->fds()) {
                fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
            }
            timeout_ms = static_cast<int>(
                storage->host->timeout(std::chrono::milliseconds{timeout_ms}).count());
        }
#endif
        const int r = ::poll(fds.data(), fds.size(), timeout_ms);
        if (r < 0 && errno != EINTR) {
            die(std::string{"poll: "} + std::strerror(errno));
        }
        // The function's interrupt is an eventfd, drained here. The packet
        // transport's fd is its AF_PACKET socket, which client.service()
        // reads: an eventfd_read() there would take the frame that woke
        // the poll, cut to eight bytes, and drop it.
        if (!packet && (fds[0].revents & POLLIN) != 0) {
            std::uint64_t count = 0;
            static_cast<void>(::eventfd_read(fds[0].fd, &count));
        }
        // A card that broke the link leaves hull deaf: stop, and let helm's
        // start timeout reboot the host, as for an agent that never came up.
        if (driver && !driver->healthy()) {
            die("mailbox link failed (virtio-net function reset or broken ring)");
        }
        // The doorbell is the truth; a lost or merged interrupt only delays.
        while (client.service()) {
            flush(supervisor, client, drive_notes);
        }
        supervisor.poll_exits();
        supervisor.poll_detaches();
        (void)supervisor.poll_drives();
#if AK_HOST_STORAGE_VM
        if (storage) {
            storage->host->step();
            // Each storage VM that went down is a host fault for helm
            // (Requirement 7.6), as on kvm.
            for (const auto& f : storage->host->take_faults()) {
                std::fprintf(stderr, "hull-agent: storage VM in slot %u down, restarting\n",
                             unsigned{f.slot});
                (void)client.send_event(f);
            }
            if (const auto n = supervisor.poll_storage(); n > 0) {
                std::fprintf(
                    stderr, "hull-agent: %zu storage function attach(es) or boot(s) finished\n", n);
            }
            if (const auto why = supervisor.take_failure(); !why.empty()) {
                std::fprintf(stderr, "hull-agent: %s\n", why.c_str());
            }
        }
#endif
        flush(supervisor, client, drive_notes);
    }
}
