// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-card-init: PID 1 of the BlueField card image (.kiro/specs/
// bluefield2-control-card/ Requirements 2.3, 4.1 and 6.1, design "The
// card image"; task 5). A C++ program, because the release image has no
// shell.
//
//   1. mount /proc, /sys, /dev, /run, /tmp, the cgroup v2 hierarchy and,
//      under UEFI, efivarfs (the root is the read-only erofs dm-verity set
//      up from the kernel command line), then link the partitions by
//      name under /dev/disk/by-partlabel and mount ak-state at
//      /var/lib/ak (card/partitions.hpp);
//   2. read /etc/ak-card/init.conf (card/init_config.hpp) and, when the
//      card's ak-provisioning partition holds a model profile, apply its
//      card section (card/card_profile.hpp; host-model-profiles task 8):
//      checked with the compiled image keys first, refused whole if it
//      does not check, its digest kept in /run/ak-card/model-profile;
//      then create the cgroups with their limits, then the links and
//      addresses (card/net_setup.hpp; skipped with --no-mount);
//   3. run each oneshot to completion, in order: the host restriction
//      unit is one;
//   4. start every service, and the console if the debug image has one,
//      each in its cgroup;
//   5. reap everything, and restart a service that exits after a
//      back-off (card/supervisor.hpp), alone: its cgroup is killed whole
//      when it runs out of memory (memory.oom.group), and nothing else
//      is touched (Requirement 6.3);
//   6. start only the services of the card's part in the placement
//      (roles lines of init.conf; the part from the AkPlacement variable,
//      helm/card_placement.hpp, else combined; task 9);
//   7. keep /run/ak-card/roles, each service's restart count, for helm's
//      card_status (helm/card_status.hpp), rewritten whenever a service
//      starts.
//
// A failure in steps 1-2 is fatal: init exits, which as PID 1 panics the
// kernel, and an image that cannot set up its budgets never runs helm
// and is never marked good (task 6's boot counter falls back). A oneshot
// that fails is reported and init goes on: helm's card checks read the
// restriction back on every boot and refuse to serve, which reports the
// fault to the controller, where a panic loop would report nothing.
//
// For harbor and tests, --no-mount skips step 1, --config and
// --cgroup-root, --status and --efivars move the paths, --provisioning
// reads the profile from a file (with --no-mount there is none unless
// it is given) and --profile-status moves its digest, --placement
// sets the card's part, and --once runs each service once and
// exits when all have, with status 1 if any program failed.

#include <fcntl.h>
#include <csignal>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "card/card_profile.hpp"
#include "card/init_config.hpp"
#include "card/net_setup.hpp"
#include "card/partitions.hpp"
#include "card/supervisor.hpp"
#include "helm/card_placement.hpp"
#include "helm/card_slots.hpp"
#include "helm/card_status.hpp"
#include "helm/efi_vars.hpp"
#include "helm/image_keys.hpp"
#include "hull/host_setup.hpp"
#include "proto/host_image.hpp"

namespace fs = std::filesystem;
using namespace ak::card;
using Clock = std::chrono::steady_clock;

namespace {

struct Options {
    bool mount{true};
    bool once{false};
    fs::path config{"/etc/ak-card/init.conf"};
    fs::path cgroup_root{"/sys/fs/cgroup"};
    fs::path status{"/run/ak-card/roles"};
    std::string placement;  // empty: from AkPlacement, else combined
    fs::path efivars{"/sys/firmware/efi/efivars"};
    fs::path provisioning;  // empty: the ak-provisioning partition, if mounting
    fs::path profile_status{"/run/ak-card/model-profile"};
};

auto log(const std::string& what) -> void {
    std::fprintf(stderr, "ak-card-init: %s\n", what.c_str());
    std::fflush(stderr);
}

[[noreturn]] auto die(const std::string& what) -> void {
    log(what);
    std::_Exit(1);
}

auto usage() -> void {
    std::fputs(
        "usage: ak-card-init [--no-mount] [--once] [--config FILE] [--cgroup-root DIR]\n"
        "                    [--status FILE] [--provisioning FILE] [--profile-status FILE]\n",
        stderr);
}

auto parse_args(int argc, char** argv) -> Options {
    Options o;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a{argv[i]};
        auto value = [&]() -> std::string {
            if (i + 1 >= argc) {
                usage();
                die("missing value for " + std::string{a});
            }
            return argv[++i];
        };
        if (a == "--no-mount") {
            o.mount = false;
        } else if (a == "--once") {
            o.once = true;
        } else if (a == "--config") {
            o.config = value();
        } else if (a == "--cgroup-root") {
            o.cgroup_root = value();
        } else if (a == "--status") {
            o.status = value();
        } else if (a == "--efivars") {
            o.efivars = value();
        } else if (a == "--provisioning") {
            o.provisioning = value();
        } else if (a == "--profile-status") {
            o.profile_status = value();
        } else if (a == "--placement") {
            o.placement = value();
            if (!ak::helm::parse_run_as(o.placement)) {
                usage();
                die("unknown placement " + o.placement);
            }
        } else {
            // The kernel passes init its unrecognised command-line words;
            // as PID 1 those are ignored, anywhere else they are a mistake.
            if (getpid() != 1) {
                usage();
                die("unknown argument " + std::string{a});
            }
        }
    }
    return o;
}

auto mount_or_die(const char* source, const char* target, const char* type, unsigned long flags,
                  const char* data) -> void {
    ::mkdir(target, 0755);
    if (::mount(source, target, type, flags, data) != 0 && errno != EBUSY) {
        die(std::string{"mount "} + target + ": " + std::strerror(errno));
    }
}

auto mount_all() -> void {
    constexpr unsigned long nodev = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    mount_or_die("proc", "/proc", "proc", nodev, "hidepid=2");
    mount_or_die("sysfs", "/sys", "sysfs", nodev, nullptr);
    mount_or_die("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755");
    mount_or_die("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
    mount_or_die("tmpfs", "/tmp", "tmpfs", nodev, "mode=1777");
    mount_or_die("cgroup2", "/sys/fs/cgroup", "cgroup2", nodev, "nsdelegate");
    // helm switches eMMC slots through the boot variables (task 6). Only
    // under UEFI: harbor's direct kernel boot has none.
    if (::access("/sys/firmware/efi", F_OK) == 0) {
        mount_or_die("efivarfs", "/sys/firmware/efi/efivars", "efivarfs", nodev, nullptr);
    }
}

// The first card_profile_read_size bytes of FILE (the partition), or
// fewer when it is shorter.
auto read_head(const fs::path& p) -> std::vector<std::byte> {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        die("cannot read " + p.string());
    }
    std::vector<std::byte> out(card_profile_read_size);
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    out.resize(static_cast<std::size_t>(in.gcount()));
    return out;
}

// Step 2's profile: the image's init.conf text with the card section
// applied, or the text as it is when the card has no profile.
auto with_profile(const Options& options, std::string text) -> std::string {
    const auto& path = options.provisioning;
    if (path.empty()) {
        return text;
    }
    const auto head = read_head(path);
    std::optional<ak::hull::SignatureVerifier> verifier;
    if (const auto keys = ak::hull::parse_controller_keys(ak::helm::compiled_image_keys());
        keys && !keys->empty()) {
        auto v = ak::hull::SignatureVerifier::create(*keys);
        if (!v) {
            die(std::string{"image keys: "} + ak::hull::to_string(v.error()));
        }
        verifier = std::move(*v);
    }
    const auto profile = read_card_profile(head, verifier ? &*verifier : nullptr);
    if (!profile) {
        die(path.string() + ": " + profile.error());
    }
    std::error_code ec;
    fs::remove(options.profile_status, ec);
    if (!*profile) {
        log("no model profile in " + path.string() + "; init.conf as the image has it");
        return text;
    }
    const auto& p = **profile;
    const auto hex = ak::proto::digest_hex(p.digest);
    log("model " + p.profile.model + ", release " + std::to_string(p.profile.release) +
        ", profile sha256 " + hex + (p.profile.card.empty() ? " (no card section)" : ""));
    fs::create_directories(options.profile_status.parent_path(), ec);
    {
        std::ofstream out{options.profile_status, std::ios::trunc};
        out << hex << ' ' << p.profile.model << ' ' << p.profile.release << '\n';
        out.flush();
        if (!out) {
            die("cannot write " + options.profile_status.string());
        }
    }
    auto merged = apply_card_profile(text, p);
    if (!merged) {
        die(merged.error());
    }
    return std::move(*merged);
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

// In the child: join the cgroup, reset the signal state init changed,
// and exec. Everything it needs is built before the fork.
[[noreturn]] auto exec_child(const Program& p, const std::string& procs, char* const* argv,
                             const sigset_t& old) {
    // O_CREAT only matters off the card: a cgroupfs always has the file.
    const int fd = ::open(procs.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0 || ::write(fd, "0", 1) != 1) {
        constexpr std::string_view msg = "ak-card-init: cannot join cgroup\n";
        // Best effort on the way out; a (void) cast does not silence
        // warn_unused_result under _FORTIFY_SOURCE in a release build.
        if (::write(2, msg.data(), msg.size()) < 0) {
            ::_exit(126);
        }
        ::_exit(126);
    }
    ::close(fd);
    ::signal(SIGCHLD, SIG_DFL);
    ::sigprocmask(SIG_SETMASK, &old, nullptr);
    if (p.kind == RunKind::console) {
        ::setsid();
        const int tty = ::open("/dev/console", O_RDWR);
        if (tty >= 0) {
            ::ioctl(tty, TIOCSCTTY, 1);
            ::dup2(tty, 0);
            ::dup2(tty, 1);
            ::dup2(tty, 2);
            if (tty > 2) {
                ::close(tty);
            }
        }
    } else {
        ::setsid();
    }
    char* const envp[] = {const_cast<char*>("PATH=/usr/sbin:/usr/bin:/sbin:/bin"), nullptr};
    ::execve(argv[0], argv, envp);
    ::_exit(127);
}

auto describe(int status) -> std::string {
    if (WIFEXITED(status)) {
        return "exited " + std::to_string(WEXITSTATUS(status));
    }
    if (WIFSIGNALED(status)) {
        return std::string{"killed by signal "} + std::to_string(WTERMSIG(status));
    }
    return "stopped";
}

struct Running {
    const Program* program{nullptr};
    Clock::time_point started;
};

struct Pending {
    Clock::time_point at;
    std::chrono::milliseconds delay{0};
};

class Supervisor {
public:
    Supervisor(const Options& o, const InitConfig& c, const sigset_t& old, std::string part)
        : _options{o}, _config{c}, _old{old}, _part{std::move(part)} {}

    auto start(const Program& p) -> std::optional<pid_t> {
        const auto procs = procs_file(_options.cgroup_root, p).string();
        std::vector<char*> args;
        args.reserve(p.argv.size() + 1);
        for (const auto& a : p.argv) {
            args.push_back(const_cast<char*>(a.c_str()));
        }
        args.push_back(nullptr);
        const pid_t pid = ::fork();
        if (pid < 0) {
            log("fork for " + p.name + ": " + std::strerror(errno));
            return std::nullopt;
        }
        if (pid == 0) {
            exec_child(p, procs, args.data(), _old);
        }
        _running[pid] = Running{.program = &p, .started = Clock::now()};
        log("started " + p.name + " (pid " + std::to_string(pid) + ")");
        if (p.kind != RunKind::oneshot) {
            ++_starts[&p];
            write_status();
        }
        return pid;
    }

    // Runs the oneshots in order; returns false if any failed.
    auto run_oneshots() -> bool {
        bool ok = true;
        for (const auto& p : _config.programs) {
            if (p.kind != RunKind::oneshot) {
                continue;
            }
            const auto pid = start(p);
            if (!pid) {
                ok = false;
                continue;
            }
            for (;;) {
                int status = 0;
                const pid_t got = ::waitpid(-1, &status, 0);
                if (got < 0 && errno == EINTR) {
                    continue;
                }
                if (got < 0) {
                    break;
                }
                if (got == *pid) {
                    _running.erase(got);
                    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                        log("oneshot " + p.name + " failed: " + describe(status));
                        ok = false;
                    }
                    break;
                }
                _running.erase(got);  // an orphan reparented to init
            }
        }
        return ok;
    }

    auto start_services() -> void {
        for (const auto& p : _config.programs) {
            if (p.kind == RunKind::oneshot) {
                continue;
            }
            if (!starts_in(_config, _part, p)) {
                log("not starting " + p.name + ": not a " + _part + " card's");
                continue;
            }
            if (!start(p)) {
                schedule(p, std::chrono::milliseconds::zero());
            }
        }
    }

    // The main loop; returns only with --once, when nothing is left.
    auto run() -> bool {
        bool ok = true;
        sigset_t chld;
        sigemptyset(&chld);
        sigaddset(&chld, SIGCHLD);
        for (;;) {
            reap(ok);
            if (_options.once && _running.empty()) {
                return ok;
            }
            const auto now = Clock::now();
            std::optional<Clock::time_point> next;
            for (auto it = _pending.begin(); it != _pending.end();) {
                if (it->second.at <= now) {
                    const auto* p = it->first;
                    const auto delay = it->second.delay;
                    it = _pending.erase(it);
                    if (start(*p)) {
                        _delays[p] = delay;
                    } else {
                        schedule(*p, std::chrono::milliseconds::zero());
                    }
                } else {
                    next = next ? std::min(*next, it->second.at) : it->second.at;
                    ++it;
                }
            }
            timespec timeout{.tv_sec = 60, .tv_nsec = 0};
            if (next) {
                const auto wait = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::max(*next - Clock::now(), Clock::duration::zero()));
                timeout.tv_sec = static_cast<time_t>(wait.count() / 1'000'000'000);
                timeout.tv_nsec = static_cast<long>(wait.count() % 1'000'000'000);
            }
            (void)::sigtimedwait(&chld, nullptr, &timeout);
        }
    }

private:
    // Written to a temporary and renamed, so helm never reads half a file.
    // A failure is logged and the card goes on: the status is a report,
    // not a gate.
    auto write_status() -> void {
        std::vector<ak::helm::InitRoleStatus> roles;
        for (const auto& p : _config.programs) {
            if (p.kind == RunKind::oneshot || !starts_in(_config, _part, p)) {
                continue;
            }
            const auto it = _starts.find(&p);
            const std::uint64_t starts = it == _starts.end() ? 0 : it->second;
            roles.push_back({.name = p.name,
                             .cgroup = p.cgroup,
                             .restarts = static_cast<std::uint32_t>(std::min<std::uint64_t>(
                                 starts > 0 ? starts - 1 : 0, UINT32_MAX))});
        }
        std::error_code ec;
        fs::create_directories(_options.status.parent_path(), ec);
        const auto tmp = fs::path{_options.status.string() + ".new"};
        {
            std::ofstream out{tmp, std::ios::trunc};
            out << ak::helm::encode_init_status(roles);
            if (!out.flush()) {
                log("cannot write " + tmp.string());
                return;
            }
        }
        fs::rename(tmp, _options.status, ec);
        if (ec) {
            log("cannot write " + _options.status.string() + ": " + ec.message());
        }
    }

    auto schedule(const Program& p, std::chrono::milliseconds ran) -> void {
        const auto previous =
            _delays.contains(&p) ? _delays[&p] : std::chrono::milliseconds::zero();
        const auto delay = next_restart_delay(_backoff, previous, ran);
        _pending[&p] = Pending{.at = Clock::now() + delay, .delay = delay};
        log("restarting " + p.name + " in " + std::to_string(delay.count()) + " ms");
    }

    auto reap(bool& ok) -> void {
        for (;;) {
            int status = 0;
            const pid_t pid = ::waitpid(-1, &status, WNOHANG);
            if (pid <= 0) {
                return;
            }
            const auto it = _running.find(pid);
            if (it == _running.end()) {
                continue;  // an orphan reparented to init
            }
            const auto& p = *it->second.program;
            const auto ran = std::chrono::duration_cast<std::chrono::milliseconds>(
                Clock::now() - it->second.started);
            _running.erase(it);
            const bool failed = !WIFEXITED(status) || WEXITSTATUS(status) != 0;
            log(p.name + " " + describe(status));
            if (failed) {
                ok = false;
            }
            if (!_options.once) {
                schedule(p, ran);
            }
        }
    }

    const Options& _options;
    const InitConfig& _config;
    const sigset_t& _old;
    Backoff _backoff;
    std::map<pid_t, Running> _running;
    std::map<const Program*, Pending> _pending;
    std::map<const Program*, std::chrono::milliseconds> _delays;
    std::map<const Program*, std::uint64_t> _starts;
    std::string _part;
};

// The card's part (task 9): --placement, else the AkPlacement variable
// helm set for this boot, else combined (a new card runs alone).
auto card_part(const Options& o) -> std::string {
    if (!o.placement.empty()) {
        return o.placement;
    }
    if (::access(o.efivars.c_str(), F_OK) == 0) {
        ak::helm::EfivarfsVariables vars{o.efivars};
        if (const auto r = ak::helm::read_run_as(vars)) {
            return std::string{ak::helm::to_string(*r)};
        }
    }
    return std::string{ak::helm::to_string(ak::helm::CardRunAs::combined)};
}

// init.conf's hotplug-wait: a kvm helm guest's helm disk and control
// port arrive by hot-plug when hull promotes it (a standby waits here
// for good). Only then can the partitions, ak-state and the links be
// set up, and helm started.
auto await_hotplug(const InitConfig& config) -> void {
    const auto& name = *config.hotplug_partition;
    const auto ready = [&] {
        return missing_links(config) == 0 &&
               std::ranges::any_of(list_partitions(),
                                   [&](const BlockPartition& p) { return p.name == name; });
    };
    if (ready()) {
        return;
    }
    log("waiting for hot-plugged devices: partition " + name + " and " +
        std::to_string(config.links.size()) + " link(s)");
    const auto start = std::chrono::steady_clock::now();
    while (!ready()) {
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    const auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    log("hot-plugged devices arrived after " + std::to_string(waited.count()) + " ms");
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const auto options = parse_args(argc, argv);
    // SIGCHLD is taken with sigtimedwait; the rest of the job-control and
    // terminal signals must never stop or kill PID 1.
    sigset_t chld, old;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    ::sigprocmask(SIG_BLOCK, &chld, &old);
    for (const int s : {SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGTSTP, SIGTTIN, SIGTTOU}) {
        if (getpid() == 1) {
            ::signal(s, SIG_IGN);
        }
    }
    auto opts = options;
    if (options.mount) {
        mount_all();
    }
    if (options.mount) {
        // The image's own init.conf says what to wait for: the model
        // profile that may amend it is on a partition that may not be
        // there yet.
        const auto base = parse_init_config(slurp(options.config));
        if (base && base->hotplug_partition) {
            await_hotplug(*base);
        }
        // The partitions by name, and helm's files. Logged, not fatal: a
        // helm without them says so and stops, and the console shows why.
        const auto parts = list_partitions();
        if (opts.provisioning.empty()) {
            if (const auto dev = find_partition(parts, ak::helm::card_provisioning_label)) {
                opts.provisioning = *dev;
            }
        }
        for (const auto& problem : link_partitions(parts)) {
            log("partitions: " + problem);
        }
        if (const auto problem = mount_state(parts)) {
            log("ak-state: " + *problem);
        }
    }
    const auto text = with_profile(opts, slurp(options.config));
    const auto config = parse_init_config(text);
    if (!config) {
        die(options.config.string() + ":" + std::to_string(config.error().line) + ": " +
            std::string{to_string(config.error().error)});
    }
    if (auto ok = apply_budgets(options.cgroup_root, *config); !ok) {
        die(ok.error());
    }
    // The links and the out-of-band address before anything starts, so
    // helm finds its interfaces by the names helm.conf uses. Failures are
    // logged, not fatal: helm keeps the host parked until it is reachable.
    if (options.mount) {
        for (const auto& problem : configure_network(*config)) {
            log("network: " + problem);
        }
    }
    const auto part = card_part(options);
    log("running as a " + part + " card");
    Supervisor supervisor{options, *config, old, part};
    bool ok = supervisor.run_oneshots();
    supervisor.start_services();
    ok = supervisor.run() && ok;
    return ok ? 0 : 1;
}
