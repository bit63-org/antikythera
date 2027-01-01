// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/vmm_launcher.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <set>
#include <system_error>
#include <thread>
#include <utility>

#include "hull/tenant_memory.hpp"
#include "hull/vm_cgroup.hpp"

namespace ak::hull {

namespace {

using Clock = std::chrono::steady_clock;

// Everything one launch took, released in reverse order on destruction.
class JailedVmm final : public VmmHandle {
public:
    JailedVmm(UidPool& uids, VmId vm, JailIds ids, std::filesystem::path dir,
              std::filesystem::path vfio_dir, std::chrono::milliseconds timeout)
        : _uids{&uids},
          _vm{vm},
          _ids{ids},
          _dir{std::move(dir)},
          _vfio_dir{std::move(vfio_dir)},
          _api{_dir / "api.sock", timeout} {}

    JailedVmm(const JailedVmm&) = delete;
    auto operator=(const JailedVmm&) -> JailedVmm& = delete;
    JailedVmm(JailedVmm&&) = delete;
    auto operator=(JailedVmm&&) -> JailedVmm& = delete;

    ~JailedVmm() override {
        _process.reset();  // SIGKILL and reap before the cgroup can go
        for (const auto group : std::vector<std::uint32_t>{_granted.begin(), _granted.end()}) {
            (void)revoke_group(group);
        }
        if (_cgroup) {
            (void)_cgroup->remove();
            _cgroup.reset();
        }
        (void)remove_jailed_dir(_dir);
        _uids->release(_vm);
    }

    [[nodiscard]] auto pidfd() const noexcept -> int override {
        return _process ? _process->pidfd() : -1;
    }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return _ids.gid; }
    [[nodiscard]] auto uid() const noexcept -> uid_t override { return _ids.uid; }
    [[nodiscard]] auto set_memlock(std::uint64_t bytes) -> bool override {
        if (!_process) {
            return false;
        }
        const rlimit limit{.rlim_cur = bytes, .rlim_max = bytes};
        return ::prlimit(_process->pid(), RLIMIT_MEMLOCK, &limit, nullptr) == 0;
    }
    [[nodiscard]] auto write_run_file(std::string_view name, std::span<const std::byte> bytes)
        -> std::optional<std::filesystem::path> override {
        if (name.empty() || name.find('/') != std::string_view::npos || name == "." ||
            name == "..") {
            return std::nullopt;
        }
        auto path = _dir / name;
        // Replaced whole: a new file renamed over the old, so the VMM
        // never reads half of one. 0400 and the VM's own: the settings
        // can hold the guest's secrets.
        auto part = _dir / (std::string{name} + ".part");
        const int fd =
            ::open(part.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, S_IRUSR);
        if (fd < 0) {
            return std::nullopt;
        }
        bool ok = ::fchown(fd, _ids.uid, _ids.gid) == 0 || ::geteuid() != 0;
        std::size_t done = 0;
        while (ok && done < bytes.size()) {
            const auto n = ::write(fd, bytes.data() + done, bytes.size() - done);
            if (n < 0 && errno == EINTR) {
                continue;
            }
            ok = n > 0;
            done += ok ? static_cast<std::size_t>(n) : 0;
        }
        ok = ::close(fd) == 0 && ok;
        if (!ok || ::rename(part.c_str(), path.c_str()) != 0) {
            (void)::unlink(part.c_str());
            return std::nullopt;
        }
        return path;
    }
    [[nodiscard]] auto api() -> VmmApi& override { return _api; }
    [[nodiscard]] auto grant_group(std::uint32_t group) -> bool override {
        if (!_vfio_dir.empty() && !own(group, _ids.uid, _ids.gid)) {
            return false;
        }
        _granted.insert(group);
        return true;
    }
    auto revoke_group(std::uint32_t group) -> bool override {
        _granted.erase(group);
        return _vfio_dir.empty() || own(group, 0, 0);
    }
    [[nodiscard]] auto grant_socket(const std::filesystem::path& socket) -> bool override {
        return own_node(socket, _ids.uid, _ids.gid, S_IFSOCK);
    }
    auto revoke_socket(const std::filesystem::path& socket) -> bool override {
        return own_node(socket, 0, 0, S_IFSOCK);
    }
    auto kill() -> void override {
        if (_process) {
            (void)_process->signal(SIGKILL);
        }
    }
    [[nodiscard]] auto wait() -> std::expected<int, int> override {
        if (!_process) {
            return std::unexpected(ECHILD);
        }
        return _process->wait();
    }

    auto client() -> ChApiClient& { return _api; }

    std::optional<VmCgroup> _cgroup;
    std::optional<JailedProcess> _process;

private:
    // chown and chmod 0600 the group's node, without following a link.
    [[nodiscard]] auto own(std::uint32_t group, uid_t uid, gid_t gid) const -> bool {
        return own_node(_vfio_dir / std::to_string(group), uid, gid, S_IFCHR);
    }
    // chown and chmod 0600 `node`, which must be of file type `type`,
    // without following a link.
    [[nodiscard]] static auto own_node(const std::filesystem::path& node, uid_t uid, gid_t gid,
                                       mode_t type) -> bool {
        const int fd = ::open(node.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            return false;
        }
        struct stat st{};
        const bool ok = ::fstat(fd, &st) == 0 && (st.st_mode & S_IFMT) == type &&
                        ::fchownat(fd, "", uid, gid, AT_EMPTY_PATH) == 0 &&
                        ::chmod(("/proc/self/fd/" + std::to_string(fd)).c_str(), 0600) == 0;
        ::close(fd);
        return ok;
    }

    UidPool* _uids;
    VmId _vm;
    JailIds _ids;
    std::filesystem::path _dir;
    std::filesystem::path _vfio_dir;
    ChApiClient _api;
    std::set<std::uint32_t> _granted;
};

auto exited(int pidfd) -> bool {
    pollfd p{.fd = pidfd, .events = POLLIN, .revents = 0};
    return ::poll(&p, 1, 0) > 0;
}

// Makes `dir` and every directory under it root's and searchable by root.
auto reclaim(const std::filesystem::path& dir) -> std::error_code {
    if (::lchown(dir.c_str(), 0, 0) != 0 || ::chmod(dir.c_str(), 0700) != 0) {
        return {errno, std::generic_category()};
    }
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator{dir, ec}) {
        if (entry.is_directory(ec) && !entry.is_symlink(ec)) {
            if (auto r = reclaim(entry.path())) {
                return r;
            }
        }
    }
    return ec;
}

// The VMM's API socket, listening: the agent's own, so the agent can
// connect to it. Cloud Hypervisor makes the one it binds itself 0600 and
// its own, which an agent without CAP_DAC_OVERRIDE could not open; it
// takes this one as fd 3 instead (ch_argv). -1 and errno on failure.
auto listen_api_socket(const std::filesystem::path& path) -> int {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.native().size() >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    std::memcpy(addr.sun_path, path.c_str(), path.native().size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(fd, 16) != 0) {
        const int err = errno;
        ::close(fd);
        errno = err;
        return -1;
    }
    return fd;
}

}  // namespace

auto remove_jailed_dir(const std::filesystem::path& dir) -> std::error_code {
    std::error_code ec;
    if (!std::filesystem::is_directory(std::filesystem::symlink_status(dir, ec))) {
        // Nothing there, or not a directory: remove() handles both.
        std::filesystem::remove(dir, ec);
        return ec;
    }
    if (auto r = reclaim(dir)) {
        return r;
    }
    std::filesystem::remove_all(dir, ec);
    return ec;
}

auto to_string(LaunchError e) noexcept -> const char* {
    switch (e) {
        case LaunchError::no_ids:
            return "no_ids";
        case LaunchError::run_dir:
            return "run_dir";
        case LaunchError::cgroup:
            return "cgroup";
        case LaunchError::jail:
            return "jail";
        case LaunchError::exited:
            return "exited";
        case LaunchError::api_timed_out:
            return "api_timed_out";
    }
    return "unknown";
}

auto default_vmm_paths() -> std::vector<PathRule> {
    return {
        {.path = "/dev/kvm", .access = PathAccess::device_rw},
        {.path = "/dev/vfio", .access = PathAccess::device_rw},
        {.path = "/dev/urandom", .access = PathAccess::read_only},
        {.path = "/sys", .access = PathAccess::read_only},
        // Tenants' RAM files, for a tenant's VMM and a storage VM's alike;
        // file modes keep each to its own (hull/tenant_memory.hpp).
        memory_dir_rule(default_memory_dir),
        // Storage VMs' doorbell pages; again modes keep each VMM to its own.
        {.path = default_doorbell_dir, .access = PathAccess::read_write},
    };
}

auto JailedVmmLauncher::launch(const Allocation& allocation)
    -> std::expected<std::unique_ptr<VmmHandle>, LaunchFailure> {
    const auto ids = _uids->acquire(allocation.vm_id);
    if (!ids) {
        return std::unexpected(LaunchFailure{.error = LaunchError::no_ids, .detail = {}});
    }
    const auto dir = _config.run_dir / ("vm-" + std::to_string(allocation.vm_id));
    // From here the handle owns the UID and the directory.
    auto vmm = std::make_unique<JailedVmm>(*_uids, allocation.vm_id, *ids, dir, _config.vfio_dir,
                                           _config.api_timeout);

    // A directory left by a VM of the same ID from before an agent restart
    // holds nothing anyone needs.
    //
    // The agent's, with the VM's group: the agent has no CAP_DAC_OVERRIDE,
    // so it could not even enter a directory the VMM owned to reach the
    // API socket or the sockets it listens on for the VM (the TPM proxy, a
    // helm guest's vsock ports). The VMM makes its own sockets here too
    // (the vsock device's), and 0770 keeps every other VMM out.
    (void)remove_jailed_dir(dir);
    if (::mkdir(dir.c_str(), 0770) != 0 || ::chown(dir.c_str(), ::geteuid(), ids->gid) != 0 ||
        ::chmod(dir.c_str(), 0770) != 0) {
        return std::unexpected(LaunchFailure{
            .error = LaunchError::run_dir, .detail = dir.native(), .sys_errno = errno});
    }

    if (_config.cgroup_parent_fd >= 0) {
        auto limits =
            limits_for(allocation, allocation.vcpus + _config.pids_extra, _config.memory_max);
        limits.mems = _config.mems;
        auto cg = VmCgroup::create(_config.cgroup_parent_fd, allocation.vm_id, limits);
        if (!cg) {
            return std::unexpected(LaunchFailure{.error = LaunchError::cgroup,
                                                 .detail = cg.error().file,
                                                 .sys_errno = cg.error().sys_errno});
        }
        vmm->_cgroup.emplace(std::move(*cg));
    }

    const int api_socket = listen_api_socket(dir / "api.sock");
    if (api_socket < 0) {
        return std::unexpected(
            LaunchFailure{.error = LaunchError::run_dir, .detail = "api.sock", .sys_errno = errno});
    }
    // The VMM holds its own copy from the spawn on.
    struct CloseAtReturn {
        int fd;
        explicit CloseAtReturn(int f) noexcept : fd{f} {}
        CloseAtReturn(const CloseAtReturn&) = delete;
        auto operator=(const CloseAtReturn&) -> CloseAtReturn& = delete;
        CloseAtReturn(CloseAtReturn&&) = delete;
        auto operator=(CloseAtReturn&&) -> CloseAtReturn& = delete;
        ~CloseAtReturn() { ::close(fd); }
    } const close_api{api_socket};

    JailSpec spec;
    spec.ids = *ids;
    spec.executable = _config.cloud_hypervisor;
    spec.argv = ch_argv(_config.cloud_hypervisor);
    spec.inherit_fds = {api_socket};  // fd 3: ch_api_socket_fd
    spec.working_dir = dir;
    spec.paths = _config.paths;
    spec.paths.push_back({.path = _config.cloud_hypervisor, .access = PathAccess::read_exec});
    spec.paths.push_back({.path = dir, .access = PathAccess::socket_dir});
    for (const auto* p :
         {&_config.payload.firmware, &_config.payload.kernel, &_config.payload.initramfs}) {
        if (!p->empty()) {
            spec.paths.push_back({.path = *p, .access = PathAccess::read_only});
        }
    }
    spec.paths.insert(spec.paths.end(), _config.extra_paths.begin(), _config.extra_paths.end());
    spec.cgroup_fd = vmm->_cgroup ? vmm->_cgroup->fd() : -1;
    spec.stdout_fd = _config.stdout_fd;
    spec.stderr_fd = _config.stderr_fd;
    spec.open_files = vmm_open_files;
    if (_config.set_memlock) {
        spec.memlock_bytes = allocation.memory_bytes() + _config.memlock_margin;
    }

    auto process = spawn_jailed(spec);
    if (!process) {
        return std::unexpected(
            LaunchFailure{.error = LaunchError::jail,
                          .detail = std::string{to_string(process.error().error)} + " " +
                                    to_string(process.error().step) + " " + process.error().detail,
                          .sys_errno = process.error().sys_errno});
    }
    vmm->_process.emplace(std::move(*process));

    // Wait for the API. Cloud Hypervisor binds the socket early in its
    // start-up, so this is normally a few milliseconds.
    const auto deadline = Clock::now() + _config.start_timeout;
    for (;;) {
        if (exited(vmm->pidfd())) {
            return std::unexpected(LaunchFailure{.error = LaunchError::exited, .detail = {}});
        }
        if (vmm->client().ping()) {
            break;
        }
        if (Clock::now() >= deadline) {
            return std::unexpected(
                LaunchFailure{.error = LaunchError::api_timed_out, .detail = {}});
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return vmm;
}

}  // namespace ak::hull
