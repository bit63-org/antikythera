// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-harbor-tenant: the whole of a tenant guest in harbor. hull-agent
// boots it as /init of a kernel payload's initramfs, one per VM. It does
// one of two things, by the device the VM was given:
//
//   NVMe   (harbor/kvm.sh latency, storage-vm-nvme task 12) a namespace
//          the storage VM serves through hull's relay: it times I/O at
//          queue depth 1 and prints the numbers on the serial console,
//          which a debug hull image (--vmm-stderr) puts on the host's.
//          Each round fills the first fill_bytes of the volume (so its
//          thin clusters exist), then times 4 KiB random reads and
//          writes there and 4 KiB reads of a region never written (the
//          blobstore answers those itself, with no drive I/O, so they
//          measure the path alone: relay, doorbell and completion
//          interrupt). One line per pattern:
//
//            ak-harbor-tenant: latency round R PATTERN n=N errors=E
//              irqs=I mean=M p50=A p90=B p99=C p999=D max=X us
//
//          irqs counts the NVMe queues' interrupts in /proc/interrupts
//          over the pattern, so a run shows that completions came as
//          interrupts (one per I/O at depth 1), not by polling. After
//          `rounds` rounds it prints "ak-harbor-tenant: latency done".
//   drive  (harbor/kvm.sh drives, storage-vm-nvme task 20d) an NVMe
//          controller that is not a volume (its model is not oar-blk's
//          "Kythira Block Volume"): a whole drive hull passed through. It
//          reads the drive's first and last MiB and says what they hold,
//          then writes a pattern there and reads it back:
//
//            ak-harbor-tenant: drive NAME serial S model M SIZE MiB: blank
//              (or: holds the harbor pattern, holds data)
//            ak-harbor-tenant: drive NAME: wrote the harbor pattern
//
//          so a second tenant given the same drive after hull sanitized
//          it must find it blank again.
//   NIC    (harbor/bluefield2.sh hull-boot --guests, bluefield2-control-
//          card task 11) its address from its NIC's MAC,
//          10.0.0.<last byte>/24, so the one image serves every guest:
//          harbor's host functions have fixed MACs (harbor/bf2/vm.sh:
//          52:54:bf:01:00:02 is 10.0.0.2, :03 is 10.0.0.3). Then it pings
//          its peer, the address whose last byte differs in bit 0, twice a
//          second, forever. Nothing is printed: harbor sees the traffic on
//          L0, in the pcap QEMU's filter-dump writes for each host function,
//          and the peer's kernel answers each echo.
//
// A drive wins over a volume, and an NVMe namespace over a NIC. It waits
// (up to 10 s) for every NVMe controller to show its namespace before it
// chooses. It never exits: as PID 1
// that would panic the guest. No argument is read and no received frame
// is parsed.

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

struct Nic {
    std::string name;
    std::array<std::uint8_t, 6> mac{};
};

auto set_flags(int fd, const std::string& name, short flags) -> bool {
    ifreq req{};
    std::memcpy(static_cast<char*>(req.ifr_name), name.data(), name.size());
    if (::ioctl(fd, SIOCGIFFLAGS, &req) != 0) {
        return false;
    }
    req.ifr_flags = static_cast<short>(req.ifr_flags | flags);
    return ::ioctl(fd, SIOCSIFFLAGS, &req) == 0;
}

auto set_ipv4(int fd, const std::string& name, unsigned long request, in_addr_t address) -> bool {
    ifreq req{};
    std::memcpy(static_cast<char*>(req.ifr_name), name.data(), name.size());
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = address;
    std::memcpy(&req.ifr_addr, &sin, sizeof sin);
    return ::ioctl(fd, request, &req) == 0;
}

// The first interface other than lo with an Ethernet address.
auto find_nic(int fd) -> std::optional<Nic> {
    struct if_nameindex* names = ::if_nameindex();
    if (names == nullptr) {
        return std::nullopt;
    }
    std::optional<Nic> out;
    for (auto* n = names; n->if_index != 0 && !out; ++n) {
        const std::string name{n->if_name};
        if (name == "lo" || name.size() >= IFNAMSIZ) {
            continue;
        }
        ifreq req{};
        std::memcpy(static_cast<char*>(req.ifr_name), name.data(), name.size());
        if (::ioctl(fd, SIOCGIFHWADDR, &req) != 0) {
            continue;
        }
        Nic nic{.name = name};
        std::memcpy(nic.mac.data(), static_cast<const void*>(req.ifr_hwaddr.sa_data),
                    nic.mac.size());
        out = nic;
    }
    ::if_freenameindex(names);
    return out;
}

auto checksum(const std::uint8_t* data, std::size_t len) -> std::uint16_t {
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i + 1 < len; i += 2) {
        sum += static_cast<std::uint32_t>(data[i] << 8U | data[i + 1]);
    }
    if (len % 2 != 0) {
        sum += static_cast<std::uint32_t>(data[len - 1] << 8U);
    }
    while (sum >> 16U != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum);
}

[[noreturn]] void idle() {
    for (;;) {
        ::pause();
    }
}

[[noreturn]] void ping(const Nic& nic) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        idle();
    }
    const std::uint8_t self = nic.mac[5];
    const auto address = htonl(0x0A000000U | self);
    const auto peer = htonl(0x0A000000U | (self ^ 1U));
    if (!set_ipv4(fd, nic.name, SIOCSIFADDR, address) ||
        !set_ipv4(fd, nic.name, SIOCSIFNETMASK, htonl(0xFFFFFF00U)) ||
        !set_flags(fd, nic.name, IFF_UP)) {
        idle();
    }
    ::close(fd);

    const int icmp = ::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (icmp < 0) {
        idle();
    }
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = peer;
    for (std::uint16_t seq = 0;; ++seq) {
        std::array<std::uint8_t, 64> packet{};
        packet[0] = ICMP_ECHO;
        packet[4] = 0xA4;  // identifier: 0xA4, then the sender's last MAC byte
        packet[5] = self;
        packet[6] = static_cast<std::uint8_t>(seq >> 8U);
        packet[7] = static_cast<std::uint8_t>(seq);
        const auto sum = checksum(packet.data(), packet.size());
        packet[2] = static_cast<std::uint8_t>(sum >> 8U);
        packet[3] = static_cast<std::uint8_t>(sum);
        // A send fails until the peer answers ARP; the next one retries.
        (void)::sendto(icmp, packet.data(), packet.size(), 0,
                       reinterpret_cast<const sockaddr*>(&to), sizeof to);
        ::usleep(500'000);
    }
}

// ---- NVMe timing -----------------------------------------------------------

constexpr std::size_t block = 4096;
constexpr std::uint64_t fill_bytes = std::uint64_t{64} << 20U;
constexpr std::size_t fill_chunk = std::size_t{128} << 10U;
constexpr int rounds = 3;
constexpr int warmup = 500;
constexpr int reads = 20'000;
constexpr int writes = 10'000;

[[gnu::format(printf, 1, 2)]] auto say(const char* fmt, ...) -> void {
    std::va_list args;
    va_start(args, fmt);
    std::vprintf(fmt, args);
    va_end(args);
    std::fflush(stdout);
}

// Every NVMe namespace in /sys/block, sorted.
auto namespaces() -> std::vector<std::string> {
    std::vector<std::string> out;
    DIR* d = ::opendir("/sys/block");
    if (d == nullptr) {
        return out;
    }
    while (const dirent* e = ::readdir(d)) {
        const std::string name{e->d_name};
        if (name.starts_with("nvme")) {
            out.push_back(name);
        }
    }
    ::closedir(d);
    std::ranges::sort(out);
    return out;
}

// The NVMe controllers on the VM's PCI bus (class 0x010802), whether or not
// their driver has bound yet.
auto nvme_controllers() -> std::size_t {
    std::size_t n = 0;
    DIR* d = ::opendir("/sys/bus/pci/devices");
    if (d == nullptr) {
        return 0;
    }
    while (const dirent* e = ::readdir(d)) {
        const std::string path = std::string{"/sys/bus/pci/devices/"} + e->d_name + "/class";
        if (FILE* f = std::fopen(path.c_str(), "r"); f != nullptr) {
            std::array<char, 16> text{};
            if (std::fgets(text.data(), text.size(), f) != nullptr &&
                std::string_view{text.data()}.starts_with("0x010802")) {
                ++n;
            }
            std::fclose(f);
        }
    }
    ::closedir(d);
    return n;
}

// A namespace's controller attribute (model, serial), without padding.
auto controller_text(const std::string& name, const char* attribute) -> std::string {
    std::string out;
    const auto path = "/sys/block/" + name + "/device/" + attribute;
    if (FILE* f = std::fopen(path.c_str(), "r"); f != nullptr) {
        std::array<char, 128> text{};
        if (std::fgets(text.data(), text.size(), f) != nullptr) {
            out = text.data();
        }
        std::fclose(f);
    }
    while (!out.empty() && (out.back() == '\n' || out.back() == ' ')) {
        out.pop_back();
    }
    return out;
}

// oar-blk's controllers name themselves so (oar/blk/spdk/volume_controller.hpp).
constexpr std::string_view volume_model = "Kythira Block Volume";

// /dev/<name>, made from /sys/block/<name>/dev when devtmpfs is missing.
auto open_namespace(const std::string& name) -> int {
    const auto path = "/dev/" + name;
    if (::access(path.c_str(), F_OK) != 0) {
        unsigned major = 0;
        unsigned minor = 0;
        if (FILE* f = std::fopen(("/sys/block/" + name + "/dev").c_str(), "r"); f != nullptr) {
            if (std::fscanf(f, "%u:%u", &major, &minor) != 2) {
                major = 0;
            }
            std::fclose(f);
        }
        if (major != 0) {
            (void)::mknod(path.c_str(), S_IFBLK | 0600, ::makedev(major, minor));
        }
    }
    return ::open(path.c_str(), O_RDWR | O_DIRECT | O_CLOEXEC);
}

// Interrupts of the NVMe driver's queues (nvme0q0, nvme0q1, ...) so far,
// over every CPU.
auto nvme_interrupts() -> std::uint64_t {
    FILE* f = std::fopen("/proc/interrupts", "r");
    if (f == nullptr) {
        return 0;
    }
    std::uint64_t total = 0;
    std::array<char, 4096> line{};
    while (std::fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        const std::string text{line.data()};
        if (text.find("nvme") == std::string::npos) {
            continue;
        }
        // "IRQ:  count  count ... chip  name": the counts follow the colon.
        auto pos = text.find(':');
        if (pos == std::string::npos) {
            continue;
        }
        const char* p = text.c_str() + pos + 1;
        for (;;) {
            char* end = nullptr;
            const auto v = std::strtoull(p, &end, 10);
            if (end == p) {
                break;
            }
            total += v;
            p = end;
        }
    }
    std::fclose(f);
    return total;
}

auto now_ns() -> std::uint64_t {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000U +
           static_cast<std::uint64_t>(ts.tv_nsec);
}

struct Rng {
    std::uint64_t s{0x9E3779B97F4A7C15ULL};
    auto next() -> std::uint64_t {
        s ^= s << 13U;
        s ^= s >> 7U;
        s ^= s << 17U;
        return s;
    }
};

auto percentile(const std::vector<std::uint64_t>& sorted, double p) -> double {
    if (sorted.empty()) {
        return 0;
    }
    const auto i =
        static_cast<std::size_t>(std::lround(p * static_cast<double>(sorted.size() - 1)));
    return static_cast<double>(sorted[std::min(i, sorted.size() - 1)]) / 1000.0;
}

// `count` timed 4 KiB I/Os at random block offsets in [base, base + span),
// after `warmup` untimed ones.
auto time_pattern(int fd, int round, const char* pattern, bool write, std::uint64_t base,
                  std::uint64_t span, int count, std::byte* buf, Rng& rng) -> void {
    const auto blocks = span / block;
    std::uint64_t errors = 0;
    const auto io = [&](std::uint64_t offset) {
        const auto off = static_cast<off_t>(base + offset * block);
        const auto n = write ? ::pwrite(fd, buf, block, off) : ::pread(fd, buf, block, off);
        if (n != static_cast<ssize_t>(block)) {
            ++errors;
        }
    };
    for (int i = 0; i < warmup; ++i) {
        io(rng.next() % blocks);
    }
    errors = 0;
    std::vector<std::uint64_t> ns;
    ns.reserve(static_cast<std::size_t>(count));
    const auto irqs_before = nvme_interrupts();
    for (int i = 0; i < count; ++i) {
        const auto offset = rng.next() % blocks;
        const auto t0 = now_ns();
        io(offset);
        ns.push_back(now_ns() - t0);
    }
    const auto irqs = nvme_interrupts() - irqs_before;
    std::uint64_t sum = 0;
    for (const auto v : ns) {
        sum += v;
    }
    std::ranges::sort(ns);
    say("ak-harbor-tenant: latency round %d %s n=%d errors=%llu irqs=%llu mean=%.1f p50=%.1f "
        "p90=%.1f p99=%.1f p999=%.1f max=%.1f us\n",
        round, pattern, count, static_cast<unsigned long long>(errors),
        static_cast<unsigned long long>(irqs),
        static_cast<double>(sum) / static_cast<double>(ns.size()) / 1000.0, percentile(ns, 0.50),
        percentile(ns, 0.90), percentile(ns, 0.99), percentile(ns, 0.999),
        static_cast<double>(ns.back()) / 1000.0);
}

[[noreturn]] void time_nvme(const std::string& name) {
    const int fd = open_namespace(name);
    std::uint64_t size = 0;
    if (fd < 0 || ::ioctl(fd, BLKGETSIZE64, &size) != 0) {
        say("ak-harbor-tenant: %s: cannot open (%s)\n", name.c_str(), std::strerror(errno));
        idle();
    }
    // The filled region, then an unwritten one of the same size after it.
    if (size < 2 * fill_bytes) {
        say("ak-harbor-tenant: %s: %llu bytes, want at least %llu\n", name.c_str(),
            static_cast<unsigned long long>(size),
            static_cast<unsigned long long>(fill_bytes) * 2U);
        idle();
    }
    void* mem = nullptr;
    if (::posix_memalign(&mem, block, fill_chunk) != 0) {
        idle();
    }
    auto* buf = static_cast<std::byte*>(mem);
    std::memset(buf, 0xA5, fill_chunk);
    say("ak-harbor-tenant: latency %s, %llu MiB, queue depth 1, %d round(s)\n", name.c_str(),
        static_cast<unsigned long long>(size >> 20U), rounds);
    Rng rng;
    for (int round = 1; round <= rounds; ++round) {
        const auto t0 = now_ns();
        std::uint64_t fill_errors = 0;
        for (std::uint64_t off = 0; off < fill_bytes; off += fill_chunk) {
            if (::pwrite(fd, buf, fill_chunk, static_cast<off_t>(off)) !=
                static_cast<ssize_t>(fill_chunk)) {
                ++fill_errors;
            }
        }
        const auto ms = static_cast<double>(now_ns() - t0) / 1e6;
        say("ak-harbor-tenant: latency round %d fill %llu MiB in %.0f ms errors=%llu\n", round,
            static_cast<unsigned long long>(fill_bytes >> 20U), ms,
            static_cast<unsigned long long>(fill_errors));
        time_pattern(fd, round, "read", false, 0, fill_bytes, reads, buf, rng);
        time_pattern(fd, round, "write", true, 0, fill_bytes, writes, buf, rng);
        time_pattern(fd, round, "read-unwritten", false, size - fill_bytes, fill_bytes, reads, buf,
                     rng);
    }
    say("ak-harbor-tenant: latency done\n");
    idle();
}

// ---- direct drives ----------------------------------------------------------

constexpr std::size_t drive_region = std::size_t{1} << 20U;
constexpr std::string_view drive_mark = "ak-harbor-tenant direct drive pattern\n";

// The pattern for the region at `offset`: the mark, then 0x5A.
auto fill_pattern(std::byte* buf, std::uint64_t offset) -> void {
    std::memset(buf, 0x5A, drive_region);
    std::memcpy(buf, drive_mark.data(), drive_mark.size());
    std::memcpy(buf + drive_mark.size(), &offset, sizeof offset);
}

enum class Found {
    blank,
    pattern,
    data
};

[[noreturn]] void check_drive(const std::string& name) {
    const int fd = open_namespace(name);
    std::uint64_t size = 0;
    if (fd < 0 || ::ioctl(fd, BLKGETSIZE64, &size) != 0 || size < 2 * drive_region) {
        say("ak-harbor-tenant: drive %s: cannot open it (%s)\n", name.c_str(),
            std::strerror(errno));
        idle();
    }
    void* mem = nullptr;
    void* want_mem = nullptr;
    if (::posix_memalign(&mem, block, drive_region) != 0 ||
        ::posix_memalign(&want_mem, block, drive_region) != 0) {
        idle();
    }
    auto* buf = static_cast<std::byte*>(mem);
    auto* want = static_cast<std::byte*>(want_mem);
    const std::array<std::uint64_t, 2> offsets{0, size - drive_region};

    Found found = Found::blank;
    for (const auto off : offsets) {
        if (::pread(fd, buf, drive_region, static_cast<off_t>(off)) !=
            static_cast<ssize_t>(drive_region)) {
            say("ak-harbor-tenant: drive %s: read at %llu failed (%s)\n", name.c_str(),
                static_cast<unsigned long long>(off), std::strerror(errno));
            idle();
        }
        fill_pattern(want, off);
        if (std::memcmp(buf, want, drive_region) == 0) {
            found = found == Found::data ? Found::data : Found::pattern;
        } else if (std::ranges::any_of(std::span{buf, drive_region},
                                       [](std::byte b) { return b != std::byte{0}; })) {
            found = Found::data;
        }
    }
    const char* what = found == Found::blank     ? "blank"
                       : found == Found::pattern ? "holds the harbor pattern"
                                                 : "holds data";
    say("ak-harbor-tenant: drive %s serial %s model %s %llu MiB: %s\n", name.c_str(),
        controller_text(name, "serial").c_str(), controller_text(name, "model").c_str(),
        static_cast<unsigned long long>(size >> 20U), what);

    for (const auto off : offsets) {
        fill_pattern(buf, off);
        if (::pwrite(fd, buf, drive_region, static_cast<off_t>(off)) !=
            static_cast<ssize_t>(drive_region)) {
            say("ak-harbor-tenant: drive %s: write at %llu failed (%s)\n", name.c_str(),
                static_cast<unsigned long long>(off), std::strerror(errno));
            idle();
        }
    }
    (void)::fsync(fd);
    for (const auto off : offsets) {
        fill_pattern(want, off);
        if (::pread(fd, buf, drive_region, static_cast<off_t>(off)) !=
                static_cast<ssize_t>(drive_region) ||
            std::memcmp(buf, want, drive_region) != 0) {
            say("ak-harbor-tenant: drive %s: the pattern did not read back at %llu\n", name.c_str(),
                static_cast<unsigned long long>(off));
            idle();
        }
    }
    say("ak-harbor-tenant: drive %s: wrote the harbor pattern\n", name.c_str());
    idle();
}

}  // namespace

auto main() -> int {
    // The serial console for the NVMe numbers. The initramfs has no /dev,
    // so devtmpfs first; sysfs and procfs for the namespace and the
    // interrupt counts.
    ::mkdir("/dev", 0755);
    ::mkdir("/sys", 0755);
    ::mkdir("/proc", 0755);
    (void)::mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, nullptr);
    (void)::mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
    (void)::mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
    if (const int console = ::open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC); console >= 0) {
        ::dup2(console, STDOUT_FILENO);
        ::dup2(console, STDERR_FILENO);
        ::close(console);
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        (void)set_flags(fd, "lo", IFF_UP);
    }
    // Devices are cold-plugged before boot, but their drivers may bind a
    // moment after init starts; an NVMe controller behind the relay can
    // take seconds to come ready.
    for (int i = 0; i < 600; ++i) {
        // Every controller's namespace, or what there is after 10 s.
        if (const auto names = namespaces();
            !names.empty() && (names.size() >= nvme_controllers() || i >= 100)) {
            if (fd >= 0) {
                ::close(fd);
            }
            for (const auto& name : names) {
                if (controller_text(name, "model") != volume_model) {
                    check_drive(name);
                }
            }
            time_nvme(names.front());
        }
        if (fd >= 0) {
            if (const auto nic = find_nic(fd)) {
                ::close(fd);
                ping(*nic);
            }
        }
        ::usleep(100'000);
    }
    say("ak-harbor-tenant: no NVMe namespace or NIC after 60 s\n");
    idle();
}
