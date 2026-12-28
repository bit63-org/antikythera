// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-image-sign: fills in a packed host image's signatures and checks the
// signed image as helm and hull will (kythira
// .kiro/specs/image-release-pipeline/ task 5, design "Sign" step 3), and
// the same for a model profile (.kiro/specs/host-model-profiles/ task 4).
//
//   ak-image-sign --signed-bytes descriptor|release|profile DIR
//       writes the bytes the image key signs ([0, 0x40) of
//       DIR/descriptor.unsigned, [0, 0x60) of DIR/release.unsigned) to
//       stdout, for the signer (AWS KMS Sign, ED25519_SHA_512, RAW)
//
//   ak-image-sign --image-keys KEYS --sig-descriptor FILE --sig-release FILE DIR
//       writes the two 64-byte detached Ed25519 signatures into
//       DIR/descriptor and DIR/release, then checks DIR as below
//
//   ak-image-sign --image-keys KEYS DIR
//       checks DIR's signed image only
//
//   ak-image-sign --image-keys KEYS --sig-profile FILE DIR
//       for a profile directory (DIR/profile.unsigned, as ak-model-profile
//       writes it): writes the signature into DIR/profile, then checks it
//       as below; with only --image-keys, checks DIR/profile. A profile
//       passes when its header verifies, every section matches its
//       SHA-256, and every section parses with the reader that will read
//       it (hull.conf, ak-card-init's lines). On success the profile's
//       SHA-256 (what frame v4 and v1/profiles/<digest> name) goes to
//       stdout.
//
// DIR is one image as `ak-image-pack --host` wrote it: DIR/data,
// DIR/manifest, DIR/descriptor.unsigned and DIR/release.unsigned. KEYS is
// the image key set in AK_HELM_IMAGE_KEYS' format, "<id>:<64 hex>;...":
// the public keys the fleet's helm and hull are built with, so an image
// that passes here passes there.
//
// The check (hull/image_sign.hpp): the descriptor verifies and describes
// DIR/data; the release verifies and names the same image; the manifest is
// the release's and every chunk matches it; a service VM image's root
// names the service its descriptor does. Any failure exits non-zero and
// leaves no signed record behind.
//
// The signed records appear atomically (written and synced under a
// temporary name, then renamed). An existing DIR/descriptor or
// DIR/release with the same bytes is left as it is, so a re-run is
// harmless; one with different bytes is an error, never overwritten.
// No private key ever reaches this tool.

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>

#include "hull/host_setup.hpp"
#include "hull/image_sign.hpp"
#include "hull/signature_verifier.hpp"
#include "objstore/file_io.hpp"
#include "hull/model_profile.hpp"
#include "proto/host_image.hpp"
#include "proto/host_release.hpp"
#include "proto/model_profile.hpp"

namespace {

namespace fs = std::filesystem;
namespace proto = ak::proto;
namespace sign = ak::hull::image_sign;

constexpr std::string_view log_name = "ak-image-sign";
constexpr std::string_view arg_signed_bytes = "--signed-bytes";
constexpr std::string_view arg_image_keys = "--image-keys";
constexpr std::string_view arg_sig_descriptor = "--sig-descriptor";
constexpr std::string_view arg_sig_release = "--sig-release";
constexpr std::string_view arg_sig_profile = "--sig-profile";
constexpr int exit_usage = 2;
// manifest_header_size + one digest per 1 MiB chunk of the largest image.
constexpr std::size_t max_manifest_size = std::size_t{64} << 10;

auto usage() -> int {
    std::println(stderr, "usage: {} {} descriptor|release|profile DIR", log_name, arg_signed_bytes);
    std::println(stderr, "       {} {} KEYS [{} FILE {} FILE] DIR", log_name, arg_image_keys,
                 arg_sig_descriptor, arg_sig_release);
    std::println(stderr, "       {} {} KEYS [{} FILE] PROFILE-DIR", log_name, arg_image_keys,
                 arg_sig_profile);
    return exit_usage;
}

auto fail(const std::string& what, int err) -> int {
    std::println(stderr, "{}: {}: {}", log_name, what, std::strerror(err));
    return EXIT_FAILURE;
}

class Fd {
public:
    explicit Fd(int fd) noexcept : _fd{fd} {}
    Fd(const Fd&) = delete;
    auto operator=(const Fd&) -> Fd& = delete;
    Fd(Fd&&) = delete;
    auto operator=(Fd&&) -> Fd& = delete;
    ~Fd() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }
    [[nodiscard]] auto get() const noexcept -> int { return _fd; }
    [[nodiscard]] auto ok() const noexcept -> bool { return _fd >= 0; }

private:
    int _fd;
};

// The whole of `path`, which must hold at most `limit` bytes; nullopt
// (after saying why) otherwise.
auto read_file(const fs::path& path, std::size_t limit) -> std::optional<std::vector<std::byte>> {
    const Fd fd{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (!fd.ok()) {
        fail(path.string(), errno);
        return std::nullopt;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0) {
        fail(path.string(), errno);
        return std::nullopt;
    }
    if (!S_ISREG(st.st_mode) || static_cast<std::uint64_t>(st.st_size) > limit) {
        std::println(stderr, "{}: {}: not a regular file of at most {} bytes", log_name,
                     path.string(), limit);
        return std::nullopt;
    }
    std::vector<std::byte> out(static_cast<std::size_t>(st.st_size));
    const auto got = ak::objstore::file_io::pread_all(fd.get(), out, 0);
    if (!got || *got != out.size()) {
        std::println(stderr, "{}: {}: short read", log_name, path.string());
        return std::nullopt;
    }
    return out;
}

auto read_signature(const std::string& path)
    -> std::optional<std::array<std::byte, proto::ed25519_signature_size>> {
    auto bytes = read_file(path, proto::ed25519_signature_size);
    if (!bytes) {
        return std::nullopt;
    }
    if (bytes->size() != proto::ed25519_signature_size) {
        std::println(stderr, "{}: {}: a signature is exactly {} bytes", log_name, path,
                     proto::ed25519_signature_size);
        return std::nullopt;
    }
    std::array<std::byte, proto::ed25519_signature_size> out{};
    std::ranges::copy(*bytes, out.begin());
    return out;
}

// Writes `bytes` to `path` atomically; an equal file already there is
// kept, a different one is refused.
auto install(const fs::path& path, std::span<const std::byte> bytes) -> int {
    std::error_code ec;
    if (fs::exists(path, ec)) {
        const auto held = read_file(path, bytes.size());
        if (held && std::ranges::equal(*held, bytes)) {
            return EXIT_SUCCESS;
        }
        std::println(stderr, "{}: {} already exists with other bytes; not overwritten", log_name,
                     path.string());
        return EXIT_FAILURE;
    }
    auto tmp = path;
    tmp += ".tmp";
    {
        const Fd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)};
        if (!fd.ok()) {
            return fail(tmp.string(), errno);
        }
        if (auto ok = ak::objstore::file_io::pwrite_all(fd.get(), bytes, 0); !ok) {
            return fail(tmp.string(), ok.error());
        }
        if (::fsync(fd.get()) != 0) {
            return fail(tmp.string(), errno);
        }
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        const int err = errno;
        ::unlink(tmp.c_str());
        return fail(path.string(), err);
    }
    if (const Fd dir{::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        dir.ok()) {
        ::fsync(dir.get());
    }
    return EXIT_SUCCESS;
}

auto print_signed_bytes(std::string_view which, const fs::path& dir) -> int {
    std::optional<std::vector<std::byte>> frame;
    std::span<const std::byte> part;
    if (which == "descriptor") {
        frame = read_file(dir / "descriptor.unsigned", proto::host_image_size);
        if (!frame || !proto::decode_host_image(*frame)) {
            std::println(stderr, "{}: {}", log_name,
                         sign::to_string(sign::SignError::bad_descriptor));
            return EXIT_FAILURE;
        }
        part = proto::host_image_signed_bytes(*frame);
    } else if (which == "release") {
        frame = read_file(dir / "release.unsigned", proto::host_release_size);
        if (!frame || !proto::decode_host_release(*frame)) {
            std::println(stderr, "{}: {}", log_name, sign::to_string(sign::SignError::bad_release));
            return EXIT_FAILURE;
        }
        part = proto::host_release_signed_bytes(*frame);
    } else if (which == "profile") {
        frame = read_file(dir / "profile.unsigned", proto::max_model_profile_size);
        if (!frame || !proto::decode_model_profile(*frame)) {
            std::println(stderr, "{}: {}", log_name, sign::to_string(sign::SignError::bad_profile));
            return EXIT_FAILURE;
        }
        part = proto::model_profile_signed_bytes(*frame);
    } else {
        return usage();
    }
    if (std::fwrite(part.data(), 1, part.size(), stdout) != part.size() ||
        std::fflush(stdout) != 0) {
        return fail("stdout", errno);
    }
    return EXIT_SUCCESS;
}

struct Options {
    std::string signed_bytes;
    std::optional<std::string> image_keys;
    std::string sig_descriptor;
    std::string sig_release;
    std::string sig_profile;
    std::string dir;
};

auto parse_args(std::span<char*> args) -> std::optional<Options> {
    Options o;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        const bool has_value = i + 1 < args.size();
        if (a == arg_signed_bytes && has_value) {
            o.signed_bytes = args[++i];
        } else if (a == arg_image_keys && has_value) {
            o.image_keys = args[++i];
        } else if (a == arg_sig_descriptor && has_value) {
            o.sig_descriptor = args[++i];
        } else if (a == arg_sig_release && has_value) {
            o.sig_release = args[++i];
        } else if (a == arg_sig_profile && has_value) {
            o.sig_profile = args[++i];
        } else if (!a.starts_with("-") && o.dir.empty()) {
            o.dir = a;
        } else {
            return std::nullopt;
        }
    }
    const bool signing =
        !o.sig_descriptor.empty() || !o.sig_release.empty() || !o.sig_profile.empty();
    if (o.dir.empty() || (o.sig_descriptor.empty() != o.sig_release.empty()) ||
        (!o.sig_profile.empty() && !o.sig_descriptor.empty())) {
        return std::nullopt;
    }
    // --signed-bytes stands alone; everything else needs the keys.
    if (!o.signed_bytes.empty() ? (o.image_keys || signing) : !o.image_keys) {
        return std::nullopt;
    }
    return o;
}

// A profile directory: signs (with --sig-profile) and checks DIR/profile.
auto sign_and_check_profile(const Options& o, const ak::hull::SignatureVerifier& verifier) -> int {
    const fs::path dir{o.dir};
    const auto report = [&o](sign::SignError e, const std::optional<proto::ModelProfile>& p) {
        std::println(stderr, "{}: {}: {}", log_name, o.dir, sign::to_string(e));
        // Say which section and line, so a model file is easy to fix.
        if (e == sign::SignError::bad_profile_section && p) {
            if (auto why = sign::check_profile_sections(*p); !why) {
                std::println(stderr, "{}: {}: {}", log_name, o.dir, why.error());
            }
        }
        return EXIT_FAILURE;
    };
    const auto decoded = [](std::span<const std::byte> b) -> std::optional<proto::ModelProfile> {
        auto p = proto::decode_model_profile(b);
        return p ? std::optional{std::move(*p)} : std::nullopt;
    };
    if (!o.sig_profile.empty()) {
        const auto unsigned_profile =
            read_file(dir / "profile.unsigned", proto::max_model_profile_size);
        const auto sig = read_signature(o.sig_profile);
        if (!unsigned_profile || !sig) {
            return EXIT_FAILURE;
        }
        const auto record = sign::place_profile_signature(*unsigned_profile, *sig);
        if (!record) {
            return report(record.error(), std::nullopt);
        }
        // Checked before it is written, as for images.
        if (auto checked = sign::check_signed_profile(*record, verifier); !checked) {
            return report(checked.error(), decoded(*record));
        }
        if (const int rc = install(dir / "profile", *record); rc != EXIT_SUCCESS) {
            return rc;
        }
    }
    const auto record = read_file(dir / "profile", proto::max_model_profile_size);
    if (!record) {
        return EXIT_FAILURE;
    }
    const auto checked = sign::check_signed_profile(*record, verifier);
    if (!checked) {
        return report(checked.error(), decoded(*record));
    }
    const auto digest = ak::hull::model_profile_digest(*record);
    if (!digest) {
        return report(sign::SignError::bad_signature, std::nullopt);
    }
    std::println(stderr, "{}: {}: model {}, release {}, key {}, {} bytes: verified", log_name,
                 o.dir, checked->model, checked->release, checked->key_id, record->size());
    std::println("{}", proto::digest_hex(*digest));
    return EXIT_SUCCESS;
}

auto sign_and_check(const Options& o) -> int {
    const fs::path dir{o.dir};
    const auto keys = ak::hull::parse_controller_keys(*o.image_keys);
    if (!keys) {
        std::println(stderr, "{}: {}: {}", log_name, arg_image_keys, keys.error().reason);
        return EXIT_FAILURE;
    }
    auto verifier = ak::hull::SignatureVerifier::create(*keys);
    if (!verifier) {
        std::println(stderr, "{}: {}: {}", log_name, arg_image_keys,
                     ak::hull::to_string(verifier.error()));
        return EXIT_FAILURE;
    }
    // A profile directory is one ak-model-profile wrote.
    std::error_code ec;
    if (!o.sig_profile.empty() || fs::exists(dir / "profile.unsigned", ec)) {
        return sign_and_check_profile(o, *verifier);
    }

    if (!o.sig_descriptor.empty()) {
        const auto descriptor = read_file(dir / "descriptor.unsigned", proto::host_image_size);
        const auto release = read_file(dir / "release.unsigned", proto::host_release_size);
        const auto sig_d = read_signature(o.sig_descriptor);
        const auto sig_r = read_signature(o.sig_release);
        if (!descriptor || !release || !sig_d || !sig_r) {
            return EXIT_FAILURE;
        }
        const auto records = sign::place_signatures(*descriptor, *release, *sig_d, *sig_r);
        if (!records) {
            std::println(stderr, "{}: {}: {}", log_name, o.dir, sign::to_string(records.error()));
            return EXIT_FAILURE;
        }
        // Checked before either record is written, so a bad signature
        // leaves nothing a publisher could pick up.
        const auto manifest = read_file(dir / "manifest", max_manifest_size);
        const auto data = read_file(dir / "data", proto::max_host_image_size);
        if (!manifest || !data) {
            return EXIT_FAILURE;
        }
        const auto checked = sign::check_signed_image(records->descriptor, records->release,
                                                      *manifest, *data, *verifier);
        if (!checked) {
            std::println(stderr, "{}: {}: {}", log_name, o.dir, sign::to_string(checked.error()));
            return EXIT_FAILURE;
        }
        if (const int rc = install(dir / "descriptor", records->descriptor); rc != EXIT_SUCCESS) {
            return rc;
        }
        if (const int rc = install(dir / "release", records->release); rc != EXIT_SUCCESS) {
            return rc;
        }
    }

    const auto descriptor = read_file(dir / "descriptor", proto::host_image_size);
    const auto release = read_file(dir / "release", proto::host_release_size);
    const auto manifest = read_file(dir / "manifest", max_manifest_size);
    const auto data = read_file(dir / "data", proto::max_host_image_size);
    if (!descriptor || !release || !manifest || !data) {
        return EXIT_FAILURE;
    }
    const auto checked =
        sign::check_signed_image(*descriptor, *release, *manifest, *data, *verifier);
    if (!checked) {
        std::println(stderr, "{}: {}: {}", log_name, o.dir, sign::to_string(checked.error()));
        return EXIT_FAILURE;
    }
    const auto& d = checked->descriptor;
    std::println(stderr, "{}: {}: kind {}, release {}, key {}, {} bytes: verified", log_name, o.dir,
                 static_cast<unsigned>(d.kind), d.image_version, d.key_id, d.size);
    std::println("{}", proto::digest_hex(d.digest));
    return EXIT_SUCCESS;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const auto parsed = parse_args(std::span{argv, static_cast<std::size_t>(argc)});
    if (!parsed) {
        return usage();
    }
    if (!parsed->signed_bytes.empty()) {
        return print_signed_bytes(parsed->signed_bytes, parsed->dir);
    }
    return sign_and_check(*parsed);
}
