// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-image-pack: turns a raw disk image into the two objects of an image
// volume (.kiro/specs/oar-blk-data-plane/ task 12, design "Image format").
//
//   ak-image-pack --out DIR [--block-size 512|4096] [--chunk-shift 16..22]
//                 [--key-file PATH --key-id HEX32] IMAGE
//
// Writes DIR/<name>/manifest and DIR/<name>/data, where <name> is the
// image name (the manifest's SHA-256, 64 hex digits), and prints the name
// on stdout. The data object is sparse: chunks of zeros are holes, never
// stored. Upload the directory as-is under the image prefix, for example
//
//   aws s3 cp --recursive DIR/<name> s3://BUCKET/PREFIX/<name>
//
// The tool only writes local files. Write credentials for the bucket stay
// with whoever publishes images; the storage role only ever holds
// read-only ones (Requirement 8.9).
//
// --key-file encrypts the image under an AES-256-XTS image key: the file
// holds exactly the 64 raw key bytes (data key, then tweak key). --key-id
// is the 16-byte ID helm knows the wrapped key by, as 32 hex digits; it
// goes into the manifest. The key is held in a locked, undumpable page
// (KeySlot) while packing.
//
// --host packs a host boot image instead (kythira .kiro/specs/fleet-cells/
// Requirement 8.1, task 9; proto/host_release.hpp):
//
//   ak-image-pack --host --out DIR --image-version N --signing-key-id N
//                 [--kind hull|kythira-host|discovery|wipe|card|helm-guest|
//                        storage-vm|service-vm]
//                 [--service khold|s3_storage]
//                 [--channel N]
//                 [--min-firmware N] IMAGE
//
// --service names the service a service VM image runs; kind service-vm
// needs it and no other kind takes it (proto/host_image.hpp).
//
// Writes DIR/<digest>/data (the image, exactly as given), DIR/<digest>/
// manifest (its AKIMAGE manifest of 1 MiB chunks, objstore/
// host_image_pack.hpp) and the two records to sign, with zero signatures:
// DIR/<digest>/descriptor.unsigned (HostImage) and DIR/<digest>/
// release.unsigned (HostRelease), where <digest> is the image's SHA-256 in
// hex, which it prints. The release pipeline signs bytes [0, 0x40) of the
// descriptor and [0, 0x60) of the release with the image key
// --signing-key-id names, writes the signatures into the last 64 bytes and
// publishes them as `descriptor` and `release` with the other two objects
// under v1/images/<digest>/ in the cell boot servers' store. No signing key
// ever reaches this tool.
//
// The output appears atomically: everything is written and synced in a
// temporary directory under DIR, then renamed to DIR/<name>. Packing is
// deterministic, so if DIR/<name> already exists it already holds this
// image and is left as it is.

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
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "objstore/file_io.hpp"
#include "objstore/host_image_pack.hpp"
#include "objstore/image_manifest.hpp"
#include "oar/blk/image_pack.hpp"
#include "oar/blk/key_slot.hpp"
#include "oar/blk/xts_cipher.hpp"
#include "proto/host_image.hpp"
#include "proto/host_release.hpp"

namespace {

namespace blk = ak::oar::blk;
namespace objstore = ak::objstore;
namespace fs = std::filesystem;

constexpr std::string_view log_name = "ak-image-pack";
constexpr std::string_view arg_out = "--out";
constexpr std::string_view arg_block_size = "--block-size";
constexpr std::string_view arg_chunk_shift = "--chunk-shift";
constexpr std::string_view arg_key_file = "--key-file";
constexpr std::string_view arg_key_id = "--key-id";
constexpr std::string_view arg_host = "--host";
constexpr std::string_view arg_image_version = "--image-version";
constexpr std::string_view arg_signing_key_id = "--signing-key-id";
constexpr std::string_view arg_kind = "--kind";
constexpr std::string_view arg_channel = "--channel";
constexpr std::string_view arg_min_firmware = "--min-firmware";
constexpr std::string_view arg_service = "--service";
constexpr int exit_usage = 2;
constexpr int base_decimal = 10;
constexpr int hex_digit_bits = 4;
constexpr unsigned hex_letter_offset = 10;

auto usage() -> int {
    std::println(stderr, "usage: {} {} DIR [{} 512|4096] [{} 16..22] [{} PATH {} HEX32] IMAGE",
                 log_name, arg_out, arg_block_size, arg_chunk_shift, arg_key_file, arg_key_id);
    std::println(stderr,
                 "       {} {} {} DIR {} N {} N [{} "
                 "hull|kythira-host|discovery|wipe|card|helm-guest|storage-vm|service-vm] "
                 "[{} khold|s3_storage] [{} N] [{} N] IMAGE",
                 log_name, arg_host, arg_out, arg_image_version, arg_signing_key_id, arg_kind,
                 arg_service, arg_channel, arg_min_firmware);
    return exit_usage;
}

auto fail(std::string_view what, int err) -> int {
    std::println(stderr, "{}: {}: {}", log_name, what, std::strerror(err));
    return EXIT_FAILURE;
}

auto parse_u32(std::string_view s) -> std::optional<std::uint32_t> {
    const std::string text{s};
    char* end = nullptr;
    errno = 0;
    const unsigned long v = std::strtoul(text.c_str(), &end, base_decimal);
    if (errno != 0 || end == text.c_str() || *end != '\0' || v > UINT32_MAX) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(v);
}

auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    const std::string text{s};
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(text.c_str(), &end, base_decimal);
    if (errno != 0 || end == text.c_str() || *end != '\0' || text.starts_with('-')) {
        return std::nullopt;
    }
    return static_cast<std::uint64_t>(v);
}

auto parse_kind(std::string_view s) -> std::optional<ak::proto::HostImageKind> {
    using K = ak::proto::HostImageKind;
    if (s == "hull") {
        return K::hull;
    }
    if (s == "kythira-host") {
        return K::kythira_host;
    }
    if (s == "discovery") {
        return K::discovery;
    }
    if (s == "wipe") {
        return K::wipe;
    }
    if (s == "card") {
        return K::card;
    }
    if (s == "helm-guest") {
        return K::helm_guest;
    }
    if (s == "storage-vm") {
        return K::storage_vm;
    }
    if (s == "service-vm") {
        return K::service_vm;
    }
    return std::nullopt;
}

auto hex_value(char c) -> std::optional<unsigned> {
    if (c >= '0' && c <= '9') {
        return static_cast<unsigned>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<unsigned>(c - 'a') + hex_letter_offset;
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<unsigned>(c - 'A') + hex_letter_offset;
    }
    return std::nullopt;
}

auto parse_key_id(std::string_view s) -> std::optional<objstore::ImageKeyId> {
    objstore::ImageKeyId id{};
    if (s.size() != id.size() * 2) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < id.size(); ++i) {
        const auto hi = hex_value(s[2 * i]);
        const auto lo = hex_value(s[(2 * i) + 1]);
        if (!hi || !lo) {
            return std::nullopt;
        }
        id[i] = static_cast<std::byte>((*hi << hex_digit_bits) | *lo);
    }
    return id;
}

// Owns a file descriptor.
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

// Removes the temporary directory unless it was renamed into place.
class TempDir {
public:
    explicit TempDir(fs::path path) : _path{std::move(path)} {}
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() {
        if (!_kept) {
            std::error_code ec;
            fs::remove_all(_path, ec);
        }
    }
    [[nodiscard]] auto path() const -> const fs::path& { return _path; }
    auto keep() noexcept -> void { _kept = true; }

private:
    fs::path _path;
    bool _kept{false};
};

// Reads exactly one XTS key from `path` into `slot`.
auto load_key(const std::string& path, blk::KeySlot& slot) -> int {
    const Fd fd{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (!fd.ok()) {
        return fail(path, errno);
    }
    // One byte more than a key, to tell a long file from a key.
    std::array<std::byte, blk::xts_key_size + 1> buf{};
    const auto got = objstore::file_io::pread_all(fd.get(), buf, 0);
    if (!got) {
        return fail(path, got.error());
    }
    int rc = EXIT_SUCCESS;
    if (*got != blk::xts_key_size) {
        std::println(stderr, "{}: {}: a key file holds exactly {} bytes", log_name, path,
                     blk::xts_key_size);
        rc = EXIT_FAILURE;
    } else if (!slot.load(std::span{buf}.first<blk::xts_key_size>())) {
        std::println(stderr, "{}: could not hold the image key", log_name);
        rc = EXIT_FAILURE;
    }
    OPENSSL_cleanse(buf.data(), buf.size());
    return rc;
}

auto write_and_sync(const fs::path& path, std::span<const std::byte> bytes) -> int {
    const Fd fd{::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644)};
    if (!fd.ok()) {
        return fail(path.string(), errno);
    }
    if (auto ok = objstore::file_io::pwrite_all(fd.get(), bytes, 0); !ok) {
        return fail(path.string(), ok.error());
    }
    if (::fsync(fd.get()) != 0) {
        return fail(path.string(), errno);
    }
    return EXIT_SUCCESS;
}

struct HostOptions {
    bool host{false};
    std::uint64_t image_version{0};
    std::uint16_t signing_key_id{0};
    ak::proto::HostImageKind kind{ak::proto::HostImageKind::hull};
    std::uint8_t channel{0};
    std::uint32_t min_firmware{0};
    ak::proto::ServiceKind service{};  // kind service-vm only, which needs it
};

struct Options {
    HostOptions host;
    std::string out;
    std::string image;
    std::string key_file;
    std::optional<objstore::ImageKeyId> key_id;
    blk::PackOptions pack;
};

auto parse_args(std::span<char*> args) -> std::optional<Options> {
    Options o;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        const bool has_value = i + 1 < args.size();
        if (a == arg_out && has_value) {
            o.out = args[++i];
        } else if (a == arg_block_size && has_value) {
            const auto v = parse_u32(args[++i]);
            if (!v) {
                return std::nullopt;
            }
            o.pack.logical_block_size = *v;
        } else if (a == arg_chunk_shift && has_value) {
            const auto v = parse_u32(args[++i]);
            if (!v || *v > UINT8_MAX) {
                return std::nullopt;
            }
            o.pack.chunk_shift = static_cast<std::uint8_t>(*v);
        } else if (a == arg_key_file && has_value) {
            o.key_file = args[++i];
        } else if (a == arg_key_id && has_value) {
            o.key_id = parse_key_id(args[++i]);
            if (!o.key_id) {
                return std::nullopt;
            }
        } else if (a == arg_host) {
            o.host.host = true;
        } else if (a == arg_image_version && has_value) {
            const auto v = parse_u64(args[++i]);
            if (!v || *v == 0) {
                return std::nullopt;
            }
            o.host.image_version = *v;
        } else if (a == arg_signing_key_id && has_value) {
            const auto v = parse_u32(args[++i]);
            if (!v || *v == 0 || *v > UINT16_MAX) {
                return std::nullopt;
            }
            o.host.signing_key_id = static_cast<std::uint16_t>(*v);
        } else if (a == arg_kind && has_value) {
            const auto k = parse_kind(args[++i]);
            if (!k) {
                return std::nullopt;
            }
            o.host.kind = *k;
        } else if (a == arg_service && has_value) {
            const auto v = ak::proto::parse_service_kind(args[++i]);
            if (!v) {
                return std::nullopt;
            }
            o.host.service = *v;
        } else if (a == arg_channel && has_value) {
            const auto v = parse_u32(args[++i]);
            if (!v || *v > UINT8_MAX) {
                return std::nullopt;
            }
            o.host.channel = static_cast<std::uint8_t>(*v);
        } else if (a == arg_min_firmware && has_value) {
            const auto v = parse_u32(args[++i]);
            if (!v) {
                return std::nullopt;
            }
            o.host.min_firmware = *v;
        } else if (!a.starts_with("-") && o.image.empty()) {
            o.image = a;
        } else {
            return std::nullopt;
        }
    }
    if (o.out.empty() || o.image.empty() || o.key_file.empty() != !o.key_id) {
        return std::nullopt;
    }
    // Host images are never encrypted: the UKI is public, signed code.
    if (o.host.host && (o.host.image_version == 0 || o.host.signing_key_id == 0 || o.key_id)) {
        return std::nullopt;
    }
    return o;
}

// Renames `tmp` to `final_path`; an existing one already holds the same
// image (the name is its digest). Then syncs `out` so the rename lasts.
auto publish(TempDir& tmp, const fs::path& final_path, const std::string& out) -> int {
    if (::rename(tmp.path().c_str(), final_path.c_str()) == 0) {
        tmp.keep();
    } else if (errno != EEXIST && errno != ENOTEMPTY) {
        return fail(final_path.string(), errno);
    }
    if (const Fd dir{::open(out.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)}; dir.ok()) {
        ::fsync(dir.get());
    }
    return EXIT_SUCCESS;
}

auto pack_host(const Options& o) -> int {
    namespace proto = ak::proto;
    const Fd fd{::open(o.image.c_str(), O_RDONLY | O_CLOEXEC)};
    if (!fd.ok()) {
        return fail(o.image, errno);
    }
    const off_t size = ::lseek(fd.get(), 0, SEEK_END);
    if (size < 0) {
        return fail(o.image, errno);
    }
    if (size == 0 || static_cast<std::uint64_t>(size) > proto::max_host_image_size) {
        std::println(stderr, "{}: {}: a host image is 1 to {} bytes", log_name, o.image,
                     proto::max_host_image_size);
        return EXIT_FAILURE;
    }
    std::vector<std::byte> image(static_cast<std::size_t>(size));
    const auto got = objstore::file_io::pread_all(fd.get(), image, 0);
    if (!got) {
        return fail(o.image, got.error());
    }
    if (*got != image.size()) {
        std::println(stderr, "{}: {}: short read", log_name, o.image);
        return EXIT_FAILURE;
    }
    const auto packed = objstore::pack_host_manifest(image);
    if (!packed) {
        std::println(stderr, "{}: {}: {}", log_name, o.image, objstore::to_string(packed.error()));
        return EXIT_FAILURE;
    }
    const proto::HostImage descriptor{.key_id = o.host.signing_key_id,
                                      .image_version = o.host.image_version,
                                      .size = image.size(),
                                      .kind = o.host.kind,
                                      .digest = packed->image_digest,
                                      .signature = {},
                                      .service = o.host.service};
    const proto::HostRelease release{.key_id = o.host.signing_key_id,
                                     .image_version = o.host.image_version,
                                     .size = image.size(),
                                     .kind = o.host.kind,
                                     .channel = o.host.channel,
                                     .min_firmware = o.host.min_firmware,
                                     .digest = packed->image_digest,
                                     .manifest = packed->name,
                                     .signature = {},
                                     .service = o.host.service};
    const auto descriptor_bytes = proto::encode_host_image(descriptor);
    const auto release_bytes = proto::encode_host_release(release);
    if (!descriptor_bytes || !release_bytes) {
        std::println(stderr, "{}: {}: could not encode its records", log_name, o.image);
        return EXIT_FAILURE;
    }

    std::string tmpl = (fs::path{o.out} / ".ak-image-pack-XXXXXX").string();
    if (::mkdtemp(tmpl.data()) == nullptr) {
        return fail(o.out, errno);
    }
    TempDir tmp{tmpl};
    for (const auto& [name, bytes] :
         {std::pair{"data", std::span<const std::byte>{image}},
          std::pair{"manifest", std::span<const std::byte>{packed->bytes}},
          std::pair{"descriptor.unsigned", std::span<const std::byte>{*descriptor_bytes}},
          std::pair{"release.unsigned", std::span<const std::byte>{*release_bytes}}}) {
        if (const int rc = write_and_sync(tmp.path() / name, bytes); rc != EXIT_SUCCESS) {
            return rc;
        }
    }
    const auto digest = proto::digest_hex(packed->image_digest);
    if (const int rc = publish(tmp, fs::path{o.out} / digest, o.out); rc != EXIT_SUCCESS) {
        return rc;
    }
    const auto& m = packed->manifest;
    std::println(stderr,
                 "{}: host image of {} bytes, release {}, {} chunks of {} bytes, manifest {}",
                 log_name, image.size(), o.host.image_version, m.chunk_count(), m.chunk_size(),
                 objstore::image_name_hex(packed->name));
    std::println("{}", digest);
    return EXIT_SUCCESS;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    auto parsed = parse_args(std::span{argv, static_cast<std::size_t>(argc)});
    if (!parsed) {
        return usage();
    }
    auto& o = *parsed;
    if (o.host.host) {
        return pack_host(o);
    }

    std::optional<blk::KeySlot> slot;
    if (!o.key_file.empty()) {
        auto s = blk::KeySlot::create();
        if (!s) {
            std::println(stderr, "{}: could not lock a page for the image key: {}", log_name,
                         blk::to_string(s.error()));
            return EXIT_FAILURE;
        }
        slot.emplace(std::move(*s));
        if (const int rc = load_key(o.key_file, *slot); rc != EXIT_SUCCESS) {
            return rc;
        }
        auto key = slot->key();
        if (!key) {
            return EXIT_FAILURE;
        }
        o.pack.image_key = *key;
        o.pack.key_id = *o.key_id;
    }

    const Fd image{::open(o.image.c_str(), O_RDONLY | O_CLOEXEC)};
    if (!image.ok()) {
        return fail(o.image, errno);
    }
    // SEEK_END gives the size of a regular file and of a block device alike.
    const off_t size = ::lseek(image.get(), 0, SEEK_END);
    if (size < 0) {
        return fail(o.image, errno);
    }

    std::string tmpl = (fs::path{o.out} / ".ak-image-pack-XXXXXX").string();
    if (::mkdtemp(tmpl.data()) == nullptr) {
        return fail(o.out, errno);
    }
    TempDir tmp{tmpl};
    const auto data_path = tmp.path() / "data";
    const Fd data{::open(data_path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644)};
    if (!data.ok()) {
        return fail(data_path.string(), errno);
    }

    const auto packed =
        blk::pack_image(image.get(), static_cast<std::uint64_t>(size), data.get(), o.pack);
    if (slot) {
        o.pack.image_key.reset();
        slot->drop();
    }
    if (!packed) {
        switch (packed.error()) {
            case blk::PackError::bad_image_size:
                std::println(stderr, "{}: {}: size {} is not a non-zero multiple of {}", log_name,
                             o.image, size, o.pack.logical_block_size);
                break;
            case blk::PackError::too_many_chunks:
                std::println(stderr, "{}: {}: more than {} chunks; use a larger {}", log_name,
                             o.image, objstore::max_image_chunks, arg_chunk_shift);
                break;
            default:
                std::println(stderr, "{}: {}: {}", log_name, o.image,
                             blk::to_string(packed.error()));
                break;
        }
        return EXIT_FAILURE;
    }
    if (::fsync(data.get()) != 0) {
        return fail(data_path.string(), errno);
    }
    if (const int rc = write_and_sync(tmp.path() / "manifest", packed->manifest_bytes);
        rc != EXIT_SUCCESS) {
        return rc;
    }

    const auto name = objstore::image_name_hex(packed->name);
    if (const int rc = publish(tmp, fs::path{o.out} / name, o.out); rc != EXIT_SUCCESS) {
        return rc;
    }

    const auto& m = packed->manifest;
    std::println(stderr, "{}: {} bytes, {} chunks of {} bytes, {} stored, {} holes{}", log_name,
                 m.image_bytes, m.chunk_count(), m.chunk_size(), packed->stored_chunks,
                 m.chunk_count() - packed->stored_chunks, m.encrypted ? ", encrypted" : "");
    std::println("{}", name);
    return EXIT_SUCCESS;
}
