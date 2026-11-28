// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/attestation.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <format>
#include <system_error>
#include <utility>
#include <vector>

namespace ak::helm {

namespace {

struct PkeyFree {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct BnFree {
    void operator()(BIGNUM* p) const noexcept { BN_clear_free(p); }
};
struct GroupFree {
    void operator()(EC_GROUP* p) const noexcept { EC_GROUP_free(p); }
};
struct PointFree {
    void operator()(EC_POINT* p) const noexcept { EC_POINT_free(p); }
};
struct ParamBldFree {
    void operator()(OSSL_PARAM_BLD* p) const noexcept { OSSL_PARAM_BLD_free(p); }
};
struct ParamFree {
    void operator()(OSSL_PARAM* p) const noexcept { OSSL_PARAM_free(p); }
};
struct PkeyCtxFree {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct BioFree {
    void operator()(BIO* p) const noexcept { BIO_free(p); }
};
struct ReqFree {
    void operator()(X509_REQ* p) const noexcept { X509_REQ_free(p); }
};
struct NameFree {
    void operator()(X509_NAME* p) const noexcept { X509_NAME_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Scalar = std::array<std::byte, tpm2::coordinate_size>;

constexpr std::size_t seed_size = 32;
constexpr std::uint32_t pcr_mask = (1U << tpm2::pcr_count) - 1;
constexpr std::string_view seed_file = "endorsement-seed";
constexpr std::string_view ak_file = "attestation-key";
constexpr std::size_t max_pem = 16 * 1024;

auto wipe(std::span<std::byte> b) -> void {
    OPENSSL_cleanse(b.data(), b.size());
}

// A P-256 key pair from its private scalar; empty if the scalar is 0 or
// not below the group order.
auto key_from_scalar(const Scalar& scalar) -> Pkey {
    const std::unique_ptr<EC_GROUP, GroupFree> group(
        EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    const std::unique_ptr<BIGNUM, BnFree> k(
        BN_bin2bn(reinterpret_cast<const unsigned char*>(scalar.data()),
                  static_cast<int>(scalar.size()), nullptr));
    if (!group || !k || BN_is_zero(k.get()) == 1 ||
        BN_cmp(k.get(), EC_GROUP_get0_order(group.get())) >= 0) {
        return {};
    }
    const std::unique_ptr<EC_POINT, PointFree> pub(EC_POINT_new(group.get()));
    std::array<unsigned char, 1 + (2 * tpm2::coordinate_size)> point{};
    if (!pub || EC_POINT_mul(group.get(), pub.get(), k.get(), nullptr, nullptr, nullptr) != 1 ||
        EC_POINT_point2oct(group.get(), pub.get(), POINT_CONVERSION_UNCOMPRESSED, point.data(),
                           point.size(), nullptr) != point.size()) {
        return {};
    }
    const std::unique_ptr<OSSL_PARAM_BLD, ParamBldFree> bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) !=
            1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, k.get()) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(),
                                         point.size()) != 1) {
        return {};
    }
    const std::unique_ptr<OSSL_PARAM, ParamFree> params(OSSL_PARAM_BLD_to_param(bld.get()));
    const std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* key = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params.get()) != 1) {
        return {};
    }
    return Pkey{key};
}

auto scalar_of(EVP_PKEY* key) -> std::optional<Scalar> {
    BIGNUM* raw = nullptr;
    if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &raw) != 1) {
        return std::nullopt;
    }
    const std::unique_ptr<BIGNUM, BnFree> k(raw);
    Scalar out{};
    if (BN_bn2binpad(k.get(), reinterpret_cast<unsigned char*>(out.data()),
                     static_cast<int>(out.size())) < 0) {
        return std::nullopt;
    }
    return out;
}

auto new_key() -> Pkey {
    return Pkey{EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")};
}

// The EK, derived from the endorsement seed.
auto endorsement_from_seed(std::span<const std::byte> seed) -> Pkey {
    for (std::uint32_t attempt = 0; attempt < 16; ++attempt) {
        const std::array<std::byte, 4> context{
            static_cast<std::byte>(attempt >> 24U), static_cast<std::byte>(attempt >> 16U),
            static_cast<std::byte>(attempt >> 8U), static_cast<std::byte>(attempt)};
        auto derived =
            tpm2::kdfa(seed, "antikythera endorsement key", context, {}, tpm2::coordinate_size * 8);
        Scalar scalar{};
        std::ranges::copy(derived, scalar.begin());
        wipe(derived);
        auto key = key_from_scalar(scalar);
        wipe(scalar);
        if (key) {
            return key;
        }
    }
    return {};
}

// ---- key files ----------------------------------------------------------------

// Reads a private file: regular, not a symlink, no group or other access,
// at most `limit` bytes.
auto read_private(const std::filesystem::path& path, std::size_t limit)
    -> std::expected<std::optional<std::vector<std::byte>>, AttestError> {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) {
            return std::optional<std::vector<std::byte>>{};
        }
        return std::unexpected(AttestError::store_failed);
    }
    struct stat st{};
    std::vector<std::byte> out;
    bool ok = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 077) == 0 &&
              static_cast<std::size_t>(st.st_size) <= limit;
    if (ok) {
        out.resize(static_cast<std::size_t>(st.st_size));
        std::size_t done = 0;
        while (ok && done < out.size()) {
            const auto n = ::read(fd, out.data() + done, out.size() - done);
            ok = n > 0;
            done += ok ? static_cast<std::size_t>(n) : 0;
        }
    }
    (void)::close(fd);
    if (!ok) {
        wipe(out);
        return std::unexpected(AttestError::store_failed);
    }
    return std::optional{std::move(out)};
}

auto sync_dir(const std::filesystem::path& dir) -> bool {
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    const bool ok = ::fsync(fd) == 0;
    (void)::close(fd);
    return ok;
}

// Writes `bytes` to `path` (0600) through a temporary name, synced.
auto write_private(const std::filesystem::path& path, std::span<const std::byte> bytes)
    -> std::expected<void, AttestError> {
    auto tmp = path;
    tmp += ".new";
    (void)::unlink(tmp.c_str());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return std::unexpected(AttestError::store_failed);
    }
    std::size_t done = 0;
    bool ok = true;
    while (ok && done < bytes.size()) {
        const auto n = ::write(fd, bytes.data() + done, bytes.size() - done);
        ok = n > 0;
        done += ok ? static_cast<std::size_t>(n) : 0;
    }
    ok = ok && ::fsync(fd) == 0;
    ok = ::close(fd) == 0 && ok;
    const auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path{"."};
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0 || !sync_dir(parent)) {
        (void)::unlink(tmp.c_str());
        return std::unexpected(AttestError::store_failed);
    }
    return {};
}

auto remove_private(const std::filesystem::path& path) -> std::expected<void, AttestError> {
    if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
        return std::unexpected(AttestError::store_failed);
    }
    const auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path{"."};
    if (!sync_dir(parent)) {
        return std::unexpected(AttestError::store_failed);
    }
    return {};
}

auto pem_of(EVP_PKEY* key) -> std::optional<std::vector<std::byte>> {
    const std::unique_ptr<BIO, BioFree> bio(BIO_new(BIO_s_secmem()));
    if (!bio ||
        PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        return std::nullopt;
    }
    char* data = nullptr;
    const long n = BIO_get_mem_data(bio.get(), &data);
    if (n <= 0 || data == nullptr) {
        return std::nullopt;
    }
    const auto* b = reinterpret_cast<const std::byte*>(data);
    return std::vector<std::byte>(b, b + n);
}

// A P-256 private key from PEM; empty for anything else.
auto key_from_pem(std::span<const std::byte> pem) -> Pkey {
    const std::unique_ptr<BIO, BioFree> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        return {};
    }
    Pkey key{PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr)};
    if (!key || EVP_PKEY_get_base_id(key.get()) != EVP_PKEY_EC ||
        !tpm2::public_point(key.get()).has_value()) {
        return {};
    }
    std::array<char, 32> group{};
    std::size_t n = 0;
    if (EVP_PKEY_get_utf8_string_param(key.get(), OSSL_PKEY_PARAM_GROUP_NAME, group.data(),
                                       group.size(), &n) != 1 ||
        std::string_view{group.data(), n} != "prime256v1") {
        return {};
    }
    return key;
}

auto public_with(EVP_PKEY* key, std::uint32_t attributes)
    -> std::expected<tpm2::EccPublic, AttestError> {
    if (key == nullptr) {
        return std::unexpected(AttestError::no_key);
    }
    auto pub = tpm2::public_point(key);
    if (!pub) {
        return std::unexpected(AttestError::crypto);
    }
    pub->attributes = attributes;
    return *pub;
}

}  // namespace

struct SoftwareAttestation::Keys {
    Pkey ek;
    Pkey ak;
    Pkey tls;
    std::array<tpm2::Digest, tpm2::pcr_count> pcrs{};
};

auto to_string(AttestError e) noexcept -> const char* {
    switch (e) {
        case AttestError::no_key:
            return "key not created";
        case AttestError::bad_request:
            return "bad request";
        case AttestError::credential_rejected:
            return "credential rejected";
        case AttestError::store_failed:
            return "key store failed";
        case AttestError::crypto:
            return "crypto failure";
    }
    return "unknown";
}

auto endorsement_key_hash(const tpm2::EccPublic& ek) -> tpm2::Digest {
    const auto name = tpm2::name_of(ek);
    tpm2::Digest out{};
    std::ranges::copy(std::span{name}.subspan(2), out.begin());
    return out;
}

auto host_common_name(std::uint64_t server_id) -> std::string {
    return std::format("kythira-metal-host-{}", server_id);
}

SoftwareAttestation::SoftwareAttestation(std::unique_ptr<Keys> keys,
                                         std::optional<std::filesystem::path> dir,
                                         std::optional<std::filesystem::path> tls_path) noexcept
    : _keys{std::move(keys)}, _dir{std::move(dir)}, _tls_path{std::move(tls_path)} {}

SoftwareAttestation::~SoftwareAttestation() = default;

auto SoftwareAttestation::open(const std::filesystem::path& dir,
                               const std::filesystem::path& tls_key)
    -> std::expected<std::unique_ptr<SoftwareAttestation>, AttestError> {
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        if (!std::filesystem::create_directories(dir, ec) || ::chmod(dir.c_str(), 0700) != 0) {
            return std::unexpected(AttestError::store_failed);
        }
    }
    auto keys = std::make_unique<Keys>();
    auto seed = read_private(dir / seed_file, seed_size);
    if (!seed) {
        return std::unexpected(seed.error());
    }
    if (!*seed) {
        std::vector<std::byte> fresh(seed_size);
        if (RAND_priv_bytes(reinterpret_cast<unsigned char*>(fresh.data()),
                            static_cast<int>(fresh.size())) != 1) {
            return std::unexpected(AttestError::crypto);
        }
        auto wrote = write_private(dir / seed_file, fresh);
        if (!wrote) {
            wipe(fresh);
            return std::unexpected(wrote.error());
        }
        *seed = std::move(fresh);
    }
    if ((*seed)->size() != seed_size) {
        wipe(**seed);
        return std::unexpected(AttestError::store_failed);
    }
    keys->ek = endorsement_from_seed(**seed);
    wipe(**seed);
    if (!keys->ek) {
        return std::unexpected(AttestError::crypto);
    }

    auto ak = read_private(dir / ak_file, tpm2::coordinate_size);
    if (!ak) {
        return std::unexpected(ak.error());
    }
    if (*ak) {
        if ((*ak)->size() != tpm2::coordinate_size) {
            return std::unexpected(AttestError::store_failed);
        }
        Scalar scalar{};
        std::ranges::copy(**ak, scalar.begin());
        wipe(**ak);
        keys->ak = key_from_scalar(scalar);
        wipe(scalar);
        if (!keys->ak) {
            return std::unexpected(AttestError::store_failed);
        }
    }

    auto tls = read_private(tls_key, max_pem);
    if (!tls) {
        return std::unexpected(tls.error());
    }
    if (*tls) {
        keys->tls = key_from_pem(**tls);
        wipe(**tls);
        if (!keys->tls) {
            return std::unexpected(AttestError::store_failed);
        }
    }
    return std::unique_ptr<SoftwareAttestation>(
        new SoftwareAttestation(std::move(keys), dir, tls_key));
}

auto SoftwareAttestation::ephemeral()
    -> std::expected<std::unique_ptr<SoftwareAttestation>, AttestError> {
    auto keys = std::make_unique<Keys>();
    std::array<std::byte, seed_size> seed{};
    if (RAND_priv_bytes(reinterpret_cast<unsigned char*>(seed.data()),
                        static_cast<int>(seed.size())) != 1) {
        return std::unexpected(AttestError::crypto);
    }
    keys->ek = endorsement_from_seed(seed);
    wipe(seed);
    if (!keys->ek) {
        return std::unexpected(AttestError::crypto);
    }
    return std::unique_ptr<SoftwareAttestation>(
        new SoftwareAttestation(std::move(keys), std::nullopt, std::nullopt));
}

auto SoftwareAttestation::endorsement_key() const -> std::expected<tpm2::EccPublic, AttestError> {
    return public_with(_keys->ek.get(), tpm2::ek_attributes);
}

auto SoftwareAttestation::create_attestation_key() -> std::expected<tpm2::EccPublic, AttestError> {
    auto key = new_key();
    if (!key) {
        return std::unexpected(AttestError::crypto);
    }
    if (_dir) {
        auto scalar = scalar_of(key.get());
        if (!scalar) {
            return std::unexpected(AttestError::crypto);
        }
        auto wrote = write_private(*_dir / ak_file, *scalar);
        wipe(*scalar);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
    }
    _keys->ak = std::move(key);
    return attestation_key();
}

auto SoftwareAttestation::attestation_key() const -> std::expected<tpm2::EccPublic, AttestError> {
    return public_with(_keys->ak.get(), tpm2::ak_attributes);
}

auto SoftwareAttestation::create_tls_key() -> std::expected<tpm2::EccPublic, AttestError> {
    auto key = new_key();
    if (!key) {
        return std::unexpected(AttestError::crypto);
    }
    if (_tls_path) {
        auto pem = pem_of(key.get());
        if (!pem) {
            return std::unexpected(AttestError::crypto);
        }
        auto wrote = write_private(*_tls_path, *pem);
        wipe(*pem);
        if (!wrote) {
            return std::unexpected(wrote.error());
        }
    }
    _keys->tls = std::move(key);
    return tls_key();
}

auto SoftwareAttestation::tls_key() const -> std::expected<tpm2::EccPublic, AttestError> {
    return public_with(_keys->tls.get(), tpm2::tls_key_attributes);
}

auto SoftwareAttestation::activate_credential(std::span<const std::byte> id_object,
                                              std::span<const std::byte> encrypted_secret) const
    -> std::expected<tpm2::Bytes, AttestError> {
    const auto ak = attestation_key();
    if (!ak) {
        return std::unexpected(ak.error());
    }
    const auto name = tpm2::name_of(*ak);
    auto secret = tpm2::activate_credential(_keys->ek.get(), name, id_object, encrypted_secret);
    if (!secret) {
        return std::unexpected(secret.error() == tpm2::Tpm2Error::crypto
                                   ? AttestError::crypto
                                   : AttestError::credential_rejected);
    }
    return std::move(*secret);
}

auto SoftwareAttestation::pcr(unsigned index) const -> std::expected<tpm2::Digest, AttestError> {
    if (index >= tpm2::pcr_count) {
        return std::unexpected(AttestError::bad_request);
    }
    return _keys->pcrs.at(index);
}

auto SoftwareAttestation::extend(unsigned index, std::span<const std::byte> measurement)
    -> std::expected<void, AttestError> {
    if (index >= tpm2::pcr_count) {
        return std::unexpected(AttestError::bad_request);
    }
    auto& p = _keys->pcrs.at(index);
    p = tpm2::extend(p, measurement);
    return {};
}

auto SoftwareAttestation::quote(std::span<const std::byte> nonce, std::uint32_t selection) const
    -> std::expected<Attestation, AttestError> {
    if (nonce.size() > max_nonce || selection == 0 || (selection & ~pcr_mask) != 0) {
        return std::unexpected(AttestError::bad_request);
    }
    const auto ak = attestation_key();
    if (!ak) {
        return std::unexpected(ak.error());
    }
    tpm2::Bytes concat;
    for (unsigned p = 0; p < tpm2::pcr_count; ++p) {
        if ((selection & (1U << p)) != 0) {
            concat.insert(concat.end(), _keys->pcrs.at(p).begin(), _keys->pcrs.at(p).end());
        }
    }
    tpm2::Digest digest{};
    unsigned int n = 0;
    if (EVP_Digest(concat.data(), concat.size(), reinterpret_cast<unsigned char*>(digest.data()),
                   &n, EVP_sha256(), nullptr) != 1) {
        return std::unexpected(AttestError::crypto);
    }
    const auto name = tpm2::name_of(*ak);
    auto attest = tpm2::quote_attest(name, nonce, selection, digest);
    auto sig = tpm2::sign(_keys->ak.get(), attest);
    if (!sig) {
        return std::unexpected(AttestError::crypto);
    }
    return Attestation{.attest = std::move(attest), .signature = std::move(*sig)};
}

auto SoftwareAttestation::certify_tls_key() const -> std::expected<Attestation, AttestError> {
    const auto ak = attestation_key();
    if (!ak) {
        return std::unexpected(ak.error());
    }
    const auto tls = tls_key();
    if (!tls) {
        return std::unexpected(tls.error());
    }
    auto attest = tpm2::certify_attest(tpm2::name_of(*ak), tpm2::name_of(*tls));
    auto sig = tpm2::sign(_keys->ak.get(), attest);
    if (!sig) {
        return std::unexpected(AttestError::crypto);
    }
    return Attestation{.attest = std::move(attest), .signature = std::move(*sig)};
}

auto SoftwareAttestation::tls_csr(std::string_view common_name) const
    -> std::expected<std::string, AttestError> {
    if (!_keys->tls) {
        return std::unexpected(AttestError::no_key);
    }
    if (common_name.empty() || common_name.size() > 64) {
        return std::unexpected(AttestError::bad_request);
    }
    const std::unique_ptr<X509_REQ, ReqFree> req(X509_REQ_new());
    const std::unique_ptr<X509_NAME, NameFree> name(X509_NAME_new());
    if (!req || !name ||
        X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char*>(common_name.data()),
                                   static_cast<int>(common_name.size()), -1, 0) != 1 ||
        X509_REQ_set_subject_name(req.get(), name.get()) != 1 ||
        X509_REQ_set_pubkey(req.get(), _keys->tls.get()) != 1 ||
        X509_REQ_sign(req.get(), _keys->tls.get(), EVP_sha256()) <= 0) {
        return std::unexpected(AttestError::crypto);
    }
    const std::unique_ptr<BIO, BioFree> bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_X509_REQ(bio.get(), req.get()) != 1) {
        return std::unexpected(AttestError::crypto);
    }
    char* data = nullptr;
    const long n = BIO_get_mem_data(bio.get(), &data);
    if (n <= 0 || data == nullptr) {
        return std::unexpected(AttestError::crypto);
    }
    return std::string{data, static_cast<std::size_t>(n)};
}

auto SoftwareAttestation::forget_keys() -> std::expected<void, AttestError> {
    if (_dir) {
        if (auto r = remove_private(*_dir / ak_file); !r) {
            return r;
        }
    }
    if (_tls_path) {
        if (auto r = remove_private(*_tls_path); !r) {
            return r;
        }
    }
    _keys->ak.reset();
    _keys->tls.reset();
    return {};
}

}  // namespace ak::helm
