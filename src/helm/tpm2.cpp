// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/tpm2.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>

#include <algorithm>
#include <memory>

#include "common/wire.hpp"

namespace ak::helm::tpm2 {

namespace {

struct PkeyFree {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct PkeyCtxFree {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct MdCtxFree {
    void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct CipherCtxFree {
    void operator()(EVP_CIPHER_CTX* p) const noexcept { EVP_CIPHER_CTX_free(p); }
};
struct ParamBldFree {
    void operator()(OSSL_PARAM_BLD* p) const noexcept { OSSL_PARAM_BLD_free(p); }
};
struct ParamFree {
    void operator()(OSSL_PARAM* p) const noexcept { OSSL_PARAM_free(p); }
};
struct EcdsaSigFree {
    void operator()(ECDSA_SIG* p) const noexcept { ECDSA_SIG_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;

// PolicySecret(TPM_RH_ENDORSEMENT), the EK template's authPolicy.
constexpr std::array<std::uint8_t, digest_size> ek_policy{
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa};

constexpr std::uint32_t aes_bits = 128;

auto u8p(std::span<const std::byte> b) -> const unsigned char* {
    return reinterpret_cast<const unsigned char*>(b.data());
}

auto tpm2b(wire::Writer& w, std::span<const std::byte> b) -> void {
    w.be16(static_cast<std::uint16_t>(b.size()));
    w.bytes(b);
}

auto read_tpm2b(wire::Reader& r) -> std::expected<std::span<const std::byte>, Tpm2Error> {
    const auto n = r.be16();
    if (!n) {
        return std::unexpected(Tpm2Error::malformed);
    }
    const auto b = r.bytes(*n);
    if (!b) {
        return std::unexpected(Tpm2Error::malformed);
    }
    return *b;
}

auto sha256(std::span<const std::byte> data) -> Digest {
    Digest out{};
    unsigned int n = 0;
    (void)EVP_Digest(data.data(), data.size(), reinterpret_cast<unsigned char*>(out.data()), &n,
                     EVP_sha256(), nullptr);
    return out;
}

auto hmac_sha256(std::span<const std::byte> key, std::span<const std::byte> data) -> Digest {
    Digest out{};
    unsigned int n = 0;
    (void)HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), u8p(data), data.size(),
               reinterpret_cast<unsigned char*>(out.data()), &n);
    return out;
}

auto be32(Bytes& out, std::uint32_t v) -> void {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::byte>(v >> static_cast<unsigned>(shift)));
    }
}

auto append(Bytes& out, std::span<const std::byte> b) -> void {
    out.insert(out.end(), b.begin(), b.end());
}

// A KDF label: the text and one zero octet.
auto label_bytes(std::string_view label) -> Bytes {
    Bytes out(label.size() + 1);
    std::ranges::transform(label, out.begin(), [](char c) { return static_cast<std::byte>(c); });
    return out;
}

// A P-256 public key from its coordinates; empty if the point is not on
// the curve.
auto point_key(const Coordinate& x, const Coordinate& y) -> Pkey {
    std::array<unsigned char, 1 + (2 * coordinate_size)> point{};
    point[0] = 0x04;
    std::ranges::transform(x, point.begin() + 1,
                           [](std::byte b) { return std::to_integer<unsigned char>(b); });
    std::ranges::transform(y, point.begin() + 1 + coordinate_size,
                           [](std::byte b) { return std::to_integer<unsigned char>(b); });
    const std::unique_ptr<OSSL_PARAM_BLD, ParamBldFree> bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) !=
            1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(),
                                         point.size()) != 1) {
        return {};
    }
    const std::unique_ptr<OSSL_PARAM, ParamFree> params(OSSL_PARAM_BLD_to_param(bld.get()));
    const std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* key = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        return {};
    }
    Pkey out{key};
    // fromdata does not check the point is on the curve.
    const std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> check(
        EVP_PKEY_CTX_new_from_pkey(nullptr, out.get(), nullptr));
    if (!check || EVP_PKEY_public_check(check.get()) != 1) {
        return {};
    }
    return out;
}

// ECDH: the shared point's x coordinate.
auto ecdh(EVP_PKEY* priv, EVP_PKEY* peer) -> std::expected<Coordinate, Tpm2Error> {
    const std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr));
    Coordinate z{};
    std::size_t n = z.size();
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer) != 1 ||
        EVP_PKEY_derive(ctx.get(), reinterpret_cast<unsigned char*>(z.data()), &n) != 1 ||
        n != z.size()) {
        return std::unexpected(Tpm2Error::crypto);
    }
    return z;
}

auto aes_cfb(bool encrypt, std::span<const std::byte> key, std::span<const std::byte> in)
    -> std::expected<Bytes, Tpm2Error> {
    const std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree> ctx(EVP_CIPHER_CTX_new());
    const std::array<unsigned char, 16> iv{};
    Bytes out(in.size() + 16);
    int n = 0;
    int tail = 0;
    auto* o = reinterpret_cast<unsigned char*>(out.data());
    if (!ctx || key.size() != aes_bits / 8 ||
        EVP_CipherInit_ex(ctx.get(), EVP_aes_128_cfb128(), nullptr, u8p(key), iv.data(),
                          encrypt ? 1 : 0) != 1 ||
        EVP_CipherUpdate(ctx.get(), o, &n, u8p(in), static_cast<int>(in.size())) != 1 ||
        EVP_CipherFinal_ex(ctx.get(), o + n, &tail) != 1) {
        return std::unexpected(Tpm2Error::crypto);
    }
    out.resize(static_cast<std::size_t>(n) + static_cast<std::size_t>(tail));
    return out;
}

struct Protection {
    Bytes sym;
    Bytes hmac;
};

auto protection(std::span<const std::byte> seed, std::span<const std::byte> object_name)
    -> Protection {
    return {.sym = kdfa(seed, "STORAGE", object_name, {}, aes_bits),
            .hmac = kdfa(seed, "INTEGRITY", {}, {}, digest_size * 8)};
}

auto seed_of(const Coordinate& z, const Coordinate& ephemeral_x, const Coordinate& ek_x) -> Bytes {
    return kdfe(z, "IDENTITY", ephemeral_x, ek_x, digest_size * 8);
}

auto valid_name(std::span<const std::byte> name) -> bool {
    return name.size() == name_size && std::to_integer<unsigned>(name[0]) == 0 &&
           std::to_integer<unsigned>(name[1]) == alg::sha256;
}

auto attest_header(wire::Writer& w, std::uint16_t type, std::span<const std::byte> signer,
                   std::span<const std::byte> nonce) -> void {
    w.be32(generated_value);
    w.be16(type);
    tpm2b(w, signer);
    tpm2b(w, nonce);
    w.be64(0);  // clockInfo.clock
    w.be32(1);  // resetCount
    w.be32(0);  // restartCount
    w.u8(1);    // safe
    w.be64(0);  // firmwareVersion
}

}  // namespace

auto to_string(Tpm2Error e) noexcept -> const char* {
    switch (e) {
        case Tpm2Error::malformed:
            return "malformed";
        case Tpm2Error::unsupported:
            return "unsupported";
        case Tpm2Error::integrity:
            return "integrity check failed";
        case Tpm2Error::crypto:
            return "crypto failure";
    }
    return "unknown";
}

auto marshal_public(const EccPublic& key) -> Bytes {
    Bytes w_out;
    wire::Writer w{w_out};
    w.be16(alg::ecc);
    w.be16(alg::sha256);
    w.be32(key.attributes);
    if ((key.attributes & attr::admin_with_policy) != 0) {
        tpm2b(w, std::as_bytes(std::span{ek_policy}));
    } else {
        w.be16(0);
    }
    if ((key.attributes & attr::decrypt) != 0) {
        w.be16(alg::aes);
        w.be16(aes_bits);
        w.be16(alg::cfb);
        w.be16(alg::null);  // scheme
    } else {
        w.be16(alg::null);  // symmetric
        w.be16(alg::ecdsa);
        w.be16(alg::sha256);
    }
    w.be16(curve_nist_p256);
    w.be16(alg::null);  // kdf
    tpm2b(w, key.x);
    tpm2b(w, key.y);
    return w_out;
}

auto tpm2b_public(const EccPublic& key) -> Bytes {
    const auto area = marshal_public(key);
    Bytes w_out;
    wire::Writer w{w_out};
    tpm2b(w, area);
    return w_out;
}

auto name_of(const EccPublic& key) -> std::array<std::byte, name_size> {
    std::array<std::byte, name_size> out{};
    out[1] = static_cast<std::byte>(alg::sha256);
    const auto h = sha256(marshal_public(key));
    std::ranges::copy(h, out.begin() + 2);
    return out;
}

auto parse_tpm2b_public(std::span<const std::byte> bytes) -> std::expected<EccPublic, Tpm2Error> {
    wire::Reader outer{bytes};
    const auto area = read_tpm2b(outer);
    if (!area || outer.remaining() != 0) {
        return std::unexpected(Tpm2Error::malformed);
    }
    // type, nameAlg, objectAttributes: then the rest is fixed by them.
    wire::Reader r{*area};
    const auto type = r.be16();
    const auto name_alg = r.be16();
    const auto attributes = r.be32();
    if (!type || !name_alg || !attributes) {
        return std::unexpected(Tpm2Error::malformed);
    }
    if (*type != alg::ecc || *name_alg != alg::sha256) {
        return std::unexpected(Tpm2Error::unsupported);
    }
    // The point is the last two TPM2B fields: find it from the end.
    if (area->size() < 4 + (2 * (2 + coordinate_size))) {
        return std::unexpected(Tpm2Error::malformed);
    }
    const auto tail = area->last(2 * (2 + coordinate_size));
    wire::Reader point{tail};
    const auto x = read_tpm2b(point);
    const auto y = x ? read_tpm2b(point) : x;
    if (!x || !y || x->size() != coordinate_size || y->size() != coordinate_size) {
        return std::unexpected(Tpm2Error::unsupported);
    }
    EccPublic out{.attributes = *attributes};
    std::ranges::copy(*x, out.x.begin());
    std::ranges::copy(*y, out.y.begin());
    // Everything between is what marshal_public() writes for these
    // attributes, byte for byte.
    if (!std::ranges::equal(tpm2b_public(out), bytes)) {
        return std::unexpected(Tpm2Error::unsupported);
    }
    return out;
}

auto public_point(EVP_PKEY* key) -> std::expected<EccPublic, Tpm2Error> {
    std::array<unsigned char, 1 + (2 * coordinate_size)> point{};
    std::size_t n = 0;
    if (key == nullptr ||
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size(),
                                        &n) != 1 ||
        n != point.size() || point[0] != 0x04) {
        return std::unexpected(Tpm2Error::unsupported);
    }
    EccPublic out;
    std::ranges::transform(std::span{point}.subspan(1, coordinate_size), out.x.begin(),
                           [](unsigned char c) { return std::byte{c}; });
    std::ranges::transform(std::span{point}.subspan(1 + coordinate_size), out.y.begin(),
                           [](unsigned char c) { return std::byte{c}; });
    return out;
}

auto kdfa(std::span<const std::byte> key, std::string_view label,
          std::span<const std::byte> context_u, std::span<const std::byte> context_v,
          std::uint32_t bits) -> Bytes {
    const auto lab = label_bytes(label);
    const std::size_t want = (bits + 7) / 8;
    Bytes out;
    for (std::uint32_t counter = 1; out.size() < want; ++counter) {
        Bytes block;
        be32(block, counter);
        append(block, lab);
        append(block, context_u);
        append(block, context_v);
        be32(block, bits);
        append(out, hmac_sha256(key, block));
        OPENSSL_cleanse(block.data(), block.size());
    }
    out.resize(want);
    return out;
}

auto kdfe(std::span<const std::byte> z, std::string_view label, std::span<const std::byte> party_u,
          std::span<const std::byte> party_v, std::uint32_t bits) -> Bytes {
    const auto lab = label_bytes(label);
    const std::size_t want = (bits + 7) / 8;
    Bytes out;
    for (std::uint32_t counter = 1; out.size() < want; ++counter) {
        Bytes block;
        be32(block, counter);
        append(block, z);
        append(block, lab);
        append(block, party_u);
        append(block, party_v);
        append(out, sha256(block));
        OPENSSL_cleanse(block.data(), block.size());
    }
    out.resize(want);
    return out;
}

auto activate_credential(EVP_PKEY* ek, std::span<const std::byte> object_name,
                         std::span<const std::byte> id_object,
                         std::span<const std::byte> encrypted_secret)
    -> std::expected<Bytes, Tpm2Error> {
    if (!valid_name(object_name)) {
        return std::unexpected(Tpm2Error::unsupported);
    }
    // TPM2B_ENCRYPTED_SECRET holding a TPMS_ECC_POINT.
    wire::Reader secret{encrypted_secret};
    const auto body = read_tpm2b(secret);
    if (!body || secret.remaining() != 0) {
        return std::unexpected(Tpm2Error::malformed);
    }
    wire::Reader point{*body};
    const auto x = read_tpm2b(point);
    const auto y = x ? read_tpm2b(point) : x;
    if (!x || !y || point.remaining() != 0) {
        return std::unexpected(Tpm2Error::malformed);
    }
    if (x->size() != coordinate_size || y->size() != coordinate_size) {
        return std::unexpected(Tpm2Error::unsupported);
    }
    Coordinate ex{};
    Coordinate ey{};
    std::ranges::copy(*x, ex.begin());
    std::ranges::copy(*y, ey.begin());
    const auto ephemeral = point_key(ex, ey);
    if (!ephemeral) {
        return std::unexpected(Tpm2Error::malformed);
    }
    const auto ek_public = public_point(ek);
    if (!ek_public) {
        return std::unexpected(ek_public.error());
    }
    auto z = ecdh(ek, ephemeral.get());
    if (!z) {
        return std::unexpected(z.error());
    }
    auto seed = seed_of(*z, ex, ek_public->x);
    OPENSSL_cleanse(z->data(), z->size());

    // TPM2B_ID_OBJECT: TPM2B integrityHMAC, then encIdentity to the end.
    wire::Reader id{id_object};
    const auto id_body = read_tpm2b(id);
    if (!id_body || id.remaining() != 0) {
        return std::unexpected(Tpm2Error::malformed);
    }
    wire::Reader inner{*id_body};
    const auto outer = read_tpm2b(inner);
    if (!outer) {
        return std::unexpected(Tpm2Error::malformed);
    }
    const auto enc_identity = inner.rest();
    auto keys = protection(seed, object_name);
    OPENSSL_cleanse(seed.data(), seed.size());
    Bytes mac_input(enc_identity.begin(), enc_identity.end());
    append(mac_input, object_name);
    const auto expect = hmac_sha256(keys.hmac, mac_input);
    if (outer->size() != expect.size() ||
        CRYPTO_memcmp(outer->data(), expect.data(), expect.size()) != 0) {
        OPENSSL_cleanse(keys.sym.data(), keys.sym.size());
        return std::unexpected(Tpm2Error::integrity);
    }
    auto plain = aes_cfb(false, keys.sym, enc_identity);
    OPENSSL_cleanse(keys.sym.data(), keys.sym.size());
    if (!plain) {
        return std::unexpected(plain.error());
    }
    wire::Reader cred{*plain};
    const auto secret_bytes = read_tpm2b(cred);
    if (!secret_bytes || cred.remaining() != 0 || secret_bytes->empty() ||
        secret_bytes->size() > max_credential) {
        OPENSSL_cleanse(plain->data(), plain->size());
        return std::unexpected(Tpm2Error::malformed);
    }
    Bytes out(secret_bytes->begin(), secret_bytes->end());
    OPENSSL_cleanse(plain->data(), plain->size());
    return out;
}

auto make_credential(const EccPublic& ek, std::span<const std::byte> object_name,
                     std::span<const std::byte> secret) -> std::expected<Credential, Tpm2Error> {
    if (!valid_name(object_name) || secret.empty() || secret.size() > max_credential) {
        return std::unexpected(Tpm2Error::unsupported);
    }
    const auto ek_key = point_key(ek.x, ek.y);
    if (!ek_key) {
        return std::unexpected(Tpm2Error::malformed);
    }
    const Pkey ephemeral{EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")};
    if (!ephemeral) {
        return std::unexpected(Tpm2Error::crypto);
    }
    const auto eph = public_point(ephemeral.get());
    if (!eph) {
        return std::unexpected(eph.error());
    }
    auto z = ecdh(ephemeral.get(), ek_key.get());
    if (!z) {
        return std::unexpected(z.error());
    }
    auto seed = seed_of(*z, eph->x, ek.x);
    OPENSSL_cleanse(z->data(), z->size());
    auto keys = protection(seed, object_name);
    OPENSSL_cleanse(seed.data(), seed.size());

    Bytes plain_out;
    wire::Writer plain{plain_out};
    tpm2b(plain, secret);
    auto plain_bytes = std::move(plain_out);
    auto enc_identity = aes_cfb(true, keys.sym, plain_bytes);
    OPENSSL_cleanse(plain_bytes.data(), plain_bytes.size());
    OPENSSL_cleanse(keys.sym.data(), keys.sym.size());
    if (!enc_identity) {
        return std::unexpected(enc_identity.error());
    }
    Bytes mac_input = *enc_identity;
    append(mac_input, object_name);
    const auto outer = hmac_sha256(keys.hmac, mac_input);

    Bytes id_out;
    wire::Writer id{id_out};
    tpm2b(id, outer);
    id.bytes(*enc_identity);
    const auto id_body = std::move(id_out);
    Bytes id_object_out;
    wire::Writer id_object{id_object_out};
    tpm2b(id_object, id_body);

    Bytes point_out;
    wire::Writer point{point_out};
    tpm2b(point, eph->x);
    tpm2b(point, eph->y);
    const auto point_bytes = std::move(point_out);
    Bytes encrypted_out;
    wire::Writer encrypted{encrypted_out};
    tpm2b(encrypted, point_bytes);
    return Credential{.id_object = std::move(id_object_out),
                      .encrypted_secret = std::move(encrypted_out)};
}

auto extend(const Digest& pcr, std::span<const std::byte> measurement) -> Digest {
    const auto m = sha256(measurement);
    Bytes block(pcr.begin(), pcr.end());
    append(block, m);
    return sha256(block);
}

auto quote_attest(std::span<const std::byte> signer, std::span<const std::byte> nonce,
                  std::uint32_t selection, const Digest& pcr_digest) -> Bytes {
    Bytes w_out;
    wire::Writer w{w_out};
    attest_header(w, st_attest_quote, signer, nonce);
    w.be32(1);  // TPML_PCR_SELECTION.count
    w.be16(alg::sha256);
    w.u8(3);  // sizeofSelect
    w.u8(static_cast<std::uint8_t>(selection));
    w.u8(static_cast<std::uint8_t>(selection >> 8U));
    w.u8(static_cast<std::uint8_t>(selection >> 16U));
    tpm2b(w, pcr_digest);
    return w_out;
}

auto certify_attest(std::span<const std::byte> signer, std::span<const std::byte> object_name)
    -> Bytes {
    Bytes w_out;
    wire::Writer w{w_out};
    attest_header(w, st_attest_certify, signer, {});
    tpm2b(w, object_name);
    tpm2b(w, object_name);  // qualifiedName: the metal module does not check it
    return w_out;
}

auto sign(EVP_PKEY* key, std::span<const std::byte> message) -> std::expected<Bytes, Tpm2Error> {
    const std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
    std::size_t n = 0;
    if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1 ||
        EVP_DigestSign(ctx.get(), nullptr, &n, u8p(message), message.size()) != 1) {
        return std::unexpected(Tpm2Error::crypto);
    }
    std::vector<unsigned char> der(n);
    if (EVP_DigestSign(ctx.get(), der.data(), &n, u8p(message), message.size()) != 1) {
        return std::unexpected(Tpm2Error::crypto);
    }
    const unsigned char* p = der.data();
    const std::unique_ptr<ECDSA_SIG, EcdsaSigFree> sig(
        d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(n)));
    if (!sig) {
        return std::unexpected(Tpm2Error::crypto);
    }
    Coordinate r{};
    Coordinate s{};
    if (BN_bn2binpad(ECDSA_SIG_get0_r(sig.get()), reinterpret_cast<unsigned char*>(r.data()),
                     static_cast<int>(r.size())) < 0 ||
        BN_bn2binpad(ECDSA_SIG_get0_s(sig.get()), reinterpret_cast<unsigned char*>(s.data()),
                     static_cast<int>(s.size())) < 0) {
        return std::unexpected(Tpm2Error::crypto);
    }
    Bytes w_out;
    wire::Writer w{w_out};
    w.be16(alg::ecdsa);
    w.be16(alg::sha256);
    tpm2b(w, r);
    tpm2b(w, s);
    return w_out;
}

}  // namespace ak::helm::tpm2
