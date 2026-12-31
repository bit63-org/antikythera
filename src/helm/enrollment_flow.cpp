// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/enrollment_flow.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <ctime>
#include <fstream>
#include <iterator>
#include <memory>
#include <vector>

namespace ak::helm {

namespace {

struct BioFree {
    void operator()(BIO* p) const noexcept { BIO_free(p); }
};
struct X509Free {
    void operator()(X509* p) const noexcept { X509_free(p); }
};

auto unix_time(const ASN1_TIME* t) -> std::optional<std::int64_t> {
    std::tm tm{};
    if (t == nullptr || ASN1_TIME_to_tm(t, &tm) != 1) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(::timegm(&tm));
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

auto store_error(std::string detail) -> std::unexpected<EnrollError> {
    return std::unexpected(
        EnrollError{.failure = EnrollFailure::store_failed, .detail = std::move(detail)});
}

}  // namespace

auto certificate_lifetime(std::string_view pem) -> std::expected<CertificateLifetime, std::string> {
    const std::unique_ptr<BIO, BioFree> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    const std::unique_ptr<X509, X509Free> cert(
        bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!cert) {
        return std::unexpected("certificate does not parse");
    }
    const auto from = unix_time(X509_get0_notBefore(cert.get()));
    const auto until = unix_time(X509_get0_notAfter(cert.get()));
    if (!from || !until || *until <= *from) {
        return std::unexpected("certificate has no usable validity");
    }
    return CertificateLifetime{.not_before = *from, .not_after = *until};
}

auto renewal_due(const CertificateLifetime& lifetime) noexcept -> std::int64_t {
    return lifetime.not_after - ((lifetime.not_after - lifetime.not_before) / 3);
}

auto write_certificate(const std::filesystem::path& path, const enroll::Issued& issued)
    -> std::expected<void, std::string> {
    std::string text = issued.certificate;
    if (!text.empty() && text.back() != '\n') {
        text.push_back('\n');
    }
    text += issued.chain;
    auto tmp = path;
    tmp += ".new";
    (void)::unlink(tmp.c_str());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) {
        return std::unexpected("cannot create " + tmp.string());
    }
    std::size_t done = 0;
    bool ok = true;
    while (ok && done < text.size()) {
        const auto n = ::write(fd, text.data() + done, text.size() - done);
        ok = n > 0;
        done += ok ? static_cast<std::size_t>(n) : 0;
    }
    ok = ok && ::fsync(fd) == 0;
    ok = ::close(fd) == 0 && ok;
    const auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path{"."};
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0 || !sync_dir(parent)) {
        (void)::unlink(tmp.c_str());
        return std::unexpected("cannot write " + path.string());
    }
    return {};
}

auto measure_image(AttestationElement& element, const std::filesystem::path& image)
    -> std::expected<void, std::string> {
    std::ifstream in{image, std::ios::binary};
    if (!in) {
        return std::unexpected("cannot read " + image.string());
    }
    const std::vector<char> text{std::istreambuf_iterator<char>{in},
                                 std::istreambuf_iterator<char>{}};
    if (in.bad()) {
        return std::unexpected("cannot read " + image.string());
    }
    if (auto ok = element.extend(image_pcr, std::as_bytes(std::span{text})); !ok) {
        return std::unexpected(std::string{"PCR "} + std::to_string(image_pcr) + ": " +
                               to_string(ok.error()));
    }
    return {};
}

auto ensure_enrolled(Enrollment& enrollment, EnrollmentClient& client, std::uint64_t server_id,
                     const std::filesystem::path& certificate) -> std::expected<void, EnrollError> {
    const auto state_error = [](EnrollmentError e) {
        return store_error(std::string{"enrollment state: "} + to_string(e));
    };
    if (enrollment.state() == EnrollmentState::enrolling) {
        // Interrupted: the keys it made may never have reached a
        // certificate. Start again with fresh ones.
        if (auto ok = enrollment.apply(EnrollmentEvent::abort); !ok) {
            return state_error(ok.error());
        }
    }
    if (enrollment.state() != EnrollmentState::unenrolled) {
        return {};
    }
    if (auto ok = enrollment.apply(EnrollmentEvent::begin); !ok) {
        return state_error(ok.error());
    }
    auto issued = client.enroll(server_id);
    std::expected<void, EnrollError> result;
    if (!issued) {
        result = std::unexpected(std::move(issued.error()));
    } else if (auto kept = write_certificate(certificate, *issued); !kept) {
        result = store_error(std::move(kept.error()));
    } else if (auto done = enrollment.apply(EnrollmentEvent::complete, issued->server_id); !done) {
        result = state_error(done.error());
    } else {
        return {};
    }
    (void)enrollment.apply(EnrollmentEvent::abort);
    return result;
}

auto renew_certificate(EnrollmentClient& client, std::uint64_t server_id,
                       const std::filesystem::path& certificate)
    -> std::expected<CertificateLifetime, EnrollError> {
    auto issued = client.renew(server_id);
    if (!issued) {
        return std::unexpected(std::move(issued.error()));
    }
    auto lifetime = certificate_lifetime(issued->certificate);
    if (!lifetime) {
        return std::unexpected(
            EnrollError{.failure = EnrollFailure::bad_reply, .detail = lifetime.error()});
    }
    if (auto kept = write_certificate(certificate, *issued); !kept) {
        return store_error(std::move(kept.error()));
    }
    return *lifetime;
}

}  // namespace ak::helm
