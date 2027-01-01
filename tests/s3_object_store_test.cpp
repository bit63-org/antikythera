// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/oar-blk-data-plane/ Requirements 8.2, 8.9, 8.10 and 7.3:
// S3ObjectStore against an S3 emulator on loopback (plain and TLS) that
// checks every request's Signature V4, and against servers that misbehave:
// wrong ranges, long or short bodies, chunked encoding, error statuses,
// silence and idle-closed keep-alive connections. Then the whole image
// volume path (fetcher, cache, LazyImageBackend) over S3.
//
// With AK_S3_TEST_ENDPOINT=http://host:port (plus AK_S3_TEST_ACCESS_KEY,
// AK_S3_TEST_SECRET_KEY and AK_S3_TEST_BUCKET, an existing bucket) one
// more case runs against a real S3-compatible server (MinIO, SeaweedFS):
// it uploads an image with a signed PUT and reads it back lazily. It is
// skipped otherwise.

#define BOOST_TEST_MODULE s3_object_store_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include "objstore/chunk_cache.hpp"
#include "objstore/fetcher.hpp"
#include "objstore/image_manifest.hpp"
#include "oar/blk/lazy_image_backend.hpp"
#include "objstore/s3_object_store.hpp"
#include "objstore/sigv4.hpp"
#include "oar/blk/xts_cipher.hpp"
#include "test_support.hpp"
#include "tls_test_support.hpp"

namespace ak::objstore {
auto operator<<(std::ostream& os, FetchError e) -> std::ostream& {
    return os << to_string(e);
}
auto operator<<(std::ostream& os, S3ConfigError e) -> std::ostream& {
    return os << to_string(e);
}
}  // namespace ak::objstore

namespace blk = ak::oar::blk;
namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;
using objstore::FetchError;
using Clock = objstore::ObjectStore::Clock;

namespace {

constexpr std::chrono::seconds io_deadline{5};
const objstore::SigV4Credentials test_creds{
    .access_key = "AKTESTREADER", .secret_key = "testsecretkey0123456789", .session_token = ""};

auto soon() -> Clock::time_point {
    return Clock::now() + io_deadline;
}

struct Request {
    std::string method;
    std::string target;
    std::map<std::string, std::string> headers;  // lowercase names
    std::string head;
    std::string body;  // Content-Length bytes after the head
};

struct Reply {
    std::string bytes;
    bool close{false};  // close the connection after sending
    bool stall{false};  // send nothing and hold the connection
};

auto reply(std::string bytes) -> Reply {
    return {.bytes = std::move(bytes), .close = false, .stall = false};
}

auto s3_config(std::string host, std::uint16_t port, std::string bucket,
               std::optional<objstore::SigV4Credentials> creds, bool tls = false,
               std::string ca_file = {}) -> objstore::S3Config {
    objstore::S3Config c;
    c.tls = tls;
    c.host = std::move(host);
    c.port = port;
    c.bucket = std::move(bucket);
    c.credentials = std::move(creds);
    c.ca_file = std::move(ca_file);
    return c;
}

// A loopback HTTP/1.1 server; `handler` answers each request. Optionally TLS.
class MockServer {
public:
    using Handler = std::function<Reply(const Request&)>;

    explicit MockServer(Handler handler, const ak::test::Pem* tls = nullptr)
        : _handler{std::move(handler)} {
        if (tls != nullptr) {
            _ctx = SSL_CTX_new(TLS_server_method());
            BOOST_REQUIRE(_ctx != nullptr);
            BIO* cb = BIO_new_mem_buf(tls->cert.data(), static_cast<int>(tls->cert.size()));
            X509* cert = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
            BIO_free(cb);
            BIO* kb = BIO_new_mem_buf(tls->key.data(), static_cast<int>(tls->key.size()));
            EVP_PKEY* key = PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr);
            BIO_free(kb);
            BOOST_REQUIRE(SSL_CTX_use_certificate(_ctx, cert) == 1);
            BOOST_REQUIRE(SSL_CTX_use_PrivateKey(_ctx, key) == 1);
            X509_free(cert);
            EVP_PKEY_free(key);
        }
        _listen = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        BOOST_REQUIRE(_listen >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        BOOST_REQUIRE(::bind(_listen, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        BOOST_REQUIRE(::listen(_listen, 16) == 0);
        socklen_t len = sizeof(addr);
        BOOST_REQUIRE(::getsockname(_listen, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        _port = ntohs(addr.sin_port);
        _thread = std::thread{[this] { serve(); }};
    }
    MockServer(const MockServer&) = delete;
    auto operator=(const MockServer&) -> MockServer& = delete;
    MockServer(MockServer&&) = delete;
    auto operator=(MockServer&&) -> MockServer& = delete;
    ~MockServer() {
        _stop = true;
        ::shutdown(_listen, SHUT_RDWR);
        _thread.join();
        ::close(_listen);
        SSL_CTX_free(_ctx);
    }

    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }
    [[nodiscard]] auto accepted() const -> int { return _accepted.load(); }
    // Closes every idle connection, as a server's keep-alive timeout would.
    auto drop_idle() -> void { _drop_idle = true; }
    auto keep_idle() -> void { _drop_idle = false; }

private:
    auto serve() -> void {
        while (!_stop) {
            pollfd p{.fd = _listen, .events = POLLIN, .revents = 0};
            if (::poll(&p, 1, 50) <= 0) {
                continue;
            }
            const int fd = ::accept4(_listen, nullptr, nullptr, SOCK_CLOEXEC);
            if (fd < 0) {
                continue;
            }
            ++_accepted;
            _connections.emplace_back([this, fd] {
                connection(fd);
                ::close(fd);
            });
        }
        for (auto& t : _connections) {
            t.join();
        }
    }

    auto connection(int fd) -> void {
        SSL* ssl = nullptr;
        if (_ctx != nullptr) {
            ssl = SSL_new(_ctx);
            SSL_set_fd(ssl, fd);
            if (SSL_accept(ssl) != 1) {
                ERR_clear_error();
                SSL_free(ssl);
                return;
            }
        }
        auto rd = [&](char* buf, int n) -> int {
            return ssl != nullptr ? SSL_read(ssl, buf, n)
                                  : static_cast<int>(::recv(fd, buf, static_cast<size_t>(n), 0));
        };
        auto wr = [&](const std::string& s) {
            if (ssl != nullptr) {
                SSL_write(ssl, s.data(), static_cast<int>(s.size()));
            } else {
                ::send(fd, s.data(), s.size(), MSG_NOSIGNAL);
            }
        };
        std::string pending;
        while (!_stop) {
            pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
            if (::poll(&p, 1, 50) == 0 && (ssl == nullptr || SSL_pending(ssl) == 0)) {
                if (_drop_idle.load()) {
                    break;
                }
                continue;
            }
            std::array<char, 4096> buf{};
            const int n = rd(buf.data(), static_cast<int>(buf.size()));
            if (n <= 0) {
                break;
            }
            pending.append(buf.data(), static_cast<std::size_t>(n));
            const auto end = pending.find("\r\n\r\n");
            if (end == std::string::npos) {
                continue;
            }
            Request req;
            req.head = pending.substr(0, end + 4);
            parse(req);
            const auto cl = req.headers.find("content-length");
            const std::size_t body_len = cl == req.headers.end() ? 0 : std::stoul(cl->second);
            bool closed = false;
            while (pending.size() < end + 4 + body_len) {
                const int m = rd(buf.data(), static_cast<int>(buf.size()));
                if (m <= 0) {
                    closed = true;
                    break;
                }
                pending.append(buf.data(), static_cast<std::size_t>(m));
            }
            if (closed) {
                break;
            }
            req.body = pending.substr(end + 4, body_len);
            pending.erase(0, end + 4 + body_len);
            const Reply reply = _handler(req);
            if (reply.stall) {
                std::this_thread::sleep_for(std::chrono::milliseconds{300});
                break;
            }
            wr(reply.bytes);
            if (reply.close) {
                break;
            }
        }
        if (ssl != nullptr) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
    }

    static auto parse(Request& req) -> void {
        std::size_t pos = req.head.find("\r\n");
        const std::string line = req.head.substr(0, pos);
        const auto sp1 = line.find(' ');
        const auto sp2 = line.find(' ', sp1 + 1);
        req.method = line.substr(0, sp1);
        req.target = line.substr(sp1 + 1, sp2 - sp1 - 1);
        while (true) {
            const auto next = req.head.find("\r\n", pos + 2);
            if (next == std::string::npos || next == pos + 2) {
                break;
            }
            const std::string h = req.head.substr(pos + 2, next - pos - 2);
            const auto colon = h.find(':');
            std::string name = h.substr(0, colon);
            std::ranges::transform(name, name.begin(),
                                   [](char c) { return static_cast<char>(std::tolower(c)); });
            req.headers[name] = h.substr(colon + 2);
            pos = next;
        }
    }

    Handler _handler;
    SSL_CTX* _ctx{nullptr};
    int _listen{-1};
    std::uint16_t _port{0};
    std::atomic<bool> _stop{false};
    std::atomic<bool> _drop_idle{false};
    std::atomic<int> _accepted{0};
    std::vector<std::thread> _connections;  // owned by the accept thread
    std::thread _thread;
};

// An S3 bucket in memory that insists on a valid signature.
class Emulator {
public:
    std::map<std::string, std::string> objects;  // "/bucket/key" -> bytes
    std::atomic<int> requests{0};
    std::atomic<int> bad_signatures{0};
    std::atomic<int> puts{0};
    std::atomic<int> deletes{0};
    std::atomic<int> lists{0};
    std::size_t page_keys{1000};  // keys per listing page

    [[nodiscard]] auto last_range() -> std::string {
        const std::scoped_lock lock{_mutex};
        return _last_range;
    }

    auto operator()(const Request& r) -> Reply {
        ++requests;
        if (!signature_ok(r)) {
            ++bad_signatures;
            return reply("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        }
        const auto q = r.target.find('?');
        if (q != std::string::npos) {
            return list(r.target.substr(0, q), r.target.substr(q + 1));
        }
        if (r.method == "DELETE") {
            const std::scoped_lock lock{_mutex};
            objects.erase(r.target);
            ++deletes;
            return reply("HTTP/1.1 204 No Content\r\n\r\n");
        }
        if (r.method == "PUT") {
            const std::scoped_lock lock{_mutex};
            objects[r.target] = r.body;
            ++puts;
            return reply("HTTP/1.1 200 OK\r\nETag: \"x\"\r\nContent-Length: 0\r\n\r\n");
        }
        const auto it = objects.find(r.target);
        if ((r.method != "GET" && r.method != "HEAD") || it == objects.end()) {
            return reply("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
        if (r.method == "HEAD") {
            return reply("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(it->second.size()) +
                         "\r\n\r\n");
        }
        const std::string& obj = it->second;
        const auto range = r.headers.find("range");
        if (range == r.headers.end()) {
            return reply("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(obj.size()) +
                         "\r\n\r\n" + obj);
        }
        {
            const std::scoped_lock lock{_mutex};
            _last_range = range->second;
        }
        const auto spec = range->second.substr(6);  // "bytes="
        const auto dash = spec.find('-');
        const std::uint64_t first = std::stoull(spec.substr(0, dash));
        std::uint64_t last = std::stoull(spec.substr(dash + 1));
        if (first >= obj.size()) {
            return reply("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n");
        }
        last = std::min<std::uint64_t>(last, obj.size() - 1);
        const std::string body = obj.substr(first, last - first + 1);
        return reply("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes " +
                     std::to_string(first) + "-" + std::to_string(last) + "/" +
                     std::to_string(obj.size()) +
                     "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    }

private:
    std::mutex _mutex;
    std::string _last_range;

    static auto decode(std::string_view v) -> std::string {
        std::string out;
        for (std::size_t i = 0; i < v.size(); ++i) {
            if (v[i] == '%' && i + 2 < v.size()) {
                out.push_back(
                    static_cast<char>(std::stoi(std::string{v.substr(i + 1, 2)}, nullptr, 16)));
                i += 2;
            } else {
                out.push_back(v[i]);
            }
        }
        return out;
    }

    // ListObjectsV2 of the bucket at `path` ("/images/").
    auto list(const std::string& path, const std::string& query) -> Reply {
        ++lists;
        std::map<std::string, std::string> params;
        std::size_t pos = 0;
        while (pos <= query.size()) {
            const auto amp = std::min(query.find('&', pos), query.size());
            const std::string kv = query.substr(pos, amp - pos);
            const auto eq = kv.find('=');
            params[decode(kv.substr(0, eq))] = decode(kv.substr(eq + 1));
            pos = amp + 1;
        }
        if (params["list-type"] != "2") {
            return reply("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        }
        const std::string prefix = params["prefix"];
        const std::string after = params["start-after"];
        std::string body;
        std::size_t n = 0;
        bool truncated = false;
        {
            const std::scoped_lock lock{_mutex};
            for (const auto& [name, bytes] : objects) {
                if (!name.starts_with(path)) {
                    continue;
                }
                const std::string key = name.substr(path.size());
                if (!key.starts_with(prefix) || key <= after) {
                    continue;
                }
                if (n == page_keys) {
                    truncated = true;
                    break;
                }
                ++n;
                body += "<Contents><Key>" + key + "</Key><ETag>&quot;x&quot;</ETag><Size>" +
                        std::to_string(bytes.size()) + "</Size></Contents>";
            }
        }
        body = R"(<?xml version="1.0" encoding="UTF-8"?>)"
               R"(<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">)"
               "<Name>images</Name><IsTruncated>" +
               std::string{truncated ? "true" : "false"} + "</IsTruncated>" + body +
               "</ListBucketResult>";
        return reply("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) +
                     "\r\n\r\n" + body);
    }

    static auto signature_ok(const Request& r) -> bool {
        const auto auth = r.headers.find("authorization");
        if (auth == r.headers.end()) {
            return false;
        }
        std::vector<std::pair<std::string, std::string>> signed_headers;
        for (const auto& [k, v] : r.headers) {
            if (k != "authorization") {
                signed_headers.emplace_back(k, v);
            }
        }
        const auto date = r.headers.find("x-amz-date");
        const auto hash = r.headers.find("x-amz-content-sha256");
        if (date == r.headers.end() || hash == r.headers.end()) {
            return false;
        }
        // As S3 does: the body must hash to what was signed.
        const auto body_hash = objstore::sha256_hex(r.body);
        if (!body_hash || *body_hash != hash->second) {
            return false;
        }
        const auto q = r.target.find('?');
        const std::string uri = r.target.substr(0, q);
        const std::string query = q == std::string::npos ? "" : r.target.substr(q + 1);
        const auto expect = objstore::sigv4_authorization({.method = r.method,
                                                           .canonical_uri = uri,
                                                           .canonical_query = query,
                                                           .headers = signed_headers,
                                                           .payload_hash = hash->second,
                                                           .amz_date = date->second,
                                                           .region = "us-east-1"},
                                                          test_creds);
        return expect && *expect == auth->second;
    }
};

auto plain_store(std::uint16_t port, std::optional<objstore::SigV4Credentials> creds = test_creds)
    -> std::unique_ptr<objstore::S3ObjectStore> {
    auto s =
        objstore::S3ObjectStore::create(s3_config("127.0.0.1", port, "images", std::move(creds)));
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

auto pattern(std::size_t n) -> std::string {
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i) {
        s[i] = static_cast<char>('a' + (i % 26));
    }
    return s;
}

auto as_string(std::span<const std::byte> b) -> std::string {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(signed_range_gets, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Emulator emu;
    emu.objects["/images/a/data"] = pattern(1000);
    emu.objects["/images/odd%20name%2B/data"] = "xyz";  // as signed and sent
    MockServer server{std::ref(emu)};
    auto store = plain_store(server.port());

    std::vector<std::byte> out(100);
    BOOST_REQUIRE(store->get_range("a/data", 200, out, soon()).has_value());
    BOOST_TEST(as_string(out) == pattern(1000).substr(200, 100));
    BOOST_TEST(emu.last_range() == "bytes=200-299");
    // Keys are encoded the way the signature expects.
    std::vector<std::byte> three(3);
    BOOST_REQUIRE(store->get_range("odd name+/data", 0, three, soon()).has_value());
    BOOST_TEST(as_string(three) == "xyz");
    // Whole objects.
    const auto whole = store->get("a/data", 4096, soon());
    BOOST_REQUIRE(whole.has_value());
    BOOST_TEST(as_string(*whole) == pattern(1000));
    BOOST_TEST(store->get("a/data", 999, soon()).error() == objstore::FetchError::too_large);
    BOOST_TEST(emu.bad_signatures.load() == 0);
    // One connection, kept alive (the too_large answer was complete and
    // well-formed, but its body was never read, so that one is dropped).
    BOOST_TEST(server.accepted() == 1);
    BOOST_TEST(store->counters().reused == 3U);
}

// block-volume-service task 20: what snapshot uploads need.
BOOST_AUTO_TEST_CASE(heads_and_signed_puts, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Emulator emu;
    MockServer server{std::ref(emu)};
    auto store = plain_store(server.port());
    const std::string chunk = pattern(70000);  // bigger than one socket read
    const auto bytes = std::as_bytes(std::span{chunk});

    BOOST_TEST(store->head("snaps/c1", soon()).error() == objstore::FetchError::not_found);
    BOOST_REQUIRE(store->put("snaps/c1", bytes, soon()).has_value());
    BOOST_TEST(emu.objects["/images/snaps/c1"] == chunk);
    const auto size = store->head("snaps/c1", soon());
    BOOST_REQUIRE(size.has_value());
    BOOST_TEST(*size == chunk.size());
    const auto back = store->get("snaps/c1", chunk.size(), soon());
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(as_string(*back) == chunk);
    // An empty object, and a replacement.
    BOOST_REQUIRE(store->put("snaps/empty", {}, soon()).has_value());
    BOOST_TEST(*store->head("snaps/empty", soon()) == 0U);
    BOOST_REQUIRE(store->put("snaps/c1", std::as_bytes(std::span{std::string_view{"new"}}), soon())
                      .has_value());
    BOOST_TEST(*store->head("snaps/c1", soon()) == 3U);
    // Every request was signed over its body. The 404 cost its connection
    // (error answers are never reused); everything after shared one.
    BOOST_TEST(emu.bad_signatures.load() == 0);
    BOOST_TEST(emu.puts.load() == 3);
    BOOST_TEST(server.accepted() == 2);
}

BOOST_AUTO_TEST_CASE(holds_head_and_put_answers_to_the_rules,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    std::string answer;
    std::mutex m;
    MockServer server{[&](const Request&) {
        const std::scoped_lock lock{m};
        return reply(answer);
    }};
    auto store = plain_store(server.port());
    auto answer_with = [&](std::string a) {
        const std::scoped_lock lock{m};
        answer = std::move(a);
    };
    const auto body = std::as_bytes(std::span{std::string_view{"abc"}});
    // A HEAD answer with a body, or without a size.
    answer_with("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc");
    BOOST_TEST(store->head("k", soon()).error() == objstore::FetchError::bad_response);
    answer_with("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
    BOOST_TEST(store->head("k", soon()).error() == objstore::FetchError::bad_response);
    answer_with("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->head("k", soon()).error() == objstore::FetchError::denied);
    BOOST_TEST(store->put("k", body, soon()).error() == objstore::FetchError::denied);
    // A PUT must answer 200; a short body is read and dropped.
    answer_with("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->put("k", body, soon()).error() == objstore::FetchError::bad_response);
    answer_with("HTTP/1.1 503 Slow Down\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->put("k", body, soon()).error() == objstore::FetchError::io);
    answer_with("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n<ok/>");
    BOOST_TEST(store->put("k", body, soon()).has_value());
    BOOST_TEST(store->put("k", body, soon()).has_value());  // the connection was kept
    answer_with("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
    BOOST_TEST(store->put("k", body, soon()).error() == objstore::FetchError::bad_response);
}

// kythira khold task 27a: lineage sweeps list a prefix page by page and
// delete what no snapshot names.
BOOST_AUTO_TEST_CASE(lists_pages_and_deletes, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Emulator emu;
    emu.page_keys = 2;
    for (const char* k : {"lineage-1/chunks/aa", "lineage-1/chunks/bb", "lineage-1/chunks/cc",
                          "lineage-1/chunks/d d", "lineage-1/parts/x", "lineage-2/chunks/aa"}) {
        emu.objects[std::string{"/images/"} + k] = pattern(5);
    }
    MockServer server{std::ref(emu)};
    auto store = plain_store(server.port());
    std::vector<std::string> keys;
    std::string after;
    for (int pages = 0;; ++pages) {
        BOOST_REQUIRE(pages < 10);
        auto page = store->list("lineage-1/chunks/", after, soon());
        BOOST_REQUIRE(page.has_value());
        for (const auto& o : page->objects) {
            BOOST_TEST(o.size == 5U);
            keys.push_back(o.key);
        }
        if (!page->truncated) {
            break;
        }
        after = page->objects.back().key;
    }
    BOOST_TEST(keys == (std::vector<std::string>{"lineage-1/chunks/aa", "lineage-1/chunks/bb",
                                                 "lineage-1/chunks/cc", "lineage-1/chunks/d d"}),
               boost::test_tools::per_element());
    BOOST_TEST(emu.lists.load() == 2);

    BOOST_REQUIRE(store->remove("lineage-1/chunks/bb", soon()).has_value());
    BOOST_REQUIRE(store->remove("lineage-1/chunks/bb", soon()).has_value());  // already gone
    BOOST_TEST(emu.objects.count("/images/lineage-1/chunks/bb") == 0U);
    BOOST_TEST(store->head("lineage-1/chunks/bb", soon()).error() ==
               objstore::FetchError::not_found);
    const auto rest = store->list("lineage-1/", "", soon());
    BOOST_REQUIRE(rest.has_value());
    BOOST_TEST(rest->objects.size() == 2U);  // aa, cc (page of 2), truncated
    BOOST_TEST(rest->truncated);
    BOOST_TEST(store->remove("", soon()).error() == objstore::FetchError::bad_response);
    BOOST_TEST(emu.bad_signatures.load() == 0);
}

BOOST_AUTO_TEST_CASE(holds_list_and_delete_answers_to_the_rules,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    std::string answer;
    std::mutex m;
    MockServer server{[&](const Request&) {
        const std::scoped_lock lock{m};
        return reply(answer);
    }};
    auto store = plain_store(server.port());
    auto answer_with = [&](std::string a) {
        const std::scoped_lock lock{m};
        answer = std::move(a);
    };
    auto listing = [](std::string_view xml) {
        return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(xml.size()) + "\r\n\r\n" +
               std::string{xml};
    };
    // A page off the prefix, or truncated with nothing in it, is refused.
    answer_with(
        listing("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>q/a"
                "</Key><Size>1</Size></Contents></ListBucketResult>"));
    BOOST_TEST(store->list("p/", "", soon()).error() == objstore::FetchError::bad_response);
    answer_with(listing("<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>"));
    BOOST_TEST(store->list("p/", "", soon()).error() == objstore::FetchError::bad_response);
    answer_with("HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\n\r\n");
    BOOST_TEST(store->list("p/", "", soon()).error() == objstore::FetchError::bad_response);
    answer_with("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->list("p/", "", soon()).error() == objstore::FetchError::denied);
    BOOST_TEST(store->remove("k", soon()).error() == objstore::FetchError::denied);
    // DELETE: 204 with no body (with or without Content-Length: 0), 200, or 404.
    answer_with("HTTP/1.1 204 No Content\r\n\r\n");
    BOOST_TEST(store->remove("k", soon()).has_value());
    answer_with("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->remove("k", soon()).has_value());
    answer_with("HTTP/1.1 204 No Content\r\nContent-Length: 3\r\n\r\n");
    BOOST_TEST(store->remove("k", soon()).error() == objstore::FetchError::bad_response);
    answer_with("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->remove("k", soon()).has_value());
    answer_with("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->remove("k", soon()).has_value());
    answer_with("HTTP/1.1 503 Slow Down\r\nContent-Length: 0\r\n\r\n");
    BOOST_TEST(store->remove("k", soon()).error() == objstore::FetchError::io);
}

BOOST_AUTO_TEST_CASE(maps_statuses, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Emulator emu;
    emu.objects["/images/a/data"] = pattern(10);
    MockServer server{std::ref(emu)};
    auto store = plain_store(server.port());
    std::vector<std::byte> out(5);
    BOOST_TEST(store->get_range("missing/data", 0, out, soon()).error() ==
               objstore::FetchError::not_found);
    BOOST_TEST(store->get_range("a/data", 20, out, soon()).error() ==
               objstore::FetchError::not_found);
    auto wrong = plain_store(server.port(), objstore::SigV4Credentials{.access_key = "AKTESTREADER",
                                                                       .secret_key = "wrong",
                                                                       .session_token = ""});
    BOOST_TEST(wrong->get_range("a/data", 0, out, soon()).error() == objstore::FetchError::denied);
    auto anonymous = plain_store(server.port(), std::nullopt);
    BOOST_TEST(anonymous->get_range("a/data", 0, out, soon()).error() ==
               objstore::FetchError::denied);
}

BOOST_AUTO_TEST_CASE(holds_responses_to_the_request,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    std::mutex mutex;  // the handler runs on the server's thread
    std::string next;
    bool close = false;
    MockServer server{[&](const Request&) {
        const std::scoped_lock lock{mutex};
        return Reply{.bytes = next, .close = close, .stall = false};
    }};
    auto set = [&](std::string reply, bool close_after) {
        const std::scoped_lock lock{mutex};
        next = std::move(reply);
        close = close_after;
    };
    auto store = plain_store(server.port());
    std::vector<std::byte> out(4);
    bool closing = false;
    auto expect = [&](const std::string& reply, objstore::FetchError e) {
        set(reply, closing);
        BOOST_TEST_CONTEXT(reply) {
            BOOST_TEST(store->get_range("k", 10, out, soon()).error() == e);
        }
    };
    // Wrong range, wrong length, unknown length, full object, chunked.
    expect("HTTP/1.1 206 P\r\nContent-Range: bytes 11-14/100\r\nContent-Length: 4\r\n\r\nabcd",
           objstore::FetchError::bad_response);
    expect("HTTP/1.1 206 P\r\nContent-Range: bytes 10-13/100\r\nContent-Length: 5\r\n\r\nabcde",
           objstore::FetchError::bad_response);
    expect("HTTP/1.1 206 P\r\nContent-Range: bytes 10-13/100\r\n\r\nabcd",
           objstore::FetchError::bad_response);
    expect("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd", objstore::FetchError::bad_response);
    expect("HTTP/1.1 206 P\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n",
           objstore::FetchError::bad_response);
    expect("HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n", objstore::FetchError::bad_response);
    expect("HTTP/1.1 503 Slow Down\r\nContent-Length: 0\r\n\r\n", objstore::FetchError::io);
    expect("HTTP/1.1 429 Too Many\r\nContent-Length: 0\r\n\r\n", objstore::FetchError::io);
    expect("garbage\r\n\r\n", objstore::FetchError::bad_response);
    // More bytes than declared in the same packet.
    expect("HTTP/1.1 206 P\r\nContent-Range: bytes 10-13/100\r\nContent-Length: 4\r\n\r\nabcdEXTRA",
           objstore::FetchError::bad_response);
    // A short body: the server closes mid-body.
    closing = true;
    expect("HTTP/1.1 206 P\r\nContent-Range: bytes 10-13/100\r\nContent-Length: 4\r\n\r\nab",
           objstore::FetchError::bad_response);
    // And the right answer works.
    set("HTTP/1.1 206 P\r\nContent-Range: bytes 10-13/*\r\nContent-Length: 4\r\n\r\nabcd", true);
    BOOST_REQUIRE(store->get_range("k", 10, out, soon()).has_value());
    BOOST_TEST(as_string(out) == "abcd");
    // A whole object asked for by range may come back as 200.
    set("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwxyz", true);
    BOOST_REQUIRE(store->get_range("k", 0, out, soon()).has_value());
    BOOST_TEST(as_string(out) == "wxyz");
}

BOOST_AUTO_TEST_CASE(gives_up_at_the_deadline, *boost::unit_test::timeout(unit_timeout_seconds)) {
    MockServer server{
        [](const Request&) { return Reply{.bytes = {}, .close = false, .stall = true}; }};
    auto store = plain_store(server.port());
    std::vector<std::byte> out(4);
    const auto start = Clock::now();
    const auto r = store->get_range("k", 0, out, Clock::now() + std::chrono::milliseconds{100});
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST(r.error() == objstore::FetchError::timed_out);
    BOOST_TEST((Clock::now() - start < std::chrono::seconds{2}));
    // Nothing listening: a connection error, not a hang.
    const std::uint16_t port = server.port();
    auto none = plain_store(static_cast<std::uint16_t>(port == 1 ? 2 : 1));
    BOOST_TEST(none->get_range("k", 0, out, soon()).error() == objstore::FetchError::io);
}

BOOST_AUTO_TEST_CASE(replaces_idle_closed_connections,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Emulator emu;
    emu.objects["/images/a/data"] = pattern(64);
    MockServer server{std::ref(emu)};
    auto store = plain_store(server.port());
    std::vector<std::byte> out(8);
    BOOST_REQUIRE(store->get_range("a/data", 0, out, soon()).has_value());
    server.drop_idle();
    std::this_thread::sleep_for(std::chrono::milliseconds{200});
    server.keep_idle();
    BOOST_REQUIRE(store->get_range("a/data", 8, out, soon()).has_value());
    BOOST_TEST(as_string(out) == pattern(64).substr(8, 8));
    BOOST_TEST(store->counters().stale == 1U);
    BOOST_TEST(server.accepted() == 2);
}

BOOST_AUTO_TEST_CASE(tls_verifies_the_server, *boost::unit_test::timeout(unit_timeout_seconds)) {
    ak::test::TestCa ca{"s3-ca"};
    const auto leaf = ca.issue("s3", "IP:127.0.0.1");
    Emulator emu;
    emu.objects["/images/a/data"] = pattern(100);
    MockServer server{std::ref(emu), &leaf};
    const auto dir = std::filesystem::temp_directory_path() /
                     ("ak-s3-ca-" + std::to_string(::getpid()) + ".pem");
    {
        std::FILE* f = std::fopen(dir.c_str(), "w");
        BOOST_REQUIRE(f != nullptr);
        const auto pem = ca.cert_pem();
        std::fwrite(pem.data(), 1, pem.size(), f);
        std::fclose(f);
    }
    auto store = objstore::S3ObjectStore::create(
        s3_config("127.0.0.1", server.port(), "images", test_creds, true, dir.string()));
    BOOST_REQUIRE(store.has_value());
    std::vector<std::byte> out(10);
    BOOST_REQUIRE((*store)->get_range("a/data", 50, out, soon()).has_value());
    BOOST_TEST(as_string(out) == pattern(100).substr(50, 10));

    // Another CA does not vouch for this server.
    ak::test::TestCa other{"other-ca"};
    {
        std::FILE* f = std::fopen(dir.c_str(), "w");
        const auto pem = other.cert_pem();
        std::fwrite(pem.data(), 1, pem.size(), f);
        std::fclose(f);
    }
    auto untrusting = objstore::S3ObjectStore::create(
        s3_config("127.0.0.1", server.port(), "images", test_creds, true, dir.string()));
    BOOST_REQUIRE(untrusting.has_value());
    BOOST_TEST((*untrusting)->get_range("a/data", 0, out, soon()).error() ==
               objstore::FetchError::denied);
    std::filesystem::remove(dir);
    BOOST_TEST(objstore::S3ObjectStore::create(
                   s3_config("127.0.0.1", 0, "images", std::nullopt, true, dir.string()))
                   .error() == objstore::S3ConfigError::bad_ca_file);
}

// ca_pem: the CA's certificate in memory, as a storage VM is given it
// with an image store (storage-vm-nvme task 6d).
BOOST_AUTO_TEST_CASE(tls_trusts_a_ca_given_as_text,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    ak::test::TestCa ca{"s3-ca"};
    const auto leaf = ca.issue("s3", "IP:127.0.0.1");
    Emulator emu;
    emu.objects["/images/a/data"] = pattern(100);
    MockServer server{std::ref(emu), &leaf};
    auto config = s3_config("127.0.0.1", server.port(), "images", test_creds, true);
    ak::test::TestCa other{"other-ca"};
    // Two certificates: the server's CA need not be the first.
    config.ca_pem = other.cert_pem() + ca.cert_pem();
    auto store = objstore::S3ObjectStore::create(config);
    BOOST_REQUIRE(store.has_value());
    std::vector<std::byte> out(10);
    BOOST_REQUIRE((*store)->get_range("a/data", 50, out, soon()).has_value());
    BOOST_TEST(as_string(out) == pattern(100).substr(50, 10));

    config.ca_pem = other.cert_pem();
    auto untrusting = objstore::S3ObjectStore::create(config);
    BOOST_REQUIRE(untrusting.has_value());
    BOOST_TEST((*untrusting)->get_range("a/data", 0, out, soon()).error() ==
               objstore::FetchError::denied);

    // Text with no certificate, a broken one, or both ways of naming a CA.
    for (const std::string& bad : {std::string{"not a certificate"},
                                   std::string{"-----BEGIN CERTIFICATE-----\nAAAA\n"
                                               "-----END CERTIFICATE-----\n"},
                                   ca.cert_pem() + "-----BEGIN CERTIFICATE-----\nAAAA\n"
                                                   "-----END CERTIFICATE-----\n"}) {
        config.ca_pem = bad;
        BOOST_TEST(objstore::S3ObjectStore::create(config).error() ==
                   objstore::S3ConfigError::bad_ca_file);
    }
    config.ca_pem = ca.cert_pem();
    config.ca_file = "/etc/ssl/certs/ca-certificates.crt";
    BOOST_TEST(objstore::S3ObjectStore::create(config).error() ==
               objstore::S3ConfigError::bad_ca_file);
}

BOOST_AUTO_TEST_CASE(refuses_bad_configs, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(objstore::S3ObjectStore::create(s3_config("", 0, "b", std::nullopt)).error() ==
               objstore::S3ConfigError::no_host);
    BOOST_TEST(objstore::S3ObjectStore::create(s3_config("h", 0, "", std::nullopt)).error() ==
               objstore::S3ConfigError::no_bucket);
    auto vhost = s3_config("h", 0, "Bad_Bucket", std::nullopt);
    vhost.path_style = false;
    BOOST_TEST(objstore::S3ObjectStore::create(vhost).error() ==
               objstore::S3ConfigError::no_bucket);
}

namespace {

// Builds an image of `chunks` 64 KiB chunks; returns its name and puts the
// manifest and data through `put(key, bytes)`.
auto publish_image(const std::function<void(const std::string&, const std::string&)>& put,
                   std::uint32_t chunks, std::string& data) -> objstore::ImageDigest {
    constexpr std::uint64_t chunk = 64ULL * 1024;
    data = pattern(chunks * chunk);
    objstore::ImageManifest m;
    m.chunk_shift = objstore::min_chunk_shift;
    m.image_bytes = data.size();
    for (std::uint32_t c = 0; c < chunks; ++c) {
        const auto piece = std::string_view{data}.substr(c * chunk, chunk);
        m.chunks.push_back(
            *objstore::sha256_digest(std::as_bytes(std::span{piece.data(), piece.size()})));
    }
    const auto bytes = objstore::encode_manifest(m);
    BOOST_REQUIRE(bytes.has_value());
    const auto name = *objstore::sha256_digest(*bytes);
    const auto hex = objstore::image_name_hex(name);
    put(objstore::image_manifest_key("images", hex), as_string(*bytes));
    put(objstore::image_data_key("images", hex), data);
    return name;
}

auto boot_image(objstore::ObjectStore& store, const objstore::ImageDigest& name,
                const std::string& data) -> void {
    const auto hex = objstore::image_name_hex(name);
    const auto raw = store.get(objstore::image_manifest_key("images", hex),
                               objstore::manifest_header_size + (32ULL << 20U), soon());
    BOOST_REQUIRE(raw.has_value());
    const auto manifest = objstore::decode_named_manifest(*raw, name);
    BOOST_REQUIRE(manifest.has_value());
    std::string tmpl = (std::filesystem::temp_directory_path() / "ak-s3img-XXXXXX").string();
    BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
    const std::filesystem::path dir{tmpl};
    {
        auto cache = objstore::ChunkCache::create(dir, 1ULL << 22U);
        BOOST_REQUIRE(cache.has_value());
        auto fetcher = objstore::Fetcher::create(store, {});
        auto image = (*cache)->open_image(name, *manifest, objstore::image_data_key("images", hex));
        BOOST_REQUIRE(image.has_value());
        auto backend = blk::LazyImageBackend::create({.image = *image,
                                                      .fetcher = fetcher.get(),
                                                      .overlay_dir = dir,
                                                      .capacity_bytes = manifest->image_bytes,
                                                      .logical_block_size = 512,
                                                      .max_readahead_chunks = 2,
                                                      .overlay_storage = nullptr});
        BOOST_REQUIRE(backend.has_value());
        std::array<std::byte, blk::xts_key_size> key{};
        for (std::size_t i = 0; i < key.size(); ++i) {
            key[i] = static_cast<std::byte>(i * 3 + (i < 32 ? 1 : 200));
        }
        BOOST_REQUIRE((*backend)->load_keys(key, std::nullopt).has_value());
        auto cipher = blk::XtsCipher::create(key, 512);
        BOOST_REQUIRE(cipher.has_value());
        std::vector<std::byte> out(32768);
        for (std::uint64_t at = 0; at < manifest->image_bytes; at += out.size()) {
            BOOST_REQUIRE((*backend)->read(at, out).has_value());
            BOOST_REQUIRE(cipher->decrypt(at / 512, out, out).has_value());
            BOOST_REQUIRE(as_string(out) == data.substr(at, out.size()));
        }
        BOOST_TEST((*backend)->counters().readahead > 0U);
        fetcher->drain();
    }
    std::filesystem::remove_all(dir);
}

}  // namespace

BOOST_AUTO_TEST_CASE(image_volume_over_s3, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Emulator emu;
    std::string data;
    const auto name =
        publish_image([&](const std::string& key,
                          const std::string& bytes) { emu.objects["/images/" + key] = bytes; },
                      6, data);
    MockServer server{std::ref(emu)};
    auto store = plain_store(server.port());
    boot_image(*store, name, data);
    BOOST_TEST(emu.bad_signatures.load() == 0);
}

BOOST_AUTO_TEST_CASE(real_s3_compatible_server, *boost::unit_test::timeout(120)) {
    const char* endpoint = std::getenv("AK_S3_TEST_ENDPOINT");
    if (endpoint == nullptr) {
        BOOST_TEST_MESSAGE("AK_S3_TEST_ENDPOINT not set: skipped");
        return;
    }
    // http://host:port only: a local test server over plain HTTP.
    const std::string ep{endpoint};
    BOOST_REQUIRE(ep.starts_with("http://"));
    const auto colon = ep.rfind(':');
    const std::string host = ep.substr(7, colon - 7);
    const auto port = static_cast<std::uint16_t>(std::stoi(ep.substr(colon + 1)));
    const auto env = [](const char* n) {
        const char* v = std::getenv(n);
        BOOST_REQUIRE_MESSAGE(v != nullptr, n);
        return std::string{v};
    };
    const objstore::SigV4Credentials creds{.access_key = env("AK_S3_TEST_ACCESS_KEY"),
                                           .secret_key = env("AK_S3_TEST_SECRET_KEY"),
                                           .session_token = ""};
    const std::string bucket = env("AK_S3_TEST_BUCKET");
    auto store = objstore::S3ObjectStore::create(s3_config(host, port, bucket, creds));
    BOOST_REQUIRE(store.has_value());
    // Seeded with the store's own signed PUTs, each checked with a HEAD.
    std::string data;
    const auto name = publish_image(
        [&](const std::string& key, const std::string& bytes) {
            BOOST_REQUIRE_MESSAGE((*store)->put(key, std::as_bytes(std::span{bytes}), soon()), key);
            BOOST_TEST(*(*store)->head(key, soon()) == bytes.size());
        },
        8, data);
    boot_image(**store, name, data);
    std::vector<std::byte> out(16);
    BOOST_TEST((*store)->get_range("images/nope/data", 0, out, soon()).error() ==
               objstore::FetchError::not_found);
}
