// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/oar-blk-data-plane/ Requirement 8.9: AWS Signature V4 for S3
// GETs, checked against the worked example in AWS's S3 documentation
// ("Signature Calculations for the Authorization Header", GET object with
// a Range header), plus the date format and path encoding.

#define BOOST_TEST_MODULE sigv4_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <ostream>
#include <string>

#include "objstore/sigv4.hpp"
#include "test_support.hpp"

namespace ak::objstore {
auto operator<<(std::ostream& os, SigV4Error e) -> std::ostream& {
    return os << to_string(e);
}
}  // namespace ak::objstore

namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;

BOOST_AUTO_TEST_CASE(aws_documented_get_object_example,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const objstore::SigV4Credentials creds{.access_key = "AKIAIOSFODNN7EXAMPLE",
                                           .secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                                           .session_token = ""};
    const auto auth = objstore::sigv4_authorization(
        {.method = "GET",
         .canonical_uri = "/test.txt",
         .headers = {{"x-amz-date", "20130524T000000Z"},
                     {"range", "bytes=0-9"},
                     {"host", "examplebucket.s3.amazonaws.com"},
                     {"x-amz-content-sha256", std::string{objstore::empty_payload_sha256}}},
         .payload_hash = objstore::empty_payload_sha256,
         .amz_date = "20130524T000000Z",
         .region = "us-east-1"},
        creds);
    BOOST_REQUIRE(auth.has_value());
    BOOST_TEST(*auth ==
               "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/"
               "aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
               "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
}

// AWS's documented PUT Object example: a signed payload hash instead of
// the empty one (block-volume-service task 20, snapshot uploads).
BOOST_AUTO_TEST_CASE(aws_documented_put_object_example,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const objstore::SigV4Credentials creds{.access_key = "AKIAIOSFODNN7EXAMPLE",
                                           .secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                                           .session_token = ""};
    const auto hash = objstore::sha256_hex("Welcome to Amazon S3.");
    BOOST_REQUIRE(hash.has_value());
    BOOST_TEST(*hash == "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072");
    const auto auth = objstore::sigv4_authorization(
        {.method = "PUT",
         .canonical_uri = objstore::s3_uri_encode_path("/test$file.text"),
         .headers = {{"host", "examplebucket.s3.amazonaws.com"},
                     {"date", "Fri, 24 May 2013 00:00:00 GMT"},
                     {"x-amz-date", "20130524T000000Z"},
                     {"x-amz-storage-class", "REDUCED_REDUNDANCY"},
                     {"x-amz-content-sha256", *hash}},
         .payload_hash = *hash,
         .amz_date = "20130524T000000Z",
         .region = "us-east-1"},
        creds);
    BOOST_REQUIRE(auth.has_value());
    BOOST_TEST(*auth ==
               "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/"
               "aws4_request, "
               "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, "
               "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd");
}

// AWS's documented GET Bucket (List Objects) example: a signed query
// string (kythira khold task 27a, lineage sweeps). Checked against
// botocore's S3SigV4Auth as well.
BOOST_AUTO_TEST_CASE(aws_documented_list_objects_example,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const objstore::SigV4Credentials creds{.access_key = "AKIAIOSFODNN7EXAMPLE",
                                           .secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                                           .session_token = ""};
    const std::string query = objstore::canonical_query({{"prefix", "J"}, {"max-keys", "2"}});
    BOOST_TEST(query == "max-keys=2&prefix=J");
    const auto auth = objstore::sigv4_authorization(
        {.method = "GET",
         .canonical_uri = "/",
         .canonical_query = query,
         .headers = {{"host", "examplebucket.s3.amazonaws.com"},
                     {"x-amz-date", "20130524T000000Z"},
                     {"x-amz-content-sha256", std::string{objstore::empty_payload_sha256}}},
         .payload_hash = objstore::empty_payload_sha256,
         .amz_date = "20130524T000000Z",
         .region = "us-east-1"},
        creds);
    BOOST_REQUIRE(auth.has_value());
    BOOST_TEST(*auth ==
               "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/"
               "aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
               "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
}

BOOST_AUTO_TEST_CASE(refuses_incomplete_requests,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const objstore::SigV4Credentials creds{
        .access_key = "a", .secret_key = "b", .session_token = ""};
    objstore::SigV4Request r{.method = "GET",
                             .canonical_uri = "/x",
                             .headers = {{"host", "h"}, {"x-amz-content-sha256", "e"}},
                             .payload_hash = objstore::empty_payload_sha256,
                             .amz_date = "20130524T000000Z",
                             .region = "us-east-1"};
    BOOST_TEST(objstore::sigv4_authorization(r, creds).error() ==
               objstore::SigV4Error::bad_request);
    r.headers.emplace_back("x-amz-date", "20130524T000000Z");
    BOOST_TEST(objstore::sigv4_authorization(r, creds).has_value());
    r.headers.emplace_back("Range", "bytes=0-1");  // names must be lowercase
    BOOST_TEST(objstore::sigv4_authorization(r, creds).error() ==
               objstore::SigV4Error::bad_request);
    r.headers.pop_back();
    r.amz_date = "20130524";
    BOOST_TEST(objstore::sigv4_authorization(r, creds).error() ==
               objstore::SigV4Error::bad_request);
    r.amz_date = "20130524T000000Z";
    BOOST_TEST(
        objstore::sigv4_authorization(r, {.access_key = "", .secret_key = "b", .session_token = ""})
            .error() == objstore::SigV4Error::bad_request);
}

BOOST_AUTO_TEST_CASE(dates_hashes_and_paths, *boost::unit_test::timeout(unit_timeout_seconds)) {
    using namespace std::chrono;
    const auto t = sys_days{year{2013} / May / 24} + hours{1} + minutes{2} + seconds{3};
    BOOST_TEST(objstore::amz_date(t) == "20130524T010203Z");
    BOOST_TEST(*objstore::sha256_hex("") == std::string{objstore::empty_payload_sha256});
    BOOST_TEST(objstore::s3_uri_encode_path("/bucket/images/ab12/data") ==
               "/bucket/images/ab12/data");
    BOOST_TEST(objstore::s3_uri_encode_path("/b/a b+c%d~e_f.g-h") == "/b/a%20b%2Bc%25d~e_f.g-h");
    BOOST_TEST(objstore::s3_uri_encode_path("/\xC3\xA9") == "/%C3%A9");
    BOOST_TEST(objstore::s3_uri_encode_value("a/b c") == "a%2Fb%20c");
    // Sorted by encoded name, then value.
    BOOST_TEST(
        objstore::canonical_query(
            {{"start-after", "x/2"}, {"list-type", "2"}, {"prefix", "lineage-00/chunks/"}}) ==
        "list-type=2&prefix=lineage-00%2Fchunks%2F&start-after=x%2F2");
}
