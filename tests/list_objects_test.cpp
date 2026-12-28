// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira khold-block-service task 27a: the ListObjectsV2 answer parser
// takes S3's own documented answer and what MinIO and SeaweedFS send, and
// refuses everything outside the subset it reads or that breaks the
// request's promises (list_objects.hpp).

#define BOOST_TEST_MODULE list_objects_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <ostream>
#include <span>
#include <string>
#include <string_view>

#include "objstore/list_objects.hpp"
#include "test_support.hpp"

namespace ak::objstore {
auto operator<<(std::ostream& os, ListError e) -> std::ostream& {
    return os << to_string(e);
}
}  // namespace ak::objstore

namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;
using objstore::ListError;

namespace {

auto parse(std::string_view xml, std::string_view prefix = "", std::string_view after = "") {
    return objstore::parse_list_objects(std::as_bytes(std::span{xml.data(), xml.size()}), prefix,
                                        after);
}

auto contents(std::string_view key, std::string_view size) -> std::string {
    return "<Contents><Key>" + std::string{key} + "</Key><LastModified>2026-12-28T00:00:00.000Z" +
           "</LastModified><ETag>&quot;9b2cf535f27731c974343645a3985328&quot;</ETag><Size>" +
           std::string{size} + "</Size><StorageClass>STANDARD</StorageClass></Contents>";
}

auto result(std::string_view truncated, const std::string& body) -> std::string {
    return R"(<?xml version="1.0" encoding="UTF-8"?>)"
           "\n"
           R"(<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">)"
           "<Name>bucket</Name><Prefix>p/</Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys>"
           "<IsTruncated>" +
           std::string{truncated} + "</IsTruncated>" + body + "</ListBucketResult>";
}

}  // namespace

BOOST_AUTO_TEST_CASE(reads_an_s3_answer, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto page = parse(result("true", contents("p/a", "12") + contents("p/b", "0")), "p/");
    BOOST_REQUIRE(page.has_value());
    BOOST_TEST(page->truncated);
    BOOST_REQUIRE_EQUAL(page->objects.size(), 2U);
    BOOST_TEST(page->objects[0].key == "p/a");
    BOOST_TEST(page->objects[0].size == 12U);
    BOOST_TEST(page->objects[1].key == "p/b");
    BOOST_TEST(page->objects[1].size == 0U);

    const auto empty = parse(result("false", ""), "p/");
    BOOST_REQUIRE(empty.has_value());
    BOOST_TEST(!empty->truncated);
    BOOST_TEST(empty->objects.empty());
}

BOOST_AUTO_TEST_CASE(decodes_entities, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto page =
        parse(result("false", contents("p/a&amp;b&#47;c&#x3C;d", "18446744073709551615")), "p/");
    BOOST_REQUIRE(page.has_value());
    BOOST_TEST(page->objects[0].key == "p/a&b/c<d");
    BOOST_TEST(page->objects[0].size == 18446744073709551615U);
    // Owner blocks, CommonPrefixes, self-closing and attribute-bearing
    // elements are skipped.
    const auto rich = parse(
        result("false", "<StartAfter/><Owner><ID a='1'>x</ID></Owner>" + contents("p/z", "1") +
                            "<CommonPrefixes><Prefix>p/q/</Prefix>"
                            "</CommonPrefixes>"),
        "p/");
    BOOST_REQUIRE(rich.has_value());
    BOOST_TEST(rich->objects.size() == 1U);
}

BOOST_AUTO_TEST_CASE(refuses_what_it_does_not_read,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(parse(result("false", "<!-- hi -->")).error() == ListError::unsupported);
    BOOST_TEST(parse(result("false", contents("<![CDATA[x]]>", "1"))).error() ==
               ListError::unsupported);
    BOOST_TEST(parse(result("false", contents("&nbsp;", "1"))).error() == ListError::unsupported);
    BOOST_TEST(parse(result("false", contents("&#233;", "1"))).error() == ListError::unsupported);
    BOOST_TEST(parse(result("false", contents("&#0;", "1"))).error() == ListError::unsupported);
    BOOST_TEST(parse("<!DOCTYPE x><ListBucketResult/>").error() == ListError::unsupported);
}

BOOST_AUTO_TEST_CASE(refuses_malformed_xml, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(parse("").error() == ListError::malformed);
    BOOST_TEST(parse("<ListBucketResult>").error() == ListError::malformed);
    BOOST_TEST(parse("<ListBucketResult></Other>").error() == ListError::malformed);
    BOOST_TEST(parse("<Other><IsTruncated>false</IsTruncated></Other>").error() ==
               ListError::malformed);
    BOOST_TEST(parse(result("false", "") + "x").error() == ListError::malformed);
    BOOST_TEST(parse(result("false", contents("a&b", "1"))).error() == ListError::malformed);
    BOOST_TEST(parse(result("false", contents("a>b", "1"))).error() == ListError::malformed);
    BOOST_TEST(parse("<ListBucketResult a=b/>").error() == ListError::malformed);
    std::string deep = "<ListBucketResult>";
    for (int i = 0; i < 9; ++i) {
        deep += "<a>";
    }
    BOOST_TEST(parse(deep).error() == ListError::malformed);
}

BOOST_AUTO_TEST_CASE(holds_the_page_to_the_request,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(parse("<ListBucketResult/>").error() == ListError::missing);
    BOOST_TEST(parse(result("maybe", "")).error() == ListError::bad_value);
    BOOST_TEST(parse(result("false", "<IsTruncated>false</IsTruncated>")).error() ==
               ListError::missing);
    BOOST_TEST(parse(result("false", "<Contents><Key>p/a</Key></Contents>"), "p/").error() ==
               ListError::missing);
    BOOST_TEST(parse(result("false", contents("p/a", "-1")), "p/").error() == ListError::bad_value);
    BOOST_TEST(parse(result("false", contents("p/a", "18446744073709551616")), "p/").error() ==
               ListError::bad_value);
    BOOST_TEST(parse(result("false", contents("q/a", "1")), "p/").error() == ListError::off_prefix);
    BOOST_TEST(parse(result("false", contents("p/b", "1") + contents("p/a", "1")), "p/").error() ==
               ListError::out_of_order);
    BOOST_TEST(parse(result("false", contents("p/a", "1") + contents("p/a", "1")), "p/").error() ==
               ListError::out_of_order);
    BOOST_TEST(parse(result("false", contents("p/a", "1")), "p/", "p/a").error() ==
               ListError::out_of_order);
    BOOST_TEST(parse(result("true", ""), "p/").error() == ListError::empty_truncated);
    BOOST_TEST(parse(result("false", contents(std::string(1025, 'k'), "1"))).error() ==
               ListError::too_many);
    std::string many;
    for (int i = 0; i < 1001; ++i) {
        many += contents("k" + std::to_string(10000 + i), "1");
    }
    BOOST_TEST(parse(result("false", many)).error() == ListError::too_many);
}
