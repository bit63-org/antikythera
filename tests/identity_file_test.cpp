// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The identity file helm writes for the roles beside it
// (src/common/identity_file.hpp): it round-trips, mistakes are refused
// with their line, and a role's arguments take the file's values only
// where they have none and must agree where they do.

#define BOOST_TEST_MODULE identity_file_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "common/identity_file.hpp"
#include "test_support.hpp"

using ak::test::unit_timeout_seconds;

namespace {

constexpr std::uint64_t server = 7;

auto args_of(std::initializer_list<const char*> a) -> std::vector<std::string> {
    return {a.begin(), a.end()};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(identity_file, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_written_file_reads_back) {
    const ak::IdentityFile with{.server_id = server, .vtep = "fd00::7"};
    const ak::IdentityFile without{.server_id = UINT64_MAX, .vtep = {}};
    for (const auto& id : {with, without}) {
        const auto parsed = ak::parse_identity_file(ak::format_identity_file(id));
        BOOST_REQUIRE(parsed.has_value());
        BOOST_TEST((*parsed == id));
    }
    const auto either_order = ak::parse_identity_file("vtep ::1\nserver-id 7\n");
    BOOST_REQUIRE(either_order.has_value());
    BOOST_TEST(either_order->server_id == server);
    BOOST_TEST(either_order->vtep == "::1");
}

BOOST_AUTO_TEST_CASE(mistakes_are_refused_with_their_line) {
    const std::array<std::pair<std::string_view, std::string_view>, 11> bad{{
        {"", "has no server-id"},
        {"vtep ::1\n", "has no server-id"},
        {"server-id 7", "line 1: no newline"},
        {"server-id 0\n", "line 1: server-id must be"},
        {"server-id 7x\n", "line 1: server-id must be"},
        {"server-id 18446744073709551616\n", "line 1: server-id must be"},
        {"server-id 7\nserver-id 7\n", "line 2: server-id twice"},
        {"server-id 7\nvtep 10.0.0.1\n", "line 2: vtep must be an IPv6"},
        {"server-id 7\nvtep ::1\nvtep ::1\n", "line 3: vtep twice"},
        {"server-id 7\n\n", "line 2: not NAME VALUE"},
        {"# helm\nserver-id 7\n", "line 1: unknown directive"},
    }};
    for (const auto& [text, why] : bad) {
        const auto parsed = ak::parse_identity_file(text);
        BOOST_TEST_CONTEXT(text) {
            BOOST_REQUIRE(!parsed.has_value());
            BOOST_TEST(parsed.error().find(why) != std::string::npos, parsed.error());
        }
    }
    BOOST_TEST(!ak::parse_identity_file("server-id 7\nmac aa\n").has_value());
    BOOST_TEST(
        !ak::parse_identity_file(std::string(ak::max_identity_file_size + 1, 'x')).has_value());
}

BOOST_AUTO_TEST_CASE(arguments_take_the_files_values_where_they_have_none) {
    const ak::IdentityFile id{.server_id = server, .vtep = "fd00::7"};
    const auto merged = ak::merge_identity_args(
        args_of({"--underlay-mtu", "1500", "--identity", "/run/ak/identity"}), id, "--server-id",
        "--vtep");
    BOOST_REQUIRE(merged.has_value());
    BOOST_TEST(
        (*merged == args_of({"--underlay-mtu", "1500", "--server-id", "7", "--vtep", "fd00::7"})));

    // Agreeing values stay as they are, and are not given twice.
    const auto agreeing = ak::merge_identity_args(
        args_of({"--identity", "/f", "--server-id", "7", "--vtep", "fd00::7"}), id, "--server-id",
        "--vtep");
    BOOST_REQUIRE(agreeing.has_value());
    BOOST_TEST((*agreeing == args_of({"--server-id", "7", "--vtep", "fd00::7"})));

    // A file without a vtep leaves the command line's.
    const auto own_vtep = ak::merge_identity_args(args_of({"--vtep", "::1"}),
                                                  ak::IdentityFile{.server_id = server, .vtep = {}},
                                                  "--server-id", "--vtep");
    BOOST_REQUIRE(own_vtep.has_value());
    BOOST_TEST((*own_vtep == args_of({"--vtep", "::1", "--server-id", "7"})));

    // A role with no --vtep (oar-blk) takes only the server.
    const auto blk = ak::merge_identity_args({}, id, "--server-id", std::nullopt);
    BOOST_REQUIRE(blk.has_value());
    BOOST_TEST((*blk == args_of({"--server-id", "7"})));
}

BOOST_AUTO_TEST_CASE(disagreeing_arguments_are_refused) {
    const ak::IdentityFile id{.server_id = server, .vtep = "fd00::7"};
    const auto other_server =
        ak::merge_identity_args(args_of({"--server-id", "8"}), id, "--server-id", "--vtep");
    BOOST_REQUIRE(!other_server.has_value());
    BOOST_TEST(other_server.error() == "--server-id 8 but helm is server 7");
    const auto other_vtep =
        ak::merge_identity_args(args_of({"--vtep", "::1"}), id, "--server-id", "--vtep");
    BOOST_REQUIRE(!other_vtep.has_value());
    BOOST_TEST(other_vtep.error().find("--vtep ::1") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(a_role_reads_the_file_helm_left) {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("identity_file_test." + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const auto path = (dir / "identity").string();
    BOOST_TEST(!ak::read_identity_file(path).value().has_value());
    const ak::IdentityFile id{.server_id = server, .vtep = {}};
    BOOST_REQUIRE(ak::write_identity_file(dir / "run" / "identity", id).has_value());
    BOOST_TEST((ak::read_identity_file((dir / "run" / "identity").string()).value() == id));
    BOOST_REQUIRE(ak::write_identity_file(path, id).has_value());
    std::string prog = "ak-oar-net";
    std::string flag{ak::arg_identity};
    std::string file = path;
    std::array<char*, 3> argv{prog.data(), flag.data(), file.data()};
    const auto args = ak::identity_argv(argv, "test", "--server-id", "--vtep");
    BOOST_REQUIRE(args.has_value());
    BOOST_TEST((*args == args_of({"ak-oar-net", "--server-id", "7"})));
    {
        std::ofstream{path} << "server-id 7\nserver-id 8\n";
    }
    BOOST_TEST(!ak::identity_argv(argv, "test", "--server-id", "--vtep").has_value());
    std::array<char*, 2> no_file{prog.data(), flag.data()};
    BOOST_TEST(!ak::identity_argv(no_file, "test", "--server-id", "--vtep").has_value());
    std::array<char*, 1> none{prog.data()};
    BOOST_TEST((ak::identity_argv(none, "test", "--server-id", "--vtep").value() ==
                args_of({"ak-oar-net"})));
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_SUITE_END()
