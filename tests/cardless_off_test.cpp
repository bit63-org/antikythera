// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// A build without CONFIG_AK_CARDLESS_HOSTS refuses cardless configuration
// by name (.kiro/specs/cardless-host-option/ Requirement 2.3, 4.2): every
// hull.conf keyword of profile kvm, and helm.conf's profile kvm, through
// the real parsers. With the option on, the same file checks that the
// list of kvm keywords hull refuses is the list its parser reads, so the
// two cannot drift. CONFIG_AK_HOST_STORAGE_VM is checked the same way
// for the storage-vm lines (Requirement 5.4), and CONFIG_AK_DIRECT_DRIVES
// for the direct-drive line (storage-vm-nvme Requirement 20).

#define BOOST_TEST_MODULE cardless_off_test
#include <boost/test/unit_test.hpp>

#include <string>
#include <string_view>

#include "common/build_options.hpp"
#include "helm/helm_config.hpp"
#include "hull/host_setup.hpp"
#include "hull/kvm_config.hpp"
#include "hull/storage_vm_config.hpp"
#include "test_support.hpp"

namespace {

[[maybe_unused]] constexpr std::string_view hull_head = "mailbox 1af4:10ff\nserver-id cmdline\n";

const std::string helm_kvm = R"(server-id 7
controller 10.0.0.1:7443
ca /etc/ak/ca.pem
cert /etc/ak/helm.pem
key /etc/ak/helm-key.pem
audit-log /var/lib/helm/audit.log
master-key ephemeral
profile kvm
mailbox-vsock 1024
slot 1 vsock:1025 0x08 0x10 8 9
)";

[[maybe_unused]] auto contains(const std::string& text, std::string_view what) -> bool {
    return text.find(what) != std::string::npos;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(cardless, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_build_says_which_it_is) {
    BOOST_TEST(ak::cardless_hosts_built == (AK_CARDLESS_HOSTS != 0));
}

#if !AK_CARDLESS_HOSTS

BOOST_AUTO_TEST_CASE(hull_refuses_every_kvm_line_by_name) {
    for (const auto keyword : ak::hull::kvm_keywords) {
        BOOST_TEST_CONTEXT(keyword) {
            const auto text = std::string{hull_head} + std::string{keyword} + " kvm\n";
            const auto c = ak::hull::parse_host_config(text);
            BOOST_TEST_REQUIRE(!c.has_value());
            BOOST_TEST(c.error().line == 3U);
            BOOST_TEST(contains(c.error().reason, ak::cardless_hosts_off));
            BOOST_TEST(contains(c.error().reason, keyword));
        }
    }
    // Lines every build reads still parse.
    BOOST_TEST(ak::hull::parse_host_config(std::string{hull_head}).has_value());
}

BOOST_AUTO_TEST_CASE(helm_refuses_profile_kvm_by_name) {
    const auto c = ak::helm::parse_helm_config(helm_kvm);
    BOOST_TEST_REQUIRE(!c.has_value());
    BOOST_TEST(contains(c.error(), "profile kvm: " + std::string{ak::cardless_hosts_off}));
}

#else

BOOST_AUTO_TEST_CASE(the_refused_keywords_are_the_parsers) {
    for (const auto keyword : ak::hull::kvm_keywords) {
        BOOST_TEST_CONTEXT(keyword) {
            ak::hull::KvmConfigParser p;
            const std::string_view words[] = {keyword};
            BOOST_TEST(p.line(words).has_value());
        }
    }
    ak::hull::KvmConfigParser p;
    const std::string_view mailbox[] = {"mailbox"};
    BOOST_TEST(!p.line(mailbox).has_value());
    BOOST_TEST(!ak::hull::is_kvm_keyword("mailbox"));
}

BOOST_AUTO_TEST_CASE(helm_reads_profile_kvm) {
    BOOST_TEST(ak::helm::parse_helm_config(helm_kvm).has_value());
}

#endif

BOOST_AUTO_TEST_CASE(the_build_says_whether_it_has_storage_vms) {
    BOOST_TEST(ak::host_storage_vm_built == (AK_HOST_STORAGE_VM != 0));
}

#if !AK_HOST_STORAGE_VM

BOOST_AUTO_TEST_CASE(hull_refuses_every_storage_vm_line_by_name) {
    for (const auto keyword : ak::hull::storage_vm_keywords) {
        BOOST_TEST_CONTEXT(keyword) {
            const auto text = std::string{hull_head} + std::string{keyword} + " 1\n";
            const auto c = ak::hull::parse_host_config(text);
            BOOST_TEST_REQUIRE(!c.has_value());
            BOOST_TEST(c.error().line == 3U);
            BOOST_TEST(contains(c.error().reason, ak::host_storage_vm_off));
            BOOST_TEST(contains(c.error().reason, keyword));
        }
    }
}

#else

BOOST_AUTO_TEST_CASE(the_refused_storage_keywords_are_the_parsers) {
    for (const auto keyword : ak::hull::storage_vm_keywords) {
        BOOST_TEST_CONTEXT(keyword) {
            ak::hull::StorageVmLines p;
            const std::string_view words[] = {keyword};
            BOOST_TEST(p.line(words).has_value());
        }
    }
    ak::hull::StorageVmLines p;
    const std::string_view mailbox[] = {"mailbox"};
    BOOST_TEST(!p.line(mailbox).has_value());
}

#endif

// storage-vm-nvme Requirement 20 / cardless-host-option Requirement 6.2:
// a build without CONFIG_AK_DIRECT_DRIVES refuses a direct-drive line by
// naming the option.
BOOST_AUTO_TEST_CASE(the_build_says_whether_it_has_direct_drives) {
    BOOST_TEST(ak::direct_drives_built == (AK_DIRECT_DRIVES != 0));
}

#if !AK_DIRECT_DRIVES
BOOST_AUTO_TEST_CASE(hull_refuses_a_direct_drive_line_by_name) {
    const auto text = std::string{hull_head} + "direct-drive 4 port 0000:00:04.0 id 144d:a80a\n";
    const auto c = ak::hull::parse_host_config(text);
    BOOST_TEST_REQUIRE(!c.has_value());
    BOOST_TEST(c.error().line == 3U);
    BOOST_TEST(contains(c.error().reason, ak::direct_drives_off));
    BOOST_TEST(contains(c.error().reason, "direct-drive"));
}
#endif

BOOST_AUTO_TEST_SUITE_END()
