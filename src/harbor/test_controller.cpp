// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "harbor/test_controller.hpp"

#include <arpa/inet.h>
#include <poll.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <climits>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <utility>

namespace ak::harbor {

namespace mb = helm::mailbox;

// ---- Signer ---------------------------------------------------------------

struct Signer::Impl {
    struct PkeyFree {
        auto operator()(EVP_PKEY* p) const noexcept -> void { EVP_PKEY_free(p); }
    };
    std::unique_ptr<EVP_PKEY, PkeyFree> pkey;
};

Signer::Signer(std::unique_ptr<Impl> impl) noexcept : _impl{std::move(impl)} {}
Signer::Signer(Signer&&) noexcept = default;
auto Signer::operator=(Signer&&) noexcept -> Signer& = default;
Signer::~Signer() = default;

auto Signer::from_pem(const std::string& pem) -> std::optional<Signer> {
    if (pem.size() > static_cast<std::size_t>(INT_MAX)) {
        return std::nullopt;
    }
    const std::unique_ptr<BIO, decltype(&BIO_free)> bio{
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free};
    auto impl = std::make_unique<Impl>();
    if (bio) {
        impl->pkey.reset(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    }
    ERR_clear_error();
    if (!impl->pkey || EVP_PKEY_get_id(impl->pkey.get()) != EVP_PKEY_ED25519) {
        return std::nullopt;
    }
    return Signer{std::move(impl)};
}

auto Signer::from_raw(std::span<const std::byte, ed25519_secret_size> secret)
    -> std::optional<Signer> {
    auto impl = std::make_unique<Impl>();
    impl->pkey.reset(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char*>(secret.data()),
        secret.size()));
    ERR_clear_error();
    if (!impl->pkey) {
        return std::nullopt;
    }
    return Signer{std::move(impl)};
}

auto Signer::sign(std::span<const std::byte> message) const
    -> std::optional<proto::Ed25519Signature> {
    proto::Ed25519Signature sig{};
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(),
                                                                      &EVP_MD_CTX_free};
    std::size_t len = sig.size();
    const bool ok =
        ctx && EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, _impl->pkey.get()) == 1 &&
        EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(sig.data()), &len,
                       reinterpret_cast<const unsigned char*>(message.data()),
                       message.size()) == 1 &&
        len == sig.size();
    ERR_clear_error();
    if (!ok) {
        return std::nullopt;
    }
    return sig;
}

auto Signer::envelope(std::uint64_t server_id, proto::KeyId key_id, std::uint64_t seq,
                      const mb::Body& body) const -> std::optional<proto::EnvelopeBytes> {
    const auto bytes = mb::encode_body(body);
    const mb::Header header{.type = mb::type_of(body),
                            .seq = seq,
                            .body_len = static_cast<std::uint16_t>(bytes.size()),
                            .key_id = key_id,
                            .server_id = server_id};
    const std::array<std::byte, mb::signature_size> blank{};
    auto slot = mb::encode(header, bytes, blank);
    if (!slot) {
        return std::nullopt;
    }
    const auto sig = sign(proto::slot_signed_bytes(*slot));
    if (!sig) {
        return std::nullopt;
    }
    std::ranges::copy(*sig, slot->begin() + mb::signature_offset);
    auto env = proto::encode_envelope({.server_id = server_id, .key_id = key_id, .slot = *slot});
    if (!env) {
        return std::nullopt;
    }
    return *env;
}

auto Signer::map_update(const proto::MapUpdate& update) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_map_update(update);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::map_update_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_map_update_signature(*frame, *sig);
    return *frame;
}

auto Signer::group_policy(const proto::GroupPolicy& policy) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_group_policy(policy);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::group_policy_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_group_policy_signature(*frame, *sig);
    return *frame;
}

auto Signer::vpc_config(const proto::VpcConfigFrame& config) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_vpc_config(config);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::vpc_config_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_vpc_config_signature(*frame, *sig);
    return *frame;
}

auto Signer::instance_metadata(const proto::InstanceMetadata& metadata) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_instance_metadata(metadata);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::instance_metadata_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_instance_metadata_signature(*frame, *sig);
    return std::move(*frame);
}

auto Signer::group_members(const proto::GroupMembers& members) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_group_members(members);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::group_members_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_group_members_signature(*frame, *sig);
    return *frame;
}

auto Signer::security_policy(const proto::SecurityPolicy& policy) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_security_policy(policy);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::security_policy_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_security_policy_signature(*frame, *sig);
    return *frame;
}

auto Signer::edge_mapping(const proto::EdgeMapping& mapping) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_edge_mapping(mapping);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::edge_mapping_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_edge_mapping_signature(*frame, *sig);
    return std::move(*frame);
}

auto Signer::tunnel_peers(const proto::TunnelPeers& peers) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_tunnel_peers(peers);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::tunnel_peers_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_tunnel_peers_signature(*frame, *sig);
    return *frame;
}

auto Signer::boot_image(const proto::BootImage& assignment) const
    -> std::optional<std::vector<std::byte>> {
    auto signed_assignment = assignment;
    auto descriptor = proto::encode_host_image(signed_assignment.image);
    if (!descriptor) {
        return std::nullopt;
    }
    const auto image_sig = sign(proto::host_image_signed_bytes(*descriptor));
    if (!image_sig) {
        return std::nullopt;
    }
    std::ranges::copy(*image_sig, signed_assignment.image.signature.begin());
    auto frame = proto::encode_boot_image(signed_assignment);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::boot_image_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_boot_image_signature(*frame, *sig);
    return std::move(*frame);
}

auto Signer::vtep_credential(const proto::VtepCredential& credential) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_vtep_credential(credential);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::credential_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_credential_signature(*frame, *sig);
    return *frame;
}

auto Signer::credential_revocations(const proto::CredentialRevocations& list) const
    -> std::optional<std::vector<std::byte>> {
    auto frame = proto::encode_credential_revocations(list);
    if (!frame) {
        return std::nullopt;
    }
    const auto sig = sign(proto::credential_signed_bytes(*frame));
    if (!sig) {
        return std::nullopt;
    }
    proto::set_credential_signature(*frame, *sig);
    return *frame;
}

// ---- Script ---------------------------------------------------------------

namespace {

auto split(std::string_view line) -> std::vector<std::string_view> {
    if (auto hash = line.find('#'); hash != std::string_view::npos) {
        line = line.substr(0, hash);
    }
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) {
            ++i;
        }
        const std::size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t' && line[i] != '\r') {
            ++i;
        }
        if (i > start) {
            out.push_back(line.substr(start, i - start));
        }
    }
    return out;
}

template<std::unsigned_integral T>
auto number(std::string_view s, const char* what) -> std::expected<T, std::string> {
    int base = 10;
    if (s.starts_with("0x") || s.starts_with("0X")) {
        s.remove_prefix(2);
        base = 16;
    }
    T v{};
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
    if (s.empty() || ec != std::errc{} || end != s.data() + s.size()) {
        return std::unexpected(std::string{"bad "} + what);
    }
    return v;
}

auto device_type(std::string_view s) -> std::expected<mb::DeviceType, std::string> {
    if (s == "nic") {
        return mb::DeviceType::nic_vf;
    }
    if (s == "gpu") {
        return mb::DeviceType::gpu_whole;
    }
    if (s == "gpu-vf") {
        return mb::DeviceType::gpu_vf;
    }
    return std::unexpected("device type must be nic, gpu or gpu-vf");
}

auto policy(std::string_view s) -> std::expected<mb::DetachPolicy, std::string> {
    if (s == "force") {
        return mb::DetachPolicy::force;
    }
    if (s == "destroy-vm") {
        return mb::DetachPolicy::destroy_vm;
    }
    // Cooperative detach; only DETACH_VOLUME takes it (a detach-device with
    // it is sent anyway, to check that it is refused).
    if (s == "wait") {
        return mb::DetachPolicy::wait;
    }
    return std::unexpected("policy must be force, destroy-vm or wait");
}

auto interface_of(std::string_view s) -> std::expected<std::uint8_t, std::string> {
    if (s == "virtio-blk") {
        return mb::volume_interface_virtio_blk;
    }
    if (s == "nvme") {
        return mb::volume_interface_nvme;
    }
    if (s == "nvme-tcp") {
        return mb::volume_interface_nvme_tcp;
    }
    if (s == "iscsi") {
        return mb::volume_interface_iscsi;
    }
    return std::unexpected("interface must be virtio-blk, nvme, nvme-tcp or iscsi");
}

auto convert_direction(std::string_view s) -> std::expected<mb::ConvertDirection, std::string> {
    if (s == "to-network") {
        return mb::ConvertDirection::to_network;
    }
    if (s == "to-local") {
        return mb::ConvertDirection::to_local;
    }
    return std::unexpected("direction must be to-network or to-local");
}

auto mac(std::string_view s) -> std::expected<proto::Mac, std::string> {
    proto::Mac out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto part = s.substr(i * 3, 2);
        const bool sep_ok = i + 1 == out.size() ? s.size() == (i * 3) + 2
                                                : s.size() > (i * 3) + 2 && s[(i * 3) + 2] == ':';
        std::uint8_t v = 0;
        const auto [end, ec] = std::from_chars(part.data(), part.data() + part.size(), v, 16);
        if (part.size() != 2 || ec != std::errc{} || end != part.data() + 2 || !sep_ok) {
            return std::unexpected("bad MAC (want 02:00:00:00:00:01)");
        }
        out[i] = std::byte{v};
    }
    return out;
}

auto image_name(std::string_view s) -> std::expected<mb::ImageName, std::string> {
    mb::ImageName out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto part = s.substr(i * 2, 2);
        std::uint8_t v = 0;
        const auto [end, ec] = std::from_chars(part.data(), part.data() + part.size(), v, 16);
        if (part.size() != 2 || ec != std::errc{} || end != part.data() + 2) {
            return std::unexpected("bad image name (want 64 hex digits)");
        }
        out[i] = std::byte{v};
    }
    if (s.size() != out.size() * 2) {
        return std::unexpected("bad image name (want 64 hex digits)");
    }
    return out;
}

auto vtep(std::string_view s) -> std::expected<proto::VtepAddress, std::string> {
    const std::string text{s};
    proto::VtepAddress out{};
    in_addr v4{};
    if (inet_pton(AF_INET6, text.c_str(), out.data()) == 1) {
        return out;
    }
    if (inet_pton(AF_INET, text.c_str(), &v4) == 1) {  // as IPv4-mapped IPv6
        out[10] = std::byte{0xFF};
        out[11] = std::byte{0xFF};
        std::memcpy(out.data() + 12, &v4, sizeof(v4));
        return out;
    }
    return std::unexpected("bad VTEP address");
}

auto split(std::string_view s, char sep) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    for (std::size_t start = 0;;) {
        const auto at = s.find(sep, start);
        out.push_back(s.substr(start, at == std::string_view::npos ? at : at - start));
        if (at == std::string_view::npos) {
            return out;
        }
        start = at + 1;
    }
}

// NIC,MAC,VTEP[,GUEST_IP ...][,nocheck][,sg][,subnet=ID]: one mapping
// entry and the guest addresses (IPv4 or IPv6) its NIC owns, appended to
// `m`. `nocheck` turns the NIC's source/destination check off (MapUpdate
// format v3), `sg` marks its security groups enforced and `subnet=ID`
// names its subnet (format v4; without it the subnet is 0, none).
auto add_map_entry(std::string_view s, SendMapUpdate& m) -> std::expected<void, std::string> {
    constexpr std::string_view subnet_key = "subnet=";
    const auto fields = split(s, ',');
    if (fields.size() < 3) {
        return std::unexpected(
            "map entry must be NIC,MAC,VTEP[,GUEST_IP ...][,nocheck][,sg][,subnet=ID]");
    }
    auto nic = number<std::uint64_t>(fields[0], "NIC id");
    auto addr = mac(fields[1]);
    auto v = vtep(fields[2]);
    if (!nic) {
        return std::unexpected(nic.error());
    }
    if (!addr) {
        return std::unexpected(addr.error());
    }
    if (!v) {
        return std::unexpected(v.error());
    }
    m.entries.push_back({.nic_id = *nic, .mac = *addr, .owner_vtep = *v});
    for (const auto ip : std::span{fields}.subspan(3)) {
        if (ip == "nocheck") {
            m.entries.back().source_dest_check = false;
            continue;
        }
        if (ip == "sg") {
            m.entries.back().security_groups_enforced = true;
            continue;
        }
        if (ip.starts_with(subnet_key)) {
            auto id = number<std::uint64_t>(ip.substr(subnet_key.size()), "subnet id");
            if (!id) {
                return std::unexpected(id.error());
            }
            m.entries.back().subnet_id = *id;
            continue;
        }
        const std::string text{ip};
        proto::GuestIpv4 g4{.nic_id = *nic, .address = {}};
        proto::GuestIpv6 g6{.nic_id = *nic, .address = {}};
        if (inet_pton(AF_INET, text.c_str(), g4.address.data()) == 1) {
            m.ipv4.push_back(g4);
        } else if (inet_pton(AF_INET6, text.c_str(), g6.address.data()) == 1) {
            m.ipv6.push_back(g6);
        } else {
            return std::unexpected("bad guest address " + text);
        }
    }
    return {};
}

// ADDRESS/LENGTH, IPv4 or IPv6.
struct Prefix {
    bool ipv6{false};
    proto::Ipv6Address address{};  // IPv4 in the first four bytes
    std::uint8_t length{0};
};

auto prefix(std::string_view s) -> std::expected<Prefix, std::string> {
    const auto slash = s.find('/');
    if (slash == std::string_view::npos) {
        return std::unexpected("bad prefix " + std::string{s} + " (want ADDRESS/LENGTH)");
    }
    auto length = number<std::uint8_t>(s.substr(slash + 1), "prefix length");
    if (!length) {
        return std::unexpected(length.error());
    }
    const std::string text{s.substr(0, slash)};
    Prefix out{.ipv6 = false, .address = {}, .length = *length};
    if (inet_pton(AF_INET, text.c_str(), out.address.data()) == 1) {
        return out;
    }
    if (inet_pton(AF_INET6, text.c_str(), out.address.data()) == 1) {
        out.ipv6 = true;
        return out;
    }
    return std::unexpected("bad prefix address " + text);
}

// vpc-config VNI VERSION then key=value options (VpcConfig version 3,
// vpc-subnets-routing and vpc-internet-gateways designs "Test controller
// and harbor"):
//   gateway=MAC                       the VPC's gateway MAC (required)
//   gateway=ID,igw|eigw               an internet or egress-only gateway
//   gateway=ID,nat,SUBNET,ADDR[,ADDR...][,blocks=I:B[,I:B...]]
//                                     a NAT gateway, its private addresses
//                                     and the port blocks this server owns
//                                     (address index : block 0..62)
//   block=PREFIX/LEN                  an IPv4 block; the first is the primary
//   block6=PREFIX/56                  the IPv6 block
//   subnet=ID,PREFIX/LEN[,PREFIX/64],TABLE
//   table=N[,main]                    exactly one main table
//   route=TABLE,PREFIX/LEN,local|NIC|igw:ID|eigw:ID|nat:ID
//                                     local routes are added for every
//                                     block in every table when left out
//   dns=ADDRESS (repeatable, either family), domain=NAME,
//   lease=SECONDS (default 3600)
// A route target: local, a NIC ID, or KIND:GATEWAY_ID.
auto vpc_route_target(std::string_view text, proto::VpcRoute& r)
    -> std::expected<void, std::string> {
    if (text == "local") {
        return {};
    }
    constexpr std::array<std::pair<std::string_view, proto::RouteKind>, 3> gateways{{
        {"igw:", proto::RouteKind::igw},
        {"eigw:", proto::RouteKind::eigw},
        {"nat:", proto::RouteKind::nat},
    }};
    r.kind = proto::RouteKind::nic;
    for (const auto& [tag, kind] : gateways) {
        if (text.starts_with(tag)) {
            r.kind = kind;
            text.remove_prefix(tag.size());
            break;
        }
    }
    auto id = number<std::uint64_t>(text, "route target");
    if (!id) {
        return std::unexpected(id.error());
    }
    r.target_nic = *id;
    return {};
}

// gateway=ID,igw|eigw or gateway=ID,nat,SUBNET,ADDR[,ADDR...][,blocks=I:B,...]
auto vpc_gateway_option(std::string_view value, proto::VpcConfigFrame& c)
    -> std::expected<void, std::string> {
    const auto fields = split(value, ',');
    auto id = number<std::uint64_t>(fields[0], "gateway id");
    if (!id) {
        return std::unexpected(id.error());
    }
    proto::VpcGateway g{.gateway_id = *id,
                        .kind = proto::GatewayKind::igw,
                        .subnet_id = 0,
                        .addresses = {},
                        .blocks = {}};
    if (fields.size() == 2 && (fields[1] == "igw" || fields[1] == "eigw")) {
        g.kind = fields[1] == "igw" ? proto::GatewayKind::igw : proto::GatewayKind::eigw;
        c.gateways.push_back(std::move(g));
        return {};
    }
    if (fields.size() < 4 || fields[1] != "nat") {
        return std::unexpected(
            "vpc-config: gateway wants MAC, ID,igw|eigw or ID,nat,SUBNET,ADDR[,ADDR...]"
            "[,blocks=I:B,...]");
    }
    g.kind = proto::GatewayKind::nat;
    auto subnet = number<std::uint64_t>(fields[2], "NAT gateway subnet");
    if (!subnet) {
        return std::unexpected(subnet.error());
    }
    g.subnet_id = *subnet;
    bool blocks = false;
    for (auto field : std::span{fields}.subspan(3)) {
        if (field.starts_with("blocks=")) {
            blocks = true;
            field.remove_prefix(std::string_view{"blocks="}.size());
        }
        if (!blocks) {
            const std::string text{field};
            proto::Ipv4Address a{};
            if (inet_pton(AF_INET, text.c_str(), a.data()) != 1) {
                return std::unexpected("vpc-config: bad NAT gateway address " + text);
            }
            g.addresses.push_back(a);
            continue;
        }
        const auto colon = field.find(':');
        if (colon == std::string_view::npos) {
            return std::unexpected("vpc-config: a NAT block wants ADDRESS_INDEX:BLOCK");
        }
        auto index = number<std::uint8_t>(field.substr(0, colon), "NAT block address index");
        auto block = number<std::uint8_t>(field.substr(colon + 1), "NAT block");
        if (!index) {
            return std::unexpected(index.error());
        }
        if (!block) {
            return std::unexpected(block.error());
        }
        g.blocks.push_back({.address_index = *index, .block = *block});
    }
    std::ranges::sort(g.blocks);
    c.gateways.push_back(std::move(g));
    return {};
}

auto vpc_route_option(std::string_view value, proto::VpcConfigFrame& c)
    -> std::expected<void, std::string> {
    const auto fields = split(value, ',');
    if (fields.size() != 3) {
        return std::unexpected(
            "vpc-config: route wants TABLE,PREFIX/LEN,local|NIC|igw:ID|eigw:ID|nat:ID");
    }
    auto table = number<std::uint16_t>(fields[0], "route table");
    auto p = prefix(fields[1]);
    if (!table) {
        return std::unexpected(table.error());
    }
    if (!p) {
        return std::unexpected(p.error());
    }
    proto::VpcRoute r{.kind = proto::RouteKind::local,
                      .family = p->ipv6 ? proto::RouteFamily::ipv6 : proto::RouteFamily::ipv4,
                      .length = p->length,
                      .prefix = p->address,
                      .target_nic = 0};
    if (auto ok = vpc_route_target(fields[2], r); !ok) {
        return ok;
    }
    const auto t = std::ranges::find(c.tables, *table, &proto::VpcRouteTable::table);
    if (t == c.tables.end()) {
        return std::unexpected("vpc-config: route names table " + std::string{fields[0]} +
                               " before its table= option");
    }
    t->routes.push_back(r);
    return {};
}

auto vpc_subnet_option(std::string_view value, proto::VpcConfigFrame& c)
    -> std::expected<void, std::string> {
    const auto fields = split(value, ',');
    if (fields.size() != 3 && fields.size() != 4) {
        return std::unexpected("vpc-config: subnet wants ID,PREFIX/LEN[,PREFIX/64],TABLE");
    }
    auto id = number<std::uint64_t>(fields[0], "subnet id");
    auto p4 = prefix(fields[1]);
    auto table = number<std::uint16_t>(fields.back(), "subnet table");
    if (!id) {
        return std::unexpected(id.error());
    }
    if (!p4 || p4->ipv6) {
        return std::unexpected(p4 ? "vpc-config: a subnet's first prefix must be IPv4"
                                  : p4.error());
    }
    if (!table) {
        return std::unexpected(table.error());
    }
    proto::VpcSubnet sub{.subnet_id = *id,
                         .table = *table,
                         .ipv4_prefix = {},
                         .ipv4_length = p4->length,
                         .ipv6_prefix = std::nullopt};
    std::copy_n(p4->address.begin(), sub.ipv4_prefix.size(), sub.ipv4_prefix.begin());
    if (fields.size() == 4) {
        auto p6 = prefix(fields[2]);
        if (!p6 || !p6->ipv6 || p6->length != proto::vpc_ipv6_subnet_length) {
            return std::unexpected("vpc-config: a subnet's IPv6 prefix must be a /64");
        }
        sub.ipv6_prefix = p6->address;
    }
    c.subnets.push_back(sub);
    return {};
}

auto vpc_config(std::span<const std::string_view> args)
    -> std::expected<SendVpcConfig, std::string> {
    constexpr std::uint32_t default_lease = 3600;
    if (args.size() < 2) {
        return std::unexpected(
            "vpc-config: want VNI VERSION gateway=MAC block=PREFIX/LEN [block6=PREFIX/56] "
            "subnet=ID,PREFIX/LEN[,PREFIX/64],TABLE ... table=N[,main] ... "
            "[gateway=ID,igw|eigw ...] [gateway=ID,nat,SUBNET,ADDR...[,blocks=I:B,...] ...] "
            "[route=TABLE,PREFIX/LEN,local|NIC|igw:ID|eigw:ID|nat:ID ...] [dns=ADDRESS ...] "
            "[domain=NAME] [lease=SECONDS]");
    }
    auto vni = number<std::uint32_t>(args[0], "VNI");
    auto version = number<std::uint64_t>(args[1], "config version");
    if (!vni) {
        return std::unexpected(vni.error());
    }
    if (!version) {
        return std::unexpected(version.error());
    }
    SendVpcConfig out{};
    auto& c = out.config;
    c.vni = *vni;
    c.config_version = *version;
    c.lease_seconds = default_lease;
    bool have_gateway = false;
    for (const auto opt : args.subspan(2)) {
        const auto eq = opt.find('=');
        const auto key = opt.substr(0, eq);
        const auto value = eq == std::string_view::npos ? std::string_view{} : opt.substr(eq + 1);
        if (key == "gateway" && value.find(',') != std::string_view::npos) {
            if (auto ok = vpc_gateway_option(value, c); !ok) {
                return std::unexpected(ok.error());
            }
        } else if (key == "gateway") {
            auto m = mac(value);
            if (!m) {
                return std::unexpected(m.error());
            }
            c.gateway_mac = *m;
            have_gateway = true;
        } else if (key == "block") {
            auto p = prefix(value);
            if (!p || p->ipv6) {
                return std::unexpected(p ? "vpc-config: block wants an IPv4 prefix" : p.error());
            }
            proto::VpcIpv4Block b{.prefix = {}, .length = p->length};
            std::copy_n(p->address.begin(), b.prefix.size(), b.prefix.begin());
            c.ipv4_blocks.push_back(b);
        } else if (key == "block6") {
            auto p = prefix(value);
            if (!p || !p->ipv6 || p->length != proto::vpc_ipv6_block_length) {
                return std::unexpected("vpc-config: block6 wants an IPv6 /56");
            }
            c.ipv6_block = p->address;
        } else if (key == "subnet") {
            if (auto ok = vpc_subnet_option(value, c); !ok) {
                return std::unexpected(ok.error());
            }
        } else if (key == "table") {
            const auto fields = split(value, ',');
            auto n = number<std::uint16_t>(fields[0], "table number");
            if (!n) {
                return std::unexpected(n.error());
            }
            if (fields.size() > 2 || (fields.size() == 2 && fields[1] != "main")) {
                return std::unexpected("vpc-config: table wants N[,main]");
            }
            c.tables.push_back({.table = *n, .main = fields.size() == 2, .routes = {}});
        } else if (key == "route") {
            if (auto ok = vpc_route_option(value, c); !ok) {
                return std::unexpected(ok.error());
            }
        } else if (key == "dns") {
            const std::string text{value};
            proto::Ipv4Address a4{};
            proto::Ipv6Address a6{};
            if (inet_pton(AF_INET, text.c_str(), a4.data()) == 1) {
                c.dns4.push_back(a4);
            } else if (inet_pton(AF_INET6, text.c_str(), a6.data()) == 1) {
                c.dns6.push_back(a6);
            } else {
                return std::unexpected("bad DNS server " + text);
            }
        } else if (key == "domain") {
            c.domain = value;
        } else if (key == "lease") {
            auto lease = number<std::uint32_t>(value, "lease");
            if (!lease) {
                return std::unexpected(lease.error());
            }
            c.lease_seconds = *lease;
        } else {
            return std::unexpected("vpc-config: unknown option " + std::string{opt});
        }
    }
    if (!have_gateway) {
        return std::unexpected("vpc-config: gateway=MAC is required");
    }
    // Every table routes the VPC's own blocks locally; add what the script
    // left out, so it only has to spell out the NIC routes.
    for (auto& t : c.tables) {
        const auto add_local = [&t](proto::VpcRoute r) {
            if (std::ranges::none_of(t.routes, [&r](const proto::VpcRoute& have) {
                    return have.family == r.family && have.prefix == r.prefix &&
                           have.length == r.length;
                })) {
                t.routes.push_back(r);
            }
        };
        for (const auto& b : c.ipv4_blocks) {
            proto::VpcRoute r{.kind = proto::RouteKind::local,
                              .family = proto::RouteFamily::ipv4,
                              .length = b.length,
                              .prefix = {},
                              .target_nic = 0};
            std::ranges::copy(b.prefix, r.prefix.begin());
            add_local(r);
        }
        if (c.ipv6_block) {
            add_local({.kind = proto::RouteKind::local,
                       .family = proto::RouteFamily::ipv6,
                       .length = proto::vpc_ipv6_block_length,
                       .prefix = *c.ipv6_block,
                       .target_nic = 0});
        }
        // The frame's canonical order; duplicates are left for the
        // encoder to refuse.
        std::ranges::sort(t.routes, proto::detail::vpc_route_key_less);
    }
    if (c.ipv4_blocks.size() > 2) {
        std::ranges::sort(
            c.ipv4_blocks.begin() + 1, c.ipv4_blocks.end(), {},
            [](const proto::VpcIpv4Block& b) { return proto::detail::vpc_u32(b.prefix); });
    }
    std::ranges::sort(c.subnets, {}, &proto::VpcSubnet::subnet_id);
    std::ranges::sort(c.tables, {}, &proto::VpcRouteTable::table);
    std::ranges::sort(c.gateways, {}, &proto::VpcGateway::gateway_id);
    // Check now with placeholder IDs, so a typo fails at parse time.
    auto check = c;
    check.server_id = 1;
    check.key_id = 1;
    if (auto ok = proto::encode_vpc_config(check); !ok) {
        return std::unexpected(std::string{"vpc-config: "} + proto::to_string(ok.error()));
    }
    return out;
}

// group-members VNI VERSION then GROUP=VTEP[,VTEP ...] per group, sorted
// into the frame's order here.
auto group_members(std::span<const std::string_view> args)
    -> std::expected<SendGroupMembers, std::string> {
    if (args.size() < 2) {
        return std::unexpected("group-members: want VNI VERSION [GROUP=VTEP[,VTEP ...] ...]");
    }
    auto vni = number<std::uint32_t>(args[0], "VNI");
    auto version = number<std::uint64_t>(args[1], "members version");
    if (!vni) {
        return std::unexpected(vni.error());
    }
    if (!version) {
        return std::unexpected(version.error());
    }
    SendGroupMembers out{};
    out.members.vni = *vni;
    out.members.members_version = *version;
    for (const auto arg : args.subspan(2)) {
        const auto eq = arg.find('=');
        if (eq == std::string_view::npos) {
            return std::unexpected("group-members: a group wants GROUP=VTEP[,VTEP ...]");
        }
        proto::MemberGroup g{};
        const std::string text{arg.substr(0, eq)};
        if (inet_pton(AF_INET, text.c_str(), g.group.data()) == 1) {
            g.family = proto::RouteFamily::ipv4;
        } else if (inet_pton(AF_INET6, text.c_str(), g.group.data()) == 1) {
            g.family = proto::RouteFamily::ipv6;
        } else {
            return std::unexpected("bad group address " + text);
        }
        for (const auto v : split(arg.substr(eq + 1), ',')) {
            auto addr = vtep(v);
            if (!addr) {
                return std::unexpected(addr.error());
            }
            g.vteps.push_back(*addr);
        }
        std::ranges::sort(g.vteps);
        out.members.groups.push_back(std::move(g));
    }
    std::ranges::sort(out.members.groups, proto::detail::member_group_less);
    auto check = out.members;
    check.server_id = 1;
    check.key_id = 1;
    if (auto ok = proto::encode_group_members(check); !ok) {
        return std::unexpected(std::string{"group-members: "} + proto::to_string(ok.error()));
    }
    return out;
}

// One security-policy rule: PROTO,PORTS|TYPE/CODE,PEER (the group and
// direction are the option's). PROTO is tcp, udp, icmp, icmpv6, all or a
// number; PORTS is N, N-M or any; ICMP takes TYPE/CODE with either any
// (or a bare any); all and other protocols take any or -. PEER is a
// prefix or sg:ID.
auto security_rule(std::string_view text) -> std::expected<proto::SecurityRule, std::string> {
    const auto f = split(text, ',');
    if (f.size() != 3) {
        return std::unexpected("security-policy: a rule wants GROUP,PROTO,PORTS|TYPE/CODE,PEER");
    }
    proto::SecurityRule r{};
    const auto proto_name = f[0];
    if (proto_name == "all") {
        r.flags = proto::security_rule_all_protocols;
    } else if (proto_name == "tcp") {
        r.protocol = proto::security_protocol_tcp;
    } else if (proto_name == "udp") {
        r.protocol = proto::security_protocol_udp;
    } else if (proto_name == "icmp") {
        r.protocol = proto::security_protocol_icmp;
    } else if (proto_name == "icmpv6") {
        r.protocol = proto::security_protocol_icmpv6;
    } else {
        auto n = number<std::uint8_t>(proto_name, "protocol");
        if (!n) {
            return std::unexpected(n.error());
        }
        r.protocol = *n;
    }
    const auto sel = f[1];
    const auto icmp_value = [](std::string_view v) -> std::expected<std::uint16_t, std::string> {
        if (v == "any") {
            return proto::security_icmp_any;
        }
        return number<std::uint16_t>(v, "ICMP type or code");
    };
    if (r.protocol == proto::security_protocol_tcp || r.protocol == proto::security_protocol_udp) {
        constexpr std::uint16_t max_port = 0xFFFF;
        if (sel == "any") {
            r.to = max_port;
        } else {
            const auto dash = sel.find('-');
            auto from = number<std::uint16_t>(sel.substr(0, dash), "port");
            auto to = dash == std::string_view::npos
                          ? from
                          : number<std::uint16_t>(sel.substr(dash + 1), "port");
            if (!from || !to) {
                return std::unexpected(!from ? from.error() : to.error());
            }
            r.from = *from;
            r.to = *to;
        }
    } else if (!r.all_protocols() && (r.protocol == proto::security_protocol_icmp ||
                                      r.protocol == proto::security_protocol_icmpv6)) {
        const auto slash = sel.find('/');
        auto type = icmp_value(sel.substr(0, slash));
        auto code = slash == std::string_view::npos
                        ? std::expected<std::uint16_t, std::string>{proto::security_icmp_any}
                        : icmp_value(sel.substr(slash + 1));
        if (!type || !code) {
            return std::unexpected(!type ? type.error() : code.error());
        }
        r.from = *type;
        r.to = *code;
    } else if (sel != "any" && sel != "-") {
        return std::unexpected("security-policy: this protocol takes no ports (any or -)");
    }
    const auto peer = f[2];
    if (peer.starts_with("sg:")) {
        auto id = number<std::uint64_t>(peer.substr(3), "group id");
        if (!id) {
            return std::unexpected(id.error());
        }
        r.flags |= proto::security_rule_peer_group;
        r.peer = proto::security_group_peer(*id);
    } else {
        auto p = prefix(peer);
        if (!p) {
            return std::unexpected(p.error());
        }
        r.family = p->ipv6 ? proto::security_family_ipv6 : proto::security_family_ipv4;
        r.length = p->length;
        std::ranges::copy(p->address, r.peer.begin());
    }
    return r;
}

// security-policy VNI VERSION then key=value options (vpc-security-groups
// design "Test controller and harbor"):
//   group=ID                                  a group, with no rules yet
//   in=GROUP,PROTO,PORTS|TYPE/CODE,PEER       an inbound rule of GROUP
//   out=GROUP,PROTO,PORTS|TYPE/CODE,PEER      an outbound rule
//   member=NIC,GROUP[,GROUP ...]              a NIC's membership
//   track=NIC,TCP,UDPSTREAM,UDP,MAX           a local NIC's tracking settings
// A rule names its group as its first field; groups named by rules need no
// group= option. Everything is sorted into the frame's order here.
auto security_policy(std::span<const std::string_view> args)
    -> std::expected<SendSecurityPolicy, std::string> {
    if (args.size() < 2) {
        return std::unexpected("security-policy: want VNI VERSION [option ...]");
    }
    auto vni = number<std::uint32_t>(args[0], "VNI");
    auto version = number<std::uint64_t>(args[1], "policy version");
    if (!vni) {
        return std::unexpected(vni.error());
    }
    if (!version) {
        return std::unexpected(version.error());
    }
    SendSecurityPolicy out{};
    auto& p = out.policy;
    p.vni = *vni;
    p.policy_version = *version;
    const auto group = [&p](std::uint64_t id) -> proto::SecurityGroup& {
        const auto it = std::ranges::find(p.groups, id, &proto::SecurityGroup::group_id);
        if (it != p.groups.end()) {
            return *it;
        }
        return p.groups.emplace_back(proto::SecurityGroup{.group_id = id});
    };
    for (const auto opt : args.subspan(2)) {
        const auto eq = opt.find('=');
        if (eq == std::string_view::npos) {
            return std::unexpected("security-policy: options are KEY=VALUE, not " +
                                   std::string{opt});
        }
        const auto key = opt.substr(0, eq);
        const auto value = opt.substr(eq + 1);
        if (key == "group") {
            auto id = number<std::uint64_t>(value, "group id");
            if (!id) {
                return std::unexpected(id.error());
            }
            group(*id);
        } else if (key == "in" || key == "out") {
            const auto comma = value.find(',');
            auto id = number<std::uint64_t>(value.substr(0, comma), "group id");
            if (!id) {
                return std::unexpected(id.error());
            }
            if (comma == std::string_view::npos) {
                return std::unexpected(
                    "security-policy: a rule wants GROUP,PROTO,PORTS|TYPE/CODE,PEER");
            }
            auto r = security_rule(value.substr(comma + 1));
            if (!r) {
                return std::unexpected(r.error());
            }
            auto& g = group(*id);
            (key == "in" ? g.inbound : g.outbound).push_back(*r);
        } else if (key == "member") {
            const auto f = split(value, ',');
            auto nic = number<std::uint64_t>(f[0], "NIC id");
            if (!nic) {
                return std::unexpected(nic.error());
            }
            proto::SecurityMember m{.nic_id = *nic};
            for (const auto g : std::span{f}.subspan(1)) {
                auto id = number<std::uint64_t>(g, "group id");
                if (!id) {
                    return std::unexpected(id.error());
                }
                m.groups.push_back(*id);
            }
            std::ranges::sort(m.groups);
            p.members.push_back(std::move(m));
        } else if (key == "track") {
            const auto f = split(value, ',');
            constexpr std::size_t track_fields = 5;
            if (f.size() != track_fields) {
                return std::unexpected("security-policy: track wants NIC,TCP,UDPSTREAM,UDP,MAX");
            }
            auto nic = number<std::uint64_t>(f[0], "NIC id");
            auto tcp = number<std::uint32_t>(f[1], "TCP timeout");
            auto stream = number<std::uint16_t>(f[2], "UDP stream timeout");
            auto udp = number<std::uint16_t>(f[3], "UDP timeout");
            auto max = number<std::uint32_t>(f[4], "flow limit");
            if (!nic || !tcp || !stream || !udp || !max) {
                return std::unexpected("security-policy: bad track entry " + std::string{value});
            }
            p.tracking.push_back({.nic_id = *nic,
                                  .tcp_established = *tcp,
                                  .udp_stream = *stream,
                                  .udp = *udp,
                                  .max_flows = *max});
        } else {
            return std::unexpected("security-policy: unknown option " + std::string{opt});
        }
    }
    const auto rule_less = [](const proto::SecurityRule& a, const proto::SecurityRule& b) {
        return proto::detail::security_rule_bytes(a) < proto::detail::security_rule_bytes(b);
    };
    for (auto& g : p.groups) {
        std::ranges::sort(g.inbound, rule_less);
        std::ranges::sort(g.outbound, rule_less);
    }
    std::ranges::sort(p.groups, {}, &proto::SecurityGroup::group_id);
    std::ranges::sort(p.members, {}, &proto::SecurityMember::nic_id);
    std::ranges::sort(p.tracking, {}, &proto::SecurityTracking::nic_id);
    // Check now with placeholder IDs, so a typo fails at parse time.
    auto check = p;
    check.server_id = 1;
    check.key_id = 1;
    if (auto ok = proto::encode_security_policy(check); !ok) {
        return std::unexpected(std::string{"security-policy: "} + proto::to_string(ok.error()));
    }
    return out;
}

// group-policy ... subnets: ID,RATE_FRAMES,BURST_FRAMES,RATE_BYTES,
// BURST_BYTES,MAX_REMOTE_VTEPS[,MAX_GROUPS_PER_NIC] per opted-in subnet,
// sorted by subnet and checked as the encoder would.
auto subnet_group_limits(std::span<const std::string_view> args)
    -> std::expected<std::vector<proto::GroupSubnetLimits>, std::string> {
    constexpr std::size_t fields_without_cap = 6;
    std::vector<proto::GroupSubnetLimits> out;
    for (const auto arg : args) {
        const auto f = split(arg, ',');
        if (f.size() != fields_without_cap && f.size() != fields_without_cap + 1) {
            return std::unexpected(
                "group-policy: a subnet wants ID,RATE_FRAMES,BURST_FRAMES,RATE_BYTES,"
                "BURST_BYTES,MAX_REMOTE_VTEPS[,MAX_GROUPS_PER_NIC]");
        }
        auto id = number<std::uint64_t>(f[0], "subnet id");
        auto rate_frames = number<std::uint32_t>(f[1], "frame rate");
        auto burst_frames = number<std::uint32_t>(f[2], "frame burst");
        auto rate_bytes = number<std::uint64_t>(f[3], "byte rate");
        auto burst_bytes = number<std::uint64_t>(f[4], "byte burst");
        auto vteps = number<std::uint32_t>(f[5], "flood-list cap");
        auto groups = f.size() > fields_without_cap
                          ? number<std::uint16_t>(f[fields_without_cap], "group cap")
                          : std::expected<std::uint16_t, std::string>{0};
        for (const auto* r : {&id, &rate_bytes, &burst_bytes}) {
            if (!*r) {
                return std::unexpected(r->error());
            }
        }
        for (const auto* r : {&rate_frames, &burst_frames, &vteps}) {
            if (!*r) {
                return std::unexpected(r->error());
            }
        }
        if (!groups) {
            return std::unexpected(groups.error());
        }
        out.push_back({.subnet_id = *id,
                       .rate_frames = *rate_frames,
                       .burst_frames = *burst_frames,
                       .rate_bytes = *rate_bytes,
                       .burst_bytes = *burst_bytes,
                       .max_remote_vteps = *vteps,
                       .max_groups_per_nic = *groups});
    }
    std::ranges::sort(out, {}, &proto::GroupSubnetLimits::subnet_id);
    const proto::GroupPolicy check{.server_id = 1,
                                   .key_id = 1,
                                   .vni = 1,
                                   .policy_version = 1,
                                   .format = proto::group_policy_version_subnets,
                                   .subnets = out};
    if (auto ok = proto::encode_group_policy(check); !ok) {
        return std::unexpected(std::string{"group-policy: "} + proto::to_string(ok.error()));
    }
    return out;
}

// instance-metadata NIC VNI VERSION INSTANCE_ID then KEY=VALUE overrides
// of a sample record; assoc=PRIVATE,PUBLIC (repeatable) adds a public IPv4
// association.
auto instance_metadata(std::span<const std::string_view> args)
    -> std::expected<SendInstanceMetadata, std::string> {
    if (args.size() < 4) {
        return std::unexpected(
            "instance-metadata: want NIC VNI VERSION INSTANCE_ID [KEY=VALUE ...]");
    }
    auto nic = number<std::uint64_t>(args[0], "NIC ID");
    auto vni = number<std::uint32_t>(args[1], "VNI");
    auto version = number<std::uint64_t>(args[2], "metadata version");
    if (!nic) {
        return std::unexpected(nic.error());
    }
    if (!vni) {
        return std::unexpected(vni.error());
    }
    if (!version) {
        return std::unexpected(version.error());
    }
    SendInstanceMetadata out{};
    auto& m = out.metadata;
    m.nic_id = *nic;
    m.vni = *vni;
    m.metadata_version = *version;
    m.instance_id = std::string{args[3]};
    m.image_id = "ami-0123456789abcdef0";
    m.instance_type = "m5.large";
    m.account_id = "123456789012";
    m.local_hostname = "ip-10-0-0-17.ec2.internal";
    m.availability_zone = "harbor-1a";
    m.region = "harbor-1";
    m.interface_id = "eni-0123456789abcdef0";
    m.vpc_id = "vpc-0123456789abcdef0";
    for (const auto arg : args.subspan(4)) {
        const auto eq = arg.find('=');
        if (eq == std::string_view::npos) {
            return std::unexpected("instance-metadata: an option wants KEY=VALUE");
        }
        const auto key = arg.substr(0, eq);
        const auto value = arg.substr(eq + 1);
        using Named = std::pair<std::string_view, std::string*>;
        const std::array<Named, 8> strings{{{"image", &m.image_id},
                                            {"type", &m.instance_type},
                                            {"account", &m.account_id},
                                            {"hostname", &m.local_hostname},
                                            {"az", &m.availability_zone},
                                            {"region", &m.region},
                                            {"eni", &m.interface_id},
                                            {"vpc", &m.vpc_id}}};
        if (const auto* const s = std::ranges::find(strings, key, &Named::first);
            s != strings.end()) {
            *s->second = std::string{value};
        } else if (key == "user-data") {
            m.user_data.resize(value.size());
            std::ranges::transform(value, m.user_data.begin(),
                                   [](char c) { return static_cast<std::byte>(c); });
        } else if (key == "assoc") {
            const auto comma = value.find(',');
            const std::string priv{value.substr(0, comma)};
            const std::string pub{comma == std::string_view::npos ? std::string_view{}
                                                                  : value.substr(comma + 1)};
            proto::MetadataAssociation a{};
            if (comma == std::string_view::npos ||
                inet_pton(AF_INET, priv.c_str(), a.private_address.data()) != 1 ||
                inet_pton(AF_INET, pub.c_str(), a.public_address.data()) != 1) {
                return std::unexpected("instance-metadata: assoc wants PRIVATE,PUBLIC");
            }
            m.associations.push_back(a);
        } else if (key == "endpoint" && (value == "enabled" || value == "disabled")) {
            m.http_endpoint = value == "enabled" ? proto::MetadataEndpoint::enabled
                                                 : proto::MetadataEndpoint::disabled;
        } else if (key == "tokens" && (value == "optional" || value == "required")) {
            m.http_tokens = value == "required" ? proto::MetadataTokens::required
                                                : proto::MetadataTokens::optional;
        } else if (key == "hop" || key == "device") {
            auto n = number<std::uint8_t>(value, "hop limit or device index");
            if (!n) {
                return std::unexpected(n.error());
            }
            (key == "hop" ? m.put_hop_limit : m.device_index) = *n;
        } else if (key == "launch") {
            auto n = number<std::uint32_t>(value, "launch index");
            if (!n) {
                return std::unexpected(n.error());
            }
            m.launch_index = *n;
        } else if (key == "pending") {
            auto n = number<std::uint64_t>(value, "pending time");
            if (!n) {
                return std::unexpected(n.error());
            }
            m.pending_time = *n;
        } else {
            return std::unexpected("instance-metadata: unknown option " + std::string{arg});
        }
    }
    // Associations go out ascending by private address whatever order the
    // command named them in.
    std::ranges::sort(m.associations, {}, &proto::MetadataAssociation::private_address);
    auto check = m;
    check.server_id = 1;
    check.key_id = 1;
    if (auto ok = proto::encode_instance_metadata(check); !ok) {
        return std::unexpected(std::string{"instance-metadata: "} + proto::to_string(ok.error()));
    }
    return out;
}

// VTEP,KEY[,edge]
auto tunnel_peer(std::string_view s) -> std::expected<proto::TunnelPeer, std::string> {
    const auto c = s.find(',');
    if (c == std::string_view::npos) {
        return std::unexpected("tunnel peer must be VTEP,KEY[,edge]");
    }
    auto v = vtep(s.substr(0, c));
    if (!v) {
        return std::unexpected(v.error());
    }
    auto hex = s.substr(c + 1);
    proto::TunnelPeer p{
        .vtep = *v, .mode = proto::TunnelMode::wireguard, .spi = 0, .key = {}, .edge = false};
    if (hex.ends_with(",edge")) {
        p.edge = true;
        hex.remove_suffix(std::string_view{",edge"}.size());
    }
    if (hex.size() != 2 * p.key.size()) {
        return std::unexpected("tunnel peer key must be 64 hex digits");
    }
    for (std::size_t i = 0; i < p.key.size(); ++i) {
        std::uint8_t b = 0;
        const char* first = hex.data() + (2 * i);
        const auto [end, ec] = std::from_chars(first, first + 2, b, 16);
        if (ec != std::errc{} || end != first + 2) {
            return std::unexpected("tunnel peer key must be 64 hex digits");
        }
        p.key[i] = std::byte{b};
    }
    return p;
}

// An address for an edge entry, either family, in a 16-byte field (IPv4
// in the first four bytes).
auto edge_address(std::string_view s, std::uint8_t& family)
    -> std::expected<proto::Ipv6Address, std::string> {
    const std::string text{s};
    proto::Ipv6Address out{};
    if (inet_pton(AF_INET, text.c_str(), out.data()) == 1) {
        family = proto::edge_family_ipv4;
        return out;
    }
    if (inet_pton(AF_INET6, text.c_str(), out.data()) == 1) {
        family = proto::edge_family_ipv6;
        return out;
    }
    return std::unexpected("edge-mapping: bad address " + text);
}

// One edge-mapping entry (vpc-internet-gateways design "Test controller and
// harbor"):
//   pool=PREFIX/LEN              igw=VNI,ID         eigw=VNI,ID
//   addr=PUBLIC,VNI,PRIVATE,ID[,OWNER_VTEP]   (IPv6: PRIVATE = PUBLIC)
//   block=PUBLIC:PORT,VNI,ID,OWNER_VTEP
// and the same keys with a leading '-' to remove: -pool=PREFIX/LEN,
// -igw=VNI, -eigw=VNI, -addr=PUBLIC, -block=PUBLIC:PORT.
auto edge_entry(std::string_view opt) -> std::expected<proto::EdgeEntry, std::string> {
    proto::EdgeEntry e{};
    if (opt.starts_with('-')) {
        e.op = proto::EdgeOp::remove;
        opt.remove_prefix(1);
    }
    const auto eq = opt.find('=');
    if (eq == std::string_view::npos) {
        return std::unexpected("edge-mapping: entry wants KIND=VALUE: " + std::string{opt});
    }
    const auto key = opt.substr(0, eq);
    const auto fields = split(opt.substr(eq + 1), ',');
    const bool put = e.op == proto::EdgeOp::put;
    const auto bad = [&](const char* want) {
        return std::unexpected(std::string{"edge-mapping: "} + std::string{key} + " wants " + want);
    };
    if (key == "pool") {
        auto p = prefix(fields[0]);
        if (!p || fields.size() != 1) {
            return bad("PREFIX/LEN");
        }
        e.kind = proto::EdgeEntryKind::pool;
        e.family = p->ipv6 ? proto::edge_family_ipv6 : proto::edge_family_ipv4;
        e.length = p->length;
        e.public_address = p->address;
        return e;
    }
    if (key == "igw" || key == "eigw") {
        e.kind = key == "igw" ? proto::EdgeEntryKind::internet_gateway
                              : proto::EdgeEntryKind::egress_only_gateway;
        e.family = proto::edge_family_none;
        auto vni = number<std::uint32_t>(fields[0], "edge gateway VNI");
        if (!vni || fields.size() != (put ? 2U : 1U)) {
            return bad(put ? "VNI,ID" : "VNI");
        }
        e.vni = *vni;
        if (put) {
            auto id = number<std::uint64_t>(fields[1], "edge gateway id");
            if (!id) {
                return std::unexpected(id.error());
            }
            e.id = *id;
        }
        return e;
    }
    if (key == "addr") {
        e.kind = proto::EdgeEntryKind::address;
        auto pub = edge_address(fields[0], e.family);
        if (!pub) {
            return std::unexpected(pub.error());
        }
        e.public_address = *pub;
        e.length = e.family == proto::edge_family_ipv4 ? 32 : 128;
        if (!put) {
            return fields.size() == 1 ? std::expected<proto::EdgeEntry, std::string>{e}
                                      : bad("PUBLIC");
        }
        if (fields.size() != 4 && fields.size() != 5) {
            return bad("PUBLIC,VNI,PRIVATE,ID[,OWNER_VTEP]");
        }
        auto vni = number<std::uint32_t>(fields[1], "edge address VNI");
        std::uint8_t private_family = 0;
        auto priv = edge_address(fields[2], private_family);
        auto id = number<std::uint64_t>(fields[3], "edge address id");
        if (!vni || !priv || !id || private_family != e.family) {
            return bad("PUBLIC,VNI,PRIVATE,ID[,OWNER_VTEP] with both addresses of one family");
        }
        e.vni = *vni;
        e.private_address = *priv;
        e.id = *id;
        if (fields.size() == 5) {
            auto owner = vtep(fields[4]);
            if (!owner) {
                return std::unexpected(owner.error());
            }
            e.owner_vtep = *owner;
        }
        return e;
    }
    if (key == "block") {
        e.kind = proto::EdgeEntryKind::nat_block;
        const auto colon = fields[0].rfind(':');
        if (colon == std::string_view::npos) {
            return bad("PUBLIC:PORT,...");
        }
        auto pub = edge_address(fields[0].substr(0, colon), e.family);
        auto port = number<std::uint16_t>(fields[0].substr(colon + 1), "edge block port");
        if (!pub || !port) {
            return bad("PUBLIC:PORT with an IPv4 address");
        }
        e.public_address = *pub;
        e.length = 32;
        e.port = *port;
        if (!put) {
            return fields.size() == 1 ? std::expected<proto::EdgeEntry, std::string>{e}
                                      : bad("PUBLIC:PORT");
        }
        if (fields.size() != 4) {
            return bad("PUBLIC:PORT,VNI,ID,OWNER_VTEP");
        }
        auto vni = number<std::uint32_t>(fields[1], "edge block VNI");
        auto id = number<std::uint64_t>(fields[2], "edge block NAT gateway id");
        auto owner = vtep(fields[3]);
        if (!vni || !id || !owner) {
            return bad("PUBLIC:PORT,VNI,ID,OWNER_VTEP");
        }
        e.vni = *vni;
        e.id = *id;
        e.owner_vtep = *owner;
        return e;
    }
    return std::unexpected("edge-mapping: unknown entry kind " + std::string{key});
}

// edge-mapping snapshot SNAPSHOT_ID PART/COUNT SEQUENCE [ENTRY ...]
// edge-mapping delta FROM TO ENTRY [ENTRY ...]
auto edge_mapping(std::span<const std::string_view> args)
    -> std::expected<SendEdgeMapping, std::string> {
    constexpr const char* usage =
        "edge-mapping: want snapshot SNAPSHOT_ID PART/COUNT SEQUENCE [ENTRY ...] or delta FROM "
        "TO ENTRY [ENTRY ...]";
    if (args.size() < 3) {
        return std::unexpected(usage);
    }
    SendEdgeMapping out{};
    auto& m = out.mapping;
    std::span<const std::string_view> entries;
    if (args[0] == "snapshot" && args.size() >= 4) {
        m.kind = proto::EdgeMappingKind::snapshot;
        auto id = number<std::uint64_t>(args[1], "snapshot id");
        const auto slash = args[2].find('/');
        if (!id || slash == std::string_view::npos) {
            return std::unexpected(usage);
        }
        auto part = number<std::uint16_t>(args[2].substr(0, slash), "snapshot part");
        auto count = number<std::uint16_t>(args[2].substr(slash + 1), "snapshot part count");
        auto seq = number<std::uint64_t>(args[3], "snapshot sequence");
        if (!part || !count || !seq) {
            return std::unexpected(usage);
        }
        m.snapshot_id = *id;
        m.part = *part;
        m.part_count = *count;
        m.to_sequence = *seq;
        entries = args.subspan(4);
    } else if (args[0] == "delta") {
        m.kind = proto::EdgeMappingKind::delta;
        auto from = number<std::uint64_t>(args[1], "delta from");
        auto to = number<std::uint64_t>(args[2], "delta to");
        if (!from || !to) {
            return std::unexpected(usage);
        }
        m.from_sequence = *from;
        m.to_sequence = *to;
        entries = args.subspan(3);
    } else {
        return std::unexpected(usage);
    }
    for (const auto opt : entries) {
        auto e = edge_entry(opt);
        if (!e) {
            return std::unexpected(e.error());
        }
        m.entries.push_back(*e);
    }
    auto check = m;
    check.server_id = 1;
    check.key_id = 1;
    if (auto ok = proto::encode_edge_mapping(check); !ok) {
        return std::unexpected(std::string{"edge-mapping: "} + proto::to_string(ok.error()));
    }
    return out;
}

constexpr std::array status_names{
    std::pair{"ok", proto::CommandStatus::ok},
    std::pair{"accepted", proto::CommandStatus::accepted},
    std::pair{"bad_signature", proto::CommandStatus::bad_signature},
    std::pair{"stale_sequence", proto::CommandStatus::stale_sequence},
    std::pair{"malformed", proto::CommandStatus::malformed},
    std::pair{"unknown_vm", proto::CommandStatus::unknown_vm},
    std::pair{"unknown_device", proto::CommandStatus::unknown_device},
    std::pair{"unknown_volume", proto::CommandStatus::unknown_volume},
    std::pair{"insufficient_resources", proto::CommandStatus::insufficient_resources},
    std::pair{"conflict", proto::CommandStatus::conflict},
    std::pair{"timed_out", proto::CommandStatus::timed_out},
    std::pair{"internal_error", proto::CommandStatus::internal_error},
    std::pair{"unsupported", proto::CommandStatus::unsupported},
    std::pair{"wrong_server", proto::CommandStatus::wrong_server},
    std::pair{"busy", proto::CommandStatus::busy},
    std::pair{"use_redfish_driver", proto::CommandStatus::use_redfish_driver},
};

constexpr std::array kind_names{
    std::pair{"inventory", proto::ReportKind::inventory},
    std::pair{"command_outcome", proto::ReportKind::command_outcome},
    std::pair{"pool_state", proto::ReportKind::pool_state},
    std::pair{"vm_exited", proto::ReportKind::vm_exited},
    std::pair{"map_applied", proto::ReportKind::map_applied},
    std::pair{"host_fault", proto::ReportKind::host_fault},
    std::pair{"group_usage", proto::ReportKind::group_usage},
    std::pair{"replica_status", proto::ReportKind::replica_status},
    std::pair{"volume_fault", proto::ReportKind::volume_fault},
    std::pair{"attachment_status", proto::ReportKind::attachment_status},
    std::pair{"demotion_confirmed", proto::ReportKind::demotion_confirmed},
    std::pair{"op_outcome", proto::ReportKind::op_outcome},
    std::pair{"snapshot_progress", proto::ReportKind::snapshot_progress},
    std::pair{"enrollment", proto::ReportKind::enrollment},
    std::pair{"cert_request", proto::ReportKind::cert_request},
    std::pair{"group_membership", proto::ReportKind::group_membership},
    std::pair{"group_status", proto::ReportKind::group_status},
    std::pair{"capacity", proto::ReportKind::capacity},
    std::pair{"group_fault", proto::ReportKind::group_fault},
    std::pair{"conversion_progress", proto::ReportKind::conversion_progress},
    std::pair{"security_usage", proto::ReportKind::security_usage},
    std::pair{"cold_start", proto::ReportKind::cold_start},
    std::pair{"boot_cache", proto::ReportKind::boot_cache},
    std::pair{"hardware_identity", proto::ReportKind::hardware_identity},
    std::pair{"decommission_progress", proto::ReportKind::decommission_progress},
    std::pair{"credential_request", proto::ReportKind::credential_request},
    std::pair{"edge_applied", proto::ReportKind::edge_applied},
    std::pair{"edge_usage", proto::ReportKind::edge_usage},
    std::pair{"nat_usage", proto::ReportKind::nat_usage},
    std::pair{"stream_status", proto::ReportKind::stream_status},
    std::pair{"card_status", proto::ReportKind::card_status},
    std::pair{"host_firmware_policy", proto::ReportKind::host_firmware_policy},
    std::pair{"helm_group_status", proto::ReportKind::helm_group_status},
    std::pair{"drive_sanitized", proto::ReportKind::drive_sanitized},
};

template<typename T, std::size_t N>
auto name_of(const std::array<std::pair<const char*, T>, N>& names, T value) -> const char* {
    for (const auto& [name, v] : names) {
        if (v == value) {
            return name;
        }
    }
    return "?";
}

template<typename T, std::size_t N>
auto value_of(const std::array<std::pair<const char*, T>, N>& names, std::string_view s)
    -> std::optional<T> {
    for (const auto& [name, v] : names) {
        if (s == name) {
            return v;
        }
    }
    return std::nullopt;
}

// Positional arguments, parsed in order; the first failure is kept and
// later reads return zero, so each command reads its fields straight
// through and checks once at the end.
class Args {
public:
    explicit Args(std::span<const std::string_view> args) : _args{args} {}

    template<std::unsigned_integral T> auto num(const char* what) -> T {
        return take(number<T>(next(), what));
    }
    auto device() -> mb::DeviceType { return take(device_type(next())); }
    auto mac_address() -> mb::Mac { return take(mac(next())); }
    auto image() -> mb::ImageName { return take(image_name(next())); }
    [[nodiscard]] auto more() const noexcept -> bool { return _pos < _args.size(); }
    auto detach_policy() -> mb::DetachPolicy { return take(policy(next())); }
    auto direction() -> mb::ConvertDirection { return take(convert_direction(next())); }
    auto volume_interface() -> std::uint8_t { return take(interface_of(next())); }
    // The literal word `want`, as in create-vm's "drive SLOT FN".
    auto keyword(std::string_view want) -> void {
        if (const auto got = next(); got != want && _error.empty()) {
            _error = "want '" + std::string{want} + "', not '" + std::string{got} + "'";
        }
    }

    [[nodiscard]] auto error() const -> const std::string& { return _error; }

private:
    auto next() -> std::string_view { return _pos < _args.size() ? _args[_pos++] : ""; }

    template<typename T> auto take(std::expected<T, std::string> v) -> T {
        if (!v) {
            if (_error.empty()) {
                _error = v.error();
            }
            return T{};
        }
        return *v;
    }

    std::span<const std::string_view> _args;
    std::size_t _pos{0};
    std::string _error;
};

struct Verb {
    std::string_view name;
    std::size_t args;
    auto (*parse)(Args&) -> mb::Body;
    std::size_t optional_args{0};  // trailing arguments that may be left out
    std::size_t repeat_args{0};    // a group of this many may follow, any number of times
};

auto device_ref(Args& p, mb::DeviceType type) -> mb::DeviceRef {
    const auto slot = p.num<std::uint8_t>("slot");
    const auto fn = p.num<std::uint16_t>("function");
    return {.slot = slot, .type = type, .function = fn};
}

constexpr std::array verbs{
    Verb{"list-vms", 0, [](Args&) -> mb::Body { return mb::ListVms{}; }},
    Verb{"vm-status", 1,
         [](Args& p) -> mb::Body { return mb::VmStatus{.vm_id = p.num<std::uint64_t>("VM id")}; }},
    // Each "drive SLOT FN" a direct drive the VM gets at creation
    // (storage-vm-nvme Requirement 20.2).
    Verb{"create-vm", 3,
         [](Args& p) -> mb::Body {
             const auto vm = p.num<std::uint64_t>("VM id");
             const auto vcpus = p.num<std::uint16_t>("vcpu count");
             const auto mem = p.num<std::uint32_t>("memory size");
             mb::CreateVm out{
                 .vm_id = vm, .vcpus = vcpus, .memory_mib = mem, .boot_mode = mb::BootMode::volume};
             while (p.more()) {
                 p.keyword("drive");
                 out.drives.push_back(device_ref(p, mb::DeviceType::nvme_drive));
             }
             return out;
         },
         0, 3},
    Verb{"destroy-vm", 1,
         [](Args& p) -> mb::Body {
             const auto vm = p.num<std::uint64_t>("VM id");
             // The optional "persist" is checked in command().
             return mb::DestroyVm{.vm_id = vm, .persist_volumes = p.more()};
         },
         1},
    // A NIC names its VPC, NIC ID and MAC (mailbox v3); a GPU names none.
    Verb{"attach-device", 4,
         [](Args& p) -> mb::Body {
             const auto vm = p.num<std::uint64_t>("VM id");
             const auto slot = p.num<std::uint8_t>("slot");
             const auto type = p.device();
             const auto fn = p.num<std::uint16_t>("function");
             mb::AttachDevice out{.vm_id = vm,
                                  .device = {.slot = slot, .type = type, .function = fn}};
             if (p.more()) {
                 out.vni = p.num<std::uint32_t>("VNI");
                 out.nic_id = p.num<std::uint64_t>("NIC id");
                 out.mac = p.mac_address();
             }
             return out;
         },
         3},
    Verb{"detach-device", 6,
         [](Args& p) -> mb::Body {
             const auto vm = p.num<std::uint64_t>("VM id");
             const auto slot = p.num<std::uint8_t>("slot");
             const auto type = p.device();
             const auto fn = p.num<std::uint16_t>("function");
             const auto timeout = p.num<std::uint16_t>("timeout");
             const auto pol = p.detach_policy();
             return mb::DetachDevice{.vm_id = vm,
                                     .device = {.slot = slot, .type = type, .function = fn},
                                     .timeout_s = timeout,
                                     .policy = pol};
         }},
    Verb{"create-volume", 3,
         [](Args& p) -> mb::Body {
             const auto vol = p.num<std::uint64_t>("volume id");
             const auto owner = p.num<std::uint64_t>("owner VM id");
             const auto size = p.num<std::uint32_t>("size");
             mb::CreateVolume out{.volume_id = vol, .owner_vm = owner, .size_gib = size};
             if (p.more()) {
                 out.image_store = p.num<std::uint16_t>("image store");
                 out.image_name = p.image();
             }
             return out;
         },
         2},
    Verb{"delete-volume", 1,
         [](Args& p) -> mb::Body {
             return mb::DeleteVolume{.volume_id = p.num<std::uint64_t>("volume id")};
         }},
    // An optional guest interface (mailbox v4's ATTACH_VOLUME field):
    // virtio-blk, nvme, nvme-tcp or iscsi; without one the role picks
    // (virtio-blk).
    Verb{"attach-volume", 4,
         [](Args& p) -> mb::Body {
             const auto vol = p.num<std::uint64_t>("volume id");
             const auto vm = p.num<std::uint64_t>("VM id");
             const auto dev = device_ref(p, mb::DeviceType::blk_fn);
             mb::AttachVolume out{.volume_id = vol, .vm_id = vm, .device = dev};
             if (p.more()) {
                 out.interface = p.volume_interface();
             }
             return out;
         },
         1},
    Verb{"detach-volume", 6,
         [](Args& p) -> mb::Body {
             const auto vol = p.num<std::uint64_t>("volume id");
             const auto vm = p.num<std::uint64_t>("VM id");
             const auto dev = device_ref(p, mb::DeviceType::blk_fn);
             const auto timeout = p.num<std::uint16_t>("timeout");
             const auto pol = p.detach_policy();
             return mb::DetachVolume{
                 .volume_id = vol, .vm_id = vm, .device = dev, .timeout_s = timeout, .policy = pol};
         }},
    Verb{"withdraw-detach", 4,
         [](Args& p) -> mb::Body {
             const auto vol = p.num<std::uint64_t>("volume id");
             const auto vm = p.num<std::uint64_t>("VM id");
             const auto dev = device_ref(p, mb::DeviceType::blk_fn);
             return mb::WithdrawDetach{.volume_id = vol, .vm_id = vm, .device = dev};
         }},
    Verb{"rewrap-volume", 3,
         [](Args& p) -> mb::Body {
             const auto vol = p.num<std::uint64_t>("volume id");
             const auto from = p.num<std::uint64_t>("from VM id");
             const auto to = p.num<std::uint64_t>("to VM id");
             return mb::RewrapVolume{.volume_id = vol, .from_vm = from, .to_vm = to};
         }},
    Verb{"convert-volume", 5,
         [](Args& p) -> mb::Body {
             const auto local = p.num<std::uint64_t>("local volume id");
             const auto owner = p.num<std::uint64_t>("owner VM id");
             const auto network = p.num<std::uint64_t>("network volume id");
             const auto dir = p.direction();
             const auto pace = p.num<std::uint32_t>("MiB/s");
             return mb::ConvertVolume{.local_volume_id = local,
                                      .owner_vm = owner,
                                      .network_volume_id = network,
                                      .direction = dir,
                                      .mib_per_s = pace};
         }},
    Verb{"create-network", 1,
         [](Args& p) -> mb::Body { return mb::CreateNetwork{.vni = p.num<std::uint32_t>("VNI")}; }},
    Verb{"delete-network", 1,
         [](Args& p) -> mb::Body { return mb::DeleteNetwork{.vni = p.num<std::uint32_t>("VNI")}; }},
};

// Parses arguments into a command body; `args` excludes the verb. Nothing
// (not an error) for a verb that is not a command.
auto command(std::string_view verb, std::span<const std::string_view> args)
    -> std::expected<std::optional<mb::Body>, std::string> {
    const auto* v = std::ranges::find(verbs, verb, &Verb::name);
    if (v == verbs.end()) {
        return std::optional<mb::Body>{};
    }
    const bool repeated = v->repeat_args != 0 && args.size() > v->args &&
                          (args.size() - v->args) % v->repeat_args == 0;
    if (args.size() != v->args && args.size() != v->args + v->optional_args && !repeated) {
        return std::unexpected(std::string{verb} + ": wrong number of arguments");
    }
    if (verb == "destroy-vm" && args.size() == 2 && args[1] != "persist") {
        return std::unexpected("destroy-vm: second argument must be 'persist'");
    }
    Args p{args};
    auto body = v->parse(p);
    if (!p.error().empty()) {
        return std::unexpected(p.error());
    }
    return std::optional<mb::Body>{std::move(body)};
}

auto validate(const mb::Body& body) -> std::expected<void, std::string> {
    // Round-trip through the strict decoder hull uses, so a script typo
    // (VNI 0, a bad timeout) fails here with a message instead of as a
    // `malformed` outcome from hull.
    const auto bytes = mb::encode_body(body);
    mb::Message msg{};
    msg.header.type = mb::type_of(body);
    msg.header.body_len = static_cast<std::uint16_t>(bytes.size());
    msg.header.key_id = 1;
    msg.header.server_id = 1;
    if (bytes.size() > msg.body.size()) {
        return std::unexpected("command body too long");
    }
    std::ranges::copy(bytes, msg.body.begin());
    auto decoded = mb::decode_body(msg);
    if (!decoded) {
        return std::unexpected(std::string{"invalid command: "} + mb::to_string(decoded.error()));
    }
    return {};
}

// A file's SHA-256, or nullopt if it cannot be read.
auto sha256_of_file(const std::string& path) -> std::optional<proto::ImageDigest> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        return std::nullopt;
    }
    std::array<char, 64 * 1024> buf{};
    while (in.read(buf.data(), buf.size()) || in.gcount() > 0) {
        if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(in.gcount())) != 1) {
            return std::nullopt;
        }
    }
    proto::ImageDigest out{};
    unsigned len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(out.data()), &len) != 1 ||
        len != out.size()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

// The storage CA's answer to a role's certificate request
// (issue-role-certificate): a leaf for the CSR's key with its subject and
// every extension it asks for (the role's server URI and IP SANs), signed
// by the CA, then the CA itself, both DER. harbor's stand-in for the
// controller's storage CA; the role checks what comes back
// (tls/role_identity.hpp) as it checks the real one's.
auto sign_role_csr(std::span<const std::byte> csr_der, const std::string& ca_path,
                   const std::string& key_path, std::uint64_t lifetime_s, std::uint64_t serial)
    -> std::expected<std::vector<std::byte>, std::string> {
    const auto slurp = [](const std::string& path) -> std::optional<std::string> {
        std::ifstream in{path, std::ios::binary};
        if (!in) {
            return std::nullopt;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        return ss.str();
    };
    const auto ca_pem = slurp(ca_path);
    const auto key_pem = slurp(key_path);
    if (!ca_pem || !key_pem) {
        return std::unexpected("cannot read " + (ca_pem ? key_path : ca_path));
    }
    const auto bio = [](const std::string& text) {
        return std::unique_ptr<BIO, decltype(&BIO_free)>{
            BIO_new_mem_buf(text.data(), static_cast<int>(text.size())), &BIO_free};
    };
    const std::unique_ptr<X509, decltype(&X509_free)> ca{
        PEM_read_bio_X509(bio(*ca_pem).get(), nullptr, nullptr, nullptr), &X509_free};
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ca_key{
        PEM_read_bio_PrivateKey(bio(*key_pem).get(), nullptr, nullptr, nullptr), &EVP_PKEY_free};
    const auto* p = reinterpret_cast<const unsigned char*>(csr_der.data());
    const std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> req{
        d2i_X509_REQ(nullptr, &p, static_cast<long>(csr_der.size())), &X509_REQ_free};
    ERR_clear_error();
    if (!ca || !ca_key) {
        return std::unexpected("the storage CA or its key does not parse");
    }
    if (!req) {
        return std::unexpected("the CSR does not parse");
    }
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pub{X509_REQ_get_pubkey(req.get()),
                                                                  &EVP_PKEY_free};
    if (!pub || X509_REQ_verify(req.get(), pub.get()) != 1) {
        ERR_clear_error();
        return std::unexpected("the CSR's signature does not verify");
    }
    const std::unique_ptr<X509, decltype(&X509_free)> leaf{X509_new(), &X509_free};
    bool ok =
        leaf && X509_set_version(leaf.get(), X509_VERSION_3) == 1 &&
        ASN1_INTEGER_set_uint64(X509_get_serialNumber(leaf.get()), serial) == 1 &&
        X509_set_subject_name(leaf.get(), X509_REQ_get_subject_name(req.get())) == 1 &&
        X509_set_issuer_name(leaf.get(), X509_get_subject_name(ca.get())) == 1 &&
        X509_set_pubkey(leaf.get(), pub.get()) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(leaf.get()), -60) != nullptr &&
        X509_gmtime_adj(X509_getm_notAfter(leaf.get()), static_cast<long>(lifetime_s)) != nullptr;
    if (ok) {
        const std::unique_ptr<STACK_OF(X509_EXTENSION), void (*)(STACK_OF(X509_EXTENSION)*)> exts{
            X509_REQ_get_extensions(req.get()), [](STACK_OF(X509_EXTENSION) * e) {
                sk_X509_EXTENSION_pop_free(e, X509_EXTENSION_free);
            }};
        for (int i = 0; ok && exts && i < sk_X509_EXTENSION_num(exts.get()); ++i) {
            ok = X509_add_ext(leaf.get(), sk_X509_EXTENSION_value(exts.get(), i), -1) == 1;
        }
    }
    ok = ok && X509_sign(leaf.get(), ca_key.get(), EVP_sha256()) > 0;
    if (!ok) {
        ERR_clear_error();
        return std::unexpected("could not make the leaf");
    }
    std::vector<std::byte> chain;
    for (X509* c : {leaf.get(), ca.get()}) {
        const int n = i2d_X509(c, nullptr);
        if (n <= 0) {
            return std::unexpected("could not encode the chain");
        }
        const auto at = chain.size();
        chain.resize(at + static_cast<std::size_t>(n));
        auto* out = reinterpret_cast<unsigned char*>(chain.data() + at);
        (void)i2d_X509(c, &out);
    }
    return chain;
}

auto parse_line(std::string_view line) -> std::expected<std::optional<Action>, std::string> {
    const auto words = split(line);
    if (words.empty()) {
        return std::optional<Action>{};
    }
    const auto verb = words[0];
    const auto args = std::span{words}.subspan(1);
    if (verb == "expect") {
        if (args.size() != 1) {
            return std::unexpected("expect: want one status");
        }
        auto s = value_of(status_names, args[0]);
        if (!s) {
            return std::unexpected("expect: unknown status " + std::string{args[0]});
        }
        return std::optional<Action>{ExpectOutcome{.status = *s}};
    }
    if (verb == "wait") {
        if (args.size() != 1) {
            return std::unexpected("wait: want one report kind");
        }
        auto k = value_of(kind_names, args[0]);
        if (!k) {
            return std::unexpected("wait: unknown report kind " + std::string{args[0]});
        }
        return std::optional<Action>{WaitReport{.kind = *k}};
    }
    if (verb == "sleep") {
        if (args.size() != 1) {
            return std::unexpected("sleep: want MS");
        }
        auto ms = number<std::uint32_t>(args[0], "sleep MS");
        if (!ms) {
            return std::unexpected(ms.error());
        }
        return std::optional<Action>{SleepFor{.duration = std::chrono::milliseconds{*ms}}};
    }
    if (verb == "wait-file") {
        if (args.size() != 1) {
            return std::unexpected("wait-file: want PATH");
        }
        return std::optional<Action>{WaitFile{.path = std::string{args[0]}}};
    }
    if (verb == "map-update") {
        if (args.size() < 2) {
            return std::unexpected(
                "map-update: want VNI VERSION "
                "[NIC,MAC,VTEP[,GUEST_IP ...][,nocheck][,sg][,subnet=ID] ...]");
        }
        auto vni = number<std::uint32_t>(args[0], "VNI");
        auto version = number<std::uint64_t>(args[1], "mapping version");
        if (!vni) {
            return std::unexpected(vni.error());
        }
        if (!version) {
            return std::unexpected(version.error());
        }
        SendMapUpdate m{
            .vni = *vni, .map_version = *version, .entries = {}, .ipv4 = {}, .ipv6 = {}};
        for (const auto e : args.subspan(2)) {
            if (auto ok = add_map_entry(e, m); !ok) {
                return std::unexpected(ok.error());
            }
        }
        // The frame's canonical order; duplicates are left for the encoder
        // to refuse.
        std::ranges::sort(m.entries, {}, &proto::MapEntry::nic_id);
        std::ranges::sort(m.ipv4, std::ranges::lexicographical_compare, &proto::GuestIpv4::address);
        std::ranges::sort(m.ipv6, std::ranges::lexicographical_compare, &proto::GuestIpv6::address);
        return std::optional<Action>{std::move(m)};
    }
    if (verb == "group-policy") {
        constexpr std::size_t multicast_args = 8;
        if (args.size() < 3) {
            return std::unexpected("group-policy: want VNI VERSION drop|multicast|subnets ...");
        }
        auto vni = number<std::uint32_t>(args[0], "VNI");
        auto version = number<std::uint64_t>(args[1], "policy version");
        if (!vni) {
            return std::unexpected(vni.error());
        }
        if (!version) {
            return std::unexpected(version.error());
        }
        SendGroupPolicy g{.vni = *vni, .policy_version = *version};
        if (args[2] == "drop" && args.size() == 3) {
            return std::optional<Action>{g};
        }
        if (args[2] == "subnets") {
            auto subnets = subnet_group_limits(args.subspan(3));
            if (!subnets) {
                return std::unexpected(subnets.error());
            }
            g.per_subnet = true;
            g.subnets = std::move(*subnets);
            return std::optional<Action>{std::move(g)};
        }
        if (args[2] != "multicast" ||
            (args.size() != multicast_args && args.size() != multicast_args + 1)) {
            return std::unexpected(
                "group-policy: want VNI VERSION drop, or VNI VERSION multicast RATE_FRAMES "
                "BURST_FRAMES RATE_BYTES BURST_BYTES MAX_REMOTE_VTEPS [MAX_GROUPS_PER_NIC]");
        }
        g.mode = proto::GroupMode::multicast;
        auto rate_frames = number<std::uint32_t>(args[3], "frame rate");
        auto burst_frames = number<std::uint32_t>(args[4], "frame burst");
        auto rate_bytes = number<std::uint64_t>(args[5], "byte rate");
        auto burst_bytes = number<std::uint64_t>(args[6], "byte burst");
        auto vteps = number<std::uint32_t>(args[7], "flood-list cap");
        for (const auto* r : {&rate_frames, &burst_frames, &vteps}) {
            if (!*r) {
                return std::unexpected(r->error());
            }
        }
        for (const auto* r : {&rate_bytes, &burst_bytes}) {
            if (!*r) {
                return std::unexpected(r->error());
            }
        }
        g.rate_frames = *rate_frames;
        g.burst_frames = *burst_frames;
        g.rate_bytes = *rate_bytes;
        g.burst_bytes = *burst_bytes;
        g.max_remote_vteps = *vteps;
        if (args.size() == multicast_args + 1) {
            auto groups = number<std::uint16_t>(args[multicast_args], "group cap");
            if (!groups) {
                return std::unexpected(groups.error());
            }
            g.max_groups_per_nic = *groups;
        }
        return std::optional<Action>{g};
    }
    if (verb == "group-members") {
        auto m = group_members(args);
        if (!m) {
            return std::unexpected(m.error());
        }
        return std::optional<Action>{std::move(*m)};
    }
    if (verb == "security-policy") {
        auto m = security_policy(args);
        if (!m) {
            return std::unexpected(m.error());
        }
        return std::optional<Action>{std::move(*m)};
    }
    if (verb == "instance-metadata") {
        auto m = instance_metadata(args);
        if (!m) {
            return std::unexpected(m.error());
        }
        return std::optional<Action>{std::move(*m)};
    }
    if (verb == "vpc-config") {
        auto c = vpc_config(args);
        if (!c) {
            return std::unexpected(c.error());
        }
        return std::optional<Action>{std::move(*c)};
    }
    if (verb == "issue-credential") {
        if (args.size() > 2) {
            return std::unexpected("issue-credential: want [LIFETIME_S [CELL]]");
        }
        IssueCredential a;
        if (!args.empty()) {
            auto lifetime = number<std::uint64_t>(args[0], "lifetime");
            if (!lifetime || *lifetime == 0) {
                return std::unexpected(lifetime ? "issue-credential: lifetime must be non-zero"
                                                : lifetime.error());
            }
            a.lifetime_s = *lifetime;
        }
        if (args.size() == 2) {
            auto cell = number<std::uint32_t>(args[1], "cell");
            if (!cell) {
                return std::unexpected(cell.error());
            }
            a.cell_id = *cell;
        }
        return std::optional<Action>{a};
    }
    if (verb == "issue-role-certificate") {
        if (args.size() < 2 || args.size() > 3) {
            return std::unexpected("issue-role-certificate: want CA_PEM CA_KEY_PEM [LIFETIME_S]");
        }
        IssueRoleCertificate a{.ca_path = std::string{args[0]}, .key_path = std::string{args[1]}};
        if (args.size() == 3) {
            auto lifetime = number<std::uint64_t>(args[2], "lifetime");
            if (!lifetime || *lifetime == 0) {
                return std::unexpected(lifetime
                                           ? "issue-role-certificate: lifetime must be non-zero"
                                           : lifetime.error());
            }
            a.lifetime_s = *lifetime;
        }
        return std::optional<Action>{std::move(a)};
    }
    if (verb == "frame-notice") {
        if (args.size() != 4) {
            return std::unexpected("frame-notice: want KIND SCOPE SEQUENCE FILE");
        }
        SendFrameNotice a;
        if (args[0] == "vpc_stream") {
            a.kind = proto::FrameKind::vpc_stream;
        } else if (args[0] == "edge_mapping") {
            a.kind = proto::FrameKind::edge_mapping;
        } else if (args[0] == "security_policy") {
            a.kind = proto::FrameKind::security_policy;
        } else {
            return std::unexpected(
                "frame-notice: KIND is vpc_stream, edge_mapping or "
                "security_policy");
        }
        auto scope = number<std::uint32_t>(args[1], "scope");
        auto sequence = number<std::uint64_t>(args[2], "sequence");
        if (!scope) {
            return std::unexpected(scope.error());
        }
        if (!sequence || *sequence == 0) {
            return std::unexpected(sequence ? "frame-notice: sequence must be non-zero"
                                            : sequence.error());
        }
        a.scope = *scope;
        a.sequence = *sequence;
        a.path = std::string{args[3]};
        return std::optional<Action>{std::move(a)};
    }
    if (verb == "boot-image" || verb == "card-image") {
        const auto kind =
            verb == "boot-image" ? proto::HostImageKind::hull : proto::HostImageKind::card;
        const bool hull = kind == proto::HostImageKind::hull;
        if (args.size() != 3 && (!hull || args.size() != 4)) {
            return std::unexpected(std::string{verb} +
                                   (hull ? ": want ASSIGNMENT_VERSION IMAGE_VERSION FILE [PROFILE]"
                                         : ": want ASSIGNMENT_VERSION IMAGE_VERSION FILE"));
        }
        auto assignment = number<std::uint64_t>(args[0], "assignment version");
        auto image = number<std::uint64_t>(args[1], "image version");
        if (!assignment || *assignment == 0) {
            return std::unexpected(assignment
                                       ? std::string{verb} + ": assignment version must be non-zero"
                                       : assignment.error());
        }
        if (!image || *image == 0) {
            return std::unexpected(image ? std::string{verb} + ": image version must be non-zero"
                                         : image.error());
        }
        return std::optional<Action>{
            SendBootImage{.assignment_version = *assignment,
                          .image_version = *image,
                          .path = std::string{args[2]},
                          .kind = kind,
                          .profile = args.size() == 4 ? std::string{args[3]} : std::string{}}};
    }
    if (verb == "power-policy") {
        if (args.size() != 2 && args.size() != 3) {
            return std::unexpected("power-policy: want VERSION TIER [FILE]");
        }
        auto version = number<std::uint64_t>(args[0], "policy version");
        auto tier = number<std::uint8_t>(args[1], "tier");
        if (!version || *version == 0) {
            return std::unexpected(version ? "power-policy: version must be non-zero"
                                           : version.error());
        }
        if (!tier || *tier > proto::max_power_tier) {
            return std::unexpected(tier ? "power-policy: tier is 0 to 3" : tier.error());
        }
        return std::optional<Action>{
            SendPowerPolicy{.policy_version = *version,
                            .tier = *tier,
                            .keep = args.size() == 3 ? std::string{args[2]} : std::string{}}};
    }
    if (verb == "decommission") {
        if (args.size() != 1) {
            return std::unexpected("decommission: want SEQ");
        }
        auto seq = number<std::uint64_t>(args[0], "decommission seq");
        if (!seq || *seq == 0) {
            return std::unexpected(seq ? "decommission: seq must be non-zero" : seq.error());
        }
        return std::optional<Action>{SendDecommission{.seq = *seq}};
    }
    if (verb == "card-placement") {
        constexpr std::string_view want =
            "card-placement: want VERSION combined CONTROL | split CONTROL DATA";
        const bool split = args.size() == 4 && args[1] == "split";
        const bool combined = args.size() == 3 && args[1] == "combined";
        if (!split && !combined) {
            return std::unexpected(std::string{want});
        }
        auto version = number<std::uint64_t>(args[0], "card-placement version");
        if (!version || *version == 0) {
            return std::unexpected(version ? "card-placement: version must be non-zero"
                                           : version.error());
        }
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i].size() > proto::identity_text_size) {
                return std::unexpected("card-placement: a serial is at most 32 characters");
            }
        }
        return std::optional<Action>{
            SendCardPlacement{.placement_version = *version,
                              .placement = split ? proto::CardPlacementKind::split
                                                 : proto::CardPlacementKind::combined,
                              .control_serial = std::string{args[2]},
                              .data_serial = split ? std::string{args[3]} : std::string{}}};
    }
    if (verb == "service-vm-layout") {
        if (args.size() != 2) {
            return std::unexpected("service-vm-layout: want GENERATION FILE");
        }
        auto generation = number<std::uint64_t>(args[0], "service-vm-layout generation");
        if (!generation || *generation == 0) {
            return std::unexpected(generation ? "service-vm-layout: generation must be non-zero"
                                              : generation.error());
        }
        return std::optional<Action>{
            SendServiceVmLayout{.generation = *generation, .path = std::string{args[1]}}};
    }
    if (verb == "helm-group") {
        if (args.size() != 2) {
            return std::unexpected("helm-group: want VERSION GUESTS");
        }
        auto version = number<std::uint64_t>(args[0], "helm-group version");
        auto guests = number<std::uint8_t>(args[1], "helm-group guests");
        if (!version || !guests) {
            return std::unexpected(!version ? version.error() : guests.error());
        }
        if (*version == 0 || *guests == 0 || *guests > proto::max_helm_guests) {
            return std::unexpected("helm-group: a non-zero version and 1 to 3 guests");
        }
        return std::optional<Action>{SendHelmGroup{.group_version = *version, .guests = *guests}};
    }
    if (verb == "wait-helm-group") {
        if (args.size() != 1) {
            return std::unexpected("wait-helm-group: want GUESTS");
        }
        auto guests = number<std::uint8_t>(args[0], "wait-helm-group guests");
        if (!guests) {
            return std::unexpected(guests.error());
        }
        if (*guests == 0 || *guests > proto::max_helm_guests) {
            return std::unexpected("wait-helm-group: 1 to 3 guests");
        }
        return std::optional<Action>{WaitHelmGroup{.guests = *guests}};
    }
    if (verb == "host-power") {
        const bool force = args.size() == 2 && args[1] == "force";
        if (args.empty() || args.size() > 2 || (args.size() == 2 && !force)) {
            return std::unexpected("host-power: want on|off|cycle|hold [force]");
        }
        using A = proto::HostPowerAction;
        std::optional<A> action;
        for (const auto& [name, a] : {std::pair{"on", A::on}, std::pair{"off", A::off},
                                      std::pair{"cycle", A::cycle}, std::pair{"hold", A::hold}}) {
            if (args[0] == name) {
                action = a;
            }
        }
        if (!action) {
            return std::unexpected("host-power: want on|off|cycle|hold [force]");
        }
        return std::optional<Action>{SendHostPower{.action = *action, .force = force}};
    }
    if (verb == "wait-reconnect") {
        if (!args.empty()) {
            return std::unexpected("wait-reconnect takes nothing");
        }
        return std::optional<Action>{WaitReconnect{}};
    }
    if (verb == "credential-revocations") {
        if (args.size() < 2) {
            return std::unexpected(
                "credential-revocations: want CELL VERSION [SERIAL,NOT_AFTER ...]");
        }
        auto cell = number<std::uint32_t>(args[0], "cell");
        auto version = number<std::uint64_t>(args[1], "list version");
        if (!cell) {
            return std::unexpected(cell.error());
        }
        if (!version) {
            return std::unexpected(version.error());
        }
        SendRevocations a{.cell_id = *cell, .list_version = *version, .entries = {}};
        for (const auto e : args.subspan(2)) {
            const auto comma = e.find(',');
            if (comma == std::string_view::npos) {
                return std::unexpected("credential-revocations: entries are SERIAL,NOT_AFTER");
            }
            auto serial = number<std::uint64_t>(e.substr(0, comma), "serial");
            auto not_after = number<std::uint64_t>(e.substr(comma + 1), "not_after");
            if (!serial) {
                return std::unexpected(serial.error());
            }
            if (!not_after) {
                return std::unexpected(not_after.error());
            }
            a.entries.push_back({.serial = *serial, .not_after = *not_after});
        }
        std::ranges::sort(a.entries, {}, &proto::Revocation::serial);
        return std::optional<Action>{std::move(a)};
    }
    if (verb == "edge-mapping") {
        auto m = edge_mapping(args);
        if (!m) {
            return std::unexpected(m.error());
        }
        return std::optional<Action>{std::move(*m)};
    }
    if (verb == "tunnel-peers") {
        if (args.size() < 2) {
            return std::unexpected("tunnel-peers: want VTEP VERSION [PEER_VTEP,KEY[,edge] ...]");
        }
        auto v = vtep(args[0]);
        auto version = number<std::uint64_t>(args[1], "peer set version");
        if (!v) {
            return std::unexpected(v.error());
        }
        if (!version) {
            return std::unexpected(version.error());
        }
        SendTunnelPeers t{.vtep = *v, .peers_version = *version, .peers = {}};
        for (const auto p : args.subspan(2)) {
            auto peer = tunnel_peer(p);
            if (!peer) {
                return std::unexpected(peer.error());
            }
            t.peers.push_back(*peer);
        }
        std::ranges::sort(t.peers, {}, &proto::TunnelPeer::vtep);
        return std::optional<Action>{std::move(t)};
    }
    auto body = command(verb, args);
    if (!body) {
        return std::unexpected(body.error());
    }
    if (!body->has_value()) {
        return std::unexpected("unknown action " + std::string{verb});
    }
    if (auto ok = validate(**body); !ok) {
        return std::unexpected(std::string{verb} + ": " + ok.error());
    }
    return std::optional<Action>{SendCommand{.body = std::move(**body)}};
}

auto to_string(const proto::Report& report) -> std::string {
    std::ostringstream os;
    os << "report seq=" << report.report_seq
       << " kind=" << name_of(kind_names, proto::report_kind(report.body));
    std::visit(
        [&os]<typename T>(const T& b) {
            if constexpr (std::is_same_v<T, proto::Inventory>) {
                os << " boot=0x" << std::hex << b.boot_id << std::dec
                   << " last_command_seq=" << b.last_command_seq << " cores=" << b.cores_free << "/"
                   << b.cores_total << " pages_1g=" << b.pages_1g_free << "/" << b.pages_1g_total
                   << " functions=" << b.functions.size() << " vms=" << b.vms.size()
                   << " volumes=" << b.volumes.size() << " networks=" << b.networks.size();
            } else if constexpr (std::is_same_v<T, proto::CommandOutcome>) {
                os << " in_reply_to=" << b.in_reply_to << " command=0x" << std::hex << b.command
                   << std::dec << " status=" << name_of(status_names, b.status)
                   << " payload=" << b.payload.size();
            } else if constexpr (std::is_same_v<T, proto::PoolStateChange>) {
                os << " slot=" << int{b.slot} << " fn=" << b.function
                   << " from=" << static_cast<int>(b.from) << " to=" << static_cast<int>(b.to)
                   << " vm=" << b.owner_vm;
            } else if constexpr (std::is_same_v<T, proto::VmExitedReport>) {
                os << " vm=" << b.vm_id << " exit_status=" << b.exit_status
                   << " reason=" << static_cast<int>(b.reason);
            } else if constexpr (std::is_same_v<T, proto::MapApplied>) {
                os << " vni=" << b.vni << " version=" << b.map_version;
            } else if constexpr (std::is_same_v<T, proto::GroupUsage>) {
                os << " entries=" << b.entries.size();
                for (const auto& e : b.entries) {
                    os << " [slot=" << int{e.slot} << " nic=0x" << std::hex << e.nic_id << std::dec
                       << " attachment=" << e.attachment << (e.detached ? " detached" : "")
                       << " frames=" << e.frames << " replicas_remote=" << e.replicas_remote
                       << " replica_bytes_remote=" << e.replica_bytes_remote << "]";
                }
            } else if constexpr (std::is_same_v<T, proto::SecurityUsage>) {
                os << " entries=" << b.entries.size();
                for (const auto& e : b.entries) {
                    os << " [slot=" << int{e.slot} << " nic=0x" << std::hex << e.nic_id << std::dec
                       << " attachment=" << e.attachment << (e.detached ? " detached" : "")
                       << " allowed_out=" << e.allowed_out << " allowed_in=" << e.allowed_in
                       << " drop_out_rule=" << e.drop_out_rule << " drop_in_rule=" << e.drop_in_rule
                       << " drop_no_group=" << e.drop_no_group
                       << " drop_flow_limit=" << e.drop_flow_limit
                       << " drop_flow_budget=" << e.drop_flow_budget
                       << " flows_evicted=" << e.flows_evicted << " flows_in_use=" << e.flows_in_use
                       << "]";
                }
            } else if constexpr (std::is_same_v<T, proto::HostFaultReport>) {
                os << " code=" << static_cast<int>(b.code) << " slot=" << int{b.slot}
                   << " detail=0x" << std::hex << b.detail << std::dec;
            } else if constexpr (std::is_same_v<T, proto::ReplicaStatus>) {
                os << " entries=" << b.entries.size();
                for (const auto& e : b.entries) {
                    os << " [volume=" << e.volume_id << " epoch=" << e.epoch
                       << " role=" << static_cast<int>(e.role)
                       << " state=" << static_cast<int>(e.state) << " seq=" << e.last_seq
                       << " commit=" << e.commit_seq << "]";
                }
            } else if constexpr (std::is_same_v<T, proto::VolumeFault>) {
                os << " volume=" << b.volume_id << " epoch=" << b.epoch
                   << " fault=" << static_cast<int>(b.kind) << " suspect=" << b.suspect;
            } else if constexpr (std::is_same_v<T, proto::AttachmentStatus>) {
                os << " attachment=" << b.attachment_id << " volume=" << b.volume_id
                   << " generation=" << b.generation << " state=" << static_cast<int>(b.state)
                   << " in_flight=" << b.in_flight;
            } else if constexpr (std::is_same_v<T, proto::DemotionConfirmed>) {
                os << " volume=" << b.volume_id << " epoch=" << b.epoch
                   << " last_seq=" << b.last_seq;
            } else if constexpr (std::is_same_v<T, proto::OpOutcome>) {
                os << " volume=" << b.volume_id << " op=" << b.op_id
                   << " kind=" << static_cast<int>(b.kind)
                   << " status=" << static_cast<int>(b.status) << " detail=" << b.detail;
            } else if constexpr (std::is_same_v<T, proto::Enrollment>) {
                os << " kem=0x" << std::hex << b.kem << std::dec;
            } else if constexpr (std::is_same_v<T, proto::CredentialRequest>) {
                os << " slot=" << int{b.slot} << " key_epoch=" << b.key_epoch;
            } else if constexpr (std::is_same_v<T, proto::CertRequest>) {
                os << " slot=" << int{b.slot} << " role=" << static_cast<int>(b.role)
                   << " csr=" << b.csr.size();
            } else if constexpr (std::is_same_v<T, proto::GroupMembership>) {
                os << " slot=" << int{b.slot} << " joins=" << b.entries.size();
            } else if constexpr (std::is_same_v<T, proto::GroupStatus>) {
                os << " slot=" << int{b.slot} << " entries=" << b.entries.size();
                for (const auto& e : b.entries) {
                    os << " [volume=" << e.volume_id << " group=" << e.group_id
                       << " epoch=" << e.epoch << " term=" << e.term
                       << " state=" << static_cast<int>(e.state) << " commit=" << e.commit_index
                       << "]";
                }
            } else if constexpr (std::is_same_v<T, proto::Capacity>) {
                os << " slot=" << int{b.slot} << " link_mbps=" << b.link_mbps
                   << " drives=" << b.drives.size();
                for (const auto& d : b.drives) {
                    os << " [drive=" << int{d.drive} << " state=" << static_cast<int>(d.state)
                       << " capacity=" << d.capacity_bytes << " allocated=" << d.allocated_bytes
                       << "]";
                }
            } else if constexpr (std::is_same_v<T, proto::GroupFault>) {
                os << " volume=" << b.volume_id << " group=" << b.group_id
                   << " fault=" << static_cast<int>(b.kind) << " suspect=" << b.suspect;
            } else if constexpr (std::is_same_v<T, proto::ConversionProgress>) {
                os << " local=" << b.local_volume_id << " network=" << b.network_volume_id
                   << " direction=" << static_cast<int>(b.direction)
                   << " state=" << static_cast<int>(b.state)
                   << " failure=" << static_cast<int>(b.failure) << " bytes=" << b.done_bytes << "/"
                   << b.total_bytes;
            } else if constexpr (std::is_same_v<T, proto::ColdStart>) {
                os << " boot_source=" << static_cast<int>(b.boot_source)
                   << " waited_ms=" << b.waited_ms << " flags=" << int{b.flags}
                   << " store_faults=" << b.store_faults << " standing=" << b.standing.size();
                for (const auto& e : b.standing) {
                    os << " [vm=" << e.vm_id << " result=" << static_cast<int>(e.result)
                       << " attempts=" << e.attempts << "]";
                }
            } else if constexpr (std::is_same_v<T, proto::BootCache>) {
                os << " standing_generation=" << b.standing_generation
                   << " policy_version=" << b.policy_version << " store_free=" << b.store_free_bytes
                   << "/" << b.store_total_bytes;
            } else if constexpr (std::is_same_v<T, proto::HardwareIdentity>) {
                os << " board=" << proto::identity_text_view(b.board_serial)
                   << " firmware=" << proto::identity_text_view(b.firmware)
                   << " profile=" << static_cast<int>(b.profile) << " flags=" << int{b.flags}
                   << " cpus=" << b.cpu_count << " memory=" << b.memory_bytes
                   << " slots=" << b.slots.size() << " drives=" << b.drives.size()
                   << " block_interfaces=0x" << std::hex << int{b.block_interfaces} << std::dec;
                if (b.key_custody) {
                    os << " key_custody=" << static_cast<int>(*b.key_custody)
                       << " guest_flags=" << int{b.guest_flags};
                }
                for (const auto& c : b.cards) {
                    os << " card=" << proto::identity_text_view(c.serial)
                       << ":use=" << static_cast<int>(c.use)
                       << ",slot=" << (c.slot ? static_cast<int>(*c.slot) : 0)
                       << ",mode=" << static_cast<int>(c.mode)
                       << ",restriction=" << static_cast<int>(c.restriction)
                       << ",flags=" << int{c.flags};
                }
            } else if constexpr (std::is_same_v<T, proto::HostFirmwareReport>) {
                os << " model=" << static_cast<int>(b.model)
                   << " state=" << static_cast<int>(b.state);
                for (const auto& n : b.names) {
                    os << " attribute=" << proto::identity_text_view(n);
                }
            } else if constexpr (std::is_same_v<T, proto::HelmGroupStatus>) {
                os << " group_version=" << b.group_version << " epoch=" << b.epoch
                   << " failovers=" << b.failovers << " active=" << int{b.active}
                   << " change=" << static_cast<int>(b.change);
                for (const auto& g : b.guests) {
                    os << " guest=" << int{g.id} << ":state=" << static_cast<int>(g.state)
                       << ",restarts=" << g.restarts;
                }
                for (const auto& r : b.boards) {
                    os << " board=" << static_cast<int>(r.board) << ":restarts=" << r.restarts;
                }
            } else if constexpr (std::is_same_v<T, proto::CardStatus>) {
                os << " running=" << static_cast<int>(b.running_slot)
                   << " fallback=" << (b.fallback_slot ? static_cast<int>(*b.fallback_slot) : 0)
                   << " uptime=" << b.uptime_s << " emmc=" << int{b.emmc_life_a} << "/"
                   << int{b.emmc_life_b} << "/" << int{b.emmc_pre_eol};
                for (const auto& r : b.roles) {
                    os << " role=" << static_cast<int>(r.role) << ":restarts=" << r.restarts
                       << ",memory=" << r.memory_bytes << "/" << r.memory_limit;
                }
                for (const auto& t : b.temperatures) {
                    os << " sensor=" << static_cast<int>(t.sensor) << ":" << t.decidegrees;
                }
                for (const auto l : b.core_loads) {
                    os << " load=" << l;
                }
            } else if constexpr (std::is_same_v<T, proto::DecommissionProgress>) {
                os << " step=" << static_cast<int>(b.step);
                if (b.result) {
                    os << " result=" << static_cast<int>(*b.result) << " slot=" << int{b.slot}
                       << " drive=" << proto::identity_text_view(b.drive_serial);
                }
            } else if constexpr (std::is_same_v<T, proto::EdgeApplied>) {
                os << " slot=" << int{b.slot} << " epoch=" << b.epoch
                   << " snapshot=" << b.snapshot_id << " applied=" << b.applied_sequence
                   << " entries=" << b.entries << "/" << b.capacity << " gap=" << b.gap
                   << " overflow=" << b.overflow;
            } else if constexpr (std::is_same_v<T, proto::EdgeUsage>) {
                os << " slot=" << int{b.slot} << " epoch=" << b.epoch
                   << " entries=" << b.entries.size();
            } else if constexpr (std::is_same_v<T, proto::NatUsage>) {
                os << " slot=" << int{b.slot} << " epoch=" << b.epoch;
                for (const auto& e : b.entries) {
                    os << " gateway=" << e.gateway_id << ":blocks=" << e.blocks_held
                       << ",flows=" << e.flows_in_use << ",busiest=" << e.busiest_ports
                       << ",drop_ports=" << e.drop_nat_ports
                       << ",drop_protocol=" << e.drop_nat_protocol << ",pressure=" << e.pressure;
                }
            } else if constexpr (std::is_same_v<T, proto::StreamStatus>) {
                const auto& r = b.role;
                os << " slot=" << int{b.slot} << " page=" << b.page << "/" << b.pages
                   << " bulk=" << r.bulk_up << " nics=" << r.nic_entries.use << "/"
                   << r.nic_entries.budget << " held=" << r.held_deltas.use << "/"
                   << r.held_deltas.budget << " refused=" << r.refused
                   << " over_budget=" << r.over_budget << " pending=" << r.pending_notices
                   << " fallbacks=" << r.bulk_fallbacks << " bulk_bytes=" << r.bulk_bytes
                   << " bulk_ms=" << r.bulk_fetch_ms << " bulk_failures=" << r.bulk_failures;
                for (const auto& v : b.vnis) {
                    os << " vni=" << v.vni << ":inc=" << v.incarnation << ",seq=" << v.sequence
                       << ",flags=" << int{v.flags} << ",hold_ms=" << v.oldest_hold_ms;
                }
            } else if constexpr (std::is_same_v<T, proto::ServiceVmStateReport>) {
                const auto end = std::ranges::find(b.network, '\0');
                os << " service=" << proto::to_string(b.service)
                   << " state=" << static_cast<int>(b.state) << " restarts=" << b.restarts
                   << " drives=" << int{b.drives} << " split=" << int{b.split}
                   << " cpus=" << int{b.cpus} << " memory_mib=" << b.memory_mib
                   << " network=" << std::string_view{b.network.begin(), end};
            } else if constexpr (std::is_same_v<T, proto::DriveSanitizedReport>) {
                if (b.direct) {
                    os << " direct slot=" << int{b.slot};
                } else {
                    os << " service=" << proto::to_string(b.service);
                }
                os << " result=" << static_cast<int>(b.result) << " action=" << int{b.action}
                   << " serial=" << proto::identity_text_view(b.serial);
            } else {
                static_assert(std::is_same_v<T, proto::SnapshotProgress>);
                os << " volume=" << b.volume_id << " cut=" << b.cut_id
                   << " state=" << static_cast<int>(b.state) << " chunks=" << b.chunks_done << "/"
                   << b.chunks_total;
            }
        },
        report.body);
    return os.str();
}

// ---- TestController -------------------------------------------------------

TestController::TestController(ControllerOptions options, Signer signer, tls::Context ctx)
    : _options{std::move(options)}, _signer{std::move(signer)}, _ctx{std::move(ctx)} {}

auto TestController::create(ControllerOptions options, Signer signer)
    -> std::expected<TestController, std::string> {
    if (options.server_id == 0) {
        return std::unexpected("server id must be non-zero");
    }
    if (options.key_id == proto::no_key_id) {
        return std::unexpected("key id must be non-zero");
    }
    options.tls.role = tls::Role::server;
    auto ctx = tls::Context::create(options.tls);
    if (!ctx) {
        return std::unexpected(std::string{"TLS configuration: "} + tls::to_string(ctx.error()));
    }
    return TestController{std::move(options), std::move(signer), std::move(*ctx)};
}

auto TestController::send(proto::RecordType type, std::span<const std::byte> payload)
    -> std::expected<void, std::string> {
    if (!_stream) {
        return std::unexpected("not connected");
    }
    auto rec = proto::encode_record(type, payload);
    if (!rec) {
        return std::unexpected(std::string{"framing: "} + proto::to_string(rec.error()));
    }
    if (auto ok = _stream->write_all(*rec, tls::Clock::now() + _options.timeout); !ok) {
        return std::unexpected(std::string{"send: "} + tls::to_string(ok.error()));
    }
    return {};
}

auto TestController::handle(const proto::Record& rec)
    -> std::expected<std::optional<proto::Report>, std::string> {
    switch (rec.type) {
        case proto::RecordType::hello: {
            auto hello = proto::decode_hello(rec.payload);
            if (!hello) {
                return std::unexpected(std::string{"hello: "} + proto::to_string(hello.error()));
            }
            if (hello->server_id != _options.server_id) {
                return std::unexpected("hello from server " + std::to_string(hello->server_id) +
                                       ", expected " + std::to_string(_options.server_id));
            }
            if (hello->boot_id != _boot_id) {
                _boot_id = hello->boot_id;  // a new boot: its sequence restarts
                _last_report_seq = 0;
            }
            return std::optional<proto::Report>{};
        }
        case proto::RecordType::report: {
            if (_boot_id == 0) {
                return std::unexpected("report before hello");
            }
            auto report = proto::decode_report(rec.payload);
            if (!report) {
                return std::unexpected(std::string{"report: "} + proto::to_string(report.error()));
            }
            if (report->server_id != _options.server_id) {
                return std::unexpected("report from another server");
            }
            auto ack = proto::encode_report_ack(
                {.server_id = _options.server_id, .report_seq = report->report_seq});
            if (auto ok = send(proto::RecordType::report_ack, *ack); !ok) {
                return std::unexpected(ok.error());
            }
            if (report->report_seq <= _last_report_seq) {
                return std::optional<proto::Report>{};  // a replay we already have
            }
            _last_report_seq = report->report_seq;
            if (const auto* inv = std::get_if<proto::Inventory>(&report->body)) {
                _inventory = *inv;
                // Commands resume after the last one hull accepted.
                _next_seq = std::max(_next_seq, inv->last_command_seq + 1);
            }
            if (_options.on_report) {
                _options.on_report(*report);
            }
            return std::optional<proto::Report>{std::move(*report)};
        }
        case proto::RecordType::envelope:
        case proto::RecordType::map_update:
        case proto::RecordType::group_policy:
        case proto::RecordType::report_ack:
        case proto::RecordType::tunnel_peers:
        case proto::RecordType::replica_config:
        case proto::RecordType::volume_op:
        case proto::RecordType::volume_key:
        case proto::RecordType::lease_grant:
        case proto::RecordType::role_certificate:
        case proto::RecordType::image_key:
        case proto::RecordType::vpc_config:
        case proto::RecordType::group_members:
        case proto::RecordType::instance_metadata:
        case proto::RecordType::volume_layout:
        case proto::RecordType::self_test:
        case proto::RecordType::security_policy:
        case proto::RecordType::edge_mapping:
        case proto::RecordType::host_power:
        case proto::RecordType::decommission:
        case proto::RecordType::standing_set:
        case proto::RecordType::power_policy:
        case proto::RecordType::boot_image:
        case proto::RecordType::card_placement:
        case proto::RecordType::host_firmware_apply:
        case proto::RecordType::helm_group:
        case proto::RecordType::vtep_credential:
        case proto::RecordType::credential_revocations:
        case proto::RecordType::rotate_vtep_key:
        case proto::RecordType::cell_key_certificate:
        case proto::RecordType::cell_key_revocations:
        case proto::RecordType::vpc_stream:
        case proto::RecordType::frame_notice:
        case proto::RecordType::edge_group:
        case proto::RecordType::service_vm_layout:
            break;
    }
    return std::unexpected("helm sent a controller-only record");
}

auto TestController::pump(const std::function<bool(const proto::Report&)>& done)
    -> std::expected<proto::Report, std::string> {
    auto r = pump_until(done, tls::Clock::now() + _options.timeout);
    if (!r) {
        return std::unexpected(r.error());
    }
    if (!r->has_value()) {
        return std::unexpected("timed out");
    }
    return std::move(**r);
}

auto TestController::pump_until(const std::function<bool(const proto::Report&)>& done,
                                tls::Clock::time_point deadline)
    -> std::expected<std::optional<proto::Report>, std::string> {
    if (auto it = std::ranges::find_if(_backlog, done); it != _backlog.end()) {
        auto r = std::move(*it);
        _backlog.erase(it);
        return r;
    }
    if (!_stream) {
        return std::unexpected("not connected");
    }
    std::array<std::byte, 16 * 1024> buf{};
    while (tls::Clock::now() < deadline) {
        for (;;) {
            auto rec = _decoder.next();
            if (!rec) {
                return std::unexpected(std::string{"stream: "} + proto::to_string(rec.error()));
            }
            if (!rec->has_value()) {
                break;
            }
            auto report = handle(**rec);
            if (!report) {
                return std::unexpected(report.error());
            }
            if (report->has_value()) {
                if (done(**report)) {
                    return std::move(**report);
                }
                _backlog.push_back(std::move(**report));
            }
        }
        if (!_stream->pending()) {
            const auto left =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - tls::Clock::now());
            pollfd p{.fd = _stream->fd(), .events = POLLIN, .revents = 0};
            (void)poll(&p, 1, static_cast<int>(std::clamp<std::int64_t>(left.count(), 0, 1000)));
        }
        auto got = _stream->read_some(buf);
        if (!got) {
            return std::unexpected(std::string{"connection: "} + tls::to_string(got.error()));
        }
        _decoder.feed(std::span{buf}.first(*got));
    }
    return std::optional<proto::Report>{};
}

auto TestController::accept(tls::Listener& listener) -> std::expected<void, std::string> {
    const auto deadline = tls::Clock::now() + _options.timeout;
    auto fd = listener.accept_fd(deadline);
    if (!fd) {
        return std::unexpected(std::string{"accept: "} + tls::to_string(fd.error()));
    }
    auto stream = tls::Stream::accept(_ctx, *fd, deadline);
    if (!stream) {
        return std::unexpected(std::string{"handshake: "} + tls::to_string(stream.error()));
    }
    _stream = std::move(*stream);
    _decoder = proto::RecordDecoder{};
    _backlog.clear();
    auto inv = pump(
        [](const proto::Report& r) { return std::holds_alternative<proto::Inventory>(r.body); });
    if (!inv) {
        return std::unexpected("registration: " + inv.error());
    }
    return {};
}

auto TestController::run(const Action& action) -> std::expected<void, std::string> {
    return std::visit(
        [this]<typename T>(const T& a) -> std::expected<void, std::string> {
            if constexpr (std::is_same_v<T, SendCommand>) {
                const auto seq = _next_seq;
                auto env = _signer.envelope(_options.server_id, _options.key_id, seq, a.body);
                if (!env) {
                    return std::unexpected("could not sign the command");
                }
                if (auto ok = send(proto::RecordType::envelope, *env); !ok) {
                    return ok;
                }
                _last_command_seq = seq;
                _last_command_sent = tls::Clock::now();
                ++_next_seq;
                return {};
            } else if constexpr (std::is_same_v<T, SendMapUpdate>) {
                const proto::MapUpdate m{.server_id = _options.server_id,
                                         .key_id = _options.key_id,
                                         .vni = a.vni,
                                         .map_version = a.map_version,
                                         .entries = a.entries,
                                         .ipv4 = a.ipv4,
                                         .ipv6 = a.ipv6,
                                         .signature = {}};
                auto frame = _signer.map_update(m);
                if (!frame) {
                    return std::unexpected("could not encode or sign the mapping update");
                }
                return send(proto::RecordType::map_update, *frame);
            } else if constexpr (std::is_same_v<T, SendGroupPolicy>) {
                const proto::GroupPolicy g{.server_id = _options.server_id,
                                           .key_id = _options.key_id,
                                           .vni = a.vni,
                                           .mode = a.mode,
                                           .policy_version = a.policy_version,
                                           .rate_frames = a.rate_frames,
                                           .burst_frames = a.burst_frames,
                                           .rate_bytes = a.rate_bytes,
                                           .burst_bytes = a.burst_bytes,
                                           .max_remote_vteps = a.max_remote_vteps,
                                           .max_groups_per_nic = a.max_groups_per_nic,
                                           .signature = {},
                                           .format = a.per_subnet
                                                         ? proto::group_policy_version_subnets
                                                         : proto::group_policy_version,
                                           .subnets = a.subnets};
                auto frame = _signer.group_policy(g);
                if (!frame) {
                    return std::unexpected("could not encode or sign the group policy");
                }
                return send(proto::RecordType::group_policy, *frame);
            } else if constexpr (std::is_same_v<T, SendVpcConfig>) {
                auto c = a.config;
                c.server_id = _options.server_id;
                c.key_id = _options.key_id;
                auto frame = _signer.vpc_config(c);
                if (!frame) {
                    return std::unexpected("could not encode or sign the VPC config");
                }
                return send(proto::RecordType::vpc_config, *frame);
            } else if constexpr (std::is_same_v<T, SendGroupMembers>) {
                auto m = a.members;
                m.server_id = _options.server_id;
                m.key_id = _options.key_id;
                auto frame = _signer.group_members(m);
                if (!frame) {
                    return std::unexpected("could not encode or sign the group members");
                }
                return send(proto::RecordType::group_members, *frame);
            } else if constexpr (std::is_same_v<T, SendSecurityPolicy>) {
                auto m = a.policy;
                m.server_id = _options.server_id;
                m.key_id = _options.key_id;
                auto frame = _signer.security_policy(m);
                if (!frame) {
                    return std::unexpected("could not encode or sign the security policy");
                }
                return send(proto::RecordType::security_policy, *frame);
            } else if constexpr (std::is_same_v<T, SendEdgeMapping>) {
                auto m = a.mapping;
                m.server_id = _options.server_id;
                m.key_id = _options.key_id;
                auto frame = _signer.edge_mapping(m);
                if (!frame) {
                    return std::unexpected("could not encode or sign the edge mapping");
                }
                return send(proto::RecordType::edge_mapping, *frame);
            } else if constexpr (std::is_same_v<T, SendInstanceMetadata>) {
                auto m = a.metadata;
                m.server_id = _options.server_id;
                m.key_id = _options.key_id;
                auto frame = _signer.instance_metadata(m);
                if (!frame) {
                    return std::unexpected("could not encode or sign the instance metadata");
                }
                return send(proto::RecordType::instance_metadata, *frame);
            } else if constexpr (std::is_same_v<T, SendTunnelPeers>) {
                const proto::TunnelPeers t{.server_id = _options.server_id,
                                           .key_id = _options.key_id,
                                           .vtep = a.vtep,
                                           .peers_version = a.peers_version,
                                           .peers = a.peers,
                                           .signature = {}};
                auto frame = _signer.tunnel_peers(t);
                if (!frame) {
                    return std::unexpected("could not encode or sign the tunnel peer set");
                }
                return send(proto::RecordType::tunnel_peers, *frame);
            } else if constexpr (std::is_same_v<T, IssueCredential>) {
                auto r = pump([](const proto::Report& rep) {
                    return std::holds_alternative<proto::CredentialRequest>(rep.body);
                });
                if (!r) {
                    return std::unexpected("issue-credential: " + r.error());
                }
                const auto& req = std::get<proto::CredentialRequest>(r->body);
                const auto now = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
                const proto::VtepCredential c{
                    .key_id = _options.key_id,
                    .server_id = _options.server_id,
                    .cell_id = a.cell_id,
                    .modes = proto::tunnel_mode_bit(proto::TunnelMode::wireguard),
                    .slot = req.slot,
                    .key_epoch = static_cast<std::uint16_t>(req.key_epoch),
                    .vtep = req.vtep,
                    .public_key = req.public_key,
                    .not_before = now,
                    .not_after = now + a.lifetime_s,
                    .serial = _next_serial,
                    .signature = {}};
                auto frame = _signer.vtep_credential(c);
                if (!frame) {
                    return std::unexpected("could not encode or sign the VTEP credential");
                }
                ++_next_serial;
                return send(proto::RecordType::vtep_credential, *frame);
            } else if constexpr (std::is_same_v<T, IssueRoleCertificate>) {
                auto r = pump([](const proto::Report& rep) {
                    return std::holds_alternative<proto::CertRequest>(rep.body);
                });
                if (!r) {
                    return std::unexpected("issue-role-certificate: " + r.error());
                }
                const auto& req = std::get<proto::CertRequest>(r->body);
                auto chain =
                    sign_role_csr(req.csr, a.ca_path, a.key_path, a.lifetime_s, _next_serial);
                if (!chain) {
                    return std::unexpected("issue-role-certificate: " + chain.error());
                }
                ++_next_serial;
                const proto::RoleCertificate c{
                    .server_id = _options.server_id, .slot = req.slot, .chain = std::move(*chain)};
                auto frame = proto::encode_role_certificate(c);
                if (!frame) {
                    return std::unexpected("could not encode the role certificate");
                }
                return send(proto::RecordType::role_certificate, *frame);
            } else if constexpr (std::is_same_v<T, SendRevocations>) {
                const proto::CredentialRevocations l{.key_id = _options.key_id,
                                                     .cell_id = a.cell_id,
                                                     .list_version = a.list_version,
                                                     .entries = a.entries,
                                                     .signature = {}};
                auto frame = _signer.credential_revocations(l);
                if (!frame) {
                    return std::unexpected("could not encode or sign the revocation list");
                }
                return send(proto::RecordType::credential_revocations, *frame);
            } else if constexpr (std::is_same_v<T, SendFrameNotice>) {
                std::ifstream in{a.path, std::ios::binary};
                if (!in) {
                    return std::unexpected("frame-notice: cannot read " + a.path);
                }
                std::vector<std::byte> frame;
                for (char c = 0; in.get(c);) {
                    frame.push_back(static_cast<std::byte>(c));
                }
                proto::FrameNoticeRecord rec{
                    .server_id = _options.server_id,
                    .notice = {.kind = a.kind,
                               .vni_or_scope = a.scope,
                               .sequence_or_version = a.sequence,
                               .size = static_cast<std::uint32_t>(
                                   std::min<std::size_t>(frame.size(), UINT32_MAX)),
                               .sha256 = {}}};
                unsigned len = 0;
                static_cast<void>(
                    EVP_Digest(frame.data(), frame.size(),
                               reinterpret_cast<unsigned char*>(rec.notice.sha256.data()), &len,
                               EVP_sha256(), nullptr));
                auto payload = proto::encode_frame_notice_record(rec);
                if (!payload) {
                    return std::unexpected(std::string{"frame-notice: "} +
                                           proto::to_string(payload.error()));
                }
                if (_frame_store != nullptr) {
                    static_cast<void>(_frame_store->put(std::move(frame)));
                }
                return send(proto::RecordType::frame_notice, *payload);
            } else if constexpr (std::is_same_v<T, SendBootImage>) {
                std::ifstream in{a.path, std::ios::binary};
                if (!in) {
                    return std::unexpected("boot-image: cannot read " + a.path);
                }
                std::vector<std::byte> image;
                for (char c = 0; in.get(c);) {
                    image.push_back(static_cast<std::byte>(c));
                }
                proto::BootImage b{.key_id = _options.key_id,
                                   .server_id = _options.server_id,
                                   .assignment_version = a.assignment_version,
                                   .image = {.key_id = _options.key_id,
                                             .image_version = a.image_version,
                                             .size = image.size(),
                                             .kind = a.kind,
                                             .digest = {},
                                             .signature = {}},
                                   .signature = {}};
                if (!a.profile.empty()) {
                    b.profile_sha256 = sha256_of_file(a.profile);
                    if (!b.profile_sha256) {
                        return std::unexpected("boot-image: cannot read " + a.profile);
                    }
                }
                unsigned len = 0;
                static_cast<void>(
                    EVP_Digest(image.data(), image.size(),
                               reinterpret_cast<unsigned char*>(b.image.digest.data()), &len,
                               EVP_sha256(), nullptr));
                auto frame = _signer.boot_image(b);
                if (!frame) {
                    return std::unexpected("boot-image: could not encode or sign " + a.path);
                }
                return send(proto::RecordType::boot_image, *frame);
            } else if constexpr (std::is_same_v<T, SendPowerPolicy>) {
                proto::PowerPolicy p{.server_id = _options.server_id,
                                     .key_id = _options.key_id,
                                     .policy_version = a.policy_version,
                                     .tier = a.tier,
                                     .tier_delay_s = proto::default_tier_delays_s.at(a.tier)};
                if (!a.keep.empty()) {
                    auto digest = sha256_of_file(a.keep);
                    if (!digest) {
                        return std::unexpected("power-policy: cannot read " + a.keep);
                    }
                    p.keep_image = *digest;
                }
                auto frame = proto::encode_power_policy(p);
                if (!frame) {
                    return std::unexpected("power-policy: could not encode the policy");
                }
                auto sig = _signer.sign(proto::power_policy_signed_bytes(*frame));
                if (!sig) {
                    return std::unexpected("power-policy: could not sign the policy");
                }
                std::ranges::copy(*sig, frame->begin() + proto::power_policy_signed_size);
                return send(proto::RecordType::power_policy, *frame);
            } else if constexpr (std::is_same_v<T, SendDecommission>) {
                auto frame = proto::encode_decommission(proto::Decommission{
                    .key_id = _options.key_id, .server_id = _options.server_id, .seq = a.seq});
                if (!frame) {
                    return std::unexpected("decommission: could not encode the frame");
                }
                const auto signed_size = proto::host_lifecycle_signed_bytes(*frame).size();
                auto sig = _signer.sign(std::span{*frame}.first(signed_size));
                if (!sig) {
                    return std::unexpected("decommission: could not sign the frame");
                }
                std::ranges::copy(*sig, frame->begin() + static_cast<std::ptrdiff_t>(signed_size));
                return send(proto::RecordType::decommission, *frame);
            } else if constexpr (std::is_same_v<T, SendCardPlacement>) {
                proto::CardPlacement p;
                p.key_id = _options.key_id;
                p.server_id = _options.server_id;
                p.placement_version = a.placement_version;
                p.placement = a.placement;
                p.control_serial = proto::identity_text(a.control_serial);
                p.data_serial = proto::identity_text(a.data_serial);
                auto frame = proto::encode_card_placement(p);
                if (!frame) {
                    return std::unexpected("card-placement: could not encode the record");
                }
                auto sig = _signer.sign(proto::card_placement_signed_bytes(*frame));
                if (!sig) {
                    return std::unexpected("card-placement: could not sign the record");
                }
                proto::set_card_placement_signature(*frame, *sig);
                return send(proto::RecordType::card_placement, *frame);
            } else if constexpr (std::is_same_v<T, SendServiceVmLayout>) {
                std::ifstream in{a.path, std::ios::binary};
                if (!in) {
                    return std::unexpected("service-vm-layout: cannot read " + a.path);
                }
                std::ostringstream lines;
                lines << in.rdbuf();
                auto frame = proto::encode_service_vm_layout(
                    proto::ServiceVmLayout{.key_id = _options.key_id,
                                           .server_id = _options.server_id,
                                           .generation = a.generation,
                                           .layout = lines.str(),
                                           .signature = {}});
                if (!frame) {
                    return std::unexpected("service-vm-layout: " + a.path + ": " +
                                           proto::to_string(frame.error()));
                }
                auto sig = _signer.sign(proto::service_vm_layout_signed_bytes(*frame));
                if (!sig) {
                    return std::unexpected("service-vm-layout: could not sign the record");
                }
                proto::set_service_vm_layout_signature(*frame, *sig);
                return send(proto::RecordType::service_vm_layout, *frame);
            } else if constexpr (std::is_same_v<T, SendHelmGroup>) {
                auto frame =
                    proto::encode_helm_group(proto::HelmGroup{.key_id = _options.key_id,
                                                              .server_id = _options.server_id,
                                                              .group_version = a.group_version,
                                                              .guests = a.guests,
                                                              .flags = 0,
                                                              .standby_image = {},
                                                              .signature = {}});
                if (!frame) {
                    return std::unexpected("helm-group: could not encode the record");
                }
                auto sig = _signer.sign(proto::helm_group_signed_bytes(*frame));
                if (!sig) {
                    return std::unexpected("helm-group: could not sign the record");
                }
                proto::set_helm_group_signature(*frame, *sig);
                return send(proto::RecordType::helm_group, *frame);
            } else if constexpr (std::is_same_v<T, WaitHelmGroup>) {
                auto r = pump([want = a.guests](const proto::Report& rep) {
                    const auto* s = std::get_if<proto::HelmGroupStatus>(&rep.body);
                    if (s == nullptr || s->guests.size() != want) {
                        return false;
                    }
                    const auto active = std::ranges::count(s->guests, proto::HelmGuestState::active,
                                                           &proto::HelmGuest::state);
                    const auto standby = std::ranges::count(
                        s->guests, proto::HelmGuestState::standby, &proto::HelmGuest::state);
                    return active == 1 && standby + 1 == static_cast<std::ptrdiff_t>(want);
                });
                if (!r) {
                    return std::unexpected("wait-helm-group " + std::to_string(a.guests) + ": " +
                                           r.error());
                }
                return {};
            } else if constexpr (std::is_same_v<T, SendHostPower>) {
                // In the command sequence: helm claims it like an envelope.
                const auto seq = _next_seq;
                auto frame =
                    proto::encode_host_power(proto::HostPower{.key_id = _options.key_id,
                                                              .server_id = _options.server_id,
                                                              .seq = seq,
                                                              .action = a.action,
                                                              .force = a.force,
                                                              .signature = {}});
                if (!frame) {
                    return std::unexpected("host-power: could not encode the frame");
                }
                const auto signed_size = proto::host_lifecycle_signed_bytes(*frame).size();
                auto sig = _signer.sign(std::span{*frame}.first(signed_size));
                if (!sig) {
                    return std::unexpected("host-power: could not sign the frame");
                }
                std::ranges::copy(*sig, frame->begin() + static_cast<std::ptrdiff_t>(signed_size));
                if (auto ok = send(proto::RecordType::host_power, *frame); !ok) {
                    return ok;
                }
                _last_command_seq = seq;
                _last_command_sent = tls::Clock::now();
                ++_next_seq;
                return {};
            } else if constexpr (std::is_same_v<T, WaitReconnect>) {
                if (_listener == nullptr) {
                    return std::unexpected("wait-reconnect: no listener");
                }
                // Served until helm's side closes it: an error here is the
                // drop being waited for.
                const auto deadline = tls::Clock::now() + _options.timeout;
                for (;;) {
                    auto r = pump_until(
                        [](const proto::Report&) { return false; },
                        std::min(deadline, tls::Clock::now() + std::chrono::milliseconds{250}));
                    if (!r) {
                        break;
                    }
                    if (tls::Clock::now() >= deadline) {
                        return std::unexpected("wait-reconnect: helm kept the link up");
                    }
                }
                _stream.reset();
                if (auto ok = accept(*_listener); !ok) {
                    return std::unexpected("wait-reconnect: " + ok.error());
                }
                return {};
            } else if constexpr (std::is_same_v<T, ExpectOutcome>) {
                if (_last_command_seq == 0) {
                    return std::unexpected("expect: no command sent yet");
                }
                const auto want_seq = _last_command_seq;
                auto r = pump([want_seq](const proto::Report& rep) {
                    const auto* o = std::get_if<proto::CommandOutcome>(&rep.body);
                    return o != nullptr && o->in_reply_to == want_seq;
                });
                if (!r) {
                    return std::unexpected("expect: " + r.error());
                }
                const auto got = std::get<proto::CommandOutcome>(r->body).status;
                _last_outcome =
                    LastOutcome{.seq = want_seq,
                                .status = got,
                                .round_trip = std::chrono::duration_cast<std::chrono::microseconds>(
                                    tls::Clock::now() - _last_command_sent)};
                if (got != a.status) {
                    return std::unexpected(
                        std::string{"expect: command "} + std::to_string(want_seq) + " got " +
                        name_of(status_names, got) + ", wanted " + name_of(status_names, a.status));
                }
                return {};
            } else if constexpr (std::is_same_v<T, SleepFor>) {
                auto r = pump_until([](const proto::Report&) { return false; },
                                    tls::Clock::now() + a.duration);
                if (!r) {
                    return std::unexpected("sleep: " + r.error());
                }
                return {};
            } else if constexpr (std::is_same_v<T, WaitFile>) {
                const auto deadline = tls::Clock::now() + _options.timeout;
                std::error_code ec;
                while (!std::filesystem::exists(a.path, ec)) {
                    if (tls::Clock::now() >= deadline) {
                        return std::unexpected("wait-file: " + a.path + " did not appear");
                    }
                    auto r = pump_until(
                        [](const proto::Report&) { return false; },
                        std::min(deadline, tls::Clock::now() + std::chrono::milliseconds{250}));
                    if (!r) {
                        // helm reconnects whenever its certificate is
                        // renewed (on PROVISIONED, task 13e), which can
                        // fall in any wait: take it back and keep waiting.
                        if (_listener == nullptr) {
                            return std::unexpected("wait-file: " + r.error());
                        }
                        _stream.reset();
                        if (auto ok = accept(*_listener); !ok) {
                            return std::unexpected("wait-file: after " + r.error() + ": " +
                                                   ok.error());
                        }
                        if (_options.on_reconnect) {
                            _options.on_reconnect(a.path);
                        }
                    }
                }
                return {};
            } else {
                auto r = pump([&a](const proto::Report& rep) {
                    return proto::report_kind(rep.body) == a.kind;
                });
                if (!r) {
                    return std::unexpected("wait: " + r.error());
                }
                return {};
            }
        },
        action);
}

}  // namespace ak::harbor
