// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ak-helm's configuration file: one directive per line, words separated by
// spaces or tabs, blank lines and text after '#' ignored. Numbers are
// decimal or 0x-prefixed hex. Words cannot contain spaces (no quoting).
//
//   server-id N                 this server's controller-assigned ID (non-zero).
//                               Optional with enroll: a fleet's shared image
//                               names no server, and helm learns its ID when
//                               it enrolls, from kythira metal, which finds
//                               the server its endorsement key is registered
//                               to (server-provisioning Requirement 2.5).
//                               helm keeps it in its sealed enrollment record
//                               and takes it from there on every later start
//   profile NAME                the board helm runs on: harbor (default),
//                               backplane, bluefield2, bluefield3
//                               (dpu-profiles Requirement 1) or kvm (a
//                               guest of hull's on a host without a card,
//                               helm-kvm-guests). A profile this build
//                               cannot run is refused
//   controller HOST:PORT        the controller, over helm's management NIC
//   controller-name NAME        its certificate's DNS name or IP (default HOST)
//   ca PATH                     PEM trust anchor for the controller's chain
//   cert PATH                   helm's certificate chain (PEM)
//   key PATH                    helm's private key (PEM)
//   enroll HOST:PORT            kythira metal's enrollment endpoint: helm
//                               then enrolls itself (server-provisioning
//                               Requirement 2), writing its TLS key to
//                               `key` and the certificate it is issued to
//                               `cert`, and renews it while it runs.
//                               Requires attestation and store. Optional:
//                               without, `cert` and `key` are provisioned
//                               by hand and helm adopts them as enrolled
//   enroll-name NAME            the endpoint's certificate name (default HOST)
//   enroll-ca PATH              PEM trust anchor for the endpoint (default ca)
//   attestation DIR             the software secure element's TPM half
//                               (attestation.hpp): the endorsement seed and
//                               attestation key, created 0700/0600
//   audit-log PATH              hash-chained audit log (created 0600)
//   master-key PATH|ephemeral   software secure element master key file
//                               (created 0600); `ephemeral` keeps a random
//                               key in memory only (throwaway harbor runs)
//   store PATH                  sealed store flash partition (a file here,
//                               created 0600; .kiro/specs/cold-start/
//                               Requirement 1); optional
//   store-size N                its size in bytes (default 1 MiB; a multiple
//                               of 4096, at least 16 KiB)
//   store-anchor PATH|ephemeral the software secure element's store key and
//                               monotonic counters (created 0600); required
//                               with store. With a store, helm records each
//                               relayed command's sequence number there
//                               (cold-start Requirement 6.3)
//   controller-keys ID:HEX;...  the controller's Ed25519 public keys, as hull's
//                               AK_HULL_CONTROLLER_KEYS; helm verifies signed
//                               records it acts on (power_policy, boot_image,
//                               host_power) with
//                               them. Optional: without, every such record is
//                               refused and the defaults apply
//   cell N                      this server's cell (kythira fleet-cells; 0
//                               for a deployment without cells). helm then
//                               accepts cell keys that a controller key
//                               certified for it, beside controller-keys.
//                               Optional: without, only controller-keys
//                               verify
//   image-keys ID:HEX;...       image signing public keys (same format) that
//                               hull images in the sealed store must verify
//                               under (cold-start Requirement 2.5); refused
//                               when ak-helm was built with
//                               AK_HELM_IMAGE_KEYS. Optional: without either,
//                               no image is stored or promoted
//   boot-function PATH          the boot function's disk image (a file here,
//                               rewritten before every host release; harbor's
//                               QEMU attaches it read-only). helm then boots
//                               hull from its sealed store: requires store
//                               (server-provisioning Requirement 4,
//                               cold-start Requirement 2). Optional: without,
//                               the host boots however it is configured
//   boot-layer PATH             the metal boot layer as an image store file
//                               (objstore/image_store_config.hpp), where an
//                               assigned image not in the store is fetched;
//                               requires boot-function or http-boot, or
//                               profile kvm (the helm disk's images).
//                               Optional: without, only stored images boot
//   boot-cache PATH             a rack boot cache as an image store file,
//                               asked before the boot layer; repeatable, in
//                               the order given. helm fetches an image's
//                               signed release, its manifest and then each
//                               chunk from the first store that serves it
//                               right (kythira fleet-cells task 9,
//                               helm/release_fetch.hpp); requires
//                               boot-function or http-boot, or profile kvm
//   image-store ID PATH         an object store that image volumes name by
//                               ID (1 to 65535), as an image store file
//                               (objstore/image_store_config.hpp) that
//                               helm reads at start, checked as the boot
//                               layer's is; repeatable, at most
//                               oar::max_image_stores. helm sends the
//                               table, with each file's CA certificates,
//                               to every blk role when its sideband comes
//                               up (storage-vm-nvme task 6d): a storage VM
//                               image carries no store settings or keys.
//                               Keep the files on helm's state partition,
//                               not in an image. Optional: without, a role
//                               has only the stores it was started with
//   host-start-timeout-ms N     how long hull's agent has to come up before
//                               helm reboots the host once onto another
//                               image (default 120000 with a mailbox; with
//                               none hull cannot be heard, so the timeout
//                               is off unless given; cold-start 2.4)
//   mailbox SOCKET              serve the mailbox function to hull over
//                               vfio-user on SOCKET (harbor: the L1 QEMU's
//                               vfio-user-pci client connects to it; helm
//                               task 8). Needs ak-helm built with
//                               libvfio-user. Profile harbor only.
//                               Optional: without, every command the
//                               router relays fails to post
//   mailbox-link IFNAME         carry the mailbox as Ethernet frames on
//                               IFNAME, the representor of the host's
//                               mailbox function (dpu-profiles Requirement
//                               2; harbor: a veth or tap end). hull is told
//                               to use the Ethernet mailbox. Profiles
//                               harbor and bluefield2; not with mailbox
//   mailbox-virtnet PF          the mailbox-link is the representor of the
//                               BlueField-2's emulated virtio-net function
//                               PF: at start helm gives it the mailbox MAC
//                               (proto::mailbox_function_mac, `virtnet
//                               modify -p PF device -m MAC`), by which a
//                               hull with no mailbox line tells it from the
//                               guest NICs (host-model-profiles task 3).
//                               Without it hull falls back to the host
//                               port. Profile bluefield2, with mailbox-link
//                               and card-device
//   mailbox-vsock PORT          carry the mailbox as frames over a vsock
//                               stream to the host (CID 2) on PORT, hull's
//                               mailbox port (1024; helm-kvm-guests
//                               Requirement 4). helm sends heartbeats on
//                               it, takes the epoch from each hello and
//                               relays host_power cycle and off to hull.
//                               Required with profile kvm, and only there
//   http-boot IFNAME            boot the host by UEFI HTTP Boot from helm on
//                               IFNAME, the representor of the host port
//                               (dpu-profiles Requirement 4; harbor: a veth
//                               or tap end), in place of boot-function: helm
//                               answers DHCP for http-boot-mac only and
//                               serves the chosen UKI and provisioning
//                               frame until hull's first mailbox frame
//                               (helm/http_boot.hpp). helm gives IFNAME
//                               the link's server end, 10.255.255.1/30,
//                               and brings it up. Requires store and
//                               http-boot-mac; profiles harbor and
//                               bluefield2; not with boot-function
//   http-boot-mac MAC           the host port's MAC, aa:bb:cc:dd:ee:ff
//   card-device DEV             check the BlueField card through its mst
//                               device DEV on every card boot: DPU mode,
//                               crypto extensions, host restriction applied
//                               and read back (bluefield2-control-card
//                               Requirements 1 and 2; helm/card_checks.hpp).
//                               Profile bluefield2
//   card-facts PATH             harbor's stand-in for card-device: the card
//   card-restriction PATH       facts and the restriction as files the test
//                               writes (Requirement 9.4). Both together;
//                               profiles harbor and bluefield2; not with
//                               card-device
//   card-use combined|control   what this card does (default combined; the
//                               split placement's control card is control)
//   card-efivars DIR            the card's UEFI variables (efivarfs,
//                               /sys/firmware/efi/efivars): card_placement
//                               records set this card's part for its next
//                               boot there (bluefield2-control-card task 9).
//                               Optional: without, a kept placement takes
//                               effect only when set by hand
//   card-slots ESP_DIR          update the card's own image (task 6): the
//                               eMMC's partitions found by label under
//                               /sys/class/block, the ESP mounted at
//                               ESP_DIR to write a UKI. Requires
//                               card-efivars and store. Optional: without,
//                               card images are refused
//   card-watchdog DEV           pet the card's watchdog (task 8; the SBSA
//                               watchdog, /dev/watchdog0) from helm's loop
//   card-status EMMC_DIR        report card_status (task 8): loads, roles,
//                               temperatures and the eMMC's life from
//                               EMMC_DIR (/sys/block/mmcblk0/device)
//                               The four card- directives above need
//                               card-device or card-facts
//   split-sideband IFACE        the card port the split placement's direct
//                               cable joins (Requirement 7.4, task 12): when
//                               this card runs as the control card
//                               (AkPlacement control, read from
//                               card-efivars at start), every slot whose
//                               board init runs (no ARGV) opens its
//                               sideband there, to the data card's role,
//                               instead of at SOCKET. Profile bluefield2;
//                               needs card-efivars and sideband-key
//   sideband-key PATH           this card's static X25519 sideband key, 32
//                               bytes, made (0600) when missing. The data
//                               role's key is pinned in the sealed store
//                               as helm.sideband-pin.N when its first
//                               session opens and is forgotten when a new
//                               card_placement is kept
//   bmc-redfish HOST:PORT       the host's BMC, over Redfish (HTTPS), or
//   bmc-ipmi HOST:PORT          over IPMI with ipmitool: helm drives the
//                               host's power through it (dpu-profiles
//                               Requirement 3, helm/host_power.hpp) and,
//                               over Redfish, reads the host's BIOS
//                               (bluefield2-control-card Requirements 3.2
//                               and 3.5). One of the two; required on
//                               profile bluefield2. On profile kvm it
//                               is optional and only cycles or stops
//                               the host when hull does not answer a
//                               relayed host_power (helm-kvm-guests
//                               Requirement 9.3). No other profile.
//                               Requires store: the BMC's credentials live
//                               in the sealed store
//   bmc-ca PATH                 Redfish: verify the BMC's chain and name
//   bmc-pin sha256:HEX          Redfish: or match its certificate exactly
//                               (one of the two is required)
//   bmc-system PATH             Redfish: the ComputerSystem (default: the
//                               only one the BMC lists)
//   bmc-credentials PATH        a file of two lines, the BMC user and its
//                               password: when it exists at start, helm
//                               seals them into its store as
//                               helm.bmc-credentials and removes the file,
//                               so they rest only in the sealed store.
//                               Optional: without, or once removed, the
//                               stored credentials are used
//   bmc-timeout-ms N            each BMC exchange (default 20000)
//   host-firmware-http NAME     the R640 host firmware policy (bluefield2-
//   host-firmware-boot NAME     control-card Requirement 3.2,
//                               helm/host_firmware_policy.hpp): the card's
//                               PF0 as the BIOS names the HTTP boot
//                               interface (NIC.Slot.3-1-1) and the one
//                               UefiBootSeq entry allowed
//                               (NIC.HttpDevice.1-1). Both together;
//                               requires bmc-redfish. Optional: without,
//                               the host's BIOS is not checked
//   power-marker PATH           a file in a tmpfs whose absence means helm's
//                               own power returned (default
//                               /run/ak-helm/powered; cold-start Requirement 3.6)
//   board-serial TEXT           this board's serial, at most 32 printable
//                               characters: helm then reports the server's
//                               hardware identity (server-provisioning
//                               Requirement 6). Optional: without, none is
//                               reported
//   board-firmware TEXT         this board's firmware version, likewise
//                               (needs board-serial)
//   identity-file PATH          once helm knows its server ID (configured,
//                               or from its enrollment record), it writes
//                               it, and vtep if given, to PATH
//                               (common/identity_file.hpp) for the roles
//                               beside it to take with --identity
//                               (server-provisioning Requirement 2.7).
//                               Optional: without, none is written
//   vtep ADDR                   this board's underlay IPv6 address, for
//                               the identity file only (a host section
//                               line on a card). Optional
//   power-on-policy apply|skip  `apply` (default) waits out the power-on
//                               policy after helm's power returns; `skip`
//                               releases the host at once (a harbor run that
//                               is not testing cold start)
//   key-epochs PATH             helm's state file of tunnel key epochs
//                               (fleet-scale-networking Requirement 1;
//                               optional: without it a rotation lasts only
//                               until helm restarts)
//   slot N SOCKET ADDR PEER_ADDR EID PEER_EID ARGV...
//                               a data-plane slot: the board process to
//                               launch (ARGV, argv[0] an absolute path), the
//                               SOCK_SEQPACKET sideband socket it listens on
//                               once ready, and both ends' 7-bit bus
//                               addresses and MCTP EIDs (helm's first).
//                               On profile bluefield2 ARGV may be left out:
//                               the card's init (ak-card-init) runs the
//                               board in its own cgroup and restarts it,
//                               and the slot is link-ready while SOCKET
//                               exists
//                               On profile kvm SOCKET is vsock:PORT, the
//                               vsock port hull joins to that board
//                               (1025 + its place in hull.conf), and there
//                               is no ARGV: hull runs the board
//                               On profile bluefield2 SOCKET may be
//                               host-storage-vm:N, storage VM N of the
//                               host's hull.conf (1-8), with no ARGV: in
//                               the host_storage placement (storage-vm-nvme
//                               Requirement 19) its oar-blk runs in that VM
//                               and its sideband frames cross the host
//                               port (mailbox-link). Needs mailbox-link,
//                               card-efivars and a build with
//                               AK_HOST_STORAGE_VM. In any other placement
//                               the slot stays down
//   host ARGV...                the host process released after the slots
//                               (harbor: the L1 QEMU); not with a BMC
//   command-timeout-ms N        CommandRouter timeouts and sequencer timings,
//   release-timeout-ms N        each optional (their defaults otherwise)
//   clean-timeout-ms N
//   link-timeout-ms N
//   sideband-timeout-ms N       how long OarLink waits for each response
//   check-interval-ms N         how often lost links are looked for
//
// Required: server-id (unless enroll), controller, ca, cert, key,
// audit-log, master-key and at least one slot (none on profile bluefield2:
// a card may have no data-plane board of its own). Each directive appears once, except slot
// (once per slot number). The parser checks syntax and ranges; whether
// the files exist is found when they are opened.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "helm/oar_link.hpp"
#include "helm/power_sequencer.hpp"
#include "proto/provisioning.hpp"
#include "proto/report.hpp"

namespace ak::helm {

struct SlotEntry {
    LinkAddress address;
    ProcessSpec process;  // ready_path is the sideband socket
    // kvm: the sideband is this vsock port on the host, and hull runs the
    // board (process.argv is empty).
    std::optional<std::uint32_t> vsock_port;
    // bluefield2's host_storage placement: the storage VM of this number in
    // the host's hull.conf, whose sideband crosses the host port (process
    // is empty). Used only while the card runs as host-storage.
    std::optional<std::uint8_t> host_storage_vm;
};

struct HelmConfig {
    std::uint64_t server_id{0};  // 0: learned at enrollment (enroll)
    std::string controller_host;
    std::uint16_t controller_port{0};
    std::string controller_name;
    std::string enroll_host;  // empty: no enrollment endpoint
    std::uint16_t enroll_port{0};
    std::string enroll_name;
    std::filesystem::path enroll_ca;
    std::optional<std::filesystem::path> attestation;
    std::filesystem::path ca;
    std::filesystem::path cert;
    std::filesystem::path key;
    std::filesystem::path audit_log;
    std::optional<std::filesystem::path> master_key;  // nullopt: ephemeral
    std::optional<std::filesystem::path> store;       // nullopt: no sealed store
    std::uint64_t store_size{std::uint64_t{1} << 20};
    std::optional<std::filesystem::path> store_anchor;   // nullopt: ephemeral
    std::string controller_keys;                         // empty: none
    std::optional<std::uint32_t> cell_id;                // nullopt: no delegated keys
    std::string image_keys;                              // empty: none
    std::optional<std::filesystem::path> boot_function;  // nullopt: helm does not fill it
    std::optional<std::filesystem::path> boot_layer;     // nullopt: no fetches
    std::vector<std::filesystem::path> boot_caches;      // rack caches, asked first
    // image-store: the object stores image volumes name, by ID, each an
    // image store file outside any image (storage-vm-nvme task 6d).
    std::map<std::uint16_t, std::filesystem::path> image_stores;
    std::optional<std::chrono::milliseconds> host_start_timeout;
    proto::Profile profile{proto::Profile::harbor};
    std::optional<std::filesystem::path> mailbox;  // nullopt: no mailbox function
    std::optional<std::string> mailbox_link;       // nullopt: not the Ethernet mailbox
    std::optional<std::uint32_t> mailbox_vsock;    // kvm: hull's mailbox port on the host
    std::optional<std::uint32_t> mailbox_virtnet;  // the mailbox function's emulated PF
    std::optional<std::string> http_boot;          // nullopt: no HTTP Boot
    std::optional<std::array<std::uint8_t, 6>> http_boot_mac;
    std::optional<std::string> card_device;           // nullopt: no card tools
    std::optional<std::filesystem::path> card_facts;  // harbor's stand-in
    std::optional<std::filesystem::path> card_restriction;
    proto::CardUse card_use{proto::CardUse::combined};
    std::optional<std::filesystem::path> card_efivars;
    std::optional<std::filesystem::path> card_slots;  // the ESP's mount point
    std::optional<std::filesystem::path> card_watchdog;
    std::optional<std::filesystem::path> card_status;  // the eMMC's sysfs device
    std::optional<std::string> split_sideband;         // nullopt: no split placement
    std::optional<std::filesystem::path> sideband_key;
    // The host's BMC (bluefield2). nullopt: no BMC.
    enum class BmcProtocol : std::uint8_t {
        redfish,
        ipmi
    };
    std::optional<BmcProtocol> bmc_protocol;
    std::string bmc_host;
    std::uint16_t bmc_port{0};
    std::optional<std::filesystem::path> bmc_ca;
    std::optional<std::array<std::byte, 32>> bmc_pin;
    std::string bmc_system;  // empty: discover
    std::optional<std::filesystem::path> bmc_credentials;
    std::optional<std::chrono::milliseconds> bmc_timeout;
    std::string host_firmware_http;  // empty: no host firmware policy
    std::string host_firmware_boot;
    std::string board_serial;    // empty: no hardware identity reported
    std::string board_firmware;  // empty: none given
    std::filesystem::path power_marker{"/run/ak-helm/powered"};
    std::optional<std::filesystem::path> identity_file;  // nullopt: none written
    std::string vtep;                                    // empty: none given
    bool apply_power_policy{true};
    std::optional<std::filesystem::path> key_epochs;  // nullopt: in memory
    std::map<SlotNumber, SlotEntry> slots;
    std::vector<std::string> host_argv;  // empty: no host process

    std::optional<std::chrono::milliseconds> command_timeout;
    std::optional<std::chrono::milliseconds> release_timeout;
    std::optional<std::chrono::milliseconds> clean_timeout;
    std::optional<std::chrono::milliseconds> link_timeout;
    std::optional<std::chrono::milliseconds> sideband_timeout;
    std::optional<std::chrono::milliseconds> check_interval;
};

// Errors name the line ("line 4: ...") or the missing directive.
[[nodiscard]] auto parse_helm_config(std::string_view text)
    -> std::expected<HelmConfig, std::string>;

// A kvm host's helm guest: the image's generic helm.conf, then the
// model's lines from the model profile's helm section, which hull hands
// every guest as /etc/ak/helm.conf.d/model.conf (host-model-profiles
// task 6). A model line is a `slot` line: the guest's sidebands to the
// model's boards and service VMs. The fleet's and the host's directives
// (server-id, controller, keys, certificates) stay in the image, so a
// profile can neither move a guest to another controller nor take its
// keys. Errors in the model's lines say "model section line N: ...".
[[nodiscard]] auto parse_helm_config(std::string_view text, std::string_view model)
    -> std::expected<HelmConfig, std::string>;

// A card's helm with its host section too (server-provisioning
// Requirement 2.6): the image's helm.conf, the model's lines when there
// is a model section, then the host's own lines from the file ak-helm's
// --host names, on the card's state partition (/var/lib/ak/host.conf),
// outside the signed image. A host line is one of bmc-redfish, bmc-ipmi,
// bmc-pin, bmc-system, http-boot-mac, board-serial, board-firmware and vtep:
// values that differ from card to card and that kythira metal holds no
// record of yet. A trust anchor (ca, controller-keys, image-keys,
// bmc-ca), the controller, the enrollment endpoint and the server ID
// stay the image's or are learned at enrollment, so a host section can
// neither move helm to another controller nor give it another identity;
// the BMC pin it may carry only names which BMC certificate this card
// trusts for its own host. A directive in both the image and the host
// section is refused, as any directive given twice. Errors in its lines
// say "host section line N: ...".
[[nodiscard]] auto parse_helm_config(std::string_view text, std::optional<std::string_view> model,
                                     std::optional<std::string_view> host)
    -> std::expected<HelmConfig, std::string>;

// The model section's own check, as ak-model-profile and ak-image-sign
// run it before a profile is signed: only slot lines, each well formed,
// no slot twice. Whether a slot also appears in the image's helm.conf
// is only known when the guest merges the two. Errors say "line N: ...",
// N counted in the section.
[[nodiscard]] auto check_helm_model_section(std::string_view model)
    -> std::expected<void, std::string>;

// Where a helm guest finds the model section hull gives it, relative to
// its --config file's directory.
inline constexpr std::string_view helm_model_section_path = "helm.conf.d/model.conf";

// The card tool command that gives emulated virtio-net PF `pf` the
// mailbox MAC (mailbox-virtnet).
[[nodiscard]] auto mailbox_mac_command(std::uint32_t pf) -> std::vector<std::string>;

// The mailbox transport hull is told to open: Ethernet with mailbox-link,
// otherwise the profile's.
[[nodiscard]] auto mailbox_transport(const HelmConfig& config) -> proto::MailboxTransport;

}  // namespace ak::helm
