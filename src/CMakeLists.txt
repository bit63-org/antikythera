# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# ak_common: header-only wire helpers shared by every role.
add_library(ak_common INTERFACE)
add_library(ak::common ALIAS ak_common)
target_include_directories(ak_common INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
# ak/autoconf.hpp, for common/build_options.hpp.
target_link_libraries(ak_common INTERFACE ak::kconfig)

# ak_proto: header-only controller wire formats (Envelope, MapUpdate,
# Report, link records) and the signing test vectors. Depends only on ak_common so kythira's EC2
# module can include it directly (.kiro/specs/controller-interface/).
add_library(ak_proto INTERFACE)
add_library(ak::proto ALIAS ak_proto)
target_link_libraries(ak_proto INTERFACE ak::common)

# Userspace PCI drivers shared by hull and oar-net (helm-kvm-guests task
# 8b): VFIO device access and the minimal virtio-net driver, which carries
# hull's Ethernet mailbox on a BlueField-2 and oar-net's VfioVirtioUplink
# on a kvm host. The sources stay under hull/, where they started. Also
# hull's NVMe admin queue for service VM drives (hull-host-agent task 12)
# with the NVMe data decoders it shares with oar-blk's storage VM.
add_library(ak_host_pci
  hull/nvme_admin.cpp
  hull/vfio_device.cpp
  hull/vfio_pci_function.cpp
  hull/virtio_net_driver.cpp
  oar/blk/drive_health.cpp)
add_library(ak::host_pci ALIAS ak_host_pci)
target_link_libraries(ak_host_pci
  PUBLIC ak::common
  PRIVATE ak::warnings ak::hardening)

# oar-net: Geneve encapsulation, VTEP ingress policy and runtime, the
# WireGuard underlay and its controller peer sets, the controller mapping
# table, the VSwitch and the virtio-net function (network data plane).
add_library(ak_oar_net
  oar/net/dhcp4.cpp
  oar/net/dhcp6.cpp
  oar/net/geneve.cpp
  oar/net/igmp.cpp
  oar/net/mapping_table.cpp
  oar/net/metadata_http.cpp
  oar/net/metadata_nat.cpp
  oar/net/metadata_server.cpp
  oar/net/metadata_store.cpp
  oar/net/metadata_tap.cpp
  oar/net/mtu.cpp
  oar/net/neighbor.cpp
  oar/net/oam.cpp
  oar/net/packet.cpp
  oar/net/route_trie.cpp
  oar/net/edge/edge_table.cpp
  oar/net/edge/edge_rewrite.cpp
  oar/net/edge/edge_forwarder.cpp
  oar/net/edge/edge_config.cpp
  oar/net/edge/outside_link.cpp
  oar/net/edge/packet_socket_port.cpp
  oar/net/edge/xdp_port.cpp
  oar/net/edge/frame_port.cpp
  oar/net/uplink_endpoint.cpp
  oar/net/control_port.cpp
  oar/net/storage_vm_target.cpp
  oar/net/vfio_virtio_uplink.cpp
  oar/net/xdp.cpp
  oar/net/xdp_endpoint.cpp
  oar/net/security_rules.cpp
  oar/net/flow_table.cpp
  oar/net/security_engine.cpp
  oar/net/nat_engine.cpp
  oar/net/tunnel.cpp
  oar/net/tunnel_peers.cpp
  oar/net/credentials.cpp
  oar/net/lookup_cache.cpp
  oar/net/stream_applier.cpp
  oar/net/udp_endpoint.cpp
  oar/net/virtio_net.cpp
  oar/net/vni_state.cpp
  oar/net/vswitch.cpp
  oar/net/vtep.cpp
  oar/net/vtep_policy.cpp
  oar/net/wireguard.cpp)
add_library(ak::oar_net ALIAS ak_oar_net)
target_link_libraries(ak_oar_net
  PUBLIC ak::common ak::proto ak::oar_virtio ak::host_pci
  PRIVATE ak::warnings ak::hardening)

# oar/virtio: the shared virtio device core (guest memory, split virtqueue,
# modern PCI capabilities and common configuration), written once and bound
# to vfio-user or pci-epf by each device.
add_library(ak_oar_virtio
  oar/virtio/function.cpp
  oar/virtio/guest_memory.cpp
  oar/virtio/pci.cpp
  oar/virtio/split_queue.cpp)
add_library(ak::oar_virtio ALIAS ak_oar_virtio)
target_link_libraries(ak_oar_virtio
  PUBLIC ak::common
  PRIVATE ak::warnings ak::hardening)

# OpenSSL is required: AES-256-GCM key wrapping and OPENSSL_cleanse in the
# helm key store, and Ed25519 in hull (the only implementation here). CI
# builds against Ubuntu 24.04's OpenSSL 3.0, so 3.0 is the configure floor.
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto SSL)
# oar-net's WireGuard underlay: X25519, ChaCha20-Poly1305, BLAKE2s.
target_link_libraries(ak_oar_net PRIVATE OpenSSL::Crypto)

# AF_XDP ports (vpc-internet-gateways task 16): QUIET optional libbpf,
# found through pkg-config (Ubuntu's libbpf-dev; vcpkg has no port yet,
# see DEPENDENCIES.md). Without it oar/net/xdp.cpp builds stubs that refuse, and the
# edge role uses AF_PACKET. AK_XDP=OFF skips the search.
option(AK_XDP "Build the AF_XDP ports when libbpf is found" ON)
set(AK_HAS_XDP OFF CACHE INTERNAL "libbpf found")
if(AK_XDP)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBBPF QUIET IMPORTED_TARGET libbpf>=1.0)
  endif()
  if(LIBBPF_FOUND)
    set(AK_HAS_XDP ON CACHE INTERNAL "libbpf found")
    target_link_libraries(ak_oar_net PRIVATE PkgConfig::LIBBPF)
    message(STATUS "libbpf ${LIBBPF_VERSION}: building the AF_XDP ports")
  else()
    message(STATUS "libbpf not found: AF_XDP ports not built (AF_PACKET only)")
  endif()
endif()
target_compile_definitions(ak_oar_net PUBLIC AK_HAS_XDP=$<BOOL:${AK_HAS_XDP}>)

# The DPDK poll-mode uplink (helm-kvm-guests task 8c): QUIET optional DPDK,
# found through pkg-config (libdpdk.pc: Ubuntu's libdpdk-dev, or the vcpkg
# `dpdk` feature). Its flags (-march, a forced include) go on the one
# source that includes DPDK, an object library of its own, never on the
# rest of oar-net. Without it oar/net/vfio_pmd_uplink.cpp builds stubs
# that refuse. AK_DPDK=OFF skips the search.
option(AK_DPDK "Build the DPDK poll-mode uplink when DPDK is found" ON)
set(AK_HAS_DPDK OFF CACHE INTERNAL "DPDK found")
if(AK_DPDK)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBDPDK QUIET libdpdk>=22.11)
  endif()
  if(LIBDPDK_FOUND)
    set(AK_HAS_DPDK ON CACHE INTERNAL "DPDK found")
    message(STATUS "DPDK ${LIBDPDK_VERSION}: building the poll-mode uplink")
  else()
    message(STATUS "DPDK not found: no poll-mode uplink")
  endif()
endif()
add_library(ak_oar_net_dpdk OBJECT oar/net/vfio_pmd_uplink.cpp)
target_link_libraries(ak_oar_net_dpdk PRIVATE ak::common ak::warnings ak::hardening)
target_compile_definitions(ak_oar_net_dpdk PUBLIC AK_HAS_DPDK=$<BOOL:${AK_HAS_DPDK}>)
set_target_properties(ak_oar_net_dpdk PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(AK_HAS_DPDK)
  # SYSTEM: DPDK's inline headers do not build under our warnings.
  target_include_directories(ak_oar_net_dpdk SYSTEM PRIVATE ${LIBDPDK_INCLUDE_DIRS})
  target_compile_options(ak_oar_net_dpdk PRIVATE ${LIBDPDK_CFLAGS_OTHER})
  # A DPDK built static only (SPDK's bundled copy, which the vfio-user
  # job puts on PKG_CONFIG_PATH) needs its private libraries (libnuma
  # among them) and its drivers linked whole: libdpdk.pc lists both
  # under Libs.private, which only a static query returns.
  pkg_get_variable(_ak_dpdk_libdir libdpdk libdir)
  find_library(_ak_dpdk_eal_so NAMES librte_eal.so PATHS ${_ak_dpdk_libdir}
    NO_DEFAULT_PATH NO_CACHE)
  unset(_ak_dpdk_libdir)
  if(_ak_dpdk_eal_so)
    target_link_libraries(ak_oar_net PRIVATE ${LIBDPDK_LDFLAGS})
  else()
    message(STATUS "DPDK has no shared libraries: linking it static")
    target_link_libraries(ak_oar_net PRIVATE ${LIBDPDK_STATIC_LDFLAGS})
  endif()
  unset(_ak_dpdk_eal_so)
endif()
target_sources(ak_oar_net PRIVATE $<TARGET_OBJECTS:ak_oar_net_dpdk>)
target_compile_definitions(ak_oar_net PUBLIC AK_HAS_DPDK=$<BOOL:${AK_HAS_DPDK}>)

# ak_tls: mutually authenticated TLS 1.3 over TCP for the ControllerLink
# (helm the client, the controller or harbor's test controller the server),
# and a storage role's own key, certificate request and certificate
# (RoleIdentity, block volume enrollment).
add_library(ak_tls tls/tls.cpp tls/role_identity.cpp)
add_library(ak::tls ALIAS ak_tls)
target_include_directories(ak_tls PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(ak_tls
  PRIVATE ak::proto OpenSSL::SSL OpenSSL::Crypto ak::warnings ak::hardening)

# helm: control-plane mailbox protocol and register file, device pool, MCTP sideband framing,
# OarLink (sideband protocol and its transport bindings), key store, the
# BMC host power (Redfish and IPMI, dpu-profiles task 4), HTTP Boot of
# the host from helm (task 5), the
# ControllerLink, the CommandRouter, the audit log, the PowerSequencer
# (with harbor's process backplane), the VTEP WireGuard keyring and the
# daemon that wires them (HelmDaemon, ak-helm's configuration).
add_library(ak_helm
  helm/audit_log.cpp
  helm/boot_dhcp.cpp
  helm/boot_function.cpp
  helm/card_checks.cpp
  helm/card_placement.cpp
  helm/service_vm_layout_keeper.cpp
  helm/card_slots.cpp
  helm/card_status.cpp
  helm/efi_vars.cpp
  helm/host_firmware_policy.cpp
  helm/bmc_power_on.cpp
  helm/command_router.cpp
  helm/group_usage.cpp
  helm/nat_usage.cpp
  helm/stream_status.cpp
  helm/security_usage.cpp
  helm/controller_link.cpp
  helm/device_pool.cpp
  helm/edge_feed.cpp
  helm/flash.cpp
  helm/helm_config.cpp
  helm/helm_daemon.cpp
  helm/host_boot.cpp
  helm/host_power.cpp
  helm/http_boot.cpp
  helm/hardware_identity.cpp
  helm/decommission.cpp
  helm/media_sanitize.cpp
  helm/enrollment.cpp
  helm/tpm2.cpp
  helm/attestation.cpp
  helm/enrollment_wire.cpp
  helm/enrollment_client.cpp
  helm/enrollment_flow.cpp
  helm/hpke.cpp
  helm/image_cache.cpp
  helm/image_store_table.cpp
  helm/key_store.cpp
  helm/mailbox.cpp
  helm/mailbox_device.cpp
  helm/ethernet_mailbox.cpp
  helm/frame_link.cpp
  helm/mctp.cpp
  helm/model_profile.cpp
  helm/oar_link.cpp
  helm/oar_protocol.cpp
  helm/power_sequencer.cpp
  helm/redfish.cpp
  helm/target_credentials.cpp
  helm/release_fetch.cpp
  helm/scoped_key.cpp
  helm/sealed_store.cpp
  helm/boot_state.cpp
  helm/power_on.cpp
  helm/standing_set_keeper.cpp
  helm/standing_frames.cpp
  helm/time_floor.cpp
  helm/cold_start_reports.cpp
  helm/secure_element.cpp
  helm/sideband_binding.cpp
  helm/sideband_ethernet.cpp
  helm/sideband_port.cpp
  helm/sideband_frame.cpp
  helm/store_anchor.cpp
  helm/tunnel_keyring.cpp
  helm/volume_key_seal.cpp)
add_library(ak::helm ALIAS ak_helm)
target_link_libraries(ak_helm
  PUBLIC ak::common ak::kconfig ak::proto ak::tls ak::objstore ak::objstore_s3
  PRIVATE OpenSSL::SSL OpenSSL::Crypto ak::warnings ak::hardening)

# helm's vsock link and binding (helm-kvm-guests task 2): a helm guest's
# mailbox and sidebands, and the storage VM's sideband (storage-vm-nvme
# task 9), so built with either CONFIG_AK_CARDLESS_HOSTS or
# CONFIG_AK_HOST_STORAGE_VM (.kiro/specs/cardless-host-option/).
if(AK_CARDLESS_HOSTS OR AK_HOST_STORAGE_VM)
  add_library(ak_vsock helm/vsock_link.cpp helm/vsock_binding.cpp helm/image_stream.cpp)
  add_library(ak::vsock ALIAS ak_vsock)
  target_link_libraries(ak_vsock
    PUBLIC ak::helm
    PRIVATE ak::warnings ak::hardening)
endif()

# helm's kvm profile (.kiro/specs/helm-kvm-guests/), built only with
# CONFIG_AK_CARDLESS_HOSTS (.kiro/specs/cardless-host-option/): the
# helm disk and its boot slots, and the provisioner hull asks for its
# frame, beside the vsock link above.
if(AK_CARDLESS_HOSTS)
  add_library(ak_helm_kvm
    helm/helm_disk.cpp
    helm/helm_disk_boot.cpp
    helm/kvm_provisioning.cpp)
  add_library(ak::helm_kvm ALIAS ak_helm_kvm)
  target_link_libraries(ak_helm_kvm
    PUBLIC ak::helm ak::vsock
    PRIVATE OpenSSL::Crypto ak::warnings ak::hardening)
  # ak_helm's daemon calls into it at the #if AK_CARDLESS_HOSTS branch
  # points, so with the option on every user of ak_helm links it too, as
  # when it was one library. The static libraries depend on each other;
  # CMake repeats them on the link line.
  target_link_libraries(ak_helm PUBLIC ak_helm_kvm)
endif()

# ak-helm: the helm daemon as harbor runs it (board processes, socket
# sidebands, the ControllerLink).
# The image signing public keys compiled into ak-helm (cold-start
# Requirement 2.5), in AK_HULL_CONTROLLER_KEYS' format. A production build
# sets them, and the configuration's image-keys is then refused; empty
# (the default, for harbor and development) lets image-keys supply them.
set(AK_HELM_IMAGE_KEYS "" CACHE STRING
  "ak-helm's image signing public keys: <id>:<hex>;<id>:<hex>...")
configure_file(helm/image_keys.hpp.in
  ${CMAKE_CURRENT_BINARY_DIR}/generated/helm/image_keys.hpp @ONLY)
add_executable(ak-helm helm/helm_main.cpp)
target_include_directories(ak-helm PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(ak-helm
  PRIVATE ak::helm ak::hull ak::objstore_s3 ak::warnings ak::hardening)
if(AK_CARDLESS_HOSTS)
  target_link_libraries(ak-helm PRIVATE ak::helm_kvm)
endif()
install(TARGETS ak-helm RUNTIME DESTINATION bin)

# ak-bmc-power: helm's HostPower (Redfish or IPMI) from the command line,
# for harbor's Redfish case and for checking a BMC on the bench.
add_executable(ak-bmc-power helm/bmc_power_main.cpp)
target_link_libraries(ak-bmc-power PRIVATE ak::helm ak::warnings ak::hardening)

# The BlueField card image (.kiro/specs/bluefield2-control-card/ task 5):
# ak-card-init, its PID 1, with the configuration parser and cgroup
# set-up in ak_card so they are tested off the card; ak-card-pack, which
# writes the image container (proto/card_image.hpp).
add_library(ak_card card/card_profile.cpp card/gpt.cpp card/init_config.cpp card/install_support.cpp card/installer.cpp card/net_setup.cpp card/partitions.cpp card/supervisor.cpp)
add_library(ak::card ALIAS ak_card)
target_link_libraries(ak_card PUBLIC ak::hull PRIVATE ak::warnings ak::hardening)
add_executable(ak-card-init card/init_main.cpp)
# The image keys check the card's model profile (card/card_profile.hpp).
target_include_directories(ak-card-init PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(ak-card-init PRIVATE ak::card ak::warnings ak::hardening)
add_executable(ak-card-install card/install_main.cpp)
target_link_libraries(ak-card-install PRIVATE ak::card ak::warnings ak::hardening)
add_executable(ak-card-pack card/pack_main.cpp)
target_link_libraries(ak-card-pack PRIVATE ak::proto ak::warnings ak::hardening)
install(TARGETS ak-card-init ak-card-install ak-card-pack RUNTIME DESTINATION sbin)
# A kvm host's installer (.kiro/specs/helm-kvm-guests/ task 10b), only
# with CONFIG_AK_CARDLESS_HOSTS.
if(AK_CARDLESS_HOSTS)
  add_executable(ak-host-install card/host_install_main.cpp)
  target_link_libraries(ak-host-install PRIVATE ak::card ak::helm_kvm ak::warnings ak::hardening)
  install(TARGETS ak-host-install RUNTIME DESTINATION sbin)
endif()

# hull: host-agent command authentication (Ed25519 signatures and sequence
# numbers), the mailbox client and its VFIO mapping, the core / huge-page
# allocator, the per-VMM jail and cgroup, and the VM supervisor with its
# Cloud Hypervisor API client.
add_library(ak_hull
  hull/agent_handler.cpp
  hull/capabilities.cpp
  hull/ch_config.cpp
  hull/command_auth.cpp
  hull/cpu_topology.cpp
  hull/device_inventory.cpp
  hull/drive_notes.cpp
  hull/drive_sanitize.cpp
  hull/host_image.cpp
  hull/host_reserve.cpp
  hull/host_setup.cpp
  hull/packet_port.cpp
  hull/provision_fetch.cpp
  hull/jail.cpp
  hull/json.cpp
  hull/mailbox_client.cpp
  hull/mailbox_transport.cpp
  hull/ethernet_transport.cpp
  hull/measured_boot.cpp
  hull/model_profile.cpp
  hull/resource_allocator.cpp
  hull/sequence_tracker.cpp
  hull/service_vm_config.cpp
  hull/storage_vm_config.cpp
  hull/initrd_cpio.cpp
  hull/cell_keys.cpp
  hull/signature_verifier.cpp
  hull/standing_starts.cpp
  hull/tenant_memory.cpp
  hull/vfio_mailbox.cpp
  hull/vm_cgroup.cpp
  hull/vm_supervisor.cpp
  hull/vmm_api.cpp
  hull/vmm_launcher.cpp)
add_library(ak::hull ALIAS ak_hull)
target_link_libraries(ak_hull
  PUBLIC ak::common ak::kconfig ak::helm ak::host_pci OpenSSL::Crypto
  PRIVATE ak::warnings ak::hardening)

# The storage VM's host side (.kiro/specs/storage-vm-nvme/), built only
# with CONFIG_AK_HOST_STORAGE_VM (.kiro/specs/cardless-host-option/
# Requirement 5): the supervisor, the relay and tenant memory windows,
# the attach flow and the host loop, and helm's sidebands to the storage
# VMs over a BlueField-2's host port. ak_hull itself refuses storage-vm
# lines when the option is off. helm's end on a kvm host's helm guest
# (guest_sidebands) needs CONFIG_AK_CARDLESS_HOSTS too, and is in
# ak_hull_kvm.
#
# The hybrid vsock helpers and the relay's pieces under them
# (storage_relay_host, storage_relay/) are built with either option: the
# service VM host on a cardless host reaches its VMs through the same
# hybrid vsock calls and file descriptor type.
if(AK_HOST_STORAGE_VM OR AK_CARDLESS_HOSTS)
  add_library(ak_hull_relay
    hull/storage_relay_host.cpp
    hull/storage_relay/control.cpp
    hull/storage_relay/notify.cpp
    hull/storage_relay/relay.cpp
    hull/storage_relay/relay_jail.cpp
    hull/storage_relay/relay_session.cpp
    hull/storage_relay/vfio_user_wire.cpp
    hull/storage_relay/window_table.cpp)
  add_library(ak::hull_relay ALIAS ak_hull_relay)
  target_link_libraries(ak_hull_relay
    PUBLIC ak::hull
    PRIVATE ak::warnings ak::hardening)
endif()
if(AK_HOST_STORAGE_VM)
  add_library(ak_hull_storage_vm
    hull/storage_attach.cpp
    hull/host_port_sidebands.cpp
    hull/storage_vm_host.cpp
    hull/storage_vm_supervisor.cpp)
  add_library(ak::hull_storage_vm ALIAS ak_hull_storage_vm)
  target_link_libraries(ak_hull_storage_vm
    PUBLIC ak::hull ak::hull_relay ak::vsock
    PRIVATE ak::warnings ak::hardening)
endif()

# Direct-attached drives (.kiro/specs/storage-vm-nvme/ Requirement 20),
# built only with CONFIG_AK_DIRECT_DRIVES (.kiro/specs/cardless-host-option/
# Requirement 6): the drives' states, their sanitize and firmware check
# on release. ak_hull itself refuses direct-drive lines when the option is
# off; the sanitize it uses (drive_sanitize) is in ak_hull in every build.
if(AK_DIRECT_DRIVES)
  add_library(ak_hull_direct hull/direct_drives.cpp)
  add_library(ak::hull_direct ALIAS ak_hull_direct)
  target_link_libraries(ak_hull_direct
    PUBLIC ak::hull
    PRIVATE ak::warnings ak::hardening)
endif()

# hull on a host with no helm card, built only with
# CONFIG_AK_CARDLESS_HOSTS (.kiro/specs/cardless-host-option/
# Requirement 2): the kvm profile (helm-kvm-guests: helm guest
# supervisor, software boards, sideband relay, TPM proxy, helm disk
# boot, host power) and the service VM host (hull-host-agent
# Requirement 11). ak_hull itself refuses their configuration lines when
# the option is off. Storage VMs on kvm need CONFIG_AK_HOST_STORAGE_VM
# as well (task 6).
if(AK_CARDLESS_HOSTS)
  set(_ak_hull_kvm_sources
    hull/helm_disk_boot.cpp
    hull/helm_image_receiver.cpp
    hull/helm_supervisor.cpp
    hull/hull_power.cpp
    hull/kvm_config.cpp
    hull/kvm_host.cpp
    hull/service_vm_commands.cpp
    hull/service_vm_host.cpp
    hull/service_vm_supervisor.cpp
    hull/sideband_relay.cpp
    hull/socket_split.cpp
    hull/software_board.cpp
    hull/tpm_filter.cpp
    hull/tpm_proxy.cpp)
  if(AK_HOST_STORAGE_VM)
    list(APPEND _ak_hull_kvm_sources hull/guest_sidebands.cpp)
  endif()
  add_library(ak_hull_kvm ${_ak_hull_kvm_sources})
  unset(_ak_hull_kvm_sources)
  add_library(ak::hull_kvm ALIAS ak_hull_kvm)
  target_link_libraries(ak_hull_kvm
    PUBLIC ak::hull ak::helm_kvm ak::hull_relay
    PRIVATE ak::warnings ak::hardening)
  if(AK_HOST_STORAGE_VM)
    target_link_libraries(ak_hull_kvm PUBLIC ak::hull_storage_vm)
  endif()
  # As ak_helm and ak_helm_kvm above: ak_hull's branch points (host_setup,
  # agent_handler, the image checks) call into it with the option on.
  target_link_libraries(ak_hull PUBLIC ak_hull_kvm)
endif()

# Whether hull-init may read a hull.conf baked into the image
# (.kiro/specs/host-model-profiles/ Requirement 1.3). Without it hull-init
# takes its allow-list only from the signed model profile the measured
# provisioning frame names. ON until harbor's cases boot with profiles
# (task 10); release builds turn it off (task 9).
option(AK_BAKED_HOST_CONFIG "hull-init may read a hull.conf baked into the image" ON)
target_compile_definitions(ak_hull PUBLIC AK_BAKED_HOST_CONFIG=$<BOOL:${AK_BAKED_HOST_CONFIG}>)

# The controller public keys compiled into hull-agent (Requirement 4.1):
# "<id>:<64 hex digits>" entries separated by ';'. Empty by default, in
# which case hull-agent refuses to start; a production build sets it.
set(AK_HULL_CONTROLLER_KEYS "" CACHE STRING
  "hull-agent's controller public keys: <id>:<hex>;<id>:<hex>...")
configure_file(hull/controller_keys.hpp.in
  ${CMAKE_CURRENT_BINARY_DIR}/generated/hull/controller_keys.hpp @ONLY)

# hull-init: mounts, binds the allow-listed functions to vfio-pci, checks
# their IOMMU groups, writes the inventory and execs hull-agent (task 3).
add_executable(hull-init hull/init_main.cpp)
target_include_directories(hull-init PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(hull-init PRIVATE ak::hull ak::warnings ak::hardening)
# hull-agent: the mailbox loop over the VM supervisor (tasks 3, 4, 8, 9).
add_executable(hull-agent hull/agent_main.cpp)
target_include_directories(hull-agent PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(hull-agent PRIVATE ak::hull ak::warnings ak::hardening)
install(TARGETS hull-init hull-agent RUNTIME DESTINATION sbin)
if(AK_CARDLESS_HOSTS)
  target_link_libraries(hull-init PRIVATE ak::hull_kvm)
  target_link_libraries(hull-agent PRIVATE ak::hull_kvm)
endif()
if(AK_DIRECT_DRIVES)
  target_link_libraries(hull-agent PRIVATE ak::hull_direct)
endif()
if(AK_HOST_STORAGE_VM)
  target_link_libraries(hull-agent PRIVATE ak::hull_storage_vm)
  # The storage VM relay (storage-vm-nvme task 4): hull starts it jailed.
  add_executable(ak-storage-relay hull/storage_relay/relay_main.cpp)
  target_link_libraries(ak-storage-relay PRIVATE ak::hull_storage_vm ak::warnings ak::hardening)
  install(TARGETS ak-storage-relay RUNTIME DESTINATION sbin)
endif()

# The controller's volume state machine (.kiro/specs/block-volume-service/
# task 4): placement, epochs, leases, failover, rebuild, moves, snapshots
# and GC over an abstract transport, and its committed state's encoding
# (master_state.cpp). The simulation and harbor drive it; kythira's EC2
# module compiles both sources from its overlay port.
add_library(ak_hold_master hold/master/master.cpp hold/master/master_state.cpp)
add_library(ak::hold_master ALIAS ak_hold_master)
target_link_libraries(ak_hold_master
  PUBLIC ak::proto
  PRIVATE ak::warnings ak::hardening)

# One hold replica on disk (.kiro/specs/block-volume-service/ task 5):
# the data file, the meta header and per-block state, the intent ring and
# group commit, over a file layer the tests replace with a crash model.
add_library(ak_hold_store
  hold/store/file_layer.cpp
  hold/store/replica_meta.cpp
  hold/store/replica_store.cpp)
add_library(ak::hold_store ALIAS ak_hold_store)
target_link_libraries(ak_hold_store
  PUBLIC ak::proto ak::common
  PRIVATE OpenSSL::Crypto ak::warnings ak::hardening)

# The hold role (.kiro/specs/block-volume-service/ task 6): request
# handling, fencing and QoS (server), and the TLS node on the storage
# segment.
add_library(ak_hold_server
  hold/server/node.cpp
  hold/server/server.cpp)
add_library(ak::hold_server ALIAS ak_hold_server)
target_link_libraries(ak_hold_server
  PUBLIC ak::hold_store ak::proto ak::tls
  PRIVATE ak::warnings ak::hardening)
# The hold role's end of helm's sideband (task 12).
add_library(ak_hold_role hold/server/hold_role.cpp)
add_library(ak::hold_role ALIAS ak_hold_role)
target_link_libraries(ak_hold_role
  PUBLIC ak::hold_server ak::helm
  PRIVATE ak::warnings ak::hardening)
add_executable(ak-hold hold/hold_main.cpp)
target_link_libraries(ak-hold
  PRIVATE ak::hold_role ak::hull OpenSSL::Crypto ak::warnings ak::hardening)
install(TARGETS ak-hold RUNTIME DESTINATION bin)

# The khold role (kythira .kiro/specs/khold-block-service/ task 17): its
# end of helm's sideband (KholdRole), the storage self-test that fills its
# capacity reports, and the launcher that runs kythira's khold node beside
# it (NodeProcess). ak-khold is the role process helm's slot directive
# starts on a storage server.
add_library(ak_khold_role
  khold/khold_role.cpp
  khold/node_process.cpp
  khold/self_test.cpp)
add_library(ak::khold_role ALIAS ak_khold_role)
target_include_directories(ak_khold_role PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(ak_khold_role
  PUBLIC ak::helm ak::proto
  PRIVATE ak::warnings ak::hardening)
# ak-khold inside a service VM (hull-host-agent Requirement 11): its
# vsock link to hull, only with CONFIG_AK_CARDLESS_HOSTS.
if(AK_CARDLESS_HOSTS)
  add_library(ak_khold_service_vm khold/service_vm_link.cpp)
  add_library(ak::khold_service_vm ALIAS ak_khold_service_vm)
  target_link_libraries(ak_khold_service_vm
    PUBLIC ak::khold_role ak::helm_kvm
    PRIVATE ak::warnings ak::hardening)
endif()
add_executable(ak-khold khold/khold_main.cpp)
target_link_libraries(ak-khold
  PRIVATE ak::khold_role ak::hull ak::tls OpenSSL::Crypto ak::warnings ak::hardening)
if(AK_CARDLESS_HOSTS)
  target_link_libraries(ak-khold PRIVATE ak::khold_service_vm)
endif()
install(TARGETS ak-khold RUNTIME DESTINATION bin)

# harbor's test controller: signs commands and mapping updates and drives
# one helm over the ControllerLink, standing in for kythira's EC2 module
# until it exists (.kiro/specs/controller-interface/ task 5).
# The frame store (fleet-scale-networking task 12) serves network roles'
# bulk channels for harbor and the tests.
add_library(ak_harbor_controller harbor/test_controller.cpp harbor/frame_store.cpp)
add_library(ak::harbor_controller ALIAS ak_harbor_controller)
find_package(Threads REQUIRED)
target_link_libraries(ak_harbor_controller
  PUBLIC ak::helm ak::proto ak::tls Threads::Threads
  PRIVATE OpenSSL::Crypto ak::warnings ak::hardening)
# harbor's fault agent in the bluefield2 card VM (bluefield2-control-card
# task 11): only harbor's card image carries it.
add_library(ak_harbor_card_agent harbor/card_agent.cpp)
add_library(ak::harbor_card_agent ALIAS ak_harbor_card_agent)
target_link_libraries(ak_harbor_card_agent
  PUBLIC ak::helm
  PRIVATE ak::warnings ak::hardening)
add_executable(ak-harbor-card-agent harbor/card_agent_main.cpp)
target_link_libraries(ak-harbor-card-agent
  PRIVATE ak::harbor_card_agent ak::warnings ak::hardening)
# The TPM half of harbor's stand-in for kythira metal's enrollment
# endpoint (harbor/enroll_endpoint.py; hull-host-agent task 13e).
add_executable(ak-harbor-enroll harbor/enroll_main.cpp)
target_link_libraries(ak-harbor-enroll
  PRIVATE ak::helm OpenSSL::Crypto ak::warnings ak::hardening)
add_executable(ak-test-controller harbor/ak_test_controller.cpp)
target_link_libraries(ak-test-controller
  PRIVATE ak::harbor_controller ak::warnings ak::hardening)
install(TARGETS ak-test-controller RUNTIME DESTINATION bin)

# harbor phase 2's guest program: drives an ak-testdev function through
# vfio from inside the L2 guest. Linked statically (as a static PIE, so the
# hardening flags still apply) because the L2 guest is a bare initramfs
# with no shared libraries.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(ak-guest-testdev harbor/guest_testdev.cpp)
  target_link_libraries(ak-guest-testdev PRIVATE ak::warnings ak::hardening)
  # -static-pie goes in the link libraries, not target_link_options, so it
  # comes after ak::hardening's -pie on the command line and wins. The
  # sanitizer runtimes cannot be linked statically, so sanitizer builds
  # (CI only compiles it there) stay dynamic.
  if(NOT AK_SANITIZE)
    target_link_libraries(ak-guest-testdev PRIVATE -static-pie)
  endif()
  install(TARGETS ak-guest-testdev RUNTIME DESTINATION bin)
  # The tenant guest of harbor's bluefield2 mode (/init of its
  # initramfs, harbor/bf2/build.sh --hull), static for the same reason.
  add_executable(ak-harbor-tenant harbor/tenant_main.cpp)
  target_link_libraries(ak-harbor-tenant PRIVATE ak::warnings ak::hardening)
  if(NOT AK_SANITIZE)
    target_link_libraries(ak-harbor-tenant PRIVATE -static-pie)
  endif()
endif()

# oar-blk: AES-256-XTS volume encryption, the locked key slot, the
# virtio-blk request parser and the virtio-blk function on the shared
# virtio core (storage data plane).
add_library(ak_oar_blk
  oar/blk/file_backend.cpp
  oar/blk/key_slot.cpp
  oar/blk/mirror_backend.cpp
  oar/blk/request_parser.cpp
  oar/blk/virtio_blk_function.cpp
  oar/blk/volume_copier.cpp
  oar/blk/volume_engine.cpp
  oar/blk/xts_cipher.cpp)
add_library(ak::oar_blk ALIAS ak_oar_blk)
target_link_libraries(ak_oar_blk
  PUBLIC ak::common ak::oar_virtio ak::host_pci OpenSSL::Crypto Threads::Threads
  PRIVATE ak::warnings ak::hardening)

# The storage VM's drives and network (storage-vm-nvme tasks 8 and 10),
# only with CONFIG_AK_HOST_STORAGE_VM.
if(AK_HOST_STORAGE_VM)
  add_library(ak_oar_blk_storage_vm oar/blk/storage_vm_drives.cpp oar/blk/storage_vm_net.cpp)
  add_library(ak::oar_blk_storage_vm ALIAS ak_oar_blk_storage_vm)
  target_link_libraries(ak_oar_blk_storage_vm
    PUBLIC ak::oar_blk ak::vsock
    PRIVATE ak::warnings ak::hardening)
endif()

# The network role as helm drives it over the sideband: the VTEP's
# MappingTable, VSwitch and Vtep, and one virtio-net function per
# transport (oar-net tasks 9 and 11). Apart from ak_oar_net for the same
# reason as ak_oar_blk_role.
add_library(ak_oar_net_role oar/net/net_role.cpp oar/net/guest_port.cpp oar/net/bulk_channel.cpp
  oar/net/edge/edge_role.cpp)
add_library(ak::oar_net_role ALIAS ak_oar_net_role)
target_link_libraries(ak_oar_net_role
  PUBLIC ak::oar_net ak::oar_net_bulk ak::helm ak::proto
  PRIVATE ak::warnings ak::hardening)

# The network role's bulk channel (fleet-scale-networking task 12): a
# TLS 1.3 HTTP/1.1 client that fetches announced frames from a frame
# store, checks them against their notice, and falls back to OarLink.
add_library(ak_oar_net_bulk oar/net/bulk_fetch.cpp oar/net/lookup_client.cpp)
add_library(ak::oar_net_bulk ALIAS ak_oar_net_bulk)
find_package(Threads REQUIRED)
target_link_libraries(ak_oar_net_bulk
  PUBLIC ak::proto ak::tls Threads::Threads
  PRIVATE ak::http_response OpenSSL::Crypto ak::warnings ak::hardening)

# Images and snapshots in object storage, shared by oar-blk image volumes
# and hold's snapshots and hydration (.kiro/specs/block-volume-service/
# task 20): the image manifest (versions 1 and 2), the ObjectStore seam
# (with listings, kythira khold task 27a), streamed manifest reads for
# snapshots too large to hold (khold tasks 27-28),
# the chunk Fetcher and the local ChunkCache. Nothing here depends on the
# virtio data path.
add_library(ak_objstore
  objstore/chunk_cache.cpp
  objstore/fetcher.cpp
  objstore/host_image_pack.cpp
  objstore/image_manifest.cpp
  objstore/list_objects.cpp
  objstore/manifest_stream.cpp
  objstore/object_store.cpp)
add_library(ak::objstore ALIAS ak_objstore)
find_package(Threads REQUIRED)
target_link_libraries(ak_objstore
  PUBLIC ak::common Threads::Threads OpenSSL::Crypto
  PRIVATE ak::warnings ak::hardening)

# oar-blk image volumes: a read-only base image in object storage under an
# ephemeral overlay (.kiro/specs/oar-blk-data-plane/ Requirement 8).
add_library(ak_oar_blk_image
  oar/blk/hydrating_backend.cpp
  oar/blk/image_pack.cpp
  oar/blk/image_volumes.cpp
  oar/blk/lazy_image_backend.cpp
  oar/blk/overlay.cpp)
add_library(ak::oar_blk_image ALIAS ak_oar_blk_image)
target_link_libraries(ak_oar_blk_image
  PUBLIC ak::oar_blk ak::objstore Threads::Threads
  PRIVATE ak::objstore_s3 ak::warnings ak::hardening)

# oar-blk network volumes (.kiro/specs/block-volume-service/ task 7): the
# initiator's protocol cores and the backends that carry them over TLS:
# hold wire version 1 to a hold volume's primary, version 2 to the leaders
# of a khold volume's stripe groups (kythira khold-block-service task 16).
add_library(ak_oar_blk_volume
  oar/blk/initiator.cpp
  oar/blk/hold_transport.cpp
  oar/blk/khold_initiator.cpp
  oar/blk/khold_volume_backend.cpp
  oar/blk/network_volume_backend.cpp)
add_library(ak::oar_blk_volume ALIAS ak_oar_blk_volume)
target_link_libraries(ak_oar_blk_volume
  PUBLIC ak::oar_blk ak::proto ak::tls Threads::Threads
  PRIVATE ak::warnings ak::hardening)

# Packs a raw disk image into an image volume's manifest and data objects
# (oar-blk task 12).
add_executable(ak-image-pack oar/blk/image_pack_main.cpp)
target_link_libraries(ak-image-pack
  PRIVATE ak::oar_blk_image ak::proto OpenSSL::Crypto ak::warnings ak::hardening)
install(TARGETS ak-image-pack RUNTIME DESTINATION bin)

# Writes the release pipeline's detached Ed25519 signatures into a packed
# host image's records and checks the signed image as helm and hull will
# (kythira .kiro/specs/image-release-pipeline/ task 5).
# Its checks are a library of their own, not part of ak_hull, so that
# hull's host binaries never link the zstd decoder the service marker
# check needs. libzstd is a QUIET optional dependency (AK_HAS_ZSTD,
# vcpkg feature `zstd`, Ubuntu libzstd-dev): without it the check refuses
# a service VM image whose built-in root is compressed, rather than pass
# it unchecked. AK_ZSTD=OFF skips the search.
add_library(ak_image_sign hull/image_sign.cpp)
add_library(ak::image_sign ALIAS ak_image_sign)
target_link_libraries(ak_image_sign
  PUBLIC ak::hull ak::proto PRIVATE ak::card ak::objstore ak::warnings ak::hardening)
option(AK_ZSTD "Decode zstd-compressed service VM roots in ak-image-sign" ON)
set(AK_HAS_ZSTD OFF CACHE INTERNAL "libzstd found")
# The target found is GLOBAL so image_sign_test can compress its fixtures
# with the same library (AK_ZSTD_TARGET).
set(AK_ZSTD_TARGET "" CACHE INTERNAL "libzstd's imported target")
if(AK_ZSTD)
  find_package(zstd CONFIG QUIET GLOBAL)
  foreach(t zstd::libzstd zstd::libzstd_shared zstd::libzstd_static)
    if(TARGET ${t} AND NOT AK_ZSTD_TARGET)
      set(AK_ZSTD_TARGET ${t} CACHE INTERNAL "libzstd's imported target")
    endif()
  endforeach()
  if(NOT AK_ZSTD_TARGET)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
      pkg_check_modules(LIBZSTD QUIET IMPORTED_TARGET GLOBAL libzstd>=1.4)
    endif()
    if(LIBZSTD_FOUND)
      set(AK_ZSTD_TARGET PkgConfig::LIBZSTD CACHE INTERNAL "libzstd's imported target")
    endif()
  endif()
  if(AK_ZSTD_TARGET)
    set(AK_HAS_ZSTD ON CACHE INTERNAL "libzstd found")
    target_link_libraries(ak_image_sign PRIVATE ${AK_ZSTD_TARGET})
    message(STATUS "libzstd found: ak-image-sign decodes compressed service VM roots")
  else()
    message(STATUS "libzstd not found: ak-image-sign refuses compressed service VM roots")
  endif()
endif()
target_compile_definitions(ak_image_sign PUBLIC AK_HAS_ZSTD=$<BOOL:${AK_HAS_ZSTD}>)
add_executable(ak-image-sign hull/image_sign_main.cpp)
target_link_libraries(ak-image-sign
  PRIVATE ak::image_sign ak::objstore ak::proto ak::warnings ak::hardening)
install(TARGETS ak-image-sign RUNTIME DESTINATION bin)
# Builds an unsigned model profile from models/<name>/, checking each
# section with the reader that will read it
# (.kiro/specs/host-model-profiles/ task 4).
add_executable(ak-model-profile hull/model_profile_main.cpp)
target_link_libraries(ak-model-profile
  PRIVATE ak::image_sign ak::proto ak::warnings ak::hardening)
install(TARGETS ak-model-profile RUNTIME DESTINATION bin)

# The S3 client behind image volumes and snapshots: HTTP/1.1 range GETs,
# HEADs and PUTs over TCP or TLS with Signature V4 (oar-blk task 11,
# block-volume-service task 20).
# The strict, fuzzed HTTP/1.1 response head parser, on its own so the
# network role's bulk fetcher (fleet-scale-networking task 12) can use it
# without the S3 client.
add_library(ak_http_response objstore/http_response.cpp)
add_library(ak::http_response ALIAS ak_http_response)
target_include_directories(ak_http_response PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(ak_http_response PUBLIC ak::common PRIVATE ak::warnings ak::hardening)

add_library(ak_objstore_s3
  objstore/image_store_config.cpp
  objstore/s3_object_store.cpp
  objstore/sigv4.cpp)
add_library(ak::objstore_s3 ALIAS ak_objstore_s3)
target_link_libraries(ak_objstore_s3
  PUBLIC ak::objstore ak::http_response OpenSSL::SSL OpenSSL::Crypto
  PRIVATE ak::warnings ak::hardening)

# The network-volume half of a blk role (configs, attachments, fault
# reports), shared by BlkRole and the storage VM's StorageRole
# (.kiro/specs/storage-vm-nvme/ task 10).
add_library(ak_oar_blk_network oar/blk/network_configs.cpp)
add_library(ak::oar_blk_network ALIAS ak_oar_blk_network)
target_link_libraries(ak_oar_blk_network
  PUBLIC ak::oar_blk_volume ak::helm
  PRIVATE ak::warnings ak::hardening)

# The storage role as helm drives it over the sideband: volume files and
# one virtio-blk function per transport (oar-blk task 6). Kept apart from
# ak_oar_blk so the data path does not depend on helm's library.
add_library(ak_oar_blk_role oar/blk/blk_role.cpp)
add_library(ak::oar_blk_role ALIAS ak_oar_blk_role)
target_link_libraries(ak_oar_blk_role
  PUBLIC ak::oar_blk_image ak::oar_blk_network ak::helm
  PRIVATE ak::warnings ak::hardening)

# vfio-user device servers, built against libvfio-user (the `vfio-user`
# vcpkg feature, vcpkg-overlays/libvfio-user).
#
# AK_VFIO_USER picks what happens when libvfio-user is missing:
#   AUTO  build the device servers if libvfio-user is found, otherwise skip
#         them (kythira's graceful-degradation pattern). If the vcpkg feature
#         is installed, AUTO behaves like ON: a feature that is installed but
#         cannot be found is a bug, not an absent optional dependency.
#   ON    a missing libvfio-user is a configure error.
#   OFF   never build them.
set(AK_VFIO_USER AUTO CACHE STRING "Build vfio-user device servers: AUTO, ON or OFF")
set_property(CACHE AK_VFIO_USER PROPERTY STRINGS AUTO ON OFF)
if(NOT AK_VFIO_USER MATCHES "^(AUTO|ON|OFF)$")
  message(FATAL_ERROR "AK_VFIO_USER must be AUTO, ON or OFF (got '${AK_VFIO_USER}')")
endif()

set(_ak_vfio_user_required OFF)
set(_ak_vfio_user_reason "")
if(AK_VFIO_USER STREQUAL "ON")
  set(_ak_vfio_user_required ON)
  set(_ak_vfio_user_reason "AK_VFIO_USER=ON")
elseif(AK_VFIO_USER STREQUAL "AUTO")
  # vcpkg installs the port's copyright file here; its presence means the
  # `vfio-user` feature was installed into this tree.
  set(_ak_vfio_user_port "${_VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/share/libvfio-user")
  if(EXISTS "${_ak_vfio_user_port}")
    set(_ak_vfio_user_required ON)
    set(_ak_vfio_user_reason "the vcpkg `vfio-user` feature is installed (${_ak_vfio_user_port})")
  endif()
  unset(_ak_vfio_user_port)
endif()

if(NOT AK_VFIO_USER STREQUAL "OFF")
  # Preferred: libvfio-user.pc. Upstream installs none, so the overlay port
  # generates one; a hand-written one on PKG_CONFIG_PATH works too.
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBVFIO_USER QUIET IMPORTED_TARGET libvfio-user)
  endif()
  if(LIBVFIO_USER_FOUND)
    add_library(ak_libvfio_user INTERFACE)
    target_link_libraries(ak_libvfio_user INTERFACE PkgConfig::LIBVFIO_USER)
    set(_ak_vfio_user_via "pkg-config, version ${LIBVFIO_USER_VERSION}")
  else()
    # Fallback for a plain upstream `meson install` (no .pc file): find the
    # header and library directly. json-c is needed too, since the library
    # may be static.
    find_path(LIBVFIO_USER_INCLUDE_DIR libvfio-user.h PATH_SUFFIXES vfio-user)
    find_library(LIBVFIO_USER_LIBRARY vfio-user)
    find_package(json-c CONFIG QUIET)
    if(LIBVFIO_USER_INCLUDE_DIR AND LIBVFIO_USER_LIBRARY AND TARGET json-c::json-c)
      find_package(Threads REQUIRED)
      add_library(ak_libvfio_user INTERFACE)
      target_include_directories(ak_libvfio_user SYSTEM INTERFACE ${LIBVFIO_USER_INCLUDE_DIR})
      target_link_libraries(ak_libvfio_user INTERFACE
        ${LIBVFIO_USER_LIBRARY} json-c::json-c Threads::Threads)
      set(LIBVFIO_USER_FOUND ON)
      set(_ak_vfio_user_via "${LIBVFIO_USER_LIBRARY}")
    endif()
  endif()
endif()

if(LIBVFIO_USER_FOUND)
  set(AK_HAS_LIBVFIO_USER ON CACHE INTERNAL "libvfio-user found")
  message(STATUS "libvfio-user (${_ak_vfio_user_via}): building vfio-user device servers")
  add_executable(ak-testdev oar/testdev/main.cpp)
  target_link_libraries(ak-testdev PRIVATE ak_libvfio_user ak::common ak::warnings ak::hardening)
  # libvfio-user's capability headers are C with bit-fields and packed
  # structs; keep our strict flags but do not fail on its headers.
  target_compile_options(ak-testdev PRIVATE -Wno-pedantic)
  install(TARGETS ak-testdev RUNTIME DESTINATION bin)

  # The storage VM's patches (vcpkg-overlays/libvfio-user/0003, 0004:
  # vsock transport, memory windows). The overlay port always has them; a
  # plain upstream build does not, and only the storage VM needs them.
  # Only the header is checked (compiled, not linked), so this works for
  # both ways of finding the library above.
  include(CheckSymbolExists)
  set(CMAKE_REQUIRED_INCLUDES ${LIBVFIO_USER_INCLUDE_DIRS} ${LIBVFIO_USER_INCLUDE_DIR})
  set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
  # As oar/vfu/libvfio_user.hpp does: the headers are C11.
  set(CMAKE_REQUIRED_DEFINITIONS -D_Static_assert=static_assert)
  check_symbol_exists(vfu_add_dma_window "stddef.h;linux/pci_regs.h;libvfio-user.h"
                      AK_HAS_VFU_WINDOWS)
  check_symbol_exists(vfu_setup_irq_notify "stddef.h;linux/pci_regs.h;libvfio-user.h"
                      AK_HAS_VFU_NOTIFY)
  # Patch 0006: direct interrupt doorbells (task 12).
  check_symbol_exists(vfu_setup_irq_direct "stddef.h;linux/pci_regs.h;libvfio-user.h"
                      AK_HAS_VFU_DIRECT)
  unset(CMAKE_REQUIRED_DEFINITIONS)
  unset(CMAKE_TRY_COMPILE_TARGET_TYPE)
  unset(CMAKE_REQUIRED_INCLUDES)
  if(NOT AK_HAS_VFU_WINDOWS)
    message(STATUS "libvfio-user lacks the storage VM's patches (vsock, memory windows): "
                   "vfu_storage_test not built")
  endif()

  # The harbor transport for every virtio device: a PciFunction served over
  # vfio-user (oar/vfu/virtio_binding.hpp).
  add_library(ak_vfu_virtio oar/vfu/virtio_binding.cpp)
  add_library(ak::vfu_virtio ALIAS ak_vfu_virtio)
  target_link_libraries(ak_vfu_virtio
    PUBLIC ak::oar_virtio
    PRIVATE ak_libvfio_user ak::warnings ak::hardening)
  target_compile_options(ak_vfu_virtio PRIVATE -Wno-pedantic)

  # helm's mailbox function served over vfio-user (helm task 8).
  add_library(ak_helm_vfu helm/mailbox_vfu_server.cpp)
  add_library(ak::helm_vfu ALIAS ak_helm_vfu)
  target_link_libraries(ak_helm_vfu
    PUBLIC ak::helm
    PRIVATE ak_libvfio_user ak::warnings ak::hardening)
  target_compile_options(ak_helm_vfu PRIVATE -Wno-pedantic)
  # ak-helm serves it on its `mailbox` socket.
  target_link_libraries(ak-helm PRIVATE ak::helm_vfu)

  add_executable(ak-oar-net oar/net/oar_net_main.cpp)
  target_link_libraries(ak-oar-net
    PRIVATE ak::vfu_virtio ak::oar_net_role ak::hull ak::warnings ak::hardening)
  install(TARGETS ak-oar-net RUNTIME DESTINATION bin)

  add_executable(ak-oar-blk oar/blk/oar_blk_main.cpp)
  target_link_libraries(ak-oar-blk
    PRIVATE ak::vfu_virtio ak::oar_blk_role ak::objstore_s3 ak::hull ak::warnings ak::hardening)
  install(TARGETS ak-oar-blk RUNTIME DESTINATION bin)
elseif(_ak_vfio_user_required)
  message(FATAL_ERROR
    "libvfio-user not found, but it is required because ${_ak_vfio_user_reason}.\n"
    "Looked for libvfio-user.pc on PKG_CONFIG_PATH, then for libvfio-user.h and "
    "libvfio-user (with json-c) under CMAKE_PREFIX_PATH.\n"
    "If vcpkg built it, re-run `vcpkg install --x-feature=vfio-user` so the overlay "
    "port regenerates libvfio-user.pc. Pass -DAK_VFIO_USER=OFF to build without "
    "the vfio-user device servers.")
else()
  set(AK_HAS_LIBVFIO_USER OFF CACHE INTERNAL "libvfio-user found")
  if(AK_VFIO_USER STREQUAL "OFF")
    message(STATUS "AK_VFIO_USER=OFF: vfio-user device servers not built")
  else()
    message(WARNING "libvfio-user not found: vfio-user device servers (ak-testdev, ak-oar-net, ak-oar-blk) not built. "
                    "Install the `vfio-user` vcpkg feature to enable them, or pass "
                    "-DAK_VFIO_USER=OFF to silence this warning.")
  endif()
endif()
# ak-helm refuses a `mailbox` directive when built without libvfio-user.
target_compile_definitions(ak-helm PRIVATE AK_HAS_LIBVFIO_USER=$<BOOL:${AK_HAS_LIBVFIO_USER}>)

# SPDK (storage-vm-nvme task 3): the storage VM's NVMe driver, bdev layer
# and NVMe-oF and iSCSI targets, from vcpkg-overlays/spdk/ (the `spdk`
# vcpkg feature) or .github/scripts/build-spdk.sh. QUIET optional: without
# it nothing that needs it is built and AK_HAS_SPDK is OFF. It needs the
# storage VM's libvfio-user (AK_HAS_VFU_WINDOWS): SPDK's vfio-user
# transport calls it and does not install a copy of its own.
set(AK_HAS_SPDK OFF CACHE INTERNAL "SPDK found")
if(AK_HAS_VFU_WINDOWS)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    # spdk_bdev brings every bdev module the port builds (malloc, the
    # tests' stand-in drive, and nvme among them) and the blobstore;
    # spdk_event_nvmf the NVMe-oF target as an app subsystem (the
    # storage VM's controllers, and the drive admin test's loopback
    # drive); spdk_event_iscsi the iSCSI target (attachments a guest's
    # firmware boots from, dpu-profiles task 8); spdk_vfu_device and
    # spdk_event_vfu_tgt virtio-blk over vfio-user (the storage VM's
    # virtio-blk option) and vfu_tgt as a subsystem.
    pkg_check_modules(SPDK_WHOLE QUIET spdk_nvmf spdk_env_dpdk spdk_event spdk_event_bdev
      spdk_event_nvmf spdk_event_iscsi spdk_vfu_device spdk_event_vfu_tgt)
    pkg_check_modules(SPDK_SYS QUIET spdk_syslibs)
  endif()
  if(SPDK_WHOLE_FOUND AND SPDK_SYS_FOUND)
    # SPDK and DPDK register transports, bdev modules and drivers from
    # constructors in their static archives, so those link whole. The
    # system libraries follow; libvfio-user comes from ak_libvfio_user
    # (same commit and patches) rather than by name.
    set(_ak_spdk_sys ${SPDK_SYS_STATIC_LDFLAGS})
    list(REMOVE_ITEM _ak_spdk_sys -lvfio-user)
    add_library(ak_spdk INTERFACE)
    add_library(ak::spdk ALIAS ak_spdk)
    # spdk/vfu_target.h includes <vfio-user/libvfio-user.h>: the directory
    # above libvfio-user's own include directory.
    set(_ak_vfu_dirs)
    foreach(_d IN LISTS LIBVFIO_USER_INCLUDE_DIRS LIBVFIO_USER_INCLUDE_DIR)
      get_filename_component(_p "${_d}" DIRECTORY)
      list(APPEND _ak_vfu_dirs "${_p}")
    endforeach()
    find_path(AK_VFU_PARENT_INCLUDE_DIR vfio-user/libvfio-user.h HINTS ${_ak_vfu_dirs})
    unset(_ak_vfu_dirs)
    target_include_directories(ak_spdk SYSTEM INTERFACE ${SPDK_WHOLE_INCLUDE_DIRS})
    if(AK_VFU_PARENT_INCLUDE_DIR)
      target_include_directories(ak_spdk SYSTEM INTERFACE ${AK_VFU_PARENT_INCLUDE_DIR})
    endif()
    target_link_libraries(ak_spdk INTERFACE
      "-Wl,--whole-archive" ${SPDK_WHOLE_LDFLAGS} "-Wl,--no-whole-archive"
      ak_libvfio_user ${_ak_spdk_sys})
    unset(_ak_spdk_sys)
    set(AK_HAS_SPDK ON CACHE INTERNAL "SPDK found")
    message(STATUS "SPDK (${SPDK_WHOLE_INCLUDE_DIRS}): building the storage VM's parts")
  endif()
endif()
# The AK bdev (storage-vm-nvme task 7): oar-blk volumes as SPDK bdevs, over
# the volume engine in ak_oar_blk; local volumes on drives (task 8); and
# one guest-facing NVMe controller per volume (task 9).
if(AK_HAS_SPDK)
  add_library(ak_oar_blk_spdk oar/blk/spdk/ak_bdev.cpp oar/blk/spdk/drive_admin.cpp
    oar/blk/spdk/lvol_backend.cpp oar/blk/spdk/storage_transport.cpp
    oar/blk/spdk/storage_vm_endpoints.cpp
    oar/blk/spdk/virtio_controller.cpp oar/blk/spdk/volume_controller.cpp
    oar/blk/spdk/attach_keys.cpp oar/blk/spdk/iscsi_target.cpp)
  add_library(ak::oar_blk_spdk ALIAS ak_oar_blk_spdk)
  target_link_libraries(ak_oar_blk_spdk
    PUBLIC ak::oar_blk ak::spdk
    PRIVATE ak::warnings ak::hardening)
  # SPDK's headers are C: flexible array members, zero-length arrays.
  target_compile_options(ak_oar_blk_spdk PRIVATE -Wno-pedantic)
  # The controllers' firmware revision is the oar-blk release.
  target_compile_definitions(ak_oar_blk_spdk PRIVATE AK_RELEASE="${PROJECT_VERSION}")
  if(AK_HAS_VFU_DIRECT)
    target_compile_definitions(ak_oar_blk_spdk PUBLIC AK_HAS_VFU_DIRECT=1)
  endif()
  # The storage VM itself is built only with CONFIG_AK_HOST_STORAGE_VM
  # (.kiro/specs/cardless-host-option/ Requirement 5). The AK bdev and
  # controllers above stay.
  if(AK_HOST_STORAGE_VM)
    # The storage VM's oar-blk role as helm drives it (task 9), apart from
    # the data path as ak_oar_blk_role is, since it takes helm's library.
    add_library(ak_oar_blk_spdk_role oar/blk/spdk/storage_role.cpp
      oar/blk/spdk/storage_vm_service.cpp)
    add_library(ak::oar_blk_spdk_role ALIAS ak_oar_blk_spdk_role)
    target_link_libraries(ak_oar_blk_spdk_role
      PUBLIC ak::oar_blk_spdk ak::oar_blk_network ak::oar_blk_image ak::oar_blk_storage_vm ak::helm
      PRIVATE OpenSSL::Crypto ak::warnings ak::hardening)
    target_compile_options(ak_oar_blk_spdk_role PRIVATE -Wno-pedantic)
    # The storage VM's program (task 9): SPDK's app with the role on helm's
    # sideband.
    # What the image trusts for network volumes (task 10): the controller
    # keys (hull's format) and the storage CA, per deployment.
    set(AK_STORAGE_VM_CONTROLLER_KEYS "${AK_HULL_CONTROLLER_KEYS}" CACHE STRING
      "ak-storage-vm's controller public keys: <id>:<hex>;<id>:<hex>...")
    set(AK_STORAGE_CA_FILE "" CACHE FILEPATH
      "the storage CA (PEM) compiled into ak-storage-vm")
    set(AK_STORAGE_CA_PEM "")
    if(AK_STORAGE_CA_FILE)
      file(READ "${AK_STORAGE_CA_FILE}" AK_STORAGE_CA_PEM)
    endif()
    configure_file(oar/blk/spdk/storage_vm_trust.hpp.in
      ${CMAKE_CURRENT_BINARY_DIR}/generated/oar/blk/spdk/storage_vm_trust.hpp @ONLY)
    add_executable(ak-storage-vm oar/blk/spdk/storage_vm_main.cpp)
    target_include_directories(ak-storage-vm PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
    target_link_libraries(ak-storage-vm
      PRIVATE ak::oar_blk_spdk_role ak::hull ak::warnings ak::hardening)
    target_compile_options(ak-storage-vm PRIVATE -Wno-pedantic)
    install(TARGETS ak-storage-vm RUNTIME DESTINATION bin)
  endif()
endif()
if(NOT AK_HAS_SPDK)
  message(STATUS "SPDK not found (or libvfio-user lacks the storage VM's patches): "
                 "the storage VM's parts are not built")
endif()
unset(_ak_vfio_user_required)
unset(_ak_vfio_user_reason)
unset(_ak_vfio_user_via)
