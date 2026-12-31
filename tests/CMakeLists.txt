# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Boost.Test, as in kythira: one executable per test file, each defining its
# own BOOST_TEST_MODULE. vcpkg supplies a static Boost.Test; a system build
# may be shared, which needs BOOST_TEST_DYN_LINK.
find_package(Boost REQUIRED COMPONENTS unit_test_framework)
# The TLS tests build a throwaway PKI with OpenSSL (tls_test_support.hpp).
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

set(_ak_boost_test_dyn OFF)
get_target_property(_ak_bt_type Boost::unit_test_framework TYPE)
if(_ak_bt_type STREQUAL "SHARED_LIBRARY")
  set(_ak_boost_test_dyn ON)
else()
  foreach(_prop IMPORTED_LOCATION IMPORTED_LOCATION_RELEASE IMPORTED_LOCATION_NOCONFIG)
    get_target_property(_ak_bt_loc Boost::unit_test_framework ${_prop})
    if(_ak_bt_loc MATCHES "\\.so")
      set(_ak_boost_test_dyn ON)
    endif()
  endforeach()
endif()

# CARDLESS: a test of code built only with CONFIG_AK_CARDLESS_HOSTS
# (.kiro/specs/cardless-host-option/ Requirement 4.2): not registered
# without it, and linked with the gated libraries with it. STORAGE_VM: the
# same for CONFIG_AK_HOST_STORAGE_VM (Requirement 5), and DIRECT for
# CONFIG_AK_DIRECT_DRIVES (storage-vm-nvme Requirement 20). A test with
# several needs all of them.
function(ak_add_test name)
  cmake_parse_arguments(ARG "CARDLESS;STORAGE_VM;DIRECT" "" "SOURCES;LIBS;ARGS" ${ARGN})
  if(ARG_CARDLESS)
    if(NOT AK_CARDLESS_HOSTS)
      return()
    endif()
    list(APPEND ARG_LIBS ak::hull_kvm)
  endif()
  if(ARG_STORAGE_VM)
    if(NOT AK_HOST_STORAGE_VM)
      return()
    endif()
    list(APPEND ARG_LIBS ak::hull_storage_vm)
  endif()
  if(ARG_DIRECT)
    if(NOT AK_DIRECT_DRIVES)
      return()
    endif()
    list(APPEND ARG_LIBS ak::hull_direct)
  endif()
  add_executable(${name} ${ARG_SOURCES})
  target_link_libraries(${name} PRIVATE ${ARG_LIBS} Boost::unit_test_framework ak::warnings)
  if(_ak_boost_test_dyn)
    target_compile_definitions(${name} PRIVATE BOOST_TEST_DYN_LINK)
  endif()
  add_test(NAME ${name} COMMAND ${name} --log_level=test_suite ${ARG_ARGS})
  set_tests_properties(${name} PROPERTIES TIMEOUT 60)
endfunction()

ak_add_test(wire_test         SOURCES wire_test.cpp         LIBS ak::common)
ak_add_test(geneve_test       SOURCES geneve_test.cpp       LIBS ak::oar_net)
ak_add_test(vtep_policy_test  SOURCES vtep_policy_test.cpp  LIBS ak::oar_net)
ak_add_test(mapping_table_test SOURCES mapping_table_test.cpp LIBS ak::oar_net)
ak_add_test(neighbor_test     SOURCES neighbor_test.cpp     LIBS ak::oar_net)
ak_add_test(packet_test       SOURCES packet_test.cpp       LIBS ak::oar_net)
ak_add_test(igmp_test         SOURCES igmp_test.cpp         LIBS ak::oar_net)
ak_add_test(dhcp4_test        SOURCES dhcp4_test.cpp        LIBS ak::oar_net)
ak_add_test(dhcp6_test        SOURCES dhcp6_test.cpp        LIBS ak::oar_net)
ak_add_test(vswitch_test      SOURCES vswitch_test.cpp      LIBS ak::oar_net)
ak_add_test(route_trie_test   SOURCES route_trie_test.cpp   LIBS ak::oar_net)
ak_add_test(edge_table_test   SOURCES edge_table_test.cpp   LIBS ak::oar_net)
ak_add_test(edge_rewrite_test SOURCES edge_rewrite_test.cpp LIBS ak::oar_net)
ak_add_test(edge_forwarder_test SOURCES edge_forwarder_test.cpp LIBS ak::oar_net)
ak_add_test(edge_config_test SOURCES edge_config_test.cpp LIBS ak::oar_net)
ak_add_test(outside_link_test SOURCES outside_link_test.cpp LIBS ak::oar_net)
ak_add_test(uplink_endpoint_test SOURCES uplink_endpoint_test.cpp LIBS ak::oar_net)
ak_add_test(control_port_test SOURCES control_port_test.cpp LIBS ak::oar_net)
ak_add_test(storage_vm_target_test SOURCES storage_vm_target_test.cpp LIBS ak::oar_net)
ak_add_test(packet_socket_port_test SOURCES packet_socket_port_test.cpp LIBS ak::oar_net)
ak_add_test(xdp_port_test SOURCES xdp_port_test.cpp LIBS ak::oar_net)
ak_add_test(xdp_endpoint_test SOURCES xdp_endpoint_test.cpp LIBS ak::oar_net)
ak_add_test(edge_role_test SOURCES edge_role_test.cpp LIBS ak::oar_net_role OpenSSL::Crypto)
ak_add_test(internet_gateway_test SOURCES internet_gateway_test.cpp LIBS ak::oar_net_role ak::hull)
ak_add_test(security_rules_test SOURCES security_rules_test.cpp LIBS ak::oar_net)
ak_add_test(flow_table_test SOURCES flow_table_test.cpp LIBS ak::oar_net)
ak_add_test(nat_engine_test SOURCES nat_engine_test.cpp LIBS ak::oar_net)
ak_add_test(security_engine_test SOURCES security_engine_test.cpp LIBS ak::oar_net)
ak_add_test(oam_test          SOURCES oam_test.cpp          LIBS ak::oar_net)
ak_add_test(vtep_test         SOURCES vtep_test.cpp         LIBS ak::oar_net)
ak_add_test(mtu_test          SOURCES mtu_test.cpp          LIBS ak::oar_net)
ak_add_test(wireguard_test    SOURCES wireguard_test.cpp    LIBS ak::oar_net)
ak_add_test(tunnel_test       SOURCES tunnel_test.cpp       LIBS ak::oar_net)
ak_add_test(tunnel_peers_test SOURCES tunnel_peers_test.cpp LIBS ak::oar_net)
ak_add_test(credentials_test  SOURCES credentials_test.cpp  LIBS ak::oar_net)
ak_add_test(tunnel_credential_test SOURCES tunnel_credential_test.cpp LIBS ak::oar_net)
ak_add_test(metadata_store_test SOURCES metadata_store_test.cpp LIBS ak::oar_net ak::hull)
ak_add_test(metadata_http_test SOURCES metadata_http_test.cpp LIBS ak::oar_net)
ak_add_test(metadata_nat_test SOURCES metadata_nat_test.cpp LIBS ak::oar_net)
ak_add_test(xts_cipher_test   SOURCES xts_cipher_test.cpp   LIBS ak::oar_blk)
ak_add_test(key_slot_test     SOURCES key_slot_test.cpp     LIBS ak::oar_blk)
ak_add_test(request_parser_test     SOURCES request_parser_test.cpp     LIBS ak::oar_blk)
ak_add_test(virtio_blk_function_test SOURCES virtio_blk_function_test.cpp LIBS ak::oar_blk)
ak_add_test(virtio_blk_async_test    SOURCES virtio_blk_async_test.cpp    LIBS ak::oar_blk)
# storage-vm-nvme task 7: the volume engine behind the AK bdev.
ak_add_test(volume_engine_test       SOURCES volume_engine_test.cpp       LIBS ak::oar_blk)
ak_add_test(drive_health_test        SOURCES drive_health_test.cpp        LIBS ak::oar_blk)
ak_add_test(storage_vm_drives_test STORAGE_VM SOURCES storage_vm_drives_test.cpp LIBS ak::oar_blk_storage_vm)
ak_add_test(storage_vm_net_test STORAGE_VM SOURCES storage_vm_net_test.cpp LIBS ak::oar_blk_storage_vm)
ak_add_test(file_backend_test        SOURCES file_backend_test.cpp        LIBS ak::oar_blk)
ak_add_test(net_role_test            SOURCES net_role_test.cpp            LIBS ak::oar_net_role ak::hull OpenSSL::Crypto)
ak_add_test(guest_port_test          SOURCES guest_port_test.cpp          LIBS ak::oar_net_role ak::hull OpenSSL::Crypto)
ak_add_test(blk_role_test            SOURCES blk_role_test.cpp            LIBS ak::oar_blk_role ak::hold_server)
ak_add_test(image_manifest_test      SOURCES image_manifest_test.cpp      LIBS ak::objstore)
ak_add_test(manifest_stream_test     SOURCES manifest_stream_test.cpp     LIBS ak::objstore)
ak_add_test(host_image_pack_test     SOURCES host_image_pack_test.cpp     LIBS ak::objstore)
ak_add_test(image_volume_test        SOURCES image_volume_test.cpp        LIBS ak::oar_blk_image)
ak_add_test(image_pack_test          SOURCES image_pack_test.cpp          LIBS ak::oar_blk_image)
ak_add_test(sigv4_test               SOURCES sigv4_test.cpp               LIBS ak::objstore_s3)
ak_add_test(http_response_test       SOURCES http_response_test.cpp       LIBS ak::objstore_s3)
ak_add_test(list_objects_test        SOURCES list_objects_test.cpp        LIBS ak::objstore)
ak_add_test(s3_object_store_test     SOURCES s3_object_store_test.cpp     LIBS ak::objstore_s3 ak::oar_blk_image)
ak_add_test(image_store_config_test  SOURCES image_store_config_test.cpp  LIBS ak::objstore_s3)
ak_add_test(mailbox_test      SOURCES mailbox_test.cpp      LIBS ak::helm)
ak_add_test(mailbox_device_test SOURCES mailbox_device_test.cpp LIBS ak::helm)
ak_add_test(device_pool_test  SOURCES device_pool_test.cpp  LIBS ak::helm)
ak_add_test(audit_log_test    SOURCES audit_log_test.cpp    LIBS ak::helm)
ak_add_test(command_router_test SOURCES command_router_test.cpp LIBS ak::helm)
ak_add_test(target_credentials_test SOURCES target_credentials_test.cpp LIBS ak::helm)
ak_add_test(power_sequencer_test SOURCES power_sequencer_test.cpp LIBS ak::helm)
ak_add_test(helm_daemon_test SOURCES helm_daemon_test.cpp LIBS ak::helm ak::harbor_controller ak::hull OpenSSL::Crypto)
ak_add_test(helm_config_test SOURCES helm_config_test.cpp LIBS ak::helm)
ak_add_test(card_checks_test SOURCES card_checks_test.cpp LIBS ak::helm)
ak_add_test(host_firmware_test SOURCES host_firmware_test.cpp LIBS ak::helm)
ak_add_test(bmc_power_on_test SOURCES bmc_power_on_test.cpp LIBS ak::helm)
ak_add_test(mailbox_bodies_test SOURCES mailbox_bodies_test.cpp LIBS ak::helm)
ak_add_test(mctp_test         SOURCES mctp_test.cpp         LIBS ak::helm)
ak_add_test(storage_relay_test STORAGE_VM SOURCES storage_relay_test.cpp LIBS ak::hull)
ak_add_test(storage_relay_process_test STORAGE_VM SOURCES storage_relay_process_test.cpp LIBS ak::hull)
ak_add_test(signature_verifier_test SOURCES signature_verifier_test.cpp LIBS ak::hull)
ak_add_test(cell_key_trust_test SOURCES cell_key_trust_test.cpp LIBS ak::hull)
ak_add_test(command_auth_test       SOURCES command_auth_test.cpp       LIBS ak::hull)
ak_add_test(mailbox_client_test     SOURCES mailbox_client_test.cpp     LIBS ak::hull)
ak_add_test(mailbox_transport_test SOURCES mailbox_transport_test.cpp LIBS ak::hull ak::helm)
ak_add_test(mailbox_frame_test SOURCES mailbox_frame_test.cpp LIBS ak::helm)
ak_add_test(ethernet_mailbox_test SOURCES ethernet_mailbox_test.cpp LIBS ak::hull ak::helm)
# helm-kvm-guests task 2: the same cases with the frames crossing a real
# VsockLink pair.
ak_add_test(ethernet_mailbox_vsock_test CARDLESS SOURCES ethernet_mailbox_test.cpp LIBS ak::hull ak::helm)
if(TARGET ethernet_mailbox_vsock_test)
  target_compile_definitions(ethernet_mailbox_vsock_test PRIVATE AK_TEST_OVER_VSOCK)
endif()
# The vsock link is built with either option (cardless-host-option task 6).
if(AK_CARDLESS_HOSTS OR AK_HOST_STORAGE_VM)
  ak_add_test(vsock_link_test SOURCES vsock_link_test.cpp LIBS ak::vsock ak::hull ak::helm)
  ak_add_test(vsock_binding_test SOURCES vsock_binding_test.cpp LIBS ak::vsock ak::helm)
endif()
ak_add_test(helm_disk_boot_test CARDLESS SOURCES helm_disk_boot_test.cpp LIBS ak::hull ak::helm)
ak_add_test(virtio_net_driver_test SOURCES virtio_net_driver_test.cpp
            LIBS ak::hull ak::helm ak::oar_net)
ak_add_test(vfio_virtio_uplink_test SOURCES vfio_virtio_uplink_test.cpp LIBS ak::oar_net)
ak_add_test(vfio_pmd_uplink_test    SOURCES vfio_pmd_uplink_test.cpp    LIBS ak::oar_net)
ak_add_test(standing_starts_test    SOURCES standing_starts_test.cpp    LIBS ak::hull)
ak_add_test(vfio_mailbox_test       SOURCES vfio_mailbox_test.cpp       LIBS ak::hull)
ak_add_test(cpu_topology_test       SOURCES cpu_topology_test.cpp       LIBS ak::hull)
ak_add_test(resource_allocator_test SOURCES resource_allocator_test.cpp LIBS ak::hull)

# The jail (hull task 7): jail_test starts jail_probe inside real jails.
# Without user namespaces or Landlock the spawn cases log "skipped" and
# pass; CI also runs the binary under sudo for the privileged path and the
# cgroup placement case.
add_executable(jail_probe jail_probe.cpp)
target_link_libraries(jail_probe PRIVATE ak::warnings)
# The probe runs under Landlock with no /proc access, where the ASan
# runtime cannot start (it reads /proc/self/maps), so it is never
# sanitized or coverage-instrumented; what it checks is the jail, not itself.
if(AK_SANITIZE OR AK_FUZZ)
  target_compile_options(jail_probe PRIVATE -fno-sanitize=all)
  target_link_options(jail_probe PRIVATE -fno-sanitize=all)
endif()
ak_add_test(jail_test SOURCES jail_test.cpp LIBS ak::hull
            ARGS -- $<TARGET_FILE:jail_probe>)

# The VM supervisor (hull task 8): the VMM API client and its parsers, the
# supervisor with fakes, and the real launcher starting fake_vmm (a stand-in
# for cloud-hypervisor) inside real jails.
ak_add_test(vmm_api_test      SOURCES vmm_api_test.cpp      LIBS ak::hull)
ak_add_test(vm_supervisor_test SOURCES vm_supervisor_test.cpp LIBS ak::hull)
# hull-init and the agent's setup (task 3): host_setup_test runs hull-init
# over a fake sysfs tree; capabilities_test drops in a forked child.
ak_add_test(host_setup_test   SOURCES host_setup_test.cpp   LIBS ak::hull)
ak_add_test(host_reserve_test SOURCES host_reserve_test.cpp LIBS ak::hull)
# helm-kvm-guests task 3: hull.conf's kvm lines, the helm supervisor.
ak_add_test(hull_kvm_test CARDLESS SOURCES hull_kvm_test.cpp LIBS ak::hull)
ak_add_test(service_vm_config_test SOURCES service_vm_config_test.cpp LIBS ak::hull)
ak_add_test(nvme_admin_test SOURCES nvme_admin_test.cpp LIBS ak::host_pci)
ak_add_test(direct_drives_test DIRECT SOURCES direct_drives_test.cpp LIBS ak::hull)
ak_add_test(drive_notes_test SOURCES drive_notes_test.cpp LIBS ak::hull)
ak_add_test(service_vm_supervisor_test CARDLESS SOURCES service_vm_supervisor_test.cpp LIBS ak::hull)
ak_add_test(service_vm_commands_test CARDLESS SOURCES service_vm_commands_test.cpp LIBS ak::hull)
ak_add_test(socket_split_test CARDLESS SOURCES socket_split_test.cpp LIBS ak::hull)
ak_add_test(service_vm_host_test CARDLESS SOURCES service_vm_host_test.cpp LIBS ak::hull)
# storage-vm-nvme task 5: the storage VM supervisor.
ak_add_test(storage_vm_supervisor_test STORAGE_VM SOURCES storage_vm_supervisor_test.cpp LIBS ak::hull)
ak_add_test(tenant_memory_test SOURCES tenant_memory_test.cpp LIBS ak::hull)
ak_add_test(storage_relay_host_test STORAGE_VM SOURCES storage_relay_host_test.cpp LIBS ak::hull)
ak_add_test(storage_attach_test STORAGE_VM SOURCES storage_attach_test.cpp LIBS ak::hull)
ak_add_test(storage_vm_host_test CARDLESS STORAGE_VM SOURCES storage_vm_host_test.cpp LIBS ak::hull)
# storage-vm-nvme task 19b: a BlueField-2 host's storage VM sidebands.
ak_add_test(host_port_sidebands_test STORAGE_VM SOURCES host_port_sidebands_test.cpp LIBS ak::hull)
ak_add_test(hull_power_test CARDLESS SOURCES hull_power_test.cpp LIBS ak::hull)
ak_add_test(kvm_host_test CARDLESS SOURCES kvm_host_test.cpp LIBS ak::hull)
ak_add_test(helm_image_stream_test CARDLESS SOURCES helm_image_stream_test.cpp LIBS ak::hull)
# helm-kvm-guests task 4: software boards under hull, the sideband relay.
ak_add_test(hull_boards_test CARDLESS SOURCES hull_boards_test.cpp LIBS ak::hull)
ak_add_test(hull_tpm_proxy_test CARDLESS SOURCES hull_tpm_proxy_test.cpp LIBS ak::hull)
# kythira image-release-pipeline task 5: ak-image-sign's core.
ak_add_test(image_sign_test SOURCES image_sign_test.cpp LIBS ak::image_sign ak::objstore OpenSSL::Crypto)
if(AK_HAS_ZSTD)
  # Compresses the marker fixtures the way kythira's kernel build does.
  target_link_libraries(image_sign_test PRIVATE ${AK_ZSTD_TARGET})
endif()
target_compile_definitions(host_setup_test PRIVATE HULL_INIT_PATH="$<TARGET_FILE:hull-init>")
add_dependencies(host_setup_test hull-init)
ak_add_test(capabilities_test SOURCES capabilities_test.cpp LIBS ak::hull)
# cardless-host-option tasks 2 and 4: the refusals a build without
# CONFIG_AK_CARDLESS_HOSTS makes, or with it, that the refused keywords
# are the kvm parser's.
ak_add_test(cardless_off_test SOURCES cardless_off_test.cpp LIBS ak::hull ak::helm)
if(AK_CARDLESS_HOSTS)
  target_link_libraries(cardless_off_test PRIVATE ak::hull_kvm)
endif()
add_executable(fake_vmm fake_vmm.cpp)
target_link_libraries(fake_vmm PRIVATE ak::warnings)
if(AK_SANITIZE OR AK_FUZZ)
  # Like jail_probe: it runs under Landlock without /proc/self/maps.
  target_compile_options(fake_vmm PRIVATE -fno-sanitize=all)
  target_link_options(fake_vmm PRIVATE -fno-sanitize=all)
endif()
ak_add_test(vmm_launcher_test SOURCES vmm_launcher_test.cpp LIBS ak::hull
            ARGS -- $<TARGET_FILE:fake_vmm>)
ak_add_test(proto_envelope_test   SOURCES proto_envelope_test.cpp   LIBS ak::proto ak::helm)
ak_add_test(proto_map_update_test SOURCES proto_map_update_test.cpp LIBS ak::proto)
ak_add_test(proto_ec2_id_test     SOURCES proto_ec2_id_test.cpp     LIBS ak::proto)
ak_add_test(proto_storage_vm_layout_test SOURCES proto_storage_vm_layout_test.cpp LIBS ak::proto)
ak_add_test(proto_storage_vm_boot_test SOURCES proto_storage_vm_boot_test.cpp LIBS ak::proto)
ak_add_test(proto_report_test     SOURCES proto_report_test.cpp     LIBS ak::proto ak::helm)
ak_add_test(proto_link_test       SOURCES proto_link_test.cpp       LIBS ak::proto)
ak_add_test(proto_volume_test     SOURCES proto_volume_test.cpp     LIBS ak::proto)
ak_add_test(hold_master_test      SOURCES hold_master_test.cpp      LIBS ak::hold_master)
ak_add_test(hold_store_test       SOURCES hold_store_test.cpp       LIBS ak::hold_store)
# The crash suite replays every step of several workloads: under the
# sanitizers it takes about a minute even before the simulation entries
# share the runner's four CPUs with it.
set_tests_properties(hold_store_test PROPERTIES TIMEOUT 180)
ak_add_test(hold_server_test      SOURCES hold_server_test.cpp      LIBS ak::hold_server)
ak_add_test(hold_replication_test SOURCES hold_replication_test.cpp LIBS ak::hold_server)
ak_add_test(hold_role_test        SOURCES hold_role_test.cpp        LIBS ak::hold_role)
ak_add_test(khold_role_test       SOURCES khold_role_test.cpp       LIBS ak::khold_role)
ak_add_test(khold_launch_test     SOURCES khold_launch_test.cpp     LIBS ak::khold_role)
ak_add_test(khold_service_vm_test CARDLESS SOURCES khold_service_vm_test.cpp LIBS ak::khold_service_vm)
# The simulation (block-volume-service task 9): a short seed sweep in every
# run, and a long one under `ctest -C Nightly -L nightly`.
ak_add_test(hold_sim_test SOURCES hold_sim_test.cpp
            LIBS ak::hold_server ak::hold_master ak::oar_blk_volume
            ARGS --run_test=!long_sweep,movement,multi_attach)
# Under the sanitizers on a 4-CPU self-hosted runner, sharing it with the
# other entries, the base sweep takes about 90 s and the movement suite
# about 60 s; a GitHub-hosted runner is slower still. Each case keeps its
# own limit against a hang (sim_case_timeout_seconds), so these are only
# ceilings for a slow runner.
set_tests_properties(hold_sim_test PROPERTIES TIMEOUT 600)
# Tasks 17-18's suites as entries of their own.
foreach(_suite movement multi_attach)
  add_test(NAME hold_sim_${_suite}
           COMMAND hold_sim_test --log_level=test_suite --run_test=${_suite})
  set_tests_properties(hold_sim_${_suite} PROPERTIES TIMEOUT 600)
endforeach()
add_test(NAME hold_sim_nightly COMMAND hold_sim_test --run_test=long_sweep CONFIGURATIONS Nightly)
set_tests_properties(hold_sim_nightly PROPERTIES LABELS nightly TIMEOUT 7200)
ak_add_test(hold_node_test        SOURCES hold_node_test.cpp        LIBS ak::hold_server OpenSSL::Crypto)
ak_add_test(initiator_test        SOURCES initiator_test.cpp        LIBS ak::oar_blk_volume ak::hold_server)
ak_add_test(khold_initiator_test  SOURCES khold_initiator_test.cpp  LIBS ak::oar_blk_volume)
ak_add_test(network_volume_test   SOURCES network_volume_test.cpp   LIBS ak::oar_blk_volume ak::hold_role OpenSSL::Crypto)
ak_add_test(volume_copier_test    SOURCES volume_copier_test.cpp    LIBS ak::oar_blk)
ak_add_test(mirror_backend_test   SOURCES mirror_backend_test.cpp   LIBS ak::oar_blk)
ak_add_test(hydrating_backend_test SOURCES hydrating_backend_test.cpp LIBS ak::oar_blk_image ak::oar_blk_volume ak::hold_server)
ak_add_test(khold_volume_test     SOURCES khold_volume_test.cpp     LIBS ak::oar_blk_volume OpenSSL::Crypto)
ak_add_test(role_identity_test    SOURCES role_identity_test.cpp    LIBS ak::tls OpenSSL::Crypto)
ak_add_test(proto_hold_wire_test  SOURCES proto_hold_wire_test.cpp  LIBS ak::proto)
ak_add_test(proto_hold_wire_v2_test SOURCES proto_hold_wire_v2_test.cpp LIBS ak::proto)
ak_add_test(proto_volume_layout_test SOURCES proto_volume_layout_test.cpp LIBS ak::proto)
ak_add_test(crc32c_test           SOURCES crc32c_test.cpp           LIBS ak::common)
ak_add_test(identity_file_test    SOURCES identity_file_test.cpp    LIBS ak::common)
ak_add_test(proto_group_policy_test SOURCES proto_group_policy_test.cpp LIBS ak::proto ak::helm ak::hull)
ak_add_test(proto_vpc_config_test SOURCES proto_vpc_config_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_group_members_test SOURCES proto_group_members_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_instance_metadata_test SOURCES proto_instance_metadata_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_security_policy_test SOURCES proto_security_policy_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_edge_mapping_test SOURCES proto_edge_mapping_test.cpp LIBS ak::proto ak::hull)
ak_add_test(group_usage_test SOURCES group_usage_test.cpp LIBS ak::helm)
ak_add_test(security_usage_test SOURCES security_usage_test.cpp LIBS ak::helm)
ak_add_test(nat_usage_test SOURCES nat_usage_test.cpp LIBS ak::helm)
ak_add_test(stream_status_test SOURCES stream_status_test.cpp LIBS ak::helm)
ak_add_test(edge_feed_test SOURCES edge_feed_test.cpp LIBS ak::helm)
ak_add_test(proto_tunnel_peers_test SOURCES proto_tunnel_peers_test.cpp LIBS ak::proto)
ak_add_test(proto_cold_start_test SOURCES proto_cold_start_test.cpp LIBS ak::proto ak::helm ak::hull)
ak_add_test(proto_host_lifecycle_test SOURCES proto_host_lifecycle_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_host_image_test SOURCES proto_host_image_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_host_release_test SOURCES proto_host_release_test.cpp LIBS ak::proto ak::hull)
ak_add_test(model_profile_test SOURCES model_profile_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_boot_image_test SOURCES proto_boot_image_test.cpp LIBS ak::proto ak::hull)
ak_add_test(proto_card_test SOURCES proto_card_test.cpp LIBS ak::proto ak::helm ak::hull)
ak_add_test(proto_helm_kvm_test SOURCES proto_helm_kvm_test.cpp LIBS ak::proto ak::helm ak::hull)
ak_add_test(proto_storage_vm_test SOURCES proto_storage_vm_test.cpp LIBS ak::proto ak::helm ak::oar_net)
ak_add_test(proto_service_vm_test SOURCES proto_service_vm_test.cpp LIBS ak::proto ak::helm)
ak_add_test(proto_card_image_test SOURCES proto_card_image_test.cpp LIBS ak::proto)
ak_add_test(card_init_test SOURCES card_init_test.cpp LIBS ak::card ak::proto
  ARGS -- --init $<TARGET_FILE:ak-card-init> --pack $<TARGET_FILE:ak-card-pack>)
add_dependencies(card_init_test ak-card-init ak-card-pack)
ak_add_test(card_slots_test SOURCES card_slots_test.cpp LIBS ak::helm OpenSSL::Crypto)
ak_add_test(helm_disk_test CARDLESS SOURCES helm_disk_test.cpp LIBS ak::helm OpenSSL::Crypto)
ak_add_test(card_profile_test SOURCES card_profile_test.cpp LIBS ak::card ak::hull ak::proto)
ak_add_test(card_installer_test SOURCES card_installer_test.cpp LIBS ak::card ak::helm)
ak_add_test(card_status_test SOURCES card_status_test.cpp LIBS ak::helm)
ak_add_test(sideband_ethernet_test SOURCES sideband_ethernet_test.cpp LIBS ak::helm)
ak_add_test(sideband_port_test SOURCES sideband_port_test.cpp LIBS ak::helm)
ak_add_test(card_placement_keeper_test SOURCES card_placement_keeper_test.cpp LIBS ak::helm)
ak_add_test(service_vm_layout_test SOURCES service_vm_layout_test.cpp
            LIBS ak::helm ak::proto OpenSSL::Crypto)
ak_add_test(proto_vtep_credential_test SOURCES proto_vtep_credential_test.cpp LIBS ak::proto)
ak_add_test(proto_cell_key_test SOURCES proto_cell_key_test.cpp LIBS ak::proto)
ak_add_test(proto_vectors_test    SOURCES proto_vectors_test.cpp    LIBS ak::proto ak::hull)
ak_add_test(proto_batch_signature_test SOURCES proto_batch_signature_test.cpp
            LIBS ak::proto ak::hull OpenSSL::Crypto)
ak_add_test(controller_session_test SOURCES controller_session_test.cpp LIBS ak::helm)
ak_add_test(controller_link_test    SOURCES controller_link_test.cpp    LIBS ak::helm OpenSSL::Crypto)
ak_add_test(harbor_card_agent_test SOURCES harbor_card_agent_test.cpp LIBS ak::harbor_card_agent)
ak_add_test(harbor_controller_test SOURCES harbor_controller_test.cpp LIBS ak::harbor_controller ak::oar_net_bulk ak::hull OpenSSL::Crypto)
ak_add_test(bulk_fetch_test SOURCES bulk_fetch_test.cpp LIBS ak::oar_net_bulk ak::harbor_controller OpenSSL::Crypto)
ak_add_test(vpc_stream_test SOURCES vpc_stream_test.cpp LIBS ak::proto)
ak_add_test(lookup_entry_test SOURCES lookup_entry_test.cpp LIBS ak::proto)
ak_add_test(edge_group_test SOURCES edge_group_test.cpp LIBS ak::proto)
ak_add_test(stream_applier_test SOURCES stream_applier_test.cpp LIBS ak::oar_net)
ak_add_test(lookup_cache_test SOURCES lookup_cache_test.cpp LIBS ak::oar_net)
ak_add_test(key_store_test     SOURCES key_store_test.cpp     LIBS ak::helm)
ak_add_test(sealed_store_test SOURCES sealed_store_test.cpp LIBS ak::helm)
ak_add_test(image_cache_test SOURCES image_cache_test.cpp LIBS ak::helm OpenSSL::Crypto)
ak_add_test(host_boot_test SOURCES host_boot_test.cpp LIBS ak::helm OpenSSL::Crypto)
ak_add_test(release_fetch_test SOURCES release_fetch_test.cpp LIBS ak::helm)
ak_add_test(hardware_identity_test SOURCES hardware_identity_test.cpp LIBS ak::helm OpenSSL::Crypto)
ak_add_test(decommission_test SOURCES decommission_test.cpp LIBS ak::helm)
ak_add_test(media_sanitize_test SOURCES media_sanitize_test.cpp LIBS ak::helm)
ak_add_test(enrollment_test SOURCES enrollment_test.cpp LIBS ak::helm)
ak_add_test(attestation_test SOURCES attestation_test.cpp LIBS ak::helm)
ak_add_test(enrollment_wire_test SOURCES enrollment_wire_test.cpp LIBS ak::helm)
ak_add_test(enrollment_client_test SOURCES enrollment_client_test.cpp LIBS ak::helm OpenSSL::SSL OpenSSL::Crypto)
ak_add_test(boot_function_test SOURCES boot_function_test.cpp LIBS ak::helm)
ak_add_test(measured_boot_test SOURCES measured_boot_test.cpp LIBS ak::hull)
ak_add_test(boot_state_test SOURCES boot_state_test.cpp LIBS ak::helm)
ak_add_test(power_on_test SOURCES power_on_test.cpp LIBS ak::helm)
ak_add_test(redfish_test SOURCES redfish_test.cpp LIBS ak::helm)
ak_add_test(host_power_test SOURCES host_power_test.cpp LIBS ak::helm)
ak_add_test(http_boot_test SOURCES http_boot_test.cpp LIBS ak::helm)
ak_add_test(standing_set_keeper_test SOURCES standing_set_keeper_test.cpp LIBS ak::helm)
ak_add_test(standing_frames_test SOURCES standing_frames_test.cpp LIBS ak::helm)
ak_add_test(time_floor_test SOURCES time_floor_test.cpp LIBS ak::helm)
ak_add_test(cold_start_reports_test SOURCES cold_start_reports_test.cpp LIBS ak::helm)
ak_add_test(hpke_test          SOURCES hpke_test.cpp          LIBS ak::helm)
ak_add_test(virtqueue_test    SOURCES virtqueue_test.cpp    LIBS ak::oar_virtio)
ak_add_test(virtio_pci_test   SOURCES virtio_pci_test.cpp   LIBS ak::oar_virtio)
ak_add_test(oar_protocol_test SOURCES oar_protocol_test.cpp LIBS ak::helm ak::proto)
ak_add_test(oar_link_test     SOURCES oar_link_test.cpp     LIBS ak::helm)
ak_add_test(tunnel_keys_test  SOURCES tunnel_keys_test.cpp  LIBS ak::helm ak::oar_net ak::hull OpenSSL::Crypto)
ak_add_test(tunnel_keyring_test SOURCES tunnel_keyring_test.cpp LIBS ak::helm OpenSSL::Crypto)
ak_add_test(virtio_function_test SOURCES virtio_function_test.cpp LIBS ak::oar_virtio)
ak_add_test(virtio_net_test   SOURCES virtio_net_test.cpp   LIBS ak::oar_net)

# Python tests for the tooling around the C++ tree (the hull kernel config
# checker). Skipped, not failed, when no interpreter is found.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  add_test(NAME kernel_config_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/kernel_config_test.py -v)
  set_tests_properties(kernel_config_test PROPERTIES TIMEOUT 60)
  # The Kconfig defaults reader against kconfiglib (cardless-host-option
  # task 1).
  add_test(NAME kconfig_defaults_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/kconfig_defaults_test.py -v)
  set_tests_properties(kconfig_defaults_test PROPERTIES TIMEOUT 60)
  # harbor topology files and their render (harbor-virt-on-virt task 6).
  add_test(NAME topology_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/topology_test.py -v)
  set_tests_properties(topology_test PROPERTIES TIMEOUT 60)
  # harbor's slot wrapper for fault injection (harbor-virt-on-virt task 10).
  add_test(NAME harbor_board_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/harbor_board_test.py -v)
  set_tests_properties(harbor_board_test PROPERTIES TIMEOUT 120)
  # harbor's bluefield2 mode (bluefield2-control-card task 10): ak-bmc-sim
  # over TLS on loopback, and the two VMs' QEMU command lines.
  add_test(NAME bmc_sim_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/bmc_sim_test.py -v)
  set_tests_properties(bmc_sim_test PROPERTIES TIMEOUT 120)
  add_test(NAME harbor_bf2_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/harbor_bf2_test.py -v)
  set_tests_properties(harbor_bf2_test PROPERTIES TIMEOUT 60)
  # bench/bf2/run1.py (bluefield2-control-card task 13) against ak-bmc-sim
  # as the iDRAC and a fake ssh, before it meets the R640.
  add_test(NAME bench_bf2_run1_test
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/bench_bf2_run1_test.py -v)
  set_tests_properties(bench_bf2_run1_test PROPERTIES TIMEOUT 120)
  # hull's image tools: the initramfs writer and the PCR 11 predictor
  # (hull task 10).
  add_test(NAME hull_image_test
           COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/hull_image_test.py -v)
  set_tests_properties(hull_image_test PROPERTIES TIMEOUT 60)
  # ak-image-pack and ak-image-sign with openssl as the external signer
  # (kythira image-release-pipeline task 5).
  add_test(NAME image_sign_tool_test
           COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/image_sign_tool_test.py
                   $<TARGET_FILE:ak-image-pack> $<TARGET_FILE:ak-image-sign> -v)
  set_tests_properties(image_sign_tool_test PROPERTIES TIMEOUT 60)
  # ak-model-profile over models/, signed by ak-image-sign with openssl as
  # the external signer (host-model-profiles task 4).
  add_test(NAME model_profile_tool_test
           COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/model_profile_tool_test.py
                   $<TARGET_FILE:ak-model-profile> $<TARGET_FILE:ak-image-sign>
                   ${PROJECT_SOURCE_DIR}/models -v)
  set_tests_properties(model_profile_tool_test PROPERTIES TIMEOUT 60
    ENVIRONMENT "AK_CARDLESS_HOSTS=$<BOOL:${AK_CARDLESS_HOSTS}>")
  # hull/build-image.sh's release and baked-config rules (host-model-
  # profiles task 9); only its argument checks, which need no tools.
  add_test(NAME hull_build_image_test
           COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/hull_build_image_test.py
                   ${PROJECT_SOURCE_DIR}/hull/build-image.sh -v)
  set_tests_properties(hull_build_image_test PROPERTIES TIMEOUT 60)
  # release/installer_models.py over models/ (host-model-profiles task
  # 14): one kvm installer per model and what its installer.args may say.
  add_test(NAME installer_models_test
           COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/installer_models_test.py
                   ${PROJECT_SOURCE_DIR}/release/installer_models.py ${PROJECT_SOURCE_DIR}/models -v)
  set_tests_properties(installer_models_test PROPERTIES TIMEOUT 60)
endif()

# Kernel Geneve interop (oar-net task 4): the codec against the Linux geneve
# driver in two network namespaces. Needs root, so an ordinary ctest run
# reports it skipped (exit 77); CI runs the script under sudo.
add_executable(geneve_interop_peer geneve_interop_peer.cpp)
target_link_libraries(geneve_interop_peer PRIVATE ak::oar_net ak::warnings)
add_test(NAME geneve_interop
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/geneve_interop.sh $<TARGET_FILE:geneve_interop_peer>)
set_tests_properties(geneve_interop PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)

# Kernel WireGuard interop (oar-net task 10): needs root, so it skips in an
# ordinary ctest run; CI runs tests/wireguard_interop.sh under sudo.
add_executable(wireguard_interop_peer wireguard_interop_peer.cpp)
target_link_libraries(wireguard_interop_peer PRIVATE ak::oar_net ak::warnings)
add_test(NAME wireguard_interop
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/wireguard_interop.sh $<TARGET_FILE:wireguard_interop_peer>)
set_tests_properties(wireguard_interop PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)

# vpc-subnets-routing task 8: frames per second through the VSwitch,
# switched versus routed, at the VpcConfig limits. ctest runs a few
# thousand frames per case for its delivery checks; the baseline in the
# spec comes from a Release build with the default count.
add_executable(vswitch_bench vswitch_bench.cpp)
target_link_libraries(vswitch_bench PRIVATE ak::oar_net ak::warnings)
add_test(NAME vswitch_bench COMMAND vswitch_bench --frames 20000)
set_tests_properties(vswitch_bench PROPERTIES TIMEOUT 120)

# vpc-subnets-routing task 7: two network roles with TAP-backed NICs in
# network namespaces, real guest stacks routed between subnets, then
# through security groups (vpc-security-groups task 8, which holds a
# connection idle for 65 seconds). Root only, so an ordinary ctest run
# skips it; CI runs tests/vpc_netns.sh under sudo.
add_executable(vpc_netns_role vpc_netns_role.cpp)
target_link_libraries(vpc_netns_role PRIVATE ak::oar_net_role ak::hull ak::harbor_controller ak::warnings)
add_test(NAME vpc_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/vpc_netns.sh $<TARGET_FILE:vpc_netns_role>)
set_tests_properties(vpc_netns PROPERTIES TIMEOUT 300 SKIP_RETURN_CODE 77)
# vpc-internet-gateways task 10: two host roles (vpc_netns_role --edge1
# --edge2) and two edge roles (vpc_netns_edge) with an internet namespace,
# routed then on-link, with failover. Root only, like vpc_netns; CI runs
# tests/vpc_netns_edge.sh under sudo.
add_executable(vpc_netns_edge vpc_netns_edge.cpp)
target_link_libraries(vpc_netns_edge PRIVATE ak::oar_net_role ak::hull ak::warnings)
add_test(NAME vpc_netns_edge
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/vpc_netns_edge.sh $<TARGET_FILE:vpc_netns_role>
                 $<TARGET_FILE:vpc_netns_edge>)
set_tests_properties(vpc_netns_edge PROPERTIES TIMEOUT 400 SKIP_RETURN_CODE 77)
# Certified-VTEP coexistence (fleet-scale-networking task 4): three roles
# move from peer lists to credentials and back under traffic. Root only,
# like vpc_netns; CI runs tests/certified_netns.sh under sudo.
add_test(NAME certified_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/certified_netns.sh $<TARGET_FILE:vpc_netns_role>)
set_tests_properties(certified_netns PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
# Frames and streams side by side (fleet-scale-networking task 8): three
# roles move a live VPC to its stream and back under traffic. Root only,
# like vpc_netns; CI runs tests/stream_netns.sh under sudo.
add_test(NAME stream_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/stream_netns.sh $<TARGET_FILE:vpc_netns_role>)
set_tests_properties(stream_netns PROPERTIES TIMEOUT 180 SKIP_RETURN_CODE 77)
# Guest ports on representors (dpu-profiles task 7): veth pairs stand in
# for a BlueField-2's host functions and their representors. Root only,
# like vpc_netns; CI runs tests/guest_port_netns.sh under sudo.
add_test(NAME guest_port_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/guest_port_netns.sh $<TARGET_FILE:vpc_netns_role>)
set_tests_properties(guest_port_netns PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
# The bulk channel's fallback (fleet-scale-networking task 12a): a role
# with a frame store moves from SMBus-only frames to the bulk channel and
# back as the store cuts transfers and its link goes down. Root only;
# CI runs tests/bulk_netns.sh under sudo.
add_test(NAME bulk_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/bulk_netns.sh $<TARGET_FILE:vpc_netns_role>)
set_tests_properties(bulk_netns PROPERTIES TIMEOUT 240 SKIP_RETURN_CODE 77)
# Edge groups (fleet-scale-networking task 15): one edge group to two
# and back, forward mode and a re-home, with downloads running. Root
# only; CI runs tests/edge_groups_netns.sh under sudo.
add_test(NAME edge_groups_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/edge_groups_netns.sh $<TARGET_FILE:vpc_netns_role>
                 $<TARGET_FILE:vpc_netns_edge>)
set_tests_properties(edge_groups_netns PROPERTIES TIMEOUT 240 SKIP_RETURN_CODE 77)
# dpu-profiles task 3: the Ethernet mailbox through AF_PACKET on a veth
# pair. Root only, like vpc_netns; CI runs tests/ethernet_mailbox_netns.sh
# under sudo.
add_executable(ethernet_mailbox_peer ethernet_mailbox_peer.cpp)
target_link_libraries(ethernet_mailbox_peer PRIVATE ak::hull ak::warnings)
add_test(NAME ethernet_mailbox_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/ethernet_mailbox_netns.sh
                 $<TARGET_FILE:ethernet_mailbox_peer>)
set_tests_properties(ethernet_mailbox_netns PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
# The card's links and out-of-band address (ak-card-init's link and
# address lines) on a veth pair. Root only; CI runs tests/card_net_netns.sh
# under sudo.
add_executable(card_net_peer card_net_peer.cpp)
target_link_libraries(card_net_peer PRIVATE ak::card ak::warnings)
add_test(NAME card_net_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/card_net_netns.sh $<TARGET_FILE:card_net_peer>)
set_tests_properties(card_net_netns PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
# bluefield2-control-card task 9: the card sideband through AF_PACKET on a
# veth pair. Root only; CI runs tests/sideband_ethernet_netns.sh under sudo.
add_executable(sideband_ethernet_peer sideband_ethernet_peer.cpp)
target_link_libraries(sideband_ethernet_peer PRIVATE ak::helm ak::warnings)
add_test(NAME sideband_ethernet_netns
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/sideband_ethernet_netns.sh
                 $<TARGET_FILE:sideband_ethernet_peer>)
set_tests_properties(sideband_ethernet_netns PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)

# The guest's cooperative-detach helper, against a fake sysfs and procfs
# (block-volume-service task 13, Requirement 3.4).
add_test(NAME guest_eject_test
         COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/guest_eject_test.sh
                 ${PROJECT_SOURCE_DIR}/guest/ak-guest-eject)
set_tests_properties(guest_eject_test PROPERTIES TIMEOUT 60)

# harbor's Redfish case (dpu-profiles task 4): ak-bmc-power, helm's own
# RedfishPower over TLS, against harbor/redfish_mock.py on loopback.
find_package(Python3 COMPONENTS Interpreter QUIET)
find_program(AK_OPENSSL_CLI openssl)
if(Python3_Interpreter_FOUND AND AK_OPENSSL_CLI)
  add_test(NAME redfish_harbor
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/redfish_harbor.sh
                   $<TARGET_FILE:ak-bmc-power> ${Python3_EXECUTABLE}
                   ${PROJECT_SOURCE_DIR}/harbor/redfish_mock.py)
  set_tests_properties(redfish_harbor PROPERTIES TIMEOUT 120)
  # dpu-profiles tasks 3-5, bluefield2-control-card tasks 3-4: ak-helm on
  # the bluefield2 profile against the same mock, with veth ends for the
  # host port and the mailbox. Root only; CI runs
  # tests/helm_bluefield2_netns.sh under sudo.
  add_test(NAME helm_bluefield2_netns
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/helm_bluefield2_netns.sh
                   $<TARGET_FILE:ak-helm> ${Python3_EXECUTABLE}
                   ${PROJECT_SOURCE_DIR}/harbor/redfish_mock.py)
  set_tests_properties(helm_bluefield2_netns PROPERTIES TIMEOUT 180 SKIP_RETURN_CODE 77)
endif()

# harbor's sample ak-helm configuration must keep parsing.
add_test(NAME ak_helm_check
         COMMAND $<TARGET_FILE:ak-helm> --check ${PROJECT_SOURCE_DIR}/harbor/helm.conf.example)
set_tests_properties(ak_helm_check PROPERTIES TIMEOUT 30)

# helm's mailbox function over vfio-user (helm task 8): the probe serves it
# and harbor/mailbox_smoke.py drives it as a vfio-user client, no root or
# QEMU needed. Only where libvfio-user is built (CI builds without it).
if(AK_HAS_LIBVFIO_USER)
  find_package(Python3 COMPONENTS Interpreter)
  add_executable(mailbox_vfu_probe mailbox_vfu_probe.cpp)
  target_link_libraries(mailbox_vfu_probe PRIVATE ak::helm_vfu ak::warnings)
  if(Python3_Interpreter_FOUND)
    add_test(NAME mailbox_vfu_smoke
      COMMAND sh -c "sock=$(mktemp -u); \"$0\" \"$sock\" & probe=$!; if \"$1\" \"$2\" \"$sock\"; then wait $probe; else kill $probe; exit 1; fi"
              $<TARGET_FILE:mailbox_vfu_probe> ${Python3_EXECUTABLE}
              ${PROJECT_SOURCE_DIR}/harbor/mailbox_smoke.py)
    set_tests_properties(mailbox_vfu_smoke PROPERTIES TIMEOUT 60)
  endif()

  # storage-vm-nvme task 3: the vsock transport and memory window patches.
  if(AK_HAS_VFU_WINDOWS AND AK_HOST_STORAGE_VM)
    ak_add_test(vfu_storage_test STORAGE_VM SOURCES vfu_storage_test.cpp
                LIBS ak_libvfio_user ak::common ak::hull)
    target_compile_options(vfu_storage_test PRIVATE -Wno-pedantic)
    # Patch 0005: interrupts as notify records, tested against the relay.
    if(AK_HAS_VFU_NOTIFY)
      target_compile_definitions(vfu_storage_test PRIVATE AK_HAS_VFU_NOTIFY=1)
    endif()
    # Patch 0006: direct interrupt doorbells (task 12).
    if(AK_HAS_VFU_DIRECT)
      target_compile_definitions(vfu_storage_test PRIVATE AK_HAS_VFU_DIRECT=1)
    endif()
  endif()
endif()

# storage-vm-nvme task 3: SPDK links with its vfio-user and TCP transports.
if(AK_HAS_SPDK)
  ak_add_test(spdk_link_test SOURCES spdk_link_test.cpp LIBS ak::spdk ak::common)
  target_compile_options(spdk_link_test PRIVATE -Wno-pedantic)
  # Task 7: the AK bdev in a running SPDK app (no hugepages, no PCI).
  ak_add_test(ak_bdev_test SOURCES ak_bdev_test.cpp LIBS ak::oar_blk_spdk)
  target_compile_options(ak_bdev_test PRIVATE -Wno-pedantic)
  # Task 8: local volumes on drives (malloc bdevs stand in for the drives).
  ak_add_test(lvol_backend_test SOURCES lvol_backend_test.cpp
              LIBS ak::oar_blk_spdk)
  target_compile_options(lvol_backend_test PRIVATE -Wno-pedantic)
  # Task 8: drive admin commands, against an NVMe/TCP loopback drive (the
  # test's own NVMe-oF target over a malloc bdev).
  ak_add_test(drive_admin_test SOURCES drive_admin_test.cpp LIBS ak::oar_blk_spdk)
  target_compile_options(drive_admin_test PRIVATE -Wno-pedantic)
  # Task 9: a volume's NVMe controller as a guest sees it (NVMe/TCP
  # loopback in place of vfio-user; SPDK's host driver as the guest).
  ak_add_test(volume_controller_test SOURCES volume_controller_test.cpp
              LIBS ak::oar_blk_spdk)
  target_compile_options(volume_controller_test PRIVATE -Wno-pedantic)
  # Task 9: the virtio-blk option as a guest driver sees it over vfio-user
  # (a UNIX socket in place of vsock, with the doorbell page and windows).
  ak_add_test(virtio_controller_test SOURCES virtio_controller_test.cpp
              LIBS ak::oar_blk_spdk)
  target_compile_options(virtio_controller_test PRIVATE -Wno-pedantic)
  # Task 9: the storage VM's oar-blk role as helm drives it.
  ak_add_test(storage_role_test STORAGE_VM SOURCES storage_role_test.cpp
              LIBS ak::oar_blk_spdk_role ak::hold_server)
  # dpu-profiles task 8: a volume's iSCSI target as a guest's initiator
  # sees it (the test's own minimal initiator, CHAP over loopback).
  ak_add_test(iscsi_target_test SOURCES iscsi_target_test.cpp
              LIBS ak::oar_blk_spdk OpenSSL::Crypto)
  target_compile_options(iscsi_target_test PRIVATE -Wno-pedantic)
  # Task 17d: the target the guest firmware's iSCSI boot check logs in to
  # (hull/guest-firmware/check.sh), not a test of its own.
  add_executable(ak-iscsi-boot-target iscsi_boot_target.cpp)
  target_link_libraries(ak-iscsi-boot-target PRIVATE ak::oar_blk_spdk)
  target_compile_options(ak-iscsi-boot-target PRIVATE -Wno-pedantic)
  # Task 9: the storage VM's program as a service, helm on its sideband.
  ak_add_test(storage_vm_service_test STORAGE_VM SOURCES storage_vm_service_test.cpp
              LIBS ak::oar_blk_spdk_role)
  # Two of these SPDK apps started at once fail to start (spdk_app_start
  # with default options; seen under ctest -j4): never run them side by
  # side.
  set_tests_properties(ak_bdev_test lvol_backend_test drive_admin_test
                       volume_controller_test virtio_controller_test iscsi_target_test
                       PROPERTIES RESOURCE_LOCK spdk_app)
  # The storage VM's own (CONFIG_AK_HOST_STORAGE_VM).
  if(AK_HOST_STORAGE_VM)
    foreach(t storage_role_test storage_vm_service_test)
      target_compile_options(${t} PRIVATE -Wno-pedantic)
      set_tests_properties(${t} PROPERTIES RESOURCE_LOCK spdk_app)
    endforeach()
  endif()
endif()

# vpc-security-groups task 10: the SecurityEngine's cost in one VSwitch.
add_executable(security_bench security_bench.cpp)
target_link_libraries(security_bench PRIVATE ak::oar_net ak::warnings)
add_test(NAME security_bench COMMAND security_bench --flows 4096 --frames 20000)
set_tests_properties(security_bench PROPERTIES TIMEOUT 120)

# vpc-internet-gateways task 11: the edge forwarder with a full regional
# table (1,048,576 entries), and over real ports with --port/--peer.
add_executable(edge_bench edge_bench.cpp)
target_link_libraries(edge_bench PRIVATE ak::oar_net_role ak::harbor_controller ak::hull
                      OpenSSL::Crypto ak::warnings)
add_test(NAME edge_bench COMMAND edge_bench --entries 65536 --frames 20000)
set_tests_properties(edge_bench PROPERTIES TIMEOUT 120)
# fleet-scale-networking task 16: the edge slice over the bulk channel.
add_test(NAME edge_bench_bulk COMMAND edge_bench --bulk on --entries 65536)
set_tests_properties(edge_bench_bulk PROPERTIES TIMEOUT 120)

# fleet-scale-networking task 16: a role holding 1,048,576 stream NIC
# entries (memory, apply time per delta). ctest runs it small; the design's
# figures come from a Release build with the defaults.
add_executable(stream_scale_bench stream_scale_bench.cpp)
target_link_libraries(stream_scale_bench PRIVATE ak::oar_net_role ak::hull OpenSSL::Crypto ak::warnings)
add_test(NAME stream_scale_bench COMMAND stream_scale_bench --nics 65536 --vnis 4 --deltas 2000)
set_tests_properties(stream_scale_bench PROPERTIES TIMEOUT 120)

# fleet-scale-networking task 16: 50,000 certified peers on one edge
# role's Tunnel (memory, handshakes per second).
add_executable(certified_peer_bench certified_peer_bench.cpp)
target_link_libraries(certified_peer_bench PRIVATE ak::oar_net ak::hull OpenSSL::Crypto ak::warnings)
add_test(NAME certified_peer_bench COMMAND certified_peer_bench --peers 2000)
set_tests_properties(certified_peer_bench PROPERTIES TIMEOUT 120)
