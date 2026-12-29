# SPDK v26.09 (spdk/spdk, BSD-3-Clause) for the storage VM
# (antikythera .kiro/specs/storage-vm-nvme/ task 3).
#
# SPDK's own submodules are fetched here by commit, since vcpkg_from_git
# does not fetch submodules: DPDK (SPDK's fork, the commit v26.09 pins) and
# ISA-L. libvfio-user is not SPDK's submodule copy but the libvfio-user
# overlay port's commit and patches (vsock transport, memory windows), so
# the storage VM and the host speak to the same library. SPDK v26.09 still
# calls the pre-v0.8 interface; patch 0001 is upstream's update to v0.8
# (SPDK master, which pins this exact commit) and 0002 an alignment fix
# that came with it; 0003 leaves out the Python package, which nothing
# here uses and whose install needs uv.
#
# .github/scripts/build-spdk.sh builds the same thing without vcpkg and
# reads these pins from this file: keep the set() lines as they are.
set(SPDK_REF 0bbb7fe4dccfb31e8d446da8822360704949d1e9)  # v26.09
set(DPDK_REF 37a1a9b926b4678141931f2f22e7a877b5b565c2)  # spdk/dpdk, as v26.09 pins
set(ISAL_REF 7c3479e0a9dac17f448603ec1ad64c7c625f530c)  # intel/isa-l, as v26.09 pins

vcpkg_from_git(
    OUT_SOURCE_PATH SOURCE_PATH
    URL https://github.com/spdk/spdk.git
    REF ${SPDK_REF}
    PATCHES
        0001-libvfio-user-update-to-v0.8.patch
        0002-nvmf-vfio-user-align-the-dma_sg_t-array-in-requests.patch
        0003-makefile-do-not-install-the-python-package.patch
        0004-nvmf-write-protect-a-namespace-whose-bdev-takes-no-writes.patch
        0005-nvmf-let-a-subsystem-set-its-firmware-revision.patch
        0006-iscsi-add-an-api-for-embedding-the-target.patch
        0007-nvmf-vfio-user-serve-a-host-relay-over-vsock.patch
        0008-vfu-serve-a-virtio-blk-endpoint-to-a-host-relay.patch
        0009-iscsi-listen-on-more-than-one-address-in-a-portal-group.patch
)
vcpkg_from_git(
    OUT_SOURCE_PATH DPDK_PATH
    URL https://github.com/spdk/dpdk.git
    REF ${DPDK_REF}
)
vcpkg_from_git(
    OUT_SOURCE_PATH ISAL_PATH
    URL https://github.com/intel/isa-l.git
    REF ${ISAL_REF}
)

# libvfio-user: the sibling port's REF and patches.
set(LVU_PORT "${CMAKE_CURRENT_LIST_DIR}/../libvfio-user")
file(STRINGS "${LVU_PORT}/portfile.cmake" LVU_REF_LINE REGEX "^[ \t]*REF[ \t]+[0-9a-f]+")
string(REGEX REPLACE "^[ \t]*REF[ \t]+([0-9a-f]+).*" "\\1" LVU_REF "${LVU_REF_LINE}")
file(GLOB LVU_PATCHES "${LVU_PORT}/*.patch")
list(SORT LVU_PATCHES)
vcpkg_from_git(
    OUT_SOURCE_PATH LVU_PATH
    URL https://github.com/nutanix/libvfio-user.git
    REF ${LVU_REF}
    PATCHES ${LVU_PATCHES}
)

foreach(sub IN ITEMS dpdk isa-l)
    file(REMOVE_RECURSE "${SOURCE_PATH}/${sub}")
endforeach()
file(COPY "${DPDK_PATH}/" DESTINATION "${SOURCE_PATH}/dpdk")
file(COPY "${ISAL_PATH}/" DESTINATION "${SOURCE_PATH}/isa-l")

# SPDK builds in its tree with its own make; one release build.
set(VCPKG_BUILD_TYPE release)
set(VCPKG_POLICY_MISMATCHED_NUMBER_OF_BINARIES enabled)
# spdk/config.h and rte_build_config.h record build paths as plain
# strings (the libvfio-user source and the DPDK driver directory, which
# is empty here since the build is static); nothing reads them at run time.
set(VCPKG_POLICY_SKIP_ABSOLUTE_PATHS_CHECK enabled)
vcpkg_find_acquire_program(NASM)
get_filename_component(NASM_DIR "${NASM}" DIRECTORY)
vcpkg_add_to_path(PREPEND "${NASM_DIR}")

include("${CMAKE_CURRENT_LIST_DIR}/configure-options.cmake")
vcpkg_execute_required_process(
    COMMAND ./configure --prefix=${CURRENT_PACKAGES_DIR} --with-vfio-user=${LVU_PATH}
            ${SPDK_CONFIGURE_OPTIONS}
    WORKING_DIRECTORY "${SOURCE_PATH}"
    LOGNAME configure-${TARGET_TRIPLET}
)
vcpkg_execute_build_process(
    COMMAND make -j${VCPKG_CONCURRENCY}
    WORKING_DIRECTORY "${SOURCE_PATH}"
    LOGNAME build-${TARGET_TRIPLET}
)
vcpkg_execute_build_process(
    COMMAND make install
    WORKING_DIRECTORY "${SOURCE_PATH}"
    LOGNAME install-${TARGET_TRIPLET}
)
# Static only (see .github/scripts/build-spdk.sh), and ISA-L by name rather
# than by its path in the build tree.
file(GLOB_RECURSE SPDK_SHARED "${CURRENT_PACKAGES_DIR}/lib/*.so" "${CURRENT_PACKAGES_DIR}/lib/*.so.*")
if(SPDK_SHARED)
    file(REMOVE ${SPDK_SHARED})
endif()
file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/lib/dpdk")
file(READ "${CURRENT_PACKAGES_DIR}/lib/pkgconfig/spdk_syslibs.pc" SPDK_SYSLIBS_PC)
string(REGEX REPLACE "[^ ]*/isa-l/\\.libs/libisal\\.a" "-lisal" SPDK_SYSLIBS_PC "${SPDK_SYSLIBS_PC}")
file(WRITE "${CURRENT_PACKAGES_DIR}/lib/pkgconfig/spdk_syslibs.pc" "${SPDK_SYSLIBS_PC}")
vcpkg_fixup_pkgconfig()

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/bin")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
