# SPDK's configure options for the storage VM, shared by portfile.cmake and
# .github/scripts/build-spdk.sh (which reads the quoted options below).
# Built: the NVMe driver, bdev layer, lvol, NVMe-oF target with the TCP and
# vfio-user transports, and the iSCSI target. Left out: everything that
# needs hardware or libraries the storage VM does not have (RDMA, FC,
# io_uring, Ceph, DAOS, OCF, xNVMe, crypto, FUSE, CUSE, ublk, vhost and
# virtio), plus SPDK's apps, examples and tests.
#
# --target-arch: SPDK's default is -march=native for SPDK and DPDK both,
# which ties the build to the CPU it ran on (a build host with AVX-512
# makes a storage VM image that dies with SIGILL in DPDK's start-up on a
# CPU without it). The storage VM image is one signed file for every
# server of a release, so it targets x86-64-v2 (SSE4.2 and POPCNT, DPDK's
# floor); ISA-L and OpenSSL pick their vector code at run time.
set(SPDK_CONFIGURE_OPTIONS
    "--target-arch=x86-64-v2"
    "--without-shared"
    "--disable-tests"
    "--disable-unit-tests"
    "--disable-examples"
    "--disable-apps"
    "--without-crypto"
    "--without-isal-crypto"
    "--without-fio"
    "--without-xnvme"
    "--without-vhost"
    "--without-virtio"
    "--without-rbd"
    "--without-rdma"
    "--without-fc"
    "--without-daos"
    "--without-ocf"
    "--without-uring"
    "--without-iscsi-initiator"
    "--without-fsdev"
    "--without-nvme-cuse"
    "--without-ublk"
    "--without-idxd"
    "--without-dpdk-compressdev"
    "--without-vtune"
)
