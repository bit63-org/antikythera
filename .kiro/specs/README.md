# Specs

Kiro-style specs, one directory per major piece: `requirements.md`
(user stories and EARS acceptance criteria), `design.md`, `tasks.md`.
Steering that applies to all of them is in `../steering/`.

| Spec | Piece | Status (top-level tasks ticked, January 1, 2027) |
|---|---|---|
| [helm-control-plane](helm-control-plane/) | Control-plane role: mailbox, device pool, keys, sideband, power sequencing | 13/14 |
| [hull-host-agent](hull-host-agent/) | Minimal host image and agent: VFIO, jailed Cloud Hypervisor, lifecycle, khold/S3 service VMs | 12/13 |
| [oar-net-data-plane](oar-net-data-plane/) | virtio-net, VPC switching, Geneve VTEP with NIC IDs, WireGuard | 21/22 |
| [oar-blk-data-plane](oar-blk-data-plane/) | virtio-blk with transparent per-VM AES-XTS, crypto-erase, lazy S3 image volumes | 13/16 |
| [block-volume-service](block-volume-service/) | hold: replicated network volumes for VM guests (EBS-like), failover, rebuild, live moves, snapshots | 20/24 (21-22 superseded by khold) |
| [oar-gpu-data-plane](oar-gpu-data-plane/) | GPUs: designed now, built after network and storage | designed |
| [harbor-virt-on-virt](harbor-virt-on-virt/) | Nested-KVM prototype of the whole system | 10/10 |
| [controller-interface](controller-interface/) | Signed commands, mappings, inventory; kythira EC2 mapping | 14/16 |
| [vpc-subnets-routing](vpc-subnets-routing/) | VPC CIDR blocks, subnets, the distributed implicit router, route tables (`local` and NIC targets) | 9/12 |
| [vpc-security-groups](vpc-security-groups/) | Stateful security groups: per-NIC connection tracking and rules in oar-net, the signed `SecurityPolicy` frame | 9/13 |
| [vpc-internet-gateways](vpc-internet-gateways/) | Internet and egress-only gateways, Elastic IPs and NAT gateways: a stateless edge fleet doing 1:1 translation, NAT in port blocks at the source VTEP | 11/16 |
| [cold-start](cold-start/) | Server side of kythira's AZ cold start: helm's sealed store, LKG boot, local staggered power-on, standing starts of pinned instances, replay protection across reboots | 9/11 |
| [fleet-scale-networking](fleet-scale-networking/) | Certified VTEP credentials instead of peer lists, stable tunnel keys, VPC delta streams, bulk frames over Ethernet, mapping lookups, edge groups, reusable VNIs and MACs | 19/21 |
| [server-provisioning](server-provisioning/) | helm's side of the kythira metal host lifecycle: enrollment, host power and boot, decommission | 7/8 |
| [dpu-profiles](dpu-profiles/) | Hardware profiles: BlueField-2 first (Ethernet mailbox, BMC power, HTTP boot, virtio-net guest NICs (VF fallback), NVMe/TCP volumes), BlueField-3 later behind the same interfaces | 5/10 |
| [bluefield2-control-card](bluefield2-control-card/) | The BlueField-2 as the server's control-plane computer: our signed card image on its Arm cores, host restriction, a parked host and BMC-driven power and cold start, the 8-core budget, combined or split (two-card) placement, harbor's card VM | 10/15 |
| [helm-kvm-guests](helm-kvm-guests/) | Cardless hosts: the `kvm` profile, helm in one to three KVM guests started and fenced by hull, oar roles as jailed vfio-user software boards (harbor one level down), host TPM proxy, a boot disk helm writes, drain-based migration to and from cards | 6/15 |
| [storage-vm-nvme](storage-vm-nvme/) | A small storage VM as a stand-in for a SNAP DPU: host NVMe drives by VFIO, SPDK and oar-blk inside, an emulated NVMe controller per volume for guests through a host relay and memory windows, local and khold back ends, NVMe/TCP and iSCSI to guests, a path onto BlueField SNAP | 12/20 |
| [cardless-host-option](cardless-host-option/) | Kconfig in antikythera and two build options, off by default: one for cardless host support (`kvm` profile, service VMs), one for the host storage VM (also on BlueField-2 hosts), one for direct-attached drives, and EC2 refusing hosts by storage mode | 7/8 |
| [host-model-profiles](host-model-profiles/) | One hull, installer and helm guest image for every server model: the per-model allow-list moves into a model profile signed by the image key and named by the measured Provisioning frame; mailbox found without it; chunked provisioning for HTTP Boot | 11/15 |
| [backplane-hardware](backplane-hardware/) | Physical PCIe backplane requirements | deferred |
| [build-and-ci](build-and-ci/) | Toolchain, vcpkg, caching and CI, following kythira | 10/11 |

Suggested order: build-and-ci → harbor phases 1–2 → helm + hull (phase 3)
→ oar-blk (phase 4) → oar-net (phase 5) → controller-interface → GPU.

The remaining AWS VPC features (gateways, NACLs, peering and more) are
mapped against these specs in
[docs/vpc-gap-analysis.md](../../docs/vpc-gap-analysis.md). The EBS
features are mapped the same way in
[docs/ebs-gap-analysis.md](../../docs/ebs-gap-analysis.md).
