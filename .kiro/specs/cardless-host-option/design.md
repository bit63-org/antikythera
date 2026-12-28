# Design Document — A build option for cardless hosts

## Overview

```
antikythera                                   kythira
Kconfig                                       Kconfig "Service Modules"
 └ AK_CARDLESS_HOSTS (default n)               └ ANTIKYTHERA_CARDLESS_HOSTS (default n)
     │                                             │ used by metal, ec2, khold
     ├ CMake: gated libraries/binaries             ├ CMake: gated sources per module
     ├ ak/autoconf.hpp: AK_CARDLESS_HOSTS 0|1      ├ kythira/autoconf.hpp
     ├ refusals in config parsers                  ├ refusal at enrollment
     └ "unsupported" for kvm-only commands         └ no host_power relay to hull
CI: configs/ci_full_defconfig = on, default leg = off (both repos)
```

The switch is a build option, not a runtime flag. Clark asked for the
code to be disabled, and code that is not linked cannot be reached by a
configuration mistake or a compromised controller.

## Kconfig in antikythera (Requirement 1)

antikythera takes kythira's `kconfig-integration` as built, cut down to
what one symbol needs:

- `Kconfig` at the root (`mainmenu "AntiKythera Build Configuration"`),
  with one menu, "Host profiles", holding `AK_CARDLESS_HOSTS`.
- `cmake/Kconfig.cmake`: finds python3 and kconfiglib. It applies
  `AK_KCONFIG=<defconfig>` or `.config`, and writes
  `<build>/generated/ak/autoconf.hpp` and a CMake fragment that sets
  each symbol as a cache variable. Without kconfiglib it sets each
  symbol to its Kconfig default, which `scripts/kconfig/defaults.py`
  reads from the `Kconfig` file itself, so there is still one source of
  truth. `-DAK_CARDLESS_HOSTS=ON|OFF` overrides the default and is a
  configure error against a `.config` or defconfig that disagrees.
- The `menuconfig`, `guiconfig`, `savedefconfig` and `kconfig-check`
  targets, with the same "install kconfiglib" error stubs as kythira.
- `configs/ci_full_defconfig` (everything on), so CI names its settings
  the way kythira's does.

The generated header is a generated file, so it gets no copyright
header. Its template in `cmake/Kconfig.cmake` does.

## What the antikythera option gates (Requirement 2)

**Compiled only with the option on:**

| Area | Sources |
|---|---|
| hull `kvm` host | `hull/kvm_config`, `kvm_host`, `helm_supervisor`, `software_board`, `sideband_relay`, `tpm_proxy`, `tpm_filter`, `helm_disk_boot`, `hull_power` |
| storage VM (under `AK_HOST_STORAGE_VM` instead, Requirement 5) | `hull/storage_vm_*`, `storage_relay*`, `storage_attach`; `oar/blk/spdk/storage_vm_*`; `hull/build-storage-vm.sh`, `storage-vm-smoke.sh` |
| service VMs | `hull/service_vm_host`, `service_vm_supervisor`, `service_vm_commands`; `khold/service_vm_link` |
| helm `kvm` | `helm/vsock_link`, `vsock_binding`, `helm_disk`, `helm_disk_boot`, the `kvm` branches of `helm_config` and `helm_main`, `RelayedBootControl`, the `host_power` relay |
| installers and images | `ak-host-install` (`card/host_install_main`), `hull/build-helm-guest.sh`, `build-installer.sh`, `helm-guest-smoke.sh`, `install-smoke.sh`, the `helm-guest` and `host-installer` kernel variants |
| Requirement 12 | the agent's frame fetch, `PROVISIONED`, helm's kvm frame writer and `service_vm_layout` keeper |
| tests and fuzz | every test of the above, such as `hull_kvm_test`, `kvm_host_test`, `hull_tpm_proxy_test`, `storage_vm_*_test`, `service_vm_*_test`, `khold_service_vm_test` and `vsock_*_test`, and the fuzz targets of the gated parsers |

Each area is its own static library (`ak_hull_kvm`, `ak_storage_vm`,
...) that the binaries link only when `AK_CARDLESS_HOSTS` is on, so the
gate is one `if()` per library rather than `#if` through every file.
`#if AK_CARDLESS_HOSTS` appears only where shared code branches into a
gated area: hull-init's and hull-agent's `kvm` path, `host_setup`'s
`profile`, `storage-vm` and `service-vm` lines, helm's profile switch,
and ak-khold's `--sideband vsock:` option.

**Kept in every build:** the wire codecs and their number reservations
(`proto/helm_kvm`, `proto/storage_vm*`, `proto/service_vm`, frame v3,
mailbox kinds, link records), their signing vectors and fuzz targets,
and the chunked `provision` codec. Keeping them means the wire formats
never depend on the build: a card build still decodes every record a
controller can send, and answers a kvm-only one as `unsupported`
(mailbox result code, report `fault` for link records) instead of
mis-decoding it. `service_vm_config` (the layout parser) and
`nvme_admin` stay too, because a BlueField-2 storage host (the
Requirement 11 follow-up) would use them without `kvm`.

**Refusals with the option off.** hull-init stops the boot, as it does
for any bad allow-list line, on `profile kvm`, any `helm-guest`,
`board`, `tpm-proxy`, `storage-vm*` or `service-vm*` line, and on a
provisioning frame whose layout is non-empty. The message is `built
without AK_CARDLESS_HOSTS`. ak-helm refuses `profile kvm` in
`helm.conf` the same way, and its `boot_image` keeper refuses kinds
`helm_guest`, `storage_vm` and `service_vm` with `PolicyVerdict::
wrong_kind`.

**A consequence to note.** Service VMs exist only on `kvm` hosts today,
so a default build has no service VMs at all until the BlueField-2
storage host follow-up is built. Then the service VM host moves outside
the gate and only its `kvm` pieces (TPM proxy vTPM, vsock sidebands)
stay inside.

## The storage VM option (Requirement 5)

`AK_HOST_STORAGE_VM` sits beside `AK_CARDLESS_HOSTS` in "Host
profiles". The storage VM row of the table above moves under it, and
the two options combine like this:

| `AK_HOST_STORAGE_VM` | `AK_CARDLESS_HOSTS` | Built |
|---|---|---|
| n | n | card hosts only (the default) |
| y | n | card hosts, plus a storage VM on a `bluefield2` host in place of the card's oar-blk (`storage-vm-nvme` Requirement 19) |
| n | y | cardless hosts with oar-blk as a software board, no storage VM |
| y | y | everything on `main` today, plus Requirement 19 |

`AK_DIRECT_DRIVES` (Requirement 6) is orthogonal to all four rows.

`ak_storage_vm` (relay, windows, supervisor, `ak-storage-vm`) is linked
when `AK_HOST_STORAGE_VM` is on. Its helm-side interface has two ends:
the host-port end, built with `AK_HOST_STORAGE_VM`, and the vsock end
to a helm guest, built only when both options are on, inside
`ak_hull_kvm`. hull-init's `storage-vm` lines are accepted under
`profile bluefield2` with the first option, and under `profile kvm` with
both. kythira's `ANTIKYTHERA_HOST_STORAGE_VM` (depends on EC2) gates
EC2 choosing `host_storage` and the placement rule for tenants that
require card-held keys.

## Direct drives and EC2's acceptance policy (Requirements 6-7)

`AK_DIRECT_DRIVES` is the third symbol in "Host profiles", independent of
the other two. It gates `storage-vm-nvme` Requirement 20 (the allow-list
lines, the `nvme_drive` device, the release path) in `ak_hull_direct`.
The `nvme_admin` sanitize it uses stays outside every gate.

On the kythira side, the build options decide what EC2 can accept, and
the operator settings decide what it does accept:

```
hello / hardware_identity ─► data layer: modes = {direct_drive bit, storage_vms>0 or host_storage}
                                         settings (ec2 profile, admin API, default false)
   mode refused, new server     ─► refuse like an unknown server, status "refused: ..."
   mode refused, server in use  ─► cordon: no new placements, operator told, normal drain
   all modes accepted           ─► admitted as today
```

- The settings live in the EC2 profile beside `throttling`, and the
  data layer holds them in its Raft state, so every fleet node applies
  the same decision. A change goes through the admin API and is audited.
- A build without `ANTIKYTHERA_DIRECT_DRIVES` or
  `ANTIKYTHERA_HOST_STORAGE_VM` pins the matching setting to `false`.
  The check itself is always built, so even a default kythira refuses
  such hosts.
- Trust: the modes come from bytes helm reports, but they mirror
  `hull.conf`, which sits in the signed UKI that PCR 11 measures. When
  the release pipeline spec records each hull release's allow-list
  modes, EC2 can also check the reported modes against the attested
  release. Until then, a lying helm could hide a mode, but no host can
  use a mode its image does not allow.

## What the kythira option gates (Requirement 3)

One symbol for three modules, since a cardless host touches metal, EC2
and khold, and the modules cannot include each other
(`scripts/check_module_boundaries.py`). Kconfig symbols are global, so
`ANTIKYTHERA_CARDLESS_HOSTS` sits in "Service Modules" with `depends on
METAL`, and each module reads it from `kythira/autoconf.hpp`.

- **metal:** the `hosted_tpm` / `hosted_software` trusts and the
  `allow_hosted_software` flag (Requirement 6.7-6.9); the S3 service
  VM's enrollment through the host TPM proxy, the host's PCR 15 record
  and `service_vm_frame_fault` (task 16a); service VM reports 43/44 and
  `drive_sanitizer` (16c); sending `service_vm_layout`; the service VM
  images (task 7c, `images/kernel/service-vm.config`). Enrollment with
  the option off refuses a host that reports profile `kvm` or custody
  `hosted_*`, with the reason `cardless antikythera hosts are not
  enabled in this build`.
- **EC2:** relaying `host_power` cycle and off to hull (task 16b); the
  card's `host_power` path stays.
- **khold:** the khold service VM image (task 32a). khold's
  `linux`-host role is not affected.
- **Not gated:** the metal registry's `linux` hosts and their
  `khold` / `s3_storage` roles, antikythera card hosts, and the record
  codecs (kythira decodes what antikythera sends, whatever either was
  built with).

## CI and harbor (Requirement 4)

antikythera:

- `ci.yml` build legs (gcc-14, clang-19), clang-tidy and the fuzz smoke
  configure with `-DAK_KCONFIG=configs/ci_full_defconfig` (both options
  on), so every test runs on every PR as today. A third leg uses
  `configs/ci_storage_vm_only_defconfig` (only `AK_HOST_STORAGE_VM`) and
  checks that `profile kvm` is refused while `storage-vm` under
  `bluefield2` parses.
- A new `build (default config)` leg configures with no defconfig. It
  builds everything that is left, runs the remaining tests, and runs
  `cardless_off_test`, which feeds each refused line, profile, image
  kind and command to the real parser and handler and checks the
  refusal.
- `harbor-kvm.yml`, `storage-vm-cloud-hypervisor.yml`, `vfio-user.yml`
  (its storage VM part) and `ci.yml`'s `hull-image` job (helm guest
  and host installer) use `ci_full_defconfig`.
  `harbor/kvm.sh build` passes it and prints `AK_CARDLESS_HOSTS=y`.
  `harbor-bluefield2.yml` stays on the default, which also shows that a
  card host works without the option.
- `kernel-config` checks every kernel variant's config whatever the
  option. Config files are not code, and the check is cheap.

kythira:

- `ci_full_defconfig` sets `CONFIG_ANTIKYTHERA_CARDLESS_HOSTS=y`. The
  metal, EC2 and khold module workflows already use it.
- A new `configs/ci_no_cardless_defconfig` (METAL, EC2, KHOLD on,
  cardless off) gets the same kind of module-off configure that
  `ci_no_metal_defconfig` has, plus the enrollment refusal test.
- Release images take the default.

## Sequencing with work in flight

AK #363 (hull 12f harbor case) and #353 (storage VM latency) add code
and harbor steps in the gated areas. Building this after they merge
avoids rebasing them over a moved tree. Each gated file they add only
needs to join its area's library. #366's task 13 is written to be built
inside the gate. Nothing here changes behaviour with the option on, so
the open threads need no change until this lands.

## Alternatives not taken

- **A runtime flag** (refuse `profile kvm` unless `hull.conf` says
  `allow-cardless`). This is simpler, but it leaves the code linked.
  Clark asked for the code to be disabled.
- **One option per area** (kvm, storage VM, service VMs). Service VMs
  run only on `kvm` hosts, so they stay under `AK_CARDLESS_HOSTS`. The
  storage VM got its own option once Clark asked for it on BlueField-2
  hosts (Requirement 5): four combinations, three CI configurations.
- **Default on, with a release defconfig off.** This contradicts "default
  to disabled".
