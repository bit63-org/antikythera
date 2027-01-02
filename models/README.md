# Server models

One directory per server model (`.kiro/specs/host-model-profiles/`): the
per-model configuration that used to be baked into each hull image, now
built into a signed **model profile** and delivered with the
Provisioning frame, so one hull image boots every model.

```
models/<name>/hull.conf        hull's allow-list (src/hull/host_setup.hpp); required
models/<name>/helm.conf        the helm guest's per-model lines (kvm hosts); optional
models/<name>/card-init.conf   ak-card-init's per-machine lines; optional
models/<name>/installer.args   ak-host-install's arguments (kvm models); required there
```

`installer.args` is not part of the profile: the kvm installer runs
before hull and helm, so its arguments go on the installer UKI's command
line, and the release builds one installer per kvm model
(`release/installer_models.py`, host-model-profiles task 14). They are
`--disk DEV`, the model's helm disk (required), and `--check-device BDF`
for each function hull will need alone in its IOMMU group (repeatable);
nothing else.

A model's memory and cores are in its `hull.conf` too: `hugepages <n>`
(or `hugepages keep <GiB>`) and `guest-cpus <cpulist>`, which a release
hull applies at boot because its command line cannot carry
`hugepages=` or `isolcpus=` (`src/hull/host_setup.hpp`).

`<name>` is the model's name in the profile and in the controller's
host records: 1 to 24 of `[a-z0-9-]`, not starting with `-`. A model
whose hosts boot from a disk says `server-id partition` (the frame and
profile are on its ak-provisioning partition); one whose hosts HTTP-boot
from a BlueField-2 says `server-id mailbox` (helm sends both over the
mailbox, task 7).

| Model            | What it is                                                   |
|------------------|--------------------------------------------------------------|
| `harbor-kvm`     | harbor's kvm host (`harbor/kvm.sh`), built only with AK_CARDLESS_HOSTS |
| `harbor-bf2`     | harbor's BlueField-2 host (`harbor/bluefield2.sh hull-boot`), two guest NIC functions |
| `harbor-bf2-one` | the same host with one guest NIC function: hull-boot's second model on the same image |

Building and signing one (the release pipeline does the same, with the
signer in AWS KMS):

```
ak-model-profile --release 42 --key-id 1 models/harbor-kvm out/harbor-kvm
ak-image-sign --signed-bytes profile out/harbor-kvm > signed-bytes   # 160 bytes
#   ... sign signed-bytes with the image key (Ed25519, raw) -> profile.sig
ak-image-sign --image-keys "1:<hex>" --sig-profile profile.sig out/harbor-kvm
#   prints the profile's SHA-256: what frame v4 names and the boot store
#   serves it under (v1/profiles/<digest>)
```

Both tools check every section with the reader that will read it, so a
profile that signs is one hull accepts. These files are reviewed like
code: a change to a model's allow-list changes which devices hull may
hand a tenant.
