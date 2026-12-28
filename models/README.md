# Server models

One directory per server model (`.kiro/specs/host-model-profiles/`): the
per-model configuration that used to be baked into each hull image, now
built into a signed **model profile** and delivered with the
Provisioning frame, so one hull image boots every model.

```
models/<name>/hull.conf        hull's allow-list (src/hull/host_setup.hpp); required
models/<name>/helm.conf        the helm guest's per-model lines (kvm hosts); optional
models/<name>/card-init.conf   ak-card-init's per-machine lines; optional
```

`<name>` is the model's name in the profile and in the controller's
host records: 1 to 24 of `[a-z0-9-]`, not starting with `-`. Every
`hull.conf` here says `server-id partition` until profiles can come over
the mailbox on an HTTP Boot (task 7).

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
