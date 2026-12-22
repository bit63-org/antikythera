#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Enable arm64 as a foreign dpkg architecture on an Ubuntu 24.04 amd64 host
# and install the GCC 14 aarch64 cross compiler plus the arm64 builds of
# the libraries antikythera links (OpenSSL, Boost.Test). Used by the arm64
# cross-build workflow; runnable in a cloud thread the same way.
#
# archive.ubuntu.com and its mirrors carry amd64 and i386 only; arm64 lives
# on ports.ubuntu.com. So every existing deb822 stanza is pinned to amd64
# and a ports stanza is added for arm64, or apt fails fetching arm64
# indexes from the amd64 mirror.
set -euo pipefail

sources=/etc/apt/sources.list.d/ubuntu.sources
ports=/etc/apt/sources.list.d/ubuntu-ports-arm64.sources

if [ ! -f "$sources" ]; then
  echo "error: $sources not found (expected Ubuntu 24.04 deb822 sources)" >&2
  exit 1
fi

# Pin the host's stanzas to amd64. Idempotent: skip stanzas already pinned.
if ! grep -q '^Architectures:' "$sources"; then
  sudo sed -i '/^Types:/a Architectures: amd64' "$sources"
fi

# shellcheck source=/dev/null
codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"
sudo tee "$ports" >/dev/null <<SOURCES
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports/
Suites: ${codename} ${codename}-updates ${codename}-security
Components: main universe
Architectures: arm64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES

sudo dpkg --add-architecture arm64

packages=(
  g++-14-aarch64-linux-gnu cmake ninja-build file
  libssl-dev:arm64 libboost-test-dev:arm64
)

# Without a bound, a stalled mirror connection hangs apt until the job's
# own timeout cancels it with no output at all (main run 51002539007,
# attempt 2: 30 minutes of silence). Each fetch gets a socket timeout and
# apt's own retries, and each command a hard limit.
apt_opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=60
          -o Acquire::https::Timeout=60 -o DPkg::Lock::Timeout=120)
export DEBIAN_FRONTEND=noninteractive

# Up to 4 attempts, 1, 2 then 4 minutes apart. Two failures retry well:
#  - "held broken packages" (attempt 1 of the same run): arm64 and amd64
#    copies of a Multi-Arch: same library (libstdc++6, libssl3t64, ...)
#    must be the identical version, and ports.ubuntu.com publishes a
#    security or updates upload some time after archive.ubuntu.com. In
#    that window the amd64 side is newer and apt cannot pair them; a
#    fresh `apt-get update` once ports catches up clears it.
#  - a killed install leaves dpkg half-configured, and every later apt-get
#    stops at "dpkg was interrupted"; `dpkg --configure -a` finishes it.
# No -qq on install: the line that says which dependency could not be
# met is what tells a mirror skew from a real packaging problem.
delay=60
for attempt in 1 2 3 4; do
  if timeout 300 sudo -E apt-get "${apt_opts[@]}" update -q \
     && timeout 900 sudo -E apt-get "${apt_opts[@]}" install -y -q \
          --no-install-recommends "${packages[@]}"; then
    exit 0
  fi
  if [ "$attempt" -eq 4 ]; then
    echo "::error::arm64 toolchain install failed after 4 attempts" >&2
    exit 1
  fi
  echo "::warning::arm64 toolchain install failed (attempt ${attempt}/4), retrying in ${delay}s"
  timeout 600 sudo -E dpkg --configure -a </dev/null || true
  sleep "$delay"
  delay=$((delay * 2))
done
