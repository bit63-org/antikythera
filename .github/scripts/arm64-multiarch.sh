#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Enable arm64 as a foreign dpkg architecture on an Ubuntu 24.04 amd64 host
# and install the GCC 14 aarch64 cross compiler plus the arm64 builds of
# the libraries antikythera links (OpenSSL, Boost.Test, json-c). Used by the arm64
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
  # mke2fs's libraries, for the arm64 BlueField-2 card's installer
  # (harbor/bf2/fetch-arm64-tools.sh fetches mke2fs itself).
  libext2fs2t64:arm64 libcom-err2:arm64 libblkid1:arm64 libuuid1:arm64
  # libvfio-user cross-built for the card's data role (ak-oar-net,
  # ak-oar-blk): .github/scripts/build-libvfio-user.sh --cross aarch64.
  # Its meson.build wants cmocka even with the tests off.
  meson pkg-config libjson-c-dev:arm64 libcmocka-dev:arm64
  # SPDK cross-built for the card's storage target (ak-storage-vm,
  # dpu-profiles task 8): .github/scripts/build-spdk.sh --cross aarch64.
  nasm python3-pyelftools python3-tabulate
  libaio-dev:arm64 libnuma-dev:arm64 uuid-dev:arm64
)

# Without a bound, a stalled mirror connection hangs apt until the job's
# own timeout cancels it with no output at all (main run 51002539007,
# attempt 2: 30 minutes of silence). Each fetch gets a socket timeout and
# apt's own retries, and each command a hard limit.
apt_opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=60
          -o Acquire::https::Timeout=60 -o DPkg::Lock::Timeout=120)
export DEBIAN_FRONTEND=noninteractive

# Up to 4 attempts, 1, 2 then 4 minutes apart. Two failures retry well:
#  - "held broken packages" that align_multiarch_same could not resolve
#    because no common version existed yet; a fresh `apt-get update`
#    once the lagging mirror catches up clears it.
#  - a killed install leaves dpkg half-configured, and every later apt-get
#    stops at "dpkg was interrupted"; `dpkg --configure -a` finishes it.
# No -qq on install: the line that says which dependency could not be
# met is what tells a mirror skew from a real packaging problem.
# Pins the arm64 and amd64 builds of each Multi-Arch: same library to one
# version that both mirrors carry, so the install does not depend on
# which mirror published an update first. The amd64 copies come from
# archive.ubuntu.com (or the runner's Azure mirror of it), the arm64
# copies from ports.ubuntu.com, and the two publish the same upload hours
# apart in either order: ports lagged on gcc-14 ~24.04.2 (run
# 51002539007), and was ahead on glibc 2.39-0ubuntu8.14 in noble-security
# (run 51457940983: libc6:arm64 candidate 8.14 needs libc6:amd64 8.14,
# which the amd64 mirrors did not have yet, so "held broken packages" on
# every retry). Retrying only waits out the window; picking the newest
# version both sides have closes it.
#
# Only libraries whose amd64 copy is installed matter: those are the ones
# an arm64 copy has to match. A library whose arm64 and amd64 candidates
# already agree is left alone, so in the normal case nothing is pinned.
# The pin goes on the source package (src:NAME:ARCH), so siblings built
# from the same upload (libc6 and libc6-dev) move together.
align_prefs=/etc/apt/preferences.d/arm64-multiarch-align
align_multiarch_same() {
  sudo rm -f "$align_prefs"
  local -a names=() query=()
  mapfile -t names < <(dpkg-query -W \
    -f='${Package} ${Architecture} ${Multi-Arch}\n' |
    awk '$2 == "amd64" && $3 == "same" { print $1 }')
  local n
  for n in "${names[@]}"; do query+=("${n}:amd64" "${n}:arm64"); done
  # apt-cache policy lists each package's candidate and then every
  # version it knows, highest first. Emit "name version" for each library
  # whose two candidates differ: the highest version on both sides, or
  # "-" if there is none.
  local -a skewed=()
  mapfile -t skewed < <(apt-cache policy "${query[@]}" 2>/dev/null | awk '
    function flush() {
      if (name == "") return
      cand[name, arch] = c; vers[name, arch] = v; seen[name] = 1; name = ""
    }
    /^[^ ].*:$/ {
      flush(); name = substr($0, 1, length($0) - 1); arch = "amd64"
      if (name ~ /:arm64$/) arch = "arm64"
      sub(/:(amd64|arm64)$/, "", name); c = ""; v = ""; next
    }
    /^  Candidate: / { c = $2; next }
    /^ (\*\*\*|   ) [^ ]+ -?[0-9]+$/ { v = v " " (($1 == "***") ? $2 : $1); next }
    END {
      flush()
      for (p in seen) {
        if (cand[p, "arm64"] == "" || cand[p, "arm64"] == "(none)") continue
        if (cand[p, "arm64"] == cand[p, "amd64"]) continue
        delete have; split(vers[p, "amd64"], a, " ")
        for (i in a) have[a[i]] = 1
        best = "-"; k = split(vers[p, "arm64"], b, " ")
        for (i = 1; i <= k; i++) if (b[i] in have) { best = b[i]; break }
        print p, best
      }
    }')
  [ "${#skewed[@]}" -eq 0 ] && return 0
  local line pkg ver src prefs="" done_srcs=" "
  for line in "${skewed[@]}"; do
    read -r pkg ver <<<"$line"
    if [ "$ver" = "-" ]; then
      echo "::warning::${pkg}: no version is on both the amd64 and arm64 mirrors"
      continue
    fi
    src="$(dpkg-query -W -f='${source:Package}' "${pkg}:amd64")"
    echo "mirror skew: ${pkg} (source ${src}) pinned to ${ver} on amd64 and arm64"
    case "$done_srcs" in *" ${src}=${ver} "*) continue ;; esac
    done_srcs+="${src}=${ver} "
    prefs+="Package: src:${src}:amd64 src:${src}:arm64"$'\n'
    prefs+="Pin: version ${ver}"$'\n'"Pin-Priority: 1001"$'\n\n'
  done
  [ -n "$prefs" ] && printf '%s' "$prefs" | sudo tee "$align_prefs" >/dev/null
  return 0
}

delay=60
for attempt in 1 2 3 4; do
  if timeout 300 sudo -E apt-get "${apt_opts[@]}" update -q \
     && align_multiarch_same \
     && timeout 900 sudo -E apt-get "${apt_opts[@]}" install -y -q \
          --no-install-recommends "${packages[@]}"; then
    sudo rm -f "$align_prefs"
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
