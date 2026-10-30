#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Writes the rustdoc JSON of `libsignal-core` and `libsignal-protocol` at the
# locked revision to the directory $1 (PS-785, plan D8). Analysis only: the
# nightly toolchain of the D3 image reads the public API of the two packages;
# no product artefact is built with it. Run on the host (it starts docker).
#
#   tools/guards/key-bans/rustdoc.sh /some/empty/dir
#   python3 tools/guards/key-bans/generate.py /some/empty/dir ...
#
# Env: KEY_BANS_IMAGE (default pigeon-ps783-nightly:2026-10-01),
#      KEY_BANS_TOOLCHAIN (default nightly-2026-10-01),
#      KEY_BANS_VOL_TARGET (default pigeon-ps785-keybans-target).
set -euo pipefail

out=${1:?usage: rustdoc.sh <output directory>}
mkdir -p "$out"
out=$(cd "$out" && pwd -P)
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)
image=${KEY_BANS_IMAGE:-pigeon-ps783-nightly:2026-10-01}
toolchain=${KEY_BANS_TOOLCHAIN:-nightly-2026-10-01}

docker run --rm --security-opt no-new-privileges \
  -e DEV_UID="$(id -u)" -e DEV_GID="$(id -g)" \
  -v "$root":/w:ro \
  -v "$out":/out \
  -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
  -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
  -v "${KEY_BANS_VOL_TARGET:-pigeon-ps785-keybans-target}":/target \
  -w /w "$image" bash -c "
    set -euo pipefail
    for package in libsignal-core libsignal-protocol; do
      cargo +$toolchain rustdoc --locked --lib -p \$package -- -Z unstable-options --output-format json
    done
    cp /target/doc/libsignal_core.json /target/doc/libsignal_protocol.json /out/
  "
