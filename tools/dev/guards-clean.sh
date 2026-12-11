#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `cargo clean --package` refuses a docker volume root without cargo's cache directory tag; the tag is written first.
# Clean first for the guard tool. Run by the private
# `_guards-clean` recipe of the justfile, which `guards-self-tests` and `guards-scan`
# depend on.
#
# Why: cargo decides that a unit is fresh from the mtime of its sources against the build
# time it recorded, so an edit with an old mtime (rsync -a, touch -d, a restored copy)
# would leave a stale guard tool on a reused target volume. The guard tool is one package
# with no nested build, so `cargo clean --package pigeon-guards` is the whole clean.
#
# `cargo clean` refuses a target root without cargo's cache directory tag, and the root of a
# docker volume has none: the tag is written first. Kept as a script, not recipe lines, so
# `just --dry-run guards` stays one clean line plus the five command lines of the guards path
# (tools/dev/guards-select-selftest.sh, case 40).
set -euo pipefail

target_root=${CARGO_TARGET_DIR:-target}
if [[ ! -e "$target_root/CACHEDIR.TAG" ]]; then
    mkdir -p "$target_root"
    printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' >"$target_root/CACHEDIR.TAG"
fi
cargo clean --manifest-path tools/guards/Cargo.toml --locked --package pigeon-guards
