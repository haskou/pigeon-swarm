#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The key-type lint of PS-796 (SL-PS785-h A6, SL-PS799 holder), run by `just guards`: libsignal key types
# are held only inside crates/crypto/src/keys, judged on the type-check results of every body and item of
# every workspace member (spec section 2.2, ADR 0001 section 2.9, ADR 0004).
#
# It needs the derived analysis image (tools/guards/keylint/Dockerfile): the pinned nightly with rustc-dev.
# `./dev just guards` runs it there by itself (image first: `bash tools/guards/keylint/image.sh`;
# docs/dev.md, "Key-type lint"). In any other image it FAILS: a lint
# that cannot run never passes.
#
# Stages, in order; each failure stops the run:
#   selftest   docker-free checks of lib.sh and image.sh with planted-bug controls
#   toolchain  the nightly of pin.env is the nightly of tools/refactor/Dockerfile, reports the pinned
#              rustc commit and has rustc-dev, llvm-tools and clippy
#   build      fmt (stable), build + clippy -D warnings (nightly) of the driver and its helper, and the
#              driver's pin matches; then the driver's own tests (fixture workspaces, fail-closed controls)
#   workspace  `cargo check --workspace --all-targets` with the driver as RUSTC_WORKSPACE_WRAPPER for
#              all features and for default features, each in the dev profile and in the release
#              profile (code under cfg(not(debug_assertions)) exists only in the latter, criterion 15);
#              each run starts from a clean slate of the members and every unit of every member must
#              have filed a report; then `pigeon-platform` on wasm32-unknown-unknown (code only that
#              target compiles, A10 of PS-833); then the macro coverage of the key adapter and the
#              suppression sites (suppression-sites.txt) over all five runs together
#   release-clippy  the clippy rows of `just clippy` over the release profile (workspace and the wasm
#              run of pigeon-platform): clippy never sees cfg(not(debug_assertions)) code otherwise
#   audit      second clippy pass over pigeon-crypto with --cfg pigeon_keys_audit and a clippy.toml
#              generated without the (PS-785) key rows, so the non-key rows hold inside src/keys; it
#              runs the default and the test-support features, each in both profiles
#   doctests   `cargo test --doc` with the driver as rustdoc's --test-builder
#   currency   the key list equals the public types of the libsignal key modules (rustdoc JSON)
# Env: KEYLINT_STAGES (space-separated subset, default all; an unknown name is refused with exit 2, and a
# subset run ends with a PARTIAL line and exit 3: it is for iterating, not a pass of the lint), KEYLINT_TARGET (driver build folder, default
# /target/keylint), KEYLINT_WS_TARGET (workspace analysis folder, default /target/keylint-ws),
# KEYLINT_ROOT (the repository to analyse, default this one).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/guards/keylint/lib.sh
source "$here/lib.sh"

die() { echo "keylint: $*" >&2; exit 1; }
stage() { echo "keylint: ==== $1"; }

root=${KEYLINT_ROOT:-$(cd "$here/../../.." && pwd -P)}
manifest=$here/Cargo.toml
target=${KEYLINT_TARGET:-/target/keylint}
workspace_target=${KEYLINT_WS_TARGET:-/target/keylint-ws}
# The stages to run: all by default. A name that is not a stage is refused before anything runs.
requested=${KEYLINT_STAGES:-$KEYLINT_ALL_STAGES}
keylint_stages_valid "$requested" || exit 2
skipped=$(keylint_skipped_stages "$requested")
stage_enabled() { case " $requested " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

pin_text=$(cat "$here/pin.env")
nightly=$(keylint_pin_value "$pin_text" NIGHTLY)
commit=$(keylint_pin_value "$pin_text" RUSTC_COMMIT)
suppression_rows=$here/suppression-sites.txt
driver=$target/debug/keylint-driver
helper=$target/debug/pigeon-keylint

# Cargo with the pinned nightly and without a compiler cache: sccache in front of the driver would
# replay a cached check and the driver would never see the unit.
nightly_cargo() { env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER RUSTUP_TOOLCHAIN="$nightly" cargo "$@"; }

if stage_enabled selftest; then
  stage selftest
  bash "$here/selftest.sh"
fi

if stage_enabled toolchain; then
  stage toolchain
  keylint_same_nightly "$nightly" "$(keylint_dockerfile_nightly "$(cat "$root/tools/refactor/Dockerfile")")" || exit 1
  command -v rustup > /dev/null || die "rustup is not installed"
  rustup toolchain list | grep -q "^${nightly}" \
    || die "the toolchain $nightly is not installed here: run this in the derived image (./dev selects it for just guards; build it with: bash tools/guards/keylint/image.sh; see docs/dev.md)"
  keylint_same_commit "$(keylint_commit_of "$(rustc "+$nightly" -vV)")" "$commit" || exit 1
  keylint_components_present "$(rustup "+$nightly" component list --installed)" || exit 1
  keylint_wasm_target_present "$(rustup "+$nightly" target list --installed)" || exit 1
fi

if stage_enabled build; then
  stage build
  cargo fmt --manifest-path "$manifest" --all --check || die "cargo fmt --check failed for tools/guards/keylint"
  nightly_cargo build --locked --manifest-path "$manifest" --target-dir "$target" --workspace
  nightly_cargo clippy --locked --manifest-path "$manifest" --target-dir "$target" --workspace --all-targets -- -D warnings
  keylint_driver_matches "$("$driver" --keylint-pin)" "$commit" || exit 1
  nightly_cargo test --locked --manifest-path "$manifest" --target-dir "$target" --workspace
fi

# One feature set and profile of the workspace check: a clean slate for the members (cargo skips a unit
# it holds as fresh and then never starts the driver), a fresh report folder, and the coverage check.
# `profile` is empty (dev) or `--release`. The report folder is kept (its name goes to
# `workspace_reports`) for the macro coverage of the key adapter, which is judged over every run
# together: a macro behind a feature or behind cfg(not(debug_assertions)) is compiled by some runs only.
workspace_reports=()
check_workspace() {
  local mode=$1 flag=$2 profile=${3:-} reports metadata member
  reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX")
  workspace_reports+=("$reports")
  metadata=$(mktemp "${TMPDIR:-/tmp}/keylint-metadata.XXXXXX")
  (cd "$root" && nightly_cargo metadata --no-deps --format-version 1 --locked ${flag:+"$flag"} > "$metadata")
  while read -r member; do
    (cd "$root" && nightly_cargo clean --package "$member" --target-dir "$workspace_target" ${profile:+"$profile"})
  done < <("$helper" members --metadata "$metadata")
  (cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" \
    RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" \
    cargo check --workspace --all-targets --keep-going --locked ${flag:+"$flag"} ${profile:+"$profile"})
  "$helper" coverage --metadata "$metadata" --mode "$mode" --reports "$reports"
  rm -f "$metadata"
}

# The wasm32 run of pigeon-platform (A10 of PS-833): code under cfg(target_arch = "wasm32") exists only
# here, and the suppression-site rule must see it. Same clean slate as above; the report folder is kept
# in `wasm_reports` for the suppression-site judgement over all five runs.
wasm_reports=""
check_wasm_platform() {
  wasm_reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX")
  # `cargo clean -p` without --target leaves the wasm32 artifacts, and a fresh unit never starts the driver.
  (cd "$root" && nightly_cargo clean --package pigeon-platform --target wasm32-unknown-unknown --target-dir "$workspace_target")
  (cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$wasm_reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" \
    RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" \
    cargo check -p pigeon-platform --target wasm32-unknown-unknown --all-targets --all-features --locked)
}

if stage_enabled workspace; then
  stage "workspace, all features"
  check_workspace all --all-features
  stage "workspace, default features"
  check_workspace default ""
  # Criterion 15: the release profile switches debug assertions off, so code under
  # cfg(not(debug_assertions)) (or a cfg a build script derives from the profile) is compiled here and
  # by no dev run above. A positive spelling rule could not hold what a build script or a proc macro
  # can produce; compiling the release profile holds all of it.
  stage "workspace, all features, release profile"
  check_workspace all --all-features --release
  stage "workspace, default features, release profile"
  check_workspace default "" --release
  stage "workspace, pigeon-platform on wasm32-unknown-unknown"
  check_wasm_platform
  stage "workspace, macro coverage of the key adapter"
  adapter_arguments=()
  for reports in "${workspace_reports[@]}"; do adapter_arguments+=(--reports "$reports"); done
  "$helper" adapter-sites "${adapter_arguments[@]}"
  stage "workspace, suppression sites of every run"
  "$helper" suppression-sites --rows "$suppression_rows" --pin "$commit" "${adapter_arguments[@]}" --wasm-reports "$wasm_reports"
  rm -rf "${workspace_reports[@]}" "$wasm_reports"
fi

if stage_enabled release-clippy; then
  stage "release-clippy, workspace and wasm"
  # The same two runs as the `clippy` recipe of the justfile, in the release profile. Run here and not
  # in the justfile because the justfile is not a path of PS-796; moving them next to `just clippy` is
  # a follow-up (the check is the same). No clippy configuration override: every member keeps its own clippy.toml.
  (cd "$root" && cargo clippy --workspace --all-targets --release --locked -- -D warnings)
  (cd "$root" && cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --release --locked --no-deps -- -D warnings)
fi

if stage_enabled audit; then
  stage "audit clippy pass over src/keys"
  # Second clippy pass over pigeon-crypto with --cfg pigeon_keys_audit and a clippy.toml without the
  # key rows (crates/crypto/src/keys/mod.rs lifts its allow under that cfg). The helper sets the
  # clippy configuration directory for this one command; see tools/dev/clippy-conf-dir-selftest.sh.
  "$helper" audit-pass --root "$root" --directory "$workspace_target/audit-configuration"
fi

if stage_enabled doctests; then
  stage doctests
  reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-doctests.XXXXXX")
  log=$(mktemp "${TMPDIR:-/tmp}/keylint-doctests-log.XXXXXX")
  (cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" \
    RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" RUSTDOCFLAGS="-Zunstable-options --test-builder $driver" \
    env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
    cargo test --doc --workspace --locked > "$log" 2>&1) || { cat "$log" >&2; die "the doctests failed or hold a key type outside the adapter"; }
  keylint_log_ran_doctests "$(cat "$log")" || exit 1
  "$helper" doctests --log "$log" --reports "$reports"
  rm -rf "$reports" "$log"
fi

if stage_enabled currency; then
  stage currency
  for crate in libsignal-core libsignal-protocol; do
    (cd "$root" && env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER RUSTUP_TOOLCHAIN="$nightly" \
      CARGO_TARGET_DIR="$workspace_target" cargo rustdoc --package "$crate" --lib --locked -- -Zunstable-options --output-format json)
  done
  "$helper" currency --lock "$root/Cargo.lock" --clippy-toml "$root/crates/crypto/clippy.toml" \
    --exclusions "$here/key-type-exclusions.toml" \
    --rustdoc "$workspace_target/doc/libsignal_core.json" --rustdoc "$workspace_target/doc/libsignal_protocol.json"
fi

keylint_finish "$skipped"
