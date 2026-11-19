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
#   build      fmt (stable), a clean of the keylint packages in both build folders (PS-953), build + clippy
#              -D warnings (nightly) of the driver and its helper, and the driver's pin matches; then the
#              driver's own tests (fixture workspaces, fail-closed controls)
#   workspace  `cargo check --workspace --all-targets` with the driver as RUSTC_WORKSPACE_WRAPPER for
#              all features and for default features, each in the dev profile and in the release
#              profile (code under cfg(not(debug_assertions)) exists only in the latter, criterion 15);
#              each run starts from a clean slate of the members and every unit of every member must
#              have filed a report; then `pigeon-platform` on wasm32-unknown-unknown (code only that
#              target compiles, A10 of PS-833); then the product and wasm build rows of the justfile
#              recipes (macro-origin-runs.tsv, PS-855), each under the driver as built, with the macro
#              origin and key rules and no suppression-site rule (PS-964); then the macro
#              origin of every run together (`pigeon-keylint macro-origin`: every macro that expands in a
#              member comes from a reviewed row of expanded-macro-crates.toml, and no row is stale);
#              then the macro coverage of the key adapter and the suppression sites
#              (suppression-sites.txt) over the five workspace and wasm runs together
#   release-clippy  the workspace row and the wasm row of `just clippy` over the release profile (the
#              node and cli rows of the recipe have their own --release rows): clippy never sees
#              cfg(not(debug_assertions)) code otherwise
#   audit      second clippy pass over pigeon-crypto with --cfg pigeon_keys_audit and a clippy.toml
#              generated without the (PS-785) key rows, so the non-key rows hold inside src/keys; it
#              runs the default features (the library alone, the shipped branch, PS-964) and the
#              test-support features (every target), each in both profiles, each after a clean of
#              pigeon-crypto in its profile (PS-953)
#   doctests   `cargo test --doc` with the driver as rustdoc's --test-builder
#   currency   the key list equals the public types of the libsignal key modules (rustdoc JSON)
# The keylint workspace is nightly code that gates its own features. Every nightly compile of it (build,
# clippy --all-targets) goes through `held_cargo`, which allows exactly the unstable gates of the
# `allowed_features` row below; a `macro_attr` or `macro_derive` rule would otherwise receive an item with
# its allowed lint attribute and split the clippy atom out of it (PS-845). The test step gets its own
# target dir without the holder (the fixture tests start child cargos that inherit the environment, and
# a test build relinks the driver). docs/dev.md, "Key-type lint: the unstable gates".
# Env: KEYLINT_STAGES (space-separated subset, default all; an unknown name is refused with exit 2, and a
# subset run ends with a PARTIAL line and exit 3: it is for iterating, not a pass of the lint), KEYLINT_TARGET (driver build folder, default
# /target/keylint), KEYLINT_WS_TARGET (workspace analysis folder, default /target/keylint-ws),
# KEYLINT_ROOT (the repository to analyse, default this one), KEYLINT_TEST_TARGET (the build folder of the
# driver's own tests, default /target/keylint-test; it must differ from KEYLINT_TARGET).
# KEYLINT_RESULT (a file: the run writes `ran <stages>` into it when every requested stage passed, and `packages <names>` after
# it for a package subset; the card tier reads it, tools/dev/guards-select.sh; the exit status does not depend on it).
# KEYLINT_PACKAGES (card PS-1396, SL-HOLD-SPEED2: space-separated package names, set only by the card tier): the workspace
# stage checks `cargo check -p <names>` under workspace feature unification instead of `--workspace`, for each pass whose unit
# graph the helper proves equal to the whole workspace's (`pigeon-keylint unit-parity`; any doubt checks the whole workspace
# for that pass), and judges only the rows of those packages (docs/dev.md, "Keylint on the card tier"). Any value, the empty
# one refused, ends the run PARTIAL with exit 3; the gate never sets it.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/guards/keylint/lib.sh
source "$here/lib.sh"
# keylint_finish reads the result file as a shell variable; no child process of this run (selftest, cargo, the driver) may see it.
export -n KEYLINT_RESULT
# The package list is the caller's too: a child that saw it would run as a card run.
export -n KEYLINT_PACKAGES

die() { echo "keylint: $*" >&2; exit 1; }
stage() { echo "keylint: ==== $1"; }

root=${KEYLINT_ROOT:-$(cd "$here/../../.." && pwd -P)}
# Every cargo command of this script runs from the repository root: cargo reads its configuration from the
# working directory and its ancestors, and `cargo-config` below asks cargo what it reads there.
cd "$root"
manifest=$here/Cargo.toml
target=${KEYLINT_TARGET:-/target/keylint}
test_target=${KEYLINT_TEST_TARGET:-/target/keylint-test}
workspace_target=${KEYLINT_WS_TARGET:-/target/keylint-ws}
# The stages to run: all by default. A name that is not a stage is refused before anything runs.
requested=${KEYLINT_STAGES:-$KEYLINT_ALL_STAGES}
keylint_stages_valid "$requested" || exit 2
skipped=$(keylint_skipped_stages "$requested")
# The packages of a card run: set (even empty) means a package subset, which no stage list can turn into a pass.
selected_text=
subset_run=0
if [ -n "${KEYLINT_PACKAGES+set}" ]; then
  selected_text=$(keylint_packages_normalised "$KEYLINT_PACKAGES") || exit 2
  subset_run=1
fi
read -ra selected_packages <<< "$selected_text"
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

# The one row of unstable gates the keylint workspace may use (the driver's `rustc_private`). It is the
# same row as the allowlist of the clippy-cfg rule of tools/guards (clippycfg/features.rs), which a test
# of that crate compares with this line.
allowed_features=-Zallow-features=rustc_private

# Cargo for every nightly compile of the keylint workspace and of the planted crates below:
# `held_cargo <build|clippy|...> <cargo arguments>`. Every unit it compiles, build scripts and procedural macros
# included, gets `-Zallow-features=rustc_private` as the LAST compiler argument, which no flag source can widen
# (rustc keeps the last `-Zallow-features`): `rustc-held.sh` is the RUSTC_WRAPPER and appends it. Each element has a
# planted crate that fails without it (PS-845, ablation on the pinned nightly; docs/dev.md):
#   RUSTC_WRAPPER=<rustc-held.sh>  the appender, outermost in the chain (wrapper, workspace wrapper, rustc); without
#                            it `[host] rustflags` under `target-applies-to-host = false` widens the list for build
#                            scripts and procedural macros, and a wrapper from the environment or a configuration
#                            drops the flag
#   KEYLINT_ALLOWED_FEATURES the row the appender adds
#   RUSTC_WORKSPACE_WRAPPER= a workspace wrapper from the environment or a configuration sits between the appender and
#                            rustc and could drop the flag (empty, not unset: unset lets a configuration apply)
#   RUSTC=rustc              `build.rustc` or RUSTC could point at a script that drops the flag
#   RUSTUP_TOOLCHAIN         the pinned nightly, whatever overrides the repository carries
#   cargo-clippy clippy      the program itself, not `cargo clippy`: a config `[alias] clippy` or the
#                            environment `CARGO_ALIAS_CLIPPY` replaces the latter by any program
#   CARGO=<pinned cargo>     cargo-clippy runs the cargo named by CARGO, which `cargo clippy` would overwrite
held_cargo() {
  local subcommand=$1 program=cargo
  shift
  [ "$subcommand" != clippy ] || program=cargo-clippy
  env RUSTC_WRAPPER="$here/rustc-held.sh" KEYLINT_ALLOWED_FEATURES="$allowed_features" RUSTC_WORKSPACE_WRAPPER= RUSTC=rustc \
    RUSTUP_TOOLCHAIN="$nightly" CARGO="$(RUSTUP_TOOLCHAIN="$nightly" rustup which cargo)" \
    "$program" "$subcommand" "$@"
}

if stage_enabled selftest; then
  stage selftest
  bash "$here/selftest.sh"
fi

if stage_enabled toolchain; then
  stage toolchain
  keylint_same_nightly "$nightly" "$(keylint_dockerfile_nightly "$(cat "$root/tools/refactor/Dockerfile")")" || exit 1
  command -v rustup > /dev/null || die "rustup is not installed"
  rustup toolchain list | grep "^${nightly}" > /dev/null \
    || die "the toolchain $nightly is not installed here: run this in the derived image (./dev selects it for just guards; build it with: bash tools/guards/keylint/image.sh; see docs/dev.md)"
  keylint_same_commit "$(keylint_commit_of "$(rustc "+$nightly" -vV)")" "$commit" || exit 1
  keylint_components_present "$(rustup "+$nightly" component list --installed)" || exit 1
  keylint_wasm_target_present "$(rustup "+$nightly" target list --installed)" || exit 1
fi

# The cargo configuration (PS-845, H4). Cargo reads `.cargo/config.toml` from the directory it runs in and from
# every ancestor, plus `$CARGO_HOME/config.toml`, and almost any key of it changes what a build or a clippy run
# does: `[alias] clippy` turns `cargo clippy` into any program, `[env] RUSTC_BOOTSTRAP` (plain, forced or
# crate-scoped) lets stable code enable `#![feature]`, `rustflags` (inline, per target, in an `@argfile`),
# `build.rustc-wrapper`, `build.rustc` and `include` reach the compiler another way. A text rule over those keys is a
# chase of spellings, so this stage asks cargo what it decodes. From the repository root, in the environment of
# the run, with the stable cargo of rust-toolchain.toml and again with the pinned nightly cargo, `cargo config
# get --format json` must print exactly the reviewed value on stdout (nothing at all) and exit 0. Cargo's stderr
# is never redirected. A failure prints the key paths and the files they come from, with their values stripped.
cargo_config_reviewed='{}'
cargo_config_marker=PLANTED_VALUE_MARKER

# `cargo_config_get <root> <stable|pinned> <config get arguments>`: the unstable `config get` command, which
# stable cargo runs only with RUSTC_BOOTSTRAP set (this variable opens nothing else here: it is the command's own).
cargo_config_get() (
  cd "$1" || exit 1
  [ "$2" = stable ] || export RUSTUP_TOOLCHAIN="$nightly"
  shift 2
  RUSTC_BOOTSTRAP=1 cargo -Zunstable-options config get "$@"
)

check_cargo_config() {
  local config_root=$1 channel output status offenders
  for channel in stable pinned; do
    status=0
    output=$(cargo_config_get "$config_root" "$channel" --format json) || status=$?
    if ! keylint_cargo_config_verdict "$channel" "$status" "$output" "$cargo_config_reviewed"; then
      offenders=$(cargo_config_get "$config_root" "$channel" --show-origin | keylint_config_offenders) || true
      echo "keylint: the cargo configuration at $config_root, as the $channel cargo decodes it (key path, file; values stripped):" >&2
      printf '%s\n' "$offenders" >&2
      return 1
    fi
  done
}

# Planted roots in a temporary folder (fixtures/cargo-config/cases.tsv: `name<TAB>root<TAB>environment<TAB>key`),
# each judged by `check_cargo_config` itself: every one must fail, name its key and print no value; the clean
# root must pass. The environment is `-` or one `NAME=value` (`@SCRATCH@` is the temporary folder).
check_cargo_config_controls() {
  local fixtures=$here/fixtures/cargo-config scratch name config_root hostile key output status judged=0
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/keylint-cargo-config.XXXXXX")
  cp -R "$fixtures/." "$scratch/"
  while IFS=$'\t' read -r name config_root hostile key; do
    [ -n "$name" ] || continue
    hostile=${hostile//@SCRATCH@/$scratch}
    status=0
    output=$(
      # shellcheck disable=SC2163 # `$hostile` is `-` or one NAME=value field of fixtures/cargo-config/cases.tsv, exported as one assignment
      [ "$hostile" = - ] || export "$hostile"
      check_cargo_config "$scratch/$config_root" 2>&1
    ) || status=$?
    keylint_config_control_verdict "$name" "$status" "$output" "$key" "$cargo_config_marker" || { rm -rf "$scratch"; exit 1; }
    judged=$((judged + 1))
  done < <(grep -v '^#' "$fixtures/cases.tsv")
  rm -rf "$scratch"
  echo "keylint: $judged planted cargo configurations judged, each as its row says"
}

if stage_enabled cargo-config; then
  stage cargo-config
  check_cargo_config "$root"
  echo "keylint: the cargo configuration of the repository root is empty, for the stable and the pinned cargo"
  check_cargo_config_controls
fi

# Runs every planted crate of fixtures/unstable-features/cases.tsv under `held_cargo`, on a copy in a
# temporary folder (nothing is written in the repository), and judges the exit code and output of each
# with `keylint_refusal_verdict`. A line is
# `name<TAB>crate<TAB>mode<TAB>extra arguments<TAB>hostile environment<TAB>expected`: mode is `build`,
# `clippy` (with --all-targets, so a gate in a test or an example is compiled) or `both`; the hostile
# environment is `-` or `NAME=value` assignments joined by `|` that the run exports first (the holder's own
# variables win over them; `@SCRATCH@` is the temporary folder, `@HOST@` the host triple of the nightly, also
# in the planted files); expected is `OK` or the exact text the refusal prints.
check_unstable_features() {
  local fixtures=$here/fixtures/unstable-features scratch host name crate mode extra hostile expected modes subcommand
  local output status file content judged=0 arguments more assignments
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/keylint-unstable.XXXXXX")
  cp -R "$fixtures/." "$scratch/"
  host=$(rustc "+$nightly" -vV | sed -n 's/^host: //p')
  while IFS= read -r -d '' file; do
    content=$(cat "$file")
    printf '%s\n' "${content//@HOST@/$host}" > "$file"
  done < <(grep -rlZ '@HOST@' "$scratch" || true)
  while IFS=$'\t' read -r name crate mode extra hostile expected; do
    [ -n "$name" ] || continue
    hostile=${hostile//@SCRATCH@/$scratch}
    hostile=${hostile//@HOST@/$host}
    case $mode in
      both) modes="build clippy" ;;
      build | clippy) modes=$mode ;;
      *) rm -rf "$scratch"; die "cases.tsv row '$name' has the unknown mode '$mode'" ;;
    esac
    for subcommand in $modes; do
      arguments=()
      [ "$subcommand" = build ] || arguments+=(--all-targets)
      more=()
      [ "$extra" = - ] || read -ra more <<< "$extra"
      status=0
      output=$(
        cd "$scratch/$crate"
        if [ "$hostile" != - ]; then
          IFS='|' read -ra assignments <<< "$hostile"
          export "${assignments[@]}"
        fi
        held_cargo "$subcommand" --target-dir "$scratch/target-$name-$subcommand" "${arguments[@]}" "${more[@]}" 2>&1
      ) || status=$?
      keylint_refusal_verdict "$name ($subcommand)" "$status" "$output" "$expected" || { rm -rf "$scratch"; exit 1; }
      judged=$((judged + 1))
    done
  done < <(grep -v '^#' "$fixtures/cases.tsv")
  rm -rf "$scratch"
  echo "keylint: $judged planted-crate runs judged under held_cargo, each as its row says"
}

if stage_enabled build; then
  stage build
  cargo fmt --manifest-path "$manifest" --all --check || die "cargo fmt --check failed for tools/guards/keylint"
  # Clean first (PS-953): cargo trusts the mtime of a source against the build time it recorded, so an edit with
  # an old mtime would leave a stale driver, helper or test binary on a reused volume. A refusal ends the run.
  keylint_clean_members nightly_cargo "$manifest" "$target" || exit 1
  keylint_clean_members nightly_cargo "$manifest" "$test_target" || exit 1
  held_cargo build --locked --manifest-path "$manifest" --target-dir "$target" --workspace
  held_cargo clippy --locked --manifest-path "$manifest" --target-dir "$target" --workspace --all-targets -- -D warnings
  keylint_driver_matches "$("$driver" --keylint-pin)" "$commit" || exit 1
  # The planted crates: the holder refuses every way to enable a gate outside the row, and accepts the row.
  check_unstable_features
  # Own target dir, no holder: see the header. The driver the later stages run is the held build above.
  nightly_cargo test --locked --manifest-path "$manifest" --target-dir "$test_target" --workspace
fi

# Whether the run judges `package`: always on a run of the whole workspace, and on a package subset run when the card tier
# selected it. The rows, runs and checks of a package that is not selected are deferred to the gate (`just guards`).
run_selected() {
  local package=$1 selected
  [ "$subset_run" -eq 0 ] && return 0
  for selected in "${selected_packages[@]}"; do
    [ "$selected" != "$package" ] || return 0
  done
  return 1
}

# Every selected package is a member of the workspace in `metadata` (`cargo metadata --no-deps`): a name that is none would
# select nothing and judge nothing.
require_selected_members() {
  local metadata=$1 members selected
  members=$("$helper" members --metadata "$metadata")
  for selected in "${selected_packages[@]}"; do
    grep -qxF -- "$selected" <<< "$members" || die "KEYLINT_PACKAGES names '$selected', which is no member of the workspace"
  done
}

# Feature unification of a package subset (SL-HOLD-SPEED2 item 3a): `cargo check -p` unifies the features over the selected
# packages alone, so a feature that an unselected member turns on in a shared dependency would be off in the subset. With
# these flags cargo unifies over the whole workspace, as `--workspace` does; they go on the command line of the pinned
# nightly cargo only (the cargo-config stage keeps the configuration files empty).
feature_unification=(-Zfeature-unification --config 'resolver.feature-unification="workspace"')

# `unit_graph <output file> <cargo check arguments>`: the unit graph cargo would build for those arguments, without
# building (nightly). The arguments are those of the real pass; stderr stays visible.
unit_graph() {
  local output=$1
  shift
  (cd "$root" && nightly_cargo check --all-targets --keep-going --locked --unit-graph -Zunstable-options "$@" > "$output")
}

# `subset_parity <subset graph file> <subset pass arguments>`: succeeds when cargo builds every unit of the subset pass
# exactly as it builds the same pass over `--workspace` (same units, features and dependencies, SL-HOLD-SPEED2 item 3b).
# The pass arguments are the ones `check_workspace` builds once and then gives to the real `cargo check` too (`-p <package>`
# pairs, the all-features flag, the profile, the feature unification); the whole-workspace pass is the same arguments with
# the `-p` pairs replaced by `--workspace`. The subset graph stays in the file for the clean and the coverage. Any other
# outcome (a graph that cannot be built or read, a difference) fails, and the caller checks the whole workspace for that pass.
subset_parity() {
  local subset_graph=$1 full_graph argument full_arguments=(--workspace) skip=0 status=0
  shift
  for argument in "$@"; do
    if [ "$skip" -eq 1 ]; then skip=0; continue; fi
    if [ "$argument" = -p ]; then skip=1; continue; fi
    full_arguments+=("$argument")
  done
  full_graph=$(mktemp "${TMPDIR:-/tmp}/keylint-graph.XXXXXX")
  unit_graph "$full_graph" "${full_arguments[@]}" || status=1
  [ "$status" -ne 0 ] || unit_graph "$subset_graph" "$@" || status=1
  [ "$status" -ne 0 ] || "$helper" unit-parity --full "$full_graph" --subset "$subset_graph" || status=1
  rm -f "$full_graph"
  return "$status"
}

# One feature set and profile of the workspace check: a clean slate for the members (cargo skips a unit
# it holds as fresh and then never starts the driver), a fresh report folder, and the coverage check.
# `profile` is empty (dev) or `--release`. The report folder is kept (its name goes to
# `workspace_reports`) for the macro coverage of the key adapter, which is judged over every run
# together: a macro behind a feature or behind cfg(not(debug_assertions)) is compiled by some runs only.
# On a package subset run the pass checks `-p <selected packages>` when `subset_parity` holds, and then cleans the members
# of that unit graph, every one of them (a selected package and the members it depends on), and every unit of every one of
# them must have filed a report (`coverage --graph`); otherwise the pass is the whole workspace, as the gate's.
workspace_reports=()
check_workspace() {
  local mode=$1 flag=$2 profile=${3:-} reports metadata member subset_graph package
  local pass_arguments=(--workspace ${flag:+"$flag"} ${profile:+"$profile"}) subset_arguments=()
  local coverage_basis=(--mode "$mode") members_basis=()
  reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX")
  workspace_reports+=("$reports")
  metadata=$(mktemp "${TMPDIR:-/tmp}/keylint-metadata.XXXXXX")
  (cd "$root" && nightly_cargo metadata --no-deps --format-version 1 --locked ${flag:+"$flag"} > "$metadata")
  if [ "$subset_run" -eq 1 ]; then
    require_selected_members "$metadata"
    subset_graph=$(mktemp "${TMPDIR:-/tmp}/keylint-graph.XXXXXX")
    # The one argument list of the subset pass: the parity graph and the real check are built from it.
    for package in "${selected_packages[@]}"; do subset_arguments+=(-p "$package"); done
    subset_arguments+=(${flag:+"$flag"} ${profile:+"$profile"} "${feature_unification[@]}")
    if subset_parity "$subset_graph" "${subset_arguments[@]}"; then
      pass_arguments=("${subset_arguments[@]}")
      coverage_basis=(--graph "$subset_graph")
      members_basis=(--graph "$subset_graph")
      echo "keylint: pass $mode${profile:+ $profile}: the packages ${selected_text}, with the unit graph of the whole workspace as their parity"
    else
      echo "keylint: pass $mode${profile:+ $profile}: the subset does not build as the whole workspace (or its graph is unreadable): checking the whole workspace"
    fi
  fi
  while read -r member; do
    (cd "$root" && nightly_cargo clean --package "$member" --target-dir "$workspace_target" ${profile:+"$profile"})
  done < <("$helper" members --metadata "$metadata" "${members_basis[@]}")
  (cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge \
    RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" \
    cargo check --all-targets --keep-going --locked "${pass_arguments[@]}")
  "$helper" coverage --metadata "$metadata" "${coverage_basis[@]}" --reports "$reports"
  rm -f "$metadata" "${subset_graph:-}"
}

# The wasm32 run of pigeon-platform (A10 of PS-833): code under cfg(target_arch = "wasm32") exists only
# here, and the suppression-site rule must see it. Same clean slate as above; the report folder is kept
# in `wasm_reports` for the suppression-site judgement over all five runs.
wasm_reports=""
check_wasm_platform() {
  wasm_reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX")
  # `cargo clean -p` without --target leaves the wasm32 artifacts, and a fresh unit never starts the driver.
  (cd "$root" && nightly_cargo clean --package pigeon-platform --target wasm32-unknown-unknown --target-dir "$workspace_target")
  (cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$wasm_reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge \
    RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" \
    cargo check -p pigeon-platform --target wasm32-unknown-unknown --all-targets --all-features --locked)
}

# The product and wasm build rows (PS-855, holder H-MO, criterion C4): the builds of the justfile `product`
# recipe (the artifacts, each member alone) and of the wasm recipe, as they are built. Each differs from
# every workspace run in the feature set cargo unifies (fixture f10), so a macro crate that no workspace
# run expands can expand here. The rows come from macro-origin-runs.tsv, which `keylint_macro_runs_verdict`
# compares with the recipes first; the members come from `pmc_plan`, the plan the recipe itself runs. Every
# row starts from a clean slate of the members for its profile and target (a fresh unit never starts the
# driver) and must file a report; the reports of every row go to the union judgement
# (`"$helper" macro-origin`) with those of the workspace runs. The rows run the driver in `judge-product`
# mode: the macro-origin rule and the key rule, without the suppression-site rule. The suppression rule is
# judged over the workspace runs, whose pinned sites and digests are those of the feature sets they compile;
# a product feature set is another set of nodes (the pinned digest of a function that a feature changes
# differs). The key rule has no pins, and it must run here: every workspace run builds the dev units, where
# the adapter crate's dev-dependency on itself switches `test-support` on, so only a row that builds a
# library alone compiles `cfg(not(feature = "test-support"))`, the shipped product (PS-964).
# The check after each row (`product_run`) asks only that the report folder is not empty: it does not count
# the units that filed. That is enough because every row first cleans every member for its profile and
# target, so no member unit of the row is fresh and each one runs the driver (the wrapper of the row); the
# workspace runs clean the host dev and release units first for the same reason; and the macro-origin
# rule judges every expansion of every unit that the driver sees, so a unit that did not run the driver
# could only be one cargo skipped as fresh, which the clean rules out. A folder with no report at all
# (the driver never ran) is what the check refuses.
product_reports=()
product_run() { # product_run <label> <profile flag or empty> <target flag or empty> <cargo check arguments...>
  local label=$1 profile=$2 target=$3 reports member
  shift 3
  reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX")
  product_reports+=("$reports")
  while read -r member; do
    (cd "$root" && nightly_cargo clean --package "$member" --target-dir "$workspace_target" ${profile:+"$profile"} ${target:+--target "$target"})
  done < <("$helper" members --metadata "$product_metadata")
  echo "keylint: product row $label: cargo check --locked $*${profile:+ $profile}${target:+ --target $target}"
  (cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge-product \
    RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" \
    cargo check --locked "$@" ${profile:+"$profile"} ${target:+--target "$target"})
  [ -n "$(ls -A "$reports")" ] || die "the product row '$label' filed no driver report (every unit was fresh, or the driver never ran)"
}

# On a package subset run (KEYLINT_PACKAGES) a row runs only when a package it builds is selected (SL-HOLD-SPEED2 item 5): the
# artifact rows (`-p pigeon-node -p pigeon-cli`) with pigeon-node or pigeon-cli, the member-alone row of a member with that
# member, the wasm rows (`-p pigeon-crypto --test ...`) with pigeon-crypto. The gate runs every row.
check_product_rows() {
  local kind name arguments plan_kind member detail rows=0 profile
  # The plan of the member-alone product check (`pmc_plan`); sourcing defines functions and runs nothing.
  # shellcheck source=../../dev/product-member-check.sh
  source "$root/tools/dev/product-member-check.sh"
  keylint_macro_runs_verdict "$(cat "$here/macro-origin-runs.tsv")" "$(cat "$root/justfile")" "$(cat "$root/tools/dev/wasm/wasm-test.sh")" || exit 1
  product_metadata=$(mktemp "${TMPDIR:-/tmp}/keylint-metadata.XXXXXX")
  (cd "$root" && nightly_cargo metadata --no-deps --format-version 1 --locked > "$product_metadata")
  while IFS=$'\t' read -r kind name arguments; do
    case $kind in
      artifact)
        run_selected pigeon-node || run_selected pigeon-cli || continue
        for profile in "" --release; do
          # shellcheck disable=SC2086 # the arguments are a reviewed row of words
          product_run "$name${profile:+ (release)}" "$profile" "" $arguments
          rows=$((rows + 1))
        done
        ;;
      wasm)
        run_selected pigeon-crypto || continue
        # shellcheck disable=SC2086 # the arguments are a reviewed row of words (macro-origin-runs.tsv)
        product_run "$name" "" wasm32-unknown-unknown $arguments
        rows=$((rows + 1))
        ;;
      members)
        while IFS=$'\t' read -r plan_kind member detail; do
          [ "$plan_kind" = check ] || continue
          run_selected "$member" || continue
          # shellcheck disable=SC2086 # the details are a reviewed row of words (the member plan)
          product_run "member $member" "" "" -p "$member" $detail
          rows=$((rows + 1))
        done < <(pmc_plan "$product_metadata")
        ;;
      *) die "macro-origin-runs.tsv has the unknown kind '$kind'" ;;
    esac
  done < <(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$here/macro-origin-runs.tsv")
  rm -f "$product_metadata"
  echo "keylint: $rows product and wasm build rows ran under the driver"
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
  if run_selected pigeon-platform; then
    check_wasm_platform
  else
    echo "keylint: pigeon-platform is not selected: its wasm32 run is deferred to the gate"
  fi
  stage "workspace, product and wasm build rows"
  check_product_rows
  stage "workspace, macro origin of every run"
  scope_arguments=()
  for package in "${selected_packages[@]}"; do scope_arguments+=(--package "$package"); done
  origin_arguments=()
  for reports in "${workspace_reports[@]}" ${wasm_reports:+"$wasm_reports"} "${product_reports[@]}"; do origin_arguments+=(--reports "$reports"); done
  "$helper" macro-origin --root "$root" "${origin_arguments[@]}" "${scope_arguments[@]}"
  stage "workspace, macro coverage of the key adapter"
  adapter_arguments=()
  for reports in "${workspace_reports[@]}"; do adapter_arguments+=(--reports "$reports"); done
  if run_selected pigeon-crypto; then
    "$helper" adapter-sites "${adapter_arguments[@]}"
  else
    echo "keylint: pigeon-crypto is not selected: the macro coverage of the key adapter is deferred to the gate"
  fi
  stage "workspace, suppression sites of every run"
  wasm_arguments=()
  [ -z "$wasm_reports" ] || wasm_arguments=(--wasm-reports "$wasm_reports")
  "$helper" suppression-sites --rows "$suppression_rows" --pin "$commit" "${adapter_arguments[@]}" "${wasm_arguments[@]}" "${scope_arguments[@]}"
  rm -rf "${workspace_reports[@]}" ${wasm_reports:+"$wasm_reports"} "${product_reports[@]}"
fi

# Stable clippy for the release-clippy stage (PS-845, H5): `held_stable_clippy <root> <target dir> <clippy arguments>`.
# Stable code that may enable an unstable feature can use a `macro_attr` rule to split the clippy atom out of an
# allowed lint attribute (tools/guards/src/clippycfg/features.rs), and the environment can open that channel in
# more ways than any text rule reads. So these runs refuse the channel itself. Each element has a canary cell
# that compiles without it (fixtures/stable-canary/cells.tsv, probed on stable 1.99.1; docs/dev.md):
#   cd "$1"                  cargo reads its configuration from the working directory and its ancestors, and a
#                            forced `[env] RUSTC_BOOTSTRAP` in a configuration beats the variable below
#   RUSTC_BOOTSTRAP=-1       rustc then refuses every `#![feature]` and every -Z flag of every unit, on a
#                            stable compiler and on a nightly reached by a toolchain switch
#   RUSTC_WRAPPER=           a wrapper (environment or configuration) could open the channel for the compiler
#   cargo-clippy clippy      the program itself: `cargo clippy` runs any program an `[alias] clippy` or the
#                            environment variable `CARGO_ALIAS_CLIPPY` names
#   CARGO=<this toolchain's cargo>  cargo-clippy runs the cargo that CARGO names, which `cargo clippy` would overwrite
#   clean slate              cargo's fingerprint ignores RUSTC_BOOTSTRAP, so a unit that an earlier unpinned
#                            compile built would be reported fresh: every package of the workspace is removed from
#                            the target dir first, for the host and for the `--target` of the run
# The configuration files themselves are held by the `cargo-config` stage, which this relies on: a forced
# `[env]` in the root's own configuration would beat the variable.
held_stable_clippy() (
  config_root=$1
  target_dir=$2
  shift 2
  cd "$config_root" || exit 1
  cargo_path=$(rustup which cargo)
  triple=
  previous=
  for argument in "$@"; do
    [ "$previous" != --target ] || triple=$argument
    previous=$argument
  done
  lock=()
  [ ! -f Cargo.lock ] || lock=(--locked)
  # `cargo clean` refuses a directory without cargo's own CACHEDIR.TAG, which the root of a volume made by
  # docker lacks; the tag is the file cargo writes into every target directory it creates.
  mkdir -p "$target_dir"
  [ -e "$target_dir/CACHEDIR.TAG" ] || printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' > "$target_dir/CACHEDIR.TAG"
  packages=$(cargo metadata --no-deps --format-version 1 "${lock[@]}" | grep -o '"name":"[^"]*","version"' | sed 's/^"name":"//; s/","version"$//')
  for package in $packages; do
    cargo clean --quiet --package "$package" --release --target-dir "$target_dir" || die "cargo clean of $package in $target_dir failed"
    [ -z "$triple" ] || cargo clean --quiet --package "$package" --release --target "$triple" --target-dir "$target_dir" || die "cargo clean of $package for $triple in $target_dir failed"
  done
  env RUSTC_BOOTSTRAP=-1 RUSTC_WRAPPER= CARGO="$cargo_path" cargo-clippy clippy --target-dir "$target_dir" "$@"
)

# The target dir of the two real clippy rows: the one cargo would use here (the image sets CARGO_TARGET_DIR).
stable_target=${CARGO_TARGET_DIR:-$root/target}

# The plain stable clippy of a canary cell, which the proof column compares with the held one:
# `canary_plain_clippy <plain|direct> <cell> <starting folder> <target dir> <environment> <clippy arguments>`.
# `plain` is `cargo clippy`, `direct` is `cargo-clippy clippy` (which inherits CARGO); the environment is `-` or
# `NAME=value` assignments joined by `|`, exported first. Nothing is pinned or unset: this is the run that an
# attacker's environment would get.
canary_plain_clippy() (
  kind=$1
  cell=$2
  starting_folder=$3
  target_dir=$4
  environment=$5
  shift 5
  cd "$starting_folder" || exit 1
  if [ "$environment" != - ]; then
    IFS='|' read -ra assignments <<< "$environment"
    export "${assignments[@]}"
  fi
  if [ "$kind" = direct ]; then
    cargo-clippy clippy --manifest-path "$cell/Cargo.toml" --target-dir "$target_dir" --release "$@" 2>&1
  else
    cargo clippy --manifest-path "$cell/Cargo.toml" --target-dir "$target_dir" --release "$@" 2>&1
  fi
)

# The canary of the stable clippy runs (PS-845, H5): every cell of fixtures/stable-canary/cells.tsv is a planted
# crate in a copy of its own, run through `held_stable_clippy`, and must be refused with the exact text of its row.
# A line is `name<TAB>crate<TAB>target<TAB>layout<TAB>environment<TAB>prepare<TAB>proof<TAB>expected`:
#   crate        the planted crate (`canary-feature` has `#![feature(macro_attr)]`, `canary-macro-attr` uses a
#                `macro_rules!` attribute and has no feature line, `canary-build-script` has the feature in build.rs)
#   target       `host` or a target triple (wasm32-unknown-unknown): the cell runs `--release` for it
#   layout       `plain`; `toolchain` (a rust-toolchain.toml in the copy that switches to the pinned nightly);
#                `subdir` (a configuration with a forced `[env] RUSTC_BOOTSTRAP` in `sub/`, from where the run starts)
#   environment  `-` or `NAME=value` assignments joined by `|`; `@SCRIPTS@` and `@SCRATCH@` are the temporary folder
#                (the planted scripts are in it), `@TARGETVAR@` the CARGO_TARGET_<TRIPLE>_RUSTFLAGS of the target
#   prepare      `-`, or `prime`: a plain compile with the channel open into the target dir of the cell first
#   proof        how the cell shows that the channel is open when nothing holds it: `-` (none), `plain` (the plain
#                `cargo clippy` of the run with the same environment exits 0), `direct` (the plain `cargo-clippy
#                clippy`, which inherits CARGO, exits 0), `fresh` (a plain run on the primed target dir exits 0,
#                judged before the held run removes the primed units)
#   expected     the exact text of the refusal
# So each refusal is the holder's and not another defect of the crate. Nothing is written in the repository.
check_stable_canary() {
  local fixtures=$here/fixtures/stable-canary scratch stable_host name crate target layout hostile prepare proof expected
  local cell invoke_dir held_target proof_target output status judged=0 target_name target_variable assignments
  local -a target_flags
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/keylint-canary.XXXXXX")
  cp -R "$fixtures/." "$scratch/"
  stable_host=$(rustc -vV | sed -n 's/^host: //p')
  while IFS=$'\t' read -r name crate target layout hostile prepare proof expected; do
    [ -n "$name" ] || continue
    cell=$scratch/cell-$name
    cp -R "$scratch/$crate" "$cell"
    target_flags=()
    target_name=$stable_host
    if [ "$target" != host ]; then
      target_flags=(--target "$target")
      target_name=$target
    fi
    target_variable=CARGO_TARGET_$(printf '%s' "$target_name" | tr 'a-z-' 'A-Z_')_RUSTFLAGS
    hostile=${hostile//@SCRIPTS@/$scratch}
    hostile=${hostile//@SCRATCH@/$scratch}
    hostile=${hostile//@TARGETVAR@/$target_variable}
    invoke_dir=$cell
    case $layout in
      plain) ;;
      toolchain) printf '[toolchain]\nchannel = "%s"\n' "$nightly" > "$cell/rust-toolchain.toml" ;;
      subdir)
        mkdir -p "$cell/sub/.cargo"
        cp "$scratch/subdir-config.toml" "$cell/sub/.cargo/config.toml"
        invoke_dir=$cell/sub
        ;;
      *) rm -rf "$scratch"; die "cells.tsv row '$name' has the unknown layout '$layout'" ;;
    esac
    held_target=$scratch/target-$name
    proof_target=$scratch/proof-$name
    case $proof in
      - | plain | direct | fresh) ;;
      *) rm -rf "$scratch"; die "cells.tsv row '$name' has the unknown proof '$proof'" ;;
    esac
    if [ "$prepare" = prime ]; then
      canary_plain_clippy plain "$cell" "$invoke_dir" "$held_target" RUSTC_BOOTSTRAP=1 "${target_flags[@]}" > /dev/null \
        || { rm -rf "$scratch"; die "the priming compile of cell '$name' failed"; }
    fi
    if [ "$proof" = fresh ]; then
      status=0
      output=$(canary_plain_clippy plain "$cell" "$invoke_dir" "$held_target" "$hostile" "${target_flags[@]}") || status=$?
      keylint_refusal_verdict "$name (the channel is open without the holder)" "$status" "$output" OK || { rm -rf "$scratch"; exit 1; }
    fi
    status=0
    output=$(
      cd "$invoke_dir"
      if [ "$hostile" != - ]; then
        IFS='|' read -ra assignments <<< "$hostile"
        export "${assignments[@]}"
      fi
      held_stable_clippy "$cell" "$held_target" --release "${target_flags[@]}" 2>&1
    ) || status=$?
    keylint_refusal_verdict "$name" "$status" "$output" "$expected" || { rm -rf "$scratch"; exit 1; }
    if [ "$proof" = plain ] || [ "$proof" = direct ]; then
      status=0
      output=$(canary_plain_clippy "$proof" "$cell" "$invoke_dir" "$proof_target" "$hostile" "${target_flags[@]}") || status=$?
      keylint_refusal_verdict "$name (the channel is open without the holder)" "$status" "$output" OK || { rm -rf "$scratch"; exit 1; }
    fi
    judged=$((judged + 1))
  done < <(grep -v '^#' "$fixtures/cells.tsv")
  rm -rf "$scratch"
  echo "keylint: the stable canary judged $judged cells: each refused under held_stable_clippy, and open through the plain clippy of the run"
}

if stage_enabled release-clippy; then
  stage "release-clippy, workspace and wasm"
  # The workspace row and the wasm row of the `clippy` recipe of the justfile, in the release profile. Run here and not
  # in the justfile because the justfile is not a path of PS-796; moving them next to `just clippy` is
  # a follow-up (the check is the same). No clippy configuration override: every member keeps its own clippy.toml.
  held_stable_clippy "$root" "$stable_target" --workspace --all-targets --release --locked -- -D warnings
  held_stable_clippy "$root" "$stable_target" -p pigeon-platform --target wasm32-unknown-unknown --release --locked --no-deps -- -D warnings
  check_stable_canary
fi

if stage_enabled audit; then
  stage "audit clippy pass over src/keys"
  # Second clippy pass over pigeon-crypto with --cfg pigeon_keys_audit and a clippy.toml without the
  # key rows (crates/crypto/src/keys/mod.rs lifts its allow under that cfg). The helper sets the
  # clippy configuration directory for this one command; see tools/dev/clippy-conf-dir-selftest.sh.
  # The helper cleans pigeon-crypto in each profile before each run (PS-953); `cargo clean` refuses a target
  # root without cargo's cache directory tag, and the root of a docker volume has none.
  keylint_tag_target "$stable_target" || exit 1
  "$helper" audit-pass --root "$root" --directory "$workspace_target/audit-configuration"
fi

if stage_enabled doctests; then
  stage doctests
  reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-doctests.XXXXXX")
  log=$(mktemp "${TMPDIR:-/tmp}/keylint-doctests-log.XXXXXX")
  (cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge \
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

keylint_finish "$skipped" "$selected_text"
