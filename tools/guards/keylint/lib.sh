#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The library of the key-type lint (spec section 2.2, ADR 0001 section 2.9, ADR 0004): libsignal key types are held only inside
# crates/crypto/src/keys, judged on the type-check results of every body and item of every workspace member. The stages are the
# justfile recipes `keylint-<stage>` (one per name of KEYLINT_ALL_STAGES); `just guards-keylint` runs them in order through
# `keylint_sequence`, and every stage is the function `keylint_stage_<stage>` of lib-stages.sh. The lint needs the derived analysis image
# (tools/guards/keylint/Dockerfile): the pinned nightly with rustc-dev. `./dev just guards` runs it there by itself (image first: `bash
# tools/guards/keylint/image.sh`; docs/dev.md, "Key-type lint"). In any other image the toolchain stage FAILS: a lint that cannot run never passes.
#
# This file holds the stage list, the sequence of a run and its finish, the state every stage starts from (`keylint_init`), the marker a
# stage files, the clean-first rule and the listing of its own files (`keylint_files`);
# the checks and the stages themselves are in its parts, tools/guards/keylint/lib-*.sh (the size rule of code-style.md): lib-toolchain.sh
# (the pin, the nightly, the compiler, the components), lib-verdicts.sh (the verdicts on planted crates and configurations and the run list),
# lib-holders.sh (the holders of every cargo run), lib-planted.sh (their planted controls), lib-passes.sh
# (the plan and the passes), lib-merge.sh (the merge stage) and lib-stages.sh (the stages). Each part is sourced by one literal line at
# the end of this file; a part that cannot be read makes `source lib.sh` fail (the callers refuse it), never a library with a check missing.
# The parts sit beside this file, not in a folder: the shell scan of tools/dev/shell-pipes.sh reads tools/guards/keylint/*.sh only. Each part is in
# canonical form (its code lines are the bash reprint of the part itself, which the self-test compares), so a part runs nothing when it is
# sourced. Sourced inside a function (`gs_keylint_select` of tools/dev/guards-select-keylint.sh does), the `declare` of a part makes its
# constants local to that function: that caller reads only KEYLINT_ALL_STAGES, which this file assigns.

# The folder of this file, for the parts.
KEYLINT_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The stages, in the order they run. `merge` judges every pass of the run once, after the last stage that runs a pass (the workspace
# passes and the doctests).
KEYLINT_ALL_STAGES="selftest toolchain cargo-config build workspace audit doctests merge"

# The stage list a run asked for must name only known stages and at least one: a typo that selects no
# stage would otherwise run nothing and report success.
keylint_stages_valid() {
  local requested=$1 name words=() known=1
  read -ra words <<< "$requested"
  if [ "${#words[@]}" -eq 0 ]; then
    echo "keylint: KEYLINT_STAGES names no stage (known: $KEYLINT_ALL_STAGES)" >&2
    return 1
  fi
  for name in "${words[@]}"; do
    case " $KEYLINT_ALL_STAGES " in
      *" $name "*) ;;
      *) echo "keylint: unknown stage '$name' in KEYLINT_STAGES (known: $KEYLINT_ALL_STAGES)" >&2; known=0 ;;
    esac
  done
  [ "$known" -eq 1 ]
}

# Prints, space-separated and in run order, the known stages a stage list does not select.
keylint_skipped_stages() {
  local requested=$1 name skipped=""
  for name in $KEYLINT_ALL_STAGES; do
    case " $requested " in *" $name "*) ;; *) skipped="${skipped:+$skipped }$name" ;; esac
  done
  printf '%s' "$skipped"
}

# The packages of a card run (KEYLINT_PACKAGES, card PS-1396, SL-HOLD-SPEED2 item 3): the workspace stage then checks
# `cargo check -p <package>...` instead of `--workspace`, so the run is never a pass of the lint. Prints the names
# sorted, once each, one line of words; fails on no name and on a word that is not a package name (it would become an
# option of cargo). The value that names no package (the empty text) is a refusal too, never the whole workspace: the
# gate does not set the variable at all.
keylint_packages_normalised() {
  local words=() name
  read -ra words <<< "$1"
  if [ "${#words[@]}" -eq 0 ]; then
    echo "keylint: KEYLINT_PACKAGES names no package (unset it for the whole workspace)" >&2
    return 1
  fi
  for name in "${words[@]}"; do
    if [[ ! $name =~ ^pigeon-[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
      echo "keylint: '$name' in KEYLINT_PACKAGES is not a package name (pigeon-<dir>)" >&2
      return 1
    fi
  done
  printf '%s\n' "${words[@]}" | LC_ALL=C sort -u | paste -sd ' ' -
}

# The last line of a run. A run that skipped stages, or that judged a package subset (`$2`, the normalised names,
# empty for the whole workspace), proves nothing about the rest, so it ends PARTIAL and fails: only a run of every
# stage over every package is a pass of the lint. When KEYLINT_RESULT names a file, the run writes into it the line
# `ran <stages, in run order>` first and, for a package subset, the line `packages <names>`: it is reached only after
# the last stage passed (`keylint_sequence` stops at the first red stage), so an empty file means no pass. The card tier
# (tools/dev/guards-select.sh) reads it to tell a run it asked for from a run that stopped early; the exit status is
# the same with or without the file, so exit 3 is still never a pass.
keylint_finish() {
  local skipped=$1 packages=${2:-} name ran="" result_text
  if [ -n "${KEYLINT_RESULT:-}" ]; then
    for name in $KEYLINT_ALL_STAGES; do
      case " $skipped " in *" $name "*) ;; *) ran="${ran:+$ran }$name" ;; esac
    done
    result_text="ran $ran"
    [ -z "$packages" ] || result_text+=$'\npackages '"$packages"
    if ! printf '%s\n' "$result_text" > "$KEYLINT_RESULT"; then
      echo "keylint: cannot write the result line to KEYLINT_RESULT" >&2
      return 1
    fi
  fi
  if [ -n "$packages" ]; then
    echo "keylint: PARTIAL: the workspace stage judged only the packages $packages; the gate judges every package (a package subset run is not a pass of the lint)" >&2
  fi
  if [ -n "$skipped" ]; then
    echo "keylint: PARTIAL: the stages not run were: $skipped (a subset run is not a pass of the lint)" >&2
  fi
  if [ -n "$packages" ] || [ -n "$skipped" ]; then
    return 3
  fi
  echo "keylint: all stages passed"
}

# The clean-first rule of the build stage and the audit pass (PS-953, SL-HOLD-PS953 A2). Cargo decides that a
# unit is fresh from the mtime of its sources against the build time it recorded, so an edit with an old mtime
# (rsync -a, touch -d, a restored copy) leaves a stale green on a reused target volume. Every build or lint
# that writes into a reused target folder removes its own packages from it first.

# The names of the packages in the output of `cargo metadata --no-deps --format-version 1` (the compact
# form cargo prints: `"name":"<name>","version"` opens a package, a dependency entry has no version
# after its name), one per line. Fails when it finds none, or one that is not a plain package name (it
# would become an option of the clean).
keylint_member_names() {
  local names name
  names=$(printf '%s\n' "$1" | grep -o '"name":"[^"]*","version"' | sed 's/^"name":"//; s/","version"$//' || true)
  if [ -z "$names" ]; then
    echo "keylint: the cargo metadata names no package" >&2
    return 1
  fi
  for name in $names; do
    case $name in
      -* | *[!a-z0-9_-]*) echo "keylint: the package name '$name' is not a plain name" >&2; return 1 ;;
    esac
  done
  printf '%s\n' "$names"
}

# Writes the cache directory tag cargo itself writes into a target folder it creates: `cargo clean` refuses a
# folder without it, and the root of a docker volume has none. An existing tag is left alone.
keylint_tag_target() {
  mkdir -p "$1" || return 1
  [ -e "$1/CACHEDIR.TAG" ] || printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' > "$1/CACHEDIR.TAG"
}

# `keylint_clean_members <cargo function> <manifest> <target dir>`: `cargo clean --package` of every package of
# the workspace of <manifest> in <target dir>. It stops at the first refusal (a build after a failed clean
# would be a stale green) and returns 1; the cargo function is a parameter so the self-test can drive it.
keylint_clean_members() {
  local cargo_function=$1 manifest=$2 target_dir=$3 metadata names name
  metadata=$("$cargo_function" metadata --no-deps --format-version 1 --locked --manifest-path "$manifest") \
    || { echo "keylint: cargo metadata of $manifest failed" >&2; return 1; }
  names=$(keylint_member_names "$metadata") || return 1
  keylint_tag_target "$target_dir" || return 1
  for name in $names; do
    "$cargo_function" clean --locked --manifest-path "$manifest" --package "$name" --target-dir "$target_dir" \
      || { echo "keylint: cargo clean of $name in $target_dir failed" >&2; return 1; }
  done
}

# `keylint_files <folder> lib`: the files that make up the library (lib.sh) in <folder>, one name per line: the script, then the parts its
# literal source lines name (`source "$KEYLINT_LIB_DIR/lib-x.sh" || return 1`), in source order. The list is read from those lines, never from a
# glob, so a file that no line names is no part. It fails (naming the file) when the script cannot be read, a named part is missing or
# empty, or a part is named twice. The self-tests read and copy exactly these files.
keylint_files() {
  local folder=$1 kind=$2 names name seen=" "
  [ "$kind" = lib ] || { echo "keylint: keylint_files takes lib, not '$kind'" >&2; return 1; }
  [ -r "$folder/lib.sh" ] || { echo "keylint: cannot read $folder/lib.sh" >&2; return 1; }
  # shellcheck disable=SC2016 # the sed program is the literal text of a source line, `$` must not expand
  names=$(sed -n 's/^source "\$KEYLINT_LIB_DIR\/\(lib-[a-z0-9-]*\.sh\)" || return 1$/\1/p' "$folder/lib.sh")
  printf 'lib.sh\n'
  for name in $names; do
    case $seen in *" $name "*) echo "keylint: lib.sh sources $name twice" >&2; return 1 ;; esac
    seen+="$name "
    [ -s "$folder/$name" ] || { echo "keylint: lib.sh sources $name, which is missing or empty in $folder" >&2; return 1; }
    printf '%s\n' "$name"
  done
}

# `keylint_copy_files <from> <to> lib`: copies the files of `keylint_files` into the folder <to>, which must exist. Every sandbox of the
# self-tests copies the library with this one function, so no copy can miss a part.
keylint_copy_files() {
  local from=$1 to=$2 kind=$3 files file
  files=$(keylint_files "$from" "$kind") || return 1
  for file in $files; do
    cp "$from/$file" "$to/$file" || return 1
  done
}

# The one row of unstable gates the keylint workspace may use (the driver's `rustc_private`); `held_cargo` (lib-holders.sh)
# hands it to the compiler wrapper `rustc-held.sh`.
allowed_features=-Zallow-features=rustc_private

# Prints `keylint: <message>` on standard error and ends the stage with status 1 (an `exit`, so call it where a failure ends the process).
keylint_die() { echo "keylint: $*" >&2; exit 1; }

# shellcheck disable=SC2034 # the state that the parts of the library read
# The state every stage starts from, read from the environment of the run: KEYLINT_TARGET (driver build folder, default /target/keylint),
# KEYLINT_TEST_TARGET (the build folder of the driver's own tests, default /target/keylint-test; it must differ from KEYLINT_TARGET),
# KEYLINT_WS_TARGET (workspace analysis folder, default /target/keylint-ws), KEYLINT_PASSES (what the passes of a run file, default
# /target/keylint-passes; the name of the folder ends in keylint-passes), KEYLINT_ROOT (the repository to analyse, default this one).
# Every cargo command of a stage runs from the repository root: cargo reads its configuration from the working directory and its ancestors,
# and the cargo-config stage asks cargo what it reads there. KEYLINT_SCOPE (set by `keylint_sequence`, even empty) is the normalised package
# list of a card run; it is read here and removed, so no child of a stage (cargo, the driver) sees it and runs as a card run.
keylint_init() {
  local pin_text
  here=$KEYLINT_LIB_DIR
  root=${KEYLINT_ROOT:-$(cd "$here/../../.." && pwd -P)}
  cd "$root" || return 1
  manifest=$here/Cargo.toml
  target=${KEYLINT_TARGET:-/target/keylint}
  test_target=${KEYLINT_TEST_TARGET:-/target/keylint-test}
  workspace_target=${KEYLINT_WS_TARGET:-/target/keylint-ws}
  passes=${KEYLINT_PASSES:-/target/keylint-passes}
  [ "$target" != "$test_target" ] || keylint_die "KEYLINT_TARGET and KEYLINT_TEST_TARGET are the same folder: the driver the later stages run would be the product of the test build"
  case $passes in
    /*/keylint-passes) ;;
    *) keylint_die "KEYLINT_PASSES must be an absolute path that ends in /keylint-passes, not '$passes'" ;;
  esac
  pin_text=$(cat "$here/pin.env")
  nightly=$(keylint_pin_value "$pin_text" NIGHTLY) || return 1
  commit=$(keylint_pin_value "$pin_text" RUSTC_COMMIT) || return 1
  suppression_rows=$here/suppression-sites.txt
  driver=$target/debug/keylint-driver
  helper=$target/debug/pigeon-keylint
  stable_target=${CARGO_TARGET_DIR:-$root/target}
  # Feature unification of a package subset: `cargo check -p` unifies the features over the selected packages alone, so a feature that
  # an unselected member turns on in a shared dependency would be off in the subset. With these flags cargo unifies over the whole
  # workspace, as `--workspace` does; they go on the command line of the pinned nightly cargo only (the cargo-config stage keeps the
  # configuration files empty).
  feature_unification=(-Zfeature-unification --config 'resolver.feature-unification="workspace"')
  cargo_config_reviewed='{}'
  cargo_config_marker=PLANTED_VALUE_MARKER
  selected_text=
  subset_run=0
  selected_packages=()
  if [ -n "${KEYLINT_SCOPE+set}" ]; then
    selected_text=$(keylint_packages_normalised "$KEYLINT_SCOPE") || return 1
    subset_run=1
    read -ra selected_packages <<< "$selected_text"
  fi
  unset KEYLINT_SCOPE
  # The plan of the member-alone product rows (`pmc_plan`); sourcing defines functions and runs nothing.
  # shellcheck source=/dev/null # not followed: the locals of that script (`flags`, `failed`) would reach every script that follows this library through shellcheck
  source "$root/tools/dev/product-member-check.sh"
}

# The marker rule, first half: a stage may only run inside a run (`keylint_sequence` set the token KEYLINT_RUN and made the folder of the
# passes), and starts without a marker of its own. `keylint_stage_begin <stage>`.
keylint_stage_begin() {
  [ -n "${KEYLINT_RUN:-}" ] || { echo "keylint: stage $1 runs inside a run: use just guards-keylint (KEYLINT_STAGES picks stages)" >&2; return 1; }
  [ -d "$passes" ] || { echo "keylint: the folder $passes of this run is missing: use just guards-keylint" >&2; return 1; }
  rm -f "$passes/stage-$1"
  echo "keylint: ==== $1"
}

# The second half, after the stage returned: the marker `<token>TAB<stage>TAB<verdict>`, which the merge stage reads (lib-merge.sh).
keylint_stage_end() {
  printf '%s\t%s\t%s\n' "$KEYLINT_RUN" "$1" "ok$stage_verdict" > "$passes/stage-$1"
}

# The outcome rule of the build: `keylint_built_since <marker file> <file>...` fails for a file that is not newer than the marker (written at the
# start of the stage, before the clean), so a driver or a helper that the stage did not build, a stale one on a reused volume, is never judged.
keylint_built_since() {
  local marker=$1 file
  shift
  for file in "$@"; do
    [ "$file" -nt "$marker" ] || { echo "keylint: $file was not built in this run (a stale build on a reused folder)" >&2; return 1; }
  done
}

# Runs one stage as the justfile recipe of that name: `keylint_just_stage <stage>`.
keylint_just_stage() {
  just "keylint-$1"
}

# A run: the stages of KEYLINT_STAGES (default every stage; an unknown name is refused with status 2 before anything runs) in the order of
# KEYLINT_ALL_STAGES, each through `<runner> <stage>` (the recipe, or a stand-in of the self-test), stopping at the first red stage, then `keylint_finish`.
# The run owns what its stages must not set: the token of this run, the folder of its passes (emptied first, so no pass of an earlier run
# can be judged), the stages it asked for (the merge stage reads them) and, for a card run, the normalised package list as KEYLINT_SCOPE.
# KEYLINT_RESULT and KEYLINT_PACKAGES are the caller's: no child of a stage sees them (`export -n`), so a stage cannot write the result
# line of a pass nor turn itself into a card run. A subset run ends PARTIAL with status 3 (`keylint_finish`): it is for iterating, not a pass.
keylint_sequence() {
  local runner=$1 requested skipped name scope_text='' status
  requested=${KEYLINT_STAGES:-$KEYLINT_ALL_STAGES}
  keylint_stages_valid "$requested" || return 2
  skipped=$(keylint_skipped_stages "$requested")
  if [ -n "${KEYLINT_PACKAGES+set}" ]; then
    scope_text=$(keylint_packages_normalised "$KEYLINT_PACKAGES") || return 2
  fi
  export -n KEYLINT_RESULT
  export -n KEYLINT_PACKAGES
  unset KEYLINT_SCOPE
  keylint_init || return 1
  rm -rf "$passes"
  mkdir -p "$passes"
  KEYLINT_RUN=$(date +%s)-$$-$RANDOM
  KEYLINT_REQUESTED=$requested
  export KEYLINT_RUN KEYLINT_REQUESTED
  if [ -n "${KEYLINT_PACKAGES+set}" ]; then export KEYLINT_SCOPE=$scope_text; fi
  for name in $KEYLINT_ALL_STAGES; do
    case " $requested " in *" $name "*) ;; *) continue ;; esac
    status=0
    "$runner" "$name" || status=$?
    [ "$status" -eq 0 ] || return "$status"
  done
  keylint_finish "$skipped" "$scope_text"
}

# The parts, one literal line each (the self-test reads these lines to know every file of the library).
# shellcheck source=tools/guards/keylint/lib-toolchain.sh
source "$KEYLINT_LIB_DIR/lib-toolchain.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-verdicts.sh
source "$KEYLINT_LIB_DIR/lib-verdicts.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-holders.sh
source "$KEYLINT_LIB_DIR/lib-holders.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-planted.sh
source "$KEYLINT_LIB_DIR/lib-planted.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-passes.sh
source "$KEYLINT_LIB_DIR/lib-passes.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-merge.sh
source "$KEYLINT_LIB_DIR/lib-merge.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-stages.sh
source "$KEYLINT_LIB_DIR/lib-stages.sh" || return 1
