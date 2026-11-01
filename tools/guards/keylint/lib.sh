#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Pure checks of tools/guards/keylint/run.sh (PS-796), sourced by run.sh and by selftest.sh. Each takes
# the text it judges as an argument, so the self-test can feed it planted bad input without a
# compiler. Every function returns non-zero and prints one reason on stderr when the input is bad.

# Prints the value of KEY in a pin.env text (`KEY=value`, exactly one such line).
keylint_pin_value() {
  local text=$1 key=$2 value
  value=$(printf '%s\n' "$text" | sed -n "s/^${key}=\\(.*\\)\$/\\1/p")
  if [ "$(printf '%s\n' "$value" | grep -c .)" != 1 ]; then
    echo "keylint: pin $key is missing or repeated in pin.env" >&2
    return 1
  fi
  printf '%s' "$value"
}

# Prints the toolchain name of the `ARG NIGHTLY=...` line of a Dockerfile text.
keylint_dockerfile_nightly() {
  local text=$1 value
  value=$(printf '%s\n' "$text" | sed -n 's/^ARG NIGHTLY=\(.*\)$/\1/p' | head -n 1)
  if [ -z "$value" ]; then
    echo "keylint: no ARG NIGHTLY= line in the refactor Dockerfile" >&2
    return 1
  fi
  printf '%s' "$value"
}

# The pin of the driver must be the analysis nightly of tools/refactor/Dockerfile (PS-771): two
# nightlies in one repository would mean two analyses of the same code that disagree.
keylint_same_nightly() {
  local pinned=$1 refactor=$2
  if [ "$pinned" != "$refactor" ]; then
    echo "keylint: pin.env says $pinned but tools/refactor/Dockerfile says $refactor; bump both together" >&2
    return 1
  fi
}

# The `commit-hash:` of a `rustc -vV` text.
keylint_commit_of() {
  local text=$1 commit
  commit=$(printf '%s\n' "$text" | sed -n 's/^commit-hash: \(.*\)$/\1/p')
  if [ "$(printf '%s\n' "$commit" | grep -c .)" != 1 ]; then
    echo "keylint: no commit-hash line in the rustc -vV output" >&2
    return 1
  fi
  printf '%s' "$commit"
}

# The compiler that runs must be the pinned one, byte for byte.
keylint_same_commit() {
  local installed=$1 pinned=$2
  if [ "$installed" != "$pinned" ]; then
    echo "keylint: the nightly reports rustc commit $installed but pin.env pins $pinned" >&2
    return 1
  fi
}

# The wasm32 run of pigeon-platform needs the target of the nightly (A10 of PS-833); the text is
# `rustup target list --installed`.
keylint_wasm_target_present() {
  if ! printf '%s\n' "$1" | grep -qx 'wasm32-unknown-unknown'; then
    echo "keylint: the nightly lacks the wasm32-unknown-unknown target; use the image of tools/guards/keylint/image.sh" >&2
    return 1
  fi
}

# A rustc driver needs both components; the text is `rustup component list --installed`.
keylint_components_present() {
  local installed=$1 missing=0 component
  for component in rustc-dev llvm-tools clippy; do
    if ! printf '%s\n' "$installed" | grep -q "^${component}"; then
      echo "keylint: the nightly lacks the $component component; use the image of tools/guards/keylint/image.sh" >&2
      missing=1
    fi
  done
  return "$missing"
}

# The driver binary must have been built against the pinned compiler (`keylint-driver --keylint-pin`).
keylint_driver_matches() {
  local built_with=$1 pinned=$2
  if [ "$built_with" != "$pinned" ]; then
    echo "keylint: the driver was built with rustc $built_with, not the pinned $pinned" >&2
    return 1
  fi
}

# Exactly one `Doc-tests` section must be in a doctest log, or cargo did not run the doctests.
keylint_log_ran_doctests() {
  if ! printf '%s\n' "$1" | grep -q 'Doc-tests '; then
    echo "keylint: the doctest log has no Doc-tests section" >&2
    return 1
  fi
}

# The release-profile runs of run.sh (PS-796 criterion 15): code under cfg(not(debug_assertions)) is
# compiled by no dev run, so the type lint (both feature sets) and the clippy rows (workspace and wasm)
# each need a run with --release. Every one of the four must be in the text of run.sh on a line that is
# not a comment (a commented-out run would leave the text in the file and run nothing).
KEYLINT_RELEASE_RUNS=(
  'check_workspace all --all-features --release'
  'check_workspace default "" --release'
  'cargo clippy --workspace --all-targets --release --locked'
  'cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --release --locked'
)

keylint_release_runs_present() {
  local text=$1 needle missing=0 code
  code=$(printf '%s\n' "$text" | grep -v '^[[:space:]]*#' || true)
  for needle in "${KEYLINT_RELEASE_RUNS[@]}"; do
    if ! printf '%s\n' "$code" | grep -qF -- "$needle"; then
      echo "keylint: run.sh has no release-profile run '$needle'" >&2
      missing=1
    fi
  done
  [ "$missing" -eq 0 ]
}

# The suppression-site rule (PS-833) needs the table in every driver run, the wasm32 run of
# pigeon-platform (A10) and the judgement over all five runs; each must be in run.sh on a line that is
# not a comment. A driver run without the table fails closed on its own; this guards the other two.
# The needles are the literal text of run.sh lines, so the `$` in them must not expand.
# shellcheck disable=SC2016
KEYLINT_SUPPRESSION_RUNS=(
  'check_wasm_platform'
  'cargo check -p pigeon-platform --target wasm32-unknown-unknown'
  '"$helper" suppression-sites --rows "$suppression_rows"'
  '--wasm-reports "$wasm_reports"'
  'KEYLINT_SUPPRESSION_ROWS="$suppression_rows"'
)

keylint_suppression_runs_present() {
  local text=$1 needle missing=0 code
  code=$(printf '%s\n' "$text" | grep -v '^[[:space:]]*#' || true)
  for needle in "${KEYLINT_SUPPRESSION_RUNS[@]}"; do
    if ! printf '%s\n' "$code" | grep -qF -- "$needle"; then
      echo "keylint: run.sh has no suppression-site run '$needle'" >&2
      missing=1
    fi
  done
  [ "$missing" -eq 0 ]
}

# The stages of run.sh, in the order they run.
KEYLINT_ALL_STAGES="selftest toolchain build workspace release-clippy audit doctests currency"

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

# The last line of a run. A run that skipped stages proves nothing about them, so it ends PARTIAL and
# fails: only a run of every stage is a pass of the lint.
keylint_finish() {
  local skipped=$1
  if [ -n "$skipped" ]; then
    echo "keylint: PARTIAL: the stages not run were: $skipped (a subset run is not a pass of the lint)" >&2
    return 3
  fi
  echo "keylint: all stages passed"
}
