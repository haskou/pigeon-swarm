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
  if ! grep -qx 'wasm32-unknown-unknown' <<<"$1"; then
    echo "keylint: the nightly lacks the wasm32-unknown-unknown target; use the image of tools/guards/keylint/image.sh" >&2
    return 1
  fi
}

# A rustc driver needs both components; the text is `rustup component list --installed`.
keylint_components_present() {
  local installed=$1 missing=0 component
  for component in rustc-dev llvm-tools clippy; do
    if ! grep -q "^${component}" <<<"$installed"; then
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
  if ! grep -q 'Doc-tests ' <<<"$1"; then
    echo "keylint: the doctest log has no Doc-tests section" >&2
    return 1
  fi
}

# The release-profile runs of run.sh (PS-796 criterion 15): code under cfg(not(debug_assertions)) is
# compiled by no dev run, so the type lint (both feature sets) and the workspace and wasm clippy rows
# each need a run with --release (the node and cli rows of the recipe carry their own --release rows).
# Every one of the four must be in the text of run.sh on a line that is not a comment (a commented-out
# run would leave the text in the file and run nothing).
# shellcheck disable=SC2016 # the rows are literal run.sh lines, `$` must not expand
KEYLINT_RELEASE_RUNS=(
  'check_workspace all --all-features --release'
  'check_workspace default "" --release'
  'held_stable_clippy "$root" "$stable_target" --workspace --all-targets --release --locked'
  'held_stable_clippy "$root" "$stable_target" -p pigeon-platform --target wasm32-unknown-unknown --release --locked'
)

keylint_release_runs_present() {
  local text=$1 needle missing=0 code
  code=$(printf '%s\n' "$text" | grep -v '^[[:space:]]*#' || true)
  for needle in "${KEYLINT_RELEASE_RUNS[@]}"; do
    if ! grep -qF -- "$needle" <<<"$code"; then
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
# shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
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
    if ! grep -qF -- "$needle" <<<"$code"; then
      echo "keylint: run.sh has no suppression-site run '$needle'" >&2
      missing=1
    fi
  done
  [ "$missing" -eq 0 ]
}

# The unstable-gate holder of run.sh (PS-845). The keylint workspace is nightly code, and a `macro_attr`
# or `macro_derive` rule in it receives an item together with its allowed lint attribute and can split
# the clippy atom out of it; the text rule of tools/guards cannot see a gate that a build flag, a cargo
# config or the environment switches on. So every nightly compile of that workspace goes through one
# function, `held_cargo`, whose elements are pinned here (each has a planted crate that fails without it,
# fixtures/unstable-features/cases.tsv, probed on the pinned nightly), and these checks read the text of
# run.sh. They take the text as an argument like the others.

# The lines of a text that are not comments.
keylint_code_of() { printf '%s\n' "$1" | grep -v '^[[:space:]]*#' || true; }

# The code of the shell function `name` in a run.sh text, from its first line to the closing brace.
keylint_function_code() {
  printf '%s\n' "$1" | awk -v name="$2" '$0 ~ "^" name "\\(\\) [{(]" { found = 1 } found { print } found && /^[})]/ { exit }' \
    | grep -v '^[[:space:]]*#' || true
}

# The elements of `held_cargo`, as they stand in its body once line breaks are joined. Each was kept because a
# planted crate fails without it (docs/dev.md, "the unstable gates"); `CARGO_ENCODED_RUSTFLAGS` and the cargo
# command-line `-Zallow-features` are not here because no planted crate fails without them.
# shellcheck disable=SC2016 # the needles are literal held_cargo text, `$` must not expand
KEYLINT_HOLDER_ELEMENTS=(
  ' RUSTC_WRAPPER="$here/rustc-held.sh" '
  ' KEYLINT_ALLOWED_FEATURES="$allowed_features" '
  ' RUSTC_WORKSPACE_WRAPPER= '
  ' RUSTC=rustc '
  ' RUSTUP_TOOLCHAIN="$nightly" '
  ' CARGO="$(RUSTUP_TOOLCHAIN="$nightly" rustup which cargo)" '
  ' [ "$subcommand" != clippy ] || program=cargo-clippy '
  ' "$program" "$subcommand" "$@"'
)

keylint_holder_function_present() {
  local text=$1 body flat needle missing=0 code
  body=$(keylint_function_code "$text" held_cargo)
  if [ -z "$body" ]; then
    echo "keylint: run.sh has no held_cargo function" >&2
    return 1
  fi
  flat=" $(printf '%s' "$body" | tr '\n' ' ' | sed 's/\\//g' | tr -s ' ') "
  for needle in "${KEYLINT_HOLDER_ELEMENTS[@]}"; do
    if ! grep -qF -- "$needle" <<<"$flat"; then
      echo "keylint: held_cargo of run.sh lacks '${needle# }'" >&2
      missing=1
    fi
  done
  code=$(keylint_code_of "$text")
  if ! grep -q '^allowed_features=-Zallow-features=[a-z_,]\{1,\}$' <<<"$code"; then
    echo "keylint: run.sh has no allowed_features=-Zallow-features=<gates> line" >&2
    missing=1
  fi
  [ "$missing" -eq 0 ]
}

# Every compile of the keylint workspace (a line with `--manifest-path "$manifest"` that is not cargo fmt)
# is a `held_cargo` call into the one target folder, and a clippy line covers --all-targets (a gate in an
# integration test or an example is compiled by that run only); the test step is the one exception: it
# is a plain `nightly_cargo test` into a target folder of its own, which differs from the held one, so
# the driver the later stages run is never the product of the test build.
keylint_nightly_compiles_held() {
  local text=$1 code line problems=0 builds=0 clippies=0 tests=0 held_default test_default
  code=$(keylint_code_of "$text")
  while IFS= read -r line; do
    # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
    case $line in
      *'--manifest-path "$manifest"'*) ;;
      *) continue ;;
    esac
    case $line in
      *' fmt '*) continue ;;
      *' test '*)
        tests=$((tests + 1))
        case $line in
          *held_cargo*) echo "keylint: the test step of run.sh must not run under held_cargo: '$line'" >&2; problems=1 ;;
        esac
        # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
        case $line in
          *nightly_cargo\ test*'--target-dir "$test_target"'*) ;;
          *) echo "keylint: the test step of run.sh must be 'nightly_cargo test' into \"\$test_target\": '$line'" >&2; problems=1 ;;
        esac
        ;;
      *)
        # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
        case $line in
          *held_cargo\ *'--target-dir "$target"'*) ;;
          *) echo "keylint: a nightly compile of the keylint workspace in run.sh does not go through held_cargo into \"\$target\": '$line'" >&2; problems=1 ;;
        esac
        case $line in
          *' build '*) builds=$((builds + 1)) ;;
          *' clippy '*)
            clippies=$((clippies + 1))
            case $line in
              *' --all-targets '*) ;;
              *) echo "keylint: the held clippy line of run.sh lacks --all-targets: '$line'" >&2; problems=1 ;;
            esac
            ;;
        esac
        ;;
    esac
  done <<< "$code"
  if [ "$builds" -lt 1 ] || [ "$clippies" -lt 1 ] || [ "$tests" -lt 1 ]; then
    echo "keylint: run.sh must have a held build, a held clippy and a test line for the keylint workspace (found $builds, $clippies, $tests)" >&2
    problems=1
  fi
  # shellcheck disable=SC2016 # the sed program is literal run.sh text, `$` must not expand
  held_default=$(printf '%s\n' "$code" | sed -n 's/^target=\${KEYLINT_TARGET:-\(.*\)}$/\1/p')
  # shellcheck disable=SC2016 # the sed program is literal run.sh text, `$` must not expand
  test_default=$(printf '%s\n' "$code" | sed -n 's/^test_target=\${KEYLINT_TEST_TARGET:-\(.*\)}$/\1/p')
  if [ -z "$held_default" ] || [ -z "$test_default" ] || [ "$held_default" = "$test_default" ]; then
    echo "keylint: run.sh must default the test target ('$test_default') to a folder other than the held target ('$held_default')" >&2
    problems=1
  fi
  [ "$problems" -eq 0 ]
}

# The planted-crate run, the canary, the cargo-configuration stage and the two real clippy rows are called from
# the stages, each on a line of its own that is not a comment, and every verdict is the shared one.
# shellcheck disable=SC2016 # the patterns are literal run.sh text, `$` must not expand
KEYLINT_CANARY_CALLS=(
  '^[[:space:]]+check_unstable_features$'
  '^[[:space:]]+check_stable_canary$'
  '^[[:space:]]+check_cargo_config "\$root"$'
  '^[[:space:]]+check_cargo_config_controls$'
  'keylint_refusal_verdict "\$name \(\$subcommand\)" "\$status" "\$output" "\$expected"'
  'keylint_refusal_verdict "\$name" "\$status" "\$output" "\$expected"'
  'keylint_cargo_config_verdict "\$channel" "\$status" "\$output" "\$cargo_config_reviewed"'
  'keylint_config_control_verdict "\$name" "\$status" "\$output" "\$key" "\$cargo_config_marker"'
  "^cargo_config_reviewed='\\{\\}'\$"
  'target_flags=\(--target "\$target"\)'
  'held_stable_clippy "\$cell" "\$held_target" --release "\$\{target_flags\[@\]\}" 2>&1'
  'canary_plain_clippy plain "\$cell" "\$invoke_dir" "\$held_target" RUSTC_BOOTSTRAP=1 "\$\{target_flags\[@\]\}"'
  'canary_plain_clippy plain "\$cell" "\$invoke_dir" "\$held_target" "\$hostile" "\$\{target_flags\[@\]\}"'
  'canary_plain_clippy "\$proof" "\$cell" "\$invoke_dir" "\$proof_target" "\$hostile" "\$\{target_flags\[@\]\}"'
)

keylint_canary_present() {
  local text=$1 code pattern proof_calls missing=0
  code=$(keylint_code_of "$text")
  for pattern in "${KEYLINT_CANARY_CALLS[@]}"; do
    if ! grep -qE -- "$pattern" <<<"$code"; then
      echo "keylint: run.sh lacks the planted-crate, canary or cargo-configuration line matching '$pattern'" >&2
      missing=1
    fi
  done
  # The proof of a canary cell is judged at two places (the primed cells before the clean slate, every other
  # cell after the held run): both must stay.
  # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
  proof_calls=$(printf '%s\n' "$code" | grep -cE -- 'keylint_refusal_verdict "\$name \(the channel is open without the holder\)" "\$status" "\$output" OK' || true)
  if [ "$proof_calls" -ne 2 ]; then
    echo "keylint: run.sh judges the proof of a canary cell at $proof_calls places, not 2" >&2
    missing=1
  fi
  [ "$missing" -eq 0 ]
}

# The wrapper script of `held_cargo` (rustc-held.sh): its one command must be the exec that puts the allowed-features
# row after every argument the compiler command carries; rustc keeps the last `-Zallow-features` it is given.
keylint_wrapper_script_present() {
  local code
  code=$(printf '%s\n' "$1" | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' || true)
  # shellcheck disable=SC2016 # the expected line is literal wrapper text, `$` must not expand
  if [ "$code" != 'exec "$@" "$KEYLINT_ALLOWED_FEATURES"' ]; then
    echo "keylint: rustc-held.sh is not the one line 'exec \"\$@\" \"\$KEYLINT_ALLOWED_FEATURES\"'" >&2
    return 1
  fi
}

# The code of a run.sh text without the bodies of the named shell functions (each from its first line to its
# closing line, `}` or `)`).
keylint_code_without_functions() {
  local text=$1 name code
  shift
  code=$(keylint_code_of "$text")
  for name in "$@"; do
    code=$(printf '%s\n' "$code" | awk -v name="$name" '
      $0 ~ "^" name "\\(\\) [{(]" { skipping = 1 }
      !skipping { print }
      skipping && /^[})]/ { skipping = 0 }')
  done
  printf '%s\n' "$code"
}

# The elements of `held_stable_clippy` (PS-845, H5) as they stand in its body once line breaks are joined.
# shellcheck disable=SC2016 # the needles are literal held_stable_clippy text, `$` must not expand
KEYLINT_STABLE_HOLDER_ELEMENTS=(
  ' cd "$config_root" || exit 1 '
  ' cargo_path=$(rustup which cargo) '
 ' > "$target_dir/CACHEDIR.TAG" '
  ' cargo clean --quiet --package "$package" --release --target-dir "$target_dir" '
  ' cargo clean --quiet --package "$package" --release --target "$triple" --target-dir "$target_dir" '
  ' env RUSTC_BOOTSTRAP=-1 RUSTC_WRAPPER= CARGO="$cargo_path" cargo-clippy clippy --target-dir "$target_dir" "$@"'
)

keylint_stable_holder_present() {
  local text=$1 body flat needle missing=0 code
  body=$(keylint_function_code "$text" held_stable_clippy)
  if [ -z "$body" ]; then
    echo "keylint: run.sh has no held_stable_clippy function" >&2
    return 1
  fi
  flat=" $(printf '%s' "$body" | tr '\n' ' ' | sed 's/\\//g' | tr -s ' ') "
  for needle in "${KEYLINT_STABLE_HOLDER_ELEMENTS[@]}"; do
    if ! grep -qF -- "$needle" <<<"$flat"; then
      echo "keylint: held_stable_clippy of run.sh lacks '${needle# }'" >&2
      missing=1
    fi
  done
  # No other clippy call outside the holders and the canary's proof: a plain `cargo clippy` of the stage would
  # run whatever an alias names and accept whatever the environment opens.
  code=$(keylint_code_without_functions "$text" held_cargo held_stable_clippy canary_plain_clippy | sed 's/held_cargo clippy//g')
  if grep -qE 'cargo[ -]clippy' <<<"$code"; then
    echo "keylint: run.sh runs clippy outside held_cargo, held_stable_clippy and canary_plain_clippy: $(printf '%s\n' "$code" | grep -E 'cargo[ -]clippy' | head -n 1)" >&2
    missing=1
  fi
  [ "$missing" -eq 0 ]
}

# The cargo-configuration stage (PS-845, H4a): it runs from the root, asks cargo itself with both cargos, compares
# only stdout, never redirects stderr, and stands between the toolchain stage and the first compile.
keylint_cargo_config_stage_present() {
  local text=$1 code body missing=0 toolchain_line stage_line build_line needle
  code=$(keylint_code_of "$text")
  body=$(keylint_function_code "$text" cargo_config_get)
  # shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
  for needle in 'cd "$1" || exit 1' '[ "$2" = stable ] || export RUSTUP_TOOLCHAIN="$nightly"' 'RUSTC_BOOTSTRAP=1 cargo -Zunstable-options config get "$@"'; do
    if ! grep -qF -- "$needle" <<<"$body"; then
      echo "keylint: cargo_config_get of run.sh lacks '$needle'" >&2
      missing=1
    fi
  done
  body="$body
$(keylint_function_code "$text" check_cargo_config)"
  # shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
  for needle in 'for channel in stable pinned; do' 'cargo_config_get "$config_root" "$channel" --format json' 'cargo_config_get "$config_root" "$channel" --show-origin | keylint_config_offenders'; do
    if ! grep -qF -- "$needle" <<<"$body"; then
      echo "keylint: check_cargo_config of run.sh lacks '$needle'" >&2
      missing=1
    fi
  done
  if grep -qE '2>|&>' <<<"$body"; then
    echo "keylint: the cargo-configuration check of run.sh redirects stderr: cargo's own messages must stay visible" >&2
    missing=1
  fi
  toolchain_line=$(printf '%s\n' "$code" | grep -n '^if stage_enabled toolchain; then' | head -n 1 | cut -d: -f1)
  stage_line=$(printf '%s\n' "$code" | grep -n '^if stage_enabled cargo-config; then' | head -n 1 | cut -d: -f1)
  build_line=$(printf '%s\n' "$code" | grep -n '^if stage_enabled build; then' | head -n 1 | cut -d: -f1)
  if [ -z "$stage_line" ] || [ -z "$toolchain_line" ] || [ -z "$build_line" ] || [ "$stage_line" -le "$toolchain_line" ] || [ "$stage_line" -ge "$build_line" ]; then
    echo "keylint: the cargo-config stage of run.sh must stand after the toolchain stage and before the build stage" >&2
    missing=1
  fi
  [ "$missing" -eq 0 ]
}

# Every cargo command of run.sh runs from the repository root (PS-845, H4): one top-level `cd "$root"` after the
# root is set, and no other directory change except into the named places (the root itself, the planted
# folders of the harnesses, the argument of the two subshell functions that take a root).
keylint_runs_from_root() {
  local text=$1 code line problems=0 root_line first_stage
  code=$(keylint_code_of "$text")
  # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
  if [ "$(printf '%s\n' "$code" | grep -c '^cd "\$root"$')" -ne 1 ]; then
    echo "keylint: run.sh must have exactly one top-level 'cd \"\$root\"'" >&2
    problems=1
  fi
  root_line=$(printf '%s\n' "$code" | grep -n '^root=' | head -n 1 | cut -d: -f1)
  first_stage=$(printf '%s\n' "$code" | grep -n '^if stage_enabled ' | head -n 1 | cut -d: -f1)
  # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
  if [ -z "$root_line" ] || [ "$(printf '%s\n' "$code" | grep -n '^cd "\$root"$' | head -n 1 | cut -d: -f1)" -le "$root_line" ]; then
    echo "keylint: the 'cd \"\$root\"' of run.sh must come after the root is set" >&2
    problems=1
  fi
  # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
  if [ -n "$first_stage" ] && [ "$(printf '%s\n' "$code" | grep -n '^cd "\$root"$' | head -n 1 | cut -d: -f1)" -gt "$first_stage" ]; then
    echo "keylint: the 'cd \"\$root\"' of run.sh must come before the first stage" >&2
    problems=1
  fi
  while IFS= read -r line; do
    # shellcheck disable=SC2016 # the pattern is literal run.sh text, `$` must not expand
    case $line in
      here=* | root=* | *'cd "$root"'* | *'cd "$1" || exit 1'* | *'cd "$config_root" || exit 1'* | *'cd "$scratch/$crate"'* | *'cd "$invoke_dir"'* | *'cd "$starting_folder" || exit 1'*) ;;
      *) echo "keylint: run.sh changes directory away from the root: '$line'" >&2; problems=1 ;;
    esac
  done < <(printf '%s\n' "$code" | grep -E '(^|[^a-z_])cd ' || true)
  [ "$problems" -eq 0 ]
}

# The verdict on one planted crate: `expected` is OK (the crate must build) or the exact text of the
# refusal. A crate that builds when it must be refused, or that fails with another error, fails the run:
# the canary of the stable clippy run and the planted crates of the holder both end here.
keylint_refusal_verdict() {
  local name=$1 status=$2 output=$3 expected=$4
  if [ "$expected" = OK ]; then
    if [ "$status" -ne 0 ]; then
      echo "keylint: planted crate '$name' must build and failed (exit $status): the holder refuses an allowed gate" >&2
      printf '%s\n' "$output" >&2
      return 1
    fi
    return 0
  fi
  if [ "$status" -eq 0 ]; then
    echo "keylint: planted crate '$name' compiled (exit 0): a gate outside the allowed row is not refused" >&2
    return 1
  fi
  if ! grep -qF -- "$expected" <<<"$output"; then
    echo "keylint: planted crate '$name' failed, but not with the expected text '$expected'" >&2
    printf '%s\n' "$output" >&2
    return 1
  fi
}

# The cargo configuration stage of run.sh (PS-845, H4a). Cargo's own decoding of the configuration at the
# repository root must be the reviewed value, `{}`: the stage compares only stdout, never prints a value,
# and lists the offending key paths with the files they come from.

# The verdict on one `cargo config get --format json` run: `status` is its exit code, `output` its stdout.
keylint_cargo_config_verdict() {
  local channel=$1 status=$2 output=$3 reviewed=$4
  if [ "$status" -ne 0 ]; then
    echo "keylint: 'cargo config get' failed (exit $status) with the $channel cargo" >&2
    return 1
  fi
  if [ "$output" != "$reviewed" ]; then
    echo "keylint: the $channel cargo decodes a cargo configuration that is not the reviewed value $reviewed" >&2
    return 1
  fi
}

# Reads the stdout of `cargo config get --show-origin` and prints `key<TAB>file`, one line per key, without any
# value: a key line is `key = value # file` (one line) or `key = [` followed by element lines `value, # file`.
# The key is what stands before the first ` = `, the file what follows the last ` # `. Comment lines (the
# note about environment variables) are dropped.
keylint_config_offenders() {
  awk '
    /^#/ { next }
    /^[^[:space:]\]\}].* = / {
      split_at = index($0, " = ")
      key = substr($0, 1, split_at - 1)
      rest = substr($0, split_at + 3)
      if (rest ~ /[\[{]$/) { pending = key; printed = 0; next }
      count = split(rest, parts, " # ")
      print key "\t" (count > 1 ? parts[count] : "(no file)")
      next
    }
    pending != "" && /^[[:space:]]+.* # / {
      if (!printed) { count = split($0, parts, " # "); print pending "\t" parts[count]; printed = 1 }
      next
    }
    /^[\]\}]/ { pending = ""; printed = 0 }
  '
}

# The verdict on one planted cargo configuration: the clean root (`key` is `-`) must pass; every other must
# fail, name its key and print no value (`marker` is the text its values carry).
keylint_config_control_verdict() {
  local name=$1 status=$2 output=$3 key=$4 marker=$5
  if [ "$key" = - ]; then
    if [ "$status" -ne 0 ]; then
      echo "keylint: the clean planted cargo configuration '$name' was refused (exit $status)" >&2
      printf '%s\n' "$output" >&2
      return 1
    fi
    return 0
  fi
  if [ "$status" -eq 0 ]; then
    echo "keylint: the planted cargo configuration '$name' passed: cargo decodes '$key' there and the stage does not refuse it" >&2
    return 1
  fi
  if ! grep -qF -- "$key" <<<"$output"; then
    echo "keylint: the planted cargo configuration '$name' failed without naming the key '$key'" >&2
    printf '%s\n' "$output" >&2
    return 1
  fi
  if grep -qF -- "$marker" <<<"$output"; then
    echo "keylint: the planted cargo configuration '$name' printed a value (the text '$marker')" >&2
    return 1
  fi
}

# The product and wasm build rows of the macro-origin check (PS-855, holder H-MO, criterion C4).
# Cargo unifies features per invocation, so a macro crate that the workspace runs never enable can still
# expand in a product build (fixture f10-feature-off-in-product). Every build the product and wasm
# recipes make is therefore also a driver run, and the rows of macro-origin-runs.tsv
# (`kind<TAB>name<TAB>cargo arguments`) are compared with what the recipes say:
#   artifact  the arguments of `product-artifact-check.sh build` in the justfile `product` recipe
#   members   the justfile `product` recipe calls `product-member-check.sh` (one run per member, the
#             plan of `pmc_plan`: `--lib` and `--bins`, no feature switch)
#   wasm      one row per `run_target <test> <mode>` of tools/dev/wasm/wasm-test.sh, for the package
#             of its `cargo test --target wasm32-unknown-unknown` line
# A row that the recipes do not have, and a recipe row that the file does not have, both fail.

# Prints the rows the product and wasm recipes imply, from the text of the justfile and of
# tools/dev/wasm/wasm-test.sh (`kind<TAB>name<TAB>arguments`, sorted). Fails when the recipes have
# no build row at all or no unique wasm package: an empty derivation must not match an empty list.
keylint_macro_runs_expected() {
  local justfile_code wasm_code arguments test package rows=""
  justfile_code=$(keylint_code_of "$1")
  wasm_code=$(keylint_code_of "$2")
  while IFS= read -r arguments; do
    [ -z "$arguments" ] || rows+=$(printf 'artifact\tproduct-binaries\t%s' "$arguments")$'\n'
  done < <(printf '%s\n' "$justfile_code" | sed -n -E 's/^[[:space:]]+bash tools\/dev\/product-artifact-check\.sh build (.+)$/\1/p')
  if grep -qE '^[[:space:]]+bash tools/dev/product-member-check\.sh$' <<<"$justfile_code"; then
    rows+=$(printf 'members\teach-member-alone\t--lib --bins')$'\n'
  fi
  # shellcheck disable=SC2016 # `$test_file` is literal wasm-test.sh text
  package=$(printf '%s\n' "$wasm_code" | sed -n -E 's/.*cargo test --locked --target wasm32-unknown-unknown -p ([a-z0-9-]+) --test "\$test_file".*/\1/p')
  if [ "$(printf '%s\n' "$package" | grep -c .)" -ne 1 ]; then
    echo "keylint: tools/dev/wasm/wasm-test.sh has no single 'cargo test --target wasm32-unknown-unknown -p <package> --test \"\$test_file\"' line" >&2
    return 1
  fi
  while IFS= read -r test; do
    [ -z "$test" ] || rows+=$(printf 'wasm\t%s\t-p %s --test %s' "${test//_/-}" "$package" "$test")$'\n'
  done < <(printf '%s\n' "$wasm_code" | sed -n -E 's/^run_target ([a-z_]+) (node|browser)$/\1/p')
  if ! grep -q '^artifact' <<<"$rows"; then
    echo "keylint: the justfile has no 'product-artifact-check.sh build' line, so no product artifact row is derived" >&2
    return 1
  fi
  if ! grep -q '^wasm' <<<"$rows"; then
    echo "keylint: tools/dev/wasm/wasm-test.sh has no 'run_target <test> <mode>' line, so no wasm row is derived" >&2
    return 1
  fi
  printf '%s' "$rows" | LC_ALL=C sort
}

# The verdict on a run list: `keylint_macro_runs_verdict <macro-origin-runs.tsv text> <justfile text>
# <wasm-test.sh text>`. Prints every row the list lacks and every row the recipes do not have.
keylint_macro_runs_verdict() {
  local declared expected missing extra problems=0
  declared=$(printf '%s\n' "$1" | grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' | LC_ALL=C sort || true)
  expected=$(keylint_macro_runs_expected "$2" "$3") || return 1
  missing=$(LC_ALL=C comm -13 <(printf '%s\n' "$declared") <(printf '%s\n' "$expected"))
  extra=$(LC_ALL=C comm -23 <(printf '%s\n' "$declared") <(printf '%s\n' "$expected"))
  if [ -n "$missing" ]; then
    echo "keylint: macro-origin-runs.tsv lacks the build rows the recipes make (the driver would not judge them):" >&2
    printf '%s\n' "$missing" | sed 's/^/  /' >&2
    problems=1
  fi
  if [ -n "$extra" ]; then
    echo "keylint: macro-origin-runs.tsv has rows no product or wasm recipe makes (drift):" >&2
    printf '%s\n' "$extra" | sed 's/^/  /' >&2
    problems=1
  fi
  [ "$problems" -eq 0 ]
}

# Every driver run of run.sh is a judging run (PS-855): a logical line (continuations joined) that sets
# the driver as the workspace wrapper, or passes it to rustdoc as the test builder, also sets
# KEYLINT_MACRO_ORIGIN to `judge` or `judge-product`, because the driver refuses to start without the
# variable and a `collect` run never passes the helper. `judge-product` (the macro-origin rule and the key
# rule, no suppression-site rule) is for the product and wasm build rows only, whose feature sets no
# workspace run compiles (the workspace runs all build a dev unit and so unify `test-support` on): exactly
# one driver line has it, the one of `product_run`, which passes the row's cargo arguments as "$@". Run.sh
# must have at least the workspace, wasm platform, product and
# doctest runs, call the run-list comparison and the product rows, and call the helper that judges the
# union of every run's reports.
keylint_macro_origin_wired() {
  local code logical line runs=0 only=0 problems=0
  code=$(keylint_code_of "$1")
  logical=$(printf '%s\n' "$code" | awk '{ if (sub(/\\$/, "")) { printf "%s", $0 } else { print } }')
  while IFS= read -r line; do
    # shellcheck disable=SC2016 # the patterns are literal run.sh text
    case $line in
      *'RUSTC_WORKSPACE_WRAPPER="$driver"'* | *'--test-builder $driver'*)
        runs=$((runs + 1))
        if [[ $line =~ KEYLINT_MACRO_ORIGIN=(judge|judge-product)([[:space:]]|$) ]]; then
          if [ "${BASH_REMATCH[1]}" = judge-product ]; then
            only=$((only + 1))
            case $line in
              *'cargo check --locked "$@"'*) ;;
              *) echo "keylint: run.sh uses KEYLINT_MACRO_ORIGIN=judge-product outside the product rows: '${line:0:120}'" >&2; problems=1 ;;
            esac
          fi
        else
          echo "keylint: run.sh starts the driver without KEYLINT_MACRO_ORIGIN=judge: '${line:0:120}'" >&2
          problems=1
        fi
        ;;
    esac
  done <<< "$logical"
  if [ "$runs" -lt 4 ]; then
    echo "keylint: run.sh has $runs driver runs; the workspace, wasm platform, product and doctest runs make at least 4" >&2
    problems=1
  fi
  if [ "$only" -ne 1 ]; then
    echo "keylint: run.sh has $only judge-product driver runs; the product rows are exactly one" >&2
    problems=1
  fi
  # shellcheck disable=SC2016 # the needles are literal run.sh text
  for needle in 'check_product_rows' '"$helper" macro-origin --root "$root"' 'keylint_macro_runs_verdict'; do
    if ! grep -qF -- "$needle" <<<"$code"; then
      echo "keylint: run.sh has no '$needle'" >&2
      problems=1
    fi
  done
  [ "$problems" -eq 0 ]
}

# The stages of run.sh, in the order they run.
KEYLINT_ALL_STAGES="selftest toolchain cargo-config build workspace release-clippy audit doctests currency"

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
# the last stage passed (run.sh stops at the first red stage), so an empty file means no pass. The card tier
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

# run.sh cleans first: the driver and helper build folder and the folder of the driver's own tests are cleaned
# (a refusal exits) before the line that compiles into them, and the audit pass tags its target root before the
# helper runs it (the helper cleans there, see support/src/audit.rs). Takes the text of run.sh.
keylint_build_cleans_first() {
  local text=$1 code problems=0 clean_held clean_test build_line test_line tag_line audit_line
  code=$(keylint_code_of "$text")
  # shellcheck disable=SC2016 # the patterns are literal run.sh text, `$` must not expand
  {
    clean_held=$(printf '%s\n' "$code" | grep -n '^  keylint_clean_members nightly_cargo "\$manifest" "\$target" || exit 1$' | head -n 1 | cut -d: -f1 || true)
    clean_test=$(printf '%s\n' "$code" | grep -n '^  keylint_clean_members nightly_cargo "\$manifest" "\$test_target" || exit 1$' | head -n 1 | cut -d: -f1 || true)
    build_line=$(printf '%s\n' "$code" | grep -n 'held_cargo build ' | head -n 1 | cut -d: -f1 || true)
    test_line=$(printf '%s\n' "$code" | grep -n 'nightly_cargo test ' | head -n 1 | cut -d: -f1 || true)
    tag_line=$(printf '%s\n' "$code" | grep -n '^  keylint_tag_target "\$stable_target" || exit 1$' | head -n 1 | cut -d: -f1 || true)
    audit_line=$(printf '%s\n' "$code" | grep -n '"\$helper" audit-pass ' | head -n 1 | cut -d: -f1 || true)
  }
  if [ -z "$clean_held" ] || [ -z "$build_line" ] || [ "$clean_held" -ge "$build_line" ]; then
    echo "keylint: run.sh does not clean the driver build folder before it builds into it" >&2
    problems=1
  fi
  if [ -z "$clean_test" ] || [ -z "$test_line" ] || [ "$clean_test" -ge "$test_line" ]; then
    echo "keylint: run.sh does not clean the test build folder before it tests into it" >&2
    problems=1
  fi
  if [ -z "$tag_line" ] || [ -z "$audit_line" ] || [ "$tag_line" -ge "$audit_line" ]; then
    echo "keylint: run.sh does not tag the target root before the audit pass" >&2
    problems=1
  fi
  [ "$problems" -eq 0 ]
}

# The shell scripts under tools/ run with `set -o pipefail`, and a reader that stops before the end of its input
# closes the pipe: the writer is killed by SIGPIPE, the pipeline status is the writer's, and a refusal reads a match
# as no match (PS-965). A writer of more than the pipe buffer (64 KiB) decides it by timing: 24 of 1500 runs in the
# dev image, and a planted shape passed a refusal about 1 run in 300. The silent harm is a refusal that lets a
# planted shape through, which a review reads as correct, so a scan keeps the shape out (holder B3 of SL-PS964,
# amended by SL-PS965 to a positive form rule). tools/guards/keylint/shell_pipes.py reads the scripts with a small
# shell lexer, so quotes, `$(...)`, here-documents and comments are read as the shell reads them, and holds two rules:
#
# 1. Every grep that stops at its first match (-q, --quiet, --silent, -l, -L, -m, --max-count, --files-with-matches,
#    --files-without-match) names its input: a file operand, a `<` redirect or a `<<<` here-string. Text in a variable
#    is read with a here-string, the output of a command with `grep <flags> >/dev/null`. No pipe is needed for the
#    rule to hold: a wrapper, a redirect before the flag, a loop or a function body cannot hide the shape.
# 2. A shell function defined under the scanned scripts that reads a pipe is on the list below, and each listed
#    function has a drain proof in the selftest (a writer of 1 MiB finishes at every early return of the function).
#    An unlisted function is refused; a listed function that is no longer piped into is refused (a stale row). A
#    function in the body of a group, loop, `if` or `case` after a pipe reads it too, unless the call has a `<`
#    redirect of its own.
# A text the scan cannot read to its end is a problem, never a pass: an unterminated quote or substitution, a
# nesting deeper than the limit, and a shell that reads its script from input (`bash <<EOF`, `bash -s`).
KEYLINT_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The reviewed pipe readers (rule 2), each with its drain proof in selftest.sh: disk_guard_evaluate reads its input
# before any return (tools/dev/disk-guard.sh), disk_guard_free_kib starts with `cat`, keylint_config_offenders is one
# awk program that reads to the end.
KEYLINT_PIPE_READERS=(disk_guard_evaluate disk_guard_free_kib keylint_config_offenders)
# Defined in tools/studio, which is no part of a clean checkout (.gitignore): listed, and allowed to be absent.
KEYLINT_PIPE_READERS_OF_STUDIO=(has_path)

# The scripts the rules cover, one per line: tools/guards/keylint/*.sh and tools/dev/**/*.sh of the repository root
# $1, and tools/studio/*.sh when that folder is there. tools/studio is gitignored (a clean clone has none) and is a
# link to the one real folder in a card worktree: absent is accepted, a link that does not resolve or a folder
# without a script is refused. A missing keylint or dev folder, or one without a script, is refused too, so an empty
# list cannot pass.
keylint_quiet_grep_scripts() {
  local root=$1 found
  [ -d "$root/tools/guards/keylint" ] || { echo "keylint: no folder tools/guards/keylint under '$root'" >&2; return 1; }
  found=$(find -L "$root/tools/guards/keylint" -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
  [ -n "$found" ] || { echo "keylint: no shell script in tools/guards/keylint" >&2; return 1; }
  printf '%s\n' "$found"
  [ -d "$root/tools/dev" ] || { echo "keylint: no folder tools/dev under '$root'" >&2; return 1; }
  found=$(find -L "$root/tools/dev" -type f -name '*.sh' | LC_ALL=C sort)
  [ -n "$found" ] || { echo "keylint: no shell script in tools/dev" >&2; return 1; }
  printf '%s\n' "$found"
  if [ -L "$root/tools/studio" ] && [ ! -e "$root/tools/studio" ]; then
    echo "keylint: tools/studio is a link that does not resolve" >&2
    return 1
  fi
  if [ -d "$root/tools/studio" ]; then
    found=$(find -L "$root/tools/studio" -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
    [ -n "$found" ] || { echo "keylint: no shell script in tools/studio" >&2; return 1; }
    printf '%s\n' "$found"
  fi
}

# Scans the scripts of the repository root $1 (keylint_quiet_grep_scripts) with shell_pipes.py and fails, naming
# `file:line: reason: command`, on every problem it prints.
keylint_quiet_grep_scan() {
  local root=$1 scripts script problems arguments=() files=() name
  command -v python3 > /dev/null || { echo "keylint: python3 is not installed; the scan of tools/ needs it" >&2; return 1; }
  scripts=$(keylint_quiet_grep_scripts "$root") || return 1
  while IFS= read -r script; do files+=("$script"); done <<< "$scripts"
  for name in "${KEYLINT_PIPE_READERS[@]}"; do arguments+=(--allow "$name"); done
  for name in "${KEYLINT_PIPE_READERS_OF_STUDIO[@]}"; do arguments+=(--allow-absent "$name"); done
  problems=$(python3 -B -I "$KEYLINT_LIB_DIR/shell_pipes.py" "${arguments[@]}" "${files[@]}") || {
    echo "keylint: the scan of tools/ failed to run" >&2
    return 1
  }
  if [ -n "$problems" ]; then
    printf '%s\n' "${problems//"$root"\//}" >&2
    echo "keylint: a grep that stops at its first match must name its input (a file, < or <<<), and a function that reads a pipe must be reviewed: under pipefail the writer dies of SIGPIPE and a match reads as no match" >&2
    return 1
  fi
}
