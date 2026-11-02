#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/guards/keylint/lib.sh and image.sh (PS-796) with planted-bug
# controls: every check must accept the good input and refuse each planted bad one. The driver itself is
# tested by its cargo tests (tools/guards/keylint/driver/tests), which need the derived image.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/guards/keylint/lib.sh
source "$here/lib.sh"
# shellcheck source=tools/guards/keylint/image.sh
source "$here/image.sh"

failures=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]" >&2; failures=$((failures + 1)); fi
}
# Runs a function and prints OK or REFUSED; its own stderr stays visible to the reader as a comment.
verdict() { if "$@" 2>/dev/null; then printf OK; else printf REFUSED; fi; }

pin=$'NIGHTLY=nightly-2026-10-01\nRUSTC_COMMIT=21b707e3f97e0b522ebd2f277a862339625ad83f'
check "pin value" "nightly-2026-10-01" "$(keylint_pin_value "$pin" NIGHTLY)"
check "missing pin is refused" REFUSED "$(verdict keylint_pin_value "NIGHTLY=a" RUSTC_COMMIT)"
check "repeated pin is refused" REFUSED "$(verdict keylint_pin_value $'NIGHTLY=a\nNIGHTLY=b' NIGHTLY)"
check "commented pin is not a pin" REFUSED "$(verdict keylint_pin_value "# NIGHTLY=a" NIGHTLY)"

refactor=$'FROM x\nARG NIGHTLY=nightly-2026-10-01\nARG OTHER=1'
check "refactor nightly" "nightly-2026-10-01" "$(keylint_dockerfile_nightly "$refactor")"
check "no refactor pin is refused" REFUSED "$(verdict keylint_dockerfile_nightly "FROM x")"
check "same nightly passes" OK "$(verdict keylint_same_nightly nightly-2026-10-01 nightly-2026-10-01)"
check "planted other nightly is refused" REFUSED "$(verdict keylint_same_nightly nightly-2026-10-01 nightly-2026-11-01)"

version=$'rustc 1.101.0-nightly (21b707e3f 2026-09-30)\nbinary: rustc\ncommit-hash: 21b707e3f97e0b522ebd2f277a862339625ad83f\ncommit-date: 2026-09-30'
check "commit of rustc -vV" "21b707e3f97e0b522ebd2f277a862339625ad83f" "$(keylint_commit_of "$version")"
check "no commit line is refused" REFUSED "$(verdict keylint_commit_of "rustc 1.99.1")"
check "same commit passes" OK "$(verdict keylint_same_commit abc abc)"
check "planted other commit is refused" REFUSED "$(verdict keylint_same_commit abc abd)"
check "driver built with the pin passes" OK "$(verdict keylint_driver_matches abc abc)"
check "driver built with another compiler is refused" REFUSED "$(verdict keylint_driver_matches abd abc)"

components=$'cargo-aarch64-unknown-linux-gnu\nclippy-aarch64-unknown-linux-gnu\nllvm-tools-aarch64-unknown-linux-gnu\nrustc-aarch64-unknown-linux-gnu\nrustc-dev-aarch64-unknown-linux-gnu'
check "all components present" OK "$(verdict keylint_components_present "$components")"
check "no rustc-dev is refused" REFUSED "$(verdict keylint_components_present "${components//rustc-dev/other}")"
check "no llvm-tools is refused" REFUSED "$(verdict keylint_components_present "${components//llvm-tools/other}")"
check "no clippy is refused" REFUSED "$(verdict keylint_components_present "${components//clippy/other}")"

targets=$'aarch64-unknown-linux-gnu\nwasm32-unknown-unknown'
check "the wasm32 target present" OK "$(verdict keylint_wasm_target_present "$targets")"
check "no wasm32 target is refused" REFUSED "$(verdict keylint_wasm_target_present "aarch64-unknown-linux-gnu")"
check "a lookalike target is refused" REFUSED "$(verdict keylint_wasm_target_present $'wasm32-unknown-unknown-x\nwasm32-wasip1')"

check "doctest log with a section" OK "$(verdict keylint_log_ran_doctests "   Doc-tests pigeon_crypto")"
check "doctest log without a section is refused" REFUSED "$(verdict keylint_log_ran_doctests "nothing ran")"

check "all stages are valid" OK "$(verdict keylint_stages_valid "$KEYLINT_ALL_STAGES")"
check "a subset of stages is valid" OK "$(verdict keylint_stages_valid "build currency")"
check "a planted unknown stage is refused" REFUSED "$(verdict keylint_stages_valid "build workspce")"
check "an unknown stage among known ones is refused" REFUSED "$(verdict keylint_stages_valid "selftest nonsense currency")"
check "an empty stage list is refused" REFUSED "$(verdict keylint_stages_valid "  ")"
check "a full run skips nothing" "" "$(keylint_skipped_stages "$KEYLINT_ALL_STAGES")"
check "a subset run names what it skipped" "toolchain cargo-config workspace release-clippy audit doctests" "$(keylint_skipped_stages "selftest build currency")"
finish_quietly() { keylint_finish "$1" > /dev/null; }
check "a full run finishes green" OK "$(verdict finish_quietly "")"
check "a subset run finishes PARTIAL and fails" REFUSED "$(verdict finish_quietly "currency")"
check "the PARTIAL line names the skipped stages" 1 "$(keylint_finish "doctests currency" 2>&1 | grep -c 'PARTIAL.*doctests currency' || true)"

# The release-profile runs are in run.sh, each one: a missing or dev-profile run lets cfg(not(debug_assertions))
# code escape the type lint or the clippy rows.
run_text=$(cat "$here/run.sh")
check "run.sh has every release-profile run" OK "$(verdict keylint_release_runs_present "$run_text")"
check "a run.sh without any --release is refused" REFUSED "$(verdict keylint_release_runs_present "${run_text//--release/}")"
# A line with the run commented out keeps the text in the file but runs nothing.
comment_out() { # comment_out <text> <needle>: every line holding the needle gets a leading '#'
  local line
  while IFS= read -r line; do
    case $line in *"$2"*) printf '#%s\n' "$line" ;; *) printf '%s\n' "$line" ;; esac
  done <<< "$1"
}
drop_nth() { # drop_nth <text> <needle> <n>: the n-th line holding the needle is removed
  printf '%s\n' "$1" | awk -v needle="$2" -v n="$3" 'index($0, needle) && ++seen == n { next } { print }'
}
for needle in "${KEYLINT_RELEASE_RUNS[@]}"; do
  check "a run.sh without '$needle' is refused" REFUSED "$(verdict keylint_release_runs_present "${run_text//"$needle"/}")"
  check "a run.sh with '$needle' commented out is refused" REFUSED "$(verdict keylint_release_runs_present "$(comment_out "$run_text" "$needle")")"
done

# The suppression-site runs of PS-833 are in run.sh the same way.
check "run.sh has every suppression-site run" OK "$(verdict keylint_suppression_runs_present "$run_text")"
for needle in "${KEYLINT_SUPPRESSION_RUNS[@]}"; do
  check "a run.sh without '$needle' is refused" REFUSED "$(verdict keylint_suppression_runs_present "${run_text//"$needle"/}")"
  check "a run.sh with '$needle' commented out is refused" REFUSED "$(verdict keylint_suppression_runs_present "$(comment_out "$run_text" "$needle")")"
done

# The unstable-gate holder (PS-845): every nightly compile of the keylint workspace is a held_cargo call,
# held_cargo carries each pinned element, the clippy line has --all-targets and the test step has a target
# folder of its own. Each planted bad text must be refused, and so must a commented-out element.
# mutate <text> <exact snippet> <replacement>: the text with every occurrence of the snippet replaced.
# mutate <text> <needle> <replacement>: every occurrence of the needle is replaced. Not
# "${1//"$2"/"$3"}": bash 3.2 keeps the quotes of the replacement as characters, and bash 5.2 reads an
# unquoted `&` of the replacement as the match, so the loop splits the text itself.
mutate() {
  local rest=$1 out=
  # An empty needle returns the text unchanged, so a check built on it fails loudly (the status is lost
  # inside `$(...)`, the text is not).
  [ -n "$2" ] || { echo "mutate: empty needle" >&2; printf '%s' "$1"; return 1; }
  while [[ $rest == *"$2"* ]]; do
    out+=${rest%%"$2"*}$3
    rest=${rest#*"$2"}
  done
  printf '%s' "$out$rest"
}
check "run.sh has the holder function" OK "$(verdict keylint_holder_function_present "$run_text")"
for needle in "${KEYLINT_HOLDER_ELEMENTS[@]}"; do
  trimmed=${needle# }
  trimmed=${trimmed% }
  check "a held_cargo without '$trimmed' is refused" REFUSED "$(verdict keylint_holder_function_present "$(mutate "$run_text" "$trimmed" 'true')")"
  check "a held_cargo with '$trimmed' commented out is refused" REFUSED "$(verdict keylint_holder_function_present "$(comment_out "$run_text" "$trimmed")")"
done
check "a run.sh without the allowed_features row is refused" REFUSED "$(verdict keylint_holder_function_present "${run_text//allowed_features=-Zallow-features=/allowed_features_off=}")"
check "run.sh without a held_cargo function is refused" REFUSED "$(verdict keylint_holder_function_present "${run_text//held_cargo()/held_off()}")"
check "run.sh compiles the keylint workspace held" OK "$(verdict keylint_nightly_compiles_held "$run_text")"
check "a plain nightly build of the keylint workspace is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(mutate "$run_text" 'held_cargo build' 'nightly_cargo build')")"
check "a plain nightly clippy of the keylint workspace is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(mutate "$run_text" 'held_cargo clippy' 'nightly_cargo clippy')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a held clippy line without --all-targets is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(mutate "$run_text" '"$target" --workspace --all-targets -- -D warnings' '"$target" --workspace -- -D warnings')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a held build into another target folder is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(mutate "$run_text" 'held_cargo build --locked --manifest-path "$manifest" --target-dir "$target"' 'held_cargo build --locked --manifest-path "$manifest" --target-dir "$test_target"')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a test step into the held target folder is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(mutate "$run_text" '--target-dir "$test_target"' '--target-dir "$target"')")"
check "a test step under the holder is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(mutate "$run_text" 'nightly_cargo test' 'held_cargo test')")"
check "equal default target folders are refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(mutate "$run_text" '/target/keylint-test}' '/target/keylint}')")"
check "a run.sh without a test step is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(comment_out "$run_text" 'nightly_cargo test')")"
check "a run.sh with the held build commented out is refused" REFUSED "$(verdict keylint_nightly_compiles_held "$(comment_out "$run_text" 'held_cargo build')")"

# The product and wasm build rows of the macro-origin check (PS-855, criterion C4): the run list equals what
# the justfile `product` recipe and tools/dev/wasm/wasm-test.sh make, a row the recipes lack and a recipe row
# the list lacks both fail, and every driver run of run.sh is a judging run.
runs_text=$(cat "$here/macro-origin-runs.tsv")
justfile_text=$(cat "$here/../../../justfile")
wasm_text=$(cat "$here/../../dev/wasm/wasm-test.sh")
runs_verdict() { keylint_macro_runs_verdict "$1" "${2:-$justfile_text}" "${3:-$wasm_text}"; }
check "the run list equals the rows the recipes make" OK "$(verdict runs_verdict "$runs_text")"
check "a planted extra product row is refused" REFUSED "$(verdict runs_verdict "$runs_text"$'\nartifact\textra\t-p pigeon-store')"
check "a planted extra wasm row is refused" REFUSED "$(verdict runs_verdict "$runs_text"$'\nwasm\tother\t-p pigeon-crypto --test other')"
check "a planted extra members row is refused" REFUSED "$(verdict runs_verdict "$runs_text"$'\nmembers\tagain\t--lib')"
check "a dropped product artifact row is refused" REFUSED "$(verdict runs_verdict "$(drop_nth "$runs_text" $'artifact\t' 1)")"
check "a dropped members row is refused" REFUSED "$(verdict runs_verdict "$(drop_nth "$runs_text" $'members\t' 1)")"
check "a dropped wasm row is refused" REFUSED "$(verdict runs_verdict "$(drop_nth "$runs_text" $'wasm\t' 1)")"
check "a dropped second wasm row is refused" REFUSED "$(verdict runs_verdict "$(drop_nth "$runs_text" $'wasm\t' 2)")"
check "an artifact row with another package set is refused" REFUSED "$(verdict runs_verdict "$(mutate "$runs_text" '-p pigeon-node -p pigeon-cli' '-p pigeon-node')")"
check "a commented-out row is a dropped row" REFUSED "$(verdict runs_verdict "$(comment_out "$runs_text" $'wasm\twasm-node')")"
check "an empty run list is refused" REFUSED "$(verdict runs_verdict "# nothing")"
check "a justfile that builds one more product package is refused" REFUSED "$(verdict runs_verdict "$runs_text" "$(mutate "$justfile_text" 'build -p pigeon-node -p pigeon-cli' 'build -p pigeon-node -p pigeon-cli -p pigeon-store')")"
check "a justfile without the member check is refused" REFUSED "$(verdict runs_verdict "$runs_text" "$(comment_out "$justfile_text" 'bash tools/dev/product-member-check.sh')")"
check "a justfile without the artifact build is refused" REFUSED "$(verdict runs_verdict "$runs_text" "$(comment_out "$justfile_text" 'product-artifact-check.sh build')")"
check "a wasm script with one more test target is refused" REFUSED "$(verdict runs_verdict "$runs_text" "" "$wasm_text"$'\nrun_target wasm_extra node')"
check "a wasm script without its cargo test line is refused" REFUSED "$(verdict runs_verdict "$runs_text" "" "$(mutate "$wasm_text" 'cargo test --locked --target wasm32-unknown-unknown' 'cargo build')")"
check "a wasm script without a run_target line is refused" REFUSED "$(verdict runs_verdict "$runs_text" "" "$(comment_out "$wasm_text" 'run_target wasm_')")"
check "run.sh starts every driver run as a judging run and judges the union" OK "$(verdict keylint_macro_origin_wired "$run_text")"
drop_text_nth() { # drop_text_nth <text> <snippet> <n>: the snippet is removed from the n-th line that holds it
  printf '%s\n' "$1" | awk -v needle="$2" -v n="$3" 'index($0, needle) && ++seen == n { i = index($0, needle); $0 = substr($0, 1, i - 1) substr($0, i + length(needle)) } { print }'
}
swap_text_nth() { # swap_text_nth <text> <snippet> <replacement> <n>: the snippet of the n-th line that holds it is replaced
  printf '%s\n' "$1" | awk -v needle="$2" -v rep="$3" -v n="$4" 'index($0, needle) && ++seen == n { i = index($0, needle); $0 = substr($0, 1, i - 1) rep substr($0, i + length(needle)) } { print }'
}
check "a workspace run in the judge-only mode is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(swap_text_nth "$run_text" ' KEYLINT_MACRO_ORIGIN=judge ' ' KEYLINT_MACRO_ORIGIN=judge-only ' 1)")"
check "a doctest run in the judge-only mode is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(swap_text_nth "$run_text" ' KEYLINT_MACRO_ORIGIN=judge ' ' KEYLINT_MACRO_ORIGIN=judge-only ' 3)")"
check "product rows in the full judge mode are refused (exactly one judge-only run)" REFUSED "$(verdict keylint_macro_origin_wired "$(mutate "$run_text" 'KEYLINT_MACRO_ORIGIN=judge-only' 'KEYLINT_MACRO_ORIGIN=judge')")"
check "an unknown macro-origin mode is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(mutate "$run_text" 'KEYLINT_MACRO_ORIGIN=judge-only' 'KEYLINT_MACRO_ORIGIN=skip')")"
for place in 1 2 3 4; do
  check "a run.sh whose driver run $place lacks KEYLINT_MACRO_ORIGIN=judge is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(drop_text_nth "$run_text" ' KEYLINT_MACRO_ORIGIN=judge' "$place")")"
done
check "a run.sh with a collect run is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(mutate "$run_text" 'KEYLINT_MACRO_ORIGIN=judge' 'KEYLINT_MACRO_ORIGIN=collect')")"
check "a run.sh without the product rows is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(comment_out "$run_text" 'check_product_rows')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text
check "a run.sh without the union judgement is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(comment_out "$run_text" '"$helper" macro-origin --root "$root"')")"
check "a run.sh that does not compare the run list with the recipes is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(comment_out "$run_text" 'keylint_macro_runs_verdict')")"

# The planted-crate run, the canary, the cargo-configuration stage and the two real clippy rows are called.
check "run.sh has the canary, the planted-crate run and the cargo-config stage" OK "$(verdict keylint_canary_present "$run_text")"
check "a run.sh without the canary call is refused" REFUSED "$(verdict keylint_canary_present "$(comment_out "$run_text" '  check_stable_canary')")"
check "a run.sh without the planted-crate call is refused" REFUSED "$(verdict keylint_canary_present "$(comment_out "$run_text" '  check_unstable_features')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a run.sh without the cargo-config check of the root is refused" REFUSED "$(verdict keylint_canary_present "$(comment_out "$run_text" '  check_cargo_config "$root"')")"
check "a run.sh without the cargo-config controls is refused" REFUSED "$(verdict keylint_canary_present "$(comment_out "$run_text" '  check_cargo_config_controls')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a run.sh that skips a verdict is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" 'keylint_refusal_verdict "$name ($subcommand)"' 'true "$name ($subcommand)"')")"
check "a canary without the proof that the channel is open is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" '(the channel is open without the holder)' '(proof)')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a canary whose held run drops the target flags is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" 'held_stable_clippy "$cell" "$held_target" --release "${target_flags[@]}"' 'held_stable_clippy "$cell" "$held_target" --release')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a canary whose proof run drops the target flags is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" '"$proof_target" "$hostile" "${target_flags[@]}"' '"$proof_target" "$hostile"')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a canary whose primed proof run drops the target flags is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" '"$held_target" "$hostile" "${target_flags[@]}"' '"$held_target" "$hostile"')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a canary whose priming compile drops the target flags is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" 'RUSTC_BOOTSTRAP=1 "${target_flags[@]}"' 'RUSTC_BOOTSTRAP=1')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a canary that never sets the target flags is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" 'target_flags=(--target "$target")' 'target_flags=()')")"
wrapper_text=$(cat "$here/rustc-held.sh")
check "rustc-held.sh appends the allowed-features row last" OK "$(verdict keylint_wrapper_script_present "$wrapper_text")"
# shellcheck disable=SC2016 # the needle is literal rustc-held.sh text, `$` must not expand
check "a wrapper without the row is refused" REFUSED "$(verdict keylint_wrapper_script_present "$(mutate "$wrapper_text" ' "$KEYLINT_ALLOWED_FEATURES"' '')")"
# shellcheck disable=SC2016 # the needle is literal rustc-held.sh text, `$` must not expand
check "a wrapper with the row first is refused" REFUSED "$(verdict keylint_wrapper_script_present "$(mutate "$wrapper_text" 'exec "$@" "$KEYLINT_ALLOWED_FEATURES"' 'exec "$1" "$KEYLINT_ALLOWED_FEATURES" "${@:2}"')")"
check "a wrapper with another command is refused" REFUSED "$(verdict keylint_wrapper_script_present "$wrapper_text"$'\n''echo hi')"
for place in 1 2; do
  check "a canary that judges the proof of its cells at place $place only is refused" REFUSED "$(verdict keylint_canary_present "$(drop_nth "$run_text" '(the channel is open without the holder)' "$place")")"
done
check "a cargo-config check without its verdict is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" 'keylint_cargo_config_verdict' 'true')")"
check "a cargo-config control without its verdict is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" 'keylint_config_control_verdict' 'true')")"
check "a changed reviewed configuration value is refused" REFUSED "$(verdict keylint_canary_present "$(mutate "$run_text" "cargo_config_reviewed='{}'" "cargo_config_reviewed='{\"env\":{}}'")")"

# The stable holder (H5): every element, no other clippy call, the two real rows through it.
check "run.sh has the stable holder" OK "$(verdict keylint_stable_holder_present "$run_text")"
for needle in "${KEYLINT_STABLE_HOLDER_ELEMENTS[@]}"; do
  trimmed=${needle# }
  trimmed=${trimmed% }
  check "a held_stable_clippy without '$trimmed' is refused" REFUSED "$(verdict keylint_stable_holder_present "$(mutate "$run_text" "$trimmed" 'true')")"
  check "a held_stable_clippy with '$trimmed' commented out is refused" REFUSED "$(verdict keylint_stable_holder_present "$(comment_out "$run_text" "$trimmed")")"
done
check "run.sh without a held_stable_clippy function is refused" REFUSED "$(verdict keylint_stable_holder_present "${run_text//held_stable_clippy()/held_off()}")"
check "a plain cargo clippy in a stage is refused" REFUSED "$(verdict keylint_stable_holder_present "$(mutate "$run_text" '  check_stable_canary
fi' '  check_stable_canary
  cargo clippy --workspace
fi')")"
check "a plain cargo-clippy in a stage is refused" REFUSED "$(verdict keylint_stable_holder_present "$(mutate "$run_text" '  check_stable_canary
fi' '  check_stable_canary
  cargo-clippy clippy --workspace
fi')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a release row through the plain function is refused" REFUSED "$(verdict keylint_release_runs_present "$(mutate "$run_text" 'held_stable_clippy "$root" "$stable_target" --workspace' 'cargo clippy --workspace')")"

# The cargo-configuration stage (H4a) and the working directory of every cargo command (H4).
check "run.sh has the cargo-config stage" OK "$(verdict keylint_cargo_config_stage_present "$run_text")"
check "a cargo-config stage without the stable cargo is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" 'for channel in stable pinned; do' 'for channel in stable; do')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a cargo-config get without the pinned toolchain switch is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" '[ "$2" = stable ] || export RUSTUP_TOOLCHAIN="$nightly"' 'true')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a cargo-config get that does not start from the root argument is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" 'cd "$1" || exit 1' 'true')")"
check "a cargo-config get without the unstable command is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" 'config get "$@"' 'config list "$@"')")"
check "a cargo-config check that swallows stderr is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" '--format json) || status=$?' '--format json 2>/dev/null) || status=$?')")"
check "a cargo-config get that swallows stderr is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" 'cargo -Zunstable-options config get "$@"' 'cargo -Zunstable-options config get "$@" 2> /dev/null')")"
check "a cargo-config stage without the offender list is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" ' | keylint_config_offenders' '')")"
check "a cargo-config stage after the build stage is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(mutate "$run_text" 'if stage_enabled cargo-config; then' 'if stage_enabled currency; then')")"
check "a cargo-config stage commented out is refused" REFUSED "$(verdict keylint_cargo_config_stage_present "$(comment_out "$run_text" 'if stage_enabled cargo-config; then')")"
check "run.sh runs from the root" OK "$(verdict keylint_runs_from_root "$run_text")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a run.sh without the top-level cd to the root is refused" REFUSED "$(verdict keylint_runs_from_root "$(comment_out "$run_text" 'cd "$root"')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a run.sh that changes directory elsewhere is refused" REFUSED "$(verdict keylint_runs_from_root "$(mutate "$run_text" 'stage toolchain' 'cd "$here"; stage toolchain')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a run.sh whose root cd comes before the root is set is refused" REFUSED "$(verdict keylint_runs_from_root "$(mutate "$run_text" 'root=${KEYLINT_ROOT' 'cd "$root"
root=${KEYLINT_ROOT')")"
# shellcheck disable=SC2016 # the needle is literal run.sh text, `$` must not expand
check "a held_stable_clippy that stays in the working directory is refused" REFUSED "$(verdict keylint_stable_holder_present "$(mutate "$run_text" 'cd "$config_root" || exit 1' 'true')")"

# The verdict on one cargo config get run, the value stripper and the verdict on the planted roots.
check "the reviewed value passes" OK "$(verdict keylint_cargo_config_verdict stable 0 '{}' '{}')"
check "a non-empty configuration is refused" REFUSED "$(verdict keylint_cargo_config_verdict stable 0 '{"alias":{"clippy":["x"]}}' '{}')"
check "an empty output is refused" REFUSED "$(verdict keylint_cargo_config_verdict stable 0 '' '{}')"
check "a failing cargo is refused even with the reviewed value" REFUSED "$(verdict keylint_cargo_config_verdict pinned 101 '{}' '{}')"
check "the verdict never prints the configuration" 0 "$(keylint_cargo_config_verdict stable 0 '{"alias":{"clippy":["PLANTED_VALUE_MARKER"]}}' '{}' 2>&1 | grep -c PLANTED_VALUE_MARKER || true)"
origin_text=$'alias.clippy = [\n    "run", # /r/.cargo/config.toml\n    "PLANTED_VALUE_MARKER", # /r/.cargo/config.toml\n]\nenv.RUSTC_BOOTSTRAP.force = true # /r/.cargo/unstable.toml\nenv.RUSTC_BOOTSTRAP.value = "PLANTED_VALUE_MARKER # still a value" # /r/.cargo/unstable.toml\nbuild.rustc = "PLANTED_VALUE_MARKER" # /r/.cargo/config.toml\nbuild.jobs = 4 # /r/.cargo/config.toml\n# The following environment variables may affect the loaded values.\n# CARGO_BUILD_JOBS=PLANTED_VALUE_MARKER'
offenders=$(printf '%s\n' "$origin_text" | keylint_config_offenders)
check "the stripper lists a key per line with its file" $'alias.clippy\t/r/.cargo/config.toml\nenv.RUSTC_BOOTSTRAP.force\t/r/.cargo/unstable.toml\nenv.RUSTC_BOOTSTRAP.value\t/r/.cargo/unstable.toml\nbuild.rustc\t/r/.cargo/config.toml\nbuild.jobs\t/r/.cargo/config.toml' "$offenders"
check "the stripper prints no value" 0 "$(printf '%s\n' "$offenders" | grep -c PLANTED_VALUE_MARKER || true)"
check "the stripper reads nothing from an empty configuration" "" "$(printf '' | keylint_config_offenders)"
check "a planted root that fails and names its key passes the control" OK "$(verdict keylint_config_control_verdict alias 1 $'keylint: x\nalias.clippy\t/r' alias.clippy PLANTED_VALUE_MARKER)"
check "a planted root that passes is refused" REFUSED "$(verdict keylint_config_control_verdict alias 0 '' alias.clippy PLANTED_VALUE_MARKER)"
check "a planted root that fails without its key is refused" REFUSED "$(verdict keylint_config_control_verdict alias 1 'keylint: other' alias.clippy PLANTED_VALUE_MARKER)"
check "a planted root that prints a value is refused" REFUSED "$(verdict keylint_config_control_verdict alias 1 $'alias.clippy\t"PLANTED_VALUE_MARKER"' alias.clippy PLANTED_VALUE_MARKER)"
check "the clean root passes the control" OK "$(verdict keylint_config_control_verdict clean 0 '' - PLANTED_VALUE_MARKER)"
check "a refused clean root is refused" REFUSED "$(verdict keylint_config_control_verdict clean 1 'x' - PLANTED_VALUE_MARKER)"

# The verdict on one planted crate: only the exact refusal passes, and `OK` means it must build.
check "a refused crate with the exact text passes" OK "$(verdict keylint_refusal_verdict n2 101 $'error[E0725]: x\nmore' 'error[E0725]')"
check "a planted crate that compiles is refused" REFUSED "$(verdict keylint_refusal_verdict n2 0 "" 'error[E0725]')"
check "a planted crate that compiles is refused even when its output holds the text" REFUSED "$(verdict keylint_refusal_verdict n2 0 $'warning: x\nerror[E0725]: y' 'error[E0725]')"
check "a planted crate that fails with another error is refused" REFUSED "$(verdict keylint_refusal_verdict n2 101 'error[E0425]: y' 'error[E0725]')"
check "a planted crate that fails with no output is refused" REFUSED "$(verdict keylint_refusal_verdict n2 101 '' 'error[E0725]')"
check "an allowed crate that builds passes" OK "$(verdict keylint_refusal_verdict ok 0 "" OK)"
check "an allowed crate that fails is refused" REFUSED "$(verdict keylint_refusal_verdict ok 101 'error[E0725]: z' OK)"

# The planted tables: every row names a folder that exists and the rows cover each element of the holders
# (docs/dev.md, "Key-type lint: the unstable gates").
fixtures=$here/fixtures
cases=$fixtures/unstable-features/cases.tsv
check "every case of cases.tsv names a crate folder with a manifest" 0 "$(grep -v '^#' "$cases" | awk -F'\t' '{print $2}' | while read -r crate; do [ -f "$fixtures/unstable-features/$crate/Cargo.toml" ] || echo "$crate"; done | grep -c . || true)"
check "every case of cases.tsv has six columns and a known mode" 0 "$(grep -v '^#' "$cases" | awk -F'\t' 'NF != 6 || ($3 != "build" && $3 != "clippy" && $3 != "both")' | grep -c . || true)"
for case_name in ok n2 n3 cfg-attr integration-test config-rustflags config-target-rustflags unstable-allow-features cargo-features-rustflags cargo-features-crate-attr config-host-rustflags config-profile-rustflags config-wrapper config-workspace-wrapper config-rustc env-RUSTFLAGS env-CARGO_BUILD_RUSTFLAGS env-crate-attr env-RUSTC_WRAPPER env-RUSTC_WORKSPACE_WRAPPER env-RUSTC host-build-script-nohost host-build-script-nohost-widened host-build-script-env-target host-build-script-config-target proc-macro-env-target proc-macro-nohost clippy-warn env-CARGO_ALIAS_CLIPPY env-CARGO; do
  check "cases.tsv has the case $case_name" 1 "$(grep -c "^$case_name"$'\t' "$cases" || true)"
done
check "exactly one case builds, the allowed gate" 1 "$(awk -F'\t' '!/^#/ && $6 == "OK"' "$cases" | grep -c .)"
check "no case of cases.tsv is left without an expected text" 0 "$(awk -F'\t' '!/^#/ && ($6 == "" || $6 == "?")' "$cases" | grep -c . || true)"
check "the host rows build and clippy both" 6 "$(awk -F'\t' '!/^#/ && ($1 ~ /^(host-build-script|proc-macro)/) && $3 == "both"' "$cases" | grep -c .)"
check "the clippy-program rows run clippy with a lint that fails" 3 "$(awk -F'\t' '!/^#/ && $2 == "clippy-warn" && $3 == "clippy" && $4 == "-- -D warnings"' "$cases" | grep -c .)"
check "the planted wrapper scripts are executable" 0 "$(for script in strip.sh strip-rustc.sh; do [ -x "$fixtures/unstable-features/$script" ] || echo "$script"; done | grep -c . || true)"
check "every host row's crate holds the unstable feature in a unit that cargo may treat as a host unit" 6 "$(grep -l 'feature(macro_attr)' "$fixtures"/unstable-features/host-build-script*/build.rs "$fixtures"/unstable-features/proc-macro-feature*/src/lib.rs | grep -c .)"

cells=$fixtures/stable-canary/cells.tsv
check "every cell of cells.tsv has eight columns" 0 "$(grep -v '^#' "$cells" | awk -F'\t' 'NF != 8' | grep -c . || true)"
check "every cell names a crate folder with a manifest" 0 "$(grep -v '^#' "$cells" | awk -F'\t' '{print $2}' | sort -u | while read -r crate; do [ -f "$fixtures/stable-canary/$crate/Cargo.toml" ] || echo "$crate"; done | grep -c . || true)"
check "every cell has a known target, layout and proof" 0 "$(grep -v '^#' "$cells" | awk -F'\t' '($3 != "host" && $3 != "wasm32-unknown-unknown") || ($4 != "plain" && $4 != "toolchain" && $4 != "subdir") || ($7 != "-" && $7 != "plain" && $7 != "direct" && $7 != "fresh")' | grep -c . || true)"
check "no cell is left without an expected text" 0 "$(grep -v '^#' "$cells" | awk -F'\t' '$8 == "" || $8 == "?"' | grep -c . || true)"
check "every cell name ends with the short name of its target" 0 "$(awk -F'\t' '!/^#/ && !(($1 ~ /-host$/ && $3 == "host") || ($1 ~ /-wasm$/ && $3 == "wasm32-unknown-unknown"))' "$cells" | grep -c . || true)"
check "no row has two cells for one crate and target" 0 "$(awk -F'\t' '!/^#/ { row = $1; sub(/-(feature|macro-attr|build-script)-(host|wasm)$/, "", row); print row "|" $2 "|" $3 }' "$cells" | sort | uniq -d | grep -c . || true)"
for row in none bootstrap-1 bootstrap-scoped target-rustflags wrapper alias cargo-noop toolchain primed subdir; do
  expected_cells=6
  [ "$row" != primed ] || expected_cells=4
  [ "$row" != target-rustflags ] || expected_cells=2
  check "the canary row $row has a cell per crate and target ($expected_cells)" "$expected_cells" "$(grep -c "^$row-" "$cells" || true)"
  check "the canary row $row covers the host and wasm32 targets" 2 "$(grep "^$row-" "$cells" | awk -F'\t' '{print $3}' | sort -u | grep -c .)"
done
check "only the baseline row has no proof" 6 "$(awk -F'\t' '!/^#/ && $7 == "-"' "$cells" | grep -c .)"
check "the baseline row is the one without a proof" 6 "$(awk -F'\t' '!/^#/ && $7 == "-" && $1 ~ /^none-/' "$cells" | grep -c .)"
check "the primed row primes and the others do not" 4 "$(awk -F'\t' '!/^#/ && $6 == "prime" && $1 ~ /^primed-/' "$cells" | grep -c .)"
check "the cargo-noop row proves through the direct clippy and no other row does" 6 "$(awk -F'\t' '!/^#/ && $7 == "direct" && $1 ~ /^cargo-noop-/' "$cells" | grep -c .)"
check "the primed row proves on the primed target dir" 4 "$(awk -F'\t' '!/^#/ && $7 == "fresh" && $1 ~ /^primed-/' "$cells" | grep -c .)"
check "the canary scripts are executable" 0 "$(for script in noop-cargo.sh bootstrap-wrapper.sh; do [ -x "$fixtures/stable-canary/$script" ] || echo "$script"; done | grep -c . || true)"
check "the macro_attr canary has no feature line of its own" 0 "$(grep -c 'feature(' "$fixtures/stable-canary/canary-macro-attr/src/main.rs" || true)"
check "the feature canary and the build-script canary hold the feature" 2 "$(grep -l '#!\[feature(macro_attr)\]' "$fixtures/stable-canary/canary-feature/src/main.rs" "$fixtures/stable-canary/canary-build-script/build.rs" | grep -c .)"

configs=$fixtures/cargo-config/cases.tsv
check "every planted cargo configuration has four columns" 0 "$(grep -v '^#' "$configs" | awk -F'\t' 'NF != 4' | grep -c . || true)"
check "every planted cargo configuration names a root folder" 0 "$(grep -v '^#' "$configs" | awk -F'\t' '{print $2}' | while read -r folder; do [ -d "$fixtures/cargo-config/$folder" ] || echo "$folder"; done | grep -c . || true)"
for config_name in clean alias-noop include-forced-crate-scoped-env argfile-rustflags wasm32-target-rustflags build-rustc-wrapper build-rustc escaped-key-build legacy-config-file config-in-the-parent-of-the-root cargo-home-config; do
  check "the planted cargo configuration $config_name is a row" 1 "$(grep -c "^$config_name"$'\t' "$configs" || true)"
done
check "exactly one planted configuration is clean" 1 "$(awk -F'\t' '!/^#/ && $4 == "-"' "$configs" | grep -c .)"
check "every planted value carries the marker (the include file holds none: its file is the value)" 0 "$(find "$fixtures/cargo-config" -type f \( -path '*/.cargo/*' -o -name config.toml \) ! -path '*/include/.cargo/config.toml' | while read -r file; do grep -q PLANTED_VALUE_MARKER "$file" || echo "$file"; done | grep -c . || true)"

# run.sh itself, with a stand-in selftest so the stage does not call this script again: an unknown stage
# runs nothing and fails with exit 2, a subset ends PARTIAL with exit 3.
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/keylint-selftest.XXXXXX")
trap 'rm -rf "$sandbox"' EXIT
cp "$here/run.sh" "$here/lib.sh" "$here/pin.env" "$sandbox/"
printf '#!/usr/bin/env bash\necho stand-in selftest ran\n' > "$sandbox/selftest.sh"
exit_of() { local code=0; "$@" > /dev/null 2>&1 || code=$?; printf '%s' "$code"; }
check "run.sh refuses an unknown stage with exit 2" 2 "$(exit_of env KEYLINT_STAGES="selftest nonsense" bash "$sandbox/run.sh")"
check "run.sh ends a subset run PARTIAL with exit 3" 3 "$(exit_of env KEYLINT_STAGES="selftest" bash "$sandbox/run.sh")"
check "run.sh names the PARTIAL stages on stderr" 1 "$(KEYLINT_STAGES=selftest bash "$sandbox/run.sh" 2>&1 >/dev/null | grep -c 'PARTIAL.*toolchain cargo-config build workspace release-clippy audit doctests currency' || true)"

# image.sh: the same pin parser, on the real file.
check "image pin" "$(keylint_pin_value "$(cat "$here/pin.env")" NIGHTLY)" "$(pin_value "$here/pin.env" NIGHTLY)"
check "the pin is the analysis nightly of the refactor image" OK "$(verdict keylint_same_nightly "$(pin_value "$here/pin.env" NIGHTLY)" "$(keylint_dockerfile_nightly "$(cat "$here/../../refactor/Dockerfile")")")"
check "the Dockerfile takes the pin as build arguments" 2 "$(grep -c '^ARG \(NIGHTLY\|RUSTC_COMMIT\)$' "$here/Dockerfile")"

if [ "$failures" -ne 0 ]; then echo "keylint selftest: $failures failure(s)" >&2; exit 1; fi
echo "keylint selftest: all checks passed"
