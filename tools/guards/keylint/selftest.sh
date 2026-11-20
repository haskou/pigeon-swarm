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
# Run as the selftest stage of run.sh, this script inherits the KEYLINT_RESULT of its caller (the card tier,
# tools/dev/guards-select.sh). The checks below call keylint_finish and run.sh themselves: they must never write
# the caller's result file.
unset KEYLINT_RESULT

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
# run.sh is its entry and its parts, read in the order of the source lines of the entry (keylint_files): the text checks read what the run
# executes, and a part that is missing or empty stops this script here.
run_files=$(keylint_files "$here" run)
run_text=
for file in $run_files; do run_text+=$(cat "$here/$file")$'\n'; done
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
swap_in_line() { # swap_in_line <text> <line needle> <snippet> <replacement>: the snippet is replaced in the lines that hold the line needle (the file order of run.sh and its parts does not matter)
  printf '%s\n' "$1" | awk -v line="$2" -v needle="$3" -v rep="$4" 'index($0, line) && (i = index($0, needle)) { $0 = substr($0, 1, i - 1) rep substr($0, i + length(needle)) } { print }'
}
# shellcheck disable=SC2016 # the line needle is literal run.sh text, `$` must not expand
check "a workspace run in the judge-product mode is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(swap_in_line "$run_text" 'cargo check --all-targets --keep-going --locked "${pass_arguments[@]}"' ' KEYLINT_MACRO_ORIGIN=judge ' ' KEYLINT_MACRO_ORIGIN=judge-product ')")"
# shellcheck disable=SC2016 # the line needle is literal run.sh text, `$` must not expand
check "a doctest run in the judge-product mode is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(swap_in_line "$run_text" '(cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports"' ' KEYLINT_MACRO_ORIGIN=judge ' ' KEYLINT_MACRO_ORIGIN=judge-product ')")"
check "product rows in the full judge mode are refused (exactly one judge-product run)" REFUSED "$(verdict keylint_macro_origin_wired "$(mutate "$run_text" 'KEYLINT_MACRO_ORIGIN=judge-product' 'KEYLINT_MACRO_ORIGIN=judge')")"
check "an unknown macro-origin mode is refused" REFUSED "$(verdict keylint_macro_origin_wired "$(mutate "$run_text" 'KEYLINT_MACRO_ORIGIN=judge-product' 'KEYLINT_MACRO_ORIGIN=skip')")"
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

# The clean-first rule (PS-953, SL-HOLD-PS953 A2, cases 26 and 28): the build stage cleans the driver and test
# build folders before it compiles into them, the audit pass tags its target root, and a refused clean ends the
# run. A planted run.sh without any of these must be refused.
check "run.sh cleans the build folders first and tags the audit root" OK "$(verdict keylint_build_cleans_first "$run_text")"
# shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
for needle in 'keylint_clean_members nightly_cargo "$manifest" "$target" || exit 1' 'keylint_clean_members nightly_cargo "$manifest" "$test_target" || exit 1' 'keylint_tag_target "$stable_target" || exit 1'; do
  check "a run.sh without '$needle' is refused" REFUSED "$(verdict keylint_build_cleans_first "$(mutate "$run_text" "$needle" 'true')")"
  check "a run.sh with '$needle' commented out is refused" REFUSED "$(verdict keylint_build_cleans_first "$(comment_out "$run_text" "$needle")")"
done
# shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
check "a run.sh whose clean ignores a refusal is refused" REFUSED "$(verdict keylint_build_cleans_first "$(mutate "$run_text" 'keylint_clean_members nightly_cargo "$manifest" "$target" || exit 1' 'keylint_clean_members nightly_cargo "$manifest" "$target" || true')")"
# shellcheck disable=SC2016 # the needles are literal run.sh text, `$` must not expand
check "a run.sh that cleans after the build is refused" REFUSED "$(verdict keylint_build_cleans_first "$(mutate "$(drop_nth "$run_text" 'keylint_clean_members nightly_cargo "$manifest" "$target" || exit 1' 1)" '  keylint_driver_matches' '  keylint_clean_members nightly_cargo "$manifest" "$target" || exit 1
  keylint_driver_matches')")"

# keylint_clean_members, driven with a fake cargo function: every package is cleaned in the given folder, in order,
# the folder is tagged, and the first refusal stops the run without a later clean.
sandbox_clean=$(mktemp -d "${TMPDIR:-/tmp}/keylint-clean-selftest.XXXXXX")
clean_log=$sandbox_clean/calls.log
members_json='{"packages":[{"name":"pigeon-keylint-driver","version":"0.0.0","dependencies":[{"name":"serde","source":"registry+x","req":"1"}]},{"name":"pigeon-keylint-support","version":"0.0.0","dependencies":[]}],"workspace_members":[]}'
fake_cargo() {
  printf '%s\n' "$*" >> "$clean_log"
  case $1 in
    metadata) printf '%s' "${FAKE_METADATA:-$members_json}" ;;
    clean) case " $* " in *" ${FAKE_REFUSE:-@none@} "*) return 101 ;; esac ;;
  esac
}
: > "$clean_log"
check "the clean runs for a plain workspace" OK "$(verdict keylint_clean_members fake_cargo /w/Cargo.toml "$sandbox_clean/target")"
check "every package is cleaned in the given folder, in order" "$(printf '%s\n' \
  'metadata --no-deps --format-version 1 --locked --manifest-path /w/Cargo.toml' \
  "clean --locked --manifest-path /w/Cargo.toml --package pigeon-keylint-driver --target-dir $sandbox_clean/target" \
  "clean --locked --manifest-path /w/Cargo.toml --package pigeon-keylint-support --target-dir $sandbox_clean/target")" "$(cat "$clean_log")"
check "the build folder is tagged" OK "$(verdict grep -q '^Signature: 8a477f597d28d172789f06886806bc55$' "$sandbox_clean/target/CACHEDIR.TAG")"
printf 'kept\n' > "$sandbox_clean/target/CACHEDIR.TAG"
: > "$clean_log"
keylint_clean_members fake_cargo /w/Cargo.toml "$sandbox_clean/target" > /dev/null
check "an existing tag is kept" kept "$(cat "$sandbox_clean/target/CACHEDIR.TAG")"
: > "$clean_log"
check "a refused clean ends the stage" REFUSED "$(FAKE_REFUSE=pigeon-keylint-driver verdict keylint_clean_members fake_cargo /w/Cargo.toml "$sandbox_clean/target")"
check "a refused clean stops before the next clean" 0 "$(grep -c 'pigeon-keylint-support' "$clean_log" || true)"
: > "$clean_log"
check "a failing metadata ends the stage" REFUSED "$(verdict keylint_clean_members false /w/Cargo.toml "$sandbox_clean/target")"
check "a metadata without a package is refused" REFUSED "$(FAKE_METADATA='{"packages":[]}' verdict keylint_clean_members fake_cargo /w/Cargo.toml "$sandbox_clean/target")"
check "an option-like package name is refused" REFUSED "$(FAKE_METADATA='{"packages":[{"name":"--target-dir","version":"0.0.0"}]}' verdict keylint_clean_members fake_cargo /w/Cargo.toml "$sandbox_clean/target")"
check "a package name with a glob is refused" REFUSED "$(FAKE_METADATA='{"packages":[{"name":"pigeon*","version":"0.0.0"}]}' verdict keylint_clean_members fake_cargo /w/Cargo.toml "$sandbox_clean/target")"
rm -rf "$sandbox_clean"

# run.sh itself, with a stand-in selftest so the stage does not call this script again: an unknown stage
# runs nothing and fails with exit 2, a subset ends PARTIAL with exit 3.
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/keylint-selftest.XXXXXX")
trap 'rm -rf "$sandbox"' EXIT
# copy_run <folder>: the library and the run script with every part their source lines name, and pin.env: the one way every sandbox below is
# made, so no copy can miss a part (a run without a part would exit with the same codes as the refusals these checks wait for).
copy_run() { keylint_copy_files "$here" "$1" lib && keylint_copy_files "$here" "$1" run && cp "$here/pin.env" "$1/"; }
copy_run "$sandbox"
printf '#!/usr/bin/env bash\necho stand-in selftest ran\n' > "$sandbox/selftest.sh"
exit_of() { local code=0; "$@" > /dev/null 2>&1 || code=$?; printf '%s' "$code"; }
check "run.sh refuses an unknown stage with exit 2" 2 "$(exit_of env KEYLINT_STAGES="selftest nonsense" bash "$sandbox/run.sh")"
check "run.sh names the unknown stage it refuses" 1 "$(KEYLINT_STAGES="selftest nonsense" bash "$sandbox/run.sh" 2>&1 >/dev/null | grep -c "unknown stage 'nonsense'" || true)"
check "run.sh ends a subset run PARTIAL with exit 3" 3 "$(exit_of env KEYLINT_STAGES="selftest" bash "$sandbox/run.sh")"
check "run.sh names the PARTIAL stages on stderr" 1 "$(KEYLINT_STAGES=selftest bash "$sandbox/run.sh" 2>&1 >/dev/null | grep -c 'PARTIAL.*toolchain cargo-config build workspace release-clippy audit doctests currency' || true)"

# The result line for the card tier (KEYLINT_RESULT, card PS-1395, SL-HOLD-SPEED2 item 3). Only keylint_finish writes it,
# after the last requested stage passed, and the exit status is the same with and without it: a subset still ends PARTIAL
# with exit 3, a run of every stage writes `ran <every stage>`, and a red stage leaves the file as the caller made it
# (empty). The full run of run.sh needs the derived image, so its line is checked on keylint_finish itself.
result_bytes() { cat "$1" && printf x; } # result_bytes <file>: the bytes of the file, its last newline kept, then x
result=$sandbox/result
: > "$result"
check "run.sh with KEYLINT_RESULT still ends a subset run PARTIAL with exit 3" 3 "$(exit_of env KEYLINT_STAGES=selftest KEYLINT_RESULT="$result" bash "$sandbox/run.sh")"
check "a subset run of run.sh writes ran and its stages" "ran selftest"$'\n'x "$(result_bytes "$result")"
: > "$result"
check "run.sh with KEYLINT_RESULT still names the PARTIAL stages on stderr" 1 "$(KEYLINT_STAGES=selftest KEYLINT_RESULT=$result bash "$sandbox/run.sh" 2>&1 >/dev/null | grep -c 'PARTIAL.*toolchain cargo-config build workspace release-clippy audit doctests currency' || true)"
: > "$result"
check "keylint_finish of every stage with KEYLINT_RESULT passes" 0 "$(KEYLINT_RESULT=$result exit_of keylint_finish "")"
check "a run of every stage writes ran and every stage" "ran $KEYLINT_ALL_STAGES"$'\n'x "$(result_bytes "$result")"
: > "$result"
check "keylint_finish of a subset with KEYLINT_RESULT still fails with exit 3" 3 "$(KEYLINT_RESULT=$result exit_of keylint_finish "audit currency")"
check "a subset finish writes the stages it ran, in run order" "ran selftest toolchain cargo-config build workspace release-clippy doctests"$'\n'x "$(result_bytes "$result")"
printf 'ran stale\nran stale\n' > "$result"
check "keylint_finish replaces what the file held" 0 "$(KEYLINT_RESULT=$result exit_of keylint_finish "")"
check "the file holds the one line of this run" "ran $KEYLINT_ALL_STAGES"$'\n'x "$(result_bytes "$result")"
check "an unwritable KEYLINT_RESULT is no pass" 1 "$(KEYLINT_RESULT=$sandbox exit_of keylint_finish "")"
check "an unwritable KEYLINT_RESULT is no PARTIAL either" 1 "$(KEYLINT_RESULT=$sandbox exit_of keylint_finish "currency")"
# Planted: a red stage. A copy of run.sh whose stand-in selftest fails.
mkdir "$sandbox/red"
copy_run "$sandbox/red"
printf '#!/usr/bin/env bash\necho stand-in selftest is red >&2\nexit 1\n' > "$sandbox/red/selftest.sh"
: > "$result"
check "a planted red stage of a subset run ends with exit 1 under KEYLINT_RESULT" 1 "$(exit_of env KEYLINT_STAGES=selftest KEYLINT_RESULT="$result" bash "$sandbox/red/run.sh")"
check "a planted red stage is the reason of that exit" 1 "$(KEYLINT_STAGES=selftest bash "$sandbox/red/run.sh" 2>&1 >/dev/null | grep -c 'stand-in selftest is red' || true)"
check "a planted red stage of a subset run leaves the result file empty" x "$(result_bytes "$result")"
: > "$result"
check "a planted red first stage of a full run ends with exit 1 under KEYLINT_RESULT" 1 "$(exit_of env -u KEYLINT_STAGES KEYLINT_RESULT="$result" bash "$sandbox/red/run.sh")"
check "a planted red first stage of a full run leaves the result file empty" x "$(result_bytes "$result")"
# No child of run.sh sees KEYLINT_RESULT (`export -n` in run.sh, F2 of FIX BEFORE DONE PS-1395): a stage that wrote
# the line itself and then exited 3 would hand the card tier a forged pass of a subset. The stand-in selftest below tries
# exactly that; under run.sh the file stays empty. Planted: a copy of run.sh without its `export -n` line, where the
# forgery lands, so the check can go red.
forging_stage=$'#!/usr/bin/env bash\nif [ -n "${KEYLINT_RESULT:-}" ]; then printf \'ran selftest\\n\' > "$KEYLINT_RESULT"; fi\nexit 3\n'
child_view() { # child_view <dir with run.sh>: HIDDEN when the forging stage could not write the result file, else FORGED
  : > "$result"
  env KEYLINT_STAGES=selftest KEYLINT_RESULT="$result" bash "$1/run.sh" > /dev/null 2>&1 || true
  if [ -s "$result" ]; then printf FORGED; else printf HIDDEN; fi
}
mkdir "$sandbox/forge" "$sandbox/forge-planted"
copy_run "$sandbox/forge"
printf '%s' "$forging_stage" > "$sandbox/forge/selftest.sh"
check "run.sh has one live export -n KEYLINT_RESULT line" 1 "$(grep -c '^export -n KEYLINT_RESULT$' "$here/run.sh" || true)"
copy_run "$sandbox/forge-planted"
grep -v '^export -n KEYLINT_RESULT$' "$here/run.sh" > "$sandbox/forge-planted/run.sh"
printf '%s' "$forging_stage" > "$sandbox/forge-planted/selftest.sh"
check "a stage of run.sh cannot write KEYLINT_RESULT" HIDDEN "$(child_view "$sandbox/forge")"
check "the forging stage still ends the run with its exit 3" 3 "$(exit_of env KEYLINT_STAGES=selftest KEYLINT_RESULT="$result" bash "$sandbox/forge/run.sh")"
check "planted: without export -n a stage forges the result line" FORGED "$(child_view "$sandbox/forge-planted")"

# P7 (card PS-1396, SL-HOLD-SPEED2 items 6 and 7): a package subset (KEYLINT_PACKAGES, set only by the card tier) is never a
# pass of the lint. It finishes PARTIAL with exit 3 whatever stages ran, also with KEYLINT_RESULT, whose file then holds the
# line `packages <names, sorted, once each>` after the `ran` line; a value that names no package, or a word that is no
# package name, is refused with exit 2 before any stage; and no child of run.sh sees the variable.
check "packages are sorted, once each" "pigeon-cli pigeon-sdk" "$(keylint_packages_normalised "pigeon-sdk pigeon-cli pigeon-sdk")"
check "an empty package list is refused" REFUSED "$(verdict keylint_packages_normalised "")"
check "a blank package list is refused" REFUSED "$(verdict keylint_packages_normalised "   ")"
check "an option among the packages is refused" REFUSED "$(verdict keylint_packages_normalised "pigeon-sdk --workspace")"
check "a package name outside pigeon-<dir> is refused" REFUSED "$(verdict keylint_packages_normalised "pigeon-Sdk")"
check "a package subset of every stage finishes PARTIAL with exit 3" 3 "$(exit_of keylint_finish "" "pigeon-sdk")"
check "the PARTIAL line of a package subset names the packages" 1 "$(keylint_finish "" "pigeon-cli pigeon-sdk" 2>&1 | grep -c 'PARTIAL.*pigeon-cli pigeon-sdk' || true)"
: > "$result"
check "a package subset of every stage with KEYLINT_RESULT still finishes with exit 3" 3 "$(KEYLINT_RESULT=$result exit_of keylint_finish "" "pigeon-sdk")"
check "a package subset of every stage writes ran and packages" "ran $KEYLINT_ALL_STAGES"$'\n'"packages pigeon-sdk"$'\n'x "$(result_bytes "$result")"
: > "$result"
check "a package subset of some stages with KEYLINT_RESULT finishes with exit 3" 3 "$(KEYLINT_RESULT=$result exit_of keylint_finish "currency" "pigeon-cli pigeon-sdk")"
check "a package subset of some stages writes its stages and its packages" "ran selftest toolchain cargo-config build workspace release-clippy audit doctests"$'\n'"packages pigeon-cli pigeon-sdk"$'\n'x "$(result_bytes "$result")"
: > "$result"
check "run.sh with KEYLINT_PACKAGES and KEYLINT_RESULT ends PARTIAL with exit 3" 3 "$(exit_of env KEYLINT_STAGES=selftest KEYLINT_PACKAGES="pigeon-sdk pigeon-cli pigeon-sdk" KEYLINT_RESULT="$result" bash "$sandbox/run.sh")"
check "run.sh writes the stages and the normalised packages" "ran selftest"$'\n'"packages pigeon-cli pigeon-sdk"$'\n'x "$(result_bytes "$result")"
for refused in "" " " "--workspace" "pigeon-sdk -p" "pigeon-Sdk" 'pigeon-sdk;true'; do
  : > "$result"
  check "run.sh refuses KEYLINT_PACKAGES='$refused' with exit 2" 2 "$(exit_of env KEYLINT_STAGES=selftest KEYLINT_PACKAGES="$refused" KEYLINT_RESULT="$result" bash "$sandbox/run.sh")"
  check "run.sh names KEYLINT_PACKAGES in its refusal of '$refused'" 1 "$(KEYLINT_STAGES=selftest KEYLINT_PACKAGES="$refused" bash "$sandbox/run.sh" 2>&1 >/dev/null | grep -c 'keylint: .*KEYLINT_PACKAGES' || true)"
  check "run.sh runs no stage for KEYLINT_PACKAGES='$refused'" 0 "$(KEYLINT_STAGES=selftest KEYLINT_PACKAGES="$refused" bash "$sandbox/run.sh" 2>/dev/null | grep -c 'stand-in selftest ran' || true)"
  check "run.sh writes no result for KEYLINT_PACKAGES='$refused'" x "$(result_bytes "$result")"
done
# No child sees KEYLINT_PACKAGES: a stage that saw it would run as a card run. Planted: run.sh without its export -n line.
peeking_stage=$'#!/usr/bin/env bash\nprintf \'%s\\n\' "${KEYLINT_PACKAGES-<unset>}" > "$(dirname "${BASH_SOURCE[0]}")/seen"\n'
mkdir "$sandbox/peek" "$sandbox/peek-planted"
copy_run "$sandbox/peek"
check "run.sh has one live export -n KEYLINT_PACKAGES line" 1 "$(grep -c '^export -n KEYLINT_PACKAGES$' "$here/run.sh" || true)"
copy_run "$sandbox/peek-planted"
grep -v '^export -n KEYLINT_PACKAGES$' "$here/run.sh" > "$sandbox/peek-planted/run.sh"
printf '%s' "$peeking_stage" > "$sandbox/peek/selftest.sh"
printf '%s' "$peeking_stage" > "$sandbox/peek-planted/selftest.sh"
exit_of env KEYLINT_STAGES=selftest KEYLINT_PACKAGES=pigeon-sdk bash "$sandbox/peek/run.sh" > /dev/null
check "a stage of run.sh does not see KEYLINT_PACKAGES" "<unset>" "$(cat "$sandbox/peek/seen")"
exit_of env KEYLINT_STAGES=selftest KEYLINT_PACKAGES=pigeon-sdk bash "$sandbox/peek-planted/run.sh" > /dev/null
check "planted: without export -n a stage sees KEYLINT_PACKAGES" pigeon-sdk "$(cat "$sandbox/peek-planted/seen")"

# The parts of the library and of the run script (the size rule of code-style.md; SL-HOLD-1406 items 3 to 6 of PS-1407, canonical form of
# PS-1406). lib.sh and run.sh are an entry and the parts that their literal source lines name (keylint_files). A part is judged before anything of it
# runs: `bash --pretty-print` prints its parse and executes nothing, and a closed allowlist admits at top level only blank lines, literal
# `declare -a`/`declare --` KEYLINT_* lines and plain `name () ` definitions of an allowed name (parts_static); only then it is sourced alone in
# `env -i bash` and must be its own bash reprint (`declare -p` of its KEYLINT_* variables, then `declare -f` of its functions, sorted; blank and
# whole-line comment lines apart), so it holds nothing that runs when sourced and cannot steer the shell that measures it. A name is defined once over
# all the files, and a part that is missing, empty, named twice, or on disk but named by no source line is refused. parts_judge prints the first reason.
parts_static() { # parts_static <file> <dir> <function name regex>: status 6 NUL byte, 5 bash does not print the file cleanly, 4 a line outside the allowlist (reason in <dir>/static.why)
  mkdir -p "$2"
  LC_ALL=C tr -d '\000' < "$1" > "$2/without-nul"
  cmp -s "$2/without-nul" "$1" || return 6
  (cd "$2" && env -i PATH="$PATH" LC_ALL=C bash --noprofile --norc --pretty-print "$1" > static 2> static.err) || return 5
  [ ! -s "$2/static.err" ] || return 5
  # shellcheck disable=SC2016 # the awk program holds dollar signs and backticks: nothing may expand here
  PARTS_LIT='"([^"$`\\]|\\[$"`\\])*"' PARTS_NAMES=$3 LC_ALL=C awk '
    BEGIN {
      lit = ENVIRON["PARTS_LIT"]
      array = "^declare -a KEYLINT_[A-Z0-9_]+=\\((\\[[0-9]+\\]=" lit "( \\[[0-9]+\\]=" lit ")*)?\\)$"
      scalar = "^declare -- KEYLINT_[A-Z0-9_]+=" lit "$"
      state = 0
    }
    state == 0 && /^$/ { next }
    state == 0 && $0 ~ array { next }
    state == 0 && $0 ~ scalar { next }
    state == 0 && /^[a-z_][a-z0-9_]* \(\) $/ { if ($1 !~ ENVIRON["PARTS_NAMES"]) { print "function name outside the allowlist: " $1; bad = 1; exit } state = 1; next }
    state == 0 { print "top level: " $0; bad = 1; exit }
    state == 1 && /^\{ $/ { state = 2; next }
    state == 1 { print "not a brace body: " $0; bad = 1; exit }
    state == 2 && /^\}/ { if ($0 == "}") { state = 0; next } print "body close with text: " $0; bad = 1; exit }
    END { if (!bad && state != 0) { print "unclosed body"; bad = 1 } exit bad }' "$2/static" > "$2/static.why" || return 4
}
parts_reprint() { # parts_reprint <file> <dir>: the file sourced alone in `env -i bash`; leaves variables, bodies, functions, names, reprint and source.out in <dir>; 9 it does not source, 8 it printed
  mkdir -p "$2"
  # shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
  (cd "$2" && env -i PATH="$PATH" LC_ALL=C TMPDIR="$2" bash --noprofile --norc -c '
    source "$1" > source.out 2>&1 || exit 9
    [ ! -s source.out ] || exit 8
    for name in $(compgen -v KEYLINT_ | LC_ALL=C sort); do declare -p "$name"; done > variables
    : > bodies
    for name in $(compgen -A function | LC_ALL=C sort); do declare -f "$name" >> bodies; done
    declare -F > functions
    { compgen -v KEYLINT_; compgen -A function; } > names
    cat variables bodies > reprint' _ "$1")
}
PARTS_NAMES_LIB='^keylint_[a-z0-9_]+$'
PARTS_NAMES_RUN='^(check_[a-z0-9_]+|product_run|run_selected|require_selected_members|unit_graph|subset_parity)$'
parts_judge() { # parts_judge <folder> <work dir>: prints the first reason a part of the folder is not a canonical part and fails; silent and 0 when every part is
  local folder=$1 work=$2 kind files file part idx=0 status names='' stub other count err lines
  rm -rf "$work"
  mkdir -p "$work"
  for kind in lib run; do
    files=$(keylint_files "$folder" "$kind" 2> "$work/files.err") || { echo "$kind: $(head -c 300 "$work/files.err")"; return 1; }
    count=$(grep -c '^source ' "$folder/$kind.sh" || true)
    lines=$(grep -c . <<< "$files")
    if [ "$kind" = lib ] && [ "$count" -ne "$((lines - 1))" ]; then
      echo "lib.sh has $count source lines, not one literal line per part ($((lines - 1)))"
      return 1
    fi
    if [ "$kind" = run ] && [ "$count" -ne "$lines" ]; then
      echo "run.sh has $count source lines, not lib.sh and one literal line per part ($lines)"
      return 1
    fi
    for part in "$folder/$kind"-*.sh; do
      [ -e "$part" ] || continue
      grep -qxF "$(basename "$part")" <<< "$files" || { echo "$(basename "$part") is on disk but no literal source line of $kind.sh names it"; return 1; }
    done
  done
  # The names of the entries: lib.sh sourced with every part replaced by an empty file; run.sh is never sourced, bash prints its functions.
  stub=$work/stub
  mkdir -p "$stub"
  cp "$folder/lib.sh" "$stub/lib.sh"
  for file in $(keylint_files "$folder" lib); do [ "$file" = lib.sh ] || : > "$stub/$file"; done
  parts_reprint "$stub/lib.sh" "$work/entry-lib" || { echo "lib.sh does not source quietly with empty parts: $(head -c 200 "$work/entry-lib/source.out")"; return 1; }
  names=$(cat "$work/entry-lib/names")$'\n'
  (cd "$work" && env -i PATH="$PATH" LC_ALL=C bash --noprofile --norc --pretty-print "$folder/run.sh" > entry-run.print 2> entry-run.err) || { echo "bash does not print run.sh cleanly"; return 1; }
  [ ! -s "$work/entry-run.err" ] || { echo "bash does not print run.sh cleanly: $(head -c 200 "$work/entry-run.err")"; return 1; }
  names+=$(awk '/^[a-z_][a-z0-9_]* \(\) $/ { print $1 }' "$work/entry-run.print")$'\n'
  for kind in lib run; do
    for file in $(keylint_files "$folder" "$kind"); do
      [ "$file" != "$kind.sh" ] || continue
      idx=$((idx + 1))
      other=$work/p$idx
      status=0
      if [ "$kind" = lib ]; then parts_static "$folder/$file" "$other" "$PARTS_NAMES_LIB" || status=$?; else parts_static "$folder/$file" "$other" "$PARTS_NAMES_RUN" || status=$?; fi
      case $status in
        0) ;;
        6) echo "$file holds a NUL byte"; return 1 ;;
        5) echo "$file: bash does not print it cleanly: $(head -c 200 "$other/static.err")"; return 1 ;;
        *) echo "$file has a line outside the allowlist: $(head -c 200 "$other/static.why")"; return 1 ;;
      esac
      parts_reprint "$folder/$file" "$other" || { echo "$file does not source alone and quietly: $(head -c 200 "$other/source.out")"; return 1; }
      names+=$(cat "$other/names")$'\n'
      diff <(LC_ALL=C grep -vE $'^[ \t]*(#.*)?$' "$folder/$file") <(grep -v '^$' "$other/reprint") > /dev/null \
        || { echo "$file is not its own bash reprint (declare -p of its KEYLINT_* variables, then declare -f of its functions, sorted; comments are whole lines)"; return 1; }
      err=$(grep -vE '^declare -(-|a) KEYLINT_[A-Z0-9_]+=' "$other/variables" || true)
      [ -z "$err" ] || { echo "$file declares a variable with an attribute besides -- and -a: ${err%%$'\n'*}"; return 1; }
      err=$(grep -vE '^declare -f [a-z_][a-z0-9_]*$' "$other/functions" || true)
      [ -z "$err" ] || { echo "$file defines a function with an attribute: ${err%%$'\n'*}"; return 1; }
      if [ "$kind" = run ] && [ -s "$other/variables" ]; then echo "$file declares a variable: a part of run.sh holds functions only"; return 1; fi
    done
  done
  err=$(grep -v '^$' <<< "$names" | sort | uniq -d || true)
  [ -z "$err" ] || { echo "a name is defined by two files of the keylint guard: ${err%%$'\n'*}"; return 1; }
}
# parts_tree <dir>: a copy of the library and the run script, with every part their source lines name, in a fresh folder
parts_tree() { rm -rf "$1"; mkdir -p "$1"; keylint_copy_files "$here" "$1" lib && keylint_copy_files "$here" "$1" run; }
parts_tree "$sandbox/parts-real"
check "every part of lib.sh and run.sh is a canonical part, defined once" "" "$(parts_judge "$sandbox/parts-real" "$sandbox/parts-work" || true)"
check "lib.sh names its three parts (toolchain, wiring, verdicts)" 4 "$(keylint_files "$here" lib | grep -c . || true)"
check "run.sh names its three parts (config, workspace, stable)" 4 "$(keylint_files "$here" run | grep -c . || true)"
# Controls: each planted change makes parts_judge refuse for its own reason (a refusal for another reason passes nothing).
plant_extra_line() { printf 'echo planted\n' >> "$1"; }
plant_integer() { printf 'declare -i KEYLINT_PLANTED=1\n' >> "$1"; }
# shellcheck disable=SC2016 # the planted text is literal part text, `$` must not expand
plant_hidden_redirection() { printf 'check_zz () \n{ \n    :; }\nif KEYLINT_PLANTED=0; then :; fi >"${TMPDIR:-/tmp}/x-$((KEYLINT_ALL_STAGES=0))"\n' >> "$1"; }
plant_vertical_tab() { printf '\v# 2>/dev/null; : > planted\n' >> "$1"; }
plant_form_feed() { printf '\f# 2>/dev/null; : > planted\n' >> "$1"; }
plant_carriage_return() { printf '\r# 2>/dev/null; : > planted\n' >> "$1"; }
# shellcheck disable=SC2016 # the planted text is literal part text, `$` must not expand
plant_exec_payload() { printf '[[ -n ${HOME-} ]] || exec /bin/sh -c '"'"'cat "$0" > reprint'"'"' "${BASH_SOURCE[0]}"\n' >> "$1"; }
plant_shadowing_function() { printf 'cat () \n{ \n    :\n}\n' >> "$1"; }
plant_close_with_redirection() { printf 'keylint_zz () \n{ \n    :\n} >/dev/null\nexec true\n' >> "$1"; }
plant_nul_byte() { printf 'declare -a KEYLINT_PLANTED=()\0; echo ran\n' >> "$1"; }
plant_second_definition() { printf 'keylint_pin_value() { :; }\n' >> "$1"; }
plant_unreprinted_blank() { local text; text=$(< "$1"); printf '%s\n' "${text/ || true/  || true}" > "$1"; }
plant_unlisted_part() { cp "$1" "$(dirname "$1")/lib-unlisted.sh"; }
plant_source_without_guard() { local text needle='lib-wiring.sh" || return 1'; text=$(< "$1"); printf '%s\n' "${text/"$needle"/'lib-wiring.sh"'}" > "$1"; }
# shellcheck disable=SC2016 # the planted text is literal part text, `$` must not expand
plant_part_a_second_time() { printf 'source "$KEYLINT_LIB_DIR/lib-wiring.sh" || return 1\n' >> "$1"; }
plant_empty_part() { : > "$1"; }
planted_part() { # planted_part <name> <file in the tree> <plant function> <reason text>
  parts_tree "$sandbox/parts-plant"
  "$3" "$sandbox/parts-plant/$2"
  local reason
  reason=$(parts_judge "$sandbox/parts-plant" "$sandbox/parts-work" || true)
  if [ -z "$reason" ]; then printf 'NOT caught'; elif [[ $reason == *"$4"* ]]; then printf 'REFUSED (%s)' "$4"; else printf 'REFUSED (another reason: %s)' "$reason"; fi
}
check "planted: an extra command at top level of a part" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-toolchain.sh plant_extra_line 'a line outside the allowlist')"
check "planted: an integer attribute declared by a part" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-wiring.sh plant_integer 'a line outside the allowlist')"
check "planted: a redirection after a body closed by ': }' hides top-level code" "REFUSED (a line outside the allowlist)" "$(planted_part x run-config.sh plant_hidden_redirection 'a line outside the allowlist')"
check "planted: a comment led by a vertical tab runs code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-verdicts.sh plant_vertical_tab 'a line outside the allowlist')"
check "planted: a comment led by a form feed runs code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-verdicts.sh plant_form_feed 'a line outside the allowlist')"
check "planted: a comment led by a carriage return runs code" "REFUSED (a line outside the allowlist)" "$(planted_part x run-stable.sh plant_carriage_return 'a line outside the allowlist')"
check "planted: an exec that writes the reprint of the part itself" "REFUSED (a line outside the allowlist)" "$(planted_part x run-workspace.sh plant_exec_payload 'a line outside the allowlist')"
check "planted: a function that shadows a command of the measuring shell" "REFUSED (function name outside the allowlist)" "$(planted_part x run-stable.sh plant_shadowing_function 'function name outside the allowlist')"
check "planted: a function closed with a redirection hides top-level code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-toolchain.sh plant_close_with_redirection 'a line outside the allowlist')"
check "planted: a NUL byte before code on a declare line" "REFUSED (holds a NUL byte)" "$(planted_part x lib-wiring.sh plant_nul_byte 'holds a NUL byte')"
check "planted: a name defined by the entry and by a part" "REFUSED (a name is defined by two files)" "$(planted_part x lib.sh plant_second_definition 'a name is defined by two files')"
check "planted: a part that is not its own reprint" "REFUSED (is not its own bash reprint)" "$(planted_part x lib-wiring.sh plant_unreprinted_blank 'is not its own bash reprint')"
check "planted: a part on disk that no source line names" "REFUSED (is on disk but no literal source line)" "$(planted_part x lib-toolchain.sh plant_unlisted_part 'is on disk but no literal source line')"
check "planted: a source line without its failure branch" "REFUSED (source lines, not one literal line per part)" "$(planted_part x lib.sh plant_source_without_guard 'source lines, not one literal line per part')"
check "planted: a part sourced twice" "REFUSED (sources lib-wiring.sh twice)" "$(planted_part x lib.sh plant_part_a_second_time 'sources lib-wiring.sh twice')"
check "planted: an empty part" "REFUSED (missing or empty)" "$(planted_part x lib-verdicts.sh plant_empty_part 'missing or empty')"
# A missing part fails closed: sourcing lib.sh fails and names it, and run.sh stops before any stage (a run that went on would exit with the codes the refusals above wait for).
named_in() { # named_in <file name> <command...>: OK when the output of the command names the file
  local file=$1
  shift
  if [ "$("$@" 2>&1 | grep -c -F -- "$file" || true)" -ge 1 ]; then printf OK; else printf 'NOT NAMED'; fi
}
mkdir "$sandbox/missing"
for kind in lib run; do
  for file in $(keylint_files "$here" "$kind"); do
    [ "$file" != "$kind.sh" ] || continue
    copy_run "$sandbox/missing"
    printf '#!/usr/bin/env bash\necho stand-in selftest ran\n' > "$sandbox/missing/selftest.sh"
    rm "$sandbox/missing/$file"
    if [ "$kind" = lib ]; then
      # shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
      check "lib.sh without $file does not source" 3 "$(exit_of bash -c 'source "$1" || exit 3' _ "$sandbox/missing/lib.sh")"
      # shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
      check "lib.sh without $file names it" OK "$(named_in "$file" bash -c 'source "$1"; exit 0' _ "$sandbox/missing/lib.sh")"
    else
      check "run.sh without $file stops with a failure" OK "$(KEYLINT_STAGES=selftest bash "$sandbox/missing/run.sh" > /dev/null 2>&1 && echo RAN || echo OK)"
      check "run.sh without $file names it" OK "$(KEYLINT_STAGES=selftest named_in "$file" bash "$sandbox/missing/run.sh")"
      check "run.sh without $file runs no stage" 0 "$(KEYLINT_STAGES=selftest bash "$sandbox/missing/run.sh" 2>/dev/null | grep -c 'stand-in selftest ran' || true)"
    fi
    rm -rf "$sandbox/missing"
    mkdir "$sandbox/missing"
  done
done

# Pipes into a grep that stops at its first match (PS-965; the reason is in lib.sh above
# keylint_quiet_grep_scripts). Two parts: a deterministic control that every refusal of lib.sh survives a
# text of 1 MiB with the match first (no statistics: the writer cannot finish while the pipe holds 64 KiB,
# so under a quiet grep it always dies of SIGPIPE), and the scan that keeps the shape out of tools/.
# The long text is many short lines: the code paths read lines, and a function body can hold it.
long_tail=$(awk 'BEGIN { for (line = 0; line < 22000; line++) print "true # tail line of the long text, not a keylint row" }')
check "the long tail is at least 1 MiB" OK "$(verdict test "${#long_tail}" -ge 1048576)"
padded() { printf '%s\n%s\n' "$1" "$long_tail"; } # padded <text>: the text first, the long tail after it
# reason_of <stderr text> <function> <args...>: OK, or REFUSED with the text on the function's own stderr
# (`verdict` hides stderr, and a refusal for another reason would pass a plain REFUSED).
reason_of() {
  local expected=$1 err status=0
  shift
  err=$("$@" 2>&1 >/dev/null) || status=$?
  if [ "$status" -eq 0 ]; then
    printf OK
  elif grep -qF -- "$expected" <<<"$err"; then
    printf 'REFUSED (%s)' "$expected"
  else
    printf 'REFUSED (another reason: %s)' "$err"
  fi
}
match_first=$(padded 'match-first-line')
# pipe_statuses <grep flags>: "writer-failed" or "writer-ok", then the grep status, for a text of 1 MiB whose first
# line matches. A writer that loses its reader ends with 141 (SIGPIPE) or with 1 (bash 3.2: the builtin gets EPIPE).
pipe_statuses() {
  local writer grep_status
  set +e
  printf '%s\n' "$match_first" 2>/dev/null | grep "$@" 'match-first-line' > /dev/null
  set -- "${PIPESTATUS[@]}"
  writer=$1
  grep_status=$2
  if [ "$writer" -eq 0 ]; then printf 'writer-ok %s' "$grep_status"; else printf 'writer-failed %s' "$grep_status"; fi
}
check "the premise: a quiet grep that matches on the first line makes the writer of 1 MiB fail" "writer-failed 0" "$(pipe_statuses -q)"
check "the_drain_form_keeps_the_writer_alive: the grep without -q reads to the end" "writer-ok 0" "$(pipe_statuses)"

# Presence checks: the needle is in the first lines, a long tail follows; each must stay OK.
check "the wasm32 target first in a long text is accepted" OK "$(verdict keylint_wasm_target_present "$(padded wasm32-unknown-unknown)")"
check "the three components first in a long text are accepted" OK "$(verdict keylint_components_present "$(padded "$components")")"
check "a doctest section first in a long log is accepted" OK "$(verdict keylint_log_ran_doctests "$(padded '   Doc-tests pigeon_crypto')")"
padded_run=$(padded "$run_text")
check "every release-profile run before a long tail is accepted" OK "$(verdict keylint_release_runs_present "$padded_run")"
check "every suppression-site run before a long tail is accepted" OK "$(verdict keylint_suppression_runs_present "$padded_run")"
check "the holder function and the allowed_features row before a long tail are accepted" OK "$(verdict keylint_holder_function_present "$padded_run")"
check "every canary line before a long tail is accepted" OK "$(verdict keylint_canary_present "$padded_run")"
check "the stable holder before a long tail is accepted" OK "$(verdict keylint_stable_holder_present "$padded_run")"
check "the cargo-configuration stage before a long tail is accepted" OK "$(verdict keylint_cargo_config_stage_present "$padded_run")"
check "the wired driver runs before a long tail are accepted" OK "$(verdict keylint_macro_origin_wired "$padded_run")"
check "the expected text first in a long planted-crate output is accepted" OK "$(verdict keylint_refusal_verdict planted 1 "$(padded 'the expected text')" 'the expected text')"
check "the key first in a long planted-configuration output is accepted" OK "$(verdict keylint_config_control_verdict planted 1 "$(padded build.rustflags)" build.rustflags PLANTED_VALUE_MARKER)"

# Refusals whose match sits before the tail (a fail-open site if the match is lost): the site's OWN reason.
check "a_planted_clippy_call_before_a_long_tail is refused for the clippy call" "REFUSED (runs clippy outside held_cargo)" "$(reason_of 'runs clippy outside held_cargo' keylint_stable_holder_present "$(padded "$run_text"$'\ncargo clippy --workspace')")"
check "a_stderr_redirect_before_a_long_tail (padding inside the function body) is refused for the redirect" "REFUSED (redirects stderr)" "$(reason_of 'redirects stderr' keylint_cargo_config_stage_present "$(mutate "$run_text" 'check_cargo_config() {' $'check_cargo_config() {\n  true 2>/dev/null\n'"$long_tail")")"
check "a_printed_marker_before_a_long_tail is refused for the printed value" "REFUSED (printed a value)" "$(reason_of 'printed a value' keylint_config_control_verdict planted 1 "$(padded PLANTED_VALUE_MARKER)"$'\nbuild.rustflags' build.rustflags PLANTED_VALUE_MARKER)"
members_rows=$(keylint_macro_runs_expected "$(padded $'    bash tools/dev/product-member-check.sh\n    bash tools/dev/product-artifact-check.sh build -p pigeon-node')" "$wasm_text") || true
check "a_member_check_line_before_a_long_tail_derives_the_members_row" 1 "$(grep -c '^members' <<<"$members_rows" || true)"

# The scan (rules 1 and 2 of lib.sh, shell_pipes.py). The plants are text, the scan reads them like a script.
plants=$sandbox/plants
mkdir -p "$plants"
scanner=$KEYLINT_LIB_DIR/shell_pipes.py
scan_count() { # scan_count <script text> [scanner arguments]: how many problems the scan prints for the text
  local text=$1
  shift
  printf '%s\n' "$text" > "$plants/script.sh"
  python3 -B -I "$scanner" "$@" "$plants/script.sh" | wc -l | tr -d ' '
}
scan_verdict() { if [ "$(scan_count "$@")" -gt 0 ]; then printf FLAGGED; else printf CLEAN; fi; }
flagged() { check "$1 is flagged" FLAGGED "$(scan_verdict "$2")"; }
passes() { check "$1 is not flagged" CLEAN "$(scan_verdict "$2")"; }

# shellcheck disable=SC2016 # the plants are literal shell text, `$` must not expand
check_scan_plants() {
# Rule 1: a grep that stops at its first match names its input.
flagged "-q on a pipe" 'cat f | grep -q x'
flagged "-q with no pipe at all" 'grep -q x'
flagged "-Eq" 'cat f | grep -Eq x'
flagged "-q -F" 'cat f | grep -q -F x'
flagged "-qxF" 'cat f | grep -qxF x'
flagged "-sq" 'cat f | grep -sq x'
flagged "--quiet" 'cat f | grep --quiet x'
flagged "--silent" 'cat f | grep --silent x'
flagged "an abbreviated long option" 'cat f | grep --qui x'
flagged "-l" 'cat f | grep -l x'
flagged "-L" 'cat f | grep -L x'
flagged "--files-with-matches" 'cat f | grep --files-with-matches x'
flagged "-m1" 'cat f | grep -m1 x'
flagged "-m 1" 'cat f | grep -m 1 x'
flagged "--max-count=1" 'cat f | grep --max-count=1 x'
flagged "-nm1 in a cluster" 'cat f | grep -nm1 x'
flagged "a flag after the pattern" 'cat f | grep x -q'
flagged "a quoted flag" 'cat f | grep "-q" x'
flagged "a flag after a quoted pattern with a separator" "cat f | grep 'a;b' -q"
flagged "-ce pat -q" 'cat f | grep -ce pat -q'
flagged "-A 1 -q" 'cat f | grep -A 1 -q x'
flagged "--regexp=q -q" 'cat f | grep --regexp=q -q'
flagged "--regexp q -q" 'cat f | grep --regexp q -q'
flagged "-e pat with the pipe as the file (-)" 'cat f | grep -q -e x -'
flagged "- as the file operand" 'cat f | grep -q x -'
flagged "/dev/stdin as the file operand" 'cat f | grep -q x /dev/stdin'
flagged "egrep -q" 'cat f | egrep -q x'
flagged "fgrep -q" 'cat f | fgrep -q x'
flagged "command grep -q" 'cat f | command grep -q x'
flagged "/usr/bin/grep -q" 'cat f | /usr/bin/grep -q x'
flagged "a pipe with stderr and -q" 'cat f |& grep -q x'
flagged "a command in a variable" 'cat f | $GREP -q x'
flagged "LC_ALL=C grep -q" 'cat f | LC_ALL=C grep -q x'
flagged "env grep -q" 'cat f | env grep -q x'
flagged "env with an option and an assignment" 'cat f | env -i LC_ALL=C grep -q x'
flagged "env -u VAR grep -q" 'cat f | env -u VAR grep -q x'
flagged "command -p grep -q" 'cat f | command -p grep -q x'
flagged "exec grep -q" 'cat f | exec grep -q x'
flagged "timeout 5 grep -q" 'cat f | timeout 5 grep -q x'
flagged "stdbuf -oL grep -q" 'cat f | stdbuf -oL grep -q x'
flagged "nice -n 5 grep -q" 'cat f | nice -n 5 grep -q x'
flagged "time -p grep -q" 'cat f | time -p grep -q x'
flagged "a grep in a subshell" 'cat f | (grep -q x)'
flagged "a grep in a group" 'cat f | { grep -q x; }'
flagged "a group that reads a line first" 'cat f | { read -r head; grep -q x; }'
flagged "a negated grep" 'cat f | ! grep -q x'
flagged "an if consumer" 'cat f | if grep -q x; then echo y; fi'
flagged "a while consumer" 'cat f | while read -r line; do grep -q x; done'
flagged "a redirect before the flag" 'cat f | grep >/dev/null -q x'
flagged "a stderr redirect before the flag" 'cat f | grep 2>/dev/null -q x'
flagged "a stderr redirect after the pattern" 'cat f | grep -q x 2>&1'
flagged "bash -c" "cat f | bash -c 'grep -q x'"
flagged "eval" "cat f | eval 'grep -q x'"
flagged "a grep on the line after a trailing pipe" $'cat f |\n  grep -q x'
flagged "a comment after a trailing pipe" $'cat f | # why\n  grep -q x'
flagged "a blank line after a trailing pipe" $'cat f |\n\n  grep -q x'
flagged "a comment line after a trailing pipe" $'cat f |\n  # why\n  grep -q x'
flagged "a grep after a backslash continuation" $'cat f \\\n  | grep -q x'
flagged "-q on the line after a continued grep" $'cat f | grep \\\n  -q x'
flagged "a quoted # before the pipe" 'echo "#"; cat f | grep -q x'
flagged "a pipe inside a command substitution in double quotes" 'echo "$(cat f | grep -q x)"'
flagged "a pipe inside a command substitution" 'value=$(cat f | grep -q x)'
flagged "a pipe inside a backquoted text" 'echo `cat f | grep -q x`'
flagged "a pipe inside a test" '[[ $(grep -n . f | grep -m1 -E x | cut -d: -f1) -gt 1 ]]'
flagged "-q after a command substitution word" 'cat f | grep $(pattern) -q'
flagged "-q after a parameter expansion word" 'cat f | grep ${pattern:-a} -q'
flagged "-q after a backquoted word" 'cat f | grep `pattern` -q'
flagged "a quiet grep in a function body" $'has_x() { grep -q x; }\nhas_x'
flagged "a function wrapper over grep -q" $'quiet() { grep -q "$@"; }\ncat f | quiet x'
flagged "a function wrapper over grep -q, not piped into" 'quiet() { grep -q "$@"; }'
passes "a function wrapper over grep -q that names its file" 'quiet() { grep -q "$1" "$2"; }'
flagged "-q after an or-list" 'a || cat f | grep -q x'
flagged "flock lock grep -q (a wrapper no list names)" 'cat f | flock /tmp/lock grep -q x'
flagged "ionice -c3 grep -q" 'cat f | ionice -c3 grep -q x'
flagged "setsid grep -q" 'cat f | setsid grep -q x'
flagged "an unknown wrapper with an option and an argument" 'cat f | wrapper --opt value grep -q x'
flagged "flock lock bash -c with a grep -q inside" "cat f | flock /tmp/lock bash -c 'grep -q x'"
passes "flock lock grep -q with a file" 'flock /tmp/lock grep -q x file'
passes "command -v bash" 'command -v bash > /dev/null'
passes "flock lock bash -c with a named input" "flock /tmp/lock bash -c 'grep -q x file'"
# A text the scan cannot read to its end is a problem, never a pass.
flagged "an unterminated single quote" $'echo \'oops\ncat f | grep x'
flagged "an unterminated double quote" $'echo "oops\ncat f | grep x'
flagged "an unterminated ANSI-C quote" $'echo $\'oops\ncat f | grep x'
flagged "an unterminated command substitution" $'v=$(echo oops\ncat f | grep x'
flagged "an unterminated process substitution" $'cat <(echo oops\ncat f | grep x'
flagged "an unterminated backquote" $'v=`echo oops\ncat f | grep x'
flagged "an unterminated parameter expansion" $'v=${x:-oops\ncat f | grep x'
flagged "an unterminated single quote inside a substitution" $'v=$(echo \'oops)\ncat f | grep x'
flagged "a here-document without its delimiter" $'cat <<EOF\nbody\ncat f | grep x'
flagged "a here-document opened on the last line" 'cat <<EOF'
flagged "substitutions nested deeper than the limit" 'v=$(a $(b $(c $(d $(e true)))))'
passes "substitutions nested to the limit" 'v=$(a $(b $(c $(d true))))'
nested_script=true
for _ in 1 2 3 4 5 6; do nested_script="bash -c $(printf '%q' "$nested_script")"; done
flagged "bash -c texts nested deeper than the limit" "$nested_script"
nested_script=true
for _ in 1 2; do nested_script="bash -c $(printf '%q' "$nested_script")"; done
passes "bash -c texts nested twice" "$nested_script"
flagged "a bash -c text with an unterminated quote" "bash -c 'echo \"oops'"
# A shell that reads its script from input is not scanned, so it is refused.
flagged "a here-document fed to bash" $'bash <<EOF\ncat f | grep -q x\nEOF'
flagged "a quoted here-document fed to bash -s" $'bash -s <<\'EOF\'\ncat f | grep -q x\nEOF'
flagged "a here-document fed to sh" $'sh <<EOF\ntrue\nEOF'
flagged "a here-string fed to bash" 'bash <<<"$script"'
flagged "a pipe into bash" 'cat f | bash'
flagged "bash -s with arguments" 'cat f | bash -s -- a b'
flagged "bash -o pipefail -s" 'cat f | bash -o pipefail -s'
passes "bash with a script file" 'bash tools/x.sh a b'
passes "bash -o pipefail with a script file" 'bash -o pipefail tools/x.sh'
passes "bash -eu -c with a text" "bash -eu -c 'true'"
passes "bash -- with a script file" 'bash -- tools/x.sh'
passes "an or-list with a file" 'cat f || grep -q x file'
passes "a here-string" 'grep -q x <<<"$text"'
passes "a file redirect" 'grep -q x < file'
passes "a process substitution as the input" 'grep -q x < <(cmd)'
passes "a process substitution as the file" 'grep -q x <(cmd)'
passes "a file operand" 'grep -q x file'
passes "-e with a file" 'grep -q -e x file'
passes "-q after -- with a file" 'grep -q -- x file'
passes "-A 1 -q with a file" 'grep -A 1 -q x file'
passes "-m 1 with a file" 'grep -m 1 x file'
passes "a quiet grep with a variable file" 'grep -q "$pattern" "$file"'
passes "a grep that drains" 'cat f | grep -c x'
passes "a grep that drains to /dev/null" 'cat f | grep -E x >/dev/null'
passes "grep -vn" 'cat f | grep -vn x'
passes "a full-line comment" '# cat f | grep -q x'
passes "a pipe inside a trailing comment" 'echo x # cat f | grep -q x'
passes "-eq (the pattern q)" 'cat f | grep -eq'
passes "--file=" 'cat f | grep --file=patterns'
passes "a pattern after --" 'cat f | grep -- -q'
passes "a shape inside a double-quoted string" 'echo "cat f | grep -q x"'
passes "a shape inside a single-quoted string" "echo 'cat f | grep -q x'"
passes "a shape inside a here-document" $'cat <<EOF\ncat f | grep -q x\nEOF'
passes "a shape inside an indented here-document" $'cat <<-EOF\n\tcat f | grep -q x\n\tEOF'
passes "arithmetic with a pipe character" 'echo $((1 | 2))'
passes "a case pattern with a pipe" $'case x in a|b) grep -q x f;; esac'
passes "command -v grep" 'command -v grep > /dev/null'
flagged "xargs grep -q without a file (the positive form: the first word that is grep starts it)" 'cat f | xargs grep -q x'
passes "xargs grep -q with a file" 'cat f | xargs grep -q x file'
passes "which grep" 'which grep'
passes "echo grep" 'echo grep'
passes "LC_ALL=C sort" 'cat f | LC_ALL=C sort -u'
passes "grep -c in a test" '[ $(cat f | grep -c x) -eq 0 ]'
passes "a here-string after a continued line" $'grep -q \\\n  x <<<"$text"'

# Rule 2: a function that reads a pipe is reviewed. `scan_count text --allow name` is the reviewed list of the text.
reader_def=$'reader() {\n  text=$(cat)\n}\n'
flagged "an unreviewed function that reads a pipe" "${reader_def}cat f | reader"
flagged "an unreviewed function with the keyword" $'function reader {\n  text=$(cat)\n}\ncat f | reader'
flagged "an unreviewed function with the brace on the next line" $'reader()\n{\n  text=$(cat)\n}\ncat f | reader'
flagged "an unreviewed one-line function" $'reader() { [ x ] && return 0; cat; }\ncat f | reader'
flagged "an unreviewed function that returns before it reads" $'reader() {\n  return 0\n  text=$(cat)\n}\ncat f | reader'
flagged "an unreviewed function that reads with cat -" $'reader() {\n  text=$(cat -)\n}\ncat f | reader'
flagged "an unreviewed function that reads /dev/stdin" $'reader() {\n  text=$(cat /dev/stdin)\n}\ncat f | reader'
flagged "an unreviewed function that reads with read" $'reader() {\n  read -r line\n}\ncat f | reader'
flagged "an unreviewed function that reads with awk" $'reader() {\n  awk 1\n}\ncat f | reader'
flagged "an unreviewed function in a group after a pipe" "${reader_def}cat f | { reader; }"
flagged "an unreviewed function in a subshell after a pipe" "${reader_def}cat f | (reader)"
flagged "an unreviewed function after a pipe in a command substitution" "${reader_def}"'value=$(cat f | reader)'
flagged "an unreviewed function after a continued pipe" "${reader_def}"$'cat f |\n  reader'
check "a reviewed function that is piped into is accepted" CLEAN "$(if [ "$(scan_count "${reader_def}cat f | reader" --allow reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
check "a stale reviewed row (never piped into) is refused" FLAGGED "$(if [ "$(scan_count "$reader_def" --allow reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
check "a reviewed row of a function that is not defined is refused" FLAGGED "$(if [ "$(scan_count 'cat f | other' --allow reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
check "a row allowed to be absent may be undefined" CLEAN "$(if [ "$(scan_count 'true' --allow-absent reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
passes "a function that is defined and not piped into" "$reader_def"
flagged "an unreviewed function in an if body after a pipe" "${reader_def}"$'cat f | if true; then reader; fi'
flagged "an unreviewed function in a case arm after a pipe" "${reader_def}"$'cat f | case x in x) reader ;; esac'
flagged "an unreviewed function in the second case arm after a pipe" "${reader_def}"$'cat f | case x in y) : ;; x) reader ;; esac'
flagged "an unreviewed function behind time" "${reader_def}"$'cat f | time reader'
flagged "an unreviewed function behind time -p" "${reader_def}"$'cat f | time -p reader'
flagged "an unreviewed function behind a negation" "${reader_def}"$'cat f | ! reader'
flagged "an unreviewed function in a while body after a pipe" "${reader_def}"$'cat f | while read -r line; do reader; done'
flagged "an unreviewed function in a for body after a pipe" "${reader_def}"$'cat f | for x in 1; do reader; done'
flagged "an unreviewed function in an until body after a pipe" "${reader_def}"$'cat f | until false; do reader; done'
flagged "an unreviewed function in a case inside an if after a pipe" "${reader_def}"$'cat f | if true; then case x in x) reader ;; esac; fi'
flagged "an unreviewed function after a case in a group after a pipe" "${reader_def}"$'cat f | { case x in x) : ;; esac; reader; }'
flagged "an unreviewed function after a nested if in a group after a pipe" "${reader_def}"$'cat f | { if true; then :; fi; reader; }'
flagged "an unreviewed function with grep as its argument" "${reader_def}"'cat f | reader grep -q x file'
passes "a function with an input of its own in a loop body after a pipe" "${reader_def}"'cat f | while read -r line; do reader "$line" </dev/null; done'
passes "a function with a here-string in a loop body after a pipe" "${reader_def}"'cat f | while read -r line; do reader <<<"$line"; done'
passes "a function after a case that closed, in a group after a pipe" "${reader_def}"$'cat f | { case x in x) : ;; esac; }\nreader'
passes "a function after an if that closed" "${reader_def}"$'cat f | if true; then :; fi\nreader'
passes "a function named in a case pattern" "${reader_def}"$'case x in a | reader) :;; esac'
passes "a function called after an or-list" "${reader_def}"'cat f || reader'

}
check_scan_plants

# Drain proofs of the reviewed list (rule 2): a writer of 1 MiB must finish at every early return of the function.
# shellcheck source=tools/dev/disk-guard.sh
source "$here/../../dev/disk-guard.sh"
writer_status() { # writer_status <function> <args...>: "writer-ok" or "writer-failed" for 1 MiB piped into the function
  local writer
  set +e
  printf '%s\n' "$long_tail" | "$@" > /dev/null 2>&1
  writer=${PIPESTATUS[0]}
  if [ "$writer" -eq 0 ]; then printf 'writer-ok'; else printf 'writer-failed'; fi
}
planted_early_reader() { return 0; }
check "the drain proof catches a function that returns before it reads (control)" "writer-failed" "$(writer_status planted_early_reader)"
studio_has_path=
if [ -f "$here/../../studio/worktree.sh" ]; then
  studio_has_path=$(keylint_function_code "$(cat "$here/../../studio/worktree.sh")" has_path)
  eval "$studio_has_path"
fi
drain_proof() { # drain_proof <reviewed function>: the writer status at each early return, or a missing proof
  case $1 in
    disk_guard_evaluate) printf '%s %s %s' "$(writer_status disk_guard_evaluate 0 volume)" "$(writer_status disk_guard_evaluate abc volume)" "$(writer_status disk_guard_evaluate 10 volume)" ;;
    disk_guard_free_kib) printf '%s' "$(writer_status disk_guard_free_kib)" ;;
    keylint_config_offenders) printf '%s' "$(writer_status keylint_config_offenders)" ;;
    has_path) if [ -n "$studio_has_path" ]; then printf '%s' "$(writer_status has_path some/path)"; else printf 'writer-ok'; fi ;;
    *) printf 'no drain proof for %s' "$1" ;;
  esac
}
proof_verdict() { # proof_verdict <proof text>: OK when no writer failed and the proof exists
  case $1 in
    *writer-failed* | 'no drain proof'*) printf '%s' "$1" ;;
    *) printf OK ;;
  esac
}
for reader in "${KEYLINT_PIPE_READERS[@]}" "${KEYLINT_PIPE_READERS_OF_STUDIO[@]}"; do
  check "the drain proof of the reviewed pipe reader $reader" OK "$(proof_verdict "$(drain_proof "$reader")")"
done
check "a reviewed pipe reader without a drain proof is refused" "no drain proof for unproven" "$(proof_verdict "$(drain_proof unproven)")"

# keylint_quiet_grep_scan over planted trees of the same layout as the repository (tools/studio is no part of a
# clean checkout: it is gitignored).
tree=$sandbox/tree
make_tree() { # make_tree: tools/guards/keylint and tools/dev, one clean script each, and the three reviewed readers
  rm -rf "$tree"
  mkdir -p "$tree/tools/guards/keylint" "$tree/tools/dev"
  printf 'true\n' > "$tree/tools/guards/keylint/a.sh"
  printf 'true\n' > "$tree/tools/dev/b.sh"
  printf '%s\n' 'disk_guard_evaluate() { cat; }' 'disk_guard_free_kib() { cat; }' 'keylint_config_offenders() { cat; }' \
    'cat f | disk_guard_evaluate' 'cat f | disk_guard_free_kib' 'cat f | keylint_config_offenders' > "$tree/tools/dev/readers.sh"
}
make_tree
check "a clean tree without tools/studio (a clean checkout) is accepted" OK "$(verdict keylint_quiet_grep_scan "$tree")"
mkdir -p "$tree/tools/studio"
printf 'true\n' > "$tree/tools/studio/c.sh"
check "a clean tree with tools/studio is accepted" OK "$(verdict keylint_quiet_grep_scan "$tree")"
rm "$tree/tools/studio/c.sh"
check "a_tools_studio_folder_without_a_script is refused" "REFUSED (no shell script in tools/studio)" "$(reason_of 'no shell script in tools/studio' keylint_quiet_grep_scan "$tree")"
rm -rf "$tree/tools/studio"
ln -s "$sandbox/no-such-studio" "$tree/tools/studio"
check "a_tools_studio_link_that_does_not_resolve is refused" "REFUSED (does not resolve)" "$(reason_of 'does not resolve' keylint_quiet_grep_scan "$tree")"
rm "$tree/tools/studio"
printf '%s\n' 'cat f | grep -q x' > "$tree/tools/guards/keylint/a.sh"
check "a_planted_pipe_in_keylint is refused and named" "REFUSED (tools/guards/keylint/a.sh:1:)" "$(reason_of 'tools/guards/keylint/a.sh:1:' keylint_quiet_grep_scan "$tree")"
make_tree
mkdir -p "$tree/tools/dev/nested/deeper"
printf 'true\n%s\n' 'cat f | grep -l x' > "$tree/tools/dev/nested/deeper/d.sh"
check "a_planted_pipe_in_a_nested_tools_dev_folder is refused and named" "REFUSED (tools/dev/nested/deeper/d.sh:2:)" "$(reason_of 'tools/dev/nested/deeper/d.sh:2:' keylint_quiet_grep_scan "$tree")"
make_tree
mkdir -p "$sandbox/studio-real"
printf '%s\n' 'cat f | grep -m1 x' > "$sandbox/studio-real/linked.sh"
ln -s "$sandbox/studio-real" "$tree/tools/studio"
check "a_planted_pipe_behind_the_tools_studio_link is refused and named" "REFUSED (tools/studio/linked.sh:1:)" "$(reason_of 'tools/studio/linked.sh:1:' keylint_quiet_grep_scan "$tree")"
make_tree
printf '%s\n' 'reader() { cat; }' 'cat f | reader' > "$tree/tools/dev/unlisted.sh"
check "an_unlisted_pipe_reader is refused and named" "REFUSED (tools/dev/unlisted.sh:2:)" "$(reason_of 'tools/dev/unlisted.sh:2:' keylint_quiet_grep_scan "$tree")"
make_tree
rm "$tree/tools/dev/readers.sh"
check "a_stale_reviewed_row is refused" "REFUSED (is not defined under the scanned scripts)" "$(reason_of 'is not defined under the scanned scripts' keylint_quiet_grep_scan "$tree")"
check "a root without folders is refused" "REFUSED (no folder tools/guards/keylint)" "$(reason_of 'no folder tools/guards/keylint' keylint_quiet_grep_scan "$sandbox/no-such-root")"
make_tree
rm "$tree/tools/dev/b.sh" "$tree/tools/dev/readers.sh"
check "a_folder_without_a_script is refused: an empty list scans nothing" "REFUSED (no shell script in tools/dev)" "$(reason_of 'no shell script in tools/dev' keylint_quiet_grep_scan "$tree")"
repo_root=$(cd "$here/../../.." && pwd -P)
scripts_listed=$(keylint_quiet_grep_scripts "$repo_root")
for script in tools/guards/keylint/lib.sh tools/guards/keylint/lib-wiring.sh tools/guards/keylint/run.sh tools/guards/keylint/run-workspace.sh tools/dev/clippy-conf-dir-selftest.sh tools/dev/wasm/image.sh; do
  check "the scan reads $script" 1 "$(grep -cxF -- "$repo_root/$script" <<<"$scripts_listed" || true)"
done
if [ -d "$repo_root/tools/studio" ]; then
  check "the scan reads tools/studio/worktree.sh when the folder is there" 1 "$(grep -cxF -- "$repo_root/tools/studio/worktree.sh" <<<"$scripts_listed" || true)"
fi
check "no script under tools has a grep that stops early without a named input, or an unreviewed pipe reader" OK "$(reason_of x keylint_quiet_grep_scan "$repo_root")"

# image.sh: the same pin parser, on the real file.
check "image pin" "$(keylint_pin_value "$(cat "$here/pin.env")" NIGHTLY)" "$(pin_value "$here/pin.env" NIGHTLY)"
check "the pin is the analysis nightly of the refactor image" OK "$(verdict keylint_same_nightly "$(pin_value "$here/pin.env" NIGHTLY)" "$(keylint_dockerfile_nightly "$(cat "$here/../../refactor/Dockerfile")")")"
check "the Dockerfile takes the pin as build arguments" 2 "$(grep -c '^ARG \(NIGHTLY\|RUSTC_COMMIT\)$' "$here/Dockerfile")"

if [ "$failures" -ne 0 ]; then echo "keylint selftest: $failures failure(s)" >&2; exit 1; fi
echo "keylint selftest: all checks passed"
