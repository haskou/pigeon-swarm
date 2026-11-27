#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/guards/keylint/lib.sh (and its parts) and image.sh (PS-796) with planted-bug
# controls: every check must accept the good input and refuse each planted bad one. The driver itself is
# tested by its cargo tests (tools/guards/keylint/driver/tests), which need the derived image.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/guards/keylint/lib.sh
source "$here/lib.sh"
# shellcheck source=tools/guards/keylint/image.sh
source "$here/image.sh"
# Run as the selftest stage of a run, this script inherits the environment of its caller (the card tier, tools/dev/guards-select.sh,
# and the sequence of lib.sh): the token and the stages of the run, a package scope and a result file. The checks below call keylint_finish and
# keylint_sequence themselves: they must never write the caller's result file nor join the caller's run.
unset KEYLINT_RESULT KEYLINT_RUN KEYLINT_REQUESTED KEYLINT_SCOPE KEYLINT_PACKAGES KEYLINT_STAGES

failures=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]" >&2; failures=$((failures + 1)); fi
}
# Runs a function and prints OK or REFUSED; its own stderr stays visible to the reader as a comment.
verdict() { if "$@" 2>/dev/null; then printf OK; else printf REFUSED; fi; }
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
exit_of() { local code=0; "$@" > /dev/null 2>&1 || code=$?; printf '%s' "$code"; }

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
check "a subset run names what it skipped" "toolchain cargo-config workspace release-clippy audit doctests merge" "$(keylint_skipped_stages "selftest build currency")"
finish_quietly() { keylint_finish "$1" > /dev/null; }
check "a full run finishes green" OK "$(verdict finish_quietly "")"
check "a subset run finishes PARTIAL and fails" REFUSED "$(verdict finish_quietly "currency")"
check "the PARTIAL line names the skipped stages" 1 "$(keylint_finish "doctests currency" 2>&1 | grep -c 'PARTIAL.*doctests currency' || true)"

# Text helpers of the checks below.
comment_out() { # comment_out <text> <needle>: every line holding the needle gets a leading '#'
  local line
  while IFS= read -r line; do
    case $line in *"$2"*) printf '#%s\n' "$line" ;; *) printf '%s\n' "$line" ;; esac
  done <<< "$1"
}
drop_nth() { # drop_nth <text> <needle> <n>: the n-th line holding the needle is removed
  printf '%s\n' "$1" | awk -v needle="$2" -v n="$3" 'index($0, needle) && ++seen == n { next } { print }'
}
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

# The product and wasm build rows of the macro-origin check (PS-855, criterion C4): the run list equals what
# the justfile `product` recipe and tools/dev/wasm/wasm-test.sh make, a row the recipes lack and a recipe row
# the list lacks both fail.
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
# Every line of the `product` and `wasm` recipes and of wasm-test.sh that builds or runs something is classified:
# a line of another shape is refused, so a build that no row of the list covers cannot join a recipe.
product_build_line=$'    bash tools/dev/product-artifact-check.sh build -p pigeon-node -p pigeon-cli\n'
wasm_script_line=$'    bash tools/dev/wasm/wasm-test.sh\n'
classified() { keylint_macro_runs_classified "${1:-$justfile_text}" "${2:-$wasm_text}"; }
check "the recipes and the script of the repository are classified" OK "$(verdict classified)"
check "planted: a cargo build line in the product recipe is refused" "REFUSED (is not one the recipe may hold)" "$(reason_of 'is not one the recipe may hold' classified "$(mutate "$justfile_text" "$product_build_line" "$product_build_line"$'    cargo build --locked --release -p pigeon-cli --features x\n')")"
check "planted: a renamed artifact script in the product recipe is refused" "REFUSED (is not one the recipe may hold)" "$(reason_of 'is not one the recipe may hold' classified "$(mutate "$justfile_text" "$product_build_line" "${product_build_line//artifact-check/artifact-check-v2}")")"
check "planted: a feature switch on the artifact build is refused" "REFUSED (is not one the recipe may hold)" "$(reason_of 'is not one the recipe may hold' classified "$(mutate "$justfile_text" "${product_build_line%$'\n'}" "${product_build_line%$'\n'} --features x")")"
check "planted: another script in the product recipe is refused" "REFUSED (is not one the recipe may hold)" "$(reason_of 'is not one the recipe may hold' classified "$(mutate "$justfile_text" "$product_build_line" "$product_build_line"$'    bash tools/dev/other.sh\n')")"
check "planted: a renamed script in the wasm recipe is refused" "REFUSED (is not one the recipe may hold)" "$(reason_of 'is not one the recipe may hold' classified "$(mutate "$justfile_text" "$wasm_script_line" "${wasm_script_line//wasm-test/wasm-test-v2}")")"
check "a justfile whose product recipe changed its header is refused" "REFUSED (has no recipe 'product:')" "$(reason_of "has no recipe 'product:'" classified "$(mutate "$justfile_text" $'\nproduct:\n' $'\nproduct-all:\n')")"
check "a justfile without the wasm recipe is refused" "REFUSED (has no recipe 'wasm:')" "$(reason_of "has no recipe 'wasm:'" classified "$(mutate "$justfile_text" $'\nwasm:\n' $'\nwasm-all:\n')")"
# The three files of the wasm stage are pinned by digest: each planted shape below (the nine lines that a line-by-line scan let through, a
# cargo line in a sourced file, a missing file, an empty list) turns the pin red, and the files of the repository pass.
pin_root=$(mktemp -d "${TMPDIR:-/tmp}/keylint-pin-selftest.XXXXXX")
mkdir -p "$pin_root/tools/dev/wasm"
cp "$here/../../dev/wasm/wasm-test.sh" "$here/../../dev/wasm/checks.sh" "$here/../../dev/wasm/image.sh" "$pin_root/tools/dev/wasm/"
pin_root_verdict() { keylint_wasm_scripts_pinned "$pin_root"; }
# `with_appended <file> <line>`: the pin verdict with the line appended to one of the files, which is restored afterwards.
with_appended() {
  local file=$pin_root/tools/dev/wasm/$1 saved status=0
  saved=$(cat "$file")
  printf '\n%s\n' "$2" >> "$file"
  reason_of 'is not the reviewed one' pin_root_verdict || status=$?
  printf '%s\n' "$saved" > "$file"
  return "$status"
}
check "the scripts of the wasm stage of the repository are the pinned ones" OK "$(verdict pin_root_verdict)"
cargo_probe='cargo build --target wasm32-unknown-unknown -p pigeon-crypto --features x'
check "planted: an echo line chained to a cargo build is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh "echo \"== x ==\"; $cargo_probe")"
check "planted: a die line with a cargo build after || is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh "die \"x\" || $cargo_probe")"
check "planted: a printf line with a cargo build after && is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh "printf \"x\\n\" && $cargo_probe")"
check "planted: a quoted cargo command word is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh "\"cargo\" build -p pigeon-crypto")"
check "planted: a cargo command word from a variable is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh "\"\$CARGO\" build -p pigeon-crypto")"
check "planted: a source line is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh "source \"\$here/extra.sh\"")"
check "planted: a dot line is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh ". \"\$here/extra.sh\"")"
check "planted: a direct script run is refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh "\"\$here/extra.sh\"")"
check "planted: rustflags for cargo in the environment are refused" "REFUSED (is not the reviewed one)" "$(with_appended wasm-test.sh 'export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="--cfg x"')"
check "planted: a cargo line in checks.sh is refused" "REFUSED (is not the reviewed one)" "$(with_appended checks.sh "$cargo_probe")"
check "planted: a cargo line in image.sh is refused" "REFUSED (is not the reviewed one)" "$(with_appended image.sh "$cargo_probe")"
rm "$pin_root/tools/dev/wasm/checks.sh"
check "planted: a missing script of the wasm stage is refused" "REFUSED (is not the reviewed one)" "$(reason_of 'is not the reviewed one' pin_root_verdict)"
saved_pins=("${KEYLINT_WASM_SCRIPT_SHA256[@]}")
KEYLINT_WASM_SCRIPT_SHA256=()
check "planted: an empty pin list is refused" "REFUSED (is not the reviewed one)" "$(reason_of 'is not the reviewed one' pin_root_verdict)"
KEYLINT_WASM_SCRIPT_SHA256=("${saved_pins[@]}")
rm -rf "$pin_root"
stage_code=$(declare -f keylint_stage_workspace)
check "the workspace stage checks the pin before it derives the rows" 1 "$(grep -c "keylint_wasm_scripts_pinned \"\\\$root\"" <<< "$stage_code" || true)"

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

# A passing verdict counts itself in the shell that called it (`judged_*`): the stages report these numbers and the merge stage compares them with
# their tables, so a verdict replaced by `true`, or a call that was dropped, leaves a smaller count. A refusal counts nothing.
counted() { # counted <counter> <function> <args...>: the counter after one call of the function, in a subshell that starts from zero
  local counter=$1
  shift
  ( printf -v "$counter" 0; "$@" > /dev/null 2>&1 || true; printf '%s' "${!counter}" )
}
check "a passing channel verdict counts one" 1 "$(counted judged_config_channels keylint_cargo_config_verdict stable 0 '{}' '{}')"
check "a refused channel verdict counts none" 0 "$(counted judged_config_channels keylint_cargo_config_verdict pinned 101 '{}' '{}')"
check "a planted root that fails with its key counts one" 1 "$(counted judged_config_controls keylint_config_control_verdict alias 1 $'keylint: x\nalias.clippy\t/r' alias.clippy PLANTED_VALUE_MARKER)"
check "the clean root counts one" 1 "$(counted judged_config_controls keylint_config_control_verdict clean 0 '' - PLANTED_VALUE_MARKER)"
check "a planted root that passes counts none" 0 "$(counted judged_config_controls keylint_config_control_verdict alias 0 '' alias.clippy PLANTED_VALUE_MARKER)"
check "a refusal with the exact text counts one" 1 "$(counted judged_refusals keylint_refusal_verdict n2 101 'error[E0725]: x' 'error[E0725]')"
check "an allowed crate that builds counts one" 1 "$(counted judged_refusals keylint_refusal_verdict ok 0 '' OK)"
check "a crate that compiles when it must be refused counts none" 0 "$(counted judged_refusals keylint_refusal_verdict n2 0 '' 'error[E0725]')"
check "a refusal with another text counts none" 0 "$(counted judged_refusals keylint_refusal_verdict n2 101 'error[E0425]: y' 'error[E0725]')"
# The log of one row of the release-clippy stage must end in the release profile (a row that lost its `--release` is not the row it stands for).
release_log=$'    Checking pigeon-core v0.0.0\n    Finished `release` profile [optimized] target(s) in 1.2s'
check "a row that finished the release profile passes" OK "$(verdict keylint_release_row_verdict workspace "$release_log")"
check "a row that finished the dev profile is refused" "REFUSED (did not run over the release profile)" "$(reason_of 'did not run over the release profile' keylint_release_row_verdict workspace "${release_log//release/dev}")"
check "an empty log is refused as a release row" REFUSED "$(verdict keylint_release_row_verdict workspace '')"
check "a release row that passes counts one" 1 "$(counted judged_release_rows keylint_release_row_verdict workspace "$release_log")"
check "a release row that is refused counts none" 0 "$(counted judged_release_rows keylint_release_row_verdict workspace "${release_log//release/dev}")"
# The verbose log of a build run: every compile line starts with the holder's wrapper, and the units the run is for were compiled (a fresh unit prints none).
held_wrapper='/w/tools/guards/keylint/rustc-held.sh '
build_log=$'   Compiling keylint v0.0.0\n     Running `'"$held_wrapper"$'rustc --crate-name keylint_driver --edition=2024 driver/src/main.rs`\n     Running `'"$held_wrapper"$'rustc --crate-name pigeon_keylint --edition=2024 support/src/main.rs`\n     Running `/target/debug/build/x/build-script-build`\n    Finished `dev` profile'
build_verdict() { keylint_build_log_verdict "the held build" "$1" "$held_wrapper" ' --crate-name keylint_driver ' ' --crate-name pigeon_keylint '; }
check "a held build whose compile lines all go through the wrapper passes" OK "$(verdict build_verdict "$build_log")"
check "planted: a unit compiled around the wrapper is refused" "REFUSED (compiled a unit around its holder)" "$(reason_of 'compiled a unit around its holder' build_verdict "$(mutate "$build_log" "\`${held_wrapper}rustc --crate-name pigeon_keylint" '`rustc --crate-name pigeon_keylint')")"
check "planted: a build that never compiled the helper is refused" "REFUSED (did not compile ' --crate-name pigeon_keylint ')" "$(reason_of "did not compile ' --crate-name pigeon_keylint '" build_verdict "$(drop_nth "$build_log" 'crate-name pigeon_keylint' 1)")"
check "planted: a build of fresh units, with no compile line, is refused" "REFUSED (has no compile line)" "$(reason_of 'has no compile line' build_verdict $'       Fresh keylint v0.0.0\n    Finished `dev` profile')"
check "a run without a holder needs only its needles" OK "$(verdict keylint_build_log_verdict "the test build" "$(mutate "$build_log" "$held_wrapper" '/usr/bin/')" '' ' --crate-name keylint_driver ')"
check "a build run that passes counts one" 1 "$(counted judged_builds build_verdict "$build_log")"
check "a build run that is refused counts none" 0 "$(counted judged_builds build_verdict "$(drop_nth "$build_log" 'crate-name pigeon_keylint' 1)")"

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

# The sequence of a run (keylint_sequence, lib.sh) and the marker of a stage, with a stand-in runner so that no stage runs and this script is
# not called again. Each case is its own `bash` that sources a copy of the library and runs the sequence with `child.sh` as the runner of
# every stage: the child sees only the environment the sequence leaves it, as the child process of a justfile recipe does.
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/keylint-selftest.XXXXXX")
trap 'rm -rf "$sandbox"' EXIT
repo_root=$(cd "$here/../../.." && pwd -P)
seq_dir=$sandbox/seq
seq_passes=$seq_dir/keylint-passes
mkdir -p "$seq_dir"
cat > "$seq_dir/child.sh" <<'EOF'
#!/usr/bin/env bash
# One stage, as the sequence runs it: records what the stage can see, then acts by the mode file.
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
printf '%s run=%s requested=%s scope=%s packages=%s result=%s passes=%s\n' "$1" "${KEYLINT_RUN:+set}" "${KEYLINT_REQUESTED-<unset>}" \
  "${KEYLINT_SCOPE-<unset>}" "${KEYLINT_PACKAGES-<unset>}" "${KEYLINT_RESULT-<unset>}" "$(find "$KEYLINT_PASSES" -mindepth 1 | wc -l)" >> "$here/seen"
case $(cat "$here/mode") in
  "red $1") echo "stand-in stage $1 is red" >&2; exit 1 ;;
  forge) if [ -n "${KEYLINT_RESULT:-}" ]; then printf 'ran forged\n' > "$KEYLINT_RESULT"; fi; exit 3 ;;
  *) ;;
esac
EOF
cat > "$seq_dir/driver.sh" <<'EOF'
#!/usr/bin/env bash
# driver.sh <library folder>: the sequence of that library over the child runner.
set -euo pipefail
source "$1/lib.sh"
keylint_child() { bash "$(dirname "${BASH_SOURCE[0]}")/child.sh" "$@"; }
keylint_sequence keylint_child
EOF
seq_go() { # seq_go <mode> <library folder> <env assignment>...: the sequence in its own bash; prints its exit status, leaves output in out and the stages it saw in seen
  local mode=$1 library=$2 code=0
  shift 2
  printf '%s\n' "$mode" > "$seq_dir/mode"
  : > "$seq_dir/seen"
  env -u KEYLINT_STAGES -u KEYLINT_PACKAGES -u KEYLINT_RESULT -u KEYLINT_SCOPE -u KEYLINT_RUN -u KEYLINT_REQUESTED \
    KEYLINT_PASSES="$seq_passes" KEYLINT_ROOT="$repo_root" "$@" bash "$seq_dir/driver.sh" "$library" > "$seq_dir/out" 2>&1 || code=$?
  printf '%s' "$code"
}
seen_stages() { cut -d' ' -f1 "$seq_dir/seen" | paste -sd ' ' -; }
seen_line() { awk -v stage="$1" '$1 == stage { print; exit }' "$seq_dir/seen"; }
out_count() { grep -c -e "$1" "$seq_dir/out" || true; } # out_count <fixed text or pattern>
seq_copy() { rm -rf "$1"; mkdir -p "$1"; keylint_copy_files "$here" "$1" lib && cp "$here/pin.env" "$1/"; } # seq_copy <folder>: the library with every part, and pin.env
result=$seq_dir/result
result_bytes() { cat "$1" && printf x; } # result_bytes <file>: the bytes of the file, its last newline kept, then x
check "an unknown stage is refused with exit 2" 2 "$(seq_go none "$here" KEYLINT_STAGES="selftest nonsense")"
check "the refusal names the unknown stage" 1 "$(out_count "unknown stage 'nonsense'")"
check "an unknown stage runs no stage" "" "$(seen_stages)"
check "a subset run ends PARTIAL with exit 3" 3 "$(seq_go none "$here" KEYLINT_STAGES=selftest)"
check "the PARTIAL line names the stages not run" 1 "$(out_count 'PARTIAL.*toolchain cargo-config build workspace release-clippy audit doctests merge currency')"
check "a subset run runs the stage it asked for" selftest "$(seen_stages)"
check "the stages run in the order of KEYLINT_ALL_STAGES, whatever the order asked" 3 "$(seq_go none "$here" KEYLINT_STAGES="currency selftest build")"
check "the stages asked for ran in run order" "selftest build currency" "$(seen_stages)"
mkdir -p "$seq_passes/old-pass"
printf 'an-earlier-run\n' > "$seq_passes/old-pass/ok"
check "a full run passes" 0 "$(seq_go none "$here")"
check "a full run runs every stage, in order" "$KEYLINT_ALL_STAGES" "$(seen_stages)"
check "a full run says that every stage passed" 1 "$(out_count 'all stages passed')"
check "the first stage sees its token, the stages asked for, no scope, no caller variable and an emptied folder of passes" \
  "selftest run=set requested=$KEYLINT_ALL_STAGES scope=<unset> packages=<unset> result=<unset> passes=0" "$(seen_line selftest)"
: > "$result"
check "a red stage ends the run with its exit 1" 1 "$(seq_go "red build" "$here" KEYLINT_RESULT="$result")"
check "a red stage is the reason of that exit" 1 "$(out_count 'stand-in stage build is red')"
check "a red stage stops the stages after it" "selftest toolchain cargo-config build" "$(seen_stages)"
check "a red stage leaves the result file as the caller made it" x "$(result_bytes "$result")"
check "a subset run with KEYLINT_RESULT still ends PARTIAL with exit 3" 3 "$(seq_go none "$here" KEYLINT_STAGES=selftest KEYLINT_RESULT="$result")"
check "a subset run writes ran and its stages" "ran selftest"$'\n'x "$(result_bytes "$result")"
check "a stage does not see KEYLINT_RESULT" "result=<unset>" "$(seen_line selftest | awk '{ print $6 }')"
check "a full run with KEYLINT_RESULT passes" 0 "$(seq_go none "$here" KEYLINT_RESULT="$result")"
check "a full run writes ran and every stage" "ran $KEYLINT_ALL_STAGES"$'\n'x "$(result_bytes "$result")"
# No child of the sequence sees KEYLINT_RESULT (`export -n`, F2 of FIX BEFORE DONE PS-1395): a stage that wrote the line itself and then
# exited 3 would hand the card tier a forged pass of a subset. Planted: a copy of the library without its `export -n` line, where the
# forgery lands, so the check can go red.
check "lib.sh has one live export -n KEYLINT_RESULT line" 1 "$(grep -c '^  export -n KEYLINT_RESULT$' "$here/lib.sh" || true)"
: > "$result"
check "the forging stage still ends the run with its exit 3" 3 "$(seq_go forge "$here" KEYLINT_STAGES=selftest KEYLINT_RESULT="$result")"
check "a stage of the sequence cannot write KEYLINT_RESULT" x "$(result_bytes "$result")"
seq_copy "$sandbox/forge-planted"
grep -v '^  export -n KEYLINT_RESULT$' "$here/lib.sh" > "$sandbox/forge-planted/lib.sh"
check "planted: without export -n the forging stage ends the run with exit 3 too" 3 "$(seq_go forge "$sandbox/forge-planted" KEYLINT_STAGES=selftest KEYLINT_RESULT="$result")"
check "planted: without export -n a stage forges the result line" "ran forged"$'\n'x "$(result_bytes "$result")"

# P7 (card PS-1396, SL-HOLD-SPEED2 items 6 and 7): a package subset (KEYLINT_PACKAGES, set only by the card tier) is never a pass of the
# lint. It finishes PARTIAL with exit 3 whatever stages ran, also with KEYLINT_RESULT, whose file then holds the line `packages <names,
# sorted, once each>` after the `ran` line; a value that names no package, or a word that is no package name, is refused with exit 2
# before any stage; and no child of the sequence sees the variable, only the normalised list as KEYLINT_SCOPE.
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
check "a package subset of some stages writes its stages and its packages" "ran selftest toolchain cargo-config build workspace release-clippy audit doctests merge"$'\n'"packages pigeon-cli pigeon-sdk"$'\n'x "$(result_bytes "$result")"
: > "$result"
check "a sequence with KEYLINT_PACKAGES and KEYLINT_RESULT ends PARTIAL with exit 3" 3 "$(seq_go none "$here" KEYLINT_STAGES=selftest KEYLINT_PACKAGES="pigeon-sdk pigeon-cli pigeon-sdk" KEYLINT_RESULT="$result")"
check "the sequence writes the stages and the normalised packages" "ran selftest"$'\n'"packages pigeon-cli pigeon-sdk"$'\n'x "$(result_bytes "$result")"
check "a stage sees the normalised packages as its scope and no KEYLINT_PACKAGES" "selftest run=set requested=selftest scope=pigeon-cli pigeon-sdk packages=<unset> result=<unset> passes=0" "$(seen_line selftest)"
check "a scope from outside is not a scope" "scope=<unset>" "$(seq_go none "$here" KEYLINT_STAGES=selftest KEYLINT_SCOPE=pigeon-sdk > /dev/null; seen_line selftest | awk '{ print $4 }')"
for refused in "" " " "--workspace" "pigeon-sdk -p" "pigeon-Sdk" 'pigeon-sdk;true'; do
  : > "$result"
  check "the sequence refuses KEYLINT_PACKAGES='$refused' with exit 2" 2 "$(seq_go none "$here" KEYLINT_STAGES=selftest KEYLINT_PACKAGES="$refused" KEYLINT_RESULT="$result")"
  check "the sequence names KEYLINT_PACKAGES in its refusal of '$refused'" 1 "$(out_count 'keylint: .*KEYLINT_PACKAGES')"
  check "the sequence runs no stage for KEYLINT_PACKAGES='$refused'" "" "$(seen_stages)"
  check "the sequence writes no result for KEYLINT_PACKAGES='$refused'" x "$(result_bytes "$result")"
done
# No child sees KEYLINT_PACKAGES: a stage that saw it would run as a card run. Planted: the library without its export -n line.
check "lib.sh has one live export -n KEYLINT_PACKAGES line" 1 "$(grep -c '^  export -n KEYLINT_PACKAGES$' "$here/lib.sh" || true)"
seq_copy "$sandbox/peek-planted"
grep -v '^  export -n KEYLINT_PACKAGES$' "$here/lib.sh" > "$sandbox/peek-planted/lib.sh"
seq_go none "$sandbox/peek-planted" KEYLINT_STAGES=selftest KEYLINT_PACKAGES=pigeon-sdk > /dev/null
check "planted: without export -n a stage sees KEYLINT_PACKAGES" "packages=pigeon-sdk" "$(seen_line selftest | awk '{ print $5 }')"
check "the same target folder for the driver and its tests is refused before any stage" 1 "$(seq_go none "$here" KEYLINT_TARGET=/t/same KEYLINT_TEST_TARGET=/t/same)"
check "the refusal of the same target folder names it" 1 "$(out_count 'the same folder')"
check "the same target folder runs no stage" "" "$(seen_stages)"
check "a folder of passes outside .../keylint-passes is refused before any stage" 1 "$(seq_go none "$here" KEYLINT_PASSES=/tmp/keylint-elsewhere)"
check "the refusal of the folder of passes names the rule" 1 "$(out_count 'must be an absolute path that ends in /keylint-passes')"
check "a folder of passes outside .../keylint-passes runs no stage" "" "$(seen_stages)"

# The stage of a recipe and its marker (the marker rule, first half): a stage runs only inside a run, files `token TAB stage TAB verdict`,
# and starts without a marker of its own. `stage_probe` runs a text in a bash that sourced the library, outside any run.
stage_probe() { # stage_probe <text>: the library sourced, the text evaluated with `set -euo pipefail`; the passes folder is the sandbox's
  mkdir -p "$seq_passes"
  # shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
  env -u KEYLINT_RUN -u KEYLINT_SCOPE KEYLINT_PASSES="$seq_passes" KEYLINT_ROOT="$repo_root" bash -c 'set -euo pipefail; source "$1/lib.sh"; eval "$2"' _ "$here" "$1"
}
probe_status() { local code=0; stage_probe "$1" > /dev/null 2>&1 || code=$?; printf '%s' "$code"; }
probe_err() { local err; err=$(stage_probe "$1" 2>&1 >/dev/null) || true; printf '%s' "$err"; }
# shellcheck disable=SC2016 # the probe text is for the child bash: nothing may expand here
check "a stage files its token, its name and its verdict" $'tok\tdemo\tok n=2' "$(stage_probe 'keylint_init; KEYLINT_RUN=tok; stage_verdict=" n=2"; keylint_stage_begin demo > /dev/null; keylint_stage_end demo; cat "$passes/stage-demo"')"
check "a stage outside a run is refused" 1 "$(probe_status 'keylint_init; keylint_stage_begin demo')"
check "the refusal outside a run says so" 1 "$(grep -c 'runs inside a run' <<< "$(probe_err 'keylint_init; keylint_stage_begin demo')" || true)"
check "a stage whose passes folder is missing is refused" 1 "$(probe_status 'keylint_init; KEYLINT_RUN=tok; passes=/nonexistent/keylint-passes; keylint_stage_begin demo')"
# shellcheck disable=SC2016 # the probe text is for the child bash: nothing may expand here
check "a stage starts without the marker of an earlier try" "no marker" "$(stage_probe 'keylint_init; KEYLINT_RUN=tok; mkdir -p "$passes"; printf old > "$passes/stage-demo"; keylint_stage_begin demo > /dev/null; if [ -e "$passes/stage-demo" ]; then echo marker; else echo "no marker"; fi')"
check "a name that is no stage is refused with exit 2" 2 "$(probe_status 'keylint_stage nonsense')"
check "the refusal names the stages that exist" 1 "$(grep -c "'nonsense' is no stage (known: $KEYLINT_ALL_STAGES)" <<< "$(probe_err 'keylint_stage nonsense')" || true)"
check "a known stage outside a run is refused before it runs" 1 "$(probe_status 'keylint_stage merge')"
# The outcome rule of the build: a file the stage did not build in this run (not newer than the marker written before the clean) is refused.
built_dir=$sandbox/built
mkdir -p "$built_dir"
touch -d @2000 "$built_dir/marker"
touch -d @3000 "$built_dir/new"
touch -d @1000 "$built_dir/old"
touch -d @2000 "$built_dir/same"
check "a file newer than the marker was built in this run" OK "$(verdict keylint_built_since "$built_dir/marker" "$built_dir/new")"
check "a file older than the marker is refused" REFUSED "$(verdict keylint_built_since "$built_dir/marker" "$built_dir/new" "$built_dir/old")"
check "a file as old as the marker is refused" REFUSED "$(verdict keylint_built_since "$built_dir/marker" "$built_dir/same")"
check "a missing file is refused" REFUSED "$(verdict keylint_built_since "$built_dir/marker" "$built_dir/absent")"
# Every stage is a recipe of the justfile and a function of the library, and `guards-keylint` is the sequence over the recipes.
justfile=$repo_root/justfile
has_function() { declare -F "$1" > /dev/null; }
for name in $KEYLINT_ALL_STAGES; do
  check "the justfile has the recipe keylint-$name" 1 "$(grep -cxF "keylint-$name: (_keylint-stage \"$name\")" "$justfile" || true)"
  check "the library has the stage function of $name" OK "$(verdict has_function "keylint_stage_${name//-/_}")"
done
check "the justfile has no other keylint stage recipe" "$(wc -w <<< "$KEYLINT_ALL_STAGES")" "$(grep -c '^keylint-[a-z-]*:' "$justfile" || true)"
check "guards-keylint is the sequence over the stage recipes" 1 "$(grep -cxF '    keylint_sequence keylint_just_stage' "$justfile" || true)"
# The two recipes that run the stages are pinned to their reviewed text: `set -euo pipefail`, the library, the call. A recipe without `set -e` or a call
# after `||` would file the marker of a red stage (`keylint_stage` refuses both, below).
recipe_text() { awk -v header="$1" 'index($0, header) == 1 { found = 1 } found && /^$/ { exit } found { print }' "$justfile"; } # recipe_text <header>: the recipe from its header to the next blank line
check "the recipe guards-keylint is its reviewed text" $'guards-keylint:\n    #!/usr/bin/env bash\n    set -euo pipefail\n    source tools/guards/keylint/lib.sh\n    keylint_sequence keylint_just_stage' "$(recipe_text 'guards-keylint:')"
check "the recipe _keylint-stage is its reviewed text" $'_keylint-stage stage:\n    #!/usr/bin/env bash\n    set -euo pipefail\n    source tools/guards/keylint/lib.sh\n    keylint_stage {{stage}}' "$(recipe_text '_keylint-stage stage:')"
# keylint_stage in a recipe-like bash over a stage function of our own: the exit status and whether the marker of the stage was filed.
stage_run() { # stage_run <shell options> <stage function body> <call> [library folder]: prints "<exit status> marker|no-marker"
  local code=0
  rm -rf "$seq_passes"
  mkdir -p "$seq_passes"
  # shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
  KEYLINT_PASSES=$seq_passes KEYLINT_ROOT=$repo_root bash -c 'source "$1/lib.sh"; eval "keylint_stage_merge() { $3; }"; KEYLINT_RUN=tok; eval "$2"; eval "$4"' _ "${4:-$here}" "$1" "$2" "$3" > /dev/null 2>&1 || code=$?
  if [ -e "$seq_passes/stage-merge" ]; then printf '%s marker' "$code"; else printf '%s no-marker' "$code"; fi
}
check "a green stage under set -euo pipefail files its marker" "0 marker" "$(stage_run 'set -euo pipefail' ':' 'keylint_stage merge')"
check "a red stage under set -euo pipefail ends the recipe and files no marker" "1 no-marker" "$(stage_run 'set -euo pipefail' 'false' 'keylint_stage merge')"
check "a stage under a shell without errexit is refused and files no marker" "2 no-marker" "$(stage_run 'set -uo pipefail' 'false' 'keylint_stage merge')"
check "a stage under a shell without pipefail is refused and files no marker" "2 no-marker" "$(stage_run 'set -eu' 'false' 'keylint_stage merge')"
check "a stage called after || is refused and files no marker" "0 no-marker" "$(stage_run 'set -euo pipefail' 'false' 'keylint_stage merge || true')"
check "a stage called after && is refused and files no marker" "2 no-marker" "$(stage_run 'set -euo pipefail' 'false' 'keylint_stage merge && true')"
check "a stage called in an if is refused and files no marker" "0 no-marker" "$(stage_run 'set -euo pipefail' 'false' 'if keylint_stage merge; then :; fi')"
check "a stage called after ! is refused and files no marker" "0 no-marker" "$(stage_run 'set -euo pipefail' 'false' '! keylint_stage merge')"
check "a stage called in a group after || is refused and files no marker" "0 no-marker" "$(stage_run 'set -euo pipefail' 'false' '{ keylint_stage merge; } || true')"
check "the refusal of an ignored errexit says so" 1 "$(grep -c 'is called where errexit is ignored' <<< "$(stage_probe 'keylint_stage merge || true' 2>&1)" || true)"
# Planted: the library without the probe of the context, where `keylint_stage merge || true` files the marker of a red stage.
seq_copy "$sandbox/stage-planted"
stage_planted_text=$(< "$sandbox/stage-planted/lib-stages.sh")
printf '%s\n' "$(mutate "$stage_planted_text" "    probe=\$(trap 'exit 0' ERR; set -e; false; echo ignored);" '    probe=;')" > "$sandbox/stage-planted/lib-stages.sh"
check "planted: without the probe a red stage called after || files its marker" "0 marker" "$(stage_run 'set -euo pipefail' 'false' 'keylint_stage merge || true' "$sandbox/stage-planted")"
check "planted: without the probe the same stage called plainly still ends the recipe" "1 no-marker" "$(stage_run 'set -euo pipefail' 'false' 'keylint_stage merge' "$sandbox/stage-planted")"

# The marker rule, second half (keylint_merge_stages): the stages before the merge filed their markers of this run, and a stage with planted
# controls counted what it judged against the rows of its table. The merge reads results only.
merge_dir=$sandbox/merge-stages
fresh_marks() { rm -rf "$merge_dir"; mkdir -p "$merge_dir"; }
marker() { printf '%s\t%s\t%s\n' "${4:-tok}" "$2" "${3-ok}" > "$1/stage-$2"; } # marker <folder> <stage> [verdict] [token]
stages_verdict() { ( passes=$2; KEYLINT_RUN=tok; KEYLINT_REQUESTED=$1; keylint_merge_stages ); } # stages_verdict <requested> <folder>
stages_counted() { ( passes=$2; KEYLINT_RUN=tok; KEYLINT_REQUESTED=$1; keylint_merge_stages 2> /dev/null; printf '%s' "$merge_stages" ); }
fresh_marks
marker "$merge_dir" selftest
marker "$merge_dir" toolchain
check "every requested stage with its marker passes the marker rule" OK "$(verdict stages_verdict "selftest toolchain merge" "$merge_dir")"
check "the marker rule counts the stages it read" 2 "$(stages_counted "selftest toolchain merge" "$merge_dir")"
check "a stage that was not asked for needs no marker" OK "$(verdict stages_verdict "selftest merge" "$merge_dir")"
check "a stage after the merge needs no marker" OK "$(verdict stages_verdict "selftest toolchain currency merge" "$merge_dir")"
check "a run of the merge alone has nothing to read" 0 "$(stages_counted "merge" "$merge_dir")"
check "an empty request is refused" "REFUSED (KEYLINT_REQUESTED is empty)" "$(reason_of 'KEYLINT_REQUESTED is empty' stages_verdict "" "$merge_dir")"
rm "$merge_dir/stage-toolchain"
check "a stage without a marker is refused" "REFUSED (stage toolchain did not report)" "$(reason_of 'stage toolchain did not report' stages_verdict "selftest toolchain merge" "$merge_dir")"
marker "$merge_dir" toolchain ok an-earlier-run
check "a marker of another run is refused" "REFUSED (is not the marker of this run)" "$(reason_of 'is not the marker of this run' stages_verdict "selftest toolchain merge" "$merge_dir")"
marker "$merge_dir" toolchain ""
check "a marker without a verdict is refused" "REFUSED (is not the marker of this run)" "$(reason_of 'is not the marker of this run' stages_verdict "selftest toolchain merge" "$merge_dir")"
printf 'tok\tselftest\tok\n' > "$merge_dir/stage-toolchain"
check "a marker that names another stage is refused" "REFUSED (is not the marker of this run)" "$(reason_of 'is not the marker of this run' stages_verdict "selftest toolchain merge" "$merge_dir")"
check "a stage without planted controls has no count" "" "$(keylint_expected_count audit "$here")"
check "the root of the cargo-config stage has its two channels" 1 "$(grep -c '^root-config-channels 2$' <<< "$(keylint_expected_count cargo-config "$here")" || true)"
check "the build stage has its three build runs" 1 "$(grep -c '^build-runs 3$' <<< "$(keylint_expected_count build "$here")" || true)"
check "the release-clippy stage has its two release rows" 1 "$(grep -c '^release-rows 2$' <<< "$(keylint_expected_count release-clippy "$here")" || true)"
counts_text() { awk -v skip="${2:-}" -v fewer="${3:-}" '$1 != skip { n = $2; if ($1 == fewer) n = $2 - 1; printf " %s=%s", $1, n }' <<< "$1"; } # counts_text <counts> [key to leave out] [key to count one fewer]
for stage in cargo-config build release-clippy; do
  counts=$(keylint_expected_count "$stage" "$here")
  fresh_marks
  marker "$merge_dir" "$stage" "ok$(counts_text "$counts")"
  check "the stage $stage with the counts of its tables passes" OK "$(verdict stages_verdict "$stage merge" "$merge_dir")"
  while read -r key want; do
    check "the count $key of the stage $stage is not zero" OK "$(verdict test "$want" -gt 0)"
    marker "$merge_dir" "$stage" "ok$(counts_text "$counts" '' "$key")"
    check "the stage $stage with one $key fewer than its table is refused" "REFUSED (judged $((want - 1)) $key, its table has $want)" "$(reason_of "judged $((want - 1)) $key, its table has $want" stages_verdict "$stage merge" "$merge_dir")"
    marker "$merge_dir" "$stage" "ok$(counts_text "$counts" "$key")"
    check "the stage $stage without a count of $key is refused" "REFUSED (judged no $key, its table has $want)" "$(reason_of "judged no $key, its table has $want" stages_verdict "$stage merge" "$merge_dir")"
  done <<< "$counts"
done

# The plan of the merge and its controls over planted trees (fixtures/merge): a duplicated tuple, a pass that ran as another tuple and a
# pass of an earlier run each turn their tree red with their own message, and the tuple comparison inverted lets the wrong tuple through.
# The `units` controls run the helper and belong to the merge stage of a real run. Planted: a step that accepts everything.
merge_controls_run() { # merge_controls_run <mode> [text evaluated before the controls]: the controls in a subshell after keylint_init; prints the number judged
  ( KEYLINT_PASSES=$seq_passes KEYLINT_ROOT=$repo_root; export KEYLINT_PASSES KEYLINT_ROOT; unset KEYLINT_SCOPE; keylint_init; KEYLINT_RUN=tok; eval "${2:-:}"; keylint_merge_controls "$1" || exit 1; printf 'controls=%s' "$merge_controls" )
}
check "the plan controls of the merge all turn their tree as planted" "controls=7" "$(merge_controls_run plan 2> /dev/null)"
check "planted: a plan check that accepts a duplicated tuple fails the controls" "REFUSED (a duplicated tuple fails the plan)" "$(reason_of 'a duplicated tuple fails the plan' merge_controls_run plan 'keylint_plan_duplicates() { return 0; }')"
check "planted: a plan check that accepts another tuple fails the controls" "REFUSED (a pass that ran as another tuple fails)" "$(reason_of 'a pass that ran as another tuple fails' merge_controls_run plan 'keylint_merge_plan() { return 0; }')"
check "planted: a plan check that never accepts fails the good tree" "REFUSED (the good tree has no duplicate)" "$(reason_of 'the good tree has no duplicate' merge_controls_run plan 'keylint_plan_duplicates() { return 1; }')"
# The controls of the merge judge their own number (`keylint_merge_controls_expected`), and the merge compares the mode it ran.
check "the plan controls judge the number of their mode" "controls=$(keylint_merge_controls_expected plan)" "$(merge_controls_run plan 2> /dev/null)"
check "planted: a control that stopped running is refused as a smaller count" "REFUSED (judged 7, the mode plan has 8)" "$(reason_of 'judged 7, the mode plan has 8' merge_controls_run plan 'keylint_merge_controls_expected() { echo 8; }')"
check "the modes of the controls add up to the whole" "$(keylint_merge_controls_expected all)" "$(($(keylint_merge_controls_expected plan) + $(keylint_merge_controls_expected units)))"
check "an unknown mode of the controls is refused" REFUSED "$(verdict keylint_merge_controls_expected nonsense)"
merge_with_controls() { # merge_with_controls <body of keylint_merge_controls>: the merge stage over a stand-in for its controls, up to the comparison of their count
  ( KEYLINT_PASSES=$seq_passes KEYLINT_ROOT=$repo_root; export KEYLINT_PASSES KEYLINT_ROOT; unset KEYLINT_SCOPE; keylint_init; KEYLINT_RUN=tok; KEYLINT_REQUESTED="workspace merge"; keylint_merge_stages() { return 0; }; eval "keylint_merge_controls() { $1; }"; keylint_merge )
}
check "planted: a merge that runs only the plan controls is refused" "REFUSED (the controls judged 7, the merge runs 12)" "$(reason_of 'the controls judged 7, the merge runs 12' merge_with_controls 'merge_controls=7')"
check "a control of the merge is replaced by one that judges nothing: the count stays" "REFUSED (the controls judged 0, the merge runs 12)" "$(reason_of 'the controls judged 0, the merge runs 12' merge_with_controls 'merge_controls=0')"
check "a control whose anchor moved is refused, not run unmutated" "REFUSED (is in keylint_merge_plan 0 times, not once)" "$(reason_of 'is in keylint_merge_plan 0 times, not once' keylint_merge_mutant keylint_merge_plan 'no such anchor in the function' x)"
check "a control whose anchor is twice in the function is refused" "REFUSED (times, not once)" "$(reason_of 'times, not once' keylint_merge_mutant keylint_merge_plan 'problems=1;' x)"

# The rows of passes.tsv are validated (`keylint_plan_row`): a row that no run reads, a gate cell that is missing, an ignored feature cell or
# an empty cell that the tab IFS collapses would otherwise stay green on every check. Every real row is valid, and each planted row is refused
# naming itself and its reason.
plan_good=$'release-node-alone\trelease-alone\thost\trelease\tdefault\t-p pigeon-node\tpigeon-node'
check "the planted-row baseline is valid" OK "$(verdict keylint_plan_row "$plan_good")"
check "every row of passes.tsv is valid" 0 "$(keylint_table_rows "$here/passes.tsv" | while IFS= read -r row; do keylint_plan_row "$row" < /dev/null > /dev/null 2>&1 || echo "$row"; done | grep -c . || true)"
plan_bad() { # plan_bad <expected reason> <row>: the row is refused for that reason, naming the row
  check "planted row: ${1}: ${2:0:60}" "REFUSED ($1)" "$(reason_of "$1" keylint_plan_row "$2")"
}
plan_bad "has not seven non-empty fields" $'release-node-alone\trelease-alone\thost\trelease\tdefault\t-p pigeon-node'
plan_bad "has not seven non-empty fields" $'release-node-alone\trelease-alone\thost\trelease\tdefault\t-p pigeon-node\tpigeon-node\textra'
plan_bad "has not seven non-empty fields" $'release-node-alone\trelease-alone\thost\t\tdefault\t-p pigeon-node\tpigeon-node'
plan_bad "has not seven non-empty fields" $'release-node-alone\trelease-alone\thost\trelease\tdefault\t-p pigeon-node\t'
plan_bad "the name is not lowercase words" $'Release_Node\trelease-alone\thost\trelease\tdefault\t-p pigeon-node\tpigeon-node'
plan_bad "the kind 'other'" $'release-node-alone\tother\thost\trelease\tdefault\t-p pigeon-node\tpigeon-node'
plan_bad "the triple 'x86_64'" $'release-node-alone\trelease-alone\tx86_64\trelease\tdefault\t-p pigeon-node\tpigeon-node'
plan_bad "the profile 'Release'" $'release-node-alone\trelease-alone\thost\tRelease\tdefault\t-p pigeon-node\tpigeon-node'
plan_bad "the features 'none'" $'release-node-alone\trelease-alone\thost\trelease\tnone\t-p pigeon-node\tpigeon-node'
plan_bad "the gate 'node'" $'release-node-alone\trelease-alone\thost\trelease\tdefault\t-p pigeon-node\tnode'
plan_bad "a release-alone row is host, release, default" $'release-node-alone\trelease-alone\thost\trelease\tall\t-p pigeon-node\tpigeon-node'
plan_bad "a release-alone row is host, release, default" $'release-node-alone\trelease-alone\thost\tdev\tdefault\t-p pigeon-node\tpigeon-node'
plan_bad "a release-alone row is host, release, default" $'release-node-alone\trelease-alone\thost\trelease\tdefault\t-p pigeon-node\tpigeon-cli'
plan_bad "a release-alone row is host, release, default" $'release-node-alone\trelease-alone\thost\trelease\tdefault\t-p pigeon-node -p pigeon-cli\tpigeon-node'
plan_bad "a workspace pass is host" $'workspace-all\tworkspace\thost\tdev\tall\t--workspace --lib\t-'
plan_bad "a workspace pass is host" $'workspace-all\tworkspace\thost\tdev\tall\t--workspace --all-targets\tpigeon-node'
plan_bad "a workspace pass is host" $'workspace-all\tworkspace\twasm32-unknown-unknown\tdev\tall\t--workspace --all-targets\t-'
plan_bad "the wasm run of the platform is wasm32-unknown-unknown" $'wasm-platform\twasm-platform\twasm32-unknown-unknown\trelease\tall\t-p pigeon-platform --all-targets\tpigeon-platform'
plan_bad "the wasm run of the platform is wasm32-unknown-unknown" $'wasm-platform\twasm-platform\twasm32-unknown-unknown\tdev\tall\t-p pigeon-platform --all-targets\t-'
# keylint_plan over copies of the tables: each table is read with its status, and a member plan that fails or has no member is refused.
passes_text=$(cat "$here/passes.tsv")
merge_metadata=$here/fixtures/merge/metadata.json
printf '%s\n' '{"workspace_members":["pigeon-none 0.0.0 (path+file:///n)"],"packages":[{"id":"pigeon-none 0.0.0 (path+file:///n)","name":"pigeon-none","manifest_path":"/n/Cargo.toml","features":{},"targets":[{"kind":["custom-build"],"src_path":"/n/build.rs","test":false}]}]}' > "$sandbox/metadata-without-members.json"
plan_run() { # plan_run <passes.tsv text> <metadata file>: keylint_plan over a copy of the tables whose passes.tsv is that text; its plan on stdout, its refusal on stderr
  local tables=$sandbox/plan-tables
  rm -rf "$tables"
  mkdir -p "$tables"
  printf '%s\n' "$1" > "$tables/passes.tsv"
  cp "$here/macro-origin-runs.tsv" "$tables/"
  ( KEYLINT_PASSES=$seq_passes KEYLINT_ROOT=$repo_root; export KEYLINT_PASSES KEYLINT_ROOT; unset KEYLINT_SCOPE; keylint_init; plan_in "$tables" "$2" )
}
plan_in() { local here=$1; shift; keylint_plan "$@"; } # plan_in <tables folder> <metadata file>: keylint_plan reads the tables of `here`, which is its caller's local
check "the plan of the real tables lists a pass per row" 12 "$(plan_run "$passes_text" "$merge_metadata" | grep -c . || true)"
check "a passes.tsv row without its gate cell is refused by the plan, naming the row" "REFUSED (passes.tsv row 'release-node-alone' is not valid)" "$(reason_of "passes.tsv row 'release-node-alone' is not valid" plan_run "$(mutate "$passes_text" $'-p pigeon-node\tpigeon-node' '-p pigeon-node')" "$merge_metadata")"
check "a passes.tsv without a row is refused" "REFUSED (has no row)" "$(reason_of 'has no row' plan_run '# nothing' "$merge_metadata")"
check "a member plan that fails is refused" "REFUSED (the plan of the member-alone rows failed)" "$(reason_of 'the plan of the member-alone rows failed' plan_run "$passes_text" "$sandbox/no-such-metadata.json")"
check "a member plan with no member is refused" "REFUSED (no member to check)" "$(reason_of 'no member to check' plan_run "$passes_text" "$sandbox/metadata-without-members.json")"

# What the stages report is what their verdicts judged. Each check below runs over stand-ins of its cargo runs, which answer as the table of the
# check says, and reports the numbers of its verdicts; planted: a verdict replaced by one that accepts everything counts nothing, so the report
# is zero, which the merge stage refuses (the counts above).
stage_report() { # stage_report <stand-ins> <check function>: the report the check adds to its stage (`stage_verdict`) over the stand-ins; FAILED when it fails
  ( KEYLINT_PASSES=$seq_passes KEYLINT_ROOT=$repo_root; export KEYLINT_PASSES KEYLINT_ROOT; unset KEYLINT_SCOPE; keylint_init; stage_verdict=; eval "$1"; "$2" > /dev/null 2>&1 || { printf FAILED; exit 0; }; printf '%s' "$stage_verdict" )
}
stand_in_config() { # the clean root passes, every planted root fails naming its key: the row is the one whose root and hostile variable the run has
  local name root hostile key variable value fallback=
  while IFS=$'\t' read -r name root hostile key; do
    [[ $1 == */"$root" ]] || continue
    if [ "$hostile" = - ]; then
      fallback=$key
      continue
    fi
    variable=${hostile%%=*}
    value=${hostile#*=}
    # shellcheck disable=SC2053 # the value of the row is a glob on purpose: @SCRATCH@ stands for the temporary folder
    if [[ ${!variable-} == ${value//@SCRATCH@/*} ]]; then
      echo "$key" >&2
      return 1
    fi
  done < <(grep -v '^#' "$here/fixtures/cargo-config/cases.tsv")
  [ "$fallback" != - ] || return 0
  echo "$fallback" >&2
  return 1
}
stand_in_held_cargo() { # answers as the row of the planted crate says: the expected text and exit 101, or success for OK; the case is in the target folder
  local name=${3##*/target-} expected
  name=${name%-build}
  name=${name%-clippy}
  expected=$(awk -F'\t' -v name="$name" '$1 == name { print $6 }' "$here/fixtures/unstable-features/cases.tsv")
  [ "$expected" != OK ] || return 0
  echo "$expected"
  return 101
}
stand_in_held_stable_clippy() { # the exact refusal of the cell
  local name=${1##*/cell-}
  awk -F'\t' -v name="$name" '$1 == name { print $8 }' "$here/fixtures/stable-canary/cells.tsv"
  return 101
}
table_count() { keylint_expected_count "$1" "$here" | awk -v key="$2" '$1 == key { print $2 }'; } # table_count <stage> <key>: the count of the table
config_stand_ins='check_cargo_config() { stand_in_config "$@"; }'
crate_stand_ins='rustc() { echo "host: x86_64-unknown-linux-gnu"; }; held_cargo() { stand_in_held_cargo "$@"; }'
canary_stand_ins='rustc() { echo "host: x86_64-unknown-linux-gnu"; }; held_stable_clippy() { stand_in_held_stable_clippy "$@"; }; canary_plain_clippy() { echo open; }'
check "the cargo-config stage reports the rows of its table" " planted-cargo-configurations=$(table_count cargo-config planted-cargo-configurations)" "$(stage_report "$config_stand_ins" check_cargo_config_controls)"
check "planted: a configuration verdict that accepts everything reports none" " planted-cargo-configurations=0" "$(stage_report "$config_stand_ins; keylint_config_control_verdict() { return 0; }" check_cargo_config_controls)"
check "the build stage reports the planted-crate runs of its table" " planted-crate-runs=$(table_count build planted-crate-runs)" "$(stage_report "$crate_stand_ins" check_unstable_features)"
check "planted: a refusal verdict that accepts everything reports none" " planted-crate-runs=0" "$(stage_report "$crate_stand_ins; keylint_refusal_verdict() { return 0; }" check_unstable_features)"
check "the release-clippy stage reports the verdicts of its canary" " canary-verdicts=$(table_count release-clippy canary-verdicts)" "$(stage_report "$canary_stand_ins" check_stable_canary)"
check "planted: a canary verdict that accepts everything reports none" " canary-verdicts=0" "$(stage_report "$canary_stand_ins; keylint_refusal_verdict() { return 0; }" check_stable_canary)"

# The parts of the library (the size rule of code-style.md; SL-HOLD-1406 items 3 to 6 of PS-1407, canonical form of PS-1406). lib.sh is an
# entry and the parts that its literal source lines name (keylint_files). A part is judged before anything of it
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
PARTS_NAMES_LIB='^(keylint_[a-z0-9_]+|nightly_cargo|held_cargo|held_stable_clippy|canary_plain_clippy|cargo_config_get|check_[a-z0-9_]+|product_run|run_selected|require_selected_members|unit_graph|subset_parity)$'
parts_judge() { # parts_judge <folder> <work dir>: prints the first reason a part of the folder is not a canonical part and fails; silent and 0 when every part is
  local folder=$1 work=$2 files file part idx=0 status names='' stub other count err lines
  rm -rf "$work"
  mkdir -p "$work"
  files=$(keylint_files "$folder" lib 2> "$work/files.err") || { echo "lib: $(head -c 300 "$work/files.err")"; return 1; }
  count=$(grep -c '^source ' "$folder/lib.sh" || true)
  lines=$(grep -c . <<< "$files")
  if [ "$count" -ne "$((lines - 1))" ]; then
    echo "lib.sh has $count source lines, not one literal line per part ($((lines - 1)))"
    return 1
  fi
  for part in "$folder"/lib-*.sh; do
    [ -e "$part" ] || continue
    grep -qxF "$(basename "$part")" <<< "$files" || { echo "$(basename "$part") is on disk but no literal source line of lib.sh names it"; return 1; }
  done
  # The names of the entry: lib.sh sourced with every part replaced by an empty file.
  stub=$work/stub
  mkdir -p "$stub"
  cp "$folder/lib.sh" "$stub/lib.sh"
  for file in $files; do [ "$file" = lib.sh ] || : > "$stub/$file"; done
  parts_reprint "$stub/lib.sh" "$work/entry-lib" || { echo "lib.sh does not source quietly with empty parts: $(head -c 200 "$work/entry-lib/source.out")"; return 1; }
  names=$(cat "$work/entry-lib/names")$'\n'
  for file in $files; do
    [ "$file" != lib.sh ] || continue
    idx=$((idx + 1))
    other=$work/p$idx
    status=0
    parts_static "$folder/$file" "$other" "$PARTS_NAMES_LIB" || status=$?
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
  done
  err=$(grep -v '^$' <<< "$names" | sort | uniq -d || true)
  [ -z "$err" ] || { echo "a name is defined by two files of the keylint guard: ${err%%$'\n'*}"; return 1; }
}
# parts_tree <dir>: a copy of the library, with every part its source lines name, in a fresh folder
parts_tree() { rm -rf "$1"; mkdir -p "$1"; keylint_copy_files "$here" "$1" lib; }
parts_tree "$sandbox/parts-real"
check "every part of lib.sh is a canonical part, defined once" "" "$(parts_judge "$sandbox/parts-real" "$sandbox/parts-work" || true)"
check "lib.sh names its eight parts (toolchain, verdicts, holders, planted, stable, passes, merge, stages)" 9 "$(keylint_files "$here" lib | grep -c . || true)"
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
plant_source_without_guard() { local text needle='lib-holders.sh" || return 1'; text=$(< "$1"); printf '%s\n' "${text/"$needle"/'lib-holders.sh"'}" > "$1"; }
# shellcheck disable=SC2016 # the planted text is literal part text, `$` must not expand
plant_part_a_second_time() { printf 'source "$KEYLINT_LIB_DIR/lib-holders.sh" || return 1\n' >> "$1"; }
plant_empty_part() { : > "$1"; }
planted_part() { # planted_part <name> <file in the tree> <plant function> <reason text>
  parts_tree "$sandbox/parts-plant"
  "$3" "$sandbox/parts-plant/$2"
  local reason
  reason=$(parts_judge "$sandbox/parts-plant" "$sandbox/parts-work" || true)
  if [ -z "$reason" ]; then printf 'NOT caught'; elif [[ $reason == *"$4"* ]]; then printf 'REFUSED (%s)' "$4"; else printf 'REFUSED (another reason: %s)' "$reason"; fi
}
check "planted: an extra command at top level of a part" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-toolchain.sh plant_extra_line 'a line outside the allowlist')"
check "planted: an integer attribute declared by a part" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-holders.sh plant_integer 'a line outside the allowlist')"
check "planted: a redirection after a body closed by ': }' hides top-level code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-planted.sh plant_hidden_redirection 'a line outside the allowlist')"
check "planted: a comment led by a vertical tab runs code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-verdicts.sh plant_vertical_tab 'a line outside the allowlist')"
check "planted: a comment led by a form feed runs code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-verdicts.sh plant_form_feed 'a line outside the allowlist')"
check "planted: a comment led by a carriage return runs code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-stable.sh plant_carriage_return 'a line outside the allowlist')"
check "planted: an exec that writes the reprint of the part itself" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-passes.sh plant_exec_payload 'a line outside the allowlist')"
check "planted: a function that shadows a command of the measuring shell" "REFUSED (function name outside the allowlist)" "$(planted_part x lib-stable.sh plant_shadowing_function 'function name outside the allowlist')"
check "planted: a function closed with a redirection hides top-level code" "REFUSED (a line outside the allowlist)" "$(planted_part x lib-toolchain.sh plant_close_with_redirection 'a line outside the allowlist')"
check "planted: a NUL byte before code on a declare line" "REFUSED (holds a NUL byte)" "$(planted_part x lib-holders.sh plant_nul_byte 'holds a NUL byte')"
check "planted: a name defined by the entry and by a part" "REFUSED (a name is defined by two files)" "$(planted_part x lib.sh plant_second_definition 'a name is defined by two files')"
check "planted: a part that is not its own reprint" "REFUSED (is not its own bash reprint)" "$(planted_part x lib-verdicts.sh plant_unreprinted_blank 'is not its own bash reprint')"
check "planted: a part on disk that no source line names" "REFUSED (is on disk but no literal source line)" "$(planted_part x lib-toolchain.sh plant_unlisted_part 'is on disk but no literal source line')"
check "planted: a source line without its failure branch" "REFUSED (source lines, not one literal line per part)" "$(planted_part x lib.sh plant_source_without_guard 'source lines, not one literal line per part')"
check "planted: a part sourced twice" "REFUSED (sources lib-holders.sh twice)" "$(planted_part x lib.sh plant_part_a_second_time 'sources lib-holders.sh twice')"
check "planted: an empty part" "REFUSED (missing or empty)" "$(planted_part x lib-verdicts.sh plant_empty_part 'missing or empty')"
# A missing part fails closed: sourcing lib.sh fails and names it.
named_in() { # named_in <file name> <command...>: OK when the output of the command names the file
  local file=$1
  shift
  if [ "$("$@" 2>&1 | grep -c -F -- "$file" || true)" -ge 1 ]; then printf OK; else printf 'NOT NAMED'; fi
}
for file in $(keylint_files "$here" lib); do
  [ "$file" != lib.sh ] || continue
  rm -rf "$sandbox/missing"
  mkdir "$sandbox/missing"
  keylint_copy_files "$here" "$sandbox/missing" lib
  rm "$sandbox/missing/$file"
  # shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
  check "lib.sh without $file does not source" 3 "$(exit_of bash -c 'source "$1" || exit 3' _ "$sandbox/missing/lib.sh")"
  # shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
  check "lib.sh without $file names it" OK "$(named_in "$file" bash -c 'source "$1"; exit 0' _ "$sandbox/missing/lib.sh")"
done


# Pipes into a grep that stops at its first match (PS-965; the reason is in lib.sh above
# keylint_quiet_grep_scripts). Two parts: a deterministic control that every refusal of lib.sh survives a
# text of 1 MiB with the match first (no statistics: the writer cannot finish while the pipe holds 64 KiB,
# so under a quiet grep it always dies of SIGPIPE), and the scan that keeps the shape out of tools/.
# The long text is many short lines: the code paths read lines, and a function body can hold it.
long_tail=$(awk 'BEGIN { for (line = 0; line < 22000; line++) print "true # tail line of the long text, not a keylint row" }')
check "the long tail is at least 1 MiB" OK "$(verdict test "${#long_tail}" -ge 1048576)"
padded() { printf '%s\n%s\n' "$1" "$long_tail"; } # padded <text>: the text first, the long tail after it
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
check "the expected text first in a long planted-crate output is accepted" OK "$(verdict keylint_refusal_verdict planted 1 "$(padded 'the expected text')" 'the expected text')"
check "the key first in a long planted-configuration output is accepted" OK "$(verdict keylint_config_control_verdict planted 1 "$(padded build.rustflags)" build.rustflags PLANTED_VALUE_MARKER)"

# Refusals whose match sits before the tail (a fail-open site if the match is lost): the site's OWN reason.
check "a_printed_marker_before_a_long_tail is refused for the printed value" "REFUSED (printed a value)" "$(reason_of 'printed a value' keylint_config_control_verdict planted 1 "$(padded PLANTED_VALUE_MARKER)"$'\nbuild.rustflags' build.rustflags PLANTED_VALUE_MARKER)"
comment_tail=$(awk 'BEGIN { for (line = 0; line < 22000; line++) print "    # tail line of the long text, not a recipe line" }')
members_rows=$(keylint_macro_runs_expected "product:"$'\n    bash tools/dev/product-member-check.sh\n    bash tools/dev/product-artifact-check.sh build -p pigeon-node\n'"$comment_tail"$'\n\nwasm:\n    bash tools/dev/wasm/wasm-test.sh' "$wasm_text") || true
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
scripts_listed=$(keylint_quiet_grep_scripts "$repo_root")
for script in tools/guards/keylint/lib.sh tools/guards/keylint/lib-merge.sh tools/guards/keylint/lib-stages.sh tools/dev/clippy-conf-dir-selftest.sh tools/dev/wasm/image.sh; do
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
