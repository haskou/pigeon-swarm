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
check "a subset run names what it skipped" "toolchain workspace release-clippy audit doctests" "$(keylint_skipped_stages "selftest build currency")"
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

# run.sh itself, with a stand-in selftest so the stage does not call this script again: an unknown stage
# runs nothing and fails with exit 2, a subset ends PARTIAL with exit 3.
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/keylint-selftest.XXXXXX")
trap 'rm -rf "$sandbox"' EXIT
cp "$here/run.sh" "$here/lib.sh" "$here/pin.env" "$sandbox/"
printf '#!/usr/bin/env bash\necho stand-in selftest ran\n' > "$sandbox/selftest.sh"
exit_of() { local code=0; "$@" > /dev/null 2>&1 || code=$?; printf '%s' "$code"; }
check "run.sh refuses an unknown stage with exit 2" 2 "$(exit_of env KEYLINT_STAGES="selftest nonsense" bash "$sandbox/run.sh")"
check "run.sh ends a subset run PARTIAL with exit 3" 3 "$(exit_of env KEYLINT_STAGES="selftest" bash "$sandbox/run.sh")"
check "run.sh names the PARTIAL stages on stderr" 1 "$(KEYLINT_STAGES=selftest bash "$sandbox/run.sh" 2>&1 >/dev/null | grep -c 'PARTIAL.*toolchain build workspace release-clippy audit doctests currency' || true)"

# image.sh: the same pin parser, on the real file.
check "image pin" "$(keylint_pin_value "$(cat "$here/pin.env")" NIGHTLY)" "$(pin_value "$here/pin.env" NIGHTLY)"
check "the pin is the analysis nightly of the refactor image" OK "$(verdict keylint_same_nightly "$(pin_value "$here/pin.env" NIGHTLY)" "$(keylint_dockerfile_nightly "$(cat "$here/../../refactor/Dockerfile")")")"
check "the Dockerfile takes the pin as build arguments" 2 "$(grep -c '^ARG \(NIGHTLY\|RUSTC_COMMIT\)$' "$here/Dockerfile")"

if [ "$failures" -ne 0 ]; then echo "keylint selftest: $failures failure(s)" >&2; exit 1; fi
echo "keylint selftest: all checks passed"
