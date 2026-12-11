#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the wasm stage's checks. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Run: bash tools/dev/wasm/selftest.sh   (exit 0 = every check holds)
#
# Every assertion runs against the real checks and against planted-bug copies
# (a check that always passes, one that ignores the expected count); the control
# section requires the assertions to REJECT each mutant, so an assertion that
# cannot fail cannot pass. Covers checks.sh and image.sh (image choice, lock
# parsing, content-keyed tag, wasm target); the real Node and Chromium run is
# `just wasm`.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/wasm/checks.sh
source "$here/checks.sh"
# shellcheck source=tools/dev/wasm/image.sh
source "$here/image.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }
# ok <description> <command...>: the command must succeed. Its own message is
# kept on stderr: this suite must not swallow it.
ok() { local what=$1; shift; "$@" || fail "$what: expected success"; }
# refused <description> <command...>: the command must fail (and print why).
refused() { local what=$1; shift; if "$@" 2>"$work/why"; then fail "$what: expected a refusal"; elif [[ ! -s $work/why ]]; then fail "$what: refused without a message"; fi; }

# declined <description> <command...>: the command must return non-zero; no message
# is expected (an image choice is a yes/no answer).
declined() { local what=$1; shift; if "$@"; then fail "$what: expected no"; fi; }

log_with() { printf '%s\n' "$1" >"$work/log"; echo "$work/log"; }

ok_line='test result: ok. 3 passed; 0 failed; 0 ignored; 0 filtered out; finished in 0.28s'

# --- checks.sh against the real functions or a mutant ---------------------------
# assertions <node-check> <result-check>
assertions() {
    local node_check=$1 result_check=$2
    ok "node 22.23.4" "$node_check" v22.23.4
    ok "node 24" "$node_check" v24.18.0
    refused "node 18" "$node_check" v18.20.4
    refused "node 21.9.9" "$node_check" v21.9.9
    refused "node text without version" "$node_check" "not node"
    refused "node empty" "$node_check" ""
    ok "3 of 3" "$result_check" "$(log_with "$ok_line")" 3
    ok "3 of 3 with a measured count" "$result_check" "$(log_with 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.41s')" 3
    ok "3 of 3 with a carriage return" "$result_check" "$(log_with "$ok_line"$'\r')" 3
    refused "0 passed" "$result_check" "$(log_with 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 filtered out; finished in 0.00s')" 3
    refused "2 of 3" "$result_check" "$(log_with 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 filtered out; finished in 0.28s')" 3
    refused "1 failed" "$result_check" "$(log_with 'test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 filtered out; finished in 0.28s')" 3
    refused "ignored case" "$result_check" "$(log_with 'test result: ok. 3 passed; 0 failed; 1 ignored; 0 filtered out; finished in 0.28s')" 3
    refused "text after the line" "$result_check" "$(log_with "$ok_line extra")" 3
    refused "no result line" "$result_check" "$(log_with 'running 3 tests')" 3
    # Two result lines: a FAILED one must not hide behind an ok one, in either order.
    refused "ok then FAILED" "$result_check" "$(log_with "$ok_line"$'\n''test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 filtered out; finished in 0.28s')" 3
    refused "FAILED then ok" "$result_check" "$(log_with 'test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 filtered out; finished in 0.28s'$'\n'"$ok_line")" 3
    refused "ok twice" "$result_check" "$(log_with "$ok_line"$'\n'"$ok_line")" 3
}

assertions wasm_check_node_version wasm_check_result
if ((failures > 0)); then echo "selftest: the real checks fail their own assertions" >&2; exit 1; fi

mutant_node_always_ok() { return 0; }
mutant_result_ignores_count() { grep -q '^test result: ok\.' "$1"; }
mutant_result_prefix_only() { grep -q "^test result: ok\. $2 passed; 0 failed;" "$1"; }
for mutant in "mutant_node_always_ok wasm_check_result" "wasm_check_node_version mutant_result_ignores_count" \
    "wasm_check_node_version mutant_result_prefix_only"; do
    before=$failures
    : >"$work/mutant.err"
    # shellcheck disable=SC2086 # two function names, split on purpose
    assertions $mutant 2>>"$work/mutant.err"
    detected=no
    if ((failures > before)); then detected=yes; fi
    failures=$before   # the planted bug is meant to fail the assertions
    if [[ $detected == no ]]; then
        fail "planted bug '$mutant' was not detected; the stderr of that run follows"
        cat "$work/mutant.err" >&2
        continue
    fi
    echo "control ok: assertions reject '$mutant'"
done

# --- runner version -------------------------------------------------------------
ok "runner equals lock" wasm_check_runner_version "wasm-bindgen-test-runner 0.2.108" 0.2.108
ok "wasm-bindgen equals lock" wasm_check_runner_version "wasm-bindgen 0.2.108" 0.2.108
refused "runner newer than lock" wasm_check_runner_version "wasm-bindgen-test-runner 0.2.129" 0.2.108
refused "runner longer number" wasm_check_runner_version "wasm-bindgen-test-runner 0.2.1080" 0.2.108
refused "runner dots are not wildcards" wasm_check_runner_version "wasm-bindgen-test-runner 0x2y108" 0.2.108
refused "lock version malformed" wasm_check_runner_version "wasm-bindgen-test-runner 0.2.108" "0.2"

# --- case counting --------------------------------------------------------------
printf '#[wasm_bindgen_test]\nfn a() {}\n#[wasm_bindgen_test]\nfn b() {}\n' >"$work/cases.rs"
[[ $(wasm_count_cases "$work/cases.rs") == 2 ]] || fail "two cases counted wrongly"
printf '#[test]\nfn a() {}\n' >"$work/none.rs"
refused "file without cases" wasm_count_cases "$work/none.rs"
refused "missing case file" wasm_count_cases "$work/absent.rs"

# --- repository wiring ----------------------------------------------------------
tests="$work/tree/crates/crypto/tests"
mkdir -p "$tests/wasm_cases"
printf 'ci_stages := "fmt wasm"\n' >"$work/tree/justfile"
: >"$tests/wasm_cases/mod.rs"
printf 'mod wasm_cases;\n' >"$tests/wasm_node.rs"
printf 'wasm_bindgen_test_configure!(run_in_browser);\n' >"$tests/wasm_browser.rs"
ok "wiring intact" wasm_check_wiring "$work/tree"
printf 'ci_stages := "fmt wasmx"\n' >"$work/tree/justfile"
refused "stage missing from ci_stages" wasm_check_wiring "$work/tree"
printf 'ci_stages := "fmt wasm"\n' >"$work/tree/justfile"
printf 'wasm_bindgen_test_configure!(run_in_browser);\n' >"$tests/wasm_node.rs"
refused "Node file asks for the browser" wasm_check_wiring "$work/tree"
printf 'mod wasm_cases;\n' >"$tests/wasm_node.rs"
printf 'mod wasm_cases;\n' >"$tests/wasm_browser.rs"
refused "browser file does not ask for the browser" wasm_check_wiring "$work/tree"
printf 'wasm_bindgen_test_configure!(run_in_browser);\n' >"$tests/wasm_browser.rs"
rm "$tests/wasm_cases/mod.rs"
refused "case file missing" wasm_check_wiring "$work/tree"

# --- the runtime proof of where the tests ran (BUG-001) ------------------------------
# Logs shaped like the runner's own. A browser leg whose `run_in_browser` call became
# a comment runs in Node: its log has no "Running headless tests" line.
# shellcheck disable=SC2016 # the backticks belong to the log text under test
browser_log='Executing bindgen...        Running headless tests in Chrome on `http://127.0.0.1:36401/`
Starting new webdriver session...
running 3 tests'$'\n'"$ok_line"
node_log='Executing bindgen...        running 3 tests'$'\n'"$ok_line"
runtime_assertions() {
    local check=$1
    ok "browser log from a browser run" "$check" "$(log_with "$browser_log")" browser
    ok "node log from a node run" "$check" "$(log_with "$node_log")" node
    # The planted control: the commented-out variant ran in Node.
    refused "browser leg that ran in Node" "$check" "$(log_with "$node_log")" browser
    refused "node leg that ran in a browser" "$check" "$(log_with "$browser_log")" node
    refused "empty browser log" "$check" "$(log_with '')" browser
    refused "unknown mode" "$check" "$(log_with "$browser_log")" firefox
    refused "missing log" "$check" "$work/absent.log" browser
}
runtime_assertions wasm_check_runtime
mutant_runtime_ok() { return 0; }
mutant_runtime_marker_anywhere() { grep -q "headless" "$1" || grep -q "running 3 tests" "$1"; }
for mutant in mutant_runtime_ok mutant_runtime_marker_anywhere; do
    before=$failures
    : >"$work/mutant.err"
    runtime_assertions "$mutant" 2>>"$work/mutant.err"
    detected=no
    if ((failures > before)); then detected=yes; fi
    failures=$before
    if [[ $detected == no ]]; then
        fail "planted bug '$mutant' was not detected; the stderr of that run follows"
        cat "$work/mutant.err" >&2
        continue
    fi
    echo "control ok: runtime assertions reject '$mutant'"
done
# The permanent planted-bug source variants. wasm_check_wiring refuses the line-comment forms;
# a block comment or any other trick passes the source check, and only the runtime proof above catches it.
for planted in '// wasm_bindgen_test_configure!(run_in_browser);' '    // wasm_bindgen_test_configure!(run_in_browser)  (planted: now a comment)'; do
    printf '%s\n' "$planted" >"$tests/wasm_browser.rs"
    mkdir -p "$tests/wasm_cases"; : >"$tests/wasm_cases/mod.rs"
    printf 'mod wasm_cases;\n' >"$tests/wasm_node.rs"
    refused "commented-out configure call: $planted" wasm_check_wiring "$work/tree"
done

# --- every check is called by the stage -------------------------------------------
# A check that is defined and tested but never called lets the stage pass without
# what it guards (a Node-only run when `run_in_browser` is dropped). Every
# `wasm_check_*` function and `wasm_count_cases` of checks.sh must appear on a
# non-comment line of the stage script. Prints the names that do not.
uncalled_checks() {
    local checks=$1 stage=$2 name missing=0
    while read -r name; do
        if ! grep -v '^[[:space:]]*#' "$stage" | grep -w "$name" >/dev/null; then
            echo "wasm: $name is defined in $checks but $stage never calls it" >&2
            missing=1
        fi
    done < <(grep -oE '^(wasm_check_[a-z_]+|wasm_count_cases)\(\)' "$checks" | tr -d '()')
    return "$missing"
}
[[ $(grep -cE '^(wasm_check_[a-z_]+|wasm_count_cases)\(\)' "$here/checks.sh") -ge 5 ]] \
    || fail "the class check found fewer than 5 checks in checks.sh: its pattern is stale"
ok "wasm-test.sh calls every check" uncalled_checks "$here/checks.sh" "$here/wasm-test.sh"
# Planted control: the real stage script without the wiring call (as a comment it must not count).
grep -v '^wasm_check_wiring ' "$here/wasm-test.sh" >"$work/stage-without-wiring.sh"
# shellcheck disable=SC2016 # the text is written to a file as it stands
printf '# wasm_check_wiring "$root"\n' >>"$work/stage-without-wiring.sh"
refused "stage script without the wiring call" uncalled_checks "$here/checks.sh" "$work/stage-without-wiring.sh"
for name in wasm_check_node_version wasm_check_runner_version wasm_check_result wasm_count_cases; do
    grep -v "^[^#]*\b$name\b" "$here/wasm-test.sh" >"$work/stage-without-$name.sh"
    refused "stage script without $name" uncalled_checks "$here/checks.sh" "$work/stage-without-$name.sh"
done

# --- image choice (image.sh) ----------------------------------------------------
unset DEV_WASM
ok "just ci" wasm_image_wanted just ci
ok "just wasm" wasm_image_wanted just wasm
ok "just secret-service" wasm_image_wanted just secret-service
ok "just with flags before the recipe" wasm_image_wanted just --timestamp ci
declined "cargo build" wasm_image_wanted cargo build
declined "just test" wasm_image_wanted just test
declined "bash running ci" wasm_image_wanted bash -c "just ci"
declined "no arguments" wasm_image_wanted
DEV_WASM=1 ok "forced on" wasm_image_wanted cargo build
DEV_WASM=0 declined "forced off" wasm_image_wanted just ci
rc=0; DEV_WASM=yes wasm_image_wanted just ci 2>"$work/badvalue.err" || rc=$?
[[ $rc -eq 2 && -s $work/badvalue.err ]] || fail "a bad DEV_WASM value must exit 2 with a message, got $rc"

# --- Cargo.lock parsing and tag (image.sh) ---------------------------------------
lock() { printf '[[package]]\nname = "%s"\nversion = "%s"\n\n' "$@" >>"$work/lock"; }
: >"$work/lock"; lock serde 1.0.1; lock wasm-bindgen 0.2.108; lock wasm-bindgen-macro 0.2.108
[[ $(wasm_bindgen_version "$work/lock") == 0.2.108 ]] || fail "wasm-bindgen version not read from the lock"
lock wasm-bindgen 0.2.129
refused "two wasm-bindgen versions" wasm_bindgen_version "$work/lock"
: >"$work/lock"; lock serde 1.0.1; lock wasm-bindgen-macro 0.2.108
refused "no wasm-bindgen" wasm_bindgen_version "$work/lock"
refused "no lock file" wasm_bindgen_version "$work/absent.lock"

# The same base tag ("pigeon-keylint-nightly:<tag>") after a rebuild: same tag string,
# another content id.
base_before=sha256:1111111111111111111111111111111111111111111111111111111111111111
base_after=sha256:2222222222222222222222222222222222222222222222222222222222222222
printf 'FROM x\n' >"$work/Dockerfile"
first=$(wasm_image_tag repo "$base_before" 0.2.108 "$work/Dockerfile")
[[ $first == repo:???????????? ]] || fail "tag shape: $first"
[[ $first == "$(wasm_image_tag repo "$base_before" 0.2.108 "$work/Dockerfile")" ]] || fail "the same base image id must keep the tag"
[[ $first != "$(wasm_image_tag repo "$base_after" 0.2.108 "$work/Dockerfile")" ]] || fail "a rebuilt base under the same tag (new id) must change the derived tag"
[[ $first != "$(wasm_image_tag repo "$base_before" 0.2.109 "$work/Dockerfile")" ]] || fail "tag ignores the wasm-bindgen version"
printf 'FROM y\n' >"$work/Dockerfile"
[[ $first != "$(wasm_image_tag repo "$base_before" 0.2.108 "$work/Dockerfile")" ]] || fail "tag ignores the Dockerfile"

targets=$'aarch64-unknown-linux-gnu\nwasm32-unknown-unknown'
ok "wasm32 target present" wasm_target_present "$targets"
if wasm_target_present "aarch64-unknown-linux-gnu" 2>"$work/no-target"; then
    fail "a toolchain without wasm32-unknown-unknown must be refused"
elif ! grep -q 'wasm32-unknown-unknown' "$work/no-target"; then
    fail "the missing-target message must name wasm32-unknown-unknown: $(cat "$work/no-target")"
fi
refused "a lookalike target" wasm_target_present $'wasm32-wasip1\nwasm32-unknown-unknown-x'
if wasm_target_present "aarch64-unknown-linux-gnu" nightly-2026-10-01 2>"$work/no-target"; then
    fail "a nightly without the target must be refused"
elif ! grep -q 'nightly-2026-10-01' "$work/no-target"; then
    fail "the missing-target message must name the toolchain: $(cat "$work/no-target")"
fi

# --- toolchain names (an empty name once reached `rustup +<name>`) -------------------
# `rustup toolchain list` labels its default toolchain "(default)", "(active, default)" or
# "(active)", and a plain ./dev command runs on a base with no nightly at all.
stable="1.99.1-aarch64-unknown-linux-gnu"
nightly="nightly-2026-10-01-aarch64-unknown-linux-gnu"
# names_rows <names function>: the rows run against the real function and, below, against
# the pre-fix logic, which they must reject.
names_rows() {
    local names=$1
    # names_are <description> <expected, one per line> <rustup output>
    names_are() {
        local got
        got=$("$names" "$3" 2>"$work/names-err") || { fail "$1: refused: $(cat "$work/names-err")"; return; }
        [[ $got == "$2" ]] || fail "$1: expected '$2', got '$got'"
    }
    # Real output of `rustup toolchain list` in pigeon-dev (a plain ./dev command: no nightly)
    # and in pigeon-keylint-nightly (just guards, ci, ci-crate), read 2026-11-01. The pre-fix
    # logic printed an empty name on the first one.
    names_are "pigeon-dev: stable only, labelled active and default" "$stable" "$stable (active, default)"
    names_are "pigeon-keylint-nightly: unlabelled nightly, then stable" "$nightly"$'\n'"$stable" "$nightly"$'\n'"$stable (active, default)"
    names_are "default label" "$stable" "$stable (default)"
    names_are "active label only" "$stable" "$stable (active)"
    names_are "no label" "$stable" "$stable"
    names_are "stable and nightly, either label" "$stable"$'\n'"$nightly" "$stable (active, default)"$'\n'"$nightly"
    names_are "nightly first, default second" "$nightly"$'\n'"$stable" "$nightly (default)"$'\n'"$stable"
    refused "empty output" "$names" ""
    refused "blank output" "$names" $'\n  \n'
    refused "no installed toolchains" "$names" "no installed toolchains"
}
names_rows wasm_toolchain_names
if ((failures > 0)); then echo "selftest: the real toolchain parser fails its own rows" >&2; exit 1; fi
# The planted bug is the older logic of ./dev: the default toolchain is the line
# with the literal label "(default)", a nightly line wins, and an empty name goes on.
mutant_names_label_default_only() {
    local default nightly_name
    default=$(awk '/\(default\)/ { print $1; exit }' <<<"$1")
    nightly_name=$(awk '$1 ~ /^nightly-/ { print $1; exit }' <<<"$1")
    printf '%s\n' "${nightly_name:-$default}"
}
before=$failures
: >"$work/mutant.err"
names_rows mutant_names_label_default_only >/dev/null 2>>"$work/mutant.err"
detected=no
if ((failures > before)); then detected=yes; fi
failures=$before
if [[ $detected == no ]]; then
    fail "planted bug 'mutant_names_label_default_only' was not detected"
else
    echo "control ok: toolchain rows reject 'mutant_names_label_default_only'"
fi

ok "base unchanged during the build" wasm_base_unchanged "$base_before" "$base_before" base repo:tag
refused "base rebuilt during the build" wasm_base_unchanged "$base_before" "$base_after" base repo:tag

if ((failures > 0)); then echo "selftest: $failures check(s) failed" >&2; exit 1; fi
echo "wasm selftest: all checks hold"
