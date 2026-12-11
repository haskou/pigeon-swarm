#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: wasm-bindgen-test-runner is the runner; no standard tool checks the Node version, the runner and lock versions and the executed count and mode.
# Checks behind `just wasm`. Sourced by wasm-test.sh and by
# selftest.sh, which proves each check with a planted bug. A check prints one
# line to stderr and returns 1 when it fails; none of them reads the network or
# starts a browser, so the self-test needs no Docker.

# Fails unless $1 (output of `node --version`, e.g. v22.23.4) is Node 22 or later
# (ADR 0005 section 2.2 gate G1; Node 18 crashes V8 on the libsignal module).
wasm_check_node_version() {
    local text=$1 major
    if [[ ! $text =~ ^v([0-9]+)\.[0-9]+\.[0-9]+ ]]; then
        echo "wasm: cannot read a Node version from '$text'" >&2
        return 1
    fi
    major=${BASH_REMATCH[1]}
    if ((major < 22)); then
        echo "wasm: Node $text is older than 22" >&2
        return 1
    fi
}

# Fails unless the runner version ($1, the output of `wasm-bindgen-test-runner
# --version` or `wasm-bindgen --version`) ends in the version in $2 (from
# Cargo.lock). A runner of another version stops with a schema error that hides
# the real cause.
wasm_check_runner_version() {
    local text=$1 wanted=$2
    if [[ ! $wanted =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "wasm: '$wanted' is not a wasm-bindgen version" >&2
        return 1
    fi
    if [[ ! $text =~ (^|[[:space:]])${wanted//./\\.}$ ]]; then
        echo "wasm: runner reports '$text' but Cargo.lock has wasm-bindgen $wanted" >&2
        return 1
    fi
}

# Prints the number of `#[wasm_bindgen_test]` attributes in the file $1; fails
# when the file is missing or has none, so an empty suite cannot pass.
wasm_count_cases() {
    local file=$1 count
    if [[ ! -f $file ]]; then
        echo "wasm: no case file $file" >&2
        return 1
    fi
    count=$(grep -c '^#\[wasm_bindgen_test\]$' "$file" || true)
    if ((count == 0)); then
        echo "wasm: $file has no #[wasm_bindgen_test] case" >&2
        return 1
    fi
    printf '%s\n' "$count"
}

# Fails unless the log $1 of one runner has exactly one line starting "test
# result:" and that whole line is "test result: ok. N passed; 0 failed; 0 ignored;
# [0 measured; ]0 filtered out; finished in Ns" with N equal to $2. A runner that
# finds no test, or fewer than the file declares, would otherwise exit 0, and a
# FAILED line after an ok line must not hide behind a prefix match.
wasm_check_result() {
    local log=$1 expected=$2 lines count line
    lines=$(grep -E '^test result: ' "$log" || true)
    count=$(printf '%s' "$lines" | grep -c . || true)
    if ((count != 1)); then
        echo "wasm: expected exactly one 'test result:' line in $log, found $count" >&2
        return 1
    fi
    line=${lines%$'\r'}
    local pattern="^test result: ok\. $expected passed; 0 failed; 0 ignored; (0 measured; )?0 filtered out; finished in [0-9.]+s[[:space:]]*$"
    if [[ ! $line =~ $pattern ]]; then
        echo "wasm: expected 'test result: ok. $expected passed; 0 failed; 0 ignored; 0 filtered out', got '$line'" >&2
        return 1
    fi
}

# Fails unless the log $1 of a run proves where the tests ran (the runtime proof;
# the source check of wasm_check_wiring is only a first line). $2 is `browser` or
# `node`. The runner prints "Running headless tests in Chrome" when, and only
# when, it drives a browser. A browser leg whose configure call became a comment
# runs in Node and would otherwise report "headless Chromium" without it.
wasm_check_runtime() {
    local log=$1 mode=$2 marker='Running headless tests in Chrome'
    if [[ ! -f $log ]]; then
        echo "wasm: no runner log $log" >&2
        return 1
    fi
    case $mode in
        browser)
            if ! grep -q "$marker" "$log"; then
                echo "wasm: the browser run printed no '$marker': the cases ran in Node, not Chromium" >&2
                return 1
            fi ;;
        node)
            if grep -q "$marker" "$log"; then
                echo "wasm: the Node run printed '$marker': the cases ran in a browser, not Node" >&2
                return 1
            fi ;;
        *)
            echo "wasm: unknown run mode '$mode' (browser or node)" >&2
            return 1 ;;
    esac
}

# Fails unless the repository at $1 still wires the wasm stage: `wasm` is one of
# the stages `just ci` runs, both test files exist, the browser file asks for the
# browser and the Node file does not (a Node file with `run_in_browser` would run
# the browser twice and never Node).
wasm_check_wiring() {
    local root=$1 tests="$1/crates/crypto/tests"
    if ! grep -E '^ci_stages := ' "$root/justfile" | grep -w 'wasm' >/dev/null; then
        echo "wasm: 'wasm' is not in ci_stages of $root/justfile" >&2
        return 1
    fi
    local file
    for file in wasm_node.rs wasm_browser.rs wasm_cases/mod.rs; do
        if [[ ! -f $tests/$file ]]; then
            echo "wasm: missing $tests/$file" >&2
            return 1
        fi
    done
    # Comment lines do not count: a commented-out configure call would still match.
    if ! grep -v '^[[:space:]]*//' "$tests/wasm_browser.rs" | grep 'wasm_bindgen_test_configure!(run_in_browser)' >/dev/null; then
        echo "wasm: wasm_browser.rs does not ask for the browser" >&2
        return 1
    fi
    if grep -v '^[[:space:]]*//' "$tests/wasm_node.rs" | grep 'run_in_browser' >/dev/null; then
        echo "wasm: wasm_node.rs asks for the browser, so Node would never run" >&2
        return 1
    fi
}
