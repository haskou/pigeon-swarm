#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: cargo and wasm-bindgen-test-runner run the tests; this wires them and refuses a run with fewer cases or in the wrong mode.
# `just wasm`: runs the tests of crates/crypto on wasm32-unknown-unknown in Node
# (22 or later) and in headless Chromium (ADR 0005 section 2.2 gate G1).
# Run it through `./dev just wasm` (or as part of `./dev just ci`):
# ./dev then starts the derived image of tools/dev/wasm/Dockerfile, which has
# Node, Chromium, chromedriver and the test runner. Outside that image the
# script stops with a message instead of skipping.
#
# What runs: the two test files tests/wasm_node.rs and tests/wasm_browser.rs
# (same cases, tests/wasm_cases/mod.rs), each built for wasm32 and executed by
# `wasm-bindgen-test-runner`. Each run must report exactly as many passed cases as
# the case file declares, so a runner that finds nothing cannot pass.
# Docker-free self-test of the checks: tools/dev/wasm/selftest.sh.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
# shellcheck source=tools/dev/wasm/checks.sh
source "$here/checks.sh"
# shellcheck source=tools/dev/wasm/image.sh
source "$here/image.sh"

die() { echo "wasm: $*" >&2; exit 1; }

for tool in node chromium chromedriver wasm-bindgen-test-runner; do
    command -v "$tool" >/dev/null 2>&1 \
        || die "$tool not found: run this as './dev just wasm' (or './dev just ci'), which uses the wasm image (docs/dev.md, 'The wasm stage')"
done

lock_version=$(wasm_bindgen_version "$root/Cargo.lock")
node_version=$(node --version)
runner_version=$(wasm-bindgen-test-runner --version)
echo "wasm: node $node_version, $(chromium --version), runner $runner_version, Cargo.lock wasm-bindgen $lock_version"
wasm_check_wiring "$root"
wasm_check_node_version "$node_version"
wasm_check_runner_version "$runner_version" "$lock_version"

cases=$(wasm_count_cases "$root/crates/crypto/tests/wasm_cases/mod.rs")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Headless Chromium inside a container: the container is the sandbox, and the
# default /dev/shm is too small. Written to a temp file because the runner reads
# this path (or webdriver.json in the crate directory, which would dirty the tree).
cat >"$work/webdriver.json" <<'JSON'
{"goog:chromeOptions":{"args":["--headless=new","--no-sandbox","--disable-gpu","--disable-dev-shm-usage"],"binary":"/usr/bin/chromium"}}
JSON

# One wasm test binary: cargo builds it, the runner executes it. The log is kept
# for the result and runtime checks; tee streams it. `mode` is where the tests must
# have run: the log decides (BUG-001), not the source of the test file.
run_target() {
    local test_file=$1 mode=$2 log="$work/$1.log"
    echo "== wasm: cargo test --target wasm32-unknown-unknown -p pigeon-crypto --test $test_file =="
    # pipefail makes the pipeline fail when cargo does, not only when tee does.
    if ! (cd "$root" && cargo test --locked --target wasm32-unknown-unknown -p pigeon-crypto --test "$test_file") 2>&1 | tee "$log"; then
        die "$test_file failed (see the log above)"
    fi
    wasm_check_result "$log" "$cases"
    wasm_check_runtime "$log" "$mode"
}

export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
export CHROMEDRIVER=/usr/bin/chromedriver
export WASM_BINDGEN_TEST_WEBDRIVER_JSON="$work/webdriver.json"

run_target wasm_node node
run_target wasm_browser browser
echo "wasm: OK ($cases cases in Node $node_version and in headless Chromium)"
