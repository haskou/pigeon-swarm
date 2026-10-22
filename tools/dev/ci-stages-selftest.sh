#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/ci-stages.sh (card PS-121).
# Run: bash tools/dev/ci-stages-selftest.sh   (exit 0 = all checks hold)
#
# The runner is driven with a fake stage command, so no toolchain is needed.
# The assertions are shared by the real runner and two planted-bug runners
# (stops at the first failure; hides failures). The control section requires
# the assertions to REJECT both bugs, so a vacuous assertion cannot pass.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/ci-stages.sh
source "$here/ci-stages.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CI_FAKE_LOG="$work/ran.log"

# Fake `just`: logs the stage name, prints a marker line, fails if the stage
# is listed in CI_FAKE_FAIL (space separated), exit code 3.
cat >"$work/fake-just" <<'FAKE'
#!/usr/bin/env bash
echo "$1" >>"$CI_FAKE_LOG"
echo "fake output of $1"
case " ${CI_FAKE_FAIL:-} " in *" $1 "*) echo "fake error of $1" >&2; exit 3 ;; esac
FAKE
chmod +x "$work/fake-just"
export CI_STAGE_CMD="$work/fake-just"

# Planted bug 1: classic dependency-chain behaviour, stops at the first failure.
mutant_fail_fast() {
    local stage
    for stage in "$@"; do
        ci_stage_invoke "$stage" || return 1
    done
    echo "PASS (mutant)"
}
# Planted bug 2: runs everything but always reports success.
mutant_hides_failure() {
    local stage
    for stage in "$@"; do
        ci_stage_invoke "$stage" || true
    done
    return 0
}

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }

# run_case <runner> <fail-list> <stage>...  -> sets out, code, ran
run_case() {
    local runner=$1
    export CI_FAKE_FAIL=$2
    shift 2
    : >"$CI_FAKE_LOG"
    # `|| code=$?` keeps set -e from aborting on the expected non-zero exit.
    code=0
    out=$("$runner" "$@" 2>&1) || code=$?
    ran=$(tr '\n' ' ' <"$CI_FAKE_LOG")
}

# Shared assertions. Echo every violated expectation; return their count.
check_runner() {
    local runner=$1 bad=0 stages=(fmt clippy deny reuse guards test)

    run_case "$runner" "" "${stages[@]}"
    [[ $code -eq 0 ]] || { echo "all pass: exit $code, want 0"; bad=$((bad + 1)); }
    [[ $(grep -c '^PASS ' <<<"$out") -eq 6 ]] || { echo "all pass: want 6 PASS lines"; bad=$((bad + 1)); }

    run_case "$runner" "clippy" "${stages[@]}"
    [[ $code -ne 0 ]] || { echo "clippy red: exit 0, want non-zero"; bad=$((bad + 1)); }
    [[ $ran == "fmt clippy deny reuse guards test " ]] \
        || { echo "clippy red: stages run were '$ran', want all six in order"; bad=$((bad + 1)); }
    grep -q '^FAIL  clippy .*exit=3' <<<"$out" || { echo "clippy red: no FAIL line with exit=3"; bad=$((bad + 1)); }
    grep -q '^PASS  test ' <<<"$out" || { echo "clippy red: test stage result missing"; bad=$((bad + 1)); }
    grep -q 'fake error of clippy' <<<"$out" || { echo "clippy red: stage stderr was hidden"; bad=$((bad + 1)); }
    grep -q 'fake output of test' <<<"$out" || { echo "clippy red: stage stdout was hidden"; bad=$((bad + 1)); }

    run_case "$runner" "test" "${stages[@]}"
    [[ $code -ne 0 ]] || { echo "last stage red: exit 0, want non-zero"; bad=$((bad + 1)); }
    grep -q '^FAIL  test ' <<<"$out" || { echo "last stage red: no FAIL line"; bad=$((bad + 1)); }

    run_case "$runner" "fmt guards" "${stages[@]}"
    [[ $(grep -c '^FAIL ' <<<"$out") -eq 2 ]] || { echo "two red: want 2 FAIL lines"; bad=$((bad + 1)); }
    [[ $(grep -c '^PASS ' <<<"$out") -eq 4 ]] || { echo "two red: want 4 PASS lines"; bad=$((bad + 1)); }

    echo "$bad" >"$work/bad-count"
    return 0
}

# Runs the shared assertions; sets violations (count) and report (text).
assert_runner() {
    report=$(check_runner "$1")
    violations=$(<"$work/bad-count")
}

echo "== real runner =="
assert_runner ci_run_stages
if [[ $violations -ne 0 ]]; then fail "ci_run_stages violates:"$'\n'"$report"; else echo "ok"; fi

echo "== usage: no stages is an error with exit 2 =="
code=0; out=$(ci_run_stages 2>&1) || code=$?
if [[ $code -eq 2 ]]; then echo "ok"; else fail "no stages: exit $code, want 2"; fi

echo "== unknown stage fails the run and is still summarized =="
export CI_STAGE_CMD="$work/missing-command"
code=0; out=$(ci_run_stages bogus 2>&1) || code=$?
if [[ $code -eq 1 ]] && grep -q '^FAIL  bogus' <<<"$out"; then echo "ok"; else fail "missing command: exit $code, out: $out"; fi
export CI_STAGE_CMD="$work/fake-just"

echo "== negative controls: planted bugs must be caught =="
assert_runner mutant_fail_fast
if [[ $violations -gt 0 ]]; then echo "ok (fail-fast runner rejected: $violations violations)"; else fail "control: fail-fast runner passed the assertions"; fi
assert_runner mutant_hides_failure
if [[ $violations -gt 0 ]]; then echo "ok (failure-hiding runner rejected: $violations violations)"; else fail "control: failure-hiding runner passed the assertions"; fi

if [[ $failures -ne 0 ]]; then
    echo "ci-stages selftest: $failures FAILED" >&2
    exit 1
fi
echo "ci-stages selftest: all checks passed"
