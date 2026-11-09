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

# ---------------------------------------------------------------------------
# The text of the three places that start a stage (SL-HOLD-PS956, Q1-Q3) and what a stage sees (Q4). The compiler
# oracle of the clippy stage is a dependency of `clippy`, so a stage started with `just --no-deps`, with another
# command in `CI_STAGE_CMD`, or with a variable in front of it would skip the oracle or change what it sees. These
# three texts are reviewed exactly; the oracle judges the environment, and this check runs in `just ci-selftest`,
# which is no gate stage (ADR 0004 section 10, row 6). Q4 proves by running that a stage starts with no variable
# of the `JUST_` namespace (A5.1): `just` reads `JUST_NO_DEPS`, `JUST_DRY_RUN` and `JUST_JUSTFILE` from its
# environment, so one exported by the justfile or by an outer variable would skip the oracle, run a stage dry or
# read another justfile.
# ---------------------------------------------------------------------------
reviewed_ci_recipe=$'ci:\n    CI_STAGE_CMD={{ quote(just_executable()) }} bash tools/dev/ci-stages.sh {{ ci_stages }}'

read -r -d '' reviewed_invoke_function <<'TEXT' || true
ci_stage_invoke() {
    (
        unset "${!JUST_@}" || exit 1
        "${CI_STAGE_CMD:-just}" "$1"
    )
}
TEXT

read -r -d '' reviewed_run_function <<'TEXT' || true
ci_run_stages() {
    if [[ $# -eq 0 ]]; then
        echo "ci-stages: no stages given" >&2
        return 2
    fi
    local stage started code failed=0
    local -a ci_names=() ci_codes=() ci_secs=()
    for stage in "$@"; do
        printf '\n== stage: %s ==\n' "$stage"
        started=$SECONDS
        # `if` keeps `set -e` in the caller from aborting on a failing stage.
        if ci_stage_invoke "$stage"; then
            code=0
        else
            code=$?
            failed=1
        fi
        ci_names+=("$stage")
        ci_codes+=("$code")
        ci_secs+=("$((SECONDS - started))")
    done
    ci_print_summary
    if [[ $failed -ne 0 ]]; then
        echo "ci: FAILED (see FAIL lines above)" >&2
        return 1
    fi
    echo "ci: all stages passed"
}
TEXT

# function_text <file> <name>: the function from its first line to its closing brace at column 0.
function_text() {
    awk -v head="$2() {" '$0 == head { inside = 1 } inside { print } inside && $0 == "}" { exit }' "$1"
}

# recipe_text <justfile> <name>: `just --show` without the doc comment above the recipe.
recipe_text() {
    local shown
    shown=$(just --justfile "$1" --show "$2") || return 1
    printf '%s\n' "$shown" | sed '/^#/d'
}

# assert_stage_texts <justfile> <ci-stages.sh>: Q1 the ci recipe, Q2 ci_stage_invoke, Q3 ci_run_stages are the reviewed text.
assert_stage_texts() {
    local justfile=$1 script=$2 bad=0 actual
    if actual=$(recipe_text "$justfile" ci) && [[ $actual == "$reviewed_ci_recipe" ]]; then :; else
        echo "Q1: the ci recipe is not the reviewed text: $actual"
        bad=$((bad + 1))
    fi
    actual=$(function_text "$script" ci_stage_invoke)
    [[ $actual == "$reviewed_invoke_function" ]] || { echo "Q2: ci_stage_invoke is not the reviewed text: $actual"; bad=$((bad + 1)); }
    actual=$(function_text "$script" ci_run_stages)
    [[ $actual == "$reviewed_run_function" ]] || { echo "Q3: ci_run_stages is not the reviewed text"; bad=$((bad + 1)); }
    [[ $bad -eq 0 ]]
}

# plant_text <name> <file> <needle> <replacement>: a copy of the justfile and of ci-stages.sh with one planted edit
# must be refused. The needle must exist exactly once.
plant_text() {
    local name=$1 file=$2 needle=$3 replacement=$4 copy=$work/planted-$1
    mkdir -p "$copy"
    cp "$here/../../justfile" "$copy/justfile"
    cp "$here/ci-stages.sh" "$copy/ci-stages.sh"
    python3 -I -c '
import sys

target, needle, replacement = sys.argv[1:]
text = open(target, encoding="utf-8").read()
if text.count(needle) != 1:
    sys.exit("planted text: %d matches of %r in %s" % (text.count(needle), needle, target))
open(target, "w", encoding="utf-8").write(text.replace(needle, replacement))
' "$copy/$file" "$needle" "$replacement" || { fail "planted stage text '$name' did not change its file"; return 0; }
    if assert_stage_texts "$copy/justfile" "$copy/ci-stages.sh" >/dev/null 2>&1; then
        fail "planted stage text '$name' NOT caught (the text check is vacuous)"
    else
        echo "ok: planted stage text caught: $name"
    fi
}

echo "== the text of the ci recipe, ci_stage_invoke and ci_run_stages (Q1-Q3) =="
if ! command -v just >/dev/null; then
    fail "just is not installed: the text of the ci recipe cannot be checked (run it through ./dev)"
else
    if out=$(assert_stage_texts "$here/../../justfile" "$here/ci-stages.sh" 2>&1); then
        echo "ok: the three texts are the reviewed ones"
    else
        fail "$out"
    fi
    plant_text q1-ci-recipe-sets-the-stage-command justfile 'CI_STAGE_CMD={{ quote(just_executable()) }} bash' 'CI_STAGE_CMD=true bash'
    plant_text q1-ci-recipe-skips-dependencies justfile 'CI_STAGE_CMD={{ quote(just_executable()) }} bash' 'CI_STAGE_CMD={{ quote(just_executable() + " --no-deps") }} bash'
    plant_text q2-invoke-skips-dependencies ci-stages.sh $'    "${CI_STAGE_CMD:-just}" "$1"' $'    "${CI_STAGE_CMD:-just}" --no-deps "$1"'
    plant_text q2-invoke-sets-the-stage-command ci-stages.sh $'    "${CI_STAGE_CMD:-just}" "$1"' $'    CI_STAGE_CMD=true "${CI_STAGE_CMD:-just}" "$1"'
    plant_text q3-run-stages-sets-the-stage-command ci-stages.sh $'        started=$SECONDS' $'        started=$SECONDS\n        CI_STAGE_CMD=true'
    plant_text q2-invoke-has-no-unset ci-stages.sh $'        unset "${!JUST_@}" || exit 1\n' ''
    plant_text q2-invoke-unsets-a-name-list ci-stages.sh $'unset "${!JUST_@}" || exit 1' 'unset JUST_NO_DEPS'
    plant_text q2-invoke-ignores-a-failed-unset ci-stages.sh $'unset "${!JUST_@}" || exit 1' $'unset "${!JUST_@}"'
    plant_text q2-invoke-has-no-subshell ci-stages.sh $'    (\n        unset "${!JUST_@}" || exit 1\n        "${CI_STAGE_CMD:-just}" "$1"\n    )' $'    unset "${!JUST_@}" || exit 1\n    "${CI_STAGE_CMD:-just}" "$1"'
fi

# Q4: a stage sees no `JUST_` variable. The fake stage command prints the names of its `JUST_` variables.
cat >"$work/env-just" <<'FAKE'
#!/usr/bin/env bash
# Fake `just`: prints the JUST_ variables it was started with, one per line, and "none" when there is no one.
names=$(compgen -v JUST_ || true)
if [[ -n $names ]]; then
    printf 'JUST_SEEN %s\n' $names
else
    echo "JUST_SEEN none"
fi
FAKE
chmod +x "$work/env-just"

# stage_sees <function name>: the JUST_ variables that the named invoke function lets through, with three
# of the variables just reads exported by the caller and the stage command replaced by the fake.
stage_sees() {
    JUST_NO_DEPS=true JUST_DRY_RUN=true JUST_JUSTFILE=/dev/null JUST_UNKNOWN_NAME=1 CI_STAGE_CMD="$work/env-just" "$1" clippy
}

# A runner that starts the stage with the environment as it is: the planted control of Q4.
mutant_invoke_keeps_the_namespace() { "${CI_STAGE_CMD:-just}" "$1"; }
# A runner that does not stop when a variable cannot be unset: a read-only one stays in the stage.
mutant_invoke_ignores_a_failed_unset() (
    unset "${!JUST_@}"
    "${CI_STAGE_CMD:-just}" "$1"
)
# A runner that unsets a list of names: it lets every other name through.
mutant_invoke_unsets_a_name_list() (
    unset JUST_NO_DEPS JUST_DRY_RUN
    "${CI_STAGE_CMD:-just}" "$1"
)

# stage_with_readonly <function name>: the stage command of the named invoke function is started (output
# "JUST_SEEN ...") or refused (no output, non-zero status) when the caller holds a read-only exported JUST_
# variable, the way a `BASH_ENV` file with `declare -rx` would leave it.
stage_with_readonly() {
    (
        declare -rx JUST_NO_DEPS=true
        CI_STAGE_CMD="$work/env-just" "$1" clippy
    ) 2>/dev/null
}

echo "== a stage sees no JUST_ variable (Q4) =="
seen=$(stage_sees ci_stage_invoke)
if [[ $seen == "JUST_SEEN none" ]]; then
    echo "ok: ci_stage_invoke starts a stage with no JUST_ variable"
else
    fail "Q4: a stage sees JUST_ variables: $seen"
fi
seen=$(stage_sees mutant_invoke_keeps_the_namespace)
if [[ $seen == *JUST_NO_DEPS* && $seen == *JUST_DRY_RUN* && $seen == *JUST_JUSTFILE* ]]; then
    echo "ok: a runner that keeps the namespace is seen to pass JUST_NO_DEPS, JUST_DRY_RUN and JUST_JUSTFILE (the check can fail)"
else
    fail "Q4 control: the planted runner was not seen to pass the variables: $seen"
fi
seen=$(stage_sees mutant_invoke_unsets_a_name_list)
if [[ $seen == *JUST_JUSTFILE* && $seen == *JUST_UNKNOWN_NAME* ]]; then
    echo "ok: a runner that unsets a list of names is seen to pass the others (the namespace rule is what holds)"
else
    fail "Q4 control: the name-list runner was not seen to pass the other names: $seen"
fi
code=0
seen=$(stage_with_readonly ci_stage_invoke) || code=$?
if [[ $code -ne 0 && -z $seen ]]; then
    echo "ok: ci_stage_invoke refuses to start a stage that holds a read-only JUST_ variable (status $code)"
else
    fail "Q4: a stage with a read-only JUST_ variable ran (status $code): $seen"
fi
seen=$(stage_with_readonly mutant_invoke_ignores_a_failed_unset) || true
if [[ $seen == *JUST_NO_DEPS* ]]; then
    echo "ok: a runner that ignores a failed unset is seen to start the stage with the read-only variable (the check can fail)"
else
    fail "Q4 control: the planted runner was not seen to keep the read-only variable: $seen"
fi

if [[ $failures -ne 0 ]]; then
    echo "ci-stages selftest: $failures FAILED" >&2
    exit 1
fi
echo "ci-stages selftest: all checks passed"
