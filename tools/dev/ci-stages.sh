#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Keep-going stage runner behind `just ci` (card PS-121).
#
# Why: `ci: fmt clippy deny ...` stops at the first red dependency, so one
# failing stage hid the results of every later stage from everyone else.
# This runner executes every stage, streams each stage's own output unchanged
# (nothing is captured or hidden), then prints one PASS/FAIL line per stage and
# exits 1 if any stage failed.
#
# Use:   bash tools/dev/ci-stages.sh fmt clippy deny   (from the repo root)
# Or source it and call `ci_run_stages <stage>...`.
# Each stage is run as `just <stage>`; `CI_STAGE_CMD` replaces the `just`
# executable (the justfile passes its own path; the self-test passes a fake).
# Self-test, docker-free: `bash tools/dev/ci-stages-selftest.sh`.
#
# Exit codes: 0 every stage passed, 1 at least one stage failed, 2 usage error.

# Runs one stage in the foreground; its exit status is the stage's. The stage starts in a subshell
# with no variable of the `JUST_` namespace: `just` reads `JUST_NO_DEPS`, `JUST_DRY_RUN`,
# `JUST_JUSTFILE` and more from its environment, so a justfile `export`, `set export`, a recipe
# prefix or an outer variable could make a stage skip its dependencies (the lint oracle of
# `clippy`), run dry or read another justfile. The rule is the namespace, never a list of names
# (ADR 0004 section 10, row 6; `tools/dev/ci-stages-selftest.sh`, Q2 and Q4). A variable that cannot be
# unset (a read-only one, `declare -rx`, set by a `BASH_ENV` file) stops the stage: `|| exit 1`, because
# `set -e` is off inside the `if` of `ci_run_stages` and the stage would run with the variable.
ci_stage_invoke() {
    (
        unset "${!JUST_@}" || exit 1
        "${CI_STAGE_CMD:-just}" "$1"
    )
}

# Prints the summary table for the parallel arrays `ci_names`, `ci_codes` and
# `ci_secs` (set by the caller).
ci_print_summary() {
    local index
    printf '\n== ci summary ==\n'
    for index in "${!ci_names[@]}"; do
        if [[ ${ci_codes[index]} -eq 0 ]]; then
            printf 'PASS  %-10s %4ss\n' "${ci_names[index]}" "${ci_secs[index]}"
        else
            printf 'FAIL  %-10s %4ss  exit=%s\n' \
                "${ci_names[index]}" "${ci_secs[index]}" "${ci_codes[index]}"
        fi
    done
}

# Runs every stage in order, whatever earlier stages did, then prints the
# summary. Returns 0 only if all stages passed.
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

# Executed directly (not sourced): run the stages given as arguments.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    ci_run_stages "$@"
fi
