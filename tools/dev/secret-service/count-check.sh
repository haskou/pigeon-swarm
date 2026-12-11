#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: nextest can refuse a run of zero tests, but has no way to require an expected pass count per test group.
# The count check of `just secret-service`: the recipe fails unless nextest ran exactly
# the expected number of daemon tests and every one passed, so a recipe that selects nothing, loses a test or
# skips one cannot pass. Sourced by run.sh and by selftest.sh.
#
# A new daemon test raises its row of SS_STAGE_GROUPS in the same change.

# The reviewed table of the daemon tests the stage must run: one row per test
# group, `<expected PASS count>:<text that starts the test name on a nextest result line>`. The text is what
# nextest prints between the progress counter and the test name: `<package>::<binary> ` for a test binary and
# `<package> ` followed by the module path for a lib test. A group is a row, so a stage that drops the tests
# of one group, or swaps them for other ignored tests at an equal total, is refused by name; the filter text of
# run.sh is not what decides, since any shape of bash can make its expansion differ from what it reads like.
SS_STAGE_GROUPS=(
    '74:pigeon-platform keystore::secret_service::daemon_tests::'
    '2:pigeon-crypto::os_keychain_daemon '
    '5:pigeon-libp2p-client::os_keychain_profile_daemon '
    '2:pigeon-cli::create_identity_key_store '
    '1:pigeon-cli::recover_key_store '
    '1:pigeon-cli::notices linking::key_store::'
    '3:pigeon-secret-bus::bus_daemon '
)

# ss_expected_tests: prints the number of daemon tests of the stage, the sum of the rows of SS_STAGE_GROUPS.
ss_expected_tests() {
    local row total=0
    for row in "${SS_STAGE_GROUPS[@]}"; do
        total=$((total + ${row%%:*}))
    done
    echo "$total"
}

# The module of the one daemon test that runs against a bus in another pid namespace:
# cross-ns.sh runs it on the host, in a container of its own, and the stage of run.sh leaves it
# out, since one container has a single pid namespace.
ss_cross_ns_module() {
    echo 'keystore::secret_service::daemon_tests::cross_namespace::'
}

# The daemon tests of cross-ns.sh.
ss_cross_ns_expected_tests() {
    echo 1
}

# ss_cross_ns_prefix_ok <prefix>: exit 0 only for a name prefix of the form `pigeon-<name>`, lowercase,
# so the containers and the volume of cross-ns.sh carry the name of the run that starts them.
ss_cross_ns_prefix_ok() {
    [[ $1 =~ ^pigeon-[a-z0-9]+(-[a-z0-9]+)*$ ]]
}

# ss_check_count <nextest log> <expected>: exit 0 only when the log holds one summary line that says
# `<expected> tests run: <expected> passed`, and nothing after `passed` but the count of the tests the
# filter left out.
ss_check_count() {
    local log=$1 expected=$2 line pattern
    if [[ ! -s $log ]]; then
        echo "secret-service: the nextest log $log is empty or missing" >&2
        return 1
    fi
    local -a summaries=()
    while IFS= read -r line; do
        summaries+=("$line")
    done < <(grep -E 'Summary \[' "$log" || true)
    if [[ ${#summaries[@]} -ne 1 ]]; then
        echo "secret-service: expected one nextest summary line, found ${#summaries[@]}" >&2
        return 1
    fi
    pattern="^ *Summary \\[[^]]*\\] +${expected} tests? run: ${expected} passed(, [0-9]+ skipped)? *\$"
    if [[ ! ${summaries[0]} =~ $pattern ]]; then
        echo "secret-service: expected ${expected} tests run and passed, the summary says: ${summaries[0]}" >&2
        return 1
    fi
}

# ss_check_stage <nextest log>: exit 0 only when ss_check_count accepts the log with the total of the table and
# every row of SS_STAGE_GROUPS has exactly its count of real result lines. A result line is
# `PASS [ <time>s] ( <i>/<n>) <row text><test name>` and nothing else on it: a name on a FAIL, SKIP, SIGSEGV or
# other line never counts. The log is the tee log of the stage itself, never a second nextest run of the same
# filter (circular).
ss_check_stage() {
    local log=$1 row expected text pattern found
    ss_check_count "$log" "$(ss_expected_tests)" || return 1
    for row in "${SS_STAGE_GROUPS[@]}"; do
        expected=${row%%:*}
        text=${row#*:}
        pattern="^[[:space:]]*PASS \\[[[:space:]]*[0-9.]+s\\][[:space:]]+\\([[:space:]]*[0-9]+/[0-9]+\\)[[:space:]]+${text}[A-Za-z0-9_:]+[[:space:]]*\$"
        found=$(grep -cE -- "$pattern" "$log" || true)
        if [[ $found -ne $expected ]]; then
            echo "secret-service: the log has $found PASS lines of '${text% }', the table requires $expected" >&2
            return 1
        fi
    done
}

# The readers below read live text only: a comment line never counts, so a flag kept in a comment cannot stand in for the
# real one. The filter is read from the one assignment of `SS_FILTER`, which must be a plain double-quoted value alone on its
# line at column 0; every other shape of an assignment (a second one, an indented one, `export`, `+=`, a trailing comment) is
# refused. `ss_live_filter` is also the reader of tools/dev/mutants-scope.sh.

# ss_live_lines <run.sh>: prints every line of the script that is not a comment line.
ss_live_lines() {
    local script=$1 live
    live=$(grep -vE '^[[:space:]]*#' "$script") || {
        echo "secret-service: $script holds no live line" >&2
        return 1
    }
    printf '%s\n' "$live"
}

# ss_live_filter <run.sh>: prints the value of the one live `SS_FILTER` assignment, or exits 1 with the cause
# when there is none, more than one, or one that is not a plain double-quoted value alone on its line.
ss_live_filter() {
    local script=$1 live line
    local -a assignments=()
    live=$(ss_live_lines "$script") || return 1
    while IFS= read -r line; do
        assignments+=("$line")
    done < <(grep -E 'SS_FILTER\+?=' <<<"$live" || true)
    if [[ ${#assignments[@]} -eq 0 ]]; then
        echo "secret-service: $script has no live SS_FILTER assignment" >&2
        return 1
    fi
    if [[ ${#assignments[@]} -gt 1 ]]; then
        echo "secret-service: $script has ${#assignments[@]} live SS_FILTER assignments, expected one" >&2
        return 1
    fi
    if [[ ! ${assignments[0]} =~ ^SS_FILTER=\"([^\"]*)\"$ ]]; then
        echo "secret-service: the SS_FILTER assignment of $script is not a plain quoted value alone at column 0" >&2
        return 1
    fi
    printf '%s\n' "${BASH_REMATCH[1]}"
}

# ss_stage_builds_workspace <run.sh>: exit 0 only when a live line of the script passes `--workspace`, so the stage builds
# every member and its test binaries are those of the review's pass (one feature set, one build).
ss_stage_builds_workspace() {
    local script=$1 live
    live=$(ss_live_lines "$script") || return 1
    if ! grep -qE -- "(^| )--workspace( |\$)" <<<"$live"; then
        echo "secret-service: the stage of $script does not build the workspace" >&2
        return 1
    fi
}
