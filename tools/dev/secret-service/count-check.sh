#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The count check of `just secret-service` (PS-839, holder E13): the recipe fails unless nextest ran exactly
# the expected number of daemon tests and every one passed, so a recipe that selects nothing, loses a test or
# skips one cannot pass. Sourced by run.sh and by selftest.sh.
#
# A new daemon test raises its row of SS_STAGE_GROUPS in the same change.

# The reviewed table of the daemon tests the stage must run (PS-1006, SL-PS1006-REV holder): one row per test
# group, `<expected PASS count>:<text that starts the test name on a nextest result line>`. The text is what
# nextest prints between the progress counter and the test name: `<package>::<binary> ` for a test binary and
# `<package> ` followed by the module path for a lib test. A group is a row, so a stage that drops the tests
# of one group, or swaps them for other ignored tests at an equal total, is refused by name; the filter text of
# run.sh is not what decides, since any shape of bash can make its expansion differ from what it reads like.
# The tallies: 74 in pigeon-platform, 2 in pigeon-crypto, 5 in pigeon-sdk (PS-959), 2 in pigeon-cli for
# `create-identity` (1 from PS-994, 1 from PS-1128: the spawned cli writes a production-tuple key file), 1 for
# `recover` (PS-1006) and 1 for the gate of `approve-link` (PS-1269, test L9, in the `notices` binary). The
# daemon tests whose outcome an in-process test already asserts were removed by the security-lead board note
# SL-SIGN-PS1226, section 5.2 (54 -> 51, 9 -> 5, 3 -> 2, 2 -> 1); the eleven tests of the mark window of PS-1071
# (`daemon_tests/mark_window.rs`) raised pigeon-platform from 51 to 62, and the ten tests of the witness of a
# name of PS-1480 (`daemon_tests/witness.rs`), which replace one test of the mark window, with its owner test of
# an item listed only locked beside an unlocked mark raised it to 72 (62 - 1 + 10 + 1); the two tests of a call
# stalled past the call bound of PS-1655 (a removal whose Delete stalls, a read whose first call stalls, each
# Temporary(ServiceInterrupted)) raised it to 74.
SS_STAGE_GROUPS=(
    '74:pigeon-platform keystore::secret_service::daemon_tests::'
    '2:pigeon-crypto::os_keychain_daemon '
    '5:pigeon-sdk::os_keychain_profile_daemon '
    '2:pigeon-cli::create_identity_key_store '
    '1:pigeon-cli::recover_key_store '
    '1:pigeon-cli::notices linking::key_store::'
)

# ss_expected_tests: prints the number of daemon tests of the stage, the sum of the rows of SS_STAGE_GROUPS.
ss_expected_tests() {
    local row total=0
    for row in "${SS_STAGE_GROUPS[@]}"; do
        total=$((total + ${row%%:*}))
    done
    echo "$total"
}

# The module of the one daemon test that runs against a bus in another pid namespace (PS-982, ruling
# SL-ASK-PS023): cross-ns.sh runs it on the host, in a container of its own, and the stage of run.sh leaves it
# out, since one container has a single pid namespace.
ss_cross_ns_module() {
    echo 'keystore::secret_service::daemon_tests::cross_namespace::'
}

# The daemon tests of cross-ns.sh.
ss_cross_ns_expected_tests() {
    echo 1
}

# ss_cross_ns_prefix_ok <prefix>: exit 0 only for a name prefix of the studio form `pigeon-<card>`, lowercase,
# so the containers and the volume of cross-ns.sh carry the card that runs them.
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
# filter (PS-1002, circular).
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

# The clause of the stage filter that selects the sdk daemon tests (PS-959).
SS_SDK_CLAUSE='(package(pigeon-sdk) & binary(os_keychain_profile_daemon))'

# The clause of the stage filter that selects the create-identity daemon tests of the cli (PS-994).
SS_CLI_CLAUSE='(package(pigeon-cli) & binary(create_identity_key_store))'

# The clause of the stage filter that selects the recover daemon tests of the cli (PS-1006).
SS_CLI_RECOVER_CLAUSE='(package(pigeon-cli) & binary(recover_key_store))'

# The cover checks below read live text only (PS-1006): a comment line never counts, so a clause or a package
# flag kept in a comment cannot stand in for the real one. The filter is read from the one assignment of
# `SS_FILTER`, which must be a plain double-quoted value alone on its line at column 0; every other shape of an
# assignment (a second one, an indented one, `export`, `+=`, a trailing comment) is refused.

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

# ss_filter_has_clause <filter> <clause>: exit 0 only when `<clause>` is one whole ` | ` alternative of the
# filter, so a negated or enlarged copy of it does not count.
ss_filter_has_clause() {
    local filter=$1 clause=$2 alternatives alternative
    alternatives=${filter// | /$'\n'}
    while IFS= read -r alternative; do
        if [[ $alternative == "$clause" ]]; then
            return 0
        fi
    done <<<"$alternatives"
    return 1
}

# ss_stage_builds_workspace <run.sh>: exit 0 only when a live line of the script passes `--workspace`. The stage builds every
# member, not four named packages, so its test binaries are those of the review's pass (the same feature set: one build)
# and the packages of the filter are all there.
ss_stage_builds_workspace() {
    local script=$1 live
    live=$(ss_live_lines "$script") || return 1
    grep -qE -- "(^| )--workspace( |\$)" <<<"$live"
}

# ss_stage_passes_the_filter <run.sh>: exit 0 only when exactly one live line hands `$SS_FILTER` to nextest, so
# a filter that is assigned and never used (or used twice) selects nothing the count check would notice.
ss_stage_passes_the_filter() {
    local script=$1 live count handed_filter
    handed_filter="-E \"\$SS_FILTER\""
    live=$(ss_live_lines "$script") || return 1
    count=$(grep -cF -- "$handed_filter" <<<"$live" || true)
    if [[ $count -ne 1 ]]; then
        echo "secret-service: $script hands the filter to nextest on $count live lines, expected one" >&2
        return 1
    fi
}

# ss_stage_covers_clause <run.sh> <clause> <what>: exit 0 only when the live filter holds the clause.
ss_stage_covers_clause() {
    local script=$1 clause=$2 what=$3 filter
    filter=$(ss_live_filter "$script") || return 1
    if ! ss_filter_has_clause "$filter" "$clause"; then
        echo "secret-service: the live stage filter of $script does not select the $what" >&2
        return 1
    fi
}

# ss_stage_covers_the_sdk <run.sh>: exit 0 only when the live stage filter selects the daemon tests of the sdk,
# the stage builds pigeon-sdk and passes the filter to nextest (PS-959, holder H14 and G3): without either, a
# later sdk-only card would run no T1 test of the product path, and the count check alone would follow a
# lowered count.
ss_stage_covers_the_sdk() {
    local script=$1
    ss_stage_covers_clause "$script" "$SS_SDK_CLAUSE" "sdk daemon tests" || return 1
    if ! ss_stage_builds_workspace "$script"; then
        echo "secret-service: the stage of $script does not build the workspace, so not pigeon-sdk" >&2
        return 1
    fi
    ss_stage_passes_the_filter "$script"
}

# ss_stage_covers_the_cli <run.sh>: exit 0 only when the live stage filter selects both the create-identity and
# the recover daemon tests of the cli, the stage builds pigeon-cli and passes the filter to nextest (PS-994,
# PS-1006): without either clause, the first-run choice of that command would lose its only test on a store
# that answers, and the count check alone would follow a lowered count.
ss_stage_covers_the_cli() {
    local script=$1
    ss_stage_covers_clause "$script" "$SS_CLI_CLAUSE" "cli create-identity daemon tests" || return 1
    ss_stage_covers_clause "$script" "$SS_CLI_RECOVER_CLAUSE" "cli recover daemon tests" || return 1
    if ! ss_stage_builds_workspace "$script"; then
        echo "secret-service: the stage of $script does not build the workspace, so not pigeon-cli" >&2
        return 1
    fi
    ss_stage_passes_the_filter "$script"
}
