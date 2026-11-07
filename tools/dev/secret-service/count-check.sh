#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The count check of `just secret-service` (PS-839, holder E13): the recipe fails unless nextest ran exactly
# the expected number of daemon tests and every one passed, so a recipe that selects nothing, loses a test or
# skips one cannot pass. Sourced by run.sh and by selftest.sh.
#
# A new daemon test raises ss_expected_tests in the same change.

# The daemon tests: 50 in pigeon-platform, 2 in pigeon-crypto, 9 in pigeon-sdk (PS-959), 2 in pigeon-cli (PS-994).
ss_expected_tests() {
    echo 63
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

# The clause of the stage filter that selects the sdk daemon tests (PS-959).
SS_SDK_CLAUSE='(package(pigeon-sdk) & binary(os_keychain_profile_daemon))'

# ss_stage_covers_the_sdk <run.sh>: exit 0 only when the stage filter selects the daemon tests of the sdk and
# the stage builds pigeon-sdk (PS-959, holder H14 and G3): without either, a later sdk-only card would run no
# T1 test of the product path, and the count check alone would follow a lowered count.
ss_stage_covers_the_sdk() {
    local script=$1
    if ! grep -qF -- "$SS_SDK_CLAUSE" "$script"; then
        echo "secret-service: the stage filter of $script does not select the sdk daemon tests" >&2
        return 1
    fi
    if ! grep -qE -- '-p pigeon-sdk( |$)' "$script"; then
        echo "secret-service: the stage of $script does not build pigeon-sdk" >&2
        return 1
    fi
}

# The clause of the stage filter that selects the daemon tests of the cli (PS-994).
SS_CLI_CLAUSE='(package(pigeon-cli) & binary(create_identity_key_store))'

# ss_stage_covers_the_cli <run.sh>: exit 0 only when the stage filter selects the create-identity daemon tests
# of the cli and the stage builds pigeon-cli (PS-994): without either, the first-run choice of the binary would
# lose its only test on a store that answers, and the count check alone would follow a lowered count.
ss_stage_covers_the_cli() {
    local script=$1
    if ! grep -qF -- "$SS_CLI_CLAUSE" "$script"; then
        echo "secret-service: the stage filter of $script does not select the cli daemon tests" >&2
        return 1
    fi
    if ! grep -qE -- '-p pigeon-cli( |$)' "$script"; then
        echo "secret-service: the stage of $script does not build pigeon-cli" >&2
        return 1
    fi
}
