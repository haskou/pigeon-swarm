#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/mutants-evidence.py, the one implementation of the kill rule of a generated mutant scope (docs/dev.md, "Group-run mutants"). Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
#
# Each case (`case_ev0` to `case_ev8`, named after the rule it holds) builds a `mutants.out` folder (outcomes.json and log/*) in a temporary directory, with
# nextest line formats, and compares the whole output of the script with the lines it must print, and its exit status: 0 when it read everything and found no
# disk-full mark, 28 for a disk-full mark, non-zero otherwise (`just group-run` records a row from it). Then each rule is broken in a copy of the script
# (a planted bug) and the case that guards it must turn red.
# The fixtures are built here, not stored: a stored `log/` or `*.json` would need a license file each and an ignore rule could drop it from a clean clone.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/mutants-evidence.py

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/mutants-evidence-selftest.XXXXXX")" && pwd -P)
# A shell error in the middle of the run must not end the self-test with status 0: it passes only after its last case.
completed=0
cleanup() {
    rm -rf "$work"
    if [[ $completed -ne 1 ]]; then
        echo "selftest FAIL: stopped before its last case" >&2
        exit 1
    fi
}
trap cleanup EXIT

failures=0
fail() {
    echo "selftest FAIL: $*" >&2
    failures=$((failures + 1))
}

compiling_line='   Compiling pigeon-x v0.1.0 (/tmp/cargo-mutants-w.tmp/crates/x)'
fail_line='        FAIL [   0.011s] pigeon-x tests::the_killer'
# One line of each kind that nextest prints for a test that is no pass; `none` is the end of a run that names no test.
declare -A nextest_line=([FAIL]=$fail_line [SLOW]='        SLOW [> 30.000s] pigeon-x tests::the_hang' [TERMINATING]=' TERMINATING [>120.000s] pigeon-x tests::the_hang'
    [TIMEOUT]='     TIMEOUT [ 120.000s] pigeon-x tests::the_hang' [SIGABRT]='     SIGABRT [   0.500s] pigeon-x tests::the_abort' [SIGTERM]='     SIGTERM [   0.500s] pigeon-x tests::the_abort' [none]='error: test run failed')

# new_out <name>: an empty `mutants.out` folder with the baseline log (Compiling and a pass) and its outcome.
new_out() {
    local out=$work/$1/mutants.out
    mkdir -p "$out/log"
    printf '%s\n' "$compiling_line" '        PASS [   0.010s] pigeon-x tests::the_killer' >"$out/log/baseline.log"
    printf '%s\n' "$out"
}

# add_row <out> <log name> <summary> <log text>...: one outcome and its log; the log is exactly the lines given.
add_row() {
    local out=$1 name=$2 summary=$3
    shift 3
    printf '%s\n' "$@" >"$out/log/$name"
    printf '%s %s\n' "$summary" "log/$name" >>"$out/rows"
}

# write_outcomes <out>: outcomes.json from the rows, baseline first, as cargo-mutants writes it.
write_outcomes() {
    python3 -I - "$1" <<'PY'
import json
import sys

out = sys.argv[1]
outcomes = [{"summary": "Success", "log_path": "log/baseline.log"}]
for line in open(out + "/rows", encoding="utf-8"):
    summary, log_path = line.split()
    outcomes.append({"summary": summary, "log_path": log_path})
json.dump({"outcomes": outcomes}, open(out + "/outcomes.json", "w", encoding="utf-8"))
PY
}

# run_script <script> <out>: what the script prints for the folder (its exit status is the status of this function).
run_script() {
    write_outcomes "$2"
    python3 -I "$1" "$2"
}

# expected <out> <no Compiling> <no FAIL> <TIMEOUT> <disk-full>: the five lines the script must print, each list given
# as log names separated by spaces ("-" is empty).
expected() {
    local out=$1 compiling=$2 nofail=$3 timeout=$4 disk=$5
    python3 -I - "$out" "$compiling" "$nofail" "$timeout" "$disk" <<'PY'
import sys

out = sys.argv[1]


def paths(names):
    return [] if names == "-" else ["log/" + name for name in names.split()]


compiling, nofail, timeout, disk = (paths(argument) for argument in sys.argv[2:6])
print("logs without a Compiling line: " + "".join(out + "/" + path + " " for path in compiling))
print("caught logs with no FAIL line, then logs with a TIMEOUT line:")
print("  no FAIL: %s" % nofail)
print("  TIMEOUT: %s" % timeout)
print("disk-full marks: " + "".join(out + "/" + path + " " for path in disk))
PY
}

# Each case_* takes the script to run and returns 0 when the script printed what the case demands.
check() { # check <script> <out> <exit status> <no Compiling> <no FAIL> <TIMEOUT> <disk-full>
    local got want status=0
    got=$(run_script "$1" "$2" 2>&1) || status=$?
    want=$(expected "$2" "$4" "$5" "$6" "$7")
    [[ $status -eq $3 && $got == "$want" ]]
}

# check_unreadable <script> <out>: a non-zero exit status and no evidence line on stdout (the error goes to stderr).
check_unreadable() {
    local got status=0
    got=$(run_script "$1" "$2" 2>/dev/null) || status=$?
    [[ $status -ne 0 && $status -ne 28 && -z $got ]]
}

case_ev0_a_log_with_fail_and_compiling_is_a_kill() {
    local out
    out=$(new_out "ev0.$(basename "$1")")
    add_row "$out" mutant_1.log CaughtMutant "$compiling_line" "$fail_line"
    # A survivor and an unviable mutant have no FAIL line and are not caught rows: they are never listed as "no FAIL".
    add_row "$out" mutant_2.log MissedMutant "$compiling_line" '        PASS [   0.010s] pigeon-x tests::the_killer'
    add_row "$out" mutant_3.log Unviable "$compiling_line" 'error[E0308]: mismatched types'
    check "$1" "$out" 0 - - - -
}

# One row for each order of lines: the first three are kills.
case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill() {
    local out row word lines n=0
    out=$(new_out "ev1.$(basename "$1")")
    for row in 'FAIL SLOW TERMINATING TIMEOUT' FAIL 'SLOW FAIL' TIMEOUT SIGABRT SIGTERM none 'SLOW FAIL TIMEOUT' 'TERMINATING FAIL TIMEOUT'; do
        lines=() n=$((n + 1))
        for word in $row; do lines+=("${nextest_line[$word]}"); done
        add_row "$out" "mutant_$n.log" CaughtMutant "$compiling_line" "${lines[@]}"
    done
    check "$1" "$out" 0 - "mutant_4.log mutant_5.log mutant_6.log mutant_7.log" "mutant_8.log mutant_9.log" -
}

case_ev2_a_timeout_before_the_fail_is_no_kill() {
    local out
    out=$(new_out "ev2.$(basename "$1")")
    add_row "$out" mutant_1.log CaughtMutant "$compiling_line" "${nextest_line[TIMEOUT]}" "$fail_line"
    check "$1" "$out" 0 - - mutant_1.log -
}

case_ev5_a_log_without_compiling_is_listed_and_baseline_is_not() {
    local out
    out=$(new_out "ev5.$(basename "$1")")
    # The baseline log of new_out has a Compiling line; take it out, so only the rule on the baseline name keeps it unlisted.
    printf '%s\n' '        PASS [   0.010s] pigeon-x tests::the_killer' >"$out/log/baseline.log"
    add_row "$out" mutant_1.log CaughtMutant "$fail_line"
    add_row "$out" mutant_2.log CaughtMutant "$compiling_line" "$fail_line"
    check "$1" "$out" 0 mutant_1.log - - -
}

case_ev6_a_disk_full_mark_is_listed() {
    local out
    out=$(new_out "ev6.$(basename "$1")")
    printf '%s\n' "$compiling_line" 'error: No space left on device (os error 28)' >"$out/log/baseline.log"
    add_row "$out" mutant_1.log CaughtMutant "$compiling_line" "$fail_line" 'write failed: No space left on device'
    add_row "$out" mutant_2.log CaughtMutant "$compiling_line" "$fail_line" 'io error: os error 28'
    add_row "$out" mutant_3.log CaughtMutant "$compiling_line" "$fail_line" 'ENOSPC while writing'
    add_row "$out" mutant_4.log CaughtMutant "$compiling_line" "$fail_line"
    check "$1" "$out" 28 - - - "baseline.log mutant_1.log mutant_2.log mutant_3.log"
}

case_ev7_a_malformed_outcomes_file_is_unreadable() {
    local out
    out=$(new_out "ev7.$(basename "$1")")
    add_row "$out" mutant_1.log CaughtMutant "$compiling_line" "$fail_line" 'write failed: No space left on device'
    write_outcomes "$out"
    printf '%s' '{"outcomes": [{"summary": "CaughtMutant", "log_pa' >"$out/outcomes.json"
    # run_script rewrites outcomes.json, so call the script directly on the truncated file.
    local got status=0
    got=$(python3 -I "$1" "$out" 2>/dev/null) || status=$?
    [[ $status -ne 0 && $status -ne 28 && -z $got ]]
}

case_ev8_an_outcome_with_a_missing_log_is_unreadable() {
    local out
    out=$(new_out "ev8.$(basename "$1")")
    add_row "$out" mutant_1.log CaughtMutant "$compiling_line" "$fail_line" 'write failed: No space left on device'
    printf '%s %s\n' CaughtMutant log/mutant_2.log >>"$out/rows"
    check_unreadable "$1" "$out"
}

cases=(
    case_ev0_a_log_with_fail_and_compiling_is_a_kill
    case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill
    case_ev2_a_timeout_before_the_fail_is_no_kill
    case_ev5_a_log_without_compiling_is_listed_and_baseline_is_not
    case_ev6_a_disk_full_mark_is_listed
    case_ev7_a_malformed_outcomes_file_is_unreadable
    case_ev8_an_outcome_with_a_missing_log_is_unreadable
)

for case_name in "${cases[@]}"; do
    "$case_name" "$script" || fail "$case_name: the script did not print the lines the case demands"
done

# A folder the script cannot read is an error, never an empty evidence.
if python3 -I "$script" "$work/no-such-folder" >/dev/null 2>&1; then fail "a missing mutants.out folder exited 0"; fi
if python3 -I "$script" >/dev/null 2>&1; then fail "no argument exited 0"; fi

# --- planted bugs: each copy breaks one rule and the case that guards it must turn red ----------------------------
# plant <name> <old> <new> <case>: a copy of the script with the one line <old> replaced by <new>; it refuses a no-op,
# so a copy can never silently equal the real file, and the named case must fail on the copy.
plant() {
    local name=$1 old=$2 new=$3 case_name=$4 copy=$work/plant-$1.py
    python3 -I - "$script" "$copy" "$old" "$new" <<'PY'
import sys

source, copy, old, new = sys.argv[1:5]
text = open(source, encoding="utf-8").read()
if text.count(old) != 1:
    sys.exit("selftest: planted-bug anchor found %d times: %s" % (text.count(old), old))
open(copy, "w", encoding="utf-8").write(text.replace(old, new))
PY
    if "$case_name" "$copy"; then fail "planted bug $name: $case_name stayed green"; fi
}

plant timeout-check-dropped-ev2 'TIMEOUT_LINE = re.compile(r"^ *TIMEOUT ", re.M)' 'TIMEOUT_LINE = re.compile(r"^ *NEVER ", re.M)' case_ev2_a_timeout_before_the_fail_is_no_kill
# In the merged case: rows 1, then 8 and 9, then 4, then 5, then 6 change; the summary ignored lists the missed and the unviable row of ev0.
plant order-not-compared ' and HUNG_LINE.search(text).start() < fail.start()' '' case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill
plant order-compared-with-the-timeout-only '(SLOW|TERMINATING|TIMEOUT)' '(TIMEOUT)' case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill
plant timeout-alone-accepted 'return NO_FAIL' 'return None if TIMEOUT_LINE.search(text) else NO_FAIL' case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill
plant fail-regex-matches-sigabrt 'FAIL_LINE = re.compile(r"^ *FAIL ", re.M)' 'FAIL_LINE = re.compile(r"^ *(FAIL|SIGABRT) ", re.M)' case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill
plant fail-regex-matches-sigterm 'FAIL_LINE = re.compile(r"^ *FAIL ", re.M)' 'FAIL_LINE = re.compile(r"^ *(FAIL|SIGTERM) ", re.M)' case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill
plant summary-ignored '    if summary != CAUGHT:' '    if False:' case_ev0_a_log_with_fail_and_compiling_is_a_kill
plant fail-regex-matches-nothing 'FAIL_LINE = re.compile(r"^ *FAIL ", re.M)' 'FAIL_LINE = re.compile(r"^ *NEVER ", re.M)' case_ev0_a_log_with_fail_and_compiling_is_a_kill
plant compiling-check-dropped 'COMPILING_MARK = "Compiling"' 'COMPILING_MARK = ""' case_ev5_a_log_without_compiling_is_listed_and_baseline_is_not
plant baseline-log-counted 'BASELINE_LOG = "baseline.log"' 'BASELINE_LOG = "no-such.log"' case_ev5_a_log_without_compiling_is_listed_and_baseline_is_not
plant disk-mark-dropped 'DISK_FULL_MARK = re.compile(r"No space left on device|os error 28|ENOSPC")' 'DISK_FULL_MARK = re.compile(r"^never$")' case_ev6_a_disk_full_mark_is_listed
plant disk-mark-enospc-dropped 'DISK_FULL_MARK = re.compile(r"No space left on device|os error 28|ENOSPC")' 'DISK_FULL_MARK = re.compile(r"No space left on device|os error 28")' case_ev6_a_disk_full_mark_is_listed
plant disk-full-status-dropped 'return DISK_FULL_STATUS if disk_full else 0' 'return 0' case_ev6_a_disk_full_mark_is_listed
plant unreadable-status-dropped '        return 1
    print("\n".join(lines))' '        return 0
    print("\n".join(lines))' case_ev7_a_malformed_outcomes_file_is_unreadable
plant unreadable-status-dropped-ev8 '        return 1
    print("\n".join(lines))' '        return 0
    print("\n".join(lines))' case_ev8_an_outcome_with_a_missing_log_is_unreadable
plant caught-summary-changed 'CAUGHT = "CaughtMutant"' 'CAUGHT = "NoSuchSummary"' case_ev1_only_a_fail_before_the_first_hung_test_is_a_kill

# --- the wiring: ci-selftest runs this file ----------------------------------------------------------------------
# A recipe that dropped the line would leave the rule unproven while every other stage stays green.
awk '$0 ~ "^ci-selftest:" { inside = 1; next } inside && /^[^ \t#]/ { inside = 0 } inside { print }' "$root/justfile" \
    | grep -xF '    bash tools/dev/mutants-evidence-selftest.sh' >/dev/null \
    || fail "the ci-selftest recipe does not run mutants-evidence-selftest.sh"

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: mutants-evidence.py ok"
