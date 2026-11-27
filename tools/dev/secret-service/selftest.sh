#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the checks of `just secret-service` (PS-839, holder case G5,
# the_recipe_fails_on_zero_or_fewer_tests), each with a planted bug.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/secret-service/count-check.sh
source "$here/count-check.sh"
# shellcheck source=tools/dev/secret-service/ban-control.sh
source "$here/ban-control.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
log=$work/log

fail() {
    echo "secret-service selftest: FAIL: $*" >&2
    exit 1
}

accepts() {
    printf '%s\n' "$2" >"$log"
    ss_check_count "$log" "$1" >"$work/err" 2>&1 || fail "refused a good summary: $2: $(cat "$work/err")"
}

refuses() {
    printf '%s\n' "$2" >"$log"
    if ss_check_count "$log" "$1" >"$work/err" 2>&1; then
        fail "accepted: $2"
    fi
    [[ -s $work/err ]] || fail "refused without a message: $2"
}

# The count check on real nextest summary lines.
accepts 33 '     Summary [  31.112s] 33 tests run: 33 passed, 4123 skipped'
accepts 33 '     Summary [  31.112s] 33 tests run: 33 passed'
accepts 1 '     Summary [   1.000s] 1 test run: 1 passed, 2 skipped'
# Planted: zero tests.
refuses 33 '     Summary [   0.001s] 0 tests run: 0 passed, 4123 skipped'
# Planted: fewer tests.
refuses 33 '     Summary [  30.000s] 32 tests run: 32 passed, 4124 skipped'
# Planted: more tests than the recipe names.
refuses 33 '     Summary [  30.000s] 34 tests run: 34 passed'
# Planted: a skip, a failure, a flaky pass, a leak.
refuses 33 '     Summary [  30.000s] 32 tests run: 32 passed, 1 skipped'
refuses 33 '     Summary [  30.000s] 33 tests run: 32 passed, 1 failed, 4123 skipped'
refuses 33 '     Summary [  30.000s] 33 tests run: 33 passed (1 flaky), 4123 skipped'
refuses 33 '     Summary [  30.000s] 33 tests run: 33 passed (1 leaky), 4123 skipped'
# Planted: no summary, an empty log, two summaries, a missing log.
refuses 33 'no summary here'
: >"$log"
if ss_check_count "$log" 33 >/dev/null 2>"$work/err"; then fail "accepted an empty log"; fi
printf '%s\n%s\n' '     Summary [ 1.0s] 33 tests run: 33 passed' '     Summary [ 1.0s] 33 tests run: 33 passed' >"$log"
if ss_check_count "$log" 33 >/dev/null 2>"$work/err"; then fail "accepted two summaries"; fi
if ss_check_count "$work/none" 33 >/dev/null 2>"$work/err"; then fail "accepted a missing log"; fi

# The name prefix of cross-ns.sh (PS-982): the studio form only.
for good in pigeon-ps982 pigeon-ps982-r2; do
    ss_cross_ns_prefix_ok "$good" || fail "refused the prefix $good"
done
for bad in '' ps982 pigeon- pigeon-PS982 'pigeon-ps982 x' pigeon-ps/982 pigeon--ps982 pigeon-ps982- '-pigeon-ps982'; do
    if ss_cross_ns_prefix_ok "$bad"; then fail "accepted the prefix '$bad'"; fi
done

# The table of the bans against clippy.toml, both ways.
config=$work/clippy.toml
for entry in "${SS_BAN_ENTRIES[@]}"; do
    printf '{ path = "%s", reason = "r" },\n' "${entry%:*}"
done >"$config"
ss_ban_table_matches_config "$config" || fail "refused a matching table"
grep -v 'send_all' "$config" >"$work/short.toml"
if ss_ban_table_matches_config "$work/short.toml" >/dev/null 2>"$work/err"; then fail "accepted a missing entry"; fi
# Planted (PS-982): each ban of a read of the peer credentials is checked like the zbus entries.
for dropped in 'rustix::net::sockopt::socket_peercred' 'zbus::connection::Connection::peer_creds' \
    'rustix::net::sockopt::set_socket_passcred' 'nix::sys::socket::setsockopt' 'rustix::net::recvmsg'; do
    grep -vF "\"$dropped\"" "$config" >"$work/short.toml"
    if ss_ban_table_matches_config "$work/short.toml" >/dev/null 2>"$work/err"; then fail "accepted a config without $dropped"; fi
done
{
    cat "$config"
    printf '{ path = "zbus::Extra::call", reason = "r" },\n'
} >"$work/long.toml"
if ss_ban_table_matches_config "$work/long.toml" >/dev/null 2>"$work/err"; then fail "accepted an extra entry"; fi
# The file bans of the durability barrier (`rustix::fs::`) are not this table's: an extra one is accepted, while an
# extra rustix entry of another module, or of a module whose name only starts with `fs`, is refused.
{
    cat "$config"
    printf '{ path = "rustix::fs::unlink", reason = "r" },\n'
} >"$work/fs.toml"
ss_ban_table_matches_config "$work/fs.toml" || fail "refused a config with a rustix::fs file ban"
# The randomness bans (`rustix::rand::`) are not this table's either (the control crate has no `rand` feature): an extra one
# is accepted, while a module whose name only starts with `rand` is refused.
{
    cat "$config"
    printf '{ path = "rustix::rand::getrandom_uninit", reason = "r" },\n'
} >"$work/rand.toml"
ss_ban_table_matches_config "$work/rand.toml" || fail "refused a config with a rustix::rand randomness ban"
for extra in 'rustix::net::Extra' 'rustix::fsx::unlink' 'rustix::randx::getrandom'; do
    {
        cat "$config"
        printf '{ path = "%s", reason = "r" },\n' "$extra"
    } >"$work/extra.toml"
    if ss_ban_table_matches_config "$work/extra.toml" >/dev/null 2>"$work/err"; then fail "accepted an extra $extra entry"; fi
done
: >"$work/empty.toml"
if ss_ban_table_matches_config "$work/empty.toml" >/dev/null 2>"$work/err"; then fail "accepted an empty file"; fi

# The lint output against the table.
output=$work/output
good_output() {
    local entry index wanted
    for entry in "${SS_BAN_ENTRIES[@]}"; do
        wanted=${entry##*:}
        for ((index = 0; index < wanted; index++)); do
            printf 'error: use of a disallowed method \140%s\140\n' "${entry%:*}"
        done
    done
}
good_output >"$output"
ss_ban_output_matches "$output" || fail "refused a good lint output"
grep -v 'Builder::socket' "$output" >"$work/lost"
if ss_ban_output_matches "$work/lost" >/dev/null 2>"$work/err"; then fail "accepted a ban that did not fire"; fi
grep -v 'socket_peercred' "$output" >"$work/lost"
if ss_ban_output_matches "$work/lost" >/dev/null 2>"$work/err"; then fail "accepted a rustix ban that did not fire"; fi
awk '/peer_creds/ && !seen { seen = 1; next } { print }' "$output" >"$work/lost"
if ss_ban_output_matches "$work/lost" >/dev/null 2>"$work/err"; then fail "accepted a ban that fired in one shape of two"; fi
{
    cat "$output"
    printf 'error: use of a disallowed method \140zbus::Other::call\140\n'
} >"$work/extra"
if ss_ban_output_matches "$work/extra" >/dev/null 2>"$work/err"; then fail "accepted an unlisted ban"; fi
{
    cat "$output"
    printf 'warning: unusable entry in clippy.toml\n'
} >"$work/unusable"
if ss_ban_output_matches "$work/unusable" >/dev/null 2>"$work/err"; then fail "accepted an unusable entry"; fi
: >"$work/none-fired"
if ss_ban_output_matches "$work/none-fired" >/dev/null 2>"$work/err"; then fail "accepted an empty lint output"; fi

# The crate of the control: the pin comes from the root manifest, and a manifest without one is refused.
mkdir -p "$work/root/crates/platform"
printf 'zbus = { version = "=1.2.3" }\nnix = { version = "=7.8.9", features = ["socket"] }\nrustix = { version = "4.5.6", features = ["std"] }\nother = "1"\n' >"$work/root/Cargo.toml"
: >"$work/root/Cargo.lock"
: >"$work/root/crates/platform/clippy.toml"
(cd "$work/root" && ss_write_control_crate "$work/control") || fail "refused a root manifest with a pin"
grep -qxF 'zbus = { version = "=1.2.3" }' "$work/control/Cargo.toml" || fail "the control lost the pin of zbus"
grep -qxF 'nix = { version = "=7.8.9", features = ["socket"] }' "$work/control/Cargo.toml" || fail "the control lost the pin of nix"
grep -qxF 'rustix = { version = "4.5.6", default-features = false, features = ["std", "net"] }' "$work/control/Cargo.toml" ||
    fail "the control lost the rustix version or its net feature"
if grep -qF 'other' "$work/control/Cargo.toml"; then fail "the control took another row of the manifest"; fi
for wanted in clippy.toml Cargo.lock src/main.rs; do
    [[ -f "$work/control/$wanted" ]] || fail "the control has no $wanted"
done
printf 'other = "1"\n' >"$work/root/Cargo.toml"
if (cd "$work/root" && ss_write_control_crate "$work/no-pin") >/dev/null 2>"$work/err"; then
    fail "accepted a root manifest without a pin"
fi
printf 'zbus = { version = "=1.2.3" }\nrustix = { version = "4.5.6" }\nother = "1"\n' >"$work/root/Cargo.toml"
if (cd "$work/root" && ss_write_control_crate "$work/no-nix") >/dev/null 2>"$work/err"; then
    fail "accepted a root manifest without a nix row"
fi
printf 'zbus = { version = "=1.2.3" }\nnix = { version = "=7.8.9" }\nother = "1"\n' >"$work/root/Cargo.toml"
if (cd "$work/root" && ss_write_control_crate "$work/no-rustix") >/dev/null 2>"$work/err"; then
    fail "accepted a root manifest without a rustix row"
fi

# The stage covers the daemon tests of the sdk (PS-959, holder H14 and G3) and of the cli (PS-994, PS-1006),
# both ways: the real run.sh passes, and each planted copy is refused for its own cause. The checks read live
# text only (PS-1006): a clause or a package flag kept in a comment, a second or malformed assignment of the
# filter, and a filter that nextest never gets must each be refused, and the message names the cause, so a
# planted edit that breaks something else cannot pass for the control it stands for.
ss_stage_covers_the_sdk "$here/run.sh" || fail "refused the real run.sh for the sdk"
ss_stage_covers_the_cli "$here/run.sh" || fail "refused the real run.sh for the cli"

# The Python program of plant, kept in a quoted heredoc so its text stays literal (a `$` in it is Python's, never
# the shell's) and no single-quoted program carries a `$` for shellcheck to flag (SC2016).
PLANT_PROGRAM=$(cat <<'PYTHON'
import sys

source, target, operation, text = sys.argv[1:5]
lines = open(source).read().split("\n")
found = [number for number, line in enumerate(lines) if line.startswith("SS_FILTER=\"")]
assert len(found) == 1, "run.sh has not exactly one SS_FILTER line"
at = found[0]
live = lines[at]
if operation == "clause-to-comment":
    lines[at:at + 1] = ["# " + text, live.replace(" | " + text, "")]
elif operation == "clause-removed":
    lines[at] = live.replace(" | " + text, "")
elif operation == "old-filter-commented":
    lines[at:at + 1] = ["# " + live, live.replace(" | " + text, "")]
elif operation == "duplicate":
    lines.insert(at + 1, live)
elif operation == "second-indented":
    lines.insert(at + 1, "    SS_FILTER=\"(package(pigeon-platform))\"")
elif operation == "second-exported":
    lines.insert(at + 1, "export SS_FILTER=\"(package(pigeon-platform))\"")
elif operation == "appended":
    lines.insert(at + 1, "SS_FILTER+=\" | (package(pigeon-platform))\"")
elif operation == "trailing-comment":
    lines[at] = live + " # (package(pigeon-cli) & binary(recover_key_store))"
elif operation == "no-assignment":
    del lines[at]
elif operation == "flag-to-comment":
    body = "\n".join(lines)
    assert text + " " in body, "run.sh has no such flag"
    lines = body.replace(text + " ", "").split("\n")
    lines.insert(at, "# " + text)
elif operation == "flag-removed":
    lines = "\n".join(lines).replace(text + " ", "").split("\n")
elif operation == "filter-not-passed":
    lines = "\n".join(lines).replace("-E \"$SS_FILTER\"", "").split("\n")
elif operation == "filter-passed-in-comment":
    body = "\n".join(lines).replace("-E \"$SS_FILTER\"", "")
    lines = body.split("\n")
    lines.insert(at, "# nextest run -E \"$SS_FILTER\"")
else:
    raise SystemExit("unknown operation " + operation)
open(target, "w").write("\n".join(lines))
PYTHON
)

# plant <copy> <operation> [text]: writes to <copy> a copy of run.sh with one planted edit of the live
# SS_FILTER line (or of the lines around it) and fails if the copy equals the original. The edit is a precise
# text edit, never a grep -v of a whole line, which would drop every clause and prove nothing specific.
plant() {
    python3 -I -c "$PLANT_PROGRAM" "$here/run.sh" "$1" "$2" "${3:-}" || fail "the control $2 could not be planted"
    if cmp -s "$here/run.sh" "$1"; then fail "the control $2 changed nothing"; fi
}

# refused_for <function> <copy> <message part> <what>: exit 0 only when the function refuses the copy with a
# message that holds the part.
refused_for() {
    if "$1" "$2" >/dev/null 2>"$work/err"; then
        fail "accepted: $4"
    fi
    grep -qF -- "$3" "$work/err" || fail "refused for another cause than '$3': $4: $(cat "$work/err")"
}

# The reviewer's probe of PS-1006 (SL-PS1006-REV, F-A): the old filter kept in a comment, the new one without
# the recover clause, and the clause check would find the clause in the comment.
plant "$work/probe.sh" old-filter-commented "$SS_CLI_RECOVER_CLAUSE"
refused_for ss_stage_covers_the_cli "$work/probe.sh" "does not select the cli recover daemon tests" \
    "a filter whose old copy in a comment holds the recover clause"

# One clause removed from the live filter and kept only in a comment, for each of the three clauses.
plant "$work/sdk-clause-comment.sh" clause-to-comment "$SS_SDK_CLAUSE"
refused_for ss_stage_covers_the_sdk "$work/sdk-clause-comment.sh" "does not select the sdk daemon tests" \
    "the sdk clause only in a comment"
plant "$work/cli-clause-comment.sh" clause-to-comment "$SS_CLI_CLAUSE"
refused_for ss_stage_covers_the_cli "$work/cli-clause-comment.sh" "does not select the cli create-identity daemon tests" \
    "the create-identity clause only in a comment"
plant "$work/cli-recover-clause-comment.sh" clause-to-comment "$SS_CLI_RECOVER_CLAUSE"
refused_for ss_stage_covers_the_cli "$work/cli-recover-clause-comment.sh" "does not select the cli recover daemon tests" \
    "the recover clause only in a comment"

# One clause removed outright, one control per clause: each removes only its own clause text, so a check that
# read one clause only would accept the other copy.
plant "$work/no-sdk-clause.sh" clause-removed "$SS_SDK_CLAUSE"
refused_for ss_stage_covers_the_sdk "$work/no-sdk-clause.sh" "does not select the sdk daemon tests" \
    "a filter without the sdk daemon tests"
plant "$work/no-cli-clause.sh" clause-removed "$SS_CLI_CLAUSE"
refused_for ss_stage_covers_the_cli "$work/no-cli-clause.sh" "does not select the cli create-identity daemon tests" \
    "a filter without the cli create-identity daemon tests"
plant "$work/no-cli-recover-clause.sh" clause-removed "$SS_CLI_RECOVER_CLAUSE"
refused_for ss_stage_covers_the_cli "$work/no-cli-recover-clause.sh" "does not select the cli recover daemon tests" \
    "a filter without the cli recover daemon tests"

# The workspace flag only in a comment, and the workspace flag removed outright (the stage then builds the root package only).
plant "$work/workspace-comment.sh" flag-to-comment "--workspace"
refused_for ss_stage_covers_the_sdk "$work/workspace-comment.sh" "does not build the workspace, so not pigeon-sdk" \
    "the workspace flag only in a comment (sdk)"
refused_for ss_stage_covers_the_cli "$work/workspace-comment.sh" "does not build the workspace, so not pigeon-cli" \
    "the workspace flag only in a comment (cli)"
plant "$work/no-workspace.sh" flag-removed "--workspace"
refused_for ss_stage_covers_the_sdk "$work/no-workspace.sh" "does not build the workspace, so not pigeon-sdk" \
    "a stage that does not build the workspace (sdk)"
refused_for ss_stage_covers_the_cli "$work/no-workspace.sh" "does not build the workspace, so not pigeon-cli" \
    "a stage that does not build the workspace (cli)"

# The assignment of the filter: two of them (a copy, an indented one, an exported one, an append), none, and a
# trailing comment on the only one. Both functions refuse each.
for operation in duplicate second-indented second-exported appended; do
    plant "$work/two-$operation.sh" "$operation"
    for covers in ss_stage_covers_the_sdk ss_stage_covers_the_cli; do
        refused_for "$covers" "$work/two-$operation.sh" "live SS_FILTER assignments, expected one" \
            "two assignments of the filter ($operation)"
    done
done
plant "$work/no-assignment.sh" no-assignment
plant "$work/trailing-comment.sh" trailing-comment
for covers in ss_stage_covers_the_sdk ss_stage_covers_the_cli; do
    refused_for "$covers" "$work/no-assignment.sh" "has no live SS_FILTER assignment" "no assignment of the filter"
    refused_for "$covers" "$work/trailing-comment.sh" "is not a plain quoted value alone at column 0" \
        "a trailing comment on the assignment of the filter"
done

# A filter that is assigned and never handed to nextest, or handed only in a comment.
plant "$work/filter-not-passed.sh" filter-not-passed
plant "$work/filter-passed-in-comment.sh" filter-passed-in-comment
for covers in ss_stage_covers_the_sdk ss_stage_covers_the_cli; do
    refused_for "$covers" "$work/filter-not-passed.sh" "hands the filter to nextest on 0 live lines" \
        "a filter nextest never gets"
    refused_for "$covers" "$work/filter-passed-in-comment.sh" "hands the filter to nextest on 0 live lines" \
        "a filter handed to nextest only in a comment"
done

# A negated or enlarged copy of a clause is not the clause.
negated=$work/negated.sh
python3 -I -c 'import sys; text = open(sys.argv[1]).read(); open(sys.argv[2], "w").write(text.replace(" | " + sys.argv[3], " | !" + sys.argv[3]))' \
    "$here/run.sh" "$negated" "$SS_CLI_RECOVER_CLAUSE"
cmp -s "$here/run.sh" "$negated" && fail "the control did not negate the recover clause"
refused_for ss_stage_covers_the_cli "$negated" "does not select the cli recover daemon tests" "a negated recover clause"

# The stage log decides (PS-1006, SL-PS1006-REV holder): the reviewed table of SS_STAGE_GROUPS, tallied from the
# result lines of the stage's own nextest log, with a planted log for each way a group can be lost. No text
# parse of run.sh can hold this, since any shape of bash can change what nextest really runs; the planted logs
# are what such a run would leave. Each control is refused for its own cause, by the message.
[[ $(ss_expected_tests) -eq 85 ]] || fail "the table does not sum to 85: $(ss_expected_tests)"
platform_text=${SS_STAGE_GROUPS[0]#*:}
create_text=${SS_STAGE_GROUPS[3]#*:}
recover_text=${SS_STAGE_GROUPS[4]#*:}
stage_log=$work/stage.log

# emit_lines <status> <row text> <count>: that many nextest result lines of the status for the row.
emit_lines() {
    local index
    for ((index = 1; index <= $3; index++)); do
        printf '        %s [   0.100s] (%2d/85) %stest_%d\n' "$1" "$index" "$2" "$index"
    done
}

# start_stage_log: the header and every row but the recover row (the four before it and the approve-link row
# after it), all clean.
start_stage_log() {
    local index row
    printf '    Starting 85 tests across 6 binaries (292 tests and 69 binaries skipped)\n' >"$stage_log"
    for index in 0 1 2 3 5; do
        row=${SS_STAGE_GROUPS[index]}
        emit_lines PASS "${row#*:}" "${row%%:*}" >>"$stage_log"
    done
}

# end_stage_log <total>: the nextest summary line of a run that says <total> tests passed.
end_stage_log() {
    printf '     Summary [  71.959s] %s tests run: %s passed, 292 skipped\n' "$1" "$1" >>"$stage_log"
}

# refuses_stage <message part> <what>: the stage log is refused with a message that holds the part.
refuses_stage() {
    if ss_check_stage "$stage_log" >/dev/null 2>"$work/err"; then
        fail "accepted: $2"
    fi
    grep -qF -- "$1" "$work/err" || fail "refused for another cause than '$1': $2: $(cat "$work/err")"
}

start_stage_log
emit_lines PASS "$recover_text" 1 >>"$stage_log"
end_stage_log 85
ss_check_stage "$stage_log" >/dev/null 2>"$work/err" || fail "refused the clean stage log: $(cat "$work/err")"

# Lowered: the recover test dropped from what nextest runs, and the count lowered with it (85 - 1 = 84).
start_stage_log
end_stage_log 84
refuses_stage "expected 85 tests run and passed" "a stage log of 84 of 84 with no recover test"

# The recover binary named only on a FAIL or a SKIP line, with a summary that says 85 passed.
for status in FAIL SKIP; do
    start_stage_log
    emit_lines "$status" "$recover_text" 1 >>"$stage_log"
    end_stage_log 85
    refuses_stage "has 0 PASS lines of 'pigeon-cli::recover_key_store', the table requires 1" \
        "the recover test only on a $status line"
done

# Two PASS lines where one is required: the row is over its count (with a row of one, an under-count is the
# zero-line case the controls around this one hold).
start_stage_log
emit_lines PASS "$recover_text" 2 >>"$stage_log"
end_stage_log 85
refuses_stage "has 2 PASS lines of 'pigeon-cli::recover_key_store', the table requires 1" "two recover PASS lines"

# The recover PASS line replaced by a PASS line of another binary at an equal total.
start_stage_log
emit_lines PASS "pigeon-sdk::another_ignored_binary " 1 >>"$stage_log"
end_stage_log 85
refuses_stage "has 0 PASS lines of 'pigeon-cli::recover_key_store', the table requires 1" \
    "the recover test swapped for another binary at an equal total"

# The recover PASS line replaced by one more PASS line of the create-identity row: the row is over its count.
start_stage_log
emit_lines PASS "$create_text" 1 >>"$stage_log"
end_stage_log 85
refuses_stage "has 3 PASS lines of 'pigeon-cli::create_identity_key_store', the table requires 2" \
    "the recover test swapped for one more create-identity test"

# One platform test lost and one recover test too many at an equal total: the row of platform is under its count.
start_stage_log
grep -vF -- "${platform_text}test_72" "$stage_log" >"$work/short.log" || fail "the control found no platform line to drop"
cp "$work/short.log" "$stage_log"
emit_lines PASS "$recover_text" 2 >>"$stage_log"
end_stage_log 85
refuses_stage "has 73 PASS lines of 'pigeon-platform keystore::secret_service::daemon_tests::', the table requires 74" \
    "a platform test lost and a recover test too many"

# The recover binary named on lines that are not result lines.
start_stage_log
printf '%s\n' "note: PASS [   0.100s] ( 1/85) ${recover_text}test_1" "# PASS [   0.100s] ( 2/85) ${recover_text}test_2" >>"$stage_log"
end_stage_log 85
refuses_stage "has 0 PASS lines of 'pigeon-cli::recover_key_store', the table requires 1" \
    "the recover test named on lines that are not result lines"

# The start probe of control.py (wait_until_it_answers), both ways, against a real keyring: a healthy one starts, and one
# stopped (SIGSTOP) after its default collection exists makes start-keyring fail within its bound with a TimeoutError that
# names the call that got no answer. Without the bound dbus-python waits 25 s and the message names no call; a probe that
# returned early would let start-keyring return. This case needs the test daemons, which only the derived image of
# `just secret-service` carries: `ci-selftest` runs this file in the main image and says so there, while run.sh of the
# stage refuses a missing daemon, so the stage cannot go green without this case having run.
START_PROBE_PROGRAM=$(cat <<'PYTHON'
import importlib.util
import os
import signal
import sys
import time

path, mode = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("control", path)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)

if mode == "stalled":
    probe = control.wait_until_it_answers

    def stalled(bus, login):
        # The default collection exists when start_keyring calls this: stop the keyring, then run the real probe.
        for process in control.keyring_processes():
            os.kill(process, signal.SIGSTOP)
        return probe(bus, login)

    control.wait_until_it_answers = stalled

started = time.monotonic()
try:
    control.start_keyring([])
except TimeoutError as error:
    elapsed = time.monotonic() - started
    print(f"start-keyring raised after {elapsed:.1f} s: TimeoutError: {error}")
    if mode != "stalled":
        sys.exit("a healthy keyring made start-keyring fail")
    wanted = "the keyring did not answer the first call within"
    if wanted not in str(error):
        sys.exit(f"the error does not name the call that got no answer ('{wanted}')")
    # The bound is one call of the probe plus the start of the daemon; dbus-python alone would wait 25 s.
    if elapsed > control.CALL_TIMEOUT_SECONDS + 5:
        sys.exit(f"start-keyring took {elapsed:.1f} s, over its bound of {control.CALL_TIMEOUT_SECONDS} s plus 5 s")
else:
    print("start-keyring returned")
    if mode == "stalled":
        sys.exit("start-keyring returned with a stopped keyring")
PYTHON
)

if command -v gnome-keyring-daemon >/dev/null && command -v dbus-run-session >/dev/null && python3 -I -c 'import dbus' 2>/dev/null; then
    for mode in healthy stalled; do
        if ! bash "$here/session.sh" python3 -I -c "$START_PROBE_PROGRAM" "$here/control.py" "$mode" >"$work/probe.out" 2>"$work/probe.err"; then
            fail "start probe, $mode keyring: $(cat "$work/probe.out" "$work/probe.err")"
        fi
        if [[ $mode == stalled ]]; then
            grep -qF -- "TimeoutError: the keyring did not answer the first call within" "$work/probe.out" ||
                fail "start probe, stalled keyring: no TimeoutError naming the call: $(cat "$work/probe.out")"
        else
            grep -qxF -- "start-keyring returned" "$work/probe.out" || fail "start probe, healthy keyring: $(cat "$work/probe.out")"
        fi
        echo "secret-service selftest: start probe, $mode keyring: $(grep -F start-keyring "$work/probe.out")"
    done
else
    echo "secret-service selftest: start probe case not run here: no test daemons (it runs in just secret-service)"
fi

echo "secret-service selftest: ok"
