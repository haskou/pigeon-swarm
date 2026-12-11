#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the free-disk guard. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# The assertions run against the real guard (tools/dev/disk-guard.sh) and then
# against a planted-bug guard that always passes; the control requires the
# assertions to catch it. Fake `df -Pk` output stands in for the Docker VM.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/disk-guard.sh
source "$here/disk-guard.sh"

# fake_df <available-kib>: what `df -Pk /t` prints in the container.
fake_df() {
  printf 'Filesystem     1024-blocks     Used Available Capacity Mounted on\n'
  printf '/dev/vda1         81986968 41264636 %s      54%% /t\n' "$1"
}

gib() { echo $(($1 * 1024 * 1024)); }

# planted_bug_evaluate: the bug a careless edit would make, a guard that never
# refuses (it ignores the free space and does not parse the input).
# shellcheck disable=SC2329 # called through check_evaluator's "$fn"
planted_bug_evaluate() { cat >/dev/null; return 0; }

# check_evaluator <function>: returns 0 when every assertion holds, else prints
# each failure and returns 1.
check_evaluator() {
  local fn=$1 failed=0 err rc

  expect_pass() { # <label> <min-gb> <df-output>
    if ! err=$(printf '%s\n' "$3" | "$fn" "$2" pigeon-target 2>&1); then
      echo "FAIL $1: refused but should pass: $err"; failed=1
    fi
  }
  expect_refuse() { # <label> <min-gb> <df-output> <message fragment> <exit code>
    rc=0
    err=$(printf '%s\n' "$3" | "$fn" "$2" pigeon-target 2>&1) || rc=$?
    if [ "$rc" -eq 0 ]; then
      echo "FAIL $1: passed but should refuse"; failed=1
    elif [ "$rc" -ne "$5" ]; then
      echo "FAIL $1: exit $rc, wanted $5: $err"; failed=1
    elif ! grep -qF -- "$4" <<<"$err"; then
      echo "FAIL $1: message lacks '$4': $err"; failed=1
    fi
  }

  expect_pass "high space" 10 "$(fake_df "$(gib 120)")"
  expect_pass "exactly the threshold" 10 "$(fake_df "$(gib 10)")"
  expect_refuse "low space" 10 "$(fake_df "$(gib 3)")" "nearly full" 1
  expect_refuse "one KiB under the threshold" 10 "$(fake_df $(($(gib 10) - 1)))" "nearly full" 1
  expect_refuse "no space at all" 10 "$(fake_df 0)" "0 GiB free" 1
  expect_refuse "message names the next step" 10 "$(fake_df "$(gib 3)")" "docker volume rm" 1
  expect_refuse "message protects other volumes" 10 "$(fake_df "$(gib 3)")" "never someone else's" 1
  expect_refuse "message states the free figure" 10 "$(fake_df "$(gib 3)")" "3 GiB free" 1
  expect_refuse "message states the threshold" 10 "$(fake_df "$(gib 3)")" "at least 10 GiB" 1
  expect_refuse "message forbids the shared clean" 10 "$(fake_df "$(gib 3)")" "@clean --all" 1
  expect_pass "threshold 0 turns the check off" 0 "$(fake_df 0)"
  expect_refuse "unparseable: empty output" 10 "" "expected 2 lines" 2
  expect_refuse "unparseable: header only" 10 "$(fake_df 1 | sed -n 1p)" "expected 2 lines" 2
  expect_refuse "unparseable: not df output" 10 "$(printf 'oops\nnothing here\n')" "not 'df -Pk' output" 2
  expect_refuse "unparseable: text in Available" 10 "$(fake_df lots)" "not a number" 2
  expect_refuse "unparseable: missing field" 10 \
    "$(printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 1 2 3 4\n')" "6 fields" 2
  expect_refuse "unparseable: extra lines" 10 "$(fake_df 1; fake_df 1 | sed -n 2p)" "expected 2 lines" 2
  expect_refuse "threshold not a number" abc "$(fake_df "$(gib 120)")" "whole number" 2
  expect_refuse "threshold negative" -5 "$(fake_df "$(gib 120)")" "whole number" 2
  expect_refuse "threshold empty" "" "$(fake_df "$(gib 120)")" "whole number" 2
  return "$failed"
}

# A text of at least 1 MiB (the pipe holds 64 KiB), so a writer that loses its reader cannot finish by luck.
long_df_text=$(awk 'BEGIN { for (line = 0; line < 22000; line++) print "padding line of a long df text, not a df row" }')

# planted_early_return_evaluate: a past bug, an evaluator that returns before it reads the pipe.
# shellcheck disable=SC2329 # called through check_early_return's "$fn"
planted_early_return_evaluate() { return 0; }

# check_early_return <function>: the evaluator is the reader of a pipe, and a pipeline under pipefail fails when
# its writer is killed by SIGPIPE. For each early return of the real evaluator (threshold 0, unusable threshold)
# the writer of 1 MiB must finish (status 0) and the evaluator must keep its own status. No timing: a reader that
# returns without reading always loses a writer of 1 MiB.
check_early_return() {
  local fn=$1 failed=0
  pipeline_statuses() { # <min-gb>: "writer=<status> reader=<status>", after the evaluator's own stderr text
    set +e
    printf '%s\n' "$long_df_text" | "$fn" "$1" pigeon-target 2>&1
    set -- "${PIPESTATUS[@]}"
    echo "writer=$1 reader=$2"
  }
  expect_statuses() { # <label> <min-gb> <statuses>
    local out line
    out=$(pipeline_statuses "$2")
    line=${out##*$'\n'}
    if [ "$line" != "$3" ]; then echo "FAIL $1: wanted '$3', got '$line'"; failed=1; fi
  }
  expect_statuses "threshold 0 returns before parsing" 0 "writer=0 reader=0"
  expect_statuses "an unusable threshold returns before parsing" abc "writer=0 reader=2"
  return "$failed"
}

# check_wanted: which command lines trigger the check.
check_wanted() {
  local failed=0
  yes_for() { disk_guard_wanted "$@" || { echo "FAIL not checked: $*"; failed=1; }; }
  no_for() { ! disk_guard_wanted "$@" || { echo "FAIL checked: $*"; failed=1; }; }
  yes_for cargo build --locked
  yes_for just ci
  yes_for env TRYBUILD=overwrite cargo test
  yes_for sh -c "cd x && cargo build"
  yes_for /usr/local/cargo/bin/cargo --version
  no_for ls -la
  no_for bash
  no_for cat Cargo.toml
  no_for sh -c "echo cargoish justice"
  no_for
  return "$failed"
}

status=0

echo "real guard: evaluation"
if check_evaluator disk_guard_evaluate; then echo "  ok"; else status=1; fi

echo "real guard: an early return still reads the pipe (1 MiB writer)"
if check_early_return disk_guard_evaluate; then echo "  ok"; else status=1; fi

echo "real guard: which commands are checked"
if check_wanted; then echo "  ok"; else status=1; fi

echo "real guard: the default threshold is the documented constant"
if [ "$DISK_GUARD_DEFAULT_MIN_FREE_GB" = 10 ]; then echo "  ok"; else
  echo "FAIL default is $DISK_GUARD_DEFAULT_MIN_FREE_GB; docs/dev.md and ./dev @help say 10"; status=1
fi

echo "real guard: disk_guard_run with a fake df"
# shellcheck disable=SC2329 # replaces the docker call; invoked by disk_guard_run
disk_guard_measure() { fake_df "$FAKE_AVAILABLE_KIB"; }
FAKE_AVAILABLE_KIB=$(gib 120)
if err=$(DEV_MIN_FREE_GB='' disk_guard_run image pigeon-target 2>&1); then
  echo "FAIL: an empty DEV_MIN_FREE_GB passed"; status=1
elif ! grep -qF "whole number" <<<"$err"; then
  echo "FAIL: empty DEV_MIN_FREE_GB gave the wrong message: $err"; status=1
else echo "  ok an empty DEV_MIN_FREE_GB is refused"; fi
unset DEV_MIN_FREE_GB
if disk_guard_run image pigeon-target; then echo "  ok default passes on 120 GiB"; else
  echo "FAIL: 120 GiB refused with the default threshold"; status=1
fi
FAKE_AVAILABLE_KIB=$(gib 3)
if err=$(disk_guard_run image pigeon-target 2>&1); then
  echo "FAIL: 3 GiB passed with the default threshold"; status=1
elif ! grep -qF "3 GiB free" <<<"$err"; then
  echo "FAIL: refusal at 3 GiB gave the wrong message: $err"; status=1
else echo "  ok default refuses 3 GiB"; fi
if DEV_MIN_FREE_GB=2 disk_guard_run image pigeon-target; then echo "  ok DEV_MIN_FREE_GB=2 passes on 3 GiB"; else
  echo "FAIL: DEV_MIN_FREE_GB=2 refused 3 GiB"; status=1
fi
# shellcheck disable=SC2329 # replaces the docker call; invoked by disk_guard_run
disk_guard_measure() { echo "docker said no" >&2; return 125; }
if err=$(disk_guard_run image pigeon-target 2>&1); then
  echo "FAIL: a failing docker passed"; status=1
elif ! grep -qF "docker said no" <<<"$err"; then
  echo "FAIL: docker stderr was swallowed: $err"; status=1
else echo "  ok a failing docker stops the command and keeps its stderr"; fi

echo "planted-bug control: the assertions must catch a guard that never refuses"
if check_evaluator planted_bug_evaluate >/dev/null; then
  echo "FAIL control: the planted bug went unnoticed"; status=1
else echo "  ok caught"; fi

echo "planted-bug control: the early-return assertions must catch an evaluator that returns before it reads"
if check_early_return planted_early_return_evaluate >/dev/null; then
  echo "FAIL control: the planted early return went unnoticed"; status=1
else echo "  ok caught"; fi

# The warm-volume rebuild script shares this guard's threshold and is tested here, because `just ci-selftest`
# runs this file.
echo "warm-target self-test (tools/dev/warm-target-selftest.sh)"
if bash "$here/warm-target-selftest.sh"; then echo "  ok"; else
  echo "FAIL: the warm-target self-test failed"; status=1
fi

if [ "$status" -eq 0 ]; then echo "disk-guard self-test: PASS"; else echo "disk-guard self-test: FAIL"; fi
exit "$status"
