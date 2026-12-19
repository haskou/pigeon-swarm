#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of e2e/harness/sdk_flow.sh: the runner keeps the nextest output of the
# SDK step in the run directory, named after the flow, and returns the exit code of the run. The
# runner is copied into a fake tree whose `dev` is a stub that prints a nextest output and exits
# with a chosen code, so no container starts.
#
#   e2e/harness/sdk_flow_selftest.sh            exit 0 = every case behaves, 1 = a case is wrong
#   e2e/harness/sdk_flow_selftest.sh --control  the same cases against a runner with a planted bug
#                                               (the output is not kept); exit 1 = the bug was
#                                               caught (the expected result), 0 = inert, 2 = setup
#
# e2e/harness/run.sh runs both before it starts a container.
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
CONTROL=0
case "${1:-}" in
  "") ;;
  --control) CONTROL=1 ;;
  *) echo "usage: sdk_flow_selftest.sh [--control]" >&2; exit 64 ;;
esac

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sdk-flow-selftest.XXXXXX") || { echo "selftest: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/e2e/harness" || exit 2
cp "$HERE/sdk_flow.sh" "$tmp/e2e/harness/sdk_flow.sh" || exit 2
if [ "$CONTROL" = 1 ]; then
  # planted bug: the pipe no longer keeps the output
  # shellcheck disable=SC2016 # the sed pattern names the text `$KEPT` of sdk_flow.sh, it is not expanded here
  sed 's/| tee "\$KEPT"/| cat/' "$HERE/sdk_flow.sh" >"$tmp/e2e/harness/sdk_flow.sh" || exit 2
  if cmp -s "$HERE/sdk_flow.sh" "$tmp/e2e/harness/sdk_flow.sh"; then echo "selftest: the planted bug did not change sdk_flow.sh" >&2; exit 2; fi
fi
chmod +x "$tmp/e2e/harness/sdk_flow.sh"
# the stub: records its arguments, prints $STUB_OUT, exits with $STUB_RC
cat >"$tmp/dev" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >"$(dirname "$0")/dev-args.txt"
printf '%s\n' "$STUB_OUT"
exit "$STUB_RC"
STUB
chmod +x "$tmp/dev"

RED='        TIMEOUT [ 120.011s] pigeon-libp2p-client::f07_revoke_device the_revoked_device_is_given_no_rotated_grant
error: test run failed'
GREEN='     Summary [  31.2s] 23 tests run: 23 passed, 0 skipped'

PASSED=0
BAD=0
bad() { BAD=$((BAD + 1)); [ "$CONTROL" = 1 ] || echo "selftest: FAIL $1" >&2; }
ok() { PASSED=$((PASSED + 1)); }
# run_flow <rc> <output> <args...>: runs the copy of sdk_flow.sh; sets RUN_RC and RUN_OUT (what it printed)
run_flow() {
  STUB_RC=$1 STUB_OUT=$2
  shift 2
  export STUB_RC STUB_OUT
  RUN_OUT=$("$tmp/e2e/harness/sdk_flow.sh" "$@" 2>&1)
  RUN_RC=$?
}
has() { grep -q -- "$1" "$2" 2>/dev/null; }

rm -rf "$tmp/art" "$tmp/e2e/artifacts"
E2E_ARTIFACTS="$tmp/art"; export E2E_ARTIFACTS

# red: the exit code is that of the run, the kept file names the test and the TIMEOUT
run_flow 100 "$RED" f07_revoke_device f07_revoke_device
kept="$tmp/art/f07_revoke_device.nextest.log"
if [ "$RUN_RC" = 100 ]; then ok; else bad "red: exit $RUN_RC, want 100"; fi
if has the_revoked_device_is_given_no_rotated_grant "$kept" && has TIMEOUT "$kept"; then ok; else bad "red: $kept lacks the test name or TIMEOUT"; fi
case $RUN_OUT in *the_revoked_device_is_given_no_rotated_grant*) ok ;; *) bad "red: the output is no longer shown" ;; esac
case $RUN_OUT in *"$kept"*) ok ;; *) bad "red: the runner does not say where the output is kept" ;; esac
if has 'binary(f07_revoke_device)' "$tmp/dev-args.txt"; then ok; else bad "red: the test binary is not the filter of the run"; fi

# green: exit 0, output kept, named after the flow (first argument)
rm -rf "$tmp/art"
run_flow 0 "$GREEN" f30_rename_handle
if [ "$RUN_RC" = 0 ]; then ok; else bad "green: exit $RUN_RC, want 0"; fi
if has '23 passed' "$tmp/art/f30_rename_handle.nextest.log"; then ok; else bad "green: output not kept under the flow name"; fi
if has 'binary(it) & test(/^f30_rename_handle::/)' "$tmp/dev-args.txt"; then ok; else bad "green: the module is not the filter of the run"; fi

# another exit code passes through unchanged
run_flow 3 "$RED" f06_link_device f06_link_device
if [ "$RUN_RC" = 3 ]; then ok; else bad "exit 3: got $RUN_RC"; fi

# without E2E_ARTIFACTS the default directory of the harness is used
unset E2E_ARTIFACTS
run_flow 100 "$RED" f07_revoke_device f07_revoke_device
if has TIMEOUT "$tmp/e2e/artifacts/f07_revoke_device.nextest.log"; then ok; else bad "default: nothing kept in e2e/artifacts"; fi

# a bad name is refused before anything runs
run_flow 0 "$GREEN" 'bad;name'
if [ "$RUN_RC" = 2 ]; then ok; else bad "bad name: exit $RUN_RC, want 2"; fi

if [ "$CONTROL" = 0 ]; then
  if [ "$BAD" -ne 0 ]; then echo "selftest: $BAD wrong case(s), $PASSED ok" >&2; exit 1; fi
  echo "selftest: PASS $PASSED cases (sdk_flow.sh)" >&2
  exit 0
fi
if [ "$BAD" -eq 0 ]; then echo "selftest: control: no case failed with the planted bug (control is inert)" >&2; exit 0; fi
echo "selftest: control: the planted bug (output not kept) was caught by $BAD case(s); this failure is the expected result" >&2
exit 1
