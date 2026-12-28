# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The check self-test gate of the e2e runners: one function, sourced by
# harness/run.sh and by the standalone runners of F01 and F08a (solo.sh) and of F04, F05 and F09 (run.sh), so a
# flow run on its own proves the harness checks and the canary oracle work before
# it starts Docker (a stale oracle once passed unseen in the standalone runners).
# The caller defines `die` and `log`. POSIX sh only.

# harness_selftest_gate: e2e/harness/selftest.sh must exit 0; then its planted-bug
# control, which runs the same cases against deliberately buggy matchers, must exit
# exactly 1 (every planted bug caught; 0 = inert control, 3 = a bug slipped
# through, 2 = setup). Any other result stops the run through `die`. Sets
# CONTROL_LOG to the control's stderr and logs its last line. Run from the repo root.
harness_selftest_gate() {
  e2e/harness/selftest.sh || die "check self-test failed: the harness checks are broken"
  hsg_tmp=$(mktemp "${TMPDIR:-/tmp}/e2e-control.XXXXXX") || die "mktemp failed (reason above)"
  hsg_rc=0; e2e/harness/selftest.sh --control 2>"$hsg_tmp" || hsg_rc=$?
  if [ "$hsg_rc" -ne 1 ]; then
    cat "$hsg_tmp" >&2; rm -f "$hsg_tmp"
    die "planted-bug control exited $hsg_rc, expected 1 (a buggy matcher passed the selftest cases: they are too weak)"
  fi
  CONTROL_LOG=$(cat "$hsg_tmp"); rm -f "$hsg_tmp"
  log "$(printf '%s\n' "$CONTROL_LOG" | tail -n 1)"
}
