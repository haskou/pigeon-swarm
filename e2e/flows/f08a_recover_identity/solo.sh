#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F08a, identity part (e2e/flows.yaml): a new device recovers
# an existing account from its seed, with the real `pigeon-cli` binary in a
# container against a real `pigeon-node` container, with real seeds, records,
# signatures and profiles. The SDK cases of the same flow (a stale list, a
# conflict, a taken device id, a node that holds no device list) stay in
# crates/libp2p-client/tests/it/recovery.rs, run by `cargo nextest run -p pigeon-libp2p-client --test it -E 'test(/^recovery::/)'`.
#
#   e2e/flows/f08a_recover_identity/solo.sh
#
# It needs Docker and nothing else of the harness (like F01, whose parsers, image
# builder, capture sidecar and canary scan it reuses: see flow.sh).
#
# Environment (the variables of F01 apply; the prefix has its own name):
#   E2E_F08_PREFIX=pigeon-f08   name prefix of every container, volume and
#                               network of the run (`pigeon-` and then lower-case
#                               letters, digits and hyphens, 30 characters at
#                               most). Use pigeon-<name>-... when you run it by
#                               hand.
#   E2E_SKIP_BUILD=1, E2E_ALLOW_STALE_IMAGES=1, E2E_IMAGE, E2E_CLI_IMAGE,
#   E2E_ARTIFACTS, E2E_RUN_ID, E2E_CAPTURE_GRACE: as in
#   e2e/flows/f01_create_identity/solo.sh.
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
# The harness self-test and its planted-bug control run first, then the parsers' self-tests (docker-free).
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this flow hands them
# its own prefix, so a run of F08a and a run of F01 cannot collide.
E2E_F01_PREFIX="${E2E_F08_PREFIX:-pigeon-f08}"
export E2E_F01_PREFIX
# shellcheck source=../../harness/checks.sh
. e2e/harness/checks.sh
# shellcheck source=../../harness/canary.sh
. e2e/harness/canary.sh
# shellcheck source=../../harness/selftest_gate.sh
. e2e/harness/selftest_gate.sh
# shellcheck source=../../harness/listen.sh
. e2e/harness/listen.sh
# shellcheck source=../f01_create_identity/parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=../f01_create_identity/flow.sh
. e2e/flows/f01_create_identity/flow.sh
# shellcheck source=parse.sh
. e2e/flows/f08a_recover_identity/parse.sh
# shellcheck source=flow.sh
. e2e/flows/f08a_recover_identity/flow.sh
# shellcheck source=../../harness/stale.sh
. e2e/harness/stale.sh

MODE=real
FAILS=0
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

harness_selftest_gate
f01_selftests
e2e/flows/f08a_recover_identity/selftest.sh || die "F08a parser self-test failed"
f01_prefix_ok "$F01_PREFIX" || die "F08a: E2E_F08_PREFIX='$F01_PREFIX' is not usable (reason above)"

docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-${F01_PREFIX#pigeon-}}"
E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
ART="$E2E_ARTIFACTS/$RUN_ID"
mkdir -p "$E2E_ARTIFACTS"
mkdir "$ART" || die "cannot create $ART (does a run of that id exist? set E2E_RUN_ID)"

# A set -u abort reaches this trap as 0 in some shells: never re-raise that
# (trap_exit_status in checks.sh). Every normal end clears the trap first.
teardown() {
  rc=$?
  rc=$(trap_exit_status "$rc")
  f08_remove_late
  f01_cleanup
  stale_sweep - "$F01_PREFIX" || log "F08a: the sweep left resources (reason above)"
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

stale_sweep - "$F01_PREFIX" || die "F08a: could not remove what an earlier run left (reason above)"
f01_preflight
f01_images_prepare
f08_run
f08_scan
f01_cleanup
trap - EXIT
if [ "$FAILS" -gt 0 ]; then
  log "F08a: $FAILS check(s) failed; artifacts in $ART"
  exit 1
fi
log "F08a: all checks passed; artifacts in $ART"
