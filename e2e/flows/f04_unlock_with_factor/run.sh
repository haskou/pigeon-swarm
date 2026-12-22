#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F04 (e2e/flows.yaml): unlock a profile with the password and the
# factor, and a wrong factor fails, with the real `pigeon-cli` in containers
# against a real `pigeon-node` container and a REAL Secret Service in a sidecar
# container (e2e/secret-service; see flow.sh for what each step checks).
#
#   e2e/flows/f04_unlock_with_factor/run.sh
#
# It needs Docker and nothing else of the harness (like F01 and F08a, whose parsers,
# image builder, capture sidecar and canary it reuses).
# The harness self-test and its control, then the self-test of the
# parsers (docker-free), run first.
#
# Environment (the variables of F01 apply; the prefix has its own name):
#   E2E_F04_PREFIX=pigeon-f04   name prefix of every container, volume and network of
#                               the run (`pigeon-` and then lower-case letters, digits
#                               and hyphens, 30 characters at most; the sidecar's
#                               names add `-keyring`, `-bus` and `-keyring-home`). Use
#                               pigeon-<name>-... when you run it by hand.
#   E2E_KEYRING_IMAGE=pigeon-e2e-secret-service:e2e   tag of the sidecar image.
#   E2E_SKIP_BUILD=1, E2E_ALLOW_STALE_IMAGES=1, E2E_IMAGE, E2E_CLI_IMAGE,
#   E2E_ARTIFACTS, E2E_RUN_ID, E2E_CAPTURE_GRACE: as in
#   e2e/flows/f01_create_identity/solo.sh.
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
E2E_F01_PREFIX="${E2E_F04_PREFIX:-pigeon-f04}"
export E2E_F01_PREFIX
# shellcheck source=../../harness/checks.sh
. e2e/harness/checks.sh
# shellcheck source=../../harness/canary.sh
. e2e/harness/canary.sh
# shellcheck source=../../harness/selftest_gate.sh
. e2e/harness/selftest_gate.sh
# shellcheck source=../f01_create_identity/parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=../f01_create_identity/flow.sh
. e2e/flows/f01_create_identity/flow.sh
# shellcheck source=flow.sh
. e2e/flows/f04_unlock_with_factor/flow.sh
# shellcheck source=../../harness/stale.sh
. e2e/harness/stale.sh

MODE=real
FAILS=0
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; [ -z "${ART:-}" ] || echo "$*" >>"$ART/pass-ledger.txt"; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

harness_selftest_gate
f01_selftests
e2e/flows/f04_unlock_with_factor/selftest.sh || die "F04 parser self-test failed"
f01_prefix_ok "$F01_PREFIX" || die "F04: E2E_F04_PREFIX='$F01_PREFIX' is not usable (reason above)"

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
  f04_cleanup || log "F04 cleanup left resources (reason above)"
  f01_cleanup || log "F01 cleanup left resources (reason above)"
  stale_sweep - "$F01_PREFIX" || log "F04: the sweep left resources (reason above)"
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

stale_sweep - "$F01_PREFIX" || die "F04: could not remove what an earlier run left (reason above)"
f01_preflight
f04_preflight
f01_images_prepare
f04_sidecar_image_prepare
f04_run
f04_scan F04 t1.db
if f04_unprinted=$(f04_missing_passes "$ART/pass-ledger.txt"); then
  pass "F04: every canary scan and control printed its PASS exactly once"
else
  echo "$f04_unprinted" >&2
  fail "F04: a canary scan or control did not print its PASS exactly once (the lines above), so it did not run or ran twice"
fi
f04_cleanup || fail "F04: cleanup could not remove everything the flow created"
f01_cleanup || fail "F04: cleanup could not remove everything the flow created"
left=$(f04_leftover_count) || die "F04: cannot count leftovers (reason above)"
f01_left=$(f01_leftover_count) || die "F04: cannot count leftovers (reason above)"
if [ "$left" -ne 0 ] || [ "$f01_left" -ne 0 ]; then fail "F04: $left sidecar and $f01_left flow resources are left behind"; fi
trap - EXIT
if [ "$FAILS" -gt 0 ]; then
  log "F04: $FAILS check(s) failed; artifacts in $ART"
  exit 1
fi
log "F04: all checks passed; artifacts in $ART"
