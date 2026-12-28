#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Runs flow F01 on its own (it needs Docker and nothing else of the harness):
#
#   e2e/flows/f01_create_identity/solo.sh
#
# e2e/harness/run.sh runs the same flow (flow.sh) after the skeleton flow.
#
# Environment:
#   E2E_F01_PREFIX=pigeon-f01   name prefix of every container, volume and
#                               network of the run (`pigeon-` and then lower-case
#                               letters, digits and hyphens, 30 characters at
#                               most). Two runs with different prefixes cannot
#                               collide; a run whose names exist refuses to start
#                               and touches nothing. Use pigeon-<card>-... .
#   E2E_SKIP_BUILD=1            reuse the images E2E_IMAGE and E2E_CLI_IMAGE, only
#                               when they carry the digest of this tree
#   E2E_ALLOW_STALE_IMAGES=1    with E2E_SKIP_BUILD=1: run images that are not
#                               from this tree, with a warning
#   E2E_IMAGE=pigeon-node:e2e   tag of the node image (Dockerfile at the root)
#   E2E_CLI_IMAGE=pigeon-cli:e2e  tag of the CLI image (e2e/cli/Dockerfile)
#   E2E_ARTIFACTS=e2e/artifacts output directory; one subdirectory per run
#   E2E_RUN_ID=<UTC time>-<prefix>  name of that subdirectory; it must not exist
#   E2E_CAPTURE_GRACE=2         seconds to wait before stopping the capture
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
# The harness self-test and its planted-bug control run first, then the parsers' self-tests (docker-free).
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# shellcheck source=../../harness/checks.sh
. e2e/harness/checks.sh
# shellcheck source=../../harness/canary.sh
. e2e/harness/canary.sh
# shellcheck source=../../harness/selftest_gate.sh
. e2e/harness/selftest_gate.sh
# shellcheck source=../../harness/listen.sh
. e2e/harness/listen.sh
# shellcheck source=parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=flow.sh
. e2e/flows/f01_create_identity/flow.sh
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
f01_prefix_ok "$F01_PREFIX" || die "F01: E2E_F01_PREFIX='$F01_PREFIX' is not usable (reason above)"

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
  f01_cleanup
  stale_sweep - "$F01_PREFIX" || log "F01: the sweep left resources (reason above)"
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

stale_sweep - "$F01_PREFIX" || die "F01: could not remove what an earlier run left (reason above)"
f01_images_prepare
f01_run
f01_scan
f01_cleanup
trap - EXIT
if [ "$FAILS" -gt 0 ]; then
  log "F01: $FAILS check(s) failed; artifacts in $ART"
  exit 1
fi
log "F01: all checks passed; artifacts in $ART"
