#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F09 (e2e/flows.yaml): verify the safety number of a
# contact and what an identity change does to a verified one, with the real
# `pigeon-cli` binary in containers against two real `pigeon-node` containers,
# with real seeds, records, signatures and profiles. Cases E1 to E5 are
# described at the head of flow.sh. The SDK cases of the same flow (the marks,
# the gate on every outbound path, a hostile node over libp2p) stay in
# crates/libp2p-client/tests/it/send/identity_change.rs, run by
# `cargo nextest run -p pigeon-libp2p-client --test it -E 'test(/^send::identity_change::/)'`.
#
#   e2e/flows/f09_verify_fingerprint/run.sh
#
# It needs Docker and nothing else of the harness (like F01 and F08a, whose
# parsers, image builder, capture sidecar and canary scan it reuses). It builds
# three images from this tree: the node, the cli and the test tool
# (tool.Dockerfile, which starts from the builder stage of the cli image; never a product image).
#
# Environment (the variables of F01 apply; the prefix has its own name):
#   E2E_F09_PREFIX=pigeon-f09   name prefix of every container, volume and
#                               network of the run (`pigeon-` and then lower-case
#                               letters, digits and hyphens, 30 characters at
#                               most). Use pigeon-<name>-... when you run it by
#                               hand.
#   E2E_F09_TOOL_IMAGE          the tool image (default <prefix>-tool:e2e).
#   E2E_SKIP_BUILD=1, E2E_ALLOW_STALE_IMAGES=1, E2E_IMAGE, E2E_CLI_IMAGE,
#   E2E_ARTIFACTS, E2E_RUN_ID, E2E_CAPTURE_GRACE: as in
#   e2e/flows/f01_create_identity/solo.sh.
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
# The harness self-test and its planted-bug control run first, then the parsers' self-tests (docker-free).
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this flow hands them
# its own prefix, so a run of F09 and a run of F01 cannot collide.
E2E_F01_PREFIX="${E2E_F09_PREFIX:-pigeon-f09}"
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
. e2e/flows/f09_verify_fingerprint/parse.sh
# shellcheck source=flow.sh
. e2e/flows/f09_verify_fingerprint/flow.sh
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
e2e/flows/f09_verify_fingerprint/selftest.sh || die "F09 parser self-test failed"
f01_prefix_ok "$F01_PREFIX" || die "F09: E2E_F09_PREFIX='$F01_PREFIX' is not usable (reason above)"

docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-${F01_PREFIX#pigeon-}}"
E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
ART="$E2E_ARTIFACTS/$RUN_ID"
mkdir -p "$E2E_ARTIFACTS"
mkdir "$ART" || die "cannot create $ART (does a run of that id exist? set E2E_RUN_ID)"

# A set -u abort reaches this trap as 0 in some shells: never re-raise that
# (trap_exit_status in checks.sh). Every normal end clears the trap first. The
# extra resources of F09 go first: the network cannot be removed while node2 is
# on it.
teardown() {
  rc=$?
  rc=$(trap_exit_status "$rc")
  f09_cleanup_extra || true
  f01_cleanup || true
  f09_remove_builder_image || true
  stale_sweep - "$F01_PREFIX" || log "F09: the sweep left resources (reason above)"
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

stale_sweep - "$F01_PREFIX" || die "F09: could not remove what an earlier run left (reason above)"
f01_preflight
f09_preflight
f01_images_prepare
f09_tool_image_prepare
f09_run
f09_scan
f09_cleanup_extra || fail "F09: cleanup left resources of this run (reason above)"
f09_remove_builder_image || fail "F09: cleanup left the builder image tag (reason above)"
f01_cleanup || fail "F09: cleanup left resources of this run (reason above)"
fl9_left=$(f09_leftover_count) || fl9_left=unknown
if [ "$fl9_left" = 0 ]; then pass "F09: no container, volume, network or builder image tag of the run is left"
else fail "F09: $fl9_left resource(s) of the run are left"; fi
trap - EXIT
if [ "$FAILS" -gt 0 ]; then
  log "F09: $FAILS check(s) failed; artifacts in $ART"
  exit 1
fi
log "F09: all checks passed; artifacts in $ART"
