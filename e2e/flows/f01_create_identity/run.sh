#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Runs flow F01 on its own (it needs Docker and nothing else of the harness):
#
#   e2e/flows/f01_create_identity/run.sh
#
# Environment:
#   E2E_SKIP_BUILD=1            reuse the images E2E_IMAGE and E2E_CLI_IMAGE
#   E2E_IMAGE=pigeon-node:e2e   tag of the node image (Dockerfile at the root)
#   E2E_CLI_IMAGE=pigeon-cli:e2e  tag of the CLI image (e2e/cli/Dockerfile)
#   E2E_ARTIFACTS=e2e/artifacts output directory; one subdirectory per run
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
# The parsers' self-test (docker-free) runs first.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# shellcheck source=../../harness/canary.sh
. e2e/harness/canary.sh
# shellcheck source=parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=flow.sh
. e2e/flows/f01_create_identity/flow.sh

MODE=real
FAILS=0
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

e2e/flows/f01_create_identity/selftest.sh || die "F01 parser self-test failed"
rc=0; e2e/flows/f01_create_identity/selftest.sh --control >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 1 ]; then die "F01 planted-bug control exited $rc, expected 1 (the cases are too weak)"; fi

docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
ART="${E2E_ARTIFACTS:-e2e/artifacts}/$RUN_ID"
mkdir -p "$ART"

trap 'f01_cleanup' EXIT
trap 'exit 130' INT TERM

if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then
  docker image inspect "$F01_NODE_IMAGE" >/dev/null || die "E2E_SKIP_BUILD=1 but image $F01_NODE_IMAGE is missing"
  docker image inspect "$F01_CLI_IMAGE" >/dev/null || die "E2E_SKIP_BUILD=1 but image $F01_CLI_IMAGE is missing"
else
  log "building $F01_NODE_IMAGE (log: $ART/build-node.log)"
  docker build --progress=plain -t "$F01_NODE_IMAGE" . >"$ART/build-node.log" 2>&1 \
    || { tail -n 150 "$ART/build-node.log" >&2; die "node image build failed (full log $ART/build-node.log)"; }
  log "building $F01_CLI_IMAGE (log: $ART/build-cli.log)"
  docker build --progress=plain -f e2e/cli/Dockerfile -t "$F01_CLI_IMAGE" . >"$ART/build-cli.log" 2>&1 \
    || { tail -n 150 "$ART/build-cli.log" >&2; die "CLI image build failed (full log $ART/build-cli.log)"; }
fi

f01_run
f01_scan
if [ "$FAILS" -gt 0 ]; then
  log "F01: $FAILS check(s) failed; artifacts in $ART"
  exit 1
fi
log "F01: all checks passed; artifacts in $ART"
