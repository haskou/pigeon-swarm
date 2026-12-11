#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of DEV_SCRATCH handling. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Run: bash tools/dev/scratch-mount-selftest.sh          (docker-free checks)
#      SCRATCH_SELFTEST_DOCKER=1 bash ...                (also one real ./dev run)
# The assertions run against the real validator and against a planted-bug
# validator (no repo-inside check); the control requires them to reject it.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
# shellcheck source=tools/dev/scratch-mount.sh
source "$here/scratch-mount.sh"

work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT
mkdir "$work/ok" "$work/a:b"
: >"$work/file"
ln -s "$root" "$work/link-to-repo"

planted_bug() { # accepts directories inside the repo
  [ -d "$1" ] || return 1
  (cd "$1" && pwd -P)
}

# expect_refusal <validator> <dir> <root> <message fragment>
# Passes only when the validator exits non-zero AND its stderr names the reason.
expect_refusal() {
  local fn=$1 dir=$2 fake_root=$3 fragment=$4 err
  if err=$("$fn" "$dir" "$fake_root" 2>&1 >/dev/null); then
    echo "FAIL accepted: $dir"
    return 1
  fi
  if ! grep -qF -- "$fragment" <<<"$err"; then
    echo "FAIL wrong message for $dir (wanted '$fragment'): $err"
    return 1
  fi
}

# Returns 0 when every assertion holds for validator $1.
assert_validator() {
  local fn=$1 got want
  mkdir -p "$work/fake/repo/sub" "$work/fake/repo2" "$work/a,b"
  if ! got=$("$fn" "$work/ok" "$root"); then
    echo "FAIL rejects valid dir"
    return 1
  fi
  want=$(cd "$work/ok" && pwd -P)
  if [ "$got" != "$want" ]; then
    echo "FAIL canonical path: $got"
    return 1
  fi
  # A sibling whose name merely starts with the repo name is outside the repo.
  if ! "$fn" "$work/fake/repo2" "$work/fake/repo" >/dev/null 2>&1; then
    echo "FAIL rejects sibling-prefix dir <repo>2"
    return 1
  fi
  expect_refusal "$fn" "$root/tools" "$root" "inside the repo" || return 1
  expect_refusal "$fn" "$root" "$root" "inside the repo" || return 1
  expect_refusal "$fn" "$work/fake/repo/sub" "$work/fake/repo" "inside the repo" || return 1
  expect_refusal "$fn" "$work/link-to-repo" "$root" "inside the repo" || return 1
  expect_refusal "$fn" "$work/missing" "$root" "does not exist" || return 1
  expect_refusal "$fn" "$work/file" "$root" "not a directory" || return 1
  expect_refusal "$fn" "" "$root" "empty" || return 1
  expect_refusal "$fn" "$work/a:b" "$root" "must not contain" || return 1
  expect_refusal "$fn" "$work/a,b" "$root" "must not contain" || return 1
}

if ! assert_validator scratch_resolve; then
  echo "selftest: real validator FAILED"
  exit 1
fi
if assert_validator planted_bug >/dev/null; then
  echo "selftest: planted-bug control NOT rejected (assertions are vacuous)"; exit 1
fi
echo "ok: validator assertions hold and planted-bug control is rejected"

# ./dev must be wired to the helper and never mount read-write.
if ! grep -q 'scratch-mount.sh' "$root/dev"; then echo "FAIL ./dev does not source helper"; exit 1; fi
if ! grep -q ':/scratch:ro' "$root/dev"; then echo "FAIL ./dev lacks :/scratch:ro"; exit 1; fi
if grep -E '/scratch(:rw|")' "$root/dev" >/dev/null; then echo "FAIL ./dev has a read-write /scratch mount"; exit 1; fi
echo "ok: ./dev wiring (read-only only)"

# ./dev refusals need no image: they exit before docker is touched.
# ./dev dies earlier with "docker not found" inside the toolchain container;
# a run on the host covers this section.
if command -v docker >/dev/null 2>&1; then
for bad in "$work/missing" "$work/file" "$root/tools"; do
  if DEV_SCRATCH="$bad" "$root/dev" true >/dev/null 2>"$work/err"; then
    echo "FAIL ./dev accepted DEV_SCRATCH=$bad"; exit 1
  fi
  if ! grep -q 'dev: DEV_SCRATCH' "$work/err"; then echo "FAIL no clear error for $bad"; exit 1; fi
done
echo "ok: ./dev refuses bad DEV_SCRATCH with non-zero exit"
else
  echo "skip: ./dev refusal checks (no docker in PATH; run on the host)"
fi

if [ "${SCRATCH_SELFTEST_DOCKER:-0}" = 1 ]; then
  echo probe >"$work/ok/x"
  out=$(DEV_SCRATCH="$work/ok" "$root/dev" sh -c 'cat /scratch/x; touch /scratch/y 2>&1; echo write_exit=$?' 2>&1) || true
  if ! grep -q '^probe$' <<<"$out"; then echo "FAIL read through /scratch: $out"; exit 1; fi
  if ! grep -qi 'read-only' <<<"$out"; then echo "FAIL write was not refused: $out"; exit 1; fi
  if ! grep -q 'write_exit=[1-9]' <<<"$out"; then echo "FAIL write exit not non-zero: $out"; exit 1; fi
  if [ -e "$work/ok/y" ]; then echo "FAIL host file created"; exit 1; fi
  echo "ok: real run: read works, write refused (read-only filesystem)"
fi
echo "scratch-mount selftest: PASS"
