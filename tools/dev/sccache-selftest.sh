#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the compiler-cache wiring (card PS-513).
# Run: bash tools/dev/sccache-selftest.sh
#
# A stub `docker` on PATH records every call; the real ./dev and the real
# tools/dev/mutate.sh run against it. The assertions require:
#   - ./dev runs cargo with RUSTC_WRAPPER=sccache, SCCACHE_DIR=/sccache, a cap,
#     CARGO_INCREMENTAL=0 and the volume pigeon-sccache at /sccache;
#   - DEV_SCCACHE=0 removes every one of those flags;
#   - bad DEV_SCCACHE / SCCACHE_CACHE_SIZE values stop ./dev before docker runs;
#   - no @clean option removes the cache volume;
#   - the mutation helper never carries the cache (criterion 4 of PS-513).
# Then the same assertions run on planted-bug copies of the files and each copy
# must be caught.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)

work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
cat >"$work/bin/docker" <<'STUB'
#!/bin/sh
# Records one line per call; every call succeeds with no output.
printf '%s\n' "$*" >>"$STUB_LOG"
exit 0
STUB
chmod +x "$work/bin/docker"
export STUB_LOG="$work/docker.log"
export PATH="$work/bin:$PATH"

# make_tree <name>: a copy of ./dev and tools/dev to plant bugs in.
make_tree() {
  local tree="$work/$1"
  mkdir -p "$tree/tools"
  cp "$root/dev" "$tree/dev"
  cp -R "$here" "$tree/tools/dev"
  printf '%s\n' "$tree"
}

# replace_in <file> <old> <new>: plant a bug; refuses a no-op so a planted
# copy can never silently equal the real file.
replace_in() {
  local file=$1 old=$2 new=$3
  python3 -I -c '
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.exit("selftest: planted-bug anchor found %d times in %s: %s" % (text.count(old), path, old))
open(path, "w").write(text.replace(old, new))
' "$file" "$old" "$new"
}

# docker_run_line <tree> [env assignments...] -- <dev args...>: runs the tree's
# ./dev against the stub and prints the one `run` line it logged.
dev_run_line() {
  local tree=$1; shift
  local -a assignments=()
  while [ "$1" != "--" ]; do assignments+=("$1"); shift; done
  shift
  : >"$STUB_LOG"
  (cd "$tree" && env DEV_MIN_FREE_GB=0 ${assignments[@]+"${assignments[@]}"} ./dev "$@" >/dev/null 2>"$work/dev.err") || return 1
  grep -E '^run ' "$STUB_LOG"
}

has_all() { # has_all <text> <fragment>...
  local text=$1 fragment
  shift
  for fragment in "$@"; do
    case "$text" in *"$fragment"*) ;; *) echo "missing '$fragment'"; return 1 ;; esac
  done
}
has_none() { # has_none <text> <fragment>...
  local text=$1 fragment
  shift
  for fragment in "$@"; do
    case "$text" in *"$fragment"*) echo "unexpected '$fragment'"; return 1 ;; esac
  done
}

# assert_wiring <tree>: returns 0 when every assertion holds for that tree.
assert_wiring() {
  local tree=$1 line
  # Default: cache on.
  line=$(dev_run_line "$tree" -- cargo test) || { echo "FAIL ./dev cargo test failed"; return 1; }
  has_all "$line" "-e RUSTC_WRAPPER=sccache" "-e SCCACHE_DIR=/sccache" "-e SCCACHE_CACHE_SIZE=6G" \
    "-e CARGO_INCREMENTAL=0" "-v pigeon-sccache:/sccache" || { echo "FAIL default flags"; return 1; }
  # Custom volume and cap.
  line=$(dev_run_line "$tree" DEV_VOL_SCCACHE=pigeon-x-sccache SCCACHE_CACHE_SIZE=500M -- cargo test) || { echo "FAIL custom run"; return 1; }
  has_all "$line" "-v pigeon-x-sccache:/sccache" "-e SCCACHE_CACHE_SIZE=500M" || { echo "FAIL custom volume or cap"; return 1; }
  # Off: nothing of the cache reaches the container.
  line=$(dev_run_line "$tree" DEV_SCCACHE=0 -- cargo test) || { echo "FAIL off run"; return 1; }
  has_none "$line" "sccache" "RUSTC_WRAPPER" "SCCACHE" "CARGO_INCREMENTAL" || { echo "FAIL DEV_SCCACHE=0 leaves cache flags"; return 1; }
  # Bad values stop ./dev before docker runs.
  local bad
  for bad in DEV_SCCACHE=2 DEV_SCCACHE= SCCACHE_CACHE_SIZE=lots SCCACHE_CACHE_SIZE=0G SCCACHE_CACHE_SIZE= SCCACHE_CACHE_SIZE=-1G; do
    if dev_run_line "$tree" "$bad" -- cargo test >/dev/null; then echo "FAIL accepted $bad"; return 1; fi
    if grep -qE '^run ' "$STUB_LOG"; then echo "FAIL docker ran with $bad"; return 1; fi
    grep -qE 'dev: (DEV_SCCACHE|SCCACHE_CACHE_SIZE)' "$work/dev.err" || { echo "FAIL no message for $bad"; return 1; }
  done
  # No @clean option removes the cache volume.
  : >"$STUB_LOG"
  (cd "$tree" && ./dev @clean --all >/dev/null 2>&1) || { echo "FAIL @clean --all failed"; return 1; }
  (cd "$tree" && DEV_VOL_SCCACHE=pigeon-x-sccache ./dev @clean --volumes >/dev/null 2>&1) || { echo "FAIL @clean --volumes failed"; return 1; }
  if grep -q 'sccache' "$STUB_LOG"; then echo "FAIL @clean touches the cache volume"; return 1; fi
  # The mutation helper adds neither the wrapper nor the volume.
  local plan
  plan=$(cd "$tree" && MUTATE_IMAGE=pigeon-dev:selftest DEV_MIN_FREE_GB=0 bash tools/dev/mutate.sh --prefix selftest --dry-run -- cargo test 2>&1) \
    || { echo "FAIL mutate.sh --dry-run failed: $plan"; return 1; }
  has_all "$plan" "CARGO_TARGET_DIR=/target" || { echo "FAIL dry-run printed no run command"; return 1; }
  has_none "$plan" "sccache" "SCCACHE" "RUSTC_WRAPPER" || { echo "FAIL mutation helper carries the cache"; return 1; }
}

tree=$(make_tree real)
if ! out=$(assert_wiring "$tree"); then
  echo "selftest: real wiring FAILED: $out"
  exit 1
fi
echo "ok: ./dev wires the cache, DEV_SCCACHE=0 removes it, @clean spares it, mutate.sh never has it"

# Planted-bug controls: every copy must be caught.
expect_caught() { # expect_caught <label> <tree>
  if out=$(assert_wiring "$2"); then
    echo "selftest: planted bug NOT caught: $1"
    exit 1
  fi
  echo "ok: caught planted bug: $1 ($out)"
}

tree=$(make_tree p-no-flags)
# shellcheck disable=SC2016 # the strings are ./dev source text, not expansions
replace_in "$tree/dev" ' $ENV_FLAGS $SCCACHE_FLAGS' ' $ENV_FLAGS'
expect_caught "./dev drops the cache flags" "$tree"

tree=$(make_tree p-clean)
# shellcheck disable=SC2016 # the strings are ./dev source text, not expansions
replace_in "$tree/dev" 'for v in "$VOL_REGISTRY" "$VOL_GIT"; do' 'for v in "$VOL_REGISTRY" "$VOL_GIT" "$VOL_SCCACHE"; do'
expect_caught "@clean --volumes removes the cache volume" "$tree"

tree=$(make_tree p-always-on)
replace_in "$tree/tools/dev/sccache.sh" '0) echo off ;;' '0) echo on ;;'
expect_caught "DEV_SCCACHE=0 keeps the cache on" "$tree"

tree=$(make_tree p-incremental)
replace_in "$tree/tools/dev/sccache.sh" ' -e CARGO_INCREMENTAL=0' ''
expect_caught "incremental builds stay on under the wrapper" "$tree"

tree=$(make_tree p-no-validation)
replace_in "$tree/tools/dev/sccache.sh" "'' | *[!0-9]* | 0*)" "'NEVER')"
expect_caught "cap is not validated" "$tree"

tree=$(make_tree p-mutate)
# shellcheck disable=SC1003 # the string ends in the backslash of a continued shell line
replace_in "$tree/tools/dev/mutate.sh" '    -e CARGO_TARGET_DIR=/target \' '    -e CARGO_TARGET_DIR=/target -e RUSTC_WRAPPER=sccache \'
expect_caught "mutation helper runs with the wrapper" "$tree"

echo "sccache selftest: PASS"
