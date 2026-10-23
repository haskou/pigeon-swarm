#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Host self-test of tools/dev/clean-clone-ci.sh (card PS-153). Needs git; no Docker.
# Run: bash tools/dev/clean-clone-ci-selftest.sh   (exit 0 = all checks hold)
#
# The assertions run against the real file list (read-only git) and against a
# planted-bug lister that copies everything; the control section requires the
# assertions to REJECT the planted bug, so a vacuous assertion cannot pass.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
# shellcheck source=tools/dev/clean-clone-ci.sh
source "$here/clean-clone-ci.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
check() { if "$@"; then echo "ok   $*"; else echo "FAIL $*"; fail=1; fi; }

list_has() { tr '\0' '\n' <"$1" | grep -xF -- "$2" >/dev/null; }  # no -q: an early exit would SIGPIPE tr under pipefail
list_lacks() { ! list_has "$1" "$2"; }

# Assertions on a NUL list file: tracked/untracked source is in, ignored and studio-only paths are out.
list_is_clean() {
  local list=$1
  list_has "$list" justfile && list_has "$list" dev && list_has "$list" tools/dev/clean-clone-ci.sh \
    && list_lacks "$list" CLAUDE.md && list_lacks "$list" planning/board-state.json \
    && ! tr '\0' '\n' <"$list" | grep -E '^(\.studio|\.git|target|internal|planning|spikes)/|node_modules' \
      | grep -vE '^tools/guards/fixtures/' >/dev/null
}

clean_clone_file_list "$root" >"$work/real.list"
check list_is_clean "$work/real.list"

# Control: a lister that ignores git (copies everything) must be rejected.
(cd "$root" && find . -type f -not -path './.git/*' | sed 's|^\./||' | tr '\n' '\0') >"$work/planted.list"
if list_is_clean "$work/planted.list"; then echo "FAIL control: planted lister was accepted"; fail=1; else echo "ok   control: planted lister rejected"; fi

# Without git on PATH the script stops loudly (exit 2, message), never copies.
bare=$work/bare; mkdir "$bare"; ln -s "$(command -v bash)" "$bare/bash"; ln -s "$(command -v mktemp)" "$bare/mktemp"; ln -s "$(command -v dirname)" "$bare/dirname"
out=$work/nogit.out; status=0
PATH=$bare "$bare/bash" "$here/clean-clone-ci.sh" >"$out" 2>&1 || status=$?
check test "$status" -eq 2
check grep -q "git not found" "$out"

# Command exit code is propagated, output proves the clone content, the clone is removed.
parent=$work/parent; mkdir "$parent"
status=0
CLEAN_CLONE_TMP=$parent CLEAN_CLONE_CMD='test -f justfile && test ! -e CLAUDE.md && test ! -e target && exit 7' \
  bash "$here/clean-clone-ci.sh" >"$work/run.out" 2>&1 || status=$?
check test "$status" -eq 7
check grep -q "command exit=7" "$work/run.out"
check test -z "$(ls -A "$parent")"

# Control: a clone command that expects an ignored file must fail (CLAUDE.md is ignored and must be absent).
status=0
CLEAN_CLONE_TMP=$parent CLEAN_CLONE_CMD='test -f CLAUDE.md' bash "$here/clean-clone-ci.sh" >"$work/ctl.out" 2>&1 || status=$?
check test "$status" -ne 0

# A failing step (git ls-files) leaves no temp file and no clone behind.
fakebin=$work/fakebin; tmpd=$work/tmpd; mkdir "$fakebin" "$tmpd"
printf '#!/bin/sh\ncase "$*" in *ls-files*) exit 1 ;; *) exit 0 ;; esac\n' >"$fakebin/git"; chmod +x "$fakebin/git"
status=0
PATH="$fakebin:$PATH" TMPDIR=$tmpd CLEAN_CLONE_TMP=$tmpd bash "$here/clean-clone-ci.sh" >"$work/leak.out" 2>&1 || status=$?
check test "$status" -eq 2
check test -z "$(ls -A "$tmpd")"

# KEEP leaves the clone behind.
CLEAN_CLONE_TMP=$parent CLEAN_CLONE_KEEP=1 CLEAN_CLONE_CMD=true bash "$here/clean-clone-ci.sh" >"$work/keep.out" 2>&1
check test -n "$(ls -A "$parent")"

if [ "$fail" -eq 0 ]; then
    echo "clean-clone-ci selftest: PASS"
else
    echo "clean-clone-ci selftest: FAIL"
    exit 1
fi
