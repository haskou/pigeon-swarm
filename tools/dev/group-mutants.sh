#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The in-place group mutant runner of a group run (docs/dev.md, "Group-run mutants in place").
#
#   cd <card worktree> && bash tools/dev/group-mutants.sh [--resume <run dir>] <manifest file>
#
# It applies each patch of the manifest to the group worktree itself, runs the patch's named
# killer tests on the group's own target volume, reverts, and proves after every revert that the
# tree is byte for byte what it was. Order: card tier, patch and killer checks, the readers of the
# prebuilt node, baseline, mutants, `ci-crate-review` last. It never clones a volume, never builds into the shared `pigeon-target`
# and never lowers DEV_MIN_FREE_GB. Every check is in tools/dev/group-mutants-lib.sh and the parts it
# sources (group-mutants-*.sh, with the Python in group-mutants-*.py); the self-test is
# tools/dev/group-mutants-selftest.sh. `--resume <run dir>` names the run directory of a stopped run
# of this worktree: the card tier and the rows that run proved are not repeated, and nothing else
# is skipped (group-mutants-resume.sh holds the binds, group-mutants-skip.sh the skips).
#
# Exit: 0 green; 1 a mutant is not KILLED or the review is red; 2 usage or a bad manifest;
# 80 WORKTREE-REFUSED, 81 VOLUME-REFUSED, 82 INDEX-REFUSED, 83 DISK-REFUSED, 84 TIER-RED,
# 85 PATCH-REFUSED, 86 KILLER-UNLISTED, 87 BASELINE-RED, 88 ENV-PREFLIGHT, 89 DISK-STOP,
# 90 TREE-MISMATCH, 91 PATCH-NO-OP, 92 INTERRUPTED (a signal, or the container did not show the
# patched files with the host's hash after an apply or a revert), 93 REVERT-NOT-REBUILT,
# 94 RESUME-REFUSED, 95 WRITE-FAILED (the resume record, a carried file or a row folder could not be written).
set -u

# Self-copy: bash reads a script while it runs, so an edit of this file or of the library by
# another agent in the minutes a run takes would run half of the old text and half of the new.
# The first stage copies the runner, its library with every part and Python script, and the disk
# guard into a private directory and runs the copy, which removes the directory when it ends. The
# copy checks that this very run made the directory: a name of ours, a real directory owned by the
# caller, and an `owner` file holding its process id (exec keeps the id). The hand-over is by
# arguments, never by the environment.
if [ "${1-}" != --self-copy ]; then
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P) || exit 2
  self_dir=$(mktemp -d "${TMPDIR:-/tmp}/group-mutants-self.XXXXXX") || exit 2
  if ! cp "$here/group-mutants.sh" "$here/group-mutants-lib.sh" "$here/group-mutants-verdicts.sh" \
    "$here/group-mutants-patches.sh" "$here/group-mutants-preflight.sh" "$here/group-mutants-mutant.sh" \
    "$here/group-mutants-resume.sh" "$here/group-mutants-skip.sh" "$here/group-mutants-run.sh" "$here/group-mutants-manifest.py" \
    "$here/group-mutants-tree-hash.py" "$here/group-mutants-patch-files.py" "$here/group-mutants-package-of.py" \
    "$here/group-mutants-stray-paths.py" "$here/group-mutants-sha256.py" "$here/group-mutants-env-digest.py" \
    "$here/group-mutants-readers.py" "$here/group-mutants-marker.py" "$here/disk-guard.sh" "$self_dir/" ||
    ! echo "$$" >"$self_dir/owner"; then
    rm -rf "$self_dir"
    echo "group-mutants: could not copy the runner to $self_dir" >&2
    exit 2
  fi
  exec bash "$self_dir/group-mutants.sh" --self-copy "$self_dir" "$@" ||
    { rm -rf "$self_dir"; echo "group-mutants: could not start the copy in $self_dir" >&2; exit 2; }
fi
shift
self_dir=$1
shift
case "$self_dir" in
  */group-mutants-self.*) ;;
  *) echo "group-mutants: not a directory made by this runner: $self_dir" >&2; exit 2 ;;
esac
owner_pid=''
if [ -f "$self_dir/owner" ]; then read -r owner_pid <"$self_dir/owner" || owner_pid=''; fi
if [ -L "$self_dir" ] || [ ! -d "$self_dir" ] || [ ! -O "$self_dir" ] || [ "$owner_pid" != "$$" ]; then
  echo "group-mutants: $self_dir was not made by this run" >&2
  exit 2
fi

# shellcheck source=tools/dev/group-mutants-lib.sh
. "$self_dir/group-mutants-lib.sh" || { rm -rf "$self_dir"; echo "group-mutants: could not load the library in $self_dir" >&2; exit 2; }
GM_SELF_DIR=$self_dir
# The three commands the library runs, bound here as literals: ./dev of the worktree (the current
# directory, checked by the library), docker, touch. No environment variable and no option can
# replace them; the self-test binds fakes by sourcing the library itself.
GM_DEV='./dev'
GM_DOCKER='docker'
GM_TOUCH='touch'
gm_main "$@"
