#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Restores a mutated workspace copy to the original tree (card PS-419). Runs in a
# container of tools/dev/mutate.sh, between two mutants; the docker-free
# self-test (tools/dev/mutate-selftest.sh) runs it on temporary directories.
#
#   mutate-reset.sh <orig> <dst> <marker> <uid> <gid>
#
#   orig    the pristine tree (the live repo, mounted read-only)
#   dst     the mutated copy, restored in place
#   marker  a file whose modification time is the moment of the last copy; any
#           file in dst newer than it was changed by a patch or by the command
#   uid gid owner to hand dst back to ("0" for uid skips the chown)
#
# After the run dst is the same tree as orig, with these guarantees:
#   1. Every non-directory entry of dst with no counterpart in orig is deleted,
#      symlinks included, with no mtime test: a file that was moved or renamed
#      keeps its old mtime, so a test on the mtime would let it survive.
#      An entry that is a symlink on one side and not on the other is deleted
#      too, so cp cannot write through a stale link.
#   2. The tree is copied again, which restores the content of edited and
#      deleted files.
#   3. Every restored file that the mutant or the command touched, and every
#      file that was missing, gets the current time. cp -a brings back the old
#      mtime, and cargo would take such a file for older than the artifacts the
#      previous mutant built and keep that mutant's code in the next run.
#   4. Directories that exist only in dst are removed (empty by now).
#   5. The marker is touched, so the next scan sees only the next mutant's work.
# Lists are written to files, not piped: a failing find must stop the script.
set -eu

if [ "$#" -ne 5 ]; then
  echo "usage: mutate-reset.sh <orig> <dst> <marker> <uid> <gid>" >&2
  exit 2
fi
orig=$1
dst=$2
marker=$3
uid=$4
gid=$5
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

cd "$dst"
# Changed by a patch or by the command: restored, then touched (step 3).
find . ! -type d -newer "$marker" -print0 >"$scratch/changed"
# Missing from dst (deleted or moved away by a mutant): restored, then touched.
(cd "$orig" && find . ! -type d -print0) >"$scratch/orig-files"
# shellcheck disable=SC2016 # script text for the inner sh, the $ must stay literal
xargs -0 -r sh -c 'for f; do if [ ! -e "$0/$f" ] && [ ! -L "$0/$f" ]; then printf "%s\0" "$f"; fi; done' "$dst" \
  <"$scratch/orig-files" >"$scratch/missing"

# Step 1: the reverse scan.
find . ! -type d -print0 >"$scratch/dst-files"
# shellcheck disable=SC2016 # script text for the inner sh, the $ must stay literal
xargs -0 -r sh -c 'for f; do
  if [ -L "$f" ]; then dst_link=1; else dst_link=0; fi
  if [ -L "$0/$f" ]; then orig_link=1; else orig_link=0; fi
  if [ ! -e "$0/$f" ] && [ ! -L "$0/$f" ]; then rm -f "$f"
  elif [ "$dst_link" != "$orig_link" ]; then rm -f "$f"; fi
done' "$orig" <"$scratch/dst-files"

# Step 2.
cp -a "$orig"/. "$dst"/

# Step 3. A changed file with no counterpart in orig was deleted in step 1.
cat "$scratch/changed" "$scratch/missing" >"$scratch/touch"
# shellcheck disable=SC2016 # script text for the inner sh, the $ must stay literal
xargs -0 -r sh -c 'for f; do if [ -e "$0/$f" ] || [ -L "$0/$f" ]; then touch -h "$f"; fi; done' "$orig" <"$scratch/touch"

# Step 4: deepest first, so a parent is empty when its turn comes.
find . -depth -type d -print0 >"$scratch/dst-dirs"
# shellcheck disable=SC2016 # script text for the inner sh, the $ must stay literal
xargs -0 -r sh -c 'for d; do if [ ! -d "$0/$d" ]; then rmdir "$d"; fi; done' "$orig" <"$scratch/dst-dirs"

# Step 5.
touch "$marker"
if [ "$uid" != 0 ]; then chown -R "$uid:$gid" "$dst"; fi
