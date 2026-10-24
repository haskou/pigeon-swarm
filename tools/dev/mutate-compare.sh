#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Decides whether a patch changed the mutation copy (card PS-424). Sourced, never
# run: the patch container of tools/dev/mutate.sh mounts it at /mutate/compare.sh,
# and the docker-free self-test (tools/dev/mutate-selftest.sh) sources it on
# temporary directories.
#
#   . mutate-compare.sh
#   mutate_snapshot <tree> <snapshot file>                  # before the patch
#   mutate_report_changes <tree> <snapshot before the patch>  # after it
#
# The copy is compared with itself as it was just before the patch, entry by
# entry, never by modification time: a renamed or moved file keeps its old mtime,
# so a test such as `find -newer` cannot see a rename-only or delete-only mutant.
# The copy is a full copy of the repo made minutes earlier, so the snapshot is the
# original tree; comparing with the live repo after the patch would blame the
# patch for every edit another agent (or the board server) makes in between.
# An entry is changed when
#   1. it exists after the patch only, or before it only (created, deleted, or
#      the old and new name of a rename);
#   2. its kind differs: directory, regular file, symlink or other, so a file
#      swapped for a symlink to an identical file counts;
#   3. it is a symlink with another target; or
#   4. it is a regular file with another cksum (CRC and size, not mtime).
# `.git` is skipped: nothing mutates it, and it is large.
# Lists go to files, not pipes: a failing find must stop the function. The
# functions are sourced into the patch script, which has its own variables
# (kind, file): they keep names with a snap_ or report_ prefix, and the patch
# script calls them in a subshell as well.

# mutate_snapshot_in <snapshot file>: run in the tree root; the file is an
# absolute path. Writes one sorted line per entry: path TAB state, where state is
# "d", "o" (anything else), "l <target>" or "f <crc> <size>".
mutate_snapshot_in() {
  snap_out=$1
  snap_tab=$(printf '\t')
  find . -path ./.git -prune -o -type f -exec cksum {} + >"$snap_out.files" || return 2
  sed "s/^\\([0-9]*\\) \\([0-9]*\\) \\(.*\\)\$/\\3${snap_tab}f \\1 \\2/" "$snap_out.files" >"$snap_out.parts" || return 2
  find . -path ./.git -prune -o -type d ! -path . -print >"$snap_out.dirs" || return 2
  sed "s/\$/${snap_tab}d/" "$snap_out.dirs" >>"$snap_out.parts" || return 2
  find . -path ./.git -prune -o ! -type f ! -type d ! -type l -print >"$snap_out.others" || return 2
  sed "s/\$/${snap_tab}o/" "$snap_out.others" >>"$snap_out.parts" || return 2
  find . -path ./.git -prune -o -type l -print >"$snap_out.links" || return 2
  while IFS= read -r snap_link; do
    snap_target=$(readlink "$snap_link") || return 2
    printf '%s\tl %s\n' "$snap_link" "$snap_target" >>"$snap_out.parts"
  done <"$snap_out.links"
  LC_ALL=C sort "$snap_out.parts" >"$snap_out" || return 2
  rm -f "$snap_out.files" "$snap_out.parts" "$snap_out.dirs" "$snap_out.others" "$snap_out.links"
}

# mutate_snapshot <tree> <snapshot file>: records the tree. Returns 2 when it
# cannot be read.
mutate_snapshot() {
  if [ ! -d "$1" ]; then
    echo "mutate: cannot snapshot '$1': not a directory" >&2
    return 2
  fi
  (cd "$1" && mutate_snapshot_in "$2") || return 2
}

# mutate_report_changes <tree> <snapshot before the patch>: the check the patch
# container runs after the patch. Prints "mutate: mutated <path>" for every entry
# that appeared, vanished or changed state since the snapshot, and returns 0;
# returns 1 with "the patch changed no file" when there is none, 2 when the
# comparison itself failed.
mutate_report_changes() {
  report_dir=$(mktemp -d) || return 2
  report_status=0
  mutate_report_changes_in "$1" "$2" "$report_dir" || report_status=$?
  rm -rf "$report_dir"
  return "$report_status"
}

mutate_report_changes_in() {
  mutate_snapshot "$1" "$3/after" || {
    echo "mutate: could not compare the copy with its snapshot" >&2
    return 2
  }
  # diff exits 1 when the snapshots differ.
  diff "$2" "$3/after" >"$3/delta" || [ $? -eq 1 ] || {
    echo "mutate: could not compare the copy with its snapshot" >&2
    return 2
  }
  sed -n 's/^[<>] //p' "$3/delta" | cut -f1 >"$3/listed" || return 2
  LC_ALL=C sort -u "$3/listed" >"$3/changed" || return 2
  if [ ! -s "$3/changed" ]; then
    echo "mutate: the patch changed no file" >&2
    return 1
  fi
  sed 's/^/mutate: mutated /' "$3/changed" >&2
}
