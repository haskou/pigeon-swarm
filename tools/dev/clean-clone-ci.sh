#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds a clean clone of the working tree and runs `just ci` there (card PS-153).
#
# Why: `just ci` on the working tree can pass because of files git does not
# carry (maintainer-only tool folders, ignored build output, a stray local file). The clean
# clone holds exactly what `git ls-files --cached --others --exclude-standard`
# lists: tracked files plus untracked files that are not ignored. That is the
# tree a first commit would contain, and it still works before any commit
# exists. Ignored files are left out exactly as git decides.
#
# Run it ON THE HOST: `bash tools/dev/clean-clone-ci.sh` (or `just clean-clone-ci`
# on a host that has just). It needs git and docker. Inside `./dev` git cannot see
# the worktree (the `.git` file points to a host path), so the script stops there with an
# explicit message instead of copying everything.
#
# Env: CLEAN_CLONE_TMP  parent of the clone (default /tmp; must be shared with Docker)
#      CLEAN_CLONE_CMD  command run in the clone (default `./dev just ci`; the self-test overrides it)
#      CLEAN_CLONE_KEEP=1  keep the clone (printed) instead of removing it
#      DEV_SCCACHE      defaults to 0 here: the gate must not trust the shared compiler cache
#                       (docs/dev.md, Compiler cache, Trust). An explicit value from the caller wins.
#      DEV_VOL_TARGET etc. pass through to `./dev` (a separate target volume gives a cold build)
# Exit: the exit code of the command in the clone; 2 = cannot build the clone.
set -euo pipefail

die() { echo "clean-clone-ci: $*" >&2; exit 2; }

# Prints the NUL-separated file list of the clone, sorted and unique. Fails loudly.
clean_clone_file_list() {
  local root=$1
  command -v git >/dev/null 2>&1 || die "git not found; run this script on the host, not inside ./dev"
  git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || die "git cannot see the worktree at $root (inside ./dev the .git file points to a host path); run this script on the host"
  local list
  list=$(mktemp)
  git -C "$root" ls-files -z --cached --others --exclude-standard >"$list" \
    || { rm -f "$list"; die "git ls-files failed"; }
  if [ ! -s "$list" ]; then rm -f "$list"; die "git lists no files: refusing to build an empty clone"; fi
  sort -zu "$list"
  rm -f "$list"
}

clean_clone_main() {
  local here root parent clone status
  command -v git >/dev/null 2>&1 || die "git not found; run this script on the host, not inside ./dev"
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
  root=$(cd "$here/../.." && pwd -P)
  parent=${CLEAN_CLONE_TMP:-/tmp}
  [ -d "$parent" ] || die "CLEAN_CLONE_TMP is not a directory: $parent"
  clone=$(mktemp -d "$parent/pigeon-clean-clone.XXXXXX")
  case "$clone" in */pigeon-clean-clone.??????) ;; *) die "unexpected clone path: $clone" ;; esac
  # Globals, not locals: the EXIT trap runs after this function has returned.
  clone_to_remove=""; names_file=""
  trap 'rm -rf ${clone_to_remove:+"$clone_to_remove"} ${names_file:+"$names_file"}' EXIT
  if [ "${CLEAN_CLONE_KEEP:-0}" = 1 ]; then
    echo "clean-clone-ci: keeping $clone"
  else
    clone_to_remove=$clone
  fi
  names_file=$(mktemp)
  clean_clone_file_list "$root" >"$names_file"
  echo "clean-clone-ci: $(tr -cd '\0' <"$names_file" | wc -c | tr -d ' ') files -> $clone"
  tar -C "$root" --null -T "$names_file" -cf - | tar -C "$clone" -xf -
  rm -f "$names_file"; names_file=""

  status=0
  # `-` not `:-`: an explicit but empty or invalid value reaches ./dev, which refuses it loudly.
  (cd "$clone" && export DEV_SCCACHE="${DEV_SCCACHE-0}" && bash -c "${CLEAN_CLONE_CMD:-./dev just ci}") || status=$?
  echo "clean-clone-ci: command exit=$status"
  return "$status"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  clean_clone_main "$@"
fi
