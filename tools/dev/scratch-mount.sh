# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Why not a standard tool: `docker -v` accepts any path; no standard tool refuses a scratch directory inside the repository or with a `:` or `,` in its name.
# Sourced by ./dev (POSIX sh) and by tools/dev/scratch-mount-selftest.sh.
# Validates DEV_SCRATCH, the optional read-only probe directory that ./dev
# mounts at /scratch. The mount is always `:ro`; there is no read-write mode.

# scratch_resolve <dir> <repo-root>
# Prints the canonical absolute path of <dir> on stdout. On refusal prints
# "dev: ..." on stderr and returns 1. Refuses: empty, missing, not a
# directory, inside (or equal to) the repo, or a path containing ':' or ','
# (those would corrupt the docker -v argument).
scratch_resolve() {
  _s_dir=$1
  _s_root=$2
  [ -n "$_s_dir" ] || { echo "dev: DEV_SCRATCH is set but empty" >&2; return 1; }
  case "$_s_dir" in
    *:* | *,*) echo "dev: DEV_SCRATCH must not contain ':' or ','" >&2; return 1 ;;
  esac
  [ -e "$_s_dir" ] || { echo "dev: DEV_SCRATCH '$_s_dir' does not exist" >&2; return 1; }
  [ -d "$_s_dir" ] || { echo "dev: DEV_SCRATCH '$_s_dir' is not a directory" >&2; return 1; }
  if ! _s_real=$(cd "$_s_dir" && pwd -P); then
    echo "dev: DEV_SCRATCH '$_s_dir' is not accessible" >&2
    return 1
  fi
  case "$_s_real" in
    "$_s_root" | "$_s_root"/*)
      echo "dev: DEV_SCRATCH '$_s_real' is inside the repo; probe files must stay outside it" >&2
      return 1 ;;
  esac
  printf '%s\n' "$_s_real"
}
