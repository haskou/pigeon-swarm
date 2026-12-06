#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Why not a standard tool: no standard tool refuses a cargo or just run on the free space of the Docker VM disk before the container starts.
# Sourced by ./dev (POSIX sh) and by tools/dev/disk-guard-selftest.sh.
#
# Refuses a cargo or just command when the Docker VM disk is nearly full. The
# VM has one disk; the target volumes, the cargo volumes, images and the build
# cache all live on it. When it fills up, a build dies in the middle with
# ENOSPC or "tar: No space left on device" and can leave a half-written
# target directory behind. A refusal up front costs well under a second.
#
# Functions:
#   disk_guard_wanted <args...>        true when the ./dev command line is a cargo or just run
#   disk_guard_free_kib                reads `df -Pk` output on stdin, prints available KiB
#   disk_guard_evaluate <min-gb> <volume>   reads `df -Pk` output on stdin; 0 = enough room,
#                                      1 = too little (message on stderr), 2 = unusable input
#   disk_guard_measure <image> <volume> [docker run flags...]   prints `df -Pk` of the volume
#   disk_guard_run <image> <volume> [docker run flags...]       measure and evaluate
# Env: DEV_MIN_FREE_GB overrides the threshold; 0 switches the check off.

# Default threshold in GiB. Why 10: the Docker VM disk is about 80 GiB shared by
# every parallel build; one cold workspace build (libp2p, libsignal, tests, wasm) writes
# 3 to 6 GiB into its target volume, and the linker needs a few GiB of
# temporary room on top. 10 GiB leaves one full cold build of headroom plus
# the slack of a second one that is already running, and it still passes on a
# disk that has been cleaned of finished worktrees' volumes. Raise it with
# DEV_MIN_FREE_GB when the disk is shared by more parallel builds.
DISK_GUARD_DEFAULT_MIN_FREE_GB=10

# True (0) when some word of the command line is `cargo` or `just` (also a path
# ending in /cargo or /just), so `./dev cargo test`, `./dev just ci`,
# `./dev env X=1 cargo test` and `./dev sh -c "cargo build"` are all checked.
# Over-matching (`./dev ls just`) only costs one cheap df.
disk_guard_wanted() {
  for _dg_arg in "$@"; do
    _dg_words=$(printf '%s' "$_dg_arg" | tr '\t\n' '  ')
    case " $_dg_words " in
      *" cargo "* | *" just "* | *"/cargo "* | *"/just "*) return 0 ;;
    esac
  done
  return 1
}

# Reads `df -Pk <path>` output on stdin and prints the available KiB. Refuses
# anything that is not exactly a header plus one six-field line with a numeric
# "Available" column: guessing here would turn a broken df into a silent pass.
disk_guard_free_kib() {
  _dg_out=$(cat)
  _dg_lines=$(printf '%s\n' "$_dg_out" | grep -c . || true)
  if [ "$_dg_lines" -ne 2 ]; then
    echo "dev: disk check: expected 2 lines of 'df -Pk' output, got $_dg_lines" >&2
    return 1
  fi
  _dg_header=$(printf '%s\n' "$_dg_out" | sed -n '1p')
  case "$_dg_header" in
    Filesystem*Available*) ;;
    *) echo "dev: disk check: not 'df -Pk' output (header: '$_dg_header')" >&2; return 1 ;;
  esac
  _dg_data=$(printf '%s\n' "$_dg_out" | sed -n '2p')
  # shellcheck disable=SC2086 # word splitting of the df line is the point
  set -- $_dg_data
  if [ "$#" -ne 6 ]; then
    echo "dev: disk check: expected 6 fields in the df data line, got $# ('$_dg_data')" >&2
    return 1
  fi
  case "$4" in
    '' | *[!0-9]*) echo "dev: disk check: 'Available' is not a number: '$4'" >&2; return 1 ;;
  esac
  printf '%s\n' "$4"
}

# disk_guard_evaluate <min-gb> <volume>: df output on stdin.
# Reads all of stdin first, before any return: a caller that pipes into this function runs under
# `set -o pipefail`, and a function that returns before it has read the pipe kills the writer with
# SIGPIPE, so the pipeline fails whatever the function returned (seen at the threshold 0).
disk_guard_evaluate() {
  _dg_df=$(cat)
  _dg_min=$1
  _dg_volume=$2
  case "$_dg_min" in
    '' | *[!0-9]*) echo "dev: DEV_MIN_FREE_GB must be a whole number of GiB, got '$_dg_min'" >&2; return 2 ;;
  esac
  [ "$_dg_min" -eq 0 ] && return 0
  if ! _dg_free_kib=$(printf '%s\n' "$_dg_df" | disk_guard_free_kib); then
    return 2
  fi
  _dg_min_kib=$((_dg_min * 1024 * 1024))
  if [ "$_dg_free_kib" -ge "$_dg_min_kib" ]; then
    return 0
  fi
  _dg_free_gib=$((_dg_free_kib / 1024 / 1024))
  cat >&2 <<EOF
dev: the Docker disk is nearly full: ${_dg_free_gib} GiB free, at least ${_dg_min} GiB needed.
     A build now would die half way with "No space left on device".
     Free space, then run the command again:
       1. List the target volumes:   docker volume ls -q --filter name=pigeon-target
       2. Remove only the volumes of work you have finished (never someone else's):
            docker volume rm pigeon-target-<name>
     This command would use the volume ${_dg_volume}; do not remove it if it is shared.
     Never run ./dev @clean --all or docker system prune: they hit every other build on this host.
     Threshold: DEV_MIN_FREE_GB (default ${DISK_GUARD_DEFAULT_MIN_FREE_GB}); 0 turns the check off. See docs/dev.md.
EOF
  return 1
}

# disk_guard_measure <image> <volume> [docker run flags...]
# Prints `df -Pk` for the filesystem that holds <volume>, which is the Docker
# VM's data disk. Uses the dev image with df as entrypoint (no pull, no
# ownership pass of entrypoint.sh), as the host user, volume mounted read-only.
# docker's own stderr is kept so a failing daemon says why.
disk_guard_measure() {
  _dg_image=$1
  _dg_volume=$2
  shift 2
  docker run --rm --user "$(id -u):$(id -g)" --entrypoint df "$@" \
    -v "$_dg_volume":/t:ro "$_dg_image" -Pk /t
}

# disk_guard_run <image> <volume> [docker run flags...]: the check ./dev runs.
# Returns 0 to go on, non-zero (message printed) to stop.
disk_guard_run() {
  _dg_min=${DEV_MIN_FREE_GB-$DISK_GUARD_DEFAULT_MIN_FREE_GB}
  case "$_dg_min" in
    '' | *[!0-9]*) echo "dev: DEV_MIN_FREE_GB must be a whole number of GiB, got '$_dg_min'" >&2; return 2 ;;
  esac
  [ "$_dg_min" -eq 0 ] && return 0
  if ! _dg_output=$(disk_guard_measure "$@"); then
    echo "dev: disk check: could not run 'df' in the dev image (set DEV_MIN_FREE_GB=0 to skip the check)" >&2
    return 2
  fi
  printf '%s\n' "$_dg_output" | disk_guard_evaluate "$_dg_min" "$2"
}
