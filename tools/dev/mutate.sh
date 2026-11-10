#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Mutation-copy helper (card PS-402). Runs on the HOST (it starts containers),
# next to ./dev. See docs/dev.md, "Mutation copy".
#
#   tools/dev/mutate.sh --prefix ps123 --volume pigeon-target-ps123 \
#       --patch /path/to/mutant.diff -- cargo nextest run -p pigeon-platform --locked
#
# What it does, in order (every container is the image ./dev builds; nothing is
# pulled, nothing is installed on the host):
#   0. takes one of two host-wide run slots (PS-789; see "Run slots" below);
#   1. creates two throwaway volumes, pigeon-<prefix>-src and pigeon-<prefix>-target;
#   2. copies the whole workspace (read-only mount of the repo, so node_modules,
#      apps/, spikes/, e2e/, site/ and .git come along) into the first, checks
#      that every diff --patch applies to that copy without fuzz (below), and
#      clones the named target volume (mounted read-only) into the second;
#   3. applies one --patch to the copy (a .py file is run with python3 in the
#      copy; any other file is a unified diff applied with patch -p1) and refuses
#      a patch after which the copy equals its snapshot from just before the patch
#      (content, presence and type of every entry; tools/dev/mutate-compare.sh);
#   4. builds pigeon-node (`just node-prebuild`, a cargo invocation of its own) and
#      runs the command with the copy at /w and the clone at /target
#      (CARGO_TARGET_DIR=/target, PIGEON_NODE_BIN under it), like ./dev does; the
#      node is rebuilt on every run, so a mutant is tested against its own node;
#   5. prints the command's exit code on stderr; with several --patch files it
#      restores the copy (the clone stays) and repeats 3 and 4 for the next
#      patch, so any number of mutants pay for one clone, then prints a table;
#   6. removes the containers and the two volumes on exit, also on failure,
#      patch error, or Ctrl-C (trap).
# Before step 1 it measures the source volume and the free Docker disk and
# refuses when the clone would leave less than DEV_MIN_FREE_GB free. Two runs
# may clone at the same time only one after the other: the clone lock is held
# from that measurement to the end of the clone, so the second run measures the
# disk the first one already filled.
# The shared tree is only ever mounted read-only and the named volume is only
# ever read, so a mutant cannot leak into either.
#
# False kills (PS-713): the copy is taken from the shared tree, where another
# agent may be half way through an edit, so a mutant "killed" by a compile error
# of that edit proves nothing. Two options close that gap:
#   --snapshot  the workspace is copied once into a third volume,
#               pigeon-<prefix>-snap, the working copy is made from it, and
#               the restore between mutants reads it instead of the live repo,
#               so every mutant is applied to the same tree. An edit that is
#               half done at the moment of that one copy is frozen into the
#               snapshot and reaches every mutant: only --baseline catches it;
#   --baseline  implies --snapshot; runs the command once on the unmutated copy
#               before the first patch and refuses (exit 74) when it fails, so a
#               later failure can only come from the patch. The copy is restored
#               from the snapshot before every patch, the first one included,
#               so files the baseline run wrote do not reach mutant 1.
#
# Exit codes: with at most one patch, the command's own code; with several
# patches 0 when every mutant made the command fail and 73 when one survived;
# 2 usage; 70 a patch did not apply or changed nothing; 71 setup failed
# (missing or taken volume, copy failed, not enough free Docker disk, a diff
# patch that does not pass the pre-check); 72 cleanup left a resource behind
# (named on stderr); 74 the baseline run failed; 75 every run slot is taken
# (--no-wait).
#
# Patch pre-check (PS-789): on 2026-10-29 a run failed after its baseline because
# two patches predated the last edit of the tree; the patch on the host had
# applied them with fuzz, the one in the container (patch -p1 --fuzz=0) does not.
# Right after the workspace copy, before the clone, the baseline and any command,
# every diff --patch is dry-run in the container with patch -p1 -F0 against the
# copy it will be applied to. Every failing patch is named, nothing runs, and the
# exit code is 71. A *.py patch has no dry run: it is checked when it runs.
#
# Run slots (PS-789): at most two runs exist at the same time on the host (each
# clones a target volume of up to 16 GB). A run takes a slot, a symlink named
# mutate-run-1 or mutate-run-2 in MUTATE_LOCK_DIR (default
# /tmp/pigeon-mutate-locks; fixed, not under TMPDIR, so every agent and worktree
# sees the same one) whose text is the owner's pid and process start time. The
# symlink is created atomically and exclusively; it is removed on every exit,
# also on a signal; a slot whose owner no longer runs (killed with -9, pid
# recycled by another process) is reclaimed. A third run waits for a slot,
# polling every MUTATE_LOCK_POLL_SECS (default 5), or with --no-wait exits 75
# and names the holders. --dry-run takes no slot.
#
# The script runs from a private copy of itself and of its siblings (see
# "Self-copy" below), so editing the files in tools/dev during a run is safe.
#
# Test hooks (used by tools/dev/mutate-selftest.sh): MUTATE_DOCKER replaces the
# docker binary, MUTATE_IMAGE the dev image tag, MUTATE_LOCK_DIR and
# MUTATE_LOCK_POLL_SECS the slot directory and its polling interval, --dry-run
# prints the plan.
set -euo pipefail

readonly EX_USAGE=2
readonly EX_PATCH=70
readonly EX_SETUP=71
readonly EX_LEFTOVER=72
readonly EX_SURVIVOR=73
readonly EX_BASELINE=74
readonly EX_BUSY=75
readonly MAX_RUNS=2

# Self-copy (PS-424): bash reads a script while it runs, so an edit of this file
# (or of a sibling it sources or mounts) by another agent in the shared tree, in
# the minutes a clone or a test run takes, would run half of the old script and
# half of the new one. The first stage copies the four files into a private
# directory and runs the copy, which is the one that sources disk-guard.sh and
# mounts mutate-reset.sh and mutate-compare.sh. The copy's directory goes away
# with the run. MUTATE_SELF_DIR and MUTATE_REPO_ROOT carry the hand-over. Because
# the copy deletes that directory, it first checks that this run made it: a name
# of ours, a real directory (not a link) owned by the caller, and an `owner` file
# holding this process id (exec keeps the id, so only the first stage of this very
# run can have written it). A stale or foreign MUTATE_SELF_DIR is refused and
# never removed.
shopt -s execfail
if [ -z "${MUTATE_SELF_DIR:-}" ]; then
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
  self_dir=$(mktemp -d "${TMPDIR:-/tmp}/mutate-self.XXXXXX")
  if ! cp "$here/mutate.sh" "$here/mutate-reset.sh" "$here/mutate-compare.sh" "$here/disk-guard.sh" "$self_dir/" ||
    ! echo "$$" >"$self_dir/owner"; then
    rm -rf "$self_dir"
    echo "mutate: could not copy the helper scripts to $self_dir" >&2
    exit 71
  fi
  MUTATE_REPO_ROOT=$(cd "$here/../.." && pwd -P) MUTATE_SELF_DIR=$self_dir exec bash "$self_dir/mutate.sh" "$@" ||
    { rm -rf "$self_dir"; echo "mutate: could not start the copy of the helper in $self_dir" >&2; exit 71; }
fi
here=$MUTATE_SELF_DIR
root=${MUTATE_REPO_ROOT:-}
case "$here" in
  */mutate-self.*) ;;
  *) echo "mutate: MUTATE_SELF_DIR is not a directory made by this helper: $here" >&2; exit 2 ;;
esac
owner_pid=""
if [ -f "$here/owner" ]; then read -r owner_pid <"$here/owner" || owner_pid=""; fi
if [ -L "$here" ] || [ ! -d "$here" ] || [ ! -O "$here" ] || [ "$owner_pid" != "$$" ] || [ -z "$root" ]; then
  echo "mutate: MUTATE_SELF_DIR was not made by this run: $here" >&2
  exit 2
fi
# shellcheck disable=SC2329 # reached only from the EXIT trap
remove_self_copy() { rm -rf "$here"; }
trap remove_self_copy EXIT
docker_bin=${MUTATE_DOCKER:-docker}

# disk_guard_free_kib parses `df -Pk` and refuses anything else (PS-395); the
# same parser serves ./dev and this helper, so the two cannot drift apart.
# shellcheck source=tools/dev/disk-guard.sh
. "$here/disk-guard.sh"

say() { printf 'mutate: %s\n' "$*" >&2; }
die() { local code=$1; shift; say "$*"; exit "$code"; }

usage() {
  cat >&2 <<'USAGE'
usage: tools/dev/mutate.sh --prefix <id> [--volume <target volume>] [--patch <file>]...
                           [--snapshot] [--baseline] [--no-wait] [--dry-run] -- <command...>
  --prefix   card prefix, [a-z0-9-], names the throwaway resources pigeon-<id>-*
  --volume   target volume to clone (default: $DEV_VOL_TARGET or pigeon-target)
  --patch    one mutant: *.py runs with python3 in the copy, anything else is a
             unified diff applied with patch -p1. Repeatable: the command runs
             once per patch, the copy is restored in between, one clone serves all
  --snapshot freeze the workspace in volume pigeon-<id>-snap and restore from it
             between mutants: every mutant sees the same tree. An edit half done
             at the moment of the one copy is frozen in too; --baseline proves
             that tree is green
  --baseline implies --snapshot; first run the command on the unmutated copy and
             stop with exit 74 when it fails (a kill would prove nothing); needs
             a --patch
  --no-wait  when two other runs hold the two host-wide run slots, exit 75 and
             name them instead of waiting for one to finish
  --dry-run  print the docker commands, run nothing (takes no run slot)
  <command>  runs in the copy at /w with CARGO_TARGET_DIR=/target
Env: DEV_MIN_FREE_GB (default 10, 0 = no disk check) is the free Docker disk that
     must remain after the clone. MUTATE_LOCK_DIR (default /tmp/pigeon-mutate-locks)
     holds the run slots.
USAGE
}

# --- arguments ---------------------------------------------------------------
prefix=""
source_volume=${DEV_VOL_TARGET:-pigeon-target}
dry_run=0
snapshot=0
baseline=0
no_wait=0
patches=()
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) [ $# -ge 2 ] || { usage; die "$EX_USAGE" "--prefix needs a value"; }
              prefix=$2; shift 2 ;;
    --volume) [ $# -ge 2 ] || { usage; die "$EX_USAGE" "--volume needs a value"; }
              source_volume=$2; shift 2 ;;
    --patch)  [ $# -ge 2 ] || { usage; die "$EX_USAGE" "--patch needs a value"; }
              patches+=("$2"); shift 2 ;;
    --snapshot) snapshot=1; shift ;;
    --baseline) baseline=1; snapshot=1; shift ;;
    --no-wait) no_wait=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h | --help) usage; exit 0 ;;
    --) shift; break ;;
    *) usage; die "$EX_USAGE" "unknown argument '$1' (the command goes after --)" ;;
  esac
done
[ -n "$prefix" ] || { usage; die "$EX_USAGE" "--prefix is required"; }
[ $# -gt 0 ] || { usage; die "$EX_USAGE" "no command given after --"; }
if [ "$baseline" = 1 ] && [ ${#patches[@]} -eq 0 ]; then
  usage; die "$EX_USAGE" "--baseline needs at least one --patch"
fi
case "$prefix" in
  [a-z0-9]*) ;;
  *) die "$EX_USAGE" "--prefix '$prefix' must start with a lowercase letter or digit" ;;
esac
case "$prefix" in
  *[!a-z0-9-]*) die "$EX_USAGE" "--prefix '$prefix' may only contain a-z, 0-9 and '-'" ;;
esac
[ "${#prefix}" -le 32 ] || die "$EX_USAGE" "--prefix is longer than 32 characters"
case "$source_volume" in
  "" | -* | *[!A-Za-z0-9_.-]*) die "$EX_USAGE" "--volume '$source_volume' is not a plain volume name" ;;
esac
patch_files=()
for patch in ${patches[@]+"${patches[@]}"}; do
  [ -f "$patch" ] || die "$EX_USAGE" "--patch '$patch' is not a file"
  patch_dir=$(cd "$(dirname "$patch")" && pwd -P)
  patch_files+=("$patch_dir/$(basename "$patch")")
done

src_volume="pigeon-$prefix-src"
clone_volume="pigeon-$prefix-target"
snap_volume="pigeon-$prefix-snap"
container_prefix="pigeon-$prefix"
image=${MUTATE_IMAGE:-$("$root/dev" @image)}
[ -n "$image" ] || die "$EX_SETUP" "could not determine the dev image"
uid=$(id -u)
gid=$(id -g)

# --- docker, with a dry-run mode ----------------------------------------------
docker_cmd() {
  if [ "$dry_run" = 1 ]; then
    printf '+ docker' >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
    return 0
  fi
  # Background plus wait, so a TERM or HUP to this script runs the cleanup trap
  # at once instead of after the (possibly long) container has finished. Stdin
  # is passed through explicitly: a background job would get /dev/null.
  "$docker_bin" "$@" <&0 &
  wait $!
}

# volume_exists <name>: exit 0 when the volume exists. `volume ls` prints nothing
# for a missing volume (unlike `inspect`, which would need its error swallowed).
volume_exists() {
  local listed
  listed=$("$docker_bin" volume ls -q --filter "name=$1")
  case $'\n'"$listed"$'\n' in
    *$'\n'"$1"$'\n'*) return 0 ;;
    *) return 1 ;;
  esac
}

# shellcheck disable=SC2329 # reached only from the EXIT trap
container_exists() {
  local listed
  listed=$("$docker_bin" ps -aq --filter "name=^$1\$")
  [ -n "$listed" ]
}

# --- run slots (PS-789) ---------------------------------------------------------
lock_root=${MUTATE_LOCK_DIR:-/tmp/pigeon-mutate-locks}
lock_poll=${MUTATE_LOCK_POLL_SECS:-5}
lock_token=""
lock_slot=""   # set by lock_try: the slot it took
run_slot=""    # the run slot this process holds
clone_slot=""  # the clone lock this process holds

# lock_owner_alive <token>: the process that wrote the token is still running. A
# recycled pid has another start time, so it does not keep a dead run's slot.
lock_owner_alive() {
  local pid=${1%%:*} started=${1#*:} now
  now=$(ps -o lstart= -p "$pid") || return 1
  [ "$now" = "$started" ]
}

# lock_reclaim <slot> <dead owner's token>: removes a slot whose owner is gone.
# The rename is atomic, so two runs that reclaim the same slot cannot both own
# the result; the token is read again from the renamed link, and if it is not the
# dead one (a live run took the slot between the check and the rename) the link
# is put back.
lock_reclaim() {
  local slot=$1 dead=$2 aside="$1.stale.$$" error taken
  error=$(mv "$slot" "$aside" 2>&1) || {
    [ ! -L "$slot" ] || die "$EX_SETUP" "could not reclaim the stale lock $slot: $error"
    return 0
  }
  taken=$(readlink "$aside") || die "$EX_SETUP" "could not read the renamed lock $aside"
  if [ "$taken" = "$dead" ]; then
    rm -f "$aside"
    return 0
  fi
  ln -s -n "$taken" "$slot" || die "$EX_SETUP" "lock $slot changed owner while it was reclaimed; run again"
  rm -f "$aside"
}

# lock_try <kind> <max>: takes the first free slot <kind>-1 .. <kind>-<max>
# (sets lock_slot, returns 0) or returns 1 when live runs hold all of them. It
# runs in the parent shell, never in $(...), so the caller sees lock_slot.
lock_try() {
  local kind=$1 max=$2 index=1 slot owner error
  while [ "$index" -le "$max" ]; do
    slot="$lock_root/mutate-$kind-$index"
    index=$((index + 1))
    if error=$(ln -s -n "$lock_token" "$slot" 2>&1); then
      lock_slot=$slot
      return 0
    fi
    # ln fails when the slot exists (normal) or for a real reason (permissions).
    [ -L "$slot" ] || die "$EX_SETUP" "could not take the lock $slot: $error"
    owner=$(readlink "$slot") || continue
    if ! lock_owner_alive "$owner"; then
      lock_reclaim "$slot" "$owner"
      index=$((index - 1)) # try the same slot again
    fi
  done
  return 1
}

# lock_holders <kind> <max>: "pid N, pid M" for the live holders.
lock_holders() {
  local kind=$1 max=$2 index=1 owner list=""
  while [ "$index" -le "$max" ]; do
    owner=$(readlink "$lock_root/mutate-$kind-$index") || owner=""
    index=$((index + 1))
    [ -z "$owner" ] || list="${list:+$list, }pid ${owner%%:*}"
  done
  echo "$list"
}

# lock_acquire <kind> <max> <what the wait is for>: sets lock_slot. Waits (or with
# --no-wait exits 75) until a slot is free. The wait is a background sleep that
# is waited for, so a TERM or Ctrl-C reaches the trap at once.
lock_acquire() {
  local kind=$1 max=$2 what=$3 announced=0
  mkdir -p "$lock_root" || die "$EX_SETUP" "could not create the lock directory $lock_root"
  if [ -z "$lock_token" ]; then
    lock_token="$$:$(ps -o lstart= -p "$$")" || die "$EX_SETUP" "could not read the start time of process $$"
  fi
  while ! lock_try "$kind" "$max"; do
    if [ "$no_wait" = 1 ]; then
      say "$what: all $max slots are held by $(lock_holders "$kind" "$max") (locks in $lock_root); not waiting (--no-wait)."
      exit "$EX_BUSY"
    fi
    if [ "$announced" = 0 ]; then
      say "$what: all $max slots are held by $(lock_holders "$kind" "$max"); waiting for one to finish (--no-wait refuses instead)."
      announced=1
    fi
    sleep "$lock_poll" &
    wait $!
  done
}

# lock_release <slot>: removes the slot if this run still owns it.
lock_release() {
  local owner=""
  [ -n "$1" ] || return 0
  owner=$(readlink "$1") || owner=""
  if [ "$owner" = "$lock_token" ]; then rm -f "$1"; fi
}

# --- cleanup ------------------------------------------------------------------
created_volumes=()
started_containers=()

# shellcheck disable=SC2329 # reached only from the EXIT trap
remove_container() {
  if container_exists "$1"; then
    "$docker_bin" rm -f "$1" >/dev/null
  fi
}

# shellcheck disable=SC2329 # reached only from the EXIT trap
remove_volume() {
  "$docker_bin" volume rm "$1" >/dev/null
}

# shellcheck disable=SC2329 # reached only from the EXIT trap
cleanup() {
  local status=$? leftovers=0 name
  trap - EXIT
  remove_self_copy
  if [ "$dry_run" = 1 ]; then
    exit "$status"
  fi
  # Containers and volumes go first; only then the slots, so the next run does
  # not start while this one's disk is still in use.
  for name in ${started_containers[@]+"${started_containers[@]}"}; do
    remove_container "$name" || { say "could not remove container $name"; leftovers=1; }
  done
  for name in ${created_volumes[@]+"${created_volumes[@]}"}; do
    remove_volume "$name" || { say "could not remove volume $name; remove it by hand"; leftovers=1; }
  done
  lock_release "$clone_slot"
  lock_release "$run_slot"
  if [ "$leftovers" = 1 ]; then
    exit "$EX_LEFTOVER"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# require_absent <volume>: never adopt (and later delete) a volume that is not ours.
require_absent() {
  if [ "$dry_run" = 1 ]; then
    return 0
  fi
  if volume_exists "$1"; then
    die "$EX_SETUP" "volume $1 already exists; pick another --prefix or remove it yourself"
  fi
}

# require_container_absent <name>: the cleanup force-removes the containers it
# registers, so a container that already has one of our names must stop the run
# before it is registered.
require_container_absent() {
  if [ "$dry_run" = 1 ]; then
    return 0
  fi
  if container_exists "$1"; then
    die "$EX_SETUP" "container $1 already exists; pick another --prefix or remove it yourself"
  fi
}

create_volume() {
  docker_cmd volume create --label pigeon.mutate=1 "$1" >/dev/null
  created_volumes+=("$1")
}

# --- disk check ---------------------------------------------------------------
# measure <suffix> <tool> <args...>: runs a read-only tool in the dev image over
# the source volume (mounted at /a) and prints its output. It runs inside $(...),
# a subshell, so it cannot register its container for the cleanup trap:
# check_free_disk registers both names in the parent shell first. The image's
# entrypoint is replaced (no pull, no ownership pass), as in disk-guard.sh.
measure() {
  local suffix=$1; shift
  docker_cmd run --rm --name "$container_prefix-$suffix" \
    --security-opt no-new-privileges \
    -v "$source_volume":/a:ro --entrypoint "$1" "$image" "${@:2}"
}

# gib_ceiling <kib>: KiB rounded up to whole GiB, for messages.
gib_ceiling() { echo $((($1 + 1048575) / 1048576)); }

# check_free_disk: the clone is a full copy of the source volume, and the Docker
# VM has one disk shared by every agent. Refuse, before creating anything, when
# the free space left after the clone would be under DEV_MIN_FREE_GB (the same
# knob and default as the ./dev guard). A reading that cannot be parsed stops
# the run too: guessing would turn a broken df or du into a silent pass.
check_free_disk() {
  local min_gb=${DEV_MIN_FREE_GB-$DISK_GUARD_DEFAULT_MIN_FREE_GB}
  case "$min_gb" in
    '' | *[!0-9]*) die "$EX_USAGE" "DEV_MIN_FREE_GB must be a whole number of GiB, got '$min_gb'" ;;
  esac
  if [ "$min_gb" -eq 0 ]; then
    say "disk check is off (DEV_MIN_FREE_GB=0)"
    return 0
  fi
  if [ "$dry_run" = 1 ]; then
    say "dry-run: the disk check (df and du over $source_volume) is not run"
    return 0
  fi
  local df_text du_text free_kib clone_kib
  started_containers+=("$container_prefix-df" "$container_prefix-du")
  df_text=$(measure df df -Pk /a) || die "$EX_SETUP" "could not run df in the dev image (DEV_MIN_FREE_GB=0 skips the check)"
  free_kib=$(printf '%s\n' "$df_text" | disk_guard_free_kib) || die "$EX_SETUP" "could not read the free Docker disk"
  du_text=$(measure du du -sk /a) || die "$EX_SETUP" "could not run du over $source_volume in the dev image"
  if [ "$(printf '%s\n' "$du_text" | grep -c . || true)" -ne 1 ]; then
    die "$EX_SETUP" "expected one line of 'du -sk' output over $source_volume, got: $du_text"
  fi
  clone_kib=${du_text%%[[:space:]]*}
  case "$clone_kib" in
    '' | *[!0-9]*) die "$EX_SETUP" "the size of $source_volume is not a number: '$clone_kib'" ;;
  esac
  local left_kib=$((free_kib - clone_kib)) min_kib=$((min_gb * 1024 * 1024))
  if [ "$left_kib" -lt "$min_kib" ]; then
    say "refusing to clone $source_volume: the Docker disk is too full."
    say "  clone size $(gib_ceiling "$clone_kib") GiB, free now $(gib_ceiling "$free_kib") GiB, so about $((left_kib / 1048576)) GiB would be left; at least $min_gb GiB must remain."
    say "  Free space first (remove only the volumes of your own finished cards), or pass a smaller --volume."
    say "  Never run ./dev @clean --all or docker system prune. Threshold: DEV_MIN_FREE_GB (default $DISK_GUARD_DEFAULT_MIN_FREE_GB); see docs/dev.md, \"Mutation copy\"."
    exit "$EX_SETUP"
  fi
}

# --- setup --------------------------------------------------------------------
if [ "$dry_run" != 1 ] && ! volume_exists "$source_volume"; then
  die "$EX_SETUP" "target volume $source_volume does not exist (it would be cloned empty)"
fi
require_absent "$src_volume"
require_absent "$clone_volume"
if [ "$snapshot" = 1 ]; then require_absent "$snap_volume"; fi
for suffix in df du copy check clone reset patch build run; do
  require_container_absent "$container_prefix-$suffix"
done
# Run slot first (at most MAX_RUNS runs at once), then the clone lock: the disk
# check and the clone are one step for the other runs, so the check of the next
# run sees the space this clone takes.
if [ "$dry_run" != 1 ]; then
  lock_acquire run "$MAX_RUNS" "waiting for a run slot"
  run_slot=$lock_slot
  lock_acquire clone 1 "waiting for another run to finish its clone"
  clone_slot=$lock_slot
fi
check_free_disk
create_volume "$src_volume"
create_volume "$clone_volume"
if [ "$snapshot" = 1 ]; then create_volume "$snap_volume"; fi

# The copies run as root (they write into fresh root-owned volumes) and hand the
# result to the invoking user, which is who ./dev runs as. The marker file the
# clone step leaves in the clone records when the copy was made: a file newer
# than it was changed by a patch or by the command, which is how restore_workspace
# finds what to undo (it sits in the clone, not in the workspace, so the mutated
# tree stays free of strays that `just reuse` or the guards would flag).
say "copying the workspace into $src_volume"
started_containers+=("$container_prefix-copy")
# With --snapshot the live repo is read once, into the snapshot volume, and the
# working copy is made from that volume (PS-713): one read of the moving tree.
# shellcheck disable=SC2016 # script text for the container shell, $1 to $3 must stay literal
copy_script='set -eu
from=/orig
if [ "$3" = 1 ]; then cp -a /orig/. /snap/; from=/snap; fi
cp -a "$from"/. /dst/
if [ "$1" != 0 ]; then chown -R "$1:$2" /dst; fi'
snapshot_mount=()
pristine_volume_args=(-v "$root":/orig:ro)
if [ "$snapshot" = 1 ]; then
  snapshot_mount=(-v "$snap_volume":/snap)
  pristine_volume_args=(-v "$snap_volume":/orig:ro)
fi
if ! docker_cmd run --rm --name "$container_prefix-copy" \
  --security-opt no-new-privileges \
  -v "$root":/orig:ro -v "$src_volume":/dst ${snapshot_mount[@]+"${snapshot_mount[@]}"} \
  --entrypoint sh "$image" -c "$copy_script" sh "$uid" "$gid" "$snapshot"; then
  die "$EX_SETUP" "copying the workspace failed"
fi

# check_patches: every diff patch is dry-run, with the flags of apply_patch plus
# -F0, against the copy it will be applied to (in --snapshot mode that is the very
# tree every mutant gets). The container's patch is the one that counts: the
# host's applies a stale hunk with fuzz where this one refuses. All failures are
# listed before the run stops, so one round fixes them all; nothing has been
# cloned or run yet. The script gets (name, mounted file) pairs; the name is data.
# shellcheck disable=SC2016 # script text for the container shell, the $ must stay literal
check_script='set -u
status=0
while [ $# -ge 2 ]; do
  name=$1; file=$2; shift 2
  if ! patch -p1 --dry-run -F0 --forward --batch -r - -i "$file"; then
    echo "mutate: patch does not apply with -p1 -F0 (fuzz, stale hunk or already applied): $name" >&2
    status=1
  fi
done
exit "$status"'
check_patches() {
  local patch index=0 args=() mounts=()
  for patch in ${patch_files[@]+"${patch_files[@]}"}; do
    case "$patch" in *.py) continue ;; esac
    index=$((index + 1))
    mounts+=(-v "$patch:/mutate/check-$index:ro")
    args+=("$(basename "$patch")" "/mutate/check-$index")
  done
  [ "$index" -gt 0 ] || return 0
  say "checking that $index patch(es) apply to the copy without fuzz"
  started_containers+=("$container_prefix-check")
  if ! docker_cmd run --rm --name "$container_prefix-check" \
    --security-opt no-new-privileges \
    -v "$src_volume":/w:ro -w /w "${mounts[@]}" \
    "$image" sh -c "$check_script" sh "${args[@]}"; then
    die "$EX_SETUP" "at least one patch does not apply without fuzz (listed above); nothing was cloned or run. Rebuild the patch against the current tree"
  fi
}
check_patches

say "cloning $source_volume into $clone_volume"
started_containers+=("$container_prefix-clone")
# shellcheck disable=SC2016 # script text for the container shell, $1 and $2 must stay literal
clone_script='set -eu
cp -a /a/. /b/
touch /b/.mutate-copied
if [ "$1" != 0 ]; then chown -R "$1:$2" /b; fi'
if ! docker_cmd run --rm --name "$container_prefix-clone" \
  --security-opt no-new-privileges \
  -v "$source_volume":/a:ro -v "$clone_volume":/b \
  --entrypoint sh "$image" -c "$clone_script" sh "$uid" "$gid"; then
  die "$EX_SETUP" "cloning the volume failed"
fi
# The disk now shows the clone: the next run may measure.
lock_release "$clone_slot"
clone_slot=""

# restore_workspace: puts the copy back as it was after the first copy, between
# two mutants, without touching the clone. The work is done by
# tools/dev/mutate-reset.sh (mounted into the container; read its header for the
# steps): it deletes whatever the mutant added or moved, copies the tree again,
# and gives every restored file a new modification time, because cp -a alone
# brings back the old one and cargo would then keep the previous mutant's code.
# It copies the live repo again, so an edit another agent makes in the shared
# tree between two patches changes the base of the next patch, unless --snapshot
# made it copy the snapshot volume instead.
restore_workspace() {
  say "restoring the copy in $src_volume (the clone stays)"
  if ! docker_cmd run --rm --name "$container_prefix-reset" \
    --security-opt no-new-privileges \
    "${pristine_volume_args[@]}" -v "$src_volume":/dst -v "$clone_volume":/b \
    -v "$here/mutate-reset.sh":/mutate/reset.sh:ro \
    --entrypoint sh "$image" /mutate/reset.sh /orig /dst /b/.mutate-copied "$uid" "$gid"; then
    die "$EX_SETUP" "restoring the copy between patches failed"
  fi
}

# --- mutation -----------------------------------------------------------------
# apply_patch <file>: one container records a snapshot of the copy, applies the
# patch, then insists that the copy differs from the snapshot: a mutation that
# silently does nothing would make a "red" proof meaningless. The copy is the
# original tree, so comparing it with itself before and after is the comparison
# with the original, without the live repo, which keeps moving (the board files
# change every few seconds). tools/dev/mutate-compare.sh compares content,
# presence and type of every entry, not modification times: a rename keeps the old
# mtime, so `find -newer` would refuse a rename-only or delete-only mutant.
# shellcheck disable=SC2016 # script text for the container shell, the $ must stay literal
patch_script='set -eu
. /mutate/compare.sh
kind=$1; file=$2
(mutate_snapshot /w /tmp/mutate-before) || exit 1
case "$kind" in
  py) python3 -I "$file" ;;
  diff) patch -p1 --forward --fuzz=0 --batch --no-backup-if-mismatch --reject-file=- -i "$file" ;;
esac
(mutate_report_changes /w /tmp/mutate-before) || exit 1'
apply_patch() {
  local patch=$1 kind
  case "$patch" in
    *.py) kind=py ;;
    *) kind="diff" ;;
  esac
  say "applying $(basename "$patch") to the copy"
  if ! docker_cmd run --rm --name "$container_prefix-patch" \
    --security-opt no-new-privileges \
    -e DEV_UID="$uid" -e DEV_GID="$gid" \
    -v "$src_volume":/w -w /w \
    -v "$patch:/mutate/patch-1:ro" -v "$here/mutate-compare.sh":/mutate/compare.sh:ro \
    "$image" sh -c "$patch_script" sh "$kind" /mutate/patch-1; then
    die "$EX_PATCH" "a patch did not apply or changed nothing; the command was not run"
  fi
}

# --- run ----------------------------------------------------------------------
# mutant_container <name suffix> <command...>: one container of the image on the copy
# at /w and the clone at /target, like ./dev does. PIGEON_NODE_BIN is where `just
# node-prebuild` puts the node (under the target directory, PS-1126).
mutant_container() {
  local suffix=$1; shift
  docker_cmd run --rm --name "$container_prefix-$suffix" \
    --security-opt no-new-privileges -i \
    -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
    -e CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}" \
    -e CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-line-tables-only}" \
    -e CARGO_TARGET_DIR=/target \
    -e PIGEON_NODE_BIN=/target/prebuilt/pigeon-node \
    -e DEV_UID="$uid" -e DEV_GID="$gid" \
    -v "$src_volume":/w \
    -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
    -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
    -v "$clone_volume":/target \
    -w /w "$image" "$@"
}

# run_command <label> <command...>: sets command_status. The node the node-spawn
# tests start is built first, in a container of its own, on every run: the baseline and
# after every patch (PS-1126). A test never builds it, so a mutant of the node or of
# anything it uses would otherwise be tested against the node of the run before. The
# build is `just node-prebuild`, a separate cargo invocation from the command's, so the
# test-support features are not unified into it. A node that does not build ends the
# run as a failed command, and the command is not started.
command_status=0
run_command() {
  local label=$1; shift
  say "building pigeon-node in the copy (just node-prebuild)"
  command_status=0
  mutant_container build just node-prebuild || command_status=$?
  if [ "$command_status" != 0 ]; then
    say "command exit=$command_status${label:+ ($label)}: pigeon-node did not build, the command was not run"
    return 0
  fi
  say "running in the copy: $*"
  mutant_container run "$@" || command_status=$?
  say "command exit=$command_status${label:+ ($label)}"
}

started_containers+=("$container_prefix-build" "$container_prefix-run")
if [ ${#patch_files[@]} -eq 0 ]; then
  run_command "" "$@"
  exit "$command_status"
fi

started_containers+=("$container_prefix-patch" "$container_prefix-reset")
# --baseline: the unmutated copy must pass the command (PS-713). If it does not
# (another agent's half-done edit, a flaky test, a broken base), every mutant
# would look killed for a reason that has nothing to do with the mutant.
if [ "$baseline" = 1 ]; then
  say "baseline: running the command on the unmutated copy"
  run_command "baseline" "$@"
  if [ "$command_status" != 0 ]; then
    die "$EX_BASELINE" "the unmutated copy fails the command (exit $command_status): no mutant was applied, a kill would prove nothing"
  fi
fi
mutant_names=()
mutant_codes=()
for patch in "${patch_files[@]}"; do
  # Before every patch after the first, and before the first when the baseline
  # run has written into the copy.
  if [ ${#mutant_names[@]} -gt 0 ] || [ "$baseline" = 1 ]; then
    restore_workspace
  fi
  apply_patch "$patch"
  run_command "$(basename "$patch")" "$@"
  mutant_names+=("$(basename "$patch")")
  mutant_codes+=("$command_status")
done
if [ ${#patch_files[@]} -eq 1 ]; then
  exit "$command_status"
fi

# Several mutants: the run passes only if every one made the command fail.
survivors=0
say "results (a mutant is killed when the command fails):"
for index in "${!mutant_names[@]}"; do
  if [ "${mutant_codes[$index]}" = 0 ]; then
    verdict=SURVIVED
    survivors=$((survivors + 1))
  else
    verdict=killed
  fi
  printf 'mutate:   %-40s exit=%-4s %s\n' "${mutant_names[$index]}" "${mutant_codes[$index]}" "$verdict" >&2
done
if [ "$dry_run" = 1 ]; then
  exit 0
fi
if [ "$survivors" -gt 0 ]; then
  say "$survivors of ${#mutant_names[@]} mutants survived (the command passed with the mutation in place)"
  exit "$EX_SURVIVOR"
fi
say "all ${#mutant_names[@]} mutants killed"
exit 0
