#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: its functions. Sourced by tools/dev/group-mutants.sh (the
# runner) and by tools/dev/group-mutants-selftest.sh (the docker-free self-test). Bash 3.2 safe:
# the runner starts on the macOS host.
#
# Why it exists: the producer's group run proves a security card's tests by applying hand
# patches (and, later, generated mutants) to the group worktree itself and running each patch's
# named killer tests on the group's own target volume. Doing that in place is only evidence when
# nothing can go wrong silently, so every check lives here, not in a per-group script:
#   - the tree is hashed before the first patch and after every revert (a mismatch stops the run);
#   - each patch is checked with git before it is applied and may only edit tracked files or
#     untracked regular files that .gitignore leaves visible (a new file of the group tree);
#   - every named killer test must be listed by `cargo nextest list` and the unmutated tree must
#     pass the killer command (a filter that selects the wrong test proves nothing); a list runs once per
#     selection and filter, and every row checks its own copy;
#   - a mutant is KILLED only by a FAIL line of every named killer test, never by a bare exit
#     code (a timeout and a compile error share the code of a failure);
#   - every patched package must show a `Compiling` line after the patch and after the revert (in the same row: build2;
#     or, when the next row builds the same selection and patches every file of this row, in the next row's build1,
#     which then shows every package of both rows: group-mutants-mutant.sh, gm_may_defer_build2);
#   - the prebuilt node is built (after the patch and after the revert, together) only for a row whose
#     selection holds a package whose tests can reach it (group-mutants-readers.py); every other row
#     runs its tests with PIGEON_NODE_BIN unset, and a log that says so is an ERROR, never a kill;
#   - no build runs before the container shows every patched file with the host's content hash
#     (after the apply and after the revert; a timeout stops the run, exit 92); the modification time
#     is compared too, so a prebuilt node cannot keep a mutant's artifact as fresh;
#   - mutants run with DEV_SCCACHE=0 and CARGO_INCREMENTAL=0 (nothing may reach the shared
#     compiler cache, and incremental session directories fill the Docker disk);
#   - no mutant runs after a red card tier, and `ci-crate-review` runs last so its clean purges
#     every mutant artifact.
# The order is fixed here; the manifest chooses only what to run.
#
# The code is split by responsibility; this file holds the shared state and helpers, the manifest
# plan and the tree identity, and sources the parts next to it:
#   group-mutants-verdicts.sh    the verdict of a killer run (nextest and just logs)
#   group-mutants-patches.sh     what each patch may touch, its packages, apply and revert
#   group-mutants-preflight.sh   everything before the first patch
#   group-mutants-mutant.sh      one mutant, from the disk check to the revert
#   group-mutants-resume.sh      the resume record, its facts and the check of the run directory a resume reads
#   group-mutants-skip.sh        what a resume may skip: the card tier and the rows, and the lines that record them
#   group-mutants-run.sh         the card-tier stages, the signal handlers and gm_main
# The Python is in files next to this one, each run as `python3 -I <file>` (the pattern of
# tools/dev/mutants-gen-*.py): group-mutants-manifest.py, -tree-hash.py, -patch-files.py,
# -package-of.py, -readers.py, -stray-paths.py, -sha256.py and -env-digest.py. A copy of the runner holds every one of them.
#
# Parameters bound by the runner (literals in tools/dev/group-mutants.sh, never read from the
# environment) and by the self-test (fakes): GM_DEV (the ./dev command, run from the worktree),
# GM_DOCKER (the docker command, used for the volume checks and the image ids of the resume facts
# only), GM_TOUCH (touch). `--resume <run dir>` is the only switch that can skip a stage (see
# group-mutants-skip.sh); no environment variable turns a skip on.
# Exit codes: 0 green, 1 red verdict or red review, 2 usage or bad manifest, 80-95 named refusals.

GM_EX_WORKTREE=80
GM_EX_VOLUME=81
GM_EX_INDEX=82
GM_EX_DISK_REFUSED=83
GM_EX_TIER_RED=84
GM_EX_PATCH_REFUSED=85
GM_EX_KILLER_UNLISTED=86
GM_EX_BASELINE_RED=87
GM_EX_ENV_PREFLIGHT=88
GM_EX_DISK_STOP=89
GM_EX_TREE_MISMATCH=90
GM_EX_PATCH_NO_OP=91
GM_EX_INTERRUPTED=92
GM_EX_REVERT_NOT_REBUILT=93
GM_EX_RESUME_REFUSED=94
GM_EX_WRITE_FAILED=95

# docs/dev.md, "Disk guard": the floor a group run may not lower, and the extra room it keeps.
GM_DEFAULT_MIN_FREE_GB=10
GM_STOP_EXTRA_GB=5
# GiB kept above that floor at the start, for the growth of the card tier. It is 0 until the producer gives a number measured
# from the logged tier growth (disk-diag.log in the run directory). A literal here, never read from the environment; the
# self-test sets it after it loads the library, like GM_VISIBLE_TRIES.
GM_TIER_MARGIN_GB=0
# A patch is not applied while the free disk is below the floor plus GM_STOP_EXTRA_GB: the run waits, one read of the disk
# every GM_DISK_WAIT_POLL_SECONDS, for at most GM_DISK_WAIT_CAP_SECONDS (20 minutes), and stops with DISK-STOP when the
# disk is still below the floor then (group-mutants-mutant.sh, gm_disk_check). Literals, never read from the environment;
# the self-test replaces only the pause (gm_wait_pause, after it loads the library) and its cases assert these values.
GM_DISK_WAIT_POLL_SECONDS=60
GM_DISK_WAIT_CAP_SECONDS=1200

# State of the run (globals: the traps need them).
GM_WORKTREE=''
GM_VOLUME=''
GM_OUTDIR=''
GM_RUN_DIR=''
GM_REPORT=''
GM_WORK=''
GM_GITDIR=''
GM_SELF_DIR=''
GM_H0=''
GM_H_START=''
# The resume state (group-mutants-resume.sh). Every one starts empty or off here, so a variable of
# the environment cannot turn a skip on: only `--resume <run dir>` sets GM_RESUME_DIR.
GM_RESUME_DIR=''
GM_RECORD=''
GM_FACTS=''
GM_RESUME_NAME=''
GM_TIER_LINE=''
GM_SKIP_TIER=0
GM_M_PATCH_SHA=()
GM_M_SKIP=()
GM_M_SKIP_LINE=()
GM_M_SKIP_FAILS=()
# The reader derivation (group-mutants-preflight.sh): the workspace members, the packages whose tests
# can reach the prebuilt node, and the reason when every row must be taken for a reader.
GM_MEMBER_PKGS=''
GM_READER_PKGS=''
GM_READERS_ALL=''
GM_APPLIED=0
GM_REVERT_BAD=0
GM_APPLIED_PATCH=''
GM_APPLIED_FILES=''
GM_MARKER_NAME=group-mutants-in-flight
GM_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The Python scripts, by path. gm_py runs one of them, so a caller names the script the same way
# whatever its file name is.
GM_PY_MANIFEST=$GM_LIB_DIR/group-mutants-manifest.py
GM_PY_TREE_HASH=$GM_LIB_DIR/group-mutants-tree-hash.py
GM_PY_PATCH_FILES=$GM_LIB_DIR/group-mutants-patch-files.py
GM_PY_PACKAGE_OF=$GM_LIB_DIR/group-mutants-package-of.py
GM_PY_READERS=$GM_LIB_DIR/group-mutants-readers.py
GM_PY_STRAY_PATHS=$GM_LIB_DIR/group-mutants-stray-paths.py
GM_PY_SHA256=$GM_LIB_DIR/group-mutants-sha256.py
GM_PY_ENV_DIGEST=$GM_LIB_DIR/group-mutants-env-digest.py
GM_PY_MARKER=$GM_LIB_DIR/group-mutants-marker.py

# The run's own messages go to the original stdout and stderr (fd 3 and 4, set in gm_main): a trap
# handler runs inside the redirections of the command it interrupted, so plain stdout would land
# in that command's log.
gm_say() { printf 'group-mutants: %s\n' "$*" >&4; }

# gm_report <text>: one line to the report file (when open) and to stdout, at once.
gm_report() {
  if [ -n "$GM_REPORT" ]; then printf '%s\n' "$*" >>"$GM_REPORT"; fi
  printf '%s\n' "$*" >&3
}

# gm_die <exit code> <NAME> <message>: a named refusal. The EXIT trap does the cleanup.
gm_die() {
  _gm_code=$1
  _gm_name=$2
  shift 2
  gm_say "$_gm_name: $*"
  gm_report "refused $_gm_name: $*"
  exit "$_gm_code"
}

# --- host tools -----------------------------------------------------------------------------

# gm_git <args>: git on the worktree with a pinned configuration (no user, system or repository
# helper config that could change what a diff or a hash means) and no index refresh write.
gm_git() {
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_OPTIONAL_LOCKS=0 LC_ALL=C \
    git -C "$GM_WORKTREE" "$@"
}

# The one place that runs ./dev. `plain` is the card tier, the lists and the baselines: the
# shared compiler cache on. `mutant` runs a mutated tree: cache off, no incremental sessions.
# DEV_VOL_TARGET is always the group volume. stdin is closed: nothing here is interactive.
gm_dev_plain() {
  DEV_VOL_TARGET=$GM_VOLUME DEV_SCCACHE=1 DEV_DOCKER_ARGS='' "$GM_DEV" "$@" </dev/null
}
gm_dev_mutant() {
  DEV_VOL_TARGET=$GM_VOLUME DEV_SCCACHE=0 DEV_DOCKER_ARGS='-e CARGO_INCREMENTAL=0' "$GM_DEV" "$@" </dev/null
}

# gm_py <script file> <args...>: python3 in isolated mode. The scripts of the GM_PY_* variables are
# the only Python.
gm_py() {
  _gm_script=$1
  shift
  python3 -I "$_gm_script" "$@"
}

# gm_sha256_file <file>: full sha256 of a file (the same on macOS and Linux).
gm_sha256_file() {
  gm_py "$GM_PY_SHA256" "$1"
}

# --- what the container sees ------------------------------------------------------------------

# The worktree reaches the container through a bind mount (Docker Desktop on the macOS host), and a
# host write is not visible there at once: the G-M13-1 run read `couldn't find file` for a file the
# host had just rewritten, and the same lag after an apply would build the old content. A build runs
# only after the container shows every patched file with the host's content hash. The wait is the
# number of reads of the container loop and the pause between two reads (30 reads one second apart:
# the lag seen was a few seconds at most); the self-test sets both after it loads the library.
GM_VISIBLE_TRIES=30
GM_VISIBLE_PAUSE=1

# gm_mtime_seconds <file>: the modification time of a file in whole seconds since the epoch (GNU
# stat first, BSD stat on the macOS host); fails on anything that is not digits.
gm_mtime_seconds() {
  _gm_mt=$(stat -c %Y -- "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null) || return 1
  case "$_gm_mt" in
    '' | *[!0-9]*) return 1 ;;
  esac
  printf '%s\n' "$_gm_mt"
}

# gm_container_sees <mutant index> <step name>: 0 when, inside a mutant container (same ./dev path,
# volume and environment as the builds), every file in GM_APPLIED_FILES has the sha256 AND the
# modification time (whole seconds) the host tree has now (`absent` for a file the host does not
# have), read again until it does or the reads are used up; 1 otherwise, and for any host or docker
# failure (fail closed). The time matters as much as the content: cargo decides what to rebuild
# from the mtime of a source, so a container that shows the new content under an old time can keep
# a mutant's artifact, `just node-prebuild` included, as fresh. The container text is fixed; the
# numbers and the `<hash>:<mtime>:<path>` specs are arguments. The log is
# <run dir>/<mutant id>/visible-<step name>.log: on a failure the unmatched paths with the hash and time wanted and the
# ones the container shows (one line each, then the reads used), on a success the reads it took. These lines are
# diagnostics for a stop under load (content lag and time drift look the same without them); they are written after the
# decision, from source hashes and times only, and change neither the decision nor an exit code.
gm_container_sees() {
  _gm_vspecs=()
  while IFS= read -r _gm_vpath; do
    [ -n "$_gm_vpath" ] || continue
    if [ -e "$GM_WORKTREE/$_gm_vpath" ]; then
      _gm_vhash=$(gm_sha256_file "$GM_WORKTREE/$_gm_vpath") || return 1
      _gm_vtime=$(gm_mtime_seconds "$GM_WORKTREE/$_gm_vpath") || return 1
    else
      _gm_vhash=absent
      _gm_vtime=0
    fi
    _gm_vspecs+=("$_gm_vhash:$_gm_vtime:$_gm_vpath")
  done <<EOF
$GM_APPLIED_FILES
EOF
  # A patch with no file has nothing to prove: refuse rather than pass without a check.
  [ "${#_gm_vspecs[@]}" -gt 0 ] || return 1
  # shellcheck disable=SC2016 # the text is for the container shell, which expands it
  gm_dev_mutant sh -c 'gm_visible_check=1
tries=$1
pause=$2
shift 2
n=0
while [ "$n" -lt "$tries" ]; do
  bad=""
  for spec in "$@"; do
    want=${spec%%:*}
    rest=${spec#*:}
    mtime=${rest%%:*}
    path=${rest#*:}
    if [ "$want" = absent ]; then
      if [ -e "$path" ]; then bad="$bad $path"; fi
    else
      have=$(sha256sum -- "$path" 2>/dev/null | cut -d" " -f1)
      if [ "$have" != "$want" ]; then
        bad="$bad $path"
      else
        seen=$(stat -c %Y -- "$path" 2>/dev/null)
        if [ "$seen" != "$mtime" ]; then bad="$bad $path"; fi
      fi
    fi
  done
  if [ -z "$bad" ]; then echo "seen after $((n + 1)) of $tries reads"; exit 0; fi
  n=$((n + 1))
  if [ "$n" -lt "$tries" ]; then sleep "$pause"; fi
done
echo "the container does not see these files with the host content and time:$bad"
# The loop has decided: what follows only describes the failure, and no command here can change the exit code.
for spec in "$@"; do
  rest=${spec#*:}
  path=${rest#*:}
  case " $bad " in *" $path "*) ;; *) continue ;; esac
  if [ -e "$path" ]; then
    now=$(sha256sum -- "$path" 2>/dev/null | cut -d" " -f1)
    nowtime=$(stat -c %Y -- "$path" 2>/dev/null)
  else
    now=absent
    nowtime=none
  fi
  echo "$path want ${spec%%:*}:${rest%%:*} have ${now:-unreadable}:${nowtime:-unreadable}"
done
echo "reads $n of $tries"
exit 1' sh "$GM_VISIBLE_TRIES" "$GM_VISIBLE_PAUSE" "${_gm_vspecs[@]}" \
    >"$GM_RUN_DIR/${GM_M_ID[$1]}/visible-$2.log" 2>&1
}

# --- tree identity (D6) -----------------------------------------------------------------------

# gm_tree_hash <snapshot file>: prints H (64 lowercase hex, else it fails) and writes the snapshot of every changed or untracked path
# (tools/dev/group-mutants-tree-hash.py). A failure prints nothing and returns non-zero.
gm_tree_hash() {
  _gm_th=$(gm_py "$GM_PY_TREE_HASH" "$GM_WORKTREE" "$1") || return 1
  # An empty or short answer (a script that printed nothing) would make two hashes compare equal
  # and the check of D6 vacuous: only 64 lowercase hex characters are a hash.
  case "$_gm_th" in
    '' | *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#_gm_th}" = 64 ] || return 1
  printf '%s\n' "$_gm_th"
}

# gm_verify_tree <where>: the tree must hash to H0, else the run stops red (marker stays).
gm_verify_tree() {
  _gm_now=$(gm_tree_hash "$GM_WORK/snap-now") ||
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$1: the tree could not be hashed"
  [ "$_gm_now" = "$GM_H0" ] ||
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$1: tree hash $_gm_now != $GM_H0"
}

# --- the plan ---------------------------------------------------------------------------------

# The manifest is parsed and validated by tools/dev/group-mutants-manifest.py (gm_main runs it into
# $GM_WORK/plan); gm_load_plan reads its output.
# Parallel arrays of the plan: one entry per mutant.
gm_load_plan() {
  GM_EXTRA_NAMES=()
  GM_EXTRA_ARGV=()
  GM_M_ID=()
  GM_M_CARD=()
  GM_M_PATCH=()
  GM_M_KIND=()
  GM_M_REPEAT=()
  GM_M_SELECT=()
  GM_M_FILTER=()
  GM_M_KILLERS=()
  GM_M_RECIPE=()
  GM_M_EXPECT_RC=()
  GM_M_EXPECT_LINE=()
  GM_M_FILES=()
  GM_M_REQUIRED=()
  # One value per row, 0 only for a row that runs no node build; an unset entry means the node is built
  # (group-mutants-preflight.sh, gm_row_node_flag).
  GM_M_PREBUILD=()
  GM_CRATES=''
  while IFS=$'\t' read -r _gm_a _gm_b _gm_c _gm_d _gm_e _gm_f _gm_g _gm_h _gm_i _gm_j _gm_k _gm_l; do
    case "$_gm_a" in
      worktree) GM_WORKTREE=$_gm_b ;;
      volume) GM_VOLUME=$_gm_b ;;
      outdir) GM_OUTDIR=$_gm_b ;;
      crates) GM_CRATES=$_gm_b ;;
      extra) GM_EXTRA_NAMES+=("$_gm_b"); GM_EXTRA_ARGV+=("$_gm_c") ;;
      mutant)
        GM_M_ID+=("$_gm_b"); GM_M_CARD+=("$_gm_c"); GM_M_PATCH+=("$_gm_d"); GM_M_KIND+=("$_gm_e")
        GM_M_REPEAT+=("$_gm_f"); GM_M_SELECT+=("$_gm_g"); GM_M_FILTER+=("$_gm_h")
        GM_M_KILLERS+=("$_gm_i"); GM_M_RECIPE+=("$_gm_j"); GM_M_EXPECT_RC+=("$_gm_k")
        GM_M_EXPECT_LINE+=("$_gm_l")
        ;;
      *) gm_say "internal: unknown plan record $_gm_a"; return 1 ;;
    esac
  done <"$GM_WORK/plan"
}

# --- the parts --------------------------------------------------------------------------------

# The closed list of the parts, shell files first, then the Python scripts. Every one must be a
# regular file (not a link), readable, not empty, and end with the line `# end of <file name>`: an
# emptied or truncated part would leave a function undefined (an empty verdicts part books every
# mutant as KILLED) or a check silently off, so the library refuses to load. The report hashes this
# list. (disk-guard.sh belongs to another script and is hashed on its own line.)
GM_PARTS=(
  group-mutants-verdicts.sh group-mutants-patches.sh group-mutants-preflight.sh
  group-mutants-mutant.sh group-mutants-resume.sh group-mutants-skip.sh group-mutants-run.sh
  group-mutants-manifest.py group-mutants-tree-hash.py group-mutants-patch-files.py
  group-mutants-package-of.py group-mutants-stray-paths.py group-mutants-sha256.py
  group-mutants-env-digest.py group-mutants-readers.py
  group-mutants-marker.py
)

# gm_check_parts: 0 when every part of GM_PARTS passes the checks above; names the first that fails.
gm_check_parts() {
  for _gm_part in "${GM_PARTS[@]}"; do
    _gm_file=$GM_LIB_DIR/$_gm_part
    if [ -L "$_gm_file" ] || [ ! -f "$_gm_file" ] || [ ! -r "$_gm_file" ] || [ ! -s "$_gm_file" ] ||
      [ "$(tail -n 1 "$_gm_file")" != "# end of $_gm_part" ]; then
      echo "group-mutants: the part $_gm_part is missing, a link, empty or truncated: the library is not loaded" >&2
      return 1
    fi
  done
}

gm_check_parts || return 1

# A part that cannot be sourced stops the library: the runner never runs with half of its code.
# shellcheck source=tools/dev/group-mutants-verdicts.sh
. "$GM_LIB_DIR/group-mutants-verdicts.sh" || return 1
# shellcheck source=tools/dev/group-mutants-patches.sh
. "$GM_LIB_DIR/group-mutants-patches.sh" || return 1
# shellcheck source=tools/dev/group-mutants-preflight.sh
. "$GM_LIB_DIR/group-mutants-preflight.sh" || return 1
# shellcheck source=tools/dev/group-mutants-mutant.sh
. "$GM_LIB_DIR/group-mutants-mutant.sh" || return 1
# shellcheck source=tools/dev/group-mutants-resume.sh
. "$GM_LIB_DIR/group-mutants-resume.sh" || return 1
# shellcheck source=tools/dev/group-mutants-skip.sh
. "$GM_LIB_DIR/group-mutants-skip.sh" || return 1
# shellcheck source=tools/dev/group-mutants-run.sh
. "$GM_LIB_DIR/group-mutants-run.sh" || return 1
