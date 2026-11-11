#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The mutant generator: its functions. Sourced by tools/dev/mutants-gen.sh (the command) and by
# tools/dev/mutants-gen-selftest.sh (the docker-free self-test). Bash 3.2 safe: the command starts
# on the macOS host.
#
# What it is for: a security card's mutants come from cargo-mutants 27.1.0, used as a patch
# generator only (docs/dev.md, "Generated mutants"). cargo-mutants lists the mutants of the card's
# own diff (`--list --json --diff --in-diff`), builds nothing and tests nothing, and is not on the
# PATH of the dev image (/opt/cargo-mutants/bin). This library turns that list into one patch file
# per mutant and one manifest record of kind `generated` per patch; the in-place group runner
# (tools/dev/group-mutants.sh) applies, builds, tests and reverts them with every per-mutant check
# of its own. Nothing here runs a mutant.
#
# The steps, each refusing with its own exit code before the next (SL-HOLD-998-992, 4.1 to 4.3):
#   1. arguments, environment, worktree (a card worktree, never the main tree), disk;
#   2. the card base commit, read from `branch.<branch>.pigeonBase` by this library (a base given
#      by the caller must equal it) and checked to be an ancestor of HEAD;
#   3. the card diff, built read-only with git against that base, limited to the card's paths,
#      with every untracked file (listed with --exclude-per-directory=.gitignore, never
#      --exclude-standard: .git/info/exclude would hide a new file) and pinned git flags;
#   4. one container run (`./dev`, network off): the tree is copied into the container /tmp, and
#      cargo-mutants lists mutants there under `env -i`; nothing is written to the tree;
#   5. the tree is snapshotted again: the diff and the copied file set must be unchanged;
#   6. the list is parsed strictly, the scope rule is applied, each patch gets its header
#      rewritten to `a/<file>` and `b/<file>` and must pass `git apply --check` on the worktree;
#   7. only now are the patches, the manifest records and the report written to the outdir.
#
# The Python parts are files next to this one: tools/dev/mutants-gen-snapshot.py (the card diff and the
# copy list, step 3), tools/dev/mutants-gen-plan.py (argument check, the list, the scope rule, the patches,
# steps 1 and 6), each run as `python3 -I <file>`.
#
# Parameter bound by the command (a literal in tools/dev/mutants-gen.sh, never read from the
# environment) and by the self-test (a fake): MG_DEV, the ./dev command run from the worktree root.
#
# Exit codes: 0 done; 2 usage; 110 BASE-REFUSED; 111 WORKTREE-REFUSED; 112 ENV-REFUSED; 113
# INDEX-REFUSED; 114 DIFF-REFUSED; 115 TREE-CHANGED; 116 DIFF-MISMATCH; 117 NO-MUTANTS; 118
# SCOPE-REQUIRED; 119 SCOPE-ITEM-EMPTY; 120 EXPECT-MISSING; 121 GEN-PATCH-REFUSED; 122 GEN-ERROR;
# 123 DISK-REFUSED; 124 OUTSIDE-WORKSPACE. They sit outside 0-6 (cargo-mutants), 70-75 (mutate.sh) and 80-93 (the runner).

MG_EX_USAGE=2
MG_EX_BASE=110
MG_EX_WORKTREE=111
MG_EX_ENV=112
MG_EX_INDEX=113
MG_EX_DIFF=114
MG_EX_TREE_CHANGED=115
MG_EX_DIFF_MISMATCH=116
MG_EX_NO_MUTANTS=117
MG_EX_SCOPE_REQUIRED=118
MG_EX_SCOPE_ITEM_EMPTY=119
MG_EX_EXPECT_MISSING=120
MG_EX_PATCH_REFUSED=121
MG_EX_ERROR=122
MG_EX_DISK=123
MG_EX_OUTSIDE=124

# The binary inside the image: installed with `cargo install --root /opt/cargo-mutants` by
# tools/dev/Dockerfile, never on PATH (`./dev cargo mutants` fails, so no other script can run it
# with the card volume mounted and the compiler cache on).
MG_CM_BIN=/opt/cargo-mutants/bin/cargo-mutants
# cargo of the image (the rustup proxy of the base image), used only for `cargo metadata --no-deps`.
MG_CARGO_BIN=/usr/local/cargo/bin/cargo
# Where the container run keeps its copy of the tree (the container is removed afterwards).
MG_RUN_DIR=/tmp/mutants-gen
# SL-M13B Q11, SL-HOLD-998-992 4.3: more than this many listed mutants need a scope. Given to the
# plan script below as an argument.
MG_MAX_UNSCOPED=60
# docs/dev.md, "Disk guard": the floor of free Docker disk, never lowered.
MG_DEFAULT_MIN_FREE_GB=10

MG_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/disk-guard.sh
. "$MG_LIB_DIR/disk-guard.sh"

# State of the run.
MG_CARD=''
MG_OUTDIR=''
MG_FILTER=''
MG_BASE_ARG=''
MG_MANIFEST_PATH=''
MG_PATHS=()
MG_PKGS=()
MG_SCOPE=()
MG_HAND=()
MG_WORKTREE=''
MG_BRANCH=''
MG_HEAD=''
MG_BASE=''
MG_WORK=''

mg_say() { printf 'mutants-gen: %s\n' "$*" >&2; }

# mg_die <exit code> <NAME> <message>: a named refusal; the EXIT trap removes the work directory.
mg_die() {
  _mg_code=$1
  _mg_name=$2
  shift 2
  mg_say "$_mg_name: $*"
  exit "$_mg_code"
}

mg_usage() {
  mg_say "usage: $*"
  mg_say "bash tools/dev/mutants-gen.sh --card PS-NNN --outdir <abs dir outside the tree> --path <card path>... (--pkg <package>... | --manifest <Cargo.toml>) --filter <one word> [--base <sha>] [--scope-file <path>]... [--scope-fn <Type::function>]... [--hand-patched <path>]..."
  exit "$MG_EX_USAGE"
}

# mg_git <args>: git on the worktree with a built environment, never the caller's: the PATH to find
# git, the C locale, no system or global configuration, no optional locks (no index refresh write),
# no replace objects, and a HOME inside the work directory. The caller's GIT_* variables are refused at
# entry (mg_check_env); the three entries ./dev sets in its containers are passed on, because git
# needs them there (safe.directory), and only when they hold the ./dev values.
mg_git() {
  _mg_dev_git=()
  if [ "${GIT_CONFIG_COUNT+set}" = set ]; then
    _mg_dev_git=(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/w)
  fi
  env -i PATH="$PATH" LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_OPTIONAL_LOCKS=0 \
    GIT_NO_REPLACE_OBJECTS=1 HOME="$MG_WORK" ${_mg_dev_git[@]+"${_mg_dev_git[@]}"} \
    git -C "$MG_WORKTREE" "$@"
}

# --- arguments -----------------------------------------------------------------------------------

mg_parse_args() {
  MG_CARD=''
  MG_OUTDIR=''
  MG_FILTER=''
  MG_BASE_ARG=''
  MG_MANIFEST_PATH=''
  MG_PATHS=()
  MG_PKGS=()
  MG_SCOPE=()
  MG_HAND=()
  _mg_checks=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --card | --outdir | --filter | --base | --manifest | --path | --pkg | --scope-file | --scope-fn | --hand-patched) ;;
      *) mg_usage "unknown option '$1'" ;;
    esac
    [ "$#" -ge 2 ] || mg_usage "$1 takes a value"
    _mg_opt=$1
    _mg_val=$2
    shift 2
    case "$_mg_opt" in
      --card) [ -z "$MG_CARD" ] || mg_usage "--card is given once"; MG_CARD=$_mg_val ;;
      --outdir) [ -z "$MG_OUTDIR" ] || mg_usage "--outdir is given once"; MG_OUTDIR=$_mg_val ;;
      --filter) [ -z "$MG_FILTER" ] || mg_usage "--filter is given once"; MG_FILTER=$_mg_val ;;
      --base) [ -z "$MG_BASE_ARG" ] || mg_usage "--base is given once"; MG_BASE_ARG=$_mg_val ;;
      --manifest) [ -z "$MG_MANIFEST_PATH" ] || mg_usage "--manifest is given once"; MG_MANIFEST_PATH=$_mg_val ;;
      --path) MG_PATHS+=("$_mg_val") ;;
      --pkg) MG_PKGS+=("$_mg_val") ;;
      --scope-file) MG_SCOPE+=("file:$_mg_val") ;;
      --scope-fn) MG_SCOPE+=("fn:$_mg_val") ;;
      --hand-patched) MG_HAND+=("hand:$_mg_val") ;;
    esac
    if [ "$_mg_opt" != --base ]; then _mg_checks+=("${_mg_opt#--}=$_mg_val"); fi
  done
  [ -n "$MG_CARD" ] || mg_usage "--card is required"
  [ -n "$MG_OUTDIR" ] || mg_usage "--outdir is required"
  [ -n "$MG_FILTER" ] || mg_usage "--filter is required (the card's one-word nextest filterset)"
  [ "${#MG_PATHS[@]}" -ge 1 ] || mg_usage "at least one --path is required (the card's own paths)"
  if [ "${#MG_PKGS[@]}" -ge 1 ] && [ -n "$MG_MANIFEST_PATH" ]; then mg_usage "give --pkg or --manifest, not both"; fi
  if [ "${#MG_PKGS[@]}" -eq 0 ] && [ -z "$MG_MANIFEST_PATH" ]; then mg_usage "give --pkg (one or more) or --manifest"; fi
  python3 -I "$MG_LIB_DIR/mutants-gen-plan.py" args "${_mg_checks[@]}" || mg_usage "a value is refused"
}

# --- environment ---------------------------------------------------------------------------------

# Refuses every GIT_* variable of the caller except the three entries that ./dev itself sets in its
# containers (GIT_CONFIG_COUNT=1, GIT_CONFIG_KEY_0=safe.directory, GIT_CONFIG_VALUE_0=/w). The class is
# refused, not a list of names: GIT_CONFIG (a file that answers `git config --get` for the card
# base), GIT_DIFF_OPTS and GIT_EXTERNAL_DIFF (the bytes of the diff), GIT_DIR and the rest of the
# location variables, GIT_CONFIG_NOSYSTEM and GIT_CONFIG_GLOBAL (the library sets them itself).
mg_check_env() {
  for _mg_var in $(compgen -v GIT_); do
    case "$_mg_var" in
      GIT_CONFIG_COUNT) [ "${GIT_CONFIG_COUNT-}" = 1 ] || mg_die "$MG_EX_ENV" ENV-REFUSED "GIT_CONFIG_COUNT is not the ./dev value" ;;
      GIT_CONFIG_KEY_0) [ "${GIT_CONFIG_KEY_0-}" = safe.directory ] || mg_die "$MG_EX_ENV" ENV-REFUSED "GIT_CONFIG_KEY_0 is not the ./dev value" ;;
      GIT_CONFIG_VALUE_0) [ "${GIT_CONFIG_VALUE_0-}" = /w ] || mg_die "$MG_EX_ENV" ENV-REFUSED "GIT_CONFIG_VALUE_0 is not the ./dev value" ;;
      *) mg_die "$MG_EX_ENV" ENV-REFUSED "$_mg_var is set in the environment" ;;
    esac
  done
}

# --- worktree, base, disk ------------------------------------------------------------------------

mg_preflight() {
  MG_WORKTREE=$(pwd -P)
  _mg_top=$(mg_git rev-parse --show-toplevel 2>"$MG_WORK/git.err") ||
    mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "the current directory is not in a git tree"
  _mg_top=$(cd "$_mg_top" && pwd -P)
  [ "$_mg_top" = "$MG_WORKTREE" ] || mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "run from the root of the worktree ($_mg_top), where ./dev is"
  _mg_gitdir=$(mg_git rev-parse --absolute-git-dir) || mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "no git directory"
  _mg_common=$(mg_git rev-parse --path-format=absolute --git-common-dir) || mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "no common git directory"
  if [ "$(cd "$_mg_gitdir" && pwd -P)" = "$(cd "$_mg_common" && pwd -P)" ]; then
    mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "$MG_WORKTREE is the main tree, not a card worktree"
  fi
  MG_BRANCH=$(mg_git symbolic-ref --short HEAD 2>"$MG_WORK/git.err") || MG_BRANCH=''
  case "$MG_BRANCH" in
    card/PS-[0-9]*) ;;
    *) mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "branch '$MG_BRANCH' is not card/PS-<number>" ;;
  esac
  case "${MG_BRANCH#card/PS-}" in
    *[!0-9]*) mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "branch '$MG_BRANCH' is not card/PS-<number>" ;;
  esac
  _mg_out=$(cd "$MG_OUTDIR" 2>"$MG_WORK/git.err" && pwd -P) || mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "outdir $MG_OUTDIR does not exist"
  case "$_mg_out/" in
    "$MG_WORKTREE"/*) mg_die "$MG_EX_WORKTREE" WORKTREE-REFUSED "outdir is inside the worktree" ;;
  esac
  MG_OUTDIR=$_mg_out
}

# The card base: written once at the cut by tools/studio/worktree.sh (branch.<branch>.pigeonBase).
# A base that only the caller supplies would let a run be judged against a smaller diff, so the
# configured value is read here, and --base may only repeat it.
mg_read_base() {
  MG_HEAD=$(mg_git rev-parse HEAD) || mg_die "$MG_EX_BASE" BASE-REFUSED "no HEAD commit"
  _mg_cfg=$(mg_git config --get "branch.$MG_BRANCH.pigeonBase") ||
    mg_die "$MG_EX_BASE" BASE-REFUSED "branch.$MG_BRANCH.pigeonBase is not set (a worktree cut without tools/studio/worktree.sh keeps hand patches)"
  case "$_mg_cfg" in
    *[!0-9a-f]*) mg_die "$MG_EX_BASE" BASE-REFUSED "branch.$MG_BRANCH.pigeonBase is not lowercase hex" ;;
  esac
  if [ "${#_mg_cfg}" != 40 ] && [ "${#_mg_cfg}" != 64 ]; then
    mg_die "$MG_EX_BASE" BASE-REFUSED "branch.$MG_BRANCH.pigeonBase is not 40 or 64 hex digits"
  fi
  if [ -n "$MG_BASE_ARG" ] && [ "$MG_BASE_ARG" != "$_mg_cfg" ]; then
    mg_die "$MG_EX_BASE" BASE-REFUSED "--base differs from branch.$MG_BRANCH.pigeonBase"
  fi
  mg_git merge-base --is-ancestor "$_mg_cfg" HEAD 2>"$MG_WORK/git.err" ||
    mg_die "$MG_EX_BASE" BASE-REFUSED "the card base $_mg_cfg is not an ancestor of HEAD"
  [ "$(mg_git rev-parse --is-shallow-repository)" = false ] || mg_die "$MG_EX_BASE" BASE-REFUSED "the repository is shallow"
  MG_BASE=$_mg_cfg
}

# The disk guard of docs/dev.md, read through ./dev because the Docker VM has the one disk that
# matters. Generation copies the tree into the container /tmp, so it only needs the floor.
mg_disk_check() {
  _mg_min=${DEV_MIN_FREE_GB-$MG_DEFAULT_MIN_FREE_GB}
  case "$_mg_min" in
    '' | *[!0-9]*) mg_die "$MG_EX_DISK" DISK-REFUSED "DEV_MIN_FREE_GB='$_mg_min' is not a whole number" ;;
  esac
  if [ "$_mg_min" -lt "$MG_DEFAULT_MIN_FREE_GB" ]; then
    mg_die "$MG_EX_DISK" DISK-REFUSED "DEV_MIN_FREE_GB=$_mg_min is below the default $MG_DEFAULT_MIN_FREE_GB (never lowered)"
  fi
  _mg_df=$(DEV_SCCACHE=0 DEV_DOCKER_ARGS='' "$MG_DEV" df -Pk /target </dev/null 2>"$MG_WORK/df.err") ||
    mg_die "$MG_EX_DISK" DISK-REFUSED "could not read the free disk space (see $MG_WORK/df.err)"
  printf '%s\n' "$_mg_df" | disk_guard_evaluate "$_mg_min" generation 2>"$MG_WORK/df.err" ||
    mg_die "$MG_EX_DISK" DISK-REFUSED "free disk is below $_mg_min GiB"
}

# --- the card diff (read-only git) ---------------------------------------------------------------

# mg_snapshot <prefix> <stat file>: runs tools/dev/mutants-gen-snapshot.py (the card diff and the copy
# list; see its header); the stat lines go to the stat file.
mg_snapshot() {
  python3 -I "$MG_LIB_DIR/mutants-gen-snapshot.py" "$MG_WORKTREE" "$MG_BASE" "$1" "$MG_WORK" "${MG_PATHS[@]}" >"$2" 2>"$MG_WORK/snapshot.err"
  _mg_rc=$?
  case "$_mg_rc" in
    0) ;;
    3) mg_die "$MG_EX_INDEX" INDEX-REFUSED "$(tr '\n' ' ' <"$MG_WORK/snapshot.err")" ;;
    4) mg_die "$MG_EX_DIFF" DIFF-REFUSED "$(tr '\n' ' ' <"$MG_WORK/snapshot.err")" ;;
    *) mg_die "$MG_EX_ERROR" GEN-ERROR "snapshot of the tree failed (exit $_mg_rc): $(tr '\n' ' ' <"$MG_WORK/snapshot.err")" ;;
  esac
}

# mg_stat <stat file> <key>: the value of the first line that starts with `<key> `.
mg_stat() {
  awk -v key="$2" '$1 == key { print $2; exit }' "$1"
}

# --- the container run ---------------------------------------------------------------------------

# The text `bash -c` runs in the container, with these arguments: the tree (/w), the cargo-mutants
# binary, the cargo binary, the run directory, the diff file, the copy list, and one `file:<path>` or
# `fn:<name>` per scope item. It copies HEAD (git archive) and the copy list into the run directory,
# checks that the copy is the tree (below), hashes the diff, reads the member packages of the root
# workspace (`cargo metadata --no-deps --offline`) and every Cargo.toml of the copy, and starts
# cargo-mutants once for the whole diff and once per scope item. Every start is `env -i` with the
# image PATH and a fixed allowlist: no CARGO_MUTANTS_*, no RUSTFLAGS, no compiler wrapper, no GIT_*
# and no target directory of the caller reach it. `--no-config` makes a .cargo/mutants.toml inside
# the diff inert. Output on stdout is frames only, byte-exact:
#   mg-frames v1 diff-sha256=<hex>
#   mg-frame <label> rc=<rc> stderr=<bytes> stdout=<bytes>   then the stderr bytes, then the stdout bytes
# with the labels `metadata`, `manifests`, then 0, 1, ... (the whole diff, then one per scope item).
# Any other failure exits 97 before the first frame. The run directory is a parameter so that the
# self-test can run this very text with a fake cargo-mutants and a fake cargo. The PATH it gives them
# is the image's own (the ENV line of tools/dev/Dockerfile), written as a literal.
#
# Copy fidelity: `git archive` obeys export-ignore, export-subst and the end-of-line attributes of
# .gitattributes and of $GIT_COMMON_DIR/info/attributes, so a dropped or rewritten file would make a
# changed module unreachable for cargo-mutants, which skips it without a word. After the copy the file
# set of the copy must equal the tracked files of HEAD, minus the deleted, plus the put paths of the
# copy list, and every file must be byte-equal to the tree (a symlink: the same target).
# shellcheck disable=SC2016
MG_CONTAINER_SCRIPT='
set -u
set -o pipefail
src=$1
cm=$2
cargo=$3
run=$4
diff_in=$5
overlay_in=$6
shift 6
fail() { echo "mutants-gen container: $*" >&2; exit 97; }
tab=$(printf "\t")
nl=$(printf "\n_")
nl=${nl%_}
mkdir -p "$run/src" "$run/tmp" "$run/home" "$run/target" || fail "cannot create $run"
git -C "$src" archive HEAD | tar -x -C "$run/src" || fail "git archive of HEAD failed"
: >"$run/put.list"
: >"$run/del.list"
while IFS= read -r -d "" op; do
  IFS= read -r -d "" rel || fail "the copy list is cut short"
  case "$rel" in "" | /*) fail "bad path in the copy list: $rel" ;; esac
  case "/$rel/" in */../* | */./*) fail "bad path in the copy list: $rel" ;; esac
  case "$rel" in *"$nl"*) fail "a path in the copy list holds a newline" ;; esac
  case "$op" in
    put)
      mkdir -p "$(dirname "$run/src/$rel")" || fail "cannot create the folder of $rel"
      cp -P "$src/$rel" "$run/src/$rel" || fail "cannot copy $rel"
      printf "%s\n" "$rel" >>"$run/put.list"
      ;;
    del)
      rm -f "$run/src/$rel" || fail "cannot remove $rel"
      printf "%s\n" "$rel" >>"$run/del.list"
      ;;
    *) fail "bad operation in the copy list: $op" ;;
  esac
done <"$overlay_in"
git -C "$src" ls-tree -r -z HEAD >"$run/tree.z" || fail "git ls-tree of HEAD failed"
: >"$run/tree.list"
while IFS= read -r -d "" record; do
  mode=${record%% *}
  rel=${record#*"$tab"}
  case "$rel" in *"$nl"*) fail "a tracked path holds a newline" ;; esac
  if [ "$mode" != 160000 ]; then printf "%s\n" "$rel" >>"$run/tree.list"; fi
done <"$run/tree.z"
LC_ALL=C sort -u "$run/tree.list" >"$run/tree.sorted"
LC_ALL=C sort -u "$run/del.list" >"$run/del.sorted"
LC_ALL=C comm -23 "$run/tree.sorted" "$run/del.sorted" >"$run/kept.list"
LC_ALL=C sort -u "$run/kept.list" "$run/put.list" >"$run/expect.list"
(cd "$run/src" && find . \( -type f -o -type l \) -print) | sed "s|^\./||" | LC_ALL=C sort >"$run/have.list"
if ! cmp -s "$run/expect.list" "$run/have.list"; then
  fail "the copy is not the tree (git archive dropped or added a file); first differences: $(LC_ALL=C comm -3 "$run/expect.list" "$run/have.list" | head -n 5 | tr "\n" " ")"
fi
while IFS= read -r rel; do
  if [ -L "$src/$rel" ] || [ -L "$run/src/$rel" ]; then
    if [ ! -L "$src/$rel" ] || [ ! -L "$run/src/$rel" ] || [ "$(readlink "$src/$rel")" != "$(readlink "$run/src/$rel")" ]; then
      fail "the copy of $rel is not the tree (a link differs)"
    fi
  elif ! cmp -s "$src/$rel" "$run/src/$rel"; then
    fail "the copy of $rel is not byte-equal to the tree (an attribute rewrote it)"
  fi
done <"$run/expect.list"
cp "$diff_in" "$run/in.diff" || fail "cannot read the diff"
sum=$(sha256sum "$run/in.diff") || fail "sha256sum failed"
sum=${sum%% *}
cd "$run" || fail "cannot enter $run"
printf "mg-frames v1 diff-sha256=%s\n" "$sum"
clean() {
  env -i PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME="$run/home" CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup RUSTUP_AUTO_INSTALL=0 \
    TMPDIR="$run/tmp" LC_ALL=C CARGO_TERM_COLOR=never CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR="$run/target" "$@"
}
frame() {
  err_bytes=$(wc -c <"$3" | tr -d " ")
  out_bytes=$(wc -c <"$4" | tr -d " ")
  printf "mg-frame %s rc=%s stderr=%s stdout=%s\n" "$1" "$2" "$err_bytes" "$out_bytes"
  cat "$3" "$4"
}
clean "$cargo" metadata --no-deps --offline --format-version 1 --manifest-path "$run/src/Cargo.toml" >"$run/meta.out" 2>"$run/meta.err"
frame metadata $? "$run/meta.err" "$run/meta.out"
(cd "$run/src" && find . -name Cargo.toml -print0) >"$run/man.out" 2>"$run/man.err"
frame manifests $? "$run/man.err" "$run/man.out"
n=0
run_cm() {
  clean "$cm" mutants --no-config --list --json --diff --in-diff "$run/in.diff" --dir "$run/src" "$@" >"$run/cm.$n.out" 2>"$run/cm.$n.err"
  frame "$n" $? "$run/cm.$n.err" "$run/cm.$n.out"
  n=$((n + 1))
}
run_cm
for item in "$@"; do
  case "$item" in
    file:*) run_cm --file "${item#file:}" ;;
    fn:*) run_cm --re "${item#fn:}" ;;
    *) fail "bad scope item: $item" ;;
  esac
done
'

# --- the run -------------------------------------------------------------------------------------

# mg_map_plan_rc <rc>: the named exit of tools/dev/mutants-gen-plan.py, with its message (the script
# printed it to $MG_WORK/plan.err already as `NAME: why`).
mg_map_plan_rc() {
  _mg_why=$(tr '\n' ' ' <"$MG_WORK/plan.err")
  case "$1" in
    0) return 0 ;;
    20) mg_die "$MG_EX_NO_MUTANTS" NO-MUTANTS "$_mg_why" ;;
    21) mg_die "$MG_EX_DIFF_MISMATCH" DIFF-MISMATCH "$_mg_why" ;;
    23) mg_die "$MG_EX_SCOPE_REQUIRED" SCOPE-REQUIRED "$_mg_why" ;;
    24) mg_die "$MG_EX_SCOPE_ITEM_EMPTY" SCOPE-ITEM-EMPTY "$_mg_why" ;;
    25) mg_die "$MG_EX_EXPECT_MISSING" EXPECT-MISSING "$_mg_why" ;;
    26) mg_die "$MG_EX_PATCH_REFUSED" GEN-PATCH-REFUSED "$_mg_why" ;;
    27) mg_die "$MG_EX_OUTSIDE" OUTSIDE-WORKSPACE "$_mg_why" ;;
    *) mg_die "$MG_EX_ERROR" GEN-ERROR "$_mg_why" ;;
  esac
}

# mg_write_report <stat file> <plan stdout>: the report header (everything a reviewer needs to
# recompute the diff and compare its paths with the card paths) and the body of the plan.
mg_write_report() {
  {
    echo "generator mutants-gen (cargo-mutants 27.1.0, generator only: nothing was built or tested)"
    echo "card $MG_CARD"
    echo "worktree $MG_WORKTREE"
    echo "head $MG_HEAD"
    echo "base $MG_BASE (branch.$MG_BRANCH.pigeonBase)"
    echo "pathspecs ${MG_PATHS[*]}"
    echo "filter $MG_FILTER"
    if [ -n "$MG_MANIFEST_PATH" ]; then echo "selection manifest=$MG_MANIFEST_PATH"; else echo "selection pkg=${MG_PKGS[*]}"; fi
    echo "diff-sha256 $(mg_stat "$1" diff-sha256)"
    echo "diff-bytes $(mg_stat "$1" diff-bytes)"
    echo "overlay-sha256 $(mg_stat "$1" overlay-sha256)"
    awk '$1 == "path" { print "changed-path " $2 }' "$1"
    cat "$MG_WORK/stage/report-body"
  } >"$2"
}

# mg_clear_outdir: removes the outputs of an earlier run of this card (the patches, the manifest
# records and the report) before any work that can refuse, so a refused run leaves no result that
# the runner or a reviewer could read as the current one. Other files (the inputs, other cards) stay.
mg_clear_outdir() {
  find "$MG_OUTDIR" -maxdepth 1 -type f \( -name "$MG_CARD-gen-[0-9a-f]*.patch" -o -name "$MG_CARD-gen.manifest-lines" -o -name "$MG_CARD-gen-report.txt" \) -exec rm -f {} + ||
    mg_die "$MG_EX_ERROR" GEN-ERROR "cannot clear the outputs of an earlier run in $MG_OUTDIR"
}

# mg_main <arguments of the command>: the whole run, from the worktree root.
mg_main() {
  mg_parse_args "$@"
  mg_check_env
  MG_WORK=$(mktemp -d "${TMPDIR:-/tmp}/mutants-gen.XXXXXX") || { mg_say "cannot make a work directory"; exit "$MG_EX_USAGE"; }
  trap 'rm -rf "$MG_WORK"' EXIT
  mg_preflight
  mg_clear_outdir
  mg_read_base
  _mg_input=$MG_OUTDIR/$MG_CARD-gen-input
  mg_snapshot "$_mg_input" "$MG_WORK/snap1.txt"
  if [ "$(mg_stat "$MG_WORK/snap1.txt" diff-bytes)" = 0 ]; then
    mg_die "$MG_EX_NO_MUTANTS" NO-MUTANTS "the diff of the card paths against $MG_BASE is empty (never a pass)"
  fi
  mg_disk_check
  _mg_diff_sha=$(mg_stat "$MG_WORK/snap1.txt" diff-sha256)
  DEV_SCRATCH=$MG_OUTDIR DEV_SCCACHE=0 DEV_DOCKER_ARGS='--network none' \
    "$MG_DEV" bash -c "$MG_CONTAINER_SCRIPT" mg /w "$MG_CM_BIN" "$MG_CARGO_BIN" "$MG_RUN_DIR" \
    "/scratch/$MG_CARD-gen-input.diff" "/scratch/$MG_CARD-gen-input.overlay" ${MG_SCOPE[@]+"${MG_SCOPE[@]}"} \
    </dev/null >"$MG_WORK/frames" 2>"$MG_WORK/container.err" ||
    mg_die "$MG_EX_ERROR" GEN-ERROR "the generation container failed: $(tr '\n' ' ' <"$MG_WORK/container.err")"
  # Nothing may have changed while cargo-mutants read the copy, and nothing may be written to the tree.
  mg_snapshot "$MG_WORK/after" "$MG_WORK/snap2.txt"
  cmp -s "$MG_WORK/snap1.txt" "$MG_WORK/snap2.txt" ||
    mg_die "$MG_EX_TREE_CHANGED" TREE-CHANGED "the diff or the file set changed during the generation; the result is discarded"
  if [ -e "$MG_WORKTREE/mutants.out" ] || [ -e "$MG_WORKTREE/mutants.out.old" ]; then
    mg_die "$MG_EX_TREE_CHANGED" TREE-CHANGED "mutants.out is in the tree"
  fi
  if [ -n "$MG_MANIFEST_PATH" ]; then _mg_selection="manifest=$MG_MANIFEST_PATH"; else _mg_selection=''; for _mg_pkg in "${MG_PKGS[@]}"; do _mg_selection="$_mg_selection pkg=$_mg_pkg"; done; fi
  python3 -I "$MG_LIB_DIR/mutants-gen-plan.py" plan "$MG_WORK/frames" "$MG_WORK/stage" "$MG_OUTDIR" "$MG_CARD" "$MG_FILTER" "$_mg_selection" \
    "$_mg_diff_sha" "$MG_WORK/snap1.txt" "$MG_RUN_DIR/src" "$MG_MAX_UNSCOPED" \
    ${MG_SCOPE[@]+"${MG_SCOPE[@]}"} ${MG_HAND[@]+"${MG_HAND[@]}"} >"$MG_WORK/plan.out" 2>"$MG_WORK/plan.err"
  mg_map_plan_rc $?
  # Every patch must apply to the worktree (a stale or wrong hunk is refused before anything is published).
  while IFS=$'\t' read -r _mg_id _mg_staged; do
    [ -n "$_mg_id" ] || continue
    mg_git apply --check -- "$_mg_staged" 2>"$MG_WORK/apply.err" ||
      mg_die "$MG_EX_PATCH_REFUSED" GEN-PATCH-REFUSED "$_mg_id: git apply --check: $(tr '\n' ' ' <"$MG_WORK/apply.err")"
  done <"$MG_WORK/stage/plan.tsv"
  mg_write_report "$MG_WORK/snap1.txt" "$MG_WORK/stage/report.txt"
  cp "$MG_WORK"/stage/patches/*.patch "$MG_OUTDIR/" || mg_die "$MG_EX_ERROR" GEN-ERROR "cannot write the patches to $MG_OUTDIR"
  cp "$MG_WORK/stage/manifest-lines" "$MG_OUTDIR/$MG_CARD-gen.manifest-lines" || mg_die "$MG_EX_ERROR" GEN-ERROR "cannot write the manifest records"
  cp "$MG_WORK/stage/report.txt" "$MG_OUTDIR/$MG_CARD-gen-report.txt" || mg_die "$MG_EX_ERROR" GEN-ERROR "cannot write the report"
  cat "$MG_OUTDIR/$MG_CARD-gen-report.txt"
  _mg_untracked=$(awk '$1 == "listed" { print $6 }' "$MG_WORK/plan.out")
  if [ "${_mg_untracked:-0}" != 0 ]; then
    mg_say "note: $_mg_untracked selected mutants are in untracked new files (flagged untracked-file in the report); the runner applies a patch of an untracked, not ignored, regular file in place"
  fi
  mg_say "done: $(cat "$MG_WORK/plan.out"); records in $MG_OUTDIR/$MG_CARD-gen.manifest-lines"
}
