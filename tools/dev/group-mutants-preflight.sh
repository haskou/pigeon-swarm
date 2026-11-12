#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: what runs before the first patch (worktree, volume, index and
# disk-floor refusals, the stale-state marker, the killer list, the readers of the prebuilt node, the
# baseline and the container environment). Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers
# every part uses (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on
# the macOS host.

# gm_volume_idle: no running container mounts the group volume (another build on it would test a
# mutant, or be tested by one). Checked in the preflight and again before every patch.
gm_volume_idle() {
  _gm_users=$("$GM_DOCKER" ps -q --filter "volume=$GM_VOLUME") || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "docker ps failed"
  [ -z "$_gm_users" ] || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "a running container mounts $GM_VOLUME"
}

gm_preflight() {
  _gm_top=$(git rev-parse --show-toplevel 2>/dev/null) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the current directory is not in a git tree"
  _gm_top=$(cd "$_gm_top" && pwd -P)
  _gm_want=$(cd "$GM_WORKTREE" 2>/dev/null && pwd -P) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the manifest worktree does not exist"
  [ "$_gm_top" = "$_gm_want" ] || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the current directory is in $_gm_top, the manifest names $_gm_want"
  [ "$(pwd -P)" = "$_gm_top" ] || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "run from the root of the worktree ($_gm_top), where ./dev is"
  GM_WORKTREE=$_gm_want
  GM_GITDIR=$(gm_git rev-parse --absolute-git-dir) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "no git directory"
  _gm_common=$(gm_git rev-parse --path-format=absolute --git-common-dir) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "no common git directory"
  if [ "$(cd "$GM_GITDIR" && pwd -P)" = "$(cd "$_gm_common" && pwd -P)" ]; then
    gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "$GM_WORKTREE is the main tree, not a card worktree"
  fi
  _gm_branch=$(gm_git symbolic-ref --short HEAD 2>/dev/null) || _gm_branch=''
  case "$_gm_branch" in
    card/PS-[0-9]*) ;;
    *) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "branch '$_gm_branch' is not card/PS-<number>" ;;
  esac
  case "${_gm_branch#card/PS-}" in
    *[!0-9]*) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "branch '$_gm_branch' is not card/PS-<number>" ;;
  esac
  _gm_out=$(cd "$GM_OUTDIR" 2>/dev/null && pwd -P) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "outdir $GM_OUTDIR does not exist"
  case "$_gm_out/" in
    "$GM_WORKTREE"/*) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "outdir is inside the worktree" ;;
  esac
  GM_OUTDIR=$_gm_out
  # The volume: never the shared warm one, an existing one, and not in use by a running container.
  [ "$GM_VOLUME" != pigeon-target ] || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "the shared volume pigeon-target is never a group volume"
  "$GM_DOCKER" volume inspect "$GM_VOLUME" >/dev/null 2>"$GM_WORK/volume.err" || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "volume $GM_VOLUME does not exist, or docker does not answer"
  gm_volume_idle
  # The index: a flag that hides a modified file from git (assume-unchanged, skip-worktree) also
  # hides it from the tree hash.
  gm_git ls-files -v -z >"$GM_WORK/index-tags" || gm_die "$GM_EX_INDEX" INDEX-REFUSED "git ls-files -v failed"
  tr '\0' '\n' <"$GM_WORK/index-tags" >"$GM_WORK/index-tags.txt"
  if grep -qv '^H ' "$GM_WORK/index-tags.txt"; then
    gm_die "$GM_EX_INDEX" INDEX-REFUSED "an index entry is not a plain cached file (assume-unchanged, skip-worktree or unmerged)"
  fi
  # The disk guard: the floor is never lowered; only a value at or above the default is accepted.
  GM_MIN_FREE_GB=${DEV_MIN_FREE_GB-$GM_DEFAULT_MIN_FREE_GB}
  case "$GM_MIN_FREE_GB" in
    '' | *[!0-9]*) gm_die "$GM_EX_DISK_REFUSED" DISK-REFUSED "DEV_MIN_FREE_GB='$GM_MIN_FREE_GB' is not a whole number" ;;
  esac
  if [ "$GM_MIN_FREE_GB" -lt "$GM_DEFAULT_MIN_FREE_GB" ]; then
    gm_die "$GM_EX_DISK_REFUSED" DISK-REFUSED "DEV_MIN_FREE_GB=$GM_MIN_FREE_GB is below the default $GM_DEFAULT_MIN_FREE_GB (never lowered)"
  fi
  export DEV_MIN_FREE_GB=$GM_MIN_FREE_GB
}

# --- the in-flight marker ---------------------------------------------------------------------
#
# The marker `group-mutants-in-flight` is a plain file in the worktree's git directory, outside the tree.
# It says what the group volume may hold and what the tree may hold (docs/dev.md, "Group-run mutants in
# place"). It has two forms, made and read by one script, tools/dev/group-mutants-marker.py:
#   CLEAN     volume, h0, run                                             the volume holds no mutant output
#   INFLIGHT  mutant, patch, files, packages, volume, h0, run             a mutant may be applied, or its
#                                                                         output may be on the volume
# Every write goes through gm_marker_write (a temp file, a readback and one rename); a marker that cannot be
# written stops the run before the patch is applied (exit 85).
GM_MARKER_STATE=none   # none, clean, packages (INFLIGHT in scope) or empty (INFLIGHT out of scope), after gm_marker_check
GM_MARKER_FORM=''
GM_MARKER_MUTANT=''
GM_MARKER_PATCH_SHA=''
GM_MARKER_PATCH=''
GM_MARKER_FILES=''     # one path per line
GM_MARKER_PACKAGES=''  # one name per line
GM_MARKER_VOLUME=''
GM_MARKER_H0=''
GM_MARKER_RUN=''
GM_MARKER_WHY=''       # the reason of the last refusal of gm_marker_read, gm_marker_patch_state or gm_marker_scope

# gm_marker_text clean | inflight <row index>: prints the text of the marker of this run from the one renderer;
# it fails, printing nothing, for a field outside the charset of the marker.
gm_marker_text() {
  case "$1" in
    clean) gm_py "$GM_PY_MARKER" render clean "$GM_VOLUME" "$GM_H0" "$GM_RUN_DIR" ;;
    inflight)
      _gm_mt_files=$(printf '%s' "${GM_M_FILES[$2]}" | tr '\n' '\t')
      _gm_mt_packages=$(printf '%s' "${GM_M_REQUIRED[$2]}" | tr '\n' '\t')
      gm_py "$GM_PY_MARKER" render inflight "${GM_M_ID[$2]}" "${GM_M_PATCH_SHA[$2]}" "${GM_M_PATCH[$2]}" \
        "$_gm_mt_files" "$_gm_mt_packages" "$GM_VOLUME" "$GM_H0" "$GM_RUN_DIR"
      ;;
    *) return 1 ;;
  esac
}

# gm_marker_write clean | inflight <row index>: the one writer of the marker. The text goes to a temp file next
# to the marker, is read back and compared, and replaces the marker with one rename, so a stop in between
# leaves the old marker whole. Fails (and leaves the old marker) when the marker or the temp file is a link or a
# folder, when a field is outside the charset, or when any step fails. It is never called from a trap.
gm_marker_write() {
  _gm_mw_final=$GM_GITDIR/$GM_MARKER_NAME
  _gm_mw_tmp=$_gm_mw_final.tmp
  for _gm_mw_path in "$_gm_mw_final" "$_gm_mw_tmp"; do
    if [ -L "$_gm_mw_path" ] || { [ -e "$_gm_mw_path" ] && [ ! -f "$_gm_mw_path" ]; }; then return 1; fi
  done
  _gm_mw_text=$(gm_marker_text "$@") || return 1
  [ -n "$_gm_mw_text" ] || return 1
  printf '%s\n' "$_gm_mw_text" >"$_gm_mw_tmp" || { rm -f "$_gm_mw_tmp"; return 1; }
  printf '%s\n' "$_gm_mw_text" | cmp -s - "$_gm_mw_tmp" || { rm -f "$_gm_mw_tmp"; return 1; }
  mv -f "$_gm_mw_tmp" "$_gm_mw_final" || { rm -f "$_gm_mw_tmp"; return 1; }
}

# gm_marker_read: parses the marker once, from a copy in the work folder (the file is read at most 64 KiB and
# one more byte, so a huge file costs nothing). 0 and the GM_MARKER_* fields for a valid marker; 1 and
# GM_MARKER_WHY (the byte count and the fixed reason of the parser, never the content) for a link, a file that
# is not regular, or any text that is not exactly one marker.
gm_marker_read() {
  GM_MARKER_FORM=''
  GM_MARKER_MUTANT=''
  GM_MARKER_PATCH_SHA=''
  GM_MARKER_PATCH=''
  GM_MARKER_FILES=''
  GM_MARKER_PACKAGES=''
  GM_MARKER_VOLUME=''
  GM_MARKER_H0=''
  GM_MARKER_RUN=''
  GM_MARKER_WHY=''
  _gm_mr_file=$GM_GITDIR/$GM_MARKER_NAME
  if [ -L "$_gm_mr_file" ] || [ ! -f "$_gm_mr_file" ]; then
    GM_MARKER_WHY='it is a link or not a regular file'
    return 1
  fi
  if ! head -c 65537 <"$_gm_mr_file" >"$GM_WORK/marker-copy"; then
    GM_MARKER_WHY='it cannot be read'
    return 1
  fi
  _gm_mr_bytes=$(wc -c <"$GM_WORK/marker-copy" | tr -d ' ')
  if ! _gm_mr_text=$(gm_py "$GM_PY_MARKER" parse "$GM_WORK/marker-copy" 2>"$GM_WORK/marker-parse.err"); then
    GM_MARKER_WHY="$_gm_mr_bytes bytes: $(sed -n '1s/^group-mutants-marker: //p' "$GM_WORK/marker-parse.err")"
    return 1
  fi
  while IFS= read -r _gm_mr_line; do
    case "$_gm_mr_line" in
      "form "*) GM_MARKER_FORM=${_gm_mr_line#form } ;;
      "mutant "*) GM_MARKER_MUTANT=${_gm_mr_line#mutant } ;;
      "patch "*)
        _gm_mr_rest=${_gm_mr_line#patch }
        GM_MARKER_PATCH_SHA=${_gm_mr_rest%% *}
        GM_MARKER_PATCH=${_gm_mr_rest#* }
        ;;
      "files "*) GM_MARKER_FILES=$(printf '%s' "${_gm_mr_line#files }" | tr '\t' '\n') ;;
      "packages "*) GM_MARKER_PACKAGES=$(printf '%s' "${_gm_mr_line#packages }" | tr '\t' '\n') ;;
      "volume "*) GM_MARKER_VOLUME=${_gm_mr_line#volume } ;;
      "h0 "*) GM_MARKER_H0=${_gm_mr_line#h0 } ;;
      "run "*) GM_MARKER_RUN=${_gm_mr_line#run } ;;
    esac
  done <<EOF
$_gm_mr_text
EOF
  case "$GM_MARKER_FORM" in
    clean | inflight) ;;
    *)
      GM_MARKER_WHY="$_gm_mr_bytes bytes: the parser named no form"
      return 1
      ;;
  esac
}

# gm_marker_patch_state: for an INFLIGHT marker whose tree hash is not the start hash. 0 when the patch file named
# by the marker is the one it was written for (a regular file outside the worktree whose sha256 is the marked
# one) and the tree holds none of it: the patch applies forward (`git apply --check`) and does not apply backward
# (`git apply -R --check`). The forward check is needed too: a kill inside `git apply` can leave a part of the
# patch applied, which fails the backward check as well. 1 and GM_MARKER_WHY for anything else.
gm_marker_patch_state() {
  _gm_ps_path=$GM_MARKER_PATCH
  if [ -L "$_gm_ps_path" ] || [ ! -f "$_gm_ps_path" ]; then
    GM_MARKER_WHY="the patch file $_gm_ps_path is missing or not a regular file"
    return 1
  fi
  case "$(cd "$(dirname "$_gm_ps_path")" && pwd -P)/" in
    "$GM_WORKTREE"/*)
      GM_MARKER_WHY="the patch file lies inside the worktree"
      return 1
      ;;
  esac
  _gm_ps_sha=$(gm_sha256_file "$_gm_ps_path") || {
    GM_MARKER_WHY="the patch file could not be hashed"
    return 1
  }
  if [ "$_gm_ps_sha" != "$GM_MARKER_PATCH_SHA" ]; then
    GM_MARKER_WHY="the patch file changed since the marker was written (its sha256 differs)"
    return 1
  fi
  if ! gm_git apply --check -- "$_gm_ps_path" 2>"$GM_WORK/marker-apply.err"; then
    GM_MARKER_WHY="the patch does not apply to the tree: the tree holds a part or all of it"
    return 1
  fi
  if gm_git apply -R --check -- "$_gm_ps_path" 2>"$GM_WORK/marker-apply.err"; then
    GM_MARKER_WHY="the patch reverse-applies: the tree still holds the mutant"
    return 1
  fi
}

# gm_marker_scope: 0 when the dirty path may clean the workspace packages only, 1 and GM_MARKER_WHY otherwise (the
# full empty). A positive rule: every patched file of the INFLIGHT marker is a regular file, not a link, under
# crates/ or apps/ of the worktree (the parent folder resolves there too), no package is `*`, and the packages
# that the files map to now are exactly the packages the marker recorded (a renamed package or a removed crate
# differs). Anything else (tools/guards, keylint, fuzz, spikes, a root file, a file that moved) may have left
# output that no workspace package clean reaches.
gm_marker_scope() {
  if grep -qxF '*' <<<"$GM_MARKER_PACKAGES"; then
    GM_MARKER_WHY="a patched file names no package (a root file such as Cargo.lock)"
    return 1
  fi
  while IFS= read -r _gm_sc_path; do
    case "$_gm_sc_path" in
      crates/* | apps/*) ;;
      *)
        GM_MARKER_WHY="the file $_gm_sc_path is not under crates/ or apps/"
        return 1
        ;;
    esac
    if [ -L "$GM_WORKTREE/$_gm_sc_path" ] || [ ! -f "$GM_WORKTREE/$_gm_sc_path" ]; then
      GM_MARKER_WHY="the file $_gm_sc_path is not a regular file of the tree"
      return 1
    fi
    _gm_sc_real=$(cd "$GM_WORKTREE/$(dirname "$_gm_sc_path")" 2>/dev/null && pwd -P) || _gm_sc_real=''
    case "$_gm_sc_real/" in
      "$GM_WORKTREE"/crates/* | "$GM_WORKTREE"/apps/*) ;;
      *)
        GM_MARKER_WHY="the folder of $_gm_sc_path does not resolve under crates/ or apps/"
        return 1
        ;;
    esac
  done <<EOF
$GM_MARKER_FILES
EOF
  _gm_sc_now=$(gm_required_packages "$GM_MARKER_FILES") || {
    GM_MARKER_WHY="a Cargo.toml above a patched file does not parse"
    return 1
  }
  if [ "$_gm_sc_now" != "$GM_MARKER_PACKAGES" ]; then
    GM_MARKER_WHY="the packages of the files are now $(printf '%s' "$_gm_sc_now" | tr '\n' ' '), the marker recorded $(printf '%s' "$GM_MARKER_PACKAGES" | tr '\n' ' ')"
    return 1
  fi
}

# gm_marker_tree_check: for an INFLIGHT marker. The tree must be one that holds no patch of the mutant it names
# (a hard kill, a power loss or a Docker restart in the middle of a killer leaves it patched, and the run would
# take that tree for its start tree). Either the tree hash at the start is the first hash of the marker, or the
# marked patch file passes gm_marker_patch_state. Whether the mutant is still in the manifest plays no part. A
# refusal is TREE-MISMATCH (exit 90) before any ./dev call, the marker stays, and the report names the mutant,
# its files, the run and the check.
gm_marker_tree_check() {
  [ "$GM_H_START" != "$GM_MARKER_H0" ] || return 0
  if ! gm_marker_patch_state; then
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "the in-flight marker names $GM_MARKER_MUTANT (files: $(printf '%s' "$GM_MARKER_FILES" | tr '\n' ' ') run $GM_MARKER_RUN) and the tree hash is not the one it recorded: $GM_MARKER_WHY; restore the tree (docs/dev.md, exit 90); the marker stays"
  fi
}

# gm_empty_volume: the volume may hold output that a workspace clean does not reach: empty it before anything is
# built. `cargo clean` cannot do it: it removes the target directory itself, and /target is the mount point of
# the volume (Permission denied, the G-M13-1 r2 run). So every entry under /target goes, the directory stays, and
# the run stops (TIER-RED, the marker stays) when the container still shows an entry after that, or when any step
# of the clean fails: every exit status is checked and the listing is read without a pipe, so an error can never
# read as an empty folder.
gm_empty_volume() {
  # shellcheck disable=SC2016 # the text is for the container shell, which expands it
  gm_dev_plain sh -c 'gm_clean_target=1
dir=$1
if [ ! -d "$dir" ] || [ "$dir" = / ]; then echo "not a target directory: $dir"; exit 1; fi
find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + || exit 1
[ -d "$dir" ] || exit 1
left=$(find "$dir" -mindepth 1 -maxdepth 1 -print) || exit 1
if [ -n "$left" ]; then echo "entries are left in $dir:"; echo "$left"; exit 1; fi' sh /target \
    >"$GM_RUN_DIR/stale-clean.log" 2>&1 ||
    gm_die "$GM_EX_TIER_RED" TIER-RED "emptying the stale volume failed or left entries (stale-clean.log); the marker stays"
}

# gm_marker_check: what a marker left by an earlier run says about the tree and the volume, decided on the host
# before any ./dev call and in this order. No marker: state none. A marker that is a link, not a regular file, longer
# than 64 KiB or not exactly one marker (the forms of the PS-1163 era included): TREE-MISMATCH (exit 90), because
# the tree cannot be proven free of a patch and emptying a volume never proves a tree. An INFLIGHT marker: the tree
# check (gm_marker_tree_check, exit 90). A marker of another volume (either form): VOLUME-REFUSED (exit 81), so the
# dirty volume stays marked. CLEAN: the volume was verified clean at the stop, state clean, the volume is kept.
# INFLIGHT: state packages when the scope rule holds (gm_marker_scope), else state empty and the full empty runs
# here. This function never removes the marker: gm_workspace_sweep does, after a green sweep.
gm_marker_check() {
  GM_MARKER_STATE=none
  if [ ! -e "$GM_GITDIR/$GM_MARKER_NAME" ] && [ ! -L "$GM_GITDIR/$GM_MARKER_NAME" ]; then return 0; fi
  if ! gm_marker_read; then
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "unreadable marker ($GM_MARKER_WHY): the tree cannot be proven free of an in-flight patch; the marker stays and no ./dev call ran (docs/dev.md, exit 90)"
  fi
  if [ "$GM_MARKER_FORM" = inflight ]; then gm_marker_tree_check; fi
  if [ "$GM_MARKER_VOLUME" != "$GM_VOLUME" ]; then
    gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "the marker names the volume $GM_MARKER_VOLUME and this run uses $GM_VOLUME; the tree check passed; run on $GM_MARKER_VOLUME; when it is gone, create a volume of the same name (the marker then applies to the new, empty volume, docs/dev.md, exit 81)"
  fi
  if [ "$GM_MARKER_FORM" = clean ]; then
    GM_MARKER_STATE=clean
    gm_report "stale-state: marker without a mutant: volume was clean at the stop, kept"
    return 0
  fi
  if gm_marker_scope; then
    GM_MARKER_STATE=packages
    gm_report "stale-state: in-flight marker of $GM_MARKER_MUTANT (files: $(printf '%s' "$GM_MARKER_FILES" | tr '\n' ' ') run $GM_MARKER_RUN): the workspace packages and the prebuilt node are cleaned, the third-party output of $GM_VOLUME is kept"
    return 0
  fi
  GM_MARKER_STATE=empty
  gm_report "stale-state: in-flight marker of $GM_MARKER_MUTANT (files: $(printf '%s' "$GM_MARKER_FILES" | tr '\n' ' ') run $GM_MARKER_RUN) out of scope ($GM_MARKER_WHY); emptying $GM_VOLUME"
  gm_empty_volume
}

# gm_sweep_summary <log>: `<fingerprint folders> <entries removed>` from the sweep line of a clean-only run, or nothing.
gm_sweep_summary() {
  sed -n 's/^ci-crate: sweep: \([0-9][0-9]*\) \.fingerprint folders under .*, \([0-9][0-9]*\) entries removed$/\1 \2/p' "$1" | head -n 1
}

# gm_workspace_sweep: the review sweep of tools/dev/ci-crate.sh on the group volume, on every run, after
# gm_marker_check and before the start disk check and the card tier (`--clean-only /target`, through the plain dev
# call; it names no cargo or just word, so the disk guard of ./dev refuses nothing). Every tree is mounted at /w and
# cargo decides freshness from file times alone, so a clone of the warm volume can carry workspace output newer
# than the sources of this worktree: a green card tier would then judge main-tree code. The sweep removes the
# output of every package of the worktree's metadata (cargo clean -p, every .fingerprint folder at any depth, a
# post-check). In state packages the same entry also removes the prebuilt node (`--prebuilt` and the marker's package
# names); when it refuses before removing anything (exit 3: the metadata is unsafe, the target is not /target, or a
# name is not a package of the tree) the full empty runs and then the plain sweep. Any other failure is TIER-RED
# before any build, with the marker kept; the marker is removed only after a green sweep, so a failed sweep never
# leaves a dirty volume unmarked. One report line: `workspace-sweep <folders> <removed>`.
gm_workspace_sweep() {
  _gm_ws_log=$GM_RUN_DIR/workspace-sweep.log
  _gm_ws_argv=(bash tools/dev/ci-crate.sh --clean-only /target)
  if [ "$GM_MARKER_STATE" = packages ]; then
    _gm_ws_argv+=(--prebuilt)
    while IFS= read -r _gm_ws_name; do
      _gm_ws_argv+=("$_gm_ws_name")
    done <<EOF
$GM_MARKER_PACKAGES
EOF
  fi
  gm_dev_plain "${_gm_ws_argv[@]}" >"$_gm_ws_log" 2>&1
  _gm_ws_rc=$?
  if [ "$_gm_ws_rc" = 3 ] && [ "$GM_MARKER_STATE" = packages ]; then
    gm_report "workspace-sweep refused before removing anything: full empty of $GM_VOLUME, then the plain sweep"
    GM_MARKER_STATE=empty
    gm_empty_volume
    gm_dev_plain bash tools/dev/ci-crate.sh --clean-only /target >"$_gm_ws_log" 2>&1
    _gm_ws_rc=$?
  fi
  if [ "$_gm_ws_rc" != 0 ]; then
    gm_die "$GM_EX_TIER_RED" TIER-RED "the workspace sweep of $GM_VOLUME failed or was refused (exit $_gm_ws_rc, workspace-sweep.log): no build ran; any marker stays"
  fi
  _gm_ws_summary=$(gm_sweep_summary "$_gm_ws_log")
  if [ -z "$_gm_ws_summary" ]; then
    gm_die "$GM_EX_TIER_RED" TIER-RED "the workspace sweep printed no sweep line (workspace-sweep.log): no build ran; any marker stays"
  fi
  gm_report "workspace-sweep $_gm_ws_summary"
  if [ "$GM_MARKER_STATE" != none ]; then
    rm -f "$GM_GITDIR/$GM_MARKER_NAME" || gm_report "marker-not-removed: the next marker write replaces it"
  fi
}

# gm_nextest_argv <run|list> <selection> <filter> [<node flag>]: sets GM_ARGV for the dev call. The run form of
# a row that reads the node (flag 1, and the default: a missing flag fails closed) sets PIGEON_NODE_BIN as
# `ci-crate` does (the prebuilt node under the target directory) through a fixed `sh -c` text. The run form of a
# row that does not (flag 0) runs `unset PIGEON_NODE_BIN` in a fixed text instead, which also clears a value that
# the environment brought: the node is unreachable for that row, and a test that spawns it panics with
# `PIGEON_NODE_BIN is not set` (the stale prebuilt node of an earlier row can never answer it). The selection and
# the filter are arguments, never part of either text.
GM_ARGV=()
gm_nextest_argv() {
  GM_ARGV=()
  # shellcheck disable=SC2206 # the selection is validated words without spaces or globs
  _gm_sel=($2)
  if [ "$1" = list ]; then
    GM_ARGV=(cargo nextest list "${_gm_sel[@]}" --locked -E "$3")
  elif [ "${4-1}" = 0 ]; then
    # shellcheck disable=SC2016 # the text is for the container shell, which expands it
    GM_ARGV=(sh -c 'unset PIGEON_NODE_BIN; exec "$@"' sh \
      cargo nextest run "${_gm_sel[@]}" --locked --no-fail-fast --no-tests=fail -E "$3")
  else
    # shellcheck disable=SC2016 # the text is for the container shell, which expands it
    GM_ARGV=(sh -c 'export PIGEON_NODE_BIN="${CARGO_TARGET_DIR:-target}/prebuilt/pigeon-node"; exec "$@"' sh \
      cargo nextest run "${_gm_sel[@]}" --locked --no-fail-fast --no-tests=fail -E "$3")
  fi
}

# gm_row_node_flag <index>: prints 0 when the row runs no node build and its tests run with PIGEON_NODE_BIN
# unset, else 1. The value is set once per row by gm_decide_prebuild and read by every place that builds the
# node or runs the row's tests (the baseline, the two builds of gm_one_mutant, every killer run and repeat), so
# the one decision cannot be taken twice differently. An entry that was never set means the node is built.
gm_row_node_flag() {
  if [ "${GM_M_PREBUILD[$1]-1}" = 0 ]; then echo 0; else echo 1; fi
}

# gm_list_key <index>: the key of a nextest list: the exact selection and the exact filter, joined by the unit
# separator (the manifest parser refuses it in both, so the key tells two lists apart and never mixes them).
gm_list_key() { printf '%s\037%s' "${GM_M_SELECT[$1]}" "${GM_M_FILTER[$1]}"; }

# gm_list_fail <index> <key number> <key>: the list of a key failed. Every row that shares the key keeps its
# own copy of the output and error, and the run stops naming every one of them.
gm_list_fail() {
  _gm_lf_ids=''
  _gm_lf_j=0
  while [ "$_gm_lf_j" -lt "${#GM_M_ID[@]}" ]; do
    if [ "${GM_M_SKIP[$_gm_lf_j]-0}" != 1 ] && [ "${GM_M_KIND[$_gm_lf_j]}" != just ] && [ "$(gm_list_key "$_gm_lf_j")" = "$3" ]; then
      cp "$GM_WORK/list-key-$2.out" "$GM_RUN_DIR/list-${GM_M_ID[$_gm_lf_j]}.out" || gm_write_failed "list-${GM_M_ID[$_gm_lf_j]}.out could not be written"
      cp "$GM_WORK/list-key-$2.err" "$GM_RUN_DIR/list-${GM_M_ID[$_gm_lf_j]}.err" || gm_write_failed "list-${GM_M_ID[$_gm_lf_j]}.err could not be written"
      _gm_lf_ids="$_gm_lf_ids ${GM_M_ID[$_gm_lf_j]}"
    fi
    _gm_lf_j=$((_gm_lf_j + 1))
  done
  gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "${GM_M_ID[$1]}: cargo nextest list failed (see list-${GM_M_ID[$1]}.err); rows that share this selection and filter:${_gm_lf_ids}"
}

# gm_list_row <index>: the nextest list of a row, once per key (selection and filter, exactly equal) on the
# unmutated tree: the first row of a key runs it into the work folder, and every row of the key, that first one
# included, gets a byte copy as list-<id>.out and list-<id>.err in the run directory. The key file holds one key
# per line and is matched as a whole line.
gm_list_row() {
  _gm_lr_id=${GM_M_ID[$1]}
  _gm_lr_key=$(gm_list_key "$1")
  _gm_lr_n=$(grep -nxF -- "$_gm_lr_key" "$GM_WORK/list-keys" | head -n 1 | cut -d: -f1)
  if [ -z "$_gm_lr_n" ]; then
    printf '%s\n' "$_gm_lr_key" >>"$GM_WORK/list-keys"
    _gm_lr_n=$(grep -c '' "$GM_WORK/list-keys")
    gm_nextest_argv list "${GM_M_SELECT[$1]}" "${GM_M_FILTER[$1]}"
    gm_dev_plain "${GM_ARGV[@]}" >"$GM_WORK/list-key-$_gm_lr_n.out" 2>"$GM_WORK/list-key-$_gm_lr_n.err"
    printf '%s\n' "$?" >"$GM_WORK/list-key-$_gm_lr_n.rc"
  fi
  read -r _gm_lr_rc <"$GM_WORK/list-key-$_gm_lr_n.rc" || _gm_lr_rc=1
  if [ "$_gm_lr_rc" != 0 ]; then gm_list_fail "$1" "$_gm_lr_n" "$_gm_lr_key"; fi
  cp "$GM_WORK/list-key-$_gm_lr_n.out" "$GM_RUN_DIR/list-$_gm_lr_id.out" || gm_write_failed "list-$_gm_lr_id.out could not be written"
  cp "$GM_WORK/list-key-$_gm_lr_n.err" "$GM_RUN_DIR/list-$_gm_lr_id.err" || gm_write_failed "list-$_gm_lr_id.err could not be written"
}

# gm_check_killers: every named killer is listed by nextest with the patch's filter. The list runs once per
# key (gm_list_row); every row still checks its own killers against its own copy and reports its own line.
gm_check_killers() {
  : >"$GM_WORK/list-keys"
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_id=${GM_M_ID[$_gm_i]}
    # A row carried over from the resumed run runs no list and seeds no key (it is not applied or run again).
    if [ "${GM_M_SKIP[$_gm_i]-0}" = 1 ]; then _gm_i=$((_gm_i + 1)); continue; fi
    if [ "${GM_M_KIND[$_gm_i]}" != just ]; then
      gm_list_row "$_gm_i"
      if [ "${GM_M_KIND[$_gm_i]}" = generated ]; then
        [ -s "$GM_RUN_DIR/list-$_gm_id.out" ] ||
          gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: the filter lists no test"
        gm_report "listed $_gm_id: $(grep -c . "$GM_RUN_DIR/list-$_gm_id.out") tests"
        while IFS= read -r _gm_line; do gm_report "  $_gm_line"; done <"$GM_RUN_DIR/list-$_gm_id.out"
      else
        for _gm_word in ${GM_M_KILLERS[$_gm_i]}; do
          _gm_binary=${_gm_word%%$'\x1f'*}
          _gm_test=${_gm_word#*$'\x1f'}
          grep -qxF -- "$_gm_binary $_gm_test" "$GM_RUN_DIR/list-$_gm_id.out" ||
            gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: killer '$_gm_binary $_gm_test' is not listed by the filter"
        done
        gm_report "listed $_gm_id: every named killer"
      fi
    fi
    _gm_i=$((_gm_i + 1))
  done
}

# --- the readers of the prebuilt node ---------------------------------------------------------

# gm_name_ok <word>: a package name as the derivation prints it.
gm_name_ok() {
  case "$1" in
    '' | *[!A-Za-z0-9_-]*) return 1 ;;
  esac
}

# gm_derive_readers: the packages whose tests can reach the prebuilt node, read from the worktree (never
# from the main tree or the start directory) by tools/dev/group-mutants-readers.py, once, after the card
# tier and before the first patch. Sets GM_MEMBER_PKGS and GM_READER_PKGS (one name per line) or, when the
# derivation cannot be trusted, GM_READERS_ALL (the reason: every row is then a reader). It fails closed: a
# script that fails, a line the parser below does not know, output without its last line `end`, and a
# reader set that is empty all mean every row is a reader. The reader set and the file that made each
# package a reader are in the report.
gm_derive_readers() {
  GM_MEMBER_PKGS=''
  GM_READER_PKGS=''
  GM_READERS_ALL=''
  _gm_dr_ended=0
  _gm_dr_lines=''
  if ! gm_py "$GM_PY_READERS" "$GM_WORKTREE" >"$GM_WORK/readers.out" 2>"$GM_WORK/readers.err"; then
    GM_READERS_ALL="the derivation script failed: $(head -n 1 "$GM_WORK/readers.err" 2>/dev/null | tr -d '\000-\037')"
  else
    while IFS= read -r _gm_dr_line; do
      if [ "$_gm_dr_ended" = 1 ]; then _gm_dr_line="after end: $_gm_dr_line"; fi
      case "$_gm_dr_line" in
        "member "?*)
          _gm_dr_name=${_gm_dr_line#member }
          if gm_name_ok "$_gm_dr_name"; then
            GM_MEMBER_PKGS="$GM_MEMBER_PKGS$_gm_dr_name
"
          elif [ -z "$GM_READERS_ALL" ]; then
            GM_READERS_ALL="the derivation printed a member name that is not a package name"
          fi
          ;;
        "reader "?*)
          _gm_dr_rest=${_gm_dr_line#reader }
          _gm_dr_name=${_gm_dr_rest%% *}
          if gm_name_ok "$_gm_dr_name" && [ "$_gm_dr_name" != "$_gm_dr_rest" ]; then
            GM_READER_PKGS="$GM_READER_PKGS$_gm_dr_name
"
            _gm_dr_lines="$_gm_dr_lines$_gm_dr_name ${_gm_dr_rest#* }
"
          elif [ -z "$GM_READERS_ALL" ]; then
            GM_READERS_ALL="the derivation printed a reader line that does not parse"
          fi
          ;;
        "all "?*) if [ -z "$GM_READERS_ALL" ]; then GM_READERS_ALL=${_gm_dr_line#all }; fi ;;
        end) _gm_dr_ended=1 ;;
        *) if [ -z "$GM_READERS_ALL" ]; then GM_READERS_ALL="the derivation printed a line the runner does not know"; fi ;;
      esac
    done <"$GM_WORK/readers.out"
    if [ "$_gm_dr_ended" != 1 ] && [ -z "$GM_READERS_ALL" ]; then
      GM_READERS_ALL="the output of the derivation is cut short (no end line)"
    fi
  fi
  if [ -z "$GM_READERS_ALL" ] && [ -z "$GM_READER_PKGS" ]; then
    GM_READERS_ALL="the reader set is empty (no package holds the node path)"
  fi
  if [ -n "$GM_READERS_ALL" ]; then
    gm_report "readers: every row is a reader: $GM_READERS_ALL"
  else
    while IFS= read -r _gm_dr_line; do
      [ -n "$_gm_dr_line" ] || continue
      gm_report "reader-set $_gm_dr_line"
    done <<LINES
$_gm_dr_lines
LINES
  fi
}

# gm_row_reader_why <index>: 0 and the reason in GM_RW_WHY when the row's tests can reach the prebuilt node
# (a reader), 1 when no selected package can. Every doubt is a reader: the derivation failed, a selection by
# manifest path (its package set is not known here), a package that is not a workspace member, a word of the
# selection that is not `-p <package>`, a list that is missing, a list line that does not parse, or a listed
# binary of a reader package.
gm_row_reader_why() {
  GM_RW_WHY=''
  if [ -n "$GM_READERS_ALL" ]; then GM_RW_WHY="every row is a reader: $GM_READERS_ALL"; return 0; fi
  case "${GM_M_SELECT[$1]}" in
    --manifest-path*) GM_RW_WHY="selected by --manifest-path: its packages are not known"; return 0 ;;
  esac
  # shellcheck disable=SC2206 # the selection is validated words without spaces or globs
  _gm_rw_words=(${GM_M_SELECT[$1]})
  _gm_rw_prev=''
  for _gm_rw_word in "${_gm_rw_words[@]}"; do
    if [ "$_gm_rw_prev" = -p ]; then
      if ! grep -qxF -- "$_gm_rw_word" <<<"$GM_MEMBER_PKGS"; then
        GM_RW_WHY="package $_gm_rw_word is not a workspace member"
        return 0
      fi
      if grep -qxF -- "$_gm_rw_word" <<<"$GM_READER_PKGS"; then
        GM_RW_WHY="package $_gm_rw_word reads the prebuilt node"
        return 0
      fi
      _gm_rw_prev=''
    elif [ "$_gm_rw_word" = -p ]; then
      _gm_rw_prev=-p
    else
      GM_RW_WHY="the selection word $_gm_rw_word is not -p <package>"
      return 0
    fi
  done
  if [ -n "$_gm_rw_prev" ]; then GM_RW_WHY="the selection ends with -p and no package"; return 0; fi
  _gm_rw_list=$GM_RUN_DIR/list-${GM_M_ID[$1]}.out
  if [ ! -f "$_gm_rw_list" ]; then GM_RW_WHY="the list of the row is missing"; return 0; fi
  while IFS= read -r _gm_rw_line; do
    [ -n "$_gm_rw_line" ] || continue
    _gm_rw_binary=${_gm_rw_line%% *}
    _gm_rw_package=${_gm_rw_binary%%::*}
    if ! gm_name_ok "$_gm_rw_package"; then GM_RW_WHY="a list line does not parse: $_gm_rw_line"; return 0; fi
    if grep -qxF -- "$_gm_rw_package" <<<"$GM_READER_PKGS"; then
      GM_RW_WHY="the list holds a binary of the reader package $_gm_rw_package"
      return 0
    fi
  done <"$_gm_rw_list"
  return 1
}

# gm_decide_prebuild: after gm_derive_readers and the lists, one decision per row: `just node-prebuild` (after
# the patch and after the revert, together) and PIGEON_NODE_BIN exported for a reader, neither for any other row
# (its tests run with the variable unset). The decision depends only on the row's selection and list, which are
# the same for every row of a key. A reader row keeps no entry, so the fail-closed default of gm_row_node_flag
# is what runs the node build. The report has one line per row.
gm_decide_prebuild() {
  GM_M_PREBUILD=()
  _gm_dp_i=0
  while [ "$_gm_dp_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_dp_id=${GM_M_ID[$_gm_dp_i]}
    if [ "${GM_M_SKIP[$_gm_dp_i]-0}" = 1 ]; then
      GM_M_PREBUILD[_gm_dp_i]=0
      gm_report "row $_gm_dp_id prebuild skipped (carried from the resumed run)"
    elif [ "${GM_M_KIND[$_gm_dp_i]}" = just ]; then
      GM_M_PREBUILD[_gm_dp_i]=0
      gm_report "row $_gm_dp_id prebuild skipped (kind just builds nothing)"
    elif gm_row_reader_why "$_gm_dp_i"; then
      gm_report "row $_gm_dp_id prebuild ran ($GM_RW_WHY)"
    else
      GM_M_PREBUILD[_gm_dp_i]=0
      gm_report "row $_gm_dp_id prebuild skipped (no selected package reads the prebuilt node)"
    fi
    _gm_dp_i=$((_gm_dp_i + 1))
  done
}

# gm_baseline_red <id>: the killer command is red on the unmutated tree. When its log shows the refusal of
# the node-spawning tests, the row was taken for a non-reader and its tests need the node: the derivation
# missed a reader, and the message says so.
gm_baseline_red() {
  if grep -qF 'PIGEON_NODE_BIN is not set' "$GM_RUN_DIR/baseline-$1.log" 2>/dev/null; then
    gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$1: the tests ask for the prebuilt node and PIGEON_NODE_BIN is unset: the row selects a package that reads the node and the reader derivation missed it (baseline-$1.log)"
  fi
  gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$1: the killer command is red on the unmutated tree (baseline-$1.log)"
}

# gm_baseline: the unmutated tree must pass each killer command (the card tier does not run the
# dependents' tests, so this is not repeated work). Equal commands run once. The node is built once, for the
# first reader row; a row that is not a reader runs with PIGEON_NODE_BIN unset, as its mutants will.
gm_baseline() {
  _gm_node_built=0
  : >"$GM_WORK/baselines-done"
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_id=${GM_M_ID[$_gm_i]}
    # A row carried over from the resumed run needs no baseline (it was green when it was recorded).
    if [ "${GM_M_SKIP[$_gm_i]-0}" = 1 ]; then _gm_i=$((_gm_i + 1)); continue; fi
    _gm_key="${GM_M_KIND[$_gm_i]}|${GM_M_SELECT[$_gm_i]}|${GM_M_FILTER[$_gm_i]}|${GM_M_RECIPE[$_gm_i]}|${GM_M_EXPECT_LINE[$_gm_i]}"
    # One key per line, matched as a whole line: an expect-line may hold spaces, so a space-joined
    # list would let the key `...|licenses` match inside `...|licenses FAILED`.
    if grep -qxF -- "$_gm_key" "$GM_WORK/baselines-done"; then
      _gm_i=$((_gm_i + 1))
      continue
    fi
    printf '%s\n' "$_gm_key" >>"$GM_WORK/baselines-done"
    if [ "${GM_M_KIND[$_gm_i]}" = just ]; then
      gm_dev_plain just "${GM_M_RECIPE[$_gm_i]}" >"$GM_RUN_DIR/baseline-$_gm_id.log" 2>&1
      _gm_rc=$?
      if [ "$_gm_rc" -ne 0 ] || grep -qF -- "${GM_M_EXPECT_LINE[$_gm_i]}" "$GM_RUN_DIR/baseline-$_gm_id.log"; then
        gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$_gm_id: just ${GM_M_RECIPE[$_gm_i]} on the unmutated tree: rc=$_gm_rc or the expected failure line is present"
      fi
    else
      _gm_nodeflag=$(gm_row_node_flag "$_gm_i")
      if [ "$_gm_nodeflag" = 1 ] && [ "$_gm_node_built" = 0 ]; then
        gm_dev_plain just node-prebuild >"$GM_RUN_DIR/baseline-node-prebuild.log" 2>&1 ||
          gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "just node-prebuild failed on the unmutated tree"
        _gm_node_built=1
      fi
      gm_nextest_argv run "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}" "$_gm_nodeflag"
      gm_dev_plain "${GM_ARGV[@]}" >"$GM_RUN_DIR/baseline-$_gm_id.log" 2>&1 || gm_baseline_red "$_gm_id"
    fi
    gm_report "baseline $_gm_id: green"
    _gm_i=$((_gm_i + 1))
  done
}

# gm_env_preflight: the first mutant container must see CARGO_INCREMENTAL=0 and no compiler cache
# wrapper. Prints variable names only. Fails closed.
gm_env_preflight() {
  # shellcheck disable=SC2016 # the text is for the container shell, which expands it
  gm_dev_mutant sh -c 'test "${CARGO_INCREMENTAL-}" = 0 || { echo "CARGO_INCREMENTAL is not 0"; exit 1; }
names=$(env | cut -d= -f1 | grep -E "^(RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|SCCACHE_)")
if [ -n "$names" ]; then echo "a compiler wrapper variable is set"; exit 1; fi' \
    >"$GM_RUN_DIR/env-preflight.log" 2>&1 ||
    gm_die "$GM_EX_ENV_PREFLIGHT" ENV-PREFLIGHT "a mutant container does not run with CARGO_INCREMENTAL=0 and no compiler wrapper (env-preflight.log)"
}
# end of group-mutants-preflight.sh
