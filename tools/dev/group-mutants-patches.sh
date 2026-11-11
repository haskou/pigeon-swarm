#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: the patches: what each may touch, the packages it must rebuild, apply and revert.
# Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers every part uses
# (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on the macOS host.

# Each patch is read by tools/dev/group-mutants-patch-files.py (the paths it may edit) and each path by
# tools/dev/group-mutants-package-of.py (the package whose `Compiling` line proves the rebuild).

# gm_required_packages <newline separated paths>: prints, one per line, the packages whose
# `Compiling` line a build of the patched tree must show (the nearest [package] of every patched
# file, whatever its extension); `*` means "any Compiling line" (Cargo.lock, no package above).
gm_required_packages() {
  _gm_req=''
  while IFS= read -r _gm_path; do
    [ -n "$_gm_path" ] || continue
    case "$_gm_path" in
      Cargo.lock) _gm_req="$_gm_req*
" ;;
      *)
        # Every other patched file too: a .proto, an include_str! input or a build script input
        # changes the build of its package, and a rebuild cargo misses is a stale fingerprint.
        _gm_name=$(gm_py "$GM_PY_PACKAGE_OF" "$GM_WORKTREE" "$_gm_path") || return 1
        if [ -n "$_gm_name" ]; then _gm_req="$_gm_req$_gm_name
"; else _gm_req="$_gm_req*
"; fi
        ;;
    esac
  done <<EOF
$1
EOF
  printf '%s' "$_gm_req" | sort -u
}

# gm_check_compiling <log> <required packages>: 0 when the log shows every `Compiling <pkg> v`
# line (or, for `*`, any Compiling line). Reads only the log of its own step.
gm_check_compiling() {
  _gm_log=$1
  while IFS= read -r _gm_pkg; do
    [ -n "$_gm_pkg" ] || continue
    if [ "$_gm_pkg" = '*' ]; then
      grep -qE '^ *Compiling ' "$_gm_log" || return 1
    else
      grep -qE "^ *Compiling $_gm_pkg v" "$_gm_log" || return 1
    fi
  done <<EOF
$2
EOF
  return 0
}

# gm_touch_files <newline separated paths>: touch each patched file so cargo sees a newer mtime
# than its last build (a quick apply or revert can leave a stale fingerprint).
gm_touch_files() {
  while IFS= read -r _gm_path; do
    [ -n "$_gm_path" ] || continue
    "$GM_TOUCH" "$GM_WORKTREE/$_gm_path" || return 1
  done <<EOF
$1
EOF
}

# gm_apply: apply GM_APPLIED_PATCH and touch its files. Sets GM_APPLIED first so a signal in
# between still reverts.
gm_apply() {
  GM_APPLIED=1
  gm_git apply -- "$GM_APPLIED_PATCH" || { GM_APPLIED=0; return 1; }
  gm_touch_files "$GM_APPLIED_FILES"
}

# gm_revert: revert GM_APPLIED_PATCH and touch its files; clears the flag when git succeeded.
gm_revert() {
  [ "$GM_APPLIED" = 1 ] || return 0
  gm_git apply -R -- "$GM_APPLIED_PATCH" || return 1
  GM_APPLIED=0
  gm_touch_files "$GM_APPLIED_FILES"
}

# gm_check_patches: git must accept every patch, and it may only edit tracked non-gate files.
# shellcheck disable=SC2034 # GM_M_FILES and GM_M_REQUIRED are read by gm_one_mutant in group-mutants-mutant.sh
gm_check_patches() {
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_patch=${GM_M_PATCH[$_gm_i]}
    _gm_id=${GM_M_ID[$_gm_i]}
    [ -f "$_gm_patch" ] || gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: $_gm_patch is not a file"
    case "$(cd "$(dirname "$_gm_patch")" && pwd -P)/" in
      "$GM_WORKTREE"/*) gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: the patch lies inside the worktree" ;;
    esac
    _gm_files=$(gm_py "$GM_PY_PATCH_FILES" "$GM_WORKTREE" "$_gm_patch" 2>"$GM_WORK/patch.err") ||
      gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: $(tr '\n' ' ' <"$GM_WORK/patch.err")"
    gm_git apply --check -- "$_gm_patch" 2>"$GM_WORK/patch.err" ||
      gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: git apply --check: $(tr '\n' ' ' <"$GM_WORK/patch.err")"
    _gm_req=$(gm_required_packages "$_gm_files") ||
      gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: a Cargo.toml above a patched file does not parse"
    GM_M_FILES[_gm_i]=$_gm_files
    GM_M_REQUIRED[_gm_i]=$_gm_req
    _gm_i=$((_gm_i + 1))
  done
}
# end of group-mutants-patches.sh
