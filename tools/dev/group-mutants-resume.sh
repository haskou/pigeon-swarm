#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: the resume record, the facts it binds and the check of the run
# directory a resume reads. Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the
# helpers every part uses (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner
# starts on the macOS host. What a resume skips, tier and rows, is in group-mutants-skip.sh.
#
# Why: a run that stopped after a green card tier (a disk stop, a signal) made the next run repeat
# a tier of 15 to 25 minutes, and every KILLED row. `--resume <run dir>` skips the stage or the row
# that a finished run proved, and nothing else. The skip is safe only because of how it is decided:
#   - Every run writes <run dir>/resume-record.txt: whole lines of a fixed format, and only digests
#     (never an environment value). The facts of a run are one line `tree=.. main=.. base=.. crates=..
#     extras=.. volume=.. runner=.. image=.. env=..` (see gm_facts).
#   - The NEW run builds the complete line it would trust from its own facts and from the hashes of
#     the files in the named old run directory (the tier logs, the killer run logs and exit codes),
#     then asks whether that exact line is in the old record (grep -qxF: the whole line, no parsing,
#     so a truncated line, a line with extra text or a changed byte never matches).
#   - A fact that cannot be computed makes the run skip nothing, and its tier and row lines say
#     `facts-invalid` instead of the facts: they can never match, but the newer-run scan sees the run (a
#     red tier of such a run on the same tree outdates the older record).
#   - A skipped row is also classified again: the old log and its exit code go through the current
#     classifier with the current killers, and every repeat must give KILLED. The verdict word of
#     the old line is never trusted alone.
#   - flows, reuse, the patch checks, the environment preflight, the per-patch disk check and
#     `ci-crate-review` are never skipped, and no other switch than `--resume` turns a skip on.
# The record has no signature: it is a plain file in the scratch folder like report.txt. The binds
# above, the checks of the source directory (gm_resume_open) and the newer-run rule are what a hand
# edit would have to get past.

# gm_hex_is <length> <value>: 0 when the value is exactly that many lowercase hex characters.
gm_hex_is() {
  case "$2" in
    '' | *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#2}" = "$1" ]
}

# gm_sha256_text <text>: the sha256 of the text exactly as given (no newline added).
gm_sha256_text() {
  printf '%s' "$1" >"$GM_WORK/text-to-hash" || return 1
  gm_sha256_file "$GM_WORK/text-to-hash"
}

# gm_write_failed <message>: a file of the run directory (the record, a carried log, a row folder)
# could not be written. The run stops with a named exit: a verdict or a skip that has no line and no log
# in the run directory is evidence that is not there, and a full scratch disk is the case that makes it
# likely (the one this card is about).
gm_write_failed() { gm_die "$GM_EX_WRITE_FAILED" WRITE-FAILED "$*"; }

# gm_record_line <text>: one whole line to the record of this run (a single printf).
gm_record_line() {
  printf '%s\n' "$1" >>"$GM_RECORD" || gm_write_failed "the resume record $GM_RECORD could not be written"
}

# gm_facts_field: the facts of this run, or the word facts-invalid when a fact could not be computed. A
# line with that word is written all the same, so that the newer-run scan of a later resume sees the run
# and its result; no lookup ever builds it (gm_tier_skippable and gm_row_skippable need valid facts), so it
# never matches and never allows a skip.
gm_facts_field() {
  if [ -n "$GM_FACTS" ]; then printf '%s' "$GM_FACTS"; else printf 'facts-invalid'; fi
}

# gm_record_has <line>: 0 when the record of the run named by --resume holds exactly this line.
gm_record_has() {
  grep -qxF -- "$1" "$GM_RESUME_DIR/resume-record.txt"
}

# gm_record_open: the record of this run starts with its worktree and its tree hash, which the
# newer-run rule of a later resume reads.
gm_record_open() {
  GM_RECORD=$GM_RUN_DIR/resume-record.txt
  printf 'resume-record 1\nworktree %s\ntree %s\n' "$GM_WORKTREE" "$GM_H_START" >"$GM_RECORD" ||
    gm_write_failed "the resume record $GM_RECORD could not be written"
}

# --- the facts --------------------------------------------------------------------------------

# gm_runner_digest: sha256 over the sorted `name sha256` lines of every file of the runner (the
# self-copy when the runner started it): the runner itself, the library, every part and the disk guard.
gm_runner_digest() {
  _gm_rd_text=''
  # shellcheck disable=SC2153 # GM_PARTS is the list of group-mutants-lib.sh
  for _gm_rd_name in group-mutants.sh group-mutants-lib.sh "${GM_PARTS[@]}" disk-guard.sh; do
    _gm_rd_sha=$(gm_sha256_file "$GM_LIB_DIR/$_gm_rd_name" 2>/dev/null) || return 1
    _gm_rd_text="$_gm_rd_text$_gm_rd_name $_gm_rd_sha
"
  done
  gm_sha256_text "$(printf '%s' "$_gm_rd_text" | LC_ALL=C sort)"
}

# gm_image_digest: sha256 over the image ids of the dev image and of the key-type lint image of the
# tag that `./dev @image` names. The lint image keeps its tag when its base is rebuilt, so the id,
# not the tag, is what is bound (the wasm image keys on the base id, so it follows).
gm_image_digest() {
  _gm_im_dev=$("$GM_DEV" @image 2>/dev/null </dev/null) || return 1
  case "$_gm_im_dev" in
    '' | *[!A-Za-z0-9._:/-]*) return 1 ;;
    *:*) ;;
    *) return 1 ;;
  esac
  _gm_im_lint=${KEYLINT_IMAGE_REPO:-pigeon-ps796-nightly}:${_gm_im_dev#*:}
  _gm_im_text=''
  for _gm_im_ref in "$_gm_im_dev" "$_gm_im_lint"; do
    _gm_im_id=$("$GM_DOCKER" image inspect --format '{{.Id}}' "$_gm_im_ref" 2>/dev/null) || return 1
    gm_hex_is 64 "${_gm_im_id#sha256:}" || return 1
    [ "${_gm_im_id%%:*}" = sha256 ] || return 1
    _gm_im_text="$_gm_im_text$_gm_im_ref $_gm_im_id
"
  done
  gm_sha256_text "$_gm_im_text"
}

# gm_facts: sets GM_FACTS to the one line every record line carries, or to '' (and says which fact
# failed) when any fact is missing, of the wrong length or not lowercase hex: such a run skips
# nothing (its lines say facts-invalid, gm_facts_field). Digests of the plan are over the parser output, never raw words.
gm_facts() {
  GM_FACTS=''
  _gm_f_main=$(gm_git rev-parse --verify refs/heads/main 2>/dev/null) || _gm_f_main=''
  _gm_f_base=$(gm_git merge-base HEAD refs/heads/main 2>/dev/null) || _gm_f_base=''
  _gm_f_crates=$(gm_sha256_text "$(awk -F'\t' '$1 == "crates"' "$GM_WORK/plan")") || _gm_f_crates=''
  _gm_f_extras=$(gm_sha256_text "$(awk -F'\t' '$1 == "extra"' "$GM_WORK/plan")") || _gm_f_extras=''
  _gm_f_runner=$(gm_runner_digest) || _gm_f_runner=''
  _gm_f_image=$(gm_image_digest) || _gm_f_image=''
  _gm_f_env=$(gm_py "$GM_PY_ENV_DIGEST") || _gm_f_env=''
  gm_hex_is 64 "$GM_H_START" || { gm_report "facts-invalid tree: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  gm_hex_is 40 "$_gm_f_main" || { gm_report "facts-invalid main: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  gm_hex_is 40 "$_gm_f_base" || { gm_report "facts-invalid base: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  gm_hex_is 64 "$_gm_f_crates" || { gm_report "facts-invalid crates: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  gm_hex_is 64 "$_gm_f_extras" || { gm_report "facts-invalid extras: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  case "$GM_VOLUME" in
    '' | *[!a-z0-9_.-]*) gm_report "facts-invalid volume: nothing is skipped and the lines of this run say facts-invalid"; return 0 ;;
  esac
  gm_hex_is 64 "$_gm_f_runner" || { gm_report "facts-invalid runner: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  gm_hex_is 64 "$_gm_f_image" || { gm_report "facts-invalid image: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  gm_hex_is 64 "$_gm_f_env" || { gm_report "facts-invalid env: nothing is skipped and the lines of this run say facts-invalid"; return 0; }
  GM_FACTS="tree=$GM_H_START"
  # base is a function of the tree (its HEAD) and main, so it adds no separate protection: it is
  # recorded as evidence, on the line of main.
  GM_FACTS="$GM_FACTS main=$_gm_f_main base=$_gm_f_base"
  GM_FACTS="$GM_FACTS crates=$_gm_f_crates"
  GM_FACTS="$GM_FACTS extras=$_gm_f_extras"
  GM_FACTS="$GM_FACTS volume=$GM_VOLUME"
  GM_FACTS="$GM_FACTS runner=$_gm_f_runner"
  GM_FACTS="$GM_FACTS image=$_gm_f_image"
  GM_FACTS="$GM_FACTS env=$_gm_f_env"
  gm_record_line "facts $GM_FACTS"
}

# --- the resume source ------------------------------------------------------------------------

gm_resume_refuse() { gm_die "$GM_EX_RESUME_REFUSED" RESUME-REFUSED "$*"; }

# gm_resume_name_ok <name>: 0 for group-mutants-<8 digits>T<6 digits>Z-<process id>.
gm_resume_name_ok() {
  case "$1" in
    group-mutants-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-[0-9]*) ;;
    *) return 1 ;;
  esac
  case "${1##*-}" in
    '' | *[!0-9]*) return 1 ;;
  esac
}

# gm_resume_stamp <name>: the 14 digits of the start time in a run directory name.
gm_resume_stamp() {
  _gm_st=${1#group-mutants-}
  _gm_st=${_gm_st%%Z-*}
  printf '%s%s\n' "${_gm_st%T*}" "${_gm_st#*T}"
}

# gm_resume_check_dir <path>: the named directory is a real directory of this caller, named like a
# run directory, directly in the outdir of the manifest, not the current run, outside the worktree
# and free of links. Sets GM_RESUME_DIR and GM_RESUME_NAME. Any failure is exit 94.
gm_resume_check_dir() {
  _gm_rc_path=$1
  while :; do
    case "$_gm_rc_path" in
      */) _gm_rc_path=${_gm_rc_path%/} ;;
      *) break ;;
    esac
  done
  [ -n "$_gm_rc_path" ] || gm_resume_refuse "no run directory is named"
  if [ -L "$_gm_rc_path" ]; then gm_resume_refuse "$_gm_rc_path is a link"; fi
  [ -d "$_gm_rc_path" ] || gm_resume_refuse "$_gm_rc_path is not a directory"
  [ -O "$_gm_rc_path" ] || gm_resume_refuse "$_gm_rc_path is not owned by the caller"
  _gm_rc_name=${_gm_rc_path##*/}
  gm_resume_name_ok "$_gm_rc_name" || gm_resume_refuse "$_gm_rc_name is not named like a run directory"
  _gm_rc_parent=$(cd "$(dirname "$_gm_rc_path")" 2>/dev/null && pwd -P) || gm_resume_refuse "the parent of $_gm_rc_path cannot be read"
  [ "$_gm_rc_parent" = "$GM_OUTDIR" ] || gm_resume_refuse "$_gm_rc_path is not directly in the outdir $GM_OUTDIR"
  case "$_gm_rc_parent/" in
    "$GM_WORKTREE"/*) gm_resume_refuse "$_gm_rc_path is inside the worktree" ;;
  esac
  [ "$_gm_rc_name" != "${GM_RUN_DIR##*/}" ] || gm_resume_refuse "$_gm_rc_name is the current run"
  if [ -n "$(find "$_gm_rc_parent/$_gm_rc_name" -type l -print 2>/dev/null | head -n 1)" ]; then
    gm_resume_refuse "$_gm_rc_name holds a link"
  fi
  GM_RESUME_NAME=$_gm_rc_name
  GM_RESUME_DIR=$_gm_rc_parent/$_gm_rc_name
}

# gm_resume_newer_run: a run of the same worktree and the same tree hash that started at or after the
# named one and holds a tier or a row line makes the named record stale (the ps-992 flake: the later
# run was red on the hash the earlier one had green). Only names in the outdir are read, no link is
# followed; the same second counts as newer.
gm_resume_newer_run() {
  _gm_nr_named=$(gm_resume_stamp "$GM_RESUME_NAME")
  for _gm_nr_dir in "$GM_OUTDIR"/group-mutants-*; do
    [ -d "$_gm_nr_dir" ] && [ ! -L "$_gm_nr_dir" ] || continue
    _gm_nr_name=${_gm_nr_dir##*/}
    gm_resume_name_ok "$_gm_nr_name" || continue
    [ "$_gm_nr_name" != "$GM_RESUME_NAME" ] && [ "$_gm_nr_name" != "${GM_RUN_DIR##*/}" ] || continue
    [ "$(gm_resume_stamp "$_gm_nr_name")" -ge "$_gm_nr_named" ] || continue
    _gm_nr_rec=$_gm_nr_dir/resume-record.txt
    [ -f "$_gm_nr_rec" ] && [ ! -L "$_gm_nr_rec" ] || continue
    if grep -qxF "worktree $GM_WORKTREE" "$_gm_nr_rec" && grep -qxF "tree $GM_H_START" "$_gm_nr_rec" &&
      grep -qE '^(tier|row) ' "$_gm_nr_rec"; then
      gm_resume_refuse "$_gm_nr_name is a newer run of this tree with a record: resume from it, not from $GM_RESUME_NAME"
    fi
  done
}

# gm_resume_open <path>: every check on the run directory named by --resume, before any stage.
gm_resume_open() {
  gm_resume_check_dir "$1"
  _gm_ro_rec=$GM_RESUME_DIR/resume-record.txt
  { [ -f "$_gm_ro_rec" ] && [ ! -L "$_gm_ro_rec" ]; } ||
    gm_resume_refuse "$GM_RESUME_NAME has no resume record (a run of an older runner cannot be resumed)"
  grep -qxF 'resume-record 1' "$_gm_ro_rec" || gm_resume_refuse "$GM_RESUME_NAME: the resume record is not of this format"
  grep -qxF "worktree $GM_WORKTREE" "$_gm_ro_rec" || gm_resume_refuse "$GM_RESUME_NAME is the run of another worktree"
  gm_resume_newer_run
  gm_report "resume-from $GM_RESUME_DIR record-sha256 $(gm_sha256_file "$_gm_ro_rec")"
}

# gm_snapshot_file <source> <destination>: a copy of a file of the old run into the private work
# folder, which is what is hashed and carried on. 0 copied, 1 absent; a link is exit 94.
gm_snapshot_file() {
  if [ -L "$1" ]; then gm_resume_refuse "$1 is a link"; fi
  [ -f "$1" ] || return 1
  cp -- "$1" "$2"
}
# end of group-mutants-resume.sh
