#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Pure checks of tools/guards/keylint/run.sh (PS-796), sourced by run.sh and by selftest.sh. Each takes
# the text it judges as an argument, so the self-test can feed it planted bad input without a
# compiler. Every function returns non-zero and prints one reason on stderr when the input is bad.
#
# This file holds the stage list, the finish of a run, the clean-first rule, the scan of the shell scripts of tools/ and the listing of its
# own files (`keylint_files`); the checks
# themselves are in its parts, tools/guards/keylint/lib-*.sh (the size rule of code-style.md): lib-toolchain.sh (the pin, the
# nightly, the compiler, the components), lib-wiring.sh (what the text of run.sh must contain) and lib-verdicts.sh (the verdicts
# on planted crates and configurations and the driver runs). Each part is sourced by one literal line at the end of this file; a part
# that cannot be read makes `source lib.sh` fail (the callers refuse it), never a library with a check missing. The parts sit beside
# this file, not in a folder: the scan of the shell scripts of tools/ reads tools/guards/keylint/*.sh only. Each part is in canonical
# form (its code lines are the bash reprint of the part itself, which the self-test compares), so a part runs nothing when it is
# sourced. Sourced inside a function (`gs_keylint_select` of tools/dev/guards-select-keylint.sh does), the `declare` of a part makes its
# constants local to that function: that caller reads only KEYLINT_ALL_STAGES, which this file assigns.

# The folder of this file, for the python scanner below and for the parts.
KEYLINT_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The stages of run.sh, in the order they run.
KEYLINT_ALL_STAGES="selftest toolchain cargo-config build workspace release-clippy audit doctests currency"

# The stage list a run asked for must name only known stages and at least one: a typo that selects no
# stage would otherwise run nothing and report success.
keylint_stages_valid() {
  local requested=$1 name words=() known=1
  read -ra words <<< "$requested"
  if [ "${#words[@]}" -eq 0 ]; then
    echo "keylint: KEYLINT_STAGES names no stage (known: $KEYLINT_ALL_STAGES)" >&2
    return 1
  fi
  for name in "${words[@]}"; do
    case " $KEYLINT_ALL_STAGES " in
      *" $name "*) ;;
      *) echo "keylint: unknown stage '$name' in KEYLINT_STAGES (known: $KEYLINT_ALL_STAGES)" >&2; known=0 ;;
    esac
  done
  [ "$known" -eq 1 ]
}

# Prints, space-separated and in run order, the known stages a stage list does not select.
keylint_skipped_stages() {
  local requested=$1 name skipped=""
  for name in $KEYLINT_ALL_STAGES; do
    case " $requested " in *" $name "*) ;; *) skipped="${skipped:+$skipped }$name" ;; esac
  done
  printf '%s' "$skipped"
}

# The packages of a card run (KEYLINT_PACKAGES, card PS-1396, SL-HOLD-SPEED2 item 3): the workspace stage then checks
# `cargo check -p <package>...` instead of `--workspace`, so the run is never a pass of the lint. Prints the names
# sorted, once each, one line of words; fails on no name and on a word that is not a package name (it would become an
# option of cargo). The value that names no package (the empty text) is a refusal too, never the whole workspace: the
# gate does not set the variable at all.
keylint_packages_normalised() {
  local words=() name
  read -ra words <<< "$1"
  if [ "${#words[@]}" -eq 0 ]; then
    echo "keylint: KEYLINT_PACKAGES names no package (unset it for the whole workspace)" >&2
    return 1
  fi
  for name in "${words[@]}"; do
    if [[ ! $name =~ ^pigeon-[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
      echo "keylint: '$name' in KEYLINT_PACKAGES is not a package name (pigeon-<dir>)" >&2
      return 1
    fi
  done
  printf '%s\n' "${words[@]}" | LC_ALL=C sort -u | paste -sd ' ' -
}

# The last line of a run. A run that skipped stages, or that judged a package subset (`$2`, the normalised names,
# empty for the whole workspace), proves nothing about the rest, so it ends PARTIAL and fails: only a run of every
# stage over every package is a pass of the lint. When KEYLINT_RESULT names a file, the run writes into it the line
# `ran <stages, in run order>` first and, for a package subset, the line `packages <names>`: it is reached only after
# the last stage passed (run.sh stops at the first red stage), so an empty file means no pass. The card tier
# (tools/dev/guards-select.sh) reads it to tell a run it asked for from a run that stopped early; the exit status is
# the same with or without the file, so exit 3 is still never a pass.
keylint_finish() {
  local skipped=$1 packages=${2:-} name ran="" result_text
  if [ -n "${KEYLINT_RESULT:-}" ]; then
    for name in $KEYLINT_ALL_STAGES; do
      case " $skipped " in *" $name "*) ;; *) ran="${ran:+$ran }$name" ;; esac
    done
    result_text="ran $ran"
    [ -z "$packages" ] || result_text+=$'\npackages '"$packages"
    if ! printf '%s\n' "$result_text" > "$KEYLINT_RESULT"; then
      echo "keylint: cannot write the result line to KEYLINT_RESULT" >&2
      return 1
    fi
  fi
  if [ -n "$packages" ]; then
    echo "keylint: PARTIAL: the workspace stage judged only the packages $packages; the gate judges every package (a package subset run is not a pass of the lint)" >&2
  fi
  if [ -n "$skipped" ]; then
    echo "keylint: PARTIAL: the stages not run were: $skipped (a subset run is not a pass of the lint)" >&2
  fi
  if [ -n "$packages" ] || [ -n "$skipped" ]; then
    return 3
  fi
  echo "keylint: all stages passed"
}

# The clean-first rule of the build stage and the audit pass (PS-953, SL-HOLD-PS953 A2). Cargo decides that a
# unit is fresh from the mtime of its sources against the build time it recorded, so an edit with an old mtime
# (rsync -a, touch -d, a restored copy) leaves a stale green on a reused target volume. Every build or lint
# that writes into a reused target folder removes its own packages from it first.

# The names of the packages in the output of `cargo metadata --no-deps --format-version 1` (the compact
# form cargo prints: `"name":"<name>","version"` opens a package, a dependency entry has no version
# after its name), one per line. Fails when it finds none, or one that is not a plain package name (it
# would become an option of the clean).
keylint_member_names() {
  local names name
  names=$(printf '%s\n' "$1" | grep -o '"name":"[^"]*","version"' | sed 's/^"name":"//; s/","version"$//' || true)
  if [ -z "$names" ]; then
    echo "keylint: the cargo metadata names no package" >&2
    return 1
  fi
  for name in $names; do
    case $name in
      -* | *[!a-z0-9_-]*) echo "keylint: the package name '$name' is not a plain name" >&2; return 1 ;;
    esac
  done
  printf '%s\n' "$names"
}

# Writes the cache directory tag cargo itself writes into a target folder it creates: `cargo clean` refuses a
# folder without it, and the root of a docker volume has none. An existing tag is left alone.
keylint_tag_target() {
  mkdir -p "$1" || return 1
  [ -e "$1/CACHEDIR.TAG" ] || printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' > "$1/CACHEDIR.TAG"
}

# `keylint_clean_members <cargo function> <manifest> <target dir>`: `cargo clean --package` of every package of
# the workspace of <manifest> in <target dir>. It stops at the first refusal (a build after a failed clean
# would be a stale green) and returns 1; the cargo function is a parameter so the self-test can drive it.
keylint_clean_members() {
  local cargo_function=$1 manifest=$2 target_dir=$3 metadata names name
  metadata=$("$cargo_function" metadata --no-deps --format-version 1 --locked --manifest-path "$manifest") \
    || { echo "keylint: cargo metadata of $manifest failed" >&2; return 1; }
  names=$(keylint_member_names "$metadata") || return 1
  keylint_tag_target "$target_dir" || return 1
  for name in $names; do
    "$cargo_function" clean --locked --manifest-path "$manifest" --package "$name" --target-dir "$target_dir" \
      || { echo "keylint: cargo clean of $name in $target_dir failed" >&2; return 1; }
  done
}

# run.sh cleans first: the driver and helper build folder and the folder of the driver's own tests are cleaned
# (a refusal exits) before the line that compiles into them, and the audit pass tags its target root before the
# helper runs it (the helper cleans there, see support/src/audit.rs). Takes the text of run.sh.
keylint_build_cleans_first() {
  local text=$1 code problems=0 clean_held clean_test build_line test_line tag_line audit_line
  code=$(keylint_code_of "$text")
  # shellcheck disable=SC2016 # the patterns are literal run.sh text, `$` must not expand
  {
    clean_held=$(printf '%s\n' "$code" | grep -n '^  keylint_clean_members nightly_cargo "\$manifest" "\$target" || exit 1$' | head -n 1 | cut -d: -f1 || true)
    clean_test=$(printf '%s\n' "$code" | grep -n '^  keylint_clean_members nightly_cargo "\$manifest" "\$test_target" || exit 1$' | head -n 1 | cut -d: -f1 || true)
    build_line=$(printf '%s\n' "$code" | grep -n 'held_cargo build ' | head -n 1 | cut -d: -f1 || true)
    test_line=$(printf '%s\n' "$code" | grep -n 'nightly_cargo test ' | head -n 1 | cut -d: -f1 || true)
    tag_line=$(printf '%s\n' "$code" | grep -n '^  keylint_tag_target "\$stable_target" || exit 1$' | head -n 1 | cut -d: -f1 || true)
    audit_line=$(printf '%s\n' "$code" | grep -n '"\$helper" audit-pass ' | head -n 1 | cut -d: -f1 || true)
  }
  if [ -z "$clean_held" ] || [ -z "$build_line" ] || [ "$clean_held" -ge "$build_line" ]; then
    echo "keylint: run.sh does not clean the driver build folder before it builds into it" >&2
    problems=1
  fi
  if [ -z "$clean_test" ] || [ -z "$test_line" ] || [ "$clean_test" -ge "$test_line" ]; then
    echo "keylint: run.sh does not clean the test build folder before it tests into it" >&2
    problems=1
  fi
  if [ -z "$tag_line" ] || [ -z "$audit_line" ] || [ "$tag_line" -ge "$audit_line" ]; then
    echo "keylint: run.sh does not tag the target root before the audit pass" >&2
    problems=1
  fi
  [ "$problems" -eq 0 ]
}

# The shell scripts under tools/ run with `set -o pipefail`, and a reader that stops before the end of its input
# closes the pipe: the writer is killed by SIGPIPE, the pipeline status is the writer's, and a refusal reads a match
# as no match (PS-965). A writer of more than the pipe buffer (64 KiB) decides it by timing: 24 of 1500 runs in the
# dev image, and a planted shape passed a refusal about 1 run in 300. The silent harm is a refusal that lets a
# planted shape through, which a review reads as correct, so a scan keeps the shape out (holder B3 of SL-PS964,
# amended by SL-PS965 to a positive form rule). tools/guards/keylint/shell_pipes.py reads the scripts with a small
# shell lexer, so quotes, `$(...)`, here-documents and comments are read as the shell reads them, and holds two rules:
#
# 1. Every grep that stops at its first match (-q, --quiet, --silent, -l, -L, -m, --max-count, --files-with-matches,
#    --files-without-match) names its input: a file operand, a `<` redirect or a `<<<` here-string. Text in a variable
#    is read with a here-string, the output of a command with `grep <flags> >/dev/null`. No pipe is needed for the
#    rule to hold: a wrapper, a redirect before the flag, a loop or a function body cannot hide the shape.
# 2. A shell function defined under the scanned scripts that reads a pipe is on the list below, and each listed
#    function has a drain proof in the selftest (a writer of 1 MiB finishes at every early return of the function).
#    An unlisted function is refused; a listed function that is no longer piped into is refused (a stale row). A
#    function in the body of a group, loop, `if` or `case` after a pipe reads it too, unless the call has a `<`
#    redirect of its own.
# A text the scan cannot read to its end is a problem, never a pass: an unterminated quote or substitution, a
# nesting deeper than the limit, and a shell that reads its script from input (`bash <<EOF`, `bash -s`).

# The reviewed pipe readers (rule 2), each with its drain proof in selftest.sh: disk_guard_evaluate reads its input
# before any return (tools/dev/disk-guard.sh), disk_guard_free_kib starts with `cat`, keylint_config_offenders is one
# awk program that reads to the end.
KEYLINT_PIPE_READERS=(disk_guard_evaluate disk_guard_free_kib keylint_config_offenders)
# Defined in tools/studio, which is no part of a clean checkout (.gitignore): listed, and allowed to be absent.
KEYLINT_PIPE_READERS_OF_STUDIO=(has_path)

# The scripts the rules cover, one per line: tools/guards/keylint/*.sh and tools/dev/**/*.sh of the repository root
# $1, and tools/studio/*.sh when that folder is there. tools/studio is gitignored (a clean clone has none) and is a
# link to the one real folder in a card worktree: absent is accepted, a link that does not resolve or a folder
# without a script is refused. A missing keylint or dev folder, or one without a script, is refused too, so an empty
# list cannot pass.
keylint_quiet_grep_scripts() {
  local root=$1 found
  [ -d "$root/tools/guards/keylint" ] || { echo "keylint: no folder tools/guards/keylint under '$root'" >&2; return 1; }
  found=$(find -L "$root/tools/guards/keylint" -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
  [ -n "$found" ] || { echo "keylint: no shell script in tools/guards/keylint" >&2; return 1; }
  printf '%s\n' "$found"
  [ -d "$root/tools/dev" ] || { echo "keylint: no folder tools/dev under '$root'" >&2; return 1; }
  found=$(find -L "$root/tools/dev" -type f -name '*.sh' | LC_ALL=C sort)
  [ -n "$found" ] || { echo "keylint: no shell script in tools/dev" >&2; return 1; }
  printf '%s\n' "$found"
  if [ -L "$root/tools/studio" ] && [ ! -e "$root/tools/studio" ]; then
    echo "keylint: tools/studio is a link that does not resolve" >&2
    return 1
  fi
  if [ -d "$root/tools/studio" ]; then
    found=$(find -L "$root/tools/studio" -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
    [ -n "$found" ] || { echo "keylint: no shell script in tools/studio" >&2; return 1; }
    printf '%s\n' "$found"
  fi
}

# Scans the scripts of the repository root $1 (keylint_quiet_grep_scripts) with shell_pipes.py and fails, naming
# `file:line: reason: command`, on every problem it prints.
keylint_quiet_grep_scan() {
  local root=$1 scripts script problems arguments=() files=() name
  command -v python3 > /dev/null || { echo "keylint: python3 is not installed; the scan of tools/ needs it" >&2; return 1; }
  scripts=$(keylint_quiet_grep_scripts "$root") || return 1
  while IFS= read -r script; do files+=("$script"); done <<< "$scripts"
  for name in "${KEYLINT_PIPE_READERS[@]}"; do arguments+=(--allow "$name"); done
  for name in "${KEYLINT_PIPE_READERS_OF_STUDIO[@]}"; do arguments+=(--allow-absent "$name"); done
  problems=$(python3 -B -I "$KEYLINT_LIB_DIR/shell_pipes.py" "${arguments[@]}" "${files[@]}") || {
    echo "keylint: the scan of tools/ failed to run" >&2
    return 1
  }
  if [ -n "$problems" ]; then
    printf '%s\n' "${problems//"$root"\//}" >&2
    echo "keylint: a grep that stops at its first match must name its input (a file, < or <<<), and a function that reads a pipe must be reviewed: under pipefail the writer dies of SIGPIPE and a match reads as no match" >&2
    return 1
  fi
}

# `keylint_files <folder> <lib|run>`: the files that make up the library (lib.sh) or the run script (run.sh) in <folder>, one name per line:
# the script, then the parts its literal source lines name (`source "$KEYLINT_LIB_DIR/lib-x.sh" || return 1`, `source "$here/run-x.sh" || return 1`),
# in source order. The list is read from those lines, never from a glob, so a file that no line names is no part. It fails (naming the file) when the
# script cannot be read, a named part is missing or empty, or a part is named twice. The self-tests read and copy exactly these files.
keylint_files() {
  local folder=$1 kind=$2 names name seen=" "
  [ -r "$folder/$kind.sh" ] || { echo "keylint: cannot read $folder/$kind.sh" >&2; return 1; }
  # shellcheck disable=SC2016 # the sed programs are the literal text of a source line, `$` must not expand
  case $kind in
    lib) names=$(sed -n 's/^source "\$KEYLINT_LIB_DIR\/\(lib-[a-z0-9-]*\.sh\)" || return 1$/\1/p' "$folder/lib.sh") ;;
    run) names=$(sed -n 's/^source "\$here\/\(run-[a-z0-9-]*\.sh\)" || return 1$/\1/p' "$folder/run.sh") ;;
    *) echo "keylint: keylint_files takes lib or run, not '$kind'" >&2; return 1 ;;
  esac
  printf '%s.sh\n' "$kind"
  for name in $names; do
    case $seen in *" $name "*) echo "keylint: $kind.sh sources $name twice" >&2; return 1 ;; esac
    seen+="$name "
    [ -s "$folder/$name" ] || { echo "keylint: $kind.sh sources $name, which is missing or empty in $folder" >&2; return 1; }
    printf '%s\n' "$name"
  done
}

# `keylint_copy_files <from> <to> <lib|run>`: copies the files of `keylint_files` into the folder <to>, which must exist. Every sandbox of the
# self-tests copies the library and the run script with this one function, so no copy can miss a part.
keylint_copy_files() {
  local from=$1 to=$2 kind=$3 files file
  files=$(keylint_files "$from" "$kind") || return 1
  for file in $files; do
    cp "$from/$file" "$to/$file" || return 1
  done
}

# The parts, one literal line each (the self-test reads these lines to know every file of the library).
# shellcheck source=tools/guards/keylint/lib-toolchain.sh
source "$KEYLINT_LIB_DIR/lib-toolchain.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-wiring.sh
source "$KEYLINT_LIB_DIR/lib-wiring.sh" || return 1
# shellcheck source=tools/guards/keylint/lib-verdicts.sh
source "$KEYLINT_LIB_DIR/lib-verdicts.sh" || return 1
