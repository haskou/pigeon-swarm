#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The scan of the shell scripts of tools/ for the broken-pipe shapes (a reader that stops early under `pipefail`). The `shellcheck`
# recipe of the justfile runs its self-test (tools/dev/shell-pipes-selftest.sh) and then this script. Sourced, it defines the scan
# and the reviewed lists; run, it scans the repository root and fails on any problem it prints.
# Run: `bash tools/dev/shell-pipes.sh` through ./dev (python3 is in the image), or `./dev just shellcheck`.

# The folder of this file, where shell_pipes.py and shell_lexer.py are.
SHELL_PIPES_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The shell scripts under tools/ run with `set -o pipefail`, and a reader that stops before the end of its input
# closes the pipe: the writer is killed by SIGPIPE, the pipeline status is the writer's, and a refusal reads a match
# as no match. A writer of more than the pipe buffer (64 KiB) decides it by timing: 24 of 1500 runs in the
# dev image, and a planted shape passed a refusal about 1 run in 300. The silent harm is a refusal that lets a
# planted shape through, which a review reads as correct, so a scan keeps the shape out (a positive form
# rule). tools/dev/shell_pipes.py reads the scripts with a small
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

# The reviewed pipe readers (rule 2), each with its drain proof in tools/dev/shell-pipes-selftest.sh: disk_guard_evaluate reads its input
# before any return (tools/dev/disk-guard.sh), disk_guard_free_kib starts with `cat`, keylint_config_offenders is one
# awk program that reads to the end.
SHELL_PIPE_READERS=(disk_guard_evaluate disk_guard_free_kib keylint_config_offenders)
# Defined in tools/studio, which is no part of a clean checkout (.gitignore): listed, and allowed to be absent.
SHELL_PIPE_READERS_OF_STUDIO=(has_path)

# The scripts the rules cover, one per line: tools/guards/keylint/*.sh and tools/dev/**/*.sh of the repository root
# $1, and tools/studio/*.sh when that folder is there. tools/studio is gitignored (a clean clone has none) and is a
# link to the one real folder in a card worktree: absent is accepted, a link that does not resolve or a folder
# without a script is refused. A missing keylint or dev folder, or one without a script, is refused too, so an empty
# list cannot pass.
shell_pipes_scripts() {
  local root=$1 found
  [ -d "$root/tools/guards/keylint" ] || { echo "shell pipes: no folder tools/guards/keylint under '$root'" >&2; return 1; }
  found=$(find -L "$root/tools/guards/keylint" -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
  [ -n "$found" ] || { echo "shell pipes: no shell script in tools/guards/keylint" >&2; return 1; }
  printf '%s\n' "$found"
  [ -d "$root/tools/dev" ] || { echo "shell pipes: no folder tools/dev under '$root'" >&2; return 1; }
  found=$(find -L "$root/tools/dev" -type f -name '*.sh' | LC_ALL=C sort)
  [ -n "$found" ] || { echo "shell pipes: no shell script in tools/dev" >&2; return 1; }
  printf '%s\n' "$found"
  if [ -L "$root/tools/studio" ] && [ ! -e "$root/tools/studio" ]; then
    echo "shell pipes: tools/studio is a link that does not resolve" >&2
    return 1
  fi
  if [ -d "$root/tools/studio" ]; then
    found=$(find -L "$root/tools/studio" -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
    [ -n "$found" ] || { echo "shell pipes: no shell script in tools/studio" >&2; return 1; }
    printf '%s\n' "$found"
  fi
}

# Scans the scripts of the repository root $1 (shell_pipes_scripts) with shell_pipes.py and fails, naming
# `file:line: reason: command`, on every problem it prints.
shell_pipes_scan() {
  local root=$1 scripts script problems arguments=() files=() name
  command -v python3 > /dev/null || { echo "shell pipes: python3 is not installed; the scan of tools/ needs it" >&2; return 1; }
  scripts=$(shell_pipes_scripts "$root") || return 1
  while IFS= read -r script; do files+=("$script"); done <<< "$scripts"
  for name in "${SHELL_PIPE_READERS[@]}"; do arguments+=(--allow "$name"); done
  for name in "${SHELL_PIPE_READERS_OF_STUDIO[@]}"; do arguments+=(--allow-absent "$name"); done
  problems=$(python3 -B -I "$SHELL_PIPES_DIR/shell_pipes.py" "${arguments[@]}" "${files[@]}") || {
    echo "shell pipes: the scan of tools/ failed to run" >&2
    return 1
  }
  if [ -n "$problems" ]; then
    printf '%s\n' "${problems//"$root"\//}" >&2
    echo "shell pipes: a grep that stops at its first match must name its input (a file, < or <<<), and a function that reads a pipe must be reviewed: under pipefail the writer dies of SIGPIPE and a match reads as no match" >&2
    return 1
  fi
}


if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  set -euo pipefail
  shell_pipes_scan "$(cd "$SHELL_PIPES_DIR/../.." && pwd -P)"
  echo "shell pipes: no grep stops early without a named input and no unreviewed function reads a pipe under tools/"
fi
