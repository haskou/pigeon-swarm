#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the scan of the shell scripts of tools/ (tools/dev/shell-pipes.sh, shell_pipes.py, shell_lexer.py) with
# planted-bug controls: every plant of a broken-pipe shape must be flagged, every clean shape must pass, and the reviewed pipe readers
# keep their drain proofs. Run by the `shellcheck` recipe before the scan itself. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd "$here/../.." && pwd -P)
# shellcheck source=tools/dev/shell-pipes.sh
source "$here/shell-pipes.sh"
# The drain proofs run the reviewed reader `keylint_config_offenders` of the keylint library, and `keylint_function_code` extracts
# `has_path` from the maintainer script.
# shellcheck source=tools/guards/keylint/lib.sh
source "$repo_root/tools/guards/keylint/lib.sh"

failures=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]" >&2; failures=$((failures + 1)); fi
}
# Runs a function and prints OK or REFUSED; its own stderr stays visible to the reader as a comment.
verdict() { if "$@" 2>/dev/null; then printf OK; else printf REFUSED; fi; }
# reason_of <stderr text> <function> <args...>: OK, or REFUSED with the text on the function's own stderr
# (`verdict` hides stderr, and a refusal for another reason would pass a plain REFUSED).
reason_of() {
  local expected=$1 err status=0
  shift
  err=$("$@" 2>&1 >/dev/null) || status=$?
  if [ "$status" -eq 0 ]; then
    printf OK
  elif grep -qF -- "$expected" <<<"$err"; then
    printf 'REFUSED (%s)' "$expected"
  else
    printf 'REFUSED (another reason: %s)' "$err"
  fi
}
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/shell-pipes-selftest.XXXXXX")
trap 'rm -rf "$sandbox"' EXIT
# The premise of the scan: a deterministic control that a quiet grep kills the writer of a text of 1 MiB with the match first
# (no statistics: the writer cannot finish while the pipe holds 64 KiB, so under a quiet grep it always dies of SIGPIPE). The
# reason is in tools/dev/shell-pipes.sh. The long text is many short lines: the code paths read lines, and a function body can hold it.
long_tail=$(awk 'BEGIN { for (line = 0; line < 22000; line++) print "true # tail line of the long text, not a keylint row" }')
check "the long tail is at least 1 MiB" OK "$(verdict test "${#long_tail}" -ge 1048576)"
padded() { printf '%s\n%s\n' "$1" "$long_tail"; } # padded <text>: the text first, the long tail after it
match_first=$(padded 'match-first-line')
# pipe_statuses <grep flags>: "writer-failed" or "writer-ok", then the grep status, for a text of 1 MiB whose first
# line matches. A writer that loses its reader ends with 141 (SIGPIPE) or with 1 (bash 3.2: the builtin gets EPIPE).
pipe_statuses() {
  local writer grep_status
  set +e
  printf '%s\n' "$match_first" 2>/dev/null | grep "$@" 'match-first-line' > /dev/null
  set -- "${PIPESTATUS[@]}"
  writer=$1
  grep_status=$2
  if [ "$writer" -eq 0 ]; then printf 'writer-ok %s' "$grep_status"; else printf 'writer-failed %s' "$grep_status"; fi
}
check "the premise: a quiet grep that matches on the first line makes the writer of 1 MiB fail" "writer-failed 0" "$(pipe_statuses -q)"
check "the_drain_form_keeps_the_writer_alive: the grep without -q reads to the end" "writer-ok 0" "$(pipe_statuses)"

# The scan (rules 1 and 2 of shell-pipes.sh, shell_pipes.py). The plants are text, the scan reads them like a script.
plants=$sandbox/plants
mkdir -p "$plants"
scanner=$here/shell_pipes.py
scan_count() { # scan_count <script text> [scanner arguments]: how many problems the scan prints for the text
  local text=$1
  shift
  printf '%s\n' "$text" > "$plants/script.sh"
  python3 -B -I "$scanner" "$@" "$plants/script.sh" | wc -l | tr -d ' '
}
scan_verdict() { if [ "$(scan_count "$@")" -gt 0 ]; then printf FLAGGED; else printf CLEAN; fi; }
flagged() { check "$1 is flagged" FLAGGED "$(scan_verdict "$2")"; }
passes() { check "$1 is not flagged" CLEAN "$(scan_verdict "$2")"; }

# shellcheck disable=SC2016 # the plants are literal shell text, `$` must not expand
check_scan_plants() {
# Rule 1: a grep that stops at its first match names its input.
flagged "-q on a pipe" 'cat f | grep -q x'
flagged "-q with no pipe at all" 'grep -q x'
flagged "-Eq" 'cat f | grep -Eq x'
flagged "-q -F" 'cat f | grep -q -F x'
flagged "-qxF" 'cat f | grep -qxF x'
flagged "-sq" 'cat f | grep -sq x'
flagged "--quiet" 'cat f | grep --quiet x'
flagged "--silent" 'cat f | grep --silent x'
flagged "an abbreviated long option" 'cat f | grep --qui x'
flagged "-l" 'cat f | grep -l x'
flagged "-L" 'cat f | grep -L x'
flagged "--files-with-matches" 'cat f | grep --files-with-matches x'
flagged "-m1" 'cat f | grep -m1 x'
flagged "-m 1" 'cat f | grep -m 1 x'
flagged "--max-count=1" 'cat f | grep --max-count=1 x'
flagged "-nm1 in a cluster" 'cat f | grep -nm1 x'
flagged "a flag after the pattern" 'cat f | grep x -q'
flagged "a quoted flag" 'cat f | grep "-q" x'
flagged "a flag after a quoted pattern with a separator" "cat f | grep 'a;b' -q"
flagged "-ce pat -q" 'cat f | grep -ce pat -q'
flagged "-A 1 -q" 'cat f | grep -A 1 -q x'
flagged "--regexp=q -q" 'cat f | grep --regexp=q -q'
flagged "--regexp q -q" 'cat f | grep --regexp q -q'
flagged "-e pat with the pipe as the file (-)" 'cat f | grep -q -e x -'
flagged "- as the file operand" 'cat f | grep -q x -'
flagged "/dev/stdin as the file operand" 'cat f | grep -q x /dev/stdin'
flagged "egrep -q" 'cat f | egrep -q x'
flagged "fgrep -q" 'cat f | fgrep -q x'
flagged "command grep -q" 'cat f | command grep -q x'
flagged "/usr/bin/grep -q" 'cat f | /usr/bin/grep -q x'
flagged "a pipe with stderr and -q" 'cat f |& grep -q x'
flagged "a command in a variable" 'cat f | $GREP -q x'
flagged "LC_ALL=C grep -q" 'cat f | LC_ALL=C grep -q x'
flagged "env grep -q" 'cat f | env grep -q x'
flagged "env with an option and an assignment" 'cat f | env -i LC_ALL=C grep -q x'
flagged "env -u VAR grep -q" 'cat f | env -u VAR grep -q x'
flagged "command -p grep -q" 'cat f | command -p grep -q x'
flagged "exec grep -q" 'cat f | exec grep -q x'
flagged "timeout 5 grep -q" 'cat f | timeout 5 grep -q x'
flagged "stdbuf -oL grep -q" 'cat f | stdbuf -oL grep -q x'
flagged "nice -n 5 grep -q" 'cat f | nice -n 5 grep -q x'
flagged "time -p grep -q" 'cat f | time -p grep -q x'
flagged "a grep in a subshell" 'cat f | (grep -q x)'
flagged "a grep in a group" 'cat f | { grep -q x; }'
flagged "a group that reads a line first" 'cat f | { read -r head; grep -q x; }'
flagged "a negated grep" 'cat f | ! grep -q x'
flagged "an if consumer" 'cat f | if grep -q x; then echo y; fi'
flagged "a while consumer" 'cat f | while read -r line; do grep -q x; done'
flagged "a redirect before the flag" 'cat f | grep >/dev/null -q x'
flagged "a stderr redirect before the flag" 'cat f | grep 2>/dev/null -q x'
flagged "a stderr redirect after the pattern" 'cat f | grep -q x 2>&1'
flagged "bash -c" "cat f | bash -c 'grep -q x'"
flagged "eval" "cat f | eval 'grep -q x'"
flagged "a grep on the line after a trailing pipe" $'cat f |\n  grep -q x'
flagged "a comment after a trailing pipe" $'cat f | # why\n  grep -q x'
flagged "a blank line after a trailing pipe" $'cat f |\n\n  grep -q x'
flagged "a comment line after a trailing pipe" $'cat f |\n  # why\n  grep -q x'
flagged "a grep after a backslash continuation" $'cat f \\\n  | grep -q x'
flagged "-q on the line after a continued grep" $'cat f | grep \\\n  -q x'
flagged "a quoted # before the pipe" 'echo "#"; cat f | grep -q x'
flagged "a pipe inside a command substitution in double quotes" 'echo "$(cat f | grep -q x)"'
flagged "a pipe inside a command substitution" 'value=$(cat f | grep -q x)'
flagged "a pipe inside a backquoted text" 'echo `cat f | grep -q x`'
flagged "a pipe inside a test" '[[ $(grep -n . f | grep -m1 -E x | cut -d: -f1) -gt 1 ]]'
flagged "-q after a command substitution word" 'cat f | grep $(pattern) -q'
flagged "-q after a parameter expansion word" 'cat f | grep ${pattern:-a} -q'
flagged "-q after a backquoted word" 'cat f | grep `pattern` -q'
flagged "a quiet grep in a function body" $'has_x() { grep -q x; }\nhas_x'
flagged "a function wrapper over grep -q" $'quiet() { grep -q "$@"; }\ncat f | quiet x'
flagged "a function wrapper over grep -q, not piped into" 'quiet() { grep -q "$@"; }'
passes "a function wrapper over grep -q that names its file" 'quiet() { grep -q "$1" "$2"; }'
flagged "-q after an or-list" 'a || cat f | grep -q x'
flagged "flock lock grep -q (a wrapper no list names)" 'cat f | flock /tmp/lock grep -q x'
flagged "ionice -c3 grep -q" 'cat f | ionice -c3 grep -q x'
flagged "setsid grep -q" 'cat f | setsid grep -q x'
flagged "an unknown wrapper with an option and an argument" 'cat f | wrapper --opt value grep -q x'
flagged "flock lock bash -c with a grep -q inside" "cat f | flock /tmp/lock bash -c 'grep -q x'"
passes "flock lock grep -q with a file" 'flock /tmp/lock grep -q x file'
passes "command -v bash" 'command -v bash > /dev/null'
passes "flock lock bash -c with a named input" "flock /tmp/lock bash -c 'grep -q x file'"
# A text the scan cannot read to its end is a problem, never a pass.
flagged "an unterminated single quote" $'echo \'oops\ncat f | grep x'
flagged "an unterminated double quote" $'echo "oops\ncat f | grep x'
flagged "an unterminated ANSI-C quote" $'echo $\'oops\ncat f | grep x'
flagged "an unterminated command substitution" $'v=$(echo oops\ncat f | grep x'
flagged "an unterminated process substitution" $'cat <(echo oops\ncat f | grep x'
flagged "an unterminated backquote" $'v=`echo oops\ncat f | grep x'
flagged "an unterminated parameter expansion" $'v=${x:-oops\ncat f | grep x'
flagged "an unterminated single quote inside a substitution" $'v=$(echo \'oops)\ncat f | grep x'
flagged "a here-document without its delimiter" $'cat <<EOF\nbody\ncat f | grep x'
flagged "a here-document opened on the last line" 'cat <<EOF'
flagged "substitutions nested deeper than the limit" 'v=$(a $(b $(c $(d $(e true)))))'
passes "substitutions nested to the limit" 'v=$(a $(b $(c $(d true))))'
nested_script=true
for _ in 1 2 3 4 5 6; do nested_script="bash -c $(printf '%q' "$nested_script")"; done
flagged "bash -c texts nested deeper than the limit" "$nested_script"
nested_script=true
for _ in 1 2; do nested_script="bash -c $(printf '%q' "$nested_script")"; done
passes "bash -c texts nested twice" "$nested_script"
flagged "a bash -c text with an unterminated quote" "bash -c 'echo \"oops'"
# A shell that reads its script from input is not scanned, so it is refused.
flagged "a here-document fed to bash" $'bash <<EOF\ncat f | grep -q x\nEOF'
flagged "a quoted here-document fed to bash -s" $'bash -s <<\'EOF\'\ncat f | grep -q x\nEOF'
flagged "a here-document fed to sh" $'sh <<EOF\ntrue\nEOF'
flagged "a here-string fed to bash" 'bash <<<"$script"'
flagged "a pipe into bash" 'cat f | bash'
flagged "bash -s with arguments" 'cat f | bash -s -- a b'
flagged "bash -o pipefail -s" 'cat f | bash -o pipefail -s'
passes "bash with a script file" 'bash tools/x.sh a b'
passes "bash -o pipefail with a script file" 'bash -o pipefail tools/x.sh'
passes "bash -eu -c with a text" "bash -eu -c 'true'"
passes "bash -- with a script file" 'bash -- tools/x.sh'
passes "an or-list with a file" 'cat f || grep -q x file'
passes "a here-string" 'grep -q x <<<"$text"'
passes "a file redirect" 'grep -q x < file'
passes "a process substitution as the input" 'grep -q x < <(cmd)'
passes "a process substitution as the file" 'grep -q x <(cmd)'
passes "a file operand" 'grep -q x file'
passes "-e with a file" 'grep -q -e x file'
passes "-q after -- with a file" 'grep -q -- x file'
passes "-A 1 -q with a file" 'grep -A 1 -q x file'
passes "-m 1 with a file" 'grep -m 1 x file'
passes "a quiet grep with a variable file" 'grep -q "$pattern" "$file"'
passes "a grep that drains" 'cat f | grep -c x'
passes "a grep that drains to /dev/null" 'cat f | grep -E x >/dev/null'
passes "grep -vn" 'cat f | grep -vn x'
passes "a full-line comment" '# cat f | grep -q x'
passes "a pipe inside a trailing comment" 'echo x # cat f | grep -q x'
passes "-eq (the pattern q)" 'cat f | grep -eq'
passes "--file=" 'cat f | grep --file=patterns'
passes "a pattern after --" 'cat f | grep -- -q'
passes "a shape inside a double-quoted string" 'echo "cat f | grep -q x"'
passes "a shape inside a single-quoted string" "echo 'cat f | grep -q x'"
passes "a shape inside a here-document" $'cat <<EOF\ncat f | grep -q x\nEOF'
passes "a shape inside an indented here-document" $'cat <<-EOF\n\tcat f | grep -q x\n\tEOF'
passes "arithmetic with a pipe character" 'echo $((1 | 2))'
passes "a case pattern with a pipe" $'case x in a|b) grep -q x f;; esac'
passes "command -v grep" 'command -v grep > /dev/null'
flagged "xargs grep -q without a file (the positive form: the first word that is grep starts it)" 'cat f | xargs grep -q x'
passes "xargs grep -q with a file" 'cat f | xargs grep -q x file'
passes "which grep" 'which grep'
passes "echo grep" 'echo grep'
passes "LC_ALL=C sort" 'cat f | LC_ALL=C sort -u'
passes "grep -c in a test" '[ $(cat f | grep -c x) -eq 0 ]'
passes "a here-string after a continued line" $'grep -q \\\n  x <<<"$text"'

# Rule 2: a function that reads a pipe is reviewed. `scan_count text --allow name` is the reviewed list of the text.
reader_def=$'reader() {\n  text=$(cat)\n}\n'
flagged "an unreviewed function that reads a pipe" "${reader_def}cat f | reader"
flagged "an unreviewed function with the keyword" $'function reader {\n  text=$(cat)\n}\ncat f | reader'
flagged "an unreviewed function with the brace on the next line" $'reader()\n{\n  text=$(cat)\n}\ncat f | reader'
flagged "an unreviewed one-line function" $'reader() { [ x ] && return 0; cat; }\ncat f | reader'
flagged "an unreviewed function that returns before it reads" $'reader() {\n  return 0\n  text=$(cat)\n}\ncat f | reader'
flagged "an unreviewed function that reads with cat -" $'reader() {\n  text=$(cat -)\n}\ncat f | reader'
flagged "an unreviewed function that reads /dev/stdin" $'reader() {\n  text=$(cat /dev/stdin)\n}\ncat f | reader'
flagged "an unreviewed function that reads with read" $'reader() {\n  read -r line\n}\ncat f | reader'
flagged "an unreviewed function that reads with awk" $'reader() {\n  awk 1\n}\ncat f | reader'
flagged "an unreviewed function in a group after a pipe" "${reader_def}cat f | { reader; }"
flagged "an unreviewed function in a subshell after a pipe" "${reader_def}cat f | (reader)"
flagged "an unreviewed function after a pipe in a command substitution" "${reader_def}"'value=$(cat f | reader)'
flagged "an unreviewed function after a continued pipe" "${reader_def}"$'cat f |\n  reader'
check "a reviewed function that is piped into is accepted" CLEAN "$(if [ "$(scan_count "${reader_def}cat f | reader" --allow reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
check "a stale reviewed row (never piped into) is refused" FLAGGED "$(if [ "$(scan_count "$reader_def" --allow reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
check "a reviewed row of a function that is not defined is refused" FLAGGED "$(if [ "$(scan_count 'cat f | other' --allow reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
check "a row allowed to be absent may be undefined" CLEAN "$(if [ "$(scan_count 'true' --allow-absent reader)" -eq 0 ]; then printf CLEAN; else printf FLAGGED; fi)"
passes "a function that is defined and not piped into" "$reader_def"
flagged "an unreviewed function in an if body after a pipe" "${reader_def}"$'cat f | if true; then reader; fi'
flagged "an unreviewed function in a case arm after a pipe" "${reader_def}"$'cat f | case x in x) reader ;; esac'
flagged "an unreviewed function in the second case arm after a pipe" "${reader_def}"$'cat f | case x in y) : ;; x) reader ;; esac'
flagged "an unreviewed function behind time" "${reader_def}"$'cat f | time reader'
flagged "an unreviewed function behind time -p" "${reader_def}"$'cat f | time -p reader'
flagged "an unreviewed function behind a negation" "${reader_def}"$'cat f | ! reader'
flagged "an unreviewed function in a while body after a pipe" "${reader_def}"$'cat f | while read -r line; do reader; done'
flagged "an unreviewed function in a for body after a pipe" "${reader_def}"$'cat f | for x in 1; do reader; done'
flagged "an unreviewed function in an until body after a pipe" "${reader_def}"$'cat f | until false; do reader; done'
flagged "an unreviewed function in a case inside an if after a pipe" "${reader_def}"$'cat f | if true; then case x in x) reader ;; esac; fi'
flagged "an unreviewed function after a case in a group after a pipe" "${reader_def}"$'cat f | { case x in x) : ;; esac; reader; }'
flagged "an unreviewed function after a nested if in a group after a pipe" "${reader_def}"$'cat f | { if true; then :; fi; reader; }'
flagged "an unreviewed function with grep as its argument" "${reader_def}"'cat f | reader grep -q x file'
passes "a function with an input of its own in a loop body after a pipe" "${reader_def}"'cat f | while read -r line; do reader "$line" </dev/null; done'
passes "a function with a here-string in a loop body after a pipe" "${reader_def}"'cat f | while read -r line; do reader <<<"$line"; done'
passes "a function after a case that closed, in a group after a pipe" "${reader_def}"$'cat f | { case x in x) : ;; esac; }\nreader'
passes "a function after an if that closed" "${reader_def}"$'cat f | if true; then :; fi\nreader'
passes "a function named in a case pattern" "${reader_def}"$'case x in a | reader) :;; esac'
passes "a function called after an or-list" "${reader_def}"'cat f || reader'

}
check_scan_plants

# Drain proofs of the reviewed list (rule 2): a writer of 1 MiB must finish at every early return of the function.
# shellcheck source=tools/dev/disk-guard.sh
source "$here/disk-guard.sh"
writer_status() { # writer_status <function> <args...>: "writer-ok" or "writer-failed" for 1 MiB piped into the function
  local writer
  set +e
  printf '%s\n' "$long_tail" | "$@" > /dev/null 2>&1
  writer=${PIPESTATUS[0]}
  if [ "$writer" -eq 0 ]; then printf 'writer-ok'; else printf 'writer-failed'; fi
}
planted_early_reader() { return 0; }
check "the drain proof catches a function that returns before it reads (control)" "writer-failed" "$(writer_status planted_early_reader)"
studio_has_path=
if [ -f "$here/../studio/worktree.sh" ]; then
  studio_has_path=$(keylint_function_code "$(cat "$here/../studio/worktree.sh")" has_path)
  eval "$studio_has_path"
fi
drain_proof() { # drain_proof <reviewed function>: the writer status at each early return, or a missing proof
  case $1 in
    disk_guard_evaluate) printf '%s %s %s' "$(writer_status disk_guard_evaluate 0 volume)" "$(writer_status disk_guard_evaluate abc volume)" "$(writer_status disk_guard_evaluate 10 volume)" ;;
    disk_guard_free_kib) printf '%s' "$(writer_status disk_guard_free_kib)" ;;
    keylint_config_offenders) printf '%s' "$(writer_status keylint_config_offenders)" ;;
    has_path) if [ -n "$studio_has_path" ]; then printf '%s' "$(writer_status has_path some/path)"; else printf 'writer-ok'; fi ;;
    *) printf 'no drain proof for %s' "$1" ;;
  esac
}
proof_verdict() { # proof_verdict <proof text>: OK when no writer failed and the proof exists
  case $1 in
    *writer-failed* | 'no drain proof'*) printf '%s' "$1" ;;
    *) printf OK ;;
  esac
}
for reader in "${SHELL_PIPE_READERS[@]}" "${SHELL_PIPE_READERS_OF_STUDIO[@]}"; do
  check "the drain proof of the reviewed pipe reader $reader" OK "$(proof_verdict "$(drain_proof "$reader")")"
done
check "a reviewed pipe reader without a drain proof is refused" "no drain proof for unproven" "$(proof_verdict "$(drain_proof unproven)")"

# shell_pipes_scan over planted trees of the same layout as the repository (tools/studio is no part of a
# clean checkout: it is gitignored).
tree=$sandbox/tree
make_tree() { # make_tree: tools/guards/keylint and tools/dev, one clean script each, and the three reviewed readers
  rm -rf "$tree"
  mkdir -p "$tree/tools/guards/keylint" "$tree/tools/dev"
  printf 'true\n' > "$tree/tools/guards/keylint/a.sh"
  printf 'true\n' > "$tree/tools/dev/b.sh"
  printf '%s\n' 'disk_guard_evaluate() { cat; }' 'disk_guard_free_kib() { cat; }' 'keylint_config_offenders() { cat; }' \
    'cat f | disk_guard_evaluate' 'cat f | disk_guard_free_kib' 'cat f | keylint_config_offenders' > "$tree/tools/dev/readers.sh"
}
make_tree
check "a clean tree without tools/studio (a clean checkout) is accepted" OK "$(verdict shell_pipes_scan "$tree")"
mkdir -p "$tree/tools/studio"
printf 'true\n' > "$tree/tools/studio/c.sh"
check "a clean tree with tools/studio is accepted" OK "$(verdict shell_pipes_scan "$tree")"
rm "$tree/tools/studio/c.sh"
check "a_tools_studio_folder_without_a_script is refused" "REFUSED (no shell script in tools/studio)" "$(reason_of 'no shell script in tools/studio' shell_pipes_scan "$tree")"
rm -rf "$tree/tools/studio"
ln -s "$sandbox/no-such-studio" "$tree/tools/studio"
check "a_tools_studio_link_that_does_not_resolve is refused" "REFUSED (does not resolve)" "$(reason_of 'does not resolve' shell_pipes_scan "$tree")"
rm "$tree/tools/studio"
printf '%s\n' 'cat f | grep -q x' > "$tree/tools/guards/keylint/a.sh"
check "a_planted_pipe_in_keylint is refused and named" "REFUSED (tools/guards/keylint/a.sh:1:)" "$(reason_of 'tools/guards/keylint/a.sh:1:' shell_pipes_scan "$tree")"
make_tree
mkdir -p "$tree/tools/dev/nested/deeper"
printf 'true\n%s\n' 'cat f | grep -l x' > "$tree/tools/dev/nested/deeper/d.sh"
check "a_planted_pipe_in_a_nested_tools_dev_folder is refused and named" "REFUSED (tools/dev/nested/deeper/d.sh:2:)" "$(reason_of 'tools/dev/nested/deeper/d.sh:2:' shell_pipes_scan "$tree")"
make_tree
mkdir -p "$sandbox/studio-real"
printf '%s\n' 'cat f | grep -m1 x' > "$sandbox/studio-real/linked.sh"
ln -s "$sandbox/studio-real" "$tree/tools/studio"
check "a_planted_pipe_behind_the_tools_studio_link is refused and named" "REFUSED (tools/studio/linked.sh:1:)" "$(reason_of 'tools/studio/linked.sh:1:' shell_pipes_scan "$tree")"
make_tree
printf '%s\n' 'reader() { cat; }' 'cat f | reader' > "$tree/tools/dev/unlisted.sh"
check "an_unlisted_pipe_reader is refused and named" "REFUSED (tools/dev/unlisted.sh:2:)" "$(reason_of 'tools/dev/unlisted.sh:2:' shell_pipes_scan "$tree")"
make_tree
rm "$tree/tools/dev/readers.sh"
check "a_stale_reviewed_row is refused" "REFUSED (is not defined under the scanned scripts)" "$(reason_of 'is not defined under the scanned scripts' shell_pipes_scan "$tree")"
check "a root without folders is refused" "REFUSED (no folder tools/guards/keylint)" "$(reason_of 'no folder tools/guards/keylint' shell_pipes_scan "$sandbox/no-such-root")"
make_tree
rm "$tree/tools/dev/b.sh" "$tree/tools/dev/readers.sh"
check "a_folder_without_a_script is refused: an empty list scans nothing" "REFUSED (no shell script in tools/dev)" "$(reason_of 'no shell script in tools/dev' shell_pipes_scan "$tree")"
scripts_listed=$(shell_pipes_scripts "$repo_root")
for script in tools/guards/keylint/lib.sh tools/guards/keylint/lib-merge.sh tools/guards/keylint/lib-stages.sh tools/dev/clippy-conf-dir-selftest.sh tools/dev/wasm/image.sh; do
  check "the scan reads $script" 1 "$(grep -cxF -- "$repo_root/$script" <<<"$scripts_listed" || true)"
done
if [ -d "$repo_root/tools/studio" ]; then
  check "the scan reads tools/studio/worktree.sh when the folder is there" 1 "$(grep -cxF -- "$repo_root/tools/studio/worktree.sh" <<<"$scripts_listed" || true)"
fi

if [ "$failures" -ne 0 ]; then echo "shell pipes selftest: $failures failure(s)" >&2; exit 1; fi
echo "shell pipes selftest: all checks passed"
