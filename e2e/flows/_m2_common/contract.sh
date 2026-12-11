# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The contract of the red M2 flow tests (e2e/README.md, "M2 red tests"). Sourced
# by the red.sh of every red directory and by selftest.sh; functions only. POSIX
# sh only.
#
# Justification (no standard tool does this): no standard tool classifies the
# last line of a run as a named red point or checks that a binary offers a
# command, and these files follow the pattern the repository already has
# (sourced shell functions, a docker-free selftest, a planted-bug control).
#
# Exit codes of a red.sh are those of every runner of e2e/flows:
#   0  the flow passed (the directory must then lose its underscore),
#   1  a named assertion failed: the last line on standard error is
#      `RED <flow> <assertion-id>: <message>` (m2_red),
#   2  a setup, build, image or usage problem (the caller's `die`): never red.
# A run counts as red only when m2_is_red accepts its exit code and last line.
#
# The caller defines `die`. m2_assert_cli_has and m2_assert_node_has also need
# F01_CLI_IMAGE and F01_NODE_IMAGE (e2e/flows/f01_create_identity/flow.sh).

# m2_is_red <exit code> <last line>: 0 when the run is red at a named point:
# exit code 1 exactly, and a last line of the shape `RED <flow> <id>: <message>`
# with a flow of letters, digits and underscores, an id of letters, digits,
# underscores and hyphens, and a message that does not start with a blank. Exit
# 2 (setup), exit 0 (passed), an empty id and a line without the RED shape (a
# bare usage error) are not red. The one definition of the shape: m2_red checks
# its own line with it.
m2_is_red() {
  case "${1:-}" in 1) ;; *) return 1 ;; esac
  m2ir_line=${2:-}
  case "$m2ir_line" in
    *"
"*) return 1 ;;
  esac
  printf '%s\n' "$m2ir_line" | LC_ALL=C grep -E -q '^RED [A-Za-z0-9_]+ [A-Za-z0-9_-]+: [^ ].*$'
}

# m2_red <flow> <assertion-id> <message>: the named red point. Prints the last
# line `RED <flow> <assertion-id>: <message>` on standard error and exits 1. A
# call that would print a line m2_is_red refuses (an empty id, an empty message,
# a missing argument) is a usage problem: it exits 2 and prints no RED line.
m2_red() {
  if [ "$#" -ne 3 ]; then echo "m2_red: usage: m2_red <flow> <assertion-id> <message>" >&2; exit 2; fi
  m2r_line=$(printf 'RED %s %s: %s' "$1" "$2" "$3")
  if ! m2_is_red 1 "$m2r_line"; then
    echo "m2_red: not a usable red point (flow '$1', id '$2'): the flow, the id and the message must be non-empty and well-formed" >&2
    exit 2
  fi
  printf '%s\n' "$m2r_line" >&2
  exit 1
}

# m2_surface_has <help text> <word>: 0 when <word> occurs in the text as a whole
# word. A letter, digit, underscore or hyphen next to it makes it part of a
# longer word (`send` is not in `resend` or `send-card`; `--peer` is whole in
# `--peer <PEER>`). An empty text or an empty word never matches.
m2_surface_has() {
  [ -n "${1:-}" ] || return 1
  [ -n "${2:-}" ] || return 1
  printf '%s\n' "$1" | M2_WORD=$2 LC_ALL=C awk '
    BEGIN { word = ENVIRON["M2_WORD"]; size = length(word); found = 0 }
    {
      rest = $0; offset = 0
      while ((at = index(rest, word)) > 0) {
        before = (offset + at == 1) ? "" : substr($0, offset + at - 1, 1)
        after = substr($0, offset + at + size, 1)
        if (before !~ /[A-Za-z0-9_-]/ && after !~ /[A-Za-z0-9_-]/) { found = 1; exit }
        offset += at
        rest = substr($0, offset + 1)
      }
    }
    END { exit !found }'
}

# m2_help_text <image>: the `--help` of the binary of an image, run with no
# network and nothing writable. Exit 1 when docker fails (reason on stderr).
m2_help_text() {
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 64 --memory 128m "$1" --help
}

# m2_assert_surface <label> <image> <flow> <name> <message>: the --help of the
# image lists <name> as a whole word, or the run is red at SURFACE-<name> with
# the flow's own message. A help that cannot be read, and an empty name or a
# bare `--`, are setup problems (die), never red.
m2_assert_surface() {
  case "$4" in ""|"--") die "$3: the surface check names no command or option ('$4')" ;; esac
  m2as_help=$(m2_help_text "$2") || die "$3: cannot read the --help of the $1 image $2 (reason above)"
  if m2_surface_has "$m2as_help" "$4"; then return 0; fi
  m2as_message=${5:-"the $1 has no '$4' yet"}
  m2_red "$3" "SURFACE-${4#--}" "$m2as_message"
}

# m2_assert_cli_has <flow> <command> [message]: the real `pigeon-cli` of
# $F01_CLI_IMAGE lists <command>, or the run is red at SURFACE-<command>.
m2_assert_cli_has() {
  m2_assert_surface cli "$F01_CLI_IMAGE" "$1" "$2" "${3:-}"
}

# m2_assert_node_has <flow> <option or subcommand> [message]: the real
# `pigeon-node` of $F01_NODE_IMAGE lists it (an option such as `--peer`, or a
# subcommand such as `health`), or the run is red at SURFACE-<name>.
m2_assert_node_has() {
  m2_assert_surface node "$F01_NODE_IMAGE" "$1" "$2" "${3:-}"
}

# The four checks of the flows directory below take it as an argument and
# return 0 (holds), 1 (violated, each offender on standard error) or 2 (the
# argument is no directory).

# m2_nr1_check <flows dir>: no <flows dir>/_*/run.sh exists. The e2e host step
# runs every e2e/flows/*/run.sh by glob, underscore directories included, so a
# red runner named run.sh would turn every run of that step red.
m2_nr1_check() {
  m2n1_dir=${1:-}
  if [ ! -d "$m2n1_dir" ]; then echo "m2_nr1_check: '$m2n1_dir' is not a directory" >&2; return 2; fi
  m2n1_bad=0
  for m2n1_file in "$m2n1_dir"/_*/run.sh; do
    if [ ! -e "$m2n1_file" ] && [ ! -L "$m2n1_file" ]; then continue; fi
    echo "NR1: $m2n1_file: a red directory is run by red.sh, never run.sh (the e2e host step would run it)" >&2
    m2n1_bad=1
  done
  return "$m2n1_bad"
}

# m2_nr2_check <flows dir>: no red.sh in a directory whose name does not start
# with an underscore. A directory that turned green drops the underscore and
# renames red.sh to run.sh in the same change.
m2_nr2_check() {
  m2n2_dir=${1:-}
  if [ ! -d "$m2n2_dir" ]; then echo "m2_nr2_check: '$m2n2_dir' is not a directory" >&2; return 2; fi
  m2n2_bad=0
  for m2n2_file in "$m2n2_dir"/*/red.sh; do
    if [ ! -e "$m2n2_file" ] && [ ! -L "$m2n2_file" ]; then continue; fi
    m2n2_name=${m2n2_file#"$m2n2_dir"/}
    case "$m2n2_name" in _*) continue ;; esac
    echo "NR2: $m2n2_file: a directory without an underscore must hold run.sh, not red.sh" >&2
    m2n2_bad=1
  done
  return "$m2n2_bad"
}

# m2_dr1_check <flows dir>: every <flows dir>/_f*/selftest.sh is run, and one
# that exits non-zero fails the check. These are the docker-free dry cases of
# the assertion functions of each red directory.
m2_dr1_check() {
  m2d1_dir=${1:-}
  if [ ! -d "$m2d1_dir" ]; then echo "m2_dr1_check: '$m2d1_dir' is not a directory" >&2; return 2; fi
  m2d1_bad=0
  for m2d1_file in "$m2d1_dir"/_f*/selftest.sh; do
    if [ ! -e "$m2d1_file" ]; then continue; fi
    if ! "$m2d1_file" >&2; then
      echo "DR1: $m2d1_file failed: its dry cases do not hold" >&2
      m2d1_bad=1
    fi
  done
  return "$m2d1_bad"
}

# m2_dr2_check <flows dir>: every <flows dir>/_f* directory holds a selftest.sh.
m2_dr2_check() {
  m2d2_dir=${1:-}
  if [ ! -d "$m2d2_dir" ]; then echo "m2_dr2_check: '$m2d2_dir' is not a directory" >&2; return 2; fi
  m2d2_bad=0
  for m2d2_path in "$m2d2_dir"/_f*/; do
    if [ ! -d "$m2d2_path" ]; then continue; fi
    if [ -e "${m2d2_path}selftest.sh" ]; then continue; fi
    echo "DR2: $m2d2_path holds no selftest.sh: its assertion functions have no dry cases" >&2
    m2d2_bad=1
  done
  return "$m2d2_bad"
}

# m2_check_flows_dir <flows dir>: NR1, NR2, DR2 and DR1 on the directory, all
# of them run so every offender is listed. Returns 1 when any failed.
m2_check_flows_dir() {
  m2cf_bad=0
  m2_nr1_check "$1" || m2cf_bad=1
  m2_nr2_check "$1" || m2cf_bad=1
  m2_dr2_check "$1" || m2cf_bad=1
  m2_dr1_check "$1" || m2cf_bad=1
  return "$m2cf_bad"
}
