# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Pure functions of the skeleton e2e flow (PS-016): the canary scan and the
# parsers of the flow. Sourced by run.sh and by selftest.sh; nothing here talks
# to Docker, so selftest.sh proves with fixed inputs that each one fails on the
# silent-pass cases (and checks-buggy.sh plants a bug in each).
#
# A canary is a secret the test plants on purpose (the message payload, the
# recovery seeds): after the flow it must be in none of the places the
# product promises never to hold it (a node's disk, any container log, the
# captured traffic). The scan is only worth something if it demonstrably FINDS
# a planted copy, so run.sh runs it against a planted leak first.
# POSIX sh only (the harness runs on macOS and in busybox/dash).

# The shortest canary accepted. A short pattern matches by accident (false
# alarms) and an empty one matches every line.
CANARY_MIN_BYTES=16

# canary_variants <secret>: prints, one per line, every spelling of the secret a
# leak could take: the raw bytes, lower- and upper-case hex, the Rust Debug
# renderings of the bytes (`{:?}` decimal list, `{:x?}` hex list), and base64 at each
# of the three alignments a base64 encoder can put the secret at inside a longer
# stream (the characters that depend on neighbouring bytes are cut off, so a
# match stays a match whatever surrounds it). Exit 2 when the secret is
# shorter than CANARY_MIN_BYTES or holds a newline (one pattern per line).
canary_variants() {
  cv_secret=${1:-}
  if [ "${#cv_secret}" -lt "$CANARY_MIN_BYTES" ]; then
    echo "canary_variants: a canary has at least $CANARY_MIN_BYTES bytes" >&2
    return 2
  fi
  case "$cv_secret" in
    *"
"*) echo "canary_variants: a canary holds no newline" >&2; return 2 ;;
  esac
  printf '%s\n' "$cv_secret"
  cv_hex=$(printf '%s' "$cv_secret" | od -An -v -tx1 | tr -d ' \n')
  printf '%s\n' "$cv_hex"
  printf '%s\n' "$cv_hex" | tr 'a-f' 'A-F'
  # Rust `{:?}` and `{:x?}` of a byte buffer: the elements joined by ", " in
  # decimal and in unpadded lower-case hex (the brackets are not part of the
  # pattern, so a match inside a longer list is a match). `{:#?}` puts one
  # element per line and cannot be found by a line-oriented scan of this kind.
  cv_decimals=$(printf '%s' "$cv_secret" | od -An -v -tu1 | tr -s ' \n' '\n' | grep -v '^$')
  printf '%s\n' "$cv_decimals" | paste -s -d, - | sed 's/,/, /g'
  printf '%s\n' "$cv_decimals" | awk '{ printf "%s%x", (NR > 1 ? ", " : ""), $1 } END { printf "\n" }'
  # k leading filler bytes put the secret at alignment k; the first 0/2/3
  # characters carry filler bits and are dropped, and so are the "=" padding and
  # the last character when the secret does not end on a 3-byte boundary.
  for cv_k in 0 1 2; do
    case $cv_k in
      0) cv_pad=""; cv_skip=0 ;;
      1) cv_pad="x"; cv_skip=2 ;;
      2) cv_pad="xx"; cv_skip=3 ;;
    esac
    cv_b64=$(printf '%s%s' "$cv_pad" "$cv_secret" | base64 | tr -d '\n=')
    cv_total=$(( ${#cv_secret} + cv_k ))
    cv_len=${#cv_b64}
    if [ $(( cv_total % 3 )) -ne 0 ]; then cv_len=$(( cv_len - 1 )); fi
    printf '%s\n' "$cv_b64" | cut -c "$(( cv_skip + 1 ))-$cv_len"
  done
}

# canary_scan <patterns file> <path>...: looks for any pattern (fixed strings,
# one per line) in every file under the given files and directories, binary
# files included.
#   exit 0  no hit anywhere
#   exit 1  at least one hit; the names of the files that hold one go to stdout
#   exit 2  nothing was proven: no paths, a path that does not exist, a
#           patterns file that is missing, empty or holds a line shorter than
#           CANARY_MIN_BYTES (an empty line would match everything), or grep
#           itself failed
canary_scan() {
  cs_patterns=${1:-}
  [ $# -ge 2 ] || { echo "canary_scan: no paths to scan" >&2; return 2; }
  shift
  [ -s "$cs_patterns" ] || { echo "canary_scan: patterns file '$cs_patterns' is missing or empty" >&2; return 2; }
  cs_short=$(awk -v min="$CANARY_MIN_BYTES" 'length($0) < min { print NR ": " length($0) " bytes" }' "$cs_patterns")
  if [ -n "$cs_short" ]; then
    echo "canary_scan: pattern line(s) shorter than $CANARY_MIN_BYTES bytes: $(printf '%s' "$cs_short" | tr '\n' ' ')" >&2
    return 2
  fi
  for cs_path in "$@"; do
    [ -e "$cs_path" ] || { echo "canary_scan: '$cs_path' does not exist" >&2; return 2; }
  done
  cs_rc=0
  cs_hits=$(grep -r -a -l -F -f "$cs_patterns" -- "$@") || cs_rc=$?
  case $cs_rc in
    0) printf '%s\n' "$cs_hits"; return 1 ;;
    1) return 0 ;;
    *) echo "canary_scan: grep failed with exit code $cs_rc" >&2; return 2 ;;
  esac
}

# canary_patterns_file <out file> <secret>...: writes the variants of every
# secret to <out file>. Exit 2 when there is no secret or one is refused.
canary_patterns_file() {
  cp_out=${1:-}
  [ -n "$cp_out" ] || { echo "canary_patterns_file: no output file" >&2; return 2; }
  [ $# -ge 2 ] || { echo "canary_patterns_file: no secrets" >&2; return 2; }
  shift
  : >"$cp_out"
  for cp_secret in "$@"; do
    cp_rc=0
    cp_lines=$(canary_variants "$cp_secret") || cp_rc=$?
    [ "$cp_rc" -eq 0 ] || return "$cp_rc"
    printf '%s\n' "$cp_lines" >>"$cp_out"
  done
}

# node_listen_addr <node stdout> <port>: the first address the node printed on
# a `LISTEN <multiaddr>` line that a peer on the swarm network can dial: TCP on
# <port>, with a /p2p/ suffix, not loopback. Prints it; exit 1 when there is
# none (a QUIC line, a loopback line, another port and a missing suffix do not
# count).
node_listen_addr() {
  nl_port=${2:-}
  case "$nl_port" in ""|*[!0-9]*) return 1 ;; esac
  nl_addr=$(printf '%s\n' "${1:-}" | awk -v port="$nl_port" '
    $1 == "LISTEN" && NF == 2 &&
    $2 ~ ("^/ip4/[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+/tcp/" port "/p2p/[A-Za-z0-9]+$") &&
    $2 !~ "^/ip4/127\\." { print $2; exit }')
  [ -n "$nl_addr" ] || return 1
  printf '%s\n' "$nl_addr"
}

# ck_payload_match_ok <receiver stdout>: the receiver said, on a line of its
# own, that the decrypted payload equals the expected one. A mismatch, a
# lookalike line and empty output all fail.
ck_payload_match_ok() {
  printf '%s\n' "${1:-}" | grep -x -q -F 'payload matches'
}

# ck_profile_files_ok <directory> <profile name>: a copy of a CLI profile volume
# holds the two files of a profile (PS-392), each with content: the SQLCipher
# database `<name>` and the key file `<name>.rootkey`. A scan of a volume that
# came back empty proves nothing, so the flow asserts this before it trusts the
# canary scan of the profile files. The name is one file name and nothing else:
# an empty name, "." or ".." and any name with a path separator are refused,
# with a message on stderr, before the directory is looked at (so a name can
# never reach outside the collected profile copy). A missing directory, or a
# missing or empty file, fails too.
ck_profile_files_ok() {
  pf_dir=${1:-}
  pf_name=${2:-}
  case "$pf_name" in
    "")
      echo "ck_profile_files_ok: no profile name" >&2
      return 1
      ;;
    "."|"..")
      echo "ck_profile_files_ok: '$pf_name' is not a profile file name (refused before reading the directory)" >&2
      return 1
      ;;
    */*)
      echo "ck_profile_files_ok: '$pf_name' holds a path separator (refused before reading the directory)" >&2
      return 1
      ;;
  esac
  [ -d "$pf_dir" ] || return 1
  [ -s "$pf_dir/$pf_name" ] && [ -s "$pf_dir/$pf_name.rootkey" ]
}
