# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F04 (and F05): the pure, docker-free functions of the flows (card PS-023).
# Sourced by the run.sh of both flows and by selftest.sh; functions only. They read
# what the CLI, the profile files and the oracle of the Secret Service sidecar
# write; the parsers of F01 (f01_seed, f01_account_id, f01_asked_group, f01_answer)
# are used as they are. POSIX sh and awk only.
#
# What they read:
#   locator file   `<profile>.locator-10`: version 1, kind 0x10, then the payload
#                  `pigeon-swarm-t1:` and the 144 lower-case hex digits of the item
#                  name, which is the `account` attribute of the item
#                  (crates/platform/src/keystore/secret_service/locator.rs)
#   key file       `<profile>.rootkey`: the file version byte, the wrap version
#                  byte, then the kind byte of the wrap (0x10 T1, 0x20 T2)
#                  (crates/store/src/key_files.rs, ADR 0008 section 2.8)
#   oracle         tools/dev/secret-service/control.py: `count` prints a number,
#                  `search <account>` prints `unlocked <path>` or `locked <path>`
#                  lines, `read <path>` prints the 32-byte value as 64 hex digits

# The prefix of the locator payload and the length of the name after it.
F04_LOCATOR_PREFIX='pigeon-swarm-t1:'
F04_NAME_HEX_LENGTH=144

# f04_locator_name <locator file>: the item name the locator holds. Exit 1 unless
# the file is a locator of kind 0x10 whose payload is the prefix and exactly one
# name, and nothing else.
f04_locator_name() {
  [ -f "$1" ] || return 1
  fl4_head=$(od -An -v -tx1 -N2 "$1" | tr -d ' \n') || return 1
  [ "$fl4_head" = 0110 ] || return 1
  fl4_payload=$(tail -c +3 "$1") || return 1
  case "$fl4_payload" in
    "$F04_LOCATOR_PREFIX"*) ;;
    *) return 1 ;;
  esac
  fl4_name=${fl4_payload#"$F04_LOCATOR_PREFIX"}
  [ "${#fl4_name}" -eq "$F04_NAME_HEX_LENGTH" ] || return 1
  case "$fl4_name" in *[!0-9a-f]*) return 1 ;; esac
  printf '%s\n' "$fl4_name"
}

# f04_key_file_kind <key file>: the kind byte of the wrap as two hex digits
# (`10` or `20`). The key file is the file version (1 byte) and then the wrap, whose
# bytes are format version, mode, factor kind, flags (crates/crypto/src/local_protection/format.rs),
# so the kind is the byte at offset 3. Exit 1 for a file too short to have one.
f04_key_file_kind() {
  [ -f "$1" ] || return 1
  fk4_kind=$(od -An -v -tx1 -j3 -N1 "$1" | tr -d ' \n') || return 1
  [ "${#fk4_kind}" -eq 2 ] || return 1
  printf '%s\n' "$fk4_kind"
}

# f04_single_number <text>: the text is one line holding one number. Prints it.
f04_single_number() {
  fn4_text=${1:-}
  case "$fn4_text" in
    ""|*[!0-9]*) return 1 ;;
  esac
  printf '%s\n' "$fn4_text"
}

# f04_item_path <`search` output>: the object path of the one unlocked item.
# Exit 1 for no item, for two, for a locked one and for any other line.
f04_item_path() {
  fi4_lines=$(printf '%s\n' "${1:-}" | awk '
    NF == 0 { next }
    $1 == "unlocked" && NF == 2 && $2 ~ /^\/org\/freedesktop\/secrets\/collection\/[a-z]+\/[0-9]+$/ { print $2; next }
    { print "!" }')
  case "$fi4_lines" in
    ""|"!"*|*"
"*) return 1 ;;
  esac
  printf '%s\n' "$fi4_lines"
}

# f04_item_value <`read` output>: the value as 64 lower-case hex digits. Exit 1
# for anything else, an all-zero value included (a store that answered nothing).
f04_item_value() {
  fv4_value=${1:-}
  [ "${#fv4_value}" -eq 64 ] || return 1
  case "$fv4_value" in *[!0-9a-f]*) return 1 ;; esac
  [ "$fv4_value" != 0000000000000000000000000000000000000000000000000000000000000000 ] || return 1
  printf '%s\n' "$fv4_value"
}

# f04_other_value <hex value>: a 64-digit value that differs from it (a wrong
# factor for the same item).
f04_other_value() {
  fo4_value=${1:-}
  [ "${#fo4_value}" -eq 64 ] || return 1
  case "$fo4_value" in *[!0-9a-f]*) return 1 ;; esac
  fo4_first=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
  fo4_second=a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5
  if [ "$fo4_value" = "$fo4_first" ]; then printf '%s\n' "$fo4_second"; else printf '%s\n' "$fo4_first"; fi
}

# f04_raw_bytes <hex value>: prints the raw bytes of a value of 64 lower-case hex
# digits, NUL and newline included, so a control can plant them as they are. Exit
# 1 for anything else. Write the output to a file: a command substitution drops NUL.
f04_raw_bytes() {
  rb4_hex=${1:-}
  [ "${#rb4_hex}" -eq 64 ] || return 1
  case "$rb4_hex" in *[!0-9a-f]*) return 1 ;; esac
  rb4_format=""
  while [ -n "$rb4_hex" ]; do
    rb4_pair=${rb4_hex%"${rb4_hex#??}"}
    rb4_hex=${rb4_hex#??}
    rb4_format="$rb4_format$(printf '\\0%03o' "$((0x$rb4_pair))")"
  done
  printf '%b' "$rb4_format"
}

# f04_raw_scan <hex value> <path>...: looks for the raw bytes of the value, all 32
# of them whatever they are (NUL and newline included, which a line-oriented
# pattern file cannot hold), in every file under the given files and directories.
# A file is read as a stream of hex digits and the value's own hex digits are
# searched in it. It is a byte-aligned search up to a match that starts on the
# second digit of a byte, which only adds a hit that no real leak needs.
#   exit 0  no hit anywhere
#   exit 1  a hit; the names of the files that hold one go to stdout
#   exit 2  nothing was proven: the value is not 64 lower-case hex digits, there
#           is no path, or a path does not exist
f04_raw_scan() {
  rs4_hex=${1:-}
  [ "${#rs4_hex}" -eq 64 ] || { echo "f04_raw_scan: the value is not 64 hex digits" >&2; return 2; }
  case "$rs4_hex" in *[!0-9a-f]*) echo "f04_raw_scan: the value is not lower-case hex" >&2; return 2 ;; esac
  shift
  [ $# -ge 1 ] || { echo "f04_raw_scan: no paths to scan" >&2; return 2; }
  for rs4_path in "$@"; do
    [ -e "$rs4_path" ] || { echo "f04_raw_scan: '$rs4_path' does not exist" >&2; return 2; }
  done
  rs4_list=$(mktemp "${TMPDIR:-/tmp}/f04-raw-scan.XXXXXX") || { echo "f04_raw_scan: mktemp failed" >&2; return 2; }
  rs4_hit=0
  for rs4_path in "$@"; do
    find "$rs4_path" -type f >"$rs4_list" || { rm -f "$rs4_list"; echo "f04_raw_scan: cannot list '$rs4_path'" >&2; return 2; }
    while IFS= read -r rs4_file; do
      if od -An -v -tx1 "$rs4_file" | tr -d ' \n' | grep -q -F -- "$rs4_hex"; then
        printf '%s\n' "$rs4_file"
        rs4_hit=1
      fi
    done <"$rs4_list"
  done
  rm -f "$rs4_list"
  return "$rs4_hit"
}

# f04_anonymous_mounts <mount lines>: the mount lines with the name of an
# anonymous volume (docker names it with 64 hex digits) written as `anonymous`.
# The CLI image declares `VOLUME /share` (e2e/cli/Dockerfile), so every run has
# one anonymous volume there; a named volume keeps its name.
f04_anonymous_mounts() {
  printf '%s\n' "${1:-}" | sed 's/^volume [0-9a-f]\{64\} /volume anonymous /'
}

# f04_isolation_problem <pid mode> <ipc mode> <actual mounts> <expected mounts>:
# the verdict on one CLI run's container (ruling SL-ASK-PS023). Exit 0 when its pid
# mode is empty (its own namespace) and its ipc mode is empty or `private`, and
# its mounts are the expected ones, line for line in any order. Otherwise prints
# the reason and exits 1. The mounts are `type name destination writable` lines.
f04_isolation_problem() {
  ip4_pid=${1:-}; ip4_ipc=${2:-}; ip4_actual=${3:-}; ip4_expected=${4:-}
  if [ -n "$ip4_pid" ]; then echo "its pid mode is '$ip4_pid', not its own namespace"; return 1; fi
  case "$ip4_ipc" in ""|private) ;; *) echo "its ipc mode is '$ip4_ipc', not private"; return 1 ;; esac
  if [ -z "$ip4_expected" ]; then echo "no mount is expected, the check has nothing to compare"; return 1; fi
  ip4_sorted_actual=$(printf '%s\n' "$ip4_actual" | grep -v '^$' | sort)
  ip4_sorted_expected=$(printf '%s\n' "$ip4_expected" | grep -v '^$' | sort)
  if [ "$ip4_sorted_actual" != "$ip4_sorted_expected" ]; then
    echo "its mounts are '$(printf '%s' "$ip4_sorted_actual" | tr '\n' ';')', expected '$(printf '%s' "$ip4_sorted_expected" | tr '\n' ';')'"
    return 1
  fi
  return 0
}

# f04_probe_field <probe output> <key>: the value of `key=value` in the one line
# the S3 probe prints. Exit 1 when the key is not there.
f04_probe_field() {
  pf4_rest=" ${1:-} "
  case "$pf4_rest" in *" $2="*) ;; *) return 1 ;; esac
  pf4_rest=${pf4_rest#*" $2="}
  printf '%s\n' "${pf4_rest%% *}"
}

# f04_probe_isolated <probe output>: the probe saw no process of the sidecar, no
# process root that holds the keyring home, no other process's environment, no
# keyring home at its own root, and the bus socket. Exact, so an extra or a
# changed field is a failure.
f04_probe_isolated() {
  [ "${1:-}" = "keyring_processes=0 keyring_data=absent proc_roots=0 environ_other=0 bus=socket" ]
}

# f04_probe_sees_sidecar <probe output>: the planted-control reading of the probe
# run with the sidecar's pid namespace shared: at least one daemon, at least one
# process root that holds the keyring home and at least one other readable
# environment (the ways a CLI in that namespace could reach the sidecar) and the
# bus socket. A probe that cannot show this cannot be trusted when it shows nothing.
f04_probe_sees_sidecar() {
  ps4_daemons=$(f04_probe_field "${1:-}" keyring_processes) || return 1
  ps4_roots=$(f04_probe_field "${1:-}" proc_roots) || return 1
  ps4_environ=$(f04_probe_field "${1:-}" environ_other) || return 1
  ps4_bus=$(f04_probe_field "${1:-}" bus) || return 1
  case "$ps4_daemons$ps4_roots$ps4_environ" in ""|*[!0-9]*) return 1 ;; esac
  [ "$ps4_daemons" -ge 1 ] && [ "$ps4_roots" -ge 1 ] && [ "$ps4_environ" -ge 1 ] && [ "$ps4_bus" = socket ]
}

# f04_stream_has <file> <text>: the fixed text is on a line of the file.
f04_stream_has() {
  grep -q -F -- "$2" "$1"
}

# f04_stream_lacks <file> <text>: the fixed text is on no line of the file (the
# file must exist: a missing file is not a clean one).
f04_stream_lacks() {
  [ -f "$1" ] || return 1
  if grep -q -F -- "$2" "$1"; then return 1; fi
  return 0
}
