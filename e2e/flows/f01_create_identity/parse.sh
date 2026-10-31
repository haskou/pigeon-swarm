# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Pure functions of flow F01 (docs/flows.yaml): the parsers of what
# `pigeon-cli create-identity` writes. Sourced by flow.sh and by selftest.sh;
# nothing here talks to Docker, so selftest.sh proves with fixed inputs that
# each one fails on the silent-pass cases (and parse-buggy.sh plants a bug in
# each). POSIX sh and awk only.
#
# What the CLI writes (crates/cli/src/create.rs, docs/guide/cli.md):
#   standard output  the seed as 16 numbered groups of four characters, four
#                    groups a line ("  1 abcd   2 efgh ..."), then, after the
#                    publication, one line "account-id <64 hex digits>"
#   standard error   the instructions, the question "Type group <n> of the
#                    seed (...) and press Enter: " and the log lines

# f01_groups <stdout text>: one line "<number> <group>" for every seed group on
# a grid line: eight fields, the odd ones numbers, the even ones four
# characters of [0-9a-z]. Nothing else counts as a group.
f01_groups() {
  printf '%s\n' "${1:-}" | awk '
    NF == 8 {
      for (i = 1; i <= 8; i += 2) {
        if ($i !~ /^[0-9]+$/ || length($(i + 1)) != 4 || $(i + 1) !~ /^[0-9a-z]+$/) next_line = 1
      }
      if (!next_line) { for (i = 1; i <= 8; i += 2) print $i, $(i + 1) }
      next_line = 0
    }'
}

# f01_seed <stdout text>: the 64 characters of the seed, the groups 1 to 16 in
# order. Exit 1 unless exactly one grid is there: sixteen groups, numbered 1 to
# 16, each once (a second grid, a missing group or a repeated number fails).
f01_seed() {
  f01_groups "${1:-}" | awk '
    { if ($1 < 1 || $1 > 16 || ($1 in seen)) bad = 1; seen[$1] = $2; count++ }
    END {
      if (bad || count != 16) exit 1
      for (n = 1; n <= 16; n++) printf "%s", seen[n]
      printf "\n"
    }'
}

# f01_spaced_seed <seed>: the seed in groups of four joined by one space, the
# way a log line that printed it group by group would show it.
f01_spaced_seed() {
  printf '%s\n' "${1:-}" | awk '{ for (i = 1; i <= length($0); i += 4) printf "%s%s", (i > 1 ? " " : ""), substr($0, i, 4); printf "\n" }'
}

# f01_asked_group <stderr text>: the number (1 to 16) in the last question
# "Type group <n> of the seed". Exit 1 when there is no such question or the
# number is out of range.
f01_asked_group() {
  f01_n=$(printf '%s\n' "${1:-}" | awk '
    index($0, "Type group ") {
      line = substr($0, index($0, "Type group ") + 11)
      split(line, parts, " ")
      last = parts[1]
    }
    END { print last }')
  case "$f01_n" in ""|*[!0-9]*) return 1 ;; esac
  if [ "$f01_n" -lt 1 ] || [ "$f01_n" -gt 16 ]; then return 1; fi
  printf '%s\n' "$f01_n"
}

# f01_answer <stdout text> <stderr text>: the four characters of the group that
# the last question asked for. Exit 1 when the question or the group is missing.
f01_answer() {
  f01_asked=$(f01_asked_group "${2:-}") || return 1
  f01_text=$(f01_groups "${1:-}" | awk -v n="$f01_asked" '$1 == n { print $2 }')
  [ -n "$f01_text" ] || return 1
  printf '%s\n' "$f01_text"
}

# f01_account_id <stdout text>: the account id of the line
# "account-id <64 lowercase hex digits>", which must be a line of its own.
# Exit 1 for no such line, a short or long id, upper case, or two such lines.
f01_account_id() {
  f01_ids=$(printf '%s\n' "${1:-}" | awk '$1 == "account-id" && NF == 2 { print $2 }')
  case "$f01_ids" in
    *"
"*) return 1 ;;
  esac
  [ "${#f01_ids}" -eq 64 ] || return 1
  case "$f01_ids" in *[!0-9a-f]*) return 1 ;; esac
  printf '%s\n' "$f01_ids"
}

# f01_published_prekeys <stderr text>: the number of one-time prekeys the node
# stored, from the log line "identity published and read back ...
# one_time_prekeys=<n>". Exit 1 when the line is missing.
f01_published_prekeys() {
  f01_count=$(printf '%s\n' "${1:-}" | awk '
    index($0, "identity published and read back") {
      for (i = 1; i <= NF; i++) if (index($i, "one_time_prekeys=") == 1) print substr($i, 18)
    }')
  case "$f01_count" in ""|*[!0-9]*) return 1 ;; esac
  printf '%s\n' "$f01_count"
}

# f01_logged_account <stderr text>: the account id of the same log line.
f01_logged_account() {
  printf '%s\n' "${1:-}" | awk '
    index($0, "identity published and read back") {
      for (i = 1; i <= NF; i++) if (index($i, "account_id=") == 1) print substr($i, 12)
    }'
}

# f01_prefix_ok <prefix>: the name prefix of a run (E2E_F01_PREFIX) is
# `pigeon-` and then 1 to 23 characters of [a-z0-9-] that neither start nor end
# with a hyphen, 30 characters in all. The prefix is part of container, volume
# and network names (Docker's own charset is wider, but a name that is not
# lower-case alphanumeric gets mangled in logs and filters), and it always
# starts with `pigeon-` so a run can only ever touch names of the studio.
# Exit 1, with the reason on stderr, for anything else.
f01_prefix_ok() {
  f01_p=${1:-}
  if [ -z "$f01_p" ]; then echo "f01_prefix_ok: the prefix is empty" >&2; return 1; fi
  if [ "${#f01_p}" -gt 30 ]; then echo "f01_prefix_ok: '$f01_p' is longer than 30 characters" >&2; return 1; fi
  case "$f01_p" in
    pigeon-*) ;;
    *) echo "f01_prefix_ok: '$f01_p' does not start with pigeon-" >&2; return 1 ;;
  esac
  f01_rest=${f01_p#pigeon-}
  case "$f01_rest" in
    ""|*[!a-z0-9-]*|-*|*-) echo "f01_prefix_ok: '$f01_p' must continue with lower-case letters, digits and inner hyphens" >&2; return 1 ;;
  esac
  return 0
}

# The Dockerfiles of the two e2e images, relative to the repository root. Both
# are built with the repository root as the context.
F01_DOCKERFILES="Dockerfile e2e/cli/Dockerfile"

# f01_dockerfile_inputs <root>: the paths, relative to <root>, that the e2e
# images are built from, one per line, sorted and without repeats: every source
# of a COPY or ADD of the two Dockerfiles that does not read from another
# stage (`--from=`), every `!` entry of the .dockerignore allow-list (a leading
# `!` and a trailing `/` are dropped), and the two Dockerfiles and
# .dockerignore themselves. The list is read from those files and never typed
# again, so a new COPY source is hashed (f01_inputs_digest) the day it appears.
# Lines continued with a backslash are joined; flags other than --from are
# skipped. Exit 2, with the reason on stderr, when a file is missing or a source
# cannot be listed as a path: a wildcard, `.`, an absolute path, a URL, a
# variable, the JSON form, a here-document, or a COPY with no destination.
f01_dockerfile_inputs() {
  f01_root=${1:-}
  if [ ! -d "$f01_root" ]; then echo "f01_dockerfile_inputs: '$f01_root' is not a directory" >&2; return 2; fi
  f01_files=""
  for f01_file in $F01_DOCKERFILES .dockerignore; do
    if [ ! -f "$f01_root/$f01_file" ]; then echo "f01_dockerfile_inputs: $f01_root/$f01_file is missing" >&2; return 2; fi
    f01_files="$f01_files $f01_root/$f01_file"
  done
  # shellcheck disable=SC2086 # f01_files is a list of paths without white space
  f01_list=$(awk '
    function refuse(why) { print "f01_dockerfile_inputs: " FILENAME ": " why " in: " line > "/dev/stderr"; failed = 1 }
    function add(path) {
      sub(/^\.\//, "", path); sub(/\/+$/, "", path)
      if (path == "" || path == "." || path ~ /^\// || path ~ /[*?\[$:<]/ || path ~ /^\.\.(\/|$)/) { refuse("a source that is not a plain path (" path ")"); return }
      print path
    }
    function instruction(   n, w, i, k, args, from, word) {
      sub(/^[ \t]+/, "", line)
      n = split(line, w, /[ \t]+/)
      word = toupper(w[1])
      if (word != "COPY" && word != "ADD") return
      from = 0; k = 0
      for (i = 2; i <= n; i++) {
        if (w[i] ~ /^--/) { if (w[i] ~ /^--from=/) from = 1; continue }
        if (w[i] == "") continue
        args[++k] = w[i]
      }
      if (k < 2) { refuse("a " word " with no destination"); return }
      if (args[1] ~ /^\[/) { refuse("the JSON form"); return }
      if (from) return
      for (i = 1; i < k; i++) add(args[i])
    }
    FILENAME ~ /\.dockerignore$/ {
      line = $0
      if (line ~ /^!/) { sub(/^!/, "", line); add(line) }
      next
    }
    FNR == 1 { if (pending != "") { line = pending; instruction() } pending = "" }
    {
      line = $0; sub(/\r$/, "", line)
      if (pending != "") { line = pending " " line; pending = "" }
      if (line ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, "", line); pending = line; next }
      instruction()
    }
    END { if (pending != "") { line = pending; instruction() } exit failed }
  ' $f01_files) || { echo "f01_dockerfile_inputs: the Dockerfiles name a source that cannot be hashed (reason above)" >&2; return 2; }
  # shellcheck disable=SC2086 # F01_DOCKERFILES is a list of paths without white space
  printf '%s\n%s\n' "$f01_list" "$(printf '%s\n' $F01_DOCKERFILES .dockerignore)" | grep -v '^$' | LC_ALL=C sort -u
}

# f01_inputs_digest <root>: the SHA-256 of the build inputs of the e2e images
# under <root>: the content and the path of every file below the paths of
# f01_dockerfile_inputs (read from the Dockerfiles and .dockerignore) except what .dockerignore leaves out of the build context (target
# directories, .DS_Store, *.pcap). The image is labelled with it at build time,
# so "is this image built from this tree" is a comparison of two digests, not of
# clocks (a fully cached rebuild keeps its old creation time). Prints the 64
# lower-case hex digits. Exit 2, with the reason on stderr, for a missing root
# or input, a symbolic link or a name with white space among the inputs, no
# SHA-256 tool, or a tool that fails.
f01_inputs_digest() {
  f01_root=${1:-}
  if [ ! -d "$f01_root" ]; then echo "f01_inputs_digest: '$f01_root' is not a directory" >&2; return 2; fi
  if command -v sha256sum >/dev/null; then f01_sum="sha256sum"
  elif command -v shasum >/dev/null; then f01_sum="shasum -a 256"
  else echo "f01_inputs_digest: neither sha256sum nor shasum is installed" >&2; return 2
  fi
  f01_inputs=$(f01_dockerfile_inputs "$f01_root") || return 2
  # shellcheck disable=SC2086 # f01_inputs is a list of paths that f01_dockerfile_inputs checked
  f01_found=$(cd "$f01_root" || exit 2; find $f01_inputs \( -type f -o -type l \) ! -path '*/target/*' ! -name .DS_Store ! -name '*.pcap') \
    || { echo "f01_inputs_digest: an image input is missing under $f01_root (reason above)" >&2; return 2; }
  if [ -z "$f01_found" ]; then echo "f01_inputs_digest: no input files under $f01_root" >&2; return 2; fi
  # A newline separates names, so only a space or tab inside a name is a problem.
  f01_ws=$(printf '%s\n' "$f01_found" | grep "[ $(printf '\t')]" | head -n 1 || true)
  if [ -n "$f01_ws" ]; then echo "f01_inputs_digest: '$f01_ws' has white space in its name" >&2; return 2; fi
  # shellcheck disable=SC2086 # f01_inputs is a list of paths that f01_dockerfile_inputs checked
  f01_links=$(cd "$f01_root" || exit 2; find $f01_inputs -type l ! -path '*/target/*')
  if [ -n "$f01_links" ]; then echo "f01_inputs_digest: symbolic link among the image inputs: $(printf '%s' "$f01_links" | head -n 1)" >&2; return 2; fi
  f01_sorted=$(printf '%s\n' "$f01_found" | LC_ALL=C sort)
  # shellcheck disable=SC2086 # f01_sum is a command with its argument
  f01_lines=$(printf '%s\n' "$f01_sorted" | (cd "$f01_root" || exit 2; xargs $f01_sum)) \
    || { echo "f01_inputs_digest: $f01_sum failed (reason above)" >&2; return 2; }
  # shellcheck disable=SC2086 # f01_sum is a command with its argument
  f01_digest=$(printf '%s\n' "$f01_lines" | $f01_sum | cut -d ' ' -f 1)
  case "$f01_digest" in
    *[!0-9a-f]*|"") echo "f01_inputs_digest: unexpected digest '$f01_digest'" >&2; return 2 ;;
  esac
  [ "${#f01_digest}" -eq 64 ] || { echo "f01_inputs_digest: unexpected digest length ${#f01_digest}" >&2; return 2; }
  printf '%s\n' "$f01_digest"
}

# f01_label_ok <digest of the tree> <label of the image>: the image carries the
# digest of this tree. Exit 1 when the label is missing, empty, `<no value>`,
# differs, or when the tree digest is not 64 lower-case hex digits (a malformed
# expectation never matches anything).
f01_label_ok() {
  f01_want=${1:-}
  f01_have=${2:-}
  case "$f01_want" in *[!0-9a-f]*|"") return 1 ;; esac
  [ "${#f01_want}" -eq 64 ] || return 1
  [ "$f01_have" = "$f01_want" ]
}

# f01_pcap_magic_ok <first 4 bytes of the capture as lower-case hex>: a
# libpcap file (either byte order, micro- or nanosecond stamps).
f01_pcap_magic_ok() {
  case "${1:-}" in
    d4c3b2a1|a1b2c3d4|4d3cb2a1|a1b23c4d) return 0 ;;
  esac
  return 1
}

# f01_packets_to <tcpdump -nn text> <address> <port>: how many packet lines of
# `tcpdump -nn -r` are addressed to <address>.<port> (the text "> <address>.<port>:"
# with the colon, so port 4001 does not match 40011). Prints the number; exit 1
# when the address or the port is not plain digits and dots.
f01_packets_to() {
  case "${2:-}" in ""|*[!0-9.]*) return 1 ;; esac
  case "${3:-}" in ""|*[!0-9]*) return 1 ;; esac
  printf '%s\n' "${1:-}" | awk -v target="> $2.$3:" 'index($0, target) { n++ } END { print n + 0 }'
}

# f01_subnet <docker network inspect text>: the first IPv4 subnet in CIDR form
# (`a.b.c.d/n`, each octet 0-255, n 1-32) of the lines of `docker network inspect
# -f '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}'`. The capture filters on
# it, so a wrong value would capture nothing (or everything on the VM). Exit 1
# when no line is such a subnet.
f01_subnet() {
  f01_net=$(printf '%s\n' "${1:-}" | awk '
    function octet(v) { return v ~ /^[0-9]+$/ && v + 0 <= 255 && length(v) <= 3 }
    {
      if (split($0, mask, "/") != 2 || mask[2] !~ /^[0-9]+$/ || mask[2] + 0 < 1 || mask[2] + 0 > 32) next
      if (split(mask[1], o, ".") != 4) next
      if (octet(o[1]) && octet(o[2]) && octet(o[3]) && octet(o[4])) { print $0; exit }
    }')
  [ -n "$f01_net" ] || return 1
  printf '%s\n' "$f01_net"
}
