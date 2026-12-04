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

# ---- Binary canaries (PS-171) -------------------------------------------------
# A derived key is bytes, not text: it can hold 0x00 and 0x0a, which no pattern
# line of canary_scan can carry. These functions take the secret as HEX (the
# bytes never pass through a shell variable or an argument) and build every form
# from it. The text forms go to the pattern file of canary_scan; the raw bytes
# are searched by canary_scan_raw in the hex dump of each file, which sees NUL
# and newline like any other byte. No message here names a byte of a secret.

# ADR 0001 section 2.4, vector 1 (the seed of pigeon_crypto::mothers, a test
# string and not an account), written here as hex and NEVER read from a product
# accessor (the expected bytes must not come from the code under test). The
# identity OKM is the HKDF output of the label pigeon.identity.v1; the identity
# key is the scalar libsignal's private key serializes to after the clamping; the
# history key is the output of pigeon.history.v1. selftest.sh checks the three
# values against the vector table of crates/crypto/src/derive.rs.
# shellcheck disable=SC2034 # read by the flows that source this file
CANARY_VECTOR_SEED=abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01
# shellcheck disable=SC2034 # read by the flows that source this file
CANARY_VECTOR_IDENTITY_OKM=084e5a2ff4f86ff49cf72bc32c97b81e8ee5c96ced8221a0357a26751ca689f4
# shellcheck disable=SC2034 # read by the flows that source this file
CANARY_VECTOR_IDENTITY_KEY=084e5a2ff4f86ff49cf72bc32c97b81e8ee5c96ced8221a0357a26751ca68974
# shellcheck disable=SC2034 # read by the flows that source this file
CANARY_VECTOR_HISTORY_KEY=aa22ce32687fc7846426caa362686885b3d85254d696a7e674522069b2b1c637

# CANARY_ORACLE: the independent derivation of the keys of a seed (python3
# standard library only, see the file header), run from the repository root like
# the rest of the harness; selftest.sh points it at its own directory.
CANARY_ORACLE=${CANARY_ORACLE:-e2e/harness/derive_oracle.py}

# canary_derive_oracle <seed>: prints the four hex lines of derive_oracle.py for
# the seed: identity output, clamped identity key, history key, identity-pq xi.
# The seed goes to the oracle on standard input (printf is a shell builtin: it is
# in no argument list of any process) and no message names it. Exit 2 when the
# seed is refused or python3 is missing.
canary_derive_oracle() {
  cdo_out=$(printf '%s\n' "${1:-}" | python3 -I "$CANARY_ORACLE") || { echo "canary_derive_oracle: the oracle refused its input or could not run" >&2; return 2; }
  printf '%s\n' "$cdo_out"
}

# canary_vector_rows <derive.rs>: the ADR 0001 section 2.4 vector table of the
# Rust source, one row per vector: `<seed> <identity okm> <clamped key> <history
# key>` (four words), in the order of the table. selftest.sh proves the oracle on
# each row, so no value is trusted that the oracle did not reproduce. Exit 2 when
# the file cannot be read, 1 unless the table has exactly 3 complete rows.
canary_vector_rows() {
  [ -r "${1:-}" ] || { echo "canary_vector_rows: cannot read '${1:-}'" >&2; return 2; }
  cvr_rows=$(awk '
    function quoted(line) { sub(/^[^"]*"/, "", line); sub(/".*$/, "", line); return line }
    /^[ \t]*seed: "/ { seed = quoted($0); okm = ""; key = "" }
    /^[ \t]*identity_okm: "/ { okm = quoted($0) }
    /^[ \t]*clamped_key: "/ { key = quoted($0) }
    /^[ \t]*history_okm: "/ { if (seed != "" && okm != "" && key != "") { print seed, okm, key, quoted($0); n++ } seed = "" }
    END { if (n != 3) exit 1 }' "$1") || return 1
  printf '%s\n' "$cvr_rows"
}

# canary_hex_normal <hex>: prints the hex in lower case. Exit 2 (nothing on
# stdout, no byte of the input in the message) when it is empty, not
# hexadecimal, of odd length or shorter than CANARY_MIN_BYTES bytes.
canary_hex_normal() {
  chn_hex=${1:-}
  case "$chn_hex" in
    ""|*[!0-9a-fA-F]*) echo "canary_bytes: the secret is not a hexadecimal string" >&2; return 2 ;;
  esac
  if [ $(( ${#chn_hex} % 2 )) -ne 0 ]; then
    echo "canary_bytes: the hexadecimal secret has an odd number of digits" >&2
    return 2
  fi
  if [ $(( ${#chn_hex} / 2 )) -lt "$CANARY_MIN_BYTES" ]; then
    echo "canary_bytes: a canary has at least $CANARY_MIN_BYTES bytes" >&2
    return 2
  fi
  printf '%s\n' "$chn_hex" | tr 'A-F' 'a-f'
}

# canary_hex_to_bytes <lower-case hex>: writes the bytes on stdout (for a pipe;
# a shell variable cannot hold a NUL). Each byte is an octal escape of printf.
canary_hex_to_bytes() {
  chb_rest=${1:-}
  while [ -n "$chb_rest" ]; do
    chb_pair=${chb_rest%"${chb_rest#??}"}
    chb_rest=${chb_rest#??}
    chb_n=$(( 0x$chb_pair ))
    # shellcheck disable=SC2059 # the format is an octal escape built on this line
    printf "\\$(( chb_n / 64 ))$(( chb_n / 8 % 8 ))$(( chb_n % 8 ))"
  done
}

# canary_bytes_variants <hex>: prints, one per line, every TEXT spelling a leak
# of the bytes could take, the same set as canary_variants minus the raw one:
# lower and upper hex, the Rust Debug lists (`{:?}` decimal, `{:x?}` hex) and
# base64 at the three alignments. The raw bytes are canary_bytes_raw_pattern.
# Exit 2 as canary_hex_normal.
canary_bytes_variants() {
  cbv_hex=$(canary_hex_normal "${1:-}") || return 2
  cbv_len=$(( ${#cbv_hex} / 2 ))
  printf '%s\n' "$cbv_hex"
  printf '%s\n' "$cbv_hex" | tr 'a-f' 'A-F'
  cbv_dec=""; cbv_hexlist=""; cbv_rest=$cbv_hex; cbv_sep=""
  while [ -n "$cbv_rest" ]; do
    cbv_pair=${cbv_rest%"${cbv_rest#??}"}
    cbv_rest=${cbv_rest#??}
    cbv_n=$(( 0x$cbv_pair ))
    cbv_dec="$cbv_dec$cbv_sep$cbv_n"
    cbv_hexlist="$cbv_hexlist$cbv_sep$(printf '%x' "$cbv_n")"
    cbv_sep=", "
  done
  printf '%s\n%s\n' "$cbv_dec" "$cbv_hexlist"
  # Alignment k: k filler bytes in front, then the same cuts as canary_variants.
  for cbv_k in 0 1 2; do
    case $cbv_k in
      0) cbv_pad=""; cbv_skip=0 ;;
      1) cbv_pad="x"; cbv_skip=2 ;;
      2) cbv_pad="xx"; cbv_skip=3 ;;
    esac
    cbv_b64=$({ printf '%s' "$cbv_pad"; canary_hex_to_bytes "$cbv_hex"; } | base64 | tr -d '\n=')
    cbv_cut=${#cbv_b64}
    if [ $(( (cbv_len + cbv_k) % 3 )) -ne 0 ]; then cbv_cut=$(( cbv_cut - 1 )); fi
    printf '%s\n' "$cbv_b64" | cut -c "$(( cbv_skip + 1 ))-$cbv_cut"
  done
}

# canary_bytes_raw_pattern <hex>: the raw bytes as the pattern canary_scan_raw
# reads: lower-case hex pairs separated by one space ("08 4e ..."). The spaces
# pin the alignment: a match always starts on a byte boundary.
canary_bytes_raw_pattern() {
  cbr_hex=$(canary_hex_normal "${1:-}") || return 2
  printf '%s\n' "$cbr_hex" | sed 's/../& /g; s/ $//'
}

# canary_bytes_patterns_file <text file> <raw file> <hex>...: APPENDS the text
# forms of every secret to <text file> (the pattern file of canary_scan; make it
# with canary_patterns_file first, or let it start empty) and writes the raw
# patterns to <raw file>. Exit 2 when an argument is missing or a secret refused.
canary_bytes_patterns_file() {
  cbp_text=${1:-}; cbp_raw=${2:-}
  if [ -z "$cbp_text" ] || [ -z "$cbp_raw" ]; then echo "canary_bytes_patterns_file: no output file" >&2; return 2; fi
  [ $# -ge 3 ] || { echo "canary_bytes_patterns_file: no secrets" >&2; return 2; }
  shift 2
  : >"$cbp_raw"
  for cbp_hex in "$@"; do
    cbp_lines=$(canary_bytes_variants "$cbp_hex") || return 2
    cbp_line=$(canary_bytes_raw_pattern "$cbp_hex") || return 2
    printf '%s\n' "$cbp_lines" >>"$cbp_text"
    printf '%s\n' "$cbp_line" >>"$cbp_raw"
  done
}

# canary_scan_raw <raw patterns file> <path>...: looks for the raw bytes of each
# pattern line (canary_bytes_raw_pattern) in the hex dump of every file under the
# given files and directories, so NUL and newline inside the secret are plain
# bytes. Exit codes as canary_scan: 0 no hit, 1 a hit (the files go to stdout), 2
# nothing was proven (no paths, a missing path, a missing or empty patterns file,
# a line that is not spaced hex of at least CANARY_MIN_BYTES bytes, an
# unreadable file).
canary_scan_raw() {
  csr_patterns=${1:-}
  [ $# -ge 2 ] || { echo "canary_scan_raw: no paths to scan" >&2; return 2; }
  shift
  [ -s "$csr_patterns" ] || { echo "canary_scan_raw: patterns file '$csr_patterns' is missing or empty" >&2; return 2; }
  csr_bad=$(awk -v min="$CANARY_MIN_BYTES" '
    !($0 ~ /^([0-9a-f][0-9a-f] )*[0-9a-f][0-9a-f]$/) || (length($0) + 1) / 3 < min { print NR }' "$csr_patterns")
  if [ -n "$csr_bad" ]; then
    echo "canary_scan_raw: pattern line(s) that are not spaced hex of at least $CANARY_MIN_BYTES bytes: $(printf '%s' "$csr_bad" | tr '\n' ' ')" >&2
    return 2
  fi
  for csr_path in "$@"; do
    [ -e "$csr_path" ] || { echo "canary_scan_raw: '$csr_path' does not exist" >&2; return 2; }
  done
  csr_files=$(find "$@" -type f) || { echo "canary_scan_raw: find failed" >&2; return 2; }
  csr_rc=0
  while IFS= read -r csr_file; do
    [ -n "$csr_file" ] || continue
    csr_dump=$(od -An -v -tx1 <"$csr_file") || { echo "canary_scan_raw: cannot read '$csr_file'" >&2; return 2; }
    if printf '%s\n' "$csr_dump" | tr -s ' \n' ' ' | grep -q -F -f "$csr_patterns"; then
      printf '%s\n' "$csr_file"
      csr_rc=1
    fi
  done <<EOF
$csr_files
EOF
  return "$csr_rc"
}

# canary_scan_all <text patterns> <raw patterns> <path>...: canary_scan and
# canary_scan_raw over the same paths. 2 when either proved nothing, else 1 when
# either found a hit (the files of both go to stdout), else 0.
canary_scan_all() {
  csa_text=${1:-}; csa_raw=${2:-}
  [ $# -ge 3 ] || { echo "canary_scan_all: no paths to scan" >&2; return 2; }
  shift 2
  csa_rc_text=0; csa_hits_text=$(canary_scan "$csa_text" "$@") || csa_rc_text=$?
  csa_rc_raw=0; csa_hits_raw=$(canary_scan_raw "$csa_raw" "$@") || csa_rc_raw=$?
  if [ "$csa_rc_text" -ge 2 ] || [ "$csa_rc_raw" -ge 2 ]; then return 2; fi
  if [ "$csa_rc_text" -eq 1 ] || [ "$csa_rc_raw" -eq 1 ]; then
    printf '%s\n%s\n' "$csa_hits_text" "$csa_hits_raw" | grep -v '^$' | sort -u
    return 1
  fi
  return 0
}

# ---- The stored blob on the node's disk (PS-171) -------------------------------
# The node keeps a stored blob (ciphertext) in a SQLite file, so its bytes are
# unknown to the harness. What the harness can know is that a send of a message
# of a padded size adds at least that many bytes of fresh, non-zero content to
# the disk, and that the confirm of the receiver removes it again (secure delete
# writes zeros). The check compares two copies of the node's /data.

# canary_new_bytes <before dir> <after dir>: prints how many bytes of the files
# under <after dir> are non-zero and new: in a file that <before dir> lacks, or
# beyond the end of its old copy, or different from the old copy at the same
# offset. Zeros are never counted, so a page that grew or was wiped adds nothing.
# Exit 2 (nothing printed) when a directory is missing, holds no file, or a file
# cannot be compared.
canary_new_bytes() {
  cnb_before=${1:-}; cnb_after=${2:-}
  if [ ! -d "$cnb_before" ] || [ ! -d "$cnb_after" ]; then echo "canary_new_bytes: a directory is missing" >&2; return 2; fi
  cnb_files=$(find "$cnb_after" -type f) || { echo "canary_new_bytes: find failed" >&2; return 2; }
  [ -n "$cnb_files" ] || { echo "canary_new_bytes: '$cnb_after' holds no file" >&2; return 2; }
  cnb_total=0
  while IFS= read -r cnb_file; do
    cnb_new=$cnb_file
    cnb_old="$cnb_before/${cnb_file#"$cnb_after"/}"
    if [ ! -f "$cnb_old" ]; then cnb_old=/dev/null; fi
    cnb_oldsize=$(wc -c <"$cnb_old" | tr -d ' ') || return 2
    # Bytes that differ inside the common length (cmp -l: offset, old, new in octal).
    # Exit 1 is "differs"; another status is a file cmp could not read.
    cnb_cmp=$(cmp -l "$cnb_old" "$cnb_new" 2>&1) || [ $? -eq 1 ] \
      || { echo "canary_new_bytes: cmp failed: $(printf '%s\n' "$cnb_cmp" | sed -n '/^cmp:/p')" >&2; return 2; }
    # Only the offset lines count, not the "EOF on" line of a shorter file.
    cnb_diff=$(printf '%s\n' "$cnb_cmp" | awk '$1 ~ /^[0-9]+$/ && $3 + 0 != 0 { n++ } END { print n + 0 }')
    # Non-zero bytes beyond the old length.
    cnb_tail=$(tail -c +"$(( cnb_oldsize + 1 ))" "$cnb_new" | tr -d '\000' | wc -c | tr -d ' ') || return 2
    cnb_total=$(( cnb_total + cnb_diff + cnb_tail ))
  done <<EOF
$cnb_files
EOF
  printf '%s\n' "$cnb_total"
}

# ck_blob_stored <before dir> <after dir> <minimum bytes>: the copy <after dir>
# of the node's disk holds at least <minimum bytes> of new non-zero content over
# <before dir>: the stored blob is there. Exit 1 when it holds less (no blob), 2
# when nothing could be compared or the minimum is not a positive number.
ck_blob_stored() {
  cbs_min=${3:-}
  case "$cbs_min" in ""|*[!0-9]*|0) echo "ck_blob_stored: the minimum is not a positive number" >&2; return 2 ;; esac
  cbs_count=$(canary_new_bytes "${1:-}" "${2:-}") || return 2
  [ "$cbs_count" -ge "$cbs_min" ]
}

# ck_blob_removed <stored dir> <confirmed dir> <minimum bytes>: what the confirm
# of the receiver removed is the blob that appeared: the copy before the confirm
# holds at least <minimum bytes> of non-zero content that the copy after it does
# not. Same exit codes as ck_blob_stored. It ties the bytes of the first check to
# the message: unrelated churn in the window of the send would not vanish at the
# confirm.
ck_blob_removed() {
  ck_blob_stored "${2:-}" "${1:-}" "${3:-}"
}

# ck_no_hot_journal <directory>: no file named `*-journal` is under the copy of
# a node's disk. The stores use the rollback journal (`journal_mode DELETE`),
# which exists only inside a transaction: a copy that holds one was taken
# mid-write and says nothing sure about the blob. Exit 1 when one is there (its
# path goes to stdout), 2 when the directory is missing.
ck_no_hot_journal() {
  cnj_dir=${1:-}
  [ -d "$cnj_dir" ] || { echo "ck_no_hot_journal: '$cnj_dir' is not a directory" >&2; return 2; }
  cnj_found=$(find "$cnj_dir" -type f -name '*-journal') || { echo "ck_no_hot_journal: find failed" >&2; return 2; }
  if [ -n "$cnj_found" ]; then printf '%s\n' "$cnj_found"; return 1; fi
  return 0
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
