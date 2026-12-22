# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Planted-bug control for the e2e check functions.
#
# Sourced ONLY by `selftest.sh --control`, after checks.sh. Every function below
# replaces its counterpart with a deliberately BUGGY matcher: the kind of silent
# pass a real review found (substring match, first/last item only, wrong
# stream). `selftest.sh --control` runs the very same cases against them and
# must FAIL for every planted bug; if a bug slips through, the selftest cases
# are too weak to protect the real matchers. run.sh checks this on every run.
#
# PLANTED lists the case groups (the `G=` names in selftest.sh) that carry a bug.

# Exported because selftest.sh, which sources this file, reads it.
export PLANTED="user uids mounts tmpfs caps secopt networks vols pcap connected count flows_ran volume_leaks volume_creates compose_volumes andor strip_ansi health healthcmd canary_variants canary_patterns canary_scan canary_bytes_variants canary_scan_raw canary_scan_all canary_blob canary_journal canary_oracle canary_vectors listen_addr tcp_listen listen_env kept_profile payload_match profile_files trap_status stale_sweep"

# accepts any gid, even 0 ("65532:0"), and any non-empty text without a colon
ck_user_ok() {
  case "${1:-}" in
    "") return 1 ;;
    root|0|0:*) return 1 ;;
  esac
  return 0
}

# looks at the last uid only ("0 65532" passes, "65532 0" does not)
ck_uids_ok() {
  last=""
  for u in ${1:-}; do last=$u; done
  [ -n "$last" ] && [ "$last" != 0 ]
}

# any /data rw volume line is enough: extra mounts, anonymous volumes pass
ck_mounts_ok() {
  printf '%s\n' "${1:-}" | grep -q '^volume:/data:true:'
}

# trusts that `tmpfs:` shows up in .Mounts, so never looks at HostConfig.Tmpfs
ck_tmpfs_ok() {
  return 0
}

# only looks at CapDrop, ignores CapAdd
ck_caps_ok() {
  [ "$(printf '%s' "${1:-}" | tr -d ' \n')" = ALL ]
}

# the previous matcher: substring, so `no-new-privileges:false` passes
ck_secopt_ok() {
  case " ${1:-} " in
    *no-new-privileges*) return 0 ;;
  esac
  return 1
}

# substring: "bridge pigeon-e2e-swarm" contains the expected name
ck_networks_ok() {
  case "${1:-}" in
    *"${2:-__none__}"*) return 0 ;;
  esac
  return 1
}

# never finds a duplicate
ck_no_shared_volumes() {
  return 0
}

# any non-empty magic
ck_pcap_magic_ok() {
  [ -n "${1:-}" ]
}

# does not anchor the keyword: "disconnected" and a longer id match
ck_connected_ok() {
  printf '%s\n' "${1:-}" | grep -q "connected peer_id=${2:-}"
}

# an empty count counts as 0
ck_count_ok() {
  [ "${1:-0}" = "${2:-0}" ]
}

# looks at the node standard output of both flows only, never at the scan results, and takes any mode as real
ck_flows_ran() {
  [ -f "${1:-}/f01/node.stdout" ] || return 1
  [ -f "${1:-}/f08/node.stdout" ]
}

# the old run.sh check: every dangling volume of the shared daemon counts as a
# leak, whatever its label and whether or not it existed before the run (another
# process's `pigeon-target-psNNNN` volume, or a volume that was in use and turned
# dangling). Input validation is the real one.
volume_leaks() {
  ck_volume_names_ok "${1:-}" || return 2
  ck_volume_names_ok "${2:-}" || return 2
  ck_volume_names_ok "${3:-}" || return 2
  vl_new=$(printf '%s\n' "${3:-}" | awk 'NF && !($1 in out) { out[$1] = 1; print $1 }')
  if [ -z "$vl_new" ]; then return 0; fi
  printf '%s\n' "$vl_new"
  return 1
}

# the label may be anywhere in the text (a comment, another command), and no
# create at all passes
ck_volume_creates_labelled() {
  case "${1:-}" in
    *E2E_VOLUME_LABEL*|"") return 0 ;;
  esac
  return 1
}

# any text that names the anchor passes
ck_compose_volumes_anchored() {
  case "${1:-}" in
    *'*volume'*) return 0 ;;
  esac
  return 1
}

# looks at physical lines only: a chain whose OR operator sits on a backslash
# continuation line, or after an operator at the end of the line, is missed
ck_no_andor_chains() {
  [ -n "$(printf '%s' "${1:-}" | tr -d ' \t\n')" ] || return 1
  if printf '%s\n' "$1" | grep -v '^[[:space:]]*#' | grep -F -e "$ANDOR_AND" | grep -q -F -e "$ANDOR_OR"; then return 1; fi
  return 0
}

# forgets to strip the colour codes
strip_ansi() {
  cat
}

# the previous run.sh logic: no healthcheck (empty) means "nothing to assert",
# and a substring match lets `unhealthy` through
ck_health_ok() {
  case "${1:-}" in
    ""|*healthy*) return 0 ;;
  esac
  return 1
}

# only looks for the subcommand name: `CMD-SHELL`, a wrapper or a trailing
# `|| true` still match
ck_healthcmd_ok() {
  case "${1:-}" in
    *pigeon-node*health*) return 0 ;;
  esac
  return 1
}

# canary_variants: only the raw spelling (a hex or base64 copy of the secret goes unseen)
canary_variants() {
  case "${1:-}" in
    "") return 2 ;;
  esac
  printf '%s\n' "$1"
}

# canary_patterns_file: forgets every secret after the first
canary_patterns_file() {
  [ $# -ge 2 ] || return 2
  printf '%s\n' "$(canary_variants "$2")" >"$1"
}

# canary_scan: a path that does not exist, no paths and grep errors read as
# "clean"; only the first path is searched
canary_scan() {
  [ $# -ge 2 ] || return 0
  cs_hits=$(grep -r -a -l -F -f "$1" -- "$2") || return 0
  printf '%s\n' "$cs_hits"
  return 1
}

# canary_bytes_variants: lower hex only (the upper-case hex, the Debug lists and
# the base64 spellings of a binary key go unseen)
canary_bytes_variants() {
  cbv_hex=$(canary_hex_normal "${1:-}") || return 2
  printf '%s\n' "$cbv_hex"
}

# canary_scan_raw: reads the pattern file as the first line only, and a file
# whose dump holds the bytes after a zero byte passes (it stops at the first NUL)
canary_scan_raw() {
  [ $# -ge 2 ] || return 2
  [ -s "$1" ] || return 2
  csr_first=$(head -n 1 "$1")
  csr_rc=0
  for csr_path in "$@"; do
    [ "$csr_path" = "$1" ] && continue
    [ -e "$csr_path" ] || return 2
    csr_hits=$(find "$csr_path" -type f | while IFS= read -r csr_file; do
      if od -An -v -tx1 <"$csr_file" | tr -s ' \n' ' ' | grep -q -F -- "$csr_first"; then printf '%s\n' "$csr_file"; fi
    done)
    if [ -n "$csr_hits" ]; then printf '%s\n' "$csr_hits"; csr_rc=1; fi
  done
  return "$csr_rc"
}

# canary_scan_all: the text patterns only; the raw bytes are never looked for
canary_scan_all() {
  [ $# -ge 3 ] || return 2
  canary_scan "$1" "$@"
  csa_rc=$?
  return "$csa_rc"
}

# canary_new_bytes: counts every byte that is new or different, zeros included
# (a page that grew with zeros, or a wiped one, looks like a stored blob), and
# reads a missing before directory as empty
canary_new_bytes() {
  [ -d "${2:-}" ] || return 2
  cnb_total=0
  for cnb_new in "$2"/*; do
    [ -f "$cnb_new" ] || continue
    cnb_old="${1:-}/${cnb_new##*/}"
    [ -f "$cnb_old" ] || cnb_old=/dev/null
    cnb_diff=$(cmp -l "$cnb_old" "$cnb_new" 2>&1 | grep -c '^ *[0-9]')
    cnb_grow=$(( $(wc -c <"$cnb_new") - $(wc -c <"$cnb_old") ))
    [ "$cnb_grow" -gt 0 ] || cnb_grow=0
    cnb_total=$(( cnb_total + cnb_diff + cnb_grow ))
  done
  printf '%s\n' "$cnb_total"
}

# ck_blob_stored: any new byte is a blob, whatever the minimum says
ck_blob_stored() {
  cbs_count=$(canary_new_bytes "${1:-}" "${2:-}") || return 2
  [ "$cbs_count" -gt 0 ]
}

# ck_blob_removed: always "removed" (unrelated churn in the window passes)
ck_blob_removed() {
  return 0
}

# ck_no_hot_journal: never looks for a journal file
ck_no_hot_journal() {
  return 0
}

# canary_derive_oracle: answers with the values of vector 1 whatever the seed
# (the constants of the flow agree with it, every other seed is mis-derived)
canary_derive_oracle() {
  printf '%s\n%s\n%s\n%s\n' "$CANARY_VECTOR_IDENTITY_OKM" "$CANARY_VECTOR_IDENTITY_KEY" "$CANARY_VECTOR_HISTORY_KEY" "$CANARY_VECTOR_IDENTITY_OKM"
}

# canary_vector_rows: the first row of the table only, and never an error
canary_vector_rows() {
  canary_vector_rows_first=$(awk '/seed: "/ { n++ } n == 1' "${1:-/dev/null}" | head -n 4)
  printf '%s\n' "$canary_vector_rows_first" | sed -n 's/.*"\(.*\)".*/\1/p' | paste -s -d' ' -
}

# node_listen_addr: the first LISTEN line, whatever it holds (QUIC, loopback, wrong port)
node_listen_addr() {
  nl_addr=$(printf '%s\n' "${1:-}" | awk '$1 == "LISTEN" { print $2; exit }')
  [ -n "$nl_addr" ] || return 1
  printf '%s\n' "$nl_addr"
}

# ck_tcp_listen_ok: reads the first LISTEN line only, and refuses only the text
# `quic-v1` (the `exit` of the buggy node_listen_addr above; a later quic-v1
# line, a draft-29 `quic` line and a bare UDP line pass)
ck_tcp_listen_ok() {
  tl_first=$(printf '%s\n' "${1:-}" | awk '$1 == "LISTEN" { print $2; exit }')
  [ -n "$tl_first" ] || return 1
  case "$tl_first" in
    *quic-v1*) return 1 ;;
  esac
  return 0
}

# ck_listen_env_tcp_ok: looks at the first comma entry only
ck_listen_env_tcp_ok() {
  le_first=${1%%,*}
  case "$le_first" in
    /ip4/*/tcp/[0-9]*|/ip6/*/tcp/[0-9]*) return 0 ;;
  esac
  return 1
}

# ck_kept_profile_refusal_ok: any text that says `kept` passes (the old wording
# `is unconfirmed and is kept`, a refusal without the ways to settle it)
ck_kept_profile_refusal_ok() {
  case "${1:-}" in
    *kept*) return 0 ;;
  esac
  return 1
}

# ck_payload_match_ok: a substring is enough ("no payload matches" passes)
ck_payload_match_ok() {
  printf '%s\n' "${1:-}" | grep -q -F 'payload matches'
}

# re-raises the trap's $? as is: a set -u abort seen as 0 exits green
trap_exit_status() {
  echo "${1:-0}"
}

# ck_profile_files_ok: a directory that exists is enough (empty files, a missing
# key file and files of another profile pass)
ck_profile_files_ok() {
  [ -d "${1:-}" ]
}

# lists everything on the daemon (no filter) and takes any name: removes another
# process's resources and lets a bad prefix widen the sweep
stale_sweep() {
  for ss_kind in "ps -a --format {{.Names}}" "volume ls --format {{.Name}}" "network ls --format {{.Name}}"; do
    # shellcheck disable=SC2046,SC2086 # ids and the kind are split on purpose
    ss_ids=$(docker $ss_kind) || return 1
    # shellcheck disable=SC2086 # ids are split on purpose
    case "$ss_kind" in
      ps*) [ -z "$ss_ids" ] || docker rm -f -v $ss_ids >/dev/null || return 1 ;;
      volume*) [ -z "$ss_ids" ] || docker volume rm $ss_ids >/dev/null || return 1 ;;
      *) [ -z "$ss_ids" ] || docker network rm $ss_ids >/dev/null || return 1 ;;
    esac
  done
}
