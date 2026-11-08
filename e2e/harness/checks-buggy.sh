# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Planted-bug control for the e2e check functions (PS-013).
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
export PLANTED="user uids mounts tmpfs caps secopt networks vols pcap connected count volume_leaks andor strip_ansi health healthcmd canary_variants canary_patterns canary_scan listen_addr tcp_listen listen_env kept_profile payload_match profile_files trap_status"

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

# the old run.sh baseline: it listed only the DANGLING volumes before the run, so
# a volume that was in use before and turned dangling during the run was "new".
# From the raw inputs of the real function that is the same as an empty
# baseline: nothing of <before> is subtracted. Input validation is the real one.
volume_leaks() {
  ck_volume_names_ok "${1:-}" || return 2
  ck_volume_names_ok "${2:-}" || return 2
  vl_new=$(printf '%s\n' "${2:-}" | awk 'NF && !($1 in out) { out[$1] = 1; print $1 }')
  if [ -z "$vl_new" ]; then return 0; fi
  printf '%s\n' "$vl_new"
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
