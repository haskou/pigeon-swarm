# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Pure check functions of the e2e harness. Sourced by run.sh and by
# selftest.sh; no function here talks to Docker, so selftest.sh can prove with
# fixed inputs that each one fails on the silent-pass cases.
#
# Convention: `ck_*` return 0 = the property holds, 1 = it does not. Empty or
# malformed input never passes.
# POSIX sh only (the harness runs on macOS and in busybox/dash).

# ck_user_ok <Config.User>: a numeric non-root uid, optionally ":gid" with a
# numeric non-root gid ("65532:0" puts the process in the root group: refused).
# Names are refused on purpose: "nonroot" cannot be verified without /etc/passwd.
ck_user_ok() {
  case "${1:-}" in
    ""|*[!0-9:]*|*:*:*|:*|*:) return 1 ;;
  esac
  uid=${1%%:*}
  [ "$uid" -gt 0 ] || return 1
  case "$1" in
    *:*) gid=${1#*:}; [ "$gid" -gt 0 ] ;;
  esac
}

# ck_uids_ok <uids>: whitespace/newline separated uids of every process in the
# container. Fails when empty, when ANY entry is not a positive number, in
# particular any 0 ("0 65532" must fail, the sort order puts 0 first).
ck_uids_ok() {
  seen=0
  for u in ${1:-}; do
    case "$u" in
      ""|*[!0-9]*) return 1 ;;
      *) [ "$u" -gt 0 ] || return 1 ;;
    esac
    seen=$((seen + 1))
  done
  [ "$seen" -gt 0 ]
}

# ck_mounts_ok <mounts> [key]: one line per mount, "type:destination:rw:name".
# Without the second word: passes only for EXACTLY ONE mount, a NAMED volume on
# /data, read-write (the dht, which holds no key). With the word `key` (a node,
# ADR 0031 section 5.1): EXACTLY TWO mounts, that volume and one NAMED volume on
# /run/secrets/pigeon-operator-key, read-only (the operator key file, mounted
# as a single file of a volume of its own, never of the volume that holds
# /data). A name of 64 hex digits is an anonymous volume (the image declares
# VOLUME /data, so a compose file that forgets the volume gets one) and is
# refused: it is not the per-node named volume the topology promises. Docker
# lists the `tmpfs:` shorthand in HostConfig.Tmpfs, not in .Mounts: see
# ck_tmpfs_ok.
ck_mounts_ok() {
  count=0
  okline=0
  keyline=0
  # shellcheck disable=SC2162
  while IFS= read line; do
    [ -n "$line" ] || continue
    count=$((count + 1))
    case "$line" in
      volume:/data:true:?*)
        name=${line#volume:/data:true:}
        if ! printf '%s\n' "$name" | grep -E -q '^[0-9a-f]{64}$'; then okline=$((okline + 1)); fi ;;
      volume:/run/secrets/pigeon-operator-key:false:?*)
        name=${line#volume:/run/secrets/pigeon-operator-key:false:}
        if ! printf '%s\n' "$name" | grep -E -q '^[0-9a-f]{64}$'; then keyline=$((keyline + 1)); fi ;;
    esac
  done <<EOF
${1:-}
EOF
  if [ "${2:-}" = key ]; then
    [ "$count" -eq 2 ] && [ "$okline" -eq 1 ] && [ "$keyline" -eq 1 ]
  else
    [ "$count" -eq 1 ] && [ "$okline" -eq 1 ] && [ "$keyline" -eq 0 ]
  fi
}

# ck_tmpfs_ok <`{{json .HostConfig.Tmpfs}}`>: no tmpfs mount at all. Compose
# `tmpfs:` lands in HostConfig.Tmpfs, NOT in .Mounts, so ck_mounts_ok cannot
# see it; a writable tmpfs would break "writable only on /data". The json
# template prints `null` (unset) or `{}`; anything else fails, and so does
# empty input (the inspect failed: nothing was proven).
ck_tmpfs_ok() {
  case "${1:-}" in
    null|"{}") return 0 ;;
  esac
  return 1
}

# ck_caps_ok <CapDrop> <CapAdd>: drop is exactly ALL, nothing added.
ck_caps_ok() {
  drop=$(printf '%s' "${1:-}" | tr -s ' \n' '  ' | sed 's/^ //; s/ $//')
  add=$(printf '%s' "${2:-}" | tr -d ' \n')
  [ "$drop" = ALL ] && [ -z "$add" ]
}

# ck_secopt_ok <SecurityOpt, whitespace separated>: no-new-privileges is set to
# true, spelled exactly `no-new-privileges`, `no-new-privileges:true` or
# `no-new-privileges=true`. `:false`/`=false`, any other value, a lookalike
# (`no-new-privileges-x`) and a contradictory second entry fail.
ck_secopt_ok() {
  seen=0
  for o in ${1:-}; do
    case "$o" in
      no-new-privileges|no-new-privileges:true|no-new-privileges=true) seen=1 ;;
      no-new-privileges*) return 1 ;;
    esac
  done
  [ "$seen" -eq 1 ]
}

# ck_networks_ok <networks> <expected>: the container is on exactly one network
# and it is the expected one.
ck_networks_ok() {
  have=$(printf '%s' "${1:-}" | tr -s ' \n' '  ' | sed 's/^ //; s/ $//')
  [ -n "${2:-}" ] && [ "$have" = "$2" ]
}

# ck_no_shared_volumes <volume names, whitespace separated>: no name repeats.
# An empty list fails (nothing was collected, so nothing was proven).
ck_no_shared_volumes() {
  [ -n "$(printf '%s' "${1:-}" | tr -d ' \n')" ] || return 1
  # shellcheck disable=SC2086 # the list is whitespace separated on purpose
  dups=$(printf '%s\n' ${1:-} | sort | uniq -d | wc -l | tr -d ' ')
  [ "$dups" = 0 ]
}

# ck_pcap_magic_ok <first 4 bytes as lowercase hex>
ck_pcap_magic_ok() {
  case "${1:-}" in
    d4c3b2a1|a1b2c3d4|4d3cb2a1|a1b23c4d) return 0 ;;
  esac
  return 1
}

# ck_connected_ok <log text> <peer id>: the log has a `connected peer_id=<id>`
# line (the node logs it with tracing). "disconnected" does not count, an empty
# peer id never matches. ANSI colour codes must be stripped by the caller
# (strip_ansi).
ck_connected_ok() {
  [ -n "${2:-}" ] || return 1
  printf '%s\n' "${1:-}" | grep -E -q "(^|[ :])connected peer_id=$2([^A-Za-z0-9]|\$)"
}

# ck_health_ok <State.Health.Status> <mode>: the container reports `healthy`.
# In real mode an EMPTY status fails: it means the container has no healthcheck
# at all (docker prints nothing for .State.Health), which used to read as "no
# healthcheck defined, nothing to assert". `starting`, `unhealthy` and any
# lookalike fail too. Stub mode has no node to ask, so there the healthcheck is
# switched off (E2E_HEALTH_DISABLE) and an empty status is the expected one.
ck_health_ok() {
  case "${2:-}" in
    real) [ "${1:-}" = healthy ] ;;
    stub) [ -z "${1:-}" ] || [ "$1" = healthy ] ;;
    *) return 1 ;;
  esac
}

# ck_healthcmd_ok <`{{json .Config.Healthcheck.Test}}`>: the healthcheck is
# exactly the exec form of the node's own subcommand. A shell form (`CMD-SHELL`,
# the image has no shell), `CMD true` or a different binary would make
# `healthy` prove nothing about the node.
ck_healthcmd_ok() {
  [ "${1:-}" = '["CMD","/usr/local/bin/pigeon-node","health"]' ]
}

# ck_tcp_listen_ok <node stdout>: the node printed at least one line and EVERY
# line, trailing CR removed, is exactly
# `LISTEN /ip4|ip6/<address>/tcp/<port>/p2p/<peer id>`. The node's stdout holds
# only LISTEN lines (guide "Logs"), so any other line (a quic-v1 or draft-29
# `quic` address, any /udp/, webrtc-direct, an extra field, a `docker compose
# logs` prefix such as `node1 | `, text) fails, and so does empty input. The
# whole text is read, never the first LISTEN line only.
ck_tcp_listen_ok() {
  printf '%s\n' "${1:-}" | awk '
    { sub(/\r$/, ""); lines++ }
    $0 !~ /^LISTEN \/ip(4\/[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+|6\/[0-9A-Fa-f:.]+)\/tcp\/[0-9]+\/p2p\/[A-Za-z0-9]+$/ { bad = 1 }
    END { exit !(lines > 0 && !bad) }'
}

# ck_listen_env_tcp_ok <PIGEON_LISTEN as `docker inspect` shows it>: the variable
# is set and EVERY comma separated entry is `/ip4|ip6/<address>/tcp/<port>` (no
# UDP, no QUIC, no empty entry). Unset or empty fails: a node whose listen
# address is its default is not proven by the environment.
ck_listen_env_tcp_ok() {
  printf '%s\n' "${1:-}" | awk '
    NR > 1 { bad = 1 }
    {
      entries = split($0, entry, ",")
      for (i = 1; i <= entries; i++) {
        if (entry[i] !~ /^\/ip(4\/[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+|6\/[0-9A-Fa-f:.]+)\/tcp\/[0-9]+$/) bad = 1
      }
      seen = 1
    }
    END { exit !(seen && !bad && length($0) > 0) }'
}

# ck_kept_profile_refusal_ok <CLI stderr>: the CLI refused a recovery and kept
# the profile, in the words of the kept-profile refusal of `pigeon-cli`
# (crates/cli/src/commands/error.rs, UnconfirmedProfile): `the profile at <file>
# is kept: leave the file where it is`, with the two ways to settle it
# (`recover --finish`, `recover --give-up`). Text of an older wording, a
# refusal that removes the profile and empty input fail. The selftest feeds it
# its own fixed text, so it does not follow the CLI: when the CLI wording
# changes, the live F08a flow and its assertions fail until this check is
# updated.
ck_kept_profile_refusal_ok() {
  kp_text=${1:-}
  for kp_part in 'the profile at ' 'is kept: leave the file where it is' 'recover --finish' 'recover --give-up'; do
    case "$kp_text" in
      *"$kp_part"*) ;;
      *) return 1 ;;
    esac
  done
  case "$kp_text" in
    *"remove the file"*|*"recover again"*) return 1 ;;
  esac
  return 0
}

# strip_ansi: stdin -> stdout without ESC [ ... m sequences.
strip_ansi() {
  esc=$(printf '\033')
  sed "s/${esc}\\[[0-9;]*m//g"
}

# ck_count_ok <n> <expected>: both numeric and equal (counts of leftovers).
ck_count_ok() {
  case "${1:-}" in ""|*[!0-9]*) return 1 ;; esac
  case "${2:-}" in ""|*[!0-9]*) return 1 ;; esac
  [ "$1" -eq "$2" ]
}

# ck_flows_ran <artifacts dir> <mode>: the F01 and F08a flows that the harness runs
# in place of their own runners ran and were scanned. A flow writes the node
# standard output into its artifacts folder while it runs, and its canary scan
# writes the result file of its last place (F01: `disk`, F08a: `traffic`) when it
# ends, so a harness that skipped a flow or its scan lacks one of the files.
# Mode `stub` runs no flow and passes; any other mode, an empty folder name and a
# flow folder without those files fail.
ck_flows_ran() {
  case "${2:-}" in
    real) ;;
    stub) return 0 ;;
    *) return 1 ;;
  esac
  [ -n "${1:-}" ] || return 1
  [ -f "$1/f01/node.stdout" ] || return 1
  [ -f "$1/f01/scan-disk.txt" ] || return 1
  [ -f "$1/f08/node.stdout" ] || return 1
  [ -f "$1/f08/scan-traffic.txt" ] || return 1
}

# ck_volume_names_ok <raw `docker volume ls -q` text>: every non-blank line is a
# valid docker volume name ([A-Za-z0-9][A-Za-z0-9_.-]*). Anything else (an error
# message that reached stdout, a name with a glob character or a space) fails:
# volume_leaks splits the lists on whitespace, so a malformed line must never get
# that far. grep exits 1 when every line is fine, and 0 or 2 are both a failure.
ck_volume_names_ok() {
  vn_rc=0
  vn_bad=$(printf '%s\n' "${1:-}" | grep -v -E '^([A-Za-z0-9][A-Za-z0-9_.-]*)?$') || vn_rc=$?
  if [ "$vn_rc" -eq 1 ]; then return 0; fi
  if [ "$vn_rc" -eq 0 ]; then
    echo "ck_volume_names_ok: not volume names: $(printf '%s' "$vn_bad" | tr '\n' ' ')" >&2
  else
    echo "ck_volume_names_ok: grep failed with exit code $vn_rc" >&2
  fi
  return 1
}

# The one label of every volume the harness creates: compose.yml gives it to its
# volumes and every explicit volume create of the flows passes it. The final leak
# check counts a leaked volume by this label, so a volume another process creates
# on the shared Docker daemon (such as `pigeon-target-psNNNN`) never fails a run.
# Exported: compose.yml interpolates it.
export E2E_VOLUME_LABEL="pigeon.e2e=harness"

# ck_prefixes_ok <prefixes, whitespace separated>: at least one, each of
# [a-z0-9][a-z0-9-]* (the run prefixes of the harness: the compose project and
# the name prefix of every flow). An empty list or any other token fails.
ck_prefixes_ok() {
  # awk reads the words as text: an unquoted shell loop would glob a `*`.
  pf_out=$(printf '%s\n' "${1:-}" | awk '
    {
      for (i = 1; i <= NF; i++) {
        n++
        if ($i !~ /^[a-z0-9][a-z0-9-]*$/) { print "ck_prefixes_ok: not a run prefix: " $i; bad = 1 }
      }
    }
    END {
      if (n == 0) { print "ck_prefixes_ok: no run prefix given"; bad = 1 }
      exit bad
    }') || { printf '%s\n' "$pf_out" >&2; return 1; }
  return 0
}

# volume_leaks <before> <labelled> <dangling> <prefixes>: the whole leak
# computation of a run.
#   <before>    raw `docker volume ls -q`: EVERY volume that existed before the run
#   <labelled>  raw `docker volume ls -q -f dangling=true -f label=$E2E_VOLUME_LABEL`,
#               taken after teardown
#   <dangling>  raw `docker volume ls -q -f dangling=true`, taken after teardown
#   <prefixes>  the run's own name prefixes, whitespace separated ($PROJECT and the
#               prefix of every flow)
# Prints the dangling volumes that did not exist at all before the run and that
# are the harness's, one name per line: carrying the label; or anonymous (a
# 64-hex-digit name: an image `VOLUME` line made it, and an anonymous volume has no
# harness label to carry); or named `<prefix>-*` or `<prefix>_*` for one of the run
# prefixes (an implicit create by `-v name:/x` or `--mount`, which makes an
# unlabelled volume). Any other named volume is another process's and is ignored.
# Exit 0 = no leak, 1 = leaks (printed), 2 = malformed input (reason on stderr;
# nothing was proven). The baseline must be ALL volumes, not only the dangling
# ones: a volume that was in use before and turned dangling during the run
# (another process's container exited on the shared daemon) is not new, and a
# dangling-only baseline reports it as a leak.
volume_leaks() {
  ck_volume_names_ok "${1:-}" || return 2
  ck_volume_names_ok "${2:-}" || return 2
  ck_volume_names_ok "${3:-}" || return 2
  ck_prefixes_ok "${4:-}" || return 2
  vl_new=$({ printf '%s\n' "${1:-}" | sed 's/^/b /'; printf '%s\n' "${2:-}" | sed 's/^/l /'; printf '%s\n' "${3:-}" | sed 's/^/d /'; } |
    awk -v prefixes="${4:-}" '
      BEGIN { np = split(prefixes, pre, " ") }
      $1 == "b" && NF == 2 { seen[$2] = 1 }
      $1 == "l" && NF == 2 { cand[$2] = 1 }
      $1 == "d" && NF == 2 {
        if ($2 ~ /^[0-9a-f]+$/ && length($2) == 64) cand[$2] = 1
        for (i = 1; i <= np; i++) {
          if (index($2, pre[i] "-") == 1 || index($2, pre[i] "_") == 1) cand[$2] = 1
        }
      }
      END { for (n in cand) if (!(n in seen)) print n }' | LC_ALL=C sort)
  if [ -z "$vl_new" ]; then return 0; fi
  printf '%s\n' "$vl_new"
  return 1
}

# ck_volume_creates_labelled <script text>: the live text of every harness script
# (the selftest hands it all of e2e/**/*.sh) holds at least one explicit volume
# create (the words `docker volume create`) and every one carries the label
# argument. The command is the logical line: a backslash continuation joins the
# next line. The create and the continuation are read on the RAW line, so a ` #`
# inside a string can hide neither; only the label test reads the text with
# trailing comments stripped, so a label in a comment does not count (a ` #` in a
# string before the label makes a false red, never a silent pass). Comment-only
# lines are skipped, so a create in a comment is ignored. The volumes of
# compose.yml are checked by ck_compose_volumes_anchored; an implicit create by
# `-v name:/x` is caught at run time by the prefix leg of volume_leaks.
ck_volume_creates_labelled() {
  # shellcheck disable=SC2016 # the text of the argument, not an expansion
  vc_need='--label "$E2E_VOLUME_LABEL"'
  vc_out=$(printf '%s\n' "${1:-}" | awk -v need="$vc_need" '
    function check() {
      if (raw ~ /docker[ \t]+volume[ \t]+create/) {
        n++
        if (index(live, need) == 0) { print "line " first ": volume create without " need ": " raw; bad = 1 }
      }
      raw = ""; live = ""
    }
    {
      line = $0
      sub(/^[ \t]+/, "", line)
      if (raw == "" && line ~ /^#/) next
      code = line
      sub(/[ \t]+#.*$/, "", code)
      if (raw == "") first = NR
      raw = raw " " line
      live = live " " code
      if (line ~ /\\$/) next
      check()
    }
    END {
      if (raw != "") check()
      if (n == 0) { print "no volume create found: the check read nothing"; bad = 1 }
      exit bad
    }') || { printf '%s\n' "$vc_out" >&2; return 1; }
  return 0
}

# ck_compose_volumes_anchored <compose.yml text>: the one top-level `volumes:` key
# lists only entries `  <name>: *volume`, at least one, and the anchor
# `x-volume: &volume` holds the live line that sets the harness label, with the
# default of the interpolation equal to E2E_VOLUME_LABEL. Comment-only lines and
# trailing comments are not live text.
ck_compose_volumes_anchored() {
  cv_want="  labels: [\"\${E2E_VOLUME_LABEL:-$E2E_VOLUME_LABEL}\"]"
  cv_out=$(printf '%s\n' "${1:-}" | awk -v want="$cv_want" '
    {
      line = $0
      sub(/[ \t]+$/, "", line)
      if (line ~ /^[ \t]*#/ || line == "") next
      sub(/[ \t]+#.*$/, "", line)
      if (line !~ /^[ \t]/) {
        section = "other"
        if (line == "x-volume: &volume") { section = "anchor"; anchors++ }
        if (line == "volumes:") { section = "volumes"; tops++ }
        next
      }
      if (section == "anchor" && line == want) labelled = 1
      if (section == "volumes") {
        if (line ~ /^  [A-Za-z0-9_.-]+: \*volume$/) n++
        else { print "compose volume not on the labelled anchor: " line; bad = 1 }
      }
    }
    END {
      if (anchors != 1) { print "compose: expected exactly one x-volume: &volume anchor, found " anchors + 0; bad = 1 }
      if (!labelled) { print "compose: the anchor lacks the live line " want; bad = 1 }
      if (tops != 1) { print "compose: expected exactly one top-level volumes: key, found " tops + 0; bad = 1 }
      if (n == 0) { print "compose: no volume found"; bad = 1 }
      exit bad
    }') || { printf '%s\n' "$cv_out" >&2; return 1; }
  return 0
}

# Operator spellings, kept in variables so no line of this file (the harness
# scans its own scripts) holds both operators.
ANDOR_AND='&&'
ANDOR_OR='||'

# andor_chain_lines <script text>: "<line>: <command>" for every command that
# holds both the AND operator and the OR operator. `a AND b OR c` is not
# if/else (c also runs when b fails). The command is the logical line: a
# backslash continuation and a line that ends in an operator are joined to the
# next one; comment-only lines are skipped. Conservative on purpose: operators
# inside a string or a $( ) count too, reword the line instead of excusing it.
andor_chain_lines() {
  printf '%s\n' "${1:-}" | awk -v a="$ANDOR_AND" -v o="$ANDOR_OR" '
    function flush() { if (index(cmd, a) && index(cmd, o)) print first ": " cmd; cmd = "" }
    /^[ \t]*#/ { next }
    {
      line = $0
      sub(/^[ \t]+/, "", line)
      sub(/[ \t]+$/, "", line)
      if (cmd == "") first = NR
      more = 0
      if (line ~ /\\$/) { sub(/\\$/, "", line); sub(/[ \t]+$/, "", line); more = 1 }
      else if (line ~ /(&&|\|\|)$/) more = 1
      cmd = (cmd == "") ? line : cmd " " line
      if (!more) flush()
    }
    END { if (cmd != "") flush() }'
}

# ck_no_andor_chains <script text>: the script has no AND-OR chain (see
# andor_chain_lines; offenders are listed on stderr). Empty text fails: an
# unreadable script proved nothing.
ck_no_andor_chains() {
  [ -n "$(printf '%s' "${1:-}" | tr -d ' \t\n')" ] || return 1
  ac_found=$(andor_chain_lines "$1")
  if [ -z "$ac_found" ]; then return 0; fi
  printf '%s\n' "$ac_found" >&2
  return 1
}

# trap_exit_status <status seen by the EXIT trap>: the status the script must
# exit with. Some shells (macOS /bin/sh, bash in POSIX mode) run the EXIT trap
# with $? = 0 after a `set -u` unbound-variable abort in the main shell, so a
# trap that re-raises its $? turns the abort into a green exit. Every normal
# end of run.sh clears the trap first (`trap - EXIT`), so a trap that fires
# with 0 can only be an abort: 2 (setup problem). Any other status is the
# original one and is re-raised unchanged. Malformed input is also 2.
trap_exit_status() {
  case "${1:-}" in
    0) echo "e2e: aborted with status 0 (set -u unbound variable?): exiting 2" >&2; echo 2 ;;
    [1-9]|[1-9][0-9]|[1-9][0-9][0-9]) echo "$1" ;;
    *) echo "e2e: EXIT trap saw a malformed status '${1:-}': exiting 2" >&2; echo 2 ;;
  esac
}
