# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Helpers shared by the red flows (the _f* directories next to this one), one home
# for what every flow needs: the red.sh runner (m2_red_main), the dry-case runner of
# the selftest.sh files (m2_dry), the whole-line token readers and the small Docker
# helpers (address, volume, file into a volume, cleanup, canary scan), the CLI run
# (m2_cli, m2_copies_run, m2_read_run) and the node restarts (m2_start_nodes). POSIX sh
# only. Sourced by red.sh (after the F01 files, contract.sh and topology.sh) and by
# the Docker-free selftest.sh files; the pure helpers need no Docker. Its own cases
# are in selftest.sh of this directory.

# ---- pure text helpers -----------------------------------------------------------

# m2_flat <text>: one line (line breaks become `|`), at most 200 characters, for a
# RED message.
m2_flat() {
  printf '%s' "${1:-}" | tr '\n' '|' | cut -c1-200
}

# m2_flat_tail <text>: the last two lines of the text as one line, the last 200
# characters of it: the end of an error output holds the reason, the start holds
# the log noise.
m2_flat_tail() {
  printf '%s\n' "${1:-}" | tail -n 2 | LC_ALL=C awk '
    NR > 1 { text = text "|" }
    { text = text $0 }
    END { print (length(text) > 200) ? substr(text, length(text) - 199) : text }'
}

# m2_counter <status text> <name>: prints <n> of the one whole line `<name>=<n>`
# (decimal, no leading zero, at most 18 digits). Exit 1 and nothing printed when
# the line is absent, appears twice or has another shape: a name that only ends
# like the token, a longer value or a changed spelling does not match.
m2_counter() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v name="${2:-}" '
    BEGIN { prefix = name "=" }
    index($0, prefix) == 1 {
      value = substr($0, length(prefix) + 1)
      if (value ~ /^(0|[1-9][0-9]*)$/ && length(value) <= 18) { n++; found = value } else { n += 2 }
    }
    END { if (n != 1) exit 1; print found }'
}

# m2_is_count <text> [max digits]: a decimal number without a leading zero, at
# least 1, of at most 9 digits (or the given number).
m2_is_count() {
  case "${1:-}" in ""|*[!0-9]*|0*) return 1 ;; esac
  [ "${#1}" -le "${2:-9}" ]
}

# m2_label_line <text> <label>: prints the one whole line that starts with the
# label and a space, and nothing else; exit 1 when there is none or two.
m2_label_line() {
  ml_found=$(printf '%s\n' "${1:-}" | LC_ALL=C awk -v label="${2:-}" 'index($0, label " ") == 1 { n++; line = $0 } END { if (n == 1) print line; else exit 1 }') || return 1
  printf '%s\n' "$ml_found"
}

# m2_list_version <fetch-records text>: the number of the one line
# `DeviceList-version <n>` (decimal, no leading zero, at most 9 digits).
m2_list_version() {
  mv_line=$(m2_label_line "${1:-}" DeviceList-version) || return 1
  mv_n=${mv_line#DeviceList-version }
  case "$mv_n" in ""|0*|*[!0-9]*) return 1 ;; esac
  [ "${#mv_n}" -le 9 ] || return 1
  printf '%s\n' "$mv_n"
}

# m2_hex_line <text> <label>: the one line `<label> <lower-case hex of even length>`.
m2_hex_line() {
  mh_line=$(m2_label_line "${1:-}" "${2:-}") || return 1
  mh_hex=${mh_line#"$2" }
  case "$mh_hex" in ""|*[!0-9a-f]*) return 1 ;; esac
  [ $(( ${#mh_hex} % 2 )) -eq 0 ] || return 1
  printf '%s\n' "$mh_line"
}

# m2_bridge_off <node environment text>: the environment is known and no line of
# it configures a bridge (no line starts with PIGEON_BRIDGE).
m2_bridge_off() {
  [ -n "${1:-}" ] || return 1
  if printf '%s\n' "${1:-}" | grep -q '^PIGEON_BRIDGE'; then return 1; fi
  return 0
}

# ---- the dry-case runner of the selftest.sh files -----------------------------------

M2_DRY_FAILS=0
M2_DRY_CASES=0
# m2_dry <case> <expected exit> <function> <argument>...: runs the function and
# compares its exit code with the expected one (0 holds, 1 violated).
m2_dry() {
  M2_DRY_CASES=$((M2_DRY_CASES + 1))
  md_case=$1; md_want=$2; shift 2
  md_rc=0
  "$@" >/dev/null 2>&1 || md_rc=$?
  if [ "$md_rc" != "$md_want" ]; then
    M2_DRY_FAILS=$((M2_DRY_FAILS + 1))
    echo "selftest: FAIL $md_case: expected exit $md_want, got $md_rc" >&2
  fi
}

# m2_dry_end: the summary of the cases run by m2_dry; exit 1 when one failed.
m2_dry_end() {
  if [ "$M2_DRY_FAILS" -gt 0 ]; then
    echo "selftest: $M2_DRY_FAILS of $M2_DRY_CASES cases failed" >&2
    exit 1
  fi
  echo "selftest: $M2_DRY_CASES cases passed" >&2
}

# ---- Docker helpers of the flows (they need the F01 functions and the topology) -------

# m2_addr <short name> [port]: the dialable address a node of the topology printed
# at its start (on the port, by default the node port).
m2_addr() {
  node_listen_addr "$(cat "$F01_DIR/$(m2_container "$1")-start.stdout")" "${2:-$F01_PORT}"
}

# m2_ip <short name>: the address of a node on the network of the run.
m2_ip() {
  docker inspect -f '{{(index .NetworkSettings.Networks "'"$F01_NETWORK"'").IPAddress}}' "$(m2_container "$1")"
}

# m2_node_status <short name>: the status file of a node of the topology ("" when
# it is not there; the image has no shell, so it is copied out of the data directory).
m2_node_status() {
  if docker cp "$(m2_container "$1"):/data/node-status.txt" "$F01_DIR/status-$1.txt" >"$F01_DIR/status-$1.log" 2>&1; then cat "$F01_DIR/status-$1.txt"; fi
}

# m2_volume_create <flow> <name>: a labelled volume of this run.
m2_volume_create() {
  docker volume create --label "$E2E_VOLUME_LABEL" "$2" >"$F01_DIR/volume-create-$2.log" 2>&1 \
    || { cat "$F01_DIR/volume-create-$2.log" >&2; die "$1: cannot create the volume $2"; }
  f01_own "$2"
}

# m2_put_file <flow> <container> <image> <volume> <mount> <name> <local file>: puts
# a file into an existing volume, through a created, never started container of the
# image, which is removed again.
m2_put_file() {
  mp_flow=$1; mp_container=$2; mp_image=$3; mp_volume=$4; mp_mount=$5; mp_name=$6; mp_file=$7
  docker create --name "$mp_container" -v "$mp_volume:$mp_mount" "$mp_image" >"$F01_DIR/put-create.log" 2>&1 \
    || { cat "$F01_DIR/put-create.log" >&2; die "$mp_flow: cannot create the container that fills $mp_volume"; }
  f01_own "$mp_container"
  mp_rc=0
  docker cp "$mp_file" "$mp_container:$mp_mount/$mp_name" >"$F01_DIR/put-cp.log" 2>&1 || mp_rc=$?
  docker rm -v "$mp_container" >>"$F01_DIR/put-cp.log" 2>&1 || mp_rc=$?
  if [ "$mp_rc" -ne 0 ]; then cat "$F01_DIR/put-cp.log" >&2; die "$mp_flow: cannot put $mp_name in the volume $mp_volume"; fi
}

# m2_add_member <flow> <short name> <network id> <file>: `network-member add` of the owner beside the
# running node <short name>: a one-off container with the data volume and the operator key of the
# node, and the one file <file> of the profile volume. Leaves stdout and stderr in
# $F01_DIR/member-<short name> and sets F01_RC.
m2_add_member() {
  if [ "$#" -ne 4 ]; then echo "m2_add_member: usage: m2_add_member <flow> <short name> <network id> <file>" >&2; exit 2; fi
  mam_volume=$(m2_volume "$2")
  mam_container=$(m2_container member)
  mam_dir="$F01_DIR/member-$2"
  mkdir -p "$mam_dir"
  F01_RC=0
  docker run --rm --name "$mam_container" --network none \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory 256m \
    -v "$mam_volume:/data" \
    --mount "type=volume,src=$mam_volume-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    --mount "type=volume,src=$F01_PROFILE_VOLUME,dst=/run/member,volume-subpath=$4,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" -e "PIGEON_PRIVATE_NETWORKS=$3" \
    "$F01_NODE_IMAGE" network-member add --network "$3" /run/member >"$mam_dir/stdout" 2>"$mam_dir/stderr" || F01_RC=$?
  log "$1: network-member add on $2 exited $F01_RC"
}

# m2_containers [container]...: every container of the run that holds a /data
# directory (the stand-in and the six nodes), then the given ones.
m2_containers() {
  echo "$F01_NODE $(for mc_short in $(m2_node_names); do m2_container "$mc_short"; done | tr '\n' ' ') $*"
}

# m2_cleanup_owned <flow> <containers> <volumes> [networks]: removes the listed
# containers, volumes and networks that this run created (or, for containers, still
# runs), nothing else.
# A flow's cleanup_extra calls it before m2_cleanup_extra and f01_cleanup.
m2_cleanup_owned() {
  mco_rc=0
  if [ "$F01_OWNED" = " " ]; then return 0; fi
  mco_names=$(docker ps -a --format '{{.Names}}') || { log "$1 cleanup: cannot list containers (reason above)"; return 1; }
  for mco_c in $2; do
    if f01_listed "$mco_names" "$mco_c" && f01_owns_or_runs "$mco_c"; then
      docker rm -f -v "$mco_c" >/dev/null || { log "$1 cleanup: could not remove container $mco_c"; mco_rc=1; }
    fi
  done
  mco_volumes=$(docker volume ls -q) || { log "$1 cleanup: cannot list volumes (reason above)"; return 1; }
  for mco_v in $3; do
    if f01_listed "$mco_volumes" "$mco_v" && f01_owns "$mco_v"; then
      docker volume rm "$mco_v" >/dev/null || { log "$1 cleanup: could not remove volume $mco_v"; mco_rc=1; }
    fi
  done
  mco_networks=$(docker network ls --format '{{.Name}}') || { log "$1 cleanup: cannot list networks (reason above)"; return 1; }
  for mco_n in ${4:-}; do
    if f01_listed "$mco_networks" "$mco_n" && f01_owns "$mco_n"; then
      docker network rm "$mco_n" >/dev/null || { log "$1 cleanup: could not remove network $mco_n"; mco_rc=1; }
    fi
  done
  return "$mco_rc"
}

# m2_scan <flow> <containers> <seed forms or -> <network secret or ""> <outsider
# containers> <secret>...: the canary scan after the last assertion, with its
# planted-copy control first. Canaries: every secret, every written form of the
# seeds (the second argument is the text of the forms, `-` for a flow that reads
# none), and the private network secret. Places: the logs of every container, the
# /data of every container, the capture. The network secret is looked for in every
# log, in the capture and on the disk of the outsiders, never on the disks of the
# members, which hold it under a seal. A control plants one copy of each canary in a place of
# each kind, and the scan must find it (exit 1).
m2_scan() {
  ms_flow=$1; ms_containers=$2; ms_forms=$3; ms_net=$4; ms_outsiders=$5; shift 5
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_RAW_PATTERNS=""
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_EXTRA=""
  f01_enabled || return 0
  mkdir -p "$F01_TMP/logs" "$F01_DIR/disk" "$F01_TMP/control/logs" "$F01_TMP/control/disk" "$F01_TMP/control/traffic"
  for ms_c in $ms_containers; do
    docker logs "$ms_c" >"$F01_TMP/logs/$ms_c.log" 2>&1 || fail "$ms_flow canary: cannot read the logs of $ms_c"
    docker cp "$ms_c:/data" "$F01_DIR/disk/$ms_c" >"$F01_DIR/cp-$ms_c.log" 2>&1 \
      || { cat "$F01_DIR/cp-$ms_c.log" >&2; fail "$ms_flow canary: cannot copy /data of $ms_c"; }
  done
  if [ -z "${F01_PCAP:-}" ]; then f01_stop_capture; fi
  canary_patterns_file "$F01_TMP/patterns" "$@" || die "$ms_flow: cannot build the canary patterns (reason above)"
  ms_seeds=""
  if [ "$ms_forms" != "-" ]; then
    ms_seeds=$(printf '%s' "$ms_forms" | grep -v '^$') || ms_seeds=""
    [ -n "$ms_seeds" ] || die "$ms_flow: no form of any seed was read, nothing to scan for"
    f01_form_patterns "$F01_TMP/patterns" "$ms_seeds" || die "$ms_flow: cannot build the seed patterns (reason above)"
  fi
  ms_pat=patterns
  if [ -n "$ms_net" ]; then
    canary_patterns_file "$F01_TMP/patterns-net" "$ms_net" || die "$ms_flow: cannot build the network secret patterns (reason above)"
    cat "$F01_TMP/patterns" >>"$F01_TMP/patterns-net"
    ms_pat=patterns-net
  fi
  ms_n=0
  for ms_secret in "$@"; do
    ms_n=$((ms_n + 1))
    printf 'log line %s\n' "$ms_secret" >"$F01_TMP/control/logs/leaky-secret-$ms_n.log"
  done
  if [ -n "$ms_net" ]; then printf 'log line %s\n' "$ms_net" >"$F01_TMP/control/logs/leaky-network-secret.log"; fi
  if [ -n "$ms_seeds" ]; then printf 'log line %s\n' "$(printf '%s\n' "$ms_seeds" | head -n 1)" >"$F01_TMP/control/logs/leaky-seed.log"; fi
  scan_control "$ms_flow" logs "$F01_TMP/$ms_pat" "$F01_TMP/control/logs"
  printf 'x %s\n' "$1" >"$F01_TMP/control/disk/leaky.db"
  if [ -n "$ms_net" ]; then printf 'x %s\n' "$ms_net" >"$F01_TMP/control/disk/leaky-network-secret.db"; fi
  scan_control "$ms_flow" disk "$F01_TMP/$ms_pat" "$F01_TMP/control/disk"
  if [ -n "$F01_PCAP" ]; then
    cat "$F01_PCAP" >"$F01_TMP/control/traffic/capture.pcap"
    printf '%s' "$1" >>"$F01_TMP/control/traffic/capture.pcap"
    if [ -n "$ms_net" ]; then printf '%s' "$ms_net" >>"$F01_TMP/control/traffic/capture.pcap"; fi
    scan_control "$ms_flow" capture-copy "$F01_TMP/$ms_pat" "$F01_TMP/control/traffic"
  else
    fail "$ms_flow canary control: there is no valid capture to plant a secret in (see the capture checks above)"
  fi
  scan_place "$ms_flow" logs "$F01_TMP/$ms_pat" "$F01_TMP/logs"
  for ms_c in $ms_containers; do
    ms_disk_pat=patterns
    if [ -n "$ms_net" ]; then
      case " $ms_outsiders " in *" $ms_c "*) ms_disk_pat=patterns-net ;; esac
    fi
    scan_place "$ms_flow" "disk-$ms_c" "$F01_TMP/$ms_disk_pat" "$F01_DIR/disk/$ms_c"
  done
  if [ -n "$F01_PCAP" ]; then scan_place "$ms_flow" traffic "$F01_TMP/$ms_pat" "$F01_PCAP"
  else fail "$ms_flow canary: no valid capture, the traffic was not scanned"; fi
}

# ---- the CLI and the node restarts of the M2 flows ------------------------------------

# m2_cli <flow> <password> <share volume or -> <network> <run> <profile file> <tail>
# <command> [argument]...: one run of the CLI on a profile of the profile volume,
# with the share volume mounted on /share (`-` mounts none). The password is the
# first line of standard input, then <tail>. Leaves stdout and stderr in
# $F01_DIR/<run> and sets F01_RC. A run that does not end inside
# $M2_CLI_HANG_SECONDS (a flow that sets it) is killed. A missing or empty
# argument is a usage problem: exit 2, no run.
m2_cli() {
  if [ "$#" -lt 8 ]; then echo "m2_cli: usage: m2_cli <flow> <password> <share volume or -> <network> <run> <profile file> <tail> <command> [argument]..." >&2; exit 2; fi
  mcl_flow=$1; mcl_password=$2; mcl_share=$3; mcl_network=$4; mcl_run=$5; mcl_profile=$6; mcl_tail=$7; mcl_command=$8; shift 8
  for mcl_required in "$mcl_flow" "$mcl_password" "$mcl_share" "$mcl_network" "$mcl_run" "$mcl_profile" "$mcl_command"; do
    if [ -z "$mcl_required" ]; then echo "m2_cli: an argument before the tail is empty (flow '$mcl_flow', run '$mcl_run')" >&2; exit 2; fi
  done
  mcl_share_mount=""
  if [ "$mcl_share" != "-" ]; then mcl_share_mount="-v $mcl_share:/share"; fi
  mcl_hang=""
  if [ -n "${M2_CLI_HANG_SECONDS:-}" ]; then mcl_hang="timeout $M2_CLI_HANG_SECONDS"; fi
  mkdir -p "$F01_DIR/$mcl_run"
  F01_RC=0
  # shellcheck disable=SC2086 # the volume and network names hold no blank; mcl_hang and mcl_share_mount are options
  printf '%s\n%s' "$mcl_password" "$mcl_tail" \
    | $mcl_hang docker run -i --name "$F01_CLI" --network "$mcl_network" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -v "$F01_PROFILE_VOLUME:/profile" $mcl_share_mount "$F01_CLI_IMAGE" \
      "$mcl_command" --profile "/profile/$mcl_profile" "$@" >"$F01_DIR/$mcl_run/stdout" 2>"$F01_DIR/$mcl_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "$mcl_flow: could not remove $F01_CLI"
}

# m2_copies_run <flow> <password> <share volume> <run> <node> <object id>: the copies of the
# object through <node>, as alice; the answer is the stdout of the run.
m2_copies_run() {
  if [ "$#" -ne 6 ]; then echo "m2_copies_run: usage: m2_copies_run <flow> <password> <share volume> <run> <node> <object id>" >&2; exit 2; fi
  m2_cli "$1" "$2" "$3" "$F01_NETWORK" "$4" alice.db "" copies --node "$(m2_addr "$5")" --network "$F01_SERVED_HEX" --object "$6"
  cat "$F01_DIR/$4/stdout"
}

# m2_read_run <flow> <password> <share volume> <run> <node> <object id>: a read of the
# object through <node>, as alice; the answer is the stdout of the run.
m2_read_run() {
  if [ "$#" -ne 6 ]; then echo "m2_read_run: usage: m2_read_run <flow> <password> <share volume> <run> <node> <object id>" >&2; exit 2; fi
  m2_cli "$1" "$2" "$3" "$F01_NETWORK" "$4" alice.db "" get-object --node "$(m2_addr "$5")" --network "$F01_SERVED_HEX" --object "$6"
  cat "$F01_DIR/$4/stdout"
}

# m2_start_nodes <flow> <short names> [docker run argument]...: removes the
# container of each node (a space-separated list) and starts it again on its own volume with
# the options of the test: the DHT peer, new identities and the extra arguments.
m2_start_nodes() {
  if [ "$#" -lt 2 ]; then echo "m2_start_nodes: usage: m2_start_nodes <flow> <short names> [docker run argument]..." >&2; exit 2; fi
  msn_flow=$1; msn_names=$2; shift 2
  for msn_short in $msn_names; do
    docker rm -f -v "$(m2_container "$msn_short")" >"$F01_DIR/rm-$msn_short.log" 2>&1 || { cat "$F01_DIR/rm-$msn_short.log" >&2; die "$msn_flow: cannot stop $msn_short"; }
    m2_run_node "$(m2_container "$msn_short")" "$(m2_volume "$msn_short")" -e PIGEON_PEERS="$M2_DHT_ADDR" \
      -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 "$@"
  done
}

# ---- the red.sh runner -------------------------------------------------------------------

# m2_load: sources what a red flow needs besides its own files: the harness, the F01
# flow with its parser, the stale sweep, the contract and the topology. The caller
# sets E2E_F01_PREFIX first (the F01 files name everything after it).
m2_load() {
  # shellcheck source=../../harness/checks.sh
  . e2e/harness/checks.sh
  # shellcheck source=../../harness/canary.sh
  . e2e/harness/canary.sh
  # shellcheck source=../../harness/selftest_gate.sh
  . e2e/harness/selftest_gate.sh
  # shellcheck source=../../harness/listen.sh
  . e2e/harness/listen.sh
  # shellcheck source=../f01_create_identity/parse.sh
  . e2e/flows/f01_create_identity/parse.sh
  # shellcheck source=../f01_create_identity/flow.sh
  . e2e/flows/f01_create_identity/flow.sh
  # shellcheck source=../../harness/stale.sh
  . e2e/harness/stale.sh
  # shellcheck source=contract.sh
  . e2e/flows/_m2_common/contract.sh
  # shellcheck source=topology.sh
  . e2e/flows/_m2_common/topology.sh
}

# m2_green_line <flow> <directory> <artifacts>: the last line of a run that held
# every assertion and passed every check. The rename hint belongs to a red
# directory (its name starts with an underscore); a run.sh in any other directory
# is a green flow already and prints no hint.
m2_green_line() {
  mgl_dir=${2%/}
  mgl_text="$1: every assertion held and every check passed"
  case "${mgl_dir##*/}" in
    _*) mgl_text="$mgl_text: this flow is green (rename the directory and red.sh, see e2e/README.md)" ;;
  esac
  printf '%s; artifacts in %s\n' "$mgl_text" "$3"
}

# m2_red_main <flow> <function prefix> <directory>: the body of every red.sh. It
# runs the selftests, builds the run, calls <prefix>_run, and then ends: a flow that
# gets to the end with every assertion held and a failed check is red (CHECKS), and
# one that passes everything is green (m2_green_line; a red directory is told
# to rename itself, see e2e/README.md). The cleanup prints nothing on its own: the last line of standard
# error of a red run is its RED line, and the cleanup output goes to
# $ART/teardown.log. A cleanup that leaves resources is a setup problem (exit 2),
# never red.
m2_red_main() {
  mrm_flow=$1; mrm_fn=$2; mrm_dir=$3
  # shellcheck disable=SC2034 # read by the harness files
  MODE=real
  FAILS=0
  log() { echo "e2e: $*" >&2; }
  die() { echo "e2e: $*" >&2; exit 2; }
  # shellcheck disable=SC2329 # called by the flow functions
  pass() { echo "e2e: PASS $*" >&2; }
  # shellcheck disable=SC2329 # called by the flow functions
  fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

  harness_selftest_gate
  f01_selftests
  "$mrm_dir/selftest.sh" || die "$mrm_flow: the dry cases of the assertion functions failed"
  f01_prefix_ok "$F01_PREFIX" || die "$mrm_flow: E2E_M2_PREFIX='$F01_PREFIX' is not usable (reason above)"

  docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
  RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-${F01_PREFIX#pigeon-}}"
  E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
  ART="$E2E_ARTIFACTS/$RUN_ID"
  mkdir -p "$E2E_ARTIFACTS"
  mkdir "$ART" || die "cannot create $ART (does a run of that id exist? set E2E_RUN_ID)"

  cleanup_run() {
    td_left=0
    { "${mrm_fn}_cleanup_extra" || td_left=1; m2_cleanup_extra || td_left=1; f01_cleanup || td_left=1; stale_sweep - "$F01_PREFIX" || td_left=1; } >>"$ART/teardown.log" 2>&1
    if [ "$td_left" -ne 0 ]; then echo "e2e: $mrm_flow: the cleanup left resources of this run (see $ART/teardown.log)" >&2; fi
    return "$td_left"
  }
  # A set -u abort reaches this trap as 0 in some shells (trap_exit_status in
  # checks.sh); every normal end of this function clears the trap first.
  # shellcheck disable=SC2329 # called by the EXIT trap
  teardown() {
    rc=$?
    rc=$(trap_exit_status "$rc")
    cleanup_run || rc=2
    exit "$rc"
  }
  trap teardown EXIT
  trap 'exit 130' INT TERM

  stale_sweep - "$F01_PREFIX" || die "$mrm_flow: could not remove what an earlier run left (reason above)"
  m2_preflight
  f01_images_prepare
  F01_DIR="$ART/m2"
  mkdir "$F01_DIR" || die "$mrm_flow: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-$mrm_fn.XXXXXX") || die "$mrm_flow: mktemp failed (reason above)"
  "${mrm_fn}_run"
  if [ "$FAILS" -gt 0 ]; then
    m2_red "$mrm_flow" CHECKS "$FAILS check(s) of the run failed after every assertion held (canary scan or capture); artifacts in $ART"
  fi
  trap - EXIT
  cleanup_run || exit 2
  log "$(m2_green_line "$mrm_flow" "$mrm_dir" "$ART")"
}
