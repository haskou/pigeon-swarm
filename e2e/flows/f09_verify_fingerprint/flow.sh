# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F09 (e2e/flows.yaml): verify the safety number of a
# contact, and what an identity change does to a verified one, driven through the
# real `pigeon-cli` in containers against two real `pigeon-node` containers, with
# real seeds, records, signatures and profiles (spec section 3.2, "Verification").
# The SDK cases of the same flow (marks, the gate on every outbound path, the
# hostile node over libp2p) stay in crates/libp2p-client/tests/it/send/identity_change.rs.
#
# Sourced by run.sh of this directory; it needs `log`, `pass`, `fail`, `die`,
# `ART`, `ROOT`, the functions of e2e/harness/canary.sh and of F01 (parse.sh,
# flow.sh: the images, the capture sidecar, `create-identity` driven like a user,
# the collection of the profile volume). F01's functions name every container,
# volume and network after E2E_F01_PREFIX, which run.sh sets to the F09 prefix
# (E2E_F09_PREFIX, default pigeon-f09). This file holds what F09 adds: the second
# node, the share volume, the tool image and the runners; the cases are in
# assertions.sh and the canary scan in scan.sh.
#
# Who is who: alice (account A) is the account whose identity changes; bob
# verifies her, carol does not. node1 holds the three accounts and the mailboxes;
# node2 never saw alice. The tool (crates/libp2p-client/examples/f09_conflicting_identity.rs,
# tool.Dockerfile) signs what a real user never signs and plays the hostile node:
# there is no other way to put a conflicting record in front of the contact rules
# (a real node refuses to store a conflict document, AccountId v2).
#
# What happens (cases E1 to E5):
#   E1 The three accounts are made on node1 and each writes its card. bob and
#      carol add alice, alice adds both: the number is the same from both sides
#      and differs between the two pairs. bob verifies alice by typing the
#      number; carol stays unverified. Messages go both ways, each receive checks
#      the sender.
#   E2 A wrong number is refused and nothing is recorded; the number appears in no
#      stream. The account B of alice's identity key with another PQ key (mode (b),
#      self-consistent, published on node2 by the tool) is another contact with
#      another number, which the verified state of alice does not reach. A message
#      of alice read with the card of B is refused as a sender mismatch: the list of
#      alice, fetched when her message opens, confirms her account, not B.
#   E3 A real node refuses the conflict document, and a node that never saw alice
#      pins nothing, so a send to alice goes through unmarked. The tool then hands
#      the contact rules of bob and of carol what a hostile node would serve
#      (Profile::accept_contact): both mark alice changed. A send of the verified
#      bob is blocked, a send of the unverified carol warns once on standard error
#      and goes through; verify is refused and points to reconfirm.
#   E4 bob reconfirms the unchanged number: the block lifts, and a second
#      reconfirm is refused.
#   E5 The canary scan: the three seeds, the three passwords and every payload are
#      in no artifact, log, saved `docker inspect` or traffic; the safety numbers
#      are in no standard error and no log.
#
# Secrets: seeds and passwords reach the cli and the tool by standard input only,
# never by argument, environment or file; the tool prints public data only.

F09_NODE2="$F01_PREFIX-node2"
F09_VOLUME2="$F01_PREFIX-data2"
F09_SHARE="$F01_PREFIX-share"
F09_TOOL="$F01_PREFIX-tool"
F09_TOOL_IMAGE="${E2E_F09_TOOL_IMAGE:-$F01_PREFIX-tool:e2e}"
# The builder stage of the cli image (e2e/cli/Dockerfile), tagged for the build of the tool image to start from it; removed by f09_remove_builder_image.
F09_BUILDER_IMAGE="$F01_PREFIX-tool:builder"
# The address of node2 once it runs (node1's is F01_ADDR).
F09_ADDR2=""
F09_NODE_ADDR=""
# The three accounts: seed, password, forms of the seed and account id as hex.
F09_SEED_ALICE=""; F09_SEED_BOB=""; F09_SEED_CAROL=""
F09_PW_ALICE=""; F09_PW_BOB=""; F09_PW_CAROL=""
F09_FORMS=""
F09_ACCOUNT_A=""
# The runs the scan reads: `<kind>:<directory name>` entries with a space at both
# ends, kind create | add | cli | tool. `add` runs print a safety number on
# standard output by design, `create` runs print the seed.
F09_RUNS=" "
# Every message the flow sent (one canary per line) and the last one drawn.
F09_PAYLOADS=""
F09_MSG=""
# The last safety number a check read.
F09_NUM=""
# The numbers the flow learned (spaced form), one per line, for the scan.
F09_NUMBERS=""

# shellcheck source=assertions.sh
. e2e/flows/f09_verify_fingerprint/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh
# shellcheck source=scan.sh
. e2e/flows/f09_verify_fingerprint/scan.sh

# f09_note_run <kind> <name>: the scan reads this run's output.
f09_note_run() {
  F09_RUNS="$F09_RUNS$1:$2 "
}

# f09_note_number <number>: the scan looks for it in every stream and log.
f09_note_number() {
  F09_NUMBERS="$F09_NUMBERS$1
"
}

# f09_msg: draws a new message, keeps it for the scan and sets F09_MSG.
f09_msg() {
  F09_MSG="FINGERPRINT-MSG-$(f01_random 'A-Za-z0-9' 24)"
  F09_PAYLOADS="$F09_PAYLOADS$F09_MSG
"
}

# f09_password <who>: the password of alice, bob or carol.
f09_password() {
  case "$1" in
    alice) printf '%s\n' "$F09_PW_ALICE" ;;
    bob) printf '%s\n' "$F09_PW_BOB" ;;
    carol) printf '%s\n' "$F09_PW_CAROL" ;;
    *) die "F09: no password for '$1'" ;;
  esac
}

# f09_preflight: none of the names F09 adds to F01's exists. Dies (exit 2) otherwise.
f09_preflight() {
  fp9_containers=$(docker ps -a --format '{{.Names}}') || die "F09: cannot list containers (reason above)"
  fp9_volumes=$(docker volume ls -q) || die "F09: cannot list volumes (reason above)"
  for fp9_name in "$F09_NODE2" "$F09_TOOL"; do
    if f01_listed "$fp9_containers" "$fp9_name"; then die "F09: the container $fp9_name exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F09_PREFIX)"; fi
  done
  for fp9_name in "$F09_VOLUME2" "$F09_SHARE"; do
    if f01_listed "$fp9_volumes" "$fp9_name"; then die "F09: the volume $fp9_name exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F09_PREFIX)"; fi
  done
}

# f09_tool_image_prepare: the tool image of the run, built from this tree and
# labelled with the digest of its build inputs like the node and cli images
# (f01_images_prepare; the crates of the digest hold the example), or reused
# under E2E_SKIP_BUILD=1 only when its label is that digest.
f09_tool_image_prepare() {
  fi9_digest=$(f01_inputs_digest "$ROOT") || die "F09: cannot hash the image inputs (reason above)"
  if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then
    docker image inspect "$F09_TOOL_IMAGE" >/dev/null || die "E2E_SKIP_BUILD=1 but image $F09_TOOL_IMAGE is missing"
    fi9_label=$(f01_image_label "$F09_TOOL_IMAGE") || die "F09: cannot read the label of $F09_TOOL_IMAGE (reason above)"
    if f01_label_ok "$fi9_digest" "$fi9_label"; then log "image $F09_TOOL_IMAGE was built from this tree (inputs sha256 $fi9_digest)"
    elif [ "${E2E_ALLOW_STALE_IMAGES:-0}" = 1 ]; then log "WARNING: image $F09_TOOL_IMAGE was not built from this tree; E2E_ALLOW_STALE_IMAGES=1: running it anyway"
    else die "image $F09_TOOL_IMAGE was not built from this tree (label '$fi9_label', tree $fi9_digest): rebuild without E2E_SKIP_BUILD=1"; fi
    return 0
  fi
  log "building $F09_BUILDER_IMAGE (stage builder of e2e/cli/Dockerfile, the layers of the cli build; full log: $ART/build-builder.log)"
  docker build --progress=plain --target builder -f e2e/cli/Dockerfile -t "$F09_BUILDER_IMAGE" . >"$ART/build-builder.log" 2>&1 \
    || { tail -n 150 "$ART/build-builder.log" >&2; die "builder image build failed (last 150 lines above, full log $ART/build-builder.log)"; }
  log "building $F09_TOOL_IMAGE (e2e/flows/f09_verify_fingerprint/tool.Dockerfile; full log: $ART/build-tool.log)"
  docker build --progress=plain --label "$F01_LABEL_KEY=$fi9_digest" --build-arg "BUILDER_IMAGE=$F09_BUILDER_IMAGE" -f e2e/flows/f09_verify_fingerprint/tool.Dockerfile -t "$F09_TOOL_IMAGE" . >"$ART/build-tool.log" 2>&1 \
    || { tail -n 150 "$ART/build-tool.log" >&2; die "tool image build failed (last 150 lines above, full log $ART/build-tool.log)"; }
  f01_digest_unchanged "$fi9_digest" "$F09_TOOL_IMAGE"
}

f09_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$1")" = healthy ]
}

# f09_run_node <container> <volume> [docker run argument]...: one node of the
# network "public" that takes new identities. The extra arguments are put before
# the image. Waits until it is healthy and sets F09_NODE_ADDR to its dialable
# address (a variable and not output, so the ownership it records survives).
f09_run_node() {
  rn9_name=$1; rn9_volume=$2; shift 2
  f01_make_node_key "$rn9_volume" "$F01_DIR"
  docker run -d --name "$rn9_name" --network "$F01_NETWORK" -v "$rn9_volume:/data" \
    --mount "type=volume,src=$rn9_volume-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 \
    -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" "$@" \
    "$F01_NODE_IMAGE" >"$F01_DIR/$rn9_name-run.log" 2>&1 \
    || { cat "$F01_DIR/$rn9_name-run.log" >&2; die "F09: cannot start $rn9_name"; }
  f01_own "$rn9_name"
  f01_wait_for "$rn9_name to be healthy" 180 f09_healthy "$rn9_name" || die "F09: $rn9_name never became healthy"
  docker logs "$rn9_name" >"$F01_DIR/$rn9_name-start.stdout" 2>"$F01_DIR/$rn9_name-start.stderr" \
    || { cat "$F01_DIR/$rn9_name-start.stderr" >&2; die "F09: docker logs of $rn9_name failed"; }
  F09_NODE_ADDR=$(node_listen_addr "$(cat "$F01_DIR/$rn9_name-start.stdout")" "$F01_PORT") \
    || die "F09: $rn9_name printed no dialable LISTEN line"
}

# f09_start_nodes: the network, the volumes, the capture and the two nodes; sets
# F01_ADDR (node1) and F09_ADDR2 (node2). Test environment only: node1 also takes
# mailboxes (`send` and `receive` register one each, so three accounts need
# three; the node owner opts in and sets a limit, crates/node config), node2
# takes identities only (the tool publishes the records of account B there, a
# real node takes them on first store) and no mailbox, since no account of the
# flow reads or writes mail there.
f09_start_nodes() {
  docker network create --internal "$F01_NETWORK" >"$F01_DIR/network-create.log" 2>&1 \
    || { cat "$F01_DIR/network-create.log" >&2; die "F09: cannot create the network"; }
  f01_own "$F01_NETWORK"
  # shellcheck disable=SC2153 # F01_VOLUME is set in F01's flow.sh, sourced by run.sh
  for sn9_volume in "$F01_VOLUME" "$F09_VOLUME2" "$F01_PROFILE_VOLUME" "$F09_SHARE"; do
    docker volume create --label "$E2E_VOLUME_LABEL" "$sn9_volume" >"$F01_DIR/volume-create-$sn9_volume.log" 2>&1 \
      || { cat "$F01_DIR/volume-create-$sn9_volume.log" >&2; die "F09: cannot create the volume $sn9_volume"; }
    f01_own "$sn9_volume"
  done
  # The capture starts before the nodes, so the first packet is in the pcap.
  f01_start_capture
  f09_run_node "$F01_NODE" "$F01_VOLUME" -e PIGEON_MAILBOX_ADMISSION=open -e PIGEON_MAX_MAILBOXES=16
  F01_ADDR=$F09_NODE_ADDR
  f09_run_node "$F09_NODE2" "$F09_VOLUME2"
  F09_ADDR2=$F09_NODE_ADDR
  log "F09: node1 on $F01_ADDR, node2 on $F09_ADDR2"
}

# f09_keep_container <name> <run directory>: the saved `docker inspect` (Args and
# Env are canary-scanned) and the container's logs, then the container is
# removed with its anonymous volumes (the images declare /share and /profile).
f09_keep_container() {
  kc9_name=$1; kc9_dir=$2
  docker inspect "$kc9_name" >"$kc9_dir/inspect.json" 2>"$kc9_dir/inspect.err" \
    || { cat "$kc9_dir/inspect.err" >&2; fail "F09: docker inspect of $kc9_name failed"; }
  docker logs "$kc9_name" >"$kc9_dir/docker.stdout" 2>"$kc9_dir/docker.stderr" \
    || { cat "$kc9_dir/docker.stderr" >&2; fail "F09: docker logs of $kc9_name failed"; }
  docker rm -f -v "$kc9_name" >/dev/null || log "F09: could not remove $kc9_name"
}

# f09_cli <who> <kind> <run> <end> <stdin tail> <subcommand> [argument]...: one
# run of the cli on the profile of <who>. Standard input is the password line, a
# newline and the tail, then <end> (`\n` or nothing; the shell drops a final
# newline of a variable, so it is added here). The profile, the node and the
# network are added after the subcommand when it needs them. Leaves stdout,
# stderr, the logs and the saved inspect in $F01_DIR/<run> and sets F01_RC.
# <kind> is add for the runs that print a number, cli for the others.
f09_cli() {
  fc9_who=$1; fc9_kind=$2; fc9_run=$3; fc9_end=$4; fc9_tail=$5; fc9_sub=$6; shift 6
  fc9_dir="$F01_DIR/$fc9_run"
  mkdir -p "$fc9_dir"
  f09_note_run "$fc9_kind" "$fc9_run"
  case "$fc9_sub" in
    send) set -- --node "$F01_ADDR" --network "$F01_SERVED_HEX" "$@" ;;
    receive) set -- --node "$F01_ADDR" --network "$F01_SERVED_HEX" "$@" ;;
  esac
  F01_RC=0
  printf "%s\\n%s$fc9_end" "$(f09_password "$fc9_who")" "$fc9_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true \
      -v "$F01_PROFILE_VOLUME:/profile" -v "$F09_SHARE:/share" "$F01_CLI_IMAGE" \
      "$fc9_sub" --profile "/profile/$fc9_who.db" "$@" \
      >"$fc9_dir/stdout" 2>"$fc9_dir/stderr" || F01_RC=$?
  f09_keep_container "$F01_CLI" "$fc9_dir"
}

# The commands as a user types them. Each leaves its output under <run> and sets
# F01_RC.
# f09_add <who> <run> <card>
f09_add() { f09_cli "$1" add "$2" "" "" add-contact --card "$3"; }
# f09_verify <who> <run> <card> <number>
f09_verify() { f09_cli "$1" cli "$2" '\n' "$4" verify --card "$3"; }
# f09_reconfirm <who> <run> <card> <number>
f09_reconfirm() { f09_cli "$1" cli "$2" '\n' "$4" reconfirm --card "$3"; }
# f09_send <who> <run> <card> <message>
f09_send() { f09_cli "$1" cli "$2" "" "$4" send --to "$3"; }
# f09_card <who> <run> <card out>: the inbox and the card of <who>, with a short
# wait (the card is written once the inbox is ready; no message is expected).
f09_card() { f09_cli "$1" cli "$2" "" "" receive --card-out "$3" --timeout-secs 3; }
# f09_receive <who> <run> <expected sender card> <message> [timeout seconds]: the
# next message of <who>, which must come from the account of the card and equal
# <message>.
f09_receive() {
  f09_cli "$1" cli "$2" "" "$4" receive --card-out "/share/$1.card" --expect-sender "$3" --expect-stdin --timeout-secs "${5:-30}"
}

# f09_create <who>: `create-identity` of <who> on node1, driven like a user as
# f01_create does (the password is the first line of a fifo, then the asked seed
# group is typed back), with the container's inspect kept for the scan. Leaves
# stdout (the seed, by design), stderr and the logs in $F01_DIR/run-create-<who>.
f09_create() {
  cr9_who=$1
  cr9_dir="$F01_DIR/run-create-$cr9_who"
  mkdir -p "$cr9_dir"
  f09_note_run create "run-create-$cr9_who"
  : >"$cr9_dir/stderr"
  mkfifo "$cr9_dir/stdin" || die "F09: cannot make a fifo in $cr9_dir (reason above)"
  docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true \
    -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
    create-identity --profile "/profile/$cr9_who.db" --node "$F01_ADDR" --network "$F01_SERVED_HEX" \
    --allow-non-terminal-seed-output \
    <"$cr9_dir/stdin" >"$cr9_dir/stdout" 2>"$cr9_dir/stderr" &
  cr9_pid=$!
  exec 3>"$cr9_dir/stdin"
  printf '%s\n' "$(f09_password "$cr9_who")" >&3
  F01_RC=255
  if f01_wait_for "the seed question of the CLI" 180 f01_asked "$cr9_dir"; then
    cr9_answer=$(f01_answer "$(cat "$cr9_dir/stdout")" "$(cat "$cr9_dir/stderr")") \
      || { exec 3>&-; kill "$cr9_pid" || true; fail "F09: no seed group to answer with in $cr9_dir"; wait "$cr9_pid" || true; f09_keep_container "$F01_CLI" "$cr9_dir"; return 0; }
    printf '%s\n' "$cr9_answer" >&3
  else
    kill "$cr9_pid" || true
  fi
  exec 3>&-
  F01_RC=0
  wait "$cr9_pid" || F01_RC=$?
  rm -f "$cr9_dir/stdin"
  f09_keep_container "$F01_CLI" "$cr9_dir"
}

# f09_tool <run> <seed> <password> <tool argument>...: one run of the tool image.
# Standard input is the seed line and the password line. Leaves its output under
# <run> and sets F01_RC.
f09_tool() {
  tl9_run=$1; tl9_seed=$2; tl9_password=$3; shift 3
  tl9_dir="$F01_DIR/$tl9_run"
  mkdir -p "$tl9_dir"
  f09_note_run tool "$tl9_run"
  F01_RC=0
  printf '%s\n%s\n' "$tl9_seed" "$tl9_password" \
    | docker run -i --name "$F09_TOOL" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" \
      --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,uid=65532,gid=65532,mode=0700 \
      -v "$F01_PROFILE_VOLUME:/profile" -v "$F09_SHARE:/share" "$F09_TOOL_IMAGE" "$@" \
      >"$tl9_dir/stdout" 2>"$tl9_dir/stderr" || F01_RC=$?
  f09_keep_container "$F09_TOOL" "$tl9_dir"
}

# f09_collect_share <destination>: the files of the share volume (public cards
# only) through a created, never started container of the cli image, as
# f01_collect_profiles does for the profiles. Returns 1 when a docker call failed.
f09_collect_share() {
  cs9_log="$F01_DIR/collect-share.log"
  docker create --name "$F01_COLLECT" -v "$F09_SHARE:/share:ro" "$F01_CLI_IMAGE" >"$cs9_log" 2>&1 \
    || { cat "$cs9_log" >&2; return 1; }
  cs9_rc=0
  docker cp "$F01_COLLECT:/share/." "$1" >>"$cs9_log" 2>&1 || cs9_rc=$?
  docker rm -v "$F01_COLLECT" >>"$cs9_log" 2>&1 || cs9_rc=$?
  if [ "$cs9_rc" -ne 0 ]; then cat "$cs9_log" >&2; return 1; fi
  return 0
}

# f09_cleanup_extra: removes what F09 added to F01's resources, only what this
# run created, before f01_cleanup (the network cannot go while node2 is on it).
# Returns 1 after trying everything when a removal failed.
f09_cleanup_extra() {
  ce9_rc=0
  if [ "$F01_OWNED" = " " ]; then return 0; fi
  ce9_names=$(docker ps -a --format '{{.Names}}') || { log "F09 cleanup: cannot list containers (reason above)"; return 1; }
  for ce9_c in "$F09_TOOL" "$F09_NODE2"; do
    if f01_listed "$ce9_names" "$ce9_c" && f01_owns_or_runs "$ce9_c"; then
      docker rm -f -v "$ce9_c" >/dev/null || { log "F09 cleanup: could not remove container $ce9_c"; ce9_rc=1; }
    fi
  done
  ce9_volumes=$(docker volume ls -q) || { log "F09 cleanup: cannot list volumes (reason above)"; return 1; }
  for ce9_v in "$F09_VOLUME2" "$F09_SHARE"; do
    if f01_listed "$ce9_volumes" "$ce9_v" && f01_owns "$ce9_v"; then
      docker volume rm "$ce9_v" >/dev/null || { log "F09 cleanup: could not remove volume $ce9_v"; ce9_rc=1; }
    fi
  done
  return "$ce9_rc"
}

# f09_remove_builder_image: removes the tag of the builder image, when it exists.
# Called by the exit trap too, so a failed build leaves no tag. Returns 1 when the removal failed.
f09_remove_builder_image() {
  rb9_ids=$(docker images -q "$F09_BUILDER_IMAGE") || { log "F09 cleanup: cannot list images (reason above)"; return 1; }
  if [ -z "$rb9_ids" ]; then return 0; fi
  docker rmi "$F09_BUILDER_IMAGE" >/dev/null || { log "F09 cleanup: could not remove image $F09_BUILDER_IMAGE"; return 1; }
}

# f09_leftover_count: how many names of this run still exist, F01's count plus
# the ones F09 added (the builder image tag included). A failing docker call returns 2.
f09_leftover_count() {
  lc9_count=$(f01_leftover_count) || return 2
  lc9_containers=$(docker ps -a --format '{{.Names}}') || return 2
  lc9_volumes=$(docker volume ls -q) || return 2
  for lc9_name in "$F09_NODE2" "$F09_TOOL"; do
    if f01_listed "$lc9_containers" "$lc9_name"; then lc9_count=$((lc9_count + 1)); fi
  done
  for lc9_name in "$F09_VOLUME2" "$F09_SHARE"; do
    if f01_listed "$lc9_volumes" "$lc9_name"; then lc9_count=$((lc9_count + 1)); fi
  done
  lc9_images=$(docker images -q "$F09_BUILDER_IMAGE") || return 2
  if [ -n "$lc9_images" ]; then lc9_count=$((lc9_count + 1)); fi
  printf '%s\n' "$lc9_count"
}

# f09_make_accounts: step E1 part 1: the passwords, then the three accounts on
# node1. Sets the seeds, the forms of the seeds for the scan and F09_ACCOUNT_A.
f09_make_accounts() {
  F09_PW_ALICE=$(f01_random 'A-Za-z0-9' 24)
  F09_PW_BOB=$(f01_random 'A-Za-z0-9' 24)
  F09_PW_CAROL=$(f01_random 'A-Za-z0-9' 24)
  for mk9_who in alice bob carol; do
    f09_create "$mk9_who"
    f09_check_created "$mk9_who"
  done
}

# f09_run: the cases E1 to E4, then what the scan reads.
f09_run() {
  f01_enabled || return 0
  F01_DIR="$ART/f09"
  mkdir "$F01_DIR" || die "F09: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f09.XXXXXX") || die "F09: mktemp failed (reason above)"
  f09_start_nodes
  f09_make_accounts
  if [ -z "$F09_SEED_ALICE" ] || [ -z "$F09_SEED_BOB" ] || [ -z "$F09_SEED_CAROL" ] || [ -z "$F09_ACCOUNT_A" ]; then
    fail "F09: an account of E1 is missing, the cases cannot run"
    return 0
  fi
  f09_case_e1
  f09_case_e2
  f09_case_e3
  f09_case_e4

  f01_stop_capture
  mkdir -p "$F01_DIR/disk/profile" "$F01_DIR/disk/share"
  if f01_collect_profiles "$F01_DIR/disk/profile"; then f09_check_profiles "$F01_DIR/disk/profile"
  else fail "F09: cannot collect the profile volume"; fi
  f09_collect_share "$F01_DIR/disk/share" || fail "F09: cannot collect the share volume"
  check_node_listen "F09 node1" "$F01_NODE" "$F01_DIR/listen-node1" real
  check_node_listen "F09 node2" "$F09_NODE2" "$F01_DIR/listen-node2" real
  docker cp "$F01_NODE:/data" "$F01_DIR/disk/node1" >"$F01_DIR/cp-node1.log" 2>&1 \
    || { cat "$F01_DIR/cp-node1.log" >&2; fail "F09: cannot copy /data of node1"; }
  docker cp "$F09_NODE2:/data" "$F01_DIR/disk/node2" >"$F01_DIR/cp-node2.log" 2>&1 \
    || { cat "$F01_DIR/cp-node2.log" >&2; fail "F09: cannot copy /data of node2"; }
}
