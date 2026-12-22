# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F01 (e2e/flows.yaml): create an identity on a node that allows
# it. A real `pigeon-node` container that takes new identities, and the real
# `pigeon-cli create-identity` in another container on the same network.
#
# Sourced by solo.sh of this directory and by e2e/harness/run.sh; it
# needs `log`, `pass`, `fail`, `die`, `ART`, `ROOT` and the functions of
# e2e/harness/canary.sh. The pure parsers are in parse.sh (docker-free
# selftest.sh). The flow owns its own network, volumes and containers, all
# named with the prefix E2E_F01_PREFIX (default pigeon-f01, always `pigeon-...`),
# so two runs with two prefixes cannot collide. A run refuses to start when a
# name it needs exists, and removes only what it created itself.
#
# What happens:
#   1. A node starts that allows new identities for the network "public" and
#      no other.
#   2. The CLI runs create-identity for "public", with a profile on its own
#      volume. The flow plays the user: it types a random password
#      (the first line of standard input), reads the seed grid and the
#      question, types the asked group back, and the CLI creates the profile,
#      then publishes the IdentityDoc, the DeviceList, the device bundle and
#      100 one-time prekeys, and reads the two records back from the node.
#      Pass: exit 0, one grid on standard output (every group with its check
#      letter), an account id, 100 prekeys stored, the same account id in the log.
#   3. A second run asks for a network the node does not serve, with another
#      profile. Pass: exit non-zero and the refusal names NetworkNotListed.
#   4. The profile opens with the password alone: `send` on
#      the first profile with the password and no seed reaches the card; a
#      wrong password is refused before the card; a second line that looks like
#      the seed of another account is message bytes, not a seed; a path without
#      a profile is refused and nothing is created.
#   4b. `recover` brings the first account to a second profile from its seed
#      (the one command that reads a seed), typed with its check letters: the
#      account id is the first run's, the device id is 2; the same seed with
#      one wrong character is refused by its check letter, naming the group,
#      before any node is asked, and leaves no profile file; a second recovery
#      on the same path is refused, and `send` on the recovered profile opens
#      with the password alone.
#   5. The traffic: a tcpdump sidecar (the image of e2e/tcpdump, in the network
#      namespace of the Docker VM, filtered to the subnet of the flow's network)
#      records every packet of steps 1-4. It is stopped after the last run and
#      its pcap must be a capture file with TCP packets addressed to the node.
#   6. The canary scan: the seeds of both runs and the password are in none of
#      the node's disk, the node's logs, the CLI's standard error, the profile
#      files and the captured traffic (the seed is on the CLI's standard output
#      by design), and the password is not on its standard output either, after
#      a control that finds planted copies in the logs, the disk, a copy of the
#      profile and a copy of the pcap. The seeds are scanned in every form a
#      person or a log has them (f01_seed_forms): 80 characters with the check
#      letters, the groups with their dashes, 64 characters, in groups of four,
#      and each line of the grid as the CLI printed it; the mistyped seed of
#      step 4b in its typed forms too. The control plants each form alone.

# The names of the run. f01_preflight validates the prefix (f01_prefix_ok) and
# refuses names that exist; nothing is created before that.
F01_PREFIX="${E2E_F01_PREFIX:-pigeon-f01}"
F01_NETWORK="$F01_PREFIX-net"
F01_VOLUME="$F01_PREFIX-data"
F01_NODE="$F01_PREFIX-node"
F01_CLI="$F01_PREFIX-cli"
F01_PROFILE_VOLUME="$F01_PREFIX-profile"
F01_COLLECT="$F01_PREFIX-collect"
F01_CAPTURE="$F01_PREFIX-capture"
F01_CAPTURE_VOLUME="$F01_PREFIX-capture-data"
F01_PCAPREAD="$F01_PREFIX-pcapread"
# What this run created (names, one per `f01_own`); the cleanup removes these
# and nothing else, so a run that lost a race for a name never deletes the
# resources of the run that won it.
F01_OWNED=" "
F01_NODE_IMAGE="${E2E_IMAGE:-pigeon-node:e2e}"
F01_CLI_IMAGE="${E2E_CLI_IMAGE:-pigeon-cli:e2e}"
# The capture sidecar of the harness (e2e/compose.yml, e2e/tcpdump).
F01_CAP_IMAGE=pigeon-e2e-tcpdump:e2e
# The image label that holds the digest of the build inputs (f01_inputs_digest).
F01_LABEL_KEY=dev.pigeon.e2e.inputs-sha256
F01_PORT=4001
# The network ids as text: the node serves "public"; the second run asks for
# "elsewhere", which it does not.
F01_SERVED_HEX=7075626c6963
F01_OTHER_HEX=656c73657768657265
# The profile password takes 256 MiB of Argon2 memory (ADR 0002), so the CLI
# container gets more than the 256m the node runs in.
F01_CLI_MEMORY=768m
F01_PASSWORD=""
# The account id of the first run, for the recovery to be compared with.
F01_ACCOUNT_ONE=""
# The first seed with one wrong character, as step 4b types it (80 characters
# with the check letters); a canary of the scan (scan.sh), because a refusal
# that logged it would leak all but one character of the real seed.
F01_SUBSTITUTED=""
# A card path that does not exist: a `send` that reaches it has passed the
# profile and the account check.
F01_MISSING_CARD=/nonexistent/f01.card
F01_TMP=""
# The capture file once it is collected and known to be a capture.
F01_PCAP=""

# The parts of the flow, sourced from the repository root like the harness does
# for its flows: setup.sh (self-test gate, preflight, images), capture.sh (the
# tcpdump sidecar), scan.sh (collection and canary scan) and assertions.sh (what
# the runs must show). Each holds functions only.
# shellcheck source=setup.sh
. e2e/flows/f01_create_identity/setup.sh
# shellcheck source=capture.sh
. e2e/flows/f01_create_identity/capture.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh
# shellcheck source=scan.sh
. e2e/flows/f01_create_identity/scan.sh
# shellcheck source=assertions.sh
. e2e/flows/f01_create_identity/assertions.sh

# f01_own <name>: this run created that container, volume or network.
f01_own() {
  F01_OWNED="$F01_OWNED$1 "
}

# Where the operator key file of every node of the flows lies inside its container
# (ADR 0031 section 5.1): a read-only single-file mount of its own volume, never
# a part of the volume that holds /data.
F01_KEY_MOUNT=/run/secrets/pigeon-operator-key

# f01_make_node_key <data volume> <log directory>: the operator key of the node
# that runs on <data volume>, made by the host command `pigeon-node operator-key
# create` in a one-off container as the node's user, in the volume
# "<data volume>-key" (labelled, owned by this run; f01_cleanup removes it). The
# node then mounts it with
#   --mount "type=volume,src=<data volume>-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly"
#   -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT"
# The one-off container has no data directory (--data-dir names a path that does
# not exist) and no network.
f01_make_node_key() {
  fk_volume="$1-key"
  docker volume create --label "$E2E_VOLUME_LABEL" "$fk_volume" >"$2/volume-create-$fk_volume.log" 2>&1 \
    || { cat "$2/volume-create-$fk_volume.log" >&2; die "cannot create the volume $fk_volume"; }
  f01_own "$fk_volume"
  docker run --rm --name "$fk_volume-keygen" --user 65532:65532 --network none \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 64 --memory 64m \
    -v "$fk_volume:/data" "$F01_NODE_IMAGE" \
    --data-dir /run/no-data-here --operator-key-file /data/operator-key operator-key create \
    >"$2/key-create-$fk_volume.log" 2>&1 \
    || { cat "$2/key-create-$fk_volume.log" >&2; die "operator-key create failed for $fk_volume"; }
}

# f01_owns <name>: this run created it.
f01_owns() {
  case "$F01_OWNED" in *" $1 "*) return 0 ;; esac
  return 1
}

# f01_owns_or_runs <container name>: this run created the container, or created
# the network (so the short-lived containers named by its prefix are its own).
f01_owns_or_runs() {
  if f01_owns "$1"; then return 0; fi
  f01_owns "$F01_NETWORK"
}

# f01_random <character class> <length>: random characters from the operating
# system source; dies when the result is shorter than asked.
f01_random() {
  fr_out=$(LC_ALL=C tr -dc "$1" </dev/urandom | head -c "$2")
  [ "${#fr_out}" -eq "$2" ] || die "F01: could not draw $2 random characters"
  printf '%s' "$fr_out"
}

# f01_listed <names text> <name>: the exact name is one line of the listing.
f01_listed() {
  printf '%s\n' "$1" | grep -x -q -F -- "$2"
}

# f01_enabled: the flow needs the real node.
f01_enabled() {
  if [ "${MODE:-real}" != real ]; then
    log "flow F01 skipped: it needs the real node (E2E_NODE_MODE=real)"
    return 1
  fi
  return 0
}

# f01_wait_for <what> <seconds> <command>...: runs the command once a second
# until it succeeds. Exit 1 on timeout.
f01_wait_for() {
  fw_what=$1; fw_limit=$2; shift 2
  fw_n=0
  until "$@"; do
    if [ "$fw_n" -ge "$fw_limit" ]; then
      log "F01: timed out after ${fw_limit}s waiting for $fw_what"
      return 1
    fi
    sleep 1
    fw_n=$((fw_n + 1))
  done
}

f01_node_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$F01_NODE")" = healthy ]
}

f01_asked() {
  f01_asked_group "$(cat "$1/stderr")" >/dev/null
}

# Every CLI container is removed with `rm -f -v`: the CLI image declares /share
# as a volume that these runs do not mount, so each run would leave an anonymous
# volume behind (found by the harness teardown check).

# f01_create <directory> <network hex> <profile file>: one run of
# create-identity, driven like a user would. The profile is <profile file> on
# the profile volume. Leaves stdout, stderr and the `docker logs` split in the
# directory; sets F01_RC to the exit code of the CLI (255 when it never asked).
f01_create() {
  fc_dir=$1; fc_network=$2; fc_profile=$3
  mkdir -p "$fc_dir"
  : >"$fc_dir/stderr"
  mkfifo "$fc_dir/stdin" || die "F01: cannot make a fifo in $fc_dir (reason above)"
  # The flow reads the seed from standard output, which here is a file, so it
  # passes the flag that create-identity needs for that.
  docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true \
    -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
    create-identity --profile "/profile/$fc_profile" --node "$F01_ADDR" --network "$fc_network" \
    --allow-non-terminal-seed-output \
    <"$fc_dir/stdin" >"$fc_dir/stdout" 2>"$fc_dir/stderr" &
  fc_pid=$!
  # Opening the write end lets the container's standard input open.
  exec 3>"$fc_dir/stdin"
  # The password is the first line of standard input, before the seed exists.
  printf '%s\n' "$F01_PASSWORD" >&3
  F01_RC=255
  if f01_wait_for "the seed question of the CLI" 180 f01_asked "$fc_dir"; then
    fc_answer=$(f01_answer "$(cat "$fc_dir/stdout")" "$(cat "$fc_dir/stderr")") \
      || { exec 3>&-; kill "$fc_pid" || true; fail "F01: no seed group to answer with in $fc_dir"; wait "$fc_pid" || true; return 0; }
    printf '%s\n' "$fc_answer" >&3
  else
    kill "$fc_pid" || true
  fi
  exec 3>&-
  F01_RC=0
  wait "$fc_pid" || F01_RC=$?
  rm -f "$fc_dir/stdin"
  docker logs "$F01_CLI" >"$fc_dir/docker.stdout" 2>"$fc_dir/docker.stderr" \
    || { cat "$fc_dir/docker.stderr" >&2; fail "F01: docker logs of the CLI failed"; }
  docker rm -f -v "$F01_CLI" >/dev/null || log "F01: could not remove $F01_CLI"
}

# f01_probe <directory> <profile file> <standard input>: `send` on a profile of
# the profile volume, aimed at a card that does not exist, with <standard input>
# as it is (the password line, then the message). Leaves stdout and stderr in
# the directory and sets F01_RC. It never reaches a node: the run ends at the
# profile or at the missing card.
f01_probe() {
  fp_dir=$1; fp_profile=$2; fp_stdin=$3
  mkdir -p "$fp_dir"
  F01_RC=0
  printf '%s' "$fp_stdin" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true \
      -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
      send --profile "/profile/$fp_profile" --node "$F01_ADDR" --network 7075626c6963 --to "$F01_MISSING_CARD" \
      >"$fp_dir/stdout" 2>"$fp_dir/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F01: could not remove $F01_CLI"
}

# f01_recover <directory> <profile file> <seed>: `recover` of the first account
# onto a new profile of the profile volume, with the password and the seed on
# standard input. Leaves stdout and stderr in the directory and sets F01_RC.
f01_recover() {
  fr_dir=$1; fr_profile=$2; fr_seed=$3
  mkdir -p "$fr_dir"
  F01_RC=0
  printf '%s\n%s\n' "$F01_PASSWORD" "$fr_seed" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true \
      -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
      recover --profile "/profile/$fr_profile" --node "$F01_ADDR" --one-time-prekeys 5 \
      >"$fr_dir/stdout" 2>"$fr_dir/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F01: could not remove $F01_CLI"
}

# f01_start_node: the network, the volumes, the capture and the node; sets F01_ADDR.
f01_start_node() {
  # No fixed subnet: Docker picks a free one, so two runs never overlap; the
  # capture filter is read back from the network.
  docker network create --internal "$F01_NETWORK" >"$F01_DIR/network-create.log" 2>&1 \
    || { cat "$F01_DIR/network-create.log" >&2; die "F01: cannot create the network"; }
  f01_own "$F01_NETWORK"
  docker volume create --label "$E2E_VOLUME_LABEL" "$F01_VOLUME" >"$F01_DIR/volume-create.log" 2>&1 \
    || { cat "$F01_DIR/volume-create.log" >&2; die "F01: cannot create the volume"; }
  f01_own "$F01_VOLUME"
  docker volume create --label "$E2E_VOLUME_LABEL" "$F01_PROFILE_VOLUME" >"$F01_DIR/profile-volume-create.log" 2>&1 \
    || { cat "$F01_DIR/profile-volume-create.log" >&2; die "F01: cannot create the profile volume"; }
  f01_own "$F01_PROFILE_VOLUME"
  # The capture starts before the node, so the first packet is in the pcap.
  f01_start_capture
  f01_make_node_key "$F01_VOLUME" "$F01_DIR"
  docker run -d --name "$F01_NODE" --network "$F01_NETWORK" -v "$F01_VOLUME:/data" \
    --mount "type=volume,src=$F01_VOLUME-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 \
    -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" \
    "$F01_NODE_IMAGE" >"$F01_DIR/node-run.log" 2>&1 \
    || { cat "$F01_DIR/node-run.log" >&2; die "F01: cannot start the node"; }
  f01_own "$F01_NODE"
  f01_wait_for "the node to be healthy" 180 f01_node_healthy || die "F01: the node never became healthy"
  docker logs "$F01_NODE" >"$F01_DIR/node-start.stdout" 2>"$F01_DIR/node-start.stderr" \
    || { cat "$F01_DIR/node-start.stderr" >&2; die "F01: docker logs of the node failed"; }
  F01_ADDR=$(node_listen_addr "$(cat "$F01_DIR/node-start.stdout")" "$F01_PORT") \
    || die "F01: the node printed no dialable LISTEN line"
  log "F01: node on $F01_ADDR"
}

# f01_run: steps 1-4, then collects what the scan reads.
f01_run() {
  f01_enabled || return 0
  f01_preflight
  F01_DIR="$ART/f01"
  mkdir "$F01_DIR" || die "F01: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f01.XXXXXX") || die "F01: mktemp failed (reason above)"
  F01_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  f01_start_node

  f01_create "$F01_DIR/run-public" "$F01_SERVED_HEX" public.db
  f01_check_created "$F01_DIR/run-public"
  F01_SEED_ONE=$F01_SEED
  F01_CHECKED_ONE=$F01_CHECKED

  f01_create "$F01_DIR/run-other" "$F01_OTHER_HEX" other.db
  f01_check_refused "$F01_DIR/run-other"
  F01_SEED_TWO=$(f01_seed "$(cat "$F01_DIR/run-other/stdout")") || F01_SEED_TWO=""
  F01_CHECKED_TWO=$(f01_checked_seed "$(cat "$F01_DIR/run-other/stdout")") || F01_CHECKED_TWO=""

  f01_check_password_only
  f01_check_recovered
  f01_stop_capture
  mkdir -p "$F01_DIR/disk/profile"
  if f01_collect_profiles "$F01_DIR/disk/profile"; then f01_check_profiles "$F01_DIR/disk/profile"
  else fail "F01: cannot collect the profile volume"; fi

  docker logs "$F01_NODE" >"$F01_DIR/node.stdout" 2>"$F01_DIR/node.stderr" \
    || { cat "$F01_DIR/node.stderr" >&2; fail "F01: docker logs of the node failed"; }
  # After every step and before f01_cleanup removes the node.
  check_node_listen "F01 node" "$F01_NODE" "$F01_DIR/listen" real
  mkdir -p "$F01_DIR/disk"
  docker cp "$F01_NODE:/data" "$F01_DIR/disk/node" >"$F01_DIR/cp-node.log" 2>&1 \
    || { cat "$F01_DIR/cp-node.log" >&2; fail "F01: cannot copy /data of the node"; }
}

# f01_cleanup: removes only what this run created (F01_OWNED), in the order
# containers, volumes, network, and returns 1, after trying everything, when a
# removal failed (the reason is on stderr): a caller that wants a green run must
# treat a leftover as a failure. Safe to call twice and before f01_run (called
# from the exit trap, which also fires after a failed preflight: then nothing is
# owned and nothing is touched). The short-lived containers (the CLI, the profile
# collector, the pcap reader) are named by the prefix and only removed once this
# run owns the network, i.e. after it got past the exclusive creation.
f01_cleanup() {
  fcl_rc=0
  if [ -n "$F01_TMP" ]; then rm -rf "$F01_TMP"; F01_TMP=""; fi
  if [ "$F01_OWNED" = " " ]; then return 0; fi
  names=$(docker ps -a --format '{{.Names}}') || { log "F01 cleanup: cannot list containers (reason above)"; return 1; }
  for c in "$F01_CLI" "$F01_COLLECT" "$F01_PCAPREAD" "$F01_NODE" "$F01_CAPTURE"; do
    if f01_listed "$names" "$c"; then
      if f01_owns_or_runs "$c"; then docker rm -f -v "$c" >/dev/null || { log "F01 cleanup: could not remove container $c"; fcl_rc=1; }; fi
    fi
  done
  volumes=$(docker volume ls -q) || { log "F01 cleanup: cannot list volumes (reason above)"; return 1; }
  for v in "$F01_VOLUME" "$F01_PROFILE_VOLUME" "$F01_CAPTURE_VOLUME"; do
    if f01_listed "$volumes" "$v"; then
      if f01_owns "$v"; then docker volume rm "$v" >/dev/null || { log "F01 cleanup: could not remove volume $v"; fcl_rc=1; }; fi
    fi
  done
  networks=$(docker network ls --format '{{.Name}}') || { log "F01 cleanup: cannot list networks (reason above)"; return 1; }
  if f01_listed "$networks" "$F01_NETWORK"; then
    if f01_owns "$F01_NETWORK"; then docker network rm "$F01_NETWORK" >/dev/null || { log "F01 cleanup: could not remove network $F01_NETWORK"; fcl_rc=1; }; fi
  fi
  # The operator key volumes of the nodes (f01_make_node_key), whichever flow made them.
  for v in $F01_OWNED; do
    case "$v" in
      *-key)
        if f01_listed "$volumes" "$v"; then
          docker volume rm "$v" >/dev/null || { log "F01 cleanup: could not remove volume $v"; fcl_rc=1; }
        fi ;;
    esac
  done
  F01_OWNED=" "
  return "$fcl_rc"
}

# f01_leftover_count: how many of the names of this run still exist (containers,
# volumes, network), whoever owns them. Prints the number; the harness teardown
# check expects 0 after f01_cleanup. A failing docker call aborts with its
# message.
f01_leftover_count() {
  fl_containers=$(docker ps -a --format '{{.Names}}') || return 2
  fl_volumes=$(docker volume ls -q) || return 2
  fl_networks=$(docker network ls --format '{{.Name}}') || return 2
  fl_n=0
  for fl_name in "$F01_CLI" "$F01_COLLECT" "$F01_NODE" "$F01_CAPTURE" "$F01_PCAPREAD"; do
    if f01_listed "$fl_containers" "$fl_name"; then fl_n=$((fl_n + 1)); fi
  done
  for fl_name in "$F01_VOLUME" "$F01_PROFILE_VOLUME" "$F01_CAPTURE_VOLUME"; do
    if f01_listed "$fl_volumes" "$fl_name"; then fl_n=$((fl_n + 1)); fi
  done
  if f01_listed "$fl_networks" "$F01_NETWORK"; then fl_n=$((fl_n + 1)); fi
  printf '%s\n' "$fl_n"
}
