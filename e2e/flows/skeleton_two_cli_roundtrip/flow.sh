# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow `skeleton` (docs/flows.yaml, PS-016): two CLIs on different nodes
# exchange an end-to-end encrypted payload through a mailbox, with a canary.
#
# Sourced by e2e/harness/run.sh, which provides `log`, `pass`, `fail`, `die`,
# `cid`, `ART`, `ALL`, `MODE`, `NETWORK`, `E2E_NODES` and `E2E_SKIP_BUILD`.
# The pure parts (canary scan, address and result parsers) are in
# e2e/harness/canary.sh and covered by the docker-free selftest.
#
# What happens (a first message by the intro queue, then a reply and a second
# message by `Put`, so both routes of PS-503 are asserted on the CLI log):
#   1. The harness picks a random payload and two random profile passwords.
#      A node of its own that takes new identities (the mailbox nodes of the
#      harness do not) is started on the same network, and each CLI makes its
#      account and profile with `create-identity` (PS-411): the flow plays the
#      user, types the password and retypes the asked seed group, and keeps the
#      seed shown on standard output, which it only needs for the canary. The
#      profile keeps the seed sealed in itself (PS-826), so `send` and `receive`
#      below open it with the password alone (PS-698): they read no seed. The
#      payload, the passwords and the seeds exist only in shell variables of
#      this script and travel into the CLI containers on standard input: never
#      in a file of a scanned place, an argument or an environment variable.
#      Each CLI has its profile on its own named volume at /profile (PS-415),
#      owned by the image's uid 65532; the harness removes the volumes at the
#      end.
#   2. CLI "b" (on the identity node, which also holds its mailbox and its intro
#      queue) registers a mailbox, writes its public contact card to a shared
#      volume and waits for a message.
#   3. CLI "a" reads the card, proves the account it names through the
#      directory of the node the card names, fetches b's device list and bundle
#      there, starts a device-bound libsignal session (PS-438) and leaves the
#      encrypted first message in the intro queue of b's device (PS-503: a has
#      no write grant of b yet, so there is no `Put`; the CLI log of a says
#      `route="intro"`). a also writes its own card. The card is the out-of-band
#      channel of the skeleton: the CLI has no directory lookup of its own yet
#      (the DHT discovery is a later card). Replication between nodes is not part
#      of the skeleton, which is why the card names the node that holds the
#      records, the mailbox and the intro queue of b.
#   4. b reads its intro queue, decrypts (decrypt-then-bind), compares with the
#      payload it was given and prints `payload matches`. No list of a was
#      fetched in that run, so b reports the sender as not confirmed on standard
#      error, and names no sender (the list a first message carries confirms
#      nothing, ADR 0002 section 2.10, R7 receive side).
#   4a. b answers with `send` to the card of a. b holds no grant of a (a grant in
#      a first message is dropped, rule R2), so the reply goes by the intro queue
#      (`route="intro"`) and carries the grant of b's mailbox. a reads it with
#      `receive --expect-sender` on the card of b and prints `payload matches`;
#      the reply confirms the session and a stores the grant of b. The flag
#      fetches the list of b first, so the run confirms the sender, and the CLI
#      fails unless the message comes from the account of the card; the flow
#      checks the `sender:` line on standard error.
#   4b. a sends a second message to b. a now holds the grant of b's mailbox, so
#      the message is written with `Put` into it: the CLI log of a says
#      `route="put"`. b reads it from its mailbox with `receive --expect-sender`
#      on the card of a and prints `payload matches`, with the same sender
#      check. Both new payloads are canaries of the scan below.
#   4c. Around the sends of 4a and 4b the harness copies the identity node's /data
#      (a named volume, so `docker cp` reads it) before the send, after it and
#      before the receiver reads, and after the read: the stored blob must be on
#      the disk before the confirm and gone after it (PS-171, derived.sh). The
#      two messages carry filler, so their blobs are of the 13 KiB bucket.
#   4d. CLI r recovers the seed of a against the identity node into its own
#      profile (the run must succeed: a recovered profile is on the scanned disk),
#      and the fixed throwaway seed of ADR 0001 section 2.4 (vector 1) is typed
#      into a second recover that the node refuses. The keys derived from the
#      seeds of a, b and the fixed one (an independent oracle, derive_oracle.py)
#      must be in no place (derived.sh).
#   5. After the capture is stopped, the canary scan looks for the payload, the
#      seeds (in every form of f01_seed_forms, the grid lines included) and the
#      profile passwords (raw, hex, base64) on every node's disk,
#      in every container log, in the profile volumes (the database and the
#      `<name>.rootkey` file) and in the pcap, and first proves with planted
#      copies that it finds them, the profile place included: a planted seed is
#      written into a throwaway profile volume and collected like the real ones.
#      The derived keys of 4d (identity key as the HKDF output and as the clamped
#      scalar, history key, identity-pq xi) are scanned in every form canary.sh builds, raw bytes
#      included, with a planted copy of each form and place found first.

# The parsers of the F01 flow read the seed grid and the question of
# `create-identity`, which this flow drives the same way. The harness runs from
# the repository root, as it does for the other sources.
# shellcheck source=../f01_create_identity/parse.sh
. e2e/flows/f01_create_identity/parse.sh

SK_PREFIX=pigeon-ps016
SK_VOLUME="$SK_PREFIX-share"
SK_CLI_A="$SK_PREFIX-cli-a"
SK_CLI_B="$SK_PREFIX-cli-b"
# The later runs of the two CLIs (steps 4a and 4b): a container name serves one run.
SK_CLI_B_REPLY="$SK_PREFIX-cli-b-reply"
SK_CLI_A_READ="$SK_PREFIX-cli-a-read"
SK_CLI_A_PUT="$SK_PREFIX-cli-a-put"
SK_CLI_B_READ="$SK_PREFIX-cli-b-read"
SK_PROFILE_A="$SK_PREFIX-profile-a"
SK_PROFILE_B="$SK_PREFIX-profile-b"
SK_PROFILE_CONTROL="$SK_PREFIX-profile-control"
# The names, the sizes and the checks of the stored blob and of the derived keys (PS-171).
# shellcheck source=derived.sh
. e2e/flows/skeleton_two_cli_roundtrip/derived.sh
SK_COLLECT="$SK_PREFIX-collect"
SK_CLI_ID="$SK_PREFIX-cli-identity"
SK_IDNODE="$SK_PREFIX-idnode"
SK_NODE_IMAGE="${E2E_IMAGE:-pigeon-node:e2e}"
SK_PLANT="$SK_PREFIX-plant"
SK_CLI_IMAGE="${E2E_CLI_IMAGE:-pigeon-cli:e2e}"
SK_PORT=4001
# The network of the mailboxes, as the hexadecimal of its id ("public").
SK_NETWORK=7075626c6963
# The profile password takes 256 MiB of Argon2 memory (ADR 0002), so the CLI
# containers get more than the 256m the keyless skeleton ran in.
SK_CLI_MEMORY=768m
SK_TMP=""
# Every form of the seed of each cli (f01_seed_forms), one per line; canaries.
SK_FORMS_A=""
SK_FORMS_B=""
# The line `receive` writes on standard error for a message whose sender no list
# fetch of the run confirmed (`UNCONFIRMED_SENDER` of the CLI).
SK_UNCONFIRMED="sender not confirmed: no device list of the sender was fetched in this run"
# The line `receive` writes on standard error for a confirmed sender: the
# account as 64 lowercase hexadecimal digits and the device id.
SK_SENDER_LINE='^sender: account [0-9a-f]{64} device [0-9]+$'

# sk_random <character class> <length>: random characters from the operating
# system source; dies when the result is shorter than asked.
sk_random() {
  sk_out=$(LC_ALL=C tr -dc "$1" </dev/urandom | head -c "$2")
  [ "${#sk_out}" -eq "$2" ] || die "skeleton: could not draw $2 random characters"
  printf '%s' "$sk_out"
}

# sk_listed <names text> <name>: the exact name is one line of the listing.
sk_listed() {
  printf '%s\n' "$1" | grep -x -q -F -- "$2"
}

# sk_routed <cli log> <route>: the log of a `send` says that the message went to
# a device by this route (`intro` or `put`, from `route_of` of the CLI) and to no
# device by another one, so a route that silently changed fails the flow.
# sk_sender_unconfirmed <cli stderr>: `receive` reported the sender as not
# confirmed and named none.
sk_sender_unconfirmed() {
  grep -q -x -F "$SK_UNCONFIRMED" "$1" || return 1
  if grep -q -E "$SK_SENDER_LINE" "$1"; then return 1; fi
  return 0
}

# sk_sender_confirmed <cli stderr>: `receive` named one confirmed sender and did
# not report it as unconfirmed.
sk_sender_confirmed() {
  [ "$(grep -c -E "$SK_SENDER_LINE" "$1")" -eq 1 ] || return 1
  if grep -q -x -F "$SK_UNCONFIRMED" "$1"; then return 1; fi
  return 0
}

sk_routed() {
  grep -q -F "route=\"$2\"" "$1" || return 1
  for sr_other in intro put unreachable failed; do
    [ "$sr_other" = "$2" ] && continue
    if grep -q -F "route=\"$sr_other\"" "$1"; then return 1; fi
  done
  return 0
}

skeleton_enabled() {
  if [ "$MODE" != real ]; then
    log "skeleton flow skipped: it needs the real node (E2E_NODE_MODE=real)"
    return 1
  fi
  if [ "$E2E_NODES" -lt 2 ]; then
    fail "skeleton flow needs at least 2 nodes, E2E_NODES=$E2E_NODES"
    return 1
  fi
  return 0
}

# skeleton_build: the CLI image, from the repo root.
skeleton_build() {
  skeleton_enabled || return 0
  if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then
    docker image inspect "$SK_CLI_IMAGE" >/dev/null || die "E2E_SKIP_BUILD=1 but image $SK_CLI_IMAGE is missing"
    return 0
  fi
  log "building CLI image $SK_CLI_IMAGE (e2e/cli/Dockerfile; full log: $ART/build-cli.log)"
  docker build --progress=plain -f e2e/cli/Dockerfile -t "$SK_CLI_IMAGE" . >"$ART/build-cli.log" 2>&1 \
    || { tail -n 150 "$ART/build-cli.log" >&2; die "CLI image build failed (last 150 lines above, full log $ART/build-cli.log)"; }
}

# sk_cli <container name> <profile volume> <share mount> <pigeon-cli
# arguments>...: one CLI container with the same lockdown as the nodes
# (non-root image user, read-only root, no capabilities). Its profile lives on
# the named volume, mounted at /profile, which the image creates owned by the
# runtime user (e2e/cli/Dockerfile). Standard input is the caller's pipe. The
# container is kept (no --rm) so `docker logs` can read it afterwards.
sk_cli() {
  sk_name=$1; sk_profile=$2; sk_mount=$3; shift 3
  docker run -i --name "$sk_name" --network "$NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 128 --memory "$SK_CLI_MEMORY" \
    -v "$sk_profile:/profile" -v "$sk_mount" "$SK_CLI_IMAGE" "$@"
}

# sk_collect_profile <volume> <destination>: copies every file of a profile
# volume to <destination> through a created (never started) container of the
# CLI image, which carries the same uid and mount point as the real CLIs.
# Returns 1, with the docker message on stderr, when a docker call fails.
sk_collect_profile() {
  scp_volume=$1; scp_dest=$2
  scp_log="$SK_DIR/collect-${scp_volume##*-}.log"
  docker create --name "$SK_COLLECT" -v "$scp_volume:/profile:ro" "$SK_CLI_IMAGE" >"$scp_log" 2>&1 \
    || { cat "$scp_log" >&2; return 1; }
  scp_rc=0
  docker cp "$SK_COLLECT:/profile/." "$scp_dest" >>"$scp_log" 2>&1 || scp_rc=$?
  # -v: the image declares /share as a volume, which the created container
  # would leave behind as an anonymous one (the teardown check finds those).
  docker rm -v "$SK_COLLECT" >>"$scp_log" 2>&1 || scp_rc=$?
  if [ "$scp_rc" -ne 0 ]; then cat "$scp_log" >&2; return 1; fi
  return 0
}

# sk_plant_profile <volume> <file name>: writes what arrives on standard input
# into a profile volume, owned by uid 65532 like a real one. The helper is the
# tcpdump image (it has a shell) with no network, a read-only root and only the
# capabilities that chown and a second write need (the first call leaves the
# volume owned by 65532 with mode 700, which root cannot write without
# DAC_OVERRIDE); it exists for this one call.
sk_plant_profile() {
  spp_volume=$1; spp_file=$2
  docker run -i --rm --name "$SK_PLANT" --network none --read-only --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE \
    --security-opt no-new-privileges:true -v "$spp_volume:/profile" \
    --entrypoint sh "$CAP_IMAGE" -c 'cat >"/profile/$1" && chown -R 65532:65532 /profile' _ "$spp_file"
}

# sk_wait_for <what> <seconds> <command>...: runs the command once a second
# until it succeeds. Exit 1 on timeout.
sk_wait_for() {
  sw_what=$1; sw_limit=$2; shift 2
  sw_n=0
  until "$@"; do
    if [ "$sw_n" -ge "$sw_limit" ]; then
      log "skeleton: timed out after ${sw_limit}s waiting for $sw_what"
      return 1
    fi
    sleep 1
    sw_n=$((sw_n + 1))
  done
}

sk_idnode_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$SK_IDNODE")" = healthy ]
}

sk_asked() {
  f01_asked_group "$(cat "$1/stderr")" >/dev/null
}

# sk_start_idnode: a node of its own that takes new identities of the network
# of the flow, on the harness network, with /data on a named volume of its own
# (`docker cp` cannot read a tmpfs; skeleton_cleanup removes the volume). Sets
# SK_ID_ADDR. Returns 1, with the reason on stderr, when it cannot start.
sk_start_idnode() {
  docker run -d --name "$SK_IDNODE" --network "$NETWORK" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m -v "$SK_IDDATA:/data" \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$SK_PORT" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 \
    -e PIGEON_ALLOW_NEW_MAILBOXES=true -e PIGEON_MAX_MAILBOXES=16 \
    -e PIGEON_SERVED_NETWORKS="$SK_NETWORK" \
    "$SK_NODE_IMAGE" >"$SK_DIR/idnode-run.log" 2>&1 \
    || { cat "$SK_DIR/idnode-run.log" >&2; return 1; }
  sk_wait_for "the identity node to be healthy" 90 sk_idnode_healthy || return 1
  docker logs "$SK_IDNODE" >"$SK_DIR/logs/idnode-stdout.txt" 2>"$SK_DIR/logs/idnode-stderr.txt" \
    || { cat "$SK_DIR/logs/idnode-stderr.txt" >&2; return 1; }
  SK_ID_ADDR=$(node_listen_addr "$(cat "$SK_DIR/logs/idnode-stdout.txt")" "$SK_PORT") || return 1
}

# sk_create_identity <directory> <profile volume> <profile file> <password>: one
# run of `create-identity` on the identity node, driven like a user would: the
# password is the first line of standard input, then the asked seed group is
# typed back. Leaves stdout (which holds the seed), stderr and the `docker logs`
# split in the directory; sets SK_RC to the exit code (255 when the CLI never
# asked). The directory is outside the places the canary scan reads.
sk_create_identity() {
  sci_dir=$1; sci_volume=$2; sci_file=$3; sci_password=$4
  mkdir -p "$sci_dir"
  : >"$sci_dir/stderr"
  mkfifo "$sci_dir/stdin" || die "skeleton: cannot make a fifo in $sci_dir (reason above)"
  # Standard output is a file the flow reads the seed from: create-identity
  # needs the flag for that (PS-409).
  docker run -i --name "$SK_CLI_ID" --network "$NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 128 --memory "$SK_CLI_MEMORY" -v "$sci_volume:/profile" -v "$SK_VOLUME:/share" "$SK_CLI_IMAGE" \
    create-identity --profile "/profile/$sci_file" --node "$SK_ID_ADDR" --network "$SK_NETWORK" \
    --allow-non-terminal-seed-output \
    <"$sci_dir/stdin" >"$sci_dir/stdout" 2>"$sci_dir/stderr" &
  sci_pid=$!
  exec 3>"$sci_dir/stdin"
  printf '%s\n' "$sci_password" >&3
  SK_RC=255
  if sk_wait_for "the seed question of the CLI" 180 sk_asked "$sci_dir"; then
    if sci_answer=$(f01_answer "$(cat "$sci_dir/stdout")" "$(cat "$sci_dir/stderr")"); then
      printf '%s\n' "$sci_answer" >&3
    else
      kill "$sci_pid" || true
    fi
  else
    kill "$sci_pid" || true
  fi
  exec 3>&-
  SK_RC=0
  wait "$sci_pid" || SK_RC=$?
  rm -f "$sci_dir/stdin"
  docker rm -f "$SK_CLI_ID" >/dev/null || log "skeleton: could not remove $SK_CLI_ID"
}

# skeleton_run: steps 1-4 above, then collects the logs and the disks. The scan
# comes later (skeleton_scan), once the pcap exists.
skeleton_run() {
  skeleton_enabled || return 0
  SK_DIR="$ART/skeleton"
  mkdir -p "$SK_DIR/logs" "$SK_DIR/disk"
  SK_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-skeleton.XXXXXX") || die "mktemp failed (reason above)"

  # The canaries. Shell variables only (not exported): the CLI containers get
  # them on standard input. The seeds come after the identities are made.
  SK_PAYLOAD="PS016-CANARY-$(sk_random 'A-Za-z0-9' 32)"
  SK_REPLY="PS503-REPLY-$(sk_random 'A-Za-z0-9' 32)"
  SK_SECOND="PS503-SECOND-$(sk_random 'A-Za-z0-9' 32)"
  SK_PASSWORD_A="PS392-PW-$(sk_random 'A-Za-z0-9' 24)"
  SK_PASSWORD_B="PS392-PW-$(sk_random 'A-Za-z0-9' 24)"
  SK_PASSWORD_R="PS171-PW-$(sk_random 'A-Za-z0-9' 24)"
  # The messages of the steps that are checked on the disk carry filler (the
  # canary head is the pattern; the whole text is what is sent and compared).
  SK_REPLY_FULL="$SK_REPLY$(sk_random 'A-Za-z0-9' "$SK_FILL_CHARS")"
  SK_SECOND_FULL="$SK_SECOND$(sk_random 'A-Za-z0-9' "$SK_FILL_CHARS")"

  addr1=""; addr2=""
  for s in node1 node2; do
    docker logs "$(cid "$s")" >"$SK_DIR/logs/$s-stdout.txt" 2>"$SK_DIR/logs/$s-stderr.txt" \
      || { cat "$SK_DIR/logs/$s-stderr.txt" >&2; fail "skeleton: docker logs $s failed"; return 0; }
  done
  addr1=$(node_listen_addr "$(cat "$SK_DIR/logs/node1-stdout.txt")" "$SK_PORT") || { fail "skeleton: node1 printed no dialable LISTEN line"; return 0; }
  addr2=$(node_listen_addr "$(cat "$SK_DIR/logs/node2-stdout.txt")" "$SK_PORT") || { fail "skeleton: node2 printed no dialable LISTEN line"; return 0; }
  if [ "$addr1" = "$addr2" ]; then fail "skeleton: node1 and node2 report the same address $addr1"; return 0; fi
  log "skeleton: harness nodes $addr1 and $addr2, the clis on the identity node"

  # Nothing of an earlier run is reused (a killed run leaves its node database
  # behind): any name of this flow in use fails the run, and until this check has
  # passed skeleton_cleanup removes nothing.
  sk_refuse_leftovers || { fail "skeleton: containers or volumes of an earlier run exist (reason above)"; return 0; }
  SK_OWNED=1
  for v in "$SK_VOLUME" "$SK_PROFILE_A" "$SK_PROFILE_B" "$SK_PROFILE_R" "$SK_IDDATA"; do
    docker volume create "$v" >"$SK_DIR/volume-create-$v.log" 2>&1 \
      || { cat "$SK_DIR/volume-create-$v.log" >&2; fail "skeleton: cannot create the volume $v"; return 0; }
  done

  # Step 1: the accounts and profiles, on the node of their own.
  sk_start_idnode || { fail "skeleton: the identity node did not start (reason above)"; return 0; }
  for who in a b; do
    case $who in
      a) sk_volume=$SK_PROFILE_A; sk_password=$SK_PASSWORD_A ;;
      b) sk_volume=$SK_PROFILE_B; sk_password=$SK_PASSWORD_B ;;
    esac
    sk_create_identity "$SK_DIR/create-$who" "$sk_volume" "$who.db" "$sk_password"
    if [ "$SK_RC" -eq 0 ] && sk_seed=$(f01_seed "$(cat "$SK_DIR/create-$who/stdout")"); then
      pass "skeleton: create-identity made the account and profile of cli $who"
    else cat "$SK_DIR/create-$who/stderr" >&2; fail "skeleton: create-identity for cli $who exited $SK_RC (its log is above)"; return 0; fi
    # Every form of the seed as the CLI showed it (f01_seed_forms): the 80
    # characters with the check letters, the groups with their dashes, the 64
    # characters, in groups of four, and the grid lines.
    sk_forms=$(f01_seed_forms "$(cat "$SK_DIR/create-$who/stdout")") \
      || { fail "skeleton: the seed forms of cli $who cannot be read from its standard output"; return 0; }
    case $who in a) SK_SEED_A=$sk_seed; SK_FORMS_A=$sk_forms ;; b) SK_SEED_B=$sk_seed; SK_FORMS_B=$sk_forms ;; esac
  done
  # The keys the seeds derive, from the independent oracle (seeds on its standard
  # input only): of the fixed throwaway seed and of the accounts of a and b.
  SK_SECRETS=""
  for sk_pair in "fixed $CANARY_VECTOR_SEED" "a $SK_SEED_A" "b $SK_SEED_B"; do
    sk_derive_secrets "${sk_pair%% *}" "${sk_pair#* }" || { fail "skeleton: cannot derive the keys of the seed of ${sk_pair%% *} (reason above)"; return 0; }
  done
  # The pattern file is the one place the canaries are written, outside the
  # artifacts directory, and it is removed by skeleton_cleanup.
  canary_patterns_file "$SK_TMP/patterns" "$SK_PAYLOAD" "$SK_REPLY" "$SK_SECOND" "$SK_PASSWORD_A" "$SK_PASSWORD_B" "$SK_PASSWORD_R" \
    || die "skeleton: cannot build the canary patterns (reason above)"
  sk_derived_patterns || die "skeleton: cannot build the derived-key patterns (reason above)"
  for sk_forms in "$SK_FORMS_A" "$SK_FORMS_B"; do
    f01_form_patterns "$SK_TMP/patterns" "$sk_forms" || die "skeleton: cannot build the seed patterns (reason above)"
  done

  # b: registers a mailbox on the identity node, writes its card, waits for the payload.
  # `--expect-stdin` makes b compare in memory and print only `payload matches`.
  printf '%s\n%s' "$SK_PASSWORD_B" "$SK_PAYLOAD" \
    | sk_cli "$SK_CLI_B" "$SK_PROFILE_B" "$SK_VOLUME:/share" receive --profile /profile/b.db --node "$SK_ID_ADDR" --network "$SK_NETWORK" --card-out /share/b.card --expect-stdin --timeout-secs 60 \
      >"$SK_DIR/logs/cli-b.stdout" 2>"$SK_DIR/logs/cli-b.stderr" &
  b_pid=$!
  n=0
  until grep -q 'contact card written' "$SK_DIR/logs/cli-b.stderr" 2>/dev/null; do
    if ! kill -0 "$b_pid" 2>/dev/null; then break; fi
    if [ "$n" -ge 120 ]; then break; fi
    sleep 1; n=$((n + 1))
  done
  if ! grep -q 'contact card written' "$SK_DIR/logs/cli-b.stderr"; then
    cat "$SK_DIR/logs/cli-b.stderr" >&2
    kill "$b_pid" 2>/dev/null || true
    fail "skeleton: cli b never wrote its contact card (its log is above)"
    return 0
  fi
  pass "skeleton: cli b registered a mailbox on the identity node and published its contact card"

  # a: registers on the identity node, reads b's card, writes its own card next to
  # it and sends: no grant of b is held, so the message goes by the intro queue.
  a_rc=0
  printf '%s\n%s' "$SK_PASSWORD_A" "$SK_PAYLOAD" \
    | sk_cli "$SK_CLI_A" "$SK_PROFILE_A" "$SK_VOLUME:/share" send --profile /profile/a.db --node "$SK_ID_ADDR" --network "$SK_NETWORK" --to /share/b.card --card-out /share/a.card \
      >"$SK_DIR/logs/cli-a.stdout" 2>"$SK_DIR/logs/cli-a.stderr" || a_rc=$?
  b_rc=0
  wait "$b_pid" || b_rc=$?
  if [ "$a_rc" -eq 0 ] && sk_routed "$SK_DIR/logs/cli-a.stderr" intro; then
    pass "skeleton: cli a sent the payload to b's intro queue (exit 0, route intro: it held no grant of b)"
  else cat "$SK_DIR/logs/cli-a.stderr" >&2; fail "skeleton: cli a exited $a_rc, expected 0 and route intro (its log is above)"; fi
  if [ "$b_rc" -eq 0 ] && ck_payload_match_ok "$(cat "$SK_DIR/logs/cli-b.stdout")"; then
    pass "skeleton: cli b read its intro queue, decrypted the first message and printed \`payload matches\`"
  else
    cat "$SK_DIR/logs/cli-b.stderr" >&2
    fail "skeleton: cli b exited $b_rc, expected 0 and \`payload matches\` (its log is above)"
  fi
  if sk_sender_unconfirmed "$SK_DIR/logs/cli-b.stderr"; then
    pass "skeleton: cli b named no sender for the first message (no list of a was fetched in its run)"
  else
    cat "$SK_DIR/logs/cli-b.stderr" >&2
    fail "skeleton: cli b did not report the sender of the first message as unconfirmed (its log is above)"
  fi

  # Step 4a: b answers to the card of a. b holds no grant of a, so the reply
  # goes by the intro queue and carries the grant of b's mailbox; a reads it.
  sk_snapshot_idnode pre-reply || { fail "skeleton: cannot copy the disk of the identity node (reason above)"; return 0; }
  b2_rc=0
  printf '%s\n%s' "$SK_PASSWORD_B" "$SK_REPLY_FULL" \
    | sk_cli "$SK_CLI_B_REPLY" "$SK_PROFILE_B" "$SK_VOLUME:/share:ro" send --profile /profile/b.db --node "$SK_ID_ADDR" --network "$SK_NETWORK" --to /share/a.card \
      >"$SK_DIR/logs/cli-b-reply.stdout" 2>"$SK_DIR/logs/cli-b-reply.stderr" || b2_rc=$?
  if [ "$b2_rc" -eq 0 ] && sk_routed "$SK_DIR/logs/cli-b-reply.stderr" intro; then
    pass "skeleton: cli b answered a through a's intro queue (exit 0, route intro: it held no grant of a)"
  else cat "$SK_DIR/logs/cli-b-reply.stderr" >&2; fail "skeleton: cli b exited $b2_rc, expected 0 and route intro (its log is above)"; return 0; fi
  # The reply is stored now and nobody has read it: the blob is on the disk.
  if sk_snapshot_idnode reply-stored; then sk_blob_present "reply of b (intro queue)" pre-reply reply-stored
  else fail "skeleton: cannot copy the disk of the identity node (reason above)"; fi
  a2_rc=0
  printf '%s\n%s' "$SK_PASSWORD_A" "$SK_REPLY_FULL" \
    | sk_cli "$SK_CLI_A_READ" "$SK_PROFILE_A" "$SK_VOLUME:/share" receive --profile /profile/a.db --node "$SK_ID_ADDR" --network "$SK_NETWORK" --card-out /share/a-receive.card --expect-stdin --expect-sender /share/b.card --timeout-secs 60 \
      >"$SK_DIR/logs/cli-a-read.stdout" 2>"$SK_DIR/logs/cli-a-read.stderr" || a2_rc=$?
  if [ "$a2_rc" -eq 0 ] && ck_payload_match_ok "$(cat "$SK_DIR/logs/cli-a-read.stdout")" \
    && sk_sender_confirmed "$SK_DIR/logs/cli-a-read.stderr"; then
    pass "skeleton: cli a read the reply of b, confirmed b as its sender and printed \`payload matches\` (it now holds the grant of b's mailbox)"
  else cat "$SK_DIR/logs/cli-a-read.stderr" >&2; fail "skeleton: cli a exited $a2_rc, expected 0, \`payload matches\` and one confirmed sender line (its log is above)"; return 0; fi

  if sk_snapshot_idnode reply-confirmed; then sk_blob_gone "reply of b" pre-reply reply-stored reply-confirmed
  else fail "skeleton: cannot copy the disk of the identity node (reason above)"; fi

  # Step 4b: a holds the grant of b's mailbox, so its next message is a `Put`
  # into that mailbox; b reads it there.
  sk_snapshot_idnode pre-put || { fail "skeleton: cannot copy the disk of the identity node (reason above)"; return 0; }
  a3_rc=0
  printf '%s\n%s' "$SK_PASSWORD_A" "$SK_SECOND_FULL" \
    | sk_cli "$SK_CLI_A_PUT" "$SK_PROFILE_A" "$SK_VOLUME:/share:ro" send --profile /profile/a.db --node "$SK_ID_ADDR" --network "$SK_NETWORK" --to /share/b.card \
      >"$SK_DIR/logs/cli-a-put.stdout" 2>"$SK_DIR/logs/cli-a-put.stderr" || a3_rc=$?
  if [ "$a3_rc" -eq 0 ] && sk_routed "$SK_DIR/logs/cli-a-put.stderr" put; then
    pass "skeleton: cli a wrote its second message with Put into the mailbox b granted (exit 0, route put)"
  else cat "$SK_DIR/logs/cli-a-put.stderr" >&2; fail "skeleton: cli a exited $a3_rc, expected 0 and route put (its log is above)"; return 0; fi
  # The message is in the mailbox and b has not read it: the blob is on the disk.
  if sk_snapshot_idnode put-stored; then sk_blob_present "second message of a (mailbox)" pre-put put-stored
  else fail "skeleton: cannot copy the disk of the identity node (reason above)"; fi
  b3_rc=0
  printf '%s\n%s' "$SK_PASSWORD_B" "$SK_SECOND_FULL" \
    | sk_cli "$SK_CLI_B_READ" "$SK_PROFILE_B" "$SK_VOLUME:/share" receive --profile /profile/b.db --node "$SK_ID_ADDR" --network "$SK_NETWORK" --card-out /share/b-receive.card --expect-stdin --expect-sender /share/a.card --timeout-secs 60 \
      >"$SK_DIR/logs/cli-b-read.stdout" 2>"$SK_DIR/logs/cli-b-read.stderr" || b3_rc=$?
  if [ "$b3_rc" -eq 0 ] && ck_payload_match_ok "$(cat "$SK_DIR/logs/cli-b-read.stdout")" \
    && sk_sender_confirmed "$SK_DIR/logs/cli-b-read.stderr"; then
    pass "skeleton: cli b read the Put message from its mailbox, confirmed a as its sender and printed \`payload matches\`"
  else cat "$SK_DIR/logs/cli-b-read.stderr" >&2; fail "skeleton: cli b exited $b3_rc, expected 0, \`payload matches\` and one confirmed sender line (its log is above)"; fi

  if sk_snapshot_idnode put-confirmed; then sk_blob_gone "second message of a" pre-put put-stored put-confirmed
  else fail "skeleton: cannot copy the disk of the identity node (reason above)"; fi

  # Step 4d: `recover` of the seed of a (must succeed) and of the fixed throwaway seed
  # (refused), for the derived-key canary.
  sk_derived_run

  # Collect what the scan will read: container logs, every node's disk, the
  # shared volume and the two profile volumes. Each docker call stands alone,
  # its stderr goes to a file.
  for c in "$SK_CLI_A" "$SK_CLI_B" "$SK_CLI_B_REPLY" "$SK_CLI_A_READ" "$SK_CLI_A_PUT" "$SK_CLI_B_READ" "$SK_CLI_RECOVER" "$SK_CLI_REFUSED"; do
    docker logs "$c" >"$SK_DIR/logs/$c-docker.stdout" 2>"$SK_DIR/logs/$c-docker.stderr" \
      || { cat "$SK_DIR/logs/$c-docker.stderr" >&2; fail "skeleton: docker logs $c failed"; }
  done
  # The identity node still runs: read its listen settings now, after the flow
  # steps and before skeleton_cleanup removes it.
  check_node_listen "skeleton identity node" "$SK_IDNODE" "$SK_DIR/logs/idnode-listen" real
  for s in $ALL; do
    docker cp "$(cid "$s"):/data" "$SK_DIR/disk/$s" >"$SK_DIR/cp-$s.log" 2>&1 \
      || { cat "$SK_DIR/cp-$s.log" >&2; fail "skeleton: cannot copy /data of $s"; }
  done
  # The identity node's own disk (the intro queue and mailbox of both CLIs).
  docker logs "$SK_IDNODE" >"$SK_DIR/logs/idnode-final-stdout.txt" 2>"$SK_DIR/logs/idnode-final-stderr.txt" \
    || { cat "$SK_DIR/logs/idnode-final-stderr.txt" >&2; fail "skeleton: docker logs of the identity node failed"; }
  docker cp "$SK_IDNODE:/data" "$SK_DIR/disk/idnode" >"$SK_DIR/cp-idnode.log" 2>&1 \
    || { cat "$SK_DIR/cp-idnode.log" >&2; fail "skeleton: cannot copy /data of the identity node"; }
  docker cp "$SK_CLI_B:/share" "$SK_DIR/disk/share" >"$SK_DIR/cp-share.log" 2>&1 \
    || { cat "$SK_DIR/cp-share.log" >&2; fail "skeleton: cannot copy the shared volume"; }
  # The profiles are collected under disk/, so the scan of the disk reads them.
  # A profile that came back without its two files would make that scan empty.
  for who in a b; do
    case $who in a) sk_volume=$SK_PROFILE_A ;; b) sk_volume=$SK_PROFILE_B ;; esac
    mkdir -p "$SK_DIR/disk/profile-$who"
    if sk_collect_profile "$sk_volume" "$SK_DIR/disk/profile-$who" \
      && ck_profile_files_ok "$SK_DIR/disk/profile-$who" "$who.db"; then
      pass "skeleton: the profile volume of cli $who holds $who.db and $who.db.rootkey ($(find "$SK_DIR/disk/profile-$who" -type f | wc -l | tr -d ' ') files, scanned with the disk)"
    else
      fail "skeleton: the profile volume $sk_volume lacks $who.db or $who.db.rootkey (a canary scan of it would prove nothing)"
    fi
  done
  # The profile that `recover` made for CLI r holds its two files, and the
  # refused recovery of the fixed seed left none: both are scanned with the disk.
  mkdir -p "$SK_DIR/disk/profile-r"
  if sk_collect_profile "$SK_PROFILE_R" "$SK_DIR/disk/profile-r" && ck_profile_files_ok "$SK_DIR/disk/profile-r" r.db; then
    pass "skeleton: the profile volume of cli r holds r.db and r.db.rootkey ($(find "$SK_DIR/disk/profile-r" -type f | wc -l | tr -d ' ') files, scanned with the disk)"
  else fail "skeleton: the profile volume of cli r lacks r.db or r.db.rootkey, or could not be collected (a scan of it would prove nothing)"; fi
  if [ -e "$SK_DIR/disk/profile-r/fixed.db" ] || [ -e "$SK_DIR/disk/profile-r/fixed.db.rootkey" ]; then
    fail "skeleton: the refused recovery of the fixed seed left a profile file on the volume"
  else pass "skeleton: the refused recovery of the fixed seed left no profile file"; fi
  if [ -s "$SK_DIR/disk/share/b.card" ] && [ -s "$SK_DIR/disk/share/a.card" ]; then pass "skeleton: the shared volume holds the public contact cards only ($(for shared_file in "$SK_DIR/disk/share"/*; do printf '%s ' "${shared_file##*/}"; done))"
  else fail "skeleton: a contact card is missing in the shared volume"; fi
}

# skeleton_scan: the canary. Run after the pcap is copied into $ART.
skeleton_scan() {
  skeleton_enabled || return 0
  [ -n "$SK_TMP" ] || return 0
  SK_DIR="$ART/skeleton"
  # Node logs of the whole run (written by run.sh) join the CLI logs.
  for s in $ALL; do
    cp "$ART/$s.log" "$SK_DIR/logs/$s-compose.log" || fail "skeleton: cannot copy the log of $s"
  done

  # Control first: a planted copy of each canary, in each place the real scan
  # reads, must be found. A scan that cannot find these proves nothing.
  ctl="$SK_TMP/control"
  mkdir -p "$ctl/traffic" "$ctl/logs" "$ctl/disk" "$ctl/profile"
  if [ -f "$ART/capture.pcap" ]; then cat "$ART/capture.pcap" >"$ctl/traffic/capture.pcap"; else : >"$ctl/traffic/capture.pcap"; fi
  printf '%s' "$SK_PAYLOAD" >>"$ctl/traffic/capture.pcap"
  printf 'log line %s\n' "$SK_SEED_A" >"$ctl/logs/leaky.log"
  printf '%s' "$SK_SEED_B" | od -An -v -tx1 | tr -d ' \n' >"$ctl/disk/leaky.db"
  # The profile place: the seed goes into a real throwaway volume, owned by uid
  # 65532, and comes back through the same collection as the real profiles.
  if printf '%s' "$SK_SEED_A" | sk_plant_profile "$SK_PROFILE_CONTROL" planted.db \
    && sk_collect_profile "$SK_PROFILE_CONTROL" "$ctl/profile"; then
    :
  else
    fail "skeleton canary control: could not plant a seed in a profile volume (reason above)"
  fi
  # Every form of a's seed alone, the grid lines included: form n is line n of
  # f01_seed_forms.
  if [ -n "$SK_FORMS_A" ] && f01_plant_forms "$ctl/seed-forms" "$SK_FORMS_A"; then
    :
  else
    fail "skeleton canary control: could not plant the forms of a seed (reason above)"
  fi
  for place in traffic logs disk profile; do
    rc=0; canary_scan "$SK_TMP/patterns" "$ctl/$place" >"$SK_DIR/control-$place.txt" 2>&1 || rc=$?
    if [ "$rc" -eq 1 ]; then pass "skeleton canary control: the scan finds a planted leak in $place"
    else fail "skeleton canary control: the scan returned $rc for a planted leak in $place (expected 1): it cannot be trusted"; fi
  done
  for sk_place in "$ctl/seed-forms"/form-*; do
    sk_name="seed-${sk_place##*/}"
    rc=0; canary_scan "$SK_TMP/patterns" "$sk_place" >"$SK_DIR/control-$sk_name.txt" 2>&1 || rc=$?
    if [ "$rc" -eq 1 ]; then pass "skeleton canary control: the scan finds a planted leak in $sk_name"
    else fail "skeleton canary control: the scan returned $rc for a planted leak in $sk_name (expected 1): it cannot be trusted"; fi
  done

  # The stored blob and the derived keys (derived.sh): the blob check on a
  # planted blob and on a disk with nothing sent, and a planted copy of every
  # derived secret in every form and place.
  sk_control_blob pre-reply
  sk_control_blob pre-put
  sk_control_derived

  # The real scans.
  for place in disk logs; do
    rc=0; canary_scan_all "$SK_TMP/patterns" "$SK_TMP/raw-patterns" "$SK_DIR/$place" >"$SK_DIR/scan-$place.txt" 2>"$SK_DIR/scan-$place.err" || rc=$?
    if [ "$rc" -eq 0 ]; then pass "skeleton canary: payload, seeds, passwords and derived keys are not in the $place ($(find "$SK_DIR/$place" -type f | wc -l | tr -d ' ') files scanned)"
    else cat "$SK_DIR/scan-$place.txt" "$SK_DIR/scan-$place.err" >&2; fail "skeleton canary: scan of the $place returned $rc (1 = a canary was found in the files above)"; fi
  done
  rc=0; canary_scan_all "$SK_TMP/patterns" "$SK_TMP/raw-patterns" "$ART/capture.pcap" >"$SK_DIR/scan-traffic.txt" 2>"$SK_DIR/scan-traffic.err" || rc=$?
  if [ "$rc" -eq 0 ]; then pass "skeleton canary: payload, seeds, passwords and derived keys are not in the captured traffic ($(wc -c <"$ART/capture.pcap" | tr -d ' ') bytes)"
  else cat "$SK_DIR/scan-traffic.txt" "$SK_DIR/scan-traffic.err" >&2; fail "skeleton canary: scan of the traffic returned $rc (1 = a canary was found)"; fi
}

# skeleton_cleanup: removes only what this flow created, by exact name. It does
# nothing to docker until skeleton_run has found none of those names in use
# (sk_refuse_leftovers sets SK_OWNED), so a run that refused to start never
# removes the containers or volumes of another one. Safe to call twice (called
# from the teardown trap of run.sh and after the scan).
skeleton_cleanup() {
  if [ "$SK_OWNED" -ne 1 ]; then
    if [ -n "$SK_TMP" ]; then rm -rf "$SK_TMP"; SK_TMP=""; fi
    return 0
  fi
  names=$(docker ps -a --format '{{.Names}}') || { log "skeleton cleanup: cannot list containers (reason above)"; return 0; }
  for c in "$SK_CLI_A" "$SK_CLI_B" "$SK_CLI_B_REPLY" "$SK_CLI_A_READ" "$SK_CLI_A_PUT" "$SK_CLI_B_READ" "$SK_CLI_RECOVER" "$SK_CLI_REFUSED" "$SK_CLI_ID" "$SK_IDNODE" "$SK_COLLECT" "$SK_PLANT"; do
    if sk_listed "$names" "$c"; then docker rm -f "$c" >/dev/null || log "skeleton cleanup: could not remove $c"; fi
  done
  volumes=$(docker volume ls -q) || { log "skeleton cleanup: cannot list volumes (reason above)"; return 0; }
  for v in "$SK_VOLUME" "$SK_PROFILE_A" "$SK_PROFILE_B" "$SK_PROFILE_R" "$SK_IDDATA" "$SK_PROFILE_CONTROL" "$SK_PROFILE_CONTROL_KEY"; do
    if sk_listed "$volumes" "$v"; then docker volume rm "$v" >/dev/null || log "skeleton cleanup: could not remove volume $v"; fi
  done
  if [ -n "$SK_TMP" ]; then rm -rf "$SK_TMP"; SK_TMP=""; fi
  SK_OWNED=0
}
