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
# What happens:
#   1. The harness picks a random payload, two random recovery seeds (the test
#      keys) and two random profile passwords. They exist only in shell
#      variables of this script and travel into the CLI containers on standard
#      input: never in a file, an argument or an environment variable. Each CLI
#      creates its profile (PS-392) on a private tmpfs, so the profile never
#      outlives its container.
#   2. CLI "b" (on node2) registers a mailbox, writes its public contact card to
#      a shared volume and waits for a message.
#   3. CLI "a" (registered on node1) reads the card, starts a libsignal session
#      from the card's prekey bundle and stores the encrypted message in b's
#      mailbox. The card is the out-of-band channel of the skeleton: the CLI has
#      no directory lookup yet (the DHT discovery is a later card). Because the
#      card names node2, "a" writes to node2 directly; replication between nodes
#      is not part of the skeleton.
#   4. b decrypts, compares with the payload it was given and prints
#      `payload matches`.
#   5. After the capture is stopped, the canary scan looks for the payload, the
#      seeds and the profile passwords (raw, hex, base64) on every node's disk,
#      in every container log and in the pcap, and first proves with planted
#      copies that it finds them.

SK_PREFIX=pigeon-ps016
SK_VOLUME="$SK_PREFIX-share"
SK_CLI_A="$SK_PREFIX-cli-a"
SK_CLI_B="$SK_PREFIX-cli-b"
SK_CLI_IMAGE="${E2E_CLI_IMAGE:-pigeon-cli:e2e}"
SK_PORT=4001
# The profile password takes 256 MiB of Argon2 memory (ADR 0002), so the CLI
# containers get more than the 256m the keyless skeleton ran in.
SK_CLI_MEMORY=768m
SK_PROFILE_MOUNT="/profile:rw,noexec,nosuid,nodev,size=16m,uid=65532,gid=65532,mode=0700"
SK_TMP=""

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

# sk_cli <container name> <volume mount> <pigeon-cli arguments>...: one CLI
# container with the same lockdown as the nodes (non-root image user, read-only
# root, no capabilities). Its profile lives on a tmpfs at /profile, owned by
# the image's runtime user. Standard input is the caller's pipe. The container
# is kept (no --rm) so `docker logs` and `docker cp` can read it afterwards.
sk_cli() {
  sk_name=$1; sk_mount=$2; shift 2
  docker run -i --name "$sk_name" --network "$NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 128 --memory "$SK_CLI_MEMORY" --tmpfs "$SK_PROFILE_MOUNT" \
    -v "$sk_mount" "$SK_CLI_IMAGE" "$@"
}

# skeleton_run: steps 1-4 above, then collects the logs and the disks. The scan
# comes later (skeleton_scan), once the pcap exists.
skeleton_run() {
  skeleton_enabled || return 0
  SK_DIR="$ART/skeleton"
  mkdir -p "$SK_DIR/logs" "$SK_DIR/disk"
  SK_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-skeleton.XXXXXX") || die "mktemp failed (reason above)"

  # The canaries. Shell variables only (not exported): the CLI containers get
  # them on standard input.
  SK_PAYLOAD="PS016-CANARY-$(sk_random 'A-Za-z0-9' 32)"
  SK_SEED_A=$(sk_random 'a-z0-9' 64)
  SK_SEED_B=$(sk_random 'a-z0-9' 64)
  SK_PASSWORD_A="PS392-PW-$(sk_random 'A-Za-z0-9' 24)"
  SK_PASSWORD_B="PS392-PW-$(sk_random 'A-Za-z0-9' 24)"
  # The pattern file is the one place the canaries are written, outside the
  # artifacts directory, and it is removed by skeleton_cleanup.
  canary_patterns_file "$SK_TMP/patterns" "$SK_PAYLOAD" "$SK_SEED_A" "$SK_SEED_B" "$SK_PASSWORD_A" "$SK_PASSWORD_B" \
    || die "skeleton: cannot build the canary patterns (reason above)"

  addr1=""; addr2=""
  for s in node1 node2; do
    docker logs "$(cid "$s")" >"$SK_DIR/logs/$s-stdout.txt" 2>"$SK_DIR/logs/$s-stderr.txt" \
      || { cat "$SK_DIR/logs/$s-stderr.txt" >&2; fail "skeleton: docker logs $s failed"; return 0; }
  done
  addr1=$(node_listen_addr "$(cat "$SK_DIR/logs/node1-stdout.txt")" "$SK_PORT") || { fail "skeleton: node1 printed no dialable LISTEN line"; return 0; }
  addr2=$(node_listen_addr "$(cat "$SK_DIR/logs/node2-stdout.txt")" "$SK_PORT") || { fail "skeleton: node2 printed no dialable LISTEN line"; return 0; }
  if [ "$addr1" = "$addr2" ]; then fail "skeleton: node1 and node2 report the same address $addr1"; return 0; fi
  log "skeleton: cli a on $addr1, cli b on $addr2"

  docker volume create "$SK_VOLUME" >"$SK_DIR/volume-create.log" 2>&1 \
    || { cat "$SK_DIR/volume-create.log" >&2; fail "skeleton: cannot create the share volume"; return 0; }

  # b: registers a mailbox on node2, writes its card, waits for the payload.
  # `--expect-stdin` makes b compare in memory and print only `payload matches`.
  printf '%s\n%s\n%s' "$SK_PASSWORD_B" "$SK_SEED_B" "$SK_PAYLOAD" \
    | sk_cli "$SK_CLI_B" "$SK_VOLUME:/share" receive --profile /profile/b.db --node "$addr2" --card-out /share/b.card --expect-stdin --timeout-secs 90 \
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
  pass "skeleton: cli b registered a mailbox on node2 and published its contact card"

  # a: registers on node1, reads b's card (read-only mount) and sends.
  a_rc=0
  printf '%s\n%s\n%s' "$SK_PASSWORD_A" "$SK_SEED_A" "$SK_PAYLOAD" \
    | sk_cli "$SK_CLI_A" "$SK_VOLUME:/share:ro" send --profile /profile/a.db --node "$addr1" --to /share/b.card \
      >"$SK_DIR/logs/cli-a.stdout" 2>"$SK_DIR/logs/cli-a.stderr" || a_rc=$?
  b_rc=0
  wait "$b_pid" || b_rc=$?
  if [ "$a_rc" -eq 0 ]; then pass "skeleton: cli a sent the payload (exit 0)"
  else cat "$SK_DIR/logs/cli-a.stderr" >&2; fail "skeleton: cli a exited $a_rc (its log is above)"; fi
  if [ "$b_rc" -eq 0 ] && ck_payload_match_ok "$(cat "$SK_DIR/logs/cli-b.stdout")"; then
    pass "skeleton: the payload arrived decrypted at cli b on the other node (payload matches)"
  else
    cat "$SK_DIR/logs/cli-b.stderr" >&2
    fail "skeleton: cli b exited $b_rc and did not report a matching payload (its log is above)"
  fi

  # Collect what the scan will read: container logs, every node's disk, the
  # shared volume. Each docker call stands alone, its stderr goes to a file.
  for c in "$SK_CLI_A" "$SK_CLI_B"; do
    docker logs "$c" >"$SK_DIR/logs/$c-docker.stdout" 2>"$SK_DIR/logs/$c-docker.stderr" \
      || { cat "$SK_DIR/logs/$c-docker.stderr" >&2; fail "skeleton: docker logs $c failed"; }
  done
  for s in $ALL; do
    docker cp "$(cid "$s"):/data" "$SK_DIR/disk/$s" >"$SK_DIR/cp-$s.log" 2>&1 \
      || { cat "$SK_DIR/cp-$s.log" >&2; fail "skeleton: cannot copy /data of $s"; }
  done
  docker cp "$SK_CLI_B:/share" "$SK_DIR/disk/share" >"$SK_DIR/cp-share.log" 2>&1 \
    || { cat "$SK_DIR/cp-share.log" >&2; fail "skeleton: cannot copy the shared volume"; }
  if [ -s "$SK_DIR/disk/share/b.card" ]; then pass "skeleton: the shared volume holds the public contact card only ($(for shared_file in "$SK_DIR/disk/share"/*; do printf '%s ' "${shared_file##*/}"; done))"
  else fail "skeleton: no contact card in the shared volume"; fi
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
  mkdir -p "$ctl/traffic" "$ctl/logs" "$ctl/disk"
  if [ -f "$ART/capture.pcap" ]; then cat "$ART/capture.pcap" >"$ctl/traffic/capture.pcap"; else : >"$ctl/traffic/capture.pcap"; fi
  printf '%s' "$SK_PAYLOAD" >>"$ctl/traffic/capture.pcap"
  printf 'log line %s\n' "$SK_SEED_A" >"$ctl/logs/leaky.log"
  printf '%s' "$SK_SEED_B" | od -An -v -tx1 | tr -d ' \n' >"$ctl/disk/leaky.db"
  for place in traffic logs disk; do
    rc=0; canary_scan "$SK_TMP/patterns" "$ctl/$place" >"$SK_DIR/control-$place.txt" 2>&1 || rc=$?
    if [ "$rc" -eq 1 ]; then pass "skeleton canary control: the scan finds a planted leak in $place"
    else fail "skeleton canary control: the scan returned $rc for a planted leak in $place (expected 1): it cannot be trusted"; fi
  done

  # The real scans.
  for place in disk logs; do
    rc=0; canary_scan "$SK_TMP/patterns" "$SK_DIR/$place" >"$SK_DIR/scan-$place.txt" 2>"$SK_DIR/scan-$place.err" || rc=$?
    if [ "$rc" -eq 0 ]; then pass "skeleton canary: payload, seeds and passwords are not in the $place ($(find "$SK_DIR/$place" -type f | wc -l | tr -d ' ') files scanned)"
    else cat "$SK_DIR/scan-$place.txt" "$SK_DIR/scan-$place.err" >&2; fail "skeleton canary: scan of the $place returned $rc (1 = a canary was found in the files above)"; fi
  done
  rc=0; canary_scan "$SK_TMP/patterns" "$ART/capture.pcap" >"$SK_DIR/scan-traffic.txt" 2>"$SK_DIR/scan-traffic.err" || rc=$?
  if [ "$rc" -eq 0 ]; then pass "skeleton canary: payload, seeds and passwords are not in the captured traffic ($(wc -c <"$ART/capture.pcap" | tr -d ' ') bytes)"
  else cat "$SK_DIR/scan-traffic.txt" "$SK_DIR/scan-traffic.err" >&2; fail "skeleton canary: scan of the traffic returned $rc (1 = a canary was found)"; fi
}

# skeleton_cleanup: removes only what this flow created. Safe to call twice and
# before skeleton_run (called from the teardown trap of run.sh).
skeleton_cleanup() {
  names=$(docker ps -a --format '{{.Names}}') || { log "skeleton cleanup: cannot list containers (reason above)"; return 0; }
  for c in "$SK_CLI_A" "$SK_CLI_B"; do
    if sk_listed "$names" "$c"; then docker rm -f "$c" >/dev/null || log "skeleton cleanup: could not remove $c"; fi
  done
  volumes=$(docker volume ls -q) || { log "skeleton cleanup: cannot list volumes (reason above)"; return 0; }
  if sk_listed "$volumes" "$SK_VOLUME"; then docker volume rm "$SK_VOLUME" >/dev/null || log "skeleton cleanup: could not remove volume $SK_VOLUME"; fi
  if [ -n "$SK_TMP" ]; then rm -rf "$SK_TMP"; SK_TMP=""; fi
}
