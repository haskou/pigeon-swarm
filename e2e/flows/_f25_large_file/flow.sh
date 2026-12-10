# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F25: a large file (at least 100 MB) is uploaded, replicated and downloaded
# from another node over the data plane, and the relay counters confirm that the
# data did not go through a relay; on a forwarded path it goes through a member
# node, and with forwarding off it never falls back to the relay. The Docker
# steps; the assertions are in assertions.sh. Sourced by red.sh of this
# directory (after the F01 files and e2e/flows/_m2_common/{contract,topology}.sh);
# it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`, `F01_TMP` and the
# functions of F01.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `upload` and `download`; the node offers `pull`, `signal`,
#      `--data-plane-store-cap`, `--relay-server` and `--member-forwarding`.
#   S2 the M2 topology starts; alice is created on pub1 (public network).
#   S3 the file is generated (deterministic source), its SHA-256 and the sample
#      at the fixed offset are recorded, and it is put on the share volume.
#   S4 A1 upload to pub1, A2 `pull` on pub2, A3 download from pub2 and its
#      SHA-256; A4 no node moved a relay byte for the transfer; A5 a relayed
#      signalling exchange (pub2 to pub3 through pub1) moves a relay counter.
#   S5 the small topology on two extra networks: a and b reach each other only
#      through r. A6 b pulls from a, the download is equal, r forwarded the file
#      and relayed less than a block; A7 with forwarding off on r the pull of c
#      ends in ObjectUnavailable and the relay stays under a block.
#   S6 the canary scan (the main network only has the capture sidecar).
# S2 to S6 have never run (red.sh header): the owning change may rewrite them.

F25_SIZE=104857600
# The deterministic source: AES-128 in counter mode with a fixed key and a zero
# nonce over a stream of zero bytes. The sample for the canary is F25_SAMPLE_LEN
# bytes at byte offset F25_SAMPLE_OFFSET (32 MiB) of the file.
F25_SOURCE_KEY=000102030405060708090a0b0c0d0e0f
F25_SOURCE_IV=00000000000000000000000000000000
F25_SAMPLE_OFFSET=33554432
F25_SAMPLE_LEN=32
F25_SETTLE_SECS=15
F25_SHARE_VOLUME="$F01_PREFIX-share"
F25_PUT="$F01_PREFIX-put"
F25_NETA="$F01_PREFIX-neta"
F25_NETB="$F01_PREFIX-netb"
F25_A="$F01_PREFIX-fa"
F25_B="$F01_PREFIX-fb"
F25_C="$F01_PREFIX-fc"
F25_R="$F01_PREFIX-fr"
F25_PASSWORD=""
F25_FORMS=""
F25_SAMPLE=""
F25_SHA=""
F25_OBJECT=""
F25_OUT=""
F25_PULL_OUT=""

# shellcheck source=assertions.sh
. e2e/flows/_f25_large_file/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f25_status <container> <out file>: the status file of the node ("" when it is not there).
f25_status() {
  if docker cp "$1:/data/node-status.txt" "$2" >"$2.log" 2>&1; then cat "$2"; fi
}

# f25_generate <file>: the deterministic file of F25_SIZE bytes.
f25_generate() {
  openssl enc -aes-128-ctr -K "$F25_SOURCE_KEY" -iv "$F25_SOURCE_IV" </dev/zero 2>/dev/null | head -c "$F25_SIZE" >"$1"
  fg_size=$(wc -c <"$1" | tr -d ' ')
  if [ "$fg_size" -ne "$F25_SIZE" ]; then die "F25: the generated file has $fg_size bytes, expected $F25_SIZE"; fi
}

# f25_fetch_download <out file>: copies /share/downloaded.bin out of the share volume.
f25_fetch_download() {
  docker create --name "$F25_PUT" -v "$F25_SHARE_VOLUME:/share:ro" "$F01_CLI_IMAGE" >"$F01_DIR/fetch-create.log" 2>&1 \
    || { cat "$F01_DIR/fetch-create.log" >&2; return 1; }
  ffd_rc=0
  docker cp "$F25_PUT:/share/downloaded.bin" "$1" >"$F01_DIR/fetch-cp.log" 2>&1 || ffd_rc=$?
  docker rm -v "$F25_PUT" >>"$F01_DIR/fetch-cp.log" 2>&1 || ffd_rc=$?
  [ "$ffd_rc" -eq 0 ] || { cat "$F01_DIR/fetch-cp.log" >&2; return 1; }
}

# f25_cli <run> <network> <command> [argument]...: one run of the CLI on alice's
# profile and the share volume; the password is the first line of standard input.
# Leaves stdout and stderr in $F01_DIR/<run> and sets F01_RC.
f25_cli() {
  fc_run=$1; fc_network=$2; fc_command=$3; shift 3
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n' "$F25_PASSWORD" \
    | docker run -i --name "$F01_CLI" --network "$fc_network" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F25_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile /profile/alice.db "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F25: could not remove $F01_CLI"
}

# f25_small_node <name> <volume> <extra network or -> <docker run argument>...: a
# node of the small topology on the network F25_NETA or F25_NETB, locked down like
# those of the M2 topology; with an extra network it is on both from its start.
# The first network is the one of the node's name: b and c on F25_NETB, the rest on F25_NETA.
f25_small_node() {
  fsn_name=$1; fsn_volume=$2; fsn_extra=$3; shift 3
  case "$fsn_name" in "$F25_B"|"$F25_C") fsn_net=$F25_NETB ;; *) fsn_net=$F25_NETA ;; esac
  m2_volume_create F25 "$fsn_volume"
  docker create --name "$fsn_name" --network "$fsn_net" -v "$fsn_volume:/data" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 \
    -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" -e PIGEON_DATA_PLANE_STORE_CAP=$((F25_SIZE * 2)) "$@" \
    "$F01_NODE_IMAGE" >"$F01_DIR/$fsn_name-run.log" 2>&1 \
    || { cat "$F01_DIR/$fsn_name-run.log" >&2; die "F25: cannot create $fsn_name"; }
  f01_own "$fsn_name"
  if [ "$fsn_extra" != - ]; then docker network connect "$fsn_extra" "$fsn_name" >>"$F01_DIR/$fsn_name-run.log" 2>&1 || die "F25: cannot connect $fsn_name to $fsn_extra"; fi
  docker start "$fsn_name" >>"$F01_DIR/$fsn_name-run.log" 2>&1 || die "F25: cannot start $fsn_name"
  f01_wait_for "$fsn_name to be healthy" 90 m2_healthy "$fsn_name" || die "F25: $fsn_name never became healthy"
  docker logs "$fsn_name" >"$F01_DIR/$fsn_name-start.stdout" 2>"$F01_DIR/$fsn_name-start.stderr" || die "F25: docker logs of $fsn_name failed"
}

# f25_small_addr <container> <network>: the address of the node on that network.
f25_small_addr() {
  fsa_peer=$(awk '$1 == "LISTEN" { n = split($2, p, "/"); print p[n]; exit }' "$F01_DIR/$1-start.stdout")
  fsa_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$2"'").IPAddress}}' "$1")
  echo "/ip4/$fsa_ip/tcp/$F01_PORT/p2p/$fsa_peer"
}

# f25_direct_path: A1 to A5 on the flat M2 topology.
f25_direct_path() {
  F25_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F25_PASSWORD
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1) || m2_red F25 A1 "pub1 printed no dialable address"
  f01_create "$F01_DIR/run-create-alice" "$F01_SERVED_HEX" alice.db
  if [ "$F01_RC" -ne 0 ]; then m2_red F25 A1 "create-identity of alice exited $F01_RC ($F01_DIR/run-create-alice/stderr)"; fi
  F25_FORMS=$(f01_seed_forms "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F25 A1 "the output of create-identity holds no single seed grid"
  F25_FORMS="$F25_FORMS
"
  f25_generate "$F01_TMP/file.bin"
  F25_SHA=$(sha256sum "$F01_TMP/file.bin" | cut -d' ' -f1)
  F25_SAMPLE=$(dd if="$F01_TMP/file.bin" bs="$F25_SAMPLE_LEN" skip=$((F25_SAMPLE_OFFSET / F25_SAMPLE_LEN)) count=1 2>/dev/null)
  if [ "${#F25_SAMPLE}" -ne "$F25_SAMPLE_LEN" ]; then die "F25: the sample at offset $F25_SAMPLE_OFFSET holds a newline or a NUL byte, it cannot be a pattern"; fi
  m2_volume_create F25 "$F25_SHARE_VOLUME"
  m2_put_file F25 "$F25_PUT" "$F01_CLI_IMAGE" "$F25_SHARE_VOLUME" /share file.bin "$F01_TMP/file.bin"
  # The state before the transfer window: every node's status.
  mkdir -p "$F01_TMP/before" "$F01_TMP/after"
  for fd_c in $(m2_containers "$F25_A" "$F25_B" "$F25_C" "$F25_R"); do
    case "$fd_c" in "$F25_A"|"$F25_B"|"$F25_C"|"$F25_R") continue ;; esac
    f25_status "$fd_c" "$F01_TMP/before/$fd_c" >/dev/null
    if ! m2_counter "$(cat "$F01_TMP/before/$fd_c" 2>/dev/null)" relay_bytes >/dev/null; then
      m2_red F25 SURFACE-relay_bytes "the status of $fd_c has no relay_bytes counter yet: A4 would read nothing"
    fi
  done
  # A1: upload to pub1.
  f25_cli run-upload "$F01_NETWORK" upload --node "$F01_ADDR" --file /share/file.bin
  F25_OUT=$(cat "$F01_DIR/run-upload/stdout")
  if f25_a1_ok "$F25_SIZE" "$F25_SHA" "$F25_OUT"; then pass "F25 A1: the file of $F25_SIZE bytes (sha256 $F25_SHA) was uploaded to pub1"
  else m2_red F25 A1 "the upload of the $F25_SIZE byte file to pub1 did not print one 'uploaded object=... bytes=$F25_SIZE' line (output: $(m2_flat "$F25_OUT"))"; fi
  F25_OBJECT=$(f25_object_line "$F25_OUT" uploaded "$F25_SIZE")
  # A2: the explicit pull on pub2.
  F25_PULL_OUT=$(docker exec "$(m2_container pub2)" /usr/local/bin/pigeon-node pull --data-dir /data --peer "$F01_ADDR" --object "$F25_OBJECT" 2>&1) || true
  if f25_a2_ok "$F25_OBJECT" "$F25_SIZE" "$F25_PULL_OUT"; then pass "F25 A2: pub2 pulled the object by the explicit pull"
  else m2_red F25 A2 "the pull on pub2 did not print one 'pulled object=$F25_OBJECT bytes=$F25_SIZE' line (output: $(m2_flat "$F25_PULL_OUT"))"; fi
  # A3: the download from pub2.
  f25_cli run-download "$F01_NETWORK" download --node "$(m2_addr pub2)" --object "$F25_OBJECT" --out /share/downloaded.bin
  f25_fetch_download "$F01_TMP/downloaded.bin" || m2_red F25 A3 "cannot read the downloaded file from the share volume"
  fd_sha=$(sha256sum "$F01_TMP/downloaded.bin" | cut -d' ' -f1)
  if f25_a3_ok "$F25_SHA" "$fd_sha"; then pass "F25 A3: the download from pub2 has the recorded SHA-256"
  else m2_red F25 A3 "the download from pub2 has sha256 $fd_sha, recorded $F25_SHA"; fi
  rm -f "$F01_TMP/downloaded.bin"
  # A4: no relay byte moved on any node for the transfer.
  for fd_c in $(m2_containers "$F25_A" "$F25_B" "$F25_C" "$F25_R"); do
    case "$fd_c" in "$F25_A"|"$F25_B"|"$F25_C"|"$F25_R") continue ;; esac
    f25_status "$fd_c" "$F01_TMP/after/$fd_c" >/dev/null
    if ! f25_a4_ok "$(cat "$F01_TMP/before/$fd_c")" "$(cat "$F01_TMP/after/$fd_c" 2>/dev/null)"; then
      m2_red F25 A4 "$fd_c moved relay bytes during the transfer on the direct path (before: $(m2_flat "$(cat "$F01_TMP/before/$fd_c")") after: $(m2_flat "$(cat "$F01_TMP/after/$fd_c" 2>/dev/null)"))"
    fi
  done
  pass "F25 A4: no node moved a relay byte for the transfer"
  # A5: the control, a relayed signalling exchange of pub2 to pub3 through pub1.
  f25_status "$(m2_container pub1)" "$F01_TMP/relay-before" >/dev/null
  docker exec "$(m2_container pub2)" /usr/local/bin/pigeon-node signal --data-dir /data --via "$F01_ADDR" --to "$(m2_addr pub3)" >"$F01_DIR/signal.out" 2>&1 \
    || m2_red F25 A5 "the relayed signalling exchange failed: $(m2_flat "$(cat "$F01_DIR/signal.out")")"
  f25_status "$(m2_container pub1)" "$F01_TMP/relay-after" >/dev/null
  if f25_a5_ok "$(cat "$F01_TMP/relay-before")" "$(cat "$F01_TMP/relay-after")"; then pass "F25 A5: a relayed signalling exchange moved the relay counter of pub1"
  else m2_red F25 A5 "the relay counter of pub1 did not move for a relayed signalling exchange: the counter of A4 may be dead"; fi
}

# f25_forwarded_path: A6 and A7 on the small topology: a and b reach each other
# only through r, which runs the relay and the forwarding.
f25_forwarded_path() {
  for fp_net in "$F25_NETA" "$F25_NETB"; do
    docker network create --internal "$fp_net" >"$F01_DIR/network-create-$fp_net.log" 2>&1 \
      || { cat "$F01_DIR/network-create-$fp_net.log" >&2; die "F25: cannot create the network $fp_net"; }
    f01_own "$fp_net"
  done
  f25_small_node "$F25_R" "$F25_R-data" "$F25_NETB" -e PIGEON_RELAY_SERVER=true -e PIGEON_MEMBER_FORWARDING=true
  f25_small_node "$F25_A" "$F25_A-data" - -e PIGEON_PEERS="$(f25_small_addr "$F25_R" "$F25_NETA")"
  f25_small_node "$F25_B" "$F25_B-data" - -e PIGEON_PEERS="$(f25_small_addr "$F25_R" "$F25_NETB")"
  f25_small_node "$F25_C" "$F25_C-data" - -e PIGEON_PEERS="$(f25_small_addr "$F25_R" "$F25_NETB")"
  sleep "$F25_SETTLE_SECS"
  fp_a_id=$(f25_small_addr "$F25_A" "$F25_NETA")
  fp_a_via_r="$(f25_small_addr "$F25_R" "$F25_NETB")/p2p-circuit/p2p/${fp_a_id##*/p2p/}"
  # The control of A6 and A7: a relayed signalling exchange of b to a moves the relay counter of r.
  f25_status "$F25_R" "$F01_TMP/r-signal-before" >/dev/null
  docker exec "$F25_B" /usr/local/bin/pigeon-node signal --data-dir /data --via "$(f25_small_addr "$F25_R" "$F25_NETB")" --to "$fp_a_via_r" >"$F01_DIR/signal-small.out" 2>&1 \
    || m2_red F25 A6 "the relayed signalling exchange of b to a failed: $(m2_flat "$(cat "$F01_DIR/signal-small.out")")"
  f25_status "$F25_R" "$F01_TMP/r-signal-after" >/dev/null
  if ! f25_a5_ok "$(cat "$F01_TMP/r-signal-before")" "$(cat "$F01_TMP/r-signal-after")"; then
    m2_red F25 A6 "the relay counter of r did not move for a relayed signalling exchange: r is not on the path"
  fi
  # A6: upload to a, b pulls from a through r, the download from b.
  f25_cli run-upload-small "$F25_NETA" upload --node "$fp_a_id" --file /share/file.bin
  fp_object=$(f25_object_line "$(cat "$F01_DIR/run-upload-small/stdout")" uploaded "$F25_SIZE") || m2_red F25 A6 "the upload to a printed no object line"
  f25_status "$F25_R" "$F01_TMP/r-before" >/dev/null
  F25_PULL_OUT=$(docker exec "$F25_B" /usr/local/bin/pigeon-node pull --data-dir /data --peer "$fp_a_via_r" --object "$fp_object" 2>&1) || true
  f25_cli run-download-small "$F25_NETB" download --node "$(f25_small_addr "$F25_B" "$F25_NETB")" --object "$fp_object" --out /share/downloaded.bin
  f25_fetch_download "$F01_TMP/downloaded.bin" || m2_red F25 A6 "cannot read the file downloaded from b"
  fp_sha=$(sha256sum "$F01_TMP/downloaded.bin" | cut -d' ' -f1)
  rm -f "$F01_TMP/downloaded.bin"
  f25_status "$F25_R" "$F01_TMP/r-after" >/dev/null
  if f25_a6_ok "$F25_SIZE" "$F25_SHA" "$fp_sha" "$(cat "$F01_TMP/r-before")" "$(cat "$F01_TMP/r-after")"; then
    pass "F25 A6: b got the file from a through r; r forwarded it and relayed less than a block"
  else
    m2_red F25 A6 "on the forwarded path the download of b differs, r forwarded less than the file, or r relayed a block or more (pull: $(m2_flat "$F25_PULL_OUT"); r after: $(m2_flat "$(cat "$F01_TMP/r-after")"))"
  fi
  # A7: forwarding off on r, c pulls the same object.
  docker rm -f -v "$F25_R" >"$F01_DIR/rm-r.log" 2>&1 || { cat "$F01_DIR/rm-r.log" >&2; m2_red F25 A7 "cannot stop r to turn the forwarding off"; }
  f25_small_node "$F25_R" "$F25_R-data" "$F25_NETB" -e PIGEON_RELAY_SERVER=true -e PIGEON_MEMBER_FORWARDING=false
  sleep "$F25_SETTLE_SECS"
  f25_status "$F25_R" "$F01_TMP/r-off-before" >/dev/null
  F25_PULL_OUT=$(docker exec "$F25_C" /usr/local/bin/pigeon-node pull --data-dir /data --peer "$fp_a_via_r" --object "$fp_object" 2>&1) || true
  f25_status "$F25_R" "$F01_TMP/r-off-after" >/dev/null
  if f25_a7_ok "$F25_PULL_OUT" "$(cat "$F01_TMP/r-off-before")" "$(cat "$F01_TMP/r-off-after")"; then
    pass "F25 A7: with forwarding off the pull ends in ObjectUnavailable, r refused, and the relay stayed under a block"
  else
    m2_red F25 A7 "with forwarding off the pull did not end in ObjectUnavailable with r's refusal and under a block of relay bytes (pull: $(m2_flat "$F25_PULL_OUT"))"
  fi
}

# f25_run: the surface checks, the topology, A1 to A7, the scan.
f25_run() {
  f01_enabled || return 0
  # The sample is raw bytes: the whole run reads and compares them as bytes.
  LC_ALL=C
  export LC_ALL
  # S1: the surfaces come first. All are missing today.
  m2_assert_cli_has F25 upload "the CLI has no 'upload' command yet: a file cannot be stored over the data plane"
  m2_assert_cli_has F25 download "the CLI has no 'download' command yet: a stored file cannot be read back"
  m2_assert_node_has F25 pull "the node has no 'pull' subcommand yet: an operator cannot replicate an object by an explicit pull"
  m2_assert_node_has F25 signal "the node has no 'signal' subcommand yet: the relay counter control cannot send a relayed exchange"
  m2_assert_node_has F25 --data-plane-store-cap "the node has no '--data-plane-store-cap' option yet: it stores no data-plane object"
  m2_assert_node_has F25 --relay-server "the node has no '--relay-server' option yet: no node can be the relay of the forwarded path"
  m2_assert_node_has F25 --member-forwarding "the node has no '--member-forwarding' option yet: no node forwards for members"
  # S2 to S4
  m2_topology_up
  f25_direct_path
  # S5
  f25_forwarded_path
  # S6
  f25_scan
}

# f25_cleanup_extra: removes what F25 added to the topology, only what this run created.
f25_cleanup_extra() {
  m2_cleanup_owned F25 "$F25_A $F25_B $F25_C $F25_R $F25_PUT" "$F25_SHARE_VOLUME $F25_A-data $F25_B-data $F25_C-data $F25_R-data" "$F25_NETA $F25_NETB"
}

# f25_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f25_scan() {
  m2_scan F25 "$(m2_containers "$F25_A" "$F25_B" "$F25_C" "$F25_R")" "$F25_FORMS" "" "" "$F25_PASSWORD" "$F25_SAMPLE"
}
