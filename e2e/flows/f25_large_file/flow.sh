# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F25: a large file (at least 100 MB) is stored on a node, replicated and
# downloaded from another node over the data plane, and the relay counters confirm
# that the data did not go through a relay; on a forwarded path it goes through a
# member node, and with forwarding off it never falls back to the relay. The Docker
# steps; the assertions are in assertions.sh. Sourced by run.sh of this
# directory (after the F01 files and e2e/flows/_m2_common/{contract,topology}.sh);
# it needs `log`, `pass`, `fail`, `die`, `F01_DIR`, `F01_TMP` and the functions of F01.
#
# Steps (the surface checks first, then the assertions):
#   S1 the node offers `object`, `--data-plane-store-cap`, `--relay-server` and
#      `--member-forwarding`.
#   S2 the M2 topology starts, and pub1, pub2 and pub3 start again with a store; pub1
#      is a relay, and pub3 has a place there.
#   S3 the file is generated (deterministic source), its SHA-256 and the sample
#      at the fixed offset are recorded, and its ciphertext is put on the share volume.
#   S4 A1 the import on pub1, A2 the pull of pub2 from pub1, A3 the pull of pub3
#      from pub2 and the SHA-256 of its copy; A4 no node moved a relay byte for the
#      transfer; A5 pub2 dials pub3 through pub1, which moves a relay counter.
#   S5 the small topology on two extra networks: a and b reach each other only
#      through r. A6 b, which knows r only from the address in the order, pulls from a:
#      its copy is equal, r forwarded the file and relayed less than a block; A7 with
#      forwarding off on r the pull of c ends in ObjectUnavailable and the relay stays
#      under a block.
#   S6 the canary scan (the main network only has the capture sidecar).

F25_SIZE=104857600
# The deterministic source: AES-128 in counter mode with a fixed key and a zero
# nonce over a stream of zero bytes. The sample for the canary is F25_SAMPLE_LEN
# bytes at byte offset F25_SAMPLE_OFFSET (32 MiB) of the file.
F25_SOURCE_KEY=000102030405060708090a0b0c0d0e0f
F25_SOURCE_IV=00000000000000000000000000000000
F25_SAMPLE_OFFSET=33554432
F25_SAMPLE_LEN=32
# For a node to take its place at a relay, and for every node to write its status.
F25_SETTLE_SECS=15
F25_STATUS_SECS=7
# For one pull, and for a dial through a relay.
F25_PULL_SECS=300
F25_SIGNAL_SECS=60
F25_SHARE_VOLUME="$F01_PREFIX-share"
F25_PUT="$F01_PREFIX-put"
F25_NETA="$F01_PREFIX-neta"
F25_NETB="$F01_PREFIX-netb"
F25_A="$F01_PREFIX-fa"
F25_B="$F01_PREFIX-fb"
F25_C="$F01_PREFIX-fc"
F25_R="$F01_PREFIX-fr"
# The key of the ciphertext, which no node gets.
F25_KEY=""
F25_SAMPLE=""
F25_SHA=""
F25_OBJECT=""
F25_OUT=""
F25_PULL_OUT=""

# shellcheck source=assertions.sh
. e2e/flows/f25_large_file/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f25_status <container> <out file>: the status file of the node ("" when it is not there).
f25_status() {
  if docker cp "$1:/data/node-status.txt" "$2" >"$2.log" 2>&1; then cat "$2"; fi
}

# f25_flat_status <folder>: the status of every node of the flat topology, one file each.
f25_flat_status() {
  mkdir -p "$1"
  for ff_short in $(m2_node_names); do
    f25_status "$(m2_container "$ff_short")" "$1/$(m2_container "$ff_short")" >/dev/null
  done
}

# f25_generate <file>: the deterministic file of F25_SIZE bytes.
f25_generate() {
  # The input ends by itself: where SIGPIPE is ignored, openssl does not stop when its reader does.
  head -c "$F25_SIZE" /dev/zero | openssl enc -aes-128-ctr -K "$F25_SOURCE_KEY" -iv "$F25_SOURCE_IV" >"$1"
  fg_size=$(wc -c <"$1" | tr -d ' ')
  if [ "$fg_size" -ne "$F25_SIZE" ]; then die "F25: the generated file has $fg_size bytes, expected $F25_SIZE"; fi
}

# f25_crypt <in> <out>: the file under F25_KEY, or out of it again: counter mode is its own inverse.
f25_crypt() {
  openssl enc -aes-256-ctr -K "$F25_KEY" -iv "$F25_SOURCE_IV" -in "$1" -out "$2" || die "F25: openssl cannot read $1"
}

# f25_import <container>: the import of the ciphertext by the owner of a running node, in F25_OUT.
f25_import() {
  F25_OUT=$(docker exec "$1" /usr/local/bin/pigeon-node object import /share/file.enc 2>&1) || true
}

# f25_pull <container> <address> <object>: the pull of the owner of a running node, in F25_PULL_OUT.
f25_pull() {
  F25_PULL_OUT=$(timeout "$F25_PULL_SECS" docker exec "$1" /usr/local/bin/pigeon-node object pull --peer "$2" "$3" 2>&1) || true
}

# f25_copy_sha <container> <object>: the SHA-256 of the plain file that the copy of a node holds.
f25_copy_sha() {
  fcs_file="$F01_TMP/copy.enc"
  docker cp "$1:/data/objects/public/$2.blocks" "$fcs_file" >"$F01_DIR/cp-blocks-$1.log" 2>&1 \
    || { cat "$F01_DIR/cp-blocks-$1.log" >&2; return 1; }
  f25_crypt "$fcs_file" "$F01_TMP/copy.bin"
  sha256sum "$F01_TMP/copy.bin" | cut -d' ' -f1
  rm -f "$fcs_file" "$F01_TMP/copy.bin"
}

# f25_store_nodes <short names> [docker run argument]...: nodes of the topology, started again
# with a store and a status that is written every second.
f25_store_nodes() {
  fsn_names=$1; shift
  m2_start_nodes F25 "$fsn_names" -e PIGEON_DATA_PLANE_STORE_CAP=$((F25_SIZE * 2)) -e PIGEON_STATUS_INTERVAL_SECS=1 "$@"
}

# f25_small_node <name> <extra network or -> <docker run argument>...: a
# node of the small topology on the network F25_NETA or F25_NETB, locked down like
# those of the M2 topology; with an extra network it is on both from its start. A name
# that ran before keeps its volumes.
# The first network is the one of the node's name: b and c on F25_NETB, the rest on F25_NETA.
f25_small_node() {
  fsn_name=$1; fsn_volume="$1-data"; fsn_extra=$2; shift 2
  case "$fsn_name" in "$F25_B"|"$F25_C") fsn_net=$F25_NETB ;; *) fsn_net=$F25_NETA ;; esac
  if ! f01_owns "$fsn_volume"; then
    m2_volume_create F25 "$fsn_volume"
    f01_make_node_key "$fsn_volume" "$F01_DIR"
  fi
  docker create --name "$fsn_name" --network "$fsn_net" -v "$fsn_volume:/data" \
    --mount "type=volume,src=$fsn_volume-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" -e PIGEON_STATUS_INTERVAL_SECS=1 \
    -e PIGEON_DATA_PLANE_STORE_CAP=$((F25_SIZE * 2)) "$@" \
    "$F01_NODE_IMAGE" >"$F01_DIR/$fsn_name-run.log" 2>&1 \
    || { cat "$F01_DIR/$fsn_name-run.log" >&2; die "F25: cannot create $fsn_name"; }
  f01_own "$fsn_name"
  if [ "$fsn_extra" != - ]; then docker network connect "$fsn_extra" "$fsn_name" >>"$F01_DIR/$fsn_name-run.log" 2>&1 || die "F25: cannot connect $fsn_name to $fsn_extra"; fi
  docker start "$fsn_name" >>"$F01_DIR/$fsn_name-run.log" 2>&1 || die "F25: cannot start $fsn_name"
  f01_wait_for "$fsn_name to be healthy" 180 m2_healthy "$fsn_name" || die "F25: $fsn_name never became healthy"
  docker logs "$fsn_name" >"$F01_DIR/$fsn_name-start.stdout" 2>"$F01_DIR/$fsn_name-start.stderr" || die "F25: docker logs of $fsn_name failed"
}

# f25_small_addr <container> <network>: the address of the node on that network.
f25_small_addr() {
  fsa_peer=$(awk '$1 == "LISTEN" { n = split($2, p, "/"); print p[n]; exit }' "$F01_DIR/$1-start.stdout")
  fsa_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$2"'").IPAddress}}' "$1")
  echo "/ip4/$fsa_ip/tcp/$F01_PORT/p2p/$fsa_peer"
}

# f25_behind <address of a relay> <address of a node>: the address of the node behind the relay.
f25_behind() {
  echo "$1/p2p-circuit/p2p/${2##*/p2p/}"
}

# f25_file: the plain file, its SHA-256 and sample, and its ciphertext on the share volume.
f25_file() {
  F25_KEY=$(f01_random '0-9a-f' 64)
  f25_generate "$F01_TMP/file.bin"
  F25_SHA=$(sha256sum "$F01_TMP/file.bin" | cut -d' ' -f1)
  F25_SAMPLE=$(dd if="$F01_TMP/file.bin" bs="$F25_SAMPLE_LEN" skip=$((F25_SAMPLE_OFFSET / F25_SAMPLE_LEN)) count=1 2>/dev/null)
  if [ "${#F25_SAMPLE}" -ne "$F25_SAMPLE_LEN" ]; then die "F25: the sample at offset $F25_SAMPLE_OFFSET holds a newline or a NUL byte, it cannot be a pattern"; fi
  f25_crypt "$F01_TMP/file.bin" "$F01_TMP/file.enc"
  # The user of the node reads it.
  chmod 0644 "$F01_TMP/file.enc"
  m2_volume_create F25 "$F25_SHARE_VOLUME"
  m2_put_file F25 "$F25_PUT" "$F01_NODE_IMAGE" "$F25_SHARE_VOLUME" /share file.enc "$F01_TMP/file.enc"
  rm -f "$F01_TMP/file.bin" "$F01_TMP/file.enc"
}

# f25_signalled: the relay counter of pub1 is above that of F01_TMP/relay-before.
f25_signalled() {
  f25_status "$(m2_container pub1)" "$F01_TMP/relay-after" >/dev/null
  f25_a5_ok "$(cat "$F01_TMP/relay-before")" "$(cat "$F01_TMP/relay-after" 2>/dev/null)"
}

# f25_direct_path: A1 to A5 on the flat M2 topology.
f25_direct_path() {
  f25_store_nodes pub1 -v "$F25_SHARE_VOLUME:/share:ro" -e PIGEON_RELAY_SERVER=true -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true
  fd_pub1=$(m2_addr pub1) || m2_red F25 A1 "pub1 printed no dialable address"
  f25_store_nodes pub2
  fd_pub2=$(m2_addr pub2) || m2_red F25 A2 "pub2 printed no dialable address"
  f25_store_nodes pub3 -e PIGEON_PEERS="$M2_DHT_ADDR,$fd_pub1"
  fd_pub3=$(m2_addr pub3) || m2_red F25 A3 "pub3 printed no dialable address"
  # The state before the transfer window: every node's status.
  sleep "$F25_STATUS_SECS"
  f25_flat_status "$F01_TMP/before"
  for fd_short in $(m2_node_names); do
    if ! m2_counter "$(cat "$F01_TMP/before/$(m2_container "$fd_short")" 2>/dev/null)" relay_bytes >/dev/null; then
      m2_red F25 SURFACE-relay_bytes "the status of $fd_short has no relay_bytes counter: A4 would read nothing"
    fi
  done
  # A1: the import on pub1.
  f25_import "$(m2_container pub1)"
  if f25_a1_ok "$F25_SIZE" "$F25_SHA" "$F25_OUT"; then pass "F25 A1: the ciphertext of the file of $F25_SIZE bytes (sha256 $F25_SHA) is stored on pub1"
  else m2_red F25 A1 "the import of the $F25_SIZE byte file on pub1 did not print one 'uploaded object=... bytes=$F25_SIZE' line (output: $(m2_flat "$F25_OUT"))"; fi
  F25_OBJECT=$(f25_object_line "$F25_OUT" uploaded "$F25_SIZE")
  # A2: the explicit pull on pub2.
  f25_pull "$(m2_container pub2)" "$fd_pub1" "$F25_OBJECT"
  if f25_a2_ok "$F25_OBJECT" "$F25_SIZE" "$F25_PULL_OUT"; then pass "F25 A2: pub2 pulled the object by the explicit pull"
  else m2_red F25 A2 "the pull on pub2 did not print one 'pulled object=$F25_OBJECT bytes=$F25_SIZE' line (output: $(m2_flat "$F25_PULL_OUT"))"; fi
  # A3: the download from pub2, by pub3.
  f25_pull "$(m2_container pub3)" "$fd_pub2" "$F25_OBJECT"
  fd_sha=$(f25_copy_sha "$(m2_container pub3)" "$F25_OBJECT") || m2_red F25 A3 "pub3 has no copy of the object (pull: $(m2_flat "$F25_PULL_OUT"))"
  if f25_a3_ok "$F25_SHA" "$fd_sha"; then pass "F25 A3: the download from pub2 has the recorded SHA-256"
  else m2_red F25 A3 "the download from pub2 has sha256 $fd_sha, recorded $F25_SHA"; fi
  # A4: no relay byte moved on any node for the transfer.
  sleep "$F25_STATUS_SECS"
  f25_flat_status "$F01_TMP/after"
  for fd_short in $(m2_node_names); do
    fd_c=$(m2_container "$fd_short")
    if ! f25_a4_ok "$(cat "$F01_TMP/before/$fd_c")" "$(cat "$F01_TMP/after/$fd_c" 2>/dev/null)"; then
      m2_red F25 A4 "$fd_c moved relay bytes during the transfer on the direct path (before: $(m2_flat "$(cat "$F01_TMP/before/$fd_c")") after: $(m2_flat "$(cat "$F01_TMP/after/$fd_c" 2>/dev/null)"))"
    fi
  done
  pass "F25 A4: no node moved a relay byte for the transfer"
  # A5: the control, pub2 dials pub3 through pub1.
  f25_status "$(m2_container pub1)" "$F01_TMP/relay-before" >/dev/null
  f25_store_nodes pub2 -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -e PIGEON_PEERS="$(f25_behind "$fd_pub1" "$fd_pub3")"
  if f01_wait_for "the relay counter of pub1 to move" "$F25_SIGNAL_SECS" f25_signalled; then
    pass "F25 A5: a dial of pub2 to pub3 through pub1 moved the relay counter of pub1 ($(m2_counter "$(cat "$F01_TMP/relay-before")" relay_bytes) to $(m2_counter "$(cat "$F01_TMP/relay-after")" relay_bytes))"
  else m2_red F25 A5 "the relay counter of pub1 did not move for a dial through it: the counter of A4 may be dead"; fi
}

# f25_forwarded_path: A6 and A7 on the small topology: a and b reach each other
# only through r, which runs the relay and the forwarding.
f25_forwarded_path() {
  for fp_net in "$F25_NETA" "$F25_NETB"; do
    docker network create --internal "$fp_net" >"$F01_DIR/network-create-$fp_net.log" 2>&1 \
      || { cat "$F01_DIR/network-create-$fp_net.log" >&2; die "F25: cannot create the network $fp_net"; }
    f01_own "$fp_net"
  done
  f25_small_node "$F25_R" "$F25_NETB" -e PIGEON_RELAY_SERVER=true -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -e PIGEON_MEMBER_FORWARDING=true
  fp_r_to_a=$(f25_small_addr "$F25_R" "$F25_NETA")
  fp_r_to_b=$(f25_small_addr "$F25_R" "$F25_NETB")
  f25_small_node "$F25_A" - -v "$F25_SHARE_VOLUME:/share:ro" -e PIGEON_PEERS="$fp_r_to_a"
  f25_small_node "$F25_B" - -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true
  f25_small_node "$F25_C" - -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -e PIGEON_PEERS="$fp_r_to_b"
  fp_a_via_r=$(f25_behind "$fp_r_to_b" "$(f25_small_addr "$F25_A" "$F25_NETA")")
  # A6: the import on a, b pulls from a through r.
  f25_import "$F25_A"
  fp_object=$(f25_object_line "$F25_OUT" uploaded "$F25_SIZE") || m2_red F25 A6 "the import on a printed no object line (output: $(m2_flat "$F25_OUT"))"
  sleep "$F25_SETTLE_SECS"
  f25_status "$F25_R" "$F01_TMP/r-before" >/dev/null
  f25_pull "$F25_B" "$fp_a_via_r" "$fp_object"
  fp_sha=$(f25_copy_sha "$F25_B" "$fp_object") || m2_red F25 A6 "b has no copy of the object (pull: $(m2_flat "$F25_PULL_OUT"))"
  sleep "$F25_STATUS_SECS"
  f25_status "$F25_R" "$F01_TMP/r-after" >/dev/null
  if f25_a6_ok "$F25_SIZE" "$F25_SHA" "$fp_sha" "$(cat "$F01_TMP/r-before")" "$(cat "$F01_TMP/r-after")"; then
    pass "F25 A6: b got the file from a through r; r forwarded $(f25_growth "$(cat "$F01_TMP/r-before")" "$(cat "$F01_TMP/r-after")" forwarded_bytes) bytes and relayed $(f25_growth "$(cat "$F01_TMP/r-before")" "$(cat "$F01_TMP/r-after")" relay_bytes)"
  else
    m2_red F25 A6 "on the forwarded path the copy of b differs, r forwarded less than the file, or r relayed a block or more (pull: $(m2_flat "$F25_PULL_OUT"); r after: $(m2_flat "$(cat "$F01_TMP/r-after")"))"
  fi
  # A7: forwarding off on r, c pulls the same object.
  docker rm -f -v "$F25_R" >"$F01_DIR/rm-r.log" 2>&1 || { cat "$F01_DIR/rm-r.log" >&2; die "F25: cannot stop r to turn the forwarding off"; }
  f25_small_node "$F25_R" "$F25_NETB" -e PIGEON_RELAY_SERVER=true -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -e PIGEON_MEMBER_FORWARDING=false
  fp_r_now="$(f25_small_addr "$F25_R" "$F25_NETA") $(f25_small_addr "$F25_R" "$F25_NETB")"
  [ "$fp_r_now" = "$fp_r_to_a $fp_r_to_b" ] || die "F25: r came back on other addresses ($fp_r_now) than a, b and c dial"
  sleep "$F25_SETTLE_SECS"
  f25_status "$F25_R" "$F01_TMP/r-off-before" >/dev/null
  f25_pull "$F25_C" "$fp_a_via_r" "$fp_object"
  sleep "$F25_STATUS_SECS"
  f25_status "$F25_R" "$F01_TMP/r-off-after" >/dev/null
  if f25_a7_ok "$F25_PULL_OUT" "$(cat "$F01_TMP/r-off-before")" "$(cat "$F01_TMP/r-off-after")"; then
    pass "F25 A7: with forwarding off the pull ends in ObjectUnavailable, r refused $(f25_growth "$(cat "$F01_TMP/r-off-before")" "$(cat "$F01_TMP/r-off-after")" forwarding_refused) and relayed $(f25_growth "$(cat "$F01_TMP/r-off-before")" "$(cat "$F01_TMP/r-off-after")" relay_bytes) bytes"
  else
    m2_red F25 A7 "with forwarding off the pull did not end in ObjectUnavailable with r's refusal and under a block of relay bytes (pull: $(m2_flat "$F25_PULL_OUT"); r after: $(m2_flat "$(cat "$F01_TMP/r-off-after")"))"
  fi
}

# f25_run: the surface checks, the topology, A1 to A7, the scan.
f25_run() {
  f01_enabled || return 0
  # The sample is raw bytes: the whole run reads and compares them as bytes.
  LC_ALL=C
  export LC_ALL
  # S1
  m2_assert_node_has F25 object "the node has no 'object' subcommand: its owner cannot store an object or pull one"
  m2_assert_node_has F25 --data-plane-store-cap "the node has no '--data-plane-store-cap' option: it stores no data-plane object"
  m2_assert_node_has F25 --relay-server "the node has no '--relay-server' option: no node can be the relay of the forwarded path"
  m2_assert_node_has F25 --member-forwarding "the node has no '--member-forwarding' option: no node forwards for members"
  # S2 to S4
  m2_topology_up
  f25_file
  f25_direct_path
  # S5
  f25_forwarded_path
  # S6
  f25_scan
}

# f25_cleanup_extra: removes what F25 added to the topology, only what this run created. pub1 goes
# here too, because it mounts the share volume.
f25_cleanup_extra() {
  m2_cleanup_owned F25 "$(m2_container pub1) $F25_A $F25_B $F25_C $F25_R $F25_PUT" "$F25_SHARE_VOLUME $F25_A-data $F25_B-data $F25_C-data $F25_R-data" "$F25_NETA $F25_NETB"
}

# f25_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f25_scan() {
  m2_scan F25 "$(m2_containers "$F25_A" "$F25_B" "$F25_C" "$F25_R")" - "" "" "$F25_KEY" "$F25_SAMPLE"
}
