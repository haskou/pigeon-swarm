# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F26: a new node joins with only the addresses of an invitation, and after
# a restart it reconnects with only its peer cache. The Docker steps; the
# assertions are in assertions.sh. Sourced by run.sh of this directory (after
# the F01 files and e2e/flows/_m2_common/{contract,topology}.sh); it needs `log`,
# `pass`, `fail`, `die`, `ART`, `F01_DIR`, `F01_TMP` and the functions of F01.
#
# Steps (the order of the surface checks first, then the assertions):
#   S1 the node offers `invitation` and `--invitation-file` (surface checks).
#   S2 the M2 topology starts: the stand-in `dht`, pub1..pub3, both, priv1, priv2.
#   S3 pub1 stops; a one-off container of the node image on its data volume and
#      its operator key makes the invitation into a file of that volume; pub1
#      starts again (same address, stored proof). The new node starts with only
#      that file (a one-file mount, PIGEON_INVITATION_FILE), no PIGEON_PEERS, no
#      stand-in address.                                                 A1
#   S4 the stand-in is stopped, the invitation is dropped, the new node starts
#      again on its own volume (its peer cache and its operator key, which
#      f26_start_again reuses) with no invitation.                       A2, A4
#   S5 a fresh node with neither invitation nor cache stays at 0.         A3
#   S6 the capture holds no packet between the stand-in and any node that
#      was never given its address.                                      A5
#   S7 the canary scan.

F26_NEW="$F01_PREFIX-new"
F26_NEW_VOLUME="$F01_PREFIX-new-data"
F26_FRESH="$F01_PREFIX-fresh"
F26_FRESH_VOLUME="$F01_PREFIX-fresh-data"
F26_INVITE="$F01_PREFIX-invite"
F26_PCAPREAD="$F01_PREFIX-pcap26"
# The invitation file in the data volume of pub1 (made owner-only by the node user) and where
# the new node mounts that one file.
F26_INVITATION_NAME=invitation
F26_INVITATION_MOUNT=/run/secrets/pigeon-invitation
# The admission quota of pub1 for the one-off that issues the token of the invitation.
F26_MAX_MAILBOXES=64
# Test configuration (run.sh header): seconds to wait for a peer, and for the
# fresh node to prove it stays alone.
F26_WAIT_SECS=60
F26_SETTLE_SECS=20
# Canaries: the flow creates no identity, so these are its own random test
# values; the scan proves the harness, and the planted copies prove the scan.
F26_PASSWORD=""
F26_SEED=""
F26_STATUS=""
F26_PACKETS=""
# The addresses the new node had (before and after its restart) and the fresh node had.
F26_NEW_IPS=""
F26_FRESH_IP=""
F26_DHT_IP=""
# The last number of the fixed addresses of the new and the fresh node: Docker hands the address of
# a stopped container to the next one, and the capture reads packets by address, so no node of the
# flow may ever hold the address of the stand-in.
F26_NEW_HOST=200
F26_FRESH_HOST=201

# shellcheck source=assertions.sh
. e2e/flows/f26_invitation_peer_cache/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f26_status <container> <out file>: copies the status file of the node out of
# its data directory (the image has no shell). Returns 1 when it is not there.
f26_status() {
  docker cp "$1:/data/node-status.txt" "$2" >"$2.log" 2>&1
}

# f26_wait_peers <container> <seconds> <assertion function>: reads the status
# once a second until the function holds. The last status is left in F26_STATUS.
f26_wait_peers() {
  fwp_n=0
  while :; do
    F26_STATUS=""
    if f26_status "$1" "$F01_TMP/status.txt"; then F26_STATUS=$(cat "$F01_TMP/status.txt"); fi
    if "$3" "$F26_STATUS"; then return 0; fi
    if [ "$fwp_n" -ge "$2" ]; then return 1; fi
    sleep 1
    fwp_n=$((fwp_n + 1))
  done
}

# f26_invite: the invitation of pub1 in the file $F26_INVITATION_NAME of its data volume. pub1 is stopped
# for it (the command takes the lock of the data directory), made by a one-off container of the
# node image with the data volume and the operator key of pub1, and started again on the same
# address: its port is fixed, and its proof of work is stored, so the restart grinds none.
f26_invite() {
  fi_pub1=$(m2_container pub1)
  fi_ip=$(m2_ip pub1) || m2_red F26 A1 "pub1 has no address on the network of the run"
  docker stop "$fi_pub1" >"$F01_DIR/stop-pub1.log" 2>&1 || { cat "$F01_DIR/stop-pub1.log" >&2; m2_red F26 A1 "could not stop pub1 to make the invitation"; }
  f01_own "$F26_INVITE"
  docker run --rm --name "$F26_INVITE" --network none \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory 256m \
    -v "$(m2_volume pub1):/data" \
    --mount "type=volume,src=$(m2_volume pub1)-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" \
    -e PIGEON_MAILBOX_ADMISSION=token -e "PIGEON_MAX_MAILBOXES=$F26_MAX_MAILBOXES" \
    "$F01_NODE_IMAGE" invitation create --token --address "/ip4/$fi_ip/tcp/$F01_PORT" --out "/data/$F26_INVITATION_NAME" \
    >"$F01_DIR/invite.out" 2>"$F01_DIR/invite.err" \
    || m2_red F26 A1 "pub1 could not make an invitation: $(m2_flat_tail "$(cat "$F01_DIR/invite.err")")"
  docker start "$fi_pub1" >"$F01_DIR/start-pub1.log" 2>&1 || { cat "$F01_DIR/start-pub1.log" >&2; m2_red F26 A1 "could not start pub1 again"; }
  f01_wait_for "pub1 to be healthy again" 180 m2_healthy "$fi_pub1" || m2_red F26 A1 "pub1 did not become healthy after the invitation was made"
  [ "$(m2_ip pub1)" = "$fi_ip" ] || die "F26: pub1 came back on another address than the invitation holds ($fi_ip)"
}

# f26_start_again <container> <volume> [docker run argument]...: m2_run_node for a node whose operator
# key volume exists already (m2_run_node makes that key and refuses an existing one): the same
# hardened container on the same data volume, started again with the arguments given. The
# container and the key volume are owned already from the first start. Sets M2_NODE_ADDR.
f26_start_again() {
  fsa_name=$1; fsa_volume=$2; shift 2
  docker run -d --name "$fsa_name" --network "$F01_NETWORK" -v "$fsa_volume:/data" \
    --mount "type=volume,src=$fsa_volume-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" "$@" \
    "$F01_NODE_IMAGE" >"$F01_DIR/$fsa_name-again.log" 2>&1 \
    || { cat "$F01_DIR/$fsa_name-again.log" >&2; die "F26: cannot start $fsa_name again"; }
  if ! f01_wait_for "$fsa_name to be healthy" 180 m2_healthy "$fsa_name"; then
    docker logs "$fsa_name" >&2 || echo "e2e: (also: could not read the logs of $fsa_name)" >&2
    die "F26: $fsa_name never became healthy"
  fi
  docker logs "$fsa_name" >"$F01_DIR/$fsa_name-again.stdout" 2>"$F01_DIR/$fsa_name-again.stderr" \
    || { cat "$F01_DIR/$fsa_name-again.stderr" >&2; die "F26: docker logs of $fsa_name failed"; }
  M2_NODE_ADDR=$(node_listen_addr "$(cat "$F01_DIR/$fsa_name-again.stdout")" "$F01_PORT") \
    || die "F26: $fsa_name printed no dialable LISTEN line"
}

# f26_stop_capture: stops the capture and copies the pcap like f01_stop_capture, which cannot
# be used here: it looks the stand-in up by its address for one more check, and the stand-in is
# stopped. Sets F01_PCAP when the file is a capture file; the reach of the capture is proved
# by the control of f26_a5 (the new node and pub1 did talk).
# shellcheck disable=SC2034 # F01_PCAP is read by f26_packets_between and the scan
f26_stop_capture() {
  sleep "${E2E_CAPTURE_GRACE:-2}"
  docker kill -s INT "$F01_CAPTURE" >"$F01_DIR/capture-stop.log" 2>&1 \
    || { cat "$F01_DIR/capture-stop.log" >&2; fail "F26: could not stop the capture (SIGINT to tcpdump failed)"; return 0; }
  f01_wait_for "the capture to stop" 20 f01_capture_stopped || { fail "F26: the capture did not stop"; return 0; }
  docker cp "$F01_CAPTURE:/artifacts/capture.pcap" "$F01_DIR/capture.pcap" >"$F01_DIR/cp-pcap.log" 2>&1 \
    || { cat "$F01_DIR/cp-pcap.log" >&2; fail "F26: could not copy capture.pcap (docker cp output above)"; return 0; }
  fs_magic=$(od -An -tx1 -N4 "$F01_DIR/capture.pcap" | tr -d ' \n')
  if f01_pcap_magic_ok "$fs_magic"; then pass "F26: capture.pcap is a capture file ($(wc -c <"$F01_DIR/capture.pcap" | tr -d ' ') bytes)"
  else fail "F26: capture.pcap has bad magic '$fs_magic'"; return 0; fi
  F01_PCAP="$F01_DIR/capture.pcap"
}

# f26_packets_between <ip> <ip>: the first packets of the capture between two addresses, TCP and UDP,
# in F26_PACKETS (empty when there is none).
f26_packets_between() {
  fpb_file="$F01_DIR/pcap26-$1-$2.txt"
  docker run --rm --name "$F26_PCAPREAD" --network none --memory 128m --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --volumes-from "$F01_CAPTURE" --entrypoint tcpdump "$F01_CAP_IMAGE" -nn -r /artifacts/capture.pcap host "$1" and host "$2" \
    >"$fpb_file" 2>"$F01_DIR/pcap26.err" || { cat "$F01_DIR/pcap26.err" >&2; die "F26: reading the capture failed (stderr above)"; }
  F26_PACKETS=$(head -n 5 "$fpb_file")
}

# f26_a5: A5 over the whole run. The capture proves its own reach first: the new node and pub1 did talk.
f26_a5() {
  f26_stop_capture
  [ -n "$F01_PCAP" ] || m2_red F26 A5 "there is no valid capture to read (see the capture checks above)"
  fa5_dht=$F26_DHT_IP
  fa5_pub1=$(m2_ip pub1)
  fa5_text=""
  f26_a5_inputs_ok "$fa5_dht" "$fa5_pub1" "$F26_FRESH_IP" "$F26_NEW_IPS" \
    || die "F26: an address of the capture check is empty (stand-in '$fa5_dht', pub1 '$fa5_pub1', fresh node '$F26_FRESH_IP', new node '$F26_NEW_IPS'), so A5 would pass on nothing"
  for fa5_ip in $F26_NEW_IPS $F26_FRESH_IP; do
    [ "$fa5_ip" != "$fa5_dht" ] || die "F26: the address $fa5_dht of the stand-in was given to a node of the flow, so the capture cannot tell them apart"
  done
  for fa5_ip in $F26_NEW_IPS; do
    f26_packets_between "$fa5_ip" "$fa5_pub1"
    [ -n "$F26_PACKETS" ] || m2_red F26 A5 "the control failed: the capture holds no packet between the new node ($fa5_ip) and pub1"
  done
  for fa5_ip in $F26_NEW_IPS $F26_FRESH_IP; do
    f26_packets_between "$fa5_ip" "$fa5_dht"
    fa5_text="$fa5_text$F26_PACKETS"
  done
  if f26_a5_ok "$fa5_text"; then pass "F26 A5: no packet between the stand-in and a node that was never given its address"
  else m2_red F26 A5 "a node that was never given the address of the stand-in sent or received packets to it: $(m2_flat "$fa5_text")"; fi
}

# f26_fixed_ip <last number>: an address of the network of the run, next to the one of pub1.
f26_fixed_ip() {
  ffi_pub1=$(m2_ip pub1) || die "F26: pub1 has no address on the network of the run"
  echo "${ffi_pub1%.*}.$1"
}

# f26_run: the surface checks, the topology, A1 to A5, the scan.
f26_run() {
  f01_enabled || return 0
  F26_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  F26_SEED=$(f01_random 'A-Za-z0-9' 64)
  # S1: the surfaces come first.
  m2_assert_node_has F26 invitation "the node has no 'invitation' subcommand: no node can make an invitation"
  m2_assert_node_has F26 --invitation-file "the node has no '--invitation-file' option: a new node cannot start from an invitation alone"
  # S2
  m2_topology_up
  m2_addr pub1 >/dev/null || m2_red F26 A1 "pub1 printed no dialable address, so there is nothing to invite to"
  # S3: the invitation of pub1, a file of its data volume that the new node mounts, read-only, as one file.
  f26_invite
  m2_volume_create F26 "$F26_NEW_VOLUME"
  m2_run_node "$F26_NEW" "$F26_NEW_VOLUME" --ip "$(f26_fixed_ip "$F26_NEW_HOST")" \
    --mount "type=volume,src=$(m2_volume pub1),dst=$F26_INVITATION_MOUNT,volume-subpath=$F26_INVITATION_NAME,readonly" \
    -e "PIGEON_INVITATION_FILE=$F26_INVITATION_MOUNT" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true
  F26_ADDR_BEFORE=$M2_NODE_ADDR
  F26_NEW_IPS=$(m2_ip new)
  if f26_wait_peers "$F26_NEW" "$F26_WAIT_SECS" f26_a1_ok; then pass "F26 A1: the new node reports an authenticated peer"
  else m2_red F26 A1 "the node started with only an invitation reports no authenticated peer after ${F26_WAIT_SECS}s (status: $(m2_flat "$F26_STATUS"))"; fi
  # S4: stop the stand-in, drop the invitation, start the same node on the same volume.
  F26_DHT_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$F01_NETWORK"'").IPAddress}}' "$F01_NODE") \
    || die "F26: cannot read the address of the stand-in (reason above)"
  docker stop "$F01_NODE" >"$F01_DIR/stop-dht.log" 2>&1 || { cat "$F01_DIR/stop-dht.log" >&2; m2_red F26 A2 "could not stop the stand-in"; }
  docker rm -f -v "$F26_NEW" >"$F01_DIR/rm-new.log" 2>&1 || { cat "$F01_DIR/rm-new.log" >&2; m2_red F26 A2 "could not stop the new node"; }
  f26_start_again "$F26_NEW" "$F26_NEW_VOLUME" --ip "$(f26_fixed_ip "$F26_NEW_HOST")" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true
  F26_NEW_IPS="$F26_NEW_IPS $(m2_ip new)"
  if f26_wait_peers "$F26_NEW" "$F26_WAIT_SECS" f26_a2_ok; then pass "F26 A2: the restarted node reconnects from its peer cache"
  else m2_red F26 A2 "after the restart with no invitation and no stand-in the node reports no authenticated peer after ${F26_WAIT_SECS}s (status: $(m2_flat "$F26_STATUS"))"; fi
  if f26_a4_ok "$F26_ADDR_BEFORE" "$M2_NODE_ADDR"; then pass "F26 A4: the PeerId is the same after the restart"
  else m2_red F26 A4 "the PeerId changed across the restart ($F26_ADDR_BEFORE then $M2_NODE_ADDR)"; fi
  # S5: the control.
  m2_volume_create F26 "$F26_FRESH_VOLUME"
  m2_run_node "$F26_FRESH" "$F26_FRESH_VOLUME" --ip "$(f26_fixed_ip "$F26_FRESH_HOST")"
  F26_FRESH_IP=$(m2_ip fresh)
  sleep "$F26_SETTLE_SECS"
  F26_STATUS=""
  if f26_status "$F26_FRESH" "$F01_TMP/status.txt"; then F26_STATUS=$(cat "$F01_TMP/status.txt"); fi
  if f26_a3_ok "$F26_STATUS"; then pass "F26 A3: a fresh node with neither invitation nor cache has 0 authenticated peers"
  else m2_red F26 A3 "the control is not at exactly 0 authenticated peers after ${F26_SETTLE_SECS}s (status: $(m2_flat "$F26_STATUS"))"; fi
  # S6, S7
  f26_a5
  f26_scan
}

# f26_cleanup_extra: removes what F26 added to the topology, only what this run created.
f26_cleanup_extra() {
  m2_cleanup_owned F26 "$F26_NEW $F26_FRESH $F26_INVITE $F26_PCAPREAD" "$F26_NEW_VOLUME $F26_FRESH_VOLUME"
}

# f26_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f26_scan() {
  m2_scan F26 "$(m2_containers "$F26_NEW" "$F26_FRESH")" - "" "" "$F26_PASSWORD" "$F26_SEED"
}
