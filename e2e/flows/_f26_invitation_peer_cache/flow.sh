# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F26: a new node joins with only the addresses of an invitation, and after
# a restart it reconnects with only its peer cache. The Docker steps; the
# assertions are in assertions.sh. Sourced by red.sh of this directory (after
# the F01 files and e2e/flows/_m2_common/{contract,topology}.sh); it needs `log`,
# `pass`, `fail`, `die`, `ART`, `F01_DIR`, `F01_TMP` and the functions of F01.
#
# Steps (the order of the surface checks first, then the assertions):
#   S1 the node offers `invite` and `--invitation-file` (surface checks).
#   S2 the M2 topology starts: the stand-in `dht`, pub1..pub3, both, priv1, priv2.
#   S3 pub1 makes an invitation; the new node starts with only that file
#      (PIGEON_INVITATION_FILE), no PIGEON_PEERS, no stand-in address.   A1
#   S4 the stand-in is stopped, the invitation is dropped, the new node starts
#      again on its own volume (its peer cache) with no invitation.      A2, A4
#   S5 a fresh node with neither invitation nor cache stays at 0.         A3
#   S6 the canary scan.
# S3 to S6 have never run (red.sh header): the owning change may rewrite them.

F26_NEW="$F01_PREFIX-new"
F26_NEW_VOLUME="$F01_PREFIX-new-data"
F26_FRESH="$F01_PREFIX-fresh"
F26_FRESH_VOLUME="$F01_PREFIX-fresh-data"
F26_INVITATION_VOLUME="$F01_PREFIX-invitation"
F26_PUT="$F01_PREFIX-put"
# Test configuration (red.sh header): seconds to wait for a peer, and for the
# fresh node to prove it stays alone.
F26_WAIT_SECS=60
F26_SETTLE_SECS=20
# Canaries: the flow creates no identity, so these are its own random test
# values; the scan proves the harness, and the planted copies prove the scan.
F26_PASSWORD=""
F26_SEED=""
F26_STATUS=""

# shellcheck source=assertions.sh
. e2e/flows/_f26_invitation_peer_cache/assertions.sh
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

# f26_run: the surface checks, the topology, A1 to A4, the scan.
f26_run() {
  f01_enabled || return 0
  F26_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  F26_SEED=$(f01_random 'A-Za-z0-9' 64)
  # S1: the surfaces come first. Both are missing today.
  m2_assert_node_has F26 invite "the node has no 'invite' subcommand yet: no node can make an invitation"
  m2_assert_node_has F26 --invitation-file "the node has no '--invitation-file' option yet: a new node cannot start from an invitation alone"
  # S2
  m2_topology_up
  m2_addr pub1 >/dev/null || m2_red F26 A1 "pub1 printed no dialable address, so there is nothing to invite to"
  # S3: the invitation of pub1, on a volume of its own, mounted only for the first start.
  docker exec "$(m2_container pub1)" /usr/local/bin/pigeon-node invite --data-dir /data >"$F01_TMP/invitation" 2>"$F01_DIR/invite.err" \
    || m2_red F26 A1 "pub1 could not make an invitation: $(m2_flat "$(cat "$F01_DIR/invite.err")")"
  m2_volume_create F26 "$F26_INVITATION_VOLUME"
  m2_volume_create F26 "$F26_NEW_VOLUME"
  m2_put_file F26 "$F26_PUT" "$F01_NODE_IMAGE" "$F26_INVITATION_VOLUME" /mnt invitation "$F01_TMP/invitation"
  m2_run_node "$F26_NEW" "$F26_NEW_VOLUME" -v "$F26_INVITATION_VOLUME:/invitation:ro" -e PIGEON_INVITATION_FILE=/invitation/invitation
  F26_ADDR_BEFORE=$M2_NODE_ADDR
  if f26_wait_peers "$F26_NEW" "$F26_WAIT_SECS" f26_a1_ok; then pass "F26 A1: the new node reports an authenticated peer"
  else m2_red F26 A1 "the node started with only an invitation reports no authenticated peer after ${F26_WAIT_SECS}s (status: $(m2_flat "$F26_STATUS"))"; fi
  # S4: stop the stand-in, drop the invitation, start the same node on the same volume.
  docker stop "$F01_NODE" >"$F01_DIR/stop-dht.log" 2>&1 || { cat "$F01_DIR/stop-dht.log" >&2; m2_red F26 A2 "could not stop the stand-in"; }
  docker rm -f -v "$F26_NEW" >"$F01_DIR/rm-new.log" 2>&1 || { cat "$F01_DIR/rm-new.log" >&2; m2_red F26 A2 "could not stop the new node"; }
  m2_run_node "$F26_NEW" "$F26_NEW_VOLUME"
  if f26_wait_peers "$F26_NEW" "$F26_WAIT_SECS" f26_a2_ok; then pass "F26 A2: the restarted node reconnects from its peer cache"
  else m2_red F26 A2 "after the restart with no invitation and no stand-in the node reports no authenticated peer after ${F26_WAIT_SECS}s (status: $(m2_flat "$F26_STATUS"))"; fi
  if f26_a4_ok "$F26_ADDR_BEFORE" "$M2_NODE_ADDR"; then pass "F26 A4: the PeerId is the same after the restart"
  else m2_red F26 A4 "the PeerId changed across the restart ($F26_ADDR_BEFORE then $M2_NODE_ADDR)"; fi
  # S5: the control.
  m2_volume_create F26 "$F26_FRESH_VOLUME"
  m2_run_node "$F26_FRESH" "$F26_FRESH_VOLUME"
  sleep "$F26_SETTLE_SECS"
  F26_STATUS=""
  if f26_status "$F26_FRESH" "$F01_TMP/status.txt"; then F26_STATUS=$(cat "$F01_TMP/status.txt"); fi
  if f26_a3_ok "$F26_STATUS"; then pass "F26 A3: a fresh node with neither invitation nor cache has 0 authenticated peers"
  else m2_red F26 A3 "the control is not at exactly 0 authenticated peers after ${F26_SETTLE_SECS}s (status: $(m2_flat "$F26_STATUS"))"; fi
  # S6
  f26_scan
}

# f26_cleanup_extra: removes what F26 added to the topology, only what this run created.
f26_cleanup_extra() {
  m2_cleanup_owned F26 "$F26_NEW $F26_FRESH $F26_PUT" "$F26_NEW_VOLUME $F26_FRESH_VOLUME $F26_INVITATION_VOLUME"
}

# f26_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f26_scan() {
  m2_scan F26 "$(m2_containers "$F26_NEW" "$F26_FRESH")" - "" "" "$F26_PASSWORD" "$F26_SEED"
}
