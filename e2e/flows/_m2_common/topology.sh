# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The M2 topology of the red flow tests (item 4 of the v1 test plan):
# the Kademlia server (e2e/kad-dht, a go-libp2p-kad-dht server imitating Amino),
# three public nodes (pub1, pub2, pub3), one node in both networks (both) and two
# private nodes (priv1, priv2), every node dialling the server through PIGEON_PEERS.
# Sourced by smoke.sh and by the red.sh of a red directory; functions only. POSIX sh
# only; the docker-run pattern of F01 and F09 and no compose project.
#
# The caller sets E2E_F01_PREFIX from its own prefix (E2E_M2_PREFIX; the way
# e2e/flows/f09_verify_fingerprint/run.sh sets it from E2E_F09_PREFIX) before it
# sources the F01 files, and defines `log`, `pass`, `fail` and `die`; ROOT and ART
# are set as in the F01 runners. These functions use the F01 names (F01_NETWORK,
# F01_NODE_IMAGE, F01_CAPTURE, f01_own, f01_wait_for, f01_start_capture,
# f01_cleanup, ...) and the checks of e2e/harness/checks.sh. The identity and the
# image of the server come from e2e/kad-dht/identity.sh (sourced below, relative to
# the repository root, the working directory of every runner).
#
# Names: every container is $F01_PREFIX-<short name>, every volume of a node
# $F01_PREFIX-<short name>-data. The Kademlia server is the container F01 calls "the
# node" ($F01_NODE, volume $F01_VOLUME): the capture check reads the packets to it,
# all other nodes dial it, and f01_cleanup removes it. A flow that talks to another
# node sets F01_NODE and F01_ADDR to it before f01_stop_capture.
#
# What the node cannot do yet is not faked: it cannot serve a private network, so
# the four nodes of the public network take new identities for the network
# "public" (the options of the nodes of F09; a served network needs them) and
# priv1 and priv2 serve none; the private part of a flow is a surface check of
# the flow.

# shellcheck source=../../kad-dht/identity.sh
. e2e/kad-dht/identity.sh

# m2_node_names: the six nodes besides the Kademlia server.
m2_node_names() {
  echo "pub1 pub2 pub3 both priv1 priv2"
}

# m2_container <short name>, m2_volume <short name>: the names of the run.
m2_container() {
  echo "$F01_PREFIX-$1"
}
m2_volume() {
  echo "$F01_PREFIX-$1-data"
}

# m2_bind_names: F01's node is the Kademlia server (see the head of this file).
m2_bind_names() {
  F01_NODE=$(m2_container dht)
}

# m2_healthy <container>: the container reports `healthy`.
m2_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$1")" = healthy ]
}

# m2_preflight: the prefix is valid and none of the names of the run exists.
# Dies (exit 2) otherwise.
m2_preflight() {
  m2_bind_names
  f01_preflight
  m2pf_containers=$(docker ps -a --format '{{.Names}}') || die "M2: cannot list containers (reason above)"
  m2pf_volumes=$(docker volume ls -q) || die "M2: cannot list volumes (reason above)"
  for m2pf_short in $(m2_node_names); do
    if f01_listed "$m2pf_containers" "$(m2_container "$m2pf_short")"; then die "M2: the container $(m2_container "$m2pf_short") exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_M2_PREFIX)"; fi
    if f01_listed "$m2pf_volumes" "$(m2_volume "$m2pf_short")"; then die "M2: the volume $(m2_volume "$m2pf_short") exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_M2_PREFIX)"; fi
  done
}

# m2_run_node <container> <volume> [docker run argument]...: one node of the
# topology, locked down like the nodes of F09 (init process, read-only root, all
# capabilities dropped, no-new-privileges, pid and memory limits, one named
# volume on /data, the user of the image). The extra arguments are put before the
# image. Waits until it is healthy and sets M2_NODE_ADDR to its dialable address.
m2_run_node() {
  m2rn_name=$1; m2rn_volume=$2; shift 2
  f01_make_node_key "$m2rn_volume" "$F01_DIR"
  docker run -d --name "$m2rn_name" --network "$F01_NETWORK" -v "$m2rn_volume:/data" \
    --mount "type=volume,src=$m2rn_volume-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" "$@" \
    "$F01_NODE_IMAGE" >"$F01_DIR/$m2rn_name-run.log" 2>&1 \
    || { cat "$F01_DIR/$m2rn_name-run.log" >&2; die "M2: cannot start $m2rn_name"; }
  f01_own "$m2rn_name"
  if ! f01_wait_for "$m2rn_name to be healthy" 180 m2_healthy "$m2rn_name"; then
    docker logs "$m2rn_name" >&2 || echo "e2e: (also: could not read the logs of $m2rn_name)" >&2
    die "M2: $m2rn_name never became healthy"
  fi
  docker logs "$m2rn_name" >"$F01_DIR/$m2rn_name-start.stdout" 2>"$F01_DIR/$m2rn_name-start.stderr" \
    || { cat "$F01_DIR/$m2rn_name-start.stderr" >&2; die "M2: docker logs of $m2rn_name failed"; }
  M2_NODE_ADDR=$(node_listen_addr "$(cat "$F01_DIR/$m2rn_name-start.stdout")" "$F01_PORT") \
    || die "M2: $m2rn_name printed no dialable LISTEN line"
}

# m2_run_dht: the Kademlia server of e2e/kad-dht, locked down like the nodes (init
# process, read-only root, all capabilities dropped, no-new-privileges, pid and
# memory limits, one named volume on /data that it leaves empty, the user of the
# image). Waits until it is healthy and sets M2_NODE_ADDR to its dialable address.
# The server prints no LISTEN line: its PeerId is the constant of identity.sh, and
# the address is built from the IP that Docker gave it on the run's network.
m2_run_dht() {
  m2rd_name=$F01_NODE
  docker run -d --name "$m2rd_name" --network "$F01_NETWORK" -v "$F01_VOLUME:/data" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m "$E2E_DHT_IMAGE" >"$F01_DIR/$m2rd_name-run.log" 2>&1 \
    || { cat "$F01_DIR/$m2rd_name-run.log" >&2; die "M2: cannot start $m2rd_name"; }
  f01_own "$m2rd_name"
  if ! f01_wait_for "$m2rd_name to be healthy" 180 m2_healthy "$m2rd_name"; then
    docker logs "$m2rd_name" >&2 || echo "e2e: (also: could not read the logs of $m2rd_name)" >&2
    die "M2: $m2rd_name never became healthy"
  fi
  # shellcheck disable=SC2016 # a Go template for docker inspect, not a shell expansion
  m2rd_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$F01_NETWORK"'").IPAddress}}' "$m2rd_name") \
    || die "M2: cannot read the address of $m2rd_name (reason above)"
  [ -n "$m2rd_ip" ] || die "M2: $m2rd_name has no address on $F01_NETWORK"
  M2_NODE_ADDR=$(dht_multiaddr "$m2rd_ip")
}

# m2_dht_image_prepare: the image of the Kademlia server. Built from e2e/kad-dht (Go
# modules pinned by go.sum are fetched here and nowhere else; the layers are cached,
# so a repeat is a few seconds). With E2E_SKIP_BUILD=1 an existing image is reused.
m2_dht_image_prepare() {
  if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then
    docker image inspect "$E2E_DHT_IMAGE" >/dev/null || die "E2E_SKIP_BUILD=1 but image $E2E_DHT_IMAGE is missing"
    return 0
  fi
  log "building $E2E_DHT_IMAGE (e2e/kad-dht; full log: $F01_DIR/build-kad-dht.log)"
  docker build --progress=plain -t "$E2E_DHT_IMAGE" e2e/kad-dht >"$F01_DIR/build-kad-dht.log" 2>&1 \
    || { tail -n 150 "$F01_DIR/build-kad-dht.log" >&2; die "kad-dht image build failed (last 150 lines above, full log $F01_DIR/build-kad-dht.log)"; }
}

# m2_topology_up: the internal network (Docker picks the subnet), the volumes, the
# capture (started before the nodes, so the first packet is in the pcap), the
# Kademlia server and the six nodes. Sets M2_DHT_ADDR. Needs F01_DIR; the images of
# the nodes are prepared before (f01_images_prepare), the server's here.
m2_topology_up() {
  m2_bind_names
  m2_dht_image_prepare
  docker network create --internal "$F01_NETWORK" >"$F01_DIR/network-create.log" 2>&1 \
    || { cat "$F01_DIR/network-create.log" >&2; die "M2: cannot create the network"; }
  f01_own "$F01_NETWORK"
  m2tu_volumes="$F01_VOLUME $F01_PROFILE_VOLUME"
  for m2tu_short in $(m2_node_names); do m2tu_volumes="$m2tu_volumes $(m2_volume "$m2tu_short")"; done
  for m2tu_volume in $m2tu_volumes; do
    docker volume create --label "$E2E_VOLUME_LABEL" "$m2tu_volume" >"$F01_DIR/volume-create-$m2tu_volume.log" 2>&1 \
      || { cat "$F01_DIR/volume-create-$m2tu_volume.log" >&2; die "M2: cannot create the volume $m2tu_volume"; }
    f01_own "$m2tu_volume"
  done
  f01_start_capture
  m2_run_dht
  M2_DHT_ADDR=$M2_NODE_ADDR
  for m2tu_short in $(m2_node_names); do
    case "$m2tu_short" in
      priv*) m2_run_node "$(m2_container "$m2tu_short")" "$(m2_volume "$m2tu_short")" -e PIGEON_PEERS="$M2_DHT_ADDR" ;;
      *) m2_run_node "$(m2_container "$m2tu_short")" "$(m2_volume "$m2tu_short")" -e PIGEON_PEERS="$M2_DHT_ADDR" \
           -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" ;;
    esac
  done
  log "M2: Kademlia server on $M2_DHT_ADDR; started $(m2_node_names)"
}

# m2_check_lockdown <container>: the lockdown checks of e2e/harness/checks.sh on
# one node: non-root user, read-only root, capabilities all dropped,
# no-new-privileges, exactly one named volume on /data (a node: and one read-only
# volume with its operator key file, ck_mounts_ok), no tmpfs, only the run's
# network, every process a non-root uid. Appends its volume names to M2_VOLS (for
# ck_no_shared_volumes after the last node).
m2_check_lockdown() {
  m2cl_c=$1
  # The Kademlia server (F01_NODE) holds no key; every other container is a node.
  m2cl_key=key
  if [ "$m2cl_c" = "$F01_NODE" ]; then m2cl_key=""; fi
  m2cl_user=$(docker inspect -f '{{.Config.User}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  m2cl_ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  m2cl_drop=$(docker inspect -f '{{range .HostConfig.CapDrop}}{{.}} {{end}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  m2cl_add=$(docker inspect -f '{{range .HostConfig.CapAdd}}{{.}} {{end}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  m2cl_secopt=$(docker inspect -f '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  m2cl_mounts=$(docker inspect -f '{{range .Mounts}}{{.Type}}:{{.Destination}}:{{.RW}}:{{.Name}}{{"\n"}}{{end}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  m2cl_tmpfs=$(docker inspect -f '{{json .HostConfig.Tmpfs}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  m2cl_vols=$(docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  # shellcheck disable=SC2016 # a Go template for docker inspect, not a shell expansion
  m2cl_nets=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$m2cl_c") || { fail "$m2cl_c: docker inspect failed (reason above)"; return 0; }
  if ck_user_ok "$m2cl_user"; then pass "$m2cl_c: non-root User=$m2cl_user"; else fail "$m2cl_c: User='$m2cl_user' is empty, root or not numeric"; fi
  if [ "$m2cl_ro" = true ]; then pass "$m2cl_c: rootfs read-only"; else fail "$m2cl_c: rootfs writable"; fi
  if ck_caps_ok "$m2cl_drop" "$m2cl_add"; then pass "$m2cl_c: capabilities all dropped"; else fail "$m2cl_c: capabilities not fully dropped (drop '$m2cl_drop', add '$m2cl_add')"; fi
  if ck_secopt_ok "$m2cl_secopt"; then pass "$m2cl_c: no-new-privileges"; else fail "$m2cl_c: no-new-privileges missing ('$m2cl_secopt')"; fi
  # shellcheck disable=SC2086 # the word `key` or nothing
  if ck_mounts_ok "$m2cl_mounts" $m2cl_key; then pass "$m2cl_c: mounts: named volume /data (rw)${m2cl_key:+ and the operator key file (ro)} and nothing else"; else fail "$m2cl_c: mounts are not the expected ones (/data${m2cl_key:+ and the operator key file}): $(printf '%s' "$m2cl_mounts" | tr '\n' ' ')"; fi
  if ck_tmpfs_ok "$m2cl_tmpfs"; then pass "$m2cl_c: no tmpfs mount"; else fail "$m2cl_c: HostConfig.Tmpfs is not empty: '$m2cl_tmpfs'"; fi
  if ck_networks_ok "$m2cl_nets" "$F01_NETWORK"; then pass "$m2cl_c: only on $F01_NETWORK"; else fail "$m2cl_c: networks: $m2cl_nets"; fi
  M2_VOLS="${M2_VOLS:-} $m2cl_vols"
  if docker top "$m2cl_c" -eo uid,pid >"$F01_DIR/top-$m2cl_c.txt" 2>"$F01_DIR/top-$m2cl_c.err"; then
    m2cl_uids=$(awk 'NR > 1 {print $1}' "$F01_DIR/top-$m2cl_c.txt" | sort -u | tr '\n' ' ')
    if ck_uids_ok "$m2cl_uids"; then pass "$m2cl_c: every process uid != 0 ($m2cl_uids)"; else fail "$m2cl_c: process uid(s) '$m2cl_uids' (empty, non-numeric or root)"; fi
  else
    cat "$F01_DIR/top-$m2cl_c.err" >&2
    fail "$m2cl_c: docker top failed (stderr above, also in $F01_DIR/top-$m2cl_c.err)"
  fi
}

# m2_cleanup_extra: removes the six nodes and their volumes, only what this run
# created, before f01_cleanup (the network cannot go while a node is on it).
# Returns 1 after trying everything when a removal failed.
m2_cleanup_extra() {
  m2ce_rc=0
  if [ "$F01_OWNED" = " " ]; then return 0; fi
  m2ce_names=$(docker ps -a --format '{{.Names}}') || { log "M2 cleanup: cannot list containers (reason above)"; return 1; }
  for m2ce_short in $(m2_node_names); do
    m2ce_c=$(m2_container "$m2ce_short")
    if f01_listed "$m2ce_names" "$m2ce_c"; then
      if f01_owns_or_runs "$m2ce_c"; then docker rm -f -v "$m2ce_c" >/dev/null || { log "M2 cleanup: could not remove container $m2ce_c"; m2ce_rc=1; }; fi
    fi
  done
  m2ce_volumes=$(docker volume ls -q) || { log "M2 cleanup: cannot list volumes (reason above)"; return 1; }
  for m2ce_short in $(m2_node_names); do
    m2ce_v=$(m2_volume "$m2ce_short")
    if f01_listed "$m2ce_volumes" "$m2ce_v"; then
      if f01_owns "$m2ce_v"; then docker volume rm "$m2ce_v" >/dev/null || { log "M2 cleanup: could not remove volume $m2ce_v"; m2ce_rc=1; }; fi
    fi
  done
  return "$m2ce_rc"
}

# m2_leftover_count: how many containers, volumes and networks whose name starts
# with the prefix of the run still exist, whoever owns them. A failing docker
# call returns 2.
m2_leftover_count() {
  m2lc_containers=$(docker ps -a --format '{{.Names}}') || return 2
  m2lc_volumes=$(docker volume ls -q) || return 2
  m2lc_networks=$(docker network ls --format '{{.Name}}') || return 2
  printf '%s\n%s\n%s\n' "$m2lc_containers" "$m2lc_volumes" "$m2lc_networks" \
    | awk -v p="$F01_PREFIX-" 'index($0, p) == 1 { n++ } END { print n + 0 }'
}
