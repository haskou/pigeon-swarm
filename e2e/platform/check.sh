# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The Docker part of `run.sh check` and `run.sh capture`: it starts the probes, stores what they
# printed and hands the text to the verdicts of verdicts.sh. Sourced by run.sh; functions only. It
# needs the variables of run.sh (PREFIX, NODES, MODE, BIND, PORTS, ART, RELAY_IMAGE, ...) and
# `log`, `pass`, `fail`, `die`. POSIX sh only.

# The lockdown of every probe container: it runs the relay image (socat and busybox, nothing else is pulled)
# with another entrypoint, and has no capability, a read-only root and one small tmpfs.
PROBE_FLAGS="--rm --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 32m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=2m,mode=1777"

# probe <stem> <network> <address or -> <probe command and arguments...>: one probe.sh command in a throwaway
# container named after the run. stdout is printed (and kept in $ART/probe-<stem>.out), stderr is kept
# in $ART/probe-<stem>.err and shown when the probe failed.
probe() {
  pr_stem=$1; pr_net=$2; pr_ip=$3
  shift 3
  pr_ipargs=""
  if [ "$pr_ip" != - ]; then pr_ipargs="--ip $pr_ip"; fi
  pr_rc=0
  # shellcheck disable=SC2086 # PROBE_FLAGS and the address of the plan are words on purpose
  docker run $PROBE_FLAGS --name "$PREFIX-probe-$pr_stem" --network "$pr_net" $pr_ipargs \
    --entrypoint sh "$RELAY_IMAGE" -c "$PROBE_SCRIPT" probe "$@" >"$ART/probe-$pr_stem.out" 2>"$ART/probe-$pr_stem.err" || pr_rc=$?
  if [ "$pr_rc" -ne 0 ]; then
    cat "$ART/probe-$pr_stem.err" >&2
    log "probe $pr_stem: the container exited $pr_rc (stderr above, also in $ART/probe-$pr_stem.err)"
  fi
  cat "$ART/probe-$pr_stem.out"
}

# relay_log: the whole log of the relay (socat writes it to stderr: both streams are wanted).
relay_log() {
  docker logs "$PREFIX-relay" 2>&1
}

# insp <container> <go template>: one docker inspect field; a failing docker aborts with its message.
insp() {
  docker inspect -f "$2" "$1"
}

# ---------------------------------------------------------------- the shape ----

# check_shape: the relay and the nodes are locked down as the run promises: non-root, read-only root, no
# capability, no-new-privileges, the pinned limits, the network and port layout.
check_shape() {
  cs_relay="$PREFIX-relay"
  cs_user=$(insp "$cs_relay" '{{.Config.User}}')
  cs_ro=$(insp "$cs_relay" '{{.HostConfig.ReadonlyRootfs}}')
  cs_drop=$(insp "$cs_relay" '{{range .HostConfig.CapDrop}}{{.}} {{end}}')
  cs_add=$(insp "$cs_relay" '{{range .HostConfig.CapAdd}}{{.}} {{end}}')
  cs_sec=$(insp "$cs_relay" '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}')
  cs_pids=$(insp "$cs_relay" '{{.HostConfig.PidsLimit}}')
  cs_mem=$(insp "$cs_relay" '{{.HostConfig.Memory}}')
  # shellcheck disable=SC2016 # a Go template for docker inspect, not a shell expansion
  cs_nets=$(insp "$cs_relay" '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}')
  # shellcheck disable=SC2016 # a Go template for docker inspect, not a shell expansion
  cs_ports=$(insp "$cs_relay" '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{$p}} {{.HostIp}} {{.HostPort}}{{"\n"}}{{end}}{{end}}')
  if ck_user_ok "$cs_user"; then pass "relay: non-root User=$cs_user"; else fail "relay: User='$cs_user' is empty, root or not numeric"; fi
  if [ "$cs_ro" = true ]; then pass "relay: rootfs read-only"; else fail "relay: rootfs writable"; fi
  if ck_caps_ok "$cs_drop" "$cs_add"; then pass "relay: every capability dropped"; else fail "relay: capabilities not fully dropped (drop '$cs_drop', add '$cs_add')"; fi
  if ck_secopt_ok "$cs_sec"; then pass "relay: no-new-privileges"; else fail "relay: no-new-privileges missing"; fi
  if ck_limits_ok "$cs_pids" "$cs_mem"; then pass "relay: pids $cs_pids, memory $cs_mem bytes"; else fail "relay: pids '$cs_pids' and memory '$cs_mem' are not $PLATFORM_RELAY_PIDS and $PLATFORM_RELAY_MEM_BYTES"; fi
  if ck_networks_are "$cs_nets" "$PREFIX-edge" "$PREFIX-int"; then pass "relay: on the edge and the internal network, no other"; else fail "relay: networks '$cs_nets'"; fi
  # shellcheck disable=SC2086 # PORTS is a list of numbers
  if ck_published_ok "$cs_ports" "$BIND" $PORTS; then pass "relay: publishes one TCP port per node on the one bind address, nothing else"
  else fail "relay: published ports are not exactly $PORTS/tcp on the bind address (got: $(printf '%s' "$cs_ports" | tr '\n' ';'))"; fi
  # `docker top` needs the pid column in the ps format; the pid is cut off again, the verdict reads the arguments.
  cs_args=$(docker top "$cs_relay" -eo pid,args) || { fail "relay: docker top -eo pid,args failed (reason above)"; cs_args=""; }
  cs_args=$(printf '%s\n' "$cs_args" | sed -e 's/^[[:space:]]*[0-9][0-9]*[[:space:]]*//')
  if ck_relay_args_ok "$cs_args" "$PLATFORM_RUN_SECS" "$PLATFORM_IDLE_SECS" "$PLATFORM_CAP" "$PLATFORM_BACKLOG" "$CLIENT" "$(pf_listeners "$PORT_BASE" "$NODES" "$MODE")"; then
    pass "relay: the running socat processes hold the planned options on every listener (range $CLIENT/32, cap $PLATFORM_CAP, idle ${PLATFORM_IDLE_SECS}s, hard stop ${PLATFORM_RUN_SECS}s)"
  else fail "relay: the running processes differ from the planned listeners and options (above)"; fi
  cs_top=$(docker top "$cs_relay" -eo uid,pid) || { fail "relay: docker top failed (reason above)"; cs_top=""; }
  if ck_uids_ok "$(printf '%s\n' "$cs_top" | awk 'NR > 1 { print $1 }')"; then pass "relay: every process uid != 0"; else fail "relay: a process runs as root, or docker top listed none"; fi
  cs_internal=$(docker network inspect -f '{{.Internal}}' "$PREFIX-int")
  if [ "$cs_internal" = true ]; then pass "$PREFIX-int is internal (no route out)"; else fail "$PREFIX-int is not internal"; fi
  cs_edge_internal=$(docker network inspect -f '{{.Internal}}' "$PREFIX-edge")
  if [ "$cs_edge_internal" = false ]; then pass "$PREFIX-edge is the one network that may publish"; else fail "$PREFIX-edge is internal: nothing could be published"; fi
  cs_i=1
  while [ "$cs_i" -le "$NODES" ]; do
    check_node_shape "$PREFIX-node$cs_i"
    cs_i=$((cs_i + 1))
  done
}

# check_node_shape <container>: a node as the harness requires it (e2e/harness/run.sh, check_container) and no
# published port: only the relay publishes.
check_node_shape() {
  cn_c=$1
  cn_user=$(insp "$cn_c" '{{.Config.User}}')
  cn_ro=$(insp "$cn_c" '{{.HostConfig.ReadonlyRootfs}}')
  cn_drop=$(insp "$cn_c" '{{range .HostConfig.CapDrop}}{{.}} {{end}}')
  cn_add=$(insp "$cn_c" '{{range .HostConfig.CapAdd}}{{.}} {{end}}')
  cn_sec=$(insp "$cn_c" '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}')
  cn_mounts=$(insp "$cn_c" '{{range .Mounts}}{{.Type}}:{{.Destination}}:{{.RW}}:{{.Name}}{{"\n"}}{{end}}')
  # shellcheck disable=SC2016 # a Go template for docker inspect, not a shell expansion
  cn_nets=$(insp "$cn_c" '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}')
  # shellcheck disable=SC2016 # a Go template for docker inspect, not a shell expansion
  cn_ports=$(insp "$cn_c" '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{$p}} {{.HostIp}} {{.HostPort}}{{"\n"}}{{end}}{{end}}')
  if ck_user_ok "$cn_user" && [ "$cn_ro" = true ] && ck_caps_ok "$cn_drop" "$cn_add" && ck_secopt_ok "$cn_sec"; then
    pass "$cn_c: non-root, read-only root, every capability dropped, no-new-privileges"
  else fail "$cn_c: lockdown is incomplete (user '$cn_user', read-only '$cn_ro', cap drop '$cn_drop' add '$cn_add', security '$cn_sec')"; fi
  if ck_mounts_ok "$cn_mounts" key; then pass "$cn_c: exactly two mounts, the volume /data and the operator key file (read-only)"; else fail "$cn_c: mounts are not exactly the volume /data and the operator key file"; fi
  if ck_networks_ok "$cn_nets" "$PREFIX-int"; then pass "$cn_c: on the internal network only"; else fail "$cn_c: networks '$cn_nets'"; fi
  if [ -z "$cn_ports" ]; then pass "$cn_c: publishes no port"; else fail "$cn_c: publishes a port: $cn_ports"; fi
}

# --------------------------------------------------------------- refusals ----

# check_refused <name> <stem> <network> <address or -> <source the relay must log> <dial host> <dial port>: a dial from
# a source outside the range is accepted and closed with no byte within two seconds, the relay logs the
# refusal from that source, and it opens no connection to a node.
check_refused() {
  cr_name=$1; cr_stem=$2; cr_net=$3; cr_ip=$4; cr_source=$5
  cr_before=$(relay_log)
  cr_out=$(probe "$cr_stem" "$cr_net" "$cr_ip" dial "$6" "$7" 3 -)
  cr_after=$(relay_log)
  printf '%s\n' "$cr_after" >"$ART/relay-after-$cr_stem.log"
  if ck_dial_refused_by_range "$cr_out"; then
    if ck_refusal_seen "$cr_before" "$cr_after" "$cr_source"; then pass "$cr_name: refused by the range (connect, no byte within 2 s, logged, no upstream opened)"
    else fail "$cr_name: the relay log shows no new refusal from '$cr_source' (or it opened an upstream connection): $ART/relay-after-$cr_stem.log"; fi
  else fail "$cr_name: the dial was not accepted and closed with no byte within 2 s: $cr_out"; fi
}

# check_n1: a dial from the Docker host itself to each published address is refused; to the loopback there
# is no listener.
check_n1() {
  for cn1_port in $PORTS; do
    check_refused "n1 host dial to the published address, port $cn1_port" "n1a-$cn1_port" host - "$BIND" "$BIND" "$cn1_port"
    cn1_out=$(probe "n1b-$cn1_port" host - dial 127.0.0.1 "$cn1_port" 3 -)
    if ck_dial_no_listener "$cn1_out"; then pass "n1 host dial to 127.0.0.1:$cn1_port: no listener"; else fail "n1 host dial to 127.0.0.1:$cn1_port found a listener: $cn1_out"; fi
  done
}

# check_n2: a container on another network reaches the published port through the host and arrives as the gateway of
# the edge network (Docker rewrites the source of traffic between its networks): refused. A second container on
# the edge network, at an address of its own (the edge subnet is fixed in both modes), is refused too.
check_n2() {
  cn2_net="$PREFIX-other"
  docker network create "$cn2_net" >"$ART/n2-network-create.log" 2>&1 || { cat "$ART/n2-network-create.log" >&2; fail "n2: cannot create the other network"; return 0; }
  check_refused "n2 container on another network" n2a "$cn2_net" - "$(pf_gateway "$EDGE_SUBNET")" "$BIND" "$P1"
  docker network rm "$cn2_net" >/dev/null || fail "n2: cannot remove $cn2_net"
  check_refused "n2 second container on the edge network" n2b "$PREFIX-edge" "$OTHER_EDGE_IP" "$OTHER_EDGE_IP" "$RELAY_EDGE_IP" "$P1"
}

# check_n3: the host listens on each published port with TCP on the bind address only: no UDP, no wildcard, no IPv6.
check_n3() {
  # shellcheck disable=SC2086 # PROBE_FLAGS is a list of words
  docker run $PROBE_FLAGS --name "$PREFIX-probe-n3" --network host --entrypoint netstat "$RELAY_IMAGE" -tuln >"$ART/n3-netstat.txt" 2>"$ART/n3-netstat.err" \
    || { cat "$ART/n3-netstat.err" >&2; fail "n3: netstat in the host network failed (stderr above)"; return 0; }
  # shellcheck disable=SC2086 # PORTS is a list of numbers
  if ck_listeners_ok "$(cat "$ART/n3-netstat.txt")" "$BIND" $PORTS; then pass "n3 the host listens on $PORTS with TCP on the bind address only (no UDP, no wildcard, no IPv6)"
  else fail "n3 the listeners on $PORTS are not exactly TCP on the bind address: $ART/n3-netstat.txt"; fi
}

# check_n5: a node cannot dial out: no route to the bind address or to a public address, tried in the node's own network namespace.
check_n5() {
  cn5_a=$(probe n5a "container:$PREFIX-node1" - dial "$BIND" "$P1" 3 -)
  if ck_dial_not_connected "$cn5_a"; then pass "n5 a node cannot dial the bind address: $cn5_a"; else fail "n5 a node reached the bind address: $cn5_a"; fi
  cn5_b=$(probe n5b "container:$PREFIX-node1" - dial 1.1.1.1 443 3 -)
  if ck_dial_not_connected "$cn5_b"; then pass "n5 a node cannot dial a public address: $cn5_b"; else fail "n5 a node reached a public address: $cn5_b"; fi
}

# ----------------------------------------------------------------- capture ----

# check_capture: stops the capture of the internal side, reads its pcap with the tcpdump of the sidecar image
# and requires TCP packets to every node (f01_packets_to): a clean scan of a capture that holds nothing
# proves nothing. Safe to call twice: a capture that has stopped is read as it is.
check_capture() {
  cc_c="$PREFIX-capture"
  cc_running=$(insp "$cc_c" '{{.State.Running}}')
  if [ "$cc_running" = true ]; then
    sleep "${E2E_CAPTURE_GRACE:-2}"
    docker kill -s INT "$cc_c" >"$ART/capture-stop.log" 2>&1 || { cat "$ART/capture-stop.log" >&2; fail "capture: could not stop it (SIGINT to tcpdump failed)"; return 0; }
    cc_n=0
    while [ "$(insp "$cc_c" '{{.State.Running}}')" = true ] && [ "$cc_n" -lt 20 ]; do sleep 1; cc_n=$((cc_n + 1)); done
  fi
  docker cp "$cc_c:/artifacts/capture.pcap" "$ART/capture.pcap" >"$ART/cp-pcap.log" 2>&1 || { cat "$ART/cp-pcap.log" >&2; fail "capture: could not copy capture.pcap (output above)"; return 0; }
  cc_magic=$(od -An -tx1 -N4 "$ART/capture.pcap" | tr -d ' \n')
  if ck_pcap_magic_ok "$cc_magic"; then pass "capture: capture.pcap is a capture file ($(wc -c <"$ART/capture.pcap" | tr -d ' ') bytes)"; else fail "capture: capture.pcap has bad magic '$cc_magic'"; return 0; fi
  docker run --rm --name "$PREFIX-pcapread" --network none --memory 64m --pids-limit 16 --read-only --cap-drop ALL --security-opt no-new-privileges \
    --volumes-from "$cc_c" --entrypoint tcpdump "$CAPTURE_IMAGE" -nn -r /artifacts/capture.pcap tcp >"$ART/pcap-tcp.txt" 2>"$ART/pcap-read.err" \
    || { cat "$ART/pcap-read.err" >&2; fail "capture: reading capture.pcap with tcpdump failed (stderr above)"; return 0; }
  cc_ips=""
  cc_i=1
  while [ "$cc_i" -le "$NODES" ]; do
    cc_ips="$cc_ips $(node_ip "$PREFIX-node$cc_i")"
    cc_i=$((cc_i + 1))
  done
  # shellcheck disable=SC2086 # the node addresses are words
  if ck_capture_ok "$(cat "$ART/pcap-tcp.txt")" "$PLATFORM_NODE_PORT" $cc_ips; then pass "capture: the internal side holds TCP packets to every node ($cc_ips, port $PLATFORM_NODE_PORT)"
  else fail "capture: the internal side holds no TCP packet to at least one node of$cc_ips, port $PLATFORM_NODE_PORT: the traffic of the run was not captured"; fi
}

# node_ip <container>: its address on the internal network.
node_ip() {
  docker inspect -f '{{(index .NetworkSettings.Networks "'"$PREFIX-int"'").IPAddress}}' "$1"
}
