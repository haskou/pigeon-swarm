# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F01, traffic capture (PS-407): the tcpdump sidecar of a run, started before
# the node and stopped after the last CLI run, and the checks that its pcap holds
# what a scan can be trusted on. Sourced by flow.sh; functions only. Needs the
# variables and helpers of flow.sh, `log`, `pass`, `fail`, `die` and `F01_DIR`.

# f01_capture_healthy / f01_capture_stopped: the state of the sidecar.
f01_capture_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$F01_CAPTURE")" = healthy ]
}

f01_capture_stopped() {
  [ "$(docker inspect -f '{{.State.Running}}' "$F01_CAPTURE")" = false ]
}

# f01_start_capture: the tcpdump sidecar, set up like the `tcpdump` service of
# e2e/compose.yml (the Docker VM's network namespace, NET_RAW and the two
# capabilities it needs to drop to `nobody`, read-only root, the pcap on its
# own volume), filtered to the subnet of the flow's network. Waits for its
# healthcheck (the pcap file has content), so the capture is on before any
# traffic exists.
f01_start_capture() {
  f01_ensure_capture_image
  fc_subnet=$(f01_subnet "$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}' "$F01_NETWORK")") \
    || die "F01: the network $F01_NETWORK has no IPv4 subnet to capture"
  docker volume create --label "$E2E_VOLUME_LABEL" "$F01_CAPTURE_VOLUME" >"$F01_DIR/capture-volume-create.log" 2>&1 \
    || { cat "$F01_DIR/capture-volume-create.log" >&2; die "F01: cannot create the capture volume"; }
  f01_own "$F01_CAPTURE_VOLUME"
  docker run -d --name "$F01_CAPTURE" --network host --read-only --cap-drop ALL \
    --cap-add NET_RAW --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges:true \
    --stop-signal SIGINT --pids-limit 64 --memory 128m \
    -e CAPTURE_SUBNET="$fc_subnet" -v "$F01_CAPTURE_VOLUME:/artifacts" "$F01_CAP_IMAGE" >"$F01_DIR/capture-run.log" 2>&1 \
    || { cat "$F01_DIR/capture-run.log" >&2; die "F01: cannot start the capture sidecar"; }
  f01_own "$F01_CAPTURE"
  if ! f01_wait_for "the capture to start" 30 f01_capture_healthy; then
    docker logs "$F01_CAPTURE" >&2 || echo "e2e: (also: could not read the tcpdump logs)" >&2
    die "F01: the capture sidecar did not become healthy"
  fi
  log "F01: capturing $fc_subnet"
}

# f01_stop_capture: after the last run, waits for queued frames (tcpdump does
# not drain the kernel queue on SIGINT), stops the capture, copies the pcap to
# $F01_DIR/capture.pcap and checks that it is a capture file holding TCP
# packets addressed to the node. Sets F01_PCAP only when all of that holds; a
# clean scan of a capture that holds nothing would prove nothing.
# shellcheck disable=SC2034 # F01_PCAP is read by f01_scan in scan.sh
f01_stop_capture() {
  sleep "${E2E_CAPTURE_GRACE:-2}"
  docker kill -s INT "$F01_CAPTURE" >"$F01_DIR/capture-stop.log" 2>&1 \
    || { cat "$F01_DIR/capture-stop.log" >&2; fail "F01: could not stop the capture (SIGINT to tcpdump failed)"; return 0; }
  f01_wait_for "the capture to stop" 20 f01_capture_stopped || { fail "F01: the capture did not stop"; return 0; }
  docker logs "$F01_CAPTURE" >"$F01_DIR/tcpdump.log" 2>&1 || fail "F01: could not read the tcpdump logs (see $F01_DIR/tcpdump.log)"
  docker cp "$F01_CAPTURE:/artifacts/capture.pcap" "$F01_DIR/capture.pcap" >"$F01_DIR/cp-pcap.log" 2>&1 \
    || { cat "$F01_DIR/cp-pcap.log" >&2; fail "F01: could not copy capture.pcap (docker cp output above)"; return 0; }
  fs_magic=$(od -An -tx1 -N4 "$F01_DIR/capture.pcap" | tr -d ' \n')
  if f01_pcap_magic_ok "$fs_magic"; then pass "F01: capture.pcap is a capture file ($(wc -c <"$F01_DIR/capture.pcap" | tr -d ' ') bytes)"
  else fail "F01: capture.pcap has bad magic '$fs_magic'"; return 0; fi
  docker run --rm --name "$F01_PCAPREAD" --network none --memory 128m --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --volumes-from "$F01_CAPTURE" --entrypoint tcpdump "$F01_CAP_IMAGE" -nn -r /artifacts/capture.pcap tcp \
    >"$F01_DIR/pcap-tcp.txt" 2>"$F01_DIR/pcap-read.err" \
    || { cat "$F01_DIR/pcap-read.err" >&2; fail "F01: reading capture.pcap with tcpdump failed (stderr above)"; return 0; }
  fs_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$F01_NETWORK"'").IPAddress}}' "$F01_NODE") \
    || { fail "F01: cannot read the address of the node (reason above)"; return 0; }
  fs_packets=$(f01_packets_to "$(cat "$F01_DIR/pcap-tcp.txt")" "$fs_ip" "$F01_PORT") \
    || { fail "F01: '$fs_ip' or $F01_PORT is not an address and port to look for"; return 0; }
  if [ "$fs_packets" -gt 0 ]; then pass "F01: the capture holds $fs_packets TCP packets to the node ($fs_ip:$F01_PORT)"
  else fail "F01: the capture holds no TCP packet to the node ($fs_ip:$F01_PORT): the traffic of the flow was not captured"; return 0; fi
  F01_PCAP="$F01_DIR/capture.pcap"
}
