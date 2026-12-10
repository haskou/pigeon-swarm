# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F08b: a new device recovers the account state and the history markers
# from the seed. The Docker steps; the assertions are in assertions.sh. Sourced by
# red.sh of this directory (after the F01 files and e2e/flows/_m2_common/
# {contract,topology}.sh); it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`,
# `F01_TMP` and the functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): alice is created through pub1 and
# is device 1 (profile alice.db); her recovered device is device 2 (alice2.db),
# recovered through pub2. pub3 is the node that holds no DeviceList of alice.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `publish-state`, `restore-state` and `request-history`.
#   S2 the M2 topology starts; alice is created through pub1.
#   S3 A1 device 1 publishes the account state and F08B_MARKERS markers.
#   S4 A2 the seed is recovered on a second profile through pub2 (the list-first
#      recovery order), then the state and the markers are restored.
#   S5 A3 the logs and the status files of the nodes hold no marker and no seed.
#   S6 device 1 revokes device 2. A4 the revoked device asks pub1 for the history
#      objects and is refused; the active device gets them. A5 the revoked device
#      offers the older list it holds to pub3, which held none, and is refused.
#   S7 the canary scan.
# S2 to S7 have never run (red.sh header): the owning change may rewrite them.

F08B_MARKERS=3
F08B_REVOKED_DEVICE=2
F08B_SHARE_VOLUME="$F01_PREFIX-share"
F08B_PASSWORD=""
F08B_MARKER=""
F08B_FORMS=""

# shellcheck source=assertions.sh
. e2e/flows/_f08b_recover_account_state/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f08b_cli <run> <profile file> <standard input after the password> <command> [argument]...:
# one run of the CLI on a profile; the password is the first line of standard
# input. Leaves stdout and stderr in $F01_DIR/<run> and sets F01_RC.
f08b_cli() {
  fc_run=$1; fc_profile=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F08B_PASSWORD" "$fc_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F08B_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_profile" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F08b: could not remove $F01_CLI"
}

# f08b_node_text: what a node can show to an operator: the logs and the status file of every node.
f08b_node_text() {
  for fn_short in $(m2_node_names); do
    docker logs "$(m2_container "$fn_short")" 2>&1 || true
    m2_node_status "$fn_short"
  done
}

# f08b_marker_lines: the plaintext of every marker, one per line.
f08b_marker_lines() {
  fm_n=0
  while [ "$fm_n" -lt "$F08B_MARKERS" ]; do
    fm_n=$((fm_n + 1))
    echo "$F08B_MARKER-$fm_n"
  done
}

# f08b_run: the surface checks, the topology, A1 to A5, the scan.
f08b_run() {
  f01_enabled || return 0
  F08B_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F08B_PASSWORD
  F08B_MARKER="HISTORY-MARKER-$(f01_random 'A-Za-z0-9' 24)"
  # S1: the surfaces come first. All of them are missing today.
  m2_assert_cli_has F08b publish-state "the CLI has no 'publish-state' command yet: a device cannot publish its account state and history markers"
  m2_assert_cli_has F08b restore-state "the CLI has no 'restore-state' command yet: a new device cannot restore the account state and the markers"
  m2_assert_cli_has F08b request-history "the CLI has no 'request-history' command yet: nothing can ask a node for the history objects of an account"
  # S2
  m2_topology_up
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1)
  m2_volume_create F08b "$F08B_SHARE_VOLUME"
  f01_create "$F01_DIR/run-create-alice" "$F01_SERVED_HEX" alice.db
  fr_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F08b A1 "the output of create-identity of alice holds no single seed grid"
  F08B_FORMS="$fr_forms
"
  fr_seed=$(f01_checked_seed "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F08b A2 "no seed to recover a device with"
  # S3
  f08b_cli run-publish alice.db "$(f08b_marker_lines)
" publish-state --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX"
  fr_published=$(cat "$F01_DIR/run-publish/stdout")
  if f08b_a1_ok "$fr_published" "$F08B_MARKERS"; then pass "F08b A1: device 1 published the account state and $F08B_MARKERS markers"
  else m2_red F08b A1 "device 1 did not publish the account state and $F08B_MARKERS markers (exit $F01_RC, answer: $(m2_flat "$fr_published"))"; fi
  # S4
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub2)
  f01_recover "$F01_DIR/run-recover" alice2.db "$fr_seed"
  fr_recover_rc=$F01_RC
  f08b_cli run-restore alice2.db "" restore-state --node "$(m2_addr pub2)" --network "$F01_SERVED_HEX"
  if f08b_a2_ok "$fr_published" "$(cat "$F01_DIR/run-restore/stdout")" "$(cat "$F01_DIR/run-restore/stderr")" "$F08B_MARKERS" "$fr_recover_rc"; then pass "F08b A2: the new device restored the account state and every marker, its list first"
  else m2_red F08b A2 "the new device did not restore the account state and every marker with its list in first (recover exit $fr_recover_rc, restore: $(m2_flat "$(cat "$F01_DIR/run-restore/stdout")"))"; fi
  # S5
  fr_secrets="$(f08b_marker_lines)
$(printf '%s' "$F08B_FORMS" | sed '/^$/d')"
  if f08b_a3_ok "$(f08b_node_text)" "$fr_secrets"; then pass "F08b A3: no marker and no seed in the logs or the status files of the nodes"
  else m2_red F08b A3 "a marker or a seed is in the logs or the status files of a node"; fi
  # S6
  f08b_cli run-revoke alice.db "" revoke-device --node "$(m2_addr pub1)" --device "$F08B_REVOKED_DEVICE"
  if [ "$F01_RC" -ne 0 ]; then m2_red F08b A4 "device 1 could not revoke device $F08B_REVOKED_DEVICE (exit $F01_RC)"; fi
  f08b_cli run-history-revoked alice2.db "" request-history --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX"
  f08b_cli run-history-active alice.db "" request-history --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX"
  if f08b_a4_ok "$(cat "$F01_DIR/run-history-revoked/stdout")" "$(cat "$F01_DIR/run-history-active/stdout")" "$F08B_MARKERS"; then pass "F08b A4: the revoked device was refused with DENIED and the active device got the objects"
  else m2_red F08b A4 "the revoked device was not refused with the one answer DENIED, or the active device did not get the objects (revoked: $(m2_flat "$(cat "$F01_DIR/run-history-revoked/stdout")"), exit $F01_RC)"; fi
  fr_status_before=$(m2_node_status pub3)
  f08b_cli run-history-stale alice2.db "" request-history --node "$(m2_addr pub3)" --network "$F01_SERVED_HEX" --offer-held-list
  if f08b_a5_ok "$(cat "$F01_DIR/run-history-stale/stdout")" "$fr_status_before"; then pass "F08b A5: the older list offered to a node that held none was refused with DENIED"
  else m2_red F08b A5 "the older list offered to pub3 was not refused with the one answer DENIED (answer: $(m2_flat "$(cat "$F01_DIR/run-history-stale/stdout")"), status before: $(m2_flat "$fr_status_before"))"; fi
  # S7
  f08b_scan
}

# f08b_cleanup_extra: removes what F08b added to the topology, only what this run created.
f08b_cleanup_extra() {
  m2_cleanup_owned F08b "" "$F08B_SHARE_VOLUME"
}

# f08b_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f08b_scan() {
  m2_scan F08b "$(m2_containers)" "$F08B_FORMS" "" "" "$F08B_PASSWORD" "$F08B_MARKER"
}
