# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F03: a client that enters another node of the same network sees the same
# state: the same IdentityDoc, DeviceList, Profile and mailbox contents. The
# Docker steps; the assertions are in assertions.sh. Sourced by red.sh of this
# directory (after the F01 files and e2e/flows/_m2_common/{contract,topology}.sh);
# it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`, `F01_TMP` and the
# functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): pub1 and pub2 are two nodes of
# the network "public". alice is created through pub1 and gets a message from
# bob there; the client of alice never uses pub2 before the flow reads it.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `fetch-records` (surface check).
#   S2 the M2 topology starts.
#   S3 A1 alice and bob are created through pub1, alice registers her inbox and
#      writes her card, bob sends a message to it.
#   S4 A2 `fetch-records` of alice through pub1 and through pub2 are
#      byte-identical; A3 `receive` of alice through pub2 returns the message.
#   S5 the canary scan.
# S2 to S5 have never run (red.sh header): the owning change may rewrite them.

F03_SHARE_VOLUME="$F01_PREFIX-share"
F03_PASSWORD=""
F03_MESSAGE=""
F03_FORMS=""

# shellcheck source=assertions.sh
. e2e/flows/_f03_same_state/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f03_cli <run> <who> <standard input after the password> <command> [argument]...:
# one run of the CLI on the profile of <who> with the share volume (the cards);
# the password is the first line of standard input. Leaves stdout and stderr in
# $F01_DIR/<run> and sets F01_RC.
f03_cli() {
  fc_run=$1; fc_who=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F03_PASSWORD" "$fc_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F03_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_who.db" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F03: could not remove $F01_CLI"
}

# f03_account <who> <node address>: create-identity of <who> on the node, in the public network; keeps the seed forms.
f03_account() {
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$2
  f01_create "$F01_DIR/run-create-$1" "$F01_SERVED_HEX" "$1.db"
  fa_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-$1/stdout")") || m2_red F03 A1 "the output of create-identity of $1 holds no single seed grid"
  F03_FORMS="$F03_FORMS$fa_forms
"
}

# f03_run: the surface check, the topology, A1 to A3, the scan.
f03_run() {
  f01_enabled || return 0
  F03_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F03_PASSWORD
  F03_MESSAGE="STATE-MSG-$(f01_random 'A-Za-z0-9' 24)"
  # S1: the surface comes first. It is missing today: no command reads what a node holds of an identity.
  m2_assert_cli_has F03 fetch-records "the CLI has no 'fetch-records' command yet: nothing can show the records a node serves for an account"
  # S2
  m2_topology_up
  pub1=$(m2_addr pub1) || m2_red F03 A1 "pub1 printed no dialable address"
  pub2=$(m2_addr pub2) || m2_red F03 A2 "pub2 printed no dialable address"
  m2_volume_create F03 "$F03_SHARE_VOLUME"
  # S3
  f03_account alice "$pub1"
  fa_create_rc=$F01_RC
  fa_create_out=$(cat "$F01_DIR/run-create-alice/stdout")
  f03_account bob "$pub1"
  f03_cli run-card alice "" receive --node "$pub1" --network "$F01_SERVED_HEX" --card-out /share/alice.card --timeout-secs 3
  f03_cli run-send bob "$F03_MESSAGE" send --node "$pub1" --network "$F01_SERVED_HEX" --to /share/alice.card
  if f03_a1_ok "$fa_create_rc" "$fa_create_out" "$F01_RC"; then pass "F03 A1: alice was created through pub1 and bob put a message in her mailbox"
  else m2_red F03 A1 "alice was not created through pub1 or the message was not put in her mailbox (send exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-send/stderr")"))"; fi
  # S4
  f03_cli run-fetch-1 alice "" fetch-records --node "$pub1" --network "$F01_SERVED_HEX"
  f03_cli run-fetch-2 alice "" fetch-records --node "$pub2" --network "$F01_SERVED_HEX"
  if f03_a2_ok "$(cat "$F01_DIR/run-fetch-1/stdout")" "$(cat "$F01_DIR/run-fetch-2/stdout")"; then pass "F03 A2: the IdentityDoc, DeviceList and Profile through pub2 are byte-identical to those through pub1"
  else m2_red F03 A2 "the records fetched through pub2 are not the byte-identical IdentityDoc, DeviceList and Profile of pub1 (pub2: $(m2_flat "$(cat "$F01_DIR/run-fetch-2/stdout")"))"; fi
  f03_cli run-receive-2 alice "$F03_MESSAGE" receive --node "$pub2" --network "$F01_SERVED_HEX" --card-out /share/alice2.card --expect-stdin --timeout-secs 30
  if f03_a3_ok "$F01_RC" "$(cat "$F01_DIR/run-receive-2/stdout")"; then pass "F03 A3: receive through pub2 returned the same message"
  else m2_red F03 A3 "receive through pub2 did not return the message put in the mailbox through pub1 (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-receive-2/stderr")"))"; fi
  # S5
  f03_scan
}

# f03_cleanup_extra: removes what F03 added to the topology, only what this run created.
f03_cleanup_extra() {
  m2_cleanup_owned F03 "" "$F03_SHARE_VOLUME"
}

# f03_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f03_scan() {
  m2_scan F03 "$(m2_containers)" "$F03_FORMS" "" "" "$F03_PASSWORD" "$F03_MESSAGE"
}
