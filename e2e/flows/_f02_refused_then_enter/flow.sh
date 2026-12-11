# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F02: a node that does not allow new identities refuses the first
# IdentityDoc with a typed refusal; the identity is created on another node of
# the same network; then the client enters the first node, which serves it. The
# Docker steps; the assertions are in assertions.sh. Sourced by red.sh of this
# directory (after the F01 files and e2e/flows/_m2_common/{contract,topology}.sh);
# it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`, `F01_TMP` and the
# functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): priv1 is the first node: it runs
# with no `--allow-new-identities` (the owner switch is off, the default of the
# node), so it refuses every first IdentityDoc. pub1 is the other node of the
# network "public", which takes new identities. The commands all exist today
# (create-identity and recover of pigeon-cli), so there is no surface check: the
# run goes straight to the assertions.
#
# Steps:
#   S1 the M2 topology starts.
#   S2 A1 create-identity of the client against priv1 is refused with the typed
#      refusal (RegistrationClosed).
#   S3 A2 create-identity against pub1 succeeds and prints the account id.
#   S4 A3 recover of the same seed against priv1 (the client enters the first
#      node): it finds the account there and prints the same account id. Today
#      priv1 holds no record of the identity, so this is the first red point.
#   S5 the canary scan.
# S5 has never run (red.sh header): the owning change may rewrite it.

F02_PASSWORD=""
F02_FORMS=""

# shellcheck source=assertions.sh
. e2e/flows/_f02_refused_then_enter/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f02_note_forms <create-identity run directory>: keeps every form of the seed the run showed, for the scan.
f02_note_forms() {
  fnf_forms=$(f01_seed_forms "$(cat "$1/stdout")") || return 1
  F02_FORMS="$F02_FORMS$fnf_forms
"
}

# f02_run: the topology, A1 to A3, the scan.
f02_run() {
  f01_enabled || return 0
  F02_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F02_PASSWORD
  m2_topology_up
  # S2: the first node refuses.
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr priv1) || m2_red F02 A1 "priv1 printed no dialable address"
  f01_create "$F01_DIR/run-refused" "$F01_SERVED_HEX" refused.db
  f02_note_forms "$F01_DIR/run-refused" || log "F02: the refused run showed no complete seed grid (it may have stopped before)"
  fr_stderr=$(cat "$F01_DIR/run-refused/stderr")
  if f02_a1_ok "$F01_RC" "$fr_stderr"; then pass "F02 A1: the node with the owner switch off refused the first IdentityDoc with RegistrationClosed"
  else m2_red F02 A1 "the node that does not allow new identities did not end the creation with the typed refusal RegistrationClosed (exit $F01_RC, stderr: $(m2_flat_tail "$fr_stderr"))"; fi
  # S3: another node of the same network takes the identity.
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1) || m2_red F02 A2 "pub1 printed no dialable address"
  f01_create "$F01_DIR/run-created" "$F01_SERVED_HEX" alice.db
  f02_note_forms "$F01_DIR/run-created" || m2_red F02 A2 "the output of create-identity on pub1 holds no single seed grid"
  if f02_a2_ok "$F01_RC" "$(cat "$F01_DIR/run-created/stdout")"; then pass "F02 A2: the identity was created on pub1"
  else m2_red F02 A2 "create-identity on pub1 did not exit 0 with an account id (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-created/stderr")"))"; fi
  fe_account=$(f01_account_id "$(cat "$F01_DIR/run-created/stdout")")
  fe_seed=$(f01_checked_seed "$(cat "$F01_DIR/run-created/stdout")") || m2_red F02 A3 "no seed to enter the first node with"
  # S4: the client enters the first node.
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr priv1) || m2_red F02 A3 "priv1 printed no dialable address"
  f01_recover "$F01_DIR/run-enter" entered.db "$fe_seed"
  if f02_a3_ok "$F01_RC" "$(cat "$F01_DIR/run-enter/stdout")" "$(cat "$F01_DIR/run-enter/stderr")" "$fe_account"; then
    pass "F02 A3: the first node served the identity: the client entered it"
  else
    m2_red F02 A3 "the client could not enter the first node: its recovery did not find the identity there (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-enter/stderr")"))"
  fi
  # S5
  f02_scan
}

# f02_cleanup_extra: F02 adds nothing to the topology.
f02_cleanup_extra() {
  return 0
}

# f02_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f02_scan() {
  m2_scan F02 "$(m2_containers)" "$F02_FORMS" "" "" "$F02_PASSWORD"
}
