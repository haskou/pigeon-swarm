# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F08a, identity part (e2e/flows.yaml): a new device recovers
# an existing account from its seed, driven through the real `pigeon-cli recover`
# in a container against a real `pigeon-node` container.
#
# Sourced by solo.sh of this directory and by e2e/harness/run.sh (after F01, with
# f08_use_prefix); it needs `log`, `pass`, `fail`, `die`,
# `ART`, `ROOT`, the functions of e2e/harness/canary.sh and of F01 (parse.sh,
# flow.sh: the node, the images, the capture sidecar, `create-identity` driven
# like a user, the `send` probe, the collection of the profile volume). F01's
# functions name every container, volume and network after E2E_F01_PREFIX, which
# solo.sh sets to the F08a prefix (E2E_F08_PREFIX, default pigeon-f08), so the two
# flows cannot collide. This file holds what F08a adds; the checks are in
# assertions.sh and the canary scan in scan.sh.
#
# What happens:
#   1. A node starts that takes new identities for the network "public". The CLI
#      creates the account (device 1) with `create-identity`; the flow plays the
#      user, as in F01, and keeps the seed and the account id.
#   2. A seed with a typo (the last character swapped) is typed into `recover`: it
#      derives another account, which the node does not hold. Pass: exit non-zero,
#      the refusal says the node holds no identity for the seed, no account is
#      shown, nothing is printed on standard output and the profile volume holds
#      no file of that profile.
#   3. `recover` with the seed brings the account to a second profile. Pass: exit
#      0, the account id and `device-id 2` on standard output, the account shown
#      on standard error (`Account found on the node: <id>`) before the line that
#      says the device was listed, a second recovery on the same path refused,
#      and `send` opens the profile with the password alone.
#   4. `recover --finish` and `recover --give-up` on that confirmed profile are
#      refused and keep it.
#   5. A recovery that stops after its DeviceList was kept, with another device
#      having taken its id: recovery A looks the account up and is frozen
#      (`docker pause`) right after it showed it; recovery B of the same account
#      runs to the end and lists a device under the id A chose; A is let go, makes
#      its profile, keeps its list, and the node answers STALE; the list it then
#      fetches holds B's key under A's id, so A stops (ADR 0025 A9, 2.8.4) and its
#      profile is left unconfirmed. Pass: the message names the file, the reason
#      (the key cannot stay listed) and both ways out; `send` and a plain `recover`
#      on the path are refused and name them too; `--finish` with a wrong password
#      is refused; `--finish` with the right one removes the profile, exits 1 and
#      says the device was not recovered; a plain `recover` then works on that path.
#   5b. The same stop, settled with `--give-up`: the key is revoked and the profile
#      is removed (no file left on the volume), and a plain `recover` on that path
#      works again.
#   6. The traffic of every step is captured, and the canary scan looks for the
#      seed, the seed with the typo and the password in the node's disk and logs,
#      the CLI's standard output and error, the profile files and the capture, after
#      a control that finds planted copies. Unlike F01 the seed is on the standard
#      output of no run but the creation (which shows it by design).
#
# Not covered here, and where it is: a node that holds the identity but no device
# list (no command makes one; crates/libp2p-client/tests/it/recovery.rs and
# crates/cli/src/commands.rs `a_node_that_holds_the_identity_but_no_device_list_...`),
# and a terminal that cannot be read without echo (a Windows console; unit test
# `profile::tests` of the CLI).

# How many times a displaced recovery is tried before the flow gives up (see
# f08_make_unconfirmed).
F08_TRIES=3
# The container of the recovery that is frozen while another one runs.
F08_LATE="$F01_PREFIX-late"
# The runs whose standard output and error the scan reads: names of directories
# under $F01_DIR, separated by spaces, with a space at both ends.
F08_RUNS=" "
# The account id of the first device, the profile of the last displaced recovery
# (empty when none was left) and the directory of that run, and the exit code of
# the rival recovery that displaced it.
F08_ACCOUNT=""
F08_PROFILE=""
F08_TRY_DIR=""
F08_RIVAL_RC=0
# The seed with a typo, for the scan.
F08_TYPO_SEED=""

# shellcheck source=assertions.sh
. e2e/flows/f08a_recover_identity/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh
# shellcheck source=scan.sh
. e2e/flows/f08a_recover_identity/scan.sh

# f08_note_run <name>: the scan reads this run's standard output and error.
f08_note_run() {
  F08_RUNS="$F08_RUNS$1 "
}

# f08_set_names <prefix>: names every container, volume and network after the
# prefix, as F01's flow.sh does at the top of its file. Only the names change, so
# it is safe in a subshell that merely counts leftovers (f08_leftover_count).
# shellcheck disable=SC2034 # the F01 functions read these names (F01's flow.sh, setup.sh, scan.sh)
f08_set_names() {
  F01_PREFIX=$1
  F01_NETWORK="$F01_PREFIX-net"
  F01_VOLUME="$F01_PREFIX-data"
  F01_NODE="$F01_PREFIX-node"
  F01_CLI="$F01_PREFIX-cli"
  F01_PROFILE_VOLUME="$F01_PREFIX-profile"
  F01_COLLECT="$F01_PREFIX-collect"
  F01_CAPTURE="$F01_PREFIX-capture"
  F01_CAPTURE_VOLUME="$F01_PREFIX-capture-data"
  F01_PCAPREAD="$F01_PREFIX-pcapread"
  F08_LATE="$F01_PREFIX-late"
}

# f08_use_prefix <prefix>: for a process that already ran another flow built on
# F01's functions (e2e/harness/run.sh): points them at the F08a prefix and clears
# the state of the earlier run. Refuses (returns 1) while the earlier run still
# owns resources, so none is ever forgotten; the caller cleans up first.
# shellcheck disable=SC2034 # the F01 functions read this state (F01's flow.sh, setup.sh, scan.sh)
f08_use_prefix() {
  if [ "$F01_OWNED" != " " ]; then
    log "F08: the earlier flow still owns resources ($F01_OWNED), not switching to prefix $1"
    return 1
  fi
  if [ -n "$F01_TMP" ]; then rm -rf "$F01_TMP"; fi
  f08_set_names "$1"
  F01_TMP=""
  F01_PASSWORD=""
  F01_ACCOUNT_ONE=""
  F01_PCAP=""
  F01_SEED_ONE=""
  F01_SEED_TWO=""
  F01_DIR=""
  F01_RC=0
  F08_RUNS=" "
  F08_ACCOUNT=""
  F08_PROFILE=""
  F08_TRY_DIR=""
  F08_RIVAL_RC=0
  F08_TYPO_SEED=""
}

# f08_leftover_count: how many of the names of the current prefix still exist,
# F01's count plus the frozen recovery's container. A failing docker call returns 2.
f08_leftover_count() {
  fl8_count=$(f01_leftover_count) || return 2
  fl8_names=$(docker ps -a --format '{{.Names}}') || return 2
  if f01_listed "$fl8_names" "$F08_LATE"; then fl8_count=$((fl8_count + 1)); fi
  printf '%s\n' "$fl8_count"
}

# f08_remove_late: removes the container of the frozen recovery when a stop of the
# flow left it behind (the exit trap calls it); `rm -f` removes a paused container.
# Only a container of this run's prefix is looked for, by its exact name.
f08_remove_late() {
  rl8_names=$(docker ps -a --format '{{.Names}}') || { log "F08 cleanup: cannot list containers (reason above)"; return 0; }
  if f01_listed "$rl8_names" "$F08_LATE"; then
    docker rm -f -v "$F08_LATE" >/dev/null || log "F08 cleanup: could not remove container $F08_LATE"
  fi
}

# f08_recover <name> <password> <seed> <profile file> [flag]...: one run of
# `recover` of the profile volume, with the password and the seed as two lines of
# standard input and the flags as they are. Leaves stdout and stderr in
# $F01_DIR/<name> and sets F01_RC.
f08_recover() {
  fr8_name=$1; fr8_password=$2; fr8_seed=$3; fr8_profile=$4; shift 4
  mkdir -p "$F01_DIR/$fr8_name"
  f08_note_run "$fr8_name"
  F01_RC=0
  printf '%s\n%s\n' "$fr8_password" "$fr8_seed" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true \
      -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
      recover --profile "/profile/$fr8_profile" --node "$F01_ADDR" --one-time-prekeys 5 "$@" \
      >"$F01_DIR/$fr8_name/stdout" 2>"$F01_DIR/$fr8_name/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F08: could not remove $F01_CLI"
}

# f08_probe <name> <profile file> <standard input>: the F01 probe (`send` on the
# profile, aimed at a card that does not exist) with its output kept under
# $F01_DIR/<name>. Sets F01_RC.
f08_probe() {
  f01_probe "$F01_DIR/$1" "$2" "$3"
  f08_note_run "$1"
}

# f08_collect <name>: copies the profile volume to $F01_DIR/<name>; a failure is a
# failed check. Returns 1 when the copy failed.
f08_collect() {
  mkdir -p "$F01_DIR/$1"
  if f01_collect_profiles "$F01_DIR/$1"; then return 0; fi
  fail "F08: cannot collect the profile volume ($1)"
  return 1
}

# f08_displaced_recovery <name> <profile file>: recovery A of the account, ended
# by another device that takes its id (see step 5 above). A is the container
# $F08_LATE, frozen while recovery B (<name>-rival, its own profile) runs. Leaves
# stdout and stderr of A in $F01_DIR/<name> and sets F01_RC to the exit code of A;
# the exit code of B is in F08_RIVAL_RC. Standard input of A is a fifo, so the
# password and the seed never reach a file.
f08_displaced_recovery() {
  fd8_name=$1; fd8_profile=$2
  fd8_dir="$F01_DIR/$fd8_name"
  mkdir -p "$fd8_dir"
  f08_note_run "$fd8_name"
  : >"$fd8_dir/stderr"
  mkfifo "$fd8_dir/stdin" || die "F08: cannot make a fifo in $fd8_dir (reason above)"
  docker run -i --name "$F08_LATE" --network "$F01_NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 128 --memory "$F01_CLI_MEMORY" -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true \
    -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
    recover --profile "/profile/$fd8_profile" --node "$F01_ADDR" --one-time-prekeys 5 \
    <"$fd8_dir/stdin" >"$fd8_dir/stdout" 2>"$fd8_dir/stderr" &
  fd8_pid=$!
  exec 3>"$fd8_dir/stdin"
  printf '%s\n%s\n' "$F01_PASSWORD" "$F01_SEED_ONE" >&3
  exec 3>&-
  # The account line is printed once the node served the account's records, so A
  # has read the list that B is about to change, and has not sent anything yet: it
  # makes its profile first (Argon2id, about 0.7 s), so A is frozen at once. A
  # that was too quick ends before the freeze: the caller tries again.
  f08_wait_for_account "$fd8_dir/stderr" \
    || { docker rm -f -v "$F08_LATE" >/dev/null; die "F08: recovery A never showed the account ($fd8_dir/stderr)"; }
  F08_RIVAL_RC=0
  if docker pause "$F08_LATE" >"$fd8_dir/pause.log" 2>&1; then
    f08_recover "$fd8_name-rival" "$F01_PASSWORD" "$F01_SEED_ONE" "$fd8_name-rival.db"
    F08_RIVAL_RC=$F01_RC
    docker unpause "$F08_LATE" >"$fd8_dir/unpause.log" 2>&1 \
      || { cat "$fd8_dir/unpause.log" >&2; die "F08: cannot unpause recovery A"; }
  else
    log "F08: recovery A ended before it could be frozen ($fd8_dir/pause.log)"
  fi
  F01_RC=0
  wait "$fd8_pid" || F01_RC=$?
  rm -f "$fd8_dir/stdin"
  docker rm -f -v "$F08_LATE" >/dev/null || log "F08: could not remove $F08_LATE"
}

# f08_account_shown <stderr file>: the CLI has shown the account.
f08_account_shown() {
  grep -q -F 'Account found on the node' "$1"
}

# f08_wait_for_account <stderr file>: waits, polling every 50 ms, up to two
# minutes, until the CLI has shown the account. Exit 1 on timeout.
f08_wait_for_account() {
  wa8_n=0
  until f08_account_shown "$1"; do
    if [ "$wa8_n" -ge 2400 ]; then return 1; fi
    sleep 0.05
    wa8_n=$((wa8_n + 1))
  done
}

# f08_make_unconfirmed <name>: a displaced recovery (step 5) that left an
# unconfirmed profile, tried up to F08_TRIES times (a try that was quicker than
# the freeze made a confirmed profile and no harm). Sets F08_PROFILE to the profile
# file and F08_TRY_DIR to the directory of the run, or leaves F08_PROFILE empty
# after a failed check.
f08_make_unconfirmed() {
  fm8_name=$1
  F08_PROFILE=""
  F08_TRY_DIR=""
  fm8_try=1
  while [ "$fm8_try" -le "$F08_TRIES" ]; do
    fm8_run="$fm8_name-try$fm8_try"
    f08_displaced_recovery "$fm8_run" "$fm8_run.db"
    if [ "$F08_RIVAL_RC" -ne 0 ]; then
      fail "F08: the rival recovery of '$fm8_run' failed (exit $F08_RIVAL_RC, $F01_DIR/$fm8_run-rival/stderr)"
      return 0
    fi
    if [ "$F01_RC" -ne 0 ]; then
      if ck_kept_profile_refusal_ok "$(cat "$F01_DIR/$fm8_run/stderr")"; then
        pass "F08: a recovery whose id another device took ends with its profile kept and the refusal printed ($fm8_run)"
        F08_PROFILE="$fm8_run.db"
        F08_TRY_DIR="$F01_DIR/$fm8_run"
        return 0
      fi
    fi
    log "F08: try $fm8_try of '$fm8_name' left no unconfirmed profile (exit $F01_RC, $F01_DIR/$fm8_run/stderr)"
    fm8_try=$((fm8_try + 1))
  done
  fail "F08: no displaced recovery left an unconfirmed profile in $F08_TRIES tries ($fm8_name)"
  return 0
}

# f08_run: steps 1-5b, then collects what the scan reads.
f08_run() {
  f01_enabled || return 0
  F01_DIR="$ART/f08"
  mkdir "$F01_DIR" || die "F08: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f08.XXXXXX") || die "F08: mktemp failed (reason above)"
  F01_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  fr8_names=$(docker ps -a --format '{{.Names}}') || die "F08: cannot list containers (reason above)"
  if f01_listed "$fr8_names" "$F08_LATE"; then die "F08: the container $F08_LATE exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F08_PREFIX)"; fi
  f01_start_node

  f01_create "$F01_DIR/run-create" "$F01_SERVED_HEX" account.db
  f08_check_created "$F01_DIR/run-create"
  if [ -z "$F01_SEED_ONE" ] || [ -z "$F08_ACCOUNT" ]; then
    fail "F08: the account of step 1 is missing, the recoveries cannot run"
    return 0
  fi
  F08_TYPO_SEED=$(f08_typo_seed "$F01_SEED_ONE") || die "F08: cannot make a seed with a typo"

  f08_check_typo
  f08_check_recovered
  f08_check_confirmed_refuses_settling

  f08_make_unconfirmed finish
  f08_check_finish
  f08_make_unconfirmed giveup
  f08_check_give_up

  f01_stop_capture
  mkdir -p "$F01_DIR/disk"
  if f08_collect disk/profile; then f08_check_profiles "$F01_DIR/disk/profile"; fi
  docker logs "$F01_NODE" >"$F01_DIR/node.stdout" 2>"$F01_DIR/node.stderr" \
    || { cat "$F01_DIR/node.stderr" >&2; fail "F08: docker logs of the node failed"; }
  # After every step and before f01_cleanup removes the node.
  check_node_listen "F08a node" "$F01_NODE" "$F01_DIR/listen" real
  docker cp "$F01_NODE:/data" "$F01_DIR/disk/node" >"$F01_DIR/cp-node.log" 2>&1 \
    || { cat "$F01_DIR/cp-node.log" >&2; fail "F08: cannot copy /data of the node"; }
}
