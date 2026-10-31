# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F01 (docs/flows.yaml, PS-022): create an identity on a node that allows
# it. A real `pigeon-node` container that takes new identities, and the real
# `pigeon-cli create-identity` in another container on the same network.
#
# Sourced by run.sh of this directory (and usable from e2e/harness/run.sh); it
# needs `log`, `pass`, `fail`, `die`, `ART` and the functions of
# e2e/harness/canary.sh. The pure parsers are in parse.sh (docker-free
# selftest.sh). The flow owns its own network, volumes and containers, all
# named with the prefix pigeon-f01, and removes only those.
#
# What happens:
#   1. A node starts that allows new identities for the network "public" and
#      no other.
#   2. The CLI runs create-identity for "public", with a profile on its own
#      volume (PS-411). The flow plays the user: it types a random password
#      (the first line of standard input), reads the seed grid and the
#      question, types the asked group back, and the CLI creates the profile,
#      then publishes the IdentityDoc, the DeviceList, the device bundle and
#      100 one-time prekeys, and reads the two records back from the node.
#      Pass: exit 0, one grid on standard output, an account id, 100 prekeys
#      stored, the same account id in the log.
#   3. A second run asks for a network the node does not serve, with another
#      profile. Pass: exit non-zero and the refusal names NetworkNotListed.
#   4. The profile opens with the password alone (PS-698, PS-826): `send` on
#      the first profile with the password and no seed reaches the card; a
#      wrong password is refused before the card; a second line that looks like
#      the seed of another account is message bytes, not a seed; a path without
#      a profile is refused and nothing is created.
#   4b. `recover` brings the first account to a second profile from its seed
#      (the one command that reads a seed): the account id is the first run's,
#      the device id is 2, a second recovery on the same path is refused, and
#      `send` on the recovered profile opens with the password alone.
#   5. The canary scan: the seeds of both runs and the password are in none of
#      the node's disk, the node's logs, the CLI's standard error and the
#      profile files (the seed is on the CLI's standard output by design), and
#      the password is not on its standard output either, after a control that
#      finds planted copies in the logs, the disk and a copy of the profile.

F01_PREFIX=pigeon-f01
F01_NETWORK="$F01_PREFIX-net"
F01_VOLUME="$F01_PREFIX-data"
F01_NODE="$F01_PREFIX-node"
F01_CLI="$F01_PREFIX-cli"
F01_PROFILE_VOLUME="$F01_PREFIX-profile"
F01_COLLECT="$F01_PREFIX-collect"
F01_NODE_IMAGE="${E2E_IMAGE:-pigeon-node:e2e}"
F01_CLI_IMAGE="${E2E_CLI_IMAGE:-pigeon-cli:e2e}"
F01_PORT=4001
# The network ids as text: the node serves "public"; the second run asks for
# "elsewhere", which it does not.
F01_SERVED_HEX=7075626c6963
F01_OTHER_HEX=656c73657768657265
# The profile password takes 256 MiB of Argon2 memory (ADR 0002), so the CLI
# container gets more than the 256m the node runs in.
F01_CLI_MEMORY=768m
F01_PASSWORD=""
# The account id of the first run, for the recovery to be compared with.
F01_ACCOUNT_ONE=""
# A card path that does not exist: a `send` that reaches it has passed the
# profile and the account check.
F01_MISSING_CARD=/nonexistent/f01.card
F01_TMP=""

# f01_random <character class> <length>: random characters from the operating
# system source; dies when the result is shorter than asked.
f01_random() {
  fr_out=$(LC_ALL=C tr -dc "$1" </dev/urandom | head -c "$2")
  [ "${#fr_out}" -eq "$2" ] || die "F01: could not draw $2 random characters"
  printf '%s' "$fr_out"
}

# f01_listed <names text> <name>: the exact name is one line of the listing.
f01_listed() {
  printf '%s\n' "$1" | grep -x -q -F -- "$2"
}

# f01_enabled: the flow needs the real node.
f01_enabled() {
  if [ "${MODE:-real}" != real ]; then
    log "flow F01 skipped: it needs the real node (E2E_NODE_MODE=real)"
    return 1
  fi
  return 0
}

# f01_wait_for <what> <seconds> <command>...: runs the command once a second
# until it succeeds. Exit 1 on timeout.
f01_wait_for() {
  fw_what=$1; fw_limit=$2; shift 2
  fw_n=0
  until "$@"; do
    if [ "$fw_n" -ge "$fw_limit" ]; then
      log "F01: timed out after ${fw_limit}s waiting for $fw_what"
      return 1
    fi
    sleep 1
    fw_n=$((fw_n + 1))
  done
}

f01_node_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$F01_NODE")" = healthy ]
}

f01_asked() {
  f01_asked_group "$(cat "$1/stderr")" >/dev/null
}

# f01_create <directory> <network hex> <profile file>: one run of
# create-identity, driven like a user would. The profile is <profile file> on
# the profile volume. Leaves stdout, stderr and the `docker logs` split in the
# directory; sets F01_RC to the exit code of the CLI (255 when it never asked).
f01_create() {
  fc_dir=$1; fc_network=$2; fc_profile=$3
  mkdir -p "$fc_dir"
  : >"$fc_dir/stderr"
  mkfifo "$fc_dir/stdin" || die "F01: cannot make a fifo in $fc_dir (reason above)"
  docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
    create-identity --profile "/profile/$fc_profile" --node "$F01_ADDR" --network "$fc_network" \
    <"$fc_dir/stdin" >"$fc_dir/stdout" 2>"$fc_dir/stderr" &
  fc_pid=$!
  # Opening the write end lets the container's standard input open.
  exec 3>"$fc_dir/stdin"
  # The password is the first line of standard input, before the seed exists.
  printf '%s\n' "$F01_PASSWORD" >&3
  F01_RC=255
  if f01_wait_for "the seed question of the CLI" 180 f01_asked "$fc_dir"; then
    fc_answer=$(f01_answer "$(cat "$fc_dir/stdout")" "$(cat "$fc_dir/stderr")") \
      || { exec 3>&-; kill "$fc_pid" || true; fail "F01: no seed group to answer with in $fc_dir"; wait "$fc_pid" || true; return 0; }
    printf '%s\n' "$fc_answer" >&3
  else
    kill "$fc_pid" || true
  fi
  exec 3>&-
  F01_RC=0
  wait "$fc_pid" || F01_RC=$?
  rm -f "$fc_dir/stdin"
  docker logs "$F01_CLI" >"$fc_dir/docker.stdout" 2>"$fc_dir/docker.stderr" \
    || { cat "$fc_dir/docker.stderr" >&2; fail "F01: docker logs of the CLI failed"; }
  docker rm -f "$F01_CLI" >/dev/null || log "F01: could not remove $F01_CLI"
}

# f01_probe <directory> <profile file> <standard input>: `send` on a profile of
# the profile volume, aimed at a card that does not exist, with <standard input>
# as it is (the password line, then the message). Leaves stdout and stderr in
# the directory and sets F01_RC. It never reaches a node: the run ends at the
# profile or at the missing card.
f01_probe() {
  fp_dir=$1; fp_profile=$2; fp_stdin=$3
  mkdir -p "$fp_dir"
  F01_RC=0
  printf '%s' "$fp_stdin" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
      send --profile "/profile/$fp_profile" --node "$F01_ADDR" --network 7075626c6963 --to "$F01_MISSING_CARD" \
      >"$fp_dir/stdout" 2>"$fp_dir/stderr" || F01_RC=$?
  docker rm -f "$F01_CLI" >/dev/null || log "F01: could not remove $F01_CLI"
}

# f01_recover <directory> <profile file> <seed>: `recover` of the first account
# onto a new profile of the profile volume, with the password and the seed on
# standard input. Leaves stdout and stderr in the directory and sets F01_RC.
f01_recover() {
  fr_dir=$1; fr_profile=$2; fr_seed=$3
  mkdir -p "$fr_dir"
  F01_RC=0
  printf '%s\n%s\n' "$F01_PASSWORD" "$fr_seed" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
      recover --profile "/profile/$fr_profile" --node "$F01_ADDR" --one-time-prekeys 5 \
      >"$fr_dir/stdout" 2>"$fr_dir/stderr" || F01_RC=$?
  docker rm -f "$F01_CLI" >/dev/null || log "F01: could not remove $F01_CLI"
}

# f01_collect_profiles <destination>: copies every file of the profile volume
# through a created (never started) container of the CLI image, which carries
# the same uid and mount point as the real CLI. Returns 1, with the docker
# message on stderr, when a docker call fails.
f01_collect_profiles() {
  fcp_dest=$1
  fcp_log="$F01_DIR/collect.log"
  docker create --name "$F01_COLLECT" -v "$F01_PROFILE_VOLUME:/profile:ro" "$F01_CLI_IMAGE" >"$fcp_log" 2>&1 \
    || { cat "$fcp_log" >&2; return 1; }
  fcp_rc=0
  docker cp "$F01_COLLECT:/profile/." "$fcp_dest" >>"$fcp_log" 2>&1 || fcp_rc=$?
  # -v: the image declares /share as a volume, which the created container
  # would leave behind as an anonymous one.
  docker rm -v "$F01_COLLECT" >>"$fcp_log" 2>&1 || fcp_rc=$?
  if [ "$fcp_rc" -ne 0 ]; then cat "$fcp_log" >&2; return 1; fi
  return 0
}

# f01_plant_profile_copy <source directory> <destination directory> <file name>
# <secret>: copies the collected profile files into <destination> and appends
# the secret to <file name>, so the canary scan of the copy must find it. The
# copy is checked with ck_profile_files_ok first, so a clean scan of it proves
# something. Returns 1, with the reason on stderr, when the copy is not a
# profile.
f01_plant_profile_copy() {
  fpc_src=$1; fpc_dest=$2; fpc_file=$3; fpc_secret=$4
  mkdir -p "$fpc_dest" || return 1
  cp -R "$fpc_src/." "$fpc_dest/" || return 1
  ck_profile_files_ok "$fpc_dest" "$fpc_file" || return 1
  printf '\n%s\n' "$fpc_secret" >>"$fpc_dest/$fpc_file"
}

# f01_start_node: the network, the volumes and the node; sets F01_ADDR.
f01_start_node() {
  docker network create --internal "$F01_NETWORK" >"$F01_DIR/network-create.log" 2>&1 \
    || { cat "$F01_DIR/network-create.log" >&2; die "F01: cannot create the network"; }
  docker volume create "$F01_VOLUME" >"$F01_DIR/volume-create.log" 2>&1 \
    || { cat "$F01_DIR/volume-create.log" >&2; die "F01: cannot create the volume"; }
  docker volume create "$F01_PROFILE_VOLUME" >"$F01_DIR/profile-volume-create.log" 2>&1 \
    || { cat "$F01_DIR/profile-volume-create.log" >&2; die "F01: cannot create the profile volume"; }
  docker run -d --name "$F01_NODE" --network "$F01_NETWORK" -v "$F01_VOLUME:/data" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 \
    -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" \
    "$F01_NODE_IMAGE" >"$F01_DIR/node-run.log" 2>&1 \
    || { cat "$F01_DIR/node-run.log" >&2; die "F01: cannot start the node"; }
  f01_wait_for "the node to be healthy" 90 f01_node_healthy || die "F01: the node never became healthy"
  docker logs "$F01_NODE" >"$F01_DIR/node-start.stdout" 2>"$F01_DIR/node-start.stderr" \
    || { cat "$F01_DIR/node-start.stderr" >&2; die "F01: docker logs of the node failed"; }
  F01_ADDR=$(node_listen_addr "$(cat "$F01_DIR/node-start.stdout")" "$F01_PORT") \
    || die "F01: the node printed no dialable LISTEN line"
  log "F01: node on $F01_ADDR"
}

# f01_check_created <directory>: the assertions of the successful run; sets
# F01_SEED.
f01_check_created() {
  cc_dir=$1
  cc_out=$(cat "$cc_dir/stdout")
  cc_err=$(cat "$cc_dir/stderr")
  if [ "$F01_RC" -eq 0 ]; then pass "F01: create-identity exited 0"
  else fail "F01: create-identity exited $F01_RC (stderr: $cc_dir/stderr)"; return 0; fi
  if F01_SEED=$(f01_seed "$cc_out"); then pass "F01: the seed was shown once, as 16 numbered groups"
  else fail "F01: standard output holds no single grid of 16 seed groups"; F01_SEED=""; fi
  if cc_id=$(f01_account_id "$cc_out"); then pass "F01: the CLI printed the account id"
  else fail "F01: standard output has no valid account-id line"; cc_id=""; fi
  F01_ACCOUNT_ONE=$cc_id
  if cc_count=$(f01_published_prekeys "$cc_err"); then
    if [ "$cc_count" -eq 100 ]; then pass "F01: the node stored 100 one-time prekeys"
    else fail "F01: the node stored $cc_count one-time prekeys, expected 100"; fi
  else fail "F01: the CLI log has no 'identity published and read back' line"; fi
  if [ -n "$cc_id" ]; then
    if [ "$(f01_logged_account "$cc_err")" = "$cc_id" ]; then pass "F01: the logged account id is the printed one"
    else fail "F01: the account id in the log differs from the printed one"; fi
  fi
}

# f01_check_refused <directory>: the second run is refused for its network.
f01_check_refused() {
  cr_dir=$1
  if [ "$F01_RC" -ne 0 ] && [ "$F01_RC" -ne 255 ]; then pass "F01: a network the node does not serve is refused (exit $F01_RC)"
  else fail "F01: the run for an unserved network exited $F01_RC, expected a refusal"; fi
  if grep -q 'NetworkNotListed' "$cr_dir/stderr"; then pass "F01: the refusal names NetworkNotListed"
  else fail "F01: the refusal does not name NetworkNotListed ($cr_dir/stderr)"; fi
  if f01_account_id "$(cat "$cr_dir/stdout")" >/dev/null; then fail "F01: a refused run still printed an account id"
  else pass "F01: a refused run prints no account id"; fi
}

# f01_reached_the_card <stderr file>: the run got past the profile to the
# missing card.
f01_reached_the_card() {
  [ "$F01_RC" -ne 0 ] && grep -q -F -- "$F01_MISSING_CARD" "$1"
}

# f01_check_password_only: the first profile opens with the password alone.
# Needs the second run's seed, shown as a line that must not be read as a seed.
f01_check_password_only() {
  if [ -z "$F01_SEED_TWO" ]; then
    fail "F01: a seed could not be read from standard output, the seed-line check cannot run"
    return 0
  fi
  f01_probe "$F01_DIR/probe-password-only" public.db "$F01_PASSWORD
message"
  if f01_reached_the_card "$F01_DIR/probe-password-only/stderr"; then
    pass "F01: send opens the profile with the password alone (no seed line) and reaches the card"
  else fail "F01: send with the password alone did not reach the card (exit $F01_RC, stderr: $F01_DIR/probe-password-only/stderr)"; fi

  f01_probe "$F01_DIR/probe-wrong-password" public.db "not the password
message"
  cb_err=$(cat "$F01_DIR/probe-wrong-password/stderr")
  if [ "$F01_RC" -ne 0 ] && printf '%s\n' "$cb_err" | grep -q 'password or the device key is wrong' \
    && ! printf '%s\n' "$cb_err" | grep -q -F -- "$F01_MISSING_CARD"; then
    pass "F01: a wrong password is refused before the card is read"
  else fail "F01: a wrong password was not refused at the profile (exit $F01_RC, stderr: $F01_DIR/probe-wrong-password/stderr)"; fi

  f01_probe "$F01_DIR/probe-extra-line" public.db "$F01_PASSWORD
$F01_SEED_TWO
message"
  cb_err=$(cat "$F01_DIR/probe-extra-line/stderr")
  if f01_reached_the_card "$F01_DIR/probe-extra-line/stderr" && ! printf '%s\n' "$cb_err" | grep -q 'another account'; then
    pass "F01: a line shaped like another account's seed is message bytes, not a seed (the run reaches the card)"
  else fail "F01: a seed-shaped second line changed the run (exit $F01_RC, stderr: $F01_DIR/probe-extra-line/stderr)"; fi

  f01_probe "$F01_DIR/probe-absent" absent.db "$F01_PASSWORD
message"
  cb_err=$(cat "$F01_DIR/probe-absent/stderr")
  if [ "$F01_RC" -ne 0 ] && printf '%s\n' "$cb_err" | grep -q 'no profile was found' \
    && ! printf '%s\n' "$cb_err" | grep -q -F -- "$F01_MISSING_CARD"; then
    pass "F01: send on a path without a profile is refused at the profile"
  else fail "F01: send on a path without a profile was not refused (exit $F01_RC, stderr: $F01_DIR/probe-absent/stderr)"; fi
}

# f01_check_recovered: `recover` of the first account onto a second profile.
f01_check_recovered() {
  if [ -z "$F01_SEED_ONE" ] || [ -z "$F01_ACCOUNT_ONE" ]; then
    fail "F01: the first run's seed or account id is missing, the recovery cannot run"
    return 0
  fi
  f01_recover "$F01_DIR/run-recover" recovered.db "$F01_SEED_ONE"
  cr_out=$(cat "$F01_DIR/run-recover/stdout")
  if [ "$F01_RC" -eq 0 ] && [ "$(f01_account_id "$cr_out")" = "$F01_ACCOUNT_ONE" ] \
    && printf '%s\n' "$cr_out" | grep -q '^device-id 2$'; then
    pass "F01: recover brought the account to a second profile as device 2"
  else fail "F01: recover did not print the first account id and device-id 2 (exit $F01_RC, $F01_DIR/run-recover)"; fi

  f01_recover "$F01_DIR/run-recover-again" recovered.db "$F01_SEED_ONE"
  if [ "$F01_RC" -ne 0 ] && grep -q 'a profile already exists' "$F01_DIR/run-recover-again/stderr"; then
    pass "F01: a second recovery on the same path is refused"
  else fail "F01: a second recovery on a recovered profile was not refused (exit $F01_RC, $F01_DIR/run-recover-again)"; fi

  f01_probe "$F01_DIR/probe-recovered" recovered.db "$F01_PASSWORD
message"
  if f01_reached_the_card "$F01_DIR/probe-recovered/stderr"; then
    pass "F01: send opens the recovered profile with the password alone"
  else fail "F01: send on the recovered profile did not reach the card (exit $F01_RC, $F01_DIR/probe-recovered)"; fi
}

# f01_check_profiles <directory>: both runs left a profile (two files with
# content), so the scan of the profile files reads something.
f01_check_profiles() {
  for cp_name in public.db other.db recovered.db; do
    if ck_profile_files_ok "$1" "$cp_name"; then pass "F01: the profile volume holds $cp_name and $cp_name.rootkey"
    else fail "F01: the profile volume lacks $cp_name or $cp_name.rootkey (a scan of it would prove nothing)"; fi
  done
}

# f01_run: steps 1-4, then collects what the scan reads.
f01_run() {
  f01_enabled || return 0
  F01_DIR="$ART/f01"
  mkdir -p "$F01_DIR"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f01.XXXXXX") || die "F01: mktemp failed (reason above)"
  F01_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  f01_start_node

  f01_create "$F01_DIR/run-public" "$F01_SERVED_HEX" public.db
  f01_check_created "$F01_DIR/run-public"
  F01_SEED_ONE=$F01_SEED

  f01_create "$F01_DIR/run-other" "$F01_OTHER_HEX" other.db
  f01_check_refused "$F01_DIR/run-other"
  F01_SEED_TWO=$(f01_seed "$(cat "$F01_DIR/run-other/stdout")") || F01_SEED_TWO=""

  f01_check_password_only
  f01_check_recovered
  mkdir -p "$F01_DIR/disk/profile"
  if f01_collect_profiles "$F01_DIR/disk/profile"; then f01_check_profiles "$F01_DIR/disk/profile"
  else fail "F01: cannot collect the profile volume"; fi

  docker logs "$F01_NODE" >"$F01_DIR/node.stdout" 2>"$F01_DIR/node.stderr" \
    || { cat "$F01_DIR/node.stderr" >&2; fail "F01: docker logs of the node failed"; }
  mkdir -p "$F01_DIR/disk"
  docker cp "$F01_NODE:/data" "$F01_DIR/disk/node" >"$F01_DIR/cp-node.log" 2>&1 \
    || { cat "$F01_DIR/cp-node.log" >&2; fail "F01: cannot copy /data of the node"; }
}

# f01_scan: the canary. The seeds and the password must be in none of the
# node's disk and logs, the CLI's standard error and the profile files, and the
# password not on the CLI's standard output, after a control that finds planted
# copies.
f01_scan() {
  f01_enabled || return 0
  [ -n "$F01_TMP" ] || return 0
  if [ -z "$F01_SEED_ONE" ] || [ -z "$F01_SEED_TWO" ]; then
    fail "F01 canary: a seed could not be read from standard output, nothing to scan for"
    return 0
  fi
  canary_patterns_file "$F01_TMP/patterns" "$F01_SEED_ONE" "$F01_SEED_TWO" \
    "$(f01_spaced_seed "$F01_SEED_ONE")" "$(f01_spaced_seed "$F01_SEED_TWO")" "$F01_PASSWORD" \
    || die "F01: cannot build the canary patterns (reason above)"
  canary_patterns_file "$F01_TMP/password-patterns" "$F01_PASSWORD" \
    || die "F01: cannot build the password patterns (reason above)"

  # The CLI's standard error: the files of both runs, without standard output.
  mkdir -p "$F01_TMP/cli-stderr" "$F01_TMP/cli-stdout" "$F01_TMP/node-logs"
  for run in run-public run-other; do
    cp "$F01_DIR/$run/stderr" "$F01_TMP/cli-stderr/$run.stderr"
    cp "$F01_DIR/$run/docker.stderr" "$F01_TMP/cli-stderr/$run.docker.stderr"
    cp "$F01_DIR/$run/stdout" "$F01_TMP/cli-stdout/$run.stdout"
    cp "$F01_DIR/$run/docker.stdout" "$F01_TMP/cli-stdout/$run.docker.stdout"
  done
  for run in probe-password-only probe-wrong-password probe-extra-line probe-absent probe-recovered run-recover run-recover-again; do
    cp "$F01_DIR/$run/stderr" "$F01_TMP/cli-stderr/$run.stderr"
    cp "$F01_DIR/$run/stdout" "$F01_TMP/cli-stdout/$run.stdout"
  done
  cp "$F01_DIR/node.stdout" "$F01_DIR/node.stderr" "$F01_TMP/node-logs/"

  # Control first: a planted copy in each place must be found.
  mkdir -p "$F01_TMP/control/logs" "$F01_TMP/control/disk" "$F01_TMP/control/password"
  printf 'log line %s\n' "$F01_SEED_ONE" >"$F01_TMP/control/logs/leaky.log"
  printf '%s' "$F01_SEED_TWO" | od -An -v -tx1 | tr -d ' \n' >"$F01_TMP/control/disk/leaky.db"
  printf 'log line %s\n' "$F01_PASSWORD" >"$F01_TMP/control/password/leaky.log"
  for place in logs disk; do
    rc=0; canary_scan "$F01_TMP/patterns" "$F01_TMP/control/$place" >"$F01_DIR/control-$place.txt" 2>&1 || rc=$?
    if [ "$rc" -eq 1 ]; then pass "F01 canary control: the scan finds a planted seed in $place"
    else fail "F01 canary control: the scan returned $rc for a planted seed in $place (expected 1): it cannot be trusted"; fi
  done

  # The profile place: a copy of the collected profile files, with a seed
  # planted in the database. The copy is a real profile (both files with
  # content) and the same scan must find the seed, or the profile scan proves
  # nothing.
  if f01_plant_profile_copy "$F01_DIR/disk/profile" "$F01_TMP/control/profile" public.db "$F01_SEED_ONE" 2>"$F01_DIR/control-profile-copy.err"; then
    rc=0; canary_scan "$F01_TMP/patterns" "$F01_TMP/control/profile" >"$F01_DIR/control-profile.txt" 2>&1 || rc=$?
    if [ "$rc" -eq 1 ]; then pass "F01 canary control: the scan finds a planted seed in a copy of the profile"
    else fail "F01 canary control: the scan returned $rc for a planted seed in a copy of the profile (expected 1): it cannot be trusted"; fi
  else
    cat "$F01_DIR/control-profile-copy.err" >&2
    fail "F01 canary control: cannot make a profile copy for the planted seed (reason above)"
  fi

  # The password patterns alone, on a file that holds nothing else.
  rc=0; canary_scan "$F01_TMP/password-patterns" "$F01_TMP/control/password" >"$F01_DIR/control-password.txt" 2>&1 || rc=$?
  if [ "$rc" -eq 1 ]; then pass "F01 canary control: the scan finds a planted password"
  else fail "F01 canary control: the scan returned $rc for a planted password (expected 1): it cannot be trusted"; fi

  # The seed is on the CLI's standard output by design, the password is not.
  rc=0; canary_scan "$F01_TMP/password-patterns" "$F01_TMP/cli-stdout" >"$F01_DIR/scan-cli-stdout.txt" 2>"$F01_DIR/scan-cli-stdout.err" || rc=$?
  if [ "$rc" -eq 0 ]; then pass "F01 canary: the password is not on the CLI's standard output ($(find "$F01_TMP/cli-stdout" -type f | wc -l | tr -d ' ') files scanned)"
  else cat "$F01_DIR/scan-cli-stdout.txt" "$F01_DIR/scan-cli-stdout.err" >&2; fail "F01 canary: scan of the CLI standard output returned $rc (1 = the password was found in the files above)"; fi

  # A clean scan of the profile copy is only worth something when the copy
  # holds the two profile files; the control above proves the scan can see a
  # seed planted in such a copy.
  if ck_profile_files_ok "$F01_DIR/disk/profile" public.db; then
    pass "F01 canary: the profile files are collected and scanned with the disk"
  else
    fail "F01 canary: the collected profile lacks public.db or public.db.rootkey (a clean scan of it would prove nothing)"
  fi

  for place in "cli-stderr:$F01_TMP/cli-stderr" "node-logs:$F01_TMP/node-logs" "profile:$F01_DIR/disk/profile" "disk:$F01_DIR/disk"; do
    name=${place%%:*}; path=${place#*:}
    rc=0; canary_scan "$F01_TMP/patterns" "$path" >"$F01_DIR/scan-$name.txt" 2>"$F01_DIR/scan-$name.err" || rc=$?
    if [ "$rc" -eq 0 ]; then pass "F01 canary: the seeds are not in $name ($(find "$path" -type f | wc -l | tr -d ' ') files scanned)"
    else cat "$F01_DIR/scan-$name.txt" "$F01_DIR/scan-$name.err" >&2; fail "F01 canary: scan of $name returned $rc (1 = a seed was found in the files above)"; fi
  done
}

# f01_cleanup: removes only what this flow created. Safe to call twice and
# before f01_run (called from the exit trap).
f01_cleanup() {
  names=$(docker ps -a --format '{{.Names}}') || { log "F01 cleanup: cannot list containers (reason above)"; return 0; }
  for c in "$F01_CLI" "$F01_COLLECT" "$F01_NODE"; do
    if f01_listed "$names" "$c"; then docker rm -f "$c" >/dev/null || log "F01 cleanup: could not remove $c"; fi
  done
  volumes=$(docker volume ls -q) || { log "F01 cleanup: cannot list volumes (reason above)"; return 0; }
  for v in "$F01_VOLUME" "$F01_PROFILE_VOLUME"; do
    if f01_listed "$volumes" "$v"; then docker volume rm "$v" >/dev/null || log "F01 cleanup: could not remove volume $v"; fi
  done
  networks=$(docker network ls --format '{{.Name}}') || { log "F01 cleanup: cannot list networks (reason above)"; return 0; }
  if f01_listed "$networks" "$F01_NETWORK"; then docker network rm "$F01_NETWORK" >/dev/null || log "F01 cleanup: could not remove network $F01_NETWORK"; fi
  if [ -n "$F01_TMP" ]; then rm -rf "$F01_TMP"; F01_TMP=""; fi
}
