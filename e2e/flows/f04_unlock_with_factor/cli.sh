# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flows F04 and F05: the CLI runners and the profile collection they share (card
# PS-023). Functions only, sourced by flow.sh of both flows after F01's flow.sh
# (whose names, node, images and capture they use: F01_NETWORK, F01_CLI,
# F01_PROFILE_VOLUME, F01_CLI_IMAGE, F01_ADDR, f01_wait_for, f01_asked, f01_answer).
#
# Every run is one `docker run` of the real CLI image with the same hardening as
# F01 (read-only root, no capabilities, no-new-privileges, pids and memory caps).
# A run with the key store mounts the volume of the sidecar's bus socket read-only
# at /run/user/65532 and sets no environment variable: DBUS_SESSION_BUS_ADDRESS stays
# unset, so the product resolves the bus by its default (card PS-023, holder S3). The
# run has its own process namespace (ruling SL-ASK-PS023: no pid-namespace sharing): the
# adapter reads the peer credentials of the bus socket without a pid (PS-982), so a bus
# in another namespace works, and the CLI sees no process of the sidecar. A run without
# the bus has none of this and a new profile is on tier T2 (holder S7).

# The directory of the runs the scan reads: names under $F01_DIR separated by
# spaces, with a space at both ends, and the same for the runs whose standard
# output shows the seed by design.
F04_RUNS=" "
F04_SEED_RUNS=" "
# The seeds the creation runs showed, separated by spaces (a seed has none).
F04_SEEDS=""
# The creation runs whose seed is in F04_SEEDS, separated by spaces: the scan
# builds the patterns of every form of their seed from their standard output
# (f01_seed_forms).
F04_SHOWN_RUNS=""

# f04_note_run <name>: the scan reads this run's standard output and error.
f04_note_run() {
  F04_RUNS="$F04_RUNS$1 "
}

# f04_bus_arguments <bus|no-bus>: the docker options that give a CLI run the bus.
# Printed for word splitting: the names have no space (f01_prefix_ok).
f04_bus_arguments() {
  case "$1" in
    bus) printf '%s' "-v $F04_BUS_VOLUME:/run/user/65532:ro" ;;
    no-bus) printf '%s' "" ;;
    *) die "F04: '$1' is neither bus nor no-bus" ;;
  esac
}

# f04_cli_flags <bus|no-bus>: every docker option of a CLI run but its name, its
# standard input and the image: the network, the F01 hardening, the profile volume
# and f04_bus_arguments. The runs and the S3 probe all take their flags from here
# (a probe with flags of its own could stay green while the runs change). Printed
# for word splitting.
f04_cli_flags() {
  printf '%s' "--network $F01_NETWORK --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory $F01_CLI_MEMORY -v $F01_PROFILE_VOLUME:/profile $(f04_bus_arguments "$1")"
}

# f04_expected_mounts <bus|no-bus>: the mounts a CLI run may have, one per line as
# `docker inspect` is asked to print them (type, name, destination, writable): the
# profile volume read-write, the anonymous volume of the image's `VOLUME /share`
# (f04_anonymous_mounts) and, with the bus, the bus volume read-only. Written
# apart from f04_cli_flags, so the check below compares two statements.
f04_expected_mounts() {
  printf 'volume %s /profile true\nvolume anonymous /share true\n' "$F01_PROFILE_VOLUME"
  if [ "$1" = bus ]; then printf 'volume %s /run/user/65532 false\n' "$F04_BUS_VOLUME"; fi
}

# f04_assert_run_isolation <name> <bus|no-bus>: after a CLI run and before its
# container is removed: it had a private pid and ipc namespace and only the
# mounts of f04_expected_mounts (ruling SL-ASK-PS023). A failed check, or an
# inspect that fails, is a failed flow.
f04_assert_run_isolation() {
  ai4_name=$1; ai4_bus=$2
  if ! ai4_pid=$(docker inspect -f '{{.HostConfig.PidMode}}' "$F01_CLI"); then fail "F04: cannot inspect the pid mode of run $ai4_name"; return 0; fi
  if ! ai4_ipc=$(docker inspect -f '{{.HostConfig.IpcMode}}' "$F01_CLI"); then fail "F04: cannot inspect the ipc mode of run $ai4_name"; return 0; fi
  if ! ai4_mounts=$(docker inspect -f '{{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}} {{.RW}}{{"\n"}}{{end}}' "$F01_CLI"); then
    fail "F04: cannot inspect the mounts of run $ai4_name"; return 0
  fi
  if ai4_why=$(f04_isolation_problem "$ai4_pid" "$ai4_ipc" "$(f04_anonymous_mounts "$ai4_mounts")" "$(f04_expected_mounts "$ai4_bus")"); then
    pass "F04: run $ai4_name had its own pid and ipc namespace and only the mounts of a $ai4_bus run"
  else fail "F04: run $ai4_name was not isolated: $ai4_why"; fi
}

# f04_cli <name> <bus|no-bus> <standard input> <cli argument>...: one run of the
# CLI on the profile volume with <standard input> as it is. Leaves stdout, stderr
# and the `docker logs` split in $F01_DIR/<name> and sets F01_RC. The password is
# in a pipe, never in an argument.
f04_cli() {
  fc4_name=$1; fc4_bus=$2; fc4_stdin=$3; shift 3
  fc4_dir="$F01_DIR/$fc4_name"
  mkdir -p "$fc4_dir"
  f04_note_run "$fc4_name"
  fc4_flags=$(f04_cli_flags "$fc4_bus")
  F01_RC=0
  # shellcheck disable=SC2086 # fc4_flags is the options of f04_cli_flags
  printf '%s' "$fc4_stdin" \
    | docker run -i --name "$F01_CLI" $fc4_flags "$F01_CLI_IMAGE" \
      "$@" >"$fc4_dir/stdout" 2>"$fc4_dir/stderr" || F01_RC=$?
  docker logs "$F01_CLI" >"$fc4_dir/docker.stdout" 2>"$fc4_dir/docker.stderr" \
    || { cat "$fc4_dir/docker.stderr" >&2; fail "F04: docker logs of the CLI failed ($fc4_name)"; }
  f04_assert_run_isolation "$fc4_name" "$fc4_bus"
  docker rm -f -v "$F01_CLI" >/dev/null || log "F04: could not remove $F01_CLI"
}

# f04_create <name> <bus|no-bus> <profile file>: one run of create-identity for
# the network the node serves, driven like a user (as f01_create does), with the
# password F01_PASSWORD. Leaves its files in $F01_DIR/<name>, sets F01_RC (255
# when the CLI never asked for the seed group) and adds the seed it showed to
# F04_SEEDS. A run that is refused before the seed is shown is
# `f04_cli` with the `create-identity` arguments, not this.
f04_create() {
  fc4_name=$1; fc4_bus=$2; fc4_profile=$3
  fc4_dir="$F01_DIR/$fc4_name"
  mkdir -p "$fc4_dir"
  f04_note_run "$fc4_name"
  F04_SEED_RUNS="$F04_SEED_RUNS$fc4_name "
  : >"$fc4_dir/stderr"
  mkfifo "$fc4_dir/stdin" || die "F04: cannot make a fifo in $fc4_dir (reason above)"
  fc4_flags=$(f04_cli_flags "$fc4_bus")
  # shellcheck disable=SC2086 # fc4_flags is the options of f04_cli_flags
  docker run -i --name "$F01_CLI" $fc4_flags "$F01_CLI_IMAGE" \
    create-identity --profile "/profile/$fc4_profile" --node "$F01_ADDR" --network "$F01_SERVED_HEX" \
    --allow-non-terminal-seed-output \
    <"$fc4_dir/stdin" >"$fc4_dir/stdout" 2>"$fc4_dir/stderr" &
  fc4_pid=$!
  exec 3>"$fc4_dir/stdin"
  printf '%s\n' "$F01_PASSWORD" >&3
  F01_RC=255
  if f01_wait_for "the seed question of the CLI" 180 f01_asked "$fc4_dir"; then
    fc4_answer=$(f01_answer "$(cat "$fc4_dir/stdout")" "$(cat "$fc4_dir/stderr")") \
      || { exec 3>&-; kill "$fc4_pid" || true; fail "F04: no seed group to answer with in $fc4_dir"; wait "$fc4_pid" || true; return 0; }
    printf '%s\n' "$fc4_answer" >&3
  else
    kill "$fc4_pid" || true
  fi
  exec 3>&-
  F01_RC=0
  wait "$fc4_pid" || F01_RC=$?
  rm -f "$fc4_dir/stdin"
  docker logs "$F01_CLI" >"$fc4_dir/docker.stdout" 2>"$fc4_dir/docker.stderr" \
    || { cat "$fc4_dir/docker.stderr" >&2; fail "F04: docker logs of the CLI failed ($fc4_name)"; }
  f04_assert_run_isolation "$fc4_name" "$fc4_bus"
  docker rm -f -v "$F01_CLI" >/dev/null || log "F04: could not remove $F01_CLI"
  if [ "$F01_RC" -eq 0 ]; then
    fc4_seed=$(f01_seed "$(cat "$fc4_dir/stdout")") || fc4_seed=""
    if [ -n "$fc4_seed" ]; then
      F04_SEEDS="$F04_SEEDS $fc4_seed"
      F04_SHOWN_RUNS="$F04_SHOWN_RUNS $fc4_name"
    fi
  fi
}

# f04_collect <name>: copies the profile volume to $F01_DIR/<name>; a failure is a
# failed check. Returns 1 when the copy failed.
f04_collect() {
  mkdir -p "$F01_DIR/$1"
  if f01_collect_profiles "$F01_DIR/$1"; then return 0; fi
  fail "F04: cannot collect the profile volume ($1)"
  return 1
}
