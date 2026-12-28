#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the red-test contract (contract.sh).
#
#   e2e/flows/_m2_common/selftest.sh             must exit 0
#   e2e/flows/_m2_common/selftest.sh --control   planted-bug control: loads
#       contract-buggy.sh over the contract and runs the same cases. Every
#       planted bug (PLANTED in contract-buggy.sh) must be caught BY NAME, by a
#       case of the group of that function. Exit 1 = every planted bug was
#       caught (the expected result), 3 = a bug slipped through (the cases are
#       too weak, the names are printed), 0 = nothing failed (the control is
#       inert), 2 = setup.
#
# Cases: RC1-RC5 m2_is_red, SF1-SF3 m2_surface_has, NR1 and NR2 (no red runner
# named run.sh, no red.sh outside an underscore directory), DR1 and DR2 (the
# dry selftest of every _f* directory runs and must exist), each on fixture
# directories and once on e2e/flows; RD1-RD3 m2_red and the surface checks
# against a stand-in `docker`; HP1-HP12 the shared helpers (helpers.sh).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
FLOWS=$(cd "$HERE/.." && pwd -P)
die() { echo "selftest: $*" >&2; exit 2; }
# shellcheck source=contract.sh
. "$HERE/contract.sh"
# shellcheck source=helpers.sh
. "$HERE/helpers.sh"
CONTROL=0
if [ "${1:-}" = "--control" ]; then
  CONTROL=1
  # shellcheck source=contract-buggy.sh
  . "$HERE/contract-buggy.sh"
  [ -n "${PLANTED:-}" ] || { echo "selftest: contract-buggy.sh defines no PLANTED bugs" >&2; exit 2; }
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/e2e-m2-selftest.XXXXXX") || { echo "selftest: mktemp failed (reason above)" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT

FAILS=0
CASES=0
GROUP=""
USED=""
# group <name> [unplanted]: the cases below test one function of contract.sh. In
# control mode a group needs a planted bug of that name, unless it is marked
# `unplanted` (its function has no buggy twin and its cases must still pass).
group() {
  GROUP=$1
  USED="$USED $1"
  if [ "$CONTROL" = 1 ] && [ "${2:-}" != unplanted ]; then
    case " $PLANTED " in
      *" $1 "*) ;;
      *) echo "selftest: group '$1' has no planted bug in contract-buggy.sh" >&2; exit 2 ;;
    esac
    eval "WRONG_$1=\${WRONG_$1:-0}"
  fi
}
# wrong <message>: one wrong case; in control mode it counts for its group.
wrong() {
  FAILS=$((FAILS + 1))
  if [ "$CONTROL" = 1 ]; then
    case " $PLANTED " in
      *" $GROUP "*) eval "WRONG_$GROUP=\$((WRONG_$GROUP + 1))" ;;
    esac
  else
    echo "selftest: FAIL $1" >&2
  fi
}
# expect <case> <expected exit> <actual exit>
expect() {
  CASES=$((CASES + 1))
  if [ "$2" != "$3" ]; then wrong "$1: expected exit $2, got exit $3: $(tr '\n' '|' <"$WORK/err")"; fi
}
# run <function> <args>...: sets RC; standard output and error go to $WORK/out
# and $WORK/err. The function runs in a subshell, so an `exit` ends only it.
run() {
  RC=0
  ( "$@" ) >"$WORK/out" 2>"$WORK/err" || RC=$?
}
# fixture <name>: a new empty flows directory under $WORK; sets FX.
fixture() {
  FX=$(mktemp -d "$WORK/$1.XXXXXX") || die "mktemp failed (reason above)"
}
# put <path> <exit code>: an executable selftest.sh that exits with the code.
put_selftest() {
  mkdir -p "$(dirname "$1")"
  printf '#!/bin/sh\nexit %s\n' "$2" >"$1"
  chmod +x "$1"
}
# put_file <path>: an empty file, its directory made.
put_file() {
  mkdir -p "$(dirname "$1")"
  : >"$1"
}

RED_LINE="RED f25 A4: the file is not there"

# ---------------------------------------------------------------- RC1-RC5 ---
group m2_is_red
run m2_is_red 1 "$RED_LINE"
expect "RC1 exit 1 with a well-formed RED line is red" 0 "$RC"
run m2_is_red 1 "RED F18 SURFACE-peer: the node has no --peer yet"
expect "RC1 a surface id with a hyphen is red" 0 "$RC"
run m2_is_red 1 "RED f08b_x A5: marker 3 is missing: expected 4"
expect "RC1 a message with a colon and a digit is red" 0 "$RC"
run m2_is_red 2 "$RED_LINE"
expect "RC2 exit 2 (setup) is never red, whatever the line says" 1 "$RC"
run m2_is_red 2 "e2e: cannot talk to the Docker daemon"
expect "RC2 exit 2 with a die line is not red" 1 "$RC"
run m2_is_red 1 "error: unrecognized subcommand 'send'"
expect "RC3 exit 1 with a bare usage error is not red" 1 "$RC"
run m2_is_red 1 ""
expect "RC3 exit 1 with no last line is not red" 1 "$RC"
run m2_is_red 1 "RED f25 A4 the colon is missing"
expect "RC3 a line without the colon is not red" 1 "$RC"
run m2_is_red 1 "xRED f25 A4: x"
expect "RC3 a line that does not start with RED is not red" 1 "$RC"
run m2_is_red 1 "RED f25 A4: x
trailing line"
expect "RC3 a last line of several lines is not red" 1 "$RC"
run m2_is_red 1 "RED f25 : the id is empty"
expect "RC4 an empty assertion id is not red" 1 "$RC"
run m2_is_red 1 "RED  A4: the flow is empty"
expect "RC4 an empty flow is not red" 1 "$RC"
run m2_is_red 1 "RED f25 A4:"
expect "RC4 an empty message is not red" 1 "$RC"
run m2_is_red 1 "RED f25 A4:  "
expect "RC4 a blank message is not red" 1 "$RC"
run m2_is_red 0 "$RED_LINE"
expect "RC5 exit 0 means the flow passed, not red" 1 "$RC"
run m2_is_red 0 ""
expect "RC5 exit 0 with no line is not red" 1 "$RC"
run m2_is_red 3 "$RED_LINE"
expect "RC5 any other exit code is not red" 1 "$RC"
run m2_is_red "" "$RED_LINE"
expect "RC5 an empty exit code is not red" 1 "$RC"
run m2_is_red 11 "$RED_LINE"
expect "RC5 exit code 11 is not exit code 1" 1 "$RC"

# ---------------------------------------------------------------- SF1-SF3 ---
HELP="Usage: pigeon-cli <COMMAND>

Commands:
  create-identity  Create an identity
  send             Send a message
  resend-all       Send everything again
  help             Print this message

Options:
      --peer <PEER>  Peer to join
  -h, --help         Print help"
group m2_surface_has
run m2_surface_has "$HELP" send
expect "SF1 a command listed as a whole word is found" 0 "$RC"
run m2_surface_has "$HELP" create-identity
expect "SF1 a hyphenated command is found whole" 0 "$RC"
run m2_surface_has "$HELP" --peer
expect "SF1 an option is found whole" 0 "$RC"
run m2_surface_has "$HELP" help
expect "SF1 a word at the start of a line after blanks is found" 0 "$RC"
run m2_surface_has "  resend  Send again" send
expect "SF2 send is not found inside resend" 1 "$RC"
run m2_surface_has "  send-card  Send a card" "send-card"
expect "SF2 the whole hyphenated word is found" 0 "$RC"
run m2_surface_has "  send-card  Send a card" send
expect "SF2 send is not found inside send-card" 1 "$RC"
run m2_surface_has "  presend" send
expect "SF2 send is not found after a prefix letter" 1 "$RC"
run m2_surface_has "  sender" send
expect "SF2 send is not found before a suffix letter" 1 "$RC"
run m2_surface_has "  --peers <PEER>" --peer
expect "SF2 --peer is not found inside --peers" 1 "$RC"
run m2_surface_has "  resend send" send
expect "SF2 a substring hit is skipped and a later whole word is found" 0 "$RC"
run m2_surface_has "  send-card send" send
expect "SF2 send-card does not hide a later whole send" 0 "$RC"
run m2_surface_has "" send
expect "SF3 an empty help text finds nothing" 1 "$RC"
run m2_surface_has "$HELP" ""
expect "SF3 an empty word finds nothing" 1 "$RC"
run m2_surface_has "" ""
expect "SF3 an empty text and an empty word find nothing" 1 "$RC"

# ------------------------------------------------------------------- NR1 ---
group m2_nr1_check
fixture nr1-ok
put_file "$FX/_f1_red/red.sh"
put_file "$FX/f9_green/run.sh"
put_file "$FX/_m2_common/contract.sh"
run m2_nr1_check "$FX"
expect "NR1 a red directory with red.sh and a green one with run.sh pass" 0 "$RC"
fixture nr1-bad
put_file "$FX/_f1_red/run.sh"
run m2_nr1_check "$FX"
expect "NR1 run.sh in an underscore directory fails" 1 "$RC"
fixture nr1-two
put_file "$FX/_f1_red/red.sh"
put_file "$FX/_f2_red/run.sh"
run m2_nr1_check "$FX"
expect "NR1 one offender among clean directories fails" 1 "$RC"
run m2_nr1_check "$WORK/does-not-exist"
expect "NR1 a missing directory is a setup problem" 2 "$RC"
run m2_nr1_check "$FLOWS"
expect "NR1 e2e/flows holds no underscore run.sh" 0 "$RC"

# ------------------------------------------------------------------- NR2 ---
group m2_nr2_check unplanted
fixture nr2-ok
put_file "$FX/_f1_red/red.sh"
put_file "$FX/f9_green/run.sh"
run m2_nr2_check "$FX"
expect "NR2 red.sh in an underscore directory passes" 0 "$RC"
fixture nr2-bad
put_file "$FX/f9_green/red.sh"
run m2_nr2_check "$FX"
expect "NR2 red.sh in a directory without an underscore fails" 1 "$RC"
run m2_nr2_check "$WORK/does-not-exist"
expect "NR2 a missing directory is a setup problem" 2 "$RC"
run m2_nr2_check "$FLOWS"
expect "NR2 e2e/flows holds no red.sh outside an underscore directory" 0 "$RC"

# ------------------------------------------------------------------- DR1 ---
group m2_dr1_check
fixture dr1-ok
put_selftest "$FX/_f1_red/selftest.sh" 0
put_selftest "$FX/_f2_red/selftest.sh" 0
run m2_dr1_check "$FX"
expect "DR1 passing dry selftests pass" 0 "$RC"
fixture dr1-bad
put_selftest "$FX/_f1_red/selftest.sh" 0
put_selftest "$FX/_f2_red/selftest.sh" 1
run m2_dr1_check "$FX"
expect "DR1 one failing dry selftest fails the check" 1 "$RC"
fixture dr1-only-f
put_selftest "$FX/_m3_other/selftest.sh" 1
put_selftest "$FX/f1_green/selftest.sh" 1
run m2_dr1_check "$FX"
expect "DR1 only the _f* directories are run" 0 "$RC"
run m2_dr1_check "$WORK/does-not-exist"
expect "DR1 a missing directory is a setup problem" 2 "$RC"
run m2_dr1_check "$FLOWS"
expect "DR1 every dry selftest of e2e/flows passes" 0 "$RC"

# ------------------------------------------------------------------- DR2 ---
group m2_dr2_check unplanted
fixture dr2-ok
put_selftest "$FX/_f1_red/selftest.sh" 0
put_file "$FX/f9_green/run.sh"
run m2_dr2_check "$FX"
expect "DR2 a red directory with a selftest passes" 0 "$RC"
fixture dr2-bad
put_selftest "$FX/_f1_red/selftest.sh" 0
put_file "$FX/_f2_red/red.sh"
run m2_dr2_check "$FX"
expect "DR2 a red directory without a selftest fails" 1 "$RC"
run m2_dr2_check "$WORK/does-not-exist"
expect "DR2 a missing directory is a setup problem" 2 "$RC"
run m2_dr2_check "$FLOWS"
expect "DR2 every _f* directory of e2e/flows holds a selftest" 0 "$RC"
fixture all-bad
put_file "$FX/_f1_red/run.sh"
put_file "$FX/f9_green/red.sh"
put_file "$FX/_f2_red/red.sh"
run m2_check_flows_dir "$FX"
expect "DR2 the four checks together fail on a directory that breaks them" 1 "$RC"
run m2_check_flows_dir "$FLOWS"
expect "DR2 the four checks together pass on e2e/flows" 0 "$RC"

# ---------------------------------------------------------------- RD1-RD3 ---
group m2_red unplanted
run m2_red f25 A4 "the file is not there"
expect "RD1 m2_red exits 1" 1 "$RC"
LAST=$(tail -n 1 "$WORK/err")
CASES=$((CASES + 1))
if [ "$LAST" != "$RED_LINE" ]; then wrong "RD1 the last line on stderr is '$LAST', expected '$RED_LINE'"; fi
run m2_is_red "$RC" "$LAST"
expect "RD1 the line m2_red prints is classified red" 0 "$RC"
run m2_red f25 "" "the id is empty"
expect "RD2 m2_red with an empty id is a usage error, exit 2" 2 "$RC"
CASES=$((CASES + 1))
if grep -q '^RED ' "$WORK/err"; then wrong "RD2 an unusable red point still printed a RED line"; fi
run m2_red f25 A4
expect "RD2 m2_red with a missing argument is a usage error, exit 2" 2 "$RC"

# A stand-in `docker` that prints the help of a binary that has one command and
# one option; the real help of both images is read by smoke.sh.
# shellcheck disable=SC2329 # called by m2_help_text, which the shell resolves at run time
docker() {
  case "$*" in
    *--help*) printf 'Commands:\n  create-identity  Create\n  health  Probe\n\nOptions:\n      --peer <PEER>  Join\n' ;;
    *) return 1 ;;
  esac
}
F01_CLI_IMAGE=stand-in-cli
F01_NODE_IMAGE=stand-in-node
run m2_assert_cli_has f25 create-identity "no create-identity"
expect "RD3 a command the cli lists passes" 0 "$RC"
run m2_assert_cli_has f25 send "the CLI has no send"
expect "RD3 a command the cli lacks is red" 1 "$RC"
LAST=$(tail -n 1 "$WORK/err")
CASES=$((CASES + 1))
if [ "$LAST" != "RED f25 SURFACE-send: the CLI has no send" ]; then wrong "RD3 the surface line is '$LAST'"; fi
run m2_is_red 1 "$LAST"
expect "RD3 the surface line is classified red" 0 "$RC"
run m2_assert_node_has f26 --peer
expect "RD3 an option the node lists passes" 0 "$RC"
run m2_assert_node_has f26 --listen-quic
expect "RD3 an option the node lacks is red" 1 "$RC"
LAST=$(tail -n 1 "$WORK/err")
CASES=$((CASES + 1))
if [ "$LAST" != "RED f26 SURFACE-listen-quic: the node has no '--listen-quic' yet" ]; then wrong "RD3 the default surface line is '$LAST'"; fi
# The help reads fine here, so only the check of the name can make these exit 2.
run m2_assert_cli_has f25 ""
expect "RD3 an empty command name is a setup problem, exit 2, not red" 2 "$RC"
run m2_assert_node_has f26 --
expect "RD3 a bare -- is a setup problem, exit 2, not red" 2 "$RC"
unset -f docker
# shellcheck disable=SC2329 # called by m2_help_text
docker() { return 1; }
run m2_assert_cli_has f25 send
expect "RD3 an unreadable help is a setup problem, exit 2, not red" 2 "$RC"
unset -f docker

# --------------------------------------------------------------- HP1-HP11 ---
# m2_counter and m2_dry have a buggy twin in contract-buggy.sh, the other helpers have none:
# their cases must pass.
out_is() { [ "$(cat "$WORK/out")" = "$1" ]; }
group m2_counter
run m2_counter "relay_bytes=12
other=3" relay_bytes
expect "HP1 a whole token line gives its number" 0 "$RC"
CASES=$((CASES + 1)); out_is 12 || wrong "HP1 the number read is '$(cat "$WORK/out")'"
run m2_counter "my_relay_bytes=12" relay_bytes
expect "HP1 a name that only ends like the token does not match" 1 "$RC"
run m2_counter "relay_bytes=12
relay_bytes=12" relay_bytes
expect "HP1 a token twice is no token" 1 "$RC"
run m2_counter "relay_bytes=012" relay_bytes
expect "HP1 a leading zero is no number" 1 "$RC"
run m2_counter "relay_bytes=12 " relay_bytes
expect "HP1 a value with a trailing blank is no number" 1 "$RC"
run m2_counter "" relay_bytes
expect "HP1 an empty status has no token" 1 "$RC"
run m2_counter "relay_bytes=0" relay_bytes
expect "HP1 zero is a number" 0 "$RC"
group m2_helpers unplanted
run m2_is_count 7
expect "HP2 a count of one digit is a count" 0 "$RC"
run m2_is_count 0
expect "HP2 zero is no count" 1 "$RC"
run m2_is_count 07
expect "HP2 a leading zero is no count" 1 "$RC"
run m2_is_count 1234567890
expect "HP2 ten digits are over the default bound" 1 "$RC"
run m2_is_count 1234567890 18
expect "HP2 ten digits pass a bound of 18" 0 "$RC"
run m2_is_count ""
expect "HP2 an empty text is no count" 1 "$RC"
run m2_label_line "IdentityDoc 0a
DeviceList 0b" DeviceList
expect "HP3 the one line of a label is found" 0 "$RC"
run m2_label_line "DeviceList 0a
DeviceList 0b" DeviceList
expect "HP3 a label twice is not found" 1 "$RC"
run m2_label_line "DeviceListX 0a" DeviceList
expect "HP3 a longer label is not the label" 1 "$RC"
run m2_list_version "DeviceList-version 12"
expect "HP4 a version is read" 0 "$RC"
CASES=$((CASES + 1)); out_is 12 || wrong "HP4 the version read is '$(cat "$WORK/out")'"
run m2_list_version "DeviceList-version 012"
expect "HP4 a version with a leading zero is refused" 1 "$RC"
run m2_hex_line "Seal 0aff" Seal
expect "HP4 a lower-case hex line is found" 0 "$RC"
run m2_hex_line "Seal 0AFF" Seal
expect "HP4 upper-case hex is refused" 1 "$RC"
run m2_hex_line "Seal 0af" Seal
expect "HP4 an odd number of hex digits is refused" 1 "$RC"
run m2_bridge_off "PATH=/usr/bin"
expect "HP5 an environment with no bridge line is off" 0 "$RC"
run m2_bridge_off "PATH=/usr/bin
PIGEON_BRIDGE_PAIR=a,b"
expect "HP5 a bridge line turns it on" 1 "$RC"
run m2_bridge_off ""
expect "HP5 an unknown environment is not off" 1 "$RC"
run m2_flat "a
b"
CASES=$((CASES + 1)); out_is "a|b" || wrong "HP6 m2_flat gives '$(cat "$WORK/out")'"
run m2_flat_tail "first
second
third"
CASES=$((CASES + 1)); out_is "second|third" || wrong "HP6 m2_flat_tail gives '$(cat "$WORK/out")'"
long=$(printf 'x%.0s' $(seq 1 300))
run m2_flat_tail "noise
$long"
CASES=$((CASES + 1)); [ "$(wc -c <"$WORK/out" | tr -d ' ')" -le 201 ] || wrong "HP6 m2_flat_tail keeps more than 200 characters"
run m2_flat_tail "noise
reason at the end"
CASES=$((CASES + 1)); case "$(cat "$WORK/out")" in *"reason at the end") ;; *) wrong "HP6 m2_flat_tail lost the end of the text" ;; esac
# m2_dry counts a case, and its summary exits 1 when one went wrong. The cases run in the
# shell of the selftest, so --control reaches the planted twin.
group m2_dry
# shellcheck disable=SC2329 # run calls it by name
dry_right() { M2_DRY_FAILS=0; M2_DRY_CASES=0; m2_dry c1 0 true; m2_dry c2 1 false; [ "$M2_DRY_FAILS" = 0 ] && [ "$M2_DRY_CASES" = 2 ]; }
# shellcheck disable=SC2329 # run calls it by name
dry_wrong() { M2_DRY_FAILS=0; M2_DRY_CASES=0; m2_dry c1 1 true; [ "$M2_DRY_FAILS" = 1 ] && [ "$M2_DRY_CASES" = 1 ]; }
# shellcheck disable=SC2329 # run calls it by name
dry_wrong_other() { M2_DRY_FAILS=0; M2_DRY_CASES=0; m2_dry c1 0 false; [ "$M2_DRY_FAILS" = 1 ]; }
# shellcheck disable=SC2329 # run calls it by name
dry_end() { M2_DRY_FAILS=1; M2_DRY_CASES=1; m2_dry_end; }
run dry_right
expect "HP7 m2_dry with right expectations counts no failure" 0 "$RC"
run dry_wrong
expect "HP7 m2_dry counts a function that holds when it should be violated" 0 "$RC"
run dry_wrong_other
expect "HP7 m2_dry counts a function that fails when it should hold" 0 "$RC"
run dry_end
expect "HP7 the summary of a failed case ends with exit 1" 1 "$RC"
CASES=$((CASES + 1)); grep -q "1 of 1 cases failed" "$WORK/err" || wrong "HP7 the summary does not name the failed cases"
group m2_helpers unplanted
# m2_cleanup_owned removes only what the run created, against a stand-in docker.
DOCKER_LOG="$WORK/docker.log"
: >"$DOCKER_LOG"
F01_OWNED=" x "
# shellcheck disable=SC2329 # called by m2_cleanup_owned
log() { :; }
# shellcheck disable=SC2329 # called by m2_cleanup_owned
f01_listed() { printf '%s\n' "$1" | grep -x -F -q -- "$2"; }
# shellcheck disable=SC2329 # called by m2_cleanup_owned
f01_owns_or_runs() { [ "$1" = mine ]; }
# shellcheck disable=SC2329 # called by m2_cleanup_owned
f01_owns() { [ "$1" = myvol ] || [ "$1" = mynet ]; }
# shellcheck disable=SC2329 # called by m2_cleanup_owned
docker() {
  case "$1 ${2:-}" in
    "ps -a") printf 'mine\nother\n' ;;
    "volume ls") printf 'myvol\nothervol\n' ;;
    "network ls") printf 'mynet\nothernet\n' ;;
    *) echo "$*" >>"$DOCKER_LOG" ;;
  esac
}
run m2_cleanup_owned F00 "mine other" "myvol othervol" "mynet othernet"
expect "HP7 the cleanup of owned things ends well" 0 "$RC"
CASES=$((CASES + 1)); [ "$(cat "$DOCKER_LOG")" = "rm -f -v mine
volume rm myvol
network rm mynet" ] || wrong "HP7 the cleanup removed '$(tr '\n' '|' <"$DOCKER_LOG")'"
F01_OWNED=" "
: >"$DOCKER_LOG"
run m2_cleanup_owned F00 "mine" "myvol"
expect "HP7 a run that created nothing cleans nothing" 0 "$RC"
CASES=$((CASES + 1)); [ ! -s "$DOCKER_LOG" ] || wrong "HP7 the cleanup removed something of a run that owned nothing"
unset -f docker f01_listed f01_owns_or_runs f01_owns log

# m2_cli, m2_copies_run, m2_read_run and m2_start_nodes against a stand-in docker that
# records its arguments (and the standard input of `run`) and answers on standard output.
F01_DIR="$WORK/f01"
F01_CLI=stand-in-cli-container
F01_CLI_IMAGE=stand-in-cli-image
F01_NETWORK=net-x
F01_CLI_MEMORY=64m
F01_PROFILE_VOLUME=stand-in-profile
F01_SERVED_HEX=ab12
M2_DHT_ADDR=stand-in-dht
DOCKER_LOG="$WORK/cli-docker.log"
# shellcheck disable=SC2329 # called by m2_cli
docker() {
  echo "docker $*" >>"$DOCKER_LOG"
  if [ "$1" = run ]; then cat >"$WORK/cli-stdin"; echo "answer"; fi
}
# shellcheck disable=SC2329 # called by m2_cli (the hang limit) and by nothing else
timeout() { echo "timeout $1" >>"$DOCKER_LOG"; shift; "$@"; }
# shellcheck disable=SC2329 # called by m2_copies_run and m2_read_run
m2_addr() { echo "addr-$1"; }
# shellcheck disable=SC2329 # called by m2_start_nodes
m2_container() { echo "c-$1"; }
# shellcheck disable=SC2329 # called by m2_start_nodes
m2_volume() { echo "v-$1"; }
# shellcheck disable=SC2329 # called by m2_start_nodes
m2_run_node() { echo "node $*" >>"$DOCKER_LOG"; }
# shellcheck disable=SC2329 # called by m2_cli
log() { echo "log $*" >>"$DOCKER_LOG"; }
log_has() { grep -q -F -x -- "$1" "$DOCKER_LOG"; }
RUN_LINE="docker run -i --name stand-in-cli-container --network net-x --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory 64m -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -v stand-in-profile:/profile -v sharevol:/share stand-in-cli-image create --profile /profile/alice.db --flag"

: >"$DOCKER_LOG"
run m2_cli F00 pw sharevol net-x run-a alice.db tail-line create --flag
expect "HP8 a CLI run ends well" 0 "$RC"
CASES=$((CASES + 1)); log_has "$RUN_LINE" || wrong "HP8 the docker run line is '$(tr '\n' '|' <"$DOCKER_LOG")'"
CASES=$((CASES + 1)); log_has "docker rm -f -v stand-in-cli-container" || wrong "HP8 the CLI container was not removed"
CASES=$((CASES + 1)); [ "$(cat "$WORK/cli-stdin")" = "pw
tail-line" ] || wrong "HP8 the standard input is '$(tr '\n' '|' <"$WORK/cli-stdin")', not the password and the tail"
CASES=$((CASES + 1)); [ "$(cat "$F01_DIR/run-a/stdout")" = answer ] || wrong "HP8 the run left no stdout in its directory"
: >"$DOCKER_LOG"
run m2_cli F00 pw - net-x run-b alice.db "" create
expect "HP8 a CLI run without a share volume ends well" 0 "$RC"
CASES=$((CASES + 1)); if grep -q ':/share' "$DOCKER_LOG"; then wrong "HP8 the share volume is mounted although the caller gave -"; fi
CASES=$((CASES + 1)); if grep -q '^timeout' "$DOCKER_LOG"; then wrong "HP8 a run without a hang limit went through timeout"; fi
: >"$DOCKER_LOG"
M2_CLI_HANG_SECONDS=7 run m2_cli F00 pw sharevol net-x run-c alice.db "" create
expect "HP8 a CLI run with a hang limit ends well" 0 "$RC"
CASES=$((CASES + 1)); log_has "timeout 7" || wrong "HP8 the hang limit did not wrap the run"
run m2_cli F00 pw sharevol net-x run-d alice.db ""
expect "HP8 a CLI run with no command is a usage problem, exit 2" 2 "$RC"
run m2_cli F00 "" sharevol net-x run-d alice.db "" create
expect "HP8 a CLI run with an empty password is a usage problem, exit 2" 2 "$RC"
run m2_cli F00 pw sharevol "" run-d alice.db "" create
expect "HP8 a CLI run with an empty network is a usage problem, exit 2" 2 "$RC"
run m2_cli F00 pw "" net-x run-d alice.db "" create
expect "HP8 a CLI run with an empty share volume is a usage problem, exit 2" 2 "$RC"
run m2_cli "" pw sharevol net-x run-d alice.db "" create
expect "HP8 a CLI run with an empty flow is a usage problem, exit 2" 2 "$RC"
run m2_cli F00 pw sharevol net-x "" alice.db "" create
expect "HP8 a CLI run with an empty run name is a usage problem, exit 2" 2 "$RC"
run m2_cli F00 pw sharevol net-x run-d "" "" create
expect "HP8 a CLI run with an empty profile file is a usage problem, exit 2" 2 "$RC"

: >"$DOCKER_LOG"
run m2_copies_run F00 pw sharevol run-e pub1 obj1
expect "HP9 the copies run ends well" 0 "$RC"
CASES=$((CASES + 1)); [ "$(cat "$WORK/out")" = answer ] || wrong "HP9 the copies answer is '$(cat "$WORK/out")', not the stdout of the run"
CASES=$((CASES + 1)); log_has "docker run -i --name stand-in-cli-container --network net-x --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory 64m -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -v stand-in-profile:/profile -v sharevol:/share stand-in-cli-image copies --profile /profile/alice.db --node addr-pub1 --network ab12 --object obj1" \
  || wrong "HP9 the copies run line is '$(tr '\n' '|' <"$DOCKER_LOG")'"
run m2_copies_run F00 pw sharevol run-e pub1
expect "HP9 a copies run with no object is a usage problem, exit 2" 2 "$RC"
: >"$DOCKER_LOG"
run m2_read_run F00 pw sharevol run-f pub2 obj2
expect "HP9 the read run ends well" 0 "$RC"
CASES=$((CASES + 1)); [ "$(cat "$WORK/out")" = answer ] || wrong "HP9 the read answer is '$(cat "$WORK/out")', not the stdout of the run"
CASES=$((CASES + 1)); grep -q -F -- "get-object --profile /profile/alice.db --node addr-pub2 --network ab12 --object obj2" "$DOCKER_LOG" || wrong "HP9 the read run line is '$(tr '\n' '|' <"$DOCKER_LOG")'"
run m2_read_run F00 pw sharevol run-f pub2
expect "HP9 a read run with no object is a usage problem, exit 2" 2 "$RC"

: >"$DOCKER_LOG"
run m2_start_nodes F00 "pub1 pub2" -e EXTRA=1
expect "HP10 the restart of two nodes ends well" 0 "$RC"
CASES=$((CASES + 1)); [ "$(cat "$DOCKER_LOG")" = "docker rm -f -v c-pub1
node c-pub1 v-pub1 -e PIGEON_PEERS=stand-in-dht -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e EXTRA=1
docker rm -f -v c-pub2
node c-pub2 v-pub2 -e PIGEON_PEERS=stand-in-dht -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e EXTRA=1" ] \
  || wrong "HP10 the restart did '$(tr '\n' '|' <"$DOCKER_LOG")'"
run m2_start_nodes F00
expect "HP10 a restart with no node names is a usage problem, exit 2" 2 "$RC"

group m2_helpers unplanted
run m2_green_line F00 e2e/flows/_f00_red /art
expect "HP11 a red directory's green end ends well" 0 "$RC"
CASES=$((CASES + 1)); out_is "F00: every assertion held and every check passed: this flow is green (rename the directory and red.sh, see e2e/README.md); artifacts in /art" \
  || wrong "HP11 the line of a red directory is '$(cat "$WORK/out")', not the one with the rename hint"
run m2_green_line F00 e2e/flows/_f00_red/ /art
CASES=$((CASES + 1)); grep -q -F "rename the directory" "$WORK/out" || wrong "HP11 a red directory written with a trailing slash prints no rename hint"
run m2_green_line F00 e2e/flows/f00_green /art
expect "HP11 a green directory's end ends well" 0 "$RC"
CASES=$((CASES + 1)); out_is "F00: every assertion held and every check passed; artifacts in /art" \
  || wrong "HP11 the line of a green directory is '$(cat "$WORK/out")', not the one with no rename hint"
run m2_green_line F00 e2e/flows/_up/f00_green /art
CASES=$((CASES + 1)); if grep -q -F "rename" "$WORK/out"; then wrong "HP11 only the name of the directory counts, not a part of its path that starts with an underscore"; fi
unset -f docker timeout m2_addr m2_container m2_volume m2_run_node log

# The pure functions of the private nodes (topology.sh), in a shell that sources it: from the root
# of the tree, as every runner does.
# shellcheck disable=SC2329 # called by run
in_topology() ( cd "$FLOWS/../.." && . e2e/flows/_m2_common/topology.sh && "$@" )
run in_topology m2_pnet_row network-id
CASES=$((CASES + 1)); out_is 70726976617465 || wrong "HP12 the network id of the fixed key file is '$(cat "$WORK/out")'"
run in_topology m2_pnet_row no-such-row
expect "HP12 a row that is not there stops the run" 2 "$RC"
PRIVATE_LINE='INFO pigeon_node: private network listening network="70" addr=/ip4/10.0.0.7/tcp/4002/p2p/12D3KooWa'
run in_topology m2_private_addr_of "$(printf 'INFO private network listening addr=/ip4/127.0.0.1/tcp/4002/p2p/12D3KooWa\n%s' "$PRIVATE_LINE")" 4002
expect "HP12 the one private address that is not a loopback one is read" 0 "$RC"
CASES=$((CASES + 1)); out_is /ip4/10.0.0.7/tcp/4002/p2p/12D3KooWa || wrong "HP12 the private address is '$(cat "$WORK/out")'"
run in_topology m2_private_addr_of "$PRIVATE_LINE" 4001
expect "HP12 an address on another port is not the private one" 1 "$RC"
run in_topology m2_private_addr_of "" 4002
expect "HP12 an empty log has no private address" 1 "$RC"
run in_topology m2_all_different a b c
expect "HP12 three different PeerIds are different" 0 "$RC"
run in_topology m2_all_different a b a
expect "HP12 a PeerId that two nodes have is found" 1 "$RC"
run in_topology m2_all_different a ""
expect "HP12 a missing PeerId is not a different one" 1 "$RC"

if [ "$CASES" -lt 60 ]; then
  echo "selftest: only $CASES cases ran" >&2
  exit 2
fi

if [ "$CONTROL" = 0 ]; then
  if [ "$FAILS" -gt 0 ]; then
    echo "selftest: $FAILS of $CASES cases failed (control=0)" >&2
    exit 1
  fi
  echo "selftest: $CASES cases passed (control=0)"
  exit 0
fi

# Control: every planted bug must have a group with cases, and at least one of
# the cases of that group must have gone wrong.
missed=""
caught=0
for bug in $PLANTED; do
  case " $USED " in
    *" $bug "*) ;;
    *) echo "selftest: control: planted bug '$bug' has no group of cases" >&2; missed="$missed $bug"; continue ;;
  esac
  eval "wrong_count=\$WRONG_$bug"
  # shellcheck disable=SC2154 # wrong_count is set by the eval on the line above
  if [ "$wrong_count" -gt 0 ]; then
    caught=$((caught + 1))
    echo "selftest: control: bug in $bug caught by $wrong_count case(s)" >&2
  else
    missed="$missed $bug"
    echo "selftest: control: bug in $bug NOT caught by any case of its group" >&2
  fi
done
if [ -n "$missed" ]; then
  echo "selftest: control FAILED TO CATCH:$missed (the cases are too weak)" >&2
  exit 3
fi
if [ "$FAILS" -eq 0 ]; then
  echo "selftest: control: no case failed with the buggy checks (the control is inert)" >&2
  exit 0
fi
echo "selftest: control: all $caught planted bugs caught by name ($FAILS wrong cases); this failure is the expected result" >&2
exit 1
