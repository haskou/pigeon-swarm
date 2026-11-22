#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the pure functions of flows F04 and F05 (parse.sh): each
# has a case that must pass and cases that must be refused, so a function that
# accepts everything is caught.
#
#   e2e/flows/f04_unlock_with_factor/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=parse.sh
. "$HERE/parse.sh"
# The flag functions of the runs and the probe need the names of a run and `die`.
die() { echo "selftest: die: $*" >&2; exit 2; }
F01_NETWORK=net; F01_CLI_MEMORY=768m; F01_PROFILE_VOLUME=prof; F04_BUS_VOLUME=bus
# shellcheck source=cli.sh
. "$HERE/cli.sh"
# The scan functions report through `pass`, `fail` and `log`; here they count.
PASSES=0; FAILED=0
pass() { PASSES=$((PASSES + 1)); }
fail() { FAILED=$((FAILED + 1)); }
log() { :; }
# shellcheck source=../../harness/canary.sh
. "$HERE/../../harness/canary.sh"
# shellcheck source=../../harness/flow_scan.sh
. "$HERE/../../harness/flow_scan.sh"
# shellcheck source=scan.sh
. "$HERE/scan.sh"
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f04-selftest.XXXXXX") || { echo "selftest: mktemp failed (reason above)" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT

FAILS=0
CASES=0
# expect <name> <expected exit> <expected output> <actual exit> <actual output>
expect() {
  CASES=$((CASES + 1))
  if [ "$2" != "$4" ] || [ "$3" != "$5" ]; then
    FAILS=$((FAILS + 1))
    echo "selftest: FAIL $1: expected exit $2 and '$3', got exit $4 and '$5'" >&2
  fi
}
# run <function> <args>...: sets RC and OUT.
run() {
  RC=0
  OUT=$("$@") || RC=$?
}

NAME=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
[ "${#NAME}" -eq 144 ] || { echo "selftest: the fixture name is not 144 digits" >&2; exit 2; }

# ---- the locator -------------------------------------------------------------
printf '\001\020pigeon-swarm-t1:%s' "$NAME" >"$WORK/locator"
run f04_locator_name "$WORK/locator"
expect "a locator names its item" 0 "$NAME" "$RC" "$OUT"
printf '\001\040pigeon-swarm-t1:%s' "$NAME" >"$WORK/locator-kind"
run f04_locator_name "$WORK/locator-kind"
expect "a locator of another kind is refused" 1 "" "$RC" "$OUT"
printf '\002\020pigeon-swarm-t1:%s' "$NAME" >"$WORK/locator-version"
run f04_locator_name "$WORK/locator-version"
expect "a locator of another version is refused" 1 "" "$RC" "$OUT"
printf '\001\020another-prefix:%s' "$NAME" >"$WORK/locator-prefix"
run f04_locator_name "$WORK/locator-prefix"
expect "a payload without the prefix is refused" 1 "" "$RC" "$OUT"
printf '\001\020pigeon-swarm-t1:%s' "${NAME%?}" >"$WORK/locator-short"
run f04_locator_name "$WORK/locator-short"
expect "a short name is refused" 1 "" "$RC" "$OUT"
printf '\001\020pigeon-swarm-t1:%sx' "$NAME" >"$WORK/locator-long"
run f04_locator_name "$WORK/locator-long"
expect "a name with a trailing byte is refused" 1 "" "$RC" "$OUT"
printf '\001\020pigeon-swarm-t1:%s' "$(printf '%s' "$NAME" | tr 'a-f' 'A-F')" >"$WORK/locator-upper"
run f04_locator_name "$WORK/locator-upper"
expect "upper-case hex is not the canonical name" 1 "" "$RC" "$OUT"
: >"$WORK/locator-empty"
run f04_locator_name "$WORK/locator-empty"
expect "an empty file is refused" 1 "" "$RC" "$OUT"
run f04_locator_name "$WORK/missing"
expect "a missing file is refused" 1 "" "$RC" "$OUT"

# ---- the key file ------------------------------------------------------------
printf '\001\001\001\020rest' >"$WORK/key-t1"
run f04_key_file_kind "$WORK/key-t1"
expect "the kind byte of a T1 key file" 0 "10" "$RC" "$OUT"
printf '\001\001\003\040rest' >"$WORK/key-t2"
run f04_key_file_kind "$WORK/key-t2"
expect "the kind byte of a T2 key file" 0 "20" "$RC" "$OUT"
printf '\001\001\003' >"$WORK/key-short"
run f04_key_file_kind "$WORK/key-short"
expect "a key file too short for a kind is refused" 1 "" "$RC" "$OUT"

# ---- the oracle --------------------------------------------------------------
run f04_single_number "1"
expect "one number" 0 "1" "$RC" "$OUT"
run f04_single_number ""
expect "no number is refused" 1 "" "$RC" "$OUT"
run f04_single_number "1 2"
expect "two numbers are refused" 1 "" "$RC" "$OUT"
run f04_single_number "one"
expect "a word is refused" 1 "" "$RC" "$OUT"

PATH_OF_ITEM=/org/freedesktop/secrets/collection/login/7
run f04_item_path "unlocked $PATH_OF_ITEM"
expect "one unlocked item" 0 "$PATH_OF_ITEM" "$RC" "$OUT"
run f04_item_path ""
expect "no item is refused" 1 "" "$RC" "$OUT"
run f04_item_path "locked $PATH_OF_ITEM"
expect "a locked item is refused" 1 "" "$RC" "$OUT"
run f04_item_path "unlocked $PATH_OF_ITEM
unlocked /org/freedesktop/secrets/collection/login/8"
expect "two items are refused" 1 "" "$RC" "$OUT"
run f04_item_path "unlocked $PATH_OF_ITEM
locked /org/freedesktop/secrets/collection/login/8"
expect "an unlocked and a locked item are refused" 1 "" "$RC" "$OUT"
run f04_item_path "unlocked /not/a/secret"
expect "a path outside the Secret Service is refused" 1 "" "$RC" "$OUT"

VALUE=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
run f04_item_value "$VALUE"
expect "a value of 64 hex digits" 0 "$VALUE" "$RC" "$OUT"
run f04_item_value "${VALUE%?}"
expect "a short value is refused" 1 "" "$RC" "$OUT"
run f04_item_value "$(printf '%s' "$VALUE" | tr 'a-f' 'A-F')"
expect "an upper-case value is refused" 1 "" "$RC" "$OUT"
run f04_item_value 0000000000000000000000000000000000000000000000000000000000000000
expect "an all-zero value is refused" 1 "" "$RC" "$OUT"
run f04_item_value ""
expect "no value is refused" 1 "" "$RC" "$OUT"

run f04_other_value "$VALUE"
CASES=$((CASES + 1))
if [ "$RC" -ne 0 ] || [ "${#OUT}" -ne 64 ] || [ "$OUT" = "$VALUE" ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL another value is 64 digits and differs (exit $RC, '$OUT')" >&2
fi
OTHER_ONE=$OUT
run f04_other_value "$OTHER_ONE"
CASES=$((CASES + 1))
if [ "$RC" -ne 0 ] || [ "${#OUT}" -ne 64 ] || [ "$OUT" = "$OTHER_ONE" ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL another value of the first answer differs from it too (exit $RC, '$OUT')" >&2
fi
run f04_other_value "short"
expect "another value of a short one is refused" 1 "" "$RC" "$OUT"

# ---- the raw bytes ----------------------------------------------------------
# A value with NUL and newline bytes in it: the scan must find all 32 bytes, which
# no line-oriented pattern can hold.
NUL_NEWLINE_HEX=00112233445566770a8899aabbccddee00112233445566778899aabbccddee0a
RC=0
f04_raw_bytes "$NUL_NEWLINE_HEX" >"$WORK/raw-bytes" || RC=$?
CASES=$((CASES + 1))
if [ "$RC" -ne 0 ] || [ "$(od -An -v -tx1 "$WORK/raw-bytes" | tr -d ' \n')" != "$NUL_NEWLINE_HEX" ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL f04_raw_bytes writes the 32 bytes of the value, NUL and newline included (exit $RC)" >&2
fi
run f04_raw_bytes "${NUL_NEWLINE_HEX%?}"
expect "raw bytes of a short value are refused" 1 "" "$RC" "$OUT"
run f04_raw_bytes "$(printf '%s' "$NUL_NEWLINE_HEX" | tr '0' 'g')"
expect "raw bytes of a value that is not hex are refused" 1 "" "$RC" "$OUT"
run f04_raw_bytes "$(printf '%s' "$NUL_NEWLINE_HEX" | tr 'a-f' 'A-F')"
expect "raw bytes of an upper-case value are refused" 1 "" "$RC" "$OUT"

mkdir -p "$WORK/raw-hit/sub" "$WORK/raw-clean" "$WORK/raw-near"
{ printf 'core\n\000'; f04_raw_bytes "$NUL_NEWLINE_HEX"; printf '\000end\n'; } >"$WORK/raw-hit/sub/dump with space.bin"
printf 'nothing here\n' >"$WORK/raw-hit/sub/clean.txt"
run f04_raw_scan "$NUL_NEWLINE_HEX" "$WORK/raw-hit"
expect "the raw bytes with a NUL and a newline are found in a nested file" 1 "$WORK/raw-hit/sub/dump with space.bin" "$RC" "$OUT"
run f04_raw_scan "$NUL_NEWLINE_HEX" "$WORK/raw-hit/sub/dump with space.bin"
expect "the raw bytes are found in a file given by name" 1 "$WORK/raw-hit/sub/dump with space.bin" "$RC" "$OUT"
printf 'only text, no bytes of the value\n' >"$WORK/raw-clean/text.txt"
run f04_raw_scan "$NUL_NEWLINE_HEX" "$WORK/raw-clean"
expect "a directory without the raw bytes is clean" 0 "" "$RC" "$OUT"
# The first byte differs: 32 bytes that are not the value are not a hit.
NEAR_HEX=ff${NUL_NEWLINE_HEX#??}
f04_raw_bytes "$NEAR_HEX" >"$WORK/raw-near/near.bin"
run f04_raw_scan "$NUL_NEWLINE_HEX" "$WORK/raw-near"
expect "a value that differs in its first byte is not a hit" 0 "" "$RC" "$OUT"
# 31 of the 32 bytes at the end of a file are not the value either.
{ printf 'x'; f04_raw_bytes "$NUL_NEWLINE_HEX" | head -c 31; } >"$WORK/raw-near/cut.bin"
run f04_raw_scan "$NUL_NEWLINE_HEX" "$WORK/raw-near/cut.bin"
expect "a value cut one byte short is not a hit" 0 "" "$RC" "$OUT"
run f04_raw_scan "$NUL_NEWLINE_HEX"
expect "a raw scan without paths proves nothing" 2 "" "$RC" "$OUT"
run f04_raw_scan "$NUL_NEWLINE_HEX" "$WORK/missing"
expect "a raw scan of a missing path proves nothing" 2 "" "$RC" "$OUT"
run f04_raw_scan "${NUL_NEWLINE_HEX%?}" "$WORK/raw-hit"
expect "a raw scan of a short value proves nothing" 2 "" "$RC" "$OUT"
run f04_raw_scan "$(printf '%s' "$NUL_NEWLINE_HEX" | tr 'a-f' 'A-F')" "$WORK/raw-hit"
expect "a raw scan of an upper-case value proves nothing" 2 "" "$RC" "$OUT"

# ---- the raw scan inside the scan and its control -------------------------
# scan_place (with the T1 search of f04_item_scan as its SCAN_EXTRA) and
# f04_raw_control, driven with the real canary scan, so a place that skips the raw
# search, or a control that cannot fire, is caught here.
SCAN_VALUE=00112233445566770a8899aabbccddee00112233445566778899aabbccddee0a
F01_DIR="$WORK/scan-dir"; F01_TMP="$WORK/scan-tmp"
mkdir -p "$F01_DIR" "$F01_TMP" "$WORK/place-leak" "$WORK/place-clean"
printf 'a-pattern-of-sixteen-bytes-or-more\n' >"$WORK/place-patterns"
{ printf 'dump\000'; f04_raw_bytes "$SCAN_VALUE"; printf '\n'; } >"$WORK/place-leak/dump.bin"
printf 'clean\n' >"$WORK/place-clean/clean.txt"
F04_ITEM_VALUE=$SCAN_VALUE
SCAN_RAW_PATTERNS=""; SCAN_EXTRA=f04_item_scan
PASSES=0; FAILED=0
scan_place T place-leak "$WORK/place-patterns" "$WORK/place-leak" 2>/dev/null
CASES=$((CASES + 1))
if [ "$PASSES" -ne 0 ] || [ "$FAILED" -ne 1 ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL a place that holds the raw T1 value fails its scan ($PASSES passed, $FAILED failed)" >&2
fi
PASSES=0; FAILED=0
scan_place T place-clean "$WORK/place-patterns" "$WORK/place-clean" 2>/dev/null
CASES=$((CASES + 1))
if [ "$PASSES" -ne 1 ] || [ "$FAILED" -ne 0 ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL a clean place passes its scan ($PASSES passed, $FAILED failed)" >&2
fi
F04_ITEM_VALUE=""
PASSES=0; FAILED=0
scan_place T place-leak "$WORK/place-patterns" "$WORK/place-leak" 2>/dev/null
CASES=$((CASES + 1))
if [ "$PASSES" -ne 1 ] || [ "$FAILED" -ne 0 ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL without a T1 value (flow F05) the scan has no raw search ($PASSES passed, $FAILED failed)" >&2
fi
F04_ITEM_VALUE=$SCAN_VALUE
PASSES=0; FAILED=0
f04_raw_control T 2>/dev/null
CASES=$((CASES + 1))
if [ "$PASSES" -ne 2 ] || [ "$FAILED" -ne 0 ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL the raw control finds the planted value and not another one ($PASSES passed, $FAILED failed)" >&2
fi

# ---- the shared scan of flow_scan.sh: controls, raw patterns, collection -------
# scan_counts <name> <passes> <fails> <command>...: runs the command with `pass` and
# `fail` counting; it must pass <passes> checks and fail <fails>.
scan_counts() {
  sc_name=$1; sc_passes=$2; sc_fails=$3; shift 3
  PASSES=0; FAILED=0
  "$@" 2>/dev/null
  CASES=$((CASES + 1))
  if [ "$PASSES" -ne "$sc_passes" ] || [ "$FAILED" -ne "$sc_fails" ]; then
    FAILS=$((FAILS + 1)); echo "selftest: FAIL $sc_name (expected $sc_passes passed and $sc_fails failed, got $PASSES and $FAILED)" >&2
  fi
}
F04_ITEM_VALUE=""; SCAN_RAW_PATTERNS=""; SCAN_EXTRA=""
mkdir -p "$WORK/ctl-leak" "$WORK/ctl-clean"
printf 'leak a-pattern-of-sixteen-bytes-or-more\n' >"$WORK/ctl-leak/leak.txt"
printf 'clean\n' >"$WORK/ctl-clean/clean.txt"
scan_counts "a control finds a planted text secret" 1 0 scan_control T ctl "$WORK/place-patterns" "$WORK/ctl-leak"
scan_counts "a control that finds nothing in a planted place fails" 0 1 scan_control T ctl "$WORK/place-patterns" "$WORK/ctl-clean"
scan_counts "a control with a missing patterns file fails" 0 1 scan_control T ctl "$WORK/no-patterns" "$WORK/ctl-leak"
scan_counts "a place with a text leak fails" 0 1 scan_place T ctl "$WORK/place-patterns" "$WORK/ctl-leak"
scan_counts "a place with a missing path fails" 0 1 scan_place T ctl "$WORK/place-patterns" "$WORK/no-such-place"
# The raw bytes of a key (no text form of them is in the file): only the scan with
# a raw patterns file sees them, and a raw patterns file that is gone is no scan.
canary_bytes_patterns_file "$WORK/key-text" "$WORK/key-raw" "$SCAN_VALUE" || { echo "selftest: cannot build the key patterns" >&2; exit 2; }
scan_counts "without a raw patterns file a place of raw bytes is not seen" 1 0 scan_place T raw "$WORK/key-text" "$WORK/place-leak"
SCAN_RAW_PATTERNS="$WORK/key-raw"
scan_counts "with a raw patterns file a place of raw bytes fails" 0 1 scan_place T raw "$WORK/key-text" "$WORK/place-leak"
scan_counts "with a raw patterns file a clean place passes" 1 0 scan_place T raw "$WORK/key-text" "$WORK/place-clean"
scan_counts "with a raw patterns file a control finds the raw bytes" 1 0 scan_control T raw "$WORK/key-text" "$WORK/place-leak"
SCAN_RAW_PATTERNS="$WORK/no-raw-patterns"
scan_counts "a raw patterns file that is missing fails a clean place" 0 1 scan_place T raw "$WORK/key-text" "$WORK/place-clean"
SCAN_RAW_PATTERNS=""
# collect_run_output: both streams go to their places, the docker logs only when
# asked, and a missing file is refused.
F01_DIR="$WORK/collect-dir"; F01_TMP="$WORK/collect-tmp"
mkdir -p "$F01_DIR/run-a" "$F01_TMP"
for CO_FILE in stdout stderr docker.stdout docker.stderr; do printf '%s\n' "$CO_FILE" >"$F01_DIR/run-a/$CO_FILE"; done
RC=0; collect_run_output run-a out-place err-place || RC=$?
CASES=$((CASES + 1))
if [ "$RC" -ne 0 ] || [ ! -f "$F01_TMP/out-place/run-a.stdout" ] || [ ! -f "$F01_TMP/err-place/run-a.stderr" ] \
  || [ -e "$F01_TMP/out-place/run-a.docker.stdout" ] || [ -e "$F01_TMP/err-place/run-a.docker.stderr" ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL collect_run_output copies the two streams and no docker logs (exit $RC)" >&2
fi
RC=0; collect_run_output run-a out-place err-place docker || RC=$?
CASES=$((CASES + 1))
if [ "$RC" -ne 0 ] || [ "$(cat "$F01_TMP/out-place/run-a.docker.stdout")" != docker.stdout ] || [ "$(cat "$F01_TMP/err-place/run-a.docker.stderr")" != docker.stderr ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL collect_run_output with docker copies the logs of the container (exit $RC)" >&2
fi
rm "$F01_DIR/run-a/docker.stderr"
RC=0; collect_run_output run-a out-place err-place docker 2>/dev/null || RC=$?
CASES=$((CASES + 1))
if [ "$RC" -ne 1 ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL collect_run_output refuses a run that lacks a docker log (exit $RC)" >&2
fi
RC=0; collect_run_output run-none out-place err-place 2>/dev/null || RC=$?
CASES=$((CASES + 1))
if [ "$RC" -ne 1 ]; then
  FAILS=$((FAILS + 1)); echo "selftest: FAIL collect_run_output refuses a run that does not exist (exit $RC)" >&2
fi

# ---- the flags of the runs and the S3 probe ----------------------------------
run f04_bus_arguments bus
expect "the bus arguments are exactly the read-only bus volume" 0 "-v bus:/run/user/65532:ro" "$RC" "$OUT"
run f04_bus_arguments no-bus
expect "a run without the bus has no bus arguments" 0 "" "$RC" "$OUT"
BUS_FLAGS="--network net --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory 768m -v prof:/profile -v bus:/run/user/65532:ro"
run f04_cli_flags bus
expect "the flags of a run with the bus are the pinned ones (no pid, ipc, env or extra mount)" 0 "$BUS_FLAGS" "$RC" "$OUT"
run f04_cli_flags no-bus
expect "the flags of a run without the bus have no bus volume" 0 "--network net --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory 768m -v prof:/profile " "$RC" "$OUT"
for FLAG_WORD in " --pid " --pid= " --ipc " --ipc= --privileged --cap-add --env " -e " --device --volumes-from; do
  run f04_cli_flags bus
  CASES=$((CASES + 1))
  case "$OUT" in *"$FLAG_WORD"*) FAILS=$((FAILS + 1)); echo "selftest: FAIL the flags of a run hold '$FLAG_WORD'" >&2 ;; esac
done
EXPECTED_MOUNTS_BUS=$(f04_expected_mounts bus)
run f04_expected_mounts bus
expect "a run with the bus mounts the profile and the image's share read-write and the bus read-only" 0 "volume prof /profile true
volume anonymous /share true
volume bus /run/user/65532 false" "$RC" "$OUT"
run f04_expected_mounts no-bus
expect "a run without the bus mounts only the profile and the image's share" 0 "volume prof /profile true
volume anonymous /share true" "$RC" "$OUT"

run f04_isolation_problem "" "private" "volume bus /run/user/65532 false
volume anonymous /share true
volume prof /profile true" "$EXPECTED_MOUNTS_BUS"
expect "a private run with the expected mounts, in any order, is isolated" 0 "" "$RC" "$OUT"
run f04_isolation_problem "" "" "$EXPECTED_MOUNTS_BUS" "$EXPECTED_MOUNTS_BUS"
expect "an empty ipc mode is isolated too" 0 "" "$RC" "$OUT"
run f04_isolation_problem "container:abc" "private" "$EXPECTED_MOUNTS_BUS" "$EXPECTED_MOUNTS_BUS"
expect "a shared pid namespace is refused" 1 "its pid mode is 'container:abc', not its own namespace" "$RC" "$OUT"
run f04_isolation_problem "host" "private" "$EXPECTED_MOUNTS_BUS" "$EXPECTED_MOUNTS_BUS"
expect "the host pid namespace is refused" 1 "its pid mode is 'host', not its own namespace" "$RC" "$OUT"
run f04_isolation_problem "" "host" "$EXPECTED_MOUNTS_BUS" "$EXPECTED_MOUNTS_BUS"
expect "the host ipc namespace is refused" 1 "its ipc mode is 'host', not private" "$RC" "$OUT"
run f04_isolation_problem "" "container:abc" "$EXPECTED_MOUNTS_BUS" "$EXPECTED_MOUNTS_BUS"
expect "a shared ipc namespace is refused" 1 "its ipc mode is 'container:abc', not private" "$RC" "$OUT"
run f04_isolation_problem "" "private" "volume prof /profile true
volume anonymous /share true
volume bus /run/user/65532 true" "$EXPECTED_MOUNTS_BUS"
CASES=$((CASES + 1))
if [ "$RC" -ne 1 ]; then FAILS=$((FAILS + 1)); echo "selftest: FAIL a read-write bus mount is refused (exit $RC)" >&2; fi
run f04_isolation_problem "" "private" "volume prof /profile true
volume anonymous /share true
volume bus /run/user/65532 false
volume keyring-home /keyring-home false" "$EXPECTED_MOUNTS_BUS"
CASES=$((CASES + 1))
if [ "$RC" -ne 1 ]; then FAILS=$((FAILS + 1)); echo "selftest: FAIL an extra mount is refused (exit $RC)" >&2; fi
run f04_isolation_problem "" "private" "volume prof /profile true
volume anonymous /share true" "$EXPECTED_MOUNTS_BUS"
CASES=$((CASES + 1))
if [ "$RC" -ne 1 ]; then FAILS=$((FAILS + 1)); echo "selftest: FAIL a missing mount is refused (exit $RC)" >&2; fi
HEX64=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
run f04_anonymous_mounts "volume $HEX64 /share true
volume prof /profile true
volume $HEX64 /keyring-home false"
expect "an anonymous volume loses its hash and a named one keeps its name" 0 "volume anonymous /share true
volume prof /profile true
volume anonymous /keyring-home false" "$RC" "$OUT"
run f04_isolation_problem "" "private" "" ""
CASES=$((CASES + 1))
if [ "$RC" -ne 1 ]; then FAILS=$((FAILS + 1)); echo "selftest: FAIL an empty expectation is refused (exit $RC)" >&2; fi

CLEAN_PROBE="keyring_processes=0 keyring_data=absent proc_roots=0 environ_other=0 bus=socket"
SHARED_PROBE="keyring_processes=3 keyring_data=absent proc_roots=3 environ_other=3 bus=socket"
run f04_probe_isolated "$CLEAN_PROBE"
expect "a probe that saw nothing of the sidecar is isolated" 0 "" "$RC" "$OUT"
run f04_probe_isolated "keyring_processes=1 keyring_data=absent proc_roots=0 environ_other=0 bus=socket"
expect "a probe that saw a daemon is not isolated" 1 "" "$RC" "$OUT"
run f04_probe_isolated "keyring_processes=0 keyring_data=absent proc_roots=1 environ_other=0 bus=socket"
expect "a probe that saw a process root with the keyring home is not isolated" 1 "" "$RC" "$OUT"
run f04_probe_isolated "keyring_processes=0 keyring_data=absent proc_roots=0 environ_other=1 bus=socket"
expect "a probe that read another environment is not isolated" 1 "" "$RC" "$OUT"
run f04_probe_isolated "keyring_processes=0 keyring_data=present proc_roots=0 environ_other=0 bus=socket"
expect "a probe that saw the keyring home at its own root is not isolated" 1 "" "$RC" "$OUT"
run f04_probe_isolated "keyring_processes=0 keyring_data=absent proc_roots=0 environ_other=0 bus=missing"
expect "a probe without the bus socket is not isolated" 1 "" "$RC" "$OUT"
run f04_probe_isolated ""
expect "a probe that printed nothing is not isolated" 1 "" "$RC" "$OUT"
run f04_probe_sees_sidecar "$SHARED_PROBE"
expect "the control probe that saw the daemons and the keyring home sees the sidecar" 0 "" "$RC" "$OUT"
run f04_probe_sees_sidecar "$CLEAN_PROBE"
expect "the control probe that saw nothing does not see the sidecar" 1 "" "$RC" "$OUT"
run f04_probe_sees_sidecar "keyring_processes=3 keyring_data=absent proc_roots=0 environ_other=3 bus=socket"
expect "the control probe without a process root of the keyring home does not see it" 1 "" "$RC" "$OUT"
run f04_probe_sees_sidecar "keyring_processes=0 keyring_data=absent proc_roots=2 environ_other=3 bus=socket"
expect "the control probe without a daemon does not see the sidecar" 1 "" "$RC" "$OUT"
run f04_probe_sees_sidecar "keyring_processes=3 keyring_data=absent proc_roots=3 environ_other=0 bus=socket"
expect "the control probe without a readable environment does not see the sidecar" 1 "" "$RC" "$OUT"
run f04_probe_sees_sidecar "keyring_processes=3 keyring_data=absent proc_roots=3 environ_other=3 bus=missing"
expect "the control probe without the bus socket does not see the sidecar" 1 "" "$RC" "$OUT"
run f04_probe_sees_sidecar "keyring_processes=x keyring_data=absent proc_roots=2 environ_other=3 bus=socket"
expect "a control probe with a field that is not a number is refused" 1 "" "$RC" "$OUT"
run f04_probe_sees_sidecar ""
expect "a control probe that printed nothing is refused" 1 "" "$RC" "$OUT"
run f04_probe_field "$SHARED_PROBE" proc_roots
expect "a probe field is read by its key" 0 "3" "$RC" "$OUT"
run f04_probe_field "$SHARED_PROBE" nothing
expect "a probe field that is not there is refused" 1 "" "$RC" "$OUT"

# The probe and the runs take their flags from f04_cli_flags and keep none of their
# own: a source that names a hardening flag outside it, or a docker run that does
# not call it, is a binding that can drift (the flags above are pinned only there).
CASES=$((CASES + 1))
if [ "$(grep -c -e '--cap-drop' -e '--read-only' -e '--security-opt' -e '--network' "$HERE/probe.sh")" -ne 0 ] \
  || ! grep -q 'f04_cli_flags bus' "$HERE/probe.sh"; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL probe.sh takes its docker flags from f04_cli_flags and names none of its own" >&2
fi
CASES=$((CASES + 1))
if [ "$(grep -c 'f04_cli_flags "\$' "$HERE/cli.sh")" -ne 2 ] || [ "$(grep -c 'f04_assert_run_isolation "\$' "$HERE/cli.sh")" -ne 2 ] || [ "$(grep -c -e '--cap-drop' -e '--read-only' "$HERE/cli.sh")" -ne 1 ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL the two CLI runners call f04_cli_flags and f04_assert_run_isolation, and only f04_cli_flags holds the hardening flags" >&2
fi

# The planted control of the probe: the flow calls its step, and the step shares the
# sidecar's pid namespace (without it the control would show a clean probe).
CASES=$((CASES + 1))
# shellcheck disable=SC2016 # the text searched for holds a variable name, not its value
if [ "$(grep -c '^  f04_step_isolation_control$' "$HERE/flow.sh")" -ne 1 ] \
  || [ "$(grep -c -F 'f04_probe_run probe-isolation-control --pid "container:$F04_SIDECAR"' "$HERE/probe.sh")" -ne 1 ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL the flow runs the planted S3 control and the control shares the sidecar's pid namespace" >&2
fi

# ---- the streams -------------------------------------------------------------
printf 'pigeon-cli: the password or the device key is wrong\n' >"$WORK/stream"
run f04_stream_has "$WORK/stream" "the password or the device key is wrong"
expect "a text on a line is found" 0 "" "$RC" "$OUT"
run f04_stream_has "$WORK/stream" "unlock it and try again"
expect "a text that is not there is not found" 1 "" "$RC" "$OUT"
run f04_stream_lacks "$WORK/stream" "unlock it and try again"
expect "a text that is not there is lacking" 0 "" "$RC" "$OUT"
run f04_stream_lacks "$WORK/stream" "device key is wrong"
expect "a text that is there is not lacking" 1 "" "$RC" "$OUT"
run f04_stream_lacks "$WORK/missing" "anything"
expect "a missing stream is not a clean one" 1 "" "$RC" "$OUT"

# ---- the closed list of the PASS lines of a run (f04_missing_passes) -----------
f04_required_passes >"$WORK/required"
cp "$WORK/required" "$WORK/required-list"
CASES=$((CASES + 1))
if [ "$(grep -c '' "$WORK/required")" -lt 19 ] || [ "$(sort "$WORK/required" | uniq -d | grep -c '')" -ne 0 ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL the required PASS lines are at least 19 and none is listed twice" >&2
fi
run f04_missing_passes "$WORK/required"
expect "a ledger with every required line once is complete" 0 "" "$RC" "$OUT"
{ cat "$WORK/required"; echo "F04: a line that is not required"; } >"$WORK/ledger-extra"
run f04_missing_passes "$WORK/ledger-extra"
expect "a ledger with an extra line is complete" 0 "" "$RC" "$OUT"
while IFS= read -r required_line; do
  grep -v -x -F -e "$required_line" "$WORK/required" >"$WORK/ledger-short"
  run f04_missing_passes "$WORK/ledger-short"
  expect "a run that did not print '$required_line' is refused and names it" 1 "$required_line (printed 0 times)" "$RC" "$OUT"
  { cat "$WORK/required"; echo "$required_line"; } >"$WORK/ledger-twice"
  run f04_missing_passes "$WORK/ledger-twice"
  expect "a run that printed '$required_line' twice is refused and names it" 1 "$required_line (printed 2 times)" "$RC" "$OUT"
done <"$WORK/required-list"
: >"$WORK/ledger-empty"
run f04_missing_passes "$WORK/ledger-empty"
CASES=$((CASES + 1))
if [ "$RC" -ne 1 ] || [ "$(printf '%s\n' "$OUT" | grep -c '')" -ne "$(grep -c '' "$WORK/required")" ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL an empty ledger misses every required line (exit $RC)" >&2
fi
run f04_missing_passes "$WORK/no-such-ledger"
expect "a ledger that cannot be read never passes" 2 "" "$RC" "$OUT"
# The run writes the ledger from `pass` and asks for the check once after the scan:
# a run.sh that dropped either would make the closed list decoration.
CASES=$((CASES + 1))
# shellcheck disable=SC2016 # the text searched for holds a variable name, not its value
if [ "$(grep -c -F '>>"$ART/pass-ledger.txt"' "$HERE/run.sh")" -ne 1 ] \
  || [ "$(grep -c -F 'f04_missing_passes "$ART/pass-ledger.txt"' "$HERE/run.sh")" -ne 1 ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL run.sh writes the ledger of PASS lines and checks the closed list once" >&2
fi

if [ "$FAILS" -gt 0 ]; then
  echo "selftest: $FAILS of $CASES cases failed" >&2
  exit 1
fi
echo "selftest: $CASES cases passed" >&2
