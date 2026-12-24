# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F04 and F05: the texts the CLI must show and the checks on one run.
# Functions only, sourced by the flow.sh of both flows. Needs `pass`,
# `fail` and the helpers of parse.sh and cli.sh. The texts are the ones of ADR 0008
# section 2.3 (the table and rule 1) and of the CLI (crates/cli/src/profile.rs and
# credentials.rs), written out here on purpose: a changed text must fail the flow,
# not follow the code.

F04_RETRY_TEXT='The key store is not available right now; unlock it and try again'
F04_RESTORE_TEXT='The device key is unavailable; restore from your seed'
F04_WRONG_TEXT='the password or the device key is wrong'

# f04_stdout_is <name> <text>: the run's standard output is exactly that one line.
f04_stdout_is() {
  [ "$(cat "$F01_DIR/$1/stdout")" = "$2" ]
}

# The texts the flows compare with (a variable below a function: shellcheck takes a
# directive above the first command of a file as file-wide).
# shellcheck disable=SC2034 # read by the flow.sh of F04 and F05, which source this file
F04_T1_NOTICE='This device has no hardware key store. Your key is protected by your system login only.'
# shellcheck disable=SC2034 # read by the flow.sh of F04 and F05, which source this file
F04_T2_BANNER='No hardware or system key store protects this account. Your data depends on your password alone. Use a long password.'
# shellcheck disable=SC2034 # read by the flow.sh of F04 and F05, which source this file
F04_UNLOCKED_T1='profile unlocked: key protection os-keychain'
# shellcheck disable=SC2034 # read by the flow.sh of F04 and F05, which source this file
F04_UNLOCKED_T2='profile unlocked: key protection password-only'
# shellcheck disable=SC2034 # read by the flow.sh of F04 and F05, which source this file
F04_CHANGED='password changed'

# f04_check_unlocked <flow label> <name> <expected line> <what>: the run exited 0
# and printed the expected line, and only that line, on standard output.
f04_check_unlocked() {
  cu4_label=$1; cu4_name=$2; cu4_line=$3; cu4_what=$4
  if [ "$F01_RC" -eq 0 ] && f04_stdout_is "$cu4_name" "$cu4_line"; then
    pass "$cu4_label: $cu4_what"
  else
    fail "$cu4_label: $cu4_what (exit $F01_RC, expected the line '$cu4_line', $F01_DIR/$cu4_name)"
  fi
}

# f04_check_refused <flow label> <name> <expected text> <what> [forbidden text]...:
# the run exited non-zero, did not unlock, and said the expected text on standard
# error and none of the forbidden ones. Standard output is empty: a refused run
# prints no success line.
f04_check_refused() {
  cr4_label=$1; cr4_name=$2; cr4_text=$3; cr4_what=$4; shift 4
  cr4_ok=1
  [ "$F01_RC" -ne 0 ] || cr4_ok=0
  [ ! -s "$F01_DIR/$cr4_name/stdout" ] || cr4_ok=0
  f04_stream_has "$F01_DIR/$cr4_name/stderr" "$cr4_text" || cr4_ok=0
  for cr4_forbidden in "$@"; do
    f04_stream_lacks "$F01_DIR/$cr4_name/stderr" "$cr4_forbidden" || cr4_ok=0
  done
  if [ "$cr4_ok" -eq 1 ]; then
    pass "$cr4_label: $cr4_what"
  else
    fail "$cr4_label: $cr4_what (exit $F01_RC, expected '$cr4_text' on standard error and nothing on standard output, $F01_DIR/$cr4_name)"
  fi
}

# f04_check_wrong_text <flow label> <name> <what>: a refusal for a wrong password or
# a wrong factor: the one text of both, never the retry or the restore text.
f04_check_wrong_text() {
  f04_check_refused "$1" "$2" "$F04_WRONG_TEXT" "$3" "$F04_RETRY_TEXT" "$F04_RESTORE_TEXT"
}

# f04_check_same_files <flow label> <directory A> <directory B> <file name>... : the
# named files of two collections of the profile volume are byte for byte equal.
f04_check_same_files() {
  cs4_label=$1; cs4_a=$2; cs4_b=$3; shift 3
  for cs4_file in "$@"; do
    if [ -s "$cs4_a/$cs4_file" ] && cmp -s "$cs4_a/$cs4_file" "$cs4_b/$cs4_file"; then
      pass "$cs4_label: $cs4_file is byte for byte the same"
    else
      fail "$cs4_label: $cs4_file changed or is missing between $cs4_a and $cs4_b"
    fi
  done
}

# f04_check_profile_t2 <flow label> <directory> <profile file>: the collected
# profile is on tier T2: kind 0x20 in its key file and no locator of kind 0x10.
f04_check_profile_t2() {
  c24_label=$1; c24_dir=$2; c24_file=$3
  if [ -s "$c24_dir/$c24_file.rootkey" ] && [ "$(f04_key_file_kind "$c24_dir/$c24_file.rootkey")" = 20 ]; then
    pass "$c24_label: the key file of $c24_file names kind 0x20 (T2)"
  else
    fail "$c24_label: the key file of $c24_file does not name kind 0x20 ($c24_dir)"
  fi
  if [ ! -e "$c24_dir/$c24_file.locator-10" ]; then
    pass "$c24_label: $c24_file has no locator-10"
  else
    fail "$c24_label: $c24_file has a locator-10: the profile is not T2 ($c24_dir)"
  fi
}

# The PASS lines that prove the canary scan and its controls ran. The exit code of
# a run is 0 whenever no check failed, so a control whose call was deleted, or
# skipped by a condition, printed nothing and nothing complained. This is the
# closed list of what a run of F04 must print, each exactly once, in the words of
# scan.sh and probe.sh; a new control is added here in the same change.
f04_required_passes() {
  cat <<'LIST'
F04: a container with the flags of a CLI run sees the bus socket but no sidecar process, no process root of the keyring home and no other environment (S3)
F04: the S3 probe control: with the sidecar's pid namespace shared the probe sees its daemons, keyring home and environments
F04 canary: the profile files are collected and scanned with the disk
F04 canary control: the scan finds a planted secret in stdout
F04 canary control: the scan finds a planted secret in stderr
F04 canary control: the scan finds a planted secret in logs
F04 canary control: the scan finds a planted secret in password
F04 canary control: the scan finds a planted secret in seed-in-logs
F04 canary control: the raw scan finds the planted raw bytes of the T1 value
F04 canary control: the raw scan does not find another value
F04 canary control: the scan finds a planted secret in profile-copy
F04 canary control: the scan finds a planted secret in capture-copy
F04 canary: no secret in seed-stdout
F04 canary: no secret in cli-stdout
F04 canary: no secret in cli-stderr
F04 canary: no secret in node-logs
F04 canary: no secret in profile-files
F04 canary: no secret in node-disk
F04 canary: no secret in traffic
LIST
}

# f04_missing_passes <ledger>: prints every line of [f04_required_passes] that the
# ledger (one printed PASS text per line, written by `pass` of run.sh) does not hold
# exactly once, and exits 1 when there is one; 2 when the ledger cannot be read, so
# an unreadable ledger never passes.
f04_missing_passes() {
  mp4_ledger=$1
  [ -r "$mp4_ledger" ] || { echo "f04_missing_passes: cannot read '$mp4_ledger'" >&2; return 2; }
  mp4_bad=0
  mp4_required=$(f04_required_passes) || return 2
  while IFS= read -r mp4_line; do
    [ -n "$mp4_line" ] || continue
    mp4_count=$(grep -c -x -F -e "$mp4_line" "$mp4_ledger" || true)
    if [ "$mp4_count" != 1 ]; then
      printf '%s (printed %s times)\n' "$mp4_line" "$mp4_count"
      mp4_bad=1
    fi
  done <<REQUIRED
$mp4_required
REQUIRED
  [ "$mp4_bad" -eq 0 ]
}
