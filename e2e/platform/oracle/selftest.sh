#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free, Linux-side self-test of macos.sh: argument parsing, exit codes, output format, bounds and secret handling,
# run against two stub tools (`security` and `osascript`) that answer from files. The stubs hold no store: they print
# what a case tells them and log their argv and stdin. What only a Mac can show (that the Security framework answers
# these calls) is the first real run, and README.md marks it "candidate".
#
#   e2e/platform/oracle/selftest.sh                 exit 0 = every case behaves, 1 = a case is wrong
#   e2e/platform/oracle/selftest.sh --plant <bug>   macos.sh with one planted bug: exit 1 = caught, 0 = slipped through
#   e2e/platform/oracle/selftest.sh --control       every planted bug in turn: exit 1 = every bug was caught by the
#                                                   cases of its own group (the expected result), 3 = a bug slipped
#                                                   through (names printed), 2 = setup
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
MODE_RUN=normal
PLANT=""
case "${1:-}" in
  "") ;;
  --control) MODE_RUN=control ;;
  --plant) MODE_RUN=plant; PLANT=${2:-} ;;
  *) echo "usage: selftest.sh [--control | --plant <bug>]" >&2; exit 64 ;;
esac

PLANTED="unknown_verb_ok account_unchecked home_pinned not_macos_ok lock_error_ignored lock_path_unchecked \
lock_word_trusted no_bound bound_changed substring_count foreign_ok empty_dump_ok dump_decrypt tag_range echo_unexpected \
value_on_argv saved_overwritten plant_equal_ok label_unchecked saved_world_readable results_relative_ok \
restore_keeps_saved remove_keeps_saved remove_unverified forbidden_call acl_unchecked newline_b64 \
selftest_on_mac_ok saved_symlink_ok restore_many_ok bound_twice bound_commented update_answer_unchecked status_text_unchecked"

if [ "$MODE_RUN" = control ]; then
  missed=""
  for bug in $PLANTED; do
    rc=0
    sh "$HERE/selftest.sh" --plant "$bug" 2>"${TMPDIR:-/tmp}/oracle-selftest-plant.$$" || rc=$?
    if [ "$rc" -eq 1 ] && grep -q "^selftest: bug $bug caught by [0-9]* wrong case" "${TMPDIR:-/tmp}/oracle-selftest-plant.$$"; then echo "selftest: control: bug $bug caught" >&2
    else
      cat "${TMPDIR:-/tmp}/oracle-selftest-plant.$$" >&2
      echo "selftest: control: bug $bug NOT caught (exit $rc)" >&2
      missed="$missed $bug"
    fi
  done
  rm -f "${TMPDIR:-/tmp}/oracle-selftest-plant.$$"
  if [ -n "$missed" ]; then echo "selftest: control FAILED TO CATCH:$missed (the cases of those groups are too weak)" >&2; exit 3; fi
  echo "selftest: control: all $(echo "$PLANTED" | wc -w | tr -d ' ') planted bugs caught; this failure is the expected result" >&2
  exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/oracle-selftest.XXXXXX") || { echo "selftest: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT
nl='
'
ORACLE=$HERE/macos.sh

# subst <find> <replacement>: one literal replacement in the planted copy; it must match exactly once, so a macos.sh that
# drifts away from a planted bug is a setup error, never a silent pass.
subst() {
  FIND=$1 REPL=$2 perl -e 'my $f = $ENV{FIND}; my $r = $ENV{REPL}; local $/; $_ = <STDIN>; my $n = () = /\Q$f\E/g; die "planted-bug text found $n times: $f\n" if $n != 1; s/\Q$f\E/$r/; print' <"$ORACLE" >"$WORK/planted.new" || exit 2
  mv "$WORK/planted.new" "$WORK/planted.sh"
  ORACLE=$WORK/planted.sh
}

# plant_bug <name>: ORACLE becomes a copy of macos.sh with one careless change.
# shellcheck disable=SC2016 # the single-quoted texts are literal lines of macos.sh, not expansions
plant_bug() {
  cp "$HERE/macos.sh" "$WORK/planted.sh" || exit 2
  ORACLE=$WORK/planted.sh
  case "$1" in
    # an unknown verb is accepted
    unknown_verb_ok) subst '  *) usage ;;
esac

if [ "$SELFTEST"' '  *) exit 0 ;;
esac

if [ "$SELFTEST"' ;;
    # any account text is accepted
    account_unchecked) subst 'valid_account() {' 'valid_account() { return 0; }
valid_account_unused() {' ;;
    # the keychain comes from $HOME
    home_pinned) subst '  user_home=$SELFTEST_HOME
' '  user_home=$HOME
' ;;
    # the macOS check is gone
    not_macos_ok) subst 'if [ "$SELFTEST" -eq 0 ] && [ "$(uname -s)" != Darwin ]; then fail "this oracle runs on macOS only"; fi' ':' ;;
    # an OSStatus error is read as locked
    lock_error_ignored) subst '      echo "$first"
      fail "the lock probe answered $first"' '      echo "locked status=2"
      exit 0' ;;
    # the probed keychain is not compared
    lock_path_unchecked) subst '[ "$second" = "path=$KC" ] || {' '[ "$second" = "path=$KC" ] || true || {' ;;
    # the state word is trusted over the status bit
    lock_word_trusted) subst '[ "$state" = "$bit_state" ] || {' '[ "$state" = "$state" ] || {' ;;
    # no alarm
    no_bound) subst "perl -e 'alarm shift; exec @ARGV;" "perl -e 'shift; exec @ARGV;" ;;
    # the probe bound is not 10 s
    bound_changed) subst 'BOUND_PROBE=10' 'BOUND_PROBE=100' ;;
    # a service that only starts with pigeon-swarm counts as the item
    substring_count) subst 'if (service == S && account == A)' 'if (index(service, S) == 1 && account == A)' ;;
    # a record of another keychain is accepted
    foreign_ok) subst 'if (unquote(k) != K) foreign++' 'if (0) foreign++' ;;
    # an empty dump counts as zero items
    empty_dump_ok) subst '[ "$(field records "$line")" -ge 1 ]' '[ "$(field records "$line")" -ge 0 ]' ;;
    # the dump asks for the data
    dump_decrypt) subst 'dump-keychain "$KC")' 'dump-keychain -d "$KC")' ;;
    # the store tag is cut from the wrong place
    tag_range) subst 'cut -c33-104' 'cut -c1-72' ;;
    # an unexpected answer is printed
    echo_unexpected) subst 'fail "the value answer is not base64 (not shown)"' 'fail "the value answer is not base64: $b64"' ;;
    # the value goes to osascript as an argument
    value_on_argv) subst '"$KC" "$SERVICE" "$account"
}' '"$KC" "$SERVICE" "$account" "${b64:-}"
}' ;;
    # a saved value is overwritten by the next plant
    saved_overwritten) subst '  [ ! -e "$SAVED" ] || fail "a saved value exists: restore or remove first"
' '' ;;
    # a plant of the stored value passes
    plant_equal_ok) subst '  [ "$CUR_HEX" != "$new_hex" ] || fail "the value to plant equals the stored value, so it is not a wrong value"
' '' ;;
    # the label is not read back
    label_unchecked) subst '[ "$N_LABELLED" -eq 1 ] ||' '[ "$N_LABELLED" -ge 0 ] ||' ;;
    # the saved value is created world readable
    saved_world_readable) subst 'umask 077' 'umask 022'; subst '  chmod 600 "$SAVED" || fail "cannot restrict the saved value"' '  :'; subst '  chmod 700 "$SAVED_DIR" || fail "cannot restrict the saved-value directory"' '  :' ;;
    # a relative results directory is accepted
    results_relative_ok) subst '  case ${ORACLE_RESULTS:-} in /*) ;; *) fail "ORACLE_RESULTS must be an absolute directory" ;; esac' '' ;;
    # restore leaves the saved value
    restore_keeps_saved) subst '  access_unchanged
  rm -f "$SAVED" || fail "cannot delete the saved value"' '  access_unchanged' ;;
    # remove leaves the saved value
    remove_keeps_saved) subst '    [ "$N_ITEMS" -eq 0 ] || fail "the account still holds $N_ITEMS items after the delete"
    rm -f "$SAVED" || fail "cannot delete the saved value"' '    [ "$N_ITEMS" -eq 0 ] || fail "the account still holds $N_ITEMS items after the delete"' ;;
    # remove does not look again
    remove_unverified) subst '    dump_counts
    [ "$N_ITEMS" -eq 0 ] || fail "the account still holds $N_ITEMS items after the delete"
' '' ;;
    # a call that changes the keychain settings
    forbidden_call) subst 'write_tools
' '"$SECURITY" set-keychain-settings -t 0 "$KC"
write_tools
' ;;
    # the access and partition list may change
    acl_unchecked) subst '[ "$ACCESS" = "$ACCESS_BEFORE" ] ||' '[ -n "$ACCESS" ] ||' ;;
    # a newline ends the base64 text, which NSData refuses
    newline_b64) subst "out=\$(printf '%s' \"\$b64\" | jxa" "out=\$(printf '%s\\n' \"\$b64\" | jxa" ;;
    # the selftest seam works on macOS
    selftest_on_mac_ok) subst 'if [ "$SELFTEST" -eq 1 ] && [ "$(uname -s)" = Darwin ]; then fail "ORACLE_SELFTEST is not allowed on macOS"; fi' ':' ;;
    # a symbolic link at the saved file is followed
    saved_symlink_ok) subst '  [ ! -L "$SAVED" ] || fail "the saved-value file is a symbolic link"
' '' ;;
    # restore changes every matching item
    restore_many_ok) subst '  require_one_item
  access_section
  ACCESS_BEFORE=$ACCESS
  item_update "$saved_hex"' '  [ "$N_ITEMS" -ge 1 ] || missing "none"
  access_section
  ACCESS_BEFORE=$ACCESS
  item_update "$saved_hex"' ;;
    # a second column-0 assignment of the probe bound
    bound_twice) subst 'BOUND_PROBE=10
' 'BOUND_PROBE=10
BOUND_PROBE=100
' ;;
    # the pinned assignment only in a comment
    bound_commented) subst 'BOUND_PROBE=10
' '#BOUND_PROBE=10
BOUND_PROBE=100
' ;;
    # an update answer other than ok passes
    update_answer_unchecked) subst '  [ "$out" = ok ] || fail "unexpected answer from osascript on update"
' '' ;;
    # any error text is an OSStatus
    status_text_unchecked) subst "is_status() { printf '%s\\n' \"\$1\" | grep -Eq '^-?[0-9]{1,10}\$'; }" 'is_status() { return 0; }' ;;
    *) echo "selftest: '$1' is no planted bug (PLANTED: $PLANTED)" >&2; exit 2 ;;
  esac
}

if [ "$MODE_RUN" = plant ]; then
  case " $PLANTED " in *" $PLANT "*) ;; *) echo "selftest: '$PLANT' is no planted bug (PLANTED: $PLANTED)" >&2; exit 2 ;; esac
fi

STATE=$WORK/state
RES=$WORK/results
STUBS=$WORK/stubs
mkdir -p "$STUBS" "$WORK/nohome" || exit 2

cat >"$STUBS/osascript" <<'EOF'
#!/bin/sh
# The stub of osascript: logs argv and stdin, answers from files of $STUB_DIR named after the mode (lock, read, update).
printf '%s\n' "$*" >>"$STUB_DIR/osascript.argv"
case "${3##*/}" in
  lock.js) mode=lock ;;
  item.js) mode=$4 ;;
  *) exit 99 ;;
esac
if [ "$mode" = update ]; then cat >"$STUB_DIR/update.stdin"; fi
if [ -f "$STUB_DIR/sleep.$mode" ]; then sleep "$(cat "$STUB_DIR/sleep.$mode")"; fi
if [ -f "$STUB_DIR/answer.$mode" ]; then cat "$STUB_DIR/answer.$mode"; fi
rc=0
if [ -f "$STUB_DIR/rc.$mode" ]; then rc=$(cat "$STUB_DIR/rc.$mode"); fi
exit "$rc"
EOF
cat >"$STUBS/security" <<'EOF'
#!/bin/sh
# The stub of security: logs argv; dump-keychain prints dump.<n> of the nth call, and dump-keychain -a prints access.<n>
# (the last one that exists).
printf '%s\n' "$*" >>"$STUB_DIR/security.argv"
case "$1" in
  dump-keychain)
    prefix=dump
    if [ "$2" = "-a" ]; then prefix=access; fi
    n=0
    if [ -f "$STUB_DIR/$prefix.count" ]; then n=$(cat "$STUB_DIR/$prefix.count"); fi
    n=$((n + 1))
    echo "$n" >"$STUB_DIR/$prefix.count"
    if [ -f "$STUB_DIR/sleep.dump" ]; then sleep "$(cat "$STUB_DIR/sleep.dump")"; fi
    while [ "$n" -gt 1 ] && [ ! -f "$STUB_DIR/$prefix.$n" ]; do n=$((n - 1)); done
    if [ -f "$STUB_DIR/$prefix.$n" ]; then cat "$STUB_DIR/$prefix.$n"; fi
    rc=0
    if [ -f "$STUB_DIR/rc.dump" ]; then rc=$(cat "$STUB_DIR/rc.dump"); fi
    exit "$rc"
    ;;
  delete-generic-password)
    rc=0
    if [ -f "$STUB_DIR/rc.delete" ]; then rc=$(cat "$STUB_DIR/rc.delete"); fi
    exit "$rc"
    ;;
  *) exit 99 ;;
esac
EOF
chmod +x "$STUBS/osascript" "$STUBS/security"

# The pinned keychain of this user; a container user without a passwd entry gets a home of its own for the run.
USER_HOME=$(perl -e 'my @entry = getpwuid($>); print $entry[7] if @entry') || exit 2
SELFTEST_HOME=""
if [ -z "$USER_HOME" ]; then SELFTEST_HOME=$WORK/passwd-home; USER_HOME=$SELFTEST_HOME; fi
KC=$USER_HOME/Library/Keychains/login.keychain-db
ACC=$(perl -e 'print join "", map { sprintf "%x", ($_ * 7 + int($_ / 16)) % 16 } 0..143')
ACC2=$(printf '%s' "$ACC" | cut -c1-143)f
TAG=$(printf '%s' "$ACC" | cut -c33-104)
LABEL='Pigeon Swarm device key'
OLDHEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
OLDB64=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
NEWHEX=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
NEWB64=ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
[ "${#ACC}" -eq 144 ] && [ "$(printf '%s' "$ACC" | cut -c1-16)" != "$(printf '%s' "$ACC" | cut -c17-32)" ] || { echo "selftest: bad account fixture" >&2; exit 2; }

PASSED=0
BAD=0
ACTIVE=1
G=""
grp() {
  G=$1
  if [ "$MODE_RUN" = plant ]; then
    if [ "$1" = "$PLANT" ]; then ACTIVE=1; plant_bug "$1" || exit 2; else ACTIVE=0; fi
  fi
}
bad() {
  BAD=$((BAD + 1))
  echo "selftest: FAIL [$G] $CASE: $1" >&2
  if [ -s "$WORK/err" ]; then sed 's/^/    stderr: /' "$WORK/err" >&2; fi
}
good() { PASSED=$((PASSED + 1)); }

# begin <case name>: clean state, default stub answers, a results directory.
begin() {
  CASE=$1
  [ "$ACTIVE" -eq 1 ] || return 0
  rm -rf "$STATE" "$RES"
  mkdir -p "$STATE" "$RES"
  : >"$WORK/out"
  : >"$WORK/err"
  RESULTS=$RES
  STDIN_FILE=/dev/null
  BOUND=5
  ASKED_REAL=0
  PATH_PREFIX=""
  access 1 "$PART"
}
# invoke <args...>: macos.sh with the stubs; RC, $WORK/out and $WORK/err.
invoke() {
  [ "$ACTIVE" -eq 1 ] || return 0
  if [ "$ASKED_REAL" -eq 1 ]; then
    (cd "$WORK" && env PATH="$PATH_PREFIX$PATH" HOME="$WORK/nohome" ORACLE_RESULTS="$RESULTS" sh "$ORACLE" "$@" <"$STDIN_FILE" >"$WORK/out" 2>"$WORK/err")
  else
    (cd "$WORK" && env PATH="$PATH_PREFIX$PATH" HOME="$WORK/nohome" ORACLE_RESULTS="$RESULTS" ORACLE_SELFTEST=1 ORACLE_SELFTEST_SECURITY="$STUBS/security" \
      ORACLE_SELFTEST_OSASCRIPT="$STUBS/osascript" ORACLE_SELFTEST_BOUND="$BOUND" ORACLE_SELFTEST_HOME="$SELFTEST_HOME" STUB_DIR="$STATE" \
      sh "$ORACLE" "$@" <"$STDIN_FILE" >"$WORK/out" 2>"$WORK/err")
  fi
  RC=$?
}
rc_is() { [ "$ACTIVE" -eq 1 ] || return 0; if [ "$RC" -eq "$1" ]; then good; else bad "exit $RC, want $1"; fi; }
out_is() { [ "$ACTIVE" -eq 1 ] || return 0; got=$(cat "$WORK/out"); if [ "$got" = "$1" ]; then good; else bad "stdout '$got', want '$1'"; fi; }
out_empty() { [ "$ACTIVE" -eq 1 ] || return 0; if [ ! -s "$WORK/out" ]; then good; else bad "stdout is not empty"; fi; }
err_has() { [ "$ACTIVE" -eq 1 ] || return 0; if grep -F -q -- "$1" "$WORK/err"; then good; else bad "stderr lacks '$1'"; fi; }
# never_shown <text>: the text is on neither stdout nor stderr.
never_shown() { [ "$ACTIVE" -eq 1 ] || return 0; if cat "$WORK/out" "$WORK/err" | grep -F -q -- "$1"; then bad "'$1' is shown"; else good; fi; }
# argv_lacks <file> <text>: a stub never got the text as an argument.
argv_lacks() { [ "$ACTIVE" -eq 1 ] || return 0; if [ -f "$STATE/$1" ] && grep -F -q -- "$2" "$STATE/$1"; then bad "'$2' is on argv of $1"; else good; fi; }
no_calls() { [ "$ACTIVE" -eq 1 ] || return 0; if [ -e "$STATE/osascript.argv" ] || [ -e "$STATE/security.argv" ]; then bad "a tool was called"; else good; fi; }
file_is() { [ "$ACTIVE" -eq 1 ] || return 0; if [ -f "$1" ] && [ "$(cat "$1")" = "$2" ]; then good; else bad "$1 does not hold '$2'"; fi; }
no_file() { [ "$ACTIVE" -eq 1 ] || return 0; if [ -e "$1" ]; then bad "$1 exists"; else good; fi; }
mode_is() { [ "$ACTIVE" -eq 1 ] || return 0; got=$(perl -e 'printf "%o", (stat shift)[2] & 07777' "$1" 2>/dev/null); if [ "$got" = "$2" ]; then good; else bad "$1 has mode '$got', want $2"; fi; }

# bound_pinned <name> <seconds>: macos.sh has exactly one assignment of the name, at column 0, and it is the pinned value.
bound_pinned() {
  [ "$ACTIVE" -eq 1 ] || return 0
  if [ "$(grep -c "^$1=" "$ORACLE")" -eq 1 ] && [ "$(grep -c "^$1=$2\$" "$ORACLE")" -eq 1 ]; then good; else bad "$1 is not one assignment of $2"; fi
}

# rec <service> <account> <label>: one generic-password record as `security dump-keychain` prints it (no data).
rec() {
  printf 'keychain: "%s"\nversion: 512\nclass: "genp"\nattributes:\n    0x00000007 <blob>="%s"\n    0x00000008 <blob>=<NULL>\n    "acct"<blob>="%s"\n    "cdat"<timedate>=0x32303236313231375A00  "20261217100000Z\\000"\n    "svce"<blob>="%s"\n    "type"<uint32>=<NULL>\n' "$KC" "$3" "$2" "$1"
}
# dump <n> <records...>: dump.<n> of the stub; each record is `service|account|label`.
dump() {
  [ "$ACTIVE" -eq 1 ] || return 0
  d=$1
  shift
  : >"$STATE/dump.$d"
  for r in "$@"; do
    s=${r%%|*}
    rest=${r#*|}
    a=${rest%%|*}
    l=${rest#*|}
    rec "$s" "$a" "$l" >>"$STATE/dump.$d"
  done
}
# foreign_dump <n>: dump.<n> gets, after its records, one record that names another keychain.
foreign_dump() {
  [ "$ACTIVE" -eq 1 ] || return 0
  printf 'keychain: "/Users/other/Library/Keychains/login.keychain-db"\nversion: 512\nclass: "genp"\nattributes:\n    "acct"<blob>="%s"\n    "svce"<blob>="pigeon-swarm"\n' "$ACC" >>"$STATE/dump.$1"
}
T1="pigeon-swarm|$ACC|$LABEL"
WIT="pigeon-swarm-witness|$ACC|Pigeon Swarm key witness"
MARK="pigeon-swarm-store|$TAG|Pigeon Swarm store mark"
OTHER="pigeon-swarm|$ACC2|$LABEL"
NOISE="com.apple.test|someone|Something else"
PART="unsigned:"
# access <n> <partition text>: access.<n> of the stub (`dump-keychain -a`): the item's record with its access section.
access() {
  [ "$ACTIVE" -eq 1 ] || return 0
  {
    rec pigeon-swarm "$ACC" "$LABEL"
    printf 'access: 2 entries\n    entry 1:\n        authorizations (1): decrypt\n        description: Pigeon Swarm\n    entry 2:\n        authorizations (1): partition_id\n        description: %s\n' "$2"
  } >"$STATE/access.$1"
}
# access_first <n> <partition text>: the same with the access section before the attributes.
access_first() {
  [ "$ACTIVE" -eq 1 ] || return 0
  printf 'keychain: "%s"\nversion: 512\nclass: "genp"\naccess: 2 entries\n    entry 1:\n        authorizations (1): decrypt\n        description: Pigeon Swarm\n    entry 2:\n        authorizations (1): partition_id\n        description: %s\nattributes:\n    0x00000007 <blob>="%s"\n    "acct"<blob>="%s"\n    "svce"<blob>="pigeon-swarm"\n' "$KC" "$2" "$LABEL" "$ACC" >"$STATE/access.$1"
}
# access_empty <n>: a dump without any access section. access_of_other <n>: one that has a section of another account only.
access_empty() { [ "$ACTIVE" -eq 1 ] || return 0; : >"$STATE/access.$1"; }
access_of_other() {
  [ "$ACTIVE" -eq 1 ] || return 0
  { rec pigeon-swarm "$ACC2" "$LABEL"; printf 'access: 1 entries\n    entry 1:\n'; } >"$STATE/access.$1"
}
# link_saved_dir <target>: the saved-value directory is a symbolic link to target (a folder made here).
link_saved_dir() { [ "$ACTIVE" -eq 1 ] || return 0; mkdir -p "$1"; ln -s "$1" "$RES/oracle-saved"; }
# link_saved <target>: the saved-value file is a symbolic link to target.
link_saved() { [ "$ACTIVE" -eq 1 ] || return 0; mkdir -p "$RES/oracle-saved"; ln -s "$1" "$(saved_file)"; }
# bytes_are <file> <text>: the file holds exactly the text, with no newline added (a command substitution would drop it).
bytes_are() {
  [ "$ACTIVE" -eq 1 ] || return 0
  printf '%s' "$2" >"$WORK/expected"
  if cmp -s "$1" "$WORK/expected"; then good; else bad "$1 does not hold exactly '$2'"; fi
}
answer() { [ "$ACTIVE" -eq 1 ] || return 0; printf '%s\n' "$2" >"$STATE/answer.$1"; }
stub_set() { [ "$ACTIVE" -eq 1 ] || return 0; printf '%s\n' "$2" >"$STATE/$1"; }
saved_file() { printf '%s' "$RES/oracle-saved/$ACC.hex"; }
preset_saved() { [ "$ACTIVE" -eq 1 ] || return 0; mkdir -p "$RES/oracle-saved"; printf '%s\n' "$1" >"$(saved_file)"; }
stdin_value() { [ "$ACTIVE" -eq 1 ] || return 0; printf '%s' "$1" >"$WORK/stdin"; STDIN_FILE=$WORK/stdin; }

grp unknown_verb_ok
begin "no verb"; invoke; rc_is 64; out_empty; no_calls
begin "unknown verb"; invoke frobnicate "$ACC"; rc_is 64; out_empty; no_calls
begin "verb of another case"; invoke COUNT "$ACC"; rc_is 64; no_calls
begin "empty verb"; invoke ""; rc_is 64; no_calls
begin "lock-state with an account"; invoke lock-state "$ACC"; rc_is 64; no_calls

grp account_unchecked
begin "no account"; invoke count; rc_is 64; no_calls
begin "143 digits"; invoke count "$(printf '%s' "$ACC" | cut -c1-143)"; rc_is 64; no_calls
begin "145 digits"; invoke read "${ACC}0"; rc_is 64; no_calls
begin "upper case"; invoke read "$(printf '%s' "$ACC" | tr a-f A-F)"; rc_is 64; no_calls
begin "not hex"; invoke remove "$(printf '%s' "$ACC" | cut -c1-143)g"; rc_is 64; no_calls
begin "the locator with its prefix"; invoke count "pigeon-swarm-t1:$ACC"; rc_is 64; no_calls
begin "two accounts"; invoke count "$ACC" "$ACC"; rc_is 64; no_calls
begin "an account that is a path"; invoke plant "../../$ACC"; rc_is 64; no_calls

grp not_macos_ok
if [ "$(uname -s)" != Darwin ]; then
  begin "a verb outside macOS"; ASKED_REAL=1; invoke lock-state; rc_is 2; out_empty; err_has "macOS only"
fi

grp home_pinned
begin "the keychain comes from the passwd entry, not from HOME"
answer lock "unlocked status=7${nl}path=$KC"; invoke lock-state; rc_is 0; out_is "unlocked status=7"

grp lock_error_ignored
begin "an OSStatus of the first call"; answer lock "error -25307"; invoke lock-state; rc_is 2; out_is "error -25307"
begin "an OSStatus of the status call"; answer lock "error -25294"; invoke lock-state; rc_is 2; out_is "error -25294"
begin "an error word that is no OSStatus"; answer lock "error nope"; invoke lock-state; rc_is 2; out_is "error answer"
begin "no answer"; invoke lock-state; rc_is 2; out_is "error answer"
begin "osascript fails with a locked answer"; answer lock "locked status=2${nl}path=$KC"; stub_set rc.lock 1; invoke lock-state; rc_is 2; out_is "error osascript-1"
begin "an answer that is neither"; answer lock "maybe status=3${nl}path=$KC"; invoke lock-state; rc_is 2; out_is "error answer"
begin "a status that is no number"; answer lock "locked status=abc${nl}path=$KC"; invoke lock-state; rc_is 2; out_is "error answer"

grp lock_path_unchecked
begin "the default keychain is another file"; answer lock "unlocked status=7${nl}path=/Users/other/Library/Keychains/login.keychain-db"; invoke lock-state; rc_is 2; out_is "error keychain-path"
begin "no path line"; answer lock "unlocked status=7"; invoke lock-state; rc_is 2; out_is "error keychain-path"
begin "the pinned name inside a longer path"; answer lock "unlocked status=7${nl}path=/x$KC"; invoke lock-state; rc_is 2; out_is "error keychain-path"

grp lock_word_trusted
begin "locked word with an unlocked bit"; answer lock "locked status=7${nl}path=$KC"; invoke lock-state; rc_is 2; out_is "error answer"
begin "unlocked word with a locked bit"; answer lock "unlocked status=2${nl}path=$KC"; invoke lock-state; rc_is 2; out_is "error answer"
begin "unlocked, status 7"; answer lock "unlocked status=7${nl}path=$KC"; invoke lock-state; rc_is 0; out_is "unlocked status=7"
begin "locked, status 2"; answer lock "locked status=2${nl}path=$KC"; invoke lock-state; rc_is 0; out_is "locked status=2"
begin "locked, status 0"; answer lock "locked status=0${nl}path=$KC"; invoke lock-state; rc_is 0; out_is "locked status=0"
begin "the path goes to stderr, not to stdout"; answer lock "unlocked status=7${nl}path=$KC"; invoke lock-state; err_has "keychain $KC"

grp no_bound
begin "a probe that passes its bound"; BOUND=1; answer lock "unlocked status=7${nl}path=$KC"; stub_set sleep.lock 3; invoke lock-state; rc_is 2; out_is "error timeout"; err_has "bound"
begin "a verb that passes its bound"; BOUND=1; dump 1 "$T1"; stub_set sleep.dump 3; invoke count "$ACC"; rc_is 2; err_has "bound"

# bound_cases: the bounds are one assignment each at column 0 (a second one or a comment-only one is refused).
bound_cases() {
  begin "the probe bound is one assignment of 10"; bound_pinned BOUND_PROBE 10
  begin "the verb bound is one assignment of 120"; bound_pinned BOUND_VERB 120
}
grp bound_changed
bound_cases
grp bound_twice
bound_cases
grp bound_commented
bound_cases

grp substring_count
begin "item, witness, mark and others"; dump 1 "$T1" "$WIT" "$MARK" "$OTHER" "$NOISE" "pigeon-swarm-x|$ACC|$LABEL"; invoke count "$ACC"; rc_is 0; out_is "items 1${nl}marks 1${nl}witnesses 1"
begin "an account that is gone"; dump 1 "$OTHER" "$NOISE"; invoke count "$ACC"; rc_is 0; out_is "items 0${nl}marks 0${nl}witnesses 0"
begin "two items of the account"; dump 1 "$T1" "$T1"; invoke count "$ACC"; rc_is 0; out_is "items 2${nl}marks 0${nl}witnesses 0"

grp tag_range
begin "the mark is found by the store tag of the account"; dump 1 "$MARK"; invoke count "$ACC"; rc_is 0; out_is "items 0${nl}marks 1${nl}witnesses 0"
begin "a mark of the first 72 digits is no mark of the account"; dump 1 "pigeon-swarm-store|$(printf '%s' "$ACC" | cut -c1-72)|Pigeon Swarm store mark"; invoke count "$ACC"; rc_is 0; out_is "items 0${nl}marks 0${nl}witnesses 0"

grp foreign_ok
begin "a record of another keychain"; dump 1 "$T1"; foreign_dump 1; invoke count "$ACC"; rc_is 2; err_has "another keychain"

grp empty_dump_ok
begin "an empty dump"; dump 1; invoke count "$ACC"; rc_is 2; err_has "no record"
begin "a dump tool that fails"; dump 1 "$T1"; stub_set rc.dump 1; invoke count "$ACC"; rc_is 2; out_empty

grp dump_decrypt
begin "count asks for the attributes only"; dump 1 "$T1"; invoke count "$ACC"; rc_is 0; file_is "$STATE/security.argv" "dump-keychain $KC"

grp echo_unexpected
begin "read of an item"; dump 1 "$T1"; answer read "value $OLDB64"; invoke read "$ACC"; rc_is 0; out_is "$OLDHEX"; never_shown "$OLDB64"
begin "a value answer that is no base64"; dump 1 "$T1"; answer read "value SECRETMARKER!!"; invoke read "$ACC"; rc_is 2; never_shown "SECRETMARKER"
begin "an answer that is no value line"; dump 1 "$T1"; answer read "other SECRETMARKER"; invoke read "$ACC"; rc_is 2; never_shown "SECRETMARKER"
begin "a value of 16 bytes"; dump 1 "$T1"; answer read "value AAECAwQFBgcICQoLDA0ODw=="; invoke read "$ACC"; rc_is 2; out_empty
begin "no item in the keychain"; dump 1 "$OTHER"; invoke read "$ACC"; rc_is 3; no_file "$STATE/osascript.argv"
begin "two items"; dump 1 "$T1" "$T1"; invoke read "$ACC"; rc_is 2; no_file "$STATE/osascript.argv"
begin "the item vanished between the dump and the read"; dump 1 "$T1"; answer read "error -25300"; invoke read "$ACC"; rc_is 3
begin "a refused read"; dump 1 "$T1"; answer read "error -25308"; invoke read "$ACC"; rc_is 2; err_has "OSStatus -25308"; out_empty
begin "osascript fails with a value on stdout"; dump 1 "$T1"; answer read "value $OLDB64"; stub_set rc.read 1; invoke read "$ACC"; rc_is 2; out_empty; never_shown "$OLDB64"

grp value_on_argv
begin "plant"; dump 1 "$T1"; dump 2 "$T1"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 0; out_is ok
argv_lacks osascript.argv "$NEWHEX"; argv_lacks osascript.argv "$NEWB64"; argv_lacks osascript.argv "$OLDHEX"; argv_lacks osascript.argv "$OLDB64"
bytes_are "$STATE/update.stdin" "$NEWB64"; never_shown "$NEWHEX"; never_shown "$OLDHEX"; never_shown "$NEWB64"
begin "restore"; dump 1 "$T1"; dump 2 "$T1"; answer update ok; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 0
argv_lacks osascript.argv "$OLDHEX"; argv_lacks osascript.argv "$OLDB64"; bytes_are "$STATE/update.stdin" "$OLDB64"; never_shown "$OLDHEX"

grp plain_calls
begin "the tools get the mode, the pinned keychain, the service and the account"; dump 1 "$T1"; answer read "value $OLDB64"; invoke read "$ACC"; rc_is 0
if [ "$ACTIVE" -eq 1 ]; then
  if grep -q -F -- " read $KC pigeon-swarm $ACC" "$STATE/osascript.argv"; then good; else bad "osascript did not get the mode, the pinned keychain, the service and the account"; fi
  if grep -q -F -- "-l JavaScript " "$STATE/osascript.argv"; then good; else bad "osascript did not run as JavaScript"; fi
fi

grp newline_b64
begin "plant sends the base64 with no line end"; dump 1 "$T1"; dump 2 "$T1"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 0; bytes_are "$STATE/update.stdin" "$NEWB64"
begin "restore sends the base64 with no line end"; dump 1 "$T1"; dump 2 "$T1"; answer update ok; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 0; bytes_are "$STATE/update.stdin" "$OLDB64"

grp acl_unchecked
begin "plant: a widened partition list"; dump 1 "$T1"; dump 2 "$T1"; access 1 "$PART"; access 2 "$PART, apple-tool:"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "access or partition"; file_is "$(saved_file)" "$OLDHEX"; out_empty
begin "plant: a dropped partition entry"; dump 1 "$T1"; dump 2 "$T1"; access 1 "$PART, apple-tool:"; access 2 "$PART"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "access or partition"
begin "restore: a widened partition list"; dump 1 "$T1"; dump 2 "$T1"; access 1 "$PART"; access 2 "$PART, apple-tool:"; answer update ok; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 2; err_has "access or partition"; file_is "$(saved_file)" "$OLDHEX"
begin "plant: the same access, section before the attributes"; dump 1 "$T1"; dump 2 "$T1"; access_first 1 "$PART"; access_first 2 "$PART"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 0; out_is ok
begin "plant: a widened list, section before the attributes"; dump 1 "$T1"; dump 2 "$T1"; access_first 1 "$PART"; access_first 2 "$PART, apple-tool:"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "access or partition"
begin "plant: a dump without an access section"; dump 1 "$T1"; access_empty 1; answer read "value $OLDB64"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "no access section"; no_file "$STATE/update.stdin"
begin "plant: the access section of another account is not the item's"; dump 1 "$T1"; access_of_other 1; answer read "value $OLDB64"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "no access section"
begin "the access dump asks for no data"; dump 1 "$T1"; dump 2 "$T1"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 0; argv_lacks security.argv " -d"
if [ "$ACTIVE" -eq 1 ]; then if grep -q -F -- "dump-keychain -a $KC" "$STATE/security.argv"; then good; else bad "no dump-keychain -a of the pinned keychain"; fi; fi

grp selftest_on_mac_ok
if [ "$(uname -s)" != Darwin ]; then
  mkdir -p "$WORK/macpath"
  printf '#!/bin/sh\necho Darwin\n' >"$WORK/macpath/uname"
  chmod +x "$WORK/macpath/uname"
  begin "the selftest seam is refused on macOS"; PATH_PREFIX="$WORK/macpath:"; answer lock "unlocked status=7${nl}path=$KC"; invoke lock-state; rc_is 2; out_empty; err_has "not allowed on macOS"; no_calls
fi

grp saved_symlink_ok
begin "plant: a dangling link at the saved file"; link_saved "$WORK/outside"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "symbolic link"; no_file "$WORK/outside"; no_calls
begin "plant: a link as the saved-value directory"; link_saved_dir "$WORK/outdir"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "symbolic link"; no_file "$WORK/outdir/$ACC.hex"; no_calls
begin "restore: a link at the saved file is not read"; printf '%s\n' "$OLDHEX" >"$WORK/target"; link_saved "$WORK/target"; invoke restore "$ACC"; rc_is 2; err_has "symbolic link"; no_calls
begin "remove: a link at the saved file is not followed"; printf '%s\n' "$OLDHEX" >"$WORK/target"; link_saved "$WORK/target"; invoke remove "$ACC"; rc_is 2; err_has "symbolic link"; file_is "$WORK/target" "$OLDHEX"; no_calls

grp restore_many_ok
begin "restore: two items"; dump 1 "$T1" "$T1"; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 2; err_has "expected 1"; file_is "$(saved_file)" "$OLDHEX"; no_file "$STATE/update.stdin"

grp update_answer_unchecked
begin "plant: an update answer other than ok"; dump 1 "$T1"; answer read "value $OLDB64"; answer update fine; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "unexpected answer"; file_is "$(saved_file)" "$OLDHEX"
begin "restore: an update answer other than ok"; dump 1 "$T1"; answer update "value $OLDB64"; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 2; file_is "$(saved_file)" "$OLDHEX"; never_shown "$OLDB64"

grp status_text_unchecked
begin "read: an error answer that is no OSStatus"; dump 1 "$T1"; answer read "error nope"; invoke read "$ACC"; rc_is 2; err_has "no OSStatus"; out_empty
begin "plant: an error answer that is no OSStatus keeps the saved value"; dump 1 "$T1"; answer read "value $OLDB64"; answer update "error nope"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "no OSStatus"; file_is "$(saved_file)" "$OLDHEX"

grp saved_overwritten
begin "a saved value exists"; dump 1 "$T1"; dump 2 "$T1"; answer read "value $OLDB64"; answer update ok; preset_saved KEEP; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; file_is "$(saved_file)" KEEP; no_file "$STATE/update.stdin"

grp plant_equal_ok
begin "the value to plant is the stored one"; dump 1 "$T1"; dump 2 "$T1"; answer read "value $OLDB64"; answer update ok; stdin_value "$OLDHEX"; invoke plant "$ACC"; rc_is 2; no_file "$(saved_file)"; no_file "$STATE/update.stdin"
begin "no value on stdin"; dump 1 "$T1"; invoke plant "$ACC"; rc_is 2; no_calls
begin "a 63 digit value"; stdin_value "$(printf '%s' "$NEWHEX" | cut -c1-63)"; invoke plant "$ACC"; rc_is 2; no_calls
begin "a 65 digit value"; stdin_value "${NEWHEX}0"; invoke plant "$ACC"; rc_is 2; no_calls
begin "an upper case value"; stdin_value "$(printf '%s' "$NEWHEX" | tr a-f A-F)"; invoke plant "$ACC"; rc_is 2; no_calls
begin "two lines"; stdin_value "$NEWHEX${nl}$NEWHEX"; invoke plant "$ACC"; rc_is 2; no_calls
begin "a long stream"; stdin_value "$(perl -e 'print "ab" x 5000')"; invoke plant "$ACC"; rc_is 2; no_calls
begin "a value that is shown on a refusal"; stdin_value "${NEWHEX}0"; invoke plant "$ACC"; rc_is 2; never_shown "$NEWHEX"
begin "no item to plant into"; dump 1 "$OTHER"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 3; no_file "$(saved_file)"
begin "a refused update keeps the saved value"; dump 1 "$T1"; answer read "value $OLDB64"; answer update "error -25293"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; file_is "$(saved_file)" "$OLDHEX"; err_has "OSStatus -25293"

grp label_unchecked
begin "the item lost its label"; dump 1 "$T1"; dump 2 "pigeon-swarm|$ACC|Other label"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; err_has "label"
begin "a second item after the update"; dump 1 "$T1"; dump 2 "$T1" "$T1"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2

grp saved_world_readable
begin "the saved value and its folder are private"; dump 1 "$T1"; dump 2 "$T1"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 0
file_is "$(saved_file)" "$OLDHEX"; mode_is "$(saved_file)" 600; mode_is "$RES/oracle-saved" 700

grp results_relative_ok
begin "no results directory"; RESULTS=""; dump 1 "$T1"; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; no_calls
begin "a relative results directory that exists"; RESULTS="results"; dump 1 "$T1"; dump 2 "$T1"; answer read "value $OLDB64"; answer update ok; stdin_value "$NEWHEX"; invoke plant "$ACC"; rc_is 2; no_calls
begin "a results directory that does not exist"; RESULTS="$WORK/missing"; stdin_value "$NEWHEX"; invoke restore "$ACC"; rc_is 2; no_calls

grp restore_keeps_saved
begin "restore"; dump 1 "$T1"; dump 2 "$T1"; answer update ok; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 0; out_is ok; no_file "$(saved_file)"
begin "nothing saved"; dump 1 "$T1"; invoke restore "$ACC"; rc_is 3; no_calls
begin "a damaged saved value"; dump 1 "$T1"; preset_saved "not hex"; invoke restore "$ACC"; rc_is 2; file_is "$(saved_file)" "not hex"; no_file "$STATE/update.stdin"
begin "a refused restore keeps the saved value"; dump 1 "$T1"; answer update "error -25293"; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 2; file_is "$(saved_file)" "$OLDHEX"
begin "a restore that changed the label keeps the saved value"; dump 1 "$T1"; dump 2 "pigeon-swarm|$ACC|Other label"; answer update ok; preset_saved "$OLDHEX"; invoke restore "$ACC"; rc_is 2; file_is "$(saved_file)" "$OLDHEX"

grp remove_keeps_saved
begin "remove"; dump 1 "$T1" "$WIT"; dump 2 "$WIT"; preset_saved "$OLDHEX"; invoke remove "$ACC"; rc_is 0; out_is ok; no_file "$(saved_file)"
file_is "$STATE/security.argv" "dump-keychain $KC${nl}delete-generic-password -s pigeon-swarm -a $ACC $KC${nl}dump-keychain $KC"
begin "no item to remove"; dump 1 "$OTHER"; preset_saved "$OLDHEX"; invoke remove "$ACC"; rc_is 3; no_file "$(saved_file)"; file_is "$STATE/security.argv" "dump-keychain $KC"
begin "delete answers not found, the item is gone"; dump 1 "$T1"; dump 2 "$NOISE"; stub_set rc.delete 44; invoke remove "$ACC"; rc_is 0

grp remove_unverified
begin "the item is still there after the delete"; dump 1 "$T1"; dump 2 "$T1"; preset_saved "$OLDHEX"; invoke remove "$ACC"; rc_is 2; err_has "still holds"; file_is "$(saved_file)" "$OLDHEX"
begin "delete fails"; dump 1 "$T1"; stub_set rc.delete 1; preset_saved "$OLDHEX"; invoke remove "$ACC"; rc_is 2; file_is "$(saved_file)" "$OLDHEX"

grp forbidden_call
# The oracle creates no item outside the five verbs and never changes access, partition or settings of the keychain.
if [ "$ACTIVE" -eq 1 ]; then
  begin "the live text of macos.sh names none of the refused calls"
  hits=$(grep -v '^[[:space:]]*#' "$ORACLE" | grep -n -E 'add-generic-password|add-internet-password| import |set-keychain-settings|set-keychain-password|unlock-keychain|lock-keychain|set-generic-password-partition-list|set-key-partition-list|SecItemAdd|SecKeychainItemCreateFromContent|SecAccess|SecACL|SecKeychainUnlock|SecKeychainLock|SecKeychainSetSettings|kSecAttrAccess|AlwaysAllow|Always Allow| -T | -A |-w ' || true)
  if [ -z "$hits" ]; then good; else bad "refused call in macos.sh: $hits"; fi
fi

if [ "$BAD" -gt 0 ]; then
  if [ "$MODE_RUN" = plant ]; then echo "selftest: bug $PLANT caught by $BAD wrong case(s)" >&2; exit 1; fi
  echo "selftest: $BAD wrong case(s), $PASSED right" >&2
  exit 1
fi
if [ "$MODE_RUN" = plant ]; then echo "selftest: bug $PLANT slipped through ($PASSED cases passed)" >&2; exit 0; fi
echo "selftest: $PASSED cases right"
exit 0
