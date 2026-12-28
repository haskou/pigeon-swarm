#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The macOS store oracle: counts, reads, plants a wrong value in, restores and removes the T1 item of one profile in
# the pinned login keychain, and tells whether that keychain is locked. A test tool, never a product artifact: it
# shares no code with pigeon-platform or pigeon-macos, so a bug of the adapter cannot hide itself in the check.
# The contract (verbs, arguments, exit codes, output) is e2e/platform/oracle/README.md.
#
# Why not only a standard tool: `security add-generic-password` and `security find-generic-password` take or print the
# value on the command line, and the value must never be on argv; `osascript -l JavaScript` (ObjC bridge to the
# Security framework) takes it on stdin. `/usr/bin/security` does the rest (dump of attributes, delete). Every call of
# a macOS tool here is a candidate until the first real run records it.
#
#   macos.sh count <account>      items, store marks and witnesses of the account
#   macos.sh read <account>       the value as 64 lowercase hex digits
#   macos.sh plant <account>      the value to plant (64 hex digits) comes on stdin; the old value is saved
#   macos.sh restore <account>    puts the saved value back and deletes the saved file
#   macos.sh remove <account>     deletes the item and the saved file
#   macos.sh lock-state           `locked status=<n>` or `unlocked status=<n>` for the pinned login keychain
#
# Exit 0 done, 2 failed (tool, OSStatus, timeout, unexpected answer), 3 nothing to act on, 64 bad invocation.
set -u
umask 077

SERVICE=pigeon-swarm
MARK_SERVICE=pigeon-swarm-store
WITNESS_SERVICE=pigeon-swarm-witness
LABEL='Pigeon Swarm device key'
ACCOUNT_LEN=144
VALUE_HEX_LEN=64
BOUND_VERB=120
BOUND_PROBE=10
SECURITY=/usr/bin/security
OSASCRIPT=/usr/bin/osascript
SELFTEST=0
SELFTEST_HOME=

# The selftest of this folder swaps the two tools for stubs, shortens the bounds and, where the container user has no
# passwd entry, names a home; nothing else reads these names.
if [ "${ORACLE_SELFTEST:-}" = 1 ]; then
  SELFTEST=1
  SECURITY=${ORACLE_SELFTEST_SECURITY:-}
  OSASCRIPT=${ORACLE_SELFTEST_OSASCRIPT:-}
  SELFTEST_HOME=${ORACLE_SELFTEST_HOME:-}
  if [ -n "${ORACLE_SELFTEST_BOUND:-}" ]; then
    BOUND_VERB=$ORACLE_SELFTEST_BOUND
    BOUND_PROBE=$ORACLE_SELFTEST_BOUND
  fi
fi

usage() {
  cat >&2 <<'EOF'
usage: macos.sh count|read|plant|restore|remove <account>   (account: 144 lowercase hex digits)
       macos.sh lock-state
plant reads the 64 hex digits of the value from stdin; plant, restore and remove need ORACLE_RESULTS (an absolute
results directory).
EOF
  exit 64
}

# fail <text>: the text names the step, never a value.
fail() {
  printf 'oracle: %s\n' "$*" >&2
  exit 2
}

# missing <text>: there is nothing to act on.
missing() {
  printf 'oracle: %s\n' "$*" >&2
  exit 3
}

# bounded <seconds> <command...>: a wall-clock bound; perl ships with macOS and no GNU timeout exists there.
bounded() {
  bound_seconds=$1
  shift
  perl -e 'alarm shift; exec @ARGV; print STDERR "oracle: cannot start $ARGV[0]\n"; exit 127' "$bound_seconds" "$@"
}

hex_to_b64() { perl -MMIME::Base64 -e 'local $/; my $s = <STDIN>; $s =~ s/\s+//g; print encode_base64(pack("H*", $s), "")'; }
b64_to_hex() { perl -MMIME::Base64 -e 'local $/; my $s = <STDIN>; $s =~ s/\s+//g; print unpack("H*", decode_base64($s))'; }

valid_account() {
  case $1 in *[!0-9a-f]* | "") return 1 ;; esac
  [ "${#1}" -eq "$ACCOUNT_LEN" ]
}

valid_value() {
  case $1 in *[!0-9a-f]* | "") return 1 ;; esac
  [ "${#1}" -eq "$VALUE_HEX_LEN" ]
}

# pinned_keychain: the login keychain of the effective user, from the passwd entry and never from $HOME.
pinned_keychain() {
  user_home=$SELFTEST_HOME
  [ -n "$user_home" ] || user_home=$(perl -e 'my @entry = getpwuid($>); print $entry[7] if @entry') || fail "cannot read the passwd entry"
  case $user_home in /*) ;; *) fail "the passwd entry has no home directory" ;; esac
  printf '%s/Library/Keychains/login.keychain-db' "$user_home"
}

# write_tools: the two JXA programs, as files, so osascript runs them the way it ran on the real Mac.
write_tools() {
  cat >"$TMP/lock.js" <<'EOF'
ObjC.import('Security');
ObjC.import('Foundation');
function run(argv) {
  var kc = Ref();
  var e1 = $.SecKeychainCopyDefault(kc);
  if (e1 !== 0) return 'error ' + e1;
  var st = Ref();
  var e2 = $.SecKeychainGetStatus(kc[0], st);
  if (e2 !== 0) return 'error ' + e2;
  var len = Ref();
  len[0] = 1024;
  var buf = $.NSMutableData.dataWithLength(1024);
  var e3 = $.SecKeychainGetPath(kc[0], len, buf.mutableBytes);
  if (e3 !== 0) return 'error ' + e3;
  var path = ObjC.unwrap($.NSString.alloc.initWithBytesLengthEncoding(buf.bytes, len[0], $.NSUTF8StringEncoding));
  var s = st[0];
  return ((s & 1) ? 'unlocked' : 'locked') + ' status=' + s + '\npath=' + path;
}
EOF
  cat >"$TMP/item.js" <<'EOF'
ObjC.import('Security');
ObjC.import('Foundation');
function run(argv) {
  var mode = argv[0], keychainPath = argv[1], service = argv[2], account = argv[3];
  var kc = Ref();
  var status = $.SecKeychainOpen(keychainPath, kc);
  if (status !== 0) return 'error ' + status;
  var query = $.NSMutableDictionary.alloc.init;
  query.setObjectForKey($.kSecClassGenericPassword, $.kSecClass);
  query.setObjectForKey(service, $.kSecAttrService);
  query.setObjectForKey(account, $.kSecAttrAccount);
  query.setObjectForKey($.NSArray.arrayWithObject(ObjC.castRefToObject(kc[0])), $.kSecMatchSearchList);
  query.setObjectForKey($.kCFBooleanFalse, $.kSecAttrSynchronizable);
  if (mode === 'read') {
    query.setObjectForKey($.kCFBooleanTrue, $.kSecReturnData);
    query.setObjectForKey($.kSecMatchLimitOne, $.kSecMatchLimit);
    var found = Ref();
    status = $.SecItemCopyMatching(query, found);
    if (status !== 0) return 'error ' + status;
    var data = ObjC.castRefToObject(found[0]);
    return 'value ' + ObjC.unwrap(data.base64EncodedStringWithOptions(0));
  }
  if (mode === 'update') {
    var input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
    var text = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(input, $.NSUTF8StringEncoding));
    var value = $.NSData.alloc.initWithBase64EncodedStringOptions(text, 0);
    var changes = $.NSMutableDictionary.alloc.init;
    changes.setObjectForKey(value, $.kSecValueData);
    status = $.SecItemUpdate(query, changes);
    return status === 0 ? 'ok' : 'error ' + status;
  }
  return 'error mode';
}
EOF
}

# settle <exit status> <answer> <bound>: the exit and the answer of one osascript call. It returns on a
# well-formed answer and exits otherwise. The answer is never printed: it may hold the value.
settle() {
  case $1 in
    0) ;;
    142) fail "osascript passed its bound of $3 s" ;;
    *) fail "osascript exited $1" ;;
  esac
  case $2 in
    "error -25300") missing "the keychain holds no such item (OSStatus -25300)" ;;
    "error "*)
      is_status "${2#error }" || fail "osascript answered an error that is no OSStatus"
      fail "keychain call failed, OSStatus ${2#error }"
      ;;
  esac
}

# is_status <text>: an OSStatus, a signed whole number.
is_status() { printf '%s\n' "$1" | grep -Eq '^-?[0-9]{1,10}$'; }

# dump_counts: counts the account's records in the pinned keychain's attribute dump (no decrypt, no dialog). It sets
# N_ITEMS, N_MARKS, N_WITNESSES and N_LABELLED, and fails closed on an empty dump or on a record of another keychain.
dump_counts() {
  dump=$(bounded "$BOUND_VERB" "$SECURITY" dump-keychain "$KC")
  rc=$?
  [ "$rc" -eq 142 ] && fail "security dump-keychain passed its bound of $BOUND_VERB s"
  [ "$rc" -eq 0 ] || fail "security dump-keychain exited $rc"
  cat >"$TMP/count.awk" <<'EOF'
function unquote(text) {
  if (text ~ /^".*"$/) return substr(text, 2, length(text) - 2)
  return text
}
function value(line) {
  sub(/^[^=]*=/, "", line)
  return unquote(line)
}
function flush() {
  if (class == "genp") {
    if (service == S && account == A) { items++; if (label == L) labelled++ }
    else if (service == W && account == A) witnesses++
    else if (service == M && account == T) marks++
  }
  class = ""; service = ""; account = ""; label = ""
}
/^keychain: / { flush(); records++; k = $0; sub(/^keychain: /, "", k); if (unquote(k) != K) foreign++; next }
/^class: / { c = $0; sub(/^class: /, "", c); class = unquote(c); next }
/^[ \t]*"svce"<blob>=/ { service = value($0); next }
/^[ \t]*"acct"<blob>=/ { account = value($0); next }
/^[ \t]*0x00000007 <blob>=/ { label = value($0); next }
END { flush(); printf "records=%d foreign=%d items=%d marks=%d witnesses=%d labelled=%d\n", records, foreign, items, marks, witnesses, labelled }
EOF
  tag=$(printf '%s' "$account" | cut -c33-104)
  line=$(printf '%s\n' "$dump" | awk -v S="$SERVICE" -v W="$WITNESS_SERVICE" -v M="$MARK_SERVICE" -v A="$account" -v T="$tag" -v L="$LABEL" -v K="$KC" -f "$TMP/count.awk") || fail "cannot count the dump"
  [ "$(field records "$line")" -ge 1 ] || fail "the dump holds no record of the pinned keychain"
  [ "$(field foreign "$line")" -eq 0 ] || fail "the dump holds a record of another keychain"
  N_ITEMS=$(field items "$line")
  N_MARKS=$(field marks "$line")
  N_WITNESSES=$(field witnesses "$line")
  N_LABELLED=$(field labelled "$line")
}

# field <name> <line>: the number after name= in a line of name=number words.
field() {
  printf '%s\n' "$2" | tr ' ' '\n' | awk -F= -v k="$1" '$1 == k { print $2 }'
}

# item_read: the value of the account's item as CUR_HEX. Exit 3 when the keychain has no item.
item_read() {
  out=$(jxa "$BOUND_VERB" read </dev/null)
  settle $? "$out" "$BOUND_VERB"
  case $out in
    "value "*) b64=${out#value } ;;
    *) fail "unexpected answer from osascript (not shown: it may hold the value)" ;;
  esac
  case $b64 in "" | *[!A-Za-z0-9+/=]*) fail "the value answer is not base64 (not shown)" ;; esac
  CUR_HEX=$(printf '%s' "$b64" | b64_to_hex)
  b64=""
  valid_value "$CUR_HEX" || fail "the stored value is not 32 bytes"
}

# item_update <hex>: replaces only the data of the account's item; the hex goes on stdin of osascript.
item_update() {
  b64=$(printf '%s' "$1" | hex_to_b64)
  out=$(printf '%s' "$b64" | jxa "$BOUND_VERB" update)
  settle $? "$out" "$BOUND_VERB"
  b64=""
  [ "$out" = ok ] || fail "unexpected answer from osascript on update"
}

# jxa <bound> <mode>: runs item.js on the pinned keychain and the account; stdin is the caller's.
jxa() {
  bound_jxa=$1
  mode_jxa=$2
  bounded "$bound_jxa" "$OSASCRIPT" -l JavaScript "$TMP/item.js" "$mode_jxa" "$KC" "$SERVICE" "$account"
}

# require_one_item: a change or a read acts on exactly one item (SecItemUpdate changes every match).
require_one_item() {
  [ "$N_ITEMS" -ge 1 ] || missing "the keychain holds no item of the account"
  [ "$N_ITEMS" -eq 1 ] || fail "the account holds $N_ITEMS items, expected 1"
}

# access_section: the access and partition entries of the account's item from `security dump-keychain -a` (access
# control only, no data). It sets ACCESS to the lines of the item's `access:` section; an empty section is a failure,
# so a dump that shows no access cannot pass a comparison. The section is the indented block after `access:`, wherever
# it stands in the record.
access_section() {
  access_dump=$(bounded "$BOUND_VERB" "$SECURITY" dump-keychain -a "$KC")
  rc=$?
  [ "$rc" -eq 142 ] && fail "security dump-keychain -a passed its bound of $BOUND_VERB s"
  [ "$rc" -eq 0 ] || fail "security dump-keychain -a exited $rc"
  cat >"$TMP/access.awk" <<'EOF'
function unquote(text) {
  if (text ~ /^".*"$/) return substr(text, 2, length(text) - 2)
  return text
}
function value(line) {
  sub(/^[^=]*=/, "", line)
  return unquote(line)
}
function flush() {
  if (class == "genp" && service == S && account == A) printf "%s", section
  class = ""; service = ""; account = ""; section = ""; inaccess = 0
}
/^[^ \t]/ { inaccess = 0 }
/^keychain: / { flush(); next }
/^class: / { c = $0; sub(/^class: /, "", c); class = unquote(c); next }
/^access: / { inaccess = 1; section = $0 "\n"; next }
inaccess { section = section $0 "\n"; next }
/^[ \t]*"svce"<blob>=/ { service = value($0); next }
/^[ \t]*"acct"<blob>=/ { account = value($0); next }
END { flush() }
EOF
  ACCESS=$(printf '%s\n' "$access_dump" | awk -v S="$SERVICE" -v A="$account" -f "$TMP/access.awk") || fail "cannot read the access section"
  [ -n "$ACCESS" ] || fail "the access dump shows no access section for the item"
}

# access_unchanged: the access section now equals ACCESS_BEFORE (an update changes the data only).
access_unchanged() {
  access_section
  [ "$ACCESS" = "$ACCESS_BEFORE" ] || fail "the access or partition list of the item changed"
}

# one_labelled_item: the item exists once and still carries the pinned label (a plant or restore changed no attribute).
one_labelled_item() {
  dump_counts
  [ "$N_ITEMS" -eq 1 ] || fail "the account holds $N_ITEMS items, expected 1"
  [ "$N_LABELLED" -eq 1 ] || fail "the item lost its pinned label"
}

# results_dir: SAVED is the saved-value file below the results directory.
results_dir() {
  case ${ORACLE_RESULTS:-} in /*) ;; *) fail "ORACLE_RESULTS must be an absolute directory" ;; esac
  [ -d "$ORACLE_RESULTS" ] || fail "ORACLE_RESULTS is no directory"
  SAVED_DIR=$ORACLE_RESULTS/oracle-saved
  [ ! -L "$SAVED_DIR" ] || fail "the saved-value directory is a symbolic link"
  mkdir -p "$SAVED_DIR" || fail "cannot make the saved-value directory"
  chmod 700 "$SAVED_DIR" || fail "cannot restrict the saved-value directory"
  SAVED=$SAVED_DIR/$account.hex
  [ ! -L "$SAVED" ] || fail "the saved-value file is a symbolic link"
}

save_value() {
  : >"$SAVED" || fail "cannot create the saved value"
  chmod 600 "$SAVED" || fail "cannot restrict the saved value"
  printf '%s\n' "$1" >"$SAVED" || fail "cannot write the saved value"
}

verb_count() {
  dump_counts
  printf 'items %s\nmarks %s\nwitnesses %s\n' "$N_ITEMS" "$N_MARKS" "$N_WITNESSES"
}

verb_read() {
  dump_counts
  require_one_item
  item_read
  printf '%s\n' "$CUR_HEX"
}

verb_plant() {
  new_hex=$(head -c 129)
  valid_value "$new_hex" || fail "the value on stdin is not 64 lowercase hex digits"
  results_dir
  [ ! -e "$SAVED" ] || fail "a saved value exists: restore or remove first"
  dump_counts
  require_one_item
  access_section
  ACCESS_BEFORE=$ACCESS
  item_read
  [ "$CUR_HEX" != "$new_hex" ] || fail "the value to plant equals the stored value, so it is not a wrong value"
  save_value "$CUR_HEX"
  CUR_HEX=""
  item_update "$new_hex"
  one_labelled_item
  access_unchanged
  echo ok
}

verb_restore() {
  results_dir
  [ -f "$SAVED" ] || missing "no saved value for the account"
  saved_hex=$(head -c 129 "$SAVED")
  valid_value "$saved_hex" || fail "the saved value is not 64 lowercase hex digits"
  dump_counts
  require_one_item
  access_section
  ACCESS_BEFORE=$ACCESS
  item_update "$saved_hex"
  saved_hex=""
  one_labelled_item
  access_unchanged
  rm -f "$SAVED" || fail "cannot delete the saved value"
  echo ok
}

verb_remove() {
  results_dir
  dump_counts
  if [ "$N_ITEMS" -ge 1 ]; then
    bounded "$BOUND_VERB" "$SECURITY" delete-generic-password -s "$SERVICE" -a "$account" "$KC" >/dev/null
    rc=$?
    [ "$rc" -eq 142 ] && fail "security delete-generic-password passed its bound of $BOUND_VERB s"
    [ "$rc" -eq 0 ] || [ "$rc" -eq 44 ] || fail "security delete-generic-password exited $rc"
    dump_counts
    [ "$N_ITEMS" -eq 0 ] || fail "the account still holds $N_ITEMS items after the delete"
    rm -f "$SAVED" || fail "cannot delete the saved value"
    echo ok
  else
    rm -f "$SAVED" || fail "cannot delete the saved value"
    missing "the keychain holds no item of the account"
  fi
}

verb_lock_state() {
  out=$(bounded "$BOUND_PROBE" "$OSASCRIPT" -l JavaScript "$TMP/lock.js" </dev/null)
  rc=$?
  case $rc in
    0) ;;
    142)
      echo "error timeout"
      fail "the lock probe passed its bound of $BOUND_PROBE s"
      ;;
    *)
      echo "error osascript-$rc"
      fail "osascript exited $rc"
      ;;
  esac
  first=$(printf '%s\n' "$out" | sed -n 1p)
  second=$(printf '%s\n' "$out" | sed -n 2p)
  case $first in
    "error "*)
      is_status "${first#error }" || {
        echo "error answer"
        fail "the lock probe answered an error that is no OSStatus"
      }
      echo "$first"
      fail "the lock probe answered $first"
      ;;
  esac
  case $first in
    "locked status="* | "unlocked status="*) ;;
    *)
      echo "error answer"
      fail "the lock probe answered something else"
      ;;
  esac
  state=${first%% *}
  number=${first#*status=}
  case $number in "" | *[!0-9]*)
    echo "error answer"
    fail "the lock probe status is no number"
    ;;
  esac
  [ "${#number}" -le 9 ] || {
    echo "error answer"
    fail "the lock probe status is too long"
  }
  if [ $((number & 1)) -eq 1 ]; then bit_state=unlocked; else bit_state=locked; fi
  [ "$state" = "$bit_state" ] || {
    echo "error answer"
    fail "the lock probe state $state disagrees with its status $number"
  }
  [ "$second" = "path=$KC" ] || {
    echo "error keychain-path"
    fail "the probed keychain is not the pinned login keychain"
  }
  printf 'oracle: keychain %s\n' "$KC" >&2
  echo "$first"
}

verb=${1:-}
case $verb in
  count | read | plant | restore | remove)
    [ "$#" -eq 2 ] || usage
    account=$2
    valid_account "$account" || usage
    ;;
  lock-state) [ "$#" -eq 1 ] || usage ;;
  *) usage ;;
esac

if [ "$SELFTEST" -eq 0 ] && [ "$(uname -s)" != Darwin ]; then fail "this oracle runs on macOS only"; fi
if [ "$SELFTEST" -eq 1 ] && [ "$(uname -s)" = Darwin ]; then fail "ORACLE_SELFTEST is not allowed on macOS"; fi
[ -x "$SECURITY" ] || fail "no $SECURITY"
[ -x "$OSASCRIPT" ] || fail "no $OSASCRIPT"
KC=$(pinned_keychain) || exit 2
TMP=$(mktemp -d "${TMPDIR:-/tmp}/pigeon-oracle.XXXXXX") || fail "cannot make a temporary directory"
trap 'rm -rf "$TMP"' EXIT
trap 'rm -rf "$TMP"; exit 2' HUP INT TERM
write_tools

case $verb in
  count) verb_count ;;
  read) verb_read ;;
  plant) verb_plant ;;
  restore) verb_restore ;;
  remove) verb_remove ;;
  lock-state) verb_lock_state ;;
esac
