#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds the Touch ID test program (probe.swift) and runs its rows one by one, with the person in
# front of the Mac. EXPECTED.md says what the person does in each row; tell it BEFORE you start the row.
#
#   cd <this folder>, then:  bash run.sh prepare | quiet | p3 | p6 | ... | clean
#
# - One temporary folder. `prepare` makes it and deletes it again if anything fails; after a good
#   `prepare` it stays until `clean`, which deletes exactly that folder. Always end with `clean`.
# - No network, no install, no administrator rights. The keychain is only counted, by names.
# - A row waits 10 seconds for the person. The system ends the program after 45 seconds at the latest.
# - In the WHOLE test there is ONE touch with a finger that this Mac does not know: row p8, once.
# - A window that was not announced: press Cancel, stop, run `clean`.

# zsh skips the EXIT trap when a command inside a function fails, and the folder would stay. So a start
# with `zsh run.sh` goes on in the bash of the system.
if [ -n "${ZSH_VERSION:-}" ]; then exec /bin/bash "$0" "$@"; fi

set -euo pipefail
umask 077

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
state="$here/touchid-probe.work"
identifier=io.github.haskou.pigeonswarm.touchid-probe
bundle_name='Pigeon Swarm Test'
work=
unfinished=

# Runs at every end of the script; does something only when `prepare` did not finish.
on_exit() {
  if [ -n "$unfinished" ]; then
    rm -rf -- "$unfinished"
    rm -f -- "$state"
  fi
}
trap on_exit EXIT
trap 'exit 130' INT TERM

say() { printf '%s\n' "$*"; }
fail() { say "STOP: $*"; exit 1; }

# The number of our entries in the login keychain. Without -d it reads names, never a stored value.
items() { /usr/bin/security dump-keychain "$HOME/Library/Keychains/login.keychain-db" 2>/dev/null | LC_ALL=C awk '/^ *"svce"<blob>="pigeon-swarm/ { n++ } END { print n + 0 }'; }

# Sets `work` to the folder of `prepare`, after checking that it is that folder.
find_work() {
  [ -f "$state" ] || fail "run 'prepare' first"
  IFS= read -r work <"$state"
  case "$work" in
    /*/touchid-probe.????????) ;;
    *) fail "the noted folder has an unexpected name, nothing was touched" ;;
  esac
  if [ ! -d "$work" ] || [ -L "$work" ] || [ ! -O "$work" ] || [ ! -f "$work/made-by-run-sh" ]; then
    fail "the noted folder is not the one of 'prepare', nothing was touched"
  fi
}

# build <program> [compiler flag...]: works inside the folder, so messages name no path outside it.
build() {
  (
    program=$1
    shift
    cd -- "$work"
    env -u DEVELOPER_DIR -u SDKROOT -u TOOLCHAINS TMPDIR="$work/tmp" \
      /usr/bin/xcrun --sdk macosx swiftc -O -swift-version 5 -parse-as-library \
      -module-name touchid_probe -target arm64-apple-macos26.0 -module-cache-path "$work/cache" \
      "$@" -o "$program" probe.swift
  )
}

# sign <file or bundle>: ad hoc with the runtime option; prints the flags and the code hash.
sign() {
  /usr/bin/codesign -f -s - -o runtime -i "$identifier" "$1" 2>/dev/null || fail "codesign refused"
  /usr/bin/codesign -dvvv "$1" 2>&1 | grep -E 'flags=0x10002\(adhoc,runtime\)|^CDHash=' >"$work/signature" ||
    fail "the signature cannot be read"
  [ "$(grep -c . "$work/signature")" = 2 ] || fail "the signature is not ad hoc with the runtime option"
  cat "$work/signature"
}

code_hash() { /usr/bin/codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p'; }

# A small app around the second program. The file name of the program differs from the name of the
# bundle on purpose: the window then shows which of the two macOS takes.
make_bundle() {
  mkdir -p "$app/Contents/MacOS"
  cp "$work/second" "$app/Contents/MacOS/probe-in-bundle"
  cat >"$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleDisplayName</key><string>$bundle_name</string>
  <key>CFBundleExecutable</key><string>probe-in-bundle</string>
  <key>CFBundleIdentifier</key><string>$identifier</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleLocalizations</key><array><string>en</string><string>es</string></array>
  <key>CFBundleName</key><string>$bundle_name</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>26.0</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF
}

prepare() {
  [ "$(uname -s)" = Darwin ] || fail "this is not a Mac"
  [ "$(uname -m)" = arm64 ] || fail "this Mac has no Apple silicon"
  [ ! -e "$state" ] || fail "an earlier run is still open: run 'clean' first"
  temporary=${TMPDIR:-/tmp}
  work=$(mktemp -d "${temporary%/}/touchid-probe.XXXXXXXX")
  unfinished=$work
  printf '%s\n' "$work" >"$state"
  : >"$work/made-by-run-sh"
  mkdir "$work/keys" "$work/tmp"
  sw_vers
  (cd -- "$here" && /usr/bin/shasum -a 256 probe.swift run.sh)
  cp "$here/probe.swift" "$work/probe.swift"
  say "warnings that SecKeychainSetUserInteractionAllowed is deprecated are normal"
  build first
  build second -D SECOND_PROGRAM
  app="$work/$bundle_name.app"
  make_bundle
  say "first program:"
  sign "$work/first"
  say "second program:"
  sign "$work/second"
  say "bundle:"
  sign "$app"
  [ "$(code_hash "$work/first")" != "$(code_hash "$work/second")" ] || fail "both programs have the same hash"
  say "code hashes of the two programs: not equal"
  before=$(items)
  printf '%s\n' "$before" >"$work/items-before"
  say "keychain items before: $before"
  unfinished=
  say "prepared. Next: quiet. The last command of the test is: clean"
}

# start <program> <row>: runs one row; its exit code goes to `code`. The outer 2>/dev/null hides only
# the line of the shell about a killed program, which would name the path of this script.
start() {
  code=0
  way=exchange
  if [ -f "$work/way" ]; then IFS= read -r way <"$work/way"; fi
  { "$1" "$work/keys" "$2" "$way" 2>&1; } 2>/dev/null || code=$?
}

# Says how the row ended and returns 1 when it is not green.
verdict() {
  case "$code" in
    0) say "== $1: done, nothing red"; return 0 ;;
    1) say "== $1: RED" ;;
    142) say "== $1: RED, the hard stop ended the program" ;;
    *) say "== $1: RED, the program ended with $code" ;;
  esac
  return 1
}

# row <program> <row> [line for the Mac session]: the line comes also after a red row.
row() {
  start "$1" "$2"
  [ -z "${3:-}" ] || say "$3"
  verdict "$2"
}

# The rows without a window. All of them run, also after a red one.
quiet() {
  find_work
  red=0
  for name in p0 p1 p2 p10 p12; do
    row "$work/first" "$name" || red=1
  done
  say "Ask the person: was there any window? Expected: none."
  [ "$red" = 0 ] || fail "a row without a window is red, see EXPECTED.md before any other row"
}

# touch_row <row> <way>: P3, P3b or P3c. A green one is the way that the later rows use. The program
# leaves the file <row>-green before the last step of P4, in which CryptoKit can end it by a signal.
touch_row() {
  find_work
  rm -f -- "$work/way" "$work/keys/$1-green"
  if row "$work/first" "$1" "Ask the person: how many windows? Expected: ONE. With two, this row is red."; then
    printf '%s\n' "$2" >"$work/way"
    return 0
  fi
  if [ "$code" -gt 128 ] && [ "$code" != 142 ] && [ -f "$work/keys/$1-green" ]; then
    printf '%s\n' "$2" >"$work/way"
    say "a signal ended the program in the last step of P4; all before it was green, the later rows can run"
  fi
  return 1
}

# These rows need a way to ask that works; without one a touch would be for nothing.
need_way() {
  find_work
  [ -f "$work/way" ] || fail "p3, p3b or p3c must be green first"
}

clean() {
  # The system can empty its folder for temporary files, for example at a restart.
  if [ -f "$state" ]; then
    IFS= read -r work <"$state"
    if [ ! -e "$work" ] && [ ! -L "$work" ]; then
      rm -f -- "$state"
      fail "the temporary folder was already gone; the keychain items were not compared"
    fi
  fi
  find_work
  before=unknown
  if [ -f "$work/items-before" ]; then IFS= read -r before <"$work/items-before"; fi
  after=$(items) || after='not readable'
  rm -rf -- "$work"
  rm -f -- "$state"
  [ ! -e "$work" ] || fail "the folder is still there"
  say "the temporary folder is deleted"
  say "keychain items: $before before, $after after"
  [ "$before" = "$after" ] || fail "the number of keychain items changed"
}

case "${1:-}" in
  prepare) prepare ;;
  quiet) quiet ;;
  p3) touch_row p3 exchange ;;
  p3b) touch_row p3b decrypt ;;
  p3c) touch_row p3c first-key ;;
  p6)
    find_work
    row "$work/first" p6 \
      "Ask the person: how many windows? Expected: ONE."
    ;;
  p7)
    find_work
    row "$work/first" p7 \
      "Ask the person: did the window close by itself after about 10 seconds? Expected: yes."
    ;;
  p8)
    find_work
    [ ! -e "$work/unknown-finger-used" ] || fail "the one touch with an unknown finger is used up"
    : >"$work/unknown-finger-used"
    row "$work/first" p8 \
      "Ask the person: what did the window show after the wrong finger?"
    ;;
  p9)
    need_way
    row "$work/second" p9 \
      "Ask the person: how many windows? Expected: ONE."
    ;;
  p11)
    need_way
    row "$work/first" p11 \
      "Ask the person: how many windows? Expected: ONE."
    ;;
  p13en | p13es)
    need_way
    row "$work/$bundle_name.app/Contents/MacOS/probe-in-bundle" "$1" \
      "Write down the whole sentence of the window, as the person read it."
    ;;
  p14)
    need_way
    row "$work/first" p14 \
      "Tell the person: remove the new finger again in System Settings."
    ;;
  p15)
    find_work
    row "$work/first" p15 \
      "Ask the person: was there a window, and on which screen?"
    ;;
  p16)
    find_work
    start "$work/first" p16
    [ "$code" = 137 ] || { verdict p16 || true; fail "the program was not killed during the question"; }
    say "== p16: the program was killed during the question"
    say "Ask the person: did the window close by itself? Expected: yes. If not, press Cancel."
    ;;
  clean) clean ;;
  *)
    say "bash run.sh prepare | quiet | p3 | p6 | p7 | p8 | p9 | p11 | p13en | p13es | p16 | clean"
    say "only when p3 is red: p3b, then p3c. Optional: p14, p15. See EXPECTED.md."
    exit 64
    ;;
esac
