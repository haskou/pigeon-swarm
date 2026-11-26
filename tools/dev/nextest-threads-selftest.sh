#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/nextest-threads.sh and of its wiring in the justfile: every stage of the group run gets its nextest
# test threads from the one table tools/dev/nextest-threads.conf (one default value and the daemon value), prints the value and records it.
# Run: bash tools/dev/nextest-threads-selftest.sh   (needs bash, python3 and grep)
#
# Part 1, the classes (one case each; the table is the real one or a fixture):
#   th1  `default` gives the default row, `daemon` the daemon row, `check` prints nothing
#   th2  no environment variable changes the value (NEXTEST_TEST_THREADS=4 outside)
#   th3  the real table holds exactly the default 8 and the daemon 1
#   th4  every fault of the table or of the call is refused with exit 2 and a message (a dropped value, a repeated row, a value outside
#        the grammar, an unknown word such as the old `other` and `crate` rows, a bad mode, an old package argument)
# Part 2, the negative controls: each rule is broken in a copy of the script (a planted bug) and the case that holds it must turn red.
# Part 3, the wiring: the live text of the justfile (never a comment line) passes the value to the card-tier test, the acceptance rows,
# every scope and hand list, holds no thread number and keeps NEXTEST_TEST_THREADS out of every `env -i` kept list;
# each needle is dropped in turn (commented out, one occurrence at a time) and the wiring check must name it.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/nextest-threads-selftest.XXXXXX")" && pwd -P)
completed=0
cleanup() {
    rm -rf "$work"
    if [[ $completed -ne 1 ]]; then
        echo "selftest FAIL: stopped before its last case" >&2
        exit 1
    fi
}
trap cleanup EXIT

failures=0
fail() { echo "selftest FAIL: $*" >&2; failures=$((failures + 1)); }

real_table=$here/nextest-threads.conf
# A fixture table with the same shape as the real one but not read from it, so a case is held by the script and not by an edit of the table.
cat >"$work/table.conf" <<'EOF'
# fixture
default 5
daemon 1
EOF

# value <script> <table> <args...>: stdout of the script; the exit status and stderr go to $work/status and $work/err.
value() {
    local script=$1 table=$2; shift 2
    local out status=0
    out=$(bash "$script" --table "$table" "$@" 2>"$work/err") || status=$?
    echo "$status" >"$work/status"
    printf '%s' "$out"
}
# want <script> <table> <expected value> <args...>: one case, the answer and a zero status.
want() {
    local script=$1 table=$2 expected=$3; shift 3
    local got; got=$(value "$script" "$table" "$@")
    [[ $got == "$expected" && $(<"$work/status") -eq 0 ]] || { echo "case ($*): expected $expected, got '$got' (status $(<"$work/status")): $(<"$work/err")"; return 1; }
}
# refused <script> <table> <part of the message> <args...>: exit 2 and the message names the fault.
refused() {
    local script=$1 table=$2 message=$3; shift 3
    local got; got=$(value "$script" "$table" "$@")
    [[ $(<"$work/status") -eq 2 && -z $got ]] || { echo "case ($*): expected a refusal, got '$got' (status $(<"$work/status"))"; return 1; }
    grep -qF -- "$message" "$work/err" || { echo "case ($*): the refusal does not say '$message': $(<"$work/err")"; return 1; }
}

# cases <script>: every case of part 1; prints one line per red case and returns their number.
cases() {
    local script=$1 red=0 table
    run() { local out; if ! out=$("$@"); then echo "$out"; red=$((red + 1)); fi; }
    # th1 on the fixture table (its default is 5, so a value of the real table cannot stand in for it).
    run want "$script" "$work/table.conf" 5 default
    run want "$script" "$work/table.conf" 1 daemon
    run want "$script" "$work/table.conf" "" check
    # th2: the outside variable is not read.
    run env_ignored "$script"
    # th3: the real table.
    run want "$script" "$real_table" 8 default
    run want "$script" "$real_table" 1 daemon
    run want "$script" "$real_table" "" check
    run real_table_is_default_and_daemon
    # th4: a fault of the table.
    table=$work/bad.conf
    printf '' >"$table"; run refused "$script" "$table" "missing or empty" check
    run refused "$script" "$work/absent.conf" "missing or empty" check
    printf 'daemon 1\n' >"$table"; run refused "$script" "$table" "the row 'default' is missing" check
    printf 'default 8\n' >"$table"; run refused "$script" "$table" "the row 'daemon' is missing" check
    printf 'default 8\ndefault 8\ndaemon 1\n' >"$table"; run refused "$script" "$table" "'default' is repeated" check
    printf 'default 8\ndaemon 1\ndaemon 1\n' >"$table"; run refused "$script" "$table" "'daemon' is repeated" check
    printf 'default 0\ndaemon 1\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default 08\ndaemon 1\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default 100\ndaemon 1\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default eight\ndaemon 1\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default 8 \ndaemon 1\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default 8\ndaemon 4\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default 8\ndaemon 1\nother 8\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default 8\ndaemon 1\ncrate pigeon-core 16\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'default 8\ndaemon 1\n  default 8\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 1\n' >"$table"; run refused "$script" "$table" "not a row" check
    # th4: a fault of the call (the fixture table is valid).
    run refused "$script" "$work/table.conf" "the mode is" bogus
    run refused "$script" "$work/table.conf" "the mode is" ""
    run refused "$script" "$work/table.conf" "the mode is" ignored
    run refused "$script" "$work/table.conf" "the mode is" release-ignored
    run refused "$script" "$work/table.conf" "usage" default pigeon-core
    run refused "$script" "$work/table.conf" "usage" daemon pigeon-core,pigeon-sdk
    return "$red"
}
env_ignored() { # th2
    local out status=0
    out=$(NEXTEST_TEST_THREADS=4 bash "$1" --table "$work/table.conf" default 2>&1) || status=$?
    [[ $status -eq 0 && $out == 5 ]] || echo "th2: an outside NEXTEST_TEST_THREADS changed the answer: '$out'"
    out=$(NEXTEST_TEST_THREADS=4 bash "$1" --table "$work/table.conf" daemon 2>&1) || status=$?
    [[ $out == 1 ]] || echo "th2: an outside NEXTEST_TEST_THREADS changed the daemon answer: '$out'"
    [[ $status -eq 0 && $out == 1 ]]
}
real_table_is_default_and_daemon() { # th3: the real table has these two rows and no other
    local got
    got=$(grep -vE '^(#.*)?$' "$real_table" | LC_ALL=C sort | tr '\n' ';')
    [[ $got == "daemon 1;default 8;" ]] || { echo "th3: the table holds '$got', want 'daemon 1;default 8;'"; return 1; }
}

# --- part 1: the real script ---
if ! out=$(cases "$here/nextest-threads.sh"); then fail "part 1 (the script):
$out"; fi

# --- part 2: planted bugs in a copy of the script; the cases must turn red ---
plants=0
plant() { # <name> <old text> <new text>: the copy holds the new text in place of the old, once
    local name=$1 old=$2 new=$3
    mkdir -p "$work/plant-$name"
    python3 -I - "$here/nextest-threads.sh" "$work/plant-$name/nextest-threads.sh" "$old" "$new" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read()
if text.count(sys.argv[3]) != 1:
    sys.exit("selftest: the planted text is not in the script exactly once: " + sys.argv[3])
open(sys.argv[2], "w", encoding="utf-8").write(text.replace(sys.argv[3], sys.argv[4]))
PY
    plants=$((plants + 1))
    if cases "$work/plant-$name/nextest-threads.sh" >"$work/plant-$name.out"; then fail "the planted bug '$name' leaves every case green"; fi
}
# name, old text, new text: tab separated, literal script text (a quoted here-document, so nothing expands)
while IFS=$'\t' read -r name old new; do plant "$name" "$old" "$new"; done <<'PLANTS'
default-gets-the-daemon-value	default) echo "$default" ;;	default) echo "$daemon" ;;
daemon-gets-the-default-value	daemon) echo "$daemon" ;;	daemon) echo "$default" ;;
default-value-unbounded	^default\ ([1-9][0-9]?)$	^default\ ([0-9]+)$
default-value-with-leading-zero	^default\ ([1-9][0-9]?)$	^default\ ([0-9][0-9]?)$
daemon-value-unbounded	^daemon\ (1)$	^daemon\ ([0-9]+)$
default-may-repeat	[[ -z $default ]] || refuse "the row 'default' is repeated"	true
daemon-may-repeat	[[ -z $daemon ]] || refuse "the row 'daemon' is repeated"	true
missing-default-passes	[[ -n $default ]] || refuse "the row 'default' is missing"	default=${default:-8}
missing-daemon-passes	[[ -n $daemon ]] || refuse "the row 'daemon' is missing"	daemon=${daemon:-1}
unknown-rows-pass	refuse "not a row of the table: $line"	true
empty-table-passes	[[ -f $table && -s $table ]] || refuse	[[ -f $table ]] || refuse
any-mode-passes	*) refuse "the mode is	*) echo "$default"; exit 0; refuse "the mode is
extra-argument-passes	[[ $# -le 1 ]] || refuse	true || refuse
PLANTS

# --- part 3: the wiring in the live text of the justfile ---
JUSTFILE_UNDER_TEST=${JUSTFILE_UNDER_TEST:-$root/justfile}
# One row per needle: how many live lines hold it, a tab, the text (literal recipe text, a quoted here-document).
mapfile -t wiring_rows <<'ROWS'
1	threads_of() { bash tools/dev/nextest-threads.sh "$1"; }
1	threads_of check || refuse
1	threads=$(threads_of "$mode") || die "the test threads of $tag
1	threads=$(threads_of "$mode") || die "the test threads of the hand list
1	say "threads $tag: $threads (mode $mode
1	say "threads $card ${file%.list}: $threads (mode $mode
1	scope_env=("NEXTEST_TEST_THREADS=$threads"); [[ $mode == daemon ]] && scope_env+=("${daemon_env[@]}")
1	hand_env=("NEXTEST_TEST_THREADS=$threads"); [[ $mode == daemon ]] && hand_env+=("${daemon_env[@]}")
2	threads=$(bash tools/dev/nextest-threads.sh default)
1	cargo nextest run --locked --test-threads "$threads" --workspace
1	flags+=(--test-threads "$threads")
ROWS
# wiring_problems <justfile>: what the live text lacks or holds too much of (a comment never counts).
wiring_problems() {
    local live row count needle kept_lines
    live=$(grep -vE '^[[:space:]]*(#|$)' "$1" || true)
    for row in "${wiring_rows[@]}"; do
        count=${row%%$'\t'*} needle=${row#*$'\t'}
        [[ $(grep -cF -- "$needle" <<<"$live" || true) -eq $count ]] || echo "$count live line(s) must hold: $needle"
    done
    # The table is the one place of a thread number.
    ! grep -nE 'NEXTEST_TEST_THREADS=[0-9]|--test-threads[ =][0-9]|threads=[0-9]' <<<"$live" || echo "a live line holds a thread number: the table tools/dev/nextest-threads.conf is the one place"
    # No outside value: no `env -i` kept list names the variable, and there are three such lists (ci, _card-tier, group run).
    kept_lines=$(grep -E 'for name in PATH HOME ' <<<"$live" || true)
    [[ $(grep -c . <<<"$kept_lines" || true) -eq 3 ]] || echo "the justfile must hold exactly three env -i kept lists"
    ! grep -qF NEXTEST_TEST_THREADS <<<"$kept_lines" || echo "a kept list names NEXTEST_TEST_THREADS: an outside value would reach the stages"
    grep -qxF '    bash tools/dev/nextest-threads-selftest.sh' < <(awk '$0 ~ "^ci-selftest:" { inside = 1; next } inside && /^[^ \t#]/ { inside = 0 } inside { print }' "$1") \
        || echo "the ci-selftest recipe does not run nextest-threads-selftest.sh"
}
problems=$(wiring_problems "$JUSTFILE_UNDER_TEST")
[[ -z $problems ]] || fail "wiring: $problems"
# Each row is proved by planted copies of the justfile: one occurrence at a time becomes a comment, and the check must name the row.
python3 -I - "$JUSTFILE_UNDER_TEST" "$work/occurrences" "${wiring_rows[@]}" <<'PY'
import os
import sys

text = open(sys.argv[1], encoding="utf-8").read().split("\n")
os.makedirs(sys.argv[2])
n = 0
for row in sys.argv[3:]:
    needle = row.split("\t", 1)[1]
    hits = [i for i, line in enumerate(text) if needle in line and not line.strip().startswith("#")]
    for hit in hits:
        planted = list(text)
        planted[hit] = "    # " + planted[hit].strip()
        n += 1
        open(os.path.join(sys.argv[2], "%03d.justfile" % n), "w", encoding="utf-8").write("\n".join(planted))
PY
planted_files=$(find "$work/occurrences" -name '*.justfile' | wc -l)
[[ $planted_files -ge ${#wiring_rows[@]} ]] || fail "the wiring controls planted only $planted_files copies for ${#wiring_rows[@]} rows"
for file in "$work"/occurrences/*.justfile; do
    [[ -n $(wiring_problems "$file") ]] || fail "a planted justfile ($(basename "$file"): one live line turned into a comment) passes the wiring check"
done
# A comment copy beside the live line does not stand in for it: a live line removed while a commented copy stays.
python3 -I - "$JUSTFILE_UNDER_TEST" "$work/comment-copy.justfile" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read().split("\n")
needle = 'scope_env=("NEXTEST_TEST_THREADS=$threads")'
out = []
for line in text:
    if needle in line:
        out.append("    # " + line.strip())
    else:
        out.append(line)
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(out))
PY
[[ -n $(wiring_problems "$work/comment-copy.justfile") ]] || fail "a commented copy of the scope_env line passes the wiring check"
# A thread number in a live line, the variable in a kept list, and the ci-selftest line dropped.
sed 's/^\(    kept=(); for name in PATH HOME\) /\1 NEXTEST_TEST_THREADS /' "$JUSTFILE_UNDER_TEST" >"$work/kept.justfile"
[[ -n $(wiring_problems "$work/kept.justfile") ]] || fail "a kept list that names NEXTEST_TEST_THREADS passes the wiring check"
python3 -I - "$JUSTFILE_UNDER_TEST" "$work/kept2.justfile" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read()
planted = text.replace("for name in PATH HOME CARGO_HOME", "for name in PATH HOME NEXTEST_TEST_THREADS CARGO_HOME")
if planted == text:
    sys.exit("selftest: no kept list found in the justfile")
open(sys.argv[2], "w", encoding="utf-8").write(planted)
PY
[[ -n $(wiring_problems "$work/kept2.justfile") ]] || fail "a kept list with NEXTEST_TEST_THREADS (every list) passes the wiring check"
python3 -I - "$JUSTFILE_UNDER_TEST" "$work/literal.justfile" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read()
planted = text.replace('flags+=(--test-threads "$threads")', "flags+=(--test-threads 16)")
if planted == text:
    sys.exit("selftest: the acceptance-row flag was not found in the justfile")
open(sys.argv[2], "w", encoding="utf-8").write(planted)
PY
[[ -n $(wiring_problems "$work/literal.justfile") ]] || fail "a literal thread number in the acceptance rows passes the wiring check"
sed 's/^    bash tools\/dev\/nextest-threads-selftest.sh$//' "$JUSTFILE_UNDER_TEST" >"$work/noselftest.justfile"
[[ -n $(wiring_problems "$work/noselftest.justfile") ]] || fail "a justfile without the ci-selftest line passes the wiring check"

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: nextest-threads.sh ok ($plants planted bugs, $planted_files wiring plants)"
