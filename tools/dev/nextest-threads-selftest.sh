#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/nextest-threads.sh and of its wiring in the justfile (card PS-1436): the group run gives each
# scope its nextest test threads from the one table tools/dev/nextest-threads.conf, prints the value and records it.
# Run: bash tools/dev/nextest-threads-selftest.sh   (needs bash, python3 and grep)
#
# Part 1, the classes (one case each; the table is the real one or a fixture):
#   th1  an adopted crate gets 16; a crate that is not in the table gets 8 (`other`)
#   th2  several crates get the lowest value: one unprobed crate among adopted ones is 8
#   th3  a daemon scope gets 1, whatever its crates
#   th4  an acceptance row that runs ignored or release tests gets 8 (not probed at 16)
#   th5  no environment variable changes the value (NEXTEST_TEST_THREADS=4 outside)
#   th6  the real table holds exactly the five adopted crates of the PS-1400 record, at 16
#   th7  every fault of the table or of the call is refused with exit 2 and a message (a dropped value, a repeated row, a value
#        outside the probe, an unknown word, a bad package list, a bad mode)
# Part 2, the negative controls: each rule is broken in a copy of the script (a planted bug) and the case that holds it must turn red.
# Part 3, the wiring: the live text of the justfile (never a comment line) passes the value to the card-tier test, the acceptance rows,
# every scope and hand list and the carry fields, holds no thread number and keeps NEXTEST_TEST_THREADS out of every `env -i` kept list;
# each needle is dropped in turn (commented out, one occurrence at a time) and the wiring check must name it. The function that
# writes the carry fields is cut out of the justfile and run: the value it records is the one it is given.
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
other 8
daemon 1
crate pigeon-core 16
crate pigeon-sdk 16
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
    local script=$1 red=0 name table
    run() { local out; if ! out=$("$@"); then echo "$out"; red=$((red + 1)); fi; }
    # th1, th2, th3, th4 on the fixture table: the class of the scope decides the value.
    run want "$script" "$work/table.conf" 16 default pigeon-core
    run want "$script" "$work/table.conf" 16 default pigeon-sdk
    run want "$script" "$work/table.conf" 8 default pigeon-cli
    run want "$script" "$work/table.conf" 8 default pigeon-unlisted
    run want "$script" "$work/table.conf" 8 default
    run want "$script" "$work/table.conf" 16 default pigeon-core,pigeon-sdk
    run want "$script" "$work/table.conf" 8 default pigeon-core,pigeon-cli
    run want "$script" "$work/table.conf" 8 default pigeon-cli,pigeon-core
    run want "$script" "$work/table.conf" 1 daemon pigeon-core
    run want "$script" "$work/table.conf" 1 daemon pigeon-cli
    run want "$script" "$work/table.conf" 1 daemon
    run want "$script" "$work/table.conf" 8 ignored pigeon-core
    run want "$script" "$work/table.conf" 8 release-ignored pigeon-core,pigeon-sdk
    run want "$script" "$work/table.conf" "" check
    # th5: the outside variable is not read.
    run env_ignored "$script"
    # th6: the real table, crate by crate.
    for name in core crypto store node sdk; do run want "$script" "$real_table" 16 default "pigeon-$name"; done
    for name in cli proto net platform image win32; do run want "$script" "$real_table" 8 default "pigeon-$name"; done
    run want "$script" "$real_table" 1 daemon pigeon-sdk
    run want "$script" "$real_table" "" check
    run real_table_is_the_adopted_set
    # th7: a fault of the table.
    table=$work/bad.conf
    printf '' >"$table"; run refused "$script" "$table" "missing or empty" check
    run refused "$script" "$work/absent.conf" "missing or empty" check
    printf 'daemon 1\n' >"$table"; run refused "$script" "$table" "the row 'other' is missing" check
    printf 'other 8\n' >"$table"; run refused "$script" "$table" "the row 'daemon' is missing" check
    printf 'other 8\nother 8\ndaemon 1\n' >"$table"; run refused "$script" "$table" "'other' is repeated" check
    printf 'other 8\ndaemon 1\ndaemon 1\n' >"$table"; run refused "$script" "$table" "'daemon' is repeated" check
    printf 'other 8\ndaemon 1\ncrate pigeon-core 16\ncrate pigeon-core 8\n' >"$table"; run refused "$script" "$table" "pigeon-core is repeated" check
    printf 'other 8\ndaemon 1\ncrate pigeon-core 4\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 1\ncrate pigeon-core 32\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 1\ncrate pigeon-core 016\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 16\ndaemon 1\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 4\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 1\ncrate core 16\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 1\ncrate pigeon-core 16 \n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 1\nthreads pigeon-core 16\n' >"$table"; run refused "$script" "$table" "not a row" check
    printf 'other 8\ndaemon 1\n  crate pigeon-core 16\n' >"$table"; run refused "$script" "$table" "not a row" check
    # th7: a fault of the call (the fixture table is valid).
    run refused "$script" "$work/table.conf" "the mode is" bogus
    run refused "$script" "$work/table.conf" "the mode is" ""
    run refused "$script" "$work/table.conf" "comma list" default core
    run refused "$script" "$work/table.conf" "comma list" default pigeon-core,
    run refused "$script" "$work/table.conf" "comma list" default 'pigeon-core pigeon-sdk'
    run refused "$script" "$work/table.conf" "comma list" default 'pigeon-core;id'
    run refused "$script" "$work/table.conf" "usage" default pigeon-core extra
    return "$red"
}
env_ignored() { # th5
    local out status=0
    out=$(NEXTEST_TEST_THREADS=4 bash "$1" --table "$work/table.conf" default pigeon-core 2>&1) || status=$?
    [[ $status -eq 0 && $out == 16 ]] || echo "th5: an outside NEXTEST_TEST_THREADS changed the answer: '$out'"
    out=$(NEXTEST_TEST_THREADS=4 bash "$1" --table "$work/table.conf" daemon pigeon-core 2>&1) || status=$?
    [[ $out == 1 ]] || echo "th5: an outside NEXTEST_TEST_THREADS changed the daemon answer: '$out'"
    [[ $status -eq 0 && $out == 1 ]]
}
real_table_is_the_adopted_set() { # th6: the table of the PS-1400 record (internal/spikes/PS-1400-threads-probe.md, "Adoption table")
    local got expected
    got=$(grep -E '^crate ' "$real_table" | LC_ALL=C sort | tr '\n' ';')
    expected="crate pigeon-core 16;crate pigeon-crypto 16;crate pigeon-node 16;crate pigeon-sdk 16;crate pigeon-store 16;"
    [[ $got == "$expected" ]] || { echo "th6: the table holds '$got', the PS-1400 adoption table is '$expected'"; return 1; }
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
highest-not-lowest	if [[ -z $value || $have -lt $value ]]	if [[ -z $value || $have -gt $value ]]
unlisted-crate-is-adopted	have=${crate[$name]:-$other}	have=${crate[$name]:-16}
daemon-gets-the-crate-value	daemon) echo "$daemon" ;;	daemon) echo "${crate[${packages%%,*}]:-$daemon}" ;;
ignored-gets-sixteen	ignored | release-ignored) echo "$other" ;;	ignored | release-ignored) echo 16 ;;
no-crate-gets-sixteen	echo "${value:-$other}" ;;	echo "${value:-16}" ;;
crate-value-unbounded	^crate\ (pigeon-[a-z0-9-]+)\ (8|16)$	^crate\ (pigeon-[a-z0-9-]+)\ ([0-9]+)$
other-value-unbounded	^other\ (8)$	^other\ ([0-9]+)$
daemon-value-unbounded	^daemon\ (1)$	^daemon\ ([0-9]+)$
other-may-repeat	[[ -z $other ]] || refuse "the row 'other' is repeated"	true
daemon-may-repeat	[[ -z $daemon ]] || refuse "the row 'daemon' is repeated"	true
crate-may-repeat	[[ -z ${crate[${BASH_REMATCH[1]}]:-} ]] || refuse "the crate ${BASH_REMATCH[1]} is repeated"	true
missing-other-passes	[[ -n $other ]] || refuse "the row 'other' is missing"	other=${other:-8}
missing-daemon-passes	[[ -n $daemon ]] || refuse "the row 'daemon' is missing"	daemon=${daemon:-1}
unknown-rows-pass	refuse "not a row of the table: $line"	true
empty-table-passes	[[ -f $table && -s $table ]] || refuse	[[ -f $table ]] || refuse
package-list-unchecked	[[ $packages =~ ^pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*$ ]] || refuse	true || refuse
any-mode-passes	*) refuse "the mode is	*) echo "$other"; exit 0; refuse "the mode is
PLANTS

# --- part 3: the wiring in the live text of the justfile ---
JUSTFILE_UNDER_TEST=${JUSTFILE_UNDER_TEST:-$root/justfile}
# One row per needle: how many live lines hold it, a tab, the text (literal recipe text, a quoted here-document).
mapfile -t wiring_rows <<'ROWS'
1	threads_of() { bash tools/dev/nextest-threads.sh "$1" "${2:-}"; }
1	threads_of check || refuse
2	threads=$(threads_of "$mode" "$pkgs,$testpkgs") || die
1	threads=$(threads_of "$mode" "$hand_pkgs") || die
1	say "threads $card $id: $threads (mode $mode
1	say "threads $card ${file%.list}: $threads (mode $mode
1	scope_env=("NEXTEST_TEST_THREADS=$threads"); [[ $mode == daemon ]] && scope_env+=("${daemon_env[@]}")
1	hand_env=("NEXTEST_TEST_THREADS=$threads"); [[ $mode == daemon ]] && hand_env+=("${daemon_env[@]}")
1	if [[ $attempt_code -ne 0 ]] || ! scope_fields "$card" "$id" "$row" "$mode" "$named" "$threads"; then
1	"$mode" "$named" "$threads"; then carry_record
1	--nextest-test-threads "$threads"
1	threads=$(bash tools/dev/nextest-threads.sh default "$counted")
1	counted=$({ printf '%s\n' "${given[@]}"
1	grep -oE 'package\(pigeon-[a-z0-9-]+\)' <<<{{ quote(card_always_on
1	if [[ {{ quote(kind) }} == rdeps* ]]; then
1	cargo tree --locked --workspace -i "$name" -e normal,build,dev --target all --all-features --prefix none --format '{p}'
1	cargo nextest run --locked --test-threads "$threads" --workspace
1	threads=$(bash tools/dev/nextest-threads.sh "$mode" "$pkgs")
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
    ! grep -nE 'NEXTEST_TEST_THREADS=[0-9]|--test-threads[ =][0-9]|--nextest-test-threads[ =]"?[0-9]|threads=[0-9]' <<<"$live" || echo "a live line holds a thread number: the table tools/dev/nextest-threads.conf is the one place"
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

# The carry fields: scope_fields is cut out of the justfile and run with stand-ins for what it calls (`clean` prints its arguments).
fields_text=$(awk '/^    scope_fields\(\) \{$/ { inside = 1 } inside { print } inside && /^    \}$/ { exit }' "$JUSTFILE_UNDER_TEST")
[[ -n $fields_text ]] || fail "scope_fields was not found in the justfile"
recorded() { # <function text> <mode> <threads>: the value that follows --nextest-test-threads
    (
        export GS_BASE=base cargo_mutants_version=cm nextest_version=nx rustc_version=rc carry_dir=/c
        eval "clean() { printf '%s\\n' \"\$@\"; }; $1"
        scope_fields PS-1 ctl "row" "$2" "" "$3" | grep -A1 -x -- '--nextest-test-threads' | tail -1
    )
}
for pair in "default 16" "default 8" "daemon 1"; do
    read -r mode threads <<<"$pair"
    got=$(recorded "$fields_text" "$mode" "$threads") || got=""
    [[ $got == "$threads" ]] || fail "scope_fields ($mode) records '$got', not the value $threads it is given"
done
# Negative control: the old record, a fixed word whatever the value, must turn the case red.
planted_fields=${fields_text//--nextest-test-threads \"\$threads\"/--nextest-test-threads default}
[[ $planted_fields != "$fields_text" ]] || fail "the carry-fields control found no --nextest-test-threads text to plant"
[[ $(recorded "$planted_fields" default 16 || true) != 16 ]] || fail "scope_fields planted to record 'default' still records the given value"

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: nextest-threads.sh ok ($plants planted bugs, $planted_files wiring plants)"
