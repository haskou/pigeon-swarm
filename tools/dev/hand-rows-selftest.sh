#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/hand-rows.sh, the one implementation of the hand-row rule of the group-run preflight
# (`.studio/guides/mutation-controls.md`, "Scope"; card PS-1379).
# Run: bash tools/dev/hand-rows-selftest.sh
#
# Each case builds the per-card folder of a card in a temporary directory (the lists and one patch), runs `hand_rows_check`
# with a `bad` that records what the recipe would print, and compares the refusals with what the case demands:
#   c01-c03, c17  a valid list passes: a why line with `none`, a why line that names a generated mutant, ten rows over both
#                 lists, a repeat-3 row (it counts once)
#   c04-c18       one refusal per case, each with the rule and what to do in its message
# Then every refusal case runs once more with its one check broken (a planted bug: a part of the grammar loosened or a check
# function replaced by `return 0`, after the file is sourced): the list must then pass, which proves the case is held by that
# check and by nothing else. A case that stays refused under its planted bug fails the self-test.
# The fixtures are built here, not stored: a stored `*.list` would need a license file each.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/hand-rows.sh
source "$here/hand-rows.sh"

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/hand-rows-selftest.XXXXXX")" && pwd -P)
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

card=PS-9
input=$work/input
refusals=()
bad() { refusals+=("$*"); }

sha=$(printf '%064d' 0)
patch_target=crates/x/src/lib.rs
row() { echo "$1 $sha $card/patches/$1.patch pigeon-x test(/a/) ${2:-1}"; }
why() { echo "# why $1 H1 ${2:-$patch_target}:10 generated: none"; }
valid_pair() { why "$1"; row "$1"; } # a row with its why line
rows_with_why() { local i; for ((i = $1; i <= $2; i++)); do valid_pair "r$i"; done; }

# fixture <hand.list text> [<hand-daemon.list text>]: the folder of the card, with a patch per row id r1..r12 that changes
# the one file `patch_target` and, where a case needs it, `$PATCH_TARGET_EXTRA` as well.
fixture() {
    local i
    rm -rf "$input"; mkdir -p "$input/$card/patches"
    printf '%s' "$1" >"$input/$card/hand.list"
    if [[ $# -gt 1 ]]; then printf '%s' "$2" >"$input/$card/hand-daemon.list"; fi
    for i in $(seq 1 12); do
        printf -- '--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-a\n+b\n' "$patch_target" "$patch_target" >"$input/$card/patches/r$i.patch"
        if [[ -n ${PATCH_TARGET_EXTRA:-} ]]; then
            printf -- '--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-a\n+b\n' "$PATCH_TARGET_EXTRA" "$PATCH_TARGET_EXTRA" >>"$input/$card/patches/r$i.patch"
        fi
    done
}

# check: runs the rule on the current fixture; the refusals are in `refusals`.
check() { refusals=(); hand_rows_check "$card" "$input"; }

# expect_clean <case> <lists...>: the rule prints nothing.
expect_clean() {
    local name=$1; shift
    fixture "$@"; check
    if [[ ${#refusals[@]} -ne 0 ]]; then fail "$name: refused a valid list: ${refusals[*]}"; fi
}

# expect_refused <case> <fragment> <plant> <lists...>: the rule refuses with <fragment> and names the rule and what to do;
# then, with <plant> evaluated in a subshell after the file is sourced (the one check broken), the same list is clean.
expect_refused() {
    local name=$1 fragment=$2 plant=$3 joined count; shift 3
    fixture "$@"; check
    joined=${refusals[*]:-}
    count=${#refusals[@]}
    if [[ $count -eq 0 ]]; then fail "$name: a list that must be refused passed"; return; fi
    if [[ $joined != *"$fragment"* ]]; then fail "$name: the refusal lacks '$fragment': $joined"; fi
    if [[ $joined != *"; hand-row rule ("*"): "* ]]; then fail "$name: the refusal names no rule and no fix: $joined"; fi
    if [[ $joined != *"$card/hand"* ]]; then fail "$name: the refusal names no list: $joined"; fi
    (
        eval "$plant"
        check
        if [[ ${#refusals[@]} -ne 0 ]]; then echo "selftest FAIL: $name: stays refused with its check broken ($plant): ${refusals[*]}" >&2; exit 1; fi
    ) || failures=$((failures + 1))
}

lf=$'\n'
all_row_checks='hr_check_row_why() { return 0; }; hr_check_orphan() { return 0; }'

# --- the accepted lists ----------------------------------------------------------------------------------------------
expect_clean c01_a_row_with_its_why_line_generated_none_is_accepted "$(valid_pair r1)${lf}"
expect_clean c02_a_why_naming_a_generated_mutant_is_accepted \
    "# why r1 H2 $patch_target:10 generated: replaces == with != at lib.rs:10; it does not prove the length half${lf}$(row r1)${lf}"
expect_clean c03_ten_rows_over_both_lists_are_accepted "$(rows_with_why 1 6)${lf}" "$(rows_with_why 7 10)${lf}"
expect_clean c17_a_repeat_3_row_counts_once "$(rows_with_why 1 9)${lf}$(why r10)${lf}$(row r10 3)${lf}"
expect_clean c19_comments_blank_lines_and_a_plain_comment_are_accepted \
    "# a plain comment${lf}${lf}# whyever this one is kept${lf}$(valid_pair r1)${lf}${lf}"

# --- the refused lists, each held by its own check -------------------------------------------------------------------
expect_refused c04_a_row_without_a_why_line_is_refused "hand.list:1: the row r1 has no why line" \
    'hr_check_row_why() { return 0; }' "$(row r1)${lf}"
expect_refused c04b_a_plain_comment_above_a_row_is_refused "hand.list:2: the row r1 has no why line" \
    'hr_check_row_why() { return 0; }' "# H1 kills the length check${lf}$(row r1)${lf}"
expect_refused c05_a_blank_line_between_why_and_row_is_refused "hand.list:3: the row r1 has no why line" \
    "$all_row_checks" "$(why r1)${lf}${lf}$(row r1)${lf}"
expect_refused c06_a_why_naming_another_row_is_refused "hand.list:2: the why line names the row r2, not r1" \
    'hr_check_id() { return 0; }' "$(why r2)${lf}$(row r1)${lf}"
expect_refused c07_an_orphan_why_after_the_row_is_refused "hand.list:3: a why line that is not directly followed by its row" \
    'hr_check_orphan() { return 0; }' "$(valid_pair r1)${lf}$(why r2)${lf}"
expect_refused c07b_an_orphan_why_before_a_blank_line_is_refused "hand.list:1: a why line that is not directly followed by its row" \
    'hr_check_orphan() { return 0; }' "$(why r2)${lf}${lf}$(valid_pair r1)${lf}"
expect_refused c08_two_why_lines_above_one_row_are_refused "hand.list:1: a why line that is not directly followed by its row" \
    'hr_check_orphan() { return 0; }' "$(why r1)${lf}$(valid_pair r1)${lf}"
for class in H0 H10 H11 h1 H1a; do
    expect_refused "c09_a_class_${class}_is_refused" "hand.list:1: the class is not H1 to H9" \
        "hr_class_re='[^[:space:]]+'" "# why r1 $class $patch_target:10 generated: none${lf}$(row r1)${lf}"
done
expect_refused c09e_two_classes_are_refused "hand.list:1: a malformed why line" \
    "hr_class_re='[^[:space:]].*'; hr_check_target() { return 0; }" "# why r1 H1 H2 $patch_target:10 generated: none${lf}$(row r1)${lf}"
for text in "" " lead" "trail "; do
    expect_refused "c10_a_generated_text_of_${text:-empty}_is_refused" "hand.list:1: a malformed why line" \
        "hr_text_re='.*'" "# why r1 H1 $patch_target:10 generated: $text${lf}$(row r1)${lf}"
done
expect_refused c11_hash_why_without_a_space_is_refused "hand.list:1: a malformed why line" \
    "hr_why_ish_re='^# why '" "#why r0 H1 $patch_target:10 generated: none${lf}${lf}$(valid_pair r1)${lf}"
expect_refused c11b_a_why_with_a_double_space_is_refused "hand.list:1: a malformed why line" \
    "hr_why_ish_re='^# why '" "#  why r0 H1 $patch_target:10 generated: none${lf}${lf}$(valid_pair r1)${lf}"
PATCH_TARGET_EXTRA=/etc/passwd
expect_refused c12_an_absolute_why_file_is_refused "hand.list:1: a malformed why line" \
    "hr_file_re='[A-Za-z0-9._/-]+'" "# why r1 H1 /etc/passwd:10 generated: none${lf}$(row r1)${lf}"
PATCH_TARGET_EXTRA=../up/f.rs
expect_refused c12b_a_dotdot_why_file_is_refused "hand.list:1: the why file ../up/f.rs has a .. segment" \
    'hr_check_file_safe() { return 0; }' "# why r1 H1 ../up/f.rs:10 generated: none${lf}$(row r1)${lf}"
PATCH_TARGET_EXTRA=
expect_refused c12c_line_0_is_refused "hand.list:1: a malformed why line" \
    "hr_line_re='[0-9]+'" "# why r1 H1 $patch_target:0 generated: none${lf}$(row r1)${lf}"
expect_refused c13_a_why_file_not_in_the_row_patch_is_refused "is not a +++ b/ target of the patch of the row" \
    'hr_check_target() { return 0; }' "# why r1 H1 crates/x/src/other.rs:10 generated: none${lf}$(row r1)${lf}"
expect_refused c14_a_cr_byte_is_refused "hand.list: the list holds a carriage return byte" \
    'hr_check_cr() { return 0; }' "# a note with a CR${lf/#/$'\r'}$(valid_pair r1)${lf}"
expect_refused c15_eleven_rows_in_one_list_are_refused "11 hand rows over hand.list and hand-daemon.list" \
    'hr_max_rows=99' "$(rows_with_why 1 11)${lf}"
expect_refused c16_six_plus_five_rows_over_hand_and_daemon_lists_are_refused "11 hand rows over hand.list and hand-daemon.list" \
    'hr_max_rows=99' "$(rows_with_why 1 6)${lf}" "$(rows_with_why 7 11)${lf}"
expect_refused c20_a_fault_in_the_daemon_list_names_that_list "hand-daemon.list:1: the row r7 has no why line" \
    'hr_check_row_why() { return 0; }' "$(rows_with_why 1 6)${lf}" "$(row r7)${lf}"

# c18: every refusal of one run prints, none stops the next (one pass).
fixture "$(row r1)${lf}$(why r2)${lf}$(row r3)${lf}# why r4 H0 $patch_target:1 generated: none${lf}$(row r4)${lf}$(row r5)${lf}"
check
if [[ ${#refusals[@]} -ne 4 ]]; then fail "c18_every_refusal_prints_in_one_pass: ${#refusals[@]} refusals, wanted 4: ${refusals[*]:-}"; fi

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: hand-rows.sh ok"
