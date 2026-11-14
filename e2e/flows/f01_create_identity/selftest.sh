#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the parsers and checks of flow F01 (parse.sh).
#
#   e2e/flows/f01_create_identity/selftest.sh             must exit 0
#   e2e/flows/f01_create_identity/selftest.sh --control   planted-bug control:
#       loads parse-buggy.sh over the parsers and runs the same cases. Every
#       planted bug (PLANTED in parse-buggy.sh) must be caught BY NAME: by a case
#       of the group that tests that function, not by some other case that
#       happens to fail. Exit 1 = every planted bug was caught (the expected
#       result), 3 = some bug slipped through (the cases are too weak, the
#       names are printed), 0 = nothing failed (the control is inert), 2 = setup.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=parse.sh
. "$HERE/parse.sh"
# canary_variants and canary_scan, for the cases of f01_form_patterns.
# shellcheck source=../../harness/canary.sh
. "$HERE/../../harness/canary.sh"
CONTROL=0
if [ "${1:-}" = "--control" ]; then
  CONTROL=1
  # shellcheck source=parse-buggy.sh
  . "$HERE/parse-buggy.sh"
  [ -n "${PLANTED:-}" ] || { echo "selftest: parse-buggy.sh defines no PLANTED bugs" >&2; exit 2; }
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f01-selftest.XXXXXX") || { echo "selftest: mktemp failed (reason above)" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT

FAILS=0
CASES=0
GROUP=""
USED=""
# group <name> [unplanted]: the cases below test one function of parse.sh. In
# control mode a group needs a planted bug of that name, unless it is marked
# `unplanted` (its function has no buggy twin and its cases must still pass).
group() {
  GROUP=$1
  USED="$USED $1"
  if [ "$CONTROL" = 1 ] && [ "${2:-}" != unplanted ]; then
    case " $PLANTED " in
      *" $1 "*) ;;
      *) echo "selftest: group '$1' has no planted bug in parse-buggy.sh" >&2; exit 2 ;;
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
# expect <name> <expected exit> <expected output> <actual exit> <actual output>
expect() {
  CASES=$((CASES + 1))
  if [ "$2" != "$4" ] || [ "$3" != "$5" ]; then
    wrong "$1: expected exit $2 and '$3', got exit $4 and '$5'"
  fi
}
# refused <name>: the last run said why on standard error.
refused() {
  CASES=$((CASES + 1))
  if [ ! -s "$WORK/err" ]; then wrong "$1: refused without a reason on standard error"; fi
}
# run <function> <args>...: sets RC and OUT; standard error is kept in $WORK/err.
run() {
  RC=0
  OUT=$("$@" 2>"$WORK/err") || RC=$?
}

GRID="  1 aaaa-0   2 bbbb-1   3 cccc-2   4 dddd-3
  5 eeee-4   6 ffff-5   7 gggg-6   8 hhhh-7
  9 iiii-8  10 jjjj-9  11 kkkk-a  12 llll-b
 13 mmmm-c  14 nnnn-d  15 oooo-e  16 pppp-f"
SEED=aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkkkllllmmmmnnnnoooopppp
CHECKED=aaaa0bbbb1cccc2dddd3eeee4ffff5gggg6hhhh7iiii8jjjj9kkkkallllbmmmmcnnnndooooeppppf
ID=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

group seed
run f01_seed "$GRID"
expect "the seed is the sixteen groups in order" 0 "$SEED" "$RC" "$OUT"

run f01_seed "$GRID
$GRID"
expect "a seed shown twice is refused" 1 "" "$RC" "$OUT"

run f01_seed "$(printf '%s\n' "$GRID" | sed '4d')"
expect "a missing line of groups is refused" 1 "" "$RC" "$OUT"

run f01_seed ""
expect "no output has no seed" 1 "" "$RC" "$OUT"

run f01_seed "$(printf '%s\n' "$GRID" | sed 's/ 16 pppp-f/ 15 pppp-f/')"
expect "a repeated number is refused" 1 "" "$RC" "$OUT"

run f01_seed "$(printf '%s\n' "$GRID" | sed 's/aaaa/aaAa/')"
expect "a group with a capital is no group" 1 "" "$RC" "$OUT"

run f01_seed "$(printf '%s\n' "$GRID" | sed -E 's/-[0-9a-f]( |$)/\1/g')"
expect "a grid without check letters is no grid" 1 "" "$RC" "$OUT"

group checked_seed
run f01_checked_seed "$GRID"
expect "the checked seed is the groups with their letters in order" 0 "$CHECKED" "$RC" "$OUT"

run f01_checked_seed "$GRID
$GRID"
expect "a checked seed shown twice is refused" 1 "" "$RC" "$OUT"

run f01_checked_seed "$(printf '%s\n' "$GRID" | sed -E 's/-[0-9a-f]( |$)/\1/g')"
expect "a grid without check letters has no checked seed" 1 "" "$RC" "$OUT"

run f01_checked_seed "$(printf '%s\n' "$GRID" | sed 's/pppp-f/pppp-F/')"
expect "a check letter with a capital is no letter" 1 "" "$RC" "$OUT"

run f01_checked_seed "$(printf '%s\n' "$GRID" | sed 's/cccc-2/cccc_2/')"
expect "another character than a dash before the letter is no group" 1 "" "$RC" "$OUT"

group shown_seed unplanted
run f01_shown_seed "$CHECKED"
expect "the shown form of the checked seed" 0 "aaaa-0 bbbb-1 cccc-2 dddd-3 eeee-4 ffff-5 gggg-6 hhhh-7 iiii-8 jjjj-9 kkkk-a llll-b mmmm-c nnnn-d oooo-e pppp-f" "$RC" "$OUT"

group substitution unplanted
run f01_with_a_substitution "$CHECKED" 3
expect "the first character of group 3 changes" 0 "aaaa0bbbb1dccc2dddd3eeee4ffff5gggg6hhhh7iiii8jjjj9kkkkallllbmmmmcnnnndooooeppppf" "$RC" "$OUT"

run f01_with_a_substitution "$CHECKED" 16
expect "the first character of group 16 changes" 0 "aaaa0bbbb1cccc2dddd3eeee4ffff5gggg6hhhh7iiii8jjjj9kkkkallllbmmmmcnnnndooooeqpppf" "$RC" "$OUT"

group spaced_seed unplanted
run f01_spaced_seed "$SEED"
expect "the spaced form of the seed" 0 "aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk llll mmmm nnnn oooo pppp" "$RC" "$OUT"

GRID_LINES="1 aaaa-0   2 bbbb-1   3 cccc-2   4 dddd-3
5 eeee-4   6 ffff-5   7 gggg-6   8 hhhh-7
9 iiii-8  10 jjjj-9  11 kkkk-a  12 llll-b
13 mmmm-c  14 nnnn-d  15 oooo-e  16 pppp-f"
TYPED="$CHECKED
aaaa-0 bbbb-1 cccc-2 dddd-3 eeee-4 ffff-5 gggg-6 hhhh-7 iiii-8 jjjj-9 kkkk-a llll-b mmmm-c nnnn-d oooo-e pppp-f
$SEED
aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk llll mmmm nnnn oooo pppp"
FORMS="$TYPED
$GRID_LINES"

group grid_lines
run f01_grid_lines "$GRID"
expect "the grid lines in order, without their leading blanks" 0 "$GRID_LINES" "$RC" "$OUT"

run f01_grid_lines "Your recovery seed follows.
$GRID
account-id $ID"
expect "only the lines of the grid are grid lines" 0 "$GRID_LINES" "$RC" "$OUT"

run f01_grid_lines "$GRID
$GRID"
expect "a grid shown twice has no grid lines" 1 "" "$RC" "$OUT"

run f01_grid_lines "$(printf '%s\n' "$GRID" | sed '2d')"
expect "a grid with a missing line has no grid lines" 1 "" "$RC" "$OUT"

run f01_grid_lines "$(printf '%s\n' "$GRID" | sed 's/ 16 pppp-f/ 15 pppp-f/')"
expect "a grid with a repeated number has no grid lines" 1 "" "$RC" "$OUT"

run f01_grid_lines ""
expect "no output has no grid lines" 1 "" "$RC" "$OUT"

group typed_forms
run f01_typed_forms "$CHECKED"
expect "the forms of a checked seed: 80, shown, 64, spaced" 0 "$TYPED" "$RC" "$OUT"

run f01_typed_forms "$SEED"
expect "a seed without its letters has no checked forms" 1 "" "$RC" "$OUT"

run f01_typed_forms "${CHECKED%?}"
expect "79 characters are no checked seed" 1 "" "$RC" "$OUT"

run f01_typed_forms "$(printf '%s' "$CHECKED" | sed 's/a/A/')"
expect "a capital is no character of a checked seed" 1 "" "$RC" "$OUT"

group seed_forms
run f01_seed_forms "$GRID"
expect "the forms of a shown seed: the typed forms, then the grid lines" 0 "$FORMS" "$RC" "$OUT"

run f01_seed_forms "$GRID
$GRID"
expect "a seed shown twice has no forms" 1 "" "$RC" "$OUT"

run f01_seed_forms ""
expect "no output has no seed forms" 1 "" "$RC" "$OUT"

# patterns_miss <forms>: the forms that the patterns file f01_form_patterns
# writes for <forms> lacks, one per line (nothing when it holds each verbatim).
# shellcheck disable=SC2329 # called by name through run
patterns_miss() {
  : >"$WORK/patterns"
  f01_form_patterns "$WORK/patterns" "$1" || return $?
  printf '%s\n' "$1" | while IFS= read -r pm_form; do
    grep -q -x -F -- "$pm_form" "$WORK/patterns" || printf 'missing %s\n' "$pm_form"
  done
}
# scan_planted <forms> <planted line>: the exit code of canary_scan, with the
# patterns of <forms>, over a file that holds only <planted line>.
# shellcheck disable=SC2329 # called by name through run
scan_planted() {
  : >"$WORK/patterns"
  f01_form_patterns "$WORK/patterns" "$1" || return $?
  mkdir -p "$WORK/planted"
  printf 'log line %s\n' "$2" >"$WORK/planted/leaky.log"
  sp_rc=0
  canary_scan "$WORK/patterns" "$WORK/planted" >/dev/null || sp_rc=$?
  return "$sp_rc"
}

group form_patterns
run patterns_miss "$FORMS"
expect "the patterns hold every form verbatim" 0 "" "$RC" "$OUT"

run scan_planted "$FORMS" "  9 iiii-8  10 jjjj-9  11 kkkk-a  12 llll-b"
expect "a planted grid line is found by the patterns of the seed forms" 1 "" "$RC" "$OUT"

run scan_planted "$TYPED" "  9 iiii-8  10 jjjj-9  11 kkkk-a  12 llll-b"
expect "the typed forms alone do not find a grid line (the grid control is not vacuous)" 0 "" "$RC" "$OUT"

printf 'kept line of the caller\n' >"$WORK/patterns"
run f01_form_patterns "$WORK/patterns" "$CHECKED"
expect "the patterns are appended to what the file held" 0 "kept line of the caller" "$RC" "$(head -n 1 "$WORK/patterns")"

run f01_form_patterns "$WORK/patterns" ""
expect "no forms are refused" 2 "" "$RC" "$OUT"
refused "no forms are refused"

run f01_form_patterns "$WORK/patterns" "$CHECKED
short"
expect "a short form is refused" 2 "" "$RC" "$OUT"
refused "a short form is refused"

# planted_forms <forms>: plants <forms> with f01_plant_forms and prints, per
# directory in order, the line it holds.
# shellcheck disable=SC2329 # called by name through run
planted_forms() {
  rm -rf "$WORK/plant"
  f01_plant_forms "$WORK/plant" "$1" || return $?
  pf_n=1
  while [ -d "$WORK/plant/form-$pf_n" ]; do
    cat "$WORK/plant/form-$pf_n/leaky.log"
    pf_n=$((pf_n + 1))
  done
  # Nothing else is in the directory: one file per form directory.
  find "$WORK/plant" -type f | wc -l | tr -d ' '
}

group plant_forms
run planted_forms "$FORMS"
expect "every form is planted alone, in order" 0 "$(printf '%s\n' "$FORMS" | sed 's/^/log line /')
8" "$RC" "$OUT"

run f01_plant_forms "$WORK/plant-none" ""
expect "no forms are refused for planting" 2 "" "$RC" "$OUT"
refused "no forms are refused for planting"

group asked_group
QUESTION="Type group 7 of the seed (the block numbered 7 above) and press Enter: "
run f01_asked_group "$QUESTION"
expect "the asked group" 0 7 "$RC" "$OUT"

run f01_asked_group "Type group 3 of the seed (x) and press Enter: 
That is not the group asked for.
$QUESTION"
expect "the last question wins after a wrong answer" 0 7 "$RC" "$OUT"

run f01_asked_group "no question here"
expect "no question" 1 "" "$RC" "$OUT"

run f01_asked_group "Type group 17 of the seed"
expect "a group above 16 is refused" 1 "" "$RC" "$OUT"

run f01_asked_group "Type group 0 of the seed"
expect "group 0 is refused" 1 "" "$RC" "$OUT"

group answer unplanted
run f01_answer "$GRID" "$QUESTION"
expect "the answer is the asked group" 0 gggg "$RC" "$OUT"

run f01_answer "" "$QUESTION"
expect "no grid, no answer" 1 "" "$RC" "$OUT"

group account_id
run f01_account_id "$GRID
account-id $ID"
expect "the account id" 0 "$ID" "$RC" "$OUT"

run f01_account_id "account-id 0123"
expect "a short account id is refused" 1 "" "$RC" "$OUT"

run f01_account_id "account-id $(printf '%s' "$ID" | tr 'a-f' 'A-F')"
expect "an upper-case account id is refused" 1 "" "$RC" "$OUT"

run f01_account_id "account-id $ID
account-id $ID"
expect "two account lines are refused" 1 "" "$RC" "$OUT"

run f01_account_id "account-id $ID extra"
expect "an account line with more words is refused" 1 "" "$RC" "$OUT"

group published_prekeys
LOGGED="2026-10-24T05:00:00Z  INFO pigeon_cli::commands: identity published and read back account_id=$ID one_time_prekeys=100"
run f01_published_prekeys "$LOGGED"
expect "the stored prekeys" 0 100 "$RC" "$OUT"

run f01_published_prekeys "2026-10-24T05:00:00Z  INFO pigeon_cli::commands: some other line one_time_prekeys=100"
expect "a count on another line does not count" 1 "" "$RC" "$OUT"

run f01_published_prekeys ""
expect "no log, no count" 1 "" "$RC" "$OUT"

group logged_account unplanted
run f01_logged_account "$LOGGED"
expect "the logged account id" 0 "$ID" "$RC" "$OUT"

# The name prefix of a run (PS-407).
group prefix
run f01_prefix_ok pigeon-ps407
expect "a card prefix is accepted" 0 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-f01
expect "the default prefix is accepted" 0 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-a
expect "one character after pigeon- is accepted" 0 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-a-b-9
expect "inner hyphens and digits are accepted" 0 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-01234567890123456789012
expect "thirty characters are accepted" 0 "" "$RC" "$OUT"

run f01_prefix_ok ""
expect "an empty prefix is refused" 1 "" "$RC" "$OUT"
refused "an empty prefix"

run f01_prefix_ok pigeon-
expect "nothing after pigeon- is refused" 1 "" "$RC" "$OUT"
refused "nothing after pigeon-"

run f01_prefix_ok pigeon-012345678901234567890123
expect "thirty-one characters are refused" 1 "" "$RC" "$OUT"
refused "thirty-one characters"

run f01_prefix_ok ps407
expect "a prefix without pigeon- is refused" 1 "" "$RC" "$OUT"
refused "a prefix without pigeon-"

run f01_prefix_ok Pigeon-ps407
expect "a capital in pigeon- is refused" 1 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-PS407
expect "a capital after pigeon- is refused" 1 "" "$RC" "$OUT"
refused "a capital after pigeon-"

run f01_prefix_ok pigeon-ps_407
expect "an underscore is refused" 1 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-ps/407
expect "a slash is refused" 1 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-ps.407
expect "a dot is refused" 1 "" "$RC" "$OUT"

run f01_prefix_ok "pigeon-ps 407"
expect "a space is refused" 1 "" "$RC" "$OUT"

run f01_prefix_ok "pigeon-ps407
pigeon-x"
expect "a newline is refused" 1 "" "$RC" "$OUT"

run f01_prefix_ok pigeon--x
expect "a hyphen right after pigeon- is refused" 1 "" "$RC" "$OUT"

run f01_prefix_ok pigeon-x-
expect "a trailing hyphen is refused" 1 "" "$RC" "$OUT"

# The digest of the image inputs (PS-407).
group digest
TREE="$WORK/tree"
make_tree() {
  rm -rf "$TREE"
  mkdir -p "$TREE/crates/a/src" "$TREE/apps/b" "$TREE/tools/dev" "$TREE/e2e/cli" "$TREE/docs"
  for mt_file in rust-toolchain.toml Cargo.toml Cargo.lock crates/a/src/lib.rs apps/b/main.rs \
    tools/dev/product-artifact-check.sh Dockerfile e2e/cli/Dockerfile .dockerignore; do
    printf 'content of %s\n' "$mt_file" >"$TREE/$mt_file"
  done
  # The three files the list of inputs is read from, in the shape of the real ones.
  printf '%s\n' 'FROM rust AS builder' 'COPY rust-toolchain.toml Cargo.toml Cargo.lock ./' 'COPY crates ./crates' \
    'COPY apps ./apps' 'COPY tools/dev/product-artifact-check.sh ./tools/dev/product-artifact-check.sh' \
    'FROM runtime' 'COPY --from=builder /out/pigeon-node /usr/local/bin/pigeon-node' >"$TREE/Dockerfile"
  printf '%s\n' 'FROM rust AS builder' 'COPY rust-toolchain.toml Cargo.toml Cargo.lock ./' 'COPY crates ./crates' \
    'COPY apps ./apps' 'COPY tools/dev/product-artifact-check.sh ./tools/dev/product-artifact-check.sh' \
    'FROM runtime' 'COPY --from=builder --chown=65532:65532 /out/share /share' >"$TREE/e2e/cli/Dockerfile"
  printf '%s\n' '# allow-list' '*' '!rust-toolchain.toml' '!Cargo.toml' '!Cargo.lock' '!crates/' '!apps/' \
    '!tools/dev/product-artifact-check.sh' '**/target' >"$TREE/.dockerignore"
}
digest_differs() { # <name> <digest before>: the digest of the tree now differs
  run f01_inputs_digest "$TREE"
  CASES=$((CASES + 1))
  if [ "$RC" -ne 0 ] || [ "$OUT" = "$2" ] || [ "${#OUT}" -ne 64 ]; then wrong "$1: digest '$OUT' (exit $RC) must be a new 64-digit value, was '$2'"; fi
}
digest_same() { # <name> <digest before>: the digest of the tree now is the same
  run f01_inputs_digest "$TREE"
  expect "$1" 0 "$2" "$RC" "$OUT"
}
make_tree
run f01_inputs_digest "$TREE"
BASE=$OUT
expect "the digest is 64 lower-case hex digits" 0 64 "$RC" "${#OUT}"
case "$BASE" in
  *[!0-9a-f]*) wrong "the digest has a character outside [0-9a-f]: $BASE" ;;
esac

run f01_inputs_digest "$TREE"
expect "the digest of an unchanged tree is stable" 0 "$BASE" "$RC" "$OUT"

printf 'edited\n' >>"$TREE/crates/a/src/lib.rs"
digest_differs "an edited source file changes the digest" "$BASE"
make_tree
printf 'edited\n' >>"$TREE/Dockerfile"
digest_differs "an edited Dockerfile changes the digest" "$BASE"
make_tree
printf 'edited\n' >>"$TREE/e2e/cli/Dockerfile"
digest_differs "an edited CLI Dockerfile changes the digest" "$BASE"
make_tree
printf 'edited\n' >>"$TREE/.dockerignore"
digest_differs "an edited .dockerignore changes the digest" "$BASE"
make_tree
printf 'new\n' >"$TREE/apps/b/new.rs"
digest_differs "a new file changes the digest" "$BASE"
make_tree
mv "$TREE/crates/a/src/lib.rs" "$TREE/crates/a/src/other.rs"
digest_differs "a renamed file changes the digest" "$BASE"

make_tree
mkdir -p "$TREE/crates/a/target/debug"
printf 'build output\n' >"$TREE/crates/a/target/debug/junk"
digest_same "a target directory is outside the build context" "$BASE"
printf 'x\n' >"$TREE/crates/a/capture.pcap"
digest_same "a pcap file is outside the build context" "$BASE"
printf 'x\n' >"$TREE/crates/a/.DS_Store"
digest_same "a .DS_Store file is outside the build context" "$BASE"
printf 'x\n' >"$TREE/docs/notes.md"
digest_same "a file outside the inputs is not hashed" "$BASE"

make_tree
rm "$TREE/Cargo.lock"
run f01_inputs_digest "$TREE"
expect "a missing input is refused" 2 "" "$RC" "$OUT"
refused "a missing input"

make_tree
rm -rf "$TREE/apps"
run f01_inputs_digest "$TREE"
expect "a missing input directory is refused" 2 "" "$RC" "$OUT"

run f01_inputs_digest "$WORK/nowhere"
expect "a missing root is refused" 2 "" "$RC" "$OUT"
refused "a missing root"

run f01_inputs_digest ""
expect "no root is refused" 2 "" "$RC" "$OUT"

make_tree
printf 'x\n' >"$TREE/crates/a/src/with space.rs"
run f01_inputs_digest "$TREE"
expect "a name with white space is refused" 2 "" "$RC" "$OUT"
refused "a name with white space"

make_tree
ln -s lib.rs "$TREE/crates/a/src/link.rs"
run f01_inputs_digest "$TREE"
expect "a symbolic link among the inputs is refused" 2 "" "$RC" "$OUT"
refused "a symbolic link"

# The list of inputs is read from the Dockerfiles and .dockerignore (PS-407), not
# typed again: a new COPY source or allow-list entry must appear in it, in both
# Dockerfiles and in .dockerignore, and in the digest.
group dockerfile_inputs
BASE_LIST="$(printf '%s\n' .dockerignore Cargo.lock Cargo.toml Dockerfile apps crates e2e/cli/Dockerfile rust-toolchain.toml tools/dev/product-artifact-check.sh)"
LIST_PLUS_PROTO="$(printf '%s\n' .dockerignore Cargo.lock Cargo.toml Dockerfile apps crates e2e/cli/Dockerfile proto rust-toolchain.toml tools/dev/product-artifact-check.sh)"
make_tree
run f01_dockerfile_inputs "$TREE"
expect "the inputs of the fixture are its COPY sources, allow-list and Dockerfiles" 0 "$BASE_LIST" "$RC" "$OUT"

make_tree
printf '%s\n' 'COPY proto ./proto' >>"$TREE/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "an extra COPY of the node Dockerfile is an input" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

make_tree
printf '%s\n' 'COPY proto/ ./proto/' >>"$TREE/e2e/cli/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "an extra COPY of the CLI Dockerfile is an input (a trailing slash is dropped)" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

make_tree
printf '%s\n' '!proto/' >>"$TREE/.dockerignore"
run f01_dockerfile_inputs "$TREE"
expect "an extra allow-list entry of .dockerignore is an input" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

make_tree
printf '%s\n' 'COPY --from=builder /out/proto /proto' >>"$TREE/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "a COPY from another stage reads no file of the tree" 0 "$BASE_LIST" "$RC" "$OUT"

make_tree
printf '%s\n' 'COPY --chown=1:1 --chmod=644 proto ./proto' >>"$TREE/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "flags before the sources are skipped" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

make_tree
printf '%s\n' 'copy proto ./proto' >>"$TREE/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "an instruction in lower case counts" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

make_tree
printf '%s\n' 'ADD proto ./proto' >>"$TREE/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "an ADD counts like a COPY" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

make_tree
BS=$(printf '\134')
printf '%s\n' "COPY Cargo.toml $BS" "  proto $BS" '  ./out/' >>"$TREE/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "a continued COPY is read whole" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

make_tree
printf '%s\n' 'COPY proto ./proto' 'EXPOSE 4001' >>"$TREE/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "other instructions are not inputs" 0 "$LIST_PLUS_PROTO" "$RC" "$OUT"

# shellcheck disable=SC2016 # the lines are Dockerfile text: `$SRC` must stay unexpanded
for bad_line in 'COPY crates/*.rs ./' 'COPY . .' 'COPY $SRC ./' 'COPY ["proto", "./"]' 'ADD https://example.org/x.tgz /x' \
  'COPY /etc/passwd ./' 'COPY proto' 'COPY ../outside ./' 'COPY <<EOF /x'; do
  make_tree
  printf '%s\n' "$bad_line" >>"$TREE/Dockerfile"
  run f01_dockerfile_inputs "$TREE"
  expect "'$bad_line' is refused" 2 "" "$RC" "$OUT"
  refused "'$bad_line'"
done

make_tree
printf '%s\n' '!proto/*' >>"$TREE/.dockerignore"
run f01_dockerfile_inputs "$TREE"
expect "a wildcard allow-list entry is refused" 2 "" "$RC" "$OUT"
refused "a wildcard allow-list entry"

make_tree
rm "$TREE/.dockerignore"
run f01_dockerfile_inputs "$TREE"
expect "a missing .dockerignore is refused" 2 "" "$RC" "$OUT"
refused "a missing .dockerignore"

make_tree
rm "$TREE/e2e/cli/Dockerfile"
run f01_dockerfile_inputs "$TREE"
expect "a missing Dockerfile is refused" 2 "" "$RC" "$OUT"

run f01_dockerfile_inputs "$WORK/nowhere"
expect "a missing root is refused (inputs)" 2 "" "$RC" "$OUT"

# Through the digest: an edit under a source that only a later COPY names changes it.
make_tree
printf '%s\n' 'COPY proto ./proto' >>"$TREE/Dockerfile"
mkdir -p "$TREE/proto"
printf 'message A {}\n' >"$TREE/proto/a.proto"
run f01_inputs_digest "$TREE"
PROTO_BASE=$OUT
printf 'message B {}\n' >>"$TREE/proto/a.proto"
digest_differs "an edit under a directory that only a new COPY names changes the digest" "$PROTO_BASE"
make_tree
printf '%s\n' 'COPY proto ./proto' >>"$TREE/Dockerfile"
run f01_inputs_digest "$TREE"
expect "a COPY of a source that does not exist is refused by the digest" 2 "" "$RC" "$OUT"

# The real files of the repository: the list is read from them and every entry exists.
REPO=$(cd "$HERE/../../.." && pwd -P)
run f01_dockerfile_inputs "$REPO"
REAL_LIST=$OUT
expect "the real Dockerfiles and .dockerignore can be read" 0 0 "$RC" "$RC"
for needed in Cargo.lock Cargo.toml rust-toolchain.toml crates apps Dockerfile e2e/cli/Dockerfile .dockerignore; do
  CASES=$((CASES + 1))
  case "
$REAL_LIST
" in
    *"
$needed
"*) ;;
    *) wrong "the real inputs lack $needed: $REAL_LIST" ;;
  esac
done
for entry in $REAL_LIST; do
  CASES=$((CASES + 1))
  if [ ! -e "$REPO/$entry" ]; then wrong "the real input $entry does not exist"; fi
done

# The label of an image against the digest of the tree (PS-407).
group label
run f01_label_ok "$BASE" "$BASE"
expect "the label of this tree" 0 "" "$RC" "$OUT"

run f01_label_ok "$BASE" ""
expect "an image without the label is refused" 1 "" "$RC" "$OUT"

run f01_label_ok "$BASE" "<no value>"
expect "an unset label is refused" 1 "" "$RC" "$OUT"

run f01_label_ok "$BASE" "$(printf '%s' "$BASE" | tr '0-9' 'a')"
expect "the label of another tree is refused" 1 "" "$RC" "$OUT"

run f01_label_ok "$BASE" "$(printf '%s' "$BASE" | cut -c 1-63)"
expect "a label that is one digit short is refused" 1 "" "$RC" "$OUT"

run f01_label_ok "" ""
expect "no digest and no label do not match" 1 "" "$RC" "$OUT"

run f01_label_ok "short" "short"
expect "a malformed tree digest never matches, even itself" 1 "" "$RC" "$OUT"

# The capture file (PS-407).
group pcap_magic
for magic in d4c3b2a1 a1b2c3d4 4d3cb2a1 a1b23c4d; do
  run f01_pcap_magic_ok "$magic"
  expect "pcap magic $magic is a capture" 0 "" "$RC" "$OUT"
done
for magic in "" a1b2c3 504b0304 a1b2c3d4ff A1B2C3D4 0a0d0d0a; do
  run f01_pcap_magic_ok "$magic"
  expect "'$magic' is no capture" 1 "" "$RC" "$OUT"
done

group packets_to
TRAFFIC="12:00:00.000001 IP 10.0.0.2.40000 > 10.0.0.3.4001: Flags [S], seq 1, win 64240, length 0
12:00:00.000002 IP 10.0.0.3.4001 > 10.0.0.2.40000: Flags [S.], seq 7, ack 2, length 0
12:00:00.000003 IP 10.0.0.2.40000 > 10.0.0.3.4001: Flags [P.], seq 2:600, length 598
12:00:00.000004 IP 10.0.0.2.40001 > 10.0.0.3.40011: Flags [S], seq 1, length 0
12:00:00.000005 IP 10.0.0.2.40002 > 10.0.0.30.4001: Flags [S], seq 1, length 0"
run f01_packets_to "$TRAFFIC" 10.0.0.3 4001
expect "packets to the node and its port are counted" 0 2 "$RC" "$OUT"

run f01_packets_to "$TRAFFIC" 10.0.0.2 40000
expect "the replies of the node are packets to the client" 0 1 "$RC" "$OUT"

run f01_packets_to "$TRAFFIC" 10.0.0.9 4001
expect "packets to another address are not counted" 0 0 "$RC" "$OUT"

run f01_packets_to "" 10.0.0.3 4001
expect "an empty listing holds no packets" 0 0 "$RC" "$OUT"

run f01_packets_to "$TRAFFIC" "" 4001
expect "an empty address is refused" 1 "" "$RC" "$OUT"

run f01_packets_to "$TRAFFIC" "10.0.0.3; ls" 4001
expect "an address with a shell word is refused" 1 "" "$RC" "$OUT"

run f01_packets_to "$TRAFFIC" 10.0.0.3 ""
expect "an empty port is refused" 1 "" "$RC" "$OUT"

run f01_packets_to "$TRAFFIC" 10.0.0.3 "4001x"
expect "a port with a letter is refused" 1 "" "$RC" "$OUT"

group subnet
run f01_subnet "172.20.0.0/16"
expect "an IPv4 subnet" 0 "172.20.0.0/16" "$RC" "$OUT"

run f01_subnet "fd00:1::/64
192.168.208.0/20"
expect "the IPv4 subnet after an IPv6 one" 0 "192.168.208.0/20" "$RC" "$OUT"

run f01_subnet ""
expect "no subnet" 1 "" "$RC" "$OUT"

run f01_subnet "not a subnet"
expect "text is no subnet" 1 "" "$RC" "$OUT"

run f01_subnet "fd00:1::/64"
expect "an IPv6 subnet alone is none" 1 "" "$RC" "$OUT"

run f01_subnet "172.20.0.0"
expect "an address without a mask is none" 1 "" "$RC" "$OUT"

run f01_subnet "172.20.0.0/33"
expect "a mask above 32 is none" 1 "" "$RC" "$OUT"

run f01_subnet "172.20.0.0/0"
expect "a mask of 0 would capture everything" 1 "" "$RC" "$OUT"

run f01_subnet "172.20.256.0/16"
expect "an octet above 255 is none" 1 "" "$RC" "$OUT"

run f01_subnet "172.20.0/16"
expect "three octets are none" 1 "" "$RC" "$OUT"

if [ "$CASES" -lt 130 ]; then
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
  echo "selftest: control: no case failed with the buggy parsers (the control is inert)" >&2
  exit 0
fi
echo "selftest: control: all $caught planted bugs caught by name ($FAILS wrong cases); this failure is the expected result" >&2
exit 1
