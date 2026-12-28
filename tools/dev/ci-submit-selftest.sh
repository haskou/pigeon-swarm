#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of .forgejo/scripts/ci-submit.sh: the paths.list step (the card's board path record is the only source of its
# paths.list, an uncovered submit is refused before any push) and the token (40 lower-case hex digits, on no git or curl command line). Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Run: bash tools/dev/ci-submit-selftest.sh      (docker-free, no board, no network: a fake `kw`, a fake `curl`
#      and a bare repository on disk stand in for the board, Forgejo and its API)
# Every case builds its own group worktree and runs the real script on it. The negative controls (one case each):
# a record missing one changed file, a path outside the worktree, a card with no record, a bad token, a token on a command line. Then each
# check of the script is removed in a planted copy and the case that guards it must go red.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT

# The script under test runs git in throwaway repositories: no user or system configuration reaches it.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null STUDIO_CI_SERVER=$work/remote STUDIO_CI_REPO=r
export STUDIO_CI_BASE_BRANCH=feat/test STUDIO_CI_TOKEN_FILE=$work/token STUDIO_CI_KW=$work/bin/kw
good=0123456789abcdef0123456789abcdef01234567; echo "$good" >"$work/token"

# The fake board: `kw show <card> --json` prints the record kept in $work/records/<card> (no file: an empty record;
# the card PS-9999: not on the board, exit 1).
mkdir "$work/bin" "$work/records"
cat >"$work/bin/kw" <<'EOF'
#!/usr/bin/env bash
[[ $1 == show && $3 == --json && $2 != PS-9999 ]] || exit 1
record=
[[ ! -f $RECORDS/$2 ]] || record=$(<"$RECORDS/$2")
python3 -I -c 'import json,sys; print(json.dumps({"id": sys.argv[1], "branch": sys.argv[2]}))' "$2" "$record"
EOF
# The fake API: no pull request is open; opening one answers number 7. It and the git wrapper log their command line.
cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
printf 'curl %s\n' "$*" >>"$ARGV_LOG"
case " $* " in
    *" -X POST "*) echo '{"number": 7}' ;;
    *" -X PATCH "*) echo '{}' ;;
    *) echo '[]' ;;
esac
EOF
# shellcheck disable=SC2016 # the wrapper is source text
printf '#!/usr/bin/env bash\nprintf "git %%s\\n" "$*" >>"$ARGV_LOG"\nexec %s "$@"\n' "$(command -v git)" >"$work/bin/git"
chmod +x "$work/bin/kw" "$work/bin/curl" "$work/bin/git"
export RECORDS=$work/records ARGV_LOG=$work/argv.log PATH=$work/bin:$PATH
fail() { echo "FAIL $*" >&2; return 1; }

# new_fixture <name>: sets FX (the case folder), WT (a group worktree on card/PS-9001 whose base commit holds the
# files docs/a.md, src/a.rs and src/b.rs), SCRATCH (the shared scratch next to it) and the bare remote.
new_fixture() {
    FX=$work/$1
    rm -rf "$FX"
    WT=$FX/wts/ps-9001
    SCRATCH=$FX/wts/scratch
    mkdir -p "$WT/docs" "$WT/src" "$SCRATCH" "$FX/outside"
    git init -q -b card/PS-9001 "$WT"
    # The stub of the marker check of the worktree: red when the root it is given holds the file src/gated.
    mkdir -p "$WT/tools/dev"
    # shellcheck disable=SC2016 # the stub is source text
    printf '%s\n' '[[ $1 == sync && -d $2/src ]] || exit 3' '[[ ! -e $2/src/gated ]] || { echo "FAIL: src/gated is in no marker list"; exit 1; }' >"$WT/tools/dev/product-artifact-check.sh"
    echo a >"$WT/docs/a.md"; echo a >"$WT/src/a.rs"; echo b >"$WT/src/b.rs"
    git -C "$WT" add -A
    git -C "$WT" -c user.name=t -c user.email=t@localhost.invalid commit -q -m base
    git -C "$WT" branch feat/test
    git -C "$WT" config branch.card/PS-9001.pigeonBase "$(git -C "$WT" rev-parse HEAD)"
    mkdir -p "$work/remote"
    rm -rf "$work/remote/r.git"
    git init -q --bare "$work/remote/r.git"
    export STUDIO_CI_SCRATCH=$SCRATCH
    rm -f "$RECORDS"/* "$ARGV_LOG"
}

# covered_fixture <name>: new_fixture plus one changed file, src/a.rs, that the card's record covers.
covered_fixture() { new_fixture "$1"; echo changed >>"$WT/src/a.rs"; printf '%s' 'nogit:src/a.rs' >"$RECORDS/PS-9001"; }

# change_tree: edits one tracked file, adds two new files (one nested), deletes one file.
change_tree() {
    echo changed >>"$WT/src/a.rs"
    mkdir -p "$WT/docs/new/deep"
    echo n >"$WT/docs/new/deep/n.md"
    echo m >"$WT/docs/m.md"
    rm "$WT/docs/a.md"
}

# commit_base <path>...: adds the paths to the base commit of the fixture and moves the card base and the base branch
# to it, so they are not changed paths of the tree (a changed path outside the record is refused by the foreign check,
# which would hide a missing refusal of the check under test).
commit_base() {
    git -C "$WT" add -- "$@"
    git -C "$WT" -c user.name=t -c user.email=t@localhost.invalid commit -q -m base2
    git -C "$WT" branch -f feat/test HEAD
    git -C "$WT" config branch.card/PS-9001.pigeonBase "$(git -C "$WT" rev-parse HEAD)"
}

# submit <script> <card>...: runs the script on $WT; sets OUT (stdout and stderr) and returns its status.
submit() {
    local script=$1; shift
    OUT=$("$script" "$WT" "$@" 2>&1) || return 1
}
remote_refs() { git --git-dir="$work/remote/r.git" for-each-ref --format='%(refname)'; }
expect_refused() { # <label> <fragment of the reason> <script> <card>...
    local label=$1 fragment=$2; shift 2
    if submit "$@"; then fail "$label: the submit was accepted"; return 1; fi
    grep -qF -- "$fragment" <<<"$OUT" || { fail "$label: the reason lacks '$fragment': $OUT"; return 1; }
    [[ -z $(remote_refs) ]] || { fail "$label: something was pushed: $(remote_refs)"; return 1; }
    [[ ! -e $SCRATCH/mutants ]] || { fail "$label: a paths.list was written: $(find "$SCRATCH/mutants")"; return 1; }
}

case_the_record_is_the_only_source() {
    local script=$1
    new_fixture the-record-is-the-only-source
    change_tree
    printf '%s' 'nogit:src/a.rs,docs/' >"$RECORDS/PS-9001"
    mkdir -p "$SCRATCH/mutants/PS-9001"
    echo 'hand/written.rs' >"$SCRATCH/mutants/PS-9001/paths.list"
    echo 'none' >"$SCRATCH/mutants/PS-9001/card.list"
    submit "$script" PS-9001 || { fail "a covered tree was refused: $OUT"; return 1; }
    [[ $(<"$ARGV_LOG") == *' push '*'-X POST'* && $(<"$ARGV_LOG") != *"$good"* ]] || { fail "no command line was logged, or the token was on one"; return 1; }
    # The folder entry became the changed files under it (the nested and the deleted one included), the exact entry stayed.
    local want got
    want=$'docs/a.md\ndocs/m.md\ndocs/new/deep/n.md\nsrc/a.rs'
    got=$(<"$SCRATCH/mutants/PS-9001/paths.list")
    [[ $got == "$want" ]] || { fail "paths.list is not the expansion of the record: $got"; return 1; }
    [[ $(<"$SCRATCH/mutants/PS-9001/card.list") == none ]] || { fail "card.list was touched"; return 1; }
    [[ $(remote_refs | sort) == $'refs/heads/feat/test\nrefs/heads/run/ps9001' ]] || { fail "refs not pushed: $(remote_refs)"; return 1; }
    grep -qF "sha256 $(sha256sum <"$SCRATCH/mutants/PS-9001/paths.list" | cut -d' ' -f1)" <<<"$OUT" || { fail "the sha256 is not printed: $OUT"; return 1; }
}

case_a_changed_file_outside_the_record_is_refused() {
    local script=$1
    new_fixture changed-file-outside-record
    change_tree
    echo x >"$WT/src/b.rs"
    printf '%s' 'nogit:src/a.rs,docs/' >"$RECORDS/PS-9001"
    expect_refused "a record missing src/b.rs" "src/b.rs" "$script" PS-9001 || return 1
    # The twin: the same tree with src/b.rs recorded is accepted.
    printf '%s' 'nogit:src/a.rs,src/b.rs,docs/' >"$RECORDS/PS-9001"
    submit "$script" PS-9001 || { fail "the record with src/b.rs was refused: $OUT"; return 1; }
}

case_a_new_file_outside_the_record_is_refused() {
    local script=$1
    new_fixture new-file-outside-record
    mkdir -p "$WT/tools/new"
    echo n >"$WT/tools/new/x.sh"
    echo changed >>"$WT/src/a.rs"
    printf '%s' 'nogit:src/a.rs' >"$RECORDS/PS-9001"
    expect_refused "an untracked file outside the record" "tools/new/x.sh" "$script" PS-9001
}

case_a_record_naming_a_path_outside_the_worktree_is_refused() {
    local script=$1 entry
    new_fixture record-outside-worktree
    echo changed >>"$WT/src/a.rs"
    echo secret >"$FX/outside/f"
    ln -s "$FX/outside" "$WT/link"
    commit_base link
    for entry in '../outside/f' '/etc/hostname' 'src/../../outside/f' 'link/f' 'src/missing.rs' 'nothere/'; do
        printf '%s' "nogit:src/a.rs,$entry" >"$RECORDS/PS-9001"
        expect_refused "the entry $entry" "$entry" "$script" PS-9001 || return 1
    done
    printf '%s' 'nogit:src/a.rs,../outside/f' >"$RECORDS/PS-9001"
    expect_refused "the entry ../outside/f" "outside the worktree" "$script" PS-9001 || return 1
    # A folder named without the trailing slash admits nothing below it, so the foreign check refuses src/a.rs too: this
    # one is a control of the reason text only (its plant is caught by the reason, not by an acceptance).
    printf '%s' 'nogit:src' >"$RECORDS/PS-9001"
    expect_refused "a folder without the slash" "end it with /" "$script" PS-9001
}

case_a_card_with_no_record_is_refused() {
    local script=$1 record
    new_fixture card-with-no-record
    echo changed >>"$WT/src/a.rs"
    expect_refused "an empty record" "has no path record on the board" "$script" PS-9001 || return 1
    # First: a record without the prefix that names a real changed file (only the prefix check refuses it), and a record
    # of two lines (the split would cut the second line without a word; only the control check refuses it). A plant of
    # either check accepts these, so they come before the records that other checks also refuse.
    local -a records=(
        "src/a.rs|is not 'nogit:<p1>,<p2>'"
        "nogit:src/a.rs"$'\n'"src/b.rs|holds a control character"
        "docs/TD-X|is not 'nogit:<p1>,<p2>'" "nogit:|is not 'nogit:<p1>,<p2>'"
        "nogit:src/a.rs,|has an empty entry" "nogit:,src/a.rs|has an empty entry" "nogit:src/a.rs,,src/b.rs|has an empty entry"
        "nogit:src/*.rs|is refused: a glob character"
    )
    for record in "${records[@]}"; do
        printf '%s' "${record%%|*}" >"$RECORDS/PS-9001"
        expect_refused "the record ${record%%|*}" "${record#*|}" "$script" PS-9001 || return 1
    done
    # The board does not know the card: no record either.
    expect_refused "a card the board refuses" "the board refused" "$script" PS-9999 || return 1
    # A batch: one card with a record and one without is refused as a whole.
    printf '%s' 'nogit:src/a.rs' >"$RECORDS/PS-9001"
    expect_refused "a batch with one card without a record" "card PS-9002 has no path record" "$script" PS-9001 PS-9002
}

case_a_batch_admits_the_union_of_the_records() {
    local script=$1
    new_fixture batch-union
    echo changed >>"$WT/src/a.rs"
    echo changed >>"$WT/src/b.rs"
    printf '%s' 'nogit:src/a.rs' >"$RECORDS/PS-9001"
    printf '%s' 'nogit:src/b.rs' >"$RECORDS/PS-9002"
    submit "$script" PS-9001 PS-9002 || { fail "the union of two records was refused: $OUT"; return 1; }
    [[ $(<"$SCRATCH/mutants/PS-9001/paths.list") == src/a.rs && $(<"$SCRATCH/mutants/PS-9002/paths.list") == src/b.rs ]] \
        || { fail "a card's list holds a path of the other"; return 1; }
    printf '%s' 'nogit:src/a.rs' >"$RECORDS/PS-9002"
    rm -rf "$SCRATCH/mutants" "$work/remote/r.git"; git init -q --bare "$work/remote/r.git"
    expect_refused "the second card does not cover src/b.rs" "src/b.rs" "$script" PS-9001 PS-9002 || return 1
    expect_refused "a card named twice" "named twice" "$script" PS-9001 PS-9001
}

case_the_paths_only_mode_pushes_nothing() {
    local script=$1
    covered_fixture paths-only
    if ! OUT=$(STUDIO_CI_TOKEN_FILE=$FX/none STUDIO_CI_PATHS_ONLY=1 "$script" "$WT" PS-9001 2>&1); then fail "the paths-only mode failed: $OUT"; return 1; fi
    [[ $(<"$SCRATCH/mutants/PS-9001/paths.list") == src/a.rs ]] || { fail "paths-only wrote no list"; return 1; }
    [[ -z $(remote_refs) ]] || { fail "paths-only pushed: $(remote_refs)"; return 1; }
}

case_the_list_is_written_through_a_private_temp_file() {
    local script=$1
    covered_fixture private-temp-file
    mkdir -p "$SCRATCH/mutants/PS-9001"
    echo untouched >"$FX/outside/victim"
    ln -s "$FX/outside/victim" "$SCRATCH/mutants/PS-9001/paths.list.new"
    submit "$script" PS-9001 || { fail "a stale link beside the list refused the submit: $OUT"; return 1; }
    [[ $(<"$FX/outside/victim") == untouched ]] || { fail "the list was written through a planted link"; return 1; }
    [[ $(<"$SCRATCH/mutants/PS-9001/paths.list") == src/a.rs ]] || { fail "paths.list is not the record's list"; return 1; }
    [[ $(stat -c %a "$SCRATCH/mutants/PS-9001/paths.list") == 644 ]] || { fail "paths.list is not mode 644"; return 1; }
    # A card folder that is a link is refused before any write, also for the card before it in the batch.
    rm -rf "$SCRATCH/mutants" "$work/remote/r.git"; git init -q --bare "$work/remote/r.git"
    mkdir -p "$SCRATCH/mutants" "$FX/outside/folder"
    ln -s "$FX/outside/folder" "$SCRATCH/mutants/PS-9002"
    printf '%s' 'nogit:src/a.rs' >"$RECORDS/PS-9002"
    submit "$script" PS-9001 PS-9002 && { fail "a linked card folder was accepted"; return 1; }
    grep -qF "is a link" <<<"$OUT" || { fail "the reason lacks 'is a link': $OUT"; return 1; }
    [[ ! -e $SCRATCH/mutants/PS-9001 && -z $(remote_refs) ]] || { fail "something was written or pushed before the refusal"; return 1; }
}

case_a_bad_token_is_refused() {
    local script=$1 token
    covered_fixture bad-token
    for token in "${good/0/\"}" "${good/0/\\}" "${good/0/$'\n'}" "${good:1}" "${good}0" "${good^^}" "${good/0/g}"; do
        printf '%s' "$token" >"$FX/token"
        STUDIO_CI_TOKEN_FILE=$FX/token expect_refused "a bad token" "does not hold a Forgejo access token" "$script" PS-9001 || return 1
    done
}

case_a_red_or_absent_marker_check_of_the_worktree_is_refused() {
    local script=$1 want
    covered_fixture marker-check
    for want in "src/gated is in no marker list" "has no tools/dev/product-artifact-check.sh"; do
        if [[ $want == src* ]]; then echo x >"$WT/src/gated"; commit_base src/gated
        else rm "$WT/tools/dev/product-artifact-check.sh"; commit_base tools/dev; fi
        if submit "$script" PS-9001; then fail "$want: the submit was accepted"; return 1; fi
        grep -qF -- "$want" <<<"$OUT" || { fail "the reason lacks '$want': $OUT"; return 1; }
        [[ -z $(remote_refs) ]] || { fail "$want: something was pushed: $(remote_refs)"; return 1; }
    done
}

cases=(
    case_the_record_is_the_only_source
    case_a_changed_file_outside_the_record_is_refused
    case_a_new_file_outside_the_record_is_refused
    case_a_record_naming_a_path_outside_the_worktree_is_refused
    case_a_card_with_no_record_is_refused
    case_a_batch_admits_the_union_of_the_records
    case_the_paths_only_mode_pushes_nothing
    case_the_list_is_written_through_a_private_temp_file
    case_a_bad_token_is_refused
    case_a_red_or_absent_marker_check_of_the_worktree_is_refused
)

real=$root/.forgejo/scripts/ci-submit.sh
for c in "${cases[@]}"; do
    "$c" "$real" || { echo "ci-submit selftest: $c FAILED"; exit 1; }
    echo "ok: $c"
done

# make_plant <name> <text to remove> <replacement>: a copy of the script (with the files it sources) in which one
# check is replaced. The plant must differ from the script, or the text moved and the control proves nothing.
make_plant() {
    local dir=$work/plant-$1
    mkdir -p "$dir/.forgejo/scripts" "$dir/tools/dev/guards-select"
    cp "$root/tools/dev/guards-select/group.sh" "$dir/tools/dev/guards-select/group.sh"
    cp "$real" "$dir/.forgejo/scripts/ci-submit.sh"
    python3 -I -c '
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.exit("plant text found %d times: %s" % (text.count(old), old))
open(path, "w").write(text.replace(old, new))' "$dir/.forgejo/scripts/ci-submit.sh" "$2" "$3" || return 1
    PLANT=$dir/.forgejo/scripts/ci-submit.sh
}

# plant_must_fail <name> <case> <text> <replacement> [fragment]: the case that guards the removed check goes red on the
# plant, and its failure line holds the fragment: "was accepted" (default) proves that the plant lets the bad input
# through; any other fragment marks a plant that is a control of the reason text only, its comment naming the barrier
# that still refuses.
plant_must_fail() {
    local fragment=${5:-was accepted} log
    make_plant "$1" "$3" "$4" || { echo "ci-submit selftest: plant $1 cannot be made"; exit 1; }
    if log=$("$2" "$PLANT" 2>&1); then
        echo "ci-submit selftest: plant $1 was NOT caught by $2 (the assertions are vacuous)"; exit 1
    fi
    grep -qF -- "$fragment" <<<"$log" || { echo "ci-submit selftest: plant $1 failed $2 for another reason than '$fragment': $log"; exit 1; }
    echo "ok: plant $1 caught by $2 ($fragment)"
}

# shellcheck disable=SC2016 # the plant texts are literal source text of the script
plants() {
    plant_must_fail foreign-check-dropped case_a_changed_file_outside_the_record_is_refused \
        'if [[ ${#GS_FOREIGN[@]} -gt 0 ]]; then' 'if false; then'
    plant_must_fail foreign-check-ignores-new-files case_a_new_file_outside_the_record_is_refused \
        'git -C "$wt" diff-tree -r --no-renames --name-only -z "$pigeon_base" "$tree"' 'git -C "$wt" diff-tree -r --no-renames --name-only -z "$pigeon_base" HEAD'
    # The prefix check still refuses an empty record: this plant controls the reason text only.
    plant_must_fail empty-record-reason-lost case_a_card_with_no_record_is_refused \
        '[[ -n $record ]] || die' ': || die' "the reason lacks"
    plant_must_fail record-prefix-unchecked case_a_card_with_no_record_is_refused \
        '[[ $record == nogit:?* ]] || die' ': || die'
    # The generic grammar branch still refuses a .. entry: this plant controls the reason text only.
    plant_must_fail dotdot-reason-lost case_a_record_naming_a_path_outside_the_worktree_is_refused \
        "'an absolute path' | 'a . or .. component')" "'an absolute path')" "the reason lacks"
    plant_must_fail symlink-escape-accepted case_a_record_naming_a_path_outside_the_worktree_is_refused \
        '[[ $resolved == "$wt/"* ]] || die' ': || die'
    plant_must_fail missing-file-accepted case_a_record_naming_a_path_outside_the_worktree_is_refused \
        '[[ $found -eq 1 || -e $wt/$entry || -L $wt/$entry ]] || die' ': || die'
    plant_must_fail folder-expansion-dropped case_the_record_is_the_only_source \
        'if [[ $path == "$entry"* ]]; then found_paths+=("$path"); found=1; fi' 'if false; then found=1; fi' "a covered tree was refused"
    # The foreign check still refuses the files below the folder: this plant controls the reason text only.
    plant_must_fail folder-without-slash-reason-lost case_a_record_naming_a_path_outside_the_worktree_is_refused \
        '[[ ! -d $wt/$entry ]] || die' ': || die' "the reason lacks"
    # The foreign check still refuses the tree (src/b.rs is in no record): this plant controls the reason text only.
    plant_must_fail duplicate-card-reason-lost case_a_batch_admits_the_union_of_the_records \
        '[[ -z ${named[$card]:-} ]] || die' ': || die' "the reason lacks"
    plant_must_fail hand-list-kept case_the_record_is_the_only_source \
        'mv -f -- "$tmp" "$dest/paths.list"' 'rm -f -- "$tmp"' "paths.list is not the expansion"
    plant_must_fail paths-only-stop-dropped case_the_paths_only_mode_pushes_nothing \
        '[[ -z ${STUDIO_CI_PATHS_ONLY:-} ]] || { echo "ci-submit: STUDIO_CI_PATHS_ONLY set, nothing pushed"; exit 0; }' ':' "paths-only pushed"
    plant_must_fail control-character-cut case_a_card_with_no_record_is_refused \
        '[[ $record != *[[:cntrl:]]* ]] || die' ': || die'
    plant_must_fail fixed-temp-name case_the_list_is_written_through_a_private_temp_file \
        'tmp=$(mktemp "$dest/.paths.list.XXXXXX")' 'tmp=$dest/paths.list.new' "written through a planted link"
    plant_must_fail linked-card-folder-accepted case_the_list_is_written_through_a_private_temp_file \
        '[[ ! -L $scratch_mutants/$card ]] || die' ': || die' "a linked card folder was accepted"
    plant_must_fail missing-folder-accepted case_a_record_naming_a_path_outside_the_worktree_is_refused \
        '[[ $found -eq 1 || -d $wt/$entry ]] || die' ': || die'

    plant_must_fail marker-check-red-ignored case_a_red_or_absent_marker_check_of_the_worktree_is_refused 'sync "$wt" 2>&1) || die' 'sync "$wt" 2>&1) || :'
    # A script that is not there ends the call red too: this plant controls the reason text only.
    plant_must_fail marker-check-absent-reason-lost case_a_red_or_absent_marker_check_of_the_worktree_is_refused '[[ -f $sync_check ]] || die' ': || die' "the reason lacks"
    plant_must_fail marker-check-of-another-tree case_the_record_is_the_only_source 'sync_check=$wt/' 'sync_check=$repo_root/' "a covered tree was refused"
    plant_must_fail token-shape-unchecked case_a_bad_token_is_refused '[[ $token =~ ^[0-9a-f]{40}$ ]] || die' ': || die'
    plant_must_fail token-on-git-command-line case_the_record_is_the_only_source 'git -C "$wt" "$@"' 'git -C "$wt" -c "http.extraHeader=Authorization: token $token" "$@"' "the token was on one"
    plant_must_fail token-on-curl-command-line case_the_record_is_the_only_source "-K <(printf 'header = \"Authorization: token %s\"\\n' \"\$token\")" '-H "Authorization: token $token"' "the token was on one"
}
plants

echo "ci-submit selftest: PASS"
