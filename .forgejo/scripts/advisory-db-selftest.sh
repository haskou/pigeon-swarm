#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Self-test of .forgejo/scripts/advisory-db.sh: docker-free, no network, no Forgejo. `use` runs over planted pins
# (a git repository with one commit and a pin.txt), `check` over a fake `./dev` that plants the database a fetch
# would leave and exits with the code it is given. Every refusal has a case that a script without the rule fails.
#
# Run: bash .forgejo/scripts/advisory-db-selftest.sh   (ADVISORY_SCRIPT=<path> tests another copy of the script)
set -euo pipefail

script=${ADVISORY_SCRIPT:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/advisory-db.sh}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
fail() { echo "advisory-db-selftest: FAIL: $*" >&2; exit 1; }
day=86400

# make_pin <dir> <age in seconds of the last verification> [<commit date>]: a pin with one database commit that holds one advisory file; prints the commit.
make_pin() {
    local dir=$1 commit when=()
    [[ -z ${3:-} ]] || when=(env "GIT_COMMITTER_DATE=$3")
    rm -rf "$dir" "$dir.red"
    mkdir -p "$dir/advisory-db-test/crates"
    git init -q "$dir/advisory-db-test"
    echo "advisory $RANDOM" >"$dir/advisory-db-test/crates/RUSTSEC-2000-0001.md"
    git -C "$dir/advisory-db-test" add crates
    "${when[@]}" git -C "$dir/advisory-db-test" commit -q -m "advisory $RANDOM"
    commit=$(git -C "$dir/advisory-db-test" rev-parse HEAD)
    printf 'commit=%s\nverified=%s\n' "$commit" "$(($(date -u +%s) - $2))" >"$dir/pin.txt"
    printf '%s' "$commit"
}

# expect_use <name> <exit code>: runs `use` on $work/pin and checks the exit code; the output stays in $work/out.
expect_use() {
    local code=0
    rm -rf "$work/dest"
    bash "$script" use "$work/pin" "$work/dest" >"$work/out" 2>&1 || code=$?
    [[ $code -eq $2 ]] || fail "$1: exit $code, want $2: $(cat "$work/out")"
}

commit=$(make_pin "$work/pin" 3600)
mkdir "$work/dest"
touch "$work/dest/left-over"
bash "$script" use "$work/pin" "$work/dest" >"$work/out" 2>&1 || fail "a fresh pin is refused: $(cat "$work/out")"
[[ ! -e $work/dest/left-over ]] || fail "use keeps the old content of dest"
[[ $(git -C "$work/dest/advisory-db-test" rev-parse HEAD) == "$commit" ]] || fail "use copies another commit"
stamp=$(<"$work/dest/fetched-at")
[[ $stamp =~ ^[0-9]+$ && $(($(date -u +%s) - stamp)) -le 60 ]] || fail "the stamp is not the time of the copy: $stamp"
[[ ! -f $work/dest/pin.txt ]] || fail "pin.txt is copied into the run's folder"
[[ $(<"$work/dest/pin-verified-at") =~ ^[0-9]+$ && $(($(date -u +%s) - $(<"$work/dest/pin-verified-at"))) -ge 3500 ]] || fail "the verification time of the pin is not written: $(cat "$work/dest/pin-verified-at")"
[[ ! -e $work/dest/refresh-red ]] || fail "a pin without a red refresh writes refresh-red"

make_pin "$work/pin" $((7 * day - 60)) >/dev/null
expect_use "a pin verified just inside 7 days" 0
make_pin "$work/pin" $((7 * day + 60)) >/dev/null
expect_use "a pin verified 7 days and a minute ago" 2
grep -q 'advisory-refresh' "$work/out" || fail "the stale refusal does not name the refresh job: $(cat "$work/out")"

make_pin "$work/pin" 0 >/dev/null
printf 'commit=%s\nverified=%s\n' "$(git -C "$work/pin/advisory-db-test" rev-parse HEAD)" "$(($(date -u +%s) + 3600))" >"$work/pin/pin.txt"
expect_use "a pin verified in the future" 2

make_pin "$work/pin" 0 >/dev/null
rm "$work/pin/pin.txt"
expect_use "a pin without pin.txt" 2
grep -q 'advisory-refresh' "$work/out" || fail "the refusal of a missing pin does not name the refresh job: $(cat "$work/out")"

make_pin "$work/pin" 0 >/dev/null
printf 'commit=%s\nverified=%s\n' "$(printf '0%.0s' {1..40})" "$(date -u +%s)" >"$work/pin/pin.txt"
expect_use "a pin whose database is another commit" 2

make_pin "$work/pin" 0 >/dev/null
echo "verified=$(date -u +%s)" >>"$work/pin/pin.txt"
expect_use "a pin.txt with two verified lines" 2

make_pin "$work/pin" 0 >/dev/null
printf 'commit=abc\nverified=%s\n' "$(date -u +%s)" >"$work/pin/pin.txt"
expect_use "a pin.txt with a short commit" 2

make_pin "$work/pin" 0 >/dev/null
git init -q "$work/pin/advisory-db-second"
expect_use "a pin with two database folders" 2

# A red refresh is printed, never decided on: the old pin is still copied (exit 0) and the line reaches stderr and the run's folder.
make_pin "$work/pin" 3600 >/dev/null
printf 'since=2026-01-02T03:04:05Z\ncandidate=%s\ndetail=advisories RUSTSEC-2099-0001 RUSTSEC-2099-0002\n' "$(printf 'a%.0s' {1..40})" >"$work/pin.red"
expect_use "a pin whose last refresh was red" 0
grep -q '^ADVISORY-REFRESH RED since 2026-01-02T03:04:05Z: advisories RUSTSEC-2099-0001 RUSTSEC-2099-0002$' "$work/out" || fail "the red refresh is not printed: $(cat "$work/out")"
[[ $(<"$work/dest/refresh-red") == "ADVISORY-REFRESH RED since 2026-01-02T03:04:05Z: advisories RUSTSEC-2099-0001 RUSTSEC-2099-0002" ]] || fail "refresh-red is not the printed line: $(cat "$work/dest/refresh-red")"
rm -f "$work/pin.red"

# The copy of a pinned database that is not exactly its commit is refused, and the run's folder is removed: a changed, a deleted, an added and an ignored file, and an edit that keeps the size and the time.
tamper() { # <name> <shell command run in the pinned database>
    make_pin "$work/pin" 0 >/dev/null
    (cd "$work/pin/advisory-db-test" && eval "$2")
    expect_use "$1" 2
    grep -q 'differs from its commit' "$work/out" || fail "$1: the refusal does not say that the database was edited: $(cat "$work/out")"
    [[ ! -e $work/dest ]] || fail "$1: the run's folder is left behind"
}
tamper "an edited advisory file" 'echo "no longer a risk" >crates/RUSTSEC-2000-0001.md'
tamper "a deleted advisory file" 'rm crates/RUSTSEC-2000-0001.md'
tamper "an added advisory file" 'echo x >crates/RUSTSEC-2000-0002.md'
tamper "an ignored file" 'echo "*.skip" >.git/info/exclude && echo x >crates/hidden.skip'
tamper "an edit with the size and the time kept" 'touch -r crates/RUSTSEC-2000-0001.md ref && printf "%s" "$(tr "a-z0-9" "b-z0-9a" <crates/RUSTSEC-2000-0001.md)" >crates/RUSTSEC-2000-0001.md; echo >>crates/RUSTSEC-2000-0001.md; touch -r ref crates/RUSTSEC-2000-0001.md; rm ref'
# due: the pin is missing or damaged, or verified long ago.
make_pin "$work/pin" 3600 >/dev/null
! bash "$script" due "$work/pin" 24 || fail "a pin verified 1 h ago is due after 24 h"
make_pin "$work/pin" $((25 * 3600)) >/dev/null
bash "$script" due "$work/pin" 24 || fail "a pin verified 25 h ago is not due"
rm "$work/pin/pin.txt"
bash "$script" due "$work/pin" 24 || fail "a pin with no pin.txt is not due"
bash "$script" due "$work/nonexistent" 24 || fail "a missing pin is not due"

# check: the fake ./dev takes the candidate folder from DEV_DOCKER_ARGS, plants a database there unless FAKE_DEV=nodb,
# and exits with FAKE_DEV_RC.
mkdir "$work/tree"
cat >"$work/tree/dev" <<'EOF'
#!/usr/bin/env bash
candidate=${DEV_DOCKER_ARGS#-v }
candidate=${candidate%%:*}
[[ -z ${FAKE_DEV_LOG:-} ]] || echo run >>"$FAKE_DEV_LOG"
[[ -z ${FAKE_DEV_OUT:-} ]] || echo "$FAKE_DEV_OUT"
if [[ ${FAKE_DEV:-} != nodb ]]; then
    git init -q "$candidate/advisory-db-new"
    git -C "$candidate/advisory-db-new" commit -q --allow-empty -m "newer advisory"
fi
exit "${FAKE_DEV_RC:-0}"
EOF
chmod +x "$work/tree/dev"
expect_check() { # <name> <exit code>
    local code=0
    bash "$script" check "$work/pin" "$work/tree" >"$work/out" 2>&1 || code=$?
    [[ $code -eq $2 ]] || fail "$1: exit $code, want $2: $(cat "$work/out")"
}
pin_state() { cat "$work/pin/pin.txt"; }

old=$(make_pin "$work/pin" $((3 * day)))
before=$(pin_state)
FAKE_DEV_RC=1 FAKE_DEV_OUT='error[vulnerability]: ID: RUSTSEC-2099-0007 and RUSTSEC-2099-0003, RUSTSEC-2099-0007 again' expect_check "a red advisory check" 1
[[ $(pin_state) == "$before" ]] || fail "a red check changed the pin"
red=$(<"$work/pin.red")
[[ $red == *'since='[0-9]*Z* && $red == *"candidate=$(git -C "$work/pin.candidate/advisory-db-new" rev-parse HEAD)"* && $red == *'detail=advisories RUSTSEC-2099-0003 RUSTSEC-2099-0007' ]] || fail "a red check writes no usable pin.red: $red"
since=$(sed -n 's/^since=//p' "$work/pin.red")
sed -i 's/^since=.*/since=2020-01-01T00:00:00Z/' "$work/pin.red"
FAKE_DEV_RC=1 FAKE_DEV_OUT='nothing with an id' expect_check "a second red check" 1
grep -qx 'since=2020-01-01T00:00:00Z' "$work/pin.red" || fail "a second red check moves the first red time: $(cat "$work/pin.red")"
grep -q '^detail=no advisory id, the end of the output: .*nothing with an id' "$work/pin.red" || fail "a red check without an id keeps no end of the output: $(cat "$work/pin.red")"
[[ ! -e $work/pin.check.log ]] || fail "a red check leaves its log"
[[ -n $since ]] || fail "the first red time is empty"
FAKE_DEV=nodb expect_check "a fetch that leaves no database" 2
[[ $(pin_state) == "$before" ]] || fail "a fetch without a database changed the pin"
expect_check "a green check" 0
[[ ! -e $work/pin.red && ! -e $work/pin.check.log ]] || fail "a green check leaves the red marker or the log"
new=$(git -C "$work/pin/advisory-db-new" rev-parse HEAD)
[[ $new != "$old" && $(pin_state) == commit=$new* ]] || fail "a green check did not record the new commit: $(pin_state)"
[[ ! -e $work/pin/advisory-db-test && ! -e $work/pin.candidate && ! -e $work/pin.old ]] || fail "a green check leaves the old database or its scratch folders"
verified=$(sed -n 's/^verified=//p' "$work/pin/pin.txt")
[[ $(($(date -u +%s) - verified)) -le 60 ]] || fail "a green check did not renew the verification time"
expect_use "the renewed pin" 0

# A candidate whose commit is older than the pinned one is a roll back: refused, the pin stays, the red marker names it.
make_pin "$work/pin" 3600 "$(($(date -u +%s) + day)) +0000" >/dev/null
before=$(pin_state)
expect_check "a candidate older than the pin" 2
[[ $(pin_state) == "$before" ]] || fail "a roll back changed the pin"
grep -q 'does not roll back' "$work/pin.red" || fail "a roll back writes no red marker: $(cat "$work/pin.red" 2>&1)"

# ensure: the refresh that a gate run starts when the pin is due, over a local repository standing in for the forge (branch `ms` holds the fake ./dev).
forge=$work/forge.git
git init -q --bare "$forge"
git init -q "$work/seed"
cp "$work/tree/dev" "$work/seed/dev"
git -C "$work/seed" add dev
git -C "$work/seed" commit -q -m fake
git -C "$work/seed" push -q "$forge" HEAD:refs/heads/ms
git init -q "$work/main"
mkdir "$work/wt"
ensure_env=(CI_TOKEN=unused CI_SERVER="$work" CI_REPO=forge.git CI_WT_ROOT="$work/wt" CI_MAIN_REPO="$work/main" ADVISORY_BRANCH=ms FAKE_DEV_LOG="$work/dev.log")
expect_ensure() { # <name> [NAME=value]...: `ensure` always ends 0
    local code=0 name=$1
    shift
    env "${ensure_env[@]}" "$@" bash "$script" ensure "$work/pin" >"$work/out" 2>&1 || code=$?
    [[ $code -eq 0 ]] || fail "$name: ensure exits $code: $(cat "$work/out")"
}
make_pin "$work/pin" 3600 >/dev/null
before=$(pin_state)
: >"$work/dev.log"
expect_ensure "a pin verified 1 h ago"
[[ ! -s $work/dev.log && $(pin_state) == "$before" ]] || fail "ensure refreshes a pin that is not due"
make_pin "$work/pin" $((30 * 3600)) >/dev/null
expect_ensure "a pin verified 30 h ago"
[[ -s $work/dev.log && $(pin_state) == commit=$(git -C "$work/pin/advisory-db-new" rev-parse HEAD)* ]] || fail "ensure does not refresh a due pin: $(cat "$work/out")"
[[ $(($(date -u +%s) - $(sed -n 's/^verified=//p' "$work/pin/pin.txt"))) -le 60 ]] || fail "ensure did not renew the verification time"
make_pin "$work/pin" $((30 * 3600)) >/dev/null
before=$(pin_state)
expect_ensure "a due pin and a red refresh" FAKE_DEV_RC=1 FAKE_DEV_OUT="RUSTSEC-2099-0009"
[[ $(pin_state) == "$before" ]] || fail "a red refresh changed the pin"
grep -q 'detail=advisories RUSTSEC-2099-0009' "$work/pin.red" || fail "a red refresh from ensure writes no marker: $(cat "$work/pin.red" 2>&1)"
expect_use "the old pin after a red refresh" 0
grep -q '^ADVISORY-REFRESH RED since .*RUSTSEC-2099-0009' "$work/out" || fail "use does not print the red refresh: $(cat "$work/out")"
rm -rf "$work/pin" "$work/pin.red"
expect_ensure "a missing pin"
[[ -f $work/pin/pin.txt ]] || fail "ensure makes no first pin: $(cat "$work/out")"
make_pin "$work/pin" $((30 * 3600)) >/dev/null
before=$(pin_state)
expect_ensure "a due pin and an unreachable forge" CI_SERVER="$work/nowhere"
[[ $(pin_state) == "$before" ]] || fail "a failed fetch changed the pin"
grep -q 'stays as it was' "$work/out" || fail "ensure does not say that the pin stays: $(cat "$work/out")"

# The script that runs in the container: a fake `cargo` logs its calls and fails the `check` whose arguments contain
# FAKE_RED. Every workspace (product, guards, keylint, fuzz) is checked, red or not, and one red fails the script.
eval "$(sed -n "/^check_script='/,/^exit \$rc'\$/p" "$script")"
[[ -n ${check_script:-} ]] || fail "the check script is not found in $script"
mkdir "$work/bin"
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_CARGO_LOG"
[[ $* == *" check "* && -n ${FAKE_RED:-} && $* == *"$FAKE_RED"* ]] && exit 1
exit 0
EOF
chmod +x "$work/bin/cargo"
container_script() { PATH=$work/bin:$PATH FAKE_CARGO_LOG=$work/cargo.log bash -c "$check_script" >/dev/null 2>&1; }
checks_run() { grep -c ' check ' "$work/cargo.log" || true; }
: >"$work/cargo.log"
container_script || fail "the container script is red over four green workspaces"
[[ $(checks_run) -eq 4 ]] || fail "the container script does not check four workspaces: $(cat "$work/cargo.log")"
for red in "deny --locked --offline check" "tools/guards/Cargo.toml" "tools/guards/keylint/Cargo.toml" "fuzz/Cargo.toml"; do
    : >"$work/cargo.log"
    ! FAKE_RED=$red container_script || fail "the container script is green with the check '$red' red"
    [[ $(checks_run) -eq 4 ]] || fail "a red '$red' stops the other checks"
done
echo "advisory-db-selftest: passed"
