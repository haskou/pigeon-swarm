#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/mutants-scope.sh and of its wiring in the justfile (docs/dev.md, "Group-run mutants"). Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Run: bash tools/dev/mutants-scope-selftest.sh   (needs bash, git, python3 and grep)
#
# Part 1, the classes (one case each; fixtures are built here, the real files only where named; every failure message starts with its class):
#   ms1 the card base; ms2 the changed `.rs` files (a file named only in .git/info/exclude counts, an ignored or non-`.rs` one does not); ms3 the members and the packages of a diff (a sibling folder with the same prefix and the desktop client are no scope);
#   ms4 the config grammar of tools/dev/mutants.toml (the real file passes, every other shape is refused); ms5 the join of the passes (a mutant is red only when no pass killed it by the kill rule, an unviable one is no row,
#   no outcome, unreadable folders, passes of other mutants and a first pass, or all its parts together, with other names than the list are status 2; a later pass holds the survivors of the first, `MS_SURVIVORS=1`); ms6 the daemon filter; ms7 the count of `mutants::skip` lines of a diff;
#   ms8 the filterset of the node-driving tests; ms9 the overrides that order a pass (a real nextest run shows the order, `case_node_priority_order`); ms10 the test modules and ms14 the changed integration tests of a diff;
#   ms11 the mutants whose build a signal ended (`ms_signal_deaths`); ms12 the test mount (`ms_tmp_mount_check`); ms13 the OOM-kill counter (`ms_oom_kills`); ms15 the parts of a long scope (`ms_parts`).
# Part 2, the negative controls: each rule is broken in a copy of the library (a planted bug) and the cases must turn red with the failure text that the plant names.
# Part 3, the wiring: the live text of the justfile (never a comment line) computes the scopes, passes the config and the mutated package as the only test package, runs no filter of a card, has no flag or word that would
# mark a row killed by inspection or set a timeout, runs the passes of a daemon card on one diff, drops no package quietly, passes the node-test priority override to every pass, never names `iterate` outside the recipe
# `mutants`, runs the scopes beside each other only in their own build directory and stops the later scopes after a stage that ends red with no verdict; each needle is dropped in turn.
# Part 4, the names of the compile-fail tests (`compile_fail_problems`), and the recipe `mutants` run with stubbed tools: what the pass hands to cargo-mutants and what the status, the test mount, the OOM-kill counter and the options (`iterate`, `survivors`) decide; each rule is broken in turn.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/mutants-scope-selftest.XXXXXX")" && pwd -P)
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

# A fixture repository: a base commit with src files, then a working tree that differs from it in every way ms2 names.
export GIT_AUTHOR_NAME=selftest GIT_AUTHOR_EMAIL=selftest@example.invalid GIT_COMMITTER_NAME=selftest GIT_COMMITTER_EMAIL=selftest@example.invalid
repo=$work/repo
mkdir -p "$repo/crates/core/src" "$repo/crates/store/src" "$repo/docs"
git -C "$repo" init -q -b topic/one
printf 'ignored.rs\n' >"$repo/.gitignore"
for file in crates/core/src/lib.rs crates/core/src/gone.rs crates/store/src/lib.rs crates/store/src/same.rs; do printf 'fn f() {}\n' >"$repo/$file"; done
printf 'text\n' >"$repo/docs/a.md"
git -C "$repo" add -A && git -C "$repo" commit -q -m base
base=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" config branch.topic/one.pigeonBase "$base"
printf 'fn g() {}\n' >>"$repo/crates/core/src/lib.rs"             # tracked change
git -C "$repo" rm -q crates/core/src/gone.rs                       # deletion (staged)
printf 'fn h() {}\n' >"$repo/crates/store/src/new.rs"              # untracked
printf 'fn i() {}\n' >"$repo/crates/store/src/ignored.rs"          # ignored by .gitignore (a bare name: any folder)
printf 'new\n' >>"$repo/docs/a.md"                                 # not .rs
printf 'only-in-info-exclude.rs\n' >>"$repo/.git/info/exclude"
printf 'fn j() {}\n' >"$repo/crates/store/src/only-in-info-exclude.rs"

# A second repository whose base is not an ancestor of HEAD (an unrelated root commit), and one with no base at all.
other=$work/other
git -C "$work" init -q -b topic/two other
printf 'x\n' >"$other/a.rs" && git -C "$other" add -A && git -C "$other" commit -q -m one
git -C "$other" config branch.topic/two.pigeonBase "$base"
nobase=$work/nobase
git -C "$work" init -q -b topic/three nobase
printf 'x\n' >"$nobase/a.rs" && git -C "$nobase" add -A && git -C "$nobase" commit -q -m one
nohex=$work/nohex
git -C "$work" init -q -b topic/four nohex
printf 'x\n' >"$nohex/a.rs" && git -C "$nohex" add -A && git -C "$nohex" commit -q -m one
git -C "$nohex" config branch.topic/four.pigeonBase "$(git -C "$nohex" rev-parse HEAD | tr 'a-f' 'A-F')"
detached=$work/detached
git clone -q "$repo" "$detached" 2>/dev/null
git -C "$detached" checkout -q --detach
git -C "$detached" config branch.topic/one.pigeonBase "$base"

members=$work/members
printf '%s\n' 'pigeon-core crates/core' 'pigeon-store crates/store' 'pigeon-store-extra crates/store-extra' 'pigeon-client apps/client' >"$members"

# in_repo <dir> <lib> <function> [args...]: the function of the library in that repository; stdout, status in $work/status.
in_repo() {
    local dir=$1 lib=$2; shift 2
    local out status=0
    out=$(cd "$dir" && bash -c 'source "$1"; shift; "$@"' _ "$lib" "$@" 2>"$work/err") || status=$?
    echo "$status" >"$work/status"
    printf '%s' "$out"
}
# in_repo_text: like in_repo for a NUL separated output, which becomes a space separated one inside the subshell (a variable cannot hold a NUL).
in_repo_text() {
    local dir=$1 lib=$2; shift 2
    local out status=0
    out=$(cd "$dir" && bash -c 'source "$1"; shift; "$@" | tr "\0" " "; exit "${PIPESTATUS[0]}"' _ "$lib" "$@" 2>"$work/err") || status=$?
    echo "$status" >"$work/status"
    printf '%s' "$out"
}
status_is() { [[ $(<"$work/status") -eq $1 ]]; }
# expect <got> <want> <what>
expect() { [[ $1 == "$2" ]] || { echo "$3: got '$1', want '$2' (status $(<"$work/status"): $(<"$work/err"))"; return 1; }; }
# expect_status <want status> <got> <want> <what>: the output and the status together, one message that names both
expect_status() {
    if [[ $2 == "$3" ]] && status_is "$1"; then return 0; fi
    echo "$4: got '$2' with status $(<"$work/status"), want '$3' with status $1 ($(<"$work/err"))"
    return 1
}
# refused_empty <got> <status> <message part> <what>: nothing was printed, and the refusal has that status and says that part
refused_empty() {
    if [[ -n $1 ]]; then echo "$4: '$1' was printed for a refused input"; return 1; fi
    refused_with "$2" "$3" "$4"
}
refused_with() { # <status> <message part> <what>
    if status_is "$1" && grep -qF -- "$2" "$work/err"; then return 0; fi
    echo "$3: want status $1 and '$2', got status $(<"$work/status"): $(<"$work/err")"
    return 1
}

cfg() { printf '%b' "$1" >"$work/cfg.toml"; }
# cfg_ok / cfg_bad <lib> <content> [message]: the config check on a fixture file
cfg_ok() {
    cfg "$2"
    local out; out=$(in_repo "$work" "$1" ms_config_check "$work/cfg.toml")
    status_is 0 || { echo "ms4 config that must pass is refused: $(printf '%q' "$2"): $(<"$work/err")"; return 1; }
}
cfg_bad() {
    cfg "$2"
    local out; out=$(in_repo "$work" "$1" ms_config_check "$work/cfg.toml")
    status_is 1 || { echo "ms4 config that must be refused passes: $(printf '%q' "$2")"; return 1; }
    [[ -z ${3:-} ]] || grep -qF -- "$3" "$work/err" || { echo "ms4 the refusal of $(printf '%q' "$2") does not say '$3': $(<"$work/err")"; return 1; }
}
scope_of() { # <lib> <NUL-separated paths as printf %b text>: the packages
    printf '%b' "$2" | (cd "$work" && bash -c 'source "$1"; ms_scope_packages "$2"' _ "$1" "$members") | tr '\n' ' '
}
evidence() { printf '%b' "$1" >"$work/evidence.txt"; }
# write_tmp_fakes <bin folder>: a `findmnt` and a `stat` that describe $STUB_TMPFS_DIR as the test mount of ./dev (a tmpfs of root, mode 1777) unless STUB_NO_MOUNT,
# STUB_FSTYPE, STUB_TMPFS_OWNER or STUB_TMPFS_MODE says otherwise; every other `stat` call is the real one (this self-test cannot make a folder of root).
write_tmp_fakes() {
    mkdir -p "$1"
    cat >"$1/findmnt" <<'EOF'
#!/usr/bin/env bash
for last; do :; done
[[ -z ${STUB_NO_MOUNT:-} && $last == "${STUB_TMPFS_DIR:-}" ]] || exit 1
echo "${STUB_FSTYPE:-tmpfs}"
EOF
    cat >"$1/stat" <<'EOF'
#!/usr/bin/env bash
for last; do :; done
if [[ $last == "${STUB_TMPFS_DIR:-}" ]]; then echo "${STUB_TMPFS_OWNER:-0} ${STUB_TMPFS_MODE:-1777}"; exit 0; fi
exec /usr/bin/stat "$@"
EOF
    chmod +x "$1/findmnt" "$1/stat"
}

# cases <lib>: every case of part 1; prints one line per red case and returns their number. The two slow cases run for the real library and for the plants of their own rules only.
cases() {
    local lib=$1 red=0 got
    run() { local out; if ! out=$("$@"); then echo "$out"; red=$((red + 1)); fi; }
    ours() { [[ $lib != "$work"/plant-* || $lib == "$work"/plant-$1-* ]]; } # <pattern of plant names>

    # ms1: the base.
    run case_base_ok "$lib"
    run case_base_refused "$lib" "$nobase" 2 "is not set"
    run case_base_refused "$lib" "$nohex" 2 "40 or 64 lowercase hex"
    run case_base_refused "$lib" "$other" 2 "not an ancestor"
    run case_base_refused "$lib" "$detached" 2 "detached"

    # ms2: the changed .rs files.
    run case_changed "$lib"

    # ms3: members and packages.
    run case_members "$lib"
    run case_scope "$lib"

    # ms4: the config grammar.
    local top=$'# header\n'
    local reason='    # reason: no test can tell it apart (card PS-1)\n'
    run cfg_ok "$lib" "${top}exclude_re = []\n"
    run cfg_ok "$lib" "${top}exclude_re = [\n${reason}    'src/a.rs:1:2: replace f with 0',\n]\n"
    run cfg_ok "$lib" "${top}exclude_re = [\n${reason}    'one',\n    # more words about it\n    # reason: another one (card PS-22)\n    'two',\n]\n"
    run cfg_ok "$lib" "${top}\nexclude_re = []\n"
    run cfg_ok "$lib" "$(<"$root/tools/dev/mutants.toml")"$'\n'
    run cfg_bad "$lib" "${top}examine_re = ['x']\nexclude_re = []\n" "not a row of the grammar"
    run cfg_bad "$lib" "${top}exclude_globs = []\nexclude_re = []\n" "not a row of the grammar"
    run cfg_bad "$lib" "${top}timeout_multiplier = 5.0\nexclude_re = []\n" "not a row of the grammar"
    run cfg_bad "$lib" "${top}exclude_re = [\n    'x',\n]\n" "no comment line"
    run cfg_bad "$lib" "${top}exclude_re = [\n    # reason: why it is fine\n    'x',\n]\n" "no comment line"
    run cfg_bad "$lib" "${top}exclude_re = [\n    # reason: (card PS-1)\n    'x',\n]\n" "no comment line"
    run cfg_bad "$lib" "${top}exclude_re = [\n    # because (card PS-1)\n    'x',\n]\n" "no comment line"
    run cfg_bad "$lib" "${top}exclude_re = [\n    # reason: why (card 1)\n    'x',\n]\n" "no comment line"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}    'one',\n    'two',\n]\n" "no comment line"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}    \"x\",\n]\n" "not a row of the exclude_re array"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}    'x', # why\n]\n" "not a row of the exclude_re array"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}    'x'\n]\n" "not a row of the exclude_re array"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}\n    'x',\n]\n" "not a row of the exclude_re array"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}    'x',\n" "not closed"
    run cfg_bad "$lib" "${top}exclude_re = [\n]\n" "empty array"
    run cfg_bad "$lib" "${top}exclude_re = []\nexclude_re = []\n" "exactly once"
    run cfg_bad "$lib" "${top}" "exactly once"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}    'x',\n]\nexclude_re = []\n" "exactly once"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}\t'x',\n]\n" "not printable"
    run cfg_bad "$lib" "${top}exclude_re = []\r\n" "not printable"
    run cfg_bad "$lib" "${top}exclude_re = [\n${reason}    'x\r',\n]\n" "not printable"
    run cfg_bad "$lib" "" "missing or empty"
    got=$(in_repo "$work" "$lib" ms_config_check "$work/absent.toml") || true
    status_is 1 || { echo "ms4 a missing config file is not refused"; red=$((red + 1)); }

    # ms5: the join of the passes; ms7: the skip count of a package diff.
    ! ours '@(join|survivors)' || run case_join "$lib"
    run case_parts "$lib"
    ! ours signal || run case_signal_deaths "$lib"
    run case_tmp_mount_check "$lib"
    run case_oom_kills "$lib"
    run case_diff_skips "$lib"
    run case_node_filter "$lib"
    run case_node_priority "$lib"
    run case_mutated_modules "$lib"
    run case_changed_tests "$lib"

    # ms6: the daemon filter.
    run case_daemon_filter "$lib"
    return "$red"
}

case_base_ok() {
    local got; got=$(in_repo "$repo" "$1" ms_base)
    expect "$got" "$base" "ms1 the base of the fixture" && status_is 0
}
case_base_refused() { # <lib> <repo> <status> <message part>
    local got; got=$(in_repo "$2" "$1" ms_base)
    [[ -z $got ]] || { echo "ms1 $(basename "$2"): a base '$got' was printed for a repository that must be refused"; return 1; }
    refused_with "$3" "$4" "ms1 $(basename "$2")"
}
case_changed() {
    local got want
    got=$(in_repo_text "$repo" "$1" ms_changed_rs "$base")
    want='crates/core/src/gone.rs crates/core/src/lib.rs crates/store/src/new.rs crates/store/src/only-in-info-exclude.rs '
    expect "$got" "$want" "ms2 the changed .rs files" || return 1
    status_is 0 || { echo "ms2: status $(<"$work/status")"; return 1; }
    # A directory that is no repository is a failure, never an empty list.
    mkdir -p "$work/notarepo"
    got=$(in_repo_text "$work/notarepo" "$1" ms_changed_rs "$base")
    ! status_is 0 || { echo "ms2: a directory with no repository reads as a list (got '$got')"; return 1; }
}
case_members() {
    local got
    got=$(in_repo_stdin "$1" ms_members /w <<<"$(printf '%s\n' 'pigeon-core v0.0.0 (/w/crates/core)' '' 'pigeon-sdk v0.1.0 (/w/crates/sdk)')")
    expect "$got" $'pigeon-core crates/core\npigeon-sdk crates/sdk' "ms3 members" || return 1
    in_repo_stdin "$1" ms_members /w >/dev/null <<<"$(printf '%s\n' 'pigeon-core v0.0.0')" || true
    refused_with 1 "no path in the cargo tree line" "ms3 a cargo tree line with no path is accepted" || return 1
    in_repo_stdin "$1" ms_members /w >/dev/null <<<"$(printf '%s\n' 'pigeon-core v0.0.0 (/elsewhere/crates/core)')" || true
    refused_with 1 "lies outside" "ms3 a member outside the root is accepted" || return 1
    in_repo_stdin "$1" ms_members /w >/dev/null <<<"$(printf '%s\n' 'pigeon-core v0.0.0 (/w2/crates/core)')" || true
    refused_with 1 "lies outside" "ms3 a member under a sibling folder of the root is accepted" || return 1
}
in_repo_stdin() { # <lib> <function> [args]: like in_repo with the stdin of the caller
    local lib=$1 out status=0; shift
    out=$(bash -c 'source "$1"; shift; "$@"' _ "$lib" "$@" 2>"$work/err") || status=$?
    echo "$status" >"$work/status"
    printf '%s' "$out"
}
case_scope() {
    local lib=$1
    expect "$(scope_of "$lib" 'crates/store/src/lib.rs\0')" "pigeon-store " "ms3 a src file" || return 1
    expect "$(scope_of "$lib" 'crates/store-extra/src/a.rs\0')" "pigeon-store-extra " "ms3 a sibling folder with the same prefix is its own package" || return 1
    expect "$(scope_of "$lib" 'crates/core/tests/it/a.rs\0')" "pigeon-core " "ms3 a tests/ file counts" || return 1
    expect "$(scope_of "$lib" 'docs/x.rs\0tools/guards/src/x.rs\0crates/unlisted/src/x.rs\0')" "" "ms3 paths outside every member" || return 1
    expect "$(scope_of "$lib" 'crates/store/src/b.rs\0crates/core/src/a.rs\0crates/store/src/a.rs\0')" "pigeon-core pigeon-store " "ms3 sorted and unique" || return 1
    expect "$(scope_of "$lib" '')" "" "ms3 an empty diff" || return 1
    expect "$(scope_of "$lib" 'apps/client/src/x.rs\0crates/core/src/a b.rs\0')" "pigeon-core " "ms3 the desktop client is out of scope, a crate beside it is not (a path with a space)" || return 1
    local got; got=$(cd "$work" && bash -c 'source "$1"; ms_package_dir "$2" pigeon-store' _ "$lib" "$members")
    expect "$got" "crates/store" "ms3 the directory of a member" || return 1
    (cd "$work" && bash -c 'source "$1"; ms_package_dir "$2" pigeon-none' _ "$lib" "$members") >/dev/null 2>&1 \
        && { echo "ms3: a package that is no member has a directory"; return 1; }
    return 0
}
# mk_pass <folder> <name=Summary=log>...: <folder>/mutants.out with the `outcomes.json` and the logs that cargo-mutants writes; the log is `fail`, `none`, `timeout`
# or `failtimeout` (which FAIL and TIMEOUT lines it holds) or one of the build logs of ms11, in the section order of cargo-mutants 27.1.0 (see `logs` below).
mk_pass() {
    python3 -I - "$@" <<'PY'
import json
import os
import sys

out = os.path.join(sys.argv[1], "mutants.out")
os.makedirs(os.path.join(out, "log"), exist_ok=True)


def build_log(body, scenario="a.rs:1:1: replace f with ()", context=" fn f() {}"):
    """A mutant log in the layout of cargo-mutants 27.1.0 with `body` as the output of its build command."""
    return "\n*** %s\n\n*** mutation diff:\n--- a.rs\n+++ replace f with ()\n@@ -1 +1 @@\n%s\n\n\n*** cargo nextest run --no-run --package=x@0.0.0\n%s\n\n*** result: Failure(101)\n" % (scenario, context, body)


compile_error = "error[E0277]: the trait bound `X: Default` is not satisfied\nerror: could not compile `x` (lib) due to 1 previous error\nerror: command `cargo test --no-run` exited with code 101"
logs = {"built": "   Compiling x v0.1.0\n FAIL [   0.1s] t::a\n", "fail": " FAIL [   0.1s] t::a\n", "none": "all fine\n", "timeout": " TIMEOUT [   9.0s] t::a\n", "failtimeout": " TIMEOUT [   9.0s] t::a\n FAIL [   0.1s] t::a\n",
        "sigkill": build_log("error: could not compile `x` (lib)\n\nCaused by:\n  process did not exit successfully: `rustc` (signal: 9, SIGKILL: kill)"),
        "signum": build_log("error: could not compile `x` (lib)\n\nCaused by:\n  process did not exit successfully: `rustc` (signal: 25)"),
        "linkkill": build_log("error: linking with `cc` failed: signal: 9 (SIGKILL)"),
        "ldkill": build_log("collect2: fatal error: ld terminated with signal 9 [Killed]"),
        "cckill": build_log("gcc: fatal error: Killed signal terminated program cc1"),
        "nocode": build_log("error: command `/usr/local/bin/cargo test --no-run --message-format json-render-diagnostics` exited"),
        "icerr": build_log("error: internal compiler error: no errors encountered"), "icepanic": build_log("thread 'rustc' panicked at graph.rs:1:1:"),
        "icefp": build_log("error: found unstable fingerprints for type_of(DefId)"), "icequery": build_log("note: query stack during panic:\n#0 [mir_built]"),
        "compile": build_log(compile_error),
        "diffsig": build_log(compile_error, context=" // (signal: 9, SIGKILL: kill) ` exited\n fn f() {}"),
        "scenariosig": build_log(compile_error, scenario="a.rs:1:1: replace signal terminated program with ()"),
        "failsignal": "\n*** a.rs:1:1: replace f with ()\n\n*** mutation diff:\n--- a.rs\n\n\n*** cargo nextest run\n FAIL [   0.1s] t::a\n  child ended (signal: 9, SIGKILL: kill)\n",
        "sigbare": "process did not exit successfully (signal: 9, SIGKILL: kill)\n"}
outcomes = [{"scenario": "Baseline", "summary": "Success", "log_path": "log/baseline.log"}]
open(os.path.join(out, "log", "baseline.log"), "w").write("baseline\n")
for n, spec in enumerate(sys.argv[2:]):
    name, summary, log = spec.split("=")
    path = "log/m%d.log" % n
    open(os.path.join(out, path), "w").write(logs[log])
    outcomes.append({"scenario": {"Mutant": {"name": name}}, "summary": summary, "log_path": path})
json.dump({"outcomes": outcomes}, open(os.path.join(out, "outcomes.json"), "w"))
# the list file of the package: the name of each mutant, as `/target/mut/<package>.list`
open(os.path.join(sys.argv[1], "list.txt"), "w").write("".join(spec.split("=")[0] + "\n" for spec in sys.argv[2:]))
PY
}
# joined <lib> <folder>...: the output of ms_join over `<folder>/mutants.out` with the list file of the first folder, status in $work/status
joined() {
    local lib=$1; shift
    local folders=() folder
    for folder in "$@"; do folders+=("$folder/mutants.out"); done
    in_repo "$work" "$lib" ms_join "$1/list.txt" "${folders[@]}"
}
case_join() {
    local lib=$1 got j=$work/join; rm -rf "$j" "$(dirname "$lib")/__pycache__"
    local killed='a.rs:1:1: replace f with 0=CaughtMutant=fail' missed='b.rs:2:2: replace g with 1=MissedMutant=none'
    # One pass: a kill is a caught row that the shared kill rule accepts; everything else is red.
    mk_pass "$j/a/default" "$killed" 'u.rs:3:3: replace h with 2=Unviable=none'
    got=$(joined "$lib" "$j/a/default"); expect_status 0 "$got" "" "ms5 join: a pass of kills and an unviable mutant" || return 1
    # Importing the kill rule must leave no bytecode in the tree (a gate run checks the hash of the tree at its end).
    [[ ! -e $(dirname "$lib")/__pycache__ ]] || { echo "ms5 join: the join leaves a __pycache__ beside the library"; return 1; }
    # What each row must give for a default pass and, where there is one, a daemon pass: a mutant is red only when neither killed it. <status>|<output>|<case>|<default>|<daemon>.
    # The summary of cargo-mutants counts beside the log; an unviable mutant is no row only when every pass says so; a repeated name is two rows, in order. A daemon pass holds only the survivors, and one that lost a row kills less.
    local want text list row rows folders title first second
    while IFS='|' read -r -u 3 want text title first second; do
        rm -rf "$j/w"; folders=("$j/w/default"); IFS=, read -r -a rows <<<"$first"; mk_pass "$j/w/default" "${rows[@]}"
        [[ -z $second ]] || { folders+=("$j/w/daemon"); IFS=, read -r -a rows <<<"$second"; mk_pass "$j/w/daemon" "${rows[@]}"; }
        got=$(joined "$lib" "${folders[@]}"); expect_status "$want" "$got" "$text" "ms5 join: $title" || return 1
    done 3<<'PASSES'
1|b: default=MissedMutant|a missed mutant is red|a=CaughtMutant=fail,b=MissedMutant=none|
1|c: default=caught with no FAIL line|a caught row with no FAIL line is red|c=CaughtMutant=none|
1|d: default=caught with a TIMEOUT line|a caught row with a TIMEOUT line is red|d=CaughtMutant=failtimeout|
1|e: default=Timeout|a timed-out mutant is red|e=Timeout=timeout|
0||a mutant killed by the daemon pass only is red|b=MissedMutant=none|b=CaughtMutant=fail
0||a mutant killed by the default pass only is red|b=CaughtMutant=fail|b=MissedMutant=none
1|b: default=MissedMutant; daemon=MissedMutant|a mutant missed by both passes|b=MissedMutant=none|b=MissedMutant=none
0||a mutant unviable in every pass is a row|u=Unviable=none|u=Unviable=none
1|u: default=Unviable; daemon=MissedMutant|a missed mutant is hidden by an unviable one|u=Unviable=none|u=MissedMutant=none
1|q: default=MissedMutant|a missed row whose log holds a FAIL line is red|q=MissedMutant=fail|
1|t: default=Timeout|a Timeout row whose log holds a FAIL line is red|t=Timeout=fail|
1|b: default=MissedMutant|a repeated name is one row|b=MissedMutant=none,b=CaughtMutant=fail|
1|b: default=MissedMutant|a later pass that lost a row kills nothing|a=CaughtMutant=fail,b=MissedMutant=none|a=CaughtMutant=fail
0||a survivor killed by the daemon pass, the killed mutant with no row there|a=CaughtMutant=fail,b=MissedMutant=none|b=CaughtMutant=fail
PASSES
    # Nothing can be trusted: passes of other mutants, no mutant, a folder that is not there, no folder.
    mk_pass "$j/o/default" "$killed"; mk_pass "$j/o/daemon" "$missed"
    got=$(joined "$lib" "$j/o/default" "$j/o/daemon"); refused_empty "$got" 2 "other mutants" "ms5 join: passes of other mutants are joined" || return 1
    mk_pass "$j/p/default"
    got=$(joined "$lib" "$j/p/default"); refused_empty "$got" 2 "no mutant outcome" "ms5 join: a pass with no mutant outcome is clean" || return 1
    got=$(joined "$lib" "$j/absent/default"); refused_empty "$got" 2 "cannot join the passes" "ms5 join: a folder that is not there is clean" || return 1
    got=$(in_repo "$work" "$lib" ms_join "$j/p/default/list.txt") || true; refused_empty "$got" 2 "at least one" "ms5 join: no folder is clean" || return 1
    # The survivors of one pass for the daemon pass: names only; a kill needs a Compiling line, a caught row with none, a miss and a timeout are survivors, an unviable mutant is not.
    mk_pass "$j/v/default" 'a.rs:1:1: replace f with 0=CaughtMutant=built' 'c.rs:1:1: x=CaughtMutant=fail' "$missed" 'u.rs:3:3: replace h with 2=Unviable=none'
    got=$(MS_SURVIVORS=1 in_repo "$work" "$lib" ms_join "$j/v/default/list.txt" "$j/v/default/mutants.out") || true
    expect_status 1 "$got" $'b.rs:2:2: replace g with 1\nc.rs:1:1: x' "ms5 survivors: a caught row with no Compiling line and a missed row" || return 1
    # An unsplit pass and the parts of a split one, all together, hold exactly the names of the list, each as often as there. <status>|<output or message>|<list>|<part 0>|<part 1, or none: an unsplit pass>, + a kill, - a miss.
    while IFS='|' read -r -u 3 want text list row; do
        rm -rf "$j/w"; folders=("$j/w/default"); [[ $row == *'|none' ]] || folders=("$j/w/default.0of2" "$j/w/default.1of2")
        read -r -a rows <<<"${row%%|*}"; rows=("${rows[@]/%+/=CaughtMutant=fail}"); mk_pass "${folders[0]}" "${rows[@]/%-/=MissedMutant=none}"
        read -r -a rows <<<"${row#*|}"; rows=("${rows[@]/%+/=CaughtMutant=fail}"); [[ $row == *'|none' ]] || mk_pass "${folders[1]}" "${rows[@]/%-/=MissedMutant=none}"
        echo "${list// /$'\n'}" >"${folders[0]}/list.txt"; got=$(joined "$lib" "${folders[@]}")
        if [[ $want -eq 2 ]]; then refused_empty "$got" 2 "$text" "ms5 parts: $list|$row"; else expect_status "$want" "$got" "$text" "ms5 parts: $list|$row"; fi || return 1
    done 3<<'PARTS'
0||p q r|p+ q+|r+
1|r: default=MissedMutant|p q r|p+ q+|r-
1|q: default=MissedMutant|p q q|p+ q+|q-
2|: lost: r|p q r|p+ q+|none
2|: lost: r|p q r s|p+ q+|s+
2|: doubled or foreign: p|p q r|p+ q+|p+ q+ r+
2|: doubled or foreign: x|p q|p+ q+|x+
2|: lost: r; doubled or foreign: q|p q r|p+ q+|q+
2|: lost: q|p q q|p+|q+
2|: lost: s; lost: t; lost: u; lost: v; lost: w'|p s t u v w y|p+|none
PARTS
}
case_parts() {
    local lib=$1 got="" name
    for name in 0 200 201 400 401 900; do got+="$(in_repo "$work" "$lib" ms_parts pigeon-sdk $name) "; done
    expect "$got" "1 1 2 2 3 3 " "ms15 the parts of 0, 200, 201, 400, 401 and 900 mutants" || return 1
    for name in pigeon-cli pigeon-crypto pigeon-crypto-primitives pigeon-node; do expect "$(in_repo "$work" "$lib" ms_parts $name 900)" 1 "ms15 $name is split" || return 1; done
    got=$(in_repo "$work" "$lib" ms_parts pigeon-sdk ''); refused_empty "$got" 1 "no number of mutants" "ms15 a scope with no count"
}
case_signal_deaths() {
    local lib=$1 got j=$work/signal; rm -rf "$j" "$(dirname "$lib")/__pycache__"
    # Every signal text of an Unviable row is listed with its log: cargo's named and unnamed form, the linker's, the two forms of the C driver, nextest's no-code form.
    mk_pass "$j/a" 'a.rs:1:1: x=Unviable=sigkill' 'b.rs:1:1: y=Unviable=linkkill' 'c.rs:1:1: z=Unviable=ldkill' 'd.rs:1:1: w=Unviable=compile'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/a/mutants.out")
    expect_status 1 "$got" $'log/m0.log\nlog/m1.log\nlog/m2.log' "ms11 signal deaths: the three signal texts of an unviable mutant" || return 1
    [[ ! -e $(dirname "$lib")/__pycache__ ]] || { echo "ms11 signal deaths: the function leaves a __pycache__ beside the library"; return 1; }
    mk_pass "$j/s1" 'a.rs:1:1: x=Unviable=signum'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/s1/mutants.out"); expect_status 1 "$got" "log/m0.log" "ms11 signal deaths: cargo's unnamed signal form" || return 1
    mk_pass "$j/s2" 'a.rs:1:1: x=Unviable=cckill'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/s2/mutants.out"); expect_status 1 "$got" "log/m0.log" "ms11 signal deaths: the C driver's killed cc1" || return 1
    mk_pass "$j/s3" 'a.rs:1:1: x=Unviable=nocode'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/s3/mutants.out"); expect_status 1 "$got" "log/m0.log" "ms11 signal deaths: a killed inner cargo prints no exit code" || return 1
    mk_pass "$j/b" 'a.rs:1:1: x=Unviable=compile' 'b.rs:1:1: y=CaughtMutant=fail'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/b/mutants.out"); expect_status 0 "$got" "" "ms11 signal deaths: a compile error and a kill" || return 1
    # Only an Unviable row counts, and neither the mutation diff nor the scenario line (both quote source text) is build output.
    mk_pass "$j/c" 'a.rs:1:1: x=CaughtMutant=failsignal' 'b.rs:1:1: y=MissedMutant=failsignal'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/c/mutants.out"); expect_status 0 "$got" "" "ms11 signal deaths: a caught row with a signal text in its test output" || return 1
    mk_pass "$j/d" 'a.rs:1:1: x=Unviable=diffsig'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/d/mutants.out"); expect_status 0 "$got" "" "ms11 signal deaths: a signal text in the mutation diff only" || return 1
    mk_pass "$j/d2" 'a.rs:1:1: x=Unviable=scenariosig'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/d2/mutants.out"); expect_status 0 "$got" "" "ms11 signal deaths: a signal text in the scenario line only" || return 1
    mk_pass "$j/i" 'a.rs:1:1: x=Unviable=icerr' 'b.rs:1:1: y=Unviable=icepanic' 'c.rs:1:1: z=Unviable=icefp' 'd.rs:1:1: w=Unviable=icequery' 'e.rs:1:1: v=CaughtMutant=fail'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/i/mutants.out"); expect_status 1 "$got" $'log/m0.log\nlog/m1.log\nlog/m2.log\nlog/m3.log' "ms11 signal deaths: the four texts of a compiler crash in an unviable mutant" || return 1
    mk_pass "$j/e" 'a.rs:1:1: x=Unviable=sigbare'
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/e/mutants.out"); expect_status 1 "$got" "log/m0.log" "ms11 signal deaths: a log with no mutation diff section is searched whole" || return 1
    got=$(in_repo "$work" "$lib" ms_signal_deaths "$j/absent/mutants.out") || true; refused_empty "$got" 2 "cannot read the outcomes" "ms11 signal deaths: a folder that is not there" || return 1
    got=$(in_repo "$work" "$lib" ms_signal_deaths) || true; refused_empty "$got" 2 "needs one mutants.out folder" "ms11 signal deaths: no folder" || return 1
}
case_tmp_mount_check() {
    local lib=$1 got fakes=$work/tmp-fakes tmpfs=$work/fake-tmpfs
    write_tmp_fakes "$fakes"; mkdir -p "$tmpfs"; ln -sfn "$tmpfs" "$work/fake-tmpfs-link"
    check() { # <folder> [NAME=value]...: the function with the fakes in front of the real tools
        local folder=$1 assignment; shift
        # shellcheck disable=SC2030 # the PATH with the fakes is for this one call; the later reads of PATH are the real one
        (export PATH="$fakes:$PATH" STUB_TMPFS_DIR="$folder"; for assignment in "$@"; do export "${assignment?}"; done; in_repo "$work" "$lib" ms_tmp_mount_check "$folder")
    }
    got=$(check "$tmpfs"); expect_status 0 "$got" "" "ms12 test mount: a tmpfs of root with mode 1777 passes" || return 1
    got=$(check "$tmpfs" STUB_NO_MOUNT=1) || true; refused_empty "$got" 1 "is not a mount point" "ms12 test mount: a folder that is no mount point" || return 1
    got=$(check "$tmpfs" STUB_FSTYPE=ext4) || true; refused_empty "$got" 1 "not a tmpfs" "ms12 test mount: another file system" || return 1
    for bad in STUB_TMPFS_OWNER=1000 STUB_TMPFS_MODE=755 STUB_TMPFS_MODE=777 STUB_TMPFS_MODE=1755; do
        got=$(check "$tmpfs" "$bad") || true; refused_empty "$got" 1 "want root 1777" "ms12 test mount: $bad" || return 1
    done
    got=$(check "$work/fake-tmpfs-link") || true; refused_empty "$got" 1 "empty or a symlink" "ms12 test mount: a symlink to the mount" || return 1
    got=$(check "") || true; refused_empty "$got" 1 "empty or a symlink" "ms12 test mount: no folder" || return 1
}
case_oom_kills() {
    local lib=$1 got f=$work/memory.events
    printf '%s\n' 'oom 0' 'x_oom_kill 5' 'oom_kill 7' 'oom_group_kill 3' >"$f"
    got=$(in_repo "$work" "$lib" ms_oom_kills "$f"); expect_status 0 "$got" 7 "ms13 oom kills: the counter of the line oom_kill only" || return 1
    printf '%s\n' 'oom 0' 'oom_group_kill 3' >"$f"
    got=$(in_repo "$work" "$lib" ms_oom_kills "$f"); refused_empty "$got" 1 "no oom_kill counter" "ms13 oom kills: a file with no counter" || return 1
    got=$(in_repo "$work" "$lib" ms_oom_kills "$work/absent"); refused_empty "$got" 1 "no oom_kill counter" "ms13 oom kills: a file that is not there" || return 1
}
case_diff_skips() {
    local lib=$1 got
    printf '%s\n' 'diff --git a/x.rs b/x.rs' '--- a/x.rs' '+++ b/x.rs' '@@ -1,3 +1,4 @@' ' #[mutants::skip]' '-#[mutants::skip]' '+fn a() {}' >"$work/skips.diff"
    got=$(in_repo "$work" "$lib" ms_diff_skips "$work/skips.diff"); expect_status 0 "$got" "0" "ms7 context and removed lines are no added skip" || return 1
    printf '%s\n' '+#[cfg_attr(any(), mutants::skip)]' '+    #[mutants::skip] // two' '+#[cfg_attr(any(), mutants :: skip)]' '+fn b() {}' >>"$work/skips.diff"
    got=$(in_repo "$work" "$lib" ms_diff_skips "$work/skips.diff"); expect_status 0 "$got" "3" "ms7 three added skip lines, one spelled with spaces" || return 1
    got=$(in_repo "$work" "$lib" ms_diff_skips "$work/absent.diff") || true
    refused_empty "$got" 2 "is not a diff file" "ms7 a missing diff file is read as 0 skips" || return 1
    # A grep that fails on a readable file (a status above 1) is no "0 skips": a fake grep stands in for it.
    mkdir -p "$work/fakebin"; printf '#!/bin/sh\nexit 2\n' >"$work/fakebin/grep"; chmod +x "$work/fakebin/grep"
    # shellcheck disable=SC2030,SC2031 # the fake grep is for this one call; part 4 reads the real PATH again
    got=$(export PATH="$work/fakebin:$PATH"; in_repo "$work" "$lib" ms_diff_skips "$work/skips.diff") || true
    refused_empty "$got" 2 "grep failed" "ms7 a grep error is read as 0 skips" || return 1
}
case_node_filter() {
    local lib=$1 got file=$work/node-tests.txt
    printf '%s\n' '# comment' '' '  binary_id(=a::b) & test(/^c::/)' '   | binary_id(=a::d)' '# more' '| test(=e)  ' >"$file"
    got=$(in_repo "$work" "$lib" ms_node_filter "$file")
    expect_status 0 "$got" 'binary_id(=a::b) & test(/^c::/) | binary_id(=a::d) | test(=e)  ' "ms8 the lines of the set are joined, the comments dropped" || return 1
    got=$(in_repo "$root" "$lib" ms_node_filter "$root/tools/dev/mutants-node-tests.txt")
    status_is 0 && [[ $got == *'binary_id(=pigeon-libp2p-client::node_wire)'* || $got == *'binary_id(=pigeon-libp2p-client::f06_link_device)'* ]] && [[ $got != *'#'* && $got != *$'\n'* ]] \
        || { echo "ms8 the real set is refused or holds no node-driving binary (status $(<"$work/status")): $(<"$work/err")"; return 1; }
    printf '%s\n' '# only a comment' '' >"$file"
    got=$(in_repo "$work" "$lib" ms_node_filter "$file") || true
    refused_empty "$got" 1 "holds no expression" "ms8 a set with no expression is accepted" || return 1
    # shellcheck disable=SC2016 # the text is the plant, nothing expands
    printf '%s\n' 'test(=a) | $(echo x)' >"$file"
    got=$(in_repo "$work" "$lib" ms_node_filter "$file") || true
    refused_empty "$got" 1 "command substitution" "ms8 a command substitution in the set is accepted" || return 1
    # shellcheck disable=SC2016 # the text is the plant, nothing expands
    printf '%s\n' 'test(=a) | `echo x`' >"$file"
    got=$(in_repo "$work" "$lib" ms_node_filter "$file") || true
    refused_empty "$got" 1 "command substitution" "ms8 a backtick in the set is accepted" || return 1
    got=$(in_repo "$work" "$lib" ms_node_filter "$work/absent-set.txt") || true
    refused_empty "$got" 1 "is not a file" "ms8 a missing set file is accepted" || return 1
}
# tiers <dir> <lib> <arguments of ms_node_priority>...: the printed overrides on one line, `<priority> <filter>` in their order, joined with `;` (an override with
# another key or another layout is left as it is, so the compare fails). The real nextest run of `case_node_priority_order` proves that the text is a valid file.
tiers() {
    local dir=$1 lib=$2; shift 2
    in_repo "$dir" "$lib" ms_node_priority "$@" | sed "N;N;s/^\[\[profile\.default\.overrides\]\]\nfilter = '\(.*\)'\npriority = \(.*\)$/\2 \1/" | paste -sd';'
}
case_node_priority() {
    local lib=$1 got file=$work/node-priority-tests.txt want modules='test(/^a::/) | test(/^b::c::/)' set='binary_id(=a::b) & test(/^c::/) | test(=e)'
    printf '%s\n' '# comment' '' 'binary_id(=a::b) & test(/^c::/)' '| test(=e)' >"$file"
    mkdir -p "$work/heavy/.config"
    printf '[[profile.default.overrides]]\nfilter = "%s"\ntest-group = "%s"\n' 'test(h1)' argon2-heavy 'test(other)' small 'test(h2)' nested-cargo >"$work/heavy/.config/nextest.toml"
    # The first match wins: the node set, then the heavy tests (a heavy test of a changed module stays late), then the tests directly in a changed module, those below it, the changed integration tests.
    want="-100 $set;-50 (test(h1)) | (test(h2));100 package(=pigeon-x) & (test(/^a::(tests::)?[^:]+\$/) | test(/^b::c::(tests::)?[^:]+\$/));95 package(=pigeon-x) & ($modules);90 package(=pigeon-x) & (binary(=it))"
    got=$(tiers "$work/heavy" "$lib" "$file" pigeon-x "$modules" 'binary(=it)')
    expect_status 0 "$got" "$want" "ms9 the five tiers" || return 1
    got=$(tiers "$work" "$lib" "$file" pigeon-x)
    expect_status 0 "$got" "-100 $set" "ms9 a diff with no module and no changed test" || return 1
    # The real files: the node set is the one that `ms_node_filter` reads, and the heavy tier holds a binary of each heavy group.
    want=$(in_repo "$root" "$lib" ms_node_filter "$root/tools/dev/mutants-node-tests.txt")
    got=$(tiers "$root" "$lib" "$root/tools/dev/mutants-node-tests.txt" pigeon-crypto)
    [[ $got == "-100 $want;-50 ("* && ${got##*;-50 } == *'binary(secret_types_ui)'* && ${got##*;-50 } == *'binary(os_keychain_daemon)'* ]] || { echo "ms9 the overrides of the real files are not the node set and the heavy tests: $got"; return 1; }
    printf '%s\n' "test(=a'b)" >"$file"
    got=$(in_repo "$work" "$lib" ms_node_priority "$file" pigeon-x) || true
    refused_empty "$got" 1 "single quote" "ms9 a single quote in the set is accepted" || return 1
    printf '%s\n' '# only a comment' >"$file"
    got=$(in_repo "$work" "$lib" ms_node_priority "$file" pigeon-x) || true
    refused_empty "$got" 1 "holds no expression" "ms9 a set with no expression gets an override" || return 1
    got=$(in_repo "$work" "$lib" ms_node_priority "$work/absent-set.txt" pigeon-x) || true
    refused_empty "$got" 1 "is not a file" "ms9 a missing set file gets an override" || return 1
    # The package is a plain name: none, an empty one, a filterset operator and a quote are refused and print nothing.
    printf '%s\n' 'test(=e)' >"$file"
    for name in '' 'a)|all(' "a'b" 'a b'; do
        got=$(in_repo "$work" "$lib" ms_node_priority "$file" "$name") || true
        refused_empty "$got" 1 "not a plain package name" "ms9 the package name '$name' gets an override" || return 1
    done
    got=$(in_repo "$work" "$lib" ms_node_priority "$file") || true
    refused_empty "$got" 1 "not a plain package name" "ms9 a call with no package gets an override" || return 1
    # The modules are a list of `test(/^a::b::/)` terms of plain names: any other text is refused and prints nothing.
    for bad in 'all()' "test(/^a'b::/)" 'test(/^a::/) | all()' 'test(/^a::/)|test(/^b::/)' 'test(/^a/)' 'test(/^::/)' 'test(/^a::/) | '; do
        got=$(in_repo "$work" "$lib" ms_node_priority "$file" pigeon-x "$bad") || true
        refused_empty "$got" 1 "not a list of test(/^a::b::/) terms" "ms9 the modules '$bad' get an override" || return 1
    done
}
# case_mutated_modules <lib> (ms10): the diff names, under `crates/x`, a module file, a `mod.rs`, a nested module, a crate root, a file outside `src/`, a build script and a deleted file; only the first three count, once each, sorted.
case_mutated_modules() {
    local lib=$1 got diff=$work/modules.diff
    printf '%s\n' 'diff --git a/crates/x/src/random.rs b/crates/x/src/random.rs' '+++ b/crates/x/src/random.rs' '+++ b/crates/x/src/keys/mod.rs' \
        '+++ b/crates/x/src/keys/canary_tests.rs' '+++ b/crates/x/src/random.rs' '+++ b/crates/x/src/lib.rs' '+++ b/crates/x/src/main.rs' \
        '+++ b/crates/x/tests/it/random.rs' '+++ b/crates/x/build.rs' '+++ b/crates/x-other/src/other.rs' '+++ b/crates/x/src/notes.txt' '+++ /dev/null' >"$diff"
    got=$(in_repo "$work" "$lib" ms_mutated_modules "$diff" crates/x)
    expect_status 0 "$got" 'test(/^keys::/) | test(/^keys::canary_tests::/) | test(/^random::/)' "ms10 the modules of the changed files" || return 1
    printf '%s\n' '+++ b/crates/x/src/lib.rs' '+++ /dev/null' '+++ b/crates/x/tests/a.rs' >"$diff"
    got=$(in_repo "$work" "$lib" ms_mutated_modules "$diff" crates/x)
    expect_status 0 "$got" '' "ms10 a diff with only a crate root, a deleted file and a test file names no module" || return 1
    printf '%s\n' '+++ b/crates/x/src/a b.rs' >"$diff"
    got=$(in_repo "$work" "$lib" ms_mutated_modules "$diff" crates/x) || true
    refused_empty "$got" 1 "not a module path of plain names" "ms10 a file name with a space becomes a module" || return 1
    for dir in '' '/crates/x' 'crates/../x' 'crates/x y'; do
        got=$(in_repo "$work" "$lib" ms_mutated_modules "$diff" "$dir") || true
        refused_empty "$got" 1 "unsafe package directory" "ms10 the directory '$dir' is accepted" || return 1
    done
    got=$(in_repo "$work" "$lib" ms_mutated_modules "$work/absent.diff" crates/x) || true
    refused_empty "$got" 1 "is not a diff file" "ms10 a missing diff file names modules" || return 1
}
# case_changed_tests <lib> (ms14): the terms of the changed integration tests.
case_changed_tests() {
    local lib=$1 got diff=$work/tests.diff want='binary(=it) & test(/^a::b::/) | binary(=it) & test(/^c::/) | binary(=solo)'
    mkdir -p "$work/crates/t/tests/it" && : >"$work/crates/t/tests/it/main.rs"
    printf '+++ b/crates/t/%s\n' tests/solo.rs tests/it/c/mod.rs tests/it/a/b.rs tests/it/c/mod.rs tests/it/main.rs tests/support/mod.rs tests/ui/a-b.rs src/d.rs >"$diff"
    printf '%s\n' '+++ b/crates/t-other/tests/e.rs' '+++ b/it/e.rs' '+++ /dev/null' >>"$diff"
    got=$(in_repo "$work" "$lib" ms_changed_tests "$diff" crates/t)
    expect_status 0 "$got" "$want" "ms14 the changed integration tests" || return 1
    got=$(in_repo "$work" "$lib" ms_node_priority "$root/tools/dev/mutants-node-tests.txt" pigeon-t '' "a'b") || true
    refused_empty "$got" 1 "hold a single quote" "ms14 a quote in the changed tests is accepted" || return 1
}
# case_node_priority_order <lib>: the order itself, on a real nextest run (part 1 only: it builds one tiny package), one test thread, so the start order is the order of the
# PASS lines. The diff changes `src/zmod.rs`, `tests/it/late.rs` and `tests/solo.rs` of the package `z-mutated`. By name (the run without the overrides) its node-driving test starts first and the test
# of the child module `zmod::child` before the tests directly in `zmod`; with the file of `ms_node_priority`, passed as the recipe passes it, every test runs in the order of the tiers.
case_node_priority_order() {
    local lib=$1 dir=$work/order-workspace got modules
    mkdir -p "$dir/z-mutated/src" "$dir/z-mutated/tests/it" "$dir/.config"
    printf '[package]\nname = "z-mutated"\nversion = "0.0.0"\nedition = "2024"\n' >"$dir/z-mutated/Cargo.toml"
    printf 'mod zmod;\n#[test]\nfn a_node_test() {}\n#[test]\nfn m_root_test() {}\n' >"$dir/z-mutated/src/lib.rs"
    printf '#[test]\nfn heavy_test() {}\n#[test]\nfn z_test() {}\nmod child {\n    #[test]\n    fn a_test() {}\n}\nmod tests {\n    #[test]\n    fn b_test() {}\n}\n' >"$dir/z-mutated/src/zmod.rs"
    printf '[workspace]\nresolver = "3"\nmembers = ["z-mutated"]\n' >"$dir/Cargo.toml"
    printf '[test-groups]\nargon2-heavy = { max-threads = 1 }\n[[profile.default.overrides]]\nfilter = "test(heavy)"\ntest-group = "argon2-heavy"\n' >"$dir/.config/nextest.toml"
    printf 'mod late;\n' >"$dir/z-mutated/tests/it/main.rs"
    printf '#[test]\nfn it_test() {}\n' | tee "$dir/z-mutated/tests/it/late.rs" >"$dir/z-mutated/tests/solo.rs"
    cp "$root/rust-toolchain.toml" "$dir/rust-toolchain.toml"
    printf '%s\n' 'test(=a_node_test)' >"$work/order-node-set.txt"
    printf '%s\n' '+++ b/z-mutated/src/zmod.rs' '+++ b/z-mutated/src/lib.rs' '+++ b/z-mutated/tests/it/late.rs' '+++ b/z-mutated/tests/solo.rs' >"$work/order.diff"
    modules=$(in_repo "$work" "$lib" ms_mutated_modules "$work/order.diff" z-mutated)
    status_is 0 || { echo "ms9 the modules of the order run are refused: $(<"$work/err")"; return 1; }
    in_repo "$dir" "$lib" ms_node_priority "$work/order-node-set.txt" z-mutated "$modules" "$(in_repo "$dir" "$lib" ms_changed_tests "$work/order.diff" z-mutated)" >"$work/order-priority.toml"
    status_is 0 || { echo "ms9 the overrides of the order run are refused: $(<"$work/err")"; return 1; }
    pass_order() { # [extra nextest arguments]: the tests in the order of their PASS lines
        (cd "$dir" && CARGO_TARGET_DIR="$work/order-target" cargo nextest run --offline --test-threads 1 --no-fail-fast "$@" 2>&1) \
            | sed -nE 's/^ *PASS \[[^]]*\] \([0-9]+\/[0-9]+\) [^ ]+ +([a-z_:]+_test)$/\1/p' | tr '\n' ' '
    }
    got=$(pass_order)
    [[ $got == "a_node_test m_root_test zmod::child::a_test zmod::heavy_test zmod::tests::b_test zmod::z_test late::it_test it_test " ]] || { echo "ms9 the run without the overrides is not in the order of the names (the order run proves nothing): '$got'"; return 1; }
    got=$(pass_order --tool-config-file "pigeon-mutants:$work/order-priority.toml")
    [[ $got == "zmod::tests::b_test zmod::z_test zmod::child::a_test late::it_test it_test m_root_test zmod::heavy_test a_node_test " ]] || { echo "ms9 a pass does not run the tests of a changed module, those below it, the changed integration tests, the rest, the heavy ones and the node-driving ones in this order: '$got'"; return 1; }
}
case_daemon_filter() {
    local lib=$1 got
    # The real run.sh sits beside the library: a plant copy links the folder.
    got=$(in_repo "$root" "$lib" ms_daemon_filter)
    status_is 0 || { echo "ms6: the real daemon filter is refused: $(<"$work/err")"; return 1; }
    # shellcheck disable=SC2016 # a literal `$(` is what is looked for
    [[ $got == *'package(pigeon-platform)'* && $got == *'binary(os_keychain_daemon)'* && $got != *'$('* && $got == *'!test(/^keystore::secret_service::daemon_tests::cross_namespace::/)'* ]] \
        || { echo "ms6: the daemon filter is not the Secret Service stage's, with the cross-namespace module written out: $got"; return 1; }
    # A copy of the stage script with a second live assignment is refused (the reader of the stage refuses it).
    local copy=$work/daemon-copy; rm -rf "$copy"; mkdir -p "$copy/secret-service"
    cp "$here/mutants-scope.sh" "$copy/mutants-scope.sh"; cp "$here/secret-service/count-check.sh" "$copy/secret-service/"
    cp "$here/secret-service/run.sh" "$copy/secret-service/run.sh"
    if [[ $lib != "$here/mutants-scope.sh" ]]; then cp "$lib" "$copy/mutants-scope.sh"; fi
    got=$(in_repo "$root" "$copy/mutants-scope.sh" ms_daemon_filter)
    status_is 0 || { echo "ms6: the copy with the real stage script is refused: $(<"$work/err")"; return 1; }
    # Any other command substitution left in the filter is refused: the filter goes to nextest as text, never through a shell.
    # shellcheck disable=SC2016 # sed text, not expanded
    sed 's/\$(ss_cross_ns_module)/$(echo planted)/' "$here/secret-service/run.sh" >"$copy/secret-service/run.sh"
    got=$(in_repo "$root" "$copy/mutants-scope.sh" ms_daemon_filter) || true
    if [[ -n $got ]] || status_is 0; then echo "ms6: a filter with another command substitution is accepted: $got"; return 1; fi
    cp "$here/secret-service/run.sh" "$copy/secret-service/run.sh"
    printf 'SS_FILTER="package(pigeon-x)"\n' >>"$copy/secret-service/run.sh"
    got=$(in_repo "$root" "$copy/mutants-scope.sh" ms_daemon_filter) || true
    if [[ -n $got ]] || status_is 0; then echo "ms6: a second live SS_FILTER assignment is accepted: $got"; return 1; fi
}

# --- part 1: the real library ---
if ! out=$(cases "$here/mutants-scope.sh"); then fail "part 1 (the library):
$out"; fi
if ! out=$(case_node_priority_order "$here/mutants-scope.sh"); then fail "part 1 (the order of a mutant pass):
$out"; fi

# --- part 2: planted bugs in a copy of the library; the cases must turn red ---
plants=0
plant() { # <name> <failure text> <old text> <new text>: the copy holds the new text in place of the old, once; the cases must print the failure text
    local name=$1 want=$2 old=$3 new=$4 dir=$work/plant-$1
    mkdir -p "$dir/secret-service"
    python3 -I - "$here/mutants-scope.sh" "$dir/mutants-scope.sh" "$old" "$new" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read()
if text.count(sys.argv[3]) != 1:
    sys.exit("selftest: the planted text is not in the library exactly once: " + sys.argv[3])
open(sys.argv[2], "w", encoding="utf-8").write(text.replace(sys.argv[3], sys.argv[4]))
PY
    bash -n "$dir/mutants-scope.sh" || { fail "the planted library '$name' has a syntax error: a plant must break a rule, not the file"; return; }
    cp "$here/secret-service/count-check.sh" "$here/secret-service/run.sh" "$dir/secret-service/"
    cp "$here/mutants-evidence.py" "$dir/"
    plants=$((plants + 1))
    if cases "$dir/mutants-scope.sh" >"$work/plant-$name.out"; then fail "the planted bug '$name' leaves every case green"
    elif [[ -n ${MS_SELFTEST_DUMP:-} ]]; then cp "$work/plant-$name.out" "$MS_SELFTEST_DUMP/$name.out"
    elif ! grep -qF -- "$want" "$work/plant-$name.out"; then fail "the planted bug '$name' turns cases red, but none with its own failure text '$want': $(head -c 400 "$work/plant-$name.out")"; fi
}
# name, old text, new text: tab separated, literal library text (a quoted here-document, so nothing expands)
while IFS=$'\t' read -r name want old new; do plant "$name" "$want" "$old" "$new"; done <<'PLANTS'
base-hex-unchecked	ms1 nohex: a base	[[ $base =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] ||	true ||
base-ancestor-unchecked	ms1 other: a base	git merge-base --is-ancestor "$base" HEAD ||	true ||
base-unset-passes	ms1 nobase: a base	base=$(git config --get "branch.$branch.pigeonBase") ||	base=$(git config --get "branch.$branch.pigeonBase" || echo "$(git rev-parse HEAD)") ||
changed-untracked-dropped	ms2 the changed .rs files	&& git ls-files -z --others --exclude-per-directory=.gitignore --;	&& true;
changed-exclude-standard	ms2 the changed .rs files	--exclude-per-directory=.gitignore	--exclude-standard
changed-every-extension	ms2 the changed .rs files	grep -zE '\.rs$'	grep -zE '.'
changed-git-failure-is-empty	ms2: a directory with no repository	>"$listing" || status=$?	>"$listing" || true
members-outside-root-accepted	ms3 a member outside the root is accepted	[[ $location == "$root"/* ]] ||	true ||
members-without-path-accepted	ms3 a cargo tree line with no path is accepted	[[ $location =~ ^\((.*)\)$ ]] ||	[[ $location =~ ^\((.*)\)$ || -z $location ]] ||
scope-prefix-without-slash	ms3 a sibling folder with the same prefix	if [[ $path == "$dir"/* && $dir != apps/client ]]	if [[ $path == "$dir"* && $dir != apps/client ]]
scope-client-counts	ms3 the desktop client is out of scope	"$dir"/* && $dir != apps/client ]]	"$dir"/* ]]
scope-sorted-backwards	ms3 sorted and unique	printf '%s\n' "${!hit[@]}" | LC_ALL=C sort	printf '%s\n' "${!hit[@]}" | LC_ALL=C sort -r
config-other-keys-pass	examine_re	problem "not a row of the grammar (only the key exclude_re is allowed): $line"	true
config-reason-unchecked	why it is fine	[[ $reason -eq 1 ]] ||	true ||
config-reason-reused	\'one\',\\n    \'two\'	reason=0 entries=$((entries + 1))	entries=$((entries + 1))
config-card-id-unchecked	(card 1)	\(card\ PS-[0-9]+\)$	\(card\ .*\)$
config-non-printable-passes	does not say 'not printable'	if [[ $(LC_ALL=C; [[ $line =~ [^[:print:]] ]] && echo bad) == bad ]]	if false
config-key-count-unchecked	exclude_re = []\\nexclude_re = []	[[ $keys -eq 1 ]] ||	true ||
config-unclosed-passes	\'x\',\\n'	[[ $state == top ]] ||	true ||
config-empty-array-passes	exclude_re = [\\n]\\n'	[[ $entries -gt 0 ]] ||	true ||
config-double-quotes-pass	"x"	elif [[ $line =~ ^\ \ \ \ \'[^\']+\',$ ]]; then	elif [[ $line =~ ^\ \ \ \ [\'\"][^\'\"]+[\'\"],$ ]]; then
config-missing-file-passes	does not say 'missing or empty'	[[ -f $file && -s $file ]] ||	true ||
daemon-filter-substitution-left	ms6: a filter with another command substitution is accepted	[[ -n $filter && $filter != *'$('* ]] ||	[[ -n $filter ]] ||
daemon-filter-not-expanded	ms6: the real daemon filter is refused	filter=${filter//'$(ss_cross_ns_module)'/$(ss_cross_ns_module)}	true
join-one-kill-is-not-enough	ms5 join: a mutant killed by the daemon pass only is red	if any(row[0] for _label, row in held) or	if all(row[0] for _label, row in held) or
survivors-ignore-compiling	ms5 survivors: a caught row with no Compiling line	 and (evidence.COMPILING_MARK in text or not NAMES_ONLY)	
join-summary-ignored	ms5 join: a missed row whose log holds a FAIL line is red	evidence.not_a_kill(summary, text)	evidence.not_a_kill(evidence.CAUGHT if evidence.FAIL_LINE.search(text) else summary, text)
join-rule-of-its-own	ms5 join: a caught row with a TIMEOUT line is red	evidence.not_a_kill(summary, text)	None if summary == evidence.CAUGHT and evidence.FAIL_LINE.search(text) else evidence.NO_FAIL if summary == evidence.CAUGHT else summary
join-unviable-is-red	ms5 join: a pass of kills and an unviable mutant	or all(row[1] for _label, row in held)	or False
join-one-unviable-hides-a-row	ms5 join: a missed mutant is hidden by an unviable one	or all(row[1] for _label, row in held)	or any(row[1] for _label, row in held)
join-repeated-name-merged	ms5 join: a repeated name is one row	seen[name] = seen.get(name, 0) + 1	seen[name] = 1
join-baseline-is-a-mutant	TypeError	if not isinstance(scenario, dict) or "Mutant" not in scenario:	if False:
join-other-mutants-joined	ms5 join: passes of other mutants are joined	if not set(rows) <= first:	if False:
join-no-outcome-is-clean	ms5 join: a pass with no mutant outcome is clean	if not passes[0][1]:	if False:
join-unreadable-folder-is-no-status-2	ms5 join: a folder that is not there is clean	except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:	except (KeyError, ValueError, TypeError, AttributeError) as error:
join-never-red	ms5 join: a missed mutant is red	sys.exit(1 if red else 0)	sys.exit(0)
join-writes-bytecode	ms5 join: the join leaves a __pycache__	python3 -I -B - "$here/mutants-evidence.py" "$@"	python3 -I - "$here/mutants-evidence.py" "$@"
join-no-folder-is-clean	ms5 join: no folder is clean	[[ $# -ge 2 ]] ||	true ||
diff-skips-spaced-path-missed	ms7 three added skip lines, one spelled with spaces	grep -cE '^\+.*mutants[[:space:]]*::[[:space:]]*skip'	grep -cE '^\+.*mutants::skip'
join-count-only	ms5 parts: p q r|p+ q+|q+	if names != expected:	if sum(names.values()) != sum(expected.values()):
join-names-without-repeats	ms5 parts: p q r|p+ q+|p+ q+ r+	if names != expected:	if set(names) != set(expected):
join-parts-not-together	ms5 parts: p q r|p+ q+|r+	folders.setdefault(re.sub(r"^default\.\d+of\d+$", "default", label), [])	folders.setdefault(label, [])
join-missing-part-accepted	ms5 parts: p q r|p+ q+|none	if names != expected:	if names - expected:
parts-four	ms15 the parts of 0	parts > 3 ? 3	parts > 4 ? 4
parts-limit-off-by-one	ms15 the parts of 0	$2 + 199	$2 + 200
parts-of-the-named-packages	ms15 pigeon-cli is split	parts=1 ;; esac	: ;; esac
parts-of-the-node	ms15 pigeon-node is split	 | pigeon-node) parts=1	) parts=1
parts-count-unchecked	ms15 a scope with no count	[[ $2 =~ ^[0-9]+$ ]] ||	true ||
node-filter-missing-file-passes	ms8 a missing set file is accepted	[[ -f $file ]] || { echo "mutants-scope: $file is not a file" >&2; return 1; }	true
node-filter-empty-passes	ms8 a set with no expression is accepted	[[ -n $expression ]] || { echo "mutants-scope: $file holds no expression" >&2; return 1; }	true
node-filter-comments-kept	ms8 the lines of the set are joined, the comments dropped	[[ $line =~ ^[[:space:]]*(#.*)?$ ]] && continue	[[ $line =~ ^[[:space:]]*$ ]] && continue
node-filter-lines-not-joined	ms8 the lines of the set are joined, the comments dropped	expression+="${expression:+ }${line#"${line%%[![:space:]]*}"}"	expression+="${line#"${line%%[![:space:]]*}"}"
node-filter-substitution-passes	ms8 a command substitution in the set is accepted	[[ $expression != *'$('* && $expression != *'`'* ]] ||	true ||
node-filter-backtick-passes	ms8 a backtick in the set is accepted	[[ $expression != *'$('* && $expression != *'`'* ]] ||	[[ $expression != *'$('* ]] ||
diff-skips-counts-context	ms7 context and removed lines are no added skip	grep -cE '^\+.*mutants[[:space:]]*::[[:space:]]*skip'	grep -cE '^[-+ ].*mutants[[:space:]]*::[[:space:]]*skip'
diff-skips-missing-file-is-zero	ms7 a missing diff file is read as 0 skips	[[ -f $file ]] || { echo "mutants-scope: $file is not a diff file" >&2; return 2; }	true
diff-skips-grep-error-is-zero	ms7 a grep error is read as 0 skips	[[ $status -le 1 ]] ||	true ||
node-priority-node-first	ms9 the five tiers: got '100 binary_id(	"-100 $expression"	"100 $expression"
node-priority-other-set	ms9 the five tiers: got '-100 none();	"-100 $expression"	"-100 none()"
node-priority-extra-key	retries = 3	\npriority = %s\n	\npriority = %s\nretries = 3\n
node-priority-extra-override	;50 package(=pigeon-x);	rows=("-100 $expression")	rows=("-100 $expression" "50 package(=$package)")
node-priority-package-name-unchecked	ms9 the package name	[[ $package =~ ^[A-Za-z0-9_-]+$ ]] ||	true ||
node-priority-direct-at-95	;95 package(=pigeon-x) & (test(/^a::(tests::)?	"100 package	"95 package
node-priority-direct-without-tests-module	;100 package(=pigeon-x) & (test(/^a::[^:]+$/)	'::(tests::)?[^:]+$/)'	'::[^:]+$/)'
node-priority-below-at-100	;100 package(=pigeon-x) & (test(/^a::/)	"95 package	"100 package
node-priority-modules-dropped	(test(h2));90 package	[[ -z $modules ]] ||	true ||
node-priority-heavy-not-below	;0 (test(h1))	"-50 $heavy"	"0 $heavy"
node-priority-heavy-behind-the-modules	(binary(=it));-50 (test(h1))	for row in "${rows[@]}"	for row in "${rows[0]}" "${rows[@]:2}" "${rows[1]}"
node-priority-other-modules	& (all());90	& ($modules)"	& (all())"
node-priority-modules-unchecked	ms9 the modules '	[[ -z $modules || $modules =~ ^$term(\ \|\ $term)*$ ]] ||	true ||
modules-root-counted	ms10 the modules of the changed files	[[ $rel != lib && $rel != main ]] || continue	true
modules-mod-kept	ms10 the modules of the changed files	rel=${rel%/mod}	rel=$rel
modules-outside-src	ms10 the modules of the changed files	[[ $path == "$dir"/src/*.rs ]] || continue	[[ $path == *.rs ]] || continue
modules-name-unchecked	ms10 a file name with a space becomes a module	[[ $rel =~ ^[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*$ ]] ||	true ||
modules-dir-unchecked	ms10 the directory	[[ $dir =~ ^[A-Za-z0-9._/-]+$ && $dir != /* && /$dir/ != */../* ]] ||	true ||
modules-not-sorted-unique	ms10 the modules of the changed files	LC_ALL=C sort -u | paste	cat | paste
modules-missing-diff-passes	ms10 a missing diff file names modules	[[ -f $diff ]] || { echo "mutants-scope: $diff is not a diff file" >&2; return 1; }	true
tests-helper-folder-counted	ms14 the changed integration tests	$module != main && -f $dir/tests/$bin/main.rs	$module != main
tests-main-counted	ms14 the changed integration tests	$module != main && -f	-f
tests-other-package-counted	ms14 the changed integration tests	$path == "$dir"/tests/*.rs && $rel	$rel
tests-quote-passes	ms14 a quote in the changed tests	[[ $tests != *"'"* ]] ||	true ||
tests-below-package	;0 package(=pigeon-x) & (binary(=it))	"90 package	"0 package
node-priority-quote-passes	ms9 a single quote in the set is accepted	[[ $expression != *"'"* ]] ||	true ||
signal-bytecode-written	ms11 signal deaths: the function leaves a __pycache__	python3 -I -B - "$here/mutants-evidence.py" "$1"	python3 -I - "$here/mutants-evidence.py" "$1"
signal-cargo-text-dropped	ms11 signal deaths: the three signal texts	\(signal: \d+[,)]|	
signal-unnamed-form-dropped	ms11 signal deaths: cargo's unnamed signal form	\(signal: \d+[,)]	\(signal: \d+, 
signal-link-text-dropped	ms11 signal deaths: the three signal texts	failed: signal: \d+|	
signal-ld-text-dropped	ms11 signal deaths: the three signal texts	|terminated with signal \d+	
signal-cc1-text-dropped	ms11 signal deaths: the C driver's killed cc1	|signal terminated program	
signal-no-code-form-dropped	ms11 signal deaths: a killed inner cargo prints no exit code	|` exited$	
signal-ice-text-dropped	ms11 signal deaths: the four texts of a compiler crash	|internal compiler error	
signal-ice-panic-dropped	ms11 signal deaths: the four texts of a compiler crash	|thread 'rustc' panicked	
signal-ice-fingerprint-dropped	ms11 signal deaths: the four texts of a compiler crash	|unstable fingerprint	
signal-ice-query-dropped	ms11 signal deaths: the four texts of a compiler crash	|query stack during panic	
signal-no-code-anywhere	ms11 signal deaths: the three signal texts	` exited$	` exited
signal-any-summary	ms11 signal deaths: a caught row with a signal text	item.get("summary") == "Unviable" and 	
signal-diff-searched	ms11 signal deaths: a signal text in the mutation diff only	sections[diff_at[0] + 1:]	sections
signal-diff-section-not-found	ms11 signal deaths: a signal text in the mutation diff only	section.startswith("mutation diff:")	False and section.startswith("mutation diff:")
signal-bare-log-passes	ms11 signal deaths: a log with no mutation diff section	if diff_at else "\n".join(sections)	if diff_at else ""
signal-status-zero	ms11 signal deaths: the three signal texts	sys.exit(1 if dead else 0)	sys.exit(0)
signal-unreadable-is-clean	ms11 signal deaths: a folder that is not there	% (sys.argv[2], error), file=sys.stderr)	% (sys.argv[2], error), file=sys.stderr); sys.exit(0)
tmp-mount-symlink-allowed	ms12 test mount: a symlink to the mount	[[ -n $dir && ! -L $dir ]] ||	[[ -n $dir ]] ||
tmp-mount-empty-allowed	ms12 test mount: no folder	[[ -n $dir && ! -L $dir ]] ||	[[ ! -L $dir ]] ||
tmp-mount-no-mount-point-allowed	ms12 test mount: a folder that is no mount point	|| { echo "mutants-scope: $dir is not a mount point" >&2; return 1; }	|| fstype=tmpfs
tmp-mount-fstype-unchecked	ms12 test mount: another file system	[[ $fstype == tmpfs ]] ||	true ||
tmp-mount-owner-unchecked	ms12 test mount: STUB_TMPFS_OWNER=1000	[[ $owner_mode == "0 1777" ]] ||	[[ $owner_mode == *" 1777" ]] ||
tmp-mount-mode-unchecked	ms12 test mount: STUB_TMPFS_MODE=755	[[ $owner_mode == "0 1777" ]] ||	[[ $owner_mode == "0 "* ]] ||
tmp-mount-sticky-unchecked	ms12 test mount: STUB_TMPFS_MODE=777	[[ $owner_mode == "0 1777" ]] ||	[[ $owner_mode == "0 "*777 ]] ||
tmp-mount-mode-prefix	ms12 test mount: STUB_TMPFS_MODE=1755	[[ $owner_mode == "0 1777" ]] ||	[[ $owner_mode == "0 1"* ]] ||
node-priority-refused-set-gets-override	ms9 a set with no expression gets an override	expression=$(ms_node_filter "$1") || return 1	expression=$(ms_node_filter "$1") || true
oom-counter-unanchored	ms13 oom kills	's/^oom_kill \(	's/oom_kill \(
oom-missing-counter-passes	ms13 oom kills	[[ $count =~ ^[0-9]+$ ]] ||	true ||
PLANTS

# --- part 3: the wiring in the live text of the justfile ---
JUSTFILE_UNDER_TEST=${JUSTFILE_UNDER_TEST:-$root/justfile}
# One row per needle: how many live lines hold it, a tab, the text (literal recipe text, a quoted here-document).
mapfile -t wiring_rows <<'ROWS'
1	ms_config_check tools/dev/mutants.toml || fail "tools/dev/mutants.toml is refused"
1	ms_config_check tools/dev/mutants.toml || refuse "tools/dev/mutants.toml is refused"
1	printf '%s %s\n' "$package" "$package"
1	package_dir=$(ms_package_dir <(ms_members "$(pwd -P)" <<<"$workspace_tree") "$package") ||
1	mutated_modules=$(ms_mutated_modules "/target/mut/$package.diff" "$package_dir") ||
1	changed_tests=$(ms_changed_tests "/target/mut/$package.diff" "$package_dir") ||
1	ms_node_priority tools/dev/mutants-node-tests.txt "$package" "$mutated_modules" "$changed_tests" >"$priority_file" ||
1	ms_changed_rs "$base" >"$changed" || fail
1	ms_scope_packages "$members" <"$changed" >"$owners" || fail "cannot map the changed files to packages"
1	mapfile -t packages <"$owners"
1	specs=(":(top,glob)$dir/**/*.rs")
1	if scopes_out=$(clean "${just_cmd[@]}" mutants-scopes
1	for function in ms_config_check ms_daemon_filter ms_parts ms_join ms_signal_deaths ms_tmp_mount_check ms_diff_skips ms_node_filter ms_mutated_modules ms_changed_tests ms_node_priority; do
1	node_filter=$(ms_node_filter tools/dev/mutants-node-tests.txt) || refuse
1	1) rm -rfv "$prebuilt_dir"; node_set=$(ms_node_filter tools/dev/mutants-node-tests.txt) || fail "cannot read the node-driving tests of tools/dev/mutants-node-tests.txt" ;;
1	if [[ -n $node_set ]]; then
1	node_closure=" $(pn_closure_names <(printf '%s\n' "$closure_tree") | tr '\n' ' ')"
1	if removes_node "$package"; then expression="($expression) & not ($node_filter)"; fi
1	if removes_node "$package"; then expression="$expression & not ($node_filter)"; fi
1	run_stage gate "fast-diff-$package" -- "${just_cmd[@]}" mutants-diff "$package"
1	run_stage gate "fast-list-$package" -- "${just_cmd[@]}" mutants "$package" default list
1	if [[ -f /target/mut/$package.diff ]]; then diff_skips[$package]=$(ms_diff_skips "/target/mut/$package.diff") || diff_skips[$package]=unread; fi
1	if [[ -f $list_log ]]; then listed=$(sed -n 's/^mutants: \([0-9][0-9]*\) mutants listed.*/\1/p' "$list_log"); fi
1	if [[ $listed == 0 ]]; then
1	if [[ ${diff_skips[$package]:-unread} == 0 ]]; then say "scope: $package lists 0 mutants
1	record gate "$package:skip-attribute" 1 0
1	else live_scopes+=("$scope") mutant_count[$package]=$listed; fi
1	plan_scopes=("${live_scopes[@]+"${live_scopes[@]}"}")
1	run_stage gate "scope-check-$package" HOST_ONLY=
1	daemon_tests=$(clean cargo nextest list --workspace --locked --message-format oneline --run-ignored only -E "$expression"
1	has_daemon[$package]=1
1	record gate "daemon-list-$package" 1 0
1	run_stage gate "scope-check-$package-daemon" HOST_ONLY="$host_only_tests" -- bash -c "$scope_check" _ "$expression" --run-ignored only
1	record gate daemon-pass 1 0
1	modes=(default); [[ -z ${has_daemon[$package]:-} ]] || modes+=(daemon)
1	run_stage mutant "diff-$tag" -- "${just_cmd[@]}" mutants-diff "$package"
1	pass_option=""; [[ $mode == default ]] || pass_option=survivors
1	run_stage mutant "pass-$tag" "${scope_env[@]}" -- bash -c "$pass_script" _ "${just_cmd[@]}" mutants "$package" "$mode" "$pass_option"
1	if [[ $last_code == 0 && -e $folder/skipped ]]; then say "mutants: pass-$tag skipped: the default pass killed every mutant"; modes=(default)
1	elif [[ $last_code == 0 ]]; then kill_evidence "$package" "$tag" "$folder"; finished+=("$folder/mutants.out"); fi
1	no_verdict_stop "sweep-$tag" "$last_code"
1	no_verdict_stop "diff-$tag" "$last_code"
1	no_verdict_stop "pass-$tag" "$last_code"
1	no_verdict_stop "mutants-$package" "$last_code" 1
1	no_verdict_stop "tar-$package" "$last_code"
1	no_verdict_stop "evidence-$tag" "$evidence_status"
1	[[ -n $part ]] || join_scope "$package" whole "${#modes[@]}" "${finished[@]+"${finished[@]}"}"
1	run_stage mutant "mutants-$package" -- bash -c "$join_script" _ "$expected" "/target/mut/$package/survivors.txt" "/target/mut/$package.list" "$run_id" "$run/ledger.tsv" "$@"
1	set -- "$@" "$out"; counts+=" $(cat "$out"/{caught,missed,timeout,unviable}.txt | wc -l)"
1	say "scope: $package: $(wc -l <"/target/mut/$package.list") mutants listed; in its $expected parts:$counts"
1	[[ -z $part ]] || scope_env+=("MUTANTS_SHARD=$part")
1	need_gb=$((DEV_MIN_FREE_GB + 2 * units_total))
1	run_stage mutant "diff-$1" -- "${just_cmd[@]}" mutants-diff "$1"
1	run_stage mutant "list-$1" -- "${just_cmd[@]}" mutants "$1" default list
1	pn_decide "$package" "$tree_status" "$tree_file"
2	cargo tree --locked --offline -p pigeon-node -e normal,build --all-features --target all --prefix none --format '{p}'
1	elif [[ $line =~ $daemon_re ]]; then daemon_rows=$((daemon_rows + 1)); daemon_cards+=("$card")
1	if [[ $((none_rows + daemon_rows)) -ne 1 ]]; then bad
1	run_stage mutant "sweep-$tag" "CARGO_TARGET_DIR=$scope_target" -- "${just_cmd[@]}" ci-crate-clean-only "$scope_target"
1	scope_env+=("CARGO_TARGET_DIR=$scope_target" "MUTANTS_RUN_ID=${run##*/}"); [[ $beside -eq 0 ]] || scope_env+=(MUTANTS_TMP_SHARED=1)
1	if [[ $beside -gt 0 ]]; then threads=$((threads / beside > 0 ? threads / beside : 1)); fi
1	run_scope "$package" "$testpkgs" "$target" 0
1	run_stage mutant tmp-tests-before -- bash -c 'find /tmp-tests -mindepth 1 -delete
1	run_stage mutant tmp-tests-after -- bash -c "$tmp_after"
ROWS
# Flags and words that would shrink the scope, set a timeout or mark a row as killed by inspection: no live line holds one (`--config-file` would replace `.config/nextest.toml`; `--tool-config-file` is the layered one).
forbidden_re='--test-workspace|--test-package|--minimum-test-timeout|--no-config|--config-file|--exclude( |=|-re|-globs)|--examine-(re|globs)|--shard|--iterate|--in-place|--max-fail|--timeout|--build-timeout|--baseline|--skip-calls|--re |--file |waive|by inspection|benign|equivalent'
# wiring_problems <justfile>: what the live text lacks or holds too much of (a comment never counts). `--shard` stands in one array of the recipe, once.
wiring_problems() {
    local live row count needle stripped name shard="shard=(--shard \"\$MUTANTS_SHARD\")"
    live=$(grep -vE '^[[:space:]]*(#|$)' "$1" || true)
    for row in "${wiring_rows[@]}"; do
        count=${row%%$'\t'*} needle=${row#*$'\t'}
        [[ $(grep -cF -- "$needle" <<<"$live" || true) -eq $count ]] || echo "$count live line(s) must hold: $needle"
    done
    stripped=${live//iterate=(--iterate)/}
    ! grep -nE -- "$forbidden_re" <<<"${stripped/"$shard"/}" || echo "a live line holds a flag or a word that shrinks the scope or marks a row by inspection"
    [[ $(awk '/^mutants package / { in_recipe = 1; next } in_recipe && /^[^ \t#]/ { in_recipe = 0 } !in_recipe' <<<"$live" | grep -ciE 'iterate' || true) -eq 0 ]] || echo "a live line outside the recipe mutants names iterate: the gate run never passes it"
    # The short forms (-e, -f, -F, -E, -t) are cargo-mutants flags only before the `--` of its call; after it, `-E` is the nextest filter and no scope flag.
    local call
    # shellcheck disable=SC2016 # the patterns are text of the justfile, not expanded here
    while IFS= read -r call; do
        call=${call%% -- *}
        # shellcheck disable=SC2016 # the pattern is a regular expression, nothing expands
        ! grep -qE -- '(^|[ (])-[efFEtCd]' <<<"$call" || echo "a cargo-mutants call or its flag array holds a short scope, test or timeout flag (-e, -f, -F, -E, -t, -C, -d): $call"
        # Every long flag there is one of the set that the recipe passes: another one widens or narrows the test set, builds other code or runs no test, so the baseline
        # of cargo-mutants would prove one set and the mutants another.
        local flag
        while IFS= read -r flag; do
            [[ $flag =~ ^--(config|in-diff|package|test-tool|copy-target|copy-vcs|list|output)$ ]] || echo "a cargo-mutants call or its flag array holds $flag, which the recipe does not pass: $call"
        done < <(grep -oE -- '(^|[ (])--[a-z][a-z-]*' <<<"$call" | sed -E 's/^[ (]//' || true)
    done < <(grep -E '"\$cargo_mutants" mutants|^[[:space:]]*(scope|packages)=\(' <<<"$live" || true)
    # The scope is read from a file, never from a process substitution (a failing function would read as "no scope").
    # shellcheck disable=SC2016 # the pattern is a regular expression, nothing expands
    ! grep -qE '< <\(ms_' <<<"$live" || echo "a live line reads an ms_ function through a process substitution: its failure would read as an empty scope"
    # shellcheck disable=SC2016 # the patterns are text of the justfile, not expanded here
    ! grep -qE 'mutants-diff "\$card"|mutants "\$card"|plan_scopes\+=\("\$card' <<<"$live" || echo "a live line still takes the scope from a card"
    for name in mutants-scope prebuilt-node; do
        grep -qxF "    bash tools/dev/$name-selftest.sh" < <(awk '$0 ~ "^ci-selftest:" { inside = 1; next } inside && /^[^ \t#]/ { inside = 0 } inside { print }' "$1") || echo "the ci-selftest recipe does not run $name-selftest.sh"
    done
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
# added_line_problems <line>: the wiring problems of the justfile with that line added.
added_line_problems() { printf '%s\n' "$(cat "$JUSTFILE_UNDER_TEST")" "$1" >"$work/added.justfile"; wiring_problems "$work/added.justfile"; }
# text_plants <checker> <file> <sed program>...: each program must change the file, and the checker must find a problem in the result.
text_plants() {
    local checker=$1 source=$2 program; shift 2
    for program in "$@"; do
        sed "$program" "$source" >"$work/planted"
        if cmp -s "$source" "$work/planted"; then fail "the plant '$program' changes nothing"
        elif [[ -z $("$checker" "$work/planted") ]]; then fail "the plant '$program' passes $checker"; fi
    done
}
# A flag or a word of the forbidden list added to a live line, one at a time.
for word in '--shard 1/2' "shard=(--shard \"\$MUTANTS_SHARD\")" '--no-config' '--exclude-re foo' '--exclude foo' '--timeout 99' '--in-place' '--file src/lib.rs' '--re foo' '--baseline=skip' 'killed by inspection' 'waived'; do
    [[ -n $(added_line_problems "    echo $word") ]] || fail "a live line with '$word' passes the wiring check"
done
# Every timeout flag of cargo-mutants, the flags of the test set and the flag that replaces the repository's nextest file, one at a time.
for word in '--timeout-multiplier 2' '--build-timeout 9' '--build-timeout-multiplier 2' '--minimum-test-timeout 99' '--minimum-test-timeout=99' '--test-package pigeon-sdk' '--test-workspace' '--test-workspace=true' '--config-file x.toml'; do
    [[ -n $(added_line_problems "    \"\$cargo_mutants\" mutants \"\${scope[@]}\" $word -- x") ]] || fail "a cargo-mutants call with '$word' passes the wiring check"
done
# The short and the new long forms, on the call line of cargo-mutants and on its flag array; -E after the `--` is nextest's and passes.
for flag in '-e foo' '-f x.rs' '-F foo' '-E foo' '-t 9' '-C x' '-d x' '--shard 1/2' '--iterate' '--examine-re foo' '--examine-globs x' '--exclude-globs x' '--test-workspace' '--workspace' '--check' \
    '--cargo-test-arg x' '--cargo-arg x' '--features x' '--all-features' '--no-default-features' '--profile dev' '--manifest-path x' '--dir x' '--shuffle' '--no-shuffle' '--list-files'; do
    [[ -n $(added_line_problems "    \"\$cargo_mutants\" mutants \"\${scope[@]}\" $flag -- x") ]] || fail "a cargo-mutants call with '$flag' passes the wiring check"
    [[ -n $(added_line_problems "    scope=($flag --list)") ]] || fail "a flag array with '$flag' passes the wiring check"
    [[ -n $(added_line_problems "    packages=(--package x $flag)") ]] || fail "a package array with '$flag' passes the wiring check"
done
problems=$(added_line_problems "    \"\$cargo_mutants\" mutants \"\${scope[@]}\" --list -- -E foo --fail-fast")
[[ -z $problems ]] || fail "-E after the -- of the cargo-mutants call is nextest's and must pass the wiring check: $problems"
# The scope read through a process substitution again; no `ci-selftest` line that runs this file or the one of the prebuilt node; text changes of the lines that
# decide what leaves the run (`-le 5` for `== 0`, the live scope list emptied, the kept scope dropped): each one removes a needle.
# shellcheck disable=SC2016 # sed programs, nothing expands
text_plants wiring_problems "$JUSTFILE_UNDER_TEST" 's/^    mapfile -t packages <"\$owners"$/    mapfile -t packages < <(ms_scope_packages "$members" <"$changed")/' 's/^    bash tools\/dev\/mutants-scope-selftest.sh$//' 's/^    bash tools\/dev\/prebuilt-node-selftest.sh$//' \
    's/\$listed == 0 \]\]; then$/$listed -le 5 ]]; then/' 's/^    plan_scopes=("\${live_scopes\[@\]+"\${live_scopes\[@\]}"}")$/    plan_scopes=()/' 's/else live_scopes+=("\$scope") mutant_count.*fi$/else :; fi/' 's/\${diff_skips\[\$package\]:-unread} == 0/${diff_skips[$package]:-unread} -ge 0/' 's/ mutants "\$package" "\$mode" "\$pass_option"$/ mutants "$package" "$mode" iterate/' 's/ mutants "\$package" default list$/ mutants "$package" default iterate/' 's/ mutants "\$package" default list$/ mutants "$package" default incremental/' 's/iterate=(--iterate);/& scope+=(--shard 1\/2);/'
# The two scripts that the recipe hands to `bash -c` (`pass_script` and `join_script`) are run as the justfile holds them: a finished pass (0, 2, 3) is green and
# any other status stays; the join is red for a mutant no pass killed, and is never a verdict when a pass is missing.
live_script() { # <justfile> <variable>: the text between the single quotes of `<variable>='...'` in the live text
    python3 -I -B - "$1" "$2" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
found = re.findall(r"^\s*" + re.escape(sys.argv[2]) + r"='(.*?)'\n", text, re.S | re.M)
if len(found) != 1:
    sys.exit("selftest: %s is not in the justfile exactly once" % sys.argv[2])
sys.stdout.write(found[0])
PY
}
behaviour_problems() { # <justfile>: what the live scripts do wrong
    local pass_script join_script code status out j=$work/live-join
    pass_script=$(live_script "$1" pass_script) || { echo "no pass_script in $1"; return; }
    join_script=$(live_script "$1" join_script) || { echo "no join_script in $1"; return; }
    for code in 0 2 3 1 4 65 66 67; do
        status=0; bash -c "$pass_script" _ bash -c "exit $code" >/dev/null || status=$?
        case $code in 0 | 2 | 3) [[ $status -eq 0 ]] || echo "pass_script: status $code ends $status, want 0";; *) [[ $status -eq $code ]] || echo "pass_script: status $code ends $status, want $code";; esac
    done
    rm -rf "$j"
    mk_pass "$j/ok/default" 'a.rs:1:1: x=MissedMutant=none'; mk_pass "$j/ok/daemon" 'a.rs:1:1: x=CaughtMutant=fail'
    mk_pass "$j/bad/default" 'a.rs:1:1: x=MissedMutant=none'; mk_pass "$j/bad/daemon" 'a.rs:1:1: x=MissedMutant=none'
    status=0; out=$(cd "$root" && bash -c "$join_script" _ 2 "$j/ok.txt" "$j/ok/default/list.txt" "" "" "$j/ok/default/mutants.out" "$j/ok/daemon/mutants.out" 2>&1) || status=$?
    [[ $status -eq 0 && -z $out && ! -s $j/ok.txt ]] || echo "join_script: a mutant killed by the daemon pass is red (status $status): $out"
    status=0; out=$(cd "$root" && bash -c "$join_script" _ 2 "$j/bad.txt" "$j/bad/default/list.txt" "" "" "$j/bad/default/mutants.out" "$j/bad/daemon/mutants.out" 2>&1) || status=$?
    [[ $status -eq 1 && $out == *"a.rs:1:1: x: default=MissedMutant; daemon=MissedMutant"* && -s $j/bad.txt ]] || echo "join_script: a mutant missed by both passes is not red with its row (status $status): $out"
    status=0; out=$(cd "$root" && bash -c "$join_script" _ 2 "$j/one.txt" "$j/ok/default/list.txt" "" "" "$j/ok/default/mutants.out" 2>&1) || status=$?
    [[ $status -eq 2 && $out == *"no verdict"* ]] || echo "join_script: one finished pass of two is a verdict (status $status): $out"
    # A split scope: <status>|<stamp of part 1, SHA for the sha256 of the diff>|<sed program on a green ledger>. Every outcome is there and a kill, so only the ledger and the stamp can refuse.
    local mut=$j/mut/pigeon-x want stamp program sha
    mk_pass "$mut/default.0of2" 'p=CaughtMutant=fail'; mk_pass "$mut/default.1of2" 'q=CaughtMutant=fail'; printf 'p\nq\n' >"$mut.list"; echo diff >"$mut.diff"; sha=$(sha256sum <"$mut.diff" | cut -d' ' -f1)
    while IFS='|' read -r -u 3 want stamp program; do
        printf 'mutant\t%s\t0\t1\n' {seed,sweep,pass}-pigeon-x-{0,1}of2 | sed "$program" >"$j/ledger"; echo "run1 $sha 0/2" >"$mut/default.0of2/stamp"; echo "${stamp/SHA/$sha}" >"$mut/default.1of2/stamp"
        status=0; out=$(cd "$root" && bash -c "$join_script" _ 2 "$j/parts.txt" "$mut.list" run1 "$j/ledger" "$mut"/default.{0,1}of2/mutants.out 2>&1) || status=$?
        [[ $status -eq $want && ( $want -eq 0 || $out == *"no verdict"* ) ]] || echo "join_script: two parts with the stamp '$stamp' and the ledger '$program' end $status, want $want: $out"
    done 3<<'PARTS'
0|run1 SHA 1/2|
0|run1 SHA 1/2|$a mutant\tpass-pigeon-x-1of2-extra\t4\t1
2|run1 SHA 1/2|/pass-pigeon-x-1of2/d
2|run1 SHA 1/2|s/\(pass-pigeon-x-1of2\t\)0/\128/
2|run1 SHA 1/2|s/\(pass-pigeon-x-1of2\t\)0/\167/
2|run1 SHA 1/2|$a mutant\tpigeon-x-1of2:evidence\t1\t0
2|run1 SHA 1/2|s/\(sweep-pigeon-x-0of2\t\)0/\1SKIPPED/
2|run2 SHA 1/2|
2|run1 0000 1/2|
2|run1 SHA 1/3|
2|run1 SHA 0/2|
PARTS
    # removes_node: which scopes leave the node-driving tests out (a package of the node closure, a closure that could not be read).
    local fn
    fn=$(grep -F 'removes_node() {' "$1" | head -1 | sed 's/ # <package>$//')
    [[ -n $fn ]] || { echo "removes_node is not in $1"; return; }
    removes() { bash -c "$fn; node_closure=\" $1 \"; closure_failed=$2; removes_node $3" >/dev/null 2>&1; } # <closure> <failed> <package>
    removes "pigeon-crypto pigeon-node" 0 pigeon-crypto || echo "removes_node: a package of the node closure keeps the node"
    removes "pigeon-crypto pigeon-node" 0 pigeon-sdk && echo "removes_node: a package outside the closure removes the node"
    removes "pigeon-crypto-extra pigeon-node" 0 pigeon-crypto && echo "removes_node: a package that is a prefix of a closure package removes the node"
    removes "pigeon-crypto pigeon-node" 1 pigeon-sdk || echo "removes_node: a closure that could not be read keeps the node"
    status=0; out=$(cd "$root" && bash -c "$join_script" _ 1 "$j/none.txt" "$j/ok/default/list.txt" "" "" "$j/absent/mutants.out" 2>&1) || status=$?
    [[ $status -eq 2 ]] || echo "join_script: an unreadable pass folder ends $status, want 2: $out"
    # no_verdict_stop: a stage that ends red with no verdict blocks the later scopes (the reason names it, an earlier reason stays); a green or skipped stage and a code that is a verdict do not.
    fn=$(grep -vE '^[[:space:]]*(#|$)' "$1" | grep -F 'no_verdict_stop() {' | sed 's/ # <stage>.*$//'); [[ -n $fn && $fn != *$'\n'* ]] || { echo "no_verdict_stop is not in the live text of $1 exactly once"; return; }
    stop_reason() { bash -c "$fn"'; mutants_blocked=$1; shift; no_verdict_stop "$@"; printf %s "$mutants_blocked"' _ "$@"; } # <reason so far> <stage> <code> [<code of a verdict> ...]
    for code in 1 2 4 28 65 66 67 101; do [[ $(stop_reason "" pass-x "$code") == "pass-x ended with no verdict (exit $code)" ]] || echo "no_verdict_stop: a stage that ended $code does not stop the run"; done
    for code in 0 SKIPPED; do [[ -z $(stop_reason "" pass-x "$code") ]] || echo "no_verdict_stop: a stage that is $code stops the run"; done
    [[ -z $(stop_reason "" mutants-x 1 1) && -n $(stop_reason "" mutants-x 2 1) ]] || echo "no_verdict_stop: a join with survivors stops the run, or one that could not read its passes does not"
    [[ $(stop_reason "a gate is red" pass-x 4) == "a gate is red" ]] || echo "no_verdict_stop: an earlier reason is replaced"
}
problems=$(behaviour_problems "$JUSTFILE_UNDER_TEST")
[[ -z $problems ]] || fail "wiring, behaviour of the live scripts: $problems"
# shellcheck disable=SC2016 # sed programs, nothing expands
text_plants behaviour_problems "$JUSTFILE_UNDER_TEST" 's/\$node_closure == \*" \$1 "\*/$node_closure == *"$1"*/' 's/closure_failed -eq 1 ||/closure_failed -eq 9 ||/' 's/case \$status in 0 | 2 | 3) exit 0 ;;/case $status in 0 | 2 | 3 | 4) exit 0 ;;/' 's/case \$status in 0 | 2 | 3) exit 0 ;;/case $status in 0 | 3) exit 0 ;;/' 's/\[\[ \$# -eq \$expected \]\]/[[ $# -ge 0 ]]/' 's/ || join_status=\$?/ || join_status=0/' 's/^        cat "\$survivors"; exit "\$join_status"/        cat "$survivors"; exit 0/' 's/ || " \${\*:3} " == \*" \$2 "\*//' 's/ || \$2 == SKIPPED//' 's/mutants_blocked="\${mutants_blocked:-\$1 ended/mutants_blocked="$1 ended/' 's/\[\[ \$2 == 0 ||/[[ $2 != 9 ||/' \
    's/^\( *no_verdict_stop() {.*\)$/\1\n    no_verdict_stop() { :; }/' 's/verdict" >&2; exit 2; }/verdict" >\&2; exit 1; }/' 's/\[\[ \$finished -eq 1 \]\]/true/' 's/\[\[ \$code == 0 \]\] ||/true ||/' 's/== \*-"\$tag":\* \]\]/== *-"$tag"* ]]/' \
    's/== "\$run_id \$diff_sha /== *" $diff_sha /' 's/== "\$run_id \$diff_sha /== "$run_id "*" /' 's/ \$k\/\$expected" \]\]/ $k\/"* ]]/' 's/ \$k\/\$expected" \]\]/ "*"\/$expected" ]]/'
# pool_run <justfile> <package>:<mutants>:<starts>:<ok|exit|kill|daemon>...: the live text that plans the parts and runs the scopes beside each other (from `scopes_parallel=` to the end part of the recipe), in this bash, with a
# stub `run_scope` (`join_scope`, `split_inputs`; the verdict of a scope `exit` exits 2 too): it ends once the log holds <starts> start lines (5 s at most), and then returns, exits 2 or, once a red row is written, kills itself. `record` returns when every running scope is dead, so the killed one always ends between two waits.
pool_run() {
    local justfile=$1; shift
    rm -rf "$work/pool"; mkdir -p "$work/pool/target"
    { echo "source $here/mutants-scope.sh"; cat <<'EOF'; sed -n '/^    declare -A scope_parts=/,/^    done$/p; /^    scopes_parallel=/,/^    # --- the end: /p' "$justfile"; } >"$work/pool/script"
set -uo pipefail
cd "$1" || exit 1; shift
target=$PWD/target mutants_blocked="" last_code=0 plan_scopes=(); declare -A has_daemon=() mutant_count=() starts=() how=()
for row; do IFS=: read -r name count at end <<<"$row"; plan_scopes+=("$name $name"); mutant_count[$name]=$count starts[$name]=$at how[$name]=$end; [[ $end != daemon ]] || has_daemon[$name]=1; done
log() { printf '%s\n' "$*" >>log; }
say() { :; }; clean() { :; }; no_verdict_stop() { :; }; die() { log "die $*"; exit 2; }
run_stage() { log "stage $2"; }; record() { local p; log "red $2"; for p in "${!running[@]}"; do while kill -0 "$p" 2>/dev/null; do sleep 0.05; done; done; sleep 0.1; }
run_scope() {
    log "start $1${5:+-$5} in ${3##*/} share $4"
    for ((n = 0; n < 100; n++)); do [[ $(grep -c '^start' log) -lt ${starts[$1]} ]] || break; sleep 0.05; done
    sleep 0.2; log "end $1${5:+-$5}"
    case ${how[$1]} in exit) exit 2 ;; kill) for ((n = 0; n < 100; n++)); do ! grep -q '^red' log || break; sleep 0.05; done; kill -KILL "$BASHPID" ;; esac
}
split_inputs() { log "inputs $1"; }; join_scope() { log "join $*"; [[ ${how[$1]} != exit ]] || exit 2; }
trap 'echo "$units_total" >units' EXIT
EOF
    timeout 60 bash "$work/pool/script" "$work/pool" "$@" >"$work/pool/out" 2>&1 || true
}
pool_problems() { # <justfile>: what the live pool does wrong
    local log=$work/pool/log got
    # Five scopes, two of them with the same count: b ends first and the slot it frees goes to e while c and d still run.
    pool_run "$1" a:10:5:ok b:50:3:ok c:30:4:ok d:40:4:ok e:30:5:ok
    got=$(awk '$1 == "start" { if (++n > max) max = n } $1 == "end" { n-- } END { print max + 0 }' "$log")
    [[ $got -eq 3 ]] || echo "pool: $got of five scopes ran at once, want 3"
    got=$(sed -n 's/^start \(.\) .*/\1/p' "$log"); got="$(head -n 3 <<<"$got" | sort | tr -d '\n') $(tail -n +4 <<<"$got" | tr -d '\n')"
    [[ $got == "bcd ea" ]] || echo "pool: the scopes start as '$got', want the largest three (bcd), then e, then a"
    [[ $(grep -c ' share 3$' "$log") -eq 5 ]] || echo "pool: a scope of five does not get a third of the threads: $(grep '^start' "$log" | paste -sd';')"
    [[ $(grep -nm1 '^start e' "$log" | cut -d: -f1) -lt $(grep -nm1 '^end [cd]' "$log" | cut -d: -f1) ]] || echo "pool: a free slot waits for the other scopes"
    [[ $(tail -n 1 "$log") == "stage tmp-tests-after" ]] && ! grep -q '^red' "$log" || echo "pool: five green scopes end as '$(tail -n 1 "$log")' or with a red row"
    # Two scopes that die: one exits 2, one is killed while the row of the other is written, so it has ended before the next wait.
    pool_run "$1" a:10:2:exit b:50:2:kill
    [[ $(grep '^red' "$log" | sort | paste -sd' ') == "red a:process red b:process" ]] || echo "pool: an exit 2 and a kill are not a red row each: $(paste -sd';' "$log")"
    [[ $(grep -c ' share 2$' "$log") -eq 2 && $(tail -n 1 "$log") == "stage tmp-tests-after" ]] || echo "pool: two scopes do not share by two, or the stage after them does not come last: $(paste -sd';' "$log")"
    # One scope of 450 mutants alone in the diff runs as three parts beside each other, each in a folder of its own: its inputs once before them, one verdict after them, then the last stage.
    pool_run "$1" a:450:3:ok; got="$(grep '^start' "$log" | sort | paste -sd';') $(grep -v '^start\|^end' "$log" | paste -sd';') $(sed -n '3,5p' "$log" | cut -c1-9 | sort | paste -sd';')"
    [[ $got == "start a-0/3 in mut-a-0of3 share 3;start a-1/3 in mut-a-1of3 share 3;start a-2/3 in mut-a-2of3 share 3 stage tmp-tests-before;inputs a;join a split 3;stage tmp-tests-after start a-0;start a-1;start a-2" ]] || echo "pool: one long scope does not run in three parts: $(paste -sd';' "$log")"
    # Parts that die are a red row each, a verdict that dies one for its package; the next scope still gets its verdict. A daemon scope stays whole and runs alone, a named package stays whole: 6 units for the disk floor.
    pool_run "$1" a:250:3:exit b:248:4:ok d:900:5:daemon pigeon-cli:900:3:ok
    got="$(grep '^red\|^join' "$log" | LC_ALL=C sort | paste -sd';') $(grep '^start [dp]' "$log" | sort | paste -sd';') $(<"$work/pool/units") units"
    [[ $got == "join a split 2;join b split 2;red a-0of2:process;red a-1of2:process;red a:process start d in target share 0;start pigeon-cli in mut-pigeon-cli share 3 6 units" ]] || echo "pool: parts that die, a daemon scope or a named package: $got"
}
problems=$(pool_problems "$JUSTFILE_UNDER_TEST")
[[ -z $problems ]] || fail "wiring, the live pool: $problems"
# In turn: four at once, no order by count, the exit code of a scope dropped, no reap after the last start, no wait for a known pid, a share computed again for a late scope.
# shellcheck disable=SC2016 # sed programs, nothing expands
text_plants pool_problems "$JUSTFILE_UNDER_TEST" 's/^    scopes_parallel=3/    scopes_parallel=4/' 's/ | LC_ALL=C sort -k1,1nr -k2 | / | /' 's/ "\${!running\[@\]}" || code=\$?/ "${!running[@]}" || true/' '/^ *while \[\[ \${#running\[@\]} -gt 0 \]\]; do reap_scope; done$/d' \
    's/^\( *\)if \[\[ -z \${pid:-} \]\]; then .*$/\1[[ -n ${pid:-} ]] || { running=(); return; }/' 's/^\( *\)run_scope .* "\$beside" "\$part" &.*$/\1n=$((${n:-0} + 1)); [[ $n -le 3 ]] || beside=2\n&/' \
    '/^ *if \[\[ -z \${has_daemon\[\$package\]:-} \]\]; then scope_parts/s/if .*; then \(.*\); fi$/\1/' '/has_daemon\[\$package\]:-} \]\]; then alone/s/if .*; then .*$/if false; then :/' 's/\${#together\[@\]} -lt 2 /${#plan_scopes[@]} -lt 2 /' 's/; do split_inputs .*; done$/; do :; done/' 's/; do (join_scope "\$package" split .*; done$/; do :; done/' \
    's/(join_scope "\$package" split \(.*\)) || record .*; done$/join_scope "$package" split \1; done/' 's/\(split "\${scope_parts\[\$package\]}")\) || record mutant "\$package:process" 1 0/\1/' 's/^\( *tag=\$package\)\${part:+.*$/\1/'
# --- part 4: the live recipe `mutants` run with stubbed tools: what the pass hands to cargo-mutants, and what its status and the files of the pass directory decide ---
# The recipe text is cut out of the justfile and rendered (its `{{ }}` expressions, the tool path, /target, /tmp-tests and the cgroup file are replaced by folders of this
# self-test); cargo, just and cargo-mutants are stubs that log their arguments and environment. The statuses are those of docs/dev.md, "Group-run mutants": 0, 2, 3 pass
# through, 4 the unmutated baseline fails, 28 files that stay in the pass directory after a green cargo-mutants or a rise of the OOM-kill counter, 65 no mutant, 67 a changed node.
stub=$work/stub
mkdir -p "$stub/bin"
# compile_fail_problems <root>: the pass leaves the binaries `*_ui` out, so the files that use trybuild must be exactly the test binaries of that name, no other target or package may end so, and such a file includes no module (it could hold another kind of test).
compile_fail_problems() {
    local uses named
    uses=$(cd "$1" && grep -rl --include='*.rs' 'trybuild::' crates apps | LC_ALL=C sort) || true
    named=$(cd "$1" && { find crates apps -regextype posix-extended -regex '[^/]+/[^/]+/(tests|src/bin)/[^/]*_ui(\.rs|/main\.rs)'; grep -rlE --include=Cargo.toml '^name = "[^"]*[-_]ui"' crates apps || true; } | LC_ALL=C sort)
    [[ -n $uses && $uses == "$named" ]] || echo "the files that use trybuild (<) are not the test binaries named _ui (>): $(diff <(echo "$uses") <(echo "$named"))"
    ! (cd "$1" && xargs -r grep -HnE '^[[:space:]]*(pub(\([a-z ]+\))? )?mod |include!' <<<"$uses") || echo "a compile-fail binary includes a module or a file"
}
problems=$(compile_fail_problems "$root")
[[ -z $problems ]] || fail "compile-fail tests: $problems"
# The control: one good binary, then beside it a trybuild binary of another name, a `_ui` binary without trybuild, trybuild in a unit test, a program and a package named `_ui`, and a good file that includes a module.
mkdir -p "$work/names/apps" "$work/names/crates/a/tests"; echo 'trybuild::TestCases::new();' >"$work/names/crates/a/tests/x_ui.rs"
[[ -z $(compile_fail_problems "$work/names") ]] || fail "one trybuild binary named _ui is refused"
for row in 'tests/cases.rs trybuild::' 'tests/y_ui.rs none' 'src/lib.rs trybuild::' 'src/bin/z_ui.rs none' 'Cargo.toml name = "b-ui"' 'tests/y_ui.rs mod other; // trybuild::'; do
    rm -rf "$work/names/crates/b"; mkdir -p "$work/names/crates/b/tests" "$work/names/crates/b/src/bin"; echo "${row#* }" >"$work/names/crates/b/${row%% *}"
    [[ -n $(compile_fail_problems "$work/names") ]] || fail "the compile-fail check passes with '$row'"
done
cat >"$stub/bin/cargo" <<'EOF'
#!/usr/bin/env bash
case $1 in
tree)
    names=$STUB_CLOSURE
    [[ " $* " != *" --workspace "* ]] || names=$STUB_MEMBERS
    for name in $names; do printf 'pigeon-%s v0.0.0 (%s/crates/%s)\n' "$name" "$PWD" "$name"; done ;;
nextest)
    if [[ $2 == list ]]; then echo "pigeon-x::it a::b"; exit 0; fi
    { printf 'cargo'; printf ' %s' "$@"; printf '\n'; } >>"$STUB_CALLS"
    exit 0 ;;
esac
EOF
cat >"$stub/bin/just" <<'EOF'
#!/usr/bin/env bash
case $3 in
node-prebuild)
    mkdir -p "$CARGO_TARGET_DIR/prebuilt" "$CARGO_TARGET_DIR/debug"
    echo node >"$CARGO_TARGET_DIR/prebuilt/pigeon-node"
    printf '%s/debug/pigeon-node: %s/crates/node/src/main.rs\n' "$CARGO_TARGET_DIR" "$PWD" >"$CARGO_TARGET_DIR/debug/pigeon-node.d" ;;
esac
EOF
cat >"$stub/bin/cargo-mutants" <<'EOF'
#!/usr/bin/env bash
if [[ " $* " == *" --list "* ]]; then echo "$*" >>"$STUB_CALLS.list"; for ((i = 0; i < ${STUB_COUNT:-3}; i++)); do echo "mutant $i"; done; exit 0; fi
{ printf 'cargo-mutants'; printf ' %s' "$@"; printf '\n'; echo "env TMPDIR=${TMPDIR-unset} CARGO_INCREMENTAL=${CARGO_INCREMENTAL-unset}"; echo "tmpdir at start: $(ls -A "${TMPDIR:-/nonexistent}" 2>/dev/null | tr '\n' ' ')"; } >>"$STUB_CALLS"
if [[ -z ${STUB_NO_OUT:-} ]]; then
    out=""; while [[ $# -gt 0 ]]; do [[ $1 != --output ]] || out=$2; shift; done
    mkdir -p "$out/mutants.out/log"
    head=$'\n*** a.rs:1:1: replace f with ()\n\n*** mutation diff:\n--- a.rs\n+++ replace f with ()\n\n\n*** cargo nextest run --no-run\n'"${STUB_COMP-   Compiling pigeon-x v0.1.0}"$'\n'
    case ${STUB_SIGNAL:-} in
    cargo) log="${head}process did not exit successfully: rustc (signal: 9, SIGKILL: kill)"; summary=Unviable ;;
    link) log="${head}error: linking with cc failed: signal: 9 (SIGKILL)"; summary=Unviable ;;
    compile) log="${head}error[E0308]: mismatched types"; summary=Unviable ;;
    caught) log="${head} FAIL [   0.1s] t::a (signal: 9, SIGKILL: kill)"; summary=CaughtMutant ;;
    full) log="${head}No space left on device (os error 28)"; summary=Unviable ;;
    *) log="${head}${STUB_LINE- FAIL [   0.1s] t::a}"; summary=CaughtMutant ;;
    esac
    for ((i = 0; i < ${STUB_COUNT:-3} - ${STUB_SHORT:-0}; i++)); do
        printf '%s\n' "$log" >"$out/mutants.out/log/m$i.log"
        printf '%s{"scenario":{"Mutant":{"name":"mutant %d"}},"summary":"%s","log_path":"log/m%d.log"}' "${rows:+,}" "$i" "$summary" "$i"; rows=1
    done | { printf '{"outcomes":['; cat; printf ']}'; } >"$out/mutants.out/outcomes.json"
fi
case ${STUB_OOM:-} in rise) printf 'oom_kill 8\n' >"$STUB_MEMEVENTS" ;; gone) rm -f "$STUB_MEMEVENTS" ;; esac
[[ -z ${STUB_LEAK:-} ]] || head -c 4096 /dev/zero >"$TMPDIR/leak.bin"
[[ -z ${STUB_LOCK:-} ]] || : >"$TMPDIR/pigeon-cli-argon2-slot-0.lock"
[[ -z ${STUB_NODE:-} ]] || echo changed >"$CARGO_TARGET_DIR/prebuilt/pigeon-node"
exit "${STUB_CM_EXIT:-0}"
EOF
chmod +x "$stub/bin/cargo" "$stub/bin/just" "$stub/bin/cargo-mutants"
write_tmp_fakes "$stub/bin"
live_recipe() { # <justfile>: the body of the recipe `mutants`, rendered for the stubs
    python3 -I -B - "$1" "$stub" <<'PY'
import re
import sys

lines = open(sys.argv[1], encoding="utf-8").read().split("\n")
stub = sys.argv[2]
start = [i for i, line in enumerate(lines) if line.startswith("mutants package mode option=")]
if len(start) != 1:
    sys.exit("selftest: the recipe mutants is not in the justfile exactly once")
body = []
for line in lines[start[0] + 1:]:
    if line and not line.startswith(" "):
        break
    body.append(line[4:] if line.startswith("    ") else line)
text = "\n".join(body)
text = text.replace("package={{ quote(package) }} mode={{ quote(mode) }} option={{ quote(option) }}", "package=$1 mode=$2 option=${3:-}")
text = text.replace("{{ quote(just_executable()) }} --justfile {{ quote(justfile()) }}", "just --justfile x")
text = text.replace("/opt/cargo-mutants/bin/cargo-mutants", stub + "/bin/cargo-mutants").replace("/tmp-tests", stub + "/tmp-tests").replace("/sys/fs/cgroup/memory.events", stub + "/memory.events")
text = re.sub(r"(?<![\w.])/target/", stub + "/target/", text)
if "{{" in text:
    sys.exit("selftest: a just expression is left in the rendered recipe")
sys.stdout.write(text + "\n")
PY
}
# stub_run <recipe file> <package> <NAME=value>...: one run of the recipe in the repository root; output in $stub/out, status in $stub/status, the stubs' calls in $stub/calls (NO_TMPFS=1: no tmpfs folder; MODE=daemon;
# OLD_CLEAN=1: the earlier pass of `iterate` holds kills only; DEFAULT=<kill|miss|nocompile|unviable|signal>,...: the finished default pass of run1 on this diff, one mutant per word; STAMP=<text>: its stamp file instead, none: no stamp; KEEP=1: the files of the run before stay).
stub_run() {
    local recipe=$1 package=$2 status=0 mode=default option="" assignment default="" stamp="" kind rows=() old=() n=0; shift 2
    local -A row=([kill]=CaughtMutant=built [miss]=MissedMutant=none [nocompile]=CaughtMutant=fail [unviable]=Unviable=none [signal]=Unviable=sigkill)
    for assignment in "$@"; do
        [[ $assignment != MODE=* ]] || mode=${assignment#MODE=}; [[ $assignment != OPTION=* ]] || option=${assignment#OPTION=}
        [[ $assignment != DEFAULT=* ]] || default=${assignment#DEFAULT=}; [[ $assignment != STAMP=* ]] || stamp=${assignment#STAMP=}
    done
    chmod -R u+w "$stub/tmp-tests" "$stub/target" 2>/dev/null || true
    rm -f "$stub/calls" "$stub/calls.list"; [[ " $* " == *" KEEP=1 "* ]] || rm -rf "$stub/target" "$stub/tmp-tests"
    mkdir -p "$stub/target/mut" "$stub/tmp-tests"
    [[ " $* " != *" NO_TMPFS=1 "* ]] || rmdir "$stub/tmp-tests"
    # STALE=1: a file and a dotfile of a killed earlier pass are in the test mount; UNREMOVABLE=1: so is a folder that cannot be emptied (mode 0500 with a file in it).
    [[ " $* " != *" STALE=1 "* ]] || { head -c 4096 /dev/zero >"$stub/tmp-tests/stale.bin" && head -c 4096 /dev/zero >"$stub/tmp-tests/.hidden-stale"; }
    [[ " $* " != *" UNREMOVABLE=1 "* ]] || { mkdir -p "$stub/tmp-tests/locked" && : >"$stub/tmp-tests/locked/file" && chmod 0500 "$stub/tmp-tests/locked"; }
    printf -- '--- a/crates/%s/src/kdf.rs\n+++ b/crates/%s/src/kdf.rs\n@@ -1 +1 @@\n+fn f() {}\n' "${package#pigeon-}" "${package#pigeon-}" >"$stub/target/mut/$package.diff"
    if [[ -n $default ]]; then
        for kind in ${default//,/ }; do rows+=("mutant $n=${row[$kind]}"); n=$((n + 1)); done
        mk_pass "$stub/target/mut/$package/default" "${rows[@]}"; printf 'mutant %s\n' $(seq 0 $((n - 1))) >"$stub/target/mut/$package.list"
        [[ $stamp == none ]] || printf '%s\n' "${stamp:-run1 $(sha256sum <"$stub/target/mut/$package.diff" | cut -d' ' -f1)}" >"$stub/target/mut/$package/default/stamp"
    fi
    if [[ $option == iterate ]]; then [[ " $* " == *" OLD_CLEAN=1 "* ]] || old=("$@"); env STUB_CALLS=/dev/null "${old[@]}" "$stub/bin/cargo-mutants" mutants --output "$stub/target/mut/$package/$mode" || true; fi
    # The cgroup file holds oom_kill 7 among lines that must not count; NO_COUNTER=1: no counter, NO_CGROUP=1: no file.
    printf 'oom 0\nx_oom_kill 5\noom_kill 7\noom_group_kill 3\n' >"$stub/memory.events"
    [[ " $* " != *" NO_COUNTER=1 "* ]] || printf 'oom 0\noom_group_kill 3\n' >"$stub/memory.events"
    [[ " $* " != *" NO_CGROUP=1 "* ]] || rm "$stub/memory.events"
    # shellcheck disable=SC2031 # the PATH of the fake grep of ms7 was changed in a subshell only; this read is the real one
    (cd "$root" && env -i PATH="$stub/bin:$PATH" HOME="$work" CARGO_TARGET_DIR="$stub/target" STUB_CALLS="$stub/calls" STUB_TMPFS_DIR="$stub/tmp-tests" STUB_MEMEVENTS="$stub/memory.events" STUB_MEMBERS="crypto sdk cli store node" \
        STUB_CLOSURE="node crypto" "$@" bash "$recipe" "$package" "$mode" "$option" >"$stub/out" 2>&1) || status=$?
    echo "$status" >"$stub/status"
}
stub_status() { cat "$stub/status"; }
# expect_stub <what> <status> <fixed text>...: the status and each text in the output or the calls ('!' before a text: it must not be there)
expect_stub() {
    local what=$1 want=$2 text; shift 2
    [[ $(stub_status) -eq $want ]] || { echo "recipe, $what: status $(stub_status), want $want: $(tail -n 3 "$stub/out" | tr '\n' ' ')"; return; }
    for text in "$@"; do
        if [[ $text == '!'* ]]; then
            ! grep -qF -- "${text#!}" "$stub/out" "$stub/calls" 2>/dev/null || echo "recipe, $what: '${text#!}' is in the output or the calls"
        else
            grep -qF -- "$text" "$stub/out" "$stub/calls" 2>/dev/null || echo "recipe, $what: '$text' is not in the output or the calls"
        fi
    done
}
recipe_problems() { # <rendered recipe>: what a run of the recipe does wrong
    local r=$1 assignments dir=$stub/tmp-tests prio=$stub/target/mut/pigeon-crypto/default/priority.toml cm line assignment kind text
    local -A owner=([none]=STUB_LINE= [hung]=$'STUB_LINE= TIMEOUT [  20s] t::b\n FAIL [  0.1s] t::a' [stale]=STUB_COMP= [full]=STUB_SIGNAL=full [short]=STUB_SHORT=1)
    # A pass: the mutated package only (no test package, no timeout flag, no recipe baseline), the copy without .git, the order and node-set filter after the `--` (as for the baseline of cargo-mutants), TMPDIR, the priority file.
    stub_run "$r" pigeon-crypto
    expect_stub "a pass" 0 "mutants: before cargo-mutants:" "mutants: after cargo-mutants:" "--package pigeon-crypto" "--copy-vcs=false" "--tool-config-file pigeon-mutants:$prio" \
        "!--test-package" "!--test-workspace" "!--minimum-test-timeout" "!--timeout" "!--baseline" "!--iterate" "!cargo nextest run" "!baseline over" "env TMPDIR=$dir"
    [[ -s $prio ]] || echo "recipe, a pass: the priority file is not in the pass output folder ($prio)"
    [[ -d $dir && -z $(ls -A "$dir") ]] || echo "recipe, a pass: $dir is gone or not empty after the run"
    cm=$(grep -m1 '^cargo-mutants' "$stub/calls" || true)
    [[ $cm == "cargo-mutants mutants --config tools/dev/mutants.toml --in-diff $stub/target/mut/pigeon-crypto.diff --package pigeon-crypto --test-tool nextest -j 1 --copy-target=false --copy-vcs=false --output $stub/target/mut/pigeon-crypto/default -- -E not (binary(/_ui$/) | "*") --tool-config-file pigeon-mutants:$prio --no-tests=fail --fail-fast" ]] || echo "recipe, a pass: the cargo-mutants call is '$cm'"
    stub_run "$r" pigeon-crypto OPTION=iterate
    expect_stub "the iterate option" 0 "--iterate --output" "mutants: iterate: on"; [[ $(grep -m1 '^cargo-mutants' "$stub/calls" | sed 's/ --iterate//') == "$cm" ]] || echo "recipe, iterate: the call differs from a pass by more than --iterate"
    stub_run "$r" pigeon-crypto OPTION=bogus; expect_stub "an unknown third argument" 2 "'iterate' or 'survivors'" "!cargo-mutants mutants"
    # The daemon pass of a gate run tests the survivors of the default pass of the same run on the same diff and nothing else (`MS_SURVIVORS=1 ms_join`); a stamp of another run or diff, none, or an unviable row ended by a signal is exit 2, no call.
    stub_run "$r" pigeon-crypto MUTANTS_RUN_ID=run1; expect_stub "a default pass stamps its run and diff" 0 "!--iterate"
    [[ -f $stub/target/mut/pigeon-crypto/default/stamp && $(<"$stub/target/mut/pigeon-crypto/default/stamp") == "run1 $(sha256sum <"$stub/target/mut/pigeon-crypto.diff" | cut -d' ' -f1)" ]] || echo "recipe, a default pass: its stamp is not the run and the sha256 of the diff"
    survivors=(MODE=daemon MUTANTS_RUN_IGNORED=only OPTION=survivors MUTANTS_RUN_ID=run1)
    stub_run "$r" pigeon-crypto "${survivors[@]}" DEFAULT=kill,miss,nocompile,unviable
    expect_stub "a daemon pass of the survivors" 0 "mutants: daemon pass: 2 survivors" "--iterate --output $stub/target/mut/pigeon-crypto/daemon" "--no-tests=fail --fail-fast --run-ignored only" "!--max-fail"
    [[ $(<"$stub/target/mut/pigeon-crypto/daemon/mutants.out/caught.txt") == $'mutant 0\nmutant 3' ]] || echo "recipe, a daemon pass of the survivors: the mutants it skips are not the killed and the unviable one"
    stub_run "$r" pigeon-crypto "${survivors[@]}" DEFAULT=kill,kill,unviable
    expect_stub "a default pass that killed every mutant" 0 "daemon pass skipped" "!cargo-mutants mutants"; [[ -e $stub/target/mut/pigeon-crypto/daemon/skipped ]] || echo "recipe, a skipped daemon pass: no skipped file"
    for assignment in "STAMP=run1 $(printf x | sha256sum | cut -d' ' -f1)" MUTANTS_RUN_ID=run2 STAMP=none; do stub_run "$r" pigeon-crypto "${survivors[@]}" DEFAULT=kill,miss "$assignment"; expect_stub "a default pass of another diff or run, or with no stamp ($assignment)" 2 "not written by this run on this diff" "!cargo-mutants mutants"; done
    for assignment in MUTANTS_RUN_ID= MODE=default; do stub_run "$r" pigeon-crypto "${survivors[@]}" DEFAULT=kill,miss "$assignment"; expect_stub "survivors outside the daemon pass of a gate run ($assignment)" 2 "survivors is the daemon pass of a gate run" "!cargo-mutants mutants"; done
    stub_run "$r" pigeon-crypto "${survivors[@]}" DEFAULT=kill,signal; expect_stub "a default pass with a build that a signal ended" 2 "a signal ended" "!cargo-mutants mutants"
    for assignment in STUB_SIGNAL=cargo STUB_LINE= STUB_LINE=$' TIMEOUT [  20s] t::b\n FAIL [  0.1s] t::a' STUB_SIGNAL=full STUB_COMP= STUB_NO_OUT=1; do stub_run "$r" pigeon-crypto OPTION=iterate "$assignment"; expect_stub "iterate after $assignment" 2 "run the full scope" "!cargo-mutants mutants"; done
    # The owner's call (no run id) ends with the verdict of the gate on its new folder, whatever the earlier folder of `iterate` held; with a run id the status of cargo-mutants stays.
    while IFS='|' read -r -u 3 line assignment kind text; do
        stub_run "$r" pigeon-crypto OLD_CLEAN=1 "$assignment" "${owner[$kind]}"
        expect_stub "the owner's check ($assignment $kind)" "$line" "cargo-mutants mutants" "!run the full scope" "$text"
    done 3<<'OWNER'
2|OPTION=|none|mutant 0: default=caught with no FAIL line
2|OPTION=|hung|mutant 2: default=caught with a TIMEOUT line
2|OPTION=iterate|none|no FAIL: ['log/m0.log'
2|OPTION=iterate|hung|TIMEOUT: ['log/m0.log'
2|OPTION=iterate|stale|/log/m0.log
28|OPTION=|full|DISK-FULL
28|OPTION=iterate|full|DISK-FULL
1|OPTION=|short|: lost: mutant 2
1|STUB_CM_EXIT=3|short|: lost: mutant 2
OWNER
    for kind in "${!owner[@]}"; do stub_run "$r" pigeon-crypto MUTANTS_RUN_ID=run1 "${owner[$kind]}"; expect_stub "the same rows with a run id ($kind)" 0 "cargo-mutants mutants"; done
    stub_run "$r" pigeon-crypto CARGO_INCREMENTAL=0; expect_stub "CARGO_INCREMENTAL=0 in the environment (every pass builds incrementally)" 0 "CARGO_INCREMENTAL=1" "!CARGO_INCREMENTAL=0"
    # Scopes beside each other share the test mount: with MUTANTS_TMP_SHARED=1 the recipe keeps TMPDIR=/tmp-tests but neither empties it nor counts its bytes (the gate run does, once); any other value is refused.
    stub_run "$r" pigeon-crypto MUTANTS_TMP_SHARED=1 STALE=1; expect_stub "a shared test mount" 0 "tmpdir at start: .hidden-stale stale.bin" "env TMPDIR=$dir" "!bytes in the files of" "!DISK-FULL-RISK"; [[ -e $dir/stale.bin ]] || echo "recipe, a shared test mount: the recipe emptied it"
    stub_run "$r" pigeon-crypto MUTANTS_TMP_SHARED=2; expect_stub "MUTANTS_TMP_SHARED=2" 2 "MUTANTS_TMP_SHARED is empty or 1" "!cargo-mutants mutants"
    # A list for the daemon pass needs no setting of that pass: it ends before the checks of the test set.
    stub_run "$r" pigeon-crypto MODE=daemon OPTION=list; expect_stub "a daemon list without MUTANTS_RUN_IGNORED" 0 "mutants: 3 mutants listed" "!cargo-mutants mutants"
    # A part of a split scope: the call of a pass plus `--shard`, a folder and a stamp of its own; it reads the full list, never writes it and never calls for one.
    local part=(MUTANTS_RUN_ID=run1 MUTANTS_TMP_SHARED=1 KEEP=1 STALE=1) mut=$stub/target/mut/pigeon-crypto k
    stub_run "$r" pigeon-crypto OPTION=list; cp "$mut.list" "$stub/full.list"
    for k in 0 1; do
        stub_run "$r" pigeon-crypto "${part[@]}" MUTANTS_SHARD=$k/2; expect_stub "part $k/2" 0 "--shard $k/2 --output $mut/default.${k}of2 " "mutants: 3 mutants in scope, this pass runs part $k/2"
        [[ $(grep -s '^cargo-mutants' "$stub/calls" | sed "s# --shard $k/2##; s#/default\.${k}of2#/default#g") == "$cm" && ! -e $stub/calls.list && $(cat "$mut/default.${k}of2/stamp" 2>&1) == "run1 $(sha256sum <"$mut.diff" | cut -d' ' -f1) $k/2" ]] \
            || echo "recipe, part $k/2: the call is not the one of a pass with --shard, a list was made or the stamp is wrong"
    done
    cmp -s "$mut.list" "$stub/full.list" && [[ -e $mut/default.0of2/mutants.out && -e $mut/default.1of2/mutants.out ]] || echo "recipe, two parts: the full list changed or a part removed the folder of the other"
    for line in 2/2 0/4 x "0/2 MODE=daemon MUTANTS_RUN_IGNORED=only" "0/2 OPTION=iterate" "0/2 OPTION=list" "0/2 MUTANTS_RUN_ID=" "0/2 MUTANTS_TMP_SHARED="; do
        read -r -a assignments <<<"MUTANTS_SHARD=$line"; stub_run "$r" pigeon-crypto "${part[@]}" "${assignments[@]}"
        expect_stub "a refused part ($line)" 2 "MUTANTS_SHARD is k/n" "!cargo-mutants mutants"; [[ -e $dir/stale.bin && ! -e $stub/calls.list ]] || echo "recipe, a refused part ($line): a list was made or the test mount was emptied"
    done
    rm "$mut.list"; stub_run "$r" pigeon-crypto "${part[@]}" MUTANTS_SHARD=0/2; expect_stub "a part without the full list" 2 "writes the full list before the first part" "!cargo-mutants mutants"
    # The OOM killer: a rise of the oom_kill counter over the pass is exit 28 whatever the status of cargo-mutants; a counter that cannot be read, before or after, is no pass.
    stub_run "$r" pigeon-crypto STUB_OOM=rise; expect_stub "an OOM kill during the pass" 28 "OOM-KILL: oom_kill rose from 7 to 8"
    stub_run "$r" pigeon-crypto STUB_OOM=rise STUB_CM_EXIT=4; expect_stub "an OOM kill beside a failed baseline" 28 "OOM-KILL"
    stub_run "$r" pigeon-crypto STUB_OOM=gone; expect_stub "a counter that cannot be read after the pass" 28 "no oom_kill counter"
    for assignment in NO_CGROUP=1 NO_COUNTER=1; do stub_run "$r" pigeon-crypto "$assignment"; expect_stub "no OOM-kill counter before the pass ($assignment)" 28 "OOM-kill counter of the cgroup cannot be read" "!cargo-mutants mutants"; done
    # The daemon pass: the same rule (the mutated package only), the daemon filter without the node set, the ignored tests.
    stub_run "$r" pigeon-crypto MODE=daemon MUTANTS_RUN_IGNORED=only
    expect_stub "a daemon pass" 0 ") & not (binary(/_ui\$/) | " "--package pigeon-crypto" "!--test-package" "!--test-workspace" "--no-tests=fail --fail-fast --run-ignored only" "env TMPDIR=$stub/tmp-tests"
    # Statuses of cargo-mutants pass through (4 is its own baseline failing in the copy, before a mutant runs); a scope of 0 mutants is 65 and runs no cargo-mutants.
    stub_run "$r" pigeon-crypto STUB_COUNT=0
    expect_stub "a scope of 0 mutants" 65 "NO-MUTANTS" "!--fail-fast"
    for line in 0 2 3 4; do
        stub_run "$r" pigeon-crypto STUB_CM_EXIT=$line
        expect_stub "cargo-mutants status $line" "$line" "cargo-mutants mutants"
    done
    # Files that stay in the pass directory: 28 after a green cargo-mutants; a red status stays and the growth is printed; an empty lock file is no growth.
    stub_run "$r" pigeon-crypto STUB_LEAK=1
    expect_stub "files left by a green cargo-mutants" 28 "DISK-FULL-RISK" "4096 leak.bin"
    [[ -d $dir && -z $(ls -A "$dir") ]] || echo "recipe, files left by a green cargo-mutants: the test mount is gone or not empty after the run"
    stub_run "$r" pigeon-crypto STUB_LEAK=1 STUB_CM_EXIT=2
    expect_stub "files left by a red cargo-mutants" 2 "DISK-FULL-RISK" "4096 leak.bin"
    # The test mount is emptied before cargo-mutants (a stale file would hide in the growth check) and its folder stays; a mount that cannot be emptied, or is no tmpfs of root with mode 1777, is exit 2 and no call.
    stub_run "$r" pigeon-crypto STALE=1
    expect_stub "a file and a dotfile of an earlier pass in the test mount" 0 "tmpdir at start: " "!4096 bytes in the files of" "!DISK-FULL-RISK" "!stale.bin" "!.hidden-stale"
    stub_run "$r" pigeon-crypto UNREMOVABLE=1
    expect_stub "a test mount that cannot be emptied" 2 "cannot empty" "!cargo-mutants mutants"
    chmod -R u+w "$stub/tmp-tests" 2>/dev/null || true
    for assignment in STUB_NO_MOUNT=1 STUB_FSTYPE=ext4 STUB_TMPFS_OWNER=1000 STUB_TMPFS_MODE=755 STUB_TMPFS_MODE=777; do
        stub_run "$r" pigeon-crypto STALE=1 "$assignment"
        expect_stub "a test mount refused by $assignment" 2 "not the tmpfs mount" "!cargo-mutants mutants"
        [[ -e $dir/stale.bin ]] || echo "recipe, a test mount refused by $assignment: the folder was emptied before the refusal"
    done
    stub_run "$r" pigeon-crypto STUB_LOCK=1
    expect_stub "an empty lock file made by cargo-mutants (tests keep such files by design)" 0 "!DISK-FULL-RISK"
    # A set CARGO_MUTANTS_* variable is refused before any tool runs, the one that would run several jobs included; without the tmpfs the run has no TMPDIR.
    for assignment in CARGO_MUTANTS_MINIMUM_TEST_TIMEOUT=1 CARGO_MUTANTS_JOBS=2; do stub_run "$r" pigeon-crypto "$assignment"; expect_stub "$assignment" 2 "a CARGO_MUTANTS_* variable is set" "!cargo-mutants mutants"; done
    stub_run "$r" pigeon-crypto NO_TMPFS=1
    expect_stub "a pass without the tmpfs" 0 "env TMPDIR=unset" "!bytes free"
    # A mutant build that a signal ended is Unviable for cargo-mutants (cargo exits 101): no verdict, exit 28, whatever its finished status and in the daemon pass too; a compile error, a kill and a failed baseline stay as they were; unreadable outcomes are exit 1.
    for line in STUB_SIGNAL=cargo STUB_SIGNAL=link "STUB_SIGNAL=cargo STUB_CM_EXIT=2" "STUB_SIGNAL=cargo STUB_CM_EXIT=3" "STUB_SIGNAL=cargo MODE=daemon MUTANTS_RUN_IGNORED=only"; do
        read -r -a assignments <<<"$line"; stub_run "$r" pigeon-crypto "${assignments[@]}"
        expect_stub "a mutant build ended by a signal ($line)" 28 "SIGNAL-DEATH" "log/m0.log"
    done
    stub_run "$r" pigeon-crypto STUB_SIGNAL=cargo STUB_CM_EXIT=4
    expect_stub "a failed baseline keeps its status" 4 "!SIGNAL-DEATH"
    stub_run "$r" pigeon-crypto STUB_SIGNAL=compile
    expect_stub "an unviable mutant that does not compile" 0 "!SIGNAL-DEATH"
    stub_run "$r" pigeon-crypto STUB_SIGNAL=caught
    expect_stub "a kill whose test output names a signal" 0 "!SIGNAL-DEATH"
    for assignment in OPTION= MUTANTS_RUN_ID=run1; do
        stub_run "$r" pigeon-crypto STUB_NO_OUT=1 "$assignment"; expect_stub "no outcomes after a finished cargo-mutants ($assignment)" 1 "cannot read the outcomes"
    done
    # A scope that keeps the prebuilt node proves it unchanged before and after cargo-mutants (67 above every other status) and leaves out the compile-fail tests only.
    stub_run "$r" pigeon-store
    expect_stub "a scope that keeps the node" 0 "unchanged after the node step" "unchanged after cargo-mutants" "-- -E not (binary(/_ui\$/)) --tool-config-file" "compile-fail tests left out: "
    stub_run "$r" pigeon-store STUB_NODE=1 STUB_CM_EXIT=2
    expect_stub "a node changed by cargo-mutants" 67 "PREBUILT-CHANGED"
}
live_recipe "$JUSTFILE_UNDER_TEST" >"$stub/recipe.sh" || fail "the recipe mutants cannot be rendered"
problems=$(recipe_problems "$stub/recipe.sh")
[[ -z $problems ]] || fail "recipe mutants with stubbed tools: $problems"
# One change of the recipe at a time (the rule it breaks is named): every one must make a row above red.
# shellcheck disable=SC2016 # sed programs, nothing expands
text_plants recipe_problems "$stub/recipe.sh" 's/ \&\& \$mode == default \]\]; then$/ \&\& $mode == none ]]; then/' '/^ *kill_rule_read .* || rule=/d' 's/\$rule -ne 28 /0 -ne 28 /' 's/ || mutants_status=2$/ || true/' 's/if \[\[ \$option != iterate \]\]; then/if true; then/' 's/\[\[ -z \${MUTANTS_RUN_ID:-} && \$mode/[[ $mode/' 's/status == 28 ? 28 : 1/1/' 's/^ *\[\[ \$rule -ne 2 \]\] || exit 1$/true/' \
    's/== "logs without a Compiling line: "\$'"'"'\\n/== *$'"'"'\\n/' '/^ *\[\[ \$evidence == /d' '/^ *dead=\$(ms_signal_deaths /d' 's/ || fail "\$previous holds a row/ || echo "$previous holds a row/' 's/ "\${iterate\[@\]}"//' 's/\[\[ \$option != iterate \]\] ||/true ||/' '/^ *\[\[ -f \$first\/stamp && /d' 's/ \&\& -n \${MUTANTS_RUN_ID:-} \]\]/ ]]/' '/^ *dead=\$(ms_signal_deaths "\$first/d' '/^ *printf .%s %s%s\\n. "\${MUTANTS_RUN_ID:-}"/d' 's/grep -vxFf <(printf .%s\\n. "\$survivors") /cat /' 's/ --no-tests=fail --fail-fast/ --fail-fast/' 's/ "\${order_args\[@\]}" --no-tests=fail/ --no-tests=fail/' 's/ --copy-vcs=false//' '/^ *export TMPDIR=\$tmpdir$/d' \
    's/^packages=(--package "\$package")$/packages=(--package "$package" --test-package pigeon-sdk)/' 's/ "\${filter_args\[@\]}" "\${order_args\[@\]}"/ "${order_args[@]}"/' \
    's/\[\[ \$tmp_used -gt \$tmp_before \]\]/[[ 0 -gt 1 ]]/' 's/|| exit 28$/|| exit 1/' 's/\[\[ \$mutants_status -ne 0 \]\] || exit 28/exit 28/' \
    "/^\[\[ -z \$(compgen -e | grep -E '\^CARGO_MUTANTS_' || true) \]\]/d" 's/\[\[ \$count -gt 0 \]\]/[[ $count -ge 0 ]]/' \
    's/ || pn_check_unchanged "\$node_sha" "\$prebuilt_dir" "cargo-mutants" || exit \$?//' 's/ || pn_check_unchanged "\$node_sha" "\$prebuilt_dir" "the node step" || exit \$?//' \
    's/; \[\[ -z \$tmpdir \]\] || find "\$tmpdir" -mindepth 1 -delete || true//' 's/|| find "\$tmpdir" -mindepth 1 -delete || true/|| rm -rf "$tmpdir" || true/' 's#/\$package/\$pass/priority.toml#/$package-$mode-priority.toml#' \
    's/\${node_set:+ | \$node_set}//' "s/^compile_fail=.*/compile_fail='binary(\/_ui\/)'/" 's/(\$compile_fail\${node_set/(none()${node_set/' 's/\${filter:+(\$filter) & }//' 's/^packages=(--package "\$package")$/packages=(--package "$package" --test-workspace)/' \
    's/-mindepth 1 -delete || fail "cannot empty/-mindepth 1 -delete || echo "cannot empty/' 's/^ *find [^ ]*tmp-tests -mindepth 1 -delete || fail "cannot empty [^ ]*"$/true/' 's/^ *ms_tmp_mount_check .*$/true/' 's/^ *tmpdir=\(.*\)tmp-tests$/    tmpdir=\1tmp-tests\/x/' '\#"\$kept" | sed -n#d' 's/ --fail-fast "\${extra\[@\]}" || mutants_status/ --fail-fast || mutants_status/' \
    '/^ *oom_before=/d' 's/ || { echo "mutants: the OOM-kill counter[^}]*exit 28; }/ || oom_before=0/' 's/no pass without it" >&2; exit 28; }/no pass without it" >\&2; exit 2; }/' 's/\[\[ \$oom_after -eq \$oom_before \]\]/true/' 's/oom_after=\$(ms_oom_kills \([^)]*\)) || exit 28/oom_after=$(ms_oom_kills \1) || oom_after=$oom_before/' 's/run again" >&2; exit 28; }$/run again" >\&2; exit 1; }/' \
    's/ -j 1 / -j 2 /' 's/ --fail-fast "\${extra/ --max-fail=1:immediate "${extra/' 's/ --fail-fast "\${extra\[@\]}"/& --max-fail=1:immediate/' 's/extra=(--run-ignored only)/extra=(--run-ignored only --max-fail=1:immediate)/' 's/(--tool-config-file "pigeon-mutants:\$priority_file")/(--config-file "$priority_file")/' '/^ *export CARGO_INCREMENTAL=1$/d' 's/export CARGO_INCREMENTAL=1/export CARGO_INCREMENTAL=0/' 's/MUTANTS_TMP_SHARED:-} == 1 \]\]; then/MUTANTS_TMP_SHARED:-} == 2 ]]; then/' '/MUTANTS_TMP_SHARED == 1 \]\] || fail/d' \
    's/^if \[\[ \$option == list \]\]; then$/if [[ $option == list \&\& -n ${MUTANTS_RUN_IGNORED:-} ]]; then/' 's/ --copy-vcs=false)$/ --copy-vcs=false "${shard[@]}")/' 's/if \[\[ -n \${MUTANTS_SHARD:-} \]\]; then count=/if false; then count=/' 's/\${MUTANTS_SHARD:+ \$MUTANTS_SHARD}//' \
    's/^\( *\)pass=default\..*$/\1:/' 's/ && BASH_REMATCH\[1\] -lt BASH_REMATCH\[2\]//' 's/(\[1-3\])\$/([1-4])$/' '/^ *\[\[ \$MUTANTS_SHARD =~ /d' 's/ && \$mode == default && -z \$option/ \&\& -z $option/' 's/ && -z \$option && -n/ \&\& -n/' 's/ && -n \${MUTANTS_RUN_ID:-} && / \&\& /' 's/ && \${MUTANTS_TMP_SHARED:-} == 1 \]\]/ ]]/' '/^ *\[\[ -s [^ ]*\.list \]\] || fail/d' \
    's/ || signal_status=\$?$/ || true/' 's/mutants_status -eq 0 || \$mutants_status -eq 2 || \$mutants_status -eq 3/mutants_status -eq 0/' 's/exit 28 ;;$/exit 1 ;;/' 's/; exit 1 ;;$/ ;;/'
# A live line that takes the scope from a card argument again.
# shellcheck disable=SC2016 # the planted line is text of the justfile, not expanded here
[[ -n $(added_line_problems '    run_stage gate x -- just mutants-diff "$card" crates/core') ]] || fail "a live line that takes the scope from a card passes the wiring check"

# The gate path: tools/ is a gate path, so a change of the exclusions (tools/dev/mutants.toml) falls under the gate-path review.
gate_lists_tools() { grep -qxF 'tools/' "$1"; }
gate_lists_tools "$root/.forgejo/gate-paths.txt" || fail ".forgejo/gate-paths.txt does not list tools/"
grep -vxF 'tools/' "$root/.forgejo/gate-paths.txt" >"$work/gate-without-tools.txt"
! gate_lists_tools "$work/gate-without-tools.txt" || fail "the gate-path check passes a list without tools/"

if [[ $failures -ne 0 ]]; then
    echo "selftest: $failures failure(s)" >&2
    exit 1
fi
completed=1
echo "selftest: mutants-scope.sh ok ($plants planted bugs, $planted_files wiring plants)"
