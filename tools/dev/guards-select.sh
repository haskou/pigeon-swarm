#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Card-tier guard selector behind `just guards-card` (card PS-917, SL-HOLD-PS917 ACCEPTED-FORM and
# CORRECTION). Runs each family of `just guards` only when the files a card changed can turn it red.
#
# The three families, in the order `just guards` runs them (the recipes are in the justfile, every
# cargo line stays there):
#   self-tests  `just guards-self-tests`  the guard tool's own fmt, clippy and tests
#   scan        `just guards-scan`        the guard tool over the real workspace
#   keylint     `just guards-keylint`     the key-type lint (rustc driver, derived image)
#
# The gate is not here. `just guards` is an unconditional composition of the three recipes and
# `just ci` keeps it: no selector, variable or environment read sits on that path. Only the card
# tier (`just ci-crate`, stage `guards`, recipe `guards-card`) selects, and it selects by a CLOSED
# path table (`gs_families_for_path`): scan runs on every card, every other family runs for the paths
# of its row, and a path that matches no row selects every family. A row names what a file can
# change; it never names a shape to exclude, so a new kind of file costs time, never coverage.
#
# Inside the keylint family a second closed table (`gs_keylint_stages_for_path`, card PS-1395) selects the
# stages `selftest`, `audit` and `currency` by the same changed set; every other stage of the lint runs on every
# card. The run passes `KEYLINT_STAGES` and `KEYLINT_RESULT` to `just guards-keylint` itself and is green only
# for the result that those two promise (`gs_run_keylint`); the gate never selects.
#
# Changed set (`gs_changed_paths <base>`): `git diff` against the card base plus the untracked files
# that `.gitignore` files do not hide (`--exclude-per-directory`, not `--exclude-standard`:
# `.git/info/exclude` and `core.excludesFile` are the contributor's own files and must not hide a
# change). The card base (`gs_card_base`) is `branch.<branch>.pigeonBase` of the branch HEAD is on: the
# main commit whose content the card tree carries, written by the producer at the cut and at each
# refresh (SL-HOLD-PS1228 D1). There is no refs/heads/main fallback: the milestone branch runs far
# ahead of main, and a merge base with main counts every commit since as the card's. Every family runs
# when the set cannot be trusted: no git, a git call that fails, not a repository, another repository
# around this tree, a detached HEAD, a pigeonBase that is unset, not a full commit id, not a commit or
# not an ancestor of HEAD, a shallow clone, an unborn HEAD, an empty set, an assume-unchanged or
# skip-worktree entry, a gitlink or a path ending in `/`, one of the GIT_* location variables, an
# ignored file in source. Nothing is cached between runs. No variable, argument or just variable
# changes the selection; an argument is exit 2.
#
# The group run (`just group-run`, docs/dev.md "What the diff selects") sources this file for the same
# changed set and refuses the tree instead of widening the run (`gs_group_changed_set`): every doubt
# about the set, a refused paths.list and a changed path outside the card paths. Its path table is
# `gs_group_path_class` below, so the recipe and the self-test read one table.
#
# Output: base sha, changed count, one RAN or SKIP line per family (paths only, never git
# configuration, remote URLs or git's own messages), then the seconds per family.
#
# The cross-namespace reminder (card PS-988, review SL-PS982 finding F-B). The test of the Secret Service
# adapter against a bus in another pid namespace (`tools/dev/secret-service/cross-ns.sh`, ADR 0008 section
# 2.7) needs CAP_SYS_ADMIN and the docker socket, so it is a host step and no recipe runs it. The selector
# is the one place of the card tier that sees the changed paths, so it prints a REMIND line (at the start,
# and again at the end of a green run) when a changed path is on the closed list `gs_cross_ns_for_path`, or
# when the changed set cannot be trusted. It never changes the selection, a recipe or the exit code. The
# list over-approximates on purpose: a path match cannot see which package of the `zbus`, `rustix` or `nix`
# closure a lock or manifest edit moved (a `zvariant` bump changes the bus without naming `zbus`), and a
# reminder that is too wide costs one host run, one that is too narrow hides a T1 regression. The gate
# (`just guards`, `just ci`) has no selector and prints no reminder: docs/dev.md lists the host step there.
#
# Use (from the repository root, through ./dev in the toolchain container): bash tools/dev/guards-select.sh
# Exit codes: 0 every selected family passed, 1 one failed (later families do not run), 2 usage error.
# Docker-free self-test: bash tools/dev/guards-select-selftest.sh (first step of `just guards-card`).

# Crates whose source can invalidate the ban rows that member clippy.toml files name
# (CORRECTION F5): the owner of every `pigeon_<x>::` path in a member clippy.toml. A self-test
# compares this list with the files in both directions (`gs_check_owner_list`).
GS_OWNER_CRATES="core crypto platform sdk store"

# Closed list of workspace members, compared with the root Cargo.toml by `gs_check_member_list`.
GS_MEMBER_DIRS="crates/proto crates/crypto crates/store crates/net crates/core crates/platform crates/win32 crates/image crates/sdk crates/sdk-node crates/cli crates/node apps/client"

# The git location variables that could point the selector at another repository or index.
GS_LOCATION_VARIABLES="GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR"

# Status 0 for a path of a shape that no table can read (empty, absolute, a `.` or `..` component, a
# trailing slash, a double slash). Pure.
gs_path_is_unreadable() {
    case $1 in
        '' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*) return 0 ;;
    esac
    return 1
}

# Status 0 for a build shape, wherever it sits: a manifest, a build script, an ignore file, a toolchain
# file, a clippy configuration, or any path through a `.cargo` folder. Such a file changes what every
# guard family and every build reads (the clippycfg guard scans the whole tree for them), so both
# tables check it before their rows: one list (SL-HOLD-PS1228 D2, finding F3). Pure.
gs_is_build_shape() {
    case ${1##*/} in
        Cargo.toml | build.rs | .gitignore | rust-toolchain* | clippy.toml | .clippy.toml) return 0 ;;
    esac
    case /$1/ in
        */.cargo/*) return 0 ;;
    esac
    return 1
}

# Sets GS_ROW to `every` or to the families of the first row that matches the path. First match wins;
# no match is `every`. Pure: no file is read.
gs_families_for_path() {
    local path=$1 first rest member top owner dir
    GS_ROW=every
    if gs_path_is_unreadable "$path"; then return 0; fi
    # Checked before the rows, outside the guard tool (whose own manifest and clippy file are rows of
    # its own below).
    case $path in
        tools/guards/*) ;;
        *) if gs_is_build_shape "$path"; then return 0; fi ;;
    esac
    case $path in
        tools/guards/keylint/*) GS_ROW="self-tests scan keylint"; return 0 ;;
        tools/guards/*) GS_ROW="self-tests scan"; return 0 ;;
        docs/adr/0004-crate-graph.md | deny.toml) GS_ROW="self-tests scan"; return 0 ;;
        Cargo.lock) GS_ROW="self-tests scan keylint"; return 0 ;;
        docs/* | design/* | site/* | .config/nextest.toml) GS_ROW=scan; return 0 ;;
    esac
    case $path in
        crates/*/*/* | apps/*/*/*) ;;
        *) return 0 ;;
    esac
    first=${path%%/*}
    rest=${path#*/}
    member=${rest%%/*}
    rest=${rest#*/}
    top=${rest%%/*}
    case $top in
        src | tests | benches | examples) ;;
        *) return 0 ;;
    esac
    if [[ $first == crates ]]; then
        for owner in $GS_OWNER_CRATES; do
            if [[ $member == "$owner" ]]; then
                GS_ROW="self-tests scan keylint"
                return 0
            fi
        done
    fi
    for dir in $GS_MEMBER_DIRS; do
        if [[ $dir == "$first/$member" ]]; then
            GS_ROW="scan keylint"
            return 0
        fi
    done
    return 0
}

# Status 0 when a change to the path asks for the host step cross-ns.sh (the closed list below), status 1
# otherwise. Pure: no file is read. A path of a shape the table cannot read (empty, absolute, `..`, a
# trailing slash, a double slash) asks for it too, as `gs_families_for_path` selects every family for it.
#   Cargo.lock, Cargo.toml     the root lock and manifest: every version, feature and source of the closure
#   crates/<x>/Cargo.toml      a member manifest: it can name `zbus`, `rustix` or `nix` or switch their features
#   apps/<x>/Cargo.toml        the same for the client
#   crates/platform/<dir>/bus.rs  the Secret Service bus adapter, wherever it sits below the platform crate
#   crates/platform/<dir>/cross_namespace.rs  the test that the host step runs
#   tools/dev/secret-service/cross-ns.sh, cross-ns-daemons.sh, count-check.sh  the runner, its bus side and the
#                              count check it ends with: an edit there can turn the host step green without a test
gs_cross_ns_for_path() {
    case $1 in
        '' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*) return 0 ;;
        Cargo.lock) return 0 ;;
        Cargo.toml) return 0 ;;
        crates/*/Cargo.toml) return 0 ;;
        apps/*/Cargo.toml) return 0 ;;
        crates/platform/*/bus.rs) return 0 ;;
        crates/platform/*/cross_namespace.rs) return 0 ;;
        tools/dev/secret-service/cross-ns.sh) return 0 ;;
        tools/dev/secret-service/cross-ns-daemons.sh) return 0 ;;
        tools/dev/secret-service/count-check.sh) return 0 ;;
    esac
    return 1
}

# Status 0 when a change to the path asks for the stage `fuzz-check` (docs/security/fuzzing.md, "Checks"), status 1
# otherwise (SL-HOLD-M14-A, card PS-1283). `fuzz/` is one library crate that every target and every harness test links,
# so one union trigger serves the three targets (`zbus_message`, `secret_service_reply`, `canary`): a split of the
# nextest step per target saves at most 15 s a run (probe, PS-1283), and one missed run is a shipped parser that is not
# the fuzzed one. The rows of this function, none narrower than what a target can read:
#   fuzz/...               the harness, its tests, its lock and its deny file
#   crates/platform/...    the adapter under test: `fuzz/tests/reply.rs` and `fuzz/src` import items of `keystore.rs`, and
#                          the closure of `pigeon-platform` on the Linux run target holds no other workspace member (`cargo
#                          tree -p pigeon-platform --target x86_64-unknown-linux-gnu`; `win32` is `cfg(windows)`); a new
#                          workspace dependency of the platform crate is an edit of `crates/platform/Cargo.toml`, a row here
#   a build shape          every manifest (the root one, `crates/*/Cargo.toml`, `apps/*/Cargo.toml`: the features of `zbus`
#                          unify in the product workspace and the parity check needs them equal in both, and a path cannot
#                          say which package of the `zbus` closure moved), build script, toolchain file, clippy file or
#                          `.cargo` path
# The other triggers are rows of `gs_group_path_class` that select every stage, not rows here: `Cargo.lock`, `tools/dev/...`
# (the fuzz scripts and the image), an unreadable path and a path that no row names. Pure.
gs_fuzz_for_path() {
    if gs_is_build_shape "$1"; then return 0; fi
    case $1 in
        fuzz/* | crates/platform/*) return 0 ;;
    esac
    return 1
}

# The workspace members of the closure of `pigeon-crypto` (`cargo tree -p pigeon-crypto -e normal,build,dev --target all`: platform and
# proto on the Linux run target, win32 with `--target all`), the crate itself first. One list for every rule that reads "the crypto
# crate and what it builds from": the compile-fail run of the secret types (`gs_crypto_ui_for_path`) and the audit stage of the
# key-type lint (`gs_keylint_stages_for_path`, which compares this list with the real closure at run time, `gs_keylint_closure_check`).
GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"

# Status 0 when the path lies under a member of GS_CRYPTO_CLOSURE_DIRS, status 1 otherwise. Pure.
gs_crypto_closure_path() {
    local dir
    for dir in $GS_CRYPTO_CLOSURE_DIRS; do
        case $1 in
            "$dir"/*) return 0 ;;
        esac
    done
    return 1
}

# Status 0 when a change to the path asks `ci-crate-review` to add the compile-fail run of the secret types
# (`pigeon-crypto` binary `secret_types_ui`, spec section 3.4.3) to its tests, status 1 otherwise (SL-HOLD-M14-A, card
# PS-1280). `rdeps(<package>)` selects that binary only for `pigeon-crypto` and the members it depends on, so a manifest of
# another member that switches on a feature of `pigeon-crypto` or `pigeon-platform` (a feature that adds a trait impl to a
# secret type) would reach the binary only at the gate. trybuild compiles the cases against `pigeon_crypto` and its
# (dev-)dependencies with the features the unified workspace build enables, so the rows are what a case can read:
#   tools/..., fuzz/...    status 1: `tools/guards` and `fuzz` are workspaces of their own and never build
#                          `pigeon-crypto` (`tools/dev/...` selects everything, a row of `gs_group_path_class`)
#   a build shape          every manifest (the root one, `crates/*/Cargo.toml`, `apps/*/Cargo.toml`), build script,
#                          ignore file, toolchain file (the wording of every `.stderr`), clippy file or `.cargo` path
#   crates/crypto/...      the crate, its cases, their `.stderr` files and the harness
#   crates/platform/...,   the dependency closure of `pigeon-crypto` (`cargo tree -p pigeon-crypto -e normal,build,dev`:
#   crates/proto/...,      platform and proto on the Linux run target, win32 with `--target all`); 22 cases import
#   crates/win32/...       `pigeon_platform`, whose `keystore.rs` holds `RawOutput` and `T1Value`
#   docs/adr/vectors/...   the frozen vectors, which select `pigeon-crypto` (`gs_group_document_row`)
# The other triggers are rows of `gs_group_path_class` that select every stage, not rows here: `Cargo.lock`, `justfile`,
# `tools/dev/...`, `.config/nextest.toml`, an unreadable path and a path that no row names. Pure.
gs_crypto_ui_for_path() {
    case $1 in
        tools/* | fuzz/*) return 1 ;;
    esac
    if gs_is_build_shape "$1"; then return 0; fi
    if gs_crypto_closure_path "$1"; then return 0; fi
    case $1 in
        docs/adr/vectors/*) return 0 ;;
    esac
    return 1
}

# --- the e2e host step (card PS-1282, SL-HOLD-PS1282 items 1 and 2, user decision 2026-11-18: option B) --------------------
# Every Docker flow of `e2e/` (the harness: skeleton, F01, F08a; then F04, F05, F06, F08a, F09 by their own runner) drives
# the shipped `pigeon-node` and `pigeon-cli`; F09 adds the `pigeon-sdk` example and F06 the `pigeon-sdk` test. The closures
# coincide up to members that another row already selects, so one union trigger serves every flow: a per-flow split saves
# nothing and one missed run is a shipped binary whose output no canary scan has read. A group run that selects the host
# step ends `HOST-STEP-PENDING` and is not green until the host step has run on the tree it tested (docs/dev.md, "Group run").

# gs_e2e_runner_order <runner path>...: prints the runners given, one per line, each once, in the order given except that the runner
# of the folder `f06_link_device` comes last (card PS-1398, SL-HOLD-SPEED1 O5, O6). Why: F06 builds on the group volume, so it waits
# until the group run has left it, and every other runner (F08a and F09 take about 4.5 minutes) runs while the group run is still
# going. The runner set is the caller's glob (`e2e/harness/run.sh e2e/flows/*/run.sh`, docs/dev.md "The e2e host step"): there is no
# name list and no skip list here, and a set without an F06 runner is not an error. Pure: it reads nothing.
gs_e2e_runner_order() {
    local run
    local -a first=() last=()
    for run in "$@"; do
        if [[ $(basename "$(dirname "$run")") == f06_link_device ]]; then
            last+=("$run")
        else
            first+=("$run")
        fi
    done
    first+=("${last[@]}")
    if [[ ${#first[@]} -gt 0 ]]; then printf '%s\n' "${first[@]}"; fi
}

# The workspace members of the closure, as `crates/<dir>` or `apps/<dir>` (GS_E2E_CLOSURE), and 1 in GS_E2E_CLOSURE_KNOWN
# when the closure is known. Set by gs_e2e_parse_tree; unset or 0 means unknown, which selects the host step.
GS_E2E_CLOSURE=() GS_E2E_CLOSURE_KNOWN=0

# gs_tree_members: reads the text that `cargo tree --prefix none --format '{p}'` prints on its standard input and sets
# GS_TREE_MEMBERS (the workspace members, as `crates/<dir>` or `apps/<dir>`, each once, in order of appearance) and
# GS_TREE_MALFORMED (1 when a line is malformed). A member is a line `pigeon-<dir> v<version> (<absolute path>/crates/<dir>)`
# or `.../apps/<dir>`, optionally followed by `(proc-macro)` and `(*)`: a registry or git line has no local path, and a path
# dependency that is no workspace member (`vendor/yamux`) does not sit under `crates/` or `apps/`. A line with a workspace
# path whose name is not `pigeon-<dir>`, or whose dir is outside [a-z0-9-], is malformed (a member renamed in its manifest
# would otherwise drop out of the closure and its sources would read as out). The one parser of every `cargo tree` closure
# of the selector: the e2e closure below in this file, and the key-type lint closure (`gs_keylint_closure_check`) in
# tools/dev/guards-select-keylint.sh, which this file sources. Pure.
gs_tree_members() {
    local line name dir folder
    local -A seen=()
    local line_re='^([^ ]+) v[^ ]+ \(/([^ ()]*/)?(crates|apps)/([^/ ()]+)\)( \(proc-macro\))?( \(\*\))?$'
    GS_TREE_MEMBERS=() GS_TREE_MALFORMED=0
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ $line_re ]] || continue
        name=${BASH_REMATCH[1]}
        folder=${BASH_REMATCH[4]}
        dir=${BASH_REMATCH[3]}/$folder
        if [[ $name != "pigeon-$folder" || ! $folder =~ ^[a-z0-9-]+$ ]]; then
            GS_TREE_MALFORMED=1
            continue
        fi
        if [[ -z ${seen[$dir]:-} ]]; then
            seen[$dir]=1
            GS_TREE_MEMBERS+=("$dir")
        fi
    done
}

# gs_e2e_parse_tree: reads the text that `cargo tree --locked --offline -p pigeon-node -p pigeon-cli -p pigeon-sdk -e
# normal,build,dev --target all --prefix none --format '{p}'` prints on its standard input and sets GS_E2E_CLOSURE and
# GS_E2E_CLOSURE_KNOWN. The closure is known only when it holds both `crates/node` and `crates/cli` and no line is malformed
# (`gs_tree_members`): an empty text, a failed run and a text of another command are unknown. Pure.
gs_e2e_parse_tree() {
    local member found_node=0 found_cli=0
    gs_tree_members
    GS_E2E_CLOSURE=("${GS_TREE_MEMBERS[@]+"${GS_TREE_MEMBERS[@]}"}") GS_E2E_CLOSURE_KNOWN=0
    for member in "${GS_E2E_CLOSURE[@]+"${GS_E2E_CLOSURE[@]}"}"; do
        if [[ $member == crates/node ]]; then found_node=1; fi
        if [[ $member == crates/cli ]]; then found_cli=1; fi
    done
    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then GS_E2E_CLOSURE_KNOWN=1; fi
}

# Status 0 when a change to the path asks for the e2e host step, status 1 otherwise. The rows say what is OUT; every other
# path is in, so a new kind of file costs a host run and never a missed one. First match wins. Pure (it reads GS_E2E_CLOSURE).
#   an unreadable path                      in
#   tools/dev/...                           in: the product artifact check, the secret-service sidecar, this selector
#   tools/..., fuzz/...                     out: workspaces of their own, never in an image (a manifest of them included)
#   a build shape elsewhere                 in: a manifest of any member (`sdk-node`, `apps/client` too), build script, ...
#   docs/flows.yaml                         in: the registry that the reviewer matches the runner list against
#   docs/..., internal/, design/, site/,    out: documents
#   planning/, LICENSES/, a root *.md
#   crates/<x>/..., apps/<x>/...            in when `<x>` is in GS_E2E_CLOSURE or the closure is unknown, in when `<x>` is no
#                                           workspace member, out only for a workspace member the closure does not hold
#   any other path                          in: Cargo.lock, Dockerfile, .dockerignore, justfile, vendor/..., e2e/... (runners, harness,
#                                           flows, compose, images), .config/..., .github/..., a root file that no row names
gs_e2e_for_path() {
    local path=$1 rest dir member
    if gs_path_is_unreadable "$path"; then return 0; fi
    case $path in
        tools/dev/*) return 0 ;;
        tools/*) return 1 ;;
        fuzz/*) return 1 ;;
    esac
    if gs_is_build_shape "$path"; then return 0; fi
    case $path in
        docs/flows.yaml) return 0 ;;
        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*) return 1 ;;
        crates/*/* | apps/*/*) ;;
        */*) return 0 ;;
        *.md) return 1 ;;
        *) return 0 ;;
    esac
    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then return 0; fi
    rest=${path#*/}
    dir=${path%%/*}/${rest%%/*}
    for member in "${GS_E2E_CLOSURE[@]+"${GS_E2E_CLOSURE[@]}"}"; do
        if [[ $member == "$dir" ]]; then return 0; fi
    done
    for member in $GS_MEMBER_DIRS; do
        if [[ $member == "$dir" ]]; then return 1; fi
    done
    return 0
}

# Sets GS_CROSS_NS_REASON to the first changed path on the list, to a fixed text when the changed set is
# unknown, and to the empty text otherwise.
gs_cross_ns_select() {
    local path
    GS_CROSS_NS_REASON=
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        GS_CROSS_NS_REASON="changed set unknown, $GS_FAIL_REASON"
        return 0
    fi
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}"; do
        if gs_cross_ns_for_path "$path"; then
            printf -v GS_CROSS_NS_REASON '%q' "$path"
            return 0
        fi
    done
}

# Prints the REMIND line when gs_cross_ns_select found a reason. Fixed text plus the reason: never git output.
gs_cross_ns_report() {
    [[ -n $GS_CROSS_NS_REASON ]] || return 0
    printf 'guards-card: REMIND cross-ns (%s): host step, run by hand: DEV_VOL_TARGET=<card volume> bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card> (docs/dev.md, "The cross-namespace test")\n' "$GS_CROSS_NS_REASON"
}

# Status 0 when an ignored path under crates, apps or tools/guards is build output or tool litter: a
# `target`, `node_modules` or `__pycache__` folder at any depth, or a `.DS_Store` file (the names of
# the card, criterion 5). Anything else that a .gitignore file hides in source is a changed input
# that git would not show.
gs_ignored_is_litter() {
    local path=${1%/}
    case /$path/ in
        */target/* | */node_modules/* | */__pycache__/*) return 0 ;;
    esac
    [[ ${path##*/} == .DS_Store ]]
}

# gs_git <arguments>: git in a closed environment (`env -i`: only PATH, to find git, and fixed values;
# no system or global configuration, no GIT_* variable from the caller), with the configuration the
# changed set depends on pinned off. Its standard error stays out of the report because it can carry
# configuration text; the caller treats any failure as "every family" and prints a fixed reason.
gs_git() {
    env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        GIT_OPTIONAL_LOCKS=0 \
        git -c core.quotepath=off -c diff.relative=false -c core.fsmonitor=false \
        -c core.ignoreStat=false -c core.untrackedCache=false "$@" 2>"$GS_WORK/git-stderr"
}

# gs_fail_closed <reason>: every family runs. Prints the reason (a fixed text, never git output).
gs_fail_closed() {
    GS_FAIL_REASON=$1
}

# Reads the NUL-separated records of the file $1 into the array GS_RECORDS, one element each.
gs_read_nul() {
    local item
    GS_RECORDS=()
    while IFS= read -r -d '' item; do
        GS_RECORDS+=("$item")
    done <"$1"
}

# Status 0 when the text is a full commit id: 40 (SHA-1) or 64 (SHA-256) lowercase hex digits. Pure.
gs_is_commit_id() {
    case $1 in
        *[!0123456789abcdef]* | '') return 1 ;;
    esac
    [[ ${#1} -eq 40 || ${#1} -eq 64 ]]
}

# The checks every read of the changed set starts with: no location variable, git present, this tree
# the top of its own repository, not shallow, HEAD a commit. Sets GS_FAIL_REASON and returns 1 when one
# fails.
gs_repository_checks() {
    local variable top
    for variable in $GS_LOCATION_VARIABLES; do
        if [[ -n ${!variable+set} ]]; then
            gs_fail_closed "$variable is set"
            return 1
        fi
    done
    if ! command -v git >/dev/null 2>&1; then
        gs_fail_closed "git is not installed"
        return 1
    fi
    if ! gs_git rev-parse --show-toplevel >"$GS_WORK/toplevel"; then
        gs_fail_closed "not a git repository, or git refused it"
        return 1
    fi
    top=$(<"$GS_WORK/toplevel")
    if [[ ! $top -ef $GS_ROOT ]]; then
        gs_fail_closed "this tree is not the top of its repository"
        return 1
    fi
    if ! gs_git rev-parse --is-shallow-repository >"$GS_WORK/shallow" || [[ $(<"$GS_WORK/shallow") != false ]]; then
        gs_fail_closed "shallow clone, or its state cannot be read"
        return 1
    fi
    if ! gs_git rev-parse --verify --quiet 'HEAD^{commit}' >"$GS_WORK/head"; then
        gs_fail_closed "HEAD has no commit"
        return 1
    fi
}

# Sets GS_CARD_BASE to `branch.<branch>.pigeonBase` of the branch HEAD is on, or sets GS_FAIL_REASON
# and returns 1: HEAD detached, the key unset, set twice, or not a full commit id. The reasons are fixed
# texts: neither the branch name nor the value is printed. Never refs/heads/main (SL-HOLD-PS1228 D1).
gs_card_base() {
    local ref value
    GS_CARD_BASE=
    gs_repository_checks || return 1
    if ! gs_git symbolic-ref --quiet HEAD >"$GS_WORK/head-ref"; then
        gs_fail_closed "HEAD is detached: no branch, no pigeonBase"
        return 1
    fi
    ref=$(<"$GS_WORK/head-ref")
    if [[ $ref != refs/heads/?* ]]; then
        gs_fail_closed "HEAD is not on a branch: no pigeonBase"
        return 1
    fi
    # --get-all: a key set twice prints two lines, which is no commit id.
    if ! gs_git config --get-all "branch.${ref#refs/heads/}.pigeonBase" >"$GS_WORK/card-base"; then
        gs_fail_closed "the pigeonBase of the current branch is unset"
        return 1
    fi
    value=$(<"$GS_WORK/card-base")
    if ! gs_is_commit_id "$value"; then
        gs_fail_closed "the pigeonBase of the current branch is not one full commit id"
        return 1
    fi
    GS_CARD_BASE=$value
}

# gs_changed_paths <base>: fills GS_PATHS with the paths that differ from the base commit and GS_BASE
# with it, or sets GS_FAIL_REASON. The base must be a full commit id of this repository and an ancestor
# of HEAD. Every git call writes to a file, never to a pipe or `$(...)`: a NUL in a path would be
# dropped, and a call that fails after it printed part of a list must not leave a partial list in use.
gs_changed_paths() {
    local base=$1 tag mode_old mode_new record i
    GS_PATHS=()
    GS_BASE=
    gs_repository_checks || return 0
    if ! gs_is_commit_id "$base"; then
        gs_fail_closed "the base is not a full commit id"
        return 0
    fi
    if ! gs_git rev-parse --verify --quiet "$base^{commit}" >"$GS_WORK/base"; then
        gs_fail_closed "the base is not a commit of this repository"
        return 0
    fi
    if ! gs_git merge-base --is-ancestor "$base" HEAD; then
        gs_fail_closed "the base is not an ancestor of HEAD"
        return 0
    fi
    GS_BASE=$base
    # Index flags: assume-unchanged and skip-worktree entries hide edits from git.
    if ! gs_git ls-files -v -z >"$GS_WORK/flags"; then
        gs_fail_closed "git ls-files -v failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/flags"
    for record in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}"; do
        tag=${record%% *}
        if [[ $tag != H ]]; then
            gs_fail_closed "an index entry is assume-unchanged, skip-worktree or unmerged"
            return 0
        fi
    done
    # A gitlink in the index: `git diff <base>` does not list a committed gitlink whose folder is not
    # checked out, so the diff below cannot be trusted to show one (SL-HOLD-PS1228 N4). The tree has none.
    if ! gs_git ls-files --stage -z >"$GS_WORK/stage"; then
        gs_fail_closed "git ls-files --stage failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/stage"
    for record in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}"; do
        if [[ $record == 160000\ * ]]; then
            gs_fail_closed "a gitlink sits in the index"
            return 0
        fi
    done
    # Tracked changes: staged, unstaged and committed on the branch, deletions and both sides of a rename.
    if ! gs_git diff -z --no-renames --no-ext-diff --ignore-submodules=none --raw "$GS_BASE" -- >"$GS_WORK/diff"; then
        gs_fail_closed "git diff failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/diff"
    record=("${GS_RECORDS[@]+"${GS_RECORDS[@]}"}")
    # The records alternate: `:<old mode> <new mode> <old id> <new id> <status>`, then the path.
    # Positional, never by the first character: a file called `:x` is a path.
    if [[ $(( ${#record[@]} % 2 )) -ne 0 ]]; then
        gs_fail_closed "git diff printed an odd number of records"
        return 0
    fi
    for ((i = 0; i < ${#record[@]}; i += 2)); do
        mode_old=${record[i]#:}
        mode_new=${mode_old#* }
        mode_old=${mode_old%% *}
        mode_new=${mode_new%% *}
        if [[ ${record[i]} != :* ]]; then
            gs_fail_closed "git diff printed a record without a mode line"
            return 0
        fi
        if [[ $mode_old == 160000 || $mode_new == 160000 ]]; then
            gs_fail_closed "a gitlink changed"
            return 0
        fi
        GS_PATHS+=("${record[i + 1]}")
    done
    # Untracked files that no .gitignore file hides.
    if ! gs_git ls-files -z --others --exclude-per-directory=.gitignore >"$GS_WORK/others"; then
        gs_fail_closed "git ls-files --others failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/others"
    for tag in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}"; do
        GS_PATHS+=("$tag")
    done
    # Ignored files in source folders: only build output and tool litter may be ignored there.
    if ! gs_git ls-files -z --others --ignored --directory --exclude-per-directory=.gitignore -- crates apps tools/guards >"$GS_WORK/ignored"; then
        gs_fail_closed "git ls-files --ignored failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/ignored"
    for tag in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}"; do
        if ! gs_ignored_is_litter "$tag"; then
            gs_fail_closed "an ignored file or folder sits in crates, apps or tools/guards"
            return 0
        fi
    done
    if [[ ${#GS_PATHS[@]} -eq 0 ]]; then
        gs_fail_closed "the changed set is empty"
    fi
}

# Sets GS_RUN_<family> for every family the changed set selects, and GS_REASON_<family> to the
# first path that selected it, from the table. Scan always runs.
gs_select() {
    local path word
    GS_RUN_self_tests=0
    GS_RUN_scan=1
    GS_RUN_keylint=0
    GS_REASON_self_tests=
    GS_REASON_scan="every card"
    GS_REASON_keylint=
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        GS_RUN_self_tests=1
        GS_RUN_keylint=1
        GS_REASON_self_tests=$GS_FAIL_REASON
        GS_REASON_keylint=$GS_FAIL_REASON
        return 0
    fi
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}"; do
        gs_families_for_path "$path"
        for word in $GS_ROW; do
            case $word in
                every | self-tests)
                    if [[ $GS_RUN_self_tests -eq 0 ]]; then GS_RUN_self_tests=1; printf -v GS_REASON_self_tests '%q' "$path"; fi
                    ;;
            esac
            case $word in
                every | keylint)
                    if [[ $GS_RUN_keylint -eq 0 ]]; then GS_RUN_keylint=1; printf -v GS_REASON_keylint '%q' "$path"; fi
                    ;;
            esac
        done
    done
}

# Prints one line per family: RAN with the first path that selected it, or SKIP.
gs_report() {
    local count=${#GS_PATHS[@]}
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        echo "guards-card: base unknown, changed unknown: every family runs ($GS_FAIL_REASON)"
    else
        echo "guards-card: base $GS_BASE, changed $count"
    fi
    if [[ $GS_RUN_self_tests -eq 1 ]]; then
        printf 'guards-card: RAN  self-tests (%s)\n' "$GS_REASON_self_tests"
    else
        echo "guards-card: SKIP self-tests (deferred to the gate: just guards)"
    fi
    printf 'guards-card: RAN  scan (%s)\n' "$GS_REASON_scan"
    if [[ $GS_RUN_keylint -eq 1 ]]; then
        printf 'guards-card: RAN  keylint (%s)\n' "$GS_REASON_keylint"
    else
        echo "guards-card: SKIP keylint (deferred to the gate: just guards)"
    fi
    if [[ $GS_RUN_keylint -eq 1 ]]; then gs_keylint_report; fi
}

# The stages of the key-type lint inside the family `keylint` (card PS-1395, SL-HOLD-SPEED2): their own file, one source line.
# shellcheck source=tools/dev/guards-select-keylint.sh
source "$(dirname "${BASH_SOURCE[0]}")/guards-select-keylint.sh"

# gs_run_family <family> <just recipe>: runs the recipe, prints its seconds, returns its status.
gs_run_family() {
    local family=$1 recipe=$2 started=$SECONDS rc=0
    just "$recipe" || rc=$?
    if [[ $rc -eq 0 ]]; then
        echo "guards-card: seconds $family $((SECONDS - started))"
    else
        echo "guards-card: FAILED $family after $((SECONDS - started)) s (exit $rc); later families did not run" >&2
    fi
    return "$rc"
}

# Compares the owner list with the member clippy.toml files of the tree $1, in both directions:
# every crate that a `pigeon_<x>::` path names has a row, and every row is named by a file.
# Prints what differs and returns 1.
gs_check_owner_list() {
    local root=$1 file named="" word owner found=0 bad=0
    for file in "$root"/clippy.toml "$root"/.clippy.toml "$root"/crates/*/clippy.toml "$root"/crates/*/.clippy.toml "$root"/apps/*/clippy.toml "$root"/apps/*/.clippy.toml; do
        [[ -f $file ]] || continue
        while IFS= read -r word; do
            word=${word%::}
            word=${word#pigeon_}
            word=${word//_/-}
            case " $named " in *" $word "*) ;; *) named="$named $word" ;; esac
        done < <(grep -oE 'pigeon_[a-z0-9_]+::' "$file" || true)
    done
    for word in $named; do
        case " $GS_OWNER_CRATES " in
            *" $word "*) ;;
            *) echo "guards-select: a clippy.toml names pigeon_${word}:: but the owner list has no row for crates/$word"; bad=1 ;;
        esac
    done
    for owner in $GS_OWNER_CRATES; do
        found=0
        for word in $named; do
            [[ $word == "$owner" ]] && found=1
        done
        if [[ $found -eq 0 ]]; then
            echo "guards-select: the owner list has a row for crates/$owner but no clippy.toml names pigeon_${owner}::"
            bad=1
        fi
    done
    [[ $bad -eq 0 ]]
}

# Compares the closed member list with the `members` of the root Cargo.toml of the tree $1.
gs_check_member_list() {
    local root=$1 line member listed="" dir bad=0 inside=0
    while IFS= read -r line; do
        case $line in
            'members = ['*) inside=1; continue ;;
        esac
        if [[ $inside -eq 1 ]]; then
            case $line in
                ']'*) break ;;
            esac
            member=${line#*\"}
            member=${member%%\"*}
            listed="$listed $member"
        fi
    done <"$root/Cargo.toml"
    for member in $listed; do
        case " $GS_MEMBER_DIRS " in
            *" $member "*) ;;
            *) echo "guards-select: Cargo.toml lists the member $member that the member list does not"; bad=1 ;;
        esac
    done
    for dir in $GS_MEMBER_DIRS; do
        case " $listed " in
            *" $dir "*) ;;
            *) echo "guards-select: the member list has $dir that Cargo.toml does not"; bad=1 ;;
        esac
    done
    [[ -n $listed ]] || { echo "guards-select: no members read from Cargo.toml"; bad=1; }
    [[ $bad -eq 0 ]]
}

# --- the group run (SL-HOLD-PS1228 D1 and D2; docs/dev.md "Per-card input", "What the diff selects") -------------
# `just group-run` sources this file. It refuses the tree (a red select stage that halts the run) when the changed
# set cannot be trusted or holds a path outside the card paths, because a run that widened or narrowed itself
# would test another tree than the base plus the cards' own diff. Its path table is `gs_group_path_class`.

# The characters of a paths.list entry, spelled out so that no locale widens a range.
GS_PATH_LIST_CHARS='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-'

# gs_paths_list_entry_problem <line>: sets GS_ENTRY_PROBLEM to the reason one line of a paths.list is refused,
# or to the empty text for an entry: an exact file, or a folder that ends in `/`. Pure.
gs_paths_list_entry_problem() {
    local entry=$1
    GS_ENTRY_PROBLEM=
    case $entry in
        '') GS_ENTRY_PROBLEM="an empty line" ;;
        *$'\r'*) GS_ENTRY_PROBLEM="a carriage return" ;;
        *[[:space:]]*) GS_ENTRY_PROBLEM="whitespace" ;;
        *[\*\?\[]*) GS_ENTRY_PROBLEM="a glob character" ;;
        /*) GS_ENTRY_PROBLEM="an absolute path" ;;
        *//*) GS_ENTRY_PROBLEM="a double slash" ;;
        *[!$GS_PATH_LIST_CHARS]*) GS_ENTRY_PROBLEM="a character outside [A-Za-z0-9._/-]" ;;
    esac
    [[ -z $GS_ENTRY_PROBLEM ]] || return 0
    case /$entry/ in
        */./* | */../*) GS_ENTRY_PROBLEM="a . or .. component" ;;
    esac
}

# gs_paths_list_read <file>: appends the entries of one card's paths.list to GS_ADMITTED (the caller empties it),
# or sets GS_LIST_REASON and returns 1. Refused: a missing file, a NUL byte, a refused line
# (gs_paths_list_entry_problem), a duplicate, no entry at all.
gs_paths_list_read() {
    local file=$1 line quoted number=0
    local -A seen=()
    GS_LIST_REASON=
    printf -v quoted '%q' "$file"
    if [[ ! -f $file ]]; then
        GS_LIST_REASON="$quoted is missing"
        return 1
    fi
    # `read` drops a NUL byte without a word, so the byte count is compared with the count without them.
    if [[ $(tr -d '\000' <"$file" | wc -c) -ne $(wc -c <"$file") ]]; then
        GS_LIST_REASON="$quoted holds a NUL byte"
        return 1
    fi
    while IFS= read -r line || [[ -n $line ]]; do
        number=$((number + 1))
        gs_paths_list_entry_problem "$line"
        if [[ -z $GS_ENTRY_PROBLEM && -n ${seen[$line]:-} ]]; then GS_ENTRY_PROBLEM="a duplicate"; fi
        if [[ -n $GS_ENTRY_PROBLEM ]]; then
            GS_LIST_REASON=$(printf '%s line %d: %s: %q' "$quoted" "$number" "$GS_ENTRY_PROBLEM" "$line")
            return 1
        fi
        seen[$line]=1
        GS_ADMITTED+=("$line")
    done <"$file"
    if [[ $number -eq 0 ]]; then
        GS_LIST_REASON="$quoted holds no entry"
        return 1
    fi
}

# Sets GS_FOREIGN to the paths of GS_PATHS that no entry of GS_ADMITTED admits. An exact entry admits that path
# only; a folder entry (ending in `/`) admits the paths below it, so `crates/sdk/` never admits
# `crates/sdk-node/x`. The comparison is byte for byte and case-sensitive: `crates/Sdk/x` is foreign.
gs_foreign_paths() {
    local path entry admitted
    GS_FOREIGN=()
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}"; do
        admitted=0
        for entry in "${GS_ADMITTED[@]+"${GS_ADMITTED[@]}"}"; do
            case $entry in
                */) [[ $path != "$entry"* ]] || admitted=1 ;;
                *) [[ $path != "$entry" ]] || admitted=1 ;;
            esac
        done
        if [[ $admitted -eq 0 ]]; then GS_FOREIGN+=("$path"); fi
    done
}

# gs_group_changed_set <paths.list>...: the changed set of a group run against the card base (GS_PATHS, GS_BASE),
# the union of the card paths (GS_ADMITTED), the changed paths outside it (GS_FOREIGN), and GS_REFUSAL: why the
# tree is refused, or the empty text. Every reason of gs_card_base and gs_changed_paths refuses (an empty set too).
# Needs GS_ROOT and GS_WORK.
# shellcheck disable=SC2034 # GS_REFUSAL is read by the recipe and the self-test
gs_group_changed_set() {
    local list
    GS_REFUSAL='' GS_FAIL_REASON=''
    GS_ADMITTED=() GS_FOREIGN=() GS_PATHS=()
    if [[ $# -eq 0 ]]; then
        GS_REFUSAL="no paths.list named"
        return 0
    fi
    for list in "$@"; do
        if ! gs_paths_list_read "$list"; then
            GS_REFUSAL="a paths.list is refused: $GS_LIST_REASON"
            return 0
        fi
    done
    if gs_card_base; then gs_changed_paths "$GS_CARD_BASE"; fi
    if [[ -n $GS_FAIL_REASON ]]; then
        GS_REFUSAL="the changed set cannot be trusted: $GS_FAIL_REASON"
        return 0
    fi
    gs_foreign_paths
    if [[ ${#GS_FOREIGN[@]} -gt 0 ]]; then
        GS_REFUSAL="${#GS_FOREIGN[@]} changed paths lie outside the card paths: a worktree takes main only by git merge --ff-only and a new pigeonBase, never by a copy"
    fi
}

# The document row of the group-run table: a path under a doc folder, or a *.md at the repository root. A build
# shape selects everything (finding F3), a frozen vector of docs/adr/vectors selects pigeon-crypto, whose tests read
# it at run time (finding F1), a path that the guard-family table sends to self-tests or keylint is a guard input
# (today docs/adr/0004-crate-graph.md, read by tools/guards/tests/adr_graph.rs; SL-BR-PS1228 finding 1) and no
# document, so the group takes the no-crate branch with guards-card; anything else is a document. The family table is
# read, not copied: a later guard-input row there needs no second edit here. Its no-match answer `every` does not
# count, since it names no family. Pure.
gs_group_document_row() {
    if gs_is_build_shape "$1"; then
        GS_CLASS_EVERY=1
        return 0
    fi
    if [[ $1 == docs/adr/vectors/* ]]; then
        GS_CLASS_PACKAGE=pigeon-crypto
        return 0
    fi
    gs_families_for_path "$1"
    case " $GS_ROW " in
        *" self-tests "* | *" keylint "*) return 0 ;;
    esac
    GS_CLASS_DOC=1
}

# gs_group_path_class <path>: the group-run table for one changed path (docs/dev.md "What the diff selects"). Sets
# GS_CLASS_PACKAGE (`pigeon-<dir>` or empty) and, each 0 or 1, GS_CLASS_EVERY (every member and every extra stage),
# GS_CLASS_GUARDS (`just guards` and `just ci-selftest`), GS_CLASS_DOC (a document), GS_CLASS_SHELL, GS_CLASS_FUZZ,
# GS_CLASS_CRYPTO_UI (`ci-crate-review` adds the secret-type compile-fail run), GS_CLASS_CROSS_NS (the host step),
# GS_CLASS_DOCKERFILE and GS_CLASS_E2E (the e2e host step, `gs_e2e_for_path`). First row wins; no row is everything. Pure.
gs_group_path_class() {
    local path=$1 member
    GS_CLASS_PACKAGE='' GS_CLASS_EVERY=0 GS_CLASS_GUARDS=0 GS_CLASS_DOC=0
    GS_CLASS_SHELL=0 GS_CLASS_FUZZ=0 GS_CLASS_CRYPTO_UI=0 GS_CLASS_CROSS_NS=0 GS_CLASS_DOCKERFILE=0 GS_CLASS_E2E=0
    if gs_path_is_unreadable "$path"; then
        GS_CLASS_EVERY=1
    else
        case $path in
            crates/*/* | apps/*/*) member=${path#*/}; GS_CLASS_PACKAGE=pigeon-${member%%/*} ;;
            # Read at run time by pigeon-crypto tests (`source_rules`, `clippy_disallowed`; finding F2).
            tools/guards/keylint/suppression-sites.txt | tools/guards/fixtures/clippy-bans/planted.txt) GS_CLASS_PACKAGE=pigeon-crypto GS_CLASS_GUARDS=1 ;;
            # The scripts of tools/dev are read by the wasm, secret-service, product and fuzz stages.
            tools/dev/*) GS_CLASS_EVERY=1 ;;
            tools/*) GS_CLASS_GUARDS=1 ;;
            fuzz/*) ;; # its own workspace: the fuzz stage below
            docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*) gs_group_document_row "$path" ;;
            */*) GS_CLASS_EVERY=1 ;; # a *.md elsewhere (a guard or flows fixture) is no document (finding F5)
            *.md) gs_group_document_row "$path" ;;
            *) GS_CLASS_EVERY=1 ;;
        esac
    fi
    case $path in *.sh | dev | tools/* | e2e/* | justfile) GS_CLASS_SHELL=1 ;; esac
    if gs_fuzz_for_path "$path"; then GS_CLASS_FUZZ=1; fi
    if gs_crypto_ui_for_path "$path"; then GS_CLASS_CRYPTO_UI=1; fi
    if gs_e2e_for_path "$path"; then GS_CLASS_E2E=1; fi
    # The signed list of the reminder, plus the whole adapter folder and the daemon scripts (wider, never narrower).
    if gs_cross_ns_for_path "$path"; then GS_CLASS_CROSS_NS=1; fi
    case $path in crates/platform/src/keystore/secret_service.rs | crates/platform/src/keystore/secret_service/* | tools/dev/secret-service/*) GS_CLASS_CROSS_NS=1 ;; esac
    case $path in tools/dev/Dockerfile) GS_CLASS_DOCKERFILE=1 ;; esac
    if [[ $GS_CLASS_EVERY -eq 1 ]]; then GS_CLASS_GUARDS=1 GS_CLASS_SHELL=1 GS_CLASS_FUZZ=1 GS_CLASS_CROSS_NS=1; fi
    if [[ $GS_CLASS_EVERY -eq 1 ]]; then GS_CLASS_CRYPTO_UI=1; fi
    if [[ $GS_CLASS_EVERY -eq 1 ]]; then GS_CLASS_E2E=1; fi
}

# The union of gs_group_path_class over GS_PATHS: GS_GROUP_PACKAGES (sorted, each once) and, each 0 or 1,
# GS_GROUP_EVERY, GS_GROUP_GUARDS, GS_GROUP_SHELL, GS_GROUP_FUZZ (with GS_GROUP_FUZZ_PATH: the first path that
# triggers it, `%q`-quoted, or the empty text), GS_GROUP_CRYPTO_UI (with GS_GROUP_CRYPTO_UI_PATH, the same way),
# GS_GROUP_CROSS_NS, GS_GROUP_DOCKERFILE, GS_GROUP_E2E (with GS_GROUP_E2E_PATH: the first path that triggers it, `%q`-quoted, or the
# fixed text `closure unknown` or `empty changed set`, and GS_GROUP_E2E_MEMBERS: the number of closure members) and
# GS_GROUP_DOCS_ONLY: every path is a document, so the run is the document stages and `just card-doc-readers`
# (SL-HOLD-PS1228 D2). An empty set is never documents only.
# shellcheck disable=SC2034 # the GS_GROUP_* results are read by the recipe and the self-test
gs_group_select() {
    local path
    local -A packages=()
    GS_GROUP_PACKAGES=() GS_GROUP_EVERY=0 GS_GROUP_GUARDS=0 GS_GROUP_SHELL=0 GS_GROUP_FUZZ=0 GS_GROUP_FUZZ_PATH=''
    GS_GROUP_CRYPTO_UI=0 GS_GROUP_CRYPTO_UI_PATH='' GS_GROUP_CROSS_NS=0 GS_GROUP_DOCKERFILE=0 GS_GROUP_DOCS_ONLY=0
    GS_GROUP_E2E=0 GS_GROUP_E2E_PATH='' GS_GROUP_E2E_MEMBERS=${#GS_E2E_CLOSURE[@]}
    if [[ ${#GS_PATHS[@]} -gt 0 ]]; then GS_GROUP_DOCS_ONLY=1; fi
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}"; do
        gs_group_path_class "$path"
        if [[ -n $GS_CLASS_PACKAGE ]]; then packages[$GS_CLASS_PACKAGE]=1; fi
        if [[ $GS_CLASS_DOC -eq 0 ]]; then GS_GROUP_DOCS_ONLY=0; fi
        GS_GROUP_EVERY=$((GS_GROUP_EVERY | GS_CLASS_EVERY))
        GS_GROUP_GUARDS=$((GS_GROUP_GUARDS | GS_CLASS_GUARDS))
        GS_GROUP_SHELL=$((GS_GROUP_SHELL | GS_CLASS_SHELL))
        GS_GROUP_FUZZ=$((GS_GROUP_FUZZ | GS_CLASS_FUZZ))
        if [[ $GS_CLASS_FUZZ -eq 1 && -z $GS_GROUP_FUZZ_PATH ]]; then printf -v GS_GROUP_FUZZ_PATH '%q' "$path"; fi
        GS_GROUP_CRYPTO_UI=$((GS_GROUP_CRYPTO_UI | GS_CLASS_CRYPTO_UI))
        if [[ $GS_CLASS_CRYPTO_UI -eq 1 && -z $GS_GROUP_CRYPTO_UI_PATH ]]; then printf -v GS_GROUP_CRYPTO_UI_PATH '%q' "$path"; fi
        GS_GROUP_CROSS_NS=$((GS_GROUP_CROSS_NS | GS_CLASS_CROSS_NS))
        GS_GROUP_DOCKERFILE=$((GS_GROUP_DOCKERFILE | GS_CLASS_DOCKERFILE))
        GS_GROUP_E2E=$((GS_GROUP_E2E | GS_CLASS_E2E))
        if [[ $GS_CLASS_E2E -eq 1 && -z $GS_GROUP_E2E_PATH ]]; then printf -v GS_GROUP_E2E_PATH '%q' "$path"; fi
    done
    # An unknown closure and an empty set select the host step whatever the paths say (fail closed, never a narrower run).
    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then
        GS_GROUP_E2E=1 GS_GROUP_E2E_PATH='closure unknown'
    elif [[ ${#GS_PATHS[@]} -eq 0 ]]; then
        GS_GROUP_E2E=1 GS_GROUP_E2E_PATH='empty changed set'
    fi
    if [[ ${#packages[@]} -gt 0 ]]; then
        mapfile -t GS_GROUP_PACKAGES < <(printf '%s\n' "${!packages[@]}" | LC_ALL=C sort)
    fi
}

# gs_group_verdict <red stages> <cross_ns> <dockerfile_card> <e2e> <rerun>: status 0 (green) only when no stage is red (the first
# argument is empty), each of the three host-step flags is exactly 0 and the run is no rerun (`rerun` is exactly 0); status 1
# otherwise, an empty or unknown flag included. The recipe of the group run calls it for its exit code, so a pending host step
# (cross-ns, the Dockerfile card, e2e) can never end green (SL-PS1282-SIGN item 2), and a rerun (docs/dev.md "Group run",
# "Rerun mode") can never end green whatever its stages show (SL-P1-PS1381 I9). Pure.
gs_group_verdict() {
    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]
}

# --- the rerun mode of the group run (card PS-1381, SL-P1-PS1381 I9; docs/dev.md "Rerun mode") ---------------------
# A rerun is a group run that tests less, for a red card while its owner iterates. It is never approve evidence: its run
# directory name carries `-rerun-`, its summary holds the line GS_RERUN_LINE and never the line GS_GREEN_LINE, and
# gs_group_verdict is never green for it. The functions below are pure (they read the files named) and are the one place
# that knows those names.
GS_RERUN_LINE='RERUN: not approve evidence'
GS_GREEN_LINE='group-run: GREEN'

# gs_group_run_name <cards joined by _> <full|rerun> <UTC stamp>: the name of the run directory under /runs, or status 1.
gs_group_run_name() {
    case $2 in
        full) printf '%s-%s' "$1" "$3" ;;
        rerun) printf '%s-rerun-%s' "$1" "$3" ;;
        *) return 1 ;;
    esac
}

# gs_group_run_is_evidence <run directory>: status 0 only for a finished full group run that ended green: the directory is
# read-only (a writable one is running, or was killed), its name is no rerun name, its summary.txt has no GS_RERUN_LINE line and
# has the GS_GREEN_LINE line. Every other answer, an unreadable file included, is status 1: the approve cites only a run that
# passes this. (Every full run writes the base records of its scopes, docs/dev.md "Carry and narrow"; only a run that passes this
# function, or gs_group_run_is_carry_base below, is read as a base.)
gs_group_run_is_evidence() {
    local dir=${1%/} name
    name=${dir##*/}
    [[ -d $dir && ! -w $dir ]] || return 1
    [[ $name != *-rerun-* ]] || return 1
    [[ -f $dir/summary.txt && -r $dir/summary.txt ]] || return 1
    if grep -qFx -- "$GS_RERUN_LINE" "$dir/summary.txt"; then return 1; fi
    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"
}

# gs_rerun_pick_source <runs folder> <cards joined by _>: sets GS_RERUN_SOURCE to the name of the run a rerun reads, the newest run
# directory of exactly these cards (a full run or an earlier rerun; the stamp in the name sorts), or sets GS_RERUN_REASON and returns 1:
# there is none, the newest is still writable (running or killed: never read), it has no ledger.tsv, or its ledger has no
# `end<TAB>closing-sweep` line (the run died before its end, so its rows are not all known: it would read as "none failed").
# shellcheck disable=SC2034 # GS_RERUN_SOURCE is read by the recipe and the self-test
gs_rerun_pick_source() {
    local runs=${1%/} joined=$2 entry name newest=''
    GS_RERUN_REASON='' GS_RERUN_SOURCE=''
    for entry in "$runs"/*; do
        [[ -d $entry ]] || continue
        name=${entry##*/}
        # The newest by the stamp, the last word of the name: a rerun and a full run of the same cards sort by time, not by name.
        if [[ $name =~ ^${joined}-(rerun-)?[0-9]{8}T[0-9]{6}Z$ && ${name##*-} > ${newest##*-} ]]; then newest=$name; fi
    done
    if [[ -z $newest ]]; then
        GS_RERUN_REASON="no earlier run of ${joined//_/ } in $runs: a rerun reads a red run, so run the group run first"
        return 1
    fi
    if [[ -w $runs/$newest ]]; then
        GS_RERUN_REASON="the newest run $newest is still writable (running, or killed before it ended): wait for it, or ask the producer to clear it"
        return 1
    fi
    if [[ ! -f $runs/$newest/ledger.tsv || ! -r $runs/$newest/ledger.tsv ]]; then
        GS_RERUN_REASON="the newest run $newest has no readable ledger.tsv"
        return 1
    fi
    if ! awk -F'\t' '$1 == "end" && $2 == "closing-sweep" { found = 1 } END { exit !found }' "$runs/$newest/ledger.tsv"; then
        GS_RERUN_REASON="the newest run $newest has no closing-sweep line in its ledger: it died before its end, so its failed rows are unknown; run the group run again"
        return 1
    fi
    GS_RERUN_SOURCE=$newest
}

# gs_group_run_is_carry_base <run directory> <runs folder>: status 0 for a run whose mutant verdicts a later full run may carry from
# (card PS-1399, SL-PS1398 decision (b), docs/dev.md "Carry and narrow", "The base"): a run that passes gs_group_run_is_evidence, or a
# finished run whose only open step is the e2e host step and that host step has passed on the same tree hash. That is proved by the stamp
# `<runs folder>/e2e-passed/<hash>` that the host-step command writes only after exit 0 on that tree (a regular file, not a link, whose
# content is exactly `<hash>` and a newline). The e2e host step proves nothing about mutants: a carried verdict rests only on in-container
# stages, which check_base requires to be all PASS. The second form needs ALL of: the directory is read-only; no rerun name, no rerun line,
# no `group-run: RED` line, no DOCKERFILE-CARD line; one HOST-STEP-PENDING line and it is the e2e one (the cross-namespace host step has no
# stamp, so such a run is never a base) whose HASH= equals the `tree hash at start` and the `tree hash at end` of the summary; the ledger
# has its closing-sweep line. gs_group_run_is_evidence is unchanged: the approve and Done still need the run's own host step. Pure.
gs_group_run_is_carry_base() {
    local dir=${1%/} runs=${2%/} name summary hash pending stamp
    if gs_group_run_is_evidence "$dir"; then return 0; fi
    name=${dir##*/}
    summary=$dir/summary.txt
    [[ -d $dir && ! -w $dir ]] || return 1
    [[ $name != *-rerun-* ]] || return 1
    [[ -f $summary && -r $summary && -f $dir/ledger.tsv && -r $dir/ledger.tsv ]] || return 1
    if grep -qFx -- "$GS_RERUN_LINE" "$summary"; then return 1; fi
    if grep -q -- '^group-run: RED' "$summary"; then return 1; fi
    if grep -q -- '^DOCKERFILE-CARD' "$summary"; then return 1; fi
    [[ $(grep -c -- '^HOST-STEP-PENDING:' "$summary") -eq 1 ]] || return 1
    pending=$(grep -- '^HOST-STEP-PENDING: e2e, ' "$summary") || return 1
    [[ $pending =~ \(HASH=([0-9a-f]{64})\) ]] || return 1
    hash=${BASH_REMATCH[1]}
    grep -qFx -- "tree hash at start: $hash" "$summary" || return 1
    grep -qFx -- "tree hash at end:   $hash" "$summary" || return 1
    awk -F'\t' '$1 == "end" && $2 == "closing-sweep" { found = 1 } END { exit !found }' "$dir/ledger.tsv" || return 1
    stamp=$runs/e2e-passed/$hash
    [[ ! -L $runs/e2e-passed && -f $stamp && ! -L $stamp && -r $stamp ]] || return 1
    [[ $(cat -- "$stamp"; echo x) == "$hash"$'\n'x ]]
}

# gs_carry_pick_base <runs folder> <cards joined by _>: sets GS_CARRY_BASE to the name of the run a full group run may carry mutant
# verdicts from (card PS-1399, docs/dev.md "Carry and narrow"), or sets GS_CARRY_REASON and returns 1. It is the newest full run
# directory of exactly these cards (`<cards>-<UTC stamp>`, never a `-rerun-` name) that passes gs_group_run_is_carry_base: a finished,
# read-only run with the GREEN line, or one whose only open step is an e2e host step that has passed on its tree hash (the stamp). A
# newer red, writable (running or killed) or unfinished run is skipped, never a base. The
# record, manifest, tar and ledger of that run are checked by tools/dev/mutants-carry.py (I2), scope by scope. Pure: it reads the folder.
# shellcheck disable=SC2034 # GS_CARRY_BASE and GS_CARRY_REASON are read by the recipe and the self-test
gs_carry_pick_base() {
    local runs=${1%/} joined=$2 entry name suffix
    local -a names=()
    GS_CARRY_BASE='' GS_CARRY_REASON=''
    for entry in "$runs"/*; do
        [[ -d $entry ]] || continue
        name=${entry##*/}
        suffix=${name#"$joined"-}
        if [[ $suffix != "$name" && $suffix =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then names+=("$name"); fi
    done
    if [[ ${#names[@]} -eq 0 ]]; then
        GS_CARRY_REASON="no earlier full run of ${joined//_/ } in $runs"
        return 1
    fi
    while IFS= read -r name; do
        if gs_group_run_is_carry_base "$runs/$name" "$runs"; then
            GS_CARRY_BASE=$name
            return 0
        fi
    done < <(printf '%s\n' "${names[@]}" | LC_ALL=C sort -r)
    GS_CARRY_REASON="no earlier run of ${joined//_/ } is a finished, read-only, green full run, or one whose e2e host step passed on its tree hash (a red, rerun, writable or unfinished run is never a base)"
    return 1
}

# gs_rerun_failed_keys <ledger.tsv>: prints, byte-sorted and once each, the key `<card>-<id>` of every mutant row that was not
# green in that run: a mutant-kind line (the `mutants-`, `hand-`, `diff-`, `tar-`, `sweep-` and `carry-` stages of a scope or hand list,
# the `sweep-<key>-again` of a rejected narrow run, and their `:evidence`, `:disk-full` and `:environment` lines) whose code is not 0, a SKIPPED line included (the row never ran).
# `<card>-<id>` is the scope id of card.list, or `<card>-hand` and `<card>-hand-daemon` for the hand lists. Pure.
gs_rerun_failed_keys() {
    awk -F'\t' '$1 == "mutant" && $3 != 0 {
        name = $2; sub(/:.*/, "", name); sub(/^(mutants|hand|tar|diff|sweep|carry)-/, "", name); sub(/-again$/, "", name); print name
    }' "$1" | LC_ALL=C sort -u
}

# gs_rerun_keep_rows <failed keys, one per line>: the rows of the current per-card input that a rerun runs. Reads the caller's
# arrays `plan_scopes` (`<card> <id> ...`) and `plan_hands` (`<card> <file> <mode>`), sets GS_RERUN_SCOPES and GS_RERUN_HANDS to the
# rows whose key (`<card>-<id>`, `<card>-<file without .list>`) is in the failed keys, and GS_RERUN_UNMATCHED to the failed keys that
# no row has (a row that left the card.list since). Pure.
# shellcheck disable=SC2034,SC2154 # the GS_RERUN_* results are read by the recipe and the self-test; plan_scopes and plan_hands are the caller's
gs_rerun_keep_rows() {
    local key card id file row
    local -A failed=() used=()
    GS_RERUN_SCOPES=() GS_RERUN_HANDS=() GS_RERUN_UNMATCHED=()
    while IFS= read -r key; do
        if [[ -n $key ]]; then failed[$key]=1; fi
    done <<<"$1"
    for row in "${plan_scopes[@]+"${plan_scopes[@]}"}"; do
        read -r card id _ <<<"$row"
        if [[ -n ${failed[$card-$id]:-} ]]; then GS_RERUN_SCOPES+=("$row"); used[$card-$id]=1; fi
    done
    for row in "${plan_hands[@]+"${plan_hands[@]}"}"; do
        read -r card file _ <<<"$row"
        if [[ -n ${failed[$card-${file%.list}]:-} ]]; then GS_RERUN_HANDS+=("$row"); used[$card-${file%.list}]=1; fi
    done
    for key in "${!failed[@]}"; do
        if [[ -z ${used[$key]:-} ]]; then GS_RERUN_UNMATCHED+=("$key"); fi
    done
    if [[ ${#GS_RERUN_UNMATCHED[@]} -gt 0 ]]; then
        mapfile -t GS_RERUN_UNMATCHED < <(printf '%s\n' "${GS_RERUN_UNMATCHED[@]}" | LC_ALL=C sort)
    fi
}

# gs_rerun_gates <crates in the diff> <guards+ci-selftest selected 0|1> <acceptance rows>: the test stages of a rerun, in order, as
# words: `tests` (nextest of the touched crates, when the diff has a crate), `selftest` (`just ci-selftest`, when the guards are
# selected: a tools-only diff has tests there, its self-test cases) and `accepts` (every acceptance row: the ignored and release
# tests that only they run). A diff with none of the three has no test stage. Pure.
gs_rerun_gates() {
    [[ $# -eq 3 ]] || return 1
    [[ $1 =~ ^[0-9]+$ && $2 =~ ^[01]$ && $3 =~ ^[0-9]+$ ]] || return 1
    if [[ $1 -gt 0 ]]; then echo tests; fi
    if [[ $2 -eq 1 ]]; then echo selftest; fi
    if [[ $3 -gt 0 ]]; then echo accepts; fi
    return 0
}

gs_main() {
    if [[ $# -ne 0 ]]; then
        echo "usage: bash tools/dev/guards-select.sh   (no arguments: no argument, variable or recipe parameter changes the selection)" >&2
        return 2
    fi
    GS_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P) || return 1
    GS_WORK=$(mktemp -d) || return 1
    trap 'rm -rf "$GS_WORK"' EXIT
    GS_FAIL_REASON='' GS_BASE='' GS_PATHS=()
    cd "$GS_ROOT" || return 1
    if gs_card_base; then gs_changed_paths "$GS_CARD_BASE"; fi
    gs_select
    gs_cross_ns_select
    if [[ $GS_RUN_keylint -eq 1 ]] && ! gs_keylint_select; then
        echo "guards-card: FAILED keylint: $GS_KL_ERROR; no family ran" >&2
        return 1
    fi
    gs_report
    gs_cross_ns_report
    [[ $GS_RUN_self_tests -eq 0 ]] || gs_run_family self-tests guards-self-tests || return 1
    [[ $GS_RUN_scan -eq 0 ]] || gs_run_family scan guards-scan || return 1
    [[ $GS_RUN_keylint -eq 0 ]] || gs_run_keylint || return 1
    gs_cross_ns_report
}

# Executed directly (not sourced): select and run.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -uo pipefail
    gs_main "$@"
fi
