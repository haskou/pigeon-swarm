#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The e2e host step of the card tier: the runner order, the closure of the shipped binaries and the trigger of the host step,
# sourced by tools/dev/guards-select.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each GS_*
# variable, then `declare -f` of each gs_* function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the selector define.

# --- the e2e host step --------------------
# Every Docker flow of `e2e/` (the harness: skeleton, F01, F08a; then F04, F05, F06, F08a, F09 by their own runner) drives
# the shipped `pigeon-node` and `pigeon-cli`; F09 adds the `pigeon-libp2p-client` example and F06 the `pigeon-libp2p-client` test. The closures
# coincide up to members that another row already selects, so one union trigger serves every flow: a per-flow split saves
# nothing and one missed run is a shipped binary whose output no canary scan has read. A group run that selects the host
# step ends `HOST-STEP-PENDING` and is not green until the host step has run on the tree it tested (docs/dev.md, "Group run").

# The workspace members of the closure, as `crates/<dir>` or `apps/<dir>` (GS_E2E_CLOSURE), and 1 in GS_E2E_CLOSURE_KNOWN
# when the closure is known. Set by gs_e2e_parse_tree; unset or 0 means unknown, which selects the host step.
declare -a GS_E2E_CLOSURE=()
declare -- GS_E2E_CLOSURE_KNOWN="0"

# Prints the REMIND line when gs_cross_ns_select found a reason. Fixed text plus the reason: never git output.
gs_cross_ns_report () 
{ 
    [[ -n $GS_CROSS_NS_REASON ]] || return 0;
    printf 'guards-card: REMIND cross-ns (%s): host step, run by hand: DEV_VOL_TARGET=<card volume> bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card> (docs/dev.md, "The cross-namespace test")\n' "$GS_CROSS_NS_REASON"
}

# Sets GS_CROSS_NS_REASON to the first changed path on the list, to a fixed text when the changed set is
# unknown, and to the empty text otherwise.
gs_cross_ns_select () 
{ 
    local path;
    GS_CROSS_NS_REASON=;
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        GS_CROSS_NS_REASON="changed set unknown, $GS_FAIL_REASON";
        return 0;
    fi;
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}";
    do
        if gs_cross_ns_for_path "$path"; then
            printf -v GS_CROSS_NS_REASON '%q' "$path";
            return 0;
        fi;
    done
}

# Status 0 when a change to the path asks for the e2e host step, status 1 otherwise. The rows say what is OUT; every other
# path is in, so a new kind of file costs a host run and never a missed one. First match wins. Pure (it reads GS_E2E_CLOSURE).
#   an unreadable path                      in
#   tools/dev/...                           in: the product artifact check, the secret-service sidecar, this selector
#   tools/..., fuzz/...                     out: workspaces of their own, never in an image (a manifest of them included)
#   a build shape elsewhere                 in: a manifest of any member (`sdk-node`, `apps/client` too), build script, ...
#   docs/..., internal/, design/,           out: documents
#   planning/, LICENSES/, a root *.md
#   deny.toml, .github/workflows/           out: read by deny, reuse, the guard tool and the product notices check, never by an image
#   pages.yml and probe.yml                 or a flow
#   crates/<x>/..., apps/<x>/...            in when `<x>` is in GS_E2E_CLOSURE or the closure is unknown, in when `<x>` is no
#                                           workspace member, out only for a workspace member the closure does not hold
#   any other path                          in: Cargo.lock, Dockerfile, .dockerignore, justfile, vendor/..., e2e/... (runners, harness,
#                                           flows, the flows.yaml registry, compose, images), .config/..., other .github/... files, a root file
#                                           that no row names
gs_e2e_for_path () 
{ 
    local path=$1 rest dir member;
    if gs_path_is_unreadable "$path"; then
        return 0;
    fi;
    case $path in 
        tools/dev/*)
            return 0
        ;;
        tools/*)
            return 1
        ;;
        fuzz/*)
            return 1
        ;;
    esac;
    if gs_is_build_shape "$path"; then
        return 0;
    fi;
    case $path in 
        docs/* | internal/* | design/* | planning/* | LICENSES/*)
            return 1
        ;;
        deny.toml | .github/workflows/pages.yml | .github/workflows/probe.yml)
            return 1
        ;;
        crates/*/* | apps/*/*)

        ;;
        */*)
            return 0
        ;;
        *.md)
            return 1
        ;;
        *)
            return 0
        ;;
    esac;
    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then
        return 0;
    fi;
    rest=${path#*/};
    dir=${path%%/*}/${rest%%/*};
    for member in "${GS_E2E_CLOSURE[@]+"${GS_E2E_CLOSURE[@]}"}";
    do
        if [[ $member == "$dir" ]]; then
            return 0;
        fi;
    done;
    for member in $GS_MEMBER_DIRS;
    do
        if [[ $member == "$dir" ]]; then
            return 1;
        fi;
    done;
    return 0
}

# gs_e2e_parse_tree: reads the text that `cargo tree --locked --offline -p pigeon-node -p pigeon-cli -p pigeon-libp2p-client -e
# normal,build,dev --target all --prefix none --format '{p}'` prints on its standard input and sets GS_E2E_CLOSURE and
# GS_E2E_CLOSURE_KNOWN. The closure is known only when it holds both `crates/node` and `crates/cli` and no line is malformed
# (`gs_tree_members`): an empty text, a failed run and a text of another command are unknown. Pure.
gs_e2e_parse_tree () 
{ 
    local member found_node=0 found_cli=0;
    gs_tree_members;
    GS_E2E_CLOSURE=("${GS_TREE_MEMBERS[@]+"${GS_TREE_MEMBERS[@]}"}") GS_E2E_CLOSURE_KNOWN=0;
    for member in "${GS_E2E_CLOSURE[@]+"${GS_E2E_CLOSURE[@]}"}";
    do
        if [[ $member == crates/node ]]; then
            found_node=1;
        fi;
        if [[ $member == crates/cli ]]; then
            found_cli=1;
        fi;
    done;
    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then
        GS_E2E_CLOSURE_KNOWN=1;
    fi
}

# gs_e2e_runner_order <runner path>...: prints the runners given, one per line, each once, in the order given except that the runner
# of the folder `f06_link_device` comes last. Why: F06 builds on the group volume, so it waits
# until the group run has left it, and every other runner (F08a and F09 take about 4.5 minutes) runs while the group run is still
# going. The runner set is the caller's glob (`e2e/harness/run.sh e2e/flows/*/run.sh`, docs/dev.md "The e2e host step"): there is no
# name list and no skip list here, and a set without an F06 runner is not an error. Pure: it reads nothing.
gs_e2e_runner_order () 
{ 
    local run;
    local -a first=() last=();
    for run in "$@";
    do
        if [[ $(basename "$(dirname "$run")") == f06_link_device ]]; then
            last+=("$run");
        else
            first+=("$run");
        fi;
    done;
    first+=("${last[@]}");
    if [[ ${#first[@]} -gt 0 ]]; then
        printf '%s\n' "${first[@]}";
    fi
}

# gs_tree_members: reads the text that `cargo tree --prefix none --format '{p}'` prints on its standard input and sets
# GS_TREE_MEMBERS (the workspace members, as `crates/<dir>` or `apps/<dir>`, each once, in order of appearance) and
# GS_TREE_MALFORMED (1 when a line is malformed). A member is a line `pigeon-<dir> v<version> (<absolute path>/crates/<dir>)`
# or `.../apps/<dir>`, optionally followed by `(proc-macro)` and `(*)`: a registry or git line has no local path, and a path
# dependency that is no workspace member (`vendor/yamux`) does not sit under `crates/` or `apps/`. A line with a workspace
# path whose name is not `pigeon-<dir>`, or whose dir is outside [a-z0-9-], is malformed (a member renamed in its manifest
# would otherwise drop out of the closure and its sources would read as out). The one parser of every `cargo tree` closure
# of the selector: the e2e closure below in this file, and the key-type lint closure (`gs_keylint_closure_check`) in
# tools/dev/guards-select-keylint.sh, which this file sources. Pure.
gs_tree_members () 
{ 
    local line name dir folder;
    local -A seen=();
    local line_re='^([^ ]+) v[^ ]+ \(/([^ ()]*/)?(crates|apps)/([^/ ()]+)\)( \(proc-macro\))?( \(\*\))?$';
    GS_TREE_MEMBERS=() GS_TREE_MALFORMED=0;
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ $line_re ]] || continue;
        name=${BASH_REMATCH[1]};
        folder=${BASH_REMATCH[4]};
        dir=${BASH_REMATCH[3]}/$folder;
        if [[ $name != "pigeon-$folder" || ! $folder =~ ^[a-z0-9-]+$ ]]; then
            GS_TREE_MALFORMED=1;
            continue;
        fi;
        if [[ -z ${seen[$dir]:-} ]]; then
            seen[$dir]=1;
            GS_TREE_MEMBERS+=("$dir");
        fi;
    done
}
