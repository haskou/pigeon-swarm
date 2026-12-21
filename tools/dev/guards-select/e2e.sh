#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: a part of tools/dev/guards-select.sh, for the same reason.
# The e2e host step of the card tier: the runner order, the closure of the shipped binaries and the trigger of the host step,
# sourced by tools/dev/guards-select.sh (split out of it by the size rule of code-style.md).
# Never run on its own: a part of the selector in the canonical form described in tools/dev/guards-select.sh.

# --- the e2e host step --------------------
# Every Docker flow of `e2e/` drives the shipped `pigeon-node` and `pigeon-cli`; F09 adds the `pigeon-libp2p-client` example and F06 its test.
# One union trigger serves them: a changed member of the closure of those roots (GS_E2E_CLOSURE) selects every runner, because one missed run
# is a shipped binary whose output no canary scan has read. Only F34 runs `pigeon-client`: a diff whose only trigger is a member of the
# closure of `pigeon-client` that the shipped one does not hold runs F34 alone (gs_e2e_client_only). A gate run that selects the host step
# ends `HOST-STEP-PENDING` and is not green until it has run on the tree it tested (docs/dev.md, "Group run").

# The workspace members of the shipped closure, as `crates/<dir>` or `apps/<dir>` (GS_E2E_CLOSURE), and 1 in GS_E2E_CLOSURE_KNOWN when the
# closure is known; unset or 0 means unknown, which selects the host step. The members of the closure of `pigeon-client` (GS_E2E_CLIENT):
# empty means unknown. The one runner that runs `pigeon-client`, alone in the scope `client`: GS_E2E_CLIENT_RUNNER.
declare -a GS_E2E_CLOSURE=() GS_E2E_CLIENT=()
declare -- GS_E2E_CLOSURE_KNOWN="0"
GS_E2E_CLIENT_RUNNER=e2e/flows/f34_client_chat_backend/run.sh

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
#   crates/<x>/..., apps/<x>/...            in when `<x>` is in GS_E2E_CLOSURE or a closure is unknown, in when `<x>` is no
#                                           workspace member, out only for a workspace member the shipped closure does not hold
#                                           (gs_e2e_client_only then narrows a member of the client closure to F34)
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
    if [[ ${#GS_E2E_CLIENT[@]} -eq 0 ]]; then
        return 0;
    fi;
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

# gs_e2e_parse_client_tree: the same for `cargo tree ... -p pigeon-client` (the flags above): sets GS_E2E_CLIENT to the members, or to nothing
# (unknown) unless the text holds `apps/client` and no malformed line. Pure.
gs_e2e_parse_client_tree () 
{ 
    gs_tree_members;
    GS_E2E_CLIENT=();
    if [[ $GS_TREE_MALFORMED -eq 0 && " ${GS_TREE_MEMBERS[*]-} " == *" apps/client "* ]]; then
        GS_E2E_CLIENT=("${GS_TREE_MEMBERS[@]}");
    fi
}

# gs_e2e_client_only: called once after gs_group_select; sets GS_GROUP_E2E_RUNNERS to `all` or `client`. When no path selected the host step
# and a changed path sits in a member of the closure of `pigeon-client`, the step is required for F34 alone (GS_GROUP_E2E becomes 1, the path
# is named). An unknown client closure selects every runner, a document-only diff included (fail closed). Pure.
# shellcheck disable=SC2034 # the GS_GROUP_* results are read by the recipe and the self-test
gs_e2e_client_only () 
{ 
    local path rest;
    GS_GROUP_E2E_RUNNERS=all;
    if [[ $GS_GROUP_E2E -ne 0 ]]; then
        return 0;
    fi;
    if [[ ${#GS_E2E_CLIENT[@]} -eq 0 ]]; then
        GS_GROUP_E2E=1 GS_GROUP_E2E_PATH='closure unknown';
        return 0;
    fi;
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}";
    do
        rest=${path#*/};
        if [[ " ${GS_E2E_CLIENT[*]} " == *" ${path%%/*}/${rest%%/*} "* ]]; then
            GS_GROUP_E2E=1 GS_GROUP_E2E_RUNNERS=client;
            printf -v GS_GROUP_E2E_PATH '%q' "$path";
            return 0;
        fi;
    done
}

# gs_e2e_runner_order <runner path>...: prints the runners given, one per line, each once, in the order given except that the runner
# of the folder `f06_link_device` comes last. The scope is the variable GS_E2E_SCOPE, never an argument (the caller of the base commit passes
# runners only): `client` keeps only GS_E2E_CLIENT_RUNNER (none when it is not given), unset or any other value keeps every runner. Why: F06 builds on the group volume, so it waits until the gate run has left it, and every other runner (F08a and F09 take
# about 4.5 minutes) runs while the gate run is still going. The runner set is the caller's glob (`e2e/harness/run.sh e2e/flows/*/run.sh`,
# docs/dev.md "The e2e host step"): there is no name list and no skip list here, and a set without an F06 runner is not an error. Pure.
gs_e2e_runner_order () 
{ 
    local run;
    local -a first=() last=();
    for run in "$@";
    do
        if [[ ${GS_E2E_SCOPE:-} == client && $run != "$GS_E2E_CLIENT_RUNNER" ]]; then
            continue;
        fi;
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
# would otherwise drop out of the closure and its sources would read as out). The parser of the e2e closure above in this file. Pure.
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
