#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: no standard tool decides whether a cargo-mutants scope can reach the prebuilt binary, or proves that binary unmutated.
# The prebuilt node of a generated mutant scope (`just mutants`; docs/dev.md, "Group-run mutants"): when does
# the scope keep `/target/prebuilt/pigeon-node`, and how is the kept binary proved unmutated. Sourced by the recipe, which
# calls `pn_decide` after the sweep and `pn_check_unchanged` after the node step and after cargo-mutants. This file is the one
# implementation of both rules (`code-style.md`, "One implementation per rule"); the recipe only runs the commands.
# Docker-free self-test with a planted-bug control per rule: tools/dev/prebuilt-node-selftest.sh.
#
# Why a scope may keep the node. A killer that starts the node runs the node binary built from the unmutated tree. That
# is sound only when no mutant can reach that binary, so the node is kept only when
#   K1a no package of the scope's `pkgs` (never `testpkgs`, which are not mutated) is a package of the dependency closure of
#       `pigeon-node` (normal and build edges, all features, all targets): the node does not link the mutated code;
#   K1b no file of the scope's diff is in the dependency information cargo wrote for the node just built: a `#[path]` or
#       `include!` in a closure crate can pull a file of a crate outside the closure into the node, and the package list
#       does not show it;
#   K1c one cargo-mutants job: with more jobs the recipe runs cargo-mutants without `CARGO_TARGET_DIR` and the test helpers that
#       find the node panic, so every mutant would "fail" and count as a false kill.
# Otherwise the recipe removes the node, and a killer that drives it fails the baseline, a red stage and never a false kill.
# The kept node is built here from the swept tree, never inherited from the volume, and its sha256 is compared after the
# node step and after cargo-mutants (exit 67): proof that nothing replaced it.
# bash only. Exit statuses: 0 keep, 1 remove (`pn_decide`), 66 the decision cannot be made (never 0, 2, 3 or 4: the gate run
# reads evidence on 0, 2 and 3), 67 the kept node changed (`pn_check_unchanged`).

pn_node_package=pigeon-node

pn_refuse() { echo "mutants: prebuilt node: refused: $*" >&2; }

# pn_closure_names <tree file>: the package names of `cargo tree --prefix none --format '{p}'`, one per line. The name is the
# first field; `(*)` (repeated subtree) and `(proc-macro)` are later fields and never part of it.
pn_closure_names() {
    awk 'NF { print $1 }' "$1" | LC_ALL=C sort -u
}

# pn_diff_files <diff file>: the files of a unified diff (`+++ b/<path>`), one per line.
pn_diff_files() {
    awk '/^\+\+\+ b\// { sub(/^\+\+\+ b\//, ""); print }' "$1" | LC_ALL=C sort -u
}

# The package directory of the node, relative to the workspace root: the anchor of the dep-info check below.
pn_node_dir=crates/node

# pn_depinfo_hits <diff file> <dep-info file> <workspace root>: prints the number of workspace files the dep-info lists, then the files
# of the diff that it lists, one per line. The dep-info is read in the one form cargo writes it for a build in the workspace root: ONE
# line, `<absolute target path>: <absolute path> ...`, no backslash escape. Anything else is a refusal (66), never "no hit": a dep-info
# written with relative paths or by another root would otherwise list no file of the scope and keep the node in silence. The same
# goes for a dep-info that lists no file under the node package (`$pn_node_dir`). Every path of the dep-info and every diff file is
# canonicalised (`realpath -m`: `..` parts and symlinks resolved) before the compare, because rustc lists a file pulled in by `#[path]` or
# `include!` as it joined it (`/w/crates/net/src/../../cli/src/x.rs`), and a symlink names its file under two paths.
pn_depinfo_hits() {
    local lines=() tokens=() canonical=() token resolved root file under_node=0 count=0
    local -A seen=()
    if [[ ! -s $2 ]]; then pn_refuse "the dep-info of the node ($2) is missing or empty"; return 66; fi
    if grep -qF -- $'\\' "$2"; then pn_refuse "the dep-info of the node ($2) holds a backslash escape"; return 66; fi
    mapfile -t lines < <(grep -v '^[[:space:]]*$' "$2" || true)
    if [[ ${#lines[@]} -ne 1 ]]; then pn_refuse "the dep-info of the node ($2) is not one line (${#lines[@]} lines)"; return 66; fi
    read -r -a tokens <<<"${lines[0]}"
    if [[ ${tokens[0]} != /*: ]]; then pn_refuse "the dep-info of the node ($2) does not start with an absolute target path and a colon"; return 66; fi
    tokens=("${tokens[@]:1}")
    if [[ ${#tokens[@]} -eq 0 ]]; then pn_refuse "the dep-info of the node ($2) lists no file"; return 66; fi
    for token in "${tokens[@]}"; do
        if [[ $token != /* ]]; then pn_refuse "the dep-info of the node ($2) lists a relative path: $token"; return 66; fi
    done
    root=$(realpath -m -- "$3") || { pn_refuse "cannot resolve the workspace root $3"; return 66; }
    resolved=$(printf '%s\0' "${tokens[@]}" | xargs -0 realpath -m --) || { pn_refuse "cannot resolve the paths of the dep-info"; return 66; }
    mapfile -t canonical <<<"$resolved"
    if [[ ${#canonical[@]} -ne ${#tokens[@]} ]]; then pn_refuse "the paths of the dep-info did not resolve one to one"; return 66; fi
    for token in "${canonical[@]}"; do
        seen[$token]=1
        if [[ $token == "$root/"* ]]; then count=$((count + 1)); fi
        if [[ $token == "$root/$pn_node_dir/"* ]]; then under_node=1; fi
    done
    if [[ $under_node -ne 1 ]]; then pn_refuse "the dep-info of the node ($2) lists no file under $root/$pn_node_dir: it is not in the form read"; return 66; fi
    echo "$count"
    while IFS= read -r file; do
        resolved=$(realpath -m -- "$root/$file") || { pn_refuse "cannot resolve the diff file $file"; return 66; }
        [[ -z ${seen[$resolved]:-} ]] || echo "$file"
    done < <(pn_diff_files "$1")
}

# pn_decide <pkgs> <jobs> <tree status> <tree file> <diff file> <dep-info file> <workspace root> <build function>
# Prints the log lines `mutants: node closure`, `mutants: scope pkgs`, `prebuilt node: KEEP | REMOVE (<reason>)`. Returns 0 keep,
# 1 remove, 66 refuse. `<tree file>` is the output of `cargo tree -p pigeon-node` read before the node is built and
# `<tree status>` its exit status. The `<build function>` builds and installs the node from the swept tree; it runs only when the
# closure and the jobs allow the node to stay, because the dep-info (K1b) exists only after that build.
pn_decide() {
    local pkgs=$1 jobs=$2 tree_status=$3 tree_file=$4 diff=$5 depinfo=$6 root=$7 build=$8
    local name package scope names=() inside=() listing count hits reason=""
    local -A closure=()
    if [[ $tree_status -ne 0 ]]; then pn_refuse "cargo tree of $pn_node_package exited $tree_status"; return 66; fi
    while IFS= read -r name; do closure[$name]=1; names+=("$name"); done < <(pn_closure_names "$tree_file")
    if [[ -z ${closure[$pn_node_package]:-} ]]; then pn_refuse "the closure holds no $pn_node_package line"; return 66; fi
    # Only the names that a scope can hold (`pigeon-<dir>`) are listed; the test reads every name of the closure.
    echo "mutants: node closure: $(printf '%s\n' "${names[@]}" | grep '^pigeon-' | paste -sd' ' -) (${#names[@]} packages, third-party included)"
    IFS=, read -r -a scope <<<"$pkgs"
    for package in "${scope[@]}"; do
        if [[ -n ${closure[$package]:-} ]]; then inside+=("$package"); fi
    done
    if [[ ${#inside[@]} -gt 0 ]]; then reason="${inside[*]} inside"
    elif [[ -n $jobs && $jobs != 1 ]]; then reason="jobs $jobs"
    fi
    if [[ -n $reason ]]; then
        echo "mutants: scope pkgs $pkgs: ${inside[*]:-none} inside; diff files in the node dep-info: not read (the node is not built); jobs ${jobs:-1}"
        echo "prebuilt node: REMOVE ($reason)"
        return 1
    fi
    "$build" || { pn_refuse "the node did not build from the swept tree"; return 66; }
    listing=$(pn_depinfo_hits "$diff" "$depinfo" "$root") || return 66
    count=${listing%%$'\n'*}
    hits=""; [[ $listing != *$'\n'* ]] || hits=${listing#*$'\n'}
    echo "mutants: scope pkgs $pkgs: none inside; diff files in the node dep-info: ${hits:-none} ($count workspace files read); jobs ${jobs:-1}"
    if [[ -n $hits ]]; then
        echo "prebuilt node: REMOVE (diff file in the node dep-info: ${hits//$'\n'/ })"
        return 1
    fi
    echo "prebuilt node: KEEP"
}

# pn_node_hash <prebuilt dir>: the sha256 of <dir>/pigeon-node, printed alone. The directory is a real directory and the file a
# regular file with one link, so a symlink or a hard link cannot put another file under the recorded name.
pn_node_hash() {
    local dir=$1 file=$1/$pn_node_package sum
    if [[ -L $dir || ! -d $dir ]]; then pn_refuse "$dir is not a plain directory"; return 1; fi
    if [[ -L $file || ! -f $file ]]; then pn_refuse "$file is not a regular file"; return 1; fi
    if [[ $(stat -c %h -- "$file") != 1 ]]; then pn_refuse "$file has more than one link"; return 1; fi
    sum=$(sha256sum -- "$file") || return 1
    echo "${sum%% *}"
}

# pn_check_unchanged <sha256 recorded> <prebuilt dir> <when>: 0 when the node is the recorded one; else prints
# `PREBUILT-CHANGED <before> <after>` and returns 67, which the recipe passes on as its exit status, above any cargo-mutants status.
pn_check_unchanged() {
    local before=$1 after
    after=$(pn_node_hash "$2") || after=unreadable
    if [[ $after != "$before" ]]; then
        echo "PREBUILT-CHANGED $before $after" >&2
        return 67
    fi
    echo "prebuilt node unchanged after $3: sha256 $after"
}
