#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# `reuse lint` over the repository minus an explicit exclusion list (spec §7.4
# step 4), with negative controls. Run: `./dev just reuse`.
#
# Why a copy: the lint runs on a copy of the tree that has no .git, so it sees
# only the product scope and the explicit exclusion lists below, never the
# untracked artifacts or the maintainer-only tool folders that are not shipped
# in this repository (their licence is not decided here). This script copies
# everything except the exclusions into a temporary directory and runs the
# unmodified `reuse lint` there, with the real REUSE.toml and LICENSES/.
#
# Scope is "everything not excluded": a new file anywhere in the product tree
# is linted by default. A new top-level entry (or a new directory in tools/)
# that is in neither list fails the run, so it is decided on purpose: product
# (licensed, linted) or excluded (maintainer-only tools, build output).
#
# Negative controls (always run after the real lint, on the same copy):
# 1. a header-less Rust file in crates/ must make `reuse lint` fail;
# 2. an unknown top-level entry must make the scope check fail.
# If either control passes, the lint is not checking anything: exit 1.
#
# The exclusions mirror .gitignore (the maintainer-only folders are not
# versioned, PS-150): the lint sees what a clean clone sees, with or without
# those folders.
set -euo pipefail
shopt -s nullglob dotglob

# Top-level entries that are product (linted).
product_top=(
    LICENSE LICENSES REUSE.toml README.md CONTRIBUTING.md SECURITY.md design
    Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml clippy.toml justfile deny.toml dev
    about.toml about.hbs notices
    Dockerfile .dockerignore .gitignore .config .github .forgejo
    crates apps docs e2e fuzz site tools vendor
)
# Top-level entries that are maintainer-only tools or local state (not linted).
# internal/ and spikes/ are kept out of git by .gitignore (PS-150), so a clean
# clone has neither; they stay on disk and are not linted.
excluded_top=(
    .studio .claude planning kw kw.cmd studio studio.cmd AGENTS.md CLAUDE.md
    internal spikes .kw-review .kw-work target .DS_Store .git
)
# Directories of tools/: product, and maintainer-only tools.
product_tools=(dev guards flows refactor)
excluded_tools=(kanban studio)
# Excluded paths below the top level (relative to the root).
excluded_paths=(
    tools/kanban tools/studio e2e/artifacts e2e/.cache
)
# Excluded names at any depth: build output, dependency trees, OS/editor noise.
excluded_names=(target node_modules .DS_Store __pycache__)

in_list() {
    local needle=$1
    shift
    local item
    for item in "$@"; do
        [[ $item == "$needle" ]] && return 0
    done
    return 1
}

# Fails on any entry of $1 (a directory) that is in neither list.
# Usage: check_entries <dir> <label> <product...> -- <excluded...>
check_entries() {
    local dir=$1 label=$2
    shift 2
    local product=() excluded=()
    while [[ $# -gt 0 && $1 != -- ]]; do product+=("$1"); shift; done
    shift
    excluded=("$@")
    local unknown=() path name
    for path in "$dir"/*; do
        name=${path##*/}
        in_list "$name" "${product[@]}" || in_list "$name" "${excluded[@]}" ||
            unknown+=("$label$name")
    done
    if [[ ${#unknown[@]} -gt 0 ]]; then
        printf 'reuse-lint: unknown entry: %s\n' "${unknown[@]}" >&2
        echo "reuse-lint: add it to the product scope (and license it) or to the exclusions in tools/guards/reuse-lint.sh" >&2
        return 1
    fi
}

check_scope() {
    local root=$1
    check_entries "$root" "" "${product_top[@]}" -- "${excluded_top[@]}" &&
        check_entries "$root/tools" "tools/" "${product_tools[@]}" -- "${excluded_tools[@]}"
}

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
copy="$tmp/copy"
mkdir "$copy"

check_scope "$root"

# File list: every product top-level entry that exists, minus exclusions.
prune=()
for name in "${excluded_names[@]}"; do prune+=(-name "$name" -o); done
for path in "${excluded_paths[@]}"; do prune+=(-path "$path" -o); done
unset 'prune[${#prune[@]}-1]'
entries=()
for name in "${product_top[@]}"; do
    [[ -e $root/$name ]] && entries+=("$name")
done
(cd "$root" && find "${entries[@]}" \( "${prune[@]}" \) -prune -o \( -type f -o -type l \) -print) \
    >"$tmp/files"
if [[ ! -s $tmp/files ]]; then
    echo "reuse-lint: no files in scope: refusing to pass on an empty copy" >&2
    exit 1
fi
tar -C "$root" --no-recursion -cf - -T "$tmp/files" | tar -C "$copy" -xf -

# The real check.
reuse --root "$copy" lint "$@"

# Negative control 1: a header-less file in scope must fail the lint.
control="$copy/crates/reuse-negative-control.rs"
printf 'fn negative_control() {}\n' >"$control"
if reuse --root "$copy" lint >"$tmp/control.log" 2>&1; then
    echo "reuse-lint: negative control FAILED: a header-less file in crates/ passed the lint" >&2
    exit 1
fi
if ! grep -q 'reuse-negative-control.rs' "$tmp/control.log"; then
    echo "reuse-lint: negative control FAILED: the lint failed, but not on the header-less file:" >&2
    cat "$tmp/control.log" >&2
    exit 1
fi
rm "$control"

# Negative control 2: an unknown top-level entry must fail the scope check.
fake="$tmp/fake-root"
mkdir -p "$fake/tools"
touch "$fake/Cargo.toml" "$fake/unexpected-entry"
if check_scope "$fake" >"$tmp/scope-control.log" 2>&1; then
    echo "reuse-lint: negative control FAILED: an unknown top-level entry passed the scope check" >&2
    cat "$tmp/scope-control.log" >&2
    exit 1
fi
if ! grep -q 'unknown entry: unexpected-entry' "$tmp/scope-control.log"; then
    echo "reuse-lint: negative control FAILED: the scope check failed, but not on the unknown entry:" >&2
    cat "$tmp/scope-control.log" >&2
    exit 1
fi
echo "reuse-lint: negative controls OK (header-less file and unknown top-level entry both fail)"
