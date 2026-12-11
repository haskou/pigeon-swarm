#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `cargo hack check --workspace --no-dev-deps` is the candidate replacement; cargo-hack is not in the ./dev image.
# Checks every workspace member ALONE, with only its own normal features.
#
# Why: cargo unifies the features of every package one invocation selects, so
# `cargo check -p a -p b` (and `cargo clippy --workspace --all-targets`) compiles
# a name gated behind a feature that only `b`, or only a dev-dependency of `b`,
# enables into `a` as well. A product crate could then call a test-support-only
# constructor, for example `TemporaryIdentity::generate_with_registration_id`,
# and every stage would still be green. This script runs one separate
# `cargo check -p <member> --locked` per member, with no dev targets (no
# `--tests`, `--all-targets`, `--benches`, `--examples`), no `--features` and no
# `--all-features`: the only features on are the member's own defaults and what
# its normal dependencies ask for, which is what the shipped build compiles.
#
# Targets per member come from `cargo metadata --no-deps`: `--lib` when the
# member has a library target (lib, rlib, dylib, cdylib, staticlib or
# proc-macro; `--lib` is an error without one) and `--bins` when it has a
# binary. A member with neither is skipped, and the line says why.
#
# Every member is checked even after a failure; each result is one PASS or FAIL
# line and the exit status is 1 when any member failed or when nothing was
# checked (an empty run must not pass).
#
# Use:   bash tools/dev/product-member-check.sh [<member>...]   (from the repo root)
#        No member given: every workspace member. A name that is not a
#        workspace member is a usage error (exit 2): a typo must not skip a check.
# Run through the toolchain container: `./dev bash tools/dev/product-member-check.sh`.
# Wired into `just product` (the release tier) and into the card tier
# (`just ci-crate`, stage `members`, for the closure of the changed crates).
# Self-test with a stub cargo, docker-free:
#   `bash tools/dev/product-member-check-selftest.sh`.
#
# Exit codes: 0 every member passed, 1 a member failed or nothing was checked,
# 2 usage error or cargo metadata unusable.

pmc_say() {
    printf 'product-member-check: %s\n' "$*"
}

# pmc_plan <metadata-json-file> [member...]: prints one line per member to
# handle, sorted by name: `check<TAB><name><TAB><cargo target flags>` or
# `skip<TAB><name><TAB><reason>`. Exits 2 when the metadata is unreadable or a
# named member is not in the workspace.
pmc_plan() {
    python3 -I - "$@" <<'PY'
import json
import sys

path, wanted = sys.argv[1], sys.argv[2:]
LIBRARY_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}


def die(message):
    sys.stderr.write("product-member-check: %s\n" % message)
    sys.exit(2)


try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError) as exc:
    die("cannot read cargo metadata %s: %s" % (path, exc))
if not isinstance(data, dict) or not isinstance(data.get("packages"), list):
    die("cargo metadata has no packages array")
member_ids = data.get("workspace_members")
if not isinstance(member_ids, list) or not member_ids:
    die("cargo metadata has no workspace_members")

members = {}
for package in data["packages"]:
    if package.get("id") in member_ids and isinstance(package.get("name"), str):
        members[package["name"]] = package
if not members:
    die("cargo metadata lists no workspace member package")

unknown = [name for name in dict.fromkeys(wanted) if name not in members]
if unknown:
    sys.stderr.write("product-member-check: not a workspace member: %s\n" % " ".join(unknown))
    sys.stderr.write("product-member-check: workspace members: %s\n" % " ".join(sorted(members)))
    sys.exit(2)

selected = list(dict.fromkeys(wanted)) if wanted else sorted(members)
for name in sorted(selected):
    kinds = set()
    for target in members[name].get("targets") or []:
        kinds.update(target.get("kind") or [])
    flags = []
    if kinds & LIBRARY_KINDS:
        flags.append("--lib")
    if "bin" in kinds:
        flags.append("--bins")
    if flags:
        print("check\t%s\t%s" % (name, " ".join(flags)))
    else:
        print("skip\t%s\thas no library and no binary target" % name)
PY
}

# pmc_check_member <name> <cargo target flag>...: one cargo invocation for one
# package. Its own output streams unchanged; the status is cargo's. Its stdin is
# /dev/null: the loop of pmc_main reads the plan from stdin, and a cargo (or a
# wrapper around it) that drained stdin would end the loop early and skip members.
pmc_check_member() {
    local name=$1
    shift
    cargo check -p "$name" --locked "$@" </dev/null
}

# pmc_main [member...]: see the header.
pmc_main() {
    local metadata plan kind name detail
    local -a flags=() checked=() failed=()
    local planned=0 skipped=0
    metadata=$(mktemp) || return 2
    # shellcheck disable=SC2064 # the path is fixed now, on purpose
    trap "rm -f '$metadata'" RETURN
    if ! cargo metadata --no-deps --format-version 1 --locked >"$metadata"; then
        pmc_say "cargo metadata failed"
        return 2
    fi
    plan=$(pmc_plan "$metadata" "$@") || return 2

    while IFS=$'\t' read -r kind name detail; do
        [[ -n $kind ]] || continue
        planned=$((planned + 1))
        if [[ $kind == skip ]]; then
            pmc_say "SKIP $name: $detail"
            skipped=$((skipped + 1))
            continue
        fi
        read -r -a flags <<<"$detail"
        printf '\n== member: %s (cargo check -p %s --locked %s) ==\n' "$name" "$name" "$detail"
        checked+=("$name")
        if pmc_check_member "$name" "${flags[@]}"; then
            pmc_say "PASS $name"
        else
            pmc_say "FAIL $name"
            failed+=("$name")
        fi
    done <<<"$plan"

    # Belt and braces next to </dev/null: every line of the plan was either checked
    # or skipped with a reason, or the loop ended early and a green result is false.
    if [[ $((${#checked[@]} + skipped)) -ne $planned ]]; then
        pmc_say "FAILED: the plan has $planned members but $((${#checked[@]} + skipped)) were checked or skipped"
        return 1
    fi
    if [[ ${#checked[@]} -eq 0 ]]; then
        pmc_say "FAILED: no member was checked"
        return 1
    fi
    printf '\n'
    if [[ ${#failed[@]} -gt 0 ]]; then
        pmc_say "FAILED: ${#failed[@]} of ${#checked[@]} members: ${failed[*]}"
        return 1
    fi
    pmc_say "all ${#checked[@]} members passed alone: ${checked[*]}"
}

# Executed directly (not sourced): check the members given as arguments.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -uo pipefail
    pmc_main "$@"
fi
