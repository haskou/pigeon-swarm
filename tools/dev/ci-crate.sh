#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Card-tier CI: fmt, clippy, tests, docs and the cheap global stages for the
# crates a card touches, plus every workspace crate that depends on them.
#
# Why: `just ci` checks the whole workspace, which is the right gate before a
# merge but too slow to run while a card is being written. A card touches a
# handful of crates; what can break because of them is their reverse-dependency
# closure, so that closure is what this script checks. Dev and build
# dependencies count as edges: test-support features travel through them, so a
# dependent's tests really do compile the crate under the card.
#
# The closure is a SUPERSET of the set nextest's `rdeps()` selects (closure ⊇
# rdeps), on purpose and in the safe direction: the metadata is read with
# `--all-features`, so an optional internal dependency (feature off) still counts
# as an edge, and target-specific edges (cfg(windows), cfg(wasm32)) count on every
# host. nextest only runs tests of the crates it selects; fmt, clippy and doc must
# cover at least those crates, and a crate in the closure without tests costs
# nothing extra. The live self-test asserts nextest's set is inside the closure.
#
# Always-on tests (PS-670, SL-PS652R1, SL-PS670R1): some tests depend on files
# outside their own crate, so a change somewhere else can turn them red, whatever
# crate set the card names, and `rdeps(<given>)` alone skips them when their
# crate is not a dependent of the given one (SL-PS652R1: `ci-crate pigeon-crypto`
# skipped pigeon-proto, so a red `signing_domains` registry test stayed unseen).
# The nextest expression therefore always carries one extra term per `cc_scan`
# entry below. Categories and members (audited 2026-10-28):
#   1. Tests that walk the sources of the whole workspace:
#      - pigeon-proto  `signing_domains::` (lib tests): the registry of `pigeon.`
#        literals scans every .rs file of crates/ and apps/.
#      - pigeon-crypto `trusted_revocations` (test binary): only the allowed
#        product files may name the unsigned revocation function.
#   2. Tests that run ANOTHER crate's binary: pigeon-sdk `node_wire` starts the
#      real `pigeon-node` (the sdk cannot depend on node, ADR 0004), so a change
#      in node or in any crate it uses breaks it while `rdeps(pigeon-node)` never
#      selects the sdk. Always on, not "when pigeon-node is in the closure": it
#      takes about 12 s on a warm volume and needs no gate that would itself need
#      a proof.
#      The same holds for pigeon-sdk `f06_link_device`, which builds and runs the
#      real `pigeon-cli` (`cargo build -p pigeon-cli`): the sdk does not depend on
#      the cli either, so a cli change alone would never select it.
#   3. Tests that read a document of docs/: pigeon-cli and pigeon-node
#      `guide_tests::` compare docs/guide/{cli,node}.md with the program, so a
#      guide edit alone (a docs-only card) is checked.
# Not on the list, with the reason, in the completeness guard of
# ci-crate-selftest.sh (every .rs file under crates/ and apps/ with a marker such as
# `"../../` is either covered by a scan entry or on a reviewed exclusion list
# there). A new test of these categories goes into this list AND that guard in the
# same card. Every entry also names an anchor (a file, optionally a needle text
# in it): cc_nextest fails loudly when the anchor is gone, because a renamed test
# file or module would otherwise leave the term empty. The live self-test proves
# every term selects at least one test in this repository.
#
# Use:   bash tools/dev/ci-crate.sh [--plan] <package>...
#        `--plan` prints the closure, the stage list and every command without
#        running anything (the self-test drives it this way).
#        CI_CRATE_METADATA=<file> reuses `cargo metadata` output instead of
#        running cargo; CI_CRATE_JUST replaces `just`. Both are test overrides
#        (./dev does not forward them); a real run that sets one prints a loud
#        line, because its result is not a card-tier result.
# Run from the repo root. Exit codes: 0 all stages passed, 1 a stage failed,
# 2 usage error.
#
# Self-test, docker-free: `bash tools/dev/ci-crate-selftest.sh`. A real run (not
# `--plan`) executes it FIRST and stops with exit 1 when it fails (PS-790): the
# self-test reads the marker files of the repository (the completeness guard and
# the scan anchors), so a card that deletes or adds one without its row in this
# script fails its own card tier instead of leaving the drift for a later card.
# It costs about 20 s; the run prints the measured seconds. The self-test sets
# CI_CRATE_SELFTEST_RUNNING for the children it starts, which skips this step
# (otherwise its end-to-end runs would start the self-test again, without end).

cc_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/ci-stages.sh
source "$cc_here/ci-stages.sh"

# Dispatches one stage to the card-tier implementation. Redefined AFTER the
# source on purpose: ci-stages.sh installs its own `just <stage>` dispatcher,
# and its keep-going runner and PASS/FAIL summary are exactly what we want.
ci_stage_invoke() {
    "cc_stage_$1"
}

# Usage line, for exit-2 diagnostics.
cc_usage() {
    echo "usage: bash tools/dev/ci-crate.sh [--plan] <package>..." >&2
}

# Rejects the guard tool's package names early. tools/guards is a separate
# workspace, so a typo here would look like an unknown member; say what to run
# instead of listing every member.
cc_validate_names() {
    local pkg
    for pkg in "$@"; do
        case $pkg in
            pigeon-guards | guards)
                echo "tools/guards is its own workspace: use just guards" >&2
                exit 2
                ;;
        esac
    done
}

# Prints one workspace member per line, sorted: the given packages plus every
# workspace member that depends on one of them, transitively, through any
# dependency kind. The graph walk is iterative and keeps a visited set because
# dev-dependency cycles exist (A dev-depends on B, B depends on A).
cc_closure() {
    local metadata=${1:-}
    if [[ $# -gt 0 ]]; then
        shift
    fi
    if [[ -z $metadata || $# -eq 0 ]]; then
        echo "ci-crate: no package given" >&2
        cc_usage
        exit 2
    fi
    cc_validate_names "$@"
    if [[ ! -f $metadata ]]; then
        echo "ci-crate: metadata file not found: $metadata" >&2
        exit 2
    fi
    python3 -I - "$metadata" "$@" <<'PY'
import json
import signal
import sys

path, wanted = sys.argv[1], sys.argv[2:]


def give_up(_signal, _frame):
    # A graph walk that does not end (a missing visited set on a dev-dependency
    # cycle) must stop the card tier loudly, not hang it.
    sys.stderr.write("ci-crate: the closure walk did not finish in 10 s\n")
    sys.exit(2)


signal.signal(signal.SIGALRM, give_up)
signal.alarm(10)

try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError) as exc:
    sys.stderr.write("ci-crate: cannot read cargo metadata %s: %s\n" % (path, exc))
    sys.exit(2)


def die(message):
    sys.stderr.write("ci-crate: %s\n" % message)
    sys.exit(2)


if not isinstance(data, dict):
    die("%s: cargo metadata is not a JSON object" % path)
members = data.get("workspace_members")
if not isinstance(members, list) or not members:
    die("%s: cargo metadata has no workspace_members" % path)
resolve = data.get("resolve")
if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
    # Without resolve there is no dependency graph, and an empty closure that
    # passes silently would be worse than a loud failure here.
    die("%s: cargo metadata has no resolve graph (run without --no-deps)" % path)

names = {}
for package in data.get("packages") or []:
    package_id = package.get("id")
    if isinstance(package_id, str) and package.get("name"):
        names[package_id] = package["name"]


def name_of(package_id):
    if package_id in names:
        return names[package_id]
    # Fallback for metadata without a packages array: the id fragment looks
    # like "...#pigeon-proto@0.0.0".
    fragment = package_id.rsplit("#", 1)[-1]
    return fragment.split("@", 1)[0]


member_ids = set(members)
by_name = {}
for member_id in member_ids:
    by_name[name_of(member_id)] = member_id

unknown = [name for name in dict.fromkeys(wanted) if name not in by_name]
if unknown:
    sys.stderr.write("ci-crate: not a workspace member: %s\n" % " ".join(unknown))
    sys.stderr.write("ci-crate: workspace members: %s\n" % " ".join(sorted(by_name)))
    sys.exit(2)

# Reverse graph over workspace members only. deps[].dep_kinds is ignored on
# purpose: normal, dev and build edges all make a dependent worth checking.
reverse = {member_id: [] for member_id in member_ids}
for node in resolve["nodes"]:
    node_id = node.get("id")
    if node_id not in member_ids:
        continue
    for dep in node.get("deps") or []:
        dep_id = dep.get("pkg")
        if dep_id in member_ids:
            reverse[dep_id].append(node_id)

seeds = [by_name[name] for name in dict.fromkeys(wanted)]
seen = set(seeds)
queue = list(seeds)
while queue:
    for dependent in reverse.get(queue.pop(), []):
        if dependent not in seen:
            seen.add(dependent)
            queue.append(dependent)

sys.stdout.write("\n".join(sorted(name_of(member_id) for member_id in seen)) + "\n")
PY
}

# Prints the path of the cargo metadata JSON to use and records it in
# CC_METADATA_FILE. The cleanup trap is registered here, in the calling shell:
# a trap set inside `$(...)` dies with that subshell and leaks the temp file, so
# callers run this function in the current shell (see cc_main).
cc_metadata_file() {
    if [[ -n ${CI_CRATE_METADATA:-} ]]; then
        if [[ ! -f $CI_CRATE_METADATA ]]; then
            echo "ci-crate: CI_CRATE_METADATA is not a file: $CI_CRATE_METADATA" >&2
            exit 2
        fi
        CC_METADATA_FILE=$CI_CRATE_METADATA
    else
        local file
        file=$(mktemp)
        CC_METADATA_FILE=$file
        cc_metadata_tmp=$file
        trap 'rm -f "${cc_metadata_tmp:-}"' EXIT
        cargo metadata --format-version 1 --locked --all-features >"$file"
    fi
    printf '%s\n' "$CC_METADATA_FILE"
}

# True when the closure contains the named package.
cc_has() {
    local pkg
    for pkg in "${CC_CLOSURE[@]}"; do
        if [[ $pkg == "$1" ]]; then
            return 0
        fi
    done
    return 1
}

# True when the closure contains any of the named packages. The stage gates are
# "any", not "all": one product crate in the closure needs the product stage.
cc_has_any() {
    local pkg
    for pkg in "$@"; do
        if cc_has "$pkg"; then
            return 0
        fi
    done
    return 1
}

# The only way stages start commands. In --plan mode it prints the command line
# instead of running it, which is what the self-test asserts on.
cc_exec() {
    if [[ ${CC_PLAN:-0} -eq 1 ]]; then
        printf '+'
        printf ' %s' "$@"
        printf '\n'
        return 0
    fi
    "$@"
}

# Rebuilds CC_P_ARGS as `-p a -p b ...` for the closure, which cc_closure keeps
# sorted, so the command line is stable and reviewable.
cc_collect_packages() {
    local pkg
    CC_P_ARGS=()
    for pkg in "${CC_CLOSURE[@]}"; do
        CC_P_ARGS+=(-p "$pkg")
    done
}

cc_stage_fmt() {
    cc_collect_packages
    cc_exec cargo fmt "${CC_P_ARGS[@]}" --check
}

# Clippy reads the clippy configuration directory from the environment, so a
# value exported by a shell or a setup script would swap the ban list every
# member's clippy.toml carries for another file (PS-791). The subshell drops the
# variable for both clippy runs and leaves the caller's environment alone.
cc_stage_clippy() {
    (
        unset CLIPPY_CONF_DIR
        cc_run_clippy
    )
}

cc_run_clippy() {
    cc_collect_packages
    # `|| return 1` is not belt-and-braces: ci-stages.sh runs stages inside
    # `if`, which switches `set -e` off for everything the stage calls, so a
    # red first command would otherwise be hidden by a green second one.
    cc_exec cargo clippy --locked --all-targets "${CC_P_ARGS[@]}" -- -D warnings \
        || return 1
    # The wasm clippy run is not a dependency of the fmt/clippy closure: it
    # compiles cfg(not(unix)) code that the host target never sees.
    if cc_has pigeon-platform; then
        cc_exec cargo clippy -p pigeon-platform --target wasm32-unknown-unknown \
            --locked --no-deps -- -D warnings || return 1
    fi
}

# Always-on nextest terms (see "Always-on tests" in the header), index-aligned:
# the filter term (parenthesised: `&` and `|` mix inside it), an anchor file
# that must exist, an optional needle that must be in it, and a glob of the
# files with a completeness-guard marker that the entry covers.
CC_SCAN_TERMS=()
CC_SCAN_ANCHORS=()
CC_SCAN_NEEDLES=()
CC_SCAN_COVERS=()
cc_scan() {
    CC_SCAN_TERMS+=("$1")
    CC_SCAN_ANCHORS+=("$2")
    CC_SCAN_NEEDLES+=("$3")
    CC_SCAN_COVERS+=("$4")
}
cc_scan '(package(pigeon-proto) & test(signing_domains::))' crates/proto/src/lib.rs 'mod signing_domains;' 'crates/proto/src/signing_domains*'
cc_scan '(package(pigeon-crypto) & binary(trusted_revocations))' crates/crypto/tests/trusted_revocations.rs '' 'crates/crypto/tests/trusted_revocations.rs'
cc_scan '(package(pigeon-sdk) & binary(node_wire))' crates/sdk/tests/node_wire.rs '' 'crates/sdk/tests/support/node_process.rs'
cc_scan '(package(pigeon-sdk) & binary(f06_link_device))' crates/sdk/tests/f06_link_device.rs '' 'crates/sdk/tests/f06_link_device.rs'
cc_scan '(package(pigeon-cli) & binary(notices))' crates/cli/tests/notices.rs '' 'crates/cli/tests/notice_support/node_process.rs'
cc_scan '(package(pigeon-cli) & test(guide_tests::))' crates/cli/src/main.rs 'mod guide_tests;' 'crates/cli/src/guide_tests.rs'
cc_scan '(package(pigeon-node) & test(guide_tests::))' crates/node/src/lib.rs 'mod guide_tests;' 'crates/node/src/guide_tests.rs'

# Fails loudly when an anchor of a scan term is gone (a renamed test file or
# module would leave the term selecting nothing, or make nextest refuse it).
# Paths are relative to the repository root, like the rest of this script.
cc_check_scan_anchors() {
    local index anchor needle bad=0
    for ((index = 0; index < ${#CC_SCAN_TERMS[@]}; index++)); do
        anchor=${CC_SCAN_ANCHORS[index]}
        needle=${CC_SCAN_NEEDLES[index]}
        if [[ ! -f $anchor ]]; then
            echo "ci-crate: scan anchor missing: $anchor (term ${CC_SCAN_TERMS[index]}): update cc_scan in tools/dev/ci-crate.sh" >&2
            bad=1
        elif [[ -n $needle ]] && ! grep -qF -- "$needle" "$anchor"; then
            echo "ci-crate: scan anchor $anchor no longer contains '$needle' (term ${CC_SCAN_TERMS[index]}): update cc_scan in tools/dev/ci-crate.sh" >&2
            bad=1
        fi
    done
    return "$bad"
}

# The nextest run of the card tier. Split from the stage so the live self-test
# (a scratch workspace, no repository files) can run exactly this command.
cc_nextest() {
    # One rdeps() term per package GIVEN on the command line, not per closure
    # member: nextest expands rdeps itself, and the closure is what it yields.
    # The workspace-scanning tests are added after them, whatever the packages.
    cc_check_scan_anchors || return 1
    local expr="" pkg term
    for pkg in "${CC_GIVEN[@]}"; do
        if [[ -n $expr ]]; then
            expr+=" | "
        fi
        expr+="rdeps($pkg)"
    done
    for term in "${CC_SCAN_TERMS[@]}"; do
        expr+=" | $term"
    done
    cc_exec cargo nextest run --locked --workspace --no-tests=pass -E "$expr"
}

cc_stage_test() {
    cc_exec python3 -I tools/dev/nextest-groups-check.py || return 1
    cc_nextest
}

cc_stage_doc() {
    cc_collect_packages
    # RUSTDOCFLAGS only for this command: exporting it would also turn warnings
    # into errors in the other cargo calls, where they already are.
    cc_exec env RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked "${CC_P_ARGS[@]}"
}

# The card tier runs the selecting recipe, not the gate recipe `guards`: scan on every card, the
# other families by the changed files (tools/dev/guards-select.sh, PS-917). The gate (`just ci`)
# keeps `guards`, which runs all three families with no selector.
cc_stage_guards() {
    cc_exec "${CI_CRATE_JUST:-just}" guards-card
}

cc_stage_reuse() {
    cc_exec "${CI_CRATE_JUST:-just}" reuse
}

cc_stage_flows() {
    cc_exec "${CI_CRATE_JUST:-just}" flows
}

cc_stage_product() {
    cc_exec "${CI_CRATE_JUST:-just}" product
}

# PS-782: every crate of the closure checked ALONE, one `cargo check -p <crate>
# --locked --lib --bins` each (tools/dev/product-member-check.sh), so a name gated
# behind a feature that only another crate enables cannot compile in a crate that
# never enables it. For every closure, not only the product ones: the closure is
# the changed crates and their dependents, and any of them can hold such a call.
cc_stage_members() {
    cc_exec bash tools/dev/product-member-check.sh "${CC_CLOSURE[@]}"
}

cc_stage_wasm() {
    # Skipping silently would report a green card that never ran the wasm
    # tests; the fix is to re-run from the wasm image (docs/dev.md).
    if [[ ${CC_PLAN:-0} -ne 1 ]] && ! command -v node >/dev/null; then
        echo "wasm stage needs the wasm image: run DEV_WASM=1 ./dev just ci-crate <packages>" >&2
        return 1
    fi
    cc_exec "${CI_CRATE_JUST:-just}" wasm
}

# Fixed cheap stages plus the two conditional ones, in dependency order: a
# compile error should be reported before the slow product/wasm builds. `members`
# follows clippy: it is a plain `cargo check` per crate and a name that only
# compiles through unified features is a compile error there.
cc_select_stages() {
    CC_STAGES=(fmt clippy members test doc guards reuse flows)
    if cc_has_any pigeon-crypto pigeon-platform pigeon-node pigeon-cli; then
        CC_STAGES+=(product)
    fi
    if cc_has_any pigeon-crypto pigeon-platform; then
        CC_STAGES+=(wasm)
    fi
}

# Real runs only: the overrides replace the repository's metadata and the
# `just` executable, or (CI_CRATE_SELFTEST_RUNNING) skip the self-test, so a
# green result with any of them set proves nothing about the card. Say so on the
# console where the reviewer reads the run.
cc_warn_overrides() {
    local variable
    for variable in CI_CRATE_METADATA CI_CRATE_JUST CI_CRATE_SELFTEST_RUNNING; do
        if [[ -n ${!variable:-} ]]; then
            echo "ci-crate: WARNING $variable is set (${!variable}): test override, this run is not a card-tier result" >&2
        fi
    done
}

# Runs the docker-free self-test of this script before any stage (PS-790) and
# fails the card tier when it fails. Its output is held back and printed only on
# failure: it is long and the PASS line carries the cost in seconds. Skipped when
# the self-test itself started this run (see the header).
cc_run_selftest() {
    if [[ -n ${CI_CRATE_SELFTEST_RUNNING:-} ]]; then
        return 0
    fi
    local log started=$SECONDS
    log=$(mktemp)
    echo "ci-crate: selftest: bash tools/dev/ci-crate-selftest.sh (docker-free, runs first)"
    if ! bash "$cc_here/ci-crate-selftest.sh" >"$log" 2>&1; then
        cat "$log"
        rm -f "$log"
        echo "ci-crate: selftest FAILED after $((SECONDS - started)) s: fix the marker rows or the script before the card tier goes on" >&2
        return 1
    fi
    rm -f "$log"
    echo "ci-crate: selftest passed in $((SECONDS - started)) s"
}

cc_main() {
    local plan=0
    if [[ ${1:-} == --plan ]]; then
        plan=1
        shift
    fi
    if [[ $# -eq 0 ]]; then
        echo "ci-crate: no package given" >&2
        cc_usage
        return 2
    fi
    cc_validate_names "$@"

    # Called in this shell, not in `$(...)`: the cleanup trap must outlive the
    # call. The path travels through CC_METADATA_FILE instead of stdout.
    cc_metadata_file >/dev/null
    local metadata=$CC_METADATA_FILE

    local closure_text
    # A usage error from cc_closure exits 2 in its subshell; propagate it.
    closure_text=$(cc_closure "$metadata" "$@") || exit 2
    CC_CLOSURE=()
    local line
    while IFS= read -r line; do
        if [[ -n $line ]]; then
            CC_CLOSURE+=("$line")
        fi
    done < <(printf '%s\n' "$closure_text")

    # Deduplicate the given packages but keep their order, so the nextest
    # expression reads the way the user typed it.
    CC_GIVEN=()
    local candidate index dup
    for candidate in "$@"; do
        dup=0
        for ((index = 0; index < ${#CC_GIVEN[@]}; index++)); do
            if [[ ${CC_GIVEN[index]} == "$candidate" ]]; then
                dup=1
            fi
        done
        if [[ $dup -eq 0 ]]; then
            CC_GIVEN+=("$candidate")
        fi
    done

    CC_PLAN=$plan
    cc_select_stages

    if [[ $plan -eq 1 ]]; then
        printf 'crates: %s\n' "${CC_CLOSURE[*]}"
        printf 'stages: %s\n' "${CC_STAGES[*]}"
        local stage
        for stage in "${CC_STAGES[@]}"; do
            "cc_stage_${stage}" || return 1
        done
        return 0
    fi

    cc_warn_overrides
    printf 'ci-crate: crates: %s\n' "${CC_CLOSURE[*]}"
    printf 'ci-crate: stages: %s\n' "${CC_STAGES[*]}"
    cc_run_selftest || return 1
    ci_run_stages "${CC_STAGES[@]}" || return 1
}

# Executed directly (not sourced): run the card tier for the given packages.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    cc_main "$@"
fi
