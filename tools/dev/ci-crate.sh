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
#      pigeon-node `request_limiter::tests::the_stated_prefix_count_...` reads the
#      one document docs/architecture/v1-design.md (the spec states the numbers
#      the test computes), so a spec edit alone is checked.
# Not on the list, with the reason, in the completeness guard of
# ci-crate-selftest.sh (every .rs file under crates/ and apps/ with a marker such as
# `"../../` is either covered by a scan entry or on a reviewed exclusion list
# there). A new test of these categories goes into this list AND that guard in the
# same card. Every entry also names an anchor (a file, optionally a needle text
# in it): cc_nextest fails loudly when the anchor is gone, because a renamed test
# file or module would otherwise leave the term empty. The live self-test proves
# every term selects at least one test in this repository.
#
# Two modes (PS-953, SL-HOLD-PS953; handbook Definition of Done, step 2):
#   owner   (default)  fmt, clippy on the closure, members, `package(<given>)` plus the
#                      scan terms, doc and the cheap global stages. The tests of the
#                      DEPENDENTS are not run: the banner says so, and the run is not review
#                      evidence. Clippy on the closure covers the cargo check of the handbook.
#   review  (--review) the dependents' tests, once, by the reviewer, on a forced rebuild:
#                      1 self-test, 2 tag the target root, 3 `cargo clean -p` of EVERY
#                      package of the metadata whose source is null (workspace members, the
#                      generated `<member>-tests` packages, path dependencies outside the
#                      workspace), then the fingerprint sweep and its post-check, 4 `just node-prebuild`
#                      (the node the node-spawn tests run, PS-1126), 5 nextest
#                      `rdeps(<given>)` plus the scan terms with --no-fail-fast and
#                      --no-tests=fail, 6 clippy on the given packages. Steps 1 to 3 stop at
#                      the first failure. It reads no changed-file list and calls no git.
# Why the clean is not enough alone: cargo decides that a unit is fresh from the mtime of
# its sources against the build time it recorded, so an edit with an old mtime (rsync -a,
# touch -d, a restored copy) leaves a stale green on a reused target volume. `cargo clean
# -p` reaches only the main target directory; trybuild keeps its own build output below
# <target>/tests/trybuild, so every `.fingerprint` folder under the metadata target
# directory is swept of `<package>-*` too, and the sweep is checked afterwards, because
# the exit status of `cargo clean` proves nothing (it can remove nothing and exit 0).
#
# Clean only (PS-1170): `bash tools/dev/ci-crate.sh --clean-only <target> [--prebuilt <package>...]` runs steps 2 and
# 3 of the review mode alone, for the in-place group mutant runner (tools/dev/group-mutants-preflight.sh,
# gm_workspace_sweep): the same `cargo clean -p` of EVERY package whose source is null, the same fingerprint sweep and
# post-check, and with `--prebuilt` the removal of <target>/prebuilt (the prebuilt node) too, checked afterwards. It runs
# no self-test and no stage, and it removes nothing else: the third-party output of the volume stays. It refuses
# BEFORE removing anything, with exit 3, when cargo metadata fails or is unsafe, when <target> is not the target
# directory of the metadata, or when a `--prebuilt` name is not a package to clean. Exit 0 swept and checked, 1 a
# step failed, 2 usage. The package that a mutant patch touched is cleaned with all the others: a clean of a
# package never reaches the packages that depend on it.
#
# Use:   bash tools/dev/ci-crate.sh [--plan] [--review] <package>...
#        `--plan` prints the closure, the stage list and every command without
#        running anything (the self-test drives it this way).
#        CI_CRATE_METADATA=<file> reuses `cargo metadata` output instead of
#        running cargo; CI_CRATE_JUST replaces `just`. Both are test overrides
#        (./dev does not forward them); a real run that sets one prints a loud
#        line, because its result is not a card-tier result.
# Run from the repo root. Exit codes: 0 all stages passed, 1 a stage failed,
# 2 usage error or a stage precondition that is missing (see below).
#
# Preconditions (card tier, owner mode): the wasm stage needs `node` and the secret-service stage
# needs `dbus-run-session`, both only in the wasm image (`DEV_WASM=1 ./dev just ci-crate ...`).
# A real owner run checks them for the stages it selected BEFORE the first stage, so a card tier
# that would fail at its wasm stage does not spend the minutes of the stages before it. The check
# reads the stage list of cc_select_stages, never a second copy, prints the same hint as the
# stage and exits 2 without running or skipping any stage. It does not run in `--plan`, `--review`
# or `--clean-only`. The check inside each stage stays: it is the one the stage itself relies on.
# The caller picks the image: ./dev does not choose it, so a caller that runs a card tier for the
# crates of these stages sets DEV_WASM=1 (`just ci-crate-plan <crates>` lists the stages).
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

# The mode of this run: owner (the default) or review. Stages read it; cc_main sets it.
CC_MODE=owner
# What a run calls its result in the loud override warning.
CC_RESULT_NAME=card-tier

# Dispatches one stage to the card-tier implementation. Redefined AFTER the
# source on purpose: ci-stages.sh installs its own `just <stage>` dispatcher,
# and its keep-going runner and PASS/FAIL summary are exactly what we want.
ci_stage_invoke() {
    "cc_stage_$1"
}

# Usage line, for exit-2 diagnostics.
cc_usage() {
    echo "usage: bash tools/dev/ci-crate.sh [--plan] [--review] <package>..." >&2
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
cc_scan '(package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))' crates/node/src/request_limiter.rs 'mod tests;' 'crates/node/src/request_limiter/tests.rs'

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
    # One term per package GIVEN on the command line, not per closure member: in
    # review mode nextest expands rdeps itself, and the closure is what it yields.
    # The workspace-scanning tests are added after them, whatever the packages.
    cc_check_scan_anchors || return 1
    local expr="" kind=package pkg term
    # The owner runs the given packages only: the dependents' tests are the reviewer's run
    # (handbook Definition of Done, step 2; the review mode in the header).
    if [[ $CC_MODE == review ]]; then
        kind=rdeps
    fi
    for pkg in "${CC_GIVEN[@]}"; do
        if [[ -n $expr ]]; then
            expr+=" | "
        fi
        expr+="$kind($pkg)"
    done
    for term in "${CC_SCAN_TERMS[@]}"; do
        expr+=" | $term"
    done
    if [[ $CC_MODE == review ]]; then
        # --no-fail-fast: one red test must not hide the rest; --no-tests=fail: a filter that
        # selects nothing must not pass.
        cc_exec cargo nextest run --locked --workspace --no-fail-fast --no-tests=fail -E "$expr"
    else
        cc_exec cargo nextest run --locked --workspace --no-tests=pass -E "$expr"
    fi
}

cc_stage_test() {
    cc_exec python3 -I tools/dev/nextest-groups-check.py || return 1
    # The tests that start a real node read its path from PIGEON_NODE_BIN and never build it
    # (PS-1126). `just node-prebuild` builds it with a build of its own, after the clean of the
    # review mode, never in the invocation that builds the tests, so the test-support features
    # do not unify into it; the path is the one the justfile exports (CARGO_TARGET_DIR/prebuilt).
    cc_exec "${CI_CRATE_JUST:-just}" node-prebuild || return 1
    export PIGEON_NODE_BIN="${CARGO_TARGET_DIR:-target}/prebuilt/pigeon-node"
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

cc_stage_secret-service() {
    # Skipping silently would report a green card whose T1 adapter never met a real
    # daemon; the fix is the same image as the wasm stage (docs/dev.md).
    if [[ ${CC_PLAN:-0} -ne 1 ]] && ! command -v dbus-run-session >/dev/null; then
        echo "secret-service stage needs the test daemons: run DEV_WASM=1 ./dev just ci-crate <packages>" >&2
        return 1
    fi
    cc_exec "${CI_CRATE_JUST:-just}" secret-service
}

# cc_stage_precondition <stage>: prints `<tool>|<what the stage needs>` for a stage that can only run
# in the wasm image, and fails for every other stage. One table for the early check of cc_main; the
# words of the hint are the ones the stages print.
cc_stage_precondition() {
    case $1 in
        wasm) printf '%s|%s\n' node 'the wasm image' ;;
        secret-service) printf '%s|%s\n' dbus-run-session 'the test daemons' ;;
        *) return 1 ;;
    esac
}

# cc_check_preconditions: every stage of CC_STAGES that has a precondition finds its tool on PATH.
# Prints the hint of each stage that does not and fails; it runs, skips and marks no stage.
cc_check_preconditions() {
    local stage entry tool what missing=0
    for stage in "${CC_STAGES[@]}"; do
        entry=$(cc_stage_precondition "$stage") || continue
        tool=${entry%%|*}
        what=${entry#*|}
        if ! command -v "$tool" >/dev/null; then
            echo "$stage stage needs $what: run DEV_WASM=1 ./dev just ci-crate <packages>" >&2
            missing=1
        fi
    done
    [[ $missing -eq 0 ]]
}

# Fixed cheap stages plus the conditional ones, in dependency order: a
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
    # The sdk opens a profile on T1 through the product path (PS-959, holder H14):
    # an sdk-only card meets the real daemon too, and so does a cli-only card, whose
    # create-identity binary runs on the stage keyring (PS-994).
    if cc_has_any pigeon-crypto pigeon-platform pigeon-sdk pigeon-cli; then
        CC_STAGES+=(secret-service)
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
            echo "ci-crate: WARNING $variable is set (${!variable}): test override, this run is not a $CC_RESULT_NAME result" >&2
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

# ---------------------------------------------------------------------------
# Review mode and tool clean (PS-953, SL-HOLD-PS953). See the header for the why.
# ---------------------------------------------------------------------------

# Reads a cargo metadata file and prints the review inputs: the metadata target directory on
# the first line, then the name of every package to clean, one per line, sorted: every
# workspace member and every other package whose source is null (a path dependency outside
# the workspace; the generated `<member>-tests` packages of trybuild are swept by name, see
# cc_walk_fingerprints). A new member or path dependency needs no edit of this script.
# Exit 2, with a message, on input a sweep must not run on: no members, no packages array, a
# package without a `source` key, no target directory, a relative one, the filesystem root,
# a `..` part, or a package name outside [a-z0-9_-] (it would become a glob or an option).
cc_review_inputs() {
    python3 -I - "$1" <<'PY'
import json
import re
import sys

path = sys.argv[1]


def die(message):
    sys.stderr.write("ci-crate: review: %s\n" % message)
    sys.exit(2)


try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError) as exc:
    die("cannot read cargo metadata %s: %s" % (path, exc))
if not isinstance(data, dict):
    die("%s: cargo metadata is not a JSON object" % path)
members = data.get("workspace_members")
if not isinstance(members, list) or not members:
    die("%s: cargo metadata has no workspace_members" % path)
packages = data.get("packages")
if not isinstance(packages, list) or not packages:
    die("%s: cargo metadata has no packages array" % path)
target = data.get("target_directory")
if not isinstance(target, str) or not target:
    die("%s: cargo metadata has no target_directory" % path)
if not target.startswith("/") or target.rstrip("/") == "" or ".." in target.split("/") or "\n" in target:
    die("%s: unsafe target_directory %r (want an absolute path, not the root, no .. part)" % (path, target))

safe_name = re.compile(r"^[a-z0-9_][a-z0-9_-]*$")
names = set()
member_ids = set(members)
member_found = set()
for package in packages:
    if not isinstance(package, dict) or not isinstance(package.get("name"), str):
        die("%s: a package entry without a name" % path)
    if "source" not in package:
        die("%s: package %s has no source key" % (path, package["name"]))
    is_member = package.get("id") in member_ids
    if is_member:
        member_found.add(package["id"])
    if package["source"] is None or is_member:
        if not safe_name.match(package["name"]):
            die("%s: unsafe package name %r" % (path, package["name"]))
        names.add(package["name"])
if member_found != member_ids:
    die("%s: workspace_members without a package entry: %d" % (path, len(member_ids - member_found)))
sys.stdout.write(target.rstrip("/") + "\n")
sys.stdout.write("\n".join(sorted(names)) + "\n")
PY
}

# Writes the cache directory tag cargo itself writes into a target directory it creates. The root of a
# docker volume has none, and `cargo clean -p` refuses a directory without it (the same text as
# tools/guards/keylint/run.sh, held_stable_clippy). An existing tag is left alone.
cc_tag_target_root() {
    local directory=$1
    mkdir -p "$directory" || return 1
    if [[ ! -e $directory/CACHEDIR.TAG ]]; then
        printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' >"$directory/CACHEDIR.TAG"
    fi
}

# cc_walk_fingerprints <sweep|check> <target directory> <package>...
# sweep: removes `<package>-*` from every `.fingerprint` folder below the target directory: the main
#        debug and release folders, the wasm and other triple folders, and the nested builds of
#        trybuild (`tests/trybuild/debug`, `tests/trybuild/<triple>/debug`), which `cargo clean -p`
#        never reaches. A prefix may also remove a longer package name: that only rebuilds it.
# check: fails (exit 1, the path named) when one of them is still there. The exit status of
#        `cargo clean` proves nothing, so this is the post-condition of the whole clean.
# The walk never follows a link and never enters a `.fingerprint` folder.
cc_walk_fingerprints() {
    python3 -I - "$@" <<'PY'
import os
import shutil
import sys

mode, target, names = sys.argv[1], sys.argv[2], sys.argv[3:]
if mode not in ("sweep", "check") or not os.path.isabs(target) or not names:
    sys.stderr.write("ci-crate: fingerprint walk: bad arguments\n")
    sys.exit(2)
prefixes = tuple(name + "-" for name in names)


def walk_error(error):
    sys.stderr.write("ci-crate: cannot read %s\n" % error.filename)
    sys.exit(1)


folders = removed = 0
survivors = []
for directory, subdirectories, _ in os.walk(target, onerror=walk_error):
    if os.path.basename(directory) != ".fingerprint":
        continue
    subdirectories[:] = []
    folders += 1
    for entry in sorted(os.listdir(directory)):
        if not entry.startswith(prefixes):
            continue
        path = os.path.join(directory, entry)
        if mode == "check":
            survivors.append(path)
            continue
        try:
            if os.path.islink(path) or not os.path.isdir(path):
                os.unlink(path)
            else:
                shutil.rmtree(path)
        except OSError as exc:
            sys.stderr.write("ci-crate: cannot remove %s: %s\n" % (path, exc))
            sys.exit(1)
        removed += 1
if survivors:
    for path in survivors:
        sys.stderr.write("ci-crate: a package fingerprint survived the sweep: %s\n" % path)
    sys.exit(1)
print("ci-crate: %s: %d .fingerprint folders under %s, %d entries removed" % (mode, folders, target, removed))
PY
}

cc_sweep_fingerprints() {
    cc_walk_fingerprints sweep "$@"
}

cc_check_fingerprints() {
    cc_walk_fingerprints check "$@"
}

# Steps 2 and 3 of the review mode: tag the target root, `cargo clean -p` of every package, sweep,
# post-check. cc_review_clean <target directory> <package>...  Stops at the first failure: a test
# that runs after a failed clean would be a stale green.
cc_review_clean() {
    local target=$1 name
    shift
    cc_exec cc_tag_target_root "$target" || return 1
    for name in "$@"; do
        cc_exec cargo clean --locked -p "$name" || return 1
    done
    cc_exec cc_sweep_fingerprints "$target" "$@" || return 1
    cc_exec cc_check_fingerprints "$target" "$@"
}

# Reads the review inputs of a metadata file into CC_REVIEW_TARGET and CC_REVIEW_NAMES. Called in
# the current shell, not in `$(...)`: a usage error must exit this run with 2.
cc_read_review_inputs() {
    local inputs name
    inputs=$(cc_review_inputs "$1") || exit 2
    CC_REVIEW_TARGET=${inputs%%$'\n'*}
    CC_REVIEW_NAMES=()
    while IFS= read -r name; do
        if [[ -n $name ]]; then
            CC_REVIEW_NAMES+=("$name")
        fi
    done < <(printf '%s\n' "${inputs#*$'\n'}")
}

# Clippy on the GIVEN packages through the card-tier clippy stage itself, so the
# one place that starts clippy (and drops the configuration directory variable) is the
# only place. The closure is shadowed for the call: the host row and the wasm row follow the
# given packages.
cc_stage_review_clippy() {
    local -a CC_CLOSURE=("${CC_GIVEN[@]}")
    cc_stage_clippy
}

# The tests of the review mode: the same stage as the card tier, read in review mode by cc_nextest.
cc_stage_review_test() {
    cc_stage_test
}

# ---------------------------------------------------------------------------
# Clean only (PS-1170). See the header.
# ---------------------------------------------------------------------------

cc_clean_only_usage() {
    echo "usage: bash tools/dev/ci-crate.sh --clean-only <target directory> [--prebuilt <package>...]" >&2
}

# Removes <target>/prebuilt (the prebuilt node) and checks that nothing of it is left: a removal that
# exits 0 and leaves the node behind would hand a stale binary to the next run.
cc_remove_prebuilt() {
    local target=$1
    rm -rf -- "$target/prebuilt" || return 1
    if [[ -e $target/prebuilt || -L $target/prebuilt ]]; then
        echo "ci-crate: clean-only: $target/prebuilt is still there after its removal" >&2
        return 1
    fi
    echo "ci-crate: clean-only: $target/prebuilt removed"
}

# The inputs of a clean-only run, read in the current shell: the review inputs of the metadata in
# CC_REVIEW_TARGET and CC_REVIEW_NAMES. Returns 3, with the reason on stderr and before anything is
# removed, for metadata that cannot be read or is unsafe, a target that is not the metadata's own
# target directory, and a given package name that is not one of the packages to clean.
# cc_clean_only_inputs <target directory> [<package>...]
cc_clean_only_inputs() {
    local target=$1 inputs name known candidate
    shift
    # In an `if`, so that a failing `cargo metadata` (no errexit here) reaches the empty-file test.
    if ! cc_metadata_file >/dev/null || [[ ! -s ${CC_METADATA_FILE:-} ]]; then
        echo "ci-crate: clean-only: cargo metadata failed: nothing was removed" >&2
        return 3
    fi
    if ! inputs=$(cc_review_inputs "$CC_METADATA_FILE"); then
        echo "ci-crate: clean-only: the cargo metadata is not safe to sweep on: nothing was removed" >&2
        return 3
    fi
    CC_REVIEW_TARGET=${inputs%%$'\n'*}
    CC_REVIEW_NAMES=()
    while IFS= read -r name; do
        if [[ -n $name ]]; then
            CC_REVIEW_NAMES+=("$name")
        fi
    done < <(printf '%s\n' "${inputs#*$'\n'}")
    if [[ $CC_REVIEW_TARGET != "$target" ]]; then
        echo "ci-crate: clean-only: $target is not the target directory of the metadata ($CC_REVIEW_TARGET): nothing was removed" >&2
        return 3
    fi
    for name in "$@"; do
        known=0
        for candidate in "${CC_REVIEW_NAMES[@]}"; do
            if [[ $candidate == "$name" ]]; then
                known=1
            fi
        done
        if [[ $known -eq 0 ]]; then
            echo "ci-crate: clean-only: $name is not a package to clean: nothing was removed" >&2
            return 3
        fi
    done
}

# --clean-only <target directory> [--prebuilt <package>...]: the arguments after the option.
cc_clean_only_main() {
    CC_MODE=review
    CC_RESULT_NAME=clean-only
    CC_PLAN=0
    local target=${1:-} status=0
    if [[ -z $target ]]; then
        cc_clean_only_usage
        return 2
    fi
    shift
    local -a prebuilt=()
    if [[ $# -gt 0 ]]; then
        if [[ $1 != --prebuilt || $# -lt 2 ]]; then
            cc_clean_only_usage
            return 2
        fi
        shift
        prebuilt=("$@")
    fi
    cc_warn_overrides
    cc_clean_only_inputs "$target" ${prebuilt[@]+"${prebuilt[@]}"} || status=$?
    if [[ $status -ne 0 ]]; then
        return "$status"
    fi
    echo "ci-crate: clean-only: ${#CC_REVIEW_NAMES[@]} packages under $target"
    cc_review_clean "$target" "${CC_REVIEW_NAMES[@]}" || return 1
    if [[ ${#prebuilt[@]} -gt 0 ]]; then
        cc_remove_prebuilt "$target" || return 1
    fi
}

# The review run. cc_review_main <metadata file> <plan: 0|1>
cc_review_main() {
    local metadata=$1 plan=$2
    CC_MODE=review
    CC_RESULT_NAME=review
    cc_read_review_inputs "$metadata"
    if [[ $plan -eq 1 ]]; then
        printf 'mode: review\n'
        printf 'given: %s\n' "${CC_GIVEN[*]}"
        printf 'stages: review_test review_clippy\n'
        cc_review_clean "$CC_REVIEW_TARGET" "${CC_REVIEW_NAMES[@]}" || return 1
        cc_stage_review_test || return 1
        cc_stage_review_clippy || return 1
        return 0
    fi
    cc_warn_overrides
    echo "ci-crate-review: given: ${CC_GIVEN[*]}"
    echo "ci-crate-review: removes the build output and fingerprints of ${#CC_REVIEW_NAMES[@]} packages first, then tests the dependents and lints the given crates; the result binds this tree: a source edit after this run means a rerun"
    cc_run_selftest || return 1
    if ! cc_review_clean "$CC_REVIEW_TARGET" "${CC_REVIEW_NAMES[@]}"; then
        echo "ci-crate-review: the clean or its post-check failed: no test ran" >&2
        return 1
    fi
    ci_run_stages review_test review_clippy || return 1
}

cc_main() {
    local plan=0 review=0
    CC_MODE=owner
    CC_RESULT_NAME=card-tier
    while [[ ${1:-} == --* ]]; do
        case $1 in
            --plan) plan=1 ;;
            --review) review=1 ;;
            --clean-only)
                shift
                cc_clean_only_main "$@"
                return
                ;;
            *)
                echo "ci-crate: unknown option: $1" >&2
                cc_usage
                return 2
                ;;
        esac
        shift
    done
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
    if [[ $review -eq 1 ]]; then
        cc_review_main "$metadata" "$plan"
        return
    fi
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

    # Before the first stage and before the self-test: a missing tool is a stop, not a late red stage.
    cc_check_preconditions || return 2
    cc_warn_overrides
    printf 'ci-crate: crates: %s\n' "${CC_CLOSURE[*]}"
    printf 'ci-crate: stages: %s\n' "${CC_STAGES[*]}"
    echo "ci-crate: owner mode: the tests of the dependents are NOT run and this is not review evidence (the reviewer runs just ci-crate-review)"
    cc_run_selftest || return 1
    ci_run_stages "${CC_STAGES[@]}" || return 1
}

# Executed directly (not sourced): run the card tier for the given packages.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    cc_main "$@"
fi
