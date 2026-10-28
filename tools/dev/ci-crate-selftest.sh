#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/ci-crate.sh (card tier).
# Run: bash tools/dev/ci-crate-selftest.sh   (exit 0 = all checks hold)
#
# No cargo, docker or network is needed: the closure reads a hand-made
# `cargo metadata` fixture and plan mode never executes a stage. The closure
# assertions are shared by the real cc_closure and six planted-bug closures
# (direct dependents only; ignores dev, build or target-specific dependencies;
# leaks non-workspace packages; forgets the given package). The control section requires the
# assertions to REJECT every bug, so a vacuous assertion cannot pass.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/ci-crate.sh
source "$here/ci-crate.sh"

# ---------------------------------------------------------------------------
# Live mode: `bash tools/dev/ci-crate-selftest.sh --live`, through ./dev
# (`./dev just ci-crate-live-selftest`). Needs cargo, clippy, rustfmt and nextest.
#
# 1. A scratch workspace (three crates, no external dependencies, a target
#    directory of its own: nothing of the shared tree or its volume is touched)
#    gets one planted bug at a time in a DEPENDENT of the crate under test: a
#    failing test, a clippy warning, an unformatted file, a broken doc link. The
#    stage that owns the bug must go red, and go green again once it is undone.
# 2. nextest's rdeps() set must be INSIDE the crate set of cc_closure (closure ⊇
#    rdeps; the metadata is read with --all-features): in the scratch workspace,
#    which has an optional dependent that only --all-features finds, and for
#    pigeon-crypto, pigeon-sdk and pigeon-node of this repository (equal today).
#    The comparison itself is shown to reject a closure that lost a member and the
#    scratch closure built without --all-features.
# ---------------------------------------------------------------------------

live_failures=0
live_fail() { echo "LIVE FAIL: $*" >&2; live_failures=$((live_failures + 1)); }

# live_stage <label> <want: pass|fail> <function>... runs the stage functions in
# the scratch workspace (in a subshell, `if` as in the real runner) and compares.
live_stage() {
    local label=$1 want=$2 got=pass
    shift 2
    if ! (
        cd "$live_ws"
        export CARGO_TARGET_DIR=$live_scratch/target
        for stage in "$@"; do "$stage" || exit 1; done
    ) >"$live_scratch/stage.log" 2>&1; then
        got=fail
    fi
    if [[ $got != "$want" ]]; then
        live_fail "$label: stage $*: got $got, want $want"
        sed 's/^/    | /' "$live_scratch/stage.log" >&2
    else
        echo "ok: $label ($want)"
    fi
}

# live_set <package>... sets CC_GIVEN and CC_CLOSURE from the real cargo metadata
# of the scratch workspace.
live_set() {
    local line
    (cd "$live_ws" && cargo metadata --format-version 1 --locked --all-features) >"$live_scratch/metadata.json"
    CC_GIVEN=("$@")
    CC_CLOSURE=()
    while IFS= read -r line; do
        CC_CLOSURE+=("$line")
    done < <(cc_closure "$live_scratch/metadata.json" "$@")
    CC_PLAN=0
}

live_write_workspace() {
    mkdir -p "$live_ws/a/src" "$live_ws/b/src" "$live_ws/c/src" "$live_ws/d/src"
    local root_dir
    root_dir=$(cd "$here/../.." && pwd -P)
    local config
    for config in rust-toolchain.toml rustfmt.toml; do
        if [[ -f $root_dir/$config ]]; then
            cp "$root_dir/$config" "$live_ws/$config"
        fi
    done
    printf '[workspace]\nresolver = "3"\nmembers = ["a", "b", "c", "d"]\n' >"$live_ws/Cargo.toml"
    local name dep
    for name in a b c; do
        dep=""
        [[ $name == b ]] && dep='pigeon-live-a = { path = "../a" }'
        [[ $name == c ]] && dep='pigeon-live-b = { path = "../b" }'
        printf '[package]\nname = "pigeon-live-%s"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n[dependencies]\n%s\n' \
            "$name" "$dep" >"$live_ws/$name/Cargo.toml"
    done
    # d depends on a only through an optional dependency whose feature is off:
    # cargo metadata without --all-features does not list the edge, nextest's
    # rdeps() selects d anyway.
    printf '[package]\nname = "pigeon-live-d"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n[dependencies]\npigeon-live-a = { path = "../a", optional = true }\n\n[features]\nwith-a = ["dep:pigeon-live-a"]\n' \
        >"$live_ws/d/Cargo.toml"
    live_write_good
    (cd "$live_ws" && cargo generate-lockfile --offline)
}

# Test of the crate under test alone, without its dependents.
live_nextest_a_alone() {
    cc_exec cargo nextest run --locked -p pigeon-live-a
}

# live_replace <file> <old> <new>: exact, single replacement (never sed -i).
live_replace() {
    python3 -I - "$@" <<'PY'
import sys

path, old, new = sys.argv[1:]
text = open(path, encoding="utf-8").read()
if text.count(old) != 1:
    sys.stderr.write("live_replace: %d matches of %r in %s\n" % (text.count(old), old, path))
    sys.exit(1)
open(path, "w", encoding="utf-8").write(text.replace(old, new))
PY
}

# The good sources: a is the crate under test, b and c depend on it. b's test
# fixes the value of a's function, so a change in a breaks a test that lives in
# a DEPENDENT while a's own tests stay green.
live_write_good() {
    cat >"$live_ws/a/src/lib.rs" <<'RS'
//! Crate under test.

/// The value the dependents rely on.
#[must_use]
pub fn answer() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn answer_is_positive() {
        assert!(super::answer() > 0);
    }
}
RS
    cat >"$live_ws/b/src/lib.rs" <<'RS'
//! First dependent.

/// Twice the answer of `pigeon_live_a`.
#[must_use]
pub fn doubled() -> u32 {
    pigeon_live_a::answer() * 2
}

#[cfg(test)]
mod tests {
    #[test]
    fn doubled_is_two() {
        assert_eq!(super::doubled(), 2);
    }
}
RS
    cat >"$live_ws/c/src/lib.rs" <<'RS'
//! Second dependent, one step further away.

/// Four times the answer of `pigeon_live_a`.
#[must_use]
pub fn quadrupled() -> u32 {
    pigeon_live_b::doubled() * 2
}
RS
    cat >"$live_ws/d/src/lib.rs" <<'RS'
//! Optional dependent: uses `pigeon_live_a` only with the `with-a` feature.

#[cfg(test)]
mod tests {
    #[test]
    fn it_runs() {}
}
RS
}

# live_compare <closure-file> <filtered-nextest-json> <all-nextest-json>: every
# package with a matching test under rdeps() must be a closure member (closure ⊇
# rdeps). Exit 1 with the nextest-only packages otherwise. Closure members that
# nextest does not select are the safe direction: they are printed on stdout, not
# an error.
live_compare() {
    python3 -I - "$@" <<'PY'
import json
import sys

closure = set(open(sys.argv[1], encoding="utf-8").read().split())


def packages(path, matching_only):
    with open(path, encoding="utf-8") as handle:
        suites = json.load(handle)["rust-suites"]
    found = set()
    for suite in suites.values():
        for case in suite["testcases"].values():
            if not matching_only or case["filter-match"]["status"] == "matches":
                found.add(suite["package-name"])
    return found


selected = packages(sys.argv[2], True)
with_tests = packages(sys.argv[3], False)
if not selected or not with_tests:
    sys.stderr.write("parity: nextest listed no tests (selected=%d, all=%d)\n" % (len(selected), len(with_tests)))
    sys.exit(1)
if not selected <= closure:
    sys.stderr.write("parity: nextest only: %s\n" % sorted(selected - closure))
    sys.exit(1)
extra = sorted((closure & with_tests) - selected)
if extra:
    print("closure also has: %s" % " ".join(extra))
PY
}

# live_nextest_json <dir> <out> [expression]: nextest's test list of a workspace.
live_nextest_json() {
    local dir=$1 out=$2
    if [[ $# -gt 2 ]]; then
        (cd "$dir" && cargo nextest list --locked --workspace -E "$3" --message-format json) >"$out"
    else
        (cd "$dir" && cargo nextest list --locked --workspace --message-format json) >"$out"
    fi
}

selftest_live() {
    local tool
    for tool in cargo cargo-nextest cargo-clippy; do
        command -v "$tool" >/dev/null \
            || { echo "ci-crate live self-test: $tool not found: run ./dev just ci-crate-live-selftest" >&2; exit 2; }
    done
    live_scratch=$(mktemp -d)
    trap 'rm -rf "$live_scratch"' EXIT
    live_ws=$live_scratch/ws
    mkdir -p "$live_ws"
    live_write_workspace

    echo "== live: scratch workspace, planted bugs in dependents =="
    # The stages run with a target directory of their own (live_stage), never the
    # shared volume; the parity part below uses the container's normal one.
    live_set pigeon-live-a
    [[ ${CC_CLOSURE[*]} == "pigeon-live-a pigeon-live-b pigeon-live-c pigeon-live-d" ]] \
        || live_fail "closure of the scratch crate: '${CC_CLOSURE[*]}'"
    live_stage "baseline" pass cc_stage_fmt cc_stage_clippy cc_nextest cc_stage_doc

    # Planted failing dependent test: a changes, only b's test notices.
    live_replace "$live_ws/a/src/lib.rs" '    1
}' '    2
}'
    live_stage "a's own tests stay green (why dependents must run)" pass live_nextest_a_alone
    live_stage "planted failing dependent test" fail cc_nextest
    live_write_good

    # Planted clippy warning, two steps away from the crate under test.
    cat >>"$live_ws/c/src/lib.rs" <<'RS'

/// Has a needless `return`, which clippy warns about.
#[must_use]
pub fn noisy() -> u32 {
    return 1;
}
RS
    live_stage "planted clippy warning in a dependent" fail cc_stage_clippy
    live_write_good

    # Planted formatting bug in a dependent.
    printf '\n\npub   fn   ugly ( )   ->u32{ 1 }\n' >>"$live_ws/b/src/lib.rs"
    live_stage "planted unformatted dependent" fail cc_stage_fmt
    live_write_good

    # Planted broken intra-doc link in a dependent.
    cat >>"$live_ws/c/src/lib.rs" <<'RS'

/// See [`does_not_exist`].
pub fn documented() {}
RS
    live_stage "planted broken doc link in a dependent" fail cc_stage_doc
    live_write_good
    live_stage "bugs undone" pass cc_stage_fmt cc_stage_clippy cc_nextest cc_stage_doc

    echo "== live: nextest rdeps() is inside the closure (scratch workspace) =="
    # The scratch closure was read with --all-features: it must contain d, which
    # nextest selects through the optional edge. Without the flag it does not, and
    # the comparison must reject that closure (the control that the flag matters).
    printf '%s\n' "${CC_CLOSURE[@]}" >"$live_scratch/scratch-closure.txt"
    live_nextest_json "$live_ws" "$live_scratch/scratch-all.json"
    live_nextest_json "$live_ws" "$live_scratch/scratch-rdeps.json" 'rdeps(pigeon-live-a)'
    if live_compare "$live_scratch/scratch-closure.txt" "$live_scratch/scratch-rdeps.json" \
        "$live_scratch/scratch-all.json" 2>"$live_scratch/control.err" >/dev/null; then
        echo "ok: scratch parity (closure ⊇ rdeps, optional dependent included)"
    else
        live_fail "scratch parity: $(head -n 1 "$live_scratch/control.err")"
    fi
    (cd "$live_ws" && cargo metadata --format-version 1 --locked) >"$live_scratch/metadata-default.json"
    cc_closure "$live_scratch/metadata-default.json" pigeon-live-a >"$live_scratch/scratch-default-closure.txt"
    if live_compare "$live_scratch/scratch-default-closure.txt" "$live_scratch/scratch-rdeps.json" \
        "$live_scratch/scratch-all.json" 2>"$live_scratch/control.err" >/dev/null; then
        live_fail "control: parity accepted the closure read without --all-features"
    else
        echo "ok: control rejects a closure read without --all-features ($(head -n 1 "$live_scratch/control.err"))"
    fi

    echo "== live: nextest rdeps() is inside the closure (this repository) =="
    local root_dir
    root_dir=$(cd "$here/../.." && pwd -P)
    (cd "$root_dir" && cargo metadata --format-version 1 --locked --all-features) >"$live_scratch/repo-metadata.json"
    live_nextest_json "$root_dir" "$live_scratch/all.json"
    local package note
    for package in pigeon-crypto pigeon-sdk pigeon-node; do
        cc_closure "$live_scratch/repo-metadata.json" "$package" >"$live_scratch/closure.txt"
        live_nextest_json "$root_dir" "$live_scratch/rdeps.json" "rdeps($package)"
        if note=$(live_compare "$live_scratch/closure.txt" "$live_scratch/rdeps.json" "$live_scratch/all.json"); then
            echo "ok: parity $package ($(tr '\n' ' ' <"$live_scratch/closure.txt")${note:+; $note})"
        else
            live_fail "parity $package"
        fi
    done
    # Control: the comparison rejects a closure that lost a member.
    cc_closure "$live_scratch/repo-metadata.json" pigeon-crypto >"$live_scratch/closure.txt"
    live_nextest_json "$root_dir" "$live_scratch/rdeps.json" 'rdeps(pigeon-crypto)'
    grep -v '^pigeon-core$' "$live_scratch/closure.txt" >"$live_scratch/short.txt"
    if live_compare "$live_scratch/short.txt" "$live_scratch/rdeps.json" "$live_scratch/all.json" 2>"$live_scratch/control.err" >/dev/null; then
        live_fail "control: parity accepted a closure without pigeon-core"
    else
        echo "ok: control rejects a closure that lost a member ($(head -n 1 "$live_scratch/control.err"))"
    fi

    if [[ $live_failures -ne 0 ]]; then
        echo "ci-crate live self-test: $live_failures FAILED" >&2
        exit 1
    fi
    echo "ci-crate live self-test: all checks passed"
}

if [[ ${1:-} == --live ]]; then
    selftest_live
    exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fixture=$work/metadata.json

# The fixture mirrors this workspace's shape. Two edges matter most:
#   sdk -dev-> node   : node's rdeps reach through a dev-dependency only
#   platform -dev-> crypto with crypto -> platform : a dev-dependency cycle
#   codegen -build-> proto : a build-dependency edge
#   winshim -(cfg(windows))-> proto : a target-specific edge (cargo metadata lists
#     it on every host; a closure that only follows the host's targets drops it)
# pigeon-proto depends on a non-workspace serde node, so a closure that forgets
# to filter the resolve graph leaks it. pigeon-image is a leaf with no
# dependents and no dependencies: it needs no product or wasm stage.
cat >"$fixture" <<'JSON'
{
  "packages": [
    {"name": "pigeon-platform", "id": "path+file:///w/crates/platform#pigeon-platform@0.0.0"},
    {"name": "pigeon-proto", "id": "path+file:///w/crates/proto#pigeon-proto@0.0.0"},
    {"name": "pigeon-crypto", "id": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0"},
    {"name": "pigeon-net", "id": "path+file:///w/crates/net#pigeon-net@0.0.0"},
    {"name": "pigeon-core", "id": "path+file:///w/crates/core#pigeon-core@0.0.0"},
    {"name": "pigeon-sdk", "id": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0"},
    {"name": "pigeon-node", "id": "path+file:///w/crates/node#pigeon-node@0.0.0"},
    {"name": "pigeon-cli", "id": "path+file:///w/crates/cli#pigeon-cli@0.0.0"},
    {"name": "pigeon-client", "id": "path+file:///w/crates/client#pigeon-client@0.0.0"},
    {"name": "pigeon-sdk-node", "id": "path+file:///w/crates/sdk-node#pigeon-sdk-node@0.0.0"},
    {"name": "pigeon-image", "id": "path+file:///w/crates/image#pigeon-image@0.0.0"},
    {"name": "pigeon-codegen", "id": "path+file:///w/crates/codegen#pigeon-codegen@0.0.0"},
    {"name": "pigeon-winshim", "id": "path+file:///w/crates/winshim#pigeon-winshim@0.0.0"},
    {"name": "serde", "id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0"}
  ],
  "workspace_members": [
    "path+file:///w/crates/platform#pigeon-platform@0.0.0",
    "path+file:///w/crates/proto#pigeon-proto@0.0.0",
    "path+file:///w/crates/crypto#pigeon-crypto@0.0.0",
    "path+file:///w/crates/net#pigeon-net@0.0.0",
    "path+file:///w/crates/core#pigeon-core@0.0.0",
    "path+file:///w/crates/sdk#pigeon-sdk@0.0.0",
    "path+file:///w/crates/node#pigeon-node@0.0.0",
    "path+file:///w/crates/cli#pigeon-cli@0.0.0",
    "path+file:///w/crates/client#pigeon-client@0.0.0",
    "path+file:///w/crates/sdk-node#pigeon-sdk-node@0.0.0",
    "path+file:///w/crates/image#pigeon-image@0.0.0",
    "path+file:///w/crates/codegen#pigeon-codegen@0.0.0",
    "path+file:///w/crates/winshim#pigeon-winshim@0.0.0"
  ],
  "resolve": {
    "nodes": [
      {"id": "path+file:///w/crates/platform#pigeon-platform@0.0.0", "deps": [
        {"name": "pigeon-crypto", "pkg": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "dep_kinds": [{"kind": "dev", "target": null}]}]},
      {"id": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "deps": [
        {"name": "serde", "pkg": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "deps": [
        {"name": "pigeon-platform", "pkg": "path+file:///w/crates/platform#pigeon-platform@0.0.0", "dep_kinds": [{"kind": null, "target": null}, {"kind": "dev", "target": null}]}]},
      {"id": "path+file:///w/crates/net#pigeon-net@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/core#pigeon-core@0.0.0", "deps": [
        {"name": "pigeon-crypto", "pkg": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "deps": [
        {"name": "pigeon-core", "pkg": "path+file:///w/crates/core#pigeon-core@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-net", "pkg": "path+file:///w/crates/net#pigeon-net@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-node", "pkg": "path+file:///w/crates/node#pigeon-node@0.0.0", "dep_kinds": [{"kind": "dev", "target": null}]}]},
      {"id": "path+file:///w/crates/node#pigeon-node@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-crypto", "pkg": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-net", "pkg": "path+file:///w/crates/net#pigeon-net@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-platform", "pkg": "path+file:///w/crates/platform#pigeon-platform@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/cli#pigeon-cli@0.0.0", "deps": [
        {"name": "pigeon-sdk", "pkg": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/client#pigeon-client@0.0.0", "deps": [
        {"name": "pigeon-sdk", "pkg": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/sdk-node#pigeon-sdk-node@0.0.0", "deps": [
        {"name": "pigeon-sdk", "pkg": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/image#pigeon-image@0.0.0", "deps": []},
      {"id": "path+file:///w/crates/codegen#pigeon-codegen@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": "build", "target": null}]}]},
      {"id": "path+file:///w/crates/winshim#pigeon-winshim@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": null, "target": "cfg(windows)"}]}]},
      {"id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0", "deps": []}
    ]
  }
}
JSON

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }

# closure_expect <function> <metadata> <label> <expected-space-separated> <pkg>...
# Captures stderr too: the assertions also check that errors are loud, and a
# silent exit-2 would otherwise look like an empty closure.
closure_expect() {
    local impl=$1 file=$2 label=$3 want=$4
    shift 4
    local code=0 out
    out=$("$impl" "$file" "$@" 2>&1) || code=$?
    out=${out//$'\n'/ }
    if [[ $code -ne 0 ]]; then
        echo "$label: exit $code, want 0 (output: $out)"
        return 1
    fi
    if [[ $out != "$want" ]]; then
        echo "$label: got '$out', want '$want'"
        return 1
    fi
    return 0
}

# closure_error <function> <metadata> <label> <want-exit> <pattern> <pkg>...
closure_error() {
    local impl=$1 file=$2 label=$3 want=$4 pattern=$5
    shift 5
    local code=0 out
    out=$("$impl" "$file" "$@" 2>&1) || code=$?
    if [[ $code -ne $want ]]; then
        echo "$label: exit $code, want $want (output: $out)"
        return 1
    fi
    if ! grep -qF -- "$pattern" <<<"$out"; then
        echo "$label: output lacks '$pattern': $out"
        return 1
    fi
    return 0
}

# closure_error_exact <function> <metadata> <label> <want-exit> <message> <pkg>...
closure_error_exact() {
    local impl=$1 file=$2 label=$3 want=$4 message=$5
    shift 5
    local code=0 out
    out=$("$impl" "$file" "$@" 2>&1) || code=$?
    if [[ $code -ne $want || $out != "$message" ]]; then
        echo "$label: exit $code, output '$out', want exit $want and '$message'"
        return 1
    fi
    return 0
}

printf '{ not json\n' >"$work/malformed.json"
# Valid JSON but no resolve graph: an implementation that treats the missing
# graph as an empty closure would pass silently, so this must be exit 2.
printf '{"packages": [], "workspace_members": ["path+file:///w/crates/cli#pigeon-cli@0.0.0"]}\n' \
    >"$work/no-resolve.json"

# Shared assertions for every closure implementation. Echoes one line per
# violated expectation and writes their count to $work/bad-count, the same
# shape as ci-stages-selftest.sh.
check_closure_impl() {
    local impl=$1 bad=0
    local proto="pigeon-cli pigeon-client pigeon-codegen pigeon-net pigeon-node pigeon-proto pigeon-sdk pigeon-sdk-node pigeon-winshim" \
        platform="pigeon-cli pigeon-client pigeon-core pigeon-crypto pigeon-node pigeon-platform pigeon-sdk pigeon-sdk-node" \
        crypto="pigeon-cli pigeon-client pigeon-core pigeon-crypto pigeon-node pigeon-platform pigeon-sdk pigeon-sdk-node" \
        node="pigeon-cli pigeon-client pigeon-node pigeon-sdk pigeon-sdk-node" \
        union="pigeon-cli pigeon-client pigeon-codegen pigeon-core pigeon-net pigeon-node pigeon-proto pigeon-sdk pigeon-sdk-node pigeon-winshim"

    closure_expect "$impl" "$fixture" "closure(proto)" "$proto" pigeon-proto \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(platform)" "$platform" pigeon-platform \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(crypto)" "$crypto" pigeon-crypto \
        || bad=$((bad + 1))
    # node is only a dev-dependency of sdk: this is the dev-edge check.
    closure_expect "$impl" "$fixture" "closure(node)" "$node" pigeon-node \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(cli)" "pigeon-cli" pigeon-cli \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(image)" "pigeon-image" pigeon-image \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(proto core)" "$union" \
        pigeon-proto pigeon-core || bad=$((bad + 1))
    # Duplicate names are fine and must not duplicate output.
    closure_expect "$impl" "$fixture" "closure(proto proto)" "$proto" \
        pigeon-proto pigeon-proto || bad=$((bad + 1))

    closure_error "$impl" "$fixture" "unknown package" 2 "not a workspace member" \
        pigeon-missing || bad=$((bad + 1))
    closure_error "$impl" "$fixture" "unknown lists members" 2 "workspace members" \
        pigeon-missing || bad=$((bad + 1))
    closure_error "$impl" "$fixture" "unknown lists proto" 2 "pigeon-proto" \
        pigeon-missing || bad=$((bad + 1))
    closure_error_exact "$impl" "$fixture" "pigeon-guards" 2 \
        "tools/guards is its own workspace: use just guards" pigeon-guards \
        || bad=$((bad + 1))
    closure_error_exact "$impl" "$fixture" "guards" 2 \
        "tools/guards is its own workspace: use just guards" guards \
        || bad=$((bad + 1))
    closure_error "$impl" "$fixture" "no args" 2 "no package given" \
        || bad=$((bad + 1))
    closure_error "$impl" "$work/malformed.json" "malformed json" 2 "ci-crate" \
        pigeon-proto || bad=$((bad + 1))
    closure_error "$impl" "$work/no-resolve.json" "no resolve" 2 "resolve" \
        pigeon-proto || bad=$((bad + 1))

    echo "$bad" >"$work/bad-count"
    return 0
}

assert_closure() {
    report=$(check_closure_impl "$1")
    violations=$(<"$work/bad-count")
}

# Deliberately-buggy closure implementations, same signature as cc_closure.
# They share this Python body (and its validation, so the error assertions stay
# green) and differ only in the planted bug selected by CC_MUTANT.
mutant_closure() {
    local metadata=${1:-}
    if [[ $# -gt 0 ]]; then
        shift
    fi
    if [[ -z $metadata || $# -eq 0 ]]; then
        echo "ci-crate: no package given" >&2
        exit 2
    fi
    local pkg
    for pkg in "$@"; do
        case $pkg in
            pigeon-guards | guards)
                echo "tools/guards is its own workspace: use just guards" >&2
                exit 2
                ;;
        esac
    done
    python3 -I - "$metadata" "$@" <<'MUTANT'
import json
import os
import sys

bug = os.environ.get("CC_MUTANT", "")
path, wanted = sys.argv[1], sys.argv[2:]

try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError) as exc:
    sys.stderr.write("ci-crate: cannot read cargo metadata %s: %s\n" % (path, exc))
    sys.exit(2)

members = data.get("workspace_members")
resolve = data.get("resolve")
if not isinstance(members, list) or not members:
    sys.stderr.write("ci-crate: no workspace_members\n")
    sys.exit(2)
if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
    sys.stderr.write("ci-crate: no resolve graph\n")
    sys.exit(2)

names = {}
for package in data.get("packages") or []:
    if package.get("id") and package.get("name"):
        names[package["id"]] = package["name"]


def name_of(package_id):
    if package_id in names:
        return names[package_id]
    fragment = package_id.rsplit("#", 1)[-1]
    return fragment.split("@", 1)[0]


member_ids = set(members)
by_name = {name_of(member_id): member_id for member_id in member_ids}
unknown = [name for name in dict.fromkeys(wanted) if name not in by_name]
if unknown:
    sys.stderr.write("ci-crate: not a workspace member: %s\n" % " ".join(unknown))
    sys.stderr.write("ci-crate: workspace members: %s\n" % " ".join(sorted(by_name)))
    sys.exit(2)

reverse = {member_id: [] for member_id in member_ids}
for node in resolve["nodes"]:
    for dep in node.get("deps") or []:
        kinds = [kind.get("kind") for kind in dep.get("dep_kinds") or []]
        # Bug (b): a dev-dependency edge is dropped.
        if bug == "nodev" and kinds and all(kind == "dev" for kind in kinds):
            continue
        # Bug (e): a build-dependency edge is dropped.
        if bug == "nobuild" and kinds and all(kind == "build" for kind in kinds):
            continue
        # Bug (f): a target-specific edge is dropped.
        if bug == "notarget" and any(kind.get("target") for kind in dep.get("dep_kinds") or []):
            continue
        reverse.setdefault(dep.get("pkg"), []).append(node.get("id"))

seeds = [by_name[name] for name in dict.fromkeys(wanted)]
seen = set(seeds)
if bug == "direct":
    # Bug (a): only the immediate dependents, no transitivity.
    for seed in seeds:
        seen.update(reverse.get(seed, []))
else:
    queue = list(seeds)
    while queue:
        for dependent in reverse.get(queue.pop(), []):
            if dependent not in seen:
                seen.add(dependent)
                queue.append(dependent)

if bug == "noself":
    # Bug (d): the given package itself is missing from its closure.
    seen -= set(seeds)

if bug == "nonworkspace":
    # Bug (c): the output is not restricted to workspace members, so the
    # non-workspace serde node that pigeon-proto depends on leaks out.
    for node in resolve["nodes"]:
        if node.get("id") in seen:
            for dep in node.get("deps") or []:
                if dep.get("pkg") not in member_ids:
                    seen.add(dep.get("pkg"))

if bug != "nonworkspace":
    seen &= member_ids
sys.stdout.write("\n".join(sorted(name_of(member_id) for member_id in seen)) + "\n")
MUTANT
}

mutant_direct() { CC_MUTANT=direct mutant_closure "$@"; }
mutant_nodev() { CC_MUTANT=nodev mutant_closure "$@"; }
mutant_nonworkspace() { CC_MUTANT=nonworkspace mutant_closure "$@"; }
mutant_noself() { CC_MUTANT=noself mutant_closure "$@"; }
mutant_nobuild() { CC_MUTANT=nobuild mutant_closure "$@"; }
mutant_notarget() { CC_MUTANT=notarget mutant_closure "$@"; }

echo "== real closure =="
assert_closure cc_closure
if [[ $violations -ne 0 ]]; then
    fail "cc_closure violates:"$'\n'"$report"
else
    echo "ok"
fi

echo "== negative controls: planted bugs must be caught =="
for mutant in mutant_direct mutant_nodev mutant_nonworkspace mutant_noself mutant_nobuild mutant_notarget; do
    assert_closure "$mutant"
    if [[ $violations -gt 0 ]]; then
        echo "ok ($mutant rejected: $violations violations)"
    else
        fail "control: $mutant passed the assertions"
    fi
done

echo "== plan mode =="
export CI_CRATE_METADATA=$fixture
export CI_CRATE_JUST=echo

# plan_run <pkg>... -> sets plan_out and plan_code; stderr is captured so a
# usage error is visible in the failure message instead of vanishing.
plan_run() {
    plan_code=0
    plan_out=$(cc_main --plan "$@" 2>&1) || plan_code=$?
}

plan_run pigeon-cli
[[ $plan_code -eq 0 ]] || fail "plan pigeon-cli: exit $plan_code: $plan_out"
grep -qx 'crates: pigeon-cli' <<<"$plan_out" || fail "plan pigeon-cli: crates line"
grep -qx 'stages: fmt clippy test doc guards reuse flows product' <<<"$plan_out" \
    || fail "plan pigeon-cli: stages line"
grep -qx -- '+ echo product' <<<"$plan_out" || fail "plan pigeon-cli: no product line"
grep -qF -- 'env RUSTDOCFLAGS=-Dwarnings cargo doc' <<<"$plan_out" \
    || fail "plan pigeon-cli: doc line lacks RUSTDOCFLAGS"
grep -qF -- '-E rdeps(pigeon-cli)' <<<"$plan_out" || fail "plan pigeon-cli: nextest line"
if grep -q 'wasm' <<<"$plan_out"; then
    fail "plan pigeon-cli: wasm stage must be absent"
fi

plan_run pigeon-platform
[[ $plan_code -eq 0 ]] || fail "plan pigeon-platform: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy test doc guards reuse flows product wasm' <<<"$plan_out" \
    || fail "plan pigeon-platform: stages line"
grep -qF -- 'cargo clippy -p pigeon-platform --target wasm32-unknown-unknown' <<<"$plan_out" \
    || fail "plan pigeon-platform: wasm clippy line"
grep -qx -- '+ echo wasm' <<<"$plan_out" || fail "plan pigeon-platform: no wasm line"
grep -qx -- '+ echo product' <<<"$plan_out" || fail "plan pigeon-platform: no product line"

# proto is not a product crate itself, but node and cli depend on it.
plan_run pigeon-proto
[[ $plan_code -eq 0 ]] || fail "plan pigeon-proto: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy test doc guards reuse flows product' <<<"$plan_out" \
    || fail "plan pigeon-proto: product must run, wasm must not"
if grep -q 'wasm' <<<"$plan_out"; then
    fail "plan pigeon-proto: wasm stage must be absent"
fi

# net is reached by node and cli through sdk, so product runs too.
plan_run pigeon-net
[[ $plan_code -eq 0 ]] || fail "plan pigeon-net: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy test doc guards reuse flows product' <<<"$plan_out" \
    || fail "plan pigeon-net: product must run, wasm must not"

# A leaf with no dependents and no dependencies needs neither conditional stage.
plan_run pigeon-image
[[ $plan_code -eq 0 ]] || fail "plan pigeon-image: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy test doc guards reuse flows' <<<"$plan_out" \
    || fail "plan pigeon-image: stages line"
if grep -Eq 'product|wasm' <<<"$plan_out"; then
    fail "plan pigeon-image: product and wasm must be absent"
fi

# One rdeps() term per GIVEN package, not per closure member: sdk is in the
# closure of both but must not get a term of its own.
plan_run pigeon-proto pigeon-net
[[ $plan_code -eq 0 ]] || fail "plan two packages: exit $plan_code: $plan_out"
grep -qx 'crates: pigeon-cli pigeon-client pigeon-codegen pigeon-net pigeon-node pigeon-proto pigeon-sdk pigeon-sdk-node pigeon-winshim' <<<"$plan_out" \
    || fail "plan two packages: crates line"
grep -qF -- '-E rdeps(pigeon-proto) | rdeps(pigeon-net)' <<<"$plan_out" \
    || fail "plan two packages: nextest expression"
if grep -qF 'rdeps(pigeon-sdk)' <<<"$plan_out"; then
    fail "plan two packages: nextest gained a closure-member term"
fi

echo "== golden plan: every command line verbatim =="
# The plan IS the contract between this script and the card tier: a stage that
# quietly gained, lost or reordered a command would still look green, and the
# greps above would not notice. So the whole text is compared. CI_CRATE_JUST is
# `echo` here, which is why the last stages read `echo <stage>`; a real run puts
# `just <stage>` there instead. The expected text is written out in full (no
# variables inside the quoted heredocs) so a reviewer can read the exact plan.
export CI_CRATE_JUST=echo
golden_platform=$(cat <<'EOF'
crates: pigeon-cli pigeon-client pigeon-core pigeon-crypto pigeon-node pigeon-platform pigeon-sdk pigeon-sdk-node
stages: fmt clippy test doc guards reuse flows product wasm
+ cargo fmt -p pigeon-cli -p pigeon-client -p pigeon-core -p pigeon-crypto -p pigeon-node -p pigeon-platform -p pigeon-sdk -p pigeon-sdk-node --check
+ cargo clippy --locked --all-targets -p pigeon-cli -p pigeon-client -p pigeon-core -p pigeon-crypto -p pigeon-node -p pigeon-platform -p pigeon-sdk -p pigeon-sdk-node -- -D warnings
+ cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --locked --no-deps -- -D warnings
+ python3 -I tools/dev/nextest-groups-check.py
+ cargo nextest run --locked --workspace --no-tests=pass -E rdeps(pigeon-platform)
+ env RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked -p pigeon-cli -p pigeon-client -p pigeon-core -p pigeon-crypto -p pigeon-node -p pigeon-platform -p pigeon-sdk -p pigeon-sdk-node
+ echo guards
+ echo reuse
+ echo flows
+ echo product
+ echo wasm
EOF
)
plan_run pigeon-platform
if [[ $plan_code -ne 0 ]]; then
    fail "golden platform: exit $plan_code: $plan_out"
elif [[ $plan_out != "$golden_platform" ]]; then
    fail "golden platform: plan differs (want '<' then the real output):
$(diff <(printf '%s\n' "$golden_platform") <(printf '%s\n' "$plan_out"))"
fi

# The other direction: a closure of one crate must get one crate's command
# lines, no wasm clippy run and no wasm stage.
golden_cli=$(cat <<'EOF'
crates: pigeon-cli
stages: fmt clippy test doc guards reuse flows product
+ cargo fmt -p pigeon-cli --check
+ cargo clippy --locked --all-targets -p pigeon-cli -- -D warnings
+ python3 -I tools/dev/nextest-groups-check.py
+ cargo nextest run --locked --workspace --no-tests=pass -E rdeps(pigeon-cli)
+ env RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked -p pigeon-cli
+ echo guards
+ echo reuse
+ echo flows
+ echo product
EOF
)
plan_run pigeon-cli
if [[ $plan_code -ne 0 ]]; then
    fail "golden cli: exit $plan_code: $plan_out"
elif [[ $plan_out != "$golden_cli" ]]; then
    fail "golden cli: plan differs (want '<' then the real output):
$(diff <(printf '%s\n' "$golden_cli") <(printf '%s\n' "$plan_out"))"
fi

echo "== wasm stage fails loudly outside the wasm image =="
# A skipped wasm stage would report a green card that never ran the wasm tests.
CC_PLAN=0
code=0
out=$(PATH=$work/no-tools cc_stage_wasm 2>&1) || code=$?
[[ $code -ne 0 ]] || fail "wasm without node: stage passed"
grep -qF 'run DEV_WASM=1 ./dev just ci-crate' <<<"$out" || fail "wasm without node: no hint: $out"

echo "== keep-going: a failing stage does not stop later stages =="
# Driving the real cargo/nextest commands would need a toolchain, so a fake
# cc_exec stands in for them: it logs every command and fails only `just reuse`.
# Everything else (dispatch, stage order, summary) is the real code path.
export CI_CRATE_JUST=just
CC_PLAN=0
CC_CLOSURE=(pigeon-image)
CC_GIVEN=(pigeon-image)
exec_log=$work/exec.log
cc_fail_cmd=""
: >"$exec_log"
cc_exec() {
    printf '%s\n' "$*" >>"$exec_log"
    if [[ -n ${cc_fail_cmd:-} && $* == "${cc_fail_cmd}"* ]]; then
        return 1
    fi
    return 0
}
cc_fail_cmd="just reuse"

code=0
out=$(ci_run_stages fmt clippy test doc guards reuse flows product 2>&1) || code=$?
[[ $code -eq 1 ]] || fail "keep-going: exit $code, want 1"
[[ $(grep -c '^FAIL ' <<<"$out") -eq 1 ]] || fail "keep-going: want exactly 1 FAIL line"
grep -q '^FAIL  reuse ' <<<"$out" || fail "keep-going: reuse is not the failing stage"
[[ $(grep -c '^PASS ' <<<"$out") -eq 7 ]] || fail "keep-going: want 7 PASS lines"
grep -qx 'just reuse' "$exec_log" || fail "keep-going: reuse command did not run"
grep -qx 'just product' "$exec_log" || fail "keep-going: product did not run"
[[ $(tail -n 1 "$exec_log") == "just product" ]] \
    || fail "keep-going: product is not the last command run"

# A stage is several commands (the test stage runs the group checker first).
# ci-stages.sh runs stages inside `if`, which switches `set -e` off for the
# whole stage, so a red first command must not be masked by a green last one.
cc_fail_cmd="python3"
: >"$exec_log"
code=0
out=$(ci_run_stages fmt test doc 2>&1) || code=$?
[[ $code -eq 1 ]] || fail "early command: exit $code, want 1"
grep -q '^FAIL  test ' <<<"$out" || fail "early command: test stage not red"
grep -q '^PASS  doc ' <<<"$out" || fail "early command: later stage did not run"

echo "== end to end: cc_main through a child shell, a fake cc_exec, errexit on =="
# The keep-going section above swapped cc_exec for a fake that only logs; plan
# mode below needs the real one back, and these runs start from clean globals.
# shellcheck source=/dev/null
# (The file was already followed at the top; following it a second time makes
# the linter call the fake cc_exec above never-invoked, which is wrong: stages
# reach it through ci_stage_invoke.)
source "$here/ci-crate.sh"

# Production runs the script as `bash tools/dev/ci-crate.sh ...`, which turns on
# `set -euo pipefail`. Run it exactly that way, in a child bash, so `set -e` is
# real: an in-process call cannot tell whether a red command would have stopped
# the run. The child logs every command a stage tries to run and fails only the
# one whose text starts with FAIL_PREFIX, so a table of single-command failures
# is possible without cargo, just or nextest.
cat >"$work/driver.sh" <<'EOF'
set -euo pipefail
# shellcheck source=/dev/null
source "$CC_SCRIPT"
cc_exec() {
    printf '%s\n' "$*" >>"$EXEC_LOG"
    if [[ -n ${FAIL_PREFIX:-} && $* == "$FAIL_PREFIX"* ]]; then
        return 1
    fi
    return 0
}
cc_main "$@"
EOF

# The wasm stage refuses to run without node in a real run; a fake node keeps
# that refusal (checked above) out of the way of the dispatch/exit-code checks.
mkdir -p "$work/fake-bin"
printf '#!/bin/sh\nexit 0\n' >"$work/fake-bin/node"
chmod +x "$work/fake-bin/node"

# main_run <fail-prefix> <pkg>... sets main_code and main_out (stderr included:
# the override warnings are on stderr) and starts from an empty command log.
main_code=0
main_out=""
main_run() {
    main_code=0
    : >"$work/main-exec.log"
    main_out=$(CC_SCRIPT="$here/ci-crate.sh" EXEC_LOG="$work/main-exec.log" FAIL_PREFIX="$1" \
        CI_CRATE_METADATA="$fixture" CI_CRATE_JUST=just PATH="$work/fake-bin:$PATH" \
        bash "$work/driver.sh" "${@:2}" 2>&1) || main_code=$?
}

# Green run: every stage green, so the last line is the runner's own verdict.
main_run "" pigeon-platform
[[ $main_code -eq 0 ]] || fail "e2e green: exit $main_code, want 0: $main_out"
grep -qx 'ci: all stages passed' <<<"$main_out" || fail "e2e green: no 'ci: all stages passed': $main_out"
green_out=$main_out
# What the stages actually tried to execute must be exactly the golden plan with
# its two header lines dropped, the '+' markers gone and `echo` turned back into
# `just` (the plan uses echo only because CI_CRATE_JUST=echo, this run uses just).
log_want=$(printf '%s\n' "$golden_platform" | tail -n +3 | while IFS= read -r line; do
    line=${line#+ }
    printf '%s\n' "${line/#echo /just }"
done)
if [[ $(<"$work/main-exec.log") != "$log_want" ]]; then
    fail "e2e green: commands run differ from the plan (want '<' then the log):
$(diff <(printf '%s\n' "$log_want") "$work/main-exec.log")"
fi

# One row per command of the plan: make just that command red and the stage that
# owns it must be the ONLY red stage. Counting the PASS lines (nine stages minus
# the red one) and requiring the last command to be `just wasm` is what proves
# keep-going really went on after the red stage instead of stopping there.
while IFS='|' read -r prefix stage; do
    main_run "$prefix" pigeon-platform
    # Failure messages carry only the PASS/FAIL table: the stage output above it
    # is long, and repeating it for every broken expectation hides the point.
    summary=$(grep -E '^(PASS|FAIL) ' <<<"$main_out" | tr '\n' ' ' || true)
    [[ $main_code -eq 1 ]] || fail "e2e $stage: exit $main_code, want 1: $summary"
    [[ $(grep -c '^FAIL ' <<<"$main_out") -eq 1 ]] \
        || fail "e2e $stage: want exactly 1 FAIL line: $summary"
    grep -q "^FAIL  $stage " <<<"$main_out" \
        || fail "e2e $stage: the red stage is not $stage: $summary"
    [[ $(grep -c '^PASS ' <<<"$main_out") -eq 8 ]] \
        || fail "e2e $stage: want 8 PASS lines: $summary"
    [[ $(tail -n 1 "$work/main-exec.log") == "just wasm" ]] \
        || fail "e2e $stage: the wasm stage did not run after the red stage"
done <<'ROWS'
cargo fmt|fmt
cargo clippy --locked|clippy
cargo clippy -p pigeon-platform|clippy
python3|test
cargo nextest|test
env RUSTDOCFLAGS|doc
just guards|guards
just reuse|reuse
just flows|flows
just product|product
just wasm|wasm
ROWS
# A red FIRST command is not hidden by a green later one: the rows above include
# `cargo clippy --locked` (the wasm clippy after it is green) and `python3` (the
# nextest run after it is green), and both stages must still be the only FAIL.

# Exit paths: a usage error must be 2, must say what is wrong, and must not have
# started a single stage.
main_run "" pigeon-missing
[[ $main_code -eq 2 ]] || fail "e2e unknown package: exit $main_code, want 2: $main_out"
grep -qF 'not a workspace member' <<<"$main_out" \
    || fail "e2e unknown package: no message: $main_out"
[[ ! -s $work/main-exec.log ]] \
    || fail "e2e unknown package: a stage ran anyway: $(<"$work/main-exec.log")"

main_run ""
[[ $main_code -eq 2 ]] || fail "e2e no package: exit $main_code, want 2: $main_out"
grep -qF 'no package given' <<<"$main_out" || fail "e2e no package: no message: $main_out"

main_run "" pigeon-guards
[[ $main_code -eq 2 ]] || fail "e2e guards package: exit $main_code, want 2: $main_out"
# grep -qF, not string equality: a real run prints its override warning too.
grep -qF 'tools/guards is its own workspace: use just guards' <<<"$main_out" \
    || fail "e2e guards package: no hint: $main_out"

# The overrides are loud in a real run, because a green result with them proves
# nothing about the card; plan mode is diagnostic only and must stay quiet.
grep -qF 'WARNING CI_CRATE_METADATA is set' <<<"$green_out" \
    || fail "override warning: metadata warning missing from a real run"
grep -qF 'WARNING CI_CRATE_JUST is set' <<<"$green_out" \
    || fail "override warning: just warning missing from a real run"
export CI_CRATE_JUST=echo
plan_run pigeon-image
[[ $plan_code -eq 0 ]] || fail "override warning: plan image exit $plan_code: $plan_out"
if grep -qF 'WARNING' <<<"$plan_out"; then
    fail "override warning: plan mode must not warn: $plan_out"
fi

# A real run reads the workspace with `cargo metadata`; the flags decide what the
# closure can see. --all-features keeps an optional internal dependent in the set
# (closure ⊇ nextest's rdeps(), see the script header), --locked keeps the run from
# touching Cargo.lock. A fake cargo records its arguments and serves the fixture.
cat >"$work/fake-bin/cargo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$CARGO_ARGS_LOG"
cat "$FIXTURE"
EOF
chmod +x "$work/fake-bin/cargo"
: >"$work/cargo-args.log"
code=0
out=$(env -u CI_CRATE_METADATA CC_SCRIPT="$here/ci-crate.sh" EXEC_LOG="$work/main-exec.log" FAIL_PREFIX="" \
    CI_CRATE_JUST=just CARGO_ARGS_LOG="$work/cargo-args.log" FIXTURE="$fixture" \
    PATH="$work/fake-bin:$PATH" bash "$work/driver.sh" pigeon-image 2>&1) || code=$?
[[ $code -eq 0 ]] || fail "real metadata run: exit $code, want 0: $out"
[[ $(<"$work/cargo-args.log") == "metadata --format-version 1 --locked --all-features" ]] \
    || fail "real metadata run: cargo was called as '$(<"$work/cargo-args.log")'"
grep -qF 'ci-crate: crates: pigeon-image' <<<"$out" || fail "real metadata run: no crates line: $out"
if grep -qF 'WARNING CI_CRATE_METADATA' <<<"$out"; then
    fail "real metadata run: the metadata override is not set but the warning was printed"
fi

if [[ $failures -ne 0 ]]; then
    echo "ci-crate selftest: $failures FAILED" >&2
    exit 1
fi
echo "ci-crate selftest: all checks passed"
