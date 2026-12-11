#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: cargo-fuzz only runs targets; no standard tool chains fmt, clippy, deny, the lock parity and the harness tests of the fuzz workspace.
# The `fuzz-check` stage of `just ci` (docs/security/fuzzing.md, "Checks"), in the ./dev toolchain
# container on stable: format, lints, licences and sources of the fuzz workspace, the parity check, and
# the tests of the harness.
#
# Use: bash tools/dev/fuzz/check.sh [build | full [offline]]   (from the repo root, through ./dev)
#   build  everything but running the tests: they are compiled and linked (`--no-run`); the build-only
#          tier of a slice whose tests run at its end.
#   offline  (second argument) `cargo deny --offline`, over the advisory database the host fetched before: the form of
#          `just group-run`, whose container has no network (docs/dev.md, "Group run"). Without it deny fetches the database.
#   full   (default, the `just ci` stage) the same, then the tests under nextest with --no-fail-fast.
# Clippy reads the repository clippy.toml (no configuration directory is named here; the justfile
# keeps the variable out of every recipe).

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)
# shellcheck source=tools/dev/fuzz/checks.sh
source "$root/tools/dev/fuzz/checks.sh"

mode=${1:-full}
case $mode in
build | full) ;;
*)
    echo "usage: check.sh [build | full [offline]]" >&2
    exit 2
    ;;
esac
offline=${2:-}
if [[ -n $offline && $offline != offline ]]; then
    echo "usage: check.sh [build | full [offline]]" >&2
    exit 2
fi

manifest=$root/fuzz/Cargo.toml
cargo fmt --manifest-path "$manifest" --check
cargo clippy --manifest-path "$manifest" --all-targets --locked -- -D warnings
cargo deny --manifest-path "$manifest" --config "$root/fuzz/deny.toml" --locked ${offline:+--offline} check -D unmatched-source
fuzz_parity "$root"
if [[ $mode == build ]]; then
    cargo test --manifest-path "$manifest" --locked --no-run
else
    # --no-fail-fast: one red test must not hide the rest of the harness.
    cargo nextest run --manifest-path "$manifest" --locked --no-fail-fast
fi
echo "fuzz-check ($mode): passed"
