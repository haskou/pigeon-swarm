#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The `fuzz-check` stage of `just ci` (docs/security/fuzzing.md, "Checks"), in the ./dev toolchain
# container on stable: format, lints, licences and sources of the fuzz workspace, the parity check, and
# the tests of the harness.
#
# Use: bash tools/dev/fuzz/check.sh [build | full]   (from the repo root, through ./dev)
#   build  everything but running the tests: they are compiled and linked (`--no-run`); the owner tier
#          of a slice whose tests run at its end.
#   full   (default, the `just ci` stage) the same, then the tests under nextest.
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
    echo "usage: check.sh [build | full]" >&2
    exit 2
    ;;
esac

manifest=$root/fuzz/Cargo.toml
cargo fmt --manifest-path "$manifest" --check
cargo clippy --manifest-path "$manifest" --all-targets --locked -- -D warnings
cargo deny --manifest-path "$manifest" --config "$root/fuzz/deny.toml" --locked check -D unmatched-source
fuzz_parity "$root"
if [[ $mode == build ]]; then
    cargo test --manifest-path "$manifest" --locked --no-run
else
    cargo nextest run --manifest-path "$manifest" --locked
fi
echo "fuzz-check ($mode): passed"
