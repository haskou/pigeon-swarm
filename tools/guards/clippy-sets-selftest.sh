#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/guards/clippy-sets.sh and its RUSTDOC wrapper (PS-771), with
# planted-bug controls: a wrong Dockerfile pin, a failing rustdoc, a
# crate built as two units. Run by `just ci-selftest`.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/guards/clippy-sets.sh
source "$here/clippy-sets.sh"

scratch=$(mktemp -d "${TMPDIR:-/tmp}/clippy-sets-selftest.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
failures=0

check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]" >&2; failures=$((failures + 1)); fi
}

# The nightly date comes from the Dockerfile pin; a missing or malformed pin is refused (exit 2).
printf 'ARG NIGHTLY=nightly-2026-10-01\n' > "$scratch/Dockerfile"
check "nightly date" "2026-10-01" "$(nightly_date "$scratch/Dockerfile")"
printf 'ARG NIGHTLY=nightly-soon\n' > "$scratch/Dockerfile.bad"
if (nightly_date "$scratch/Dockerfile.bad") 2>/dev/null; then
  check "planted bad pin is refused" refused accepted
else
  check "planted bad pin is refused" refused refused
fi

# The wrapper against a fake rustdoc: it must file the JSON and the unit record.
mkdir -p "$scratch/bin" "$scratch/src/dep" "$scratch/out" "$scratch/target/dep"
cat > "$scratch/bin/rustdoc" <<'FAKE'
#!/bin/sh
[ -z "${FAKE_RUSTDOC_FAILS:-}" ] || exit 7
out=""; crate=""; previous=""
for argument in "$@"; do
  case "$previous" in -o) out=$argument ;; --crate-name) crate=$argument ;; esac
  previous=$argument
done
printf '{}' > "$out/$crate.json"
FAKE
chmod +x "$scratch/bin/rustdoc"
printf 'x' > "$scratch/target/dep/libdep-aaaa.rmeta"
printf '%s/target/dep/libdep-aaaa.rmeta: %s/src/dep/lib.rs %s/src/dep/other.rs\n' "$scratch" "$scratch" "$scratch" > "$scratch/target/dep/dep-aaaa.d"
run_wrapper() { # run_wrapper <hash> <features...>
  local hash=$1 argument
  shift
  local cfg=()
  for argument in "$@"; do cfg+=(--cfg "feature=\"$argument\""); done
  PATH="$scratch/bin:$PATH" CLIPPY_SETS_STORE="$scratch/store" CARGO_PKG_NAME=digest-pkg CARGO_PKG_VERSION=1.2.3 \
    sh "$here/clippy-sets-rustdoc.sh" --crate-name digest "$scratch/src/digest/lib.rs" -o "$scratch/out" \
    --extern "dep=$scratch/target/dep/libdep-aaaa.rmeta" "${cfg[@]}" -C "metadata=$hash"
}
run_wrapper h1 std alloc
unit=$(cat "$scratch/store/digest-h1.unit")
check "unit record" "crate=digest
package=digest-pkg
version=1.2.3
features=alloc,std
target=host
hash=h1
root=$scratch/src/digest/lib.rs
extern=aaaa=$scratch/src/dep/lib.rs" "$unit"
check "json filed" "{}" "$(cat "$scratch/store/digest-h1.json")"
run_wrapper h2 std
check "a second unit of the same crate is filed beside the first, not over it" "digest-h1.json digest-h1.unit digest-h2.json digest-h2.unit" "$(cd "$scratch/store" && echo *)"
if FAKE_RUSTDOC_FAILS=1 run_wrapper h3 std 2>/dev/null; then
  check "planted rustdoc failure is not hidden" failed passed
else
  check "planted rustdoc failure is not hidden" failed failed
fi
check "nothing is filed for a failed rustdoc" "digest-h1.json digest-h1.unit digest-h2.json digest-h2.unit" "$(cd "$scratch/store" && echo *)"

[ "$failures" = 0 ] || { echo "clippy-sets-selftest: $failures failure(s)" >&2; exit 1; }
echo "clippy-sets-selftest: OK"
