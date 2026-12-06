#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The key recipe: the key rows of crates/crypto/clippy.toml against the public API of the locked libsignal, read
# from rustdoc JSON with jq (spec 2.2.1, ADR 0004 section 13.3). Standard tools only: `cargo rustdoc` on the
# pinned nightly and `jq`, both in the derived image of tools/refactor/Dockerfile (never the keylint image).
# HOST ONLY, like `just public-api`: it starts that image. Run through the justfile (`key-currency`,
# `key-recipes-selftest`, `key-recipes <base>`) or `bash tools/guards/key-bans/recipe.sh <mode>`.
#
#   currency  key rows + exclusions == public types of the key modules of libsignal-core and libsignal-protocol,
#             a key row names one type, and the reviewed revision is the locked one; red in both directions.
#   selftest  the planted controls: an extra public type, a second type with a key name, a row naming no type, a
#             type that is neither a row nor excluded, a stamp that is another revision, two or none.
#   due BASE  exit 0 when Cargo.lock, a Cargo.toml, deny.toml, tools/guards/clippy-bans.toml, crates/crypto/clippy.toml,
#             tools/refactor/Dockerfile, tools/refactor/public-api.sh, the justfile, this folder or its fixture
#             (tools/guards/fixtures/key-recipes) differs from BASE: the group run runs `selftest` and `currency` then.
# Env: DEV_VOL_REGISTRY, DEV_VOL_GIT, KEY_RECIPES_VOL_TARGET (default pigeon-target-refactor), KEY_RECIPES_NAME.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
data="$here/key-type-exclusions.toml"
clippy="$root/crates/crypto/clippy.toml"
fixture="$root/tools/guards/fixtures/key-recipes"  # crate/, clippy.toml, data.toml
source "$root/tools/refactor/public-api.sh"  # `refactor_image`, the one launcher of the derived image; it defines its own `die`
die() { echo "key-bans: $*" >&2; exit 2; }

# `{data, rows}` as JSON: the reviewed data file and the type rows of a member file.
inputs() {
  python3 -I -c 'import json, sys, tomllib
data = tomllib.load(open(sys.argv[1], "rb")); rows = tomllib.load(open(sys.argv[2], "rb"))
print(json.dumps({"data": data, "rows": {"disallowed-types": rows.get("disallowed-types", [])}}))' "$@"
}

# judge <data file> <clippy file> <rustdoc json>...: prints the info lines, fails on any red line.
judge() {
  local report
  report=$(jq -s --argjson in "$(inputs "$1" "$2")" -f "$here/key.jq" "${@:3}") || return 1
  jq -r '.info[]' <<<"$report"
  if ! jq -e '.red == []' <<<"$report" >/dev/null; then jq -r '.red[] | "key-bans: red: " + .' <<<"$report" >&2; return 1; fi
}

# stamp <lock> <data> <clippy>: the locked revision of the libsignal packages equals the reviewed one (the one revision of the git packages).
stamp() {
  local locked
  locked=$(grep -o 'git+https://github.com/signalapp/libsignal[^"]*' "$1" | sed 's/.*#//' | sort -u)
  [ "$(printf '%s\n' "$locked" | wc -l)" = 1 ] || die "Cargo.lock holds no libsignal revision or several: $locked"
  [ "$locked" = "$(inputs "$2" "$3" | jq -r '.data["libsignal-rev"]')" ] || die "the data file is reviewed for another libsignal revision than Cargo.lock ($locked)"
}

currency() {
  stamp "$root/Cargo.lock" "$data" "$clippy"
  export CARGO_TARGET_DIR=/target/key-currency
  local package
  for package in libsignal-core libsignal-protocol; do
    (cd "$root" && cargo +nightly rustdoc --package "$package" --lib --locked -- -Zunstable-options --output-format json)
  done
  judge "$data" "$clippy" "$CARGO_TARGET_DIR/doc/libsignal_core.json" "$CARGO_TARGET_DIR/doc/libsignal_protocol.json"
}

# expect <green|red> <label> <data> <clippy> <json>...: the planted control must give that verdict.
expect() {
  local want=$1 label=$2 verdict=green report
  shift 2
  report=$(judge "$@" 2>&1) || verdict=red
  [ "$verdict" = "$want" ] || die "control failed: $label was $verdict, wanted $want:"$'\n'"$report"
  echo "selftest: $label: $verdict, as planted"
}

selftest() {
  local work rows="$fixture/clippy.toml" list="$fixture/data.toml"
  work=$(mktemp -d)
  # shellcheck disable=SC2064 # expanded now on purpose: $work is local and gone when the shell exits
  trap "rm -rf '$work'" EXIT
  cp -r "$fixture/crate" "$work/crate"
  # One target folder per document: a build that cargo judges fresh would give the old JSON again.
  doc() { local target; target=$work/target-$(basename "$1" .json); (cd "$work/crate" && CARGO_TARGET_DIR=$target cargo +nightly rustdoc --lib -- -Zunstable-options --output-format json) && cp "$target/doc/fake_keys.json" "$1"; }
  doc "$work/base.json"
  local mutated="$work/mutated"
  expect green "the planted crate with its rows passes the currency recipe" "$list" "$rows" "$work/base.json"
  # An extra public struct in a key module, in a rebuilt crate.
  printf 'pub struct Extra;\n' >> "$work/crate/src/curve.rs"
  doc "$work/extra.json"
  expect red "an extra public struct in a key module" "$list" "$rows" "$work/extra.json"
  # A second public type with a key name in the covered module: one key row names two types.
  cp "$fixture/crate/src/curve.rs" "$work/crate/src/curve.rs"
  printf 'pub mod inner { pub struct PublicKey; }\n' >> "$work/crate/src/curve.rs"
  doc "$work/same-name.json"
  expect red "a second public type named like a key row" "$list" "$rows" "$work/same-name.json"
  # Edited rows and data against the base document.
  with_row() { awk -v array="$1" -v row="$2" '{ print } $0 == array " = [" { print row }' "$3" > "$mutated"; }
  with_row disallowed-types '  { path = "fake_keys::curve::Gone", reason = "x (libsignal key ban)" },' "$rows"
  expect red "a key type row naming no type" "$list" "$mutated" "$work/base.json"
  with_row disallowed-types '  { path = "fake_keys::curve::CurveError", reason = "not a key row" },' "$rows"
  expect green "a row without the key marker is no key row" "$list" "$mutated" "$work/base.json"
  with_row disallowed-types '  { path = "fake_keys::curve::CurveError", reason = "x (libsignal key ban)" },' "$rows"
  expect red "a type both a key row and excluded" "$list" "$mutated" "$work/base.json"
  with_row excluded '  "fake_keys::curve::Gone",' "$list"
  expect red "an excluded type that is not public any more" "$mutated" "$rows" "$work/base.json"
  grep -v -F 'CurveError' "$list" > "$mutated"; expect red "a public type neither a key row nor excluded" "$mutated" "$rows" "$work/base.json"
  # The stamp: the reviewed revision is the only one in the lock.
  stamp_is() { local want=$1 label=$2 verdict=green report; report=$(stamp "$work/lock" "$work/rev.toml" "$rows" 2>&1) || verdict=red; [ "$verdict" = "$want" ] || die "control failed: $label was $verdict, wanted $want:"$'\n'"$report"; echo "selftest: $label: $verdict, as planted"; }
  lock() { printf '[[package]]\nsource = "git+https://github.com/signalapp/libsignal?tag=v0#%s"\n' "$@" > "$work/lock"; }
  printf 'libsignal-rev = "aaa"\n' > "$work/rev.toml"
  lock aaa; stamp_is green "the reviewed revision is the locked one"
  lock bbb; stamp_is red "a libsignal bump without a new stamp"
  lock aaa bbb; stamp_is red "two libsignal revisions in the lock"
  : > "$work/lock"; stamp_is red "no libsignal revision in the lock"
}

main() {
  case "${1:-}" in
    due) local base=${2:?usage: recipe.sh due <base>}
         git -C "$root" diff --quiet "$base" -- Cargo.lock ':(glob)**/Cargo.toml' deny.toml tools/guards/clippy-bans.toml crates/crypto/clippy.toml tools/refactor/Dockerfile tools/refactor/public-api.sh justfile tools/guards/key-bans tools/guards/fixtures/key-recipes && return 1 || return 0 ;;
    --inner) case ${2:-} in currency|selftest) "$2"; return ;; *) die "no recipe ${2:-}" ;; esac ;;
    currency|selftest) ;;
    *) die "usage: recipe.sh currency|selftest|due <base>" ;;
  esac
  local tag
  tag=$(refactor_image "$root")
  exec docker run --rm --name "${KEY_RECIPES_NAME:-pigeon-key-recipes}-$1" --security-opt no-new-privileges -i \
    -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" -e DEV_UID="$(id -u)" -e DEV_GID="$(id -g)" \
    -v "$root":/w:ro \
    -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
    -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
    -v "${KEY_RECIPES_VOL_TARGET:-pigeon-target-refactor}":/target \
    -w /w "$tag" bash /w/tools/guards/key-bans/recipe.sh --inner "$1"
}

# Sourced by a self-test: do not run main then.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
