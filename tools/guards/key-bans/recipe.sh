#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The key recipes: the key rows of crates/crypto/clippy.toml against the public API of the locked libsignal, read
# from rustdoc JSON with jq (spec 2.2.1, ADR 0004 section 13.3). Standard tools only: `cargo rustdoc` on the
# pinned nightly and `jq`, both in the derived image of tools/refactor/Dockerfile (never the keylint image).
# HOST ONLY, like `just public-api`: it starts that image. Run through the justfile (`key-currency`, `key-census`,
# `key-recipes-selftest`, `key-recipes <base>`) or `bash tools/guards/key-bans/recipe.sh <mode>`.
#
#   currency  key rows + exclusions == public types of the key modules of libsignal-core and libsignal-protocol,
#             a key row names one type, and the reviewed revision is the locked one; red in both directions.
#   census    every item that names a key type (functions, methods, aliases, associated types, public fields, impl
#             blocks) has a row, and every key row has such an item; red in both directions.
#   selftest  the planted controls of both: an extra public type, a second type with a key name, a row naming no type,
#             an impl block with no row, an extra row with no item, a field or alias with no row, a stamp that is
#             another revision, two or none.
#   due BASE  exit 0 when Cargo.lock, a Cargo.toml, deny.toml, tools/guards/clippy-bans.toml, crates/crypto/clippy.toml,
#             tools/refactor/Dockerfile, tools/refactor/public-api.sh or this folder differs from BASE: the group run runs
#             `selftest` and `currency` then.
# Env: DEV_VOL_REGISTRY, DEV_VOL_GIT, KEY_RECIPES_VOL_TARGET (default pigeon-target-refactor), KEY_RECIPES_NAME.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
data="$here/key-type-exclusions.toml"
clippy="$root/crates/crypto/clippy.toml"
fixture="$root/tools/guards/fixtures/key-recipes"  # crate/, clippy.toml, data.toml
source "$root/tools/refactor/public-api.sh"  # `refactor_image`, the one launcher of the derived image; it defines its own `die`
die() { echo "key-bans: $*" >&2; exit 2; }

# `{data, rows}` as JSON: the reviewed data file and the three clippy arrays of a member file.
inputs() {
  python3 -I -c 'import json, sys, tomllib
data = tomllib.load(open(sys.argv[1], "rb")); rows = tomllib.load(open(sys.argv[2], "rb"))
print(json.dumps({"data": data, "rows": {key: rows.get(key, []) for key in ("disallowed-methods", "disallowed-types", "disallowed-fields")}}))' "$@"
}

# judge <mode> <data file> <clippy file> <rustdoc json>...: prints the info lines, fails on any red line.
judge() {
  local mode=$1 report
  report=$(jq -s --arg mode "$mode" --argjson in "$(inputs "$2" "$3")" -f "$here/key.jq" "${@:4}") || return 1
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
  judge currency "$data" "$clippy" "$CARGO_TARGET_DIR/doc/libsignal_core.json" "$CARGO_TARGET_DIR/doc/libsignal_protocol.json"
}

# Features as the workspace resolves them for `pigeon-crypto`: the five packages are documented together with it.
census() {
  export CARGO_TARGET_DIR=/target/key-census
  (cd "$root" && RUSTDOCFLAGS='-Zunstable-options --output-format json' cargo +nightly doc --locked --no-deps \
    -p pigeon-crypto -p libsignal-core -p libsignal-protocol -p libsignal-account-keys -p signal-crypto -p spqr)
  judge census "$data" "$clippy" "$CARGO_TARGET_DIR/doc/libsignal_core.json" "$CARGO_TARGET_DIR/doc/libsignal_protocol.json" \
    "$CARGO_TARGET_DIR/doc/libsignal_account_keys.json" "$CARGO_TARGET_DIR/doc/signal_crypto.json" "$CARGO_TARGET_DIR/doc/spqr.json"
}

# expect <green|red> <mode> <label> <data> <clippy> <json>...: the planted control must give that verdict.
expect() {
  local want=$1 mode=$2 label=$3 verdict=green report
  shift 3
  report=$(judge "$mode" "$@" 2>&1) || verdict=red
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
  expect green currency "the planted crate with its rows passes the currency recipe" "$list" "$rows" "$work/base.json"
  expect green census "the planted crate with its rows passes the census recipe" "$list" "$rows" "$work/base.json"
  # An extra public struct in a key module, and an extra impl block on a key type, in a rebuilt crate. (rustdoc JSON
  # omits an impl block written on a type alias, so the control writes the impl on the type.)
  printf 'pub struct Extra;\n' >> "$work/crate/src/curve.rs"
  doc "$work/extra.json"
  expect red currency "an extra public struct in a key module" "$list" "$rows" "$work/extra.json"
  # A second public type with a key name in the covered module, with a method that returns a key: one key row names two types.
  cp "$fixture/crate/src/curve.rs" "$work/crate/src/curve.rs"
  printf 'pub mod inner { pub struct PublicKey; impl PublicKey { pub fn serialize(&self) -> super::PrivateKey { unreachable!() } } }\n' >> "$work/crate/src/curve.rs"
  doc "$work/same-name.json"
  expect red currency "a second public type named like a key row" "$list" "$rows" "$work/same-name.json"
  expect red census "a second public type named like a key type" "$list" "$rows" "$work/same-name.json"
  # One probe per other position of a key type, each planted beside the row owner of the same name: a second owner, the
  # same census line. The enum has no row, so its type is a line with no row.
  probe() { cp "$fixture/crate/src/curve.rs" "$work/crate/src/curve.rs"; printf '%s\n' "$3" >> "$work/crate/src/curve.rs"; doc "$work/$1.json"; expect red census "$2" "$list" "$rows" "$work/$1.json"; }
  probe free-fn "a second free function of a key function name" 'pub mod other { pub fn derive(seed: u8) -> super::PrivateKey { super::PrivateKey(seed) } }'
  probe trait-method "a second trait with a key method of a row name" 'pub mod other { pub trait Sealed { fn key(&self) -> super::PrivateKey; } }'
  probe assoc-type "a second trait with an associated key type of a row name" 'pub mod other { pub trait Sealed { type PublicKey; } }'
  probe struct-field "a second struct with a key field of a row name" 'pub mod other { pub struct KeyPair { pub public_key: super::PublicKey } }'
  probe alias "a second alias of a key type of a row name" 'pub mod other { pub type CompressedKey = super::PrivateKey; }'
  probe enum-field "an enum that holds a key" 'pub enum Holder { Key(PublicKey) }'
  cp "$fixture/crate/src/curve.rs" "$work/crate/src/curve.rs"
  printf 'impl TryFrom<&str> for PublicKey { type Error = CurveError; fn try_from(_: &str) -> Result<Self, CurveError> { Err(CurveError) } }\n' >> "$work/crate/src/curve.rs"
  doc "$work/impl.json"
  expect red census "an impl TryFrom<&str> for a key type with no row" "$list" "$rows" "$work/impl.json"
  # Edited rows and data against the base document.
  without() { grep -v -F "$1" "$2" > "$mutated"; }
  with_row() { awk -v array="$1" -v row="$2" '{ print } $0 == array " = [" { print row }' "$3" > "$mutated"; }
  without 'CompressedKey' "$rows"; expect red census "an alias with no row" "$list" "$mutated" "$work/base.json"
  without 'KeyPair::private_key' "$rows"; expect red census "a public field with no row" "$list" "$mutated" "$work/base.json"
  without 'PublicKey::serialize' "$rows"; expect red census "a method with no row" "$list" "$mutated" "$work/base.json"
  without 'Sealed::PublicKey' "$rows"; expect red census "an associated type with no row" "$list" "$mutated" "$work/base.json"
  without 'TryFrom<&[u8]> for PublicKey' "$list"; expect red census "an impl block with no row" "$mutated" "$rows" "$work/base.json"
  with_row disallowed-methods '  { path = "fake_keys::curve::PublicKey::gone", reason = "x (libsignal key ban)" },' "$rows"
  expect red census "a key row with no census hit" "$list" "$mutated" "$work/base.json"
  with_row disallowed-types '  { path = "fake_keys::curve::Gone", reason = "x (libsignal key ban)" },' "$rows"
  expect red currency "a key type row naming no type" "$list" "$mutated" "$work/base.json"
  with_row excluded '  "fake_keys::curve::Gone",' "$list"
  expect red currency "an excluded type that is not public any more" "$mutated" "$rows" "$work/base.json"
  without 'CurveError' "$list"; expect red currency "a public type neither a key row nor excluded" "$mutated" "$rows" "$work/base.json"
  with_row impls '  "impl fake_keys TryFrom<u8> for PublicKey",' "$list"
  expect red census "an impl row with no census hit" "$mutated" "$rows" "$work/base.json"
  with_row disallowed-methods '  { path = "fake_keys::curve::forget", reason = "not a key row" },' "$rows"
  expect green census "a row without the key marker is no key row" "$list" "$mutated" "$work/base.json"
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
         git -C "$root" diff --quiet "$base" -- Cargo.lock ':(glob)**/Cargo.toml' deny.toml tools/guards/clippy-bans.toml crates/crypto/clippy.toml tools/refactor/Dockerfile tools/refactor/public-api.sh tools/guards/key-bans && return 1 || return 0 ;;
    --inner) case ${2:-} in currency|census|selftest) "$2"; return ;; *) die "no recipe ${2:-}" ;; esac ;;
    currency|census|selftest) ;;
    *) die "usage: recipe.sh currency|census|selftest|due <base>" ;;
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
