#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# RUSTDOC wrapper of tools/guards/clippy-sets.sh (PS-771, SL-PS771H condition C5). cargo calls it
# in place of rustdoc: it runs the real rustdoc, then files the unit's JSON in $CLIPPY_SETS_STORE
# as <crate>-<hash>.json with a <crate>-<hash>.unit record (crate, package, version, features, target, the
# crate root file, and the root file of every --extern crate). `cargo doc` writes one
# <crate>.json per crate name, so two versions of a crate (digest 0.10 and 0.11) would overwrite
# each other; keyed by the unit's metadata hash nothing is lost, and the reader fails on a crate and
# version documented as two units. Analysis only: never part of a product build.
set -eu

crate=""
outdir=""
hash=""
target=host
features=""
root=""
externs=""
previous=""
for argument in "$@"; do
  case "$previous" in
    --crate-name) crate=$argument ;;
    -o | --out-dir) outdir=$argument ;;
    --target) target=$argument ;;
    -C)
      case "$argument" in
        metadata=*) hash=${argument#metadata=} ;;
      esac
      ;;
    --cfg)
      case "$argument" in
        feature=*)
          feature=${argument#feature=}
          feature=${feature#\"}
          feature=${feature%\"}
          features="$features
$feature"
          ;;
      esac
      ;;
    --extern)
      case "$argument" in
        *=*) externs="$externs
${argument#*=}" ;;
      esac
      ;;
  esac
  case "$argument" in
    *.rs) root=$argument ;;
  esac
  previous=$argument
done

rustdoc "$@"

[ -n "$crate" ] && [ -n "$outdir" ] && [ -n "$hash" ] && [ -f "$outdir/$crate.json" ] || exit 0
: "${CLIPPY_SETS_STORE:?CLIPPY_SETS_STORE must name the store folder}"

# The root file of a dependency, from the dep-info file cargo wrote beside its rmeta (or .so).
root_of() {
  stem=$(basename "$1")
  stem=${stem%.*}
  info="$(dirname "$1")/${stem#lib}.d"
  [ -f "$info" ] || return 1
  awk -v prefix="$1:" 'index($0, prefix) == 1 { print $2; exit }' "$info"
}

features=$(printf '%s\n' "$features" | sed '/^$/d' | LC_ALL=C sort -u | paste -sd, -)
[ -n "$features" ] || features=none
mkdir -p "$CLIPPY_SETS_STORE"
unit="$CLIPPY_SETS_STORE/$crate-$hash"
{
  printf 'crate=%s\npackage=%s\nversion=%s\nfeatures=%s\ntarget=%s\nhash=%s\nroot=%s\n' \
    "$crate" "$CARGO_PKG_NAME" "$CARGO_PKG_VERSION" "$features" "$target" "$hash" "$root"
  printf '%s\n' "$externs" | sed '/^$/d' | while read -r path; do
    if dependency_root=$(root_of "$path"); then
      stem=$(basename "$path")
      stem=${stem%.*}
      printf 'extern=%s=%s\n' "${stem##*-}" "$dependency_root"
    fi
  done
} > "$unit.unit"
cp "$outdir/$crate.json" "$unit.json"
