#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Regenerate or check the generated clippy blocks of tools/guards/clippy-bans.toml (PS-771, plan
# decision D3). The blocks list "every method of type or trait X of package P at version V" from the
# rustdoc JSON of the pinned nightly (tools/refactor/Dockerfile), which is used for ANALYSIS ONLY:
# product builds stay on the stable toolchain.
#
#   tools/guards/clippy-sets.sh check   # fails when a committed block differs from its regeneration
#   tools/guards/clippy-sets.sh write   # rewrites the blocks; review the diff, then commit
#
# Also `just clippy-sets-check` and `just clippy-sets-regenerate`. Run ON THE HOST (docker is not
# reachable from ./dev). Not part of `just ci` (the stages run in the stable image, which has no
# nightly); the release-tier gate runs it, and `just guards` checks what it can without the nightly.
#
# How: the repository is copied into a snapshot (condition C9: a run never reads the live tree while
# other agents edit it), then one container of the pinned nightly image documents every
# [[generated-closure]] table for every triple of the nine-triple matrix with the RUSTDOC wrapper
# clippy-sets-rustdoc.sh, copies the sysroot JSON, and runs `pigeon-guards clippy-sets` (built on the
# stable toolchain) on the results. A table names ONE package and its exact version: the script writes a
# scratch crate that depends on it alone, with the features cargo resolved for it in the whole workspace
# (`cargo metadata`), and its lock is the repository lock (checked afterwards). A member of the workspace
# is not documented: it would leave out the features other members switch on, and the closures with
# C-built dependencies (aws-lc-sys, sqlite) do not cross-compile in the image.
# Env: CLIPPY_SETS_IMAGE (default: the derived refactor image, built on first use),
# CLIPPY_SETS_VOL_TARGET (default pigeon-target-refactor), DEV_VOL_REGISTRY / DEV_VOL_GIT,
# CLIPPY_SETS_PREFIX (container name prefix, default pigeon-clippy-sets).
# Exit: 0 clean, 1 a block differs, 2 cannot run.
set -euo pipefail

die() { echo "clippy-sets: $*" >&2; exit 2; }

# The date of `ARG NIGHTLY=nightly-<date>` in the refactor Dockerfile.
nightly_date() {
  local date
  date=$(sed -n 's/^ARG NIGHTLY=nightly-\([0-9-]*\)$/\1/p' "$1" | head -n 1)
  [[ $date =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "no ARG NIGHTLY=nightly-<date> line in $1"
  printf '%s' "$date"
}

# The environment of a documenting run (the caller is a subshell): the RUSTDOC wrapper files every unit's
# JSON in the store. `--document-hidden-items` and `--document-private-items` show what the public paths
# hide; no `--cfg docsrs` (condition C3: it would turn on docs-only code).
doc_env() {
  export CLIPPY_SETS_STORE="$2" CARGO_TARGET_DIR="$3" RUSTUP_TOOLCHAIN="nightly-$1"
  export RUSTDOC=/w/tools/guards/clippy-sets-rustdoc.sh
  export RUSTDOCFLAGS="-Zunstable-options --output-format json --document-private-items --document-hidden-items"
}

# The scratch crate that documents one package: its features are the ones cargo resolved in the
# workspace (the guard binary writes the manifest), its lock is the repository lock.
docs_crate() {
  local bin=$1 member=$2 extra=$3 package=$4 version=$5 dir=/w/clippy-sets-docs-$2
  mkdir -p "$dir"
  env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets docs-manifest --root /w --package "$package" --version "$version" \
    ${extra:+--features "$extra"} > "$dir/Cargo.toml"
  : > "$dir/lib.rs"
  cp /w/Cargo.lock "$dir/Cargo.lock"
  # Resolve once, before the runs of the triples start in parallel; the repository lock stays the guide.
  (cd "$dir" && env -u RUSTUP_TOOLCHAIN cargo metadata --offline --format-version 1 > /dev/null)
  env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets docs-lock --root /w --scratch "$dir/Cargo.lock"
}

# One `cargo doc` of a scratch crate for one triple, filed in the store by the RUSTDOC wrapper. A fresh
# target folder per run: cargo skips units whose output it already holds, and the wrapper only sees the
# units that run. A subshell, so the nightly environment stays out of the rest of the run.
document() (
  local date=$1 member=$2 triple=$3 store=$4 dir=/w/clippy-sets-docs-$2
  local target="/target/clippy-sets-doc-$member-$triple"
  echo "clippy-sets: cargo doc of the scratch crate of $member --target $triple" >&2
  rm -rf "$target"
  doc_env "$date" "$store" "$target"
  (cd "$dir" && cargo doc --offline -p clippy-sets-docs --target "$triple")
  rm -rf "$target"
)

# The readers store (PS-793): one scratch crate per triple that pins every locked registry and git crate
# the triple resolves (`cargo metadata --filter-platform`), with the features cargo resolved for it.
# `--keep-going` documents what builds; a crate that does not build stays out of the store and the
# generator lists it as unread. `cargo doc` leaves out an older version of a crate name that another
# version took the output folder of, so each missing (package, version) is documented on its own with
# `cargo rustdoc -p name@version`. A subshell, like `document`.
readers_docs() (
  local date=$1 triple=$2 bin=$3 store=$4/$2
  local dir=/w/clippy-sets-docs-readers-$triple target=/target/clippy-sets-doc-readers-$triple
  local spec
  echo "clippy-sets: readers store, cargo doc of every crate for --target $triple" >&2
  mkdir -p "$dir" "$store"
  env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets readers-manifest --root /w --triple "$triple" > "$dir/Cargo.toml"
  : > "$dir/lib.rs"
  cp /w/Cargo.lock "$dir/Cargo.lock"
  (cd "$dir" && env -u RUSTUP_TOOLCHAIN cargo metadata --offline --format-version 1 > /dev/null)
  env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets docs-lock --root /w --scratch "$dir/Cargo.lock"
  rm -rf "$target"
  doc_env "$date" "$store" "$target"
  # A crate that fails to build is not an error here: it is not in the store, and the generator lists it as unread.
  (cd "$dir" && cargo doc --offline --keep-going --target "$triple" -p clippy-sets-docs-readers) || echo "clippy-sets: some crates did not document for $triple (listed as unread)" >&2
  for spec in $(env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets readers-missing --root /w --triple "$triple" --store "$store"); do
    (cd "$dir" && cargo rustdoc --offline --lib --target "$triple" -p "$spec") > /dev/null 2>&1 || echo "clippy-sets: $spec did not document for $triple (listed as unread)" >&2
  done
  rm -rf "$target"
)

# Inside the container: documents each package for each triple, copies the sysroot JSON, runs the generator.
inside() {
  local mode=$1 date=$2
  local stores=/target/clippy-sets-stores sysroot=/target/clippy-sets-sysroot readers=/target/clippy-sets-readers
  local guards=/target/clippy-sets-guards bin member extra triples package version triple scratch
  rm -rf "$stores" "$sysroot" "$readers"
  mkdir -p "$stores" "$sysroot" "$readers"
  # The guard binary is built on the stable toolchain and plans the runs from the list.
  CARGO_TARGET_DIR=$guards cargo build --quiet --release --locked --manifest-path /w/tools/guards/Cargo.toml
  bin=$guards/release/pigeon-guards
  # Up to CLIPPY_SETS_JOBS runs at a time (each has its own target folder and store).
  local limit=${CLIPPY_SETS_JOBS:-3} failed=0 plan
  # Captured first: a failing `plan` inside `< <(...)` would leave an empty loop and no store at all.
  plan=$(env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets plan --root /w) || die "clippy-sets plan failed (see above)"
  while IFS='|' read -r member extra triples package version; do
    [ -n "$member" ] || continue
    docs_crate "$bin" "$member" "$extra" "$package" "$version"
    for triple in ${triples//,/ }; do
      while [ "$(jobs -rp | wc -l)" -ge "$limit" ]; do wait -n || failed=1; done
      document "$date" "$member" "$triple" "$stores/$member/$triple" &
    done
  done <<< "$plan"
  for triple in $(env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets triples); do
    while [ "$(jobs -rp | wc -l)" -ge "$limit" ]; do wait -n || failed=1; done
    readers_docs "$date" "$triple" "$bin" "$readers" &
  done
  while [ "$(jobs -rp | wc -l)" -gt 0 ]; do wait -n || failed=1; done
  [ "$failed" = 0 ] || die "a documenting run failed (see the output above)"
  # Every scratch crate must still hold the locked versions after the runs.
  for scratch in /w/clippy-sets-docs-*/Cargo.lock; do
    [ -f "$scratch" ] || continue
    env -u RUSTUP_TOOLCHAIN "$bin" clippy-sets docs-lock --root /w --scratch "$scratch"
  done
  local json
  json="$(RUSTUP_TOOLCHAIN="nightly-$date" rustc --print sysroot)/share/doc/rust/json"
  for crate in std core alloc; do
    [ -f "$json/$crate.json" ] || die "the sysroot JSON $json/$crate.json is missing: the image lacks the rust-docs-json component"
    cp "$json/$crate.json" "$sysroot/$crate.json"
  done
  "$bin" clippy-sets "$mode" --root /w --stores "$stores" --readers "$readers" --sysroot "$sysroot" --nightly "$date"
}

# The refactor image (nightly + rust-docs-json + cargo-public-api), tagged by the hash of its Dockerfile.
image() {
  local root=$1 base hash tag
  base=$("$root/dev" @image) || die "cannot resolve the ./dev image"
  "$root/dev" true || die "cannot build or start the ./dev image"
  hash=$(cat "$root/tools/refactor/Dockerfile" <(printf '%s' "$base") | { shasum -a 256 2>/dev/null || sha256sum; } | cut -c1-12)
  tag="pigeon-refactor:$hash"
  if ! docker image inspect "$tag" >/dev/null 2>&1; then
    echo "clippy-sets: building $tag (first time takes several minutes) ..." >&2
    docker build -t "$tag" --build-arg "BASE=$base" "$root/tools/refactor" >&2
  fi
  printf '%s' "$tag"
}

host() {
  local mode=$1 root snapshot date tag status=0
  root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
  [ ! -f /.dockerenv ] || die "run this on the host, not inside ./dev (it needs docker)"
  command -v docker >/dev/null 2>&1 || die "docker not found in PATH"
  date=$(nightly_date "$root/tools/refactor/Dockerfile")
  tag=${CLIPPY_SETS_IMAGE:-$(image "$root")}
  snapshot=$(mktemp -d "${TMPDIR:-/tmp}/clippy-sets.XXXXXX")
  # shellcheck disable=SC2064 # the snapshot path is expanded now, on purpose: the trap runs after this function's locals are gone.
  trap "rm -rf '$snapshot'" EXIT
  tar -C "$root" -cf - --exclude=.git --exclude=node_modules --exclude=target --exclude=spikes \
    --exclude=e2e --exclude=site --exclude=internal --exclude=planning --exclude=.studio . | tar -C "$snapshot" -xf -
  cp "$root/tools/guards/clippy-bans.toml" "$snapshot/original-clippy-bans.toml.orig"
  docker run --rm --name "${CLIPPY_SETS_PREFIX:-pigeon-clippy-sets}-$$" --security-opt no-new-privileges \
    -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" -e DEV_UID="$(id -u)" -e DEV_GID="$(id -g)" \
    -v "$snapshot":/w \
    -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
    -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
    -v "${CLIPPY_SETS_VOL_TARGET:-pigeon-target-refactor}":/target \
    -w /w "$tag" bash /w/tools/guards/clippy-sets.sh --inside "$mode" "$date" || status=$?
  if [ "$mode" = write ] && [ "$status" = 0 ]; then
    # The live list may have changed while the container ran: refuse to overwrite an edit.
    cmp -s "$snapshot/original-clippy-bans.toml.orig" "$root/tools/guards/clippy-bans.toml" \
      || die "tools/guards/clippy-bans.toml changed during the run; nothing was written"
    cp "$snapshot/tools/guards/clippy-bans.toml" "$root/tools/guards/clippy-bans.toml"
  fi
  return "$status"
}

main() {
  case "${1:-}" in
    --inside) [ $# -eq 3 ] || die "internal: --inside <mode> <date>"; inside "$2" "$3" ;;
    check | write) [ $# -eq 1 ] || die "usage: clippy-sets.sh check|write"; host "$1" ;;
    *) die "usage: clippy-sets.sh check|write" ;;
  esac
}

# Sourced by a self-test: do not run main then.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
