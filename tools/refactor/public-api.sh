#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Prints the public API of one workspace crate, one item per line, sorted, so a
# refactor can be checked with a plain diff:
#
#   tools/refactor/public-api.sh pigeon-crypto > /tmp/before.txt   # before the refactor
#   tools/refactor/public-api.sh pigeon-crypto > /tmp/after.txt    # after
#   diff /tmp/before.txt /tmp/after.txt                            # empty = same API
#
# Also: `just public-api pigeon-crypto` on a host that has just.
#
# How: cargo-public-api reads rustdoc JSON, which needs a nightly toolchain. Both
# are pinned in tools/refactor/Dockerfile, a derived image built on top of the
# ./dev image (the main image is not touched). The image is built on first use
# (several minutes: cargo-public-api compiles from source) and is tagged with the
# hash of the Dockerfile and of the base image tag, so a pin bump rebuilds it.
#
# Run it ON THE HOST: the derived image is started with docker, which ./dev does
# not have. Env: DEV_VOL_REGISTRY / DEV_VOL_GIT share ./dev's caches; the build
# output goes to its own volume (REFACTOR_VOL_TARGET, default
# pigeon-target-refactor) so nightly artifacts never mix with ./dev's stable ones.
# PUBLIC_API_ARGS overrides the extra cargo-public-api flags (default
# "--omit blanket-impls,auto-trait-impls": compiler-generated noise that hides real changes).
# Exit: cargo-public-api's exit code; 2 = bad usage or cannot run.
#
# The rows of the key adapter (ADR 0004 section 3), in the same image:
#
#   tools/refactor/public-api.sh --keys rows         the rows of the real crate
#   tools/refactor/public-api.sh --keys plants       the planted copies, each red
#   tools/refactor/public-api.sh --keys due <base>   whether a trigger differs from <base>
#
# rows: the listing of pigeon-keys with default and with all features equals its
# snapshot in crates/keys/tests/public-api/, and the wasm32-unknown-unknown API
# equals the host one (`cargo public-api diff` of the two rustdoc JSON files,
# `--deny all`). Then `cargo +nightly check -Zpublic-dependency` with the lint
# `exported_private_dependencies` forced to warn (a source `allow` cannot hide it)
# on host and wasm32, default and all features, dev and --release: each message of
# the lint on pigeon-keys must be a line of exported-private.txt, and every line
# must come from some row. wasm32 builds pigeon-keys with pigeon-crypto, as the
# product does: only pigeon-crypto turns on the wasm32 backends of `getrandom`.
# plants: each planted file of crates/keys/tests/public-api/plants/ is
# appended to a copy of the crate's lib.rs; with no compile error, the row
# judgement of the real crate (judge_row) must report the message its
# `// expect:` line names as off the list. A list with one planted line that no
# row reports must fail the list judgement (judge_union). The listing snapshots are
# rewritten with `PUBLIC_API_ARGS='--omit blanket-impls,auto-trait-impls
# [--all-features]' tools/refactor/public-api.sh pigeon-keys > <snapshot>`.
# due: on the host, 0 when a path under crates/keys/, crates/crypto-base/ or tools/refactor/, Cargo.lock, the
# root Cargo.toml, crates/crypto/Cargo.toml (the wasm32 rows build pigeon-crypto), rust-toolchain.toml or
# .forgejo/scripts/ci-job.sh differs from <base>, 1 when none does; the gate runs
# rows and plants then. PUBLIC_API_NAME, when set, names the container pigeon-<name>-<mode>.
# Exit: 0 green, 1 red, 2 bad usage or cannot run.
set -euo pipefail

readonly KEYS_DIR=crates/keys/tests/public-api
readonly KEYS_OMIT=--omit=blanket-impls,auto-trait-impls
readonly WASM=wasm32-unknown-unknown

die() { echo "public-api: $*" >&2; exit 2; }

# Fails unless $1 looks like a cargo package name (it ends up on a command line).
validate_package_name() {
  [[ $1 =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || die "invalid package name '$1' (letters, digits, - and _ only)"
}

# Prints the tag of the derived image of tools/refactor/Dockerfile for the repository root $1, built on first use. The tag holds the
# hash of the Dockerfile and of the base image tag. tools/guards/key-bans/census.sh sources this file and calls it too.
refactor_image() {
  local root=$1 base hash
  [ -f /.dockerenv ] && die "run this on the host, not inside ./dev (it needs docker)"
  command -v docker >/dev/null 2>&1 || die "docker not found in PATH"
  base=$("$root/dev" @image) || die "cannot resolve the ./dev image"
  "$root/dev" true || die "cannot build or start the ./dev image"
  hash=$(cat "$root/tools/refactor/Dockerfile" <(printf '%s' "$base") | { shasum -a 256 2>/dev/null || sha256sum; } | cut -c1-12)
  if ! docker image inspect "pigeon-refactor:$hash" >/dev/null 2>&1; then
    echo "building pigeon-refactor:$hash (first time takes several minutes) ..." >&2
    docker build -t "pigeon-refactor:$hash" --build-arg "BASE=$base" "$root/tools/refactor" >&2
  fi
  echo "pigeon-refactor:$hash"
}

# Starts the derived image on the tree $1 with the command "${@:3}"; $2 is the image tag. A low CPU weight: a gate run may run beside it (docs/dev.md).
run_image() {
  local root=$1 tag=$2 name=()
  shift 2
  [ -z "${RUN_IMAGE_NAME-}" ] || name=(--name "$RUN_IMAGE_NAME")
  docker run --rm --cpu-shares 64 "${name[@]}" --security-opt no-new-privileges -i \
    -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
    -e DEV_UID="$(id -u)" -e DEV_GID="$(id -g)" \
    -v "$root":/w \
    -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
    -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
    -v "${REFACTOR_VOL_TARGET:-pigeon-target-refactor}":/target \
    -w /w \
    "$tag" "$@"
}

keys_red() { echo "public-api: keys: red: $*" >&2; bad=1; }

# epd_messages <tree> <out.json> <cargo args>...: the messages of `exported_private_dependencies` on pigeon-keys,
# sorted and unique, for one row run in <tree>. A failed build or a failed read of its messages is red, never an
# empty list.
epd_messages() {
  local tree=$1 json=$2
  shift 2
  # Its own target dir: cargo keeps RUSTFLAGS out of the unit hash, so these
  # flags in the shared one would rebuild every dependency of the rustdoc rows.
  if ! (cd "$tree" && CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/target}/epd" \
      RUSTFLAGS='--force-warn exported_private_dependencies' cargo +nightly check -q -Zpublic-dependency \
      --locked --offline --message-format=json "$@" > "$json"); then
    keys_red "cargo check $* failed: $(jq -r 'select(.reason=="compiler-message" and .message.level=="error") | .message.rendered' "$json" | head -n 20)"
    return 1
  fi
  if ! jq -r 'select(.reason=="compiler-message" and (.package_id | test("#pigeon-keys@"))
         and .message.code.code == "exported_private_dependencies") | .message.message' "$json" > "$json.messages"; then
    keys_red "cannot read the messages of cargo check $*"
    return 1
  fi
  sort -u "$json.messages"
}

# judge_row <row> <messages> <list>: the one judgement of a row, for the real crate and for each plant: red for
# each message that is not a line of <list> (both sorted; an unsorted file is red too), status 1 then.
judge_row() {
  local off line
  off=$(comm -23 --check-order "$2" "$3") || { keys_red "$1: cannot compare the messages with $3"; return 1; }
  if [ -n "$off" ]; then
    while IFS= read -r line; do keys_red "$1: not on $(basename "$3"): $line"; done <<< "$off"
    return 1
  fi
  echo "public-api: keys: $1: $(wc -l < "$2") messages, all on the list"
}

# judge_union <union> <list>: the one judgement of the list: red for each line of <list> that no row reported, so a
# list line cannot outlive its message and an empty run cannot pass; status 1 then.
judge_union() {
  local stale line
  stale=$(sort -u "$1" | comm -13 --check-order - "$2") || { keys_red "cannot compare the rows with $2"; return 1; }
  if [ -n "$stale" ]; then
    while IFS= read -r line; do keys_red "$(basename "$2") line that no row reports: $line"; done <<< "$stale"
    return 1
  fi
}

# The rows of the real crate; run inside the image.
keys_rows() {
  local out features target profile row list=$KEYS_DIR/exported-private.txt
  out=$(mktemp -d)
  bad=0
  : > "$out/union.txt"
  for features in default all-features; do
    local feature_args=()
    [ "$features" = default ] || feature_args=(--all-features)
    cargo public-api --manifest-path Cargo.toml -p pigeon-keys "$KEYS_OMIT" "${feature_args[@]}" > "$out/api-$features.txt" \
      || keys_red "cargo public-api $features failed"
    diff -u "$KEYS_DIR/$features.txt" "$out/api-$features.txt" || keys_red "the $features listing differs from $KEYS_DIR/$features.txt"
    for target in host "$WASM"; do
      local target_args=() doc=/target/doc
      [ "$target" = host ] || { target_args=(--target "$target"); doc=/target/$target/doc; }
      if RUSTDOCFLAGS='-Z unstable-options --output-format json' cargo +nightly doc -q --no-deps --locked --offline \
          -p pigeon-keys -p pigeon-crypto "${target_args[@]}" "${feature_args[@]}"; then
        cp "$doc/pigeon_keys.json" "$out/keys-$target-$features.json" || keys_red "cannot copy the rustdoc JSON $target $features"
      else
        keys_red "rustdoc JSON $target $features failed"
      fi
    done
    cargo public-api "$KEYS_OMIT" diff "$out/keys-host-$features.json" "$out/keys-$WASM-$features.json" --deny all \
      || keys_red "the $WASM API with $features differs from the host API"
    for target in host "$WASM"; do
      for profile in dev release; do
        local args=(-p pigeon-keys "${feature_args[@]}")
        [ "$target" = host ] || args+=(-p pigeon-crypto --target "$target")
        [ "$profile" = dev ] || args+=(--release)
        row="$target $features $profile"
        # A failed row is already red.
        epd_messages /w "$out/epd.json" "${args[@]}" > "$out/messages.txt" || continue
        judge_row "$row" "$out/messages.txt" "$list" || true
        cat "$out/messages.txt" >> "$out/union.txt"
      done
    done
  done
  judge_union "$out/union.txt" "$list" || true
  rm -rf "$out"
  [ "$bad" -eq 0 ] && echo "public-api: keys: green"
  return "$bad"
}

# The planted copies; run inside the image. Each plant goes into a copy of the tree, built in its own
# target folder: cargo hashes a path package by its place in the workspace, so the copy's artifacts would
# take the names of the real crate's, and a later row could replay a plant's messages as fresh. A plant is
# red only when judge_row, the judgement of the real rows, reports its expect line off the list.
keys_plants() {
  export CARGO_TARGET_DIR=/target/keys-plants
  local copy plant name expect args report list=$KEYS_DIR/exported-private.txt plants=("$KEYS_DIR"/plants/*.rs)
  copy=$(mktemp -d)
  bad=0
  [ -e "${plants[0]}" ] || { keys_red "no plant in $KEYS_DIR/plants"; return 1; }
  # Without target/: an e2e flow beside this check rewrites its report there, and tar ends red on a file that changes while it reads.
  tar -C /w --exclude=./.git --exclude=./target -cf - . | tar -C "$copy" -xf -
  cp "$copy/crates/keys/src/lib.rs" "$copy/lib.rs.green"
  for plant in "${plants[@]}"; do
    name=$(basename "$plant" .rs)
    expect=$(sed -n 's|^// expect: ||p' "$plant")
    [ "$(printf '%s\n' "$expect" | grep -c .)" -eq 1 ] || { keys_red "$name: not exactly one expect line"; continue; }
    args=(-p pigeon-keys)
    if grep -qx '// profile: release' "$plant"; then
      # The plant is compiled out in the dev profile: green there, red in --release.
      { cat "$copy/lib.rs.green"; cat "$plant"; } > "$copy/crates/keys/src/lib.rs"
      epd_messages "$copy" "$copy/epd.json" "${args[@]}" > "$copy/messages.txt" || continue
      (judge_row "$name dev" "$copy/messages.txt" "$list") > /dev/null 2>&1 || keys_red "$name: already red in the dev profile"
      args+=(--release)
    fi
    { cat "$copy/lib.rs.green"; cat "$plant"; } > "$copy/crates/keys/src/lib.rs"
    epd_messages "$copy" "$copy/epd.json" "${args[@]}" > "$copy/messages.txt" || continue
    # In a subshell: the plant's red must not make this run red.
    if report=$(judge_row "$name" "$copy/messages.txt" "$list" 2>&1); then
      keys_red "plant $name: judge_row passed it; messages: $(tr '\n' ';' < "$copy/messages.txt")"
    elif grep -qxF -- "public-api: keys: red: $name: not on $(basename "$list"): $expect" <<< "$report"; then
      echo "public-api: keys: plant $name is red: $expect"
    else
      keys_red "plant $name: judge_row did not report '$expect'; it said: $(tr '\n' ';' <<< "$report")"
    fi
  done
  # The control of judge_union: the list with one planted line that no row reports is red, the list itself green.
  { cat "$list"; echo "type \`Planted\` from private dependency 'planted' in public interface"; } | sort > "$copy/list-plus.txt"
  if report=$(judge_union "$list" "$copy/list-plus.txt" 2>&1); then
    keys_red "judge_union passed a list line that no row reports"
  elif grep -qF "line that no row reports: type \`Planted\`" <<< "$report"; then
    echo "public-api: keys: the stale-line control is red: $(head -n 1 <<< "$report")"
  else
    keys_red "judge_union did not name the planted line; it said: $(tr '\n' ';' <<< "$report")"
  fi
  (judge_union "$list" "$list") > /dev/null 2>&1 || keys_red "judge_union refused the list itself"
  # The control of `--deny all`: two JSON files with different APIs must fail the diff.
  (cd "$copy" && cp lib.rs.green crates/keys/src/lib.rs \
    && RUSTDOCFLAGS='-Z unstable-options --output-format json' cargo +nightly doc -q --no-deps --locked --offline -p pigeon-keys \
    && cp "$CARGO_TARGET_DIR/doc/pigeon_keys.json" default.json \
    && RUSTDOCFLAGS='-Z unstable-options --output-format json' cargo +nightly doc -q --no-deps --locked --offline -p pigeon-keys --all-features \
    && cp "$CARGO_TARGET_DIR/doc/pigeon_keys.json" all.json) || keys_red "rustdoc JSON of the diff control failed"
  if cargo public-api "$KEYS_OMIT" diff "$copy/default.json" "$copy/all.json" --deny all > "$copy/diff.txt" 2>&1; then
    keys_red "cargo public-api diff --deny all passed two different APIs: $(head -c 2000 "$copy/diff.txt")"
  else
    echo "public-api: keys: the diff control is red: $(grep -m1 -o 'The API diff is not allowed[^:]*' "$copy/diff.txt")"
  fi
  rm -rf "$copy"
  [ "$bad" -eq 0 ] && echo "public-api: keys: every plant is red"
  return "$bad"
}

readonly keys_usage="usage: public-api.sh --keys rows | plants | due <base>"

# keys_due <root> <base>: exit 0 when a file that the rows read differs from <base>, 1 when none does. A base that git
# cannot read is a difference (git exits 128, which is not 0): the rows run then, never skipped by a failure of this step.
keys_due() {
  git -C "$1" diff --quiet "$2" -- crates/keys crates/crypto-base tools/refactor Cargo.lock Cargo.toml \
    crates/crypto/Cargo.toml rust-toolchain.toml .forgejo/scripts/ci-job.sh && return 1
  return 0
}

main() {
  local root
  root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
  case "${1-}" in
    --keys)
      case "${2-}" in
        rows | plants)
          [ $# -eq 2 ] || die "$keys_usage"
          RUN_IMAGE_NAME=${PUBLIC_API_NAME:+pigeon-$PUBLIC_API_NAME-$2} \
            run_image "$root" "$(refactor_image "$root")" bash tools/refactor/public-api.sh --in-image "$2" ;;
        due)
          [ $# -eq 3 ] || die "$keys_usage"
          keys_due "$root" "$3" ;;
        *) die "$keys_usage" ;;
      esac
      return ;;
    --in-image)
      [ -f /.dockerenv ] && [ $# -eq 2 ] || die "--in-image runs only inside the derived image"
      # Freshness by file checksum, not mtime: the target volume is shared by every tree mounted at /w,
      # and an older source with other bytes must never pass as fresh and replay another tree's messages.
      export LC_ALL=C CARGO_UNSTABLE_CHECKSUM_FRESHNESS=true
      case $2 in
        rows) keys_rows ;;
        plants) keys_plants ;;
        *) die "unknown mode '$2'" ;;
      esac
      return ;;
  esac
  [ $# -eq 1 ] || die "usage: public-api.sh <package>   (for example pigeon-crypto)"
  local package=$1
  validate_package_name "$package"
  [ -d "$root/crates/${package#pigeon-}" ] || die "no crate directory crates/${package#pigeon-} for package '$package'"

  local tag
  tag=$(refactor_image "$root")

  # shellcheck disable=SC2086 # PUBLIC_API_ARGS is a flag list on purpose.
  run_image "$root" "$tag" cargo public-api --manifest-path Cargo.toml --package "$package" \
    ${PUBLIC_API_ARGS---omit blanket-impls,auto-trait-impls}
}

# Sourced by the self-test: do not run main then.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
