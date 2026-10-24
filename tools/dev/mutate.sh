#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Mutation-copy helper (card PS-402). Runs on the HOST (it starts containers),
# next to ./dev. See docs/dev.md, "Mutation copy".
#
#   tools/dev/mutate.sh --prefix ps123 --volume pigeon-target-ps123 \
#       --patch /path/to/mutant.diff -- cargo nextest run -p pigeon-platform --locked
#
# What it does, in order (every container is the image ./dev builds; nothing is
# pulled, nothing is installed on the host):
#   1. creates two throwaway volumes, pigeon-<prefix>-src and pigeon-<prefix>-target;
#   2. copies the whole workspace (read-only mount of the repo, so node_modules,
#      apps/, spikes/, e2e/, site/ and .git come along) into the first, and clones
#      the named target volume (mounted read-only) into the second;
#   3. applies each --patch to the copy (a .py file is run with python3 in the
#      copy; any other file is a unified diff applied with patch -p1);
#   4. runs the command with the copy at /w and the clone at /target
#      (CARGO_TARGET_DIR=/target), like ./dev does;
#   5. prints the command's exit code on stderr and exits with it;
#   6. removes the containers and the two volumes on exit, also on failure,
#      patch error, or Ctrl-C (trap).
# The shared tree is only ever mounted read-only and the named volume is only
# ever read, so a mutant cannot leak into either.
#
# Exit codes: the command's own code when it ran; 2 usage; 70 a patch did not
# apply or changed nothing; 71 setup failed (missing or taken volume, copy
# failed); 72 cleanup left a resource behind (named on stderr).
#
# Test hooks (used by tools/dev/mutate-selftest.sh): MUTATE_DOCKER replaces the
# docker binary, MUTATE_IMAGE the dev image tag, --dry-run prints the plan.
set -euo pipefail

readonly EX_USAGE=2
readonly EX_PATCH=70
readonly EX_SETUP=71
readonly EX_LEFTOVER=72

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
docker_bin=${MUTATE_DOCKER:-docker}

say() { printf 'mutate: %s\n' "$*" >&2; }
die() { local code=$1; shift; say "$*"; exit "$code"; }

usage() {
  cat >&2 <<'USAGE'
usage: tools/dev/mutate.sh --prefix <id> [--volume <target volume>] [--patch <file>]...
                           [--dry-run] -- <command...>
  --prefix   card prefix, [a-z0-9-], names the throwaway resources pigeon-<id>-*
  --volume   target volume to clone (default: $DEV_VOL_TARGET or pigeon-target)
  --patch    mutation to apply to the copy: *.py runs with python3 in the copy,
             anything else is a unified diff applied with patch -p1 (repeatable)
  --dry-run  print the docker commands, run nothing
  <command>  runs in the copy at /w with CARGO_TARGET_DIR=/target
USAGE
}

# --- arguments ---------------------------------------------------------------
prefix=""
source_volume=${DEV_VOL_TARGET:-pigeon-target}
dry_run=0
patches=()
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) [ $# -ge 2 ] || { usage; die "$EX_USAGE" "--prefix needs a value"; }
              prefix=$2; shift 2 ;;
    --volume) [ $# -ge 2 ] || { usage; die "$EX_USAGE" "--volume needs a value"; }
              source_volume=$2; shift 2 ;;
    --patch)  [ $# -ge 2 ] || { usage; die "$EX_USAGE" "--patch needs a value"; }
              patches+=("$2"); shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    -h | --help) usage; exit 0 ;;
    --) shift; break ;;
    *) usage; die "$EX_USAGE" "unknown argument '$1' (the command goes after --)" ;;
  esac
done
[ -n "$prefix" ] || { usage; die "$EX_USAGE" "--prefix is required"; }
[ $# -gt 0 ] || { usage; die "$EX_USAGE" "no command given after --"; }
case "$prefix" in
  [a-z0-9]*) ;;
  *) die "$EX_USAGE" "--prefix '$prefix' must start with a lowercase letter or digit" ;;
esac
case "$prefix" in
  *[!a-z0-9-]*) die "$EX_USAGE" "--prefix '$prefix' may only contain a-z, 0-9 and '-'" ;;
esac
[ "${#prefix}" -le 32 ] || die "$EX_USAGE" "--prefix is longer than 32 characters"
case "$source_volume" in
  "" | -* | *[!A-Za-z0-9_.-]*) die "$EX_USAGE" "--volume '$source_volume' is not a plain volume name" ;;
esac
patch_files=()
for patch in ${patches[@]+"${patches[@]}"}; do
  [ -f "$patch" ] || die "$EX_USAGE" "--patch '$patch' is not a file"
  patch_dir=$(cd "$(dirname "$patch")" && pwd -P)
  patch_files+=("$patch_dir/$(basename "$patch")")
done

src_volume="pigeon-$prefix-src"
clone_volume="pigeon-$prefix-target"
container_prefix="pigeon-$prefix"
image=${MUTATE_IMAGE:-$("$root/dev" @image)}
[ -n "$image" ] || die "$EX_SETUP" "could not determine the dev image"
uid=$(id -u)
gid=$(id -g)

# --- docker, with a dry-run mode ----------------------------------------------
docker_cmd() {
  if [ "$dry_run" = 1 ]; then
    printf '+ docker' >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
    return 0
  fi
  # Background plus wait, so a TERM or HUP to this script runs the cleanup trap
  # at once instead of after the (possibly long) container has finished. Stdin
  # is passed through explicitly: a background job would get /dev/null.
  "$docker_bin" "$@" <&0 &
  wait $!
}

# volume_exists <name>: exit 0 when the volume exists. `volume ls` prints nothing
# for a missing volume (unlike `inspect`, which would need its error swallowed).
volume_exists() {
  local listed
  listed=$("$docker_bin" volume ls -q --filter "name=$1")
  case $'\n'"$listed"$'\n' in
    *$'\n'"$1"$'\n'*) return 0 ;;
    *) return 1 ;;
  esac
}

# shellcheck disable=SC2329 # reached only from the EXIT trap
container_exists() {
  local listed
  listed=$("$docker_bin" ps -aq --filter "name=^$1\$")
  [ -n "$listed" ]
}

# --- cleanup ------------------------------------------------------------------
created_volumes=()
started_containers=()

# shellcheck disable=SC2329 # reached only from the EXIT trap
remove_container() {
  if container_exists "$1"; then
    "$docker_bin" rm -f "$1" >/dev/null
  fi
}

# shellcheck disable=SC2329 # reached only from the EXIT trap
remove_volume() {
  "$docker_bin" volume rm "$1" >/dev/null
}

# shellcheck disable=SC2329 # reached only from the EXIT trap
cleanup() {
  local status=$? leftovers=0 name
  trap - EXIT
  if [ "$dry_run" = 1 ]; then
    exit "$status"
  fi
  for name in ${started_containers[@]+"${started_containers[@]}"}; do
    remove_container "$name" || { say "could not remove container $name"; leftovers=1; }
  done
  for name in ${created_volumes[@]+"${created_volumes[@]}"}; do
    remove_volume "$name" || { say "could not remove volume $name; remove it by hand"; leftovers=1; }
  done
  if [ "$leftovers" = 1 ]; then
    exit "$EX_LEFTOVER"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# require_absent <volume>: never adopt (and later delete) a volume that is not ours.
require_absent() {
  if [ "$dry_run" = 1 ]; then
    return 0
  fi
  if volume_exists "$1"; then
    die "$EX_SETUP" "volume $1 already exists; pick another --prefix or remove it yourself"
  fi
}

# require_container_absent <name>: the cleanup force-removes the containers it
# registers, so a container that already has one of our names must stop the run
# before it is registered.
require_container_absent() {
  if [ "$dry_run" = 1 ]; then
    return 0
  fi
  if container_exists "$1"; then
    die "$EX_SETUP" "container $1 already exists; pick another --prefix or remove it yourself"
  fi
}

create_volume() {
  docker_cmd volume create --label pigeon.mutate=1 "$1" >/dev/null
  created_volumes+=("$1")
}

# --- setup --------------------------------------------------------------------
if [ "$dry_run" != 1 ] && ! volume_exists "$source_volume"; then
  die "$EX_SETUP" "target volume $source_volume does not exist (it would be cloned empty)"
fi
require_absent "$src_volume"
require_absent "$clone_volume"
for suffix in copy patch run; do
  require_container_absent "$container_prefix-$suffix"
done
create_volume "$src_volume"
create_volume "$clone_volume"

# The copy runs as root (it writes into fresh root-owned volumes) and hands the
# result to the invoking user, which is who ./dev runs as.
say "copying the workspace into $src_volume and cloning $source_volume into $clone_volume"
started_containers+=("$container_prefix-copy")
# shellcheck disable=SC2016 # script text for the container shell, $1 and $2 must stay literal
copy_script='set -eu
cp -a /orig/. /dst/
cp -a /a/. /b/
if [ "$1" != 0 ]; then chown -R "$1:$2" /dst /b; fi'
if ! docker_cmd run --rm --name "$container_prefix-copy" \
  --security-opt no-new-privileges \
  -v "$root":/orig:ro -v "$src_volume":/dst \
  -v "$source_volume":/a:ro -v "$clone_volume":/b \
  --entrypoint sh "$image" -c "$copy_script" sh "$uid" "$gid"; then
  die "$EX_SETUP" "copying the workspace or cloning the volume failed"
fi

# --- mutation -----------------------------------------------------------------
# One container applies every patch, then insists that some file changed: a
# mutation that silently does nothing would make a "red" proof meaningless.
if [ ${#patch_files[@]} -gt 0 ]; then
  # shellcheck disable=SC2016 # script text for the container shell, the $ must stay literal
  patch_script='set -eu
marker=/tmp/mutate-marker
touch "$marker"
sleep 1
while [ $# -gt 0 ]; do
  kind=$1; file=$2; shift 2
  case "$kind" in
    py) python3 -I "$file" ;;
    diff) patch -p1 --forward --fuzz=0 --batch --no-backup-if-mismatch --reject-file=- -i "$file" ;;
  esac
done
changed=$(find /w -newer "$marker" -type f -not -path "/w/.git/*")
if [ -z "$changed" ]; then
  echo "mutate: the patches changed no file" >&2
  exit 1
fi
echo "$changed" | sed "s/^/mutate: mutated /" >&2'
  patch_args=()
  patch_mounts=()
  index=0
  for patch in "${patch_files[@]}"; do
    index=$((index + 1))
    case "$patch" in
      *.py) kind=py ;;
      *) kind="diff" ;;
    esac
    patch_mounts+=(-v "$patch:/mutate/patch-$index:ro")
    patch_args+=("$kind" "/mutate/patch-$index")
  done
  started_containers+=("$container_prefix-patch")
  say "applying ${#patch_files[@]} patch(es) to the copy"
  if ! docker_cmd run --rm --name "$container_prefix-patch" \
    --security-opt no-new-privileges \
    -e DEV_UID="$uid" -e DEV_GID="$gid" \
    -v "$src_volume":/w "${patch_mounts[@]}" -w /w \
    "$image" sh -c "$patch_script" sh "${patch_args[@]}"; then
    die "$EX_PATCH" "a patch did not apply or changed nothing; the command was not run"
  fi
fi

# --- run ----------------------------------------------------------------------
say "running in the copy: $*"
started_containers+=("$container_prefix-run")
status=0
docker_cmd run --rm --name "$container_prefix-run" \
  --security-opt no-new-privileges -i \
  -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
  -e CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}" \
  -e CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-line-tables-only}" \
  -e CARGO_TARGET_DIR=/target \
  -e DEV_UID="$uid" -e DEV_GID="$gid" \
  -v "$src_volume":/w \
  -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
  -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
  -v "$clone_volume":/target \
  -w /w "$image" "$@" || status=$?
say "command exit=$status"
exit "$status"
