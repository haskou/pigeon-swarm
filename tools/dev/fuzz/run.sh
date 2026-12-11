#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: cargo-fuzz is the runner; this only wraps it in the derived image with the volume, name and mode rules of one run.
# `just fuzz-run <seconds> <target>...` (docs/security/fuzzing.md, "Running"). HOST ONLY: builds the
# derived image tools/dev/fuzz/Dockerfile on the ./dev image and runs every target, one after the other,
# in one container (`pigeon-fuzz-run`, one build slot), for <seconds> each. The parity check runs first
# and stops the run when it fails. The build, the corpus and the artifacts stay on Docker volumes
# (`pigeon-target-fuzz`, `pigeon-fuzz-out`), never in the repository; the repository is mounted read
# only. The profile folder of the create chain is the container's own tmpfs (/dev/shm). A new output
# volume takes the mode of the image's /fuzz-out (1777); one the run user cannot write is refused first,
# with its fix.
#
# Runs in parallel: `FUZZ_RUN_NAME` names the container (default `pigeon-fuzz-run`), so several runs of
# distinct targets can share the image, the target volume (cargo's own lock serializes their builds) and
# the output volume (each run empties and fills only the folders of its own targets). Each run is one
# heavy slot (docs/security/fuzzing.md, "Running").
#
# Exit codes: 0 every target passed, 1 a check or a target failed, 2 usage.

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
# shellcheck source=tools/dev/fuzz/checks.sh
source "$here/checks.sh"

usage() {
    echo "usage: run.sh <seconds> <target>...   (targets: ${FUZZ_TARGETS[*]})" >&2
    exit 2
}

check_arguments() {
    [[ $# -ge 2 ]] || usage
    fuzz_check_seconds "$1" || usage
    shift
    local target
    for target in "$@"; do
        fuzz_check_target "$target" || usage
    done
}

# Inside the container: a snapshot of the read-only repository first, then the parity check on that
# snapshot, then each target built from it (cargo-fuzz always creates `<fuzz dir>/artifacts/<target>`;
# the snapshot keeps that folder out of the repository). The repository is shared with other writers,
# so everything checked and built is the snapshot, never the live tree (snapshot what
# you compare). The lock the parity check read is kept apart, byte for byte, and every build is
# compared with it. The tar excludes (top-level target and .git, every node_modules) are a subset of
# the folders the panic-abort search skips, so the snapshot holds every manifest that search reads.
inside() {
    local seconds=$1 target failed=0 work=/tmp/fuzz-work checked=/tmp/fuzz-checked.lock
    shift
    # First, before any cost: the output volume must be writable by the run user.
    fuzz_check_output_folder /fuzz-out || return 1
    mkdir -p "$work"
    tar -C /w --exclude=./target --exclude=node_modules --exclude=./.git -cf - . | tar -C "$work" -xf -
    fuzz_parity "$work"
    cp "$work/fuzz/Cargo.lock" "$checked"
    for target in "$@"; do
        echo "== fuzz-run: $target for ${seconds}s =="
        fuzz_run_target "$target" "$seconds" /fuzz-out "$work/fuzz" || failed=1
        fuzz_same_lock "$checked" "$work/fuzz/Cargo.lock" || failed=1
    done
    return "$failed"
}

host() {
    check_arguments "$@"
    [[ ! -f /.dockerenv ]] || { echo "fuzz-run: run this on the host, not inside ./dev" >&2; exit 2; }
    command -v docker >/dev/null || { echo "fuzz-run: docker not found" >&2; exit 2; }
    local base hash tag digest present user_id group_id out_volume=${FUZZ_VOL_OUT:-pigeon-fuzz-out}
    # One digest tool, chosen before the pipe: a fallback inside the pipe would read stdin twice.
    if command -v shasum >/dev/null; then
        digest=(shasum -a 256)
    elif command -v sha256sum >/dev/null; then
        digest=(sha256sum)
    else
        echo "fuzz-run: neither shasum nor sha256sum found" >&2
        exit 2
    fi
    # The base image, built only when absent, without a container that would create the target volume
    # empty in a card worktree.
    base=$(fuzz_warm_base_image "$root/dev")
    hash=$(cat "$here/Dockerfile" <(printf '%s' "$base") | "${digest[@]}" | cut -c1-12)
    tag="pigeon-fuzz:$hash"
    # `image ls -q` prints the id of a present image and nothing for an absent one. The ids are taken
    # on a line of their own, so a daemon error reaches stderr and stops the run (set -e), never read
    # as "absent" (errexit does not fire for a substitution inside `[[ ]]`).
    present=$(docker image ls -q "$tag")
    if [[ -z $present ]]; then
        echo "fuzz-run: building $tag" >&2
        docker build -t "$tag" --build-arg "BASE=$base" "$here" >&2
    fi
    # Taken on their own lines for the same reason: a failing `id` stops the run.
    user_id=$(id -u)
    group_id=$(id -g)
    docker run --rm --name "${FUZZ_RUN_NAME:-pigeon-fuzz-run}" --security-opt no-new-privileges \
        --shm-size=256m \
        -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" -e CARGO_TARGET_DIR=/target \
        -e DEV_UID="$user_id" -e DEV_GID="$group_id" -e FUZZ_OUT_VOLUME="$out_volume" \
        -v "$root":/w:ro \
        -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
        -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
        -v "${FUZZ_VOL_TARGET:-pigeon-target-fuzz}":/target \
        -v "$out_volume":/fuzz-out \
        -w /w "$tag" bash tools/dev/fuzz/run.sh --inside "$@"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    if [[ ${1-} == --inside ]]; then
        shift
        check_arguments "$@"
        inside "$@"
    else
        host "$@"
    fi
fi
