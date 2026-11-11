#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Rebuilds the warm build volume `pigeon-target` from empty (card PS-1067).
#
# Why: `pigeon-target` is cloned for every card (`docs/dev.md`, "Warm volume"). Cargo never
# removes the artifacts of an older build, so the volume only grows: after a few milestones
# 30 percent of it was stale (measured on PS-1067: 17.9 GB, of which about 6 GB were not
# produced by a build of the current tree). A clone of a clean volume is 13 GB, and two code
# cards then fit beside the warm volume and the free-disk guard.
#
# What it does, in this order, and stops at the first failure:
#   1. refuses while any container of the studio runs (a container named `pigeon-*` or one that
#      mounts a volume named `pigeon-*`, which every `./dev` container does), so no build reads
#      the volume while it is replaced; containers of other projects are not looked at;
#   2. refuses when the free Docker disk is below what the rebuild needs;
#   3. builds the card tier of `pigeon-sdk` and `pigeon-node` into the new, empty volume
#      `pigeon-target-next` with `./dev` (the measured clean content: debug, tests/trybuild,
#      keylint-ws, release; sccache makes the dependencies cheap, the run takes 20 to 30 min);
#   3b. sweeps the new volume of the output of the workspace and of orphans (PS-1169), in one
#      `./dev` container on `pigeon-target-next` that sources `tools/dev/ci-crate.sh`: the
#      existing review sweep (`cargo clean -p` of every workspace package, the fingerprint
#      sweep over debug, release, tests/trybuild and keylint-ws, its post-check; reused, not
#      copied) and then the orphan predicate below, which is NEW code. A cloned volume never
#      reuses workspace output (review deletes it first, a fresh worktree has new mtimes), so
#      it is dead weight in every clone (docs/dev.md, "Warm volume");
#   4. checks again that no container runs, then empties `pigeon-target` and copies the new
#      volume into it in one container (the copy takes about 30 s: `pigeon-target` is half
#      filled in that window, which is why step 4 repeats the check) and removes
#      `pigeon-target-next`.
# A signal (INT or TERM) during the wipe or the copy prints one line saying that `pigeon-target`
# is incomplete and how to resume, and exits non-zero. After the build succeeds a completion
# marker is written into `pigeon-target-next`; `--swap-only` refuses a volume without it.
# The marker is written only after the build and step 3b, with their post-checks, exited 0. A
# failed build or sweep removes `pigeon-target-next` and leaves `pigeon-target` as it was. A refusal or
# failure after the build keeps `pigeon-target-next`; `--swap-only` repeats step 4 from it when
# the marker is there.
#
# The orphan predicate (warm_target_orphans) is a postcondition of this script, like the
# fingerprint post-check, not a guard: it deletes only regular, executable files of
# `<target>/debug/deps` named `<name>-<16 lowercase hex>` (no dot) whose hash has no
# `<target>/debug/.fingerprint/*-<hash>` folder, and the `.d` beside each, never through a link.
#
# Only these two volumes and the container `pigeon-warm-target-swap` are created or removed.
#
# Use:   bash tools/dev/warm-target.sh [--status | --plan | --swap-only]
#        (no argument)  the rebuild above, run from the repository root of this script
#        --status       prints the size of pigeon-target and whether a rebuild is due (> 16 GB)
#        --plan         prints the steps, runs nothing
#        --swap-only    step 4 alone, from a pigeon-target-next that holds the completion marker
# Env:   DEV_MIN_FREE_GB     the free-disk guard (default 10); this script never lowers it
#        WARM_TARGET_BUILD_GB  size reserved for the new volume (default 16)
# Exit codes: 0 done, 1 refused or failed, 2 usage error.
# Self-test, docker-free: `bash tools/dev/warm-target-selftest.sh` (also run by
# `tools/dev/disk-guard-selftest.sh`, which `just ci-selftest` runs).

warm_target_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/disk-guard.sh
source "$warm_target_here/disk-guard.sh"
# The review sweep that step 3b reuses (cc_review_inputs, cc_review_clean). Sourcing it only
# defines functions; its main runs only when the file is executed.
# shellcheck source=tools/dev/ci-crate.sh
source "$warm_target_here/ci-crate.sh"

# The volumes this script may touch, and nothing else.
WARM_TARGET_VOLUME=pigeon-target
WARM_TARGET_NEXT=pigeon-target-next
WARM_TARGET_SWAP_CONTAINER=pigeon-warm-target-swap
# A warm volume above this many GB (decimal, as `docker system df`) is due for a rebuild
# (producer step in .studio/guides/docker-resources.md). The swept size (step 3b) holds only until
# the first `./dev` run in the main tree, whose default volume is `pigeon-target`: that run
# rebuilds the workspace output into it, so this threshold stays above the regrown size.
WARM_TARGET_DUE_GB=16
# The reserve covers the PEAK of the build, which is the volume before step 3b sweeps it: 13.3 GB
# measured (PS-1067, PS-1169). Lowering it to the swept size would let the build push the free
# disk under the free-disk guard. The rebuild also needs the guard on top.
WARM_TARGET_DEFAULT_BUILD_GB=16
# A new volume smaller than this is not a warm volume (an empty or aborted build): refuse to
# replace the old one with it.
WARM_TARGET_MIN_COMPLETE_GIB=4
# Written into `pigeon-target-next` by a container after the build succeeded; `--swap-only`
# replaces the warm volume only from a new volume that holds it.
WARM_TARGET_MARKER=.warm-target-complete
# The packages whose card tier fills the volume; the closure covers sdk, node, cli and what
# depends on them.
WARM_TARGET_PACKAGES=(pigeon-sdk pigeon-node)

warm_target_say() { echo "warm-target: $*" >&2; }

# warm_target_dev <args...>: `./dev` of the tree this script belongs to. A function so the
# self-test can replace it.
warm_target_dev() {
    (cd "$warm_target_here/../.." && ./dev "$@")
}

# warm_target_image: the dev image tag of this tree (no docker call, `./dev @image` prints it).
warm_target_image() {
    warm_target_dev @image
}

# warm_target_gb <kib>: GB (decimal) with one decimal, as `docker system df` prints sizes.
warm_target_gb() {
    awk -v kib="$1" 'BEGIN { printf "%.1f", kib * 1024 / 1e9 }'
}

# warm_target_busy_containers: prints one line per running container that belongs to the studio
# (name `pigeon-*`, or a mounted volume named `pigeon-*`). Returns 2 when docker fails: an
# unreadable container list must never read as "nothing runs".
warm_target_busy_containers() {
    local ids id info word
    ids=$(docker ps -q) || { warm_target_say "docker ps failed"; return 2; }
    for id in $ids; do
        info=$(docker inspect -f '{{.Name}} {{range .Mounts}}{{.Name}} {{end}}' "$id") \
            || { warm_target_say "docker inspect $id failed"; return 2; }
        for word in $info; do
            case "$word" in
                /pigeon-* | pigeon-*) echo "$info"; break ;;
            esac
        done
    done
}

# warm_target_refuse_when_busy <step>: returns 1 (message) when a studio container runs.
warm_target_refuse_when_busy() {
    local busy
    busy=$(warm_target_busy_containers) || return 2
    if [ -n "$busy" ]; then
        warm_target_say "refused before $1: a studio container is running, so the volume would be read while it is rebuilt:"
        printf '%s\n' "$busy" >&2
        warm_target_say "wait for it to end (docker ps), then run this script again"
        return 1
    fi
}

# warm_target_kib <volume>: size of a volume in KiB. A failing docker stops the script.
warm_target_kib() {
    local image output
    image=$(warm_target_image) || return 1
    output=$(docker run --rm --security-opt no-new-privileges --entrypoint du -v "$1":/t:ro "$image" -sk /t) \
        || { warm_target_say "could not measure $1"; return 1; }
    printf '%s\n' "${output%%[[:space:]]*}"
}

# warm_target_free_kib: free KiB of the Docker disk.
warm_target_free_kib() {
    local image output
    image=$(warm_target_image) || return 1
    output=$(disk_guard_measure "$image" "$WARM_TARGET_VOLUME") \
        || { warm_target_say "could not run df in the dev image"; return 1; }
    printf '%s\n' "$output" | disk_guard_free_kib
}

# warm_target_min_free_gib: the free-disk guard threshold (DEV_MIN_FREE_GB, never lowered here).
warm_target_min_free_gib() {
    local minimum=${DEV_MIN_FREE_GB-$DISK_GUARD_DEFAULT_MIN_FREE_GB}
    case "$minimum" in
        '' | *[!0-9]*) warm_target_say "DEV_MIN_FREE_GB must be a whole number, got '$minimum'"; return 2 ;;
    esac
    printf '%s\n' "$minimum"
}

# warm_target_check_room <free-kib> <needed-kib> <what>: returns 1 (message) when the free disk is
# smaller than needed plus the free-disk guard.
warm_target_check_room() {
    local free_kib=$1 needed_kib=$2 what=$3 minimum guard_kib
    minimum=$(warm_target_min_free_gib) || return 2
    guard_kib=$((minimum * 1024 * 1024))
    if [ "$free_kib" -lt $((needed_kib + guard_kib)) ]; then
        warm_target_say "refused: $what needs $(warm_target_gb "$needed_kib") GB plus the $minimum GiB guard, only $(warm_target_gb "$free_kib") GB are free"
        warm_target_say "free space first (docs/dev.md, \"Warm volume\"); DEV_MIN_FREE_GB is not lowered"
        return 1
    fi
}

# warm_target_build_kib: the reserve for the new volume, in KiB.
warm_target_build_kib() {
    local build_gb=${WARM_TARGET_BUILD_GB-$WARM_TARGET_DEFAULT_BUILD_GB}
    case "$build_gb" in
        '' | *[!0-9]* | 0*) warm_target_say "WARM_TARGET_BUILD_GB must be a whole number above 0, got '$build_gb'"; return 2 ;;
    esac
    printf '%s\n' $((build_gb * 1000 * 1000 * 1000 / 1024))
}

# warm_target_volume_exists <volume>
warm_target_volume_exists() {
    docker volume inspect "$1" >/dev/null 2>&1
}

# warm_target_build: the card tier of the packages, in the new volume (a long run: its output is
# the output of this script).
warm_target_build() {
    DEV_VOL_TARGET=$WARM_TARGET_NEXT DEV_WASM=1 warm_target_dev just ci-crate "${WARM_TARGET_PACKAGES[@]}"
}

# warm_target_discard_next: removes the failed new volume; the warm volume was never touched.
warm_target_discard_next() {
    docker volume rm "$WARM_TARGET_NEXT" >/dev/null || warm_target_say "could not remove $WARM_TARGET_NEXT: docker volume rm $WARM_TARGET_NEXT"
}

# warm_target_orphans <sweep|check> <target directory>: the orphan predicate of step 3b. An orphan
# is a regular, executable file of <target>/debug/deps named `<name>-<16 lowercase hex>` (a name of
# letters, digits and underscores: cargo writes the crate name with underscores)
# whose hash has no `.fingerprint/*-<hash>` folder under <target>/debug: a test or build-script
# binary that no build owns any more. `sweep` removes the orphans and the matching `<file>.d`;
# `check` fails (exit 1, names printed) when one is left. Libraries (`.so`, `.rlib`, `.rmeta`),
# files with a dot, files of other folders and links are never touched. It refuses (exit 1,
# nothing removed) when debug, deps or .fingerprint is a link or missing, and when no
# fingerprint exists at all: an empty set would make every executable an orphan.
warm_target_orphans() {
    python3 -I - "$@" <<'PY'
import os
import re
import stat
import sys

if len(sys.argv) != 3 or sys.argv[1] not in ("sweep", "check") or not os.path.isabs(sys.argv[2]):
    sys.exit("warm-target: orphans: bad arguments")
mode, debug = sys.argv[1], os.path.join(sys.argv[2], "debug")
deps, fingerprints = os.path.join(debug, "deps"), os.path.join(debug, ".fingerprint")
for folder in (debug, deps, fingerprints):
    if os.path.islink(folder) or not os.path.isdir(folder):
        sys.exit("warm-target: orphans: %s is not a real folder" % folder)
live = {name[-16:] for name in os.listdir(fingerprints) if re.search(r"-[0-9a-f]{16}$", name)}
if not live:
    sys.exit("warm-target: orphans: no fingerprint under %s, refusing to call every executable an orphan" % fingerprints)
candidate = re.compile(r"[A-Za-z0-9_]+-[0-9a-f]{16}")
orphans = []
for name in sorted(os.listdir(deps)):
    if candidate.fullmatch(name) and name[-16:] not in live:
        mode_bits = os.lstat(os.path.join(deps, name)).st_mode
        if stat.S_ISREG(mode_bits) and mode_bits & 0o111:
            orphans.append(name)
if mode == "check":
    for name in orphans:
        sys.stderr.write("warm-target: an orphan survived the sweep: %s\n" % os.path.join(deps, name))
    if orphans:
        sys.exit(1)
removed = 0
try:
    for name in orphans:
        path = os.path.join(deps, name)
        removed += os.lstat(path).st_size
        os.remove(path)
        sibling = path + ".d"
        if os.path.lexists(sibling) and stat.S_ISREG(os.lstat(sibling).st_mode):
            os.remove(sibling)
except OSError as error:
    sys.exit("warm-target: orphans: %s" % error)
print("warm-target: orphans: %s: %d orphan executables, %d bytes" % (mode, len(orphans), removed))
PY
}

# warm_target_sweep_inside: step 3b, run INSIDE the ./dev container (warm_target_sweep). The
# review sweep of ci-crate.sh on the metadata of this tree (`cargo metadata --locked`), then the
# orphan predicate and its post-check, on the target directory the metadata names. Stops at the
# first failure: a volume that is half swept is never marked complete.
warm_target_sweep_inside() {
    local metadata inputs target name
    local -a names=()
    metadata=$(mktemp) || return 1
    if ! cargo metadata --format-version 1 --locked --all-features >"$metadata"; then
        rm -f "$metadata"; warm_target_say "cargo metadata failed"; return 1
    fi
    inputs=$(cc_review_inputs "$metadata") || { rm -f "$metadata"; return 1; }
    rm -f "$metadata"
    target=${inputs%%$'\n'*}
    while IFS= read -r name; do
        if [[ -n $name ]]; then names+=("$name"); fi
    done < <(printf '%s\n' "${inputs#*$'\n'}")
    if [[ ${#names[@]} -eq 0 ]]; then warm_target_say "no package to clean"; return 1; fi
    cc_review_clean "$target" "${names[@]}" || return 1
    warm_target_orphans sweep "$target" || return 1
    warm_target_orphans check "$target"
}

# warm_target_sweep: step 3b from the host. The volume is named here and nowhere else: the
# default volume of `./dev` in the main tree is the warm `pigeon-target`, which must not be swept.
# The command has no `cargo` or `just` word, so the free-disk guard of `./dev` (which a sweep
# only helps) does not refuse it.
warm_target_sweep() {
    # shellcheck disable=SC2016 # the container's shell expands nothing here, it runs these names
    DEV_VOL_TARGET=$WARM_TARGET_NEXT warm_target_dev bash -c \
        'set -euo pipefail; source tools/dev/warm-target.sh; warm_target_sweep_inside'
}

# warm_target_mark_complete: writes the completion marker into the new volume, in a container of
# the dev image the build ran in. Only a volume with it counts as a finished build.
warm_target_mark_complete() {
    local image
    image=$(warm_target_image) || return 1
    docker run --rm --security-opt no-new-privileges -v "$WARM_TARGET_NEXT":/t --entrypoint sh "$image" \
        -c "touch /t/$WARM_TARGET_MARKER"
}

# warm_target_swap_interrupted: the INT and TERM trap of step 4. One line, then a non-zero exit:
# the volume may hold only half of the copy and must not be read as a warm volume.
# shellcheck disable=SC2329 # reached only from the INT/TERM trap
warm_target_swap_interrupted() {
    warm_target_say "$WARM_TARGET_VOLUME is incomplete: the wipe or copy was interrupted; run tools/dev/warm-target.sh --swap-only"
    exit 1
}

# warm_target_next_has_marker: 0 when the new volume holds the completion marker of a build that
# finished. Any failure reading it counts as "no marker": the volume is never trusted.
warm_target_next_has_marker() {
    local image
    image=$(warm_target_image) || return 1
    docker run --rm --security-opt no-new-privileges --entrypoint test \
        -v "$WARM_TARGET_NEXT":/t:ro "$image" -f "/t/$WARM_TARGET_MARKER"
}

# warm_target_swap: empties pigeon-target and copies pigeon-target-next into it, in one
# container that sees both volumes.
warm_target_swap() {
    local image
    image=$(warm_target_image) || return 1
    docker run --rm --name "$WARM_TARGET_SWAP_CONTAINER" --security-opt no-new-privileges \
        -v "$WARM_TARGET_NEXT":/a:ro -v "$WARM_TARGET_VOLUME":/b --entrypoint sh "$image" \
        -c "find /b -mindepth 1 -delete && cp -a /a/. /b/ && chown -R $(id -u):$(id -g) /b"
}

# warm_target_next_complete: the new volume holds a build (a debug/deps folder and at least
# WARM_TARGET_MIN_COMPLETE_GIB). Prints its size in KiB.
warm_target_next_complete() {
    local image kib
    image=$(warm_target_image) || return 1
    docker run --rm --security-opt no-new-privileges --entrypoint test -v "$WARM_TARGET_NEXT":/t:ro "$image" -d /t/debug/deps \
        || { warm_target_say "refused: $WARM_TARGET_NEXT has no debug/deps folder, it is not a finished build"; return 1; }
    kib=$(warm_target_kib "$WARM_TARGET_NEXT") || return 1
    if [ "$kib" -lt $((WARM_TARGET_MIN_COMPLETE_GIB * 1024 * 1024)) ]; then
        warm_target_say "refused: $WARM_TARGET_NEXT is only $(warm_target_gb "$kib") GB, under $WARM_TARGET_MIN_COMPLETE_GIB GiB"
        return 1
    fi
    printf '%s\n' "$kib"
}

# warm_target_replace: step 4. Needs pigeon-target-next to exist and to hold the marker.
warm_target_replace() {
    local next_kib old_kib free_kib after_kib
    warm_target_volume_exists "$WARM_TARGET_NEXT" || { warm_target_say "refused: no $WARM_TARGET_NEXT to copy from"; return 1; }
    if ! warm_target_next_has_marker; then
        warm_target_say "refused: $WARM_TARGET_NEXT has no $WARM_TARGET_MARKER, so its build did not finish; rerun without --swap-only to build it again"
        return 1
    fi
    next_kib=$(warm_target_next_complete) || return 1
    warm_target_refuse_when_busy "the replacement of $WARM_TARGET_VOLUME" \
        || { warm_target_say "$WARM_TARGET_NEXT is kept; run this script with --swap-only when nothing runs"; return 1; }
    old_kib=$(warm_target_kib "$WARM_TARGET_VOLUME") || return 1
    free_kib=$(warm_target_free_kib) || return 1
    # The old contents are deleted first, so the copy needs the new size minus what the delete frees.
    after_kib=$((free_kib + old_kib))
    warm_target_check_room "$after_kib" "$next_kib" "the copy into $WARM_TARGET_VOLUME" || return 1
    warm_target_say "$WARM_TARGET_VOLUME: $(warm_target_gb "$old_kib") GB before, replacing it with $(warm_target_gb "$next_kib") GB from $WARM_TARGET_NEXT"
    trap 'warm_target_swap_interrupted' INT TERM
    if ! warm_target_swap; then
        trap - INT TERM
        warm_target_say "FAILED: the copy stopped half way; $WARM_TARGET_VOLUME is incomplete, $WARM_TARGET_NEXT is kept: run this script with --swap-only"
        return 1
    fi
    trap - INT TERM
    docker volume rm "$WARM_TARGET_NEXT" >/dev/null || { warm_target_say "could not remove $WARM_TARGET_NEXT"; return 1; }
    warm_target_say "$WARM_TARGET_VOLUME: $(warm_target_gb "$(warm_target_kib "$WARM_TARGET_VOLUME")") GB after; $WARM_TARGET_NEXT removed"
}

# warm_target_rebuild: steps 1 to 4 (3b included).
warm_target_rebuild() {
    local free_kib reserve_kib
    warm_target_refuse_when_busy "the rebuild" || return 1
    if warm_target_volume_exists "$WARM_TARGET_NEXT"; then
        warm_target_say "refused: $WARM_TARGET_NEXT exists (a rebuild that did not finish); only a volume with $WARM_TARGET_MARKER may be swapped: if the build did not finish, remove it (docker volume rm $WARM_TARGET_NEXT) and rerun without --swap-only"
        return 1
    fi
    free_kib=$(warm_target_free_kib) || return 1
    reserve_kib=$(warm_target_build_kib) || return 1
    warm_target_check_room "$free_kib" "$reserve_kib" "the rebuild" || return 1
    docker volume create "$WARM_TARGET_NEXT" >/dev/null || { warm_target_say "could not create $WARM_TARGET_NEXT"; return 1; }
    if ! warm_target_build; then
        warm_target_say "FAILED: the build into $WARM_TARGET_NEXT; $WARM_TARGET_VOLUME is untouched, $WARM_TARGET_NEXT removed"
        warm_target_discard_next
        return 1
    fi
    if ! warm_target_sweep; then
        warm_target_say "FAILED: the sweep of $WARM_TARGET_NEXT (step 3b); $WARM_TARGET_VOLUME is untouched, $WARM_TARGET_NEXT removed"
        warm_target_discard_next
        return 1
    fi
    if ! warm_target_mark_complete; then
        warm_target_say "FAILED: could not write $WARM_TARGET_MARKER into $WARM_TARGET_NEXT; $WARM_TARGET_VOLUME is untouched, $WARM_TARGET_NEXT removed"
        warm_target_discard_next
        return 1
    fi
    warm_target_replace
}

# warm_target_status: prints the size and whether a rebuild is due.
warm_target_status() {
    local kib
    kib=$(warm_target_kib "$WARM_TARGET_VOLUME") || return 1
    echo "$WARM_TARGET_VOLUME: $(warm_target_gb "$kib") GB"
    if [ $((kib * 1024)) -gt $((WARM_TARGET_DUE_GB * 1000 * 1000 * 1000)) ]; then
        echo "rebuild due: over $WARM_TARGET_DUE_GB GB (bash tools/dev/warm-target.sh)"
    else
        echo "rebuild not due: under $WARM_TARGET_DUE_GB GB"
    fi
}

warm_target_plan() {
    cat <<EOF
1. refuse while a container named pigeon-* or mounting a pigeon-* volume runs
2. refuse when the free Docker disk is below ${WARM_TARGET_BUILD_GB-$WARM_TARGET_DEFAULT_BUILD_GB} GB plus the DEV_MIN_FREE_GB guard
3. docker volume create $WARM_TARGET_NEXT; DEV_VOL_TARGET=$WARM_TARGET_NEXT DEV_WASM=1 ./dev just ci-crate ${WARM_TARGET_PACKAGES[*]}
3b. in the same volume, in a ./dev container: the review sweep of ci-crate.sh (cargo clean -p of every workspace package, fingerprint sweep and post-check), then the orphan sweep of debug/deps and its post-check; only then the completion marker is written
4. check again that nothing runs; require the completion marker in $WARM_TARGET_NEXT; empty $WARM_TARGET_VOLUME, copy $WARM_TARGET_NEXT into it, remove $WARM_TARGET_NEXT
EOF
}

warm_target_usage() {
    echo "usage: bash tools/dev/warm-target.sh [--status | --plan | --swap-only]" >&2
}

warm_target_main() {
    if [ "$#" -gt 1 ]; then warm_target_usage; return 2; fi
    case "${1-}" in
        '') warm_target_rebuild ;;
        --status) warm_target_status ;;
        --plan) warm_target_plan ;;
        --swap-only) warm_target_replace ;;
        *) warm_target_usage; return 2 ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    set -euo pipefail
    command -v docker >/dev/null 2>&1 || { echo "warm-target: docker not found in PATH" >&2; exit 1; }
    warm_target_main "$@"
fi
