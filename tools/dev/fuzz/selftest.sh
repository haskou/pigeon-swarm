#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of tools/dev/fuzz/checks.sh (docs/security/fuzzing.md, "Controls"), docker-free: the real
# checks against the real lockfiles, then against planted copies and a fake cargo, each of which must
# fail. Run by `just ci-selftest`; inside ./dev the live feature half of the parity check runs too. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
#
# `FUZZ_CHECKS` names another checks file (the red control: a copy whose checks pass everything must
# make this self-test fail). Nothing here hides a command's stderr.
#

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
# shellcheck source=tools/dev/fuzz/checks.sh
source "${FUZZ_CHECKS:-$here/checks.sh}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

pass() { echo "ok    $1"; }
fail() {
    echo "FAIL  $1" >&2
    failures=$((failures + 1))
}
# expect_pass <case> <command...>
expect_pass() {
    local name=$1
    shift
    if "$@" >"$work/out" 2>&1; then pass "$name"; else
        fail "$name (it failed: $(tr '\n' ' ' <"$work/out"))"
    fi
}
# expect_fail <case> <command...>
expect_fail() {
    local name=$1
    shift
    if "$@" >"$work/out" 2>&1; then fail "$name (it passed)"; else pass "$name"; fi
}

# Writes a copy of the fuzz lock with `$2` ("version", "checksum" or "remove") applied to every block
# of the package named `$1` (a lock may hold two versions of one name); prints its path.
planted_lock() {
    python3 -I - "$root/fuzz/Cargo.lock" "$work/planted.lock" "$1" "$2" <<'PY'
import re, sys
source, target, name, change = sys.argv[1:]
text = open(source, encoding="utf-8").read()
blocks = text.split("\n[[package]]\n")
hit = False
for index, block in enumerate(blocks):
    if re.search(rf'^name = "{re.escape(name)}"$', block, re.M):
        hit = True
        if change == "version":
            blocks[index] = re.sub(r'^version = "([^"]*)"$', r'version = "\g<1>9"', block, count=1, flags=re.M)
        elif change == "checksum":
            blocks[index] = re.sub(r'^checksum = "([0-9a-f])', lambda m: 'checksum = "' + ("1" if m.group(1) != "1" else "2"), block, count=1, flags=re.M)
        else:
            blocks[index] = None
if not hit:
    sys.exit(f"planted_lock: {name} is not in the fuzz lock")
open(target, "w", encoding="utf-8").write("\n[[package]]\n".join(b for b in blocks if b is not None))
PY
    echo "$work/planted.lock"
}

# 25
expect_pass "25 parity_passes_on_equal_locks" fuzz_parity_locks "$root/Cargo.lock" "$root/fuzz/Cargo.lock"

# 26, 27, 28
# A package of the zbus closure, a package only the decoder crates reach, and a product crate.
for package in zbus zruntime winnow zcheapstr rustix prost libsignal-protocol pigeon-store; do
    planted=$(planted_lock "$package" version)
    expect_fail "26 parity_fails_on_another_version_of_any_closure_package ($package)" \
        fuzz_parity_locks "$root/Cargo.lock" "$planted"
done
planted=$(planted_lock zcheapstr checksum)
expect_fail "27 parity_fails_on_another_checksum" fuzz_parity_locks "$root/Cargo.lock" "$planted"
planted=$(planted_lock winnow remove)
expect_fail "28 parity_fails_on_a_package_missing_from_the_fuzz_lock" fuzz_parity_locks "$root/Cargo.lock" "$planted"

# 29
: >"$work/empty.lock"
printf 'version = 4\n[[package]\nname = "zbus"\n' >"$work/malformed.lock"
expect_fail "29 parity_fails_on_an_empty_lock" fuzz_parity_locks "$root/Cargo.lock" "$work/empty.lock"
expect_fail "29 parity_fails_on_a_malformed_lock" fuzz_parity_locks "$root/Cargo.lock" "$work/malformed.lock"

# 30, 52, 63 to 67: fake cargo metadata. The product side resolves zbus, pigeon-platform, serde_json, a
# package resolved by both alike, and every listed product-only pair of FUZZ_PRODUCT_ONLY_FEATURES; the
# fuzz side the same without the listed features and with the platform pair `tokio-timer`.
# `metadata <file> <side> [<change>...]` applies each change `<package>=<features as JSON list>` (that
# package's features), `<package>+<feature>` (one feature more), `<package>-<feature>` (one less) or
# `twice:<package>` (a second entry).
metadata() {
    python3 -I - "$@" "${FUZZ_PRODUCT_ONLY_FEATURES[*]}" <<'PY'
import json, sys
target, side, *changes, listed = sys.argv[1:]
source = "registry+https://github.com/rust-lang/crates.io-index"
packages = {"zbus": ["async-io", "default-rt"], "pigeon-platform": [], "serde_json": ["std"],
            "itoa": ["default"]}
ids = {"zbus": f"{source}#zbus@6.2.1", "pigeon-platform": "path+file:///w/crates/platform#pigeon-platform@0.0.0"}
for pair in listed.split():
    name, _, feature = pair.partition(":")
    packages.setdefault(name, [])
    if side == "root":
        packages[name].append(feature)
packages["pigeon-platform"] = ["test-support"] if side == "root" else ["tokio-timer"]
twice = []
for change in changes:
    if change.startswith("twice:"):
        twice.append(change[len("twice:"):])
    elif "=" in change:
        name, _, features = change.partition("=")
        packages[name] = json.loads(features)
    elif "+" in change:
        name, _, feature = change.partition("+")
        packages.setdefault(name, []).append(feature)
    else:
        name, _, feature = change.partition("-")
        packages[name].remove(feature)
nodes = [{"id": ids.get(name, f"{source}#{name}@1.0.0"), "features": features}
         for name, features in packages.items()]
nodes += [{"id": f"git+https://example.org/{name}#{name}@1.0.0", "features": packages[name]} for name in twice]
json.dump({"resolve": {"nodes": nodes}}, open(target, "w", encoding="utf-8"))
PY
}
metadata "$work/root.json" root
metadata "$work/fuzz.json" fuzz
expect_pass "30 parity_passes_on_equal_resolved_features_and_the_listed_product_only_pairs" \
    fuzz_parity_features "$work/root.json" "$work/fuzz.json"
metadata "$work/other.json" fuzz zbus+tracing
expect_fail "30 parity_fails_on_other_resolved_zbus_features" fuzz_parity_features "$work/root.json" "$work/other.json"
metadata "$work/featured.json" fuzz 'pigeon-platform=["test-support"]'
expect_fail "52 parity_fails_when_the_fuzz_build_enables_a_platform_feature" \
    fuzz_parity_features "$work/root.json" "$work/featured.json"
metadata "$work/store.json" fuzz 'pigeon-store=["test-support"]'
expect_fail "63 parity_fails_when_the_fuzz_build_enables_a_feature_of_any_product_crate" \
    fuzz_parity_features "$work/root.json" "$work/store.json"
metadata "$work/pair.json" fuzz 'pigeon-store=["tokio-timer"]'
expect_fail "63 parity_fails_when_the_fuzz_build_enables_the_platform_pair_on_another_crate" \
    fuzz_parity_features "$work/root.json" "$work/pair.json"
metadata "$work/fuzz-only.json" fuzz serde_json+arbitrary_precision
expect_fail "64 parity_fails_on_a_feature_only_the_fuzz_build_resolves" \
    fuzz_parity_features "$work/root.json" "$work/fuzz-only.json"
metadata "$work/product-only.json" root serde_json+unbounded_depth
expect_fail "65 parity_fails_on_a_product_only_feature_that_is_not_listed" \
    fuzz_parity_features "$work/product-only.json" "$work/fuzz.json"
metadata "$work/stale.json" root rusqlite-wal
expect_fail "66 parity_fails_on_a_listed_product_only_pair_that_no_longer_differs" \
    fuzz_parity_features "$work/stale.json" "$work/fuzz.json"
metadata "$work/twice.json" fuzz twice:itoa
expect_fail "67 parity_fails_on_a_package_resolved_twice" fuzz_parity_features "$work/root.json" "$work/twice.json"

# 40
mkdir -p "$work/tree/a" "$work/tree/b/.cargo"
printf '[package]\nname = "a"\n' >"$work/tree/a/Cargo.toml"
expect_pass "40 no_panic_abort_passes_on_unwinding_manifests" fuzz_no_panic_abort "$work/tree"
printf '[profile.release]\npanic = "abort"\n' >"$work/tree/b/Cargo.toml"
expect_fail "40 parity_fails_on_a_panic_abort_profile" fuzz_no_panic_abort "$work/tree"
printf "[profile.release]\npanic = 'abort'\n" >"$work/tree/b/Cargo.toml"
expect_fail "40 parity_fails_on_a_single_quoted_panic_abort" fuzz_no_panic_abort "$work/tree"
rm "$work/tree/b/Cargo.toml"
expect_fail "40 a_failing_search_is_not_read_as_no_abort" fuzz_no_panic_abort "$work/no-such-folder"
printf '[build]\nrustflags = ["-Cpanic=abort"]\n' >"$work/tree/b/.cargo/config.toml"
expect_fail "40 parity_fails_on_a_panic_abort_flag_in_a_cargo_config" fuzz_no_panic_abort "$work/tree"
expect_pass "40 the_repository_sets_no_panic_abort" fuzz_no_panic_abort "$root"

# 53: the lock the fuzz build used must be the checked one.
cp "$root/fuzz/Cargo.lock" "$work/built.lock"
expect_pass "53 the_build_lock_equal_to_the_checked_one_passes" fuzz_same_lock "$root/fuzz/Cargo.lock" "$work/built.lock"
printf '\n' >>"$work/built.lock"
expect_fail "53 a_build_lock_other_than_the_checked_one_fails" fuzz_same_lock "$root/fuzz/Cargo.lock" "$work/built.lock"

# 35, 36
for seconds in "" 0 -1 1h 01; do
    expect_fail "35 seconds_must_be_a_positive_integer ('$seconds')" fuzz_check_seconds "$seconds"
done
expect_pass "35 thirty_seconds_are_accepted" fuzz_check_seconds 30
expect_fail "36 an_unknown_target_is_refused" fuzz_check_target zbus
for target in zbus_message secret_service_reply canary; do
    expect_pass "36 a_known_target_is_accepted ($target)" fuzz_check_target "$target"
done

# 31 to 34, 37, 38: a fake cargo that writes seeds, a log and an exit status as told.
mkdir -p "$work/bin"
cat >"$work/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$FAKE_ARGS"
index=0
while [[ $index -lt ${FAKE_SEEDS:-0} ]]; do
    index=$((index + 1))
    : >"$PIGEON_FUZZ_SEED_DIR/seed-$index"
done
echo "fake fuzzer stderr line" >&2
echo "#42	DONE   cov: 7 ft: 9 corp: 3/12b exec/s: 1"
[[ -n ${FAKE_NO_STATS-} ]] || echo "stat::number_of_executed_units: ${FAKE_UNITS:-0}"
exit "${FAKE_EXIT:-0}"
FAKE
chmod +x "$work/bin/cargo"
run_fake() { # <exit> <seeds> <units> [no stats]
    rm -rf "$work/out-run"
    FUZZ_CARGO=$work/bin/cargo FAKE_ARGS=$work/args FAKE_EXIT=$1 FAKE_SEEDS=$2 FAKE_UNITS=$3 \
        FAKE_NO_STATS=${4-} fuzz_run_target canary 5 "$work/out-run" "$root/fuzz"
}
expect_pass "31 a_clean_run_with_every_seed_executed_passes" run_fake 0 3 5
expect_fail "31 a_nonzero_fuzzer_exit_fails_the_run" run_fake 77 3 5
expect_fail "32 fewer_executed_units_than_seeds_fails_the_run" run_fake 0 3 2
expect_fail "33 a_log_without_stats_fails_the_run" run_fake 0 3 5 yes
expect_fail "34 an_empty_seed_directory_fails_the_run" run_fake 0 0 5
# The caller's output is kept in a file and read below (cases 37, 38), never dropped; the run itself
# was judged by case 31.
run_fake 0 3 5 >"$work/caller" 2>&1 || true
if grep -q -- '--sanitizer none' "$work/args" && grep -q -- '--debug-assertions' "$work/args"; then
    pass "37 the_run_passes_sanitizer_none_and_debug_assertions"
else
    fail "37 the_run_passes_sanitizer_none_and_debug_assertions ($(cat "$work/args"))"
fi
if grep -q 'fake fuzzer stderr line' "$work/caller"; then
    pass "38 fuzzer_stderr_reaches_the_caller"
else
    fail "38 fuzzer_stderr_reaches_the_caller"
fi

# 54: every run starts from an empty output folder, so a corpus file or an artifact of an earlier run
# never counts for this one.
plant_stale_run() {
    rm -rf "$work/out-run"
    mkdir -p "$work/out-run/canary/corpus" "$work/out-run/canary/artifacts"
    : >"$work/out-run/canary/corpus/seed-stale"
    : >"$work/out-run/canary/artifacts/crash-stale"
}
run_fake_on_stale() { # <seeds>
    plant_stale_run
    FUZZ_CARGO=$work/bin/cargo FAKE_ARGS=$work/args FAKE_EXIT=0 FAKE_SEEDS=$1 FAKE_UNITS=5 \
        fuzz_run_target canary 5 "$work/out-run" "$root/fuzz"
}
expect_fail "54 a_stale_seed_of_an_earlier_run_is_no_seed_of_this_one" run_fake_on_stale 0
expect_pass "54 a_run_over_a_stale_folder_passes_on_its_own_seeds" run_fake_on_stale 3
if [[ ! -e $work/out-run/canary/corpus/seed-stale && ! -e $work/out-run/canary/artifacts/crash-stale ]]; then
    pass "54 the_stale_corpus_and_artifacts_are_gone"
else
    fail "54 the_stale_corpus_and_artifacts_are_gone ($(find "$work/out-run" -type f | tr '\n' ' '))"
fi

# 61, 62: an output folder the run user cannot write (a fresh volume mounted where the image
# had no /fuzz-out: root-owned 0755) is refused with its fix, and a run whose output folder cannot be
# made stops before the fuzzer starts. A read-only mode plants it for any user but root, who writes
# through it: as root the plant proves nothing, so the case fails.
mkdir -p "$work/locked" "$work/writable"
chmod 0555 "$work/locked"
if [[ $(id -u) -eq 0 ]]; then
    fail "61 an_output_folder_the_run_user_cannot_write_is_refused (root writes through mode 0555: run as a user)"
else
    expect_fail "61 an_output_folder_the_run_user_cannot_write_is_refused" \
        fuzz_check_output_folder "$work/locked"
    if grep -q 'docker volume rm pigeon-fuzz-out' "$work/out"; then
        pass "61 the_refusal_names_the_fix"
    else
        fail "61 the_refusal_names_the_fix ($(tr '\n' ' ' <"$work/out"))"
    fi
    run_fake_on_locked() {
        rm -f "$work/args"
        FUZZ_CARGO=$work/bin/cargo FAKE_ARGS=$work/args FAKE_EXIT=0 FAKE_SEEDS=3 FAKE_UNITS=5 \
            fuzz_run_target canary 5 "$work/locked" "$root/fuzz"
    }
    expect_fail "62 a_run_whose_output_folder_cannot_be_made_fails" run_fake_on_locked
    if [[ ! -e $work/args ]]; then
        pass "62 the_fuzzer_does_not_start_without_its_output_folder"
    else
        fail "62 the_fuzzer_does_not_start_without_its_output_folder (it ran: $(cat "$work/args"))"
    fi
    # 62, the emptying half: a target folder of an earlier run inside a read-only output folder cannot
    # be removed, so the run stops there and the fuzzer never starts on a stale corpus.
    mkdir -p "$work/stale-locked/canary"
    : >"$work/stale-locked/canary/x"
    chmod 0555 "$work/stale-locked"
    run_fake_on_stale_locked() {
        rm -f "$work/args"
        FUZZ_CARGO=$work/bin/cargo FAKE_ARGS=$work/args FAKE_EXIT=0 FAKE_SEEDS=3 FAKE_UNITS=5 \
            fuzz_run_target canary 5 "$work/stale-locked" "$root/fuzz"
    }
    expect_fail "62 a_run_whose_earlier_output_cannot_be_removed_fails" run_fake_on_stale_locked
    if [[ ! -e $work/args ]]; then
        pass "62 the_fuzzer_does_not_start_when_the_earlier_output_stays"
    else
        fail "62 the_fuzzer_does_not_start_when_the_earlier_output_stays (it ran: $(cat "$work/args"))"
    fi
    # The trap removes the work folder: give the plant its write bit back first.
    chmod 0755 "$work/stale-locked"
fi
expect_fail "61 a_missing_output_folder_is_refused" fuzz_check_output_folder "$work/absent"
expect_pass "61 a_writable_output_folder_passes" fuzz_check_output_folder "$work/writable"
if [[ -z $(find "$work/writable" -mindepth 1 -print -quit) ]]; then
    pass "61 the_write_probe_leaves_nothing"
else
    fail "61 the_write_probe_leaves_nothing ($(find "$work/writable" -mindepth 1 | tr '\n' ' '))"
fi

# W1 to W5: the warm-up of the base image never starts a container, and a failing call in it
# stops the run. A fake dev and a fake docker, the docker first on PATH, record their argv; W1 has the
# image present, W2 absent. `FUZZ_WARM` names the file that defines the warm-up, as FUZZ_CHECKS names
# the checks file: W4 plants the old copy that kept `dev true`, and the same no-container check must
# refuse it for its own reason. W5 makes the daemon, then `dev @image`, fail through the fakes.
warm_source=${FUZZ_WARM:-${FUZZ_CHECKS:-$here/checks.sh}}
mkdir -p "$work/warm/bin"
cat >"$work/warm/bin/dev" <<'FAKE_DEV'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_DEV_LOG"
if [[ ${1-} == @image ]]; then
    if [[ ${FAKE_DEV_FAIL_IMAGE-} == 1 ]]; then
        echo "fake dev: @image failed" >&2
        exit 1
    fi
    echo "pigeon-dev:fake"
fi
exit 0
FAKE_DEV
cat >"$work/warm/bin/docker" <<'FAKE_DOCKER'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_DOCKER_LOG"
if [[ ${1-} == image && ${2-} == ls ]]; then
    if [[ ${FAKE_DOCKER_FAIL-} == 1 ]]; then
        echo "fake docker: cannot connect to the daemon" >&2
        exit 1
    fi
    if [[ ${FAKE_DOCKER_PRESENT-} == 1 ]]; then echo "sha256:fake"; fi
    exit 0
fi
echo "fake docker: unexpected call: $*" >&2
exit 1
FAKE_DOCKER
chmod +x "$work/warm/bin/dev" "$work/warm/bin/docker"

# warm_run <present> <name>: source the warm-up named by $warm_source, then run it with the fake dev and
# the fake docker first on PATH; their calls land in $work/warm/<name>.{dev,docker}, its stdout in
# $work/warm/<name>.out.
warm_run() {
    local present=$1 name=$2
    rm -f "$work/warm/$name.dev" "$work/warm/$name.docker" "$work/warm/$name.out"
    (
        export PATH=$work/warm/bin:$PATH
        export FAKE_DEV_LOG=$work/warm/$name.dev
        export FAKE_DOCKER_LOG=$work/warm/$name.docker
        export FAKE_DOCKER_PRESENT=$present
        # shellcheck source=/dev/null
        source "$warm_source" || exit 1
        fuzz_warm_base_image "$work/warm/bin/dev" >"$work/warm/$name.out"
    )
}

# warm_log_is <file> <expected line>...: exactly these calls were recorded.
warm_log_is() {
    local file=$1 actual expected
    shift
    if [[ ! -f $file ]]; then
        echo "no calls were recorded in $file" >&2
        return 1
    fi
    actual=$(cat "$file")
    expected=$(printf '%s\n' "$@")
    if [[ $actual != "$expected" ]]; then
        echo "the calls in $file are '$(tr '\n' ' ' <"$file")', expected '$(printf '%s ' "$@")'" >&2
        return 1
    fi
}

warm_present() { # W1: the image is there, so only @image is asked and only `image ls` is run.
    local out
    warm_run 1 present || return 1
    out=$(cat "$work/warm/present.out") || return 1
    [[ $out == pigeon-dev:fake ]] || {
        echo "the warm-up printed '$out', not the base tag" >&2
        return 1
    }
    warm_log_is "$work/warm/present.dev" @image &&
        warm_log_is "$work/warm/present.docker" "image ls -q pigeon-dev:fake"
}

warm_absent() { # W2: no image, so @image then @build; docker only lists.
    local out
    warm_run 0 absent || return 1
    out=$(cat "$work/warm/absent.out") || return 1
    [[ $out == pigeon-dev:fake ]] || {
        echo "the warm-up printed '$out', not the base tag" >&2
        return 1
    }
    warm_log_is "$work/warm/absent.dev" @image @build &&
        warm_log_is "$work/warm/absent.docker" "image ls -q pigeon-dev:fake"
}

# warm_no_container <dev log> <docker log>: no call starts a container, and the dev gets nothing but
# @image or @build.
warm_no_container() {
    local dev=$1 docker=$2 line status=0 hits
    if [[ ! -f $dev || ! -f $docker ]]; then
        echo "no calls were recorded in $dev or $docker" >&2
        return 1
    fi
    hits=$(grep -E -e 'run' -e 'volume create' "$dev" "$docker") || status=$?
    case $status in
    0)
        echo "a recorded call starts a container: $hits" >&2
        return 1
        ;;
    1) ;;
    *)
        echo "the recorded calls cannot be read (grep exit $status)" >&2
        return 1
        ;;
    esac
    while IFS= read -r line; do
        case $line in
        @image | @build) ;;
        *)
            echo "the dev was called with '$line', not @image or @build" >&2
            return 1
            ;;
        esac
    done <"$dev"
}

warm_no_container_across() { # W3: the calls of W1 and W2.
    warm_no_container "$work/warm/present.dev" "$work/warm/present.docker" &&
        warm_no_container "$work/warm/absent.dev" "$work/warm/absent.docker"
}

# W4: a copy of the warm-up that keeps the old `dev true` line. Selected through $warm_source, as
# FUZZ_CHECKS selects a planted checks file; W3's check must refuse the calls it records for its own
# reason, `the dev was called with 'true'`: a plant that fails earlier, or is not refused, fails W4.
warm_plant_old() {
    cat >"$work/warm/old.sh" <<'OLD'
fuzz_warm_base_image() {
    local dev=$1 base present
    base=$("$dev" @image)
    "$dev" true
    present=$(docker image ls -q "$base")
    if [[ -z $present ]]; then
        "$dev" @build >&2
    fi
    printf '%s\n' "$base"
}
OLD
    echo "$work/warm/old.sh"
}
warm_old_fails_the_control() {
    local planted status=0
    planted=$(warm_plant_old) || return 1
    (
        warm_source=$planted
        warm_run 1 old
    ) || {
        echo "the planted warm-up did not record its calls (status $?)" >&2
        return 1
    }
    # W3's reason, and only it: the message warm_no_container prints for the planted `dev true`.
    warm_no_container "$work/warm/old.dev" "$work/warm/old.docker" 2>"$work/warm/old.err" || status=$?
    if [[ $status -eq 0 ]]; then
        echo "W3's check passed the planted dev true warm-up" >&2
        return 1
    fi
    if ! grep -qF "the dev was called with 'true'" "$work/warm/old.err"; then
        echo "W3's check failed for another reason: $(tr '\n' ' ' <"$work/warm/old.err")" >&2
        return 1
    fi
}

# W5: the failure cases below. warm_failed_cleanly <name>: the run named <name> recorded no `dev
# @build`, so a base tag that was never read was not built on.
warm_failed_cleanly() {
    local name=$1 built=0
    if [[ ! -f $work/warm/$name.dev ]]; then
        echo "the dev was never called ($name)" >&2
        return 1
    fi
    grep -q -x -e '@build' "$work/warm/$name.dev" || built=$?
    case $built in
    0)
        echo "the warm-up built after a failure ($name): $(tr '\n' ' ' <"$work/warm/$name.dev")" >&2
        return 1
        ;;
    1) ;;
    *)
        echo "the dev log $work/warm/$name.dev cannot be read (grep exit $built)" >&2
        return 1
        ;;
    esac
}

warm_failure_stops() { # W5: a failing daemon, then a failing `dev @image`: no build either time.
    local status=0
    if (
        export FAKE_DOCKER_FAIL=1
        warm_run 1 daemon-fails
    ); then
        echo "the warm-up returned 0 although docker image ls failed" >&2
        status=1
    fi
    warm_failed_cleanly daemon-fails || status=1
    if (
        export FAKE_DEV_FAIL_IMAGE=1
        warm_run 1 dev-image-fails
    ); then
        echo "the warm-up returned 0 although dev @image failed" >&2
        status=1
    fi
    warm_failed_cleanly dev-image-fails || status=1
    return "$status"
}

expect_pass "W1 a_present_base_image_is_only_asked_for" warm_present
expect_pass "W2 an_absent_base_image_is_built" warm_absent
expect_pass "W3 the_warm_up_starts_no_container" warm_no_container_across
expect_pass "W4 the_planted_dev_true_warm_up_fails_W3" warm_old_fails_the_control
expect_pass "W5 a_failing_daemon_or_dev_stops_the_warm_up" warm_failure_stops

# The live feature half needs cargo and the registry: inside ./dev (`just ci-selftest`). On a host
# without cargo it fails, unless FUZZ_SELFTEST_HOST=1 says the run is the docker-free part only.
if command -v cargo >/dev/null; then
    expect_pass "25 the_live_parity_passes" fuzz_parity "$root"
elif [[ ${FUZZ_SELFTEST_HOST-} == 1 ]]; then
    echo "host  25 the_live_parity_passes: not run, FUZZ_SELFTEST_HOST=1 and no cargo (just ci-selftest runs it)"
else
    fail "25 the_live_parity_passes: no cargo (run through ./dev, or set FUZZ_SELFTEST_HOST=1 on a host)"
fi

if [[ $failures -ne 0 ]]; then
    echo "fuzz selftest: $failures FAILED" >&2
    exit 1
fi
echo "fuzz selftest: all passed"
