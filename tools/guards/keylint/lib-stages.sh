#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The stages of the lint, one function each: the justfile recipe `keylint-<stage>` runs `keylint_stage <stage>`, which
# calls `keylint_stage_<stage>` (the stage names are `KEYLINT_ALL_STAGES`, lib.sh). A stage ends by returning; `keylint_stage` then files
# its marker. A stage that runs planted controls adds what it judged to `stage_verdict` (the merge stage compares it with the rows of the table).
# Sourced by tools/guards/keylint/lib.sh. Never run on its own.
# Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines.
# It runs nothing when sourced and reads at call time the variables that `keylint_init` sets (lib.sh).

# One stage of the lint, as the justfile recipe `keylint-<stage>` runs it: the state, the marker, the stage function. The stage function is
# called on a line of its own, so `set -e` of the recipe reaches every command of it, and the marker `ok` is filed only after the stage
# function returned. That holds only when the recipe runs with errexit and pipefail and calls this function where errexit is not ignored, so the
# function refuses, with exit 2 and before anything runs, a shell with errexit or pipefail off and a call that stands after `||` or `&&`, after
# `!` or in an `if`: there a red command of the stage would not end it, and a red stage would file its marker. The check reads what a
# failing command does in this very context (a command substitution that sets errexit and traps ERR). The `judged_*` counters it starts at zero are
# read by the verdict functions and the stage reports of the other parts of the library.
keylint_stage () 
{ 
    local probe;
    case $- in 
        *e*)

        ;;
        *)
            echo "keylint: stage $1 runs with errexit off: the recipe must run with set -euo pipefail" 1>&2;
            return 2
        ;;
    esac;
    case :$SHELLOPTS: in 
        *:pipefail:*)

        ;;
        *)
            echo "keylint: stage $1 runs with pipefail off: the recipe must run with set -euo pipefail" 1>&2;
            return 2
        ;;
    esac;
    probe=$(trap 'exit 0' ERR; set -e; false; echo ignored);
    if [ -n "$probe" ]; then
        echo "keylint: stage $1 is called where errexit is ignored (after ||, &&, ! or in an if): a red command would not end it" 1>&2;
        return 2;
    fi;
    case " $KEYLINT_ALL_STAGES " in 
        *" $1 "*)

        ;;
        *)
            echo "keylint: '$1' is no stage (known: $KEYLINT_ALL_STAGES)" 1>&2;
            return 2
        ;;
    esac;
    stage_verdict=;
    # shellcheck disable=SC2034 # the counters are read by the verdict functions and the stage reports of the other parts
    judged_refusals=0 judged_builds=0;
    keylint_init || return 1;
    keylint_stage_begin "$1" || return 1;
    "keylint_stage_${1//-/_}";
    keylint_stage_end "$1"
}

# The build: fmt (stable), a clean of the keylint packages in both build folders (cargo trusts the mtime of a source against the build time it
# recorded, so an edit with an old mtime would leave a stale driver on a reused volume), build + clippy -D warnings (nightly, under
# `held_cargo`) of the driver and its helper, the driver and the helper are built in this run (their files are newer than the
# start of the stage), the driver's pin matches, the planted crates of the holder, and the driver's own tests, which get their own
# target folder without the holder (the fixture tests start child cargos that inherit the environment, and a test build relinks the driver).
# The three cargo runs are verbose and judged from their logs (`keylint_build_log_verdict`): every compile line of the build and the clippy
# starts with the holder's wrapper, the driver and the helper were compiled in the build (a stale unit prints no compile line), the clippy
# compiled the test targets (`--all-targets`), and the test run compiled the driver and its support crate (the clean of its folder held).
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_stage_build () 
{ 
    local started=$passes/build-started wrapper="$here/rustc-held.sh ";
    cargo fmt --manifest-path "$manifest" --all --check || keylint_die "cargo fmt --check failed for tools/guards/keylint";
    : > "$started";
    keylint_clean_members nightly_cargo "$manifest" "$target" || return 1;
    keylint_clean_members nightly_cargo "$manifest" "$test_target" || return 1;
    held_cargo build -v --locked --manifest-path "$manifest" --target-dir "$target" --workspace 2>&1 | tee "$passes/build-held.log";
    keylint_build_log_verdict "the held build" "$(cat "$passes/build-held.log")" "$wrapper" ' --crate-name keylint_driver ' ' --crate-name pigeon_keylint ' || return 1;
    held_cargo clippy -v --locked --manifest-path "$manifest" --target-dir "$target" --workspace --all-targets -- -D warnings 2>&1 | tee "$passes/build-clippy.log";
    keylint_build_log_verdict "the held clippy" "$(cat "$passes/build-clippy.log")" "$wrapper" 'clippy-driver rustc --crate-name keylint_driver ' ' --test ' || return 1;
    keylint_driver_matches "$("$driver" --keylint-pin)" "$commit" || return 1;
    keylint_built_since "$started" "$driver" "$helper" || return 1;
    check_unstable_features;
    nightly_cargo test -v --locked --manifest-path "$manifest" --target-dir "$test_target" --workspace 2>&1 | tee "$passes/build-test.log";
    keylint_build_log_verdict "the test build" "$(cat "$passes/build-test.log")" "" ' --crate-name keylint_driver ' ' --crate-name pigeon_keylint_support ' || return 1;
    stage_verdict+=" build-runs=${judged_builds:-0}"
}

# The merge: every stage before it reported, and every pass of the run is judged once (lib-merge.sh).
keylint_stage_merge () 
{ 
    keylint_merge
}

# The selftest: docker-free checks of lib.sh and image.sh with planted bad input.
keylint_stage_selftest () 
{ 
    bash "$here/selftest.sh"
}

# The toolchain: the nightly of pin.env is the nightly of tools/refactor/Dockerfile, reports the pinned rustc commit, has rustc-dev,
# llvm-tools and clippy and the wasm32 target. A lint that cannot run never passes: in any other image the stage fails.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_stage_toolchain () 
{ 
    keylint_same_nightly "$nightly" "$(keylint_dockerfile_nightly "$(cat "$root/tools/refactor/Dockerfile")")" || return 1;
    command -v rustup > /dev/null || keylint_die "rustup is not installed";
    rustup toolchain list | grep "^${nightly}" > /dev/null || keylint_die "the toolchain $nightly is not installed here: run this in the derived image (./dev selects it for just guards; build it with: bash tools/guards/keylint/image.sh)";
    keylint_same_commit "$(keylint_commit_of "$(rustc "+$nightly" -vV)")" "$commit" || return 1;
    keylint_components_present "$(rustup "+$nightly" component list --installed)" || return 1;
    keylint_wasm_target_present "$(rustup "+$nightly" target list --installed)" || return 1
}

# The workspace stage: every pass of the plan of the run (`keylint_plan`: passes.tsv) under the driver, each started by
# `keylint_run_pass`. No two passes have one tuple, and the passes are judged by the merge stage, not here.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_stage_workspace () 
{ 
    local name kind triple profile features units passed=0;
    keylint_plan > "$passes/plan.tsv";
    [ -s "$passes/plan.tsv" ] || keylint_die "the plan of the run has no pass";
    keylint_plan_duplicates "$passes/plan.tsv" || return 1;
    while IFS='	' read -r -u 3 name kind triple profile features units; do
        keylint_run_pass "$name" "$kind" "$triple" "$profile" "$features" "$units";
        passed=$((passed + 1));
    done 3< "$passes/plan.tsv";
    stage_verdict+=" passes=$passed"
}
