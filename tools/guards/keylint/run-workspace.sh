#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The workspace stage of tools/guards/keylint/run.sh: the package selection, the passes, the wasm run and the product rows.
# Sourced by run.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# On a package subset run (KEYLINT_PACKAGES) a row runs only when a package it builds is selected (SL-HOLD-SPEED2 item 5): the
# artifact rows (`-p pigeon-node -p pigeon-cli`) with pigeon-node or pigeon-cli, the member-alone row of a member with that
# member, the wasm rows (`-p pigeon-crypto --test ...`) with pigeon-crypto. The gate runs every row.
check_product_rows () 
{ 
    local kind name arguments plan_kind member detail rows=0 profile;
    # The plan of the member-alone product check (`pmc_plan`); sourcing defines functions and runs nothing.
    # shellcheck source=../../dev/product-member-check.sh
    # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
    source "$root/tools/dev/product-member-check.sh";
    # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
    keylint_macro_runs_verdict "$(cat "$here/macro-origin-runs.tsv")" "$(cat "$root/justfile")" "$(cat "$root/tools/dev/wasm/wasm-test.sh")" || exit 1;
    product_metadata=$(mktemp "${TMPDIR:-/tmp}/keylint-metadata.XXXXXX");
    ( cd "$root" && nightly_cargo metadata --no-deps --format-version 1 --locked > "$product_metadata" );
    while IFS='	' read -r kind name arguments; do
        case $kind in 
            artifact)
                run_selected pigeon-node || run_selected pigeon-cli || continue;
                for profile in "" --release;
                do
                    # shellcheck disable=SC2086 # the arguments are a reviewed row of words
                    product_run "$name${profile:+ (release)}" "$profile" "" $arguments;
                    rows=$((rows + 1));
                done
            ;;
            wasm)
                run_selected pigeon-crypto || continue;
                # shellcheck disable=SC2086 # the arguments are a reviewed row of words (macro-origin-runs.tsv)
                product_run "$name" "" wasm32-unknown-unknown $arguments;
                rows=$((rows + 1))
            ;;
            members)
                while IFS='	' read -r plan_kind member detail; do
                    [ "$plan_kind" = check ] || continue;
                    run_selected "$member" || continue;
                    # shellcheck disable=SC2086 # the details are a reviewed row of words (the member plan)
                    product_run "member $member" "" "" -p "$member" $detail;
                    rows=$((rows + 1));
                done < <(pmc_plan "$product_metadata")
            ;;
            *)
                die "macro-origin-runs.tsv has the unknown kind '$kind'"
            ;;
        esac;
    done < <(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$here/macro-origin-runs.tsv");
    rm -f "$product_metadata";
    echo "keylint: $rows product and wasm build rows ran under the driver"
}

# The wasm32 run of pigeon-platform (A10 of PS-833): code under cfg(target_arch = "wasm32") exists only
# here, and the suppression-site rule must see it. Same clean slate as above; the report folder is kept
# in `wasm_reports` for the suppression-site judgement over all five runs.
check_wasm_platform () 
{ 
    wasm_reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX");
    # `cargo clean -p` without --target leaves the wasm32 artifacts, and a fresh unit never starts the driver.
    # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
    ( cd "$root" && nightly_cargo clean --package pigeon-platform --target wasm32-unknown-unknown --target-dir "$workspace_target" );
    # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
    ( cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$wasm_reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" cargo check -p pigeon-platform --target wasm32-unknown-unknown --all-targets --all-features --locked )
}

# One feature set and profile of the workspace check: a clean slate for the members (cargo skips a unit
# it holds as fresh and then never starts the driver), a fresh report folder, and the coverage check.
# `profile` is empty (dev) or `--release`. The report folder is kept (its name goes to
# `workspace_reports`) for the macro coverage of the key adapter, which is judged over every run
# together: a macro behind a feature or behind cfg(not(debug_assertions)) is compiled by some runs only.
# On a package subset run the pass checks `-p <selected packages>` when `subset_parity` holds, and then cleans the members
# of that unit graph, every one of them (a selected package and the members it depends on), and every unit of every one of
# them must have filed a report (`coverage --graph`); otherwise the pass is the whole workspace, as the gate's.
check_workspace () 
{ 
    local mode=$1 flag=$2 profile=${3:-} reports metadata member subset_graph package;
    local pass_arguments=(--workspace ${flag:+"$flag"} ${profile:+"$profile"}) subset_arguments=();
    local coverage_basis=(--mode "$mode") members_basis=();
    reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX");
    workspace_reports+=("$reports");
    metadata=$(mktemp "${TMPDIR:-/tmp}/keylint-metadata.XXXXXX");
    ( cd "$root" && nightly_cargo metadata --no-deps --format-version 1 --locked ${flag:+"$flag"} > "$metadata" );
    # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
    if [ "$subset_run" -eq 1 ]; then
        require_selected_members "$metadata";
        subset_graph=$(mktemp "${TMPDIR:-/tmp}/keylint-graph.XXXXXX");
        # The one argument list of the subset pass: the parity graph and the real check are built from it.
        # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
        for package in "${selected_packages[@]}";
        do
            subset_arguments+=(-p "$package");
        done;
        # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
        subset_arguments+=(${flag:+"$flag"} ${profile:+"$profile"} "${feature_unification[@]}");
        if subset_parity "$subset_graph" "${subset_arguments[@]}"; then
            pass_arguments=("${subset_arguments[@]}");
            coverage_basis=(--graph "$subset_graph");
            members_basis=(--graph "$subset_graph");
            # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
            echo "keylint: pass $mode${profile:+ $profile}: the packages ${selected_text}, with the unit graph of the whole workspace as their parity";
        else
            echo "keylint: pass $mode${profile:+ $profile}: the subset does not build as the whole workspace (or its graph is unreadable): checking the whole workspace";
        fi;
    fi;
    # shellcheck disable=SC2154 # a variable of run.sh, which sources this part and sets it before any stage runs
    while read -r member; do
        ( cd "$root" && nightly_cargo clean --package "$member" --target-dir "$workspace_target" ${profile:+"$profile"} );
    done < <("$helper" members --metadata "$metadata" "${members_basis[@]}");
    ( cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" cargo check --all-targets --keep-going --locked "${pass_arguments[@]}" );
    "$helper" coverage --metadata "$metadata" "${coverage_basis[@]}" --reports "$reports";
    rm -f "$metadata" "${subset_graph:-}"
}

# The product and wasm build rows (PS-855, holder H-MO, criterion C4): the builds of the justfile `product`
# recipe (the artifacts, each member alone) and of the wasm recipe, as they are built. Each differs from
# every workspace run in the feature set cargo unifies (fixture f10), so a macro crate that no workspace
# run expands can expand here. The rows come from macro-origin-runs.tsv, which `keylint_macro_runs_verdict`
# compares with the recipes first; the members come from `pmc_plan`, the plan the recipe itself runs. Every
# row starts from a clean slate of the members for its profile and target (a fresh unit never starts the
# driver) and must file a report; the reports of every row go to the union judgement
# (`"$helper" macro-origin`) with those of the workspace runs. The rows run the driver in `judge-product`
# mode: the macro-origin rule and the key rule, without the suppression-site rule. The suppression rule is
# judged over the workspace runs, whose pinned sites and digests are those of the feature sets they compile;
# a product feature set is another set of nodes (the pinned digest of a function that a feature changes
# differs). The key rule has no pins, and it must run here: every workspace run builds the dev units, where
# the adapter crate's dev-dependency on itself switches `test-support` on, so only a row that builds a
# library alone compiles `cfg(not(feature = "test-support"))`, the shipped product (PS-964).
# The check after each row (`product_run`) asks only that the report folder is not empty: it does not count
# the units that filed. That is enough because every row first cleans every member for its profile and
# target, so no member unit of the row is fresh and each one runs the driver (the wrapper of the row); the
# workspace runs clean the host dev and release units first for the same reason; and the macro-origin
# rule judges every expansion of every unit that the driver sees, so a unit that did not run the driver
# could only be one cargo skipped as fresh, which the clean rules out. A folder with no report at all
# (the driver never ran) is what the check refuses.
# product_run <label> <profile flag or empty> <target flag or empty> <cargo check arguments...>
product_run () 
{ 
    local label=$1 profile=$2 target=$3 reports member;
    shift 3;
    reports=$(mktemp -d "${TMPDIR:-/tmp}/keylint-reports.XXXXXX");
    product_reports+=("$reports");
    while read -r member; do
        ( cd "$root" && nightly_cargo clean --package "$member" --target-dir "$workspace_target" ${profile:+"$profile"} ${target:+--target "$target"} );
    done < <("$helper" members --metadata "$product_metadata");
    echo "keylint: product row $label: cargo check --locked $*${profile:+ $profile}${target:+ --target $target}";
    ( cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge-product RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" cargo check --locked "$@" ${profile:+"$profile"} ${target:+--target "$target"} );
    [ -n "$(ls -A "$reports")" ] || die "the product row '$label' filed no driver report (every unit was fresh, or the driver never ran)"
}

# Every selected package is a member of the workspace in `metadata` (`cargo metadata --no-deps`): a name that is none would
# select nothing and judge nothing.
require_selected_members () 
{ 
    local metadata=$1 members selected;
    members=$("$helper" members --metadata "$metadata");
    for selected in "${selected_packages[@]}";
    do
        grep -qxF -- "$selected" <<< "$members" || die "KEYLINT_PACKAGES names '$selected', which is no member of the workspace";
    done
}

# Whether the run judges `package`: always on a run of the whole workspace, and on a package subset run when the card tier
# selected it. The rows, runs and checks of a package that is not selected are deferred to the gate (`just guards`).
run_selected () 
{ 
    local package=$1 selected;
    [ "$subset_run" -eq 0 ] && return 0;
    for selected in "${selected_packages[@]}";
    do
        [ "$selected" != "$package" ] || return 0;
    done;
    return 1
}

# `subset_parity <subset graph file> <subset pass arguments>`: succeeds when cargo builds every unit of the subset pass
# exactly as it builds the same pass over `--workspace` (same units, features and dependencies, SL-HOLD-SPEED2 item 3b).
# The pass arguments are the ones `check_workspace` builds once and then gives to the real `cargo check` too (`-p <package>`
# pairs, the all-features flag, the profile, the feature unification); the whole-workspace pass is the same arguments with
# the `-p` pairs replaced by `--workspace`. The subset graph stays in the file for the clean and the coverage. Any other
# outcome (a graph that cannot be built or read, a difference) fails, and the caller checks the whole workspace for that pass.
subset_parity () 
{ 
    local subset_graph=$1 full_graph argument full_arguments=(--workspace) skip=0 status=0;
    shift;
    for argument in "$@";
    do
        if [ "$skip" -eq 1 ]; then
            skip=0;
            continue;
        fi;
        if [ "$argument" = -p ]; then
            skip=1;
            continue;
        fi;
        full_arguments+=("$argument");
    done;
    full_graph=$(mktemp "${TMPDIR:-/tmp}/keylint-graph.XXXXXX");
    unit_graph "$full_graph" "${full_arguments[@]}" || status=1;
    [ "$status" -ne 0 ] || unit_graph "$subset_graph" "$@" || status=1;
    [ "$status" -ne 0 ] || "$helper" unit-parity --full "$full_graph" --subset "$subset_graph" || status=1;
    rm -f "$full_graph";
    return "$status"
}

# `unit_graph <output file> <cargo check arguments>`: the unit graph cargo would build for those arguments, without
# building (nightly). The arguments are those of the real pass; stderr stays visible.
unit_graph () 
{ 
    local output=$1;
    shift;
    ( cd "$root" && nightly_cargo check --all-targets --keep-going --locked --unit-graph -Zunstable-options "$@" > "$output" )
}
