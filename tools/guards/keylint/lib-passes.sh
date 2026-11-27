#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The passes of the key-type lint: the package selection, the plan of the passes of a run, each pass under the driver, and
# what a pass files for the merge stage (its tuple, its coverage basis, its reports).
# Sourced by tools/guards/keylint/lib.sh (the `workspace` stage runs them; `keylint-merge` judges what they filed).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# The kinds of pass a plan row may have: the workspace passes, the wasm run of the platform crate, and the build rows of the product
# (the artifacts, each member alone, the wasm tests, the shipped release builds each alone).
declare -a KEYLINT_PASS_KINDS=([0]="workspace" [1]="wasm-platform" [2]="artifact" [3]="members" [4]="wasm" [5]="release-alone")

# The wasm32 run of pigeon-platform: code under cfg(target_arch = "wasm32") exists only here, and the suppression-site rule
# must see it. Same clean slate as the workspace passes; `cargo clean -p` without --target leaves the wasm32 artifacts, and a
# fresh unit never starts the driver. The pass files the unit graph cargo plans for it as its coverage basis.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
check_wasm_platform () 
{ 
    local reports=$pass_dir/reports;
    ( cd "$root" && nightly_cargo clean --package pigeon-platform --target wasm32-unknown-unknown --target-dir "$workspace_target" );
    keylint_graph_basis -p pigeon-platform --target wasm32-unknown-unknown --all-targets --all-features;
    ( cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" cargo check -p pigeon-platform --target wasm32-unknown-unknown --all-targets --all-features --locked )
}

# One feature set and profile of the workspace check: a clean slate for the members (cargo skips a unit
# it holds as fresh and then never starts the driver) and a fresh report folder, which the merge stage judges.
# `profile` is empty (dev) or `--release`. The reports stay in the pass folder for the macro coverage of the key adapter,
# which is judged over every run together: a macro behind a feature or behind cfg(not(debug_assertions)) is compiled
# by some runs only. The pass records its coverage basis (`basis`): the metadata mode, or the unit graph of a subset pass.
# On a package subset run (KEYLINT_PACKAGES) the pass checks `-p <selected packages>` when `subset_parity` holds, and then cleans the members
# of that unit graph, every one of them (a selected package and the members it depends on), and every unit of every one of
# them must have filed a report (`coverage --graph`, merge stage); otherwise the pass is the whole workspace, as the gate's.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
check_workspace () 
{ 
    local mode=$1 flag=$2 profile=${3:-} reports=$pass_dir/reports metadata member subset_graph package;
    local pass_arguments=(--workspace ${flag:+"$flag"} ${profile:+"$profile"}) subset_arguments=();
    local coverage_basis=(--mode "$mode") members_basis=();
    metadata=$(mktemp "${TMPDIR:-/tmp}/keylint-metadata.XXXXXX");
    ( cd "$root" && nightly_cargo metadata --no-deps --format-version 1 --locked ${flag:+"$flag"} > "$metadata" );
    if [ "$subset_run" -eq 1 ]; then
        require_selected_members "$metadata";
        subset_graph=$(mktemp "${TMPDIR:-/tmp}/keylint-graph.XXXXXX");
        for package in "${selected_packages[@]}";
        do
            subset_arguments+=(-p "$package");
        done;
        subset_arguments+=(${flag:+"$flag"} ${profile:+"$profile"} "${feature_unification[@]}");
        if subset_parity "$subset_graph" "${subset_arguments[@]}"; then
            pass_arguments=("${subset_arguments[@]}");
            coverage_basis=(--graph "$subset_graph");
            members_basis=(--graph "$subset_graph");
            echo "keylint: pass $mode${profile:+ $profile}: the packages ${selected_text}, with the unit graph of the whole workspace as their parity";
        else
            echo "keylint: pass $mode${profile:+ $profile}: the subset does not build as the whole workspace (or its graph is unreadable): checking the whole workspace";
        fi;
    fi;
    while read -r member; do
        ( cd "$root" && nightly_cargo clean --package "$member" --target-dir "$workspace_target" ${profile:+"$profile"} );
    done < <("$helper" members --metadata "$metadata" "${members_basis[@]}");
    ( cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" cargo check --all-targets --keep-going --locked "${pass_arguments[@]}" );
    if [ "${coverage_basis[0]}" = --graph ]; then
        cp "${coverage_basis[1]}" "$pass_dir/graph.json";
        printf '%s\n' --graph graph.json > "$pass_dir/basis";
    else
        printf '%s\n' "${coverage_basis[@]}" > "$pass_dir/basis";
    fi;
    rm -f "$metadata" "${subset_graph:-}"
}

# Whether the run judges a row: `keylint_gate_selected <gate>`, where the gate is `-` (every run) or the packages of the row,
# separated by commas, any one of which selects it (`run_selected`).
keylint_gate_selected () 
{ 
    local gate=$1 package;
    [ "$gate" != - ] || return 0;
    for package in ${gate//,/ };
    do
        ! run_selected "$package" || return 0;
    done;
    return 1
}

# A pass that checks the part of the workspace a package selection names has the unit graph cargo plans for its arguments
# as its coverage basis: `keylint_graph_basis <cargo check arguments>` writes that graph into the pass folder and names it in `basis`,
# so the merge stage compares the reports with the units cargo builds for exactly those arguments.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_graph_basis () 
{ 
    ( cd "$root" && nightly_cargo check --locked "$@" --unit-graph -Zunstable-options > "$pass_dir/graph.json" );
    printf '%s\n' --graph graph.json > "$pass_dir/basis"
}

# The passes of a run, one line each: `name<TAB>kind<TAB>triple<TAB>profile<TAB>features<TAB>units`, in run order, for the
# metadata file `$1` (`cargo metadata --no-deps`, for the plan of the member-alone rows, `pmc_plan`). The rows come from two
# reviewed tables: passes.tsv (`name kind triple profile features units gate`: the workspace passes, the wasm run of the
# platform and the release builds of the shipped binaries each alone; every row is validated by `keylint_plan_row`) and macro-origin-runs.tsv
# (the product and wasm build rows, which `keylint_macro_runs_verdict` compares with the recipes). Each table and the member plan are read with
# their status checked, and a member plan with no member is refused. A row whose package is not selected is left out
# (a card run defers it to the gate). The tuple of a row is `triple|profile|features|units` (`keylint_tuple`).
# The executor of the workspace stage and the merge stage both read this plan, so what ran is what is judged.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_plan () 
{ 
    local name kind triple profile features units gate arguments plan_kind member detail rows line member_plan member_rows=0;
    rows=$(keylint_table_rows "$here/passes.tsv") || return 1;
    while IFS= read -r line; do
        keylint_plan_row "$line" || return 1;
        IFS='	' read -r name kind triple profile features units gate <<< "$line";
        keylint_gate_selected "$gate" || continue;
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$kind" "$triple" "$profile" "$features" "$units";
    done <<< "$rows";
    rows=$(keylint_table_rows "$here/macro-origin-runs.tsv") || return 1;
    while IFS='	' read -r kind name arguments; do
        case $kind in 
            artifact)
                keylint_gate_selected pigeon-node,pigeon-cli || continue;
                printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$kind" host dev default "$arguments";
                printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name-release" "$kind" host release default "$arguments"
            ;;
            wasm)
                keylint_gate_selected pigeon-crypto || continue;
                printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$kind" wasm32-unknown-unknown dev default "$arguments"
            ;;
            members)
                member_plan=$(pmc_plan "$1") || { 
                    echo "keylint: the plan of the member-alone rows failed (pmc_plan)" 1>&2;
                    return 1
                };
                while IFS='	' read -r plan_kind member detail; do
                    [ "$plan_kind" = check ] || continue;
                    [[ $member =~ ^pigeon-[a-z0-9]+(-[a-z0-9]+)*$ ]] || { 
                        echo "keylint: the member plan names '$member', which is no package name" 1>&2;
                        return 1
                    };
                    member_rows=$((member_rows + 1));
                    keylint_gate_selected "$member" || continue;
                    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "member-$member" "$kind" host dev default "-p $member $detail";
                done <<< "$member_plan";
                [ "$member_rows" -gt 0 ] || { 
                    echo "keylint: the plan of the member-alone rows has no member to check" 1>&2;
                    return 1
                }
            ;;
            *)
                keylint_die "macro-origin-runs.tsv has the unknown kind '$kind'"
            ;;
        esac;
    done <<< "$rows"
}

# One row of passes.tsv is valid, or the plan dies naming it (`keylint_plan_row <row>`): seven non-empty fields (a tab IFS would otherwise
# collapse an empty one and shift the rest), a name of lowercase words (it is a folder), a closed kind, triple, profile and feature set, a gate that
# is `-` or packages, and the one shape each kind has: the workspace passes are host and `--workspace --all-targets` for every run, the wasm
# run of the platform is fixed, and a release-alone row builds `-p <package>` in the release profile with the default features and is gated
# by that package. A row that no run reads (no gate, a feature cell that is ignored) would stay green on every check.
keylint_plan_row () 
{ 
    local line=$1 tab='	' name kind triple profile features units gate fields_re name_re gate_re units_re package;
    fields_re="^[^${tab}]+(${tab}[^${tab}]+){6}\$";
    name_re='^[a-z0-9]+(-[a-z0-9]+)*$';
    gate_re='^pigeon-[a-z0-9]+(-[a-z0-9]+)*(,pigeon-[a-z0-9]+(-[a-z0-9]+)*)*$';
    units_re='^-p pigeon-[a-z0-9]+(-[a-z0-9]+)*$';
    if [[ ! $line =~ $fields_re ]]; then
        keylint_plan_row_refused "${line%%"$tab"*}" "it has not seven non-empty fields (name, kind, triple, profile, features, units, gate)";
        return 1;
    fi;
    IFS=$tab read -r name kind triple profile features units gate <<< "$line";
    [[ $name =~ $name_re ]] || { 
        keylint_plan_row_refused "$name" "the name is not lowercase words joined by hyphens";
        return 1
    };
    case $kind in 
        workspace | wasm-platform | release-alone)

        ;;
        *)
            keylint_plan_row_refused "$name" "the kind '$kind' is none of workspace, wasm-platform, release-alone";
            return 1
        ;;
    esac;
    case $triple in 
        host | wasm32-unknown-unknown)

        ;;
        *)
            keylint_plan_row_refused "$name" "the triple '$triple' is neither host nor wasm32-unknown-unknown";
            return 1
        ;;
    esac;
    case $profile in 
        dev | release)

        ;;
        *)
            keylint_plan_row_refused "$name" "the profile '$profile' is neither dev nor release";
            return 1
        ;;
    esac;
    case $features in 
        all | default)

        ;;
        *)
            keylint_plan_row_refused "$name" "the features '$features' are neither all nor default";
            return 1
        ;;
    esac;
    [[ $gate == - || $gate =~ $gate_re ]] || { 
        keylint_plan_row_refused "$name" "the gate '$gate' is neither - nor comma-separated pigeon-* packages";
        return 1
    };
    case $kind in 
        workspace)
            [ "$triple|$units|$gate" = 'host|--workspace --all-targets|-' ] || { 
                keylint_plan_row_refused "$name" "a workspace pass is host, '--workspace --all-targets' and gate '-'";
                return 1
            }
        ;;
        wasm-platform)
            [ "$triple|$profile|$features|$units|$gate" = 'wasm32-unknown-unknown|dev|all|-p pigeon-platform --all-targets|pigeon-platform' ] || { 
                keylint_plan_row_refused "$name" "the wasm run of the platform is wasm32-unknown-unknown, dev, all, '-p pigeon-platform --all-targets', gate pigeon-platform";
                return 1
            }
        ;;
        release-alone)
            package=${units#-p };
            [[ $units =~ $units_re ]] && [ "$triple|$profile|$features|$gate" = "host|release|default|$package" ] || { 
                keylint_plan_row_refused "$name" "a release-alone row is host, release, default, '-p <package>' and the gate of that package";
                return 1
            }
        ;;
    esac
}

# `keylint_plan_row_refused <row name> <reason>`: the message of a row of passes.tsv that is not valid.
keylint_plan_row_refused () 
{ 
    echo "keylint: passes.tsv row '$1' is not valid: $2" 1>&2
}

# One pass of the plan, started by the workspace stage: `keylint_run_pass <name> <kind> <triple> <profile> <features> <units>`.
# The pass folder `$passes/<name>` holds the tuple (written first), the reports of the driver run, the coverage basis, and,
# only after the run succeeded, `ok` with the token of this run: a pass that stopped early or that an earlier run left behind has
# no `ok` of this run, so the merge stage refuses it.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_run_pass () 
{ 
    local name=$1 kind=$2 triple=$3 profile=$4 features=$5 units=$6 profile_flag="" target_flag="" feature_flag="" unit_words;
    case " ${KEYLINT_PASS_KINDS[*]} " in 
        *" $kind "*)

        ;;
        *)
            keylint_die "the plan has the unknown kind '$kind' for $name"
        ;;
    esac;
    pass_dir=$passes/$name;
    rm -rf "$pass_dir";
    mkdir -p "$pass_dir/reports";
    keylint_tuple "$triple" "$profile" "$features" "$units" > "$pass_dir/tuple";
    [ "$profile" != release ] || profile_flag=--release;
    [ "$triple" = host ] || target_flag=$triple;
    [ "$features" != all ] || feature_flag=--all-features;
    echo "keylint: pass $name ($kind): $(cat "$pass_dir/tuple")";
    read -ra unit_words <<< "$units";
    case $kind in 
        workspace)
            check_workspace "$features" "$feature_flag" "$profile_flag"
        ;;
        wasm-platform)
            check_wasm_platform
        ;;
        artifact | members | release-alone | wasm)
            product_run "$name" "$profile_flag" "$target_flag" "${unit_words[@]}"
        ;;
        *)
            keylint_die "the plan kind '$kind' of $name has no pass"
        ;;
    esac;
    printf '%s\n' "$KEYLINT_RUN" > "$pass_dir/ok"
}

# The rows of a reviewed table, one per line: the lines that are neither comments nor blank. A table that cannot be read, or that has no row, is
# refused (a read that lost its status would plan no pass at all and stay green). `keylint_table_rows <file>`.
keylint_table_rows () 
{ 
    local rows;
    rows=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1") || { 
        echo "keylint: the table $1 cannot be read or has no row" 1>&2;
        return 1
    };
    printf '%s\n' "$rows"
}

# The tuple of a pass, `triple|profile|features|units`: the target, the profile, the feature set and the units it selects
# (the packages and targets of the cargo arguments; `--all-targets` is part of them). Two passes with one tuple are one pass
# twice; two passes that differ in any part, the selected units included (the two wasm test rows share every other part),
# are two passes. `keylint_tuple <triple> <profile> <features> <units>`.
keylint_tuple () 
{ 
    printf '%s|%s|%s|%s\n' "$1" "$2" "$3" "$4"
}

# The build rows of the product (the artifacts, each member alone, the wasm tests, the shipped release builds), each under the driver as
# built: `product_run <label> <profile flag or empty> <target flag or empty> <cargo check arguments...>`. Each differs from
# every workspace run in the feature set cargo unifies, so a macro crate that no workspace run expands can expand here, and the
# shipped branch of the adapter crate (without its `test-support` dev-dependency) is compiled only here. Every row starts from a
# clean slate of the members for its profile and target (a fresh unit never starts the driver), files the unit graph cargo plans
# for it as its coverage basis, and must file a report. The driver runs in `judge-product` mode: the macro-origin rule and the key
# rule, without the suppression-site rule, which is judged over the workspace runs whose pinned sites are those of their feature sets.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
product_run () 
{ 
    local label=$1 profile=$2 target=$3 reports=$pass_dir/reports member;
    shift 3;
    while read -r member; do
        ( cd "$root" && nightly_cargo clean --package "$member" --target-dir "$workspace_target" ${profile:+"$profile"} ${target:+--target "$target"} );
    done < <("$helper" members --metadata "$product_metadata");
    echo "keylint: product row $label: cargo check --locked $*${profile:+ $profile}${target:+ --target $target}";
    keylint_graph_basis "$@" ${profile:+"$profile"} ${target:+--target "$target"};
    ( cd "$root" && env KEYLINT_ROOT="$root" KEYLINT_REPORT_DIR="$reports" KEYLINT_SUPPRESSION_ROWS="$suppression_rows" KEYLINT_MACRO_ORIGIN=judge-product RUSTC_WORKSPACE_WRAPPER="$driver" RUSTUP_TOOLCHAIN="$nightly" CARGO_TARGET_DIR="$workspace_target" cargo check --locked "$@" ${profile:+"$profile"} ${target:+--target "$target"} );
    [ -n "$(ls -A "$reports")" ] || keylint_die "the product row '$label' filed no driver report (every unit was fresh, or the driver never ran)"
}

# Every selected package is a member of the workspace in `metadata` (`cargo metadata --no-deps`): a name that is none would
# select nothing and judge nothing.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
require_selected_members () 
{ 
    local metadata=$1 members selected;
    members=$("$helper" members --metadata "$metadata");
    for selected in "${selected_packages[@]}";
    do
        grep -qxF -- "$selected" <<< "$members" || keylint_die "KEYLINT_PACKAGES names '$selected', which is no member of the workspace";
    done
}

# Whether the run judges `package`: always on a run of the whole workspace, and on a package subset run when the card tier
# selected it. The rows, runs and checks of a package that is not selected are deferred to the gate (`just guards`).
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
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
# exactly as it builds the same pass over `--workspace` (same units, features and dependencies).
# The pass arguments are the ones `check_workspace` builds once and then gives to the real `cargo check` too (`-p <package>`
# pairs, the all-features flag, the profile, the feature unification); the whole-workspace pass is the same arguments with
# the `-p` pairs replaced by `--workspace`. The subset graph stays in the file for the clean and the coverage. Any other
# outcome (a graph that cannot be built or read, a difference) fails, and the caller checks the whole workspace for that pass.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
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
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
unit_graph () 
{ 
    local output=$1;
    shift;
    ( cd "$root" && nightly_cargo check --all-targets --keep-going --locked --unit-graph -Zunstable-options "$@" > "$output" )
}
