#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The merge stage of the key-type lint: what every pass of a run filed is judged once, after the last pass.
# Sourced by tools/guards/keylint/lib.sh (the justfile recipe `keylint-merge` runs `keylint_merge`).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.
#
# The merge reads results, never the text of a recipe or a script: (1) every stage of the run that precedes it filed its marker
# `stage-<name>` with the token of this run (a closed set: KEYLINT_ALL_STAGES), and a stage that runs planted controls reports
# how many it judged, compared with the rows of its table; (2) the plan of the run (`keylint_plan`) has no two rows with one tuple,
# and every planned pass filed its tuple, its coverage basis and its reports and no other pass folder exists; (3) every pass
# reports every unit of its expected set (`coverage`); (4) the union judgements (macro origin, adapter coverage, suppression sites)
# run once over the reports of every pass. A union judged per pass would see a partial set; the passes do not judge them.

# `keylint_expected_count <stage> <keylint folder>`: prints `<key> <count>`, one line per key, for a stage that runs planted controls or
# judges rows: what the stage must report in its marker, or nothing for another stage. The counts come from what the verdict functions
# judged (a passing verdict counts itself, lib-verdicts.sh), never from the loops that call them, and are compared with:
#   cargo-config    the two channels of the root (the stable and the pinned cargo) and the rows of the table of planted configurations;
#   build           the three build runs (the held build, the held clippy and the test build) and the planted-crate runs (each row of
#                   the table with mode `both` runs twice);
#   release-clippy  the two real rows (the workspace row and the wasm row of `just clippy` over the release profile) and the verdicts of
#                   the canary (one per cell, one more for each cell that has a proof).
keylint_expected_count () 
{ 
    local here=$2;
    case $1 in 
        cargo-config)
            printf 'root-config-channels 2\n';
            printf 'planted-cargo-configurations %s\n' "$(awk -F'\t' '!/^#/ && NF { n++ } END { print n + 0 }' "$here/fixtures/cargo-config/cases.tsv")"
        ;;
        build)
            printf 'build-runs 3\n';
            printf 'planted-crate-runs %s\n' "$(awk -F'\t' '!/^#/ && NF { n += ($3 == "both") ? 2 : 1 } END { print n + 0 }' "$here/fixtures/unstable-features/cases.tsv")"
        ;;
        release-clippy)
            printf 'release-rows 2\n';
            printf 'canary-verdicts %s\n' "$(awk -F'\t' '!/^#/ && NF { n += ($7 == "-") ? 1 : 2 } END { print n + 0 }' "$here/fixtures/stable-canary/cells.tsv")"
        ;;
        *)

        ;;
    esac
}

# The merge stage. The markers of the stages before it, then, when the run has passes, the controls above and the judgement of the
# passes against the plan, recomputed here from the table and a metadata of its own (a pass never supplies what it is judged by).
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_merge () 
{ 
    local metadata=$passes/merge-metadata.json plan=$passes/merge-plan.tsv;
    merge_rows=0 merge_reports=0 merge_stages=0;
    keylint_merge_stages || return 1;
    case " ${KEYLINT_REQUESTED:-} " in 
        *" workspace "*)

        ;;
        *)
            echo "keylint: merge: the run has no workspace stage: no pass to judge";
            stage_verdict+=" stages=$merge_stages rows=0";
            return 0
        ;;
    esac;
    keylint_merge_controls all || return 1;
    if [ "$merge_controls" -ne "$(keylint_merge_controls_expected all)" ]; then
        echo "keylint: merge: the controls judged $merge_controls, the merge runs $(keylint_merge_controls_expected all)" 1>&2;
        return 1;
    fi;
    ( cd "$root" && nightly_cargo metadata --no-deps --format-version 1 --locked > "$metadata" );
    keylint_plan "$metadata" > "$plan";
    keylint_merge_judge "$plan" "$metadata" || return 1;
    echo "keylint: merge: stages=$merge_stages rows=$merge_rows reports=$merge_reports";
    stage_verdict+=" stages=$merge_stages rows=$merge_rows reports=$merge_reports"
}

# The controls, over planted trees in a temporary folder: `keylint_merge_controls <plan|units|all>`. The good tree passes every step; a
# missing unit, a duplicated tuple, a tuple that is not the plan's, a pass of an earlier run and an unlisted macro crate each fail their step
# with their own message; and the three checks that carry the merge are skipped or inverted in a copy of their function, which must
# then let the planted tree through (coverage skipped, tuple comparison inverted, macro-origin judgement skipped). `plan` runs the controls
# that need no helper (the self-test runs those), `units` those that run the helper (the merge stage runs all, the helper is built by then).
# shellcheck disable=SC2016,SC2154 # the anchors are literal text of function bodies; a variable that keylint_init (lib.sh) sets
keylint_merge_controls () 
{ 
    local mode=$1 scratch metadata=$here/fixtures/merge/metadata.json variant;
    local coverage_call='if ! "$helper" coverage --metadata "$metadata" "${words[@]}" --reports "$passes/$name/reports"; then';
    local origin_call='"$helper" macro-origin --root "$root" "${origin_arguments[@]}" "${scope_arguments[@]}" || return 1';
    local tuple_compare='if [ "$recorded" != "$tuple" ]; then' tuple_inverted='if [ "$recorded" = "$tuple" ]; then';
    merge_controls=0;
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/keylint-merge.XXXXXX");
    for variant in good missing-unit duplicate-tuple wrong-tuple unlisted stale-token;
    do
        keylint_merge_plant "$scratch/$variant" "$variant";
    done;
    { 
        if [ "$mode" != units ]; then
            keylint_merge_try "$scratch/good" keylint_plan_duplicates "$scratch/good/plan.tsv";
            keylint_merge_expect "the good tree has no duplicate" OK - || return 1;
            keylint_merge_try "$scratch/good" keylint_merge_plan "$scratch/good/plan.tsv";
            keylint_merge_expect "the good tree is what the plan says" OK - || return 1;
            keylint_merge_try "$scratch/duplicate-tuple" keylint_plan_duplicates "$scratch/duplicate-tuple/plan.tsv";
            keylint_merge_expect "a duplicated tuple fails the plan" RED "has a duplicate tuple" || return 1;
            keylint_merge_try "$scratch/wrong-tuple" keylint_merge_plan "$scratch/wrong-tuple/plan.tsv";
            keylint_merge_expect "a pass that ran as another tuple fails" RED "the pass planted-b ran as" || return 1;
            keylint_merge_try "$scratch/stale-token" keylint_merge_plan "$scratch/stale-token/plan.tsv";
            keylint_merge_expect "a pass of an earlier run fails" RED "the pass planted-b has no ok of this run" || return 1;
            keylint_merge_try_mutant "$scratch/good" keylint_merge_plan "$tuple_compare" "$tuple_inverted" keylint_merge_plan "$scratch/good/plan.tsv" || return 1;
            keylint_merge_expect "with the tuple comparison inverted the good tree fails" RED "ran as" || return 1;
            keylint_merge_try_mutant "$scratch/wrong-tuple" keylint_merge_plan "$tuple_compare" "$tuple_inverted" keylint_merge_plan "$scratch/wrong-tuple/plan.tsv" || return 1;
            keylint_merge_expect "with the tuple comparison inverted the other tuple passes" RED "!the pass planted-b ran as" || return 1;
        fi;
        if [ "$mode" != plan ]; then
            keylint_merge_try "$scratch/good" keylint_merge_coverage "$scratch/good/plan.tsv" "$metadata";
            keylint_merge_expect "the good tree covers every unit" OK - || return 1;
            keylint_merge_try "$scratch/missing-unit" keylint_merge_coverage "$scratch/missing-unit/plan.tsv" "$metadata";
            keylint_merge_expect "a missing unit fails the coverage" RED "missing report: pigeon-planted src/lib.rs (test)" || return 1;
            keylint_merge_try "$scratch/unlisted" keylint_merge_unions "$scratch/unlisted/plan.tsv";
            keylint_merge_expect "an unlisted macro crate fails the union" RED "unlisted: a macro of planted-unlisted-macros 9.9.9" || return 1;
            keylint_merge_try_mutant "$scratch/missing-unit" keylint_merge_coverage "$coverage_call" 'if false; then' keylint_merge_coverage "$scratch/missing-unit/plan.tsv" "$metadata" || return 1;
            keylint_merge_expect "with the coverage skipped the missing unit passes" OK "!missing report" || return 1;
            keylint_merge_try_mutant "$scratch/unlisted" keylint_merge_unions "$origin_call" 'true' keylint_merge_unions "$scratch/unlisted/plan.tsv" || return 1;
            keylint_merge_expect "with the macro-origin judgement skipped the unlisted crate passes" RED "!unlisted: a macro of" || return 1;
        fi
    } || { 
        rm -rf "$scratch";
        return 1
    };
    rm -rf "$scratch";
    if [ "$merge_controls" -ne "$(keylint_merge_controls_expected "$mode")" ]; then
        echo "keylint: merge controls: judged $merge_controls, the mode $mode has $(keylint_merge_controls_expected "$mode")" 1>&2;
        return 1;
    fi;
    stage_verdict+=" merge-controls=$merge_controls"
}

# The planted controls each mode of `keylint_merge_controls` judges: the plan half (no helper), the units half (the helper) and both. The merge
# stage compares what the controls judged with the number of its mode, so a control that stopped running, or a call with the other mode, is refused.
keylint_merge_controls_expected () 
{ 
    case $1 in 
        plan)
            echo 7
        ;;
        units)
            echo 5
        ;;
        all)
            echo 12
        ;;
        *)
            echo "keylint: keylint_merge_controls_expected: the unknown mode '$1'" 1>&2;
            return 1
        ;;
    esac
}

# Every unit of the expected set of each pass filed a report, and no report is for another unit or holds a violation:
# `keylint_merge_coverage <plan file> <cargo metadata file>`. The expected set is the metadata mode of the pass or, for a row of a table
# and a subset pass, the unit graph cargo planned for its arguments (the `basis` file of the pass folder).
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_merge_coverage () 
{ 
    local plan=$1 metadata=$2 name rest line failed=0 words;
    merge_reports=0;
    while IFS='	' read -r name rest; do
        words=();
        while IFS= read -r line; do
            [ "$line" != graph.json ] || line=$passes/$name/graph.json;
            words+=("$line");
        done < "$passes/$name/basis";
        if ! "$helper" coverage --metadata "$metadata" "${words[@]}" --reports "$passes/$name/reports"; then
            echo "keylint: merge: the pass $name does not cover its expected units" 1>&2;
            failed=1;
        fi;
        merge_reports=$((merge_reports + $(find "$passes/$name/reports" -name 'unit-*.json' | wc -l)));
    done < "$plan";
    [ "$failed" -eq 0 ]
}

# `keylint_merge_expect <name> <OK|RED> <text or ->`: judges the last try. A text that starts with `!` must be absent from the standard
# error, any other text must be in it, `-` asks for none. Each judged control is counted in `merge_controls`.
keylint_merge_expect () 
{ 
    local name=$1 want=$2 text=$3 got=OK;
    [ "$merge_status" -eq 0 ] || got=RED;
    if [ "$got" != "$want" ]; then
        echo "keylint: merge control '$name': expected $want, got $got" 1>&2;
        printf '%s\n' "$merge_err" 1>&2;
        return 1;
    fi;
    case $text in 
        -)

        ;;
        !*)
            if grep -qF -- "${text#!}" <<< "$merge_err"; then
                echo "keylint: merge control '$name': the output holds '${text#!}'" 1>&2;
                return 1;
            fi
        ;;
        *)
            if ! grep -qF -- "$text" <<< "$merge_err"; then
                echo "keylint: merge control '$name': the output lacks '$text'" 1>&2;
                printf '%s\n' "$merge_err" 1>&2;
                return 1;
            fi
        ;;
    esac;
    merge_controls=$((merge_controls + 1))
}

# The judgement of the passes of a run, the four steps above in order: `keylint_merge_judge <plan file> <cargo metadata file>`.
keylint_merge_judge () 
{ 
    keylint_plan_duplicates "$1" || return 1;
    keylint_merge_plan "$1" || return 1;
    keylint_merge_coverage "$1" "$2" || return 1;
    keylint_merge_unions "$1"
}

# `keylint_merge_mutant <function> <exact text> <replacement>`: the definition of the function with the text replaced once
# (printed). The text must be in the definition exactly once: a control whose anchor moved fails here, it never runs unmutated.
keylint_merge_mutant () 
{ 
    local body count rest;
    body=$(declare -f "$1");
    rest=${body//"$2"/};
    count=$(((${#body} - ${#rest}) / ${#2}));
    if [ "$count" -ne 1 ]; then
        echo "keylint: merge control: the anchor '$2' is in $1 $count times, not once" 1>&2;
        return 1;
    fi;
    printf '%s\n' "${body/"$2"/$3}"
}

# What the passes filed, against the plan: `keylint_merge_plan <plan file>`. Every planned pass has its folder with the tuple the plan
# says, the `ok` of this run and reports, and no other folder exists. On a run of the whole workspace a workspace pass has the
# coverage basis of its feature set (the metadata mode), never a graph a pass chose itself.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_merge_plan () 
{ 
    local plan=$1 name kind triple profile features units tuple recorded token reports basis names problems=0 pass folder;
    merge_rows=0;
    while IFS='	' read -r name kind triple profile features units; do
        pass=$passes/$name;
        merge_rows=$((merge_rows + 1));
        if [ ! -d "$pass" ]; then
            echo "keylint: merge: the pass $name filed nothing (missing)" 1>&2;
            problems=1;
            continue;
        fi;
        case " ${KEYLINT_PASS_KINDS[*]} " in 
            *" $kind "*)

            ;;
            *)
                echo "keylint: merge: the plan has the unknown kind '$kind' for $name" 1>&2;
                problems=1
            ;;
        esac;
        tuple=$(keylint_tuple "$triple" "$profile" "$features" "$units");
        recorded=;
        [ ! -f "$pass/tuple" ] || recorded=$(cat "$pass/tuple");
        token=;
        [ ! -f "$pass/ok" ] || token=$(cat "$pass/ok");
        reports=;
        [ ! -d "$pass/reports" ] || reports=$(ls -A "$pass/reports");
        basis=;
        [ ! -f "$pass/basis" ] || basis=$(tr '\n' ' ' < "$pass/basis");
        if [ "$recorded" != "$tuple" ]; then
            echo "keylint: merge: the pass $name ran as '$recorded', the plan says '$tuple'" 1>&2;
            problems=1;
        fi;
        if [ "$token" != "${KEYLINT_RUN:-}" ]; then
            echo "keylint: merge: the pass $name has no ok of this run" 1>&2;
            problems=1;
        fi;
        if [ -z "$reports" ]; then
            echo "keylint: merge: the pass $name filed no report" 1>&2;
            problems=1;
        fi;
        if [ -z "$basis" ]; then
            echo "keylint: merge: the pass $name filed no coverage basis" 1>&2;
            problems=1;
        else
            if [ "$kind" = workspace ] && [ "$subset_run" -eq 0 ] && [ "$basis" != "--mode $features " ]; then
                echo "keylint: merge: the workspace pass $name did not take the metadata of its feature set as its basis" 1>&2;
                problems=1;
            fi;
        fi;
    done < "$plan";
    names=$(cut -f1 "$plan");
    for folder in "$passes"/*/;
    do
        [ -d "$folder" ] || continue;
        name=$(basename "$folder");
        if ! grep -qxF -- "$name" <<< "$names"; then
            echo "keylint: merge: the folder $name is a pass that the plan does not have" 1>&2;
            problems=1;
        fi;
    done;
    [ "$problems" -eq 0 ]
}

# A planted tree of passes in `$1`: two workspace passes that each filed the two reports of the planted member (fixtures/merge), and the
# plan of them. `keylint_merge_plant <folder> <good|missing-unit|duplicate-tuple|wrong-tuple|unlisted|stale-token>`.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_merge_plant () 
{ 
    local folder=$1 variant=$2 fixtures=$here/fixtures/merge name features planned;
    mkdir -p "$folder/passes";
    for name in planted-a planted-b;
    do
        features=default;
        planned=default;
        if [ "$name" = planted-b ]; then
            features=all;
            planned=all;
            [ "$variant" != duplicate-tuple ] || { 
                features=default;
                planned=default
            };
            [ "$variant" != wrong-tuple ] || features=default;
        fi;
        mkdir -p "$folder/passes/$name/reports";
        cp "$fixtures/unit-normal.json" "$fixtures/unit-test.json" "$folder/passes/$name/reports/";
        keylint_tuple host dev "$features" '--workspace --all-targets' > "$folder/passes/$name/tuple";
        printf '%s\n' --mode "$features" > "$folder/passes/$name/basis";
        printf '%s\n' "$KEYLINT_RUN" > "$folder/passes/$name/ok";
        printf '%s\tworkspace\thost\tdev\t%s\t--workspace --all-targets\n' "$name" "$planned";
    done > "$folder/plan.tsv";
    case $variant in 
        good | duplicate-tuple | wrong-tuple)

        ;;
        missing-unit)
            rm "$folder/passes/planted-b/reports/unit-test.json"
        ;;
        unlisted)
            cp "$fixtures/unit-unlisted.json" "$folder/passes/planted-b/reports/unit-normal.json"
        ;;
        stale-token)
            printf '%s\n' an-earlier-run > "$folder/passes/planted-b/ok"
        ;;
        *)
            keylint_die "keylint_merge_plant: the unknown variant $variant"
        ;;
    esac
}

# The marker rule. Every stage of KEYLINT_ALL_STAGES before `merge` that the run asked for (KEYLINT_REQUESTED) filed
# `$passes/stage-<name>` as `<token>TAB<name>TAB<verdict>` with the token of this run; a missing or stale marker is a stage that did not run
# to its end. A stage with planted controls carries the number it judged, which must equal the rows of its table: a control that
# silently stopped running is a smaller count, not a green stage.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_merge_stages () 
{ 
    local requested=${KEYLINT_REQUESTED:-} name marker token stage verdict key want have problems=0;
    merge_stages=0;
    if [ -z "$requested" ]; then
        echo "keylint: merge: KEYLINT_REQUESTED is empty (the merge runs from just guards-keylint)" 1>&2;
        return 1;
    fi;
    for name in $KEYLINT_ALL_STAGES;
    do
        [ "$name" != merge ] || break;
        case " $requested " in 
            *" $name "*)

            ;;
            *)
                continue
            ;;
        esac;
        marker=$passes/stage-$name;
        if [ ! -f "$marker" ]; then
            echo "keylint: merge: stage $name did not report (no marker)" 1>&2;
            problems=1;
            continue;
        fi;
        IFS='	' read -r token stage verdict < "$marker" || true;
        if [ "$token" != "${KEYLINT_RUN:-}" ] || [ "$stage" != "$name" ] || [ -z "$verdict" ]; then
            echo "keylint: merge: the marker of stage $name is not the marker of this run" 1>&2;
            problems=1;
            continue;
        fi;
        while read -r key want; do
            [ -n "$key" ] || continue;
            have=$(tr ' ' '\n' <<< "$verdict" | sed -n "s/^$key=//p");
            if [ "$have" != "$want" ]; then
                echo "keylint: merge: stage $name judged ${have:-no} $key, its table has $want" 1>&2;
                problems=1;
            fi;
        done <<< "$(keylint_expected_count "$name" "$here")";
        merge_stages=$((merge_stages + 1));
    done;
    [ "$problems" -eq 0 ]
}

# `keylint_merge_try <tree> <command...>`: runs a merge step over the passes of a planted tree (`passes` is a local of this function, which
# the step reads by dynamic scope) and keeps its status and its standard error in `merge_status` and `merge_err`.
# shellcheck disable=SC2034 # the merge steps read `passes`
keylint_merge_try () 
{ 
    local passes=$1/passes;
    shift;
    merge_status=0;
    merge_err=$("$@" 2>&1 > /dev/null) || merge_status=$?
}

# The same with one function replaced by its definition with a text changed once, in a subshell so the change is gone afterwards:
# `keylint_merge_try_mutant <tree> <function> <text> <replacement> <command...>`.
# shellcheck disable=SC2034 # the merge steps read `passes`
keylint_merge_try_mutant () 
{ 
    local passes=$1/passes definition;
    definition=$(keylint_merge_mutant "$2" "$3" "$4") || return 1;
    shift 4;
    merge_status=0;
    merge_err=$( ( eval "$definition"; "$@" ) 2>&1 > /dev/null) || merge_status=$?
}

# The union judgements, once, over the reports of every pass: the macro origin of every pass, the macro coverage of the key adapter and the
# suppression sites over the workspace passes and the wasm run of the platform. `keylint_merge_unions <plan file>`. A card run gives the
# judgements the package scope (`--package`); the adapter coverage is deferred to the gate when the crypto package is not selected.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
keylint_merge_unions () 
{ 
    local plan=$1 name kind rest package;
    local origin_arguments=() adapter_arguments=() wasm_arguments=() scope_arguments=();
    for package in "${selected_packages[@]}";
    do
        scope_arguments+=(--package "$package");
    done;
    while IFS='	' read -r name kind rest; do
        origin_arguments+=(--reports "$passes/$name/reports");
        case $kind in 
            workspace)
                adapter_arguments+=(--reports "$passes/$name/reports")
            ;;
            wasm-platform)
                wasm_arguments=(--wasm-reports "$passes/$name/reports")
            ;;
            *)

            ;;
        esac;
    done < "$plan";
    "$helper" macro-origin --root "$root" "${origin_arguments[@]}" "${scope_arguments[@]}" || return 1;
    if run_selected pigeon-crypto; then
        "$helper" adapter-sites "${adapter_arguments[@]}" || return 1;
    else
        echo "keylint: pigeon-crypto is not selected: the macro coverage of the key adapter is deferred to the gate";
    fi;
    "$helper" suppression-sites --rows "$suppression_rows" --pin "$commit" "${adapter_arguments[@]}" "${wasm_arguments[@]}" "${scope_arguments[@]}"
}

# The plan has no two passes with one name or one tuple (`keylint_tuple`): a duplicated pass is the same units judged twice,
# and the second row would hide a pass that was dropped. `keylint_plan_duplicates <plan file>`.
keylint_plan_duplicates () 
{ 
    local plan=$1 repeated problems=0;
    repeated=$(cut -f1 "$plan" | LC_ALL=C sort | uniq -d);
    if [ -n "$repeated" ]; then
        echo "keylint: the plan names a pass twice: $(tr '\n' ' ' <<< "$repeated")" 1>&2;
        problems=1;
    fi;
    repeated=$(while IFS='	' read -r name kind triple profile features units; do
    keylint_tuple "$triple" "$profile" "$features" "$units";
done < "$plan" | LC_ALL=C sort | uniq -d);
    if [ -n "$repeated" ]; then
        echo "keylint: the plan has a duplicate tuple (two passes judge the same units): $(tr '\n' ' ' <<< "$repeated")" 1>&2;
        problems=1;
    fi;
    [ "$problems" -eq 0 ]
}
