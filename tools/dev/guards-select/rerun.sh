#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The rerun mode and the carry base of the group run: the run names, the evidence tests and the rows a rerun keeps,
# sourced by tools/dev/guards-select.sh (card PS-1406: split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each GS_*
# variable, then `declare -f` of each gs_* function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the selector define.

declare -- GS_GREEN_LINE="group-run: GREEN"
# --- the rerun mode of the group run (card PS-1381, SL-P1-PS1381 I9; docs/dev.md "Rerun mode") ---------------------
# A rerun is a group run that tests less, for a red card while its owner iterates. It is never approve evidence: its run
# directory name carries `-rerun-`, its summary holds the line GS_RERUN_LINE and never the line GS_GREEN_LINE, and
# gs_group_verdict is never green for it. The functions below are pure (they read the files named) and are the one place
# that knows those names.
declare -- GS_RERUN_LINE="RERUN: not approve evidence"

# gs_carry_pick_base <runs folder> <cards joined by _>: sets GS_CARRY_BASE to the name of the run a full group run may carry mutant
# verdicts from (card PS-1399, docs/dev.md "Carry and narrow"), or sets GS_CARRY_REASON and returns 1. It is the newest full run
# directory of exactly these cards (`<cards>-<UTC stamp>`, never a `-rerun-` name) that passes gs_group_run_is_carry_base: a finished,
# read-only run with the GREEN line, or one whose only open step is an e2e host step that has passed on its tree hash (the stamp). A
# newer red, writable (running or killed) or unfinished run is skipped, never a base. The
# record, manifest, tar and ledger of that run are checked by tools/dev/mutants-carry.py (I2), scope by scope. Pure: it reads the folder.
# shellcheck disable=SC2034 # GS_CARRY_BASE and GS_CARRY_REASON are read by the recipe and the self-test
gs_carry_pick_base () 
{ 
    local runs=${1%/} joined=$2 entry name suffix;
    local -a names=();
    GS_CARRY_BASE='' GS_CARRY_REASON='';
    for entry in "$runs"/*;
    do
        [[ -d $entry ]] || continue;
        name=${entry##*/};
        suffix=${name#"$joined"-};
        if [[ $suffix != "$name" && $suffix =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
            names+=("$name");
        fi;
    done;
    if [[ ${#names[@]} -eq 0 ]]; then
        GS_CARRY_REASON="no earlier full run of ${joined//_/ } in $runs";
        return 1;
    fi;
    while IFS= read -r name; do
        if gs_group_run_is_carry_base "$runs/$name" "$runs"; then
            GS_CARRY_BASE=$name;
            return 0;
        fi;
    done < <(printf '%s\n' "${names[@]}" | LC_ALL=C sort -r);
    GS_CARRY_REASON="no earlier run of ${joined//_/ } is a finished, read-only, green full run, or one whose e2e host step passed on its tree hash (a red, rerun, writable or unfinished run is never a base)";
    return 1
}

# gs_group_run_is_carry_base <run directory> <runs folder>: status 0 for a run whose mutant verdicts a later full run may carry from
# (card PS-1399, SL-PS1398 decision (b), docs/dev.md "Carry and narrow", "The base"): a run that passes gs_group_run_is_evidence, or a
# finished run whose only open step is the e2e host step and that host step has passed on the same tree hash. That is proved by the stamp
# `<runs folder>/e2e-passed/<hash>` that the host-step command writes only after exit 0 on that tree (a regular file, not a link, whose
# content is exactly `<hash>` and a newline). The e2e host step proves nothing about mutants: a carried verdict rests only on in-container
# stages, which check_base requires to be all PASS. The second form needs ALL of: the directory is read-only; no rerun name, no rerun line,
# no `group-run: RED` line, no DOCKERFILE-CARD line; one HOST-STEP-PENDING line and it is the e2e one (the cross-namespace host step has no
# stamp, so such a run is never a base) whose HASH= equals the `tree hash at start` and the `tree hash at end` of the summary; the ledger
# has its closing-sweep line. gs_group_run_is_evidence is unchanged: the approve and Done still need the run's own host step. Pure.
gs_group_run_is_carry_base () 
{ 
    local dir=${1%/} runs=${2%/} name summary hash pending stamp;
    if gs_group_run_is_evidence "$dir"; then
        return 0;
    fi;
    name=${dir##*/};
    summary=$dir/summary.txt;
    [[ -d $dir && ! -w $dir ]] || return 1;
    [[ $name != *-rerun-* ]] || return 1;
    [[ -f $summary && -r $summary && -f $dir/ledger.tsv && -r $dir/ledger.tsv ]] || return 1;
    if grep -qFx -- "$GS_RERUN_LINE" "$summary"; then
        return 1;
    fi;
    if grep -q -- '^group-run: RED' "$summary"; then
        return 1;
    fi;
    if grep -q -- '^DOCKERFILE-CARD' "$summary"; then
        return 1;
    fi;
    [[ $(grep -c -- '^HOST-STEP-PENDING:' "$summary") -eq 1 ]] || return 1;
    pending=$(grep -- '^HOST-STEP-PENDING: e2e, ' "$summary") || return 1;
    [[ $pending =~ \(HASH=([0-9a-f]{64})\) ]] || return 1;
    hash=${BASH_REMATCH[1]};
    grep -qFx -- "tree hash at start: $hash" "$summary" || return 1;
    grep -qFx -- "tree hash at end:   $hash" "$summary" || return 1;
    awk -F'\t' '$1 == "end" && $2 == "closing-sweep" { found = 1 } END { exit !found }' "$dir/ledger.tsv" || return 1;
    stamp=$runs/e2e-passed/$hash;
    [[ ! -L $runs/e2e-passed && -f $stamp && ! -L $stamp && -r $stamp ]] || return 1;
    # shellcheck disable=SC2026 # bash prints the newline of the quoted text as a literal newline: that is the text compared
    [[ $(cat -- "$stamp"; echo x) == "$hash"'
'x ]]
}

# gs_group_run_is_evidence <run directory>: status 0 only for a finished full group run that ended green: the directory is
# read-only (a writable one is running, or was killed), its name is no rerun name, its summary.txt has no GS_RERUN_LINE line and
# has the GS_GREEN_LINE line. Every other answer, an unreadable file included, is status 1: the approve cites only a run that
# passes this. (Every full run writes the base records of its scopes, docs/dev.md "Carry and narrow"; only a run that passes this
# function, or gs_group_run_is_carry_base below, is read as a base.)
gs_group_run_is_evidence () 
{ 
    local dir=${1%/} name;
    name=${dir##*/};
    [[ -d $dir && ! -w $dir ]] || return 1;
    [[ $name != *-rerun-* ]] || return 1;
    [[ -f $dir/summary.txt && -r $dir/summary.txt ]] || return 1;
    if grep -qFx -- "$GS_RERUN_LINE" "$dir/summary.txt"; then
        return 1;
    fi;
    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"
}

# gs_group_run_name <cards joined by _> <full|rerun> <UTC stamp>: the name of the run directory under /runs, or status 1.
gs_group_run_name () 
{ 
    case $2 in 
        full)
            printf '%s-%s' "$1" "$3"
        ;;
        rerun)
            printf '%s-rerun-%s' "$1" "$3"
        ;;
        *)
            return 1
        ;;
    esac
}

# gs_rerun_failed_keys <ledger.tsv>: prints, byte-sorted and once each, the key `<card>-<id>` of every mutant row that was not
# green in that run: a mutant-kind line (the `mutants-`, `hand-`, `diff-`, `tar-`, `sweep-` and `carry-` stages of a scope or hand list,
# the `sweep-<key>-again` of a rejected narrow run, and their `:evidence`, `:disk-full` and `:environment` lines) whose code is not 0, a SKIPPED line included (the row never ran).
# `<card>-<id>` is the scope id of card.list, or `<card>-hand` and `<card>-hand-daemon` for the hand lists. Pure.
gs_rerun_failed_keys () 
{ 
    awk -F'\t' '$1 == "mutant" && $3 != 0 {
        name = $2; sub(/:.*/, "", name); sub(/^(mutants|hand|tar|diff|sweep|carry)-/, "", name); sub(/-again$/, "", name); print name
    }' "$1" | LC_ALL=C sort -u
}

# gs_rerun_gates <crates in the diff> <guards+ci-selftest selected 0|1> <acceptance rows>: the test stages of a rerun, in order, as
# words: `tests` (nextest of the touched crates, when the diff has a crate), `selftest` (`just ci-selftest`, when the guards are
# selected: a tools-only diff has tests there, its self-test cases) and `accepts` (every acceptance row: the ignored and release
# tests that only they run). A diff with none of the three has no test stage. Pure.
gs_rerun_gates () 
{ 
    [[ $# -eq 3 ]] || return 1;
    [[ $1 =~ ^[0-9]+$ && $2 =~ ^[01]$ && $3 =~ ^[0-9]+$ ]] || return 1;
    if [[ $1 -gt 0 ]]; then
        echo tests;
    fi;
    if [[ $2 -eq 1 ]]; then
        echo selftest;
    fi;
    if [[ $3 -gt 0 ]]; then
        echo accepts;
    fi;
    return 0
}

# gs_rerun_keep_rows <failed keys, one per line>: the rows of the current per-card input that a rerun runs. Reads the caller's
# arrays `plan_scopes` (`<card> <id> ...`) and `plan_hands` (`<card> <file> <mode>`), sets GS_RERUN_SCOPES and GS_RERUN_HANDS to the
# rows whose key (`<card>-<id>`, `<card>-<file without .list>`) is in the failed keys, and GS_RERUN_UNMATCHED to the failed keys that
# no row has (a row that left the card.list since). Pure.
# shellcheck disable=SC2034,SC2154 # the GS_RERUN_* results are read by the recipe and the self-test; plan_scopes and plan_hands are the caller's
gs_rerun_keep_rows () 
{ 
    local key card id file row;
    local -A failed=() used=();
    GS_RERUN_SCOPES=() GS_RERUN_HANDS=() GS_RERUN_UNMATCHED=();
    while IFS= read -r key; do
        if [[ -n $key ]]; then
            failed[$key]=1;
        fi;
    done <<< "$1";
    for row in "${plan_scopes[@]+"${plan_scopes[@]}"}";
    do
        read -r card id _ <<< "$row";
        if [[ -n ${failed[$card-$id]:-} ]]; then
            GS_RERUN_SCOPES+=("$row");
            used[$card-$id]=1;
        fi;
    done;
    for row in "${plan_hands[@]+"${plan_hands[@]}"}";
    do
        read -r card file _ <<< "$row";
        if [[ -n ${failed[$card-${file%.list}]:-} ]]; then
            GS_RERUN_HANDS+=("$row");
            used[$card-${file%.list}]=1;
        fi;
    done;
    for key in "${!failed[@]}";
    do
        if [[ -z ${used[$key]:-} ]]; then
            GS_RERUN_UNMATCHED+=("$key");
        fi;
    done;
    if [[ ${#GS_RERUN_UNMATCHED[@]} -gt 0 ]]; then
        mapfile -t GS_RERUN_UNMATCHED < <(printf '%s\n' "${GS_RERUN_UNMATCHED[@]}" | LC_ALL=C sort);
    fi
}

# gs_rerun_pick_source <runs folder> <cards joined by _>: sets GS_RERUN_SOURCE to the name of the run a rerun reads, the newest run
# directory of exactly these cards (a full run or an earlier rerun; the stamp in the name sorts), or sets GS_RERUN_REASON and returns 1:
# there is none, the newest is still writable (running or killed: never read), it has no ledger.tsv, or its ledger has no
# `end<TAB>closing-sweep` line (the run died before its end, so its rows are not all known: it would read as "none failed").
# shellcheck disable=SC2034 # GS_RERUN_SOURCE is read by the recipe and the self-test
gs_rerun_pick_source () 
{ 
    local runs=${1%/} joined=$2 entry name newest='';
    GS_RERUN_REASON='' GS_RERUN_SOURCE='';
    for entry in "$runs"/*;
    do
        [[ -d $entry ]] || continue;
        name=${entry##*/};
        # The newest by the stamp, the last word of the name: a rerun and a full run of the same cards sort by time, not by name.
        if [[ $name =~ ^${joined}-(rerun-)?[0-9]{8}T[0-9]{6}Z$ && ${name##*-} > ${newest##*-} ]]; then
            newest=$name;
        fi;
    done;
    if [[ -z $newest ]]; then
        GS_RERUN_REASON="no earlier run of ${joined//_/ } in $runs: a rerun reads a red run, so run the group run first";
        return 1;
    fi;
    if [[ -w $runs/$newest ]]; then
        GS_RERUN_REASON="the newest run $newest is still writable (running, or killed before it ended): wait for it, or ask the producer to clear it";
        return 1;
    fi;
    if [[ ! -f $runs/$newest/ledger.tsv || ! -r $runs/$newest/ledger.tsv ]]; then
        GS_RERUN_REASON="the newest run $newest has no readable ledger.tsv";
        return 1;
    fi;
    if ! awk -F'\t' '$1 == "end" && $2 == "closing-sweep" { found = 1 } END { exit !found }' "$runs/$newest/ledger.tsv"; then
        GS_RERUN_REASON="the newest run $newest has no closing-sweep line in its ledger: it died before its end, so its failed rows are unknown; run the group run again";
        return 1;
    fi;
    GS_RERUN_SOURCE=$newest
}
