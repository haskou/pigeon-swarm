#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The planted-crate runs of the build stage (the justfile recipe `keylint-build`).
# Sourced by tools/guards/keylint/lib.sh (the planted controls of the holders, split out by responsibility).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# Runs every planted crate of fixtures/unstable-features/cases.tsv under `held_cargo`, on a copy in a
# temporary folder (nothing is written in the repository), and judges the exit code and output of each
# with `keylint_refusal_verdict`. A line is
# `name<TAB>crate<TAB>mode<TAB>extra arguments<TAB>hostile environment<TAB>expected`: mode is `build`,
# `clippy` (with --all-targets, so a gate in a test or an example is compiled) or `both`; the hostile
# environment is `-` or `NAME=value` assignments joined by `|` that the run exports first (the holder's own
# variables win over them; `@SCRATCH@` is the temporary folder, `@HOST@` the host triple of the nightly, also
# in the planted files); expected is `OK` or the exact text the refusal prints.
check_unstable_features () 
{ 
    # shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
    local fixtures=$here/fixtures/unstable-features scratch host name crate mode extra hostile expected modes subcommand;
    local output status file content arguments more assignments;
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/keylint-unstable.XXXXXX");
    cp -R "$fixtures/." "$scratch/";
    # shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
    host=$(rustc "+$nightly" -vV | sed -n 's/^host: //p');
    while IFS= read -r -d '' file; do
        content=$(cat "$file");
        printf '%s\n' "${content//@HOST@/$host}" > "$file";
    done < <(grep -rlZ '@HOST@' "$scratch" || true);
    while IFS='	' read -r name crate mode extra hostile expected; do
        [ -n "$name" ] || continue;
        hostile=${hostile//@SCRATCH@/$scratch};
        hostile=${hostile//@HOST@/$host};
        case $mode in 
            both)
                modes="build clippy"
            ;;
            build | clippy)
                modes=$mode
            ;;
            *)
                rm -rf "$scratch";
                keylint_die "cases.tsv row '$name' has the unknown mode '$mode'"
            ;;
        esac;
        for subcommand in $modes;
        do
            arguments=();
            [ "$subcommand" = build ] || arguments+=(--all-targets);
            more=();
            [ "$extra" = - ] || read -ra more <<< "$extra";
            status=0;
            output=$(cd "$scratch/$crate"
if [ "$hostile" != - ]; then
    IFS='|' read -ra assignments <<< "$hostile"
export "${assignments[@]}";
fi
held_cargo "$subcommand" --target-dir "$scratch/target-$name-$subcommand" "${arguments[@]}" "${more[@]}" 2>&1) || status=$?;
            keylint_refusal_verdict "$name ($subcommand)" "$status" "$output" "$expected" || { 
                rm -rf "$scratch";
                exit 1
            };
        done;
    done < <(grep -v '^#' "$fixtures/cases.tsv");
    rm -rf "$scratch";
    echo "keylint: ${judged_refusals:-0} planted-crate runs judged under held_cargo, each as its row says";
    stage_verdict+=" planted-crate-runs=${judged_refusals:-0}"
}
