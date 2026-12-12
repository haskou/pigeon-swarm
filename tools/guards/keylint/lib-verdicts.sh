#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The verdicts on planted crates and on the build logs, and the text helpers of the keylint parts.
# Sourced by tools/guards/keylint/lib.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# The verdict on the verbose cargo log (`-v`) of one build run of the build stage: `keylint_build_log_verdict <label> <log> <command prefix>
# <needle>...`. Every compile line of the log (`Running `<command> --crate-name ...`) starts with the command prefix: the wrapper
# `rustc-held.sh` of the holder, or plain `rustc` for the run that has no holder, so no unit is compiled around it. Every needle (a piece
# of a compile line: the crate of the driver, of the helper, a test target) is in a compile line: a unit that cargo held fresh prints no
# compile line, so a run that skipped the clean, or that was another command, does not hold. A passing verdict counts itself (`judged_builds`).
keylint_build_log_verdict () 
{ 
    local label=$1 log=$2 prefix=$3 compile_lines line needle problems=0;
    shift 3;
    compile_lines=$(grep -F -e ' --crate-name ' <<< "$log" | grep -F -e 'Running `' || true);
    if [ -z "$compile_lines" ]; then
        echo "keylint: the cargo log of $label has no compile line (a build that compiled nothing is not judged)" 1>&2;
        return 1;
    fi;
    while IFS= read -r line; do
        case $line in 
            *"Running \`$prefix"*)

            ;;
            *)
                echo "keylint: $label compiled a unit around its holder (the compile line does not start with '$prefix'): ${line:0:160}" 1>&2;
                problems=1
            ;;
        esac;
    done <<< "$compile_lines";
    for needle in "$@";
    do
        if ! grep -qF -- "$needle" <<< "$compile_lines"; then
            echo "keylint: $label did not compile '$needle' (no compile line holds it)" 1>&2;
            problems=1;
        fi;
    done;
    [ "$problems" -eq 0 ] || return 1;
    judged_builds=$((${judged_builds:-0} + 1))
}

# The lines of a text that are not comments.
keylint_code_of () 
{ 
    printf '%s\n' "$1" | grep -v '^[[:space:]]*#' || true
}

# The code of the shell function `name` in a script text, from its first line to the closing brace.
keylint_function_code () 
{ 
    printf '%s\n' "$1" | awk -v name="$2" '$0 ~ "^" name "\\(\\) [{(]" { found = 1 } found { print } found && /^[})]/ { exit }' | grep -v '^[[:space:]]*#' || true
}

# The verdict on one planted crate: `expected` is OK (the crate must build) or the exact text of the
# refusal. A crate that builds when it must be refused, or that fails with another error, fails the run:
# the planted crates of the holder end here. A passing verdict counts itself
# (`judged_refusals`): the stage reports how many it judged and the merge stage compares that with its table.
keylint_refusal_verdict () 
{ 
    local name=$1 status=$2 output=$3 expected=$4;
    if [ "$expected" = OK ]; then
        if [ "$status" -ne 0 ]; then
            echo "keylint: planted crate '$name' must build and failed (exit $status): the holder refuses an allowed gate" 1>&2;
            printf '%s\n' "$output" 1>&2;
            return 1;
        fi;
        judged_refusals=$((${judged_refusals:-0} + 1));
        return 0;
    fi;
    if [ "$status" -eq 0 ]; then
        echo "keylint: planted crate '$name' compiled (exit 0): a gate outside the allowed row is not refused" 1>&2;
        return 1;
    fi;
    if ! grep -qF -- "$expected" <<< "$output"; then
        echo "keylint: planted crate '$name' failed, but not with the expected text '$expected'" 1>&2;
        printf '%s\n' "$output" 1>&2;
        return 1;
    fi;
    judged_refusals=$((${judged_refusals:-0} + 1))
}
