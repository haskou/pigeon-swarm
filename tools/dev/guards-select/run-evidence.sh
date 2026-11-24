#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The group run's own names: the green line, the run directory name and the test that a run directory is approve evidence,
# sourced by tools/dev/guards-select.sh (card PS-1406: split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each GS_*
# variable, then `declare -f` of each gs_* function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the selector define.

declare -- GS_GREEN_LINE="group-run: GREEN"

# gs_group_run_is_evidence <run directory>: status 0 only for a finished group run that ended green: the directory is read-only
# (a writable one is running, or was killed), its summary.txt is readable and has the GS_GREEN_LINE line. Every other answer, an
# unreadable file included, is status 1: the approve cites only a run that passes this.
gs_group_run_is_evidence () 
{ 
    local dir=${1%/};
    [[ -d $dir && ! -w $dir ]] || return 1;
    [[ -f $dir/summary.txt && -r $dir/summary.txt ]] || return 1;
    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"
}

# gs_group_run_name <cards joined by _> <UTC stamp>: the name of the run directory under /runs, or status 1 without both words.
gs_group_run_name () 
{ 
    [[ $# -eq 2 ]] || return 1;
    printf '%s-%s' "$1" "$2"
}
