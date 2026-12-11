#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: a part of tools/dev/guards-select.sh, for the same reason.
# The gate run's own names: the green line, the run directory name and the test that a run directory is evidence of a green run,
# sourced by tools/dev/guards-select.sh.
# Never run on its own: a part of the selector in the canonical form described in tools/dev/guards-select.sh.

declare -- GS_GREEN_LINE="group-run: GREEN"

# gs_group_run_is_evidence <run directory>: status 0 only for a finished gate run that ended green: the directory is read-only
# (a writable one is running, or was killed), its summary.txt is readable and has the GS_GREEN_LINE line. Every other answer, an
# unreadable file included, is status 1: only a run that passes this counts as evidence.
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
