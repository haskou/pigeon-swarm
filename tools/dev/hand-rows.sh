#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The hand-row rule of `.studio/guides/mutation-controls.md` ("Scope", points 2 and 3, and the limit of 10 rows per card), checked as
# text on the run copy of the lists of a card (`<input>/<card>/hand.list` and `hand-daemon.list`), never on the live scratch file.
# Sourced by the preflight of `just group-run` (docs/dev.md, "Order, gates and the mutants"), which defines `bad <text>` (it prints
# the refusal and turns the preflight red). This file is the one implementation of the rule: the grammar of the why line lives only
# in the parts below, and docs/dev.md gives it as text. The row grammar, the sha256 and `patch -F0` stay with the recipe
# (`check_hand_list`): here a row is any line that is neither empty nor a `#` comment.
# bash only (`=~` differs in zsh). Docker-free self-test with a planted-bug control per check: tools/dev/hand-rows-selftest.sh.
# What stays with the reviewer, outside this gate: whether the class fits the patch, whether the generated claim is true against
# `cargo mutants --list`, and what the line number means.
#
# Use: hand_rows_check <card> <input dir>   (prints each refusal through `bad`; returns 0 either way)

# The parts of the why line `# why <id> <class> <file>:<line> generated: <text>`; the self-test breaks one part at a time.
hr_id_re='[A-Za-z0-9._-]{1,64}'
hr_class_re='H[1-9]'
hr_file_re='[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*'
hr_line_re='[1-9][0-9]*'
hr_text_re='[^[:space:]]|[^[:space:]].*[^[:space:]]'
hr_why_ish_re='^#[[:space:]]*why([^[:alnum:]]|$)'
hr_max_rows=10

hr_why_re() { # <class part>: the whole grammar, composed from the parts on each call
    printf '^# why (%s) (%s) (%s):(%s) generated: (%s)$' "$hr_id_re" "$1" "$hr_file_re" "$hr_line_re" "$hr_text_re"
}

hr_refuse() { # <where> <what is wrong> <rule> <what to do>
    bad "$1: $2; hand-row rule ($3): $4"
}

hr_is_row() { [[ $1 != '#'* && $1 =~ [^[:space:]] ]]; }

hr_check_cr() { # <where> <list file>: a CR makes every regex below unreliable, so a list that holds one is refused alone
    local status=0
    grep -q $'\r' "$2" || status=$?
    case $status in
        1) return 0 ;;
        0) hr_refuse "$1" "the list holds a carriage return byte" 'docs/dev.md "Hand rows"' "write the list with LF line ends" ;;
        *) hr_refuse "$1" "the list cannot be read" 'docs/dev.md "Hand rows"' "check the per-card folder" ;;
    esac
    return 1
}

hr_check_file_safe() { # <where> <why file>
    [[ /$2/ != */../* ]] || { hr_refuse "$1" "the why file $2 has a .. segment" 'mutation-controls.md "Scope" point 3' "name the patched file relative to the repository root"; return 1; }
}

hr_parse_why() { # <where> <line>: sets hr_why_id and hr_why_file; refuses a why line that misses the grammar
    local where=$1 line=$2 target
    if [[ $line =~ $(hr_why_re "$hr_class_re") ]]; then
        read -r _ _ hr_why_id _ target _ <<<"$line"
        hr_why_file=${target%:*}
        hr_check_file_safe "$where" "$hr_why_file"
    elif [[ $line =~ $(hr_why_re '[^ ]+') ]]; then
        hr_refuse "$where" "the class is not H1 to H9" 'mutation-controls.md "Scope" point 2' "use a class of H1-H9, or drop the row"
        return 1
    else
        hr_refuse "$where" "a malformed why line" 'mutation-controls.md "Scope" point 3' \
            'write "# why <id> <H1-H9> <file>:<line> generated: <none|the generated mutant and why it does not prove the row>" directly above the row, or drop the row'
        return 1
    fi
}

hr_check_orphan() { # <where> <next line>: a valid why line is directly followed by its row
    hr_is_row "$2" && return 0
    hr_refuse "$1" "a why line that is not directly followed by its row (orphan)" 'mutation-controls.md "Scope" point 3' "put the why line directly above its row, or drop it"
    return 1
}

hr_check_row_why() { # <where> <id>: the row has no why line on the physical line above it
    hr_refuse "$1" "the row $2 has no why line directly above it" 'mutation-controls.md "Scope" point 3' \
        'add "# why <id> <H1-H9> <file>:<line> generated: <none|...>" directly above the row, or drop the row'
    return 1
}

hr_check_id() { # <where> <row id>: the why line names this row
    [[ $hr_why_id == "$2" ]] && return 0
    hr_refuse "$1" "the why line names the row $hr_why_id, not $2" 'mutation-controls.md "Scope" point 3' "write the id of the row below the why line"
    return 1
}

hr_check_target() { # <where> <patch file under the run input, or none>: the why file is a `+++ b/<file>` target of the row's patch
    local targets=() target
    [[ -f $2 ]] || return 0 # a missing patch is refused by the recipe's own check, once
    mapfile -t targets < <(awk '/^\+\+\+ b\//{ p = substr($0, 7); sub(/\t.*/, "", p); print p }' "$2")
    for target in "${targets[@]}"; do [[ $target == "$hr_why_file" ]] && return 0; done
    hr_refuse "$1" "the why file $hr_why_file is not a +++ b/ target of the patch of the row" 'mutation-controls.md "Scope" point 3' \
        "name a file the patch changes, or drop the row"
    return 1
}

hr_check_count() { # <where>: the rows of both lists of one card
    [[ $hr_rows -le $hr_max_rows ]] && return 0
    hr_refuse "$1" "$hr_rows hand rows over hand.list and hand-daemon.list" "$hr_max_rows rows per card" \
        "cut to $hr_max_rows rows; more means the generated scope or the tests are wrong"
    return 1
}

hr_row() { # <where> <card> <input> <patch> <id> <previous line> <index>: the row at <index>, against the why line state
    local where=$1 card=$2 input=$3 patch=$4 id=$5 prev=$6 i=$7 patch_file=none
    if [[ $hr_pending_at -ne $((i - 1)) ]]; then
        [[ $prev =~ $hr_why_ish_re ]] || hr_check_row_why "$where" "$id" || true # a malformed why line above is refused already
        return 0
    fi
    hr_check_id "$where" "$id" || true
    [[ $patch == "$card"/* && /$patch/ != */../* ]] && patch_file=$input/$patch
    hr_check_target "$where" "$patch_file" || true
}

hr_list() { # <card> <name> <input>: every check of one list; a refusal never stops the next check
    local card=$1 name=$2 input=$3 lines=() i prev id patch
    local file=$input/$card/$name
    hr_check_cr "$card/$name" "$file" || return 0
    mapfile -t lines <"$file" || { hr_refuse "$card/$name" "the list cannot be read" 'docs/dev.md "Hand rows"' "check the per-card folder"; return 0; }
    hr_pending_at=-2
    for i in "${!lines[@]}"; do
        prev=""
        if [[ $i -gt 0 ]]; then prev=${lines[i - 1]}; fi
        if hr_is_row "${lines[i]}"; then
            read -r id _ patch _ <<<"${lines[i]}"
            hr_rows=$((hr_rows + 1))
            hr_row "$card/$name:$((i + 1))" "$card" "$input" "$patch" "$id" "$prev" "$i"
        elif [[ ${lines[i]} =~ $hr_why_ish_re ]]; then
            if hr_parse_why "$card/$name:$((i + 1))" "${lines[i]}"; then
                hr_pending_at=$i
                hr_check_orphan "$card/$name:$((i + 1))" "${lines[i + 1]:-}" || true
            fi
        fi
    done
}

hand_rows_check() { # <card> <input dir>
    local card=$1 input=$2 name LC_ALL=C
    hr_rows=0 hr_pending_at=-2 hr_why_id="" hr_why_file=""
    for name in hand.list hand-daemon.list; do
        if [[ -f $input/$card/$name ]]; then hr_list "$card" "$name" "$input"; fi
    done
    hr_check_count "$card/hand.list+hand-daemon.list" || true
}
