#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The group run of the card tier: the paths.list reader, the changed-set refusals, the path class table and the verdict,
# sourced by tools/dev/guards-select.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each GS_*
# variable, then `declare -f` of each gs_* function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the selector define.

# --- the group run (docs/dev.md "Per-card input", "What the diff selects") -------------
# `just group-run` sources this file. It refuses the tree (a red select stage that halts the run) when the changed
# set cannot be trusted or holds a path outside the card paths, because a run that widened or narrowed itself
# would test another tree than the base plus the cards' own diff. Its path table is `gs_group_path_class`.

# The characters of a paths.list entry, spelled out so that no locale widens a range.
declare -- GS_PATH_LIST_CHARS="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"

# Sets GS_FOREIGN to the paths of GS_PATHS that no entry of GS_ADMITTED admits. An exact entry admits that path
# only; a folder entry (ending in `/`) admits the paths below it, so `crates/sdk/` never admits
# `crates/sdk-node/x`. The comparison is byte for byte and case-sensitive: `crates/Sdk/x` is foreign.
gs_foreign_paths () 
{ 
    local path entry admitted;
    GS_FOREIGN=();
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}";
    do
        admitted=0;
        for entry in "${GS_ADMITTED[@]+"${GS_ADMITTED[@]}"}";
        do
            case $entry in 
                */)
                    [[ $path != "$entry"* ]] || admitted=1
                ;;
                *)
                    [[ $path != "$entry" ]] || admitted=1
                ;;
            esac;
        done;
        if [[ $admitted -eq 0 ]]; then
            GS_FOREIGN+=("$path");
        fi;
    done
}

# gs_group_changed_set <paths.list>...: the changed set of a group run against the card base (GS_PATHS, GS_BASE),
# the union of the card paths (GS_ADMITTED), the changed paths outside it (GS_FOREIGN), and GS_REFUSAL: why the
# tree is refused, or the empty text. Every reason of gs_card_base and gs_changed_paths refuses (an empty set too).
# Needs GS_ROOT and GS_WORK.
# shellcheck disable=SC2034 # GS_REFUSAL is read by the recipe and the self-test
gs_group_changed_set () 
{ 
    local list;
    GS_REFUSAL='' GS_FAIL_REASON='';
    GS_ADMITTED=() GS_FOREIGN=() GS_PATHS=();
    if [[ $# -eq 0 ]]; then
        GS_REFUSAL="no paths.list named";
        return 0;
    fi;
    for list in "$@";
    do
        if ! gs_paths_list_read "$list"; then
            GS_REFUSAL="a paths.list is refused: $GS_LIST_REASON";
            return 0;
        fi;
    done;
    if gs_card_base; then
        gs_changed_paths "$GS_CARD_BASE";
    fi;
    if [[ -n $GS_FAIL_REASON ]]; then
        GS_REFUSAL="the changed set cannot be trusted: $GS_FAIL_REASON";
        return 0;
    fi;
    gs_foreign_paths;
    if [[ ${#GS_FOREIGN[@]} -gt 0 ]]; then
        GS_REFUSAL="${#GS_FOREIGN[@]} changed paths lie outside the card paths: a worktree takes main only by git merge --ff-only and a new pigeonBase, never by a copy";
    fi
}

# The document row of the group-run table: a path under a doc folder, or a *.md at the repository root. A build
# shape selects everything (finding F3), a frozen vector of docs/adr/vectors selects pigeon-crypto, whose tests read
# it at run time (finding F1), a path that the guard-family table sends to self-tests or keylint is a guard input
# (today docs/adr/0004-crate-graph.md, read by tools/guards/tests/adr_graph.rs) and no
# document, so the group takes the no-crate branch with guards-card; anything else is a document. The family table is
# read, not copied: a later guard-input row there needs no second edit here. Its no-match answer `every` does not
# count, since it names no family. Pure.
gs_group_document_row () 
{ 
    if gs_is_build_shape "$1"; then
        GS_CLASS_EVERY=1;
        return 0;
    fi;
    if [[ $1 == docs/adr/vectors/* ]]; then
        GS_CLASS_PACKAGE=pigeon-crypto;
        return 0;
    fi;
    gs_families_for_path "$1";
    case " $GS_ROW " in 
        *" self-tests "* | *" keylint "*)
            return 0
        ;;
    esac;
    GS_CLASS_DOC=1
}

# gs_group_hand_inputs <card> <the card's per-card input folder>: prints one refusal line for each of hand.list, hand-daemon.list
# and patches/ that the folder holds (any kind of entry, a link included) and returns 1; prints nothing and returns 0 when there is none.
# The group run has no hand stage: a hand input is refused at the preflight, never run. Pure.
gs_group_hand_inputs () 
{ 
    local card=$1 folder=$2 name refused=0;
    for name in hand.list hand-daemon.list patches;
    do
        if [[ -e $folder/$name || -L $folder/$name ]]; then
            echo "$card/$name: hand mutant rows are not run: the group run has no hand stage, so remove hand.list, hand-daemon.list and patches/ from the card folder (the generated scopes are the mutation evidence; logic that cargo-mutants cannot mutate gets a targeted test named in the review: mutation-controls.md)";
            refused=1;
        fi;
    done;
    return "$refused"
}

# gs_group_path_class <path>: the group-run table for one changed path (docs/dev.md "What the diff selects"). Sets
# GS_CLASS_PACKAGE (`pigeon-<dir>` or empty) and, each 0 or 1, GS_CLASS_EVERY (every member and every extra stage),
# GS_CLASS_GUARDS (`just guards` and `just ci-selftest`), GS_CLASS_DOC (a document), GS_CLASS_SHELL, GS_CLASS_FUZZ,
# GS_CLASS_CRYPTO_UI (`ci-crate-review` adds the secret-type compile-fail run), GS_CLASS_CROSS_NS (the host step),
# GS_CLASS_DOCKERFILE and GS_CLASS_E2E (the e2e host step, `gs_e2e_for_path`). First row wins; no row is everything. Pure.
gs_group_path_class () 
{ 
    local path=$1 member;
    GS_CLASS_PACKAGE='' GS_CLASS_EVERY=0 GS_CLASS_GUARDS=0 GS_CLASS_DOC=0;
    GS_CLASS_SHELL=0 GS_CLASS_FUZZ=0 GS_CLASS_CRYPTO_UI=0 GS_CLASS_CROSS_NS=0 GS_CLASS_DOCKERFILE=0 GS_CLASS_E2E=0;
    if gs_path_is_unreadable "$path"; then
        GS_CLASS_EVERY=1;
    else
        case $path in 
            crates/*/* | apps/*/*)
                member=${path#*/};
                GS_CLASS_PACKAGE=pigeon-${member%%/*}
            # suppression-sites.txt is read by the pigeon-crypto test `source_rules`, by the guard tool (compiled in; its tests and scan), by
            # the key-type lint and by clippy-conf-dir-selftest.sh (its grep over tools/guards/keylint): the full `guards` stays.
            ;;
            tools/guards/keylint/suppression-sites.txt)
                GS_CLASS_PACKAGE=pigeon-crypto GS_CLASS_GUARDS=1
            # planted.txt is read by the pigeon-crypto test `clippy_disallowed` and by the guard tool tests (clippy_bans/rows.rs); the
            # generator that rewrites it is called by no recipe, and no ci-selftest script reads it. `guards-card` runs the tool families.
            ;;
            tools/guards/fixtures/clippy-bans/planted.txt)
                GS_CLASS_PACKAGE=pigeon-crypto
            # deny.toml is read by `just deny` and `reuse` (every run), by the guard tool tests and the key-type lint (`guards`), by
            # product-artifact-check-selftest (ci-selftest) and by `product` (`notices check`: about.toml equals it). `product` runs
            # for the closure of pigeon-cli; no other stage reads it (the fuzz check reads fuzz/deny.toml).
            ;;
            deny.toml)
                GS_CLASS_PACKAGE=pigeon-cli GS_CLASS_GUARDS=1
            # The scripts of tools/dev are read by the wasm, secret-service, product and fuzz stages.
            ;;
            tools/dev/*)
                GS_CLASS_EVERY=1
            ;;
            tools/*)
                GS_CLASS_GUARDS=1
            ;;
            fuzz/*)

            ;;
            docs/* | internal/* | design/* | planning/* | LICENSES/*)
                gs_group_document_row "$path"
            # The two workflow files are read by `reuse` (REUSE.toml) only: no local stage runs a workflow (the runner reads .forgejo/).
            # Exact paths, so a new file under .github/ selects everything.
            ;;
            .github/workflows/pages.yml | .github/workflows/probe.yml)
                gs_group_document_row "$path"
            ;;
            */*)
                GS_CLASS_EVERY=1
            ;;
            *.md)
                gs_group_document_row "$path"
            ;;
            *)
                GS_CLASS_EVERY=1
            ;;
        esac;
    fi;
    case $path in 
        *.sh | dev | tools/* | e2e/* | justfile)
            GS_CLASS_SHELL=1
        ;;
    esac;
    if gs_fuzz_for_path "$path"; then
        GS_CLASS_FUZZ=1;
    fi;
    if gs_crypto_ui_for_path "$path"; then
        GS_CLASS_CRYPTO_UI=1;
    fi;
    if gs_e2e_for_path "$path"; then
        GS_CLASS_E2E=1;
    fi;
    if gs_cross_ns_for_path "$path"; then
        GS_CLASS_CROSS_NS=1;
    fi;
    case $path in 
        crates/platform/src/keystore/secret_service.rs | crates/platform/src/keystore/secret_service/* | tools/dev/secret-service/*)
            # The signed list of the reminder, plus the whole adapter folder and the daemon scripts (wider, never narrower).
            GS_CLASS_CROSS_NS=1
        ;;
    esac;
    case $path in 
        tools/dev/Dockerfile)
            GS_CLASS_DOCKERFILE=1
        ;;
    esac;
    if [[ $GS_CLASS_EVERY -eq 1 ]]; then
        GS_CLASS_GUARDS=1 GS_CLASS_SHELL=1 GS_CLASS_FUZZ=1 GS_CLASS_CROSS_NS=1;
    fi;
    if [[ $GS_CLASS_EVERY -eq 1 ]]; then
        GS_CLASS_CRYPTO_UI=1;
    fi;
    if [[ $GS_CLASS_EVERY -eq 1 ]]; then
        GS_CLASS_E2E=1;
    fi
}

# The union of gs_group_path_class over GS_PATHS: GS_GROUP_PACKAGES (sorted, each once) and, each 0 or 1,
# GS_GROUP_EVERY, GS_GROUP_GUARDS, GS_GROUP_SHELL, GS_GROUP_FUZZ (with GS_GROUP_FUZZ_PATH: the first path that
# triggers it, `%q`-quoted, or the empty text), GS_GROUP_CRYPTO_UI (with GS_GROUP_CRYPTO_UI_PATH, the same way),
# GS_GROUP_CROSS_NS, GS_GROUP_DOCKERFILE, GS_GROUP_E2E (with GS_GROUP_E2E_PATH: the first path that triggers it, `%q`-quoted, or the
# fixed text `closure unknown` or `empty changed set`, and GS_GROUP_E2E_MEMBERS: the number of closure members) and
# GS_GROUP_DOCS_ONLY: every path is a document, so the run is the document stages and `just card-doc-readers`.
# An empty set is never documents only.
# shellcheck disable=SC2034 # the GS_GROUP_* results are read by the recipe and the self-test
gs_group_select () 
{ 
    local path;
    local -A packages=();
    GS_GROUP_PACKAGES=() GS_GROUP_EVERY=0 GS_GROUP_GUARDS=0 GS_GROUP_SHELL=0 GS_GROUP_FUZZ=0 GS_GROUP_FUZZ_PATH='';
    GS_GROUP_CRYPTO_UI=0 GS_GROUP_CRYPTO_UI_PATH='' GS_GROUP_CROSS_NS=0 GS_GROUP_DOCKERFILE=0 GS_GROUP_DOCS_ONLY=0;
    GS_GROUP_E2E=0 GS_GROUP_E2E_PATH='' GS_GROUP_E2E_MEMBERS=${#GS_E2E_CLOSURE[@]};
    if [[ ${#GS_PATHS[@]} -gt 0 ]]; then
        GS_GROUP_DOCS_ONLY=1;
    fi;
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}";
    do
        gs_group_path_class "$path";
        if [[ -n $GS_CLASS_PACKAGE ]]; then
            packages[$GS_CLASS_PACKAGE]=1;
        fi;
        if [[ $GS_CLASS_DOC -eq 0 ]]; then
            GS_GROUP_DOCS_ONLY=0;
        fi;
        GS_GROUP_EVERY=$((GS_GROUP_EVERY | GS_CLASS_EVERY));
        GS_GROUP_GUARDS=$((GS_GROUP_GUARDS | GS_CLASS_GUARDS));
        GS_GROUP_SHELL=$((GS_GROUP_SHELL | GS_CLASS_SHELL));
        GS_GROUP_FUZZ=$((GS_GROUP_FUZZ | GS_CLASS_FUZZ));
        if [[ $GS_CLASS_FUZZ -eq 1 && -z $GS_GROUP_FUZZ_PATH ]]; then
            printf -v GS_GROUP_FUZZ_PATH '%q' "$path";
        fi;
        GS_GROUP_CRYPTO_UI=$((GS_GROUP_CRYPTO_UI | GS_CLASS_CRYPTO_UI));
        if [[ $GS_CLASS_CRYPTO_UI -eq 1 && -z $GS_GROUP_CRYPTO_UI_PATH ]]; then
            printf -v GS_GROUP_CRYPTO_UI_PATH '%q' "$path";
        fi;
        GS_GROUP_CROSS_NS=$((GS_GROUP_CROSS_NS | GS_CLASS_CROSS_NS));
        GS_GROUP_DOCKERFILE=$((GS_GROUP_DOCKERFILE | GS_CLASS_DOCKERFILE));
        GS_GROUP_E2E=$((GS_GROUP_E2E | GS_CLASS_E2E));
        if [[ $GS_CLASS_E2E -eq 1 && -z $GS_GROUP_E2E_PATH ]]; then
            printf -v GS_GROUP_E2E_PATH '%q' "$path";
        fi;
    done;
    # An unknown closure and an empty set select the host step whatever the paths say (fail closed, never a narrower run).
    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then
        GS_GROUP_E2E=1 GS_GROUP_E2E_PATH='closure unknown';
    else
        if [[ ${#GS_PATHS[@]} -eq 0 ]]; then
            GS_GROUP_E2E=1 GS_GROUP_E2E_PATH='empty changed set';
        fi;
    fi;
    if [[ ${#packages[@]} -gt 0 ]]; then
        mapfile -t GS_GROUP_PACKAGES < <(printf '%s\n' "${!packages[@]}" | LC_ALL=C sort);
    fi
}

# gs_group_verdict <red stages> <cross_ns> <dockerfile_card> <e2e>: status 0 (green) only when no stage is red (the first
# argument is empty) and each of the three host-step flags is exactly 0; status 1 otherwise, an empty or unknown flag included.
# The recipe of the group run calls it for its exit code, so a pending host step (cross-ns, the Dockerfile card, e2e) can never
# end green. Pure.
gs_group_verdict () 
{ 
    [[ $# -eq 4 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 ]]
}

# gs_group_verdict_card_owners <stage> <cards implicated by the test pass>: the cards that a red stage belongs to. A stage name that holds
# a card id (`accept-PS-<n>-x`, `sweep-PS-<n>-x`) is that card's, the red `card-review` is the cards that the test pass implicated,
# every other stage judges the one tree and belongs to all of them (`all`).
gs_group_verdict_card_owners () 
{ 
    local stage=$1 implicated=$2;
    if [[ $stage =~ (^|-)(PS-[0-9]+)(-|:|$) ]]; then
        echo "${BASH_REMATCH[2]}";
    else
        if [[ $stage == card-review ]]; then
            echo "$implicated";
        else
            echo all;
        fi;
    fi
}

# gs_group_verdict_cards <ledger.tsv> <cards implicated by the test pass> <1 when a host step is pending, else 0> <card>...: one line
# per card, `card <id>: RED: <its red stages>` or `card <id>: GREEN in every stage`. A stage that is not 0 in the ledger is red, a SKIPPED one
# included. The lines index the ledger: the verdict of the run stays `gs_group_verdict`.
gs_group_verdict_cards () 
{ 
    local ledger=$1 implicated=$2 pending=$3 card owners stage code;
    shift 3;
    local -A red=();
    while IFS='	' read -r _ stage code _; do
        [[ $code != 0 ]] || continue;
        owners=$(gs_group_verdict_card_owners "$stage" "$implicated");
        for card in "$@";
        do
            if [[ $owners == all || " $owners " == *" $card "* ]]; then
                red[$card]+="${red[$card]:+ }$stage";
            fi;
        done;
    done < "$ledger";
    for card in "$@";
    do
        if [[ -n ${red[$card]:-} ]]; then
            echo "card $card: RED: ${red[$card]}";
        else
            if [[ $pending == 1 ]]; then
                echo "card $card: GREEN in every stage (a host step is pending: the run is not green until it has passed)";
            else
                echo "card $card: GREEN in every stage";
            fi;
        fi;
    done
}

# gs_group_verdict_closure <number of packages the card's paths select> <the crates line of `just ci-crate-plan`>: the closure text of one
# card, the packages and every dependent of them between spaces. `*` (the card is implicated by any failing test) when the paths select no
# package or the plan printed no crates: a doubt implicates the card, it never spares it.
gs_group_verdict_closure () 
{ 
    local count=$1 crates=$2;
    if [[ $count -eq 0 || -z $crates ]]; then
        echo '*';
    else
        echo " $crates ";
    fi
}

# gs_group_verdict_review <review log> <list of the always-on tests> <closures: one `card<TAB>closure` line per card> <card>...: the cards that
# a red test pass implicates, space separated, or `all`. A failing test implicates the cards whose closure holds its package; `all` when
# it is an always-on test (they read files outside their crate), when no closure holds it, when the log shows no failing test line or a
# number of them (each once: nextest prints a failure twice) that differs from the failures its Summary counts (a line that is not a failure,
# a line that did not parse): the log must explain every failure, else nobody is spared.
gs_group_verdict_review () 
{ 
    local log=$1 always_on=$2 closures=$3 failed package card closure hit counted implicated=" ";
    shift 3;
    local -a tests=();
    mapfile -t tests < <(awk '/^[[:space:]]+[A-Z][A-Z -]*[A-Z][[:space:]]+\[[[:space:]]*[0-9.]+s\][[:space:]]+\([[:space:]]*[0-9]+\/[0-9]+\)[[:space:]]/ && $1 != "PASS" && $1 != "LEAK" { sub(/^.*\)[[:space:]]+/, ""); print }' "$log" | LC_ALL=C sort -u);
    counted=$({ grep -E '^[[:space:]]+Summary ' "$log" || true; } | { grep -oE '[0-9]+ (failed|timed out|exec failed)' || true; } | awk '{ sum += $1 } END { print sum + 0 }');
    if [[ ${#tests[@]} -eq 0 || ${#tests[@]} -ne $counted ]]; then
        echo all;
        return 0;
    fi;
    for failed in "${tests[@]}";
    do
        if grep -qxF -- "$failed" "$always_on"; then
            echo all;
            return 0;
        fi;
        package=${failed%%::*};
        package=${package%% *};
        hit=0;
        for card in "$@";
        do
            closure=$(awk -F'\t' -v card="$card" '$1 == card { print $2; found = 1 } END { if (!found) print "*" }' "$closures");
            if [[ $closure == '*' || $closure == *" $package "* ]]; then
                hit=1;
                [[ $implicated == *" $card "* ]] || implicated+="$card ";
            fi;
        done;
        if [[ $hit -eq 0 ]]; then
            echo all;
            return 0;
        fi;
    done;
    implicated=${implicated# };
    echo "${implicated% }"
}

# gs_paths_list_entry_problem <line>: sets GS_ENTRY_PROBLEM to the reason one line of a paths.list is refused,
# or to the empty text for an entry: an exact file, or a folder that ends in `/`. Pure.
gs_paths_list_entry_problem () 
{ 
    local entry=$1;
    GS_ENTRY_PROBLEM=;
    case $entry in 
        '')
            GS_ENTRY_PROBLEM="an empty line"
        ;;
        *''*)
            GS_ENTRY_PROBLEM="a carriage return"
        ;;
        *[[:space:]]*)
            GS_ENTRY_PROBLEM="whitespace"
        ;;
        *[\*\?\[]*)
            GS_ENTRY_PROBLEM="a glob character"
        ;;
        /*)
            GS_ENTRY_PROBLEM="an absolute path"
        ;;
        *//*)
            GS_ENTRY_PROBLEM="a double slash"
        ;;
        *[!$GS_PATH_LIST_CHARS]*)
            GS_ENTRY_PROBLEM="a character outside [A-Za-z0-9._/-]"
        ;;
    esac;
    [[ -z $GS_ENTRY_PROBLEM ]] || return 0;
    case /$entry/ in 
        */./* | */../*)
            GS_ENTRY_PROBLEM="a . or .. component"
        ;;
    esac
}

# gs_paths_list_read <file>: appends the entries of one card's paths.list to GS_ADMITTED (the caller empties it),
# or sets GS_LIST_REASON and returns 1. Refused: a missing file, a NUL byte, a refused line
# (gs_paths_list_entry_problem), a duplicate, no entry at all.
gs_paths_list_read () 
{ 
    local file=$1 line quoted number=0;
    local -A seen=();
    GS_LIST_REASON=;
    printf -v quoted '%q' "$file";
    if [[ ! -f $file ]]; then
        GS_LIST_REASON="$quoted is missing";
        return 1;
    fi;
    # `read` drops a NUL byte without a word, so the byte count is compared with the count without them.
    if [[ $(tr -d '\000' < "$file" | wc -c) -ne $(wc -c < "$file") ]]; then
        GS_LIST_REASON="$quoted holds a NUL byte";
        return 1;
    fi;
    while IFS= read -r line || [[ -n $line ]]; do
        number=$((number + 1));
        gs_paths_list_entry_problem "$line";
        if [[ -z $GS_ENTRY_PROBLEM && -n ${seen[$line]:-} ]]; then
            GS_ENTRY_PROBLEM="a duplicate";
        fi;
        if [[ -n $GS_ENTRY_PROBLEM ]]; then
            GS_LIST_REASON=$(printf '%s line %d: %s: %q' "$quoted" "$number" "$GS_ENTRY_PROBLEM" "$line");
            return 1;
        fi;
        seen[$line]=1;
        GS_ADMITTED+=("$line");
    done < "$file";
    if [[ $number -eq 0 ]]; then
        GS_LIST_REASON="$quoted holds no entry";
        return 1;
    fi
}
