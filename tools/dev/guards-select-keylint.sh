#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The stages of the key-type lint on the card tier, sourced by tools/dev/guards-select.sh (card PS-1395, split out of it by
# the size rule of code-style.md). Never run on its own: it defines functions only and reads what the selector defines
# (gs_path_is_unreadable, gs_is_build_shape, gs_crypto_closure_path, gs_tree_members, GS_CRYPTO_CLOSURE_DIRS, GS_MEMBER_DIRS,
# GS_ROOT, GS_WORK, GS_PATHS, GS_BASE, GS_FAIL_REASON).

# --- the stages of the key-type lint on the card tier (card PS-1395, SL-HOLD-SPEED2) ------------------------------------------
# The family `keylint` is `just guards-keylint`: the stages of KEYLINT_ALL_STAGES (tools/guards/keylint/lib.sh). Three of them
# read inputs that a card rarely changes and cost most of the run, so a card runs them only when a changed path can turn them red:
GS_KEYLINT_SELECTABLE="selftest audit currency"
# The selectable set is closed. Every other stage (the toolchain, the cargo configuration, the build, the four workspace passes, the
# release clippy, the doctests) runs on every card: the always-run stages are KEYLINT_ALL_STAGES minus the selectable set, computed
# in `gs_keylint_select` and never kept as a second list, so a stage added to KEYLINT_ALL_STAGES runs on every card until a row below names it.
# What each selectable stage reads (from its code in tools/guards/keylint/lib-stages.sh; never from traces):
#   selftest   tools/guards/keylint/**, the justfile, tools/dev/wasm and tools/dev/disk-guard.sh, tools/refactor/Dockerfile and every
#              script under tools/dev, tools/guards/keylint and tools/studio (the quiet-grep scan; tools/studio is gitignored and so
#              never in the changed set: the gate in the main checkout catches it)
#   audit      `cargo clippy -p pigeon-crypto --all-targets -D warnings` under the audit cfg: all of crates/crypto, the members of its
#              closure (their macros expand in src/keys, their signatures feed lints), every manifest, the lock, the toolchain file
#   currency   Cargo.lock, crates/crypto/clippy.toml (the key rows), key-type-exclusions.toml, the manifests (the features the rustdoc
#              JSON is built under), pin.env, the image and the helper
# The table is `gs_keylint_stages_for_path`; the run and its result contract are `gs_run_keylint`.
#
# The packages the workspace stage judges (card PS-1396, SL-HOLD-SPEED2). The same table says, for each changed path, which workspace
# member it belongs to (a path of `<member>/src|tests|benches|examples/`, `gs_keylint_member_of_path`) or that no member can be
# read from it. The workspace stage then judges the changed members and their reverse dependencies (the `crates:` line of
# `just ci-crate-plan <members>`, the closure `ci-crate` itself uses, never a second walk of the dependency graph) instead of the
# whole workspace, and the run ends with the line `packages <names>` besides `ran <stages>`. Every other case judges the whole
# workspace, as the gate does, and says why: a path that names no member (a build shape, Cargo.lock, the justfile, tools/**, an
# unreadable path, any path no row names), no changed member at all (a changed set of documents only), a changed set that cannot
# be trusted, and a closure that cannot be read.

# Set by gs_keylint_closure_check: 1 when the members of the real closure of `pigeon-crypto` are all rows of GS_CRYPTO_CLOSURE_DIRS,
# 0 (unknown) otherwise, and a fixed text that says why not.
GS_KL_CLOSURE_OK=0 GS_KL_CLOSURE_NOTE=

# gs_keylint_closure_check: compares the rows of GS_CRYPTO_CLOSURE_DIRS with the members of `cargo tree --locked --offline -p
# pigeon-crypto -e normal,build,dev --target all --prefix none --format '{p}'`, read by the parser of the e2e closure
# (`gs_tree_members`). A failed call, a malformed line, a text without `crates/crypto` and a member without a row all leave the
# closure unknown (a new dependency of the crypto crate would otherwise let its sources read as outside the audit stage). The
# standard error of cargo goes to GS_WORK and is printed on standard error when the call fails (never into the report). Needs GS_WORK.
gs_keylint_closure_check() {
    local member listed
    GS_KL_CLOSURE_OK=0 GS_KL_CLOSURE_NOTE=
    if ! cargo tree --locked --offline -p pigeon-crypto -e normal,build,dev --target all --prefix none --format '{p}' \
        >"$GS_WORK/closure" 2>"$GS_WORK/closure-stderr"; then
        GS_KL_CLOSURE_NOTE="cargo tree of the pigeon-crypto closure failed"
        cat "$GS_WORK/closure-stderr" >&2
        return 0
    fi
    gs_tree_members <"$GS_WORK/closure"
    if [[ $GS_TREE_MALFORMED -ne 0 ]]; then
        GS_KL_CLOSURE_NOTE="cargo tree of the pigeon-crypto closure has a malformed line"
        return 0
    fi
    listed=0
    for member in "${GS_TREE_MEMBERS[@]+"${GS_TREE_MEMBERS[@]}"}"; do
        [[ $member != crates/crypto ]] || listed=1
        case " $GS_CRYPTO_CLOSURE_DIRS " in
            *" $member "*) ;;
            *)
                printf -v GS_KL_CLOSURE_NOTE 'the pigeon-crypto closure holds %q, which has no row' "$member"
                return 0
                ;;
        esac
    done
    if [[ $listed -eq 0 ]]; then
        GS_KL_CLOSURE_NOTE="cargo tree of the pigeon-crypto closure does not list crates/crypto"
        return 0
    fi
    GS_KL_CLOSURE_OK=1
}

# Sets GS_KL_MEMBER to the workspace member (`crates/<dir>` or `apps/<dir>`, a row of GS_MEMBER_DIRS) that the path lies in under `src`,
# `tests`, `benches` or `examples`, and to the empty text for every other path (a manifest, a build script and a data file of a
# member name no member: the member's own units read them, but the table never guessed that). Pure.
gs_keylint_member_of_path() {
    local path=$1 rest member dir
    GS_KL_MEMBER=
    case $path in
        crates/*/*/* | apps/*/*/*) ;;
        *) return 0 ;;
    esac
    rest=${path#*/}
    member=${path%%/*}/${rest%%/*}
    rest=${rest#*/}
    case ${rest%%/*} in
        src | tests | benches | examples) ;;
        *) return 0 ;;
    esac
    for dir in $GS_MEMBER_DIRS; do
        if [[ $dir == "$member" ]]; then GS_KL_MEMBER=$member; fi
    done
}

# Sets GS_KL_ROW to `every`, `none` or the selectable stages that a changed path asks for, and GS_KL_SCOPE to what the path says about
# the packages of the workspace stage: `member` (GS_KL_MEMBER is its member), `none` (a document, no package) or `whole` (the whole
# workspace). The one table of both; first row wins, no match is `every` and `whole`, and a row names what a file can change, never a
# shape to exclude. Pure (it reads GS_KL_CLOSURE_OK).
#   a  an unreadable path                                            every, whole
#   b  a build shape (`gs_is_build_shape`, crates/crypto/clippy.toml among them)   every, whole
#   c  Cargo.lock, the justfile, anything under tools/ (pin.env, the Dockerfile, the image script, key-type-exclusions.toml, the
#      driver and the helper sources, the scripts the selftest scans)  every, whole
#   d  a member of GS_CRYPTO_CLOSURE_DIRS                            audit (every while the closure is unknown); member when the path is
#                                                                    under its src, tests, benches or examples, else whole
#   e  another workspace member, under src, tests, benches or examples  none (every while the closure is unknown); member
#   f  docs/, design/, site/                                         none; none
#   g  anything else                                                 every, whole
gs_keylint_stages_for_path() {
    local path=$1
    GS_KL_ROW=every GS_KL_SCOPE=whole GS_KL_MEMBER=
    if gs_path_is_unreadable "$path"; then return 0; fi
    if gs_is_build_shape "$path"; then return 0; fi
    case $path in
        Cargo.lock | justfile | tools/*) return 0 ;;
    esac
    gs_keylint_member_of_path "$path"
    if [[ -n $GS_KL_MEMBER ]]; then GS_KL_SCOPE=member; fi
    if gs_crypto_closure_path "$path"; then
        if [[ ${GS_KL_CLOSURE_OK:-0} -eq 1 ]]; then GS_KL_ROW=audit; fi
        return 0
    fi
    case $path in
        docs/* | design/* | site/*) GS_KL_ROW=none GS_KL_SCOPE=none; return 0 ;;
    esac
    if [[ -n $GS_KL_MEMBER && ${GS_KL_CLOSURE_OK:-0} -eq 1 ]]; then GS_KL_ROW=none; fi
}

# Reads GS_KL_SCOPE and GS_KL_MEMBER of the last `gs_keylint_stages_for_path "$1"` into GS_KL_MEMBERS (the changed members, once each)
# and GS_KL_WHOLE_REASON (why the workspace stage judges the whole workspace; the first reason stays).
gs_keylint_note_scope() {
    case $GS_KL_SCOPE in
        member) case " $GS_KL_MEMBERS " in *" $GS_KL_MEMBER "*) ;; *) GS_KL_MEMBERS="${GS_KL_MEMBERS:+$GS_KL_MEMBERS }$GS_KL_MEMBER" ;; esac ;;
        none) ;;
        *) [[ -n $GS_KL_WHOLE_REASON ]] || printf -v GS_KL_WHOLE_REASON '%q' "$1" ;;
    esac
}

# gs_keylint_selected_packages <member>...: sets GS_KL_PACKAGES to the packages the workspace stage judges for the changed members
# (`crates/<dir>` or `apps/<dir>`): the `crates:` line of `just ci-crate-plan pigeon-<dir>...`, the closure that `ci-crate` runs (the
# members and every member that depends on them, `cargo tree -i` over normal, build and dev dependencies, every target, all features:
# `_card-tier` in the justfile), names sorted. It leaves GS_KL_PACKAGES empty and sets GS_KL_WHOLE_REASON when the plan fails, prints
# no `crates:` line or two, a name that is no package name, or a closure that lacks a changed member. The standard error of the plan
# is cargo's and just's own and stays visible.
gs_keylint_selected_packages() {
    local dir line crates='' lines=0 name given=() words=()
    GS_KL_PACKAGES=
    for dir in "$@"; do given+=("pigeon-${dir#*/}"); done
    if ! just ci-crate-plan "${given[@]}" >"$GS_WORK/plan"; then
        GS_KL_WHOLE_REASON="the reverse closure of the changed members could not be planned (just ci-crate-plan failed)"
        return 0
    fi
    while IFS= read -r line || [[ -n $line ]]; do
        case $line in
            'crates: '*) crates=${line#crates: } lines=$((lines + 1)) ;;
        esac
    done <"$GS_WORK/plan"
    read -ra words <<<"$crates"
    if [[ $lines -ne 1 || ${#words[@]} -eq 0 ]]; then
        GS_KL_WHOLE_REASON="the reverse closure of the changed members is unknown (just ci-crate-plan printed no single crates line)"
        return 0
    fi
    for name in "${words[@]}"; do
        if [[ ! $name =~ ^pigeon-[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
            GS_KL_WHOLE_REASON="the reverse closure of the changed members holds a name that is no package name"
            return 0
        fi
    done
    for name in "${given[@]}"; do
        case " ${words[*]} " in
            *" $name "*) ;;
            *) GS_KL_WHOLE_REASON="the reverse closure of the changed members lacks the changed member $name"; return 0 ;;
        esac
    done
    GS_KL_PACKAGES=$(printf '%s\n' "${words[@]}" | LC_ALL=C sort -u | paste -sd ' ' -)
}

# Records that the selectable stage $1 runs, because of $2 (a `%q`-quoted path or a fixed text); the first reason stays.
gs_keylint_mark() {
    local variable=GS_KL_REASON_$1
    [[ -n ${!variable} ]] || printf -v "$variable" '%s' "$2"
}

# Sets, for the key-type lint family, GS_KL_REASON_<stage> of every selectable stage (the reason it runs, or the empty text),
# GS_KL_RUN_SET (the stages that run, in run order: the always-run stages and the selected ones) and GS_KL_FULL (1 when every stage
# runs, so the run is the gate's). Reads KEYLINT_ALL_STAGES from tools/guards/keylint/lib.sh, which it sources from the tree: a
# lib.sh that cannot be read is GS_KL_ERROR and status 1, never a guess. An unknown changed set runs every stage.
# shellcheck disable=SC2034 # the GS_KL_* results are read by the report and the run
gs_keylint_select() {
    local path word stage variable lib=$GS_ROOT/tools/guards/keylint/lib.sh
    GS_KL_ERROR='' GS_KL_RUN_SET='' GS_KL_FULL=1 GS_KL_CLOSURE_OK=0 GS_KL_CLOSURE_NOTE=''
    GS_KL_MEMBERS='' GS_KL_PACKAGES='' GS_KL_WHOLE_REASON=''
    for stage in $GS_KEYLINT_SELECTABLE; do printf -v "GS_KL_REASON_$stage" '%s' ''; done
    if [[ ! -r $lib ]]; then
        GS_KL_ERROR="tools/guards/keylint/lib.sh cannot be read"
        return 1
    fi
    # shellcheck source=tools/guards/keylint/lib.sh
    source "$lib"
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        for stage in $GS_KEYLINT_SELECTABLE; do gs_keylint_mark "$stage" "$GS_FAIL_REASON"; done
        GS_KL_WHOLE_REASON=$GS_FAIL_REASON
    else
        gs_keylint_closure_check
        for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}"; do
            gs_keylint_stages_for_path "$path"
            for word in $GS_KL_ROW; do
                case $word in
                    none) ;;
                    every) for stage in $GS_KEYLINT_SELECTABLE; do gs_keylint_mark "$stage" "$(printf '%q' "$path")"; done ;;
                    *) gs_keylint_mark "$word" "$(printf '%q' "$path")" ;;
                esac
            done
            gs_keylint_note_scope "$path"
        done
        if [[ -z $GS_KL_WHOLE_REASON && -z $GS_KL_MEMBERS ]]; then GS_KL_WHOLE_REASON="no workspace member changed"; fi
        # shellcheck disable=SC2086 # the members are `crates/<dir>` words, one per changed member
        if [[ -z $GS_KL_WHOLE_REASON ]]; then gs_keylint_selected_packages $GS_KL_MEMBERS; fi
    fi
    for stage in $KEYLINT_ALL_STAGES; do
        variable=GS_KL_REASON_$stage
        case " $GS_KEYLINT_SELECTABLE " in
            *" $stage "*) if [[ -z ${!variable} ]]; then GS_KL_FULL=0; continue; fi ;;
        esac
        GS_KL_RUN_SET="${GS_KL_RUN_SET:+$GS_KL_RUN_SET }$stage"
    done
}

# Prints one line per stage of the family: RAN with its reason, or SKIP. The always-run stages ran because of the card tier itself.
gs_keylint_report() {
    local stage variable
    [[ -z $GS_KL_CLOSURE_NOTE ]] || printf 'guards-card: keylint closure unknown (%s): the crypto rows select every stage\n' "$GS_KL_CLOSURE_NOTE"
    for stage in $KEYLINT_ALL_STAGES; do
        variable=GS_KL_REASON_$stage
        case " $GS_KEYLINT_SELECTABLE " in
            *" $stage "*)
                if [[ -z ${!variable} ]]; then
                    printf 'guards-card: SKIP keylint/%s (inputs unchanged since %s; deferred to the gate: just guards)\n' "$stage" "$GS_BASE"
                else
                    printf 'guards-card: RAN  keylint/%s (%s)\n' "$stage" "${!variable}"
                fi
                ;;
            *) printf 'guards-card: RAN  keylint/%s (every card)\n' "$stage" ;;
        esac
    done
    if [[ -n $GS_KL_PACKAGES ]]; then
        printf 'guards-card: keylint workspace stage judges the packages %s (the changed members and their reverse dependencies; the rest is deferred to the gate: just guards)\n' "$GS_KL_PACKAGES"
    else
        printf 'guards-card: keylint workspace stage judges the whole workspace (%s)\n' "$GS_KL_WHOLE_REASON"
    fi
}

# gs_keylint_verdict <full 0|1> <exit status> <result file> <stages that ran> [<packages judged>]: status 0 only for the shapes of a
# pass of the card tier. A run of every stage over every package (full 1, no packages) is green on exit 0 and the line `ran <all
# stages>`; a run of a subset of the stages, or of a subset of the packages (the names, sorted, as the run printed them), is green on
# exit 3 (the PARTIAL of keylint_finish: a subset is never a pass of the lint) and the line `ran <its stages>`, followed by the line
# `packages <names>` for a package subset. The file must hold exactly those lines; an empty file (a stage was red or never finished),
# another set, another status and an unknown mode are red. Exit 3 alone is no pass. Reads the file.
gs_keylint_verdict() {
    local full=$1 status=$2 file=$3 stages=$4 packages=${5:-} want expected content
    case $full in
        1) want=0 ;;
        0) want=3 ;;
        *) return 1 ;;
    esac
    expected="ran $stages"$'\n'
    if [[ -n $packages ]]; then
        want=3
        expected+="packages $packages"$'\n'
    fi
    content=$(cat "$file" && printf x) || return 1
    [[ $status == "$want" && ${content%x} == "$expected" ]]
}

# Runs `just guards-keylint` for the stages that gs_keylint_select chose and judges the run (SL-HOLD-SPEED2 item 3). The selector owns
# KEYLINT_STAGES, KEYLINT_PACKAGES and KEYLINT_RESULT: a value that the caller exported never reaches the run (every stage: KEYLINT_STAGES
# is removed; a subset: it is set; KEYLINT_PACKAGES is set only for a package subset), and the result file is a fresh empty one of
# GS_WORK, which `keylint_finish` (lib.sh) fills with `ran <stages>` (and `packages <names>`) after its last stage. Prints the seconds, or the failure on standard error, and returns the status.
gs_run_keylint() {
    local started=$SECONDS status=0 result
    # The package list is the selector's as well: the caller's value never reaches the run, and a package subset sets it.
    unset KEYLINT_PACKAGES
    if [[ -n $GS_KL_PACKAGES ]]; then export KEYLINT_PACKAGES=$GS_KL_PACKAGES; fi
    result=$(mktemp "$GS_WORK/keylint-result.XXXXXX") || return 1
    if [[ $GS_KL_FULL -eq 1 ]]; then
        env -u KEYLINT_STAGES KEYLINT_RESULT="$result" just guards-keylint || status=$?
    else
        env KEYLINT_STAGES="$GS_KL_RUN_SET" KEYLINT_RESULT="$result" just guards-keylint || status=$?
    fi
    if gs_keylint_verdict "$GS_KL_FULL" "$status" "$result" "$GS_KL_RUN_SET" "$GS_KL_PACKAGES"; then
        [[ $GS_KL_FULL -eq 1 && -z $GS_KL_PACKAGES ]] || echo "guards-card: keylint ran the subset it asked for: exit 3 is the PARTIAL line of a subset run, not a failure"
        echo "guards-card: seconds keylint $((SECONDS - started))"
        return 0
    fi
    echo "guards-card: FAILED keylint after $((SECONDS - started)) s (exit $status, or the stages it ran are not the stages asked for); later families did not run" >&2
    return 1
}
