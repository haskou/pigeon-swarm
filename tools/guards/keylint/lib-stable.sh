#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The canary of the stable clippy runs (the justfile recipe `keylint-release-clippy`).
# Sourced by tools/guards/keylint/lib.sh (split out by responsibility).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# The canary of the stable clippy runs (PS-845, H5): every cell of fixtures/stable-canary/cells.tsv is a planted
# crate in a copy of its own, run through `held_stable_clippy`, and must be refused with the exact text of its row.
# A line is `name<TAB>crate<TAB>target<TAB>layout<TAB>environment<TAB>prepare<TAB>proof<TAB>expected`:
#   crate        the planted crate (`canary-feature` has `#![feature(macro_attr)]`, `canary-macro-attr` uses a
#                `macro_rules!` attribute and has no feature line, `canary-build-script` has the feature in build.rs)
#   target       `host` or a target triple (wasm32-unknown-unknown): the cell runs `--release` for it
#   layout       `plain`; `toolchain` (a rust-toolchain.toml in the copy that switches to the pinned nightly);
#                `subdir` (a configuration with a forced `[env] RUSTC_BOOTSTRAP` in `sub/`, from where the run starts)
#   environment  `-` or `NAME=value` assignments joined by `|`; `@SCRIPTS@` and `@SCRATCH@` are the temporary folder
#                (the planted scripts are in it), `@TARGETVAR@` the CARGO_TARGET_<TRIPLE>_RUSTFLAGS of the target
#   prepare      `-`, or `prime`: a plain compile with the channel open into the target dir of the cell first
#   proof        how the cell shows that the channel is open when nothing holds it: `-` (none), `plain` (the plain
#                `cargo clippy` of the run with the same environment exits 0), `direct` (the plain `cargo-clippy
#                clippy`, which inherits CARGO, exits 0), `fresh` (a plain run on the primed target dir exits 0,
#                judged before the held run removes the primed units)
#   expected     the exact text of the refusal
# So each refusal is the holder's and not another defect of the crate. Nothing is written in the repository.
check_stable_canary () 
{ 
    # shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
    local fixtures=$here/fixtures/stable-canary scratch stable_host name crate target layout hostile prepare proof expected;
    local cell invoke_dir held_target proof_target output status target_name target_variable assignments;
    local -a target_flags;
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/keylint-canary.XXXXXX");
    cp -R "$fixtures/." "$scratch/";
    stable_host=$(rustc -vV | sed -n 's/^host: //p');
    while IFS='	' read -r name crate target layout hostile prepare proof expected; do
        [ -n "$name" ] || continue;
        cell=$scratch/cell-$name;
        cp -R "$scratch/$crate" "$cell";
        target_flags=();
        target_name=$stable_host;
        if [ "$target" != host ]; then
            target_flags=(--target "$target");
            target_name=$target;
        fi;
        target_variable=CARGO_TARGET_$(printf '%s' "$target_name" | tr 'a-z-' 'A-Z_')_RUSTFLAGS;
        hostile=${hostile//@SCRIPTS@/$scratch};
        hostile=${hostile//@SCRATCH@/$scratch};
        hostile=${hostile//@TARGETVAR@/$target_variable};
        invoke_dir=$cell;
        case $layout in 
            plain)

            ;;
            toolchain)
                # shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
                printf '[toolchain]\nchannel = "%s"\n' "$nightly" > "$cell/rust-toolchain.toml"
            ;;
            subdir)
                mkdir -p "$cell/sub/.cargo";
                cp "$scratch/subdir-config.toml" "$cell/sub/.cargo/config.toml";
                invoke_dir=$cell/sub
            ;;
            *)
                rm -rf "$scratch";
                keylint_die "cells.tsv row '$name' has the unknown layout '$layout'"
            ;;
        esac;
        held_target=$scratch/target-$name;
        proof_target=$scratch/proof-$name;
        case $proof in 
            - | plain | direct | fresh)

            ;;
            *)
                rm -rf "$scratch";
                keylint_die "cells.tsv row '$name' has the unknown proof '$proof'"
            ;;
        esac;
        if [ "$prepare" = prime ]; then
            canary_plain_clippy plain "$cell" "$invoke_dir" "$held_target" RUSTC_BOOTSTRAP=1 "${target_flags[@]}" > /dev/null || { 
                rm -rf "$scratch";
                keylint_die "the priming compile of cell '$name' failed"
            };
        fi;
        if [ "$proof" = fresh ]; then
            status=0;
            output=$(canary_plain_clippy plain "$cell" "$invoke_dir" "$held_target" "$hostile" "${target_flags[@]}") || status=$?;
            keylint_refusal_verdict "$name (the channel is open without the holder)" "$status" "$output" OK || { 
                rm -rf "$scratch";
                exit 1
            };
        fi;
        status=0;
        output=$(cd "$invoke_dir"
if [ "$hostile" != - ]; then
    IFS='|' read -ra assignments <<< "$hostile"
export "${assignments[@]}";
fi
held_stable_clippy "$cell" "$held_target" --release "${target_flags[@]}" 2>&1) || status=$?;
        keylint_refusal_verdict "$name" "$status" "$output" "$expected" || { 
            rm -rf "$scratch";
            exit 1
        };
        if [ "$proof" = plain ] || [ "$proof" = direct ]; then
            status=0;
            output=$(canary_plain_clippy "$proof" "$cell" "$invoke_dir" "$proof_target" "$hostile" "${target_flags[@]}") || status=$?;
            keylint_refusal_verdict "$name (the channel is open without the holder)" "$status" "$output" OK || { 
                rm -rf "$scratch";
                exit 1
            };
        fi;
    done < <(grep -v '^#' "$fixtures/cells.tsv");
    rm -rf "$scratch";
    echo "keylint: the stable canary judged ${judged_refusals:-0} verdicts over its cells: each cell refused under held_stable_clippy, and open through the plain clippy of the run where it has a proof";
    stage_verdict+=" canary-verdicts=${judged_refusals:-0}"
}
