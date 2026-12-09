#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The holders of the key-type lint: the one way each cargo or clippy run of the stages is started, so the compiler it runs is the
# reviewed one (the cargo configuration it sees is held by the clippy-cfg rule of tools/guards).
# Sourced by tools/guards/keylint/lib.sh (the stages of the justfile, `keylint-*`, call them). Never run on its own.
# Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines.
# It runs nothing when sourced and reads at call time the variables that `keylint_init` sets (lib.sh).

# The unstable-gate holder (the unstable gates of the keylint driver). The keylint workspace
# is nightly code that gates its own features. Every nightly compile of it (build, clippy --all-targets) goes through
# `held_cargo <build|clippy|...> <cargo arguments>`, which allows exactly the unstable gates of `allowed_features` (lib.sh):
# a `macro_attr` or `macro_derive` rule would otherwise receive an item with its allowed lint attribute and split the
# clippy atom out of it. Every unit it compiles, build scripts and procedural macros included, gets
# `-Zallow-features=rustc_private` as the LAST compiler argument, which no flag source can widen (rustc keeps the last
# `-Zallow-features`): `rustc-held.sh` is the RUSTC_WRAPPER and appends it. Each element has a planted crate that fails
# without it (fixtures/unstable-features/cases.tsv, run by the build stage):
#   RUSTC_WRAPPER=<rustc-held.sh>  the appender, outermost in the chain (wrapper, workspace wrapper, rustc); without
#                            it `[host] rustflags` under `target-applies-to-host = false` widens the list for build
#                            scripts and procedural macros, and a wrapper from the environment or a configuration
#                            drops the flag
#   KEYLINT_ALLOWED_FEATURES the row the appender adds
#   RUSTC_WORKSPACE_WRAPPER= a workspace wrapper from the environment or a configuration sits between the appender and
#                            rustc and could drop the flag (empty, not unset: unset lets a configuration apply)
#   RUSTC=rustc              `build.rustc` or RUSTC could point at a script that drops the flag
#   RUSTUP_TOOLCHAIN         the pinned nightly, whatever overrides the repository carries
#   cargo-clippy clippy      the program itself, not `cargo clippy`: a config `[alias] clippy` or the
#                            environment `CARGO_ALIAS_CLIPPY` replaces the latter by any program
#   CARGO=<pinned cargo>     cargo-clippy runs the cargo named by CARGO, which `cargo clippy` would overwrite
held_cargo () 
{ 
    local subcommand=$1 program=cargo;
    shift;
    [ "$subcommand" != clippy ] || program=cargo-clippy;
    # shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
    env RUSTC_WRAPPER="$here/rustc-held.sh" KEYLINT_ALLOWED_FEATURES="$allowed_features" RUSTC_WORKSPACE_WRAPPER= RUSTC=rustc RUSTUP_TOOLCHAIN="$nightly" CARGO="$(RUSTUP_TOOLCHAIN="$nightly" rustup which cargo)" "$program" "$subcommand" "$@"
}

# Cargo with the pinned nightly and without a compiler cache: sccache in front of the driver would
# replay a cached check and the driver would never see the unit.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
nightly_cargo () 
{ 
    env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER RUSTUP_TOOLCHAIN="$nightly" cargo "$@"
}
