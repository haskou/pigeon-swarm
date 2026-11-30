#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The holders of the key-type lint: the one way each cargo or clippy run of the stages is started, so the compiler and the
# configuration it sees are the reviewed ones.
# Sourced by tools/guards/keylint/lib.sh (the stages of the justfile, `keylint-*`, call them). Never run on its own.
# Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines.
# It runs nothing when sourced and reads at call time the variables that `keylint_init` sets (lib.sh).

# The cargo configuration. Cargo reads `.cargo/config.toml` from the directory it runs in and from
# every ancestor, plus `$CARGO_HOME/config.toml`, and almost any key of it changes what a build or a clippy run
# does: `[alias] clippy` turns `cargo clippy` into any program, `[env] RUSTC_BOOTSTRAP` (plain, forced or
# crate-scoped) lets stable code enable `#![feature]`, `rustflags` (inline, per target, in an `@argfile`),
# `build.rustc-wrapper`, `build.rustc` and `include` reach the compiler another way. A text rule over those keys is a
# chase of spellings, so the cargo-config stage asks cargo what it decodes. From the repository root, in the environment of
# the run, with the stable cargo of rust-toolchain.toml and again with the pinned nightly cargo, `cargo config
# get --format json` must print exactly the reviewed value on stdout (nothing at all) and exit 0. Cargo's stderr
# is never redirected. A failure prints the key paths and the files they come from, with their values stripped.
#
# `cargo_config_get <root> <stable|pinned> <config get arguments>`: the unstable `config get` command, which
# stable cargo runs only with RUSTC_BOOTSTRAP set (this variable opens nothing else here: it is the command's own).
cargo_config_get () 
{ 
    # shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
    ( cd "$1" || exit 1;
    [ "$2" = stable ] || export RUSTUP_TOOLCHAIN="$nightly";
    shift 2;
    RUSTC_BOOTSTRAP=1 cargo -Zunstable-options config get "$@" )
}

# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
check_cargo_config () 
{ 
    local config_root=$1 channel output status offenders;
    for channel in stable pinned;
    do
        status=0;
        output=$(cargo_config_get "$config_root" "$channel" --format json) || status=$?;
        if ! keylint_cargo_config_verdict "$channel" "$status" "$output" "$cargo_config_reviewed"; then
            offenders=$(cargo_config_get "$config_root" "$channel" --show-origin | keylint_config_offenders) || true;
            echo "keylint: the cargo configuration at $config_root, as the $channel cargo decodes it (key path, file; values stripped):" 1>&2;
            printf '%s\n' "$offenders" 1>&2;
            return 1;
        fi;
    done
}

# The unstable-gate holder (spec section 2.2, docs/dev.md "Key-type lint: the unstable gates"). The keylint workspace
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
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
held_cargo () 
{ 
    local subcommand=$1 program=cargo;
    shift;
    [ "$subcommand" != clippy ] || program=cargo-clippy;
    env RUSTC_WRAPPER="$here/rustc-held.sh" KEYLINT_ALLOWED_FEATURES="$allowed_features" RUSTC_WORKSPACE_WRAPPER= RUSTC=rustc RUSTUP_TOOLCHAIN="$nightly" CARGO="$(RUSTUP_TOOLCHAIN="$nightly" rustup which cargo)" "$program" "$subcommand" "$@"
}

# Cargo with the pinned nightly and without a compiler cache: sccache in front of the driver would
# replay a cached check and the driver would never see the unit.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
nightly_cargo () 
{ 
    env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER RUSTUP_TOOLCHAIN="$nightly" cargo "$@"
}
