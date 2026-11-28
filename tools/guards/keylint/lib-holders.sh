#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The holders of the key-type lint: the one way each cargo or clippy run of the stages is started, so the compiler and the
# configuration it sees are the reviewed ones.
# Sourced by tools/guards/keylint/lib.sh (the stages of the justfile, `keylint-*`, call them). Never run on its own.
# Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines.
# It runs nothing when sourced and reads at call time the variables that `keylint_init` sets (lib.sh).

# The plain stable clippy of a canary cell, which the proof column compares with the held one:
# `canary_plain_clippy <plain|direct> <cell> <starting folder> <target dir> <environment> <clippy arguments>`.
# `plain` is `cargo clippy`, `direct` is `cargo-clippy clippy` (which inherits CARGO); the environment is `-` or
# `NAME=value` assignments joined by `|`, exported first. Nothing is pinned or unset: this is the run that an
# attacker's environment would get.
canary_plain_clippy () 
{ 
    ( kind=$1;
    cell=$2;
    starting_folder=$3;
    target_dir=$4;
    environment=$5;
    shift 5;
    cd "$starting_folder" || exit 1;
    if [ "$environment" != - ]; then
        IFS='|' read -ra assignments <<< "$environment";
        export "${assignments[@]}";
    fi;
    if [ "$kind" = direct ]; then
        cargo-clippy clippy --manifest-path "$cell/Cargo.toml" --target-dir "$target_dir" --release "$@" 2>&1;
    else
        cargo clippy --manifest-path "$cell/Cargo.toml" --target-dir "$target_dir" --release "$@" 2>&1;
    fi )
}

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
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
cargo_config_get () 
{ 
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

# Stable clippy for the release-clippy stage: `held_stable_clippy <root> <target dir> <clippy arguments>`.
# Stable code that may enable an unstable feature can use a `macro_attr` rule to split the clippy atom out of an
# allowed lint attribute (no source rule reads feature gates; these runs are their holder), and the environment can open that channel in
# more ways than any text rule reads. So these runs refuse the channel itself. Each element has a canary cell
# that compiles without it (fixtures/stable-canary/cells.tsv, probed on stable 1.99.1; docs/dev.md):
#   cd "$1"                  cargo reads its configuration from the working directory and its ancestors, and a
#                            forced `[env] RUSTC_BOOTSTRAP` in a configuration beats the variable below
#   RUSTC_BOOTSTRAP=-1       rustc then refuses every `#![feature]` and every -Z flag of every unit, on a
#                            stable compiler and on a nightly reached by a toolchain switch
#   RUSTC_WRAPPER=           a wrapper (environment or configuration) could open the channel for the compiler
#   cargo-clippy clippy      the program itself: `cargo clippy` runs any program an `[alias] clippy` or the
#                            environment variable `CARGO_ALIAS_CLIPPY` names
#   CARGO=<this toolchain's cargo>  cargo-clippy runs the cargo that CARGO names, which `cargo clippy` would overwrite
#   clean slate              cargo's fingerprint ignores RUSTC_BOOTSTRAP, so a unit that an earlier unpinned
#                            compile built would be reported fresh: every package of the workspace is removed from
#                            the target dir first, for the host and for the `--target` of the run
# The configuration files themselves are held by the `cargo-config` stage, which this relies on: a forced
# `[env]` in the root's own configuration would beat the variable.
held_stable_clippy () 
{ 
    ( config_root=$1;
    target_dir=$2;
    shift 2;
    cd "$config_root" || exit 1;
    cargo_path=$(rustup which cargo);
    triple=;
    previous=;
    for argument in "$@";
    do
        [ "$previous" != --target ] || triple=$argument;
        previous=$argument;
    done;
    lock=();
    [ ! -f Cargo.lock ] || lock=(--locked);
    keylint_tag_target "$target_dir" || exit 1;
    packages=$(cargo metadata --no-deps --format-version 1 "${lock[@]}" | grep -o '"name":"[^"]*","version"' | sed 's/^"name":"//; s/","version"$//');
    for package in $packages;
    do
        cargo clean --quiet --package "$package" --release --target-dir "$target_dir" || keylint_die "cargo clean of $package in $target_dir failed";
        [ -z "$triple" ] || cargo clean --quiet --package "$package" --release --target "$triple" --target-dir "$target_dir" || keylint_die "cargo clean of $package for $triple in $target_dir failed";
    done;
    env RUSTC_BOOTSTRAP=-1 RUSTC_WRAPPER= CARGO="$cargo_path" cargo-clippy clippy --target-dir "$target_dir" "$@" )
}

# Cargo with the pinned nightly and without a compiler cache: sccache in front of the driver would
# replay a cached check and the driver would never see the unit.
# shellcheck disable=SC2154 # a variable that keylint_init (lib.sh) sets before any stage runs
nightly_cargo () 
{ 
    env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER RUSTUP_TOOLCHAIN="$nightly" cargo "$@"
}
