#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: a part of tools/dev/guards-select.sh, for the same reason.
# The path tables of the card tier: which paths a family, the fuzz run, the group-run cross-ns selection and the compile-fail run of the secret types read,
# sourced by tools/dev/guards-select.sh (split out of it by the size rule of code-style.md).
# Never run on its own: a part of the selector in the canonical form described in tools/dev/guards-select.sh.

# The workspace members of the closure of `pigeon-crypto` (`cargo tree -p pigeon-crypto -e normal,build,dev --target all`: keys,
# crypto-base, crypto-primitives, platform with its leaves fsio and secret-bus, proto, node-charter, store-charter, key-protection-charter and directory-charter on the Linux run target, win32 and macos with `--target all`), the
# crate itself first. One list for every rule that reads "the crypto crate and what it builds from": the compile-fail run of the secret types
# (`gs_crypto_ui_for_path`).
declare -- GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"

# Status 0 when a change to the path asks for the host step cross-ns.sh (the closed list below), status 1
# otherwise. Pure: no file is read. A path of a shape the table cannot read (empty, absolute, `..`, a
# trailing slash, a double slash) asks for it too, as `gs_families_for_path` selects every family for it.
#   Cargo.lock, Cargo.toml     the root lock and manifest: every version, feature and source of the closure
#   crates/<x>/Cargo.toml      a member manifest: it can name `zbus`, `rustix` or `nix` or switch their features
#   apps/<x>/Cargo.toml        the same for the client
#   crates/secret-bus/...      the Secret Service bus leaf: the checked connection, the peer check and the calls
#   crates/platform/<dir>/cross_namespace.rs  the test that the host step runs
#   tools/dev/secret-service/cross-ns.sh, cross-ns-daemons.sh, count-check.sh  the runner, its bus side and the
#                              count check it ends with: an edit there can turn the host step green without a test
gs_cross_ns_for_path () 
{ 
    case $1 in 
        '' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)
            return 0
        ;;
        Cargo.lock)
            return 0
        ;;
        Cargo.toml)
            return 0
        ;;
        crates/*/Cargo.toml)
            return 0
        ;;
        apps/*/Cargo.toml)
            return 0
        ;;
        crates/secret-bus/*)
            return 0
        ;;
        crates/platform/*/cross_namespace.rs)
            return 0
        ;;
        tools/dev/secret-service/cross-ns.sh)
            return 0
        ;;
        tools/dev/secret-service/cross-ns-daemons.sh)
            return 0
        ;;
        tools/dev/secret-service/count-check.sh)
            return 0
        ;;
    esac;
    return 1
}

# Status 0 when the path lies under a member of GS_CRYPTO_CLOSURE_DIRS, status 1 otherwise. Pure.
gs_crypto_closure_path () 
{ 
    local dir;
    for dir in $GS_CRYPTO_CLOSURE_DIRS;
    do
        case $1 in 
            "$dir"/*)
                return 0
            ;;
        esac;
    done;
    return 1
}

# Status 0 when a change to the path asks `ci-crate-review` to add the compile-fail run of the secret types
# (`pigeon-crypto` binary `secret_types_ui`, spec section 3.4.3) to its tests, status 1 otherwise.
# `rdeps(<package>)` selects that binary only for `pigeon-crypto` and the members it depends on, so a manifest of
# another member that switches on a feature of `pigeon-crypto` or `pigeon-platform` (a feature that adds a trait impl to a
# secret type) would reach the binary only at the gate. trybuild compiles the cases against `pigeon_crypto` and its
# (dev-)dependencies with the features the unified workspace build enables, so the rows are what a case can read:
#   tools/..., fuzz/...    status 1: `tools/guards` and `fuzz` are workspaces of their own and never build
#                          `pigeon-crypto` (`tools/dev/...` selects everything, a row of `gs_group_path_class`)
#   a build shape          every manifest (the root one, `crates/*/Cargo.toml`, `apps/*/Cargo.toml`), build script,
#                          ignore file, toolchain file (the wording of every `.stderr`), clippy file or `.cargo` path
#   crates/crypto/...      the crate, its cases, their `.stderr` files and the harness
#   crates/platform/...,   the dependency closure of `pigeon-crypto` (`cargo tree -p pigeon-crypto -e normal,build,dev`:
#   crates/proto/...,      platform and proto on the Linux run target, win32 and macos with `--target all`); 22 cases import
#   crates/win32/...       `pigeon_platform`, whose `keystore.rs` holds `RawOutput` and `T1Value`
#   docs/adr/vectors/...   the frozen vectors, which select `pigeon-crypto` (`gs_group_document_row`)
# The other triggers are rows of `gs_group_path_class` that select every stage, not rows here: `Cargo.lock`, `justfile`,
# `tools/dev/...`, `.config/nextest.toml`, an unreadable path and a path that no row names. Pure.
gs_crypto_ui_for_path () 
{ 
    case $1 in 
        tools/* | fuzz/*)
            return 1
        ;;
    esac;
    if gs_is_build_shape "$1"; then
        return 0;
    fi;
    if gs_crypto_closure_path "$1"; then
        return 0;
    fi;
    case $1 in 
        docs/adr/vectors/*)
            return 0
        ;;
    esac;
    return 1
}

# Sets GS_ROW to `every` or to the families of the first row that matches the path. First match wins;
# no match is `every`. Pure: no file is read.
# shellcheck disable=SC2034 # GS_ROW is read by gs_select in guards-select.sh and the self-test
gs_families_for_path () 
{ 
    local path=$1 first rest member top owner dir;
    GS_ROW=every;
    if gs_path_is_unreadable "$path"; then
        return 0;
    fi;
    # Checked before the rows, outside the guard tool (whose own manifest and clippy file are rows of
    # its own below).
    case $path in 
        tools/guards/*)

        ;;
        *)
            if gs_is_build_shape "$path"; then
                return 0;
            fi
        ;;
    esac;
    case $path in 
        tools/guards/*)
            GS_ROW="self-tests scan";
            return 0
        ;;
        docs/adr/0004-crate-graph.md | deny.toml)
            GS_ROW="self-tests scan";
            return 0
        ;;
        Cargo.lock)
            GS_ROW="self-tests scan";
            return 0
        ;;
        docs/* | design/* | .config/nextest.toml)
            GS_ROW=scan;
            return 0
        ;;
        e2e/*)
            if gs_e2e_light_path "$path"; then
                GS_ROW=scan;
            fi;
            return 0
        ;;
    esac;
    case $path in 
        crates/*/*/* | apps/*/*/*)

        ;;
        *)
            return 0
        ;;
    esac;
    first=${path%%/*};
    rest=${path#*/};
    member=${rest%%/*};
    rest=${rest#*/};
    top=${rest%%/*};
    case $top in 
        src | tests | benches | examples)

        ;;
        *)
            return 0
        ;;
    esac;
    if [[ $first == crates ]]; then
        for owner in $GS_OWNER_CRATES;
        do
            if [[ $member == "$owner" ]]; then
                GS_ROW="self-tests scan";
                return 0;
            fi;
        done;
    fi;
    for dir in $GS_MEMBER_DIRS;
    do
        if [[ $dir == "$first/$member" ]]; then
            GS_ROW=scan;
            return 0;
        fi;
    done;
    return 0
}

# Status 0 when a change to the path asks for the stage `fuzz-check` (docs/security/fuzzing.md, "Checks"), status 1
# otherwise. `fuzz/` is one library crate that every target and every harness test links,
# so one union trigger serves the three targets (`zbus_message`, `secret_service_reply`, `canary`): a split of the
# nextest step per target saves at most 15 s a run (measured), and one missed run is a shipped parser that is not
# the fuzzed one. The rows of this function, none narrower than what a target can read:
#   fuzz/...               the harness, its tests, its lock and its deny file
#   crates/platform/...    the adapter under test: `fuzz/tests/reply.rs` and `fuzz/src` import items of `keystore.rs`
#   crates/secret-bus/...  its bus leaf, which the adapter calls on the Linux run target; a new workspace dependency
#                          of the platform crate is an edit of `crates/platform/Cargo.toml`, a row here
#   a build shape          every manifest (the root one, `crates/*/Cargo.toml`, `apps/*/Cargo.toml`: the features of `zbus`
#                          unify in the product workspace and the parity check needs them equal in both, and a path cannot
#                          say which package of the `zbus` closure moved), build script, toolchain file, clippy file or
#                          `.cargo` path
# The other triggers are rows of `gs_group_path_class` that select every stage, not rows here: `Cargo.lock`, `tools/dev/...`
# (the fuzz scripts and the image), an unreadable path and a path that no row names. Pure.
gs_fuzz_for_path () 
{ 
    if gs_is_build_shape "$1"; then
        return 0;
    fi;
    case $1 in 
        fuzz/* | crates/platform/* | crates/secret-bus/*)
            return 0
        ;;
    esac;
    return 1
}

# Status 0 for the kinds of file under `e2e/` that only the e2e host step, `flows`, `shellcheck` and `reuse` read, status 1 for every
# other path: a closed list, so a new kind of file selects everything. No image copies one of them and no guard self-test opens one;
# the one test of a crate that reads one has a row of its own in `gs_group_path_class` (derive_oracle.py). Pure.
gs_e2e_light_path () 
{ 
    if gs_is_build_shape "$1"; then
        return 1;
    fi;
    case $1 in 
        e2e/flows/*/*/* | e2e/harness/*/*)
            return 1
        ;;
        e2e/README.md | e2e/flows.yaml | e2e/flows/*/*.sh | e2e/harness/*.sh | e2e/harness/derive_oracle.py)
            return 0
        ;;
    esac;
    return 1
}

# Status 0 for a build shape, wherever it sits: a manifest, a build script, an ignore file, a toolchain
# file, a clippy configuration, or any path through a `.cargo` folder. Such a file changes what every
# guard family and every build reads (the clippycfg guard scans the whole tree for them), so both
# tables check it before their rows: one list. Pure.
gs_is_build_shape () 
{ 
    case ${1##*/} in 
        Cargo.toml | build.rs | .gitignore | rust-toolchain* | clippy.toml | .clippy.toml)
            return 0
        ;;
    esac;
    case /$1/ in 
        */.cargo/*)
            return 0
        ;;
    esac;
    return 1
}

# Status 0 for a path of a shape that no table can read (empty, absolute, a `.` or `..` component, a
# trailing slash, a double slash). Pure.
gs_path_is_unreadable () 
{ 
    case $1 in 
        '' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)
            return 0
        ;;
    esac;
    return 1
}
