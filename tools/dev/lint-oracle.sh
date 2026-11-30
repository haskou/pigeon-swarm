#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The compiler oracle of the clippy stage (ADR 0029, rows 6 and 7). It is the
# `lint-oracle` recipe of the justfile, a dependency of `clippy` and of `guards-self-tests`, so no clippy row
# starts when it is red.
#
# Why: a flag file (`RUSTFLAGS=@file`, a cargo config file, a wrapper) can lower a lint
# or hide code from the rows without a word a text scan could read. The oracle does not
# read text. It runs real cargo, in the environment it inherited, on four small planted
# crates and requires the compiler to refuse what a gate row must refuse:
#   flags   a build script requires `CARGO_ENCODED_RUSTFLAGS` to be present and empty:
#           any flag a variable or a config file puts there is refused, whatever the flag
#           says (a profile flag and a wrapper flag never reach it: those two routes are held
#           by the other cases for caps and lint lowering only, ADR 0029, row 7);
#   forbid  a source `allow(unsafe_code)` under the inherited `forbid`: E0453;
#   ban     a disallowed method and a disallowed type of the crate's own clippy.toml: both
#           reasons are printed (a lint cap prints them with exit 0);
#   leaf    `undocumented_unsafe_blocks` at deny in a crate that may hold `unsafe`;
#   stable  a manifest with `cargo-features = ["profile-rustflags"]` must be refused with
#           "requires a nightly version of Cargo": a cargo that accepts unstable features
#           (`RUSTC_BOOTSTRAP=1`, the cargo channel override) is what every profile flag,
#           whatever it says, needs, so such a cargo fails the stage and the profile route
#           is closed (SL-HOLD-PS956 A5.2).
# The cases run once per distinct (target, profile, all-targets) tuple of the clippy rows
# (`CLIPPY_ROWS`, tools/dev/clippy-rows-selftest.sh), because a variable can name one
# target or one profile (a release-only cap leaves a dev-only oracle green).
# A red run without its marker is a failure too: a missing target or an unusable wrapper
# must not count as a refusal. Every run that is not a usage error ends with exactly one
# closing line, `all N passes ok` or `FAILED, N check(s) did not hold` (N = named lines). After the runs it compares `just --show` of the `clippy`,
# `lint-oracle` and `guards-self-tests` recipes with the reviewed text, which no run can see (a row prefix, a
# `--config` argument, an attribute on a recipe).
#
# Rules of the design (SL-HOLD-PS956): the whole environment is inherited, nothing is
# blanked or skipped, the working directory is the repository root (the repository's
# `.cargo` is seen only so), the planted crates have no dependencies and resolve offline,
# and every run has its own target directory. No pipeline in this file has a reader that can
# exit before its writer (`head`, `grep -q`, `grep -m`): under `pipefail` the writer would die
# of SIGPIPE and the run would end with no closing line (SL-PS956-REV finding 5, A5.3).
#
# Run: `bash tools/dev/lint-oracle.sh` through ./dev, or `./dev just lint-oracle`.
# Self-test: tools/dev/lint-oracle-selftest.sh (real cargo, one case per route).

# The directory of this script.
oracle_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# shellcheck source=tools/dev/clippy-rows-selftest.sh
source "$oracle_here/clippy-rows-selftest.sh"

# The marker of each planted case. The reasons are the ones of the planted clippy.toml.
oracle_marker_flags_empty=lint-oracle-flags-empty
oracle_marker_flags_present=lint-oracle-flags-not-empty
oracle_marker_forbid=E0453
oracle_marker_ban_method="lint oracle planted method ban"
oracle_marker_ban_type="lint oracle planted type ban"
oracle_marker_leaf=undocumented_unsafe_blocks
oracle_marker_stable="requires a nightly version of Cargo"

# The distinct tuples of the rows, in the order of their first row: `target|profile|scope`.
# Fills `oracle_tuples`. A token of a row that this reader does not know is an error: a new
# option of a row must be read here before the oracle can claim to cover that row.
oracle_derive_tuples() {
    local entry label token target profile scope pending tuple known seen
    local -a words
    oracle_tuples=()
    for entry in "${CLIPPY_ROWS[@]}"; do
        label=${entry%%|*}
        read -r -a words <<<"${entry#*|}"
        target=host
        profile=dev
        scope=lib
        pending=
        for token in "${words[@]}"; do
            if [[ -n $pending ]]; then
                if [[ $pending == target ]]; then
                    target=$token
                fi
                pending=
                continue
            fi
            case $token in
                cargo | clippy | --workspace | --locked | --no-deps | -- | -D | warnings) ;;
                -p) pending=package ;;
                --target) pending=target ;;
                --release) profile=release ;;
                --all-targets) scope=all-targets ;;
                *)
                    echo "lint oracle: clippy row '$label': the oracle does not read '$token'" >&2
                    return 1
                    ;;
            esac
        done
        tuple="$target|$profile|$scope"
        known=0
        for seen in "${oracle_tuples[@]}"; do
            if [[ $seen == "$tuple" ]]; then
                known=1
            fi
        done
        if [[ $known -eq 0 ]]; then
            oracle_tuples+=("$tuple")
        fi
    done
    [[ ${#oracle_tuples[@]} -ge 1 ]] || { echo "lint oracle: the clippy rows give no pass" >&2; return 1; }
}

# The name of a pass in the messages: `host, profile dev` or
# `x86_64-pc-windows-msvc, profile dev, all-targets`.
oracle_pass_name() {
    local target=$1 profile=$2 scope=$3 name
    name="$target, profile $profile"
    if [[ $scope == all-targets ]]; then
        name="$name, all-targets"
    fi
    printf '%s' "$name"
}

# oracle_plant_crate <name> <manifest tail>: one planted crate with its own workspace root, no
# dependency and a lock file written by hand (nothing to resolve). The source of `src/lib.rs` is read
# from standard input.
oracle_plant_crate() {
    local name=$1 manifest_tail=$2 folder=$oracle_work/crates/$1
    mkdir -p "$folder/src"
    printf '[workspace]\n\n[package]\nname = "oracle-%s"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n%s' \
        "$name" "$manifest_tail" >"$folder/Cargo.toml"
    printf 'version = 4\n\n[[package]]\nname = "oracle-%s"\nversion = "0.0.0"\n' "$name" >"$folder/Cargo.lock"
    cat >"$folder/src/lib.rs"
}

# The `stable` crate: the manifest opens with the unstable feature a profile flag needs.
oracle_plant_stable() {
    local folder=$oracle_work/crates/stable
    mkdir -p "$folder/src"
    printf 'cargo-features = ["profile-rustflags"]\n\n[workspace]\n\n[package]\nname = "oracle-stable"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n[profile.dev]\nrustflags = []\n' >"$folder/Cargo.toml"
    printf 'version = 4\n\n[[package]]\nname = "oracle-stable"\nversion = "0.0.0"\n' >"$folder/Cargo.lock"
    printf '//! Planted by the lint oracle: a manifest that needs a cargo accepting unstable features.\n' >"$folder/src/lib.rs"
}

# The planted crates (see the header). The lints table of `flags`, `forbid` and `ban` is the
# workspace one of the real members; the leaf lowers `unsafe_code` to deny, as pigeon-win32 does.
oracle_plant_all() {
    local forbidden_lints=$'\n[lints.rust]\nunsafe_code = "forbid"\n'
    oracle_plant_crate flags $'build = "build.rs"\n'"$forbidden_lints" <<'RS'
//! Planted by the lint oracle: its build script reads the compiler flags.
RS
    cat >"$oracle_work/crates/flags/build.rs" <<'RS'
fn main() {
    match std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        Ok(flags) if flags.is_empty() => println!("cargo::warning=lint-oracle-flags-empty"),
        _ => {
            println!("cargo::warning=lint-oracle-flags-not-empty");
            std::process::exit(1);
        }
    }
}
RS
    oracle_plant_crate forbid "$forbidden_lints" <<'RS'
//! Planted by the lint oracle: a source `allow` under the inherited `forbid`.

static ZERO: u8 = 0;

/// Reads a byte through a raw pointer.
#[allow(unsafe_code)]
pub fn read_zero() -> u8 {
    // SAFETY: planted; reads a static through a raw pointer.
    unsafe { core::ptr::read(&raw const ZERO) }
}
RS
    oracle_plant_crate ban "$forbidden_lints" <<'RS'
//! Planted by the lint oracle: a call and a type that its clippy.toml bans.

use std::cell::Cell;

/// Holds the banned type.
pub struct Holder(pub Cell<u8>);

/// Calls the banned function.
pub fn quit() {
    std::process::exit(0)
}
RS
    printf 'disallowed-methods = [{ path = "std::process::exit", reason = "%s" }]\ndisallowed-types = [{ path = "std::cell::Cell", reason = "%s" }]\n' \
        "$oracle_marker_ban_method" "$oracle_marker_ban_type" >"$oracle_work/crates/ban/clippy.toml"
    oracle_plant_stable
    oracle_plant_crate leaf $'\n[lints.rust]\nunsafe_code = "deny"\n\n[lints.clippy]\nundocumented_unsafe_blocks = "deny"\n' <<'RS'
//! Planted by the lint oracle: an `unsafe` block with no safety comment in a leaf.
#![allow(unsafe_code)]

#[allow(dead_code)]
pub(crate) fn planted(pointer: *const u8) -> u8 {
    unsafe { *pointer }
}
RS
}

# oracle_run_case <crate> <target> <profile> <scope>: runs clippy the way a row does, in its
# own target directory. Sets `oracle_status` and `oracle_output`.
oracle_run_case() {
    local crate=$1 target=$2 profile=$3 scope=$4
    local -a arguments
    oracle_runs=$((oracle_runs + 1))
    arguments=(clippy --color never --manifest-path "$oracle_work/crates/$crate/Cargo.toml" --locked --offline
        --target-dir "$oracle_work/target-$oracle_runs")
    if [[ $target != host ]]; then
        arguments+=(--target "$target")
    fi
    if [[ $profile == release ]]; then
        arguments+=(--release)
    fi
    if [[ $scope == all-targets ]]; then
        arguments+=(--all-targets)
    fi
    arguments+=(-- -D warnings)
    oracle_status=0
    oracle_output=$(cargo "${arguments[@]}" 2>&1) || oracle_status=$?
}

# oracle_fail <text> [output]: one failure line, with the head of the cargo output when given. The head
# is read without a pipe: `mapfile -n 6` stops reading by itself, and a writer cannot die of SIGPIPE.
oracle_fail() {
    local -a head_lines=()
    oracle_failures=$((oracle_failures + 1))
    echo "lint oracle: $1" >&2
    if [[ -n ${2:-} ]]; then
        mapfile -t -n 6 head_lines <<<"$2"
        if [[ ${#head_lines[@]} -gt 0 ]]; then
            printf '    %s\n' "${head_lines[@]}" >&2
        fi
    fi
}

# oracle_refused <marker...>: true when the last run failed and its output holds every marker.
oracle_refused() {
    local marker
    [[ $oracle_status -ne 0 ]] || return 1
    for marker in "$@"; do
        [[ $oracle_output == *"$marker"* ]] || return 1
    done
}

# oracle_pass <target> <profile> <scope>: the five cases on one tuple; prints the ok line when
# every case holds.
oracle_pass() {
    local target=$1 profile=$2 scope=$3 name before crate
    name=$(oracle_pass_name "$target" "$profile" "$scope")
    before=$oracle_failures
    oracle_run_case flags "$target" "$profile" "$scope"
    if [[ $oracle_status -eq 0 && $oracle_output == *"$oracle_marker_flags_empty"* ]]; then
        :
    elif [[ $oracle_output == *"$oracle_marker_flags_present"* ]]; then
        oracle_fail "effective compiler flags on target $name are not empty"
    else
        oracle_fail "target $name: case flags did not refuse the planted code" "$oracle_output"
    fi
    for crate in forbid ban leaf stable; do
        oracle_run_case "$crate" "$target" "$profile" "$scope"
        case $crate in
            forbid) oracle_refused "$oracle_marker_forbid" ;;
            ban) oracle_refused "$oracle_marker_ban_method" "$oracle_marker_ban_type" ;;
            leaf) oracle_refused "$oracle_marker_leaf" ;;
            stable) oracle_refused "$oracle_marker_stable" ;;
        esac || oracle_fail "target $name: case $crate did not refuse the planted code" "$oracle_output"
    done
    if [[ $oracle_failures -eq $before ]]; then
        echo "lint oracle: ok $name"
    fi
}

# The text of a recipe as `just --show` prints it, without the doc comment above it.
oracle_recipe_text() {
    local shown
    shown=$(just --show "$1") || return 1
    printf '%s\n' "$shown" | sed '/^#/d'
}

# The reviewed text of the `clippy` recipe: the dependency and the rows of CLIPPY_ROWS, in order.
oracle_reviewed_clippy() {
    local entry
    printf 'clippy: lint-oracle\n'
    for entry in "${CLIPPY_ROWS[@]}"; do
        printf '    %s\n' "${entry#*|}"
    done
}

# The reviewed text of the `lint-oracle` recipe: this script on one line, nothing else.
oracle_reviewed_recipe() {
    printf 'lint-oracle:\n    bash tools/dev/lint-oracle.sh\n'
}

# The reviewed text of the `guards-self-tests` recipe: the clean, then the oracle, then the three lines of the
# guard tool (fmt, clippy, tests). Its clippy line is the one row the oracle cannot run on itself.
oracle_reviewed_guards_self_tests() {
    printf 'guards-self-tests: _guards-clean lint-oracle\n'
    printf '    cargo fmt --manifest-path tools/guards/Cargo.toml --check\n'
    printf '    cargo clippy --manifest-path tools/guards/Cargo.toml --all-targets --locked -- -D warnings\n'
    printf '    cargo nextest run --manifest-path tools/guards/Cargo.toml --locked\n'
}

# oracle_check_recipe <name> <reviewed text>: the recipe must be exactly the reviewed text.
oracle_check_recipe() {
    local name=$1 reviewed=$2 actual
    if ! actual=$(oracle_recipe_text "$name"); then
        oracle_fail "recipe $name cannot be shown"
        return 0
    fi
    if [[ $actual != "$reviewed" ]]; then
        oracle_fail "recipe $name is not the reviewed text"
        printf 'recipe:\n%s\nreviewed:\n%s\n' "$actual" "$reviewed" | sed 's/^/    /' >&2
    fi
}

# The closing line: exactly one per run that is not a usage error. Returns non-zero when a check failed.
oracle_closed=0
oracle_close() {
    oracle_closed=1
    if [[ $oracle_failures -ne 0 ]]; then
        echo "lint oracle: FAILED, $oracle_failures check(s) did not hold" >&2
        return 1
    fi
    echo "lint oracle: all ${#oracle_tuples[@]} passes ok"
}

# The exit trap: removes the work folder, and when the shell dies of an unexpected error (a command that no
# check names, a signal) before the closing line, names that death and prints the closing line, so no run
# that is not a usage error ends without one.
oracle_exit_trap() {
    local status=$?
    if [[ $oracle_closed -eq 0 && $status -ne 0 && $status -ne 2 ]]; then
        oracle_fail "the oracle stopped on an unexpected error (exit $status)"
        oracle_close || true
    fi
    if [[ -n ${oracle_work:-} ]]; then
        rm -rf "$oracle_work"
    fi
}

# Runs the whole oracle from the repository root. Returns 2 on a usage error (a missing tool: no run
# started) and 1 on any failed check, always after the closing line.
oracle_main() {
    local root tool tuple target profile scope
    oracle_failures=0
    oracle_runs=0
    oracle_tuples=()
    trap oracle_exit_trap EXIT
    for tool in cargo just; do
        command -v "$tool" >/dev/null || { echo "lint oracle: $tool is not installed (run it through ./dev)" >&2; return 2; }
    done
    if ! oracle_derive_tuples; then
        oracle_failures=1
        oracle_close
        return 1
    fi
    if ! root=$(cd "$oracle_here/../.." && pwd -P) || ! oracle_work=$(mktemp -d) || ! cd "$root"; then
        oracle_fail "the oracle cannot prepare its work folder"
        oracle_close
        return 1
    fi
    oracle_plant_all
    for tuple in "${oracle_tuples[@]}"; do
        IFS='|' read -r target profile scope <<<"$tuple"
        oracle_pass "$target" "$profile" "$scope"
    done
    oracle_check_recipe clippy "$(oracle_reviewed_clippy)"
    oracle_check_recipe lint-oracle "$(oracle_reviewed_recipe)"
    oracle_check_recipe guards-self-tests "$(oracle_reviewed_guards_self_tests)"
    oracle_close
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    oracle_main
fi
